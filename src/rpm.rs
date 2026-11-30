//! Reading built RPMs: the RPM header format, and the soname audit.
//!
//! The soname check the skill used to run as a shell script
//! (`scripts/soname-check.sh`): a versioned symlink whose name is
//! not the SONAME is a cross-version file conflict — its path does
//! not change between releases, so two consecutive library packages
//! both own it and conflict on install. The build log's rpmlint and
//! the source validator both pass such a package, because the defect
//! is invisible with only one version installed.
//!
//! RPMs are read natively: the lead plus the signature and main
//! headers, which carry the package name, the provides (the SONAMEs
//! rpm recorded), and the file list with modes and link targets.
//! The payload is never read — the audit needs header data only.
//! No `rpm` binary is required, so the check runs on every host
//! geectl ships on.

use crate::error::{ErrorKind, GeectlError};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

/// The RPM lead magic.
const RPM_LEAD_MAGIC: [u8; 4] = [0xed, 0xab, 0xee, 0xdb];
/// The RPM header magic (signature and main headers alike).
const RPM_HEADER_MAGIC: [u8; 4] = [0x8e, 0xad, 0xe8, 0x01];

/// No header tag carries more than a million values: the largest
/// real packages carry tens of thousands. A larger count is a
/// corrupt header, refused before any array is read.
const MAX_HEADER_TAG_COUNT: u32 = 1_000_000;

/// Header tags the audit reads.
const TAG_NAME: u32 = 1000;
const TAG_PROVIDENAME: u32 = 1047;
const TAG_BASENAMES: u32 = 1117;
const TAG_DIRNAMES: u32 = 1118;
const TAG_DIRINDEXES: u32 = 1116;
const TAG_FILEMODES: u32 = 1030;
const TAG_FILELINKTOS: u32 = 1036;

/// Header value types the audit reads.
const TYPE_INT16: u32 = 3;
const TYPE_INT32: u32 = 4;
const TYPE_STRING: u32 = 6;
const TYPE_STRING_ARRAY: u32 = 8;
const TYPE_I18NSTRING: u32 = 9;

fn invalid(message: String) -> GeectlError {
    GeectlError::new(ErrorKind::InvalidInput, message)
}

/// One file shipped by an RPM, from the header's file list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RpmFile {
    /// The full installed path, e.g. `/usr/lib64/libfoo.so.1`.
    pub path: String,
    /// True when the entry is a directory, not a file: directories
    /// are co-owned freely and never an install conflict.
    pub is_dir: bool,
    /// True when the file is a symlink.
    pub is_symlink: bool,
    /// The link target for a symlink, empty otherwise.
    pub link_target: String,
}

/// An RPM read from disk: the header data the audit needs.
#[derive(Debug, Clone)]
pub struct RpmPackage {
    /// The package name (`%{NAME}`).
    pub name: String,
    /// The file it was read from.
    pub path: PathBuf,
    /// The SONAMEs rpm recorded, sorted and deduplicated.
    pub sonames: Vec<String>,
    /// The shipped files, in header order.
    pub files: Vec<RpmFile>,
}

/// The kind of a soname finding: what is wrong.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SonameFindingKind {
    /// A versioned symlink whose name is not the SONAME.
    ConflictHazard,
    /// A bare unversioned `lib*.so` in a runtime package.
    DevelInRuntime,
    /// A path owned by packages in both compared sets.
    CrossConflict,
}

/// One soname finding: a defect the check fails on.
#[derive(Debug, Clone)]
pub enum SonameFinding {
    /// A versioned symlink whose name is not the SONAME: its path
    /// is version-independent, so the next release's package will
    /// own the same path and conflict.
    ConflictHazard {
        package: String,
        path: String,
        target: String,
        sonames: Vec<String>,
    },
    /// A bare unversioned `lib*.so` in a runtime package: it
    /// belongs in `-devel`.
    DevelInRuntime { package: String, path: String },
    /// A path owned by packages in both compared sets.
    CrossConflict { path: String, owners: Vec<String> },
}

impl SonameFinding {
    /// The kind of this finding.
    pub fn kind(&self) -> SonameFindingKind {
        match self {
            SonameFinding::ConflictHazard { .. } => SonameFindingKind::ConflictHazard,
            SonameFinding::DevelInRuntime { .. } => SonameFindingKind::DevelInRuntime,
            SonameFinding::CrossConflict { .. } => SonameFindingKind::CrossConflict,
        }
    }

    /// The one-line rendering, in the shape of the script's output.
    pub fn line(&self) -> String {
        match self {
            SonameFinding::ConflictHazard {
                package,
                path,
                target,
                sonames,
            } => {
                let recorded = if sonames.is_empty() {
                    "none recorded".to_string()
                } else {
                    sonames.join(", ")
                };
                format!("CONFLICT-HAZARD {package}: {path} -> {target} (not the SONAME {recorded})")
            }
            SonameFinding::DevelInRuntime { package, path } => {
                format!("DEVEL-IN-RUNTIME {package} ships a bare {path} (unversioned) -- belongs in -devel")
            }
            SonameFinding::CrossConflict { path, owners } => {
                format!("CONFLICT {path} owned by {}", owners.join(" and "))
            }
        }
    }

    /// The JSON form for the payload.
    pub fn to_json(&self) -> Value {
        match self {
            SonameFinding::ConflictHazard {
                package,
                path,
                target,
                sonames,
            } => json!({
                "kind": "conflict_hazard",
                "package": package,
                "path": path,
                "target": target,
                "sonames": sonames,
            }),
            SonameFinding::DevelInRuntime { package, path } => json!({
                "kind": "devel_in_runtime",
                "package": package,
                "path": path,
            }),
            SonameFinding::CrossConflict { path, owners } => json!({
                "kind": "cross_conflict",
                "path": path,
                "owners": owners,
            }),
        }
    }
}

/// One soname advisory: worth knowing, not a failure. The script
/// prints these without counting them as findings.
#[derive(Debug, Clone)]
pub struct SonameAdvisory {
    /// The package the advisory is about.
    pub package: String,
    /// The advisory text.
    pub message: String,
}

/// An input that could not be read: recorded, never silent.
#[derive(Debug, Clone)]
pub struct SkippedInput {
    /// The path that was skipped.
    pub path: PathBuf,
    /// Why it was skipped.
    pub reason: String,
}

/// The result of auditing one or two RPM sets.
#[derive(Debug, Clone)]
pub struct SonameAudit {
    /// The candidate set's packages, as read.
    pub packages: Vec<RpmPackage>,
    /// The compared-against set's packages, as read.
    pub against: Vec<RpmPackage>,
    /// The findings: any of these fails the check.
    pub findings: Vec<SonameFinding>,
    /// The advisories: printed, never counted as findings.
    pub advisories: Vec<SonameAdvisory>,
    /// The inputs that could not be read.
    pub skipped: Vec<SkippedInput>,
}

impl SonameAudit {
    /// True when the check fails: any finding at all.
    pub fn has_findings(&self) -> bool {
        !self.findings.is_empty()
    }

    /// The number of packages actually checked.
    pub fn checked(&self) -> usize {
        self.packages.len()
    }
}

/// One header index entry: tag, type, offset into the store, count.
#[derive(Debug, Clone, Copy)]
struct HeaderEntry {
    tag: u32,
    typ: u32,
    offset: u32,
    count: u32,
}

/// One parsed header: its index entries and the store they point into.
struct HeaderBlob {
    entries: Vec<HeaderEntry>,
    store: Vec<u8>,
}

impl HeaderBlob {
    fn entry(&self, tag: u32) -> Option<&HeaderEntry> {
        self.entries.iter().find(|entry| entry.tag == tag)
    }

    /// Read one NUL-terminated string at `offset` in the store.
    fn string_at(&self, offset: usize) -> Option<String> {
        let rest = self.store.get(offset..)?;
        let end = rest.iter().position(|byte| *byte == 0)?;
        String::from_utf8(rest[..end].to_vec()).ok()
    }

    /// Read a single string (STRING or I18NSTRING) tag.
    fn string(&self, tag: u32) -> Option<String> {
        let entry = self.entry(tag)?;
        if entry.typ != TYPE_STRING && entry.typ != TYPE_I18NSTRING {
            return None;
        }
        self.string_at(entry.offset as usize)
    }

    /// Read a string-array (STRING_ARRAY or I18NSTRING) tag.
    fn string_array(&self, tag: u32) -> Option<Vec<String>> {
        let entry = self.entry(tag)?;
        if entry.typ != TYPE_STRING_ARRAY && entry.typ != TYPE_I18NSTRING {
            return None;
        }
        // Each string needs at least its NUL byte, so a count
        // larger than the store cannot be real: refuse the
        // allocation instead of aborting on a corrupt header.
        if entry.count as usize > self.store.len() {
            return None;
        }
        let mut offset = entry.offset as usize;
        let mut out = Vec::new();
        for _ in 0..entry.count {
            let value = self.string_at(offset)?;
            offset += value.len() + 1;
            out.push(value);
        }
        Some(out)
    }

    /// Read an INT16 array tag.
    fn i16_array(&self, tag: u32) -> Option<Vec<i16>> {
        let entry = self.entry(tag)?;
        if entry.typ != TYPE_INT16 {
            return None;
        }
        let start = entry.offset as usize;
        let len = entry.count as usize * 2;
        let bytes = self.store.get(start..start.checked_add(len)?)?;
        Some(
            bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|chunk| i16::from_be_bytes(*chunk))
                .collect(),
        )
    }

    /// Read an INT32 array tag.
    fn i32_array(&self, tag: u32) -> Option<Vec<i32>> {
        let entry = self.entry(tag)?;
        if entry.typ != TYPE_INT32 {
            return None;
        }
        let start = entry.offset as usize;
        let len = entry.count as usize * 4;
        let bytes = self.store.get(start..start.checked_add(len)?)?;
        Some(
            bytes
                .as_chunks::<4>()
                .0
                .iter()
                .map(|chunk| i32::from_be_bytes(*chunk))
                .collect(),
        )
    }
}

/// Read one header (its 16-byte introduction, the index, the store)
/// from the reader, which sits at the header's start.
fn read_header_blob(
    reader: &mut impl Read,
    path: &Path,
    what: &str,
) -> Result<HeaderBlob, GeectlError> {
    let mut intro = [0u8; 16];
    reader
        .read_exact(&mut intro)
        .map_err(|_| invalid(format!("{}: truncated RPM {what} header", path.display())))?;
    // The first eight bytes are the magic (whose last byte is the
    // version) plus four reserved zero bytes; rpm compares all
    // eight, so this does too.
    if intro[..4] != RPM_HEADER_MAGIC {
        return Err(invalid(format!(
            "{}: bad RPM {what} header magic",
            path.display()
        )));
    }
    if intro[4..8] != [0, 0, 0, 0] {
        return Err(invalid(format!(
            "{}: bad RPM {what} header reserved bytes",
            path.display()
        )));
    }
    let nindex = u32::from_be_bytes(intro[8..12].try_into().unwrap());
    let hsize = u32::from_be_bytes(intro[12..16].try_into().unwrap());
    if nindex > 10_000 || hsize > 64 * 1024 * 1024 {
        return Err(invalid(format!(
            "{}: implausible RPM {what} header size",
            path.display()
        )));
    }
    let mut index_bytes = vec![0u8; nindex as usize * 16];
    reader.read_exact(&mut index_bytes).map_err(|_| {
        invalid(format!(
            "{}: truncated RPM {what} header index",
            path.display()
        ))
    })?;
    let mut store = vec![0u8; hsize as usize];
    reader.read_exact(&mut store).map_err(|_| {
        invalid(format!(
            "{}: truncated RPM {what} header store",
            path.display()
        ))
    })?;
    let mut entries = Vec::with_capacity(nindex as usize);
    for chunk in index_bytes.as_chunks::<16>().0 {
        entries.push(HeaderEntry {
            tag: u32::from_be_bytes(chunk[0..4].try_into().unwrap()),
            typ: u32::from_be_bytes(chunk[4..8].try_into().unwrap()),
            offset: u32::from_be_bytes(chunk[8..12].try_into().unwrap()),
            count: u32::from_be_bytes(chunk[12..16].try_into().unwrap()),
        });
    }
    Ok(HeaderBlob { entries, store })
}

/// The SONAMEs rpm recorded, from the provides list: `lib...so...`
/// up to the first space or `(`, as the script's `sed` extracts
/// them from `rpm -qp --provides`.
fn sonames_from_provides(provides: &[String]) -> Vec<String> {
    let mut out = BTreeSet::new();
    for provide in provides {
        if !provide.starts_with("lib") || !provide.contains(".so") {
            continue;
        }
        let end = provide.find([' ', '(']).unwrap_or(provide.len());
        let name = &provide[..end];
        if name.contains(".so") {
            out.insert(name.to_string());
        }
    }
    out.into_iter().collect()
}

/// Read one header array tag, telling "absent" from "present but
/// unparsable": a corrupt tag must error, not read as empty — an
/// empty file list would let a corrupt RPM pass the audit with
/// nothing to check.
fn read_array<T>(
    blob: &HeaderBlob,
    tag: u32,
    name: &str,
    path: &Path,
    read: fn(&HeaderBlob, u32) -> Option<Vec<T>>,
) -> Result<Vec<T>, GeectlError> {
    match read(blob, tag) {
        Some(values) => Ok(values),
        None if blob.entry(tag).is_none() => Ok(Vec::new()),
        None => Err(invalid(format!(
            "{}: RPM tag {name} ({tag}) is present but unparsable",
            path.display()
        ))),
    }
}

/// Read one RPM file: the lead plus the signature and main headers.
/// The payload is never read.
pub fn read_rpm(path: &Path) -> Result<RpmPackage, GeectlError> {
    // A directory is never an RPM: opening one succeeds on unix
    // and the lead read then fails, which used to misreport it as
    // a truncated RPM.
    if path.is_dir() {
        return Err(invalid(format!(
            "{}: is a directory, not an RPM file",
            path.display()
        )));
    }
    let mut file =
        File::open(path).map_err(|e| invalid(format!("cannot read {}: {e}", path.display())))?;
    let mut lead = [0u8; 96];
    file.read_exact(&mut lead)
        .map_err(|_| invalid(format!("{}: truncated RPM lead", path.display())))?;
    if lead[..4] != RPM_LEAD_MAGIC {
        return Err(invalid(format!("{}: not an RPM file", path.display())));
    }
    let signature = read_header_blob(&mut file, path, "signature")?;
    // The signature section is padded to a multiple of 8 bytes
    // before the main header.
    let signature_len = 16 + signature.entries.len() * 16 + signature.store.len();
    let padded = signature_len.div_ceil(8) * 8;
    if padded > signature_len {
        let mut pad = vec![0u8; padded - signature_len];
        file.read_exact(&mut pad).map_err(|_| {
            invalid(format!(
                "{}: truncated RPM signature padding",
                path.display()
            ))
        })?;
    }
    let main = read_header_blob(&mut file, path, "main")?;
    for entry in &main.entries {
        if entry.count > MAX_HEADER_TAG_COUNT {
            return Err(invalid(format!(
                "{}: RPM main header tag {} has implausible count {}",
                path.display(),
                entry.tag,
                entry.count
            )));
        }
    }
    let name = main.string(TAG_NAME).ok_or_else(|| {
        invalid(format!(
            "{}: RPM header has no package name",
            path.display()
        ))
    })?;
    // PROVIDENAME keeps degrading to empty: losing the SONAMEs can
    // only add findings, never hide them — the name advisory is the
    // one output lost when the SONAMEs are lost — so a corrupt
    // provides tag does not fail the audit open (see
    // read_rpm_survives_a_provides_count_larger_than_the_store).
    let provides = main.string_array(TAG_PROVIDENAME).unwrap_or_default();
    let basenames = read_array(
        &main,
        TAG_BASENAMES,
        "BASENAMES",
        path,
        HeaderBlob::string_array,
    )?;
    let dirnames = read_array(
        &main,
        TAG_DIRNAMES,
        "DIRNAMES",
        path,
        HeaderBlob::string_array,
    )?;
    let dirindexes = read_array(
        &main,
        TAG_DIRINDEXES,
        "DIRINDEXES",
        path,
        HeaderBlob::i32_array,
    )?;
    let modes = read_array(
        &main,
        TAG_FILEMODES,
        "FILEMODES",
        path,
        HeaderBlob::i16_array,
    )?;
    let linktos = read_array(
        &main,
        TAG_FILELINKTOS,
        "FILELINKTOS",
        path,
        HeaderBlob::string_array,
    )?;
    if basenames.len() != dirindexes.len()
        || basenames.len() != modes.len()
        || basenames.len() != linktos.len()
    {
        return Err(invalid(format!(
            "{}: RPM file list tags disagree on length",
            path.display()
        )));
    }
    if basenames.len() > 1_000_000 {
        return Err(invalid(format!(
            "{}: RPM file list implausibly large ({} files)",
            path.display(),
            basenames.len()
        )));
    }
    let mut files = Vec::new();
    for (index, base) in basenames.iter().enumerate() {
        let dir_index = dirindexes[index];
        let dirname = dirnames.get(dir_index as usize).ok_or_else(|| {
            invalid(format!(
                "{}: RPM directory index {dir_index} out of range",
                path.display()
            ))
        })?;
        files.push(RpmFile {
            path: format!("{dirname}{base}"),
            is_dir: (modes[index] as u32 & 0o170000) == 0o040000,
            is_symlink: (modes[index] as u32 & 0o170000) == 0o120000,
            link_target: linktos[index].clone(),
        });
    }
    Ok(RpmPackage {
        name,
        path: path.to_path_buf(),
        sonames: sonames_from_provides(&provides),
        files,
    })
}

/// The basename of an installed path: after the last `/`.
fn file_basename(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// True for a versioned library name, the script's `lib*.so.*` glob.
fn is_versioned_lib(basename: &str) -> bool {
    basename.starts_with("lib") && basename.contains(".so.")
}

/// True for a bare unversioned library name, the script's `lib*.so`.
fn is_bare_lib(basename: &str) -> bool {
    basename.starts_with("lib") && basename.ends_with(".so")
}

/// True for a `-devel` (sub)package, which may carry the bare link.
fn is_devel_package(name: &str) -> bool {
    name.ends_with("-devel") || name.contains("-devel-")
}

/// Audit one set of packages: the conflict hazards, the
/// devel-in-runtime files, and the name advisories.
fn audit_set(packages: &[RpmPackage]) -> (Vec<SonameFinding>, Vec<SonameAdvisory>) {
    let mut findings = Vec::new();
    let mut advisories = Vec::new();
    for package in packages {
        for file in &package.files {
            if !file.is_symlink {
                continue;
            }
            let base = file_basename(&file.path);
            if !is_versioned_lib(base) {
                continue;
            }
            if !package.sonames.iter().any(|soname| soname == base) {
                findings.push(SonameFinding::ConflictHazard {
                    package: package.name.clone(),
                    path: file.path.clone(),
                    target: file.link_target.clone(),
                    sonames: package.sonames.clone(),
                });
            }
        }
        if !is_devel_package(&package.name) {
            for file in &package.files {
                if file.is_dir {
                    continue;
                }
                if is_bare_lib(file_basename(&file.path)) {
                    findings.push(SonameFinding::DevelInRuntime {
                        package: package.name.clone(),
                        path: file.path.clone(),
                    });
                }
            }
        }
        // The script samples only the first SONAME; the audit checks
        // each one, since a package can carry several. A -devel
        // package never carries the runtime library, so the shlib
        // policy does not apply to it; a SONAME without `.so.`
        // carries no version to encode.
        if package.name.starts_with("lib") && !is_devel_package(&package.name) {
            let mut reported_versions: BTreeSet<&str> = BTreeSet::new();
            for soname in &package.sonames {
                let Some(index) = soname.rfind(".so.") else {
                    continue;
                };
                let version = &soname[index + 4..];
                let squashed = version.replace('.', "_");
                if !version.is_empty()
                    && !package.name.contains(&squashed)
                    && !package.name.contains(version)
                    && reported_versions.insert(version)
                {
                    advisories.push(SonameAdvisory {
                        package: package.name.clone(),
                        message: format!(
                            "{} does not encode SONAME version '{version}' (shlib policy)",
                            package.name
                        ),
                    });
                }
            }
        }
    }
    (findings, advisories)
}

/// The cross-set check: a path owned by packages in both sets, under
/// different package names, is an install conflict. The same package
/// name in both sets is an upgrade, not a conflict.
fn cross_conflicts(a: &[RpmPackage], b: &[RpmPackage]) -> Vec<SonameFinding> {
    let mut owners_a: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for package in a {
        for file in &package.files {
            if file.is_dir {
                continue;
            }
            owners_a
                .entry(file.path.as_str())
                .or_default()
                .insert(package.name.as_str());
        }
    }
    let mut owners_b: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for package in b {
        for file in &package.files {
            if file.is_dir {
                continue;
            }
            owners_b
                .entry(file.path.as_str())
                .or_default()
                .insert(package.name.as_str());
        }
    }
    let mut findings = Vec::new();
    for (path, names_a) in &owners_a {
        let Some(names_b) = owners_b.get(path) else {
            continue;
        };
        if names_a
            .iter()
            .any(|name_a| names_b.iter().any(|name_b| name_a != name_b))
        {
            let mut owners: Vec<String> = names_a
                .iter()
                .chain(names_b.iter())
                .map(|name| (*name).to_string())
                .collect();
            owners.sort();
            owners.dedup();
            findings.push(SonameFinding::CrossConflict {
                path: (*path).to_string(),
                owners,
            });
        }
    }
    findings
}

/// Read a list of RPM paths, skipping what cannot be read: the skip
/// is recorded, never silent.
fn read_set(paths: &[PathBuf]) -> (Vec<RpmPackage>, Vec<SkippedInput>) {
    let mut packages = Vec::new();
    let mut skipped = Vec::new();
    for path in paths {
        match read_rpm(path) {
            Ok(package) => packages.push(package),
            Err(error) => skipped.push(SkippedInput {
                path: path.clone(),
                reason: error.to_string(),
            }),
        }
    }
    (packages, skipped)
}

/// Audit a candidate RPM set, optionally against a second set whose
/// file lists the candidate's paths are compared with.
pub fn audit_rpm_sets(candidate_paths: &[PathBuf], against_paths: &[PathBuf]) -> SonameAudit {
    let (packages, mut skipped) = read_set(candidate_paths);
    let (against, skipped_against) = read_set(against_paths);
    skipped.extend(skipped_against);
    let (mut findings, advisories) = audit_set(&packages);
    if !against.is_empty() {
        findings.extend(cross_conflicts(&packages, &against));
    }
    SonameAudit {
        packages,
        against,
        findings,
        advisories,
        skipped,
    }
}

/// The RPMs under a directory, recursively: `*.rpm` except
/// debuginfo, debugsource, and source RPMs, as the script filters
/// them. Sorted, so the audit order is stable.
pub fn rpms_in_dir(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(current) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&current) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            if file_type.is_dir() {
                stack.push(entry.path());
            } else if file_type.is_file() {
                let name = entry.file_name();
                let name = name.to_string_lossy();
                if !name.ends_with(".rpm")
                    || name.contains("debuginfo")
                    || name.contains("debugsource")
                    || name.ends_with(".src.rpm")
                {
                    continue;
                }
                out.push(entry.path());
            }
        }
    }
    out.sort();
    out
}

/// The directory holding a build root's built RPMs: the `.build.log`
/// `BUILD_ROOT` when the log names one, the `.mount` tree for a
/// kvm root, else the root's own `.build.packages/RPMS`.
pub fn rpmdir_of(root: &Path) -> PathBuf {
    if let Ok(log) = std::fs::read_to_string(root.join(".build.log")) {
        for line in log.lines() {
            if let Some(rest) = line.split_once("Using BUILD_ROOT=") {
                let build_root = rest.1;
                return PathBuf::from(build_root)
                    .join(".build.packages")
                    .join("RPMS");
            }
        }
    }
    if root.join("img").exists() && root.join(".mount").is_dir() {
        return root.join(".mount").join(".build.packages").join("RPMS");
    }
    root.join(".build.packages").join("RPMS")
}

/// True when a directory is a build root: it carries a build log, a
/// packages tree, or an image.
pub fn is_build_root(dir: &Path) -> bool {
    dir.join(".build.log").exists()
        || dir.join(".build.packages").exists()
        || dir.join("img").exists()
}

/// The directory to scan for a build root's RPMs: the resolved
/// RPMS dir when it is a directory holding RPMs, else the root
/// itself. An osc chroot root keeps its RPMs under
/// `home/abuild/rpmbuild/RPMS`, which the resolved dir does not
/// name, so scanning the root is what the replaced script's `find`
/// did. An empty resolved dir falls back the same way: a root
/// reused across build methods can hold its RPMs elsewhere while
/// the resolved dir sits empty.
pub fn rpmdir_of_or_root(root: &Path) -> PathBuf {
    let dir = rpmdir_of(root);
    if dir.is_dir() && !rpms_in_dir(&dir).is_empty() {
        dir
    } else {
        root.to_path_buf()
    }
}

/// The built RPMs of a build root — or, when the directory is no
/// build root, the RPMs of the directory itself. When the resolved
/// RPMS dir is absent, or not a directory holding RPMs, the root
/// itself is scanned instead.
pub fn rpms_in_build_root(root: &Path) -> Vec<PathBuf> {
    if is_build_root(root) {
        rpms_in_dir(&rpmdir_of_or_root(root))
    } else {
        rpms_in_dir(root)
    }
}

/// The newest build root under a cache directory: the newest
/// `build-roots/<project>/<package>/<root>` by the modification
/// time of the directory holding its RPMs. A root with no RPMs to
/// check is not a candidate; an osc-shaped root resolves to the
/// root itself (see [`rpmdir_of_or_root`]).
pub fn newest_build_root(cache_dir: &Path) -> Option<PathBuf> {
    let base = cache_dir.join("build-roots");
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(projects) = std::fs::read_dir(&base) {
        for project in projects.flatten() {
            if !project.file_type().is_ok_and(|kind| kind.is_dir()) {
                continue;
            }
            let Ok(packages) = std::fs::read_dir(project.path()) else {
                continue;
            };
            for package in packages.flatten() {
                if !package.file_type().is_ok_and(|kind| kind.is_dir()) {
                    continue;
                }
                let Ok(roots) = std::fs::read_dir(package.path()) else {
                    continue;
                };
                for root in roots.flatten() {
                    if root.file_type().is_ok_and(|kind| kind.is_dir()) {
                        candidates.push(root.path());
                    }
                }
            }
        }
    }
    let walked = !candidates.is_empty();
    if !walked {
        candidates.push(base);
    }
    // Walked roots resolve through `rpmdir_of_or_root`, so an
    // osc-shaped root is a candidate too; the synthetic base
    // fallback keeps the plain mapping, so an absent RPMS dir
    // still yields `None`. A walked root with nothing to check is
    // not a candidate: it must not beat an older root that holds
    // RPMs, nor turn the no-roots case into a scan of an empty dir.
    // A root orders by the mtime of the directory actually holding
    // its RPMs: for an osc-shaped root the scan dir is the root
    // itself, whose mtime does not move when an RPM is written
    // deep under it.
    let mut resolved: Vec<(PathBuf, std::time::SystemTime)> = candidates
        .into_iter()
        .filter_map(|candidate| {
            if walked {
                let dir = rpmdir_of_or_root(&candidate);
                let rpms = rpms_in_dir(&dir);
                if rpms.is_empty() {
                    None
                } else {
                    let dir_mtime = std::fs::metadata(&dir)
                        .and_then(|metadata| metadata.modified())
                        .ok();
                    let holding_mtime = rpms
                        .iter()
                        .filter_map(|rpm| {
                            rpm.parent()
                                .and_then(|parent| std::fs::metadata(parent).ok())
                                .and_then(|metadata| metadata.modified().ok())
                        })
                        .max();
                    holding_mtime.or(dir_mtime).map(|mtime| (dir, mtime))
                }
            } else {
                let dir = rpmdir_of(&candidate);
                if dir.is_dir() {
                    std::fs::metadata(&dir)
                        .and_then(|metadata| metadata.modified())
                        .ok()
                        .map(|modified| (dir, modified))
                } else {
                    None
                }
            }
        })
        .collect();
    resolved.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    resolved.into_iter().next().map(|(dir, _)| dir)
}

/// Build a minimal RPM file in memory: a lead, an empty
/// signature header, and a main header carrying the tags the
/// audit reads. The payload is a few zero bytes; the parser
/// never reads it.
///
/// Test-only: the CLI tests reuse it for end-to-end fixtures.
#[cfg(test)]
pub(crate) fn build_rpm(name: &str, provides: &[&str], files: &[(&str, u16, &str)]) -> Vec<u8> {
    build_rpm_impl(name, provides, files, false, true)
}

/// Build a minimal RPM with a non-empty signature header, so the
/// signature-padding path is exercised: one `SIGTAG_SIZE` entry,
/// which pads the 36-byte section to 40 before the main header.
#[cfg(test)]
pub(crate) fn build_rpm_signed(
    name: &str,
    provides: &[&str],
    files: &[(&str, u16, &str)],
) -> Vec<u8> {
    build_rpm_impl(name, provides, files, true, true)
}

/// Build a minimal RPM with no file-list tags at all: only the
/// name and the provides. Real rpmbuild output omits the tags for
/// a package that ships no files.
#[cfg(test)]
pub(crate) fn build_rpm_without_file_tags(name: &str, provides: &[&str]) -> Vec<u8> {
    build_rpm_impl(name, provides, &[], false, false)
}

#[cfg(test)]
fn build_rpm_impl(
    name: &str,
    provides: &[&str],
    files: &[(&str, u16, &str)],
    signed: bool,
    file_tags: bool,
) -> Vec<u8> {
    let mut dirnames: Vec<String> = Vec::new();
    let mut basenames: Vec<String> = Vec::new();
    let mut dirindexes: Vec<i32> = Vec::new();
    let mut modes: Vec<i16> = Vec::new();
    let mut linktos: Vec<String> = Vec::new();
    for (path, mode, target) in files {
        let (dir, base) = path.rsplit_once('/').unwrap_or(("", path));
        let dir = format!("{dir}/");
        let index = match dirnames.iter().position(|known| known == &dir) {
            Some(index) => index,
            None => {
                dirnames.push(dir);
                dirnames.len() - 1
            }
        };
        basenames.push((*base).to_string());
        dirindexes.push(index as i32);
        modes.push(*mode as i16);
        linktos.push((*target).to_string());
    }
    let mut store: Vec<u8> = Vec::new();
    let mut entries: Vec<HeaderEntry> = Vec::new();
    let put_string =
        |store: &mut Vec<u8>, entries: &mut Vec<HeaderEntry>, tag: u32, value: &str| {
            let offset = store.len() as u32;
            store.extend_from_slice(value.as_bytes());
            store.push(0);
            entries.push(HeaderEntry {
                tag,
                typ: TYPE_STRING,
                offset,
                count: 1,
            });
        };
    let put_string_array =
        |store: &mut Vec<u8>, entries: &mut Vec<HeaderEntry>, tag: u32, values: &[String]| {
            let offset = store.len() as u32;
            for value in values {
                store.extend_from_slice(value.as_bytes());
                store.push(0);
            }
            entries.push(HeaderEntry {
                tag,
                typ: TYPE_STRING_ARRAY,
                offset,
                count: values.len() as u32,
            });
        };
    let put_i32_array =
        |store: &mut Vec<u8>, entries: &mut Vec<HeaderEntry>, tag: u32, values: &[i32]| {
            while !store.len().is_multiple_of(4) {
                store.push(0);
            }
            let offset = store.len() as u32;
            for value in values {
                store.extend_from_slice(&value.to_be_bytes());
            }
            entries.push(HeaderEntry {
                tag,
                typ: TYPE_INT32,
                offset,
                count: values.len() as u32,
            });
        };
    let put_i16_array =
        |store: &mut Vec<u8>, entries: &mut Vec<HeaderEntry>, tag: u32, values: &[i16]| {
            while !store.len().is_multiple_of(2) {
                store.push(0);
            }
            let offset = store.len() as u32;
            for value in values {
                store.extend_from_slice(&value.to_be_bytes());
            }
            entries.push(HeaderEntry {
                tag,
                typ: TYPE_INT16,
                offset,
                count: values.len() as u32,
            });
        };
    put_string(&mut store, &mut entries, TAG_NAME, name);
    put_string_array(
        &mut store,
        &mut entries,
        TAG_PROVIDENAME,
        &provides
            .iter()
            .map(|value| (*value).to_string())
            .collect::<Vec<_>>(),
    );
    if file_tags {
        put_string_array(&mut store, &mut entries, TAG_BASENAMES, &basenames);
        put_string_array(&mut store, &mut entries, TAG_DIRNAMES, &dirnames);
        put_i32_array(&mut store, &mut entries, TAG_DIRINDEXES, &dirindexes);
        put_i16_array(&mut store, &mut entries, TAG_FILEMODES, &modes);
        put_string_array(&mut store, &mut entries, TAG_FILELINKTOS, &linktos);
    }
    let mut out: Vec<u8> = Vec::new();
    let mut lead = [0u8; 96];
    lead[..4].copy_from_slice(&RPM_LEAD_MAGIC);
    out.extend_from_slice(&lead);
    let write_header = |out: &mut Vec<u8>, entries: &[HeaderEntry], store: &[u8]| {
        out.extend_from_slice(&RPM_HEADER_MAGIC);
        out.extend_from_slice(&[0, 0, 0, 0]);
        out.extend_from_slice(&(entries.len() as u32).to_be_bytes());
        out.extend_from_slice(&(store.len() as u32).to_be_bytes());
        for entry in entries {
            out.extend_from_slice(&entry.tag.to_be_bytes());
            out.extend_from_slice(&entry.typ.to_be_bytes());
            out.extend_from_slice(&entry.offset.to_be_bytes());
            out.extend_from_slice(&entry.count.to_be_bytes());
        }
        out.extend_from_slice(store);
    };
    if signed {
        let sig_entries = vec![HeaderEntry {
            tag: 62,
            typ: TYPE_INT32,
            offset: 0,
            count: 1,
        }];
        let sig_store = 4096u32.to_be_bytes().to_vec();
        write_header(&mut out, &sig_entries, &sig_store);
        // 16 + 16 + 4 = 36 bytes, padded to a multiple of 8.
        out.extend_from_slice(&[0u8; 4]);
    } else {
        write_header(&mut out, &[], &[]);
    }
    write_header(&mut out, &entries, &store);
    out.extend_from_slice(&[0u8; 8]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A temp dir unique to this test: the module tests run in
    /// parallel and share fixture filenames, so a shared dir lets
    /// one test truncate another's RPM mid-read.
    fn test_dir() -> PathBuf {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        std::env::temp_dir().join(format!("geectl-soname-test-{}-{n}", std::process::id()))
    }

    /// Write bytes to a temp file and read them back through
    /// `read_rpm`.
    fn read_bytes(bytes: &[u8]) -> Result<RpmPackage, GeectlError> {
        let dir = test_dir();
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("patched.rpm");
        std::fs::write(&path, bytes).unwrap();
        read_rpm(&path)
    }

    /// Write a built RPM to a temp file and read it back through
    /// `read_rpm`.
    fn round_trip(name: &str, provides: &[&str], files: &[(&str, u16, &str)]) -> RpmPackage {
        read_bytes(&build_rpm(name, provides, files)).unwrap()
    }

    /// The `round_trip` shape with a non-empty signature header.
    fn round_trip_signed(name: &str, provides: &[&str], files: &[(&str, u16, &str)]) -> RpmPackage {
        read_bytes(&build_rpm_signed(name, provides, files)).unwrap()
    }

    /// Layout of the fixture RPMs from `build_rpm`: a 96-byte lead,
    /// an empty signature header (16-byte intro, no entries, no
    /// store), then the main header — 16-byte intro, seven 16-byte
    /// entries, then the store. Entry order: NAME, PROVIDENAME,
    /// BASENAMES, DIRNAMES, DIRINDEXES, FILEMODES, FILELINKTOS.
    const MAIN_INTRO: usize = 96 + 16;
    const MAIN_INDEX: usize = MAIN_INTRO + 16;
    const MAIN_STORE: usize = MAIN_INDEX + 7 * 16;

    fn patch_u32(bytes: &mut [u8], offset: usize, value: u32) {
        bytes[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
    }

    fn read_u32(bytes: &[u8], offset: usize) -> u32 {
        u32::from_be_bytes(bytes[offset..offset + 4].try_into().unwrap())
    }

    /// Patch one main-header index entry's type, finding the entry
    /// by tag instead of assuming the builder's entry order.
    fn patch_entry_type(bytes: &mut [u8], tag: u32, new_type: u32) {
        let nindex = read_u32(bytes, MAIN_INTRO + 8) as usize;
        for index in 0..nindex {
            let start = MAIN_INDEX + index * 16;
            if read_u32(bytes, start) == tag {
                patch_u32(bytes, start + 4, new_type);
                return;
            }
        }
        panic!("tag {tag} not in the fixture header");
    }

    const SYMLINK: u16 = 0o120777;
    const REGULAR: u16 = 0o100755;
    const DIRECTORY: u16 = 0o040755;

    #[test]
    fn rpm_round_trip_reads_name_sonames_and_files() {
        let package = round_trip(
            "libmupdf28_1",
            &["libmupdf.so.28.1()(64bit)", "libmupdf28_1 = 1.28.1"],
            &[
                ("/usr/lib64/libmupdf.so.28.1", REGULAR, ""),
                ("/usr/lib64/libmupdf.so.28", SYMLINK, "libmupdf.so.28.1"),
            ],
        );
        assert_eq!(package.name, "libmupdf28_1");
        assert_eq!(package.sonames, vec!["libmupdf.so.28.1"]);
        assert_eq!(package.files.len(), 2);
        assert_eq!(package.files[0].path, "/usr/lib64/libmupdf.so.28.1");
        assert!(!package.files[0].is_symlink);
        assert_eq!(package.files[1].path, "/usr/lib64/libmupdf.so.28");
        assert!(package.files[1].is_symlink);
        assert_eq!(package.files[1].link_target, "libmupdf.so.28.1");
    }

    #[test]
    fn rpm_round_trip_accepts_unversioned_provide_names() {
        let package = round_trip(
            "libfoo1",
            &["libfoo.so.1"],
            &[("/usr/lib64/libfoo.so.1", SYMLINK, "libfoo.so.1.2.3")],
        );
        assert_eq!(package.sonames, vec!["libfoo.so.1"]);
    }

    #[test]
    fn read_rpm_refuses_a_non_rpm_file() {
        let dir = test_dir();
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("plain.txt");
        std::fs::write(&path, b"not an rpm at all").unwrap();
        let error = read_rpm(&path).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
    }

    #[test]
    fn read_rpm_refuses_a_truncated_header() {
        let mut bytes = build_rpm("libfoo1", &["libfoo.so.1"], &[]);
        bytes.truncate(120);
        let dir = test_dir();
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("truncated.rpm");
        std::fs::write(&path, &bytes).unwrap();
        let error = read_rpm(&path).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
    }

    #[test]
    fn rpm_round_trip_reads_through_a_padded_signature_header() {
        let package = round_trip_signed(
            "libmupdf28_1",
            &["libmupdf.so.28.1()(64bit)"],
            &[
                ("/usr/lib64/libmupdf.so.28.1", REGULAR, ""),
                ("/usr/lib64/libmupdf.so.28", SYMLINK, "libmupdf.so.28.1"),
            ],
        );
        assert_eq!(package.name, "libmupdf28_1");
        assert_eq!(package.sonames, vec!["libmupdf.so.28.1"]);
        assert_eq!(package.files.len(), 2);
    }

    #[test]
    fn read_rpm_refuses_a_file_with_the_wrong_magic() {
        // Long enough to pass the lead read: this exercises the
        // magic check, not the truncation path.
        let error = read_bytes(&[0u8; 100]).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
        assert!(error.to_string().contains("not an RPM file"));
    }

    #[test]
    fn read_rpm_refuses_a_bad_main_header_magic() {
        let mut bytes = build_rpm("libfoo1", &["libfoo.so.1"], &[]);
        bytes[MAIN_INTRO] = 0;
        let error = read_bytes(&bytes).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
        assert!(error.to_string().contains("bad RPM main header magic"));
    }

    #[test]
    fn read_rpm_refuses_an_implausible_main_header_size() {
        let mut bytes = build_rpm("libfoo1", &["libfoo.so.1"], &[]);
        patch_u32(&mut bytes, MAIN_INTRO + 8, 20_000);
        let error = read_bytes(&bytes).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
        assert!(error
            .to_string()
            .contains("implausible RPM main header size"));
    }

    #[test]
    fn read_rpm_survives_a_provides_count_larger_than_the_store() {
        // A PROVIDENAME count larger than the store cannot be real;
        // the read degrades to no provides instead of aborting.
        // (Above the million-count bound the read refuses instead;
        // see read_rpm_refuses_a_tag_count_over_the_bound.)
        let mut bytes = build_rpm("libfoo1", &["libfoo.so.1"], &[]);
        patch_u32(&mut bytes, MAIN_INDEX + 16 + 12, 500_000);
        let package = read_bytes(&bytes).unwrap();
        assert!(package.sonames.is_empty());
    }

    #[test]
    fn read_rpm_refuses_a_present_but_unparsable_file_list_tag() {
        let mut bytes = build_rpm(
            "libfoo1",
            &["libfoo.so.1"],
            &[("/usr/lib64/libfoo.so.1", REGULAR, "")],
        );
        patch_entry_type(&mut bytes, TAG_BASENAMES, TYPE_INT32);
        let error = read_bytes(&bytes).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
        assert!(
            error.to_string().contains("present but unparsable"),
            "got: {error}"
        );
    }

    #[test]
    fn read_rpm_refuses_a_present_but_unparsable_file_modes_tag() {
        let mut bytes = build_rpm(
            "libfoo1",
            &["libfoo.so.1"],
            &[("/usr/lib64/libfoo.so.1", REGULAR, "")],
        );
        patch_entry_type(&mut bytes, TAG_FILEMODES, TYPE_STRING);
        let error = read_bytes(&bytes).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
        assert!(
            error.to_string().contains("present but unparsable"),
            "got: {error}"
        );
    }

    #[test]
    fn read_rpm_refuses_all_file_list_tags_unparsable_at_once() {
        // One corrupt tag already errors on a length disagreement;
        // the real fail-open needs every file-list tag unparsable at
        // once, so all five read as empty and agree at zero.
        let mut bytes = build_rpm(
            "libfoo1",
            &["libfoo.so.1"],
            &[("/usr/lib64/libfoo.so.1", REGULAR, "")],
        );
        patch_entry_type(&mut bytes, TAG_BASENAMES, TYPE_INT32);
        patch_entry_type(&mut bytes, TAG_DIRNAMES, TYPE_INT32);
        patch_entry_type(&mut bytes, TAG_DIRINDEXES, TYPE_STRING);
        patch_entry_type(&mut bytes, TAG_FILEMODES, TYPE_STRING);
        patch_entry_type(&mut bytes, TAG_FILELINKTOS, TYPE_INT32);
        let error = read_bytes(&bytes).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
        assert!(
            error.to_string().contains("present but unparsable"),
            "got: {error}"
        );
    }

    #[test]
    fn read_rpm_refuses_a_directory_as_input() {
        let dir = test_dir();
        std::fs::create_dir_all(&dir).unwrap();
        let error = read_rpm(&dir).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
        assert!(error.to_string().contains("is a directory"), "got: {error}");
    }

    #[test]
    fn read_rpm_refuses_file_lists_that_disagree_on_length() {
        let mut bytes = build_rpm(
            "libfoo1",
            &["libfoo.so.1"],
            &[
                ("/usr/lib64/libfoo.so.1", REGULAR, ""),
                ("/usr/lib64/libfoo.so.1.2", REGULAR, ""),
            ],
        );
        // BASENAMES is entry 2; its count field is the last word.
        patch_u32(&mut bytes, MAIN_INDEX + 2 * 16 + 12, 3);
        let error = read_bytes(&bytes).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
        assert!(error.to_string().contains("disagree on length"));
    }

    #[test]
    fn read_rpm_refuses_a_directory_index_out_of_range() {
        let mut bytes = build_rpm(
            "libfoo1",
            &["libfoo.so.1"],
            &[("/usr/lib64/libfoo.so.1", REGULAR, "")],
        );
        // DIRINDEXES is entry 4; its store offset is the third word.
        let offset = read_u32(&bytes, MAIN_INDEX + 4 * 16 + 8) as usize;
        patch_u32(&mut bytes, MAIN_STORE + offset, 99);
        let error = read_bytes(&bytes).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
        assert!(error.to_string().contains("out of range"));
    }

    #[test]
    fn cross_conflicts_ignore_co_owned_directories() {
        let old = round_trip(
            "libmupdf28_0",
            &["libmupdf.so.28.0()(64bit)"],
            &[
                ("/usr/share/doc/packages/mupdf", DIRECTORY, ""),
                ("/usr/lib64/libmupdf.so.28.0", REGULAR, ""),
                ("/usr/lib64/libmupdf.so.28", SYMLINK, "libmupdf.so.28.0"),
            ],
        );
        let new = round_trip(
            "libmupdf28_1",
            &["libmupdf.so.28.1()(64bit)"],
            &[
                ("/usr/share/doc/packages/mupdf", DIRECTORY, ""),
                ("/usr/lib64/libmupdf.so.28.1", REGULAR, ""),
                ("/usr/lib64/libmupdf.so.28", SYMLINK, "libmupdf.so.28.1"),
            ],
        );
        let conflicts = cross_conflicts(std::slice::from_ref(&old), std::slice::from_ref(&new));
        assert_eq!(conflicts.len(), 1);
        assert_eq!(
            conflicts[0].line(),
            "CONFLICT /usr/lib64/libmupdf.so.28 owned by libmupdf28_0 and libmupdf28_1"
        );
    }

    #[test]
    fn read_rpm_refuses_a_tag_count_over_the_bound() {
        let mut bytes = build_rpm("libfoo1", &["libfoo.so.1"], &[]);
        patch_u32(&mut bytes, MAIN_INDEX + 16 + 12, 1_000_001);
        let error = read_bytes(&bytes).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
        assert!(error.to_string().contains("implausible count"));
    }

    #[test]
    fn read_rpm_refuses_a_nonzero_reserved_header_byte() {
        let mut bytes = build_rpm("libfoo1", &["libfoo.so.1"], &[]);
        bytes[MAIN_INTRO + 4] = 1;
        let error = read_bytes(&bytes).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
        assert!(error
            .to_string()
            .contains("bad RPM main header reserved bytes"));
    }

    #[test]
    fn read_rpm_accepts_a_package_without_file_list_tags() {
        let package = read_bytes(&build_rpm_without_file_tags("patterns-base", &[])).unwrap();
        assert_eq!(package.name, "patterns-base");
        assert!(package.files.is_empty());
    }

    #[test]
    fn read_rpm_accepts_a_file_less_package() {
        let package = round_trip("patterns-base", &[], &[]);
        assert_eq!(package.name, "patterns-base");
        assert!(package.files.is_empty());
        let (findings, advisories) = audit_set(std::slice::from_ref(&package));
        assert!(findings.is_empty());
        assert!(advisories.is_empty());
    }

    #[test]
    fn audit_counts_a_file_less_package_as_checked() {
        let dir = test_dir();
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("patterns-base.rpm");
        std::fs::write(&path, build_rpm("patterns-base", &[], &[])).unwrap();
        let audit = audit_rpm_sets(std::slice::from_ref(&path), &[]);
        assert_eq!(audit.checked(), 1);
        assert!(!audit.has_findings());
        assert!(audit.skipped.is_empty());
    }

    #[test]
    fn audit_flags_the_truncated_soname_symlink() {
        let package = round_trip(
            "libmupdf28_0",
            &["libmupdf.so.28.1()(64bit)"],
            &[
                ("/usr/lib64/libmupdf.so.28.1", REGULAR, ""),
                ("/usr/lib64/libmupdf.so.28", SYMLINK, "libmupdf.so.28.1"),
            ],
        );
        let (findings, advisories) = audit_set(std::slice::from_ref(&package));
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].kind(), SonameFindingKind::ConflictHazard);
        assert_eq!(
            findings[0].line(),
            "CONFLICT-HAZARD libmupdf28_0: /usr/lib64/libmupdf.so.28 -> libmupdf.so.28.1 (not the SONAME libmupdf.so.28.1)"
        );
        assert_eq!(advisories.len(), 1);
        assert_eq!(advisories[0].package, "libmupdf28_0");
    }

    #[test]
    fn audit_passes_a_clean_soname_layout() {
        let package = round_trip(
            "libmupdf28_1",
            &["libmupdf.so.28.1()(64bit)"],
            &[
                ("/usr/lib64/libmupdf.so.28.1.0", REGULAR, ""),
                ("/usr/lib64/libmupdf.so.28.1", SYMLINK, "libmupdf.so.28.1.0"),
            ],
        );
        // The SONAME itself as a symlink is the correct layout: the
        // link name equals the SONAME, so no hazard. The package
        // name encodes the SONAME version, so no advisory either.
        let (findings, advisories) = audit_set(std::slice::from_ref(&package));
        assert!(findings.is_empty());
        assert!(advisories.is_empty());
    }

    #[test]
    fn audit_flags_a_bare_lib_so_in_a_runtime_package() {
        let package = round_trip(
            "foo",
            &[],
            &[
                ("/usr/lib64/libfoo.so", SYMLINK, "libfoo.so.1"),
                ("/usr/lib64/libfoo.so.1", REGULAR, ""),
            ],
        );
        let (findings, _) = audit_set(std::slice::from_ref(&package));
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].kind(), SonameFindingKind::DevelInRuntime);
    }

    #[test]
    fn audit_allows_a_bare_lib_so_in_a_devel_package() {
        let package = round_trip(
            "foo-devel",
            &[],
            &[("/usr/lib64/libfoo.so", SYMLINK, "libfoo.so.1")],
        );
        let (findings, _) = audit_set(std::slice::from_ref(&package));
        assert!(findings.is_empty());
    }

    #[test]
    fn audit_flags_every_bare_lib_so_in_a_runtime_package() {
        let package = round_trip(
            "foo",
            &[],
            &[
                ("/usr/lib64/libfoo.so", SYMLINK, "libfoo.so.1"),
                ("/usr/lib64/libbar.so", SYMLINK, "libbar.so.1"),
            ],
        );
        let (findings, _) = audit_set(std::slice::from_ref(&package));
        assert_eq!(findings.len(), 2);
        assert!(findings
            .iter()
            .all(|finding| finding.kind() == SonameFindingKind::DevelInRuntime));
    }

    #[test]
    fn audit_checks_every_soname_for_the_name_advisory() {
        // Only the second SONAME's version is missing from the
        // name: sampling the first would pass this package clean.
        let package = round_trip(
            "libfoo1",
            &["libfoo.so.1()(64bit)", "libfoo.so.9()(64bit)"],
            &[],
        );
        let (_, advisories) = audit_set(std::slice::from_ref(&package));
        assert_eq!(advisories.len(), 1);
        assert!(
            advisories[0].message.contains("'9'"),
            "got: {}",
            advisories[0].message
        );
    }

    #[test]
    fn audit_skips_the_name_advisory_for_a_devel_package() {
        let package = round_trip("libfoo-devel", &["libfoo.so.2()(64bit)"], &[]);
        let (_, advisories) = audit_set(std::slice::from_ref(&package));
        assert!(advisories.is_empty());
    }

    #[test]
    fn audit_skips_the_name_advisory_for_an_unversioned_soname() {
        let package = round_trip("libfoo", &["libfoo.so()(64bit)"], &[]);
        let (_, advisories) = audit_set(std::slice::from_ref(&package));
        assert!(advisories.is_empty());
    }

    #[test]
    fn cross_conflicts_prove_the_mupdf_conflict() {
        let old = round_trip(
            "libmupdf28_0",
            &["libmupdf.so.28.0()(64bit)"],
            &[
                ("/usr/lib64/libmupdf.so.28.0", REGULAR, ""),
                ("/usr/lib64/libmupdf.so.28", SYMLINK, "libmupdf.so.28.0"),
            ],
        );
        let new = round_trip(
            "libmupdf28_1",
            &["libmupdf.so.28.1()(64bit)"],
            &[
                ("/usr/lib64/libmupdf.so.28.1", REGULAR, ""),
                ("/usr/lib64/libmupdf.so.28", SYMLINK, "libmupdf.so.28.1"),
            ],
        );
        let conflicts = cross_conflicts(std::slice::from_ref(&old), std::slice::from_ref(&new));
        assert_eq!(conflicts.len(), 1);
        assert_eq!(conflicts[0].kind(), SonameFindingKind::CrossConflict);
        assert_eq!(
            conflicts[0].line(),
            "CONFLICT /usr/lib64/libmupdf.so.28 owned by libmupdf28_0 and libmupdf28_1"
        );
    }

    #[test]
    fn cross_conflicts_ignore_the_same_package_in_both_sets() {
        let old = round_trip(
            "libfoo1",
            &["libfoo.so.1()(64bit)"],
            &[("/usr/lib64/libfoo.so.1", REGULAR, "")],
        );
        let new = round_trip(
            "libfoo1",
            &["libfoo.so.1()(64bit)"],
            &[("/usr/lib64/libfoo.so.1", REGULAR, "")],
        );
        assert!(cross_conflicts(std::slice::from_ref(&old), std::slice::from_ref(&new)).is_empty());
    }

    #[test]
    fn rpmdir_of_reads_the_build_root_from_the_log() {
        let dir = test_dir();
        let root = dir.join("root-a");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(
            root.join(".build.log"),
            "something\nUsing BUILD_ROOT=/srv/roots/x86_64\n",
        )
        .unwrap();
        assert_eq!(
            rpmdir_of(&root),
            PathBuf::from("/srv/roots/x86_64/.build.packages/RPMS")
        );
    }

    #[test]
    fn rpms_in_dir_skips_debug_and_source_rpms() {
        let dir = test_dir();
        let rpms = dir.join("rpms");
        std::fs::create_dir_all(&rpms).unwrap();
        for name in [
            "libfoo1-1.0.x86_64.rpm",
            "libfoo1-debuginfo-1.0.x86_64.rpm",
            "libfoo1-debugsource-1.0.x86_64.rpm",
            "libfoo1-1.0.src.rpm",
        ] {
            std::fs::write(rpms.join(name), b"x").unwrap();
        }
        assert_eq!(
            rpms_in_dir(&rpms),
            vec![rpms.join("libfoo1-1.0.x86_64.rpm")]
        );
    }

    /// Pin a directory's mtime: `newest_build_root` orders by it,
    /// and creation order alone does not fix it.
    #[cfg(unix)]
    fn set_mtime(path: &Path, secs: u64) {
        let time = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(secs);
        std::fs::File::open(path)
            .unwrap()
            .set_times(std::fs::FileTimes::new().set_modified(time))
            .unwrap();
    }

    /// One build root under a cache dir:
    /// `build-roots/<project>/<package>/<root>` with a
    /// `.build.packages/RPMS` holding one fixture RPM. Returns the
    /// RPMS dir.
    fn write_build_root(cache: &Path, project: &str, package: &str, root: &str) -> PathBuf {
        let rpms = cache
            .join("build-roots")
            .join(project)
            .join(package)
            .join(root)
            .join(".build.packages")
            .join("RPMS");
        std::fs::create_dir_all(&rpms).unwrap();
        std::fs::write(
            rpms.join("libfoo1-1.0.x86_64.rpm"),
            build_rpm(
                "libfoo1",
                &["libfoo.so.1()(64bit)"],
                &[("/usr/lib64/libfoo.so.1", 0o100755, "")],
            ),
        )
        .unwrap();
        rpms
    }

    #[test]
    #[cfg(unix)]
    fn newest_build_root_picks_the_newest_rpms_dir_by_mtime() {
        let cache = test_dir();
        let old = write_build_root(&cache, "proj", "pkg", "root-old");
        let new = write_build_root(&cache, "proj", "pkg", "root-new");
        set_mtime(&old, 1_700_000_000);
        set_mtime(&new, 1_700_000_100);
        assert_eq!(newest_build_root(&cache), Some(new));
    }

    #[test]
    #[cfg(unix)]
    fn newest_build_root_breaks_mtime_ties_by_path() {
        let cache = test_dir();
        let a = write_build_root(&cache, "proj", "pkg", "root-a");
        let b = write_build_root(&cache, "proj", "pkg", "root-b");
        set_mtime(&a, 1_700_000_000);
        set_mtime(&b, 1_700_000_000);
        assert_eq!(newest_build_root(&cache), Some(a));
    }

    #[test]
    fn newest_build_root_returns_none_without_roots() {
        let cache = test_dir();
        std::fs::create_dir_all(&cache).unwrap();
        assert_eq!(newest_build_root(&cache), None);
        // A build-roots tree whose only root has no RPMS dir is
        // not a root either.
        let root = cache
            .join("build-roots")
            .join("proj")
            .join("pkg")
            .join("root");
        std::fs::create_dir_all(&root).unwrap();
        assert_eq!(newest_build_root(&cache), None);
        // A file where a project dir belongs is skipped, not read.
        let cache = test_dir();
        let file = cache.join("build-roots").join("proj");
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, b"x").unwrap();
        assert_eq!(newest_build_root(&cache), None);
    }

    #[test]
    fn newest_build_root_finds_an_osc_shaped_root() {
        // An osc-shaped root under build-roots: RPMs under
        // home/abuild/rpmbuild/RPMS, no `.build.packages` tree.
        let cache = test_dir();
        let root = cache
            .join("build-roots")
            .join("proj")
            .join("pkg")
            .join("root");
        let rpms = root
            .join("home")
            .join("abuild")
            .join("rpmbuild")
            .join("RPMS");
        std::fs::create_dir_all(&rpms).unwrap();
        std::fs::write(root.join(".build.log"), "building\n").unwrap();
        std::fs::write(rpms.join("libfoo1-1.0.x86_64.rpm"), b"x").unwrap();
        assert_eq!(newest_build_root(&cache), Some(root));
    }

    #[test]
    #[cfg(unix)]
    fn newest_build_root_orders_osc_shaped_roots_by_the_rpm_holding_dir() {
        // Two osc-shaped roots: the root with the newer RPMs must
        // win even though its root dir is older.
        let cache = test_dir();
        let root_a = cache
            .join("build-roots")
            .join("proj")
            .join("pkg")
            .join("root-a");
        let rpms_a = root_a
            .join("home")
            .join("abuild")
            .join("rpmbuild")
            .join("RPMS");
        std::fs::create_dir_all(&rpms_a).unwrap();
        std::fs::write(rpms_a.join("libfoo1-1.0.x86_64.rpm"), b"x").unwrap();
        let root_b = cache
            .join("build-roots")
            .join("proj")
            .join("pkg")
            .join("root-b");
        let rpms_b = root_b
            .join("home")
            .join("abuild")
            .join("rpmbuild")
            .join("RPMS");
        std::fs::create_dir_all(&rpms_b).unwrap();
        std::fs::write(rpms_b.join("libfoo1-1.0.x86_64.rpm"), b"x").unwrap();
        set_mtime(&rpms_a, 1_700_000_100);
        set_mtime(&root_a, 1_700_000_000);
        set_mtime(&rpms_b, 1_700_000_000);
        set_mtime(&root_b, 1_700_000_100);
        assert_eq!(newest_build_root(&cache), Some(root_a));
    }

    #[test]
    fn rpmdir_of_or_root_falls_back_to_the_root_when_the_rpms_dir_is_absent() {
        // An osc chroot root: a build log, RPMs under
        // home/abuild/rpmbuild/RPMS, no .build.packages tree.
        let dir = test_dir();
        let root = dir.join("root");
        let rpms = root
            .join("home")
            .join("abuild")
            .join("rpmbuild")
            .join("RPMS");
        std::fs::create_dir_all(&rpms).unwrap();
        std::fs::write(root.join(".build.log"), "building\n").unwrap();
        std::fs::write(rpms.join("libfoo1-1.0.x86_64.rpm"), b"x").unwrap();
        assert_eq!(rpmdir_of_or_root(&root), root);
        assert_eq!(
            rpms_in_build_root(&root),
            vec![rpms.join("libfoo1-1.0.x86_64.rpm")]
        );
    }

    #[test]
    fn rpmdir_of_or_root_keeps_the_rpms_dir_when_it_holds_rpms() {
        let dir = test_dir();
        let root = dir.join("root");
        let rpms = root.join(".build.packages").join("RPMS");
        std::fs::create_dir_all(&rpms).unwrap();
        std::fs::write(rpms.join("libfoo1-1.0.x86_64.rpm"), b"x").unwrap();
        assert_eq!(rpmdir_of_or_root(&root), rpms);
    }

    #[test]
    fn rpmdir_of_or_root_falls_back_to_the_root_when_the_rpms_dir_is_empty() {
        let dir = test_dir();
        let root = dir.join("root");
        let rpms = root.join(".build.packages").join("RPMS");
        std::fs::create_dir_all(&rpms).unwrap();
        let osc_rpms = root
            .join("home")
            .join("abuild")
            .join("rpmbuild")
            .join("RPMS");
        std::fs::create_dir_all(&osc_rpms).unwrap();
        std::fs::write(osc_rpms.join("libfoo1-1.0.x86_64.rpm"), b"x").unwrap();
        assert_eq!(rpmdir_of_or_root(&root), root);
        assert_eq!(
            rpms_in_build_root(&root),
            vec![osc_rpms.join("libfoo1-1.0.x86_64.rpm")]
        );
    }

    #[test]
    fn rpmdir_of_or_root_falls_back_to_the_root_when_the_rpms_path_is_a_file() {
        let dir = test_dir();
        let root = dir.join("root");
        let rpms = root.join(".build.packages").join("RPMS");
        std::fs::create_dir_all(rpms.parent().unwrap()).unwrap();
        std::fs::write(&rpms, b"not a dir").unwrap();
        assert_eq!(rpmdir_of_or_root(&root), root);
    }
}
