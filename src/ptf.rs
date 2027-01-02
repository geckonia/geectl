//! Program Temporary Fix release numbering.

use crate::debug::flatten_one_line;
use crate::error::{ErrorKind, GeectlError};
use crate::obs::{
    BuildHistoryEntry, DirectoryListing, DryRun, ExpandedPin, ObsClient, RevisionSpec,
};
use crate::obs_name::valid_obs_name;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

mod create;
pub use create::{CreatePtf, CreatedPtf, create};

/// The release location holding the source RPM used as build evidence.
pub struct ReleasedBuild<'a> {
    pub project: &'a str,
    pub package: &'a str,
    pub repository: &'a str,
    pub arch: &'a str,
}

/// Read an immutable, expanded OBS source tree. The digest
/// names the expanded tree, so the listing binds to it as its
/// expanded revision: a linked package's unexpanded binding
/// legitimately differs and evidences nothing here.
pub(crate) fn pinned_source(
    client: &ObsClient,
    project: &str,
    package: &str,
    srcmd5: &str,
) -> Result<DirectoryListing, GeectlError> {
    let RevisionSpec::Md5(digest) = RevisionSpec::parse(srcmd5)
        .map_err(|_| detection_error("OBS build origin digest is not a srcmd5"))?
    else {
        return Err(detection_error("OBS build origin digest is not a srcmd5"));
    };
    client.list_files_expanded_pinned(project, package, ExpandedPin::Expanded(&digest))
}

/// Resolve the original build counter from a released source RPM and its
/// originating build history. The caller supplies the pinned file-name-to-MD5 manifest.
pub fn detect_base_build(
    client: &ObsClient,
    released: &ReleasedBuild<'_>,
    pinned: &BTreeMap<String, String>,
) -> Result<u32, GeectlError> {
    detect_base_build_inner(client, released, pinned)
        .map_err(|err| err.with_remediation("pass --base-build with the original build counter"))
}

fn detect_base_build_inner(
    client: &ObsClient,
    released: &ReleasedBuild<'_>,
    pinned: &BTreeMap<String, String>,
) -> Result<u32, GeectlError> {
    let files = client.list_binaries(
        released.project,
        Some(released.package),
        released.repository,
        released.arch,
    )?;
    let rpms: Vec<_> = files
        .iter()
        .filter(|file| file.name.ends_with(".src.rpm") || file.name.ends_with(".nosrc.rpm"))
        .collect();
    let [rpm] = rpms.as_slice() else {
        return Err(detection_error("expected exactly one released source RPM"));
    };
    let info = client.fileinfo(
        released.project,
        released.package,
        released.repository,
        released.arch,
        &rpm.name,
        false,
    )?;
    if info.filename != rpm.name {
        return Err(detection_error("OBS returned metadata for a different RPM"));
    }
    let (project, repository, digest, package) = info
        .disturl
        .as_deref()
        .and_then(build_origin)
        .ok_or_else(|| detection_error("released RPM has no usable OBS build origin"))?;
    let origin = pinned_source(client, project, package, digest)?;
    if *pinned != manifest(&origin)? {
        return Err(detection_error(
            "released RPM was built from different sources than the pin",
        ));
    }
    let version = info
        .version
        .as_deref()
        .ok_or_else(|| detection_error("released RPM has no version"))?;
    let release = info
        .release
        .as_deref()
        .ok_or_else(|| detection_error("released RPM has no Release"))?;
    let history = client.build_history(project, package, repository, released.arch, None)?;
    let config = client.buildconfig(project, repository)?;
    match_build_counter(&history, digest, version, release, &config)
}

fn build_origin(disturl: &str) -> Option<(&str, &str, &str, &str)> {
    let parts: Vec<_> = disturl.strip_prefix("obs://")?.split('/').collect();
    let [authority, project, repository, source] = parts.as_slice() else {
        return None;
    };
    let (digest, package) = source.split_once('-')?;
    if authority.is_empty()
        || ![project, repository]
            .into_iter()
            .all(|name| valid_obs_name(name))
        || !valid_obs_name(package)
        || digest.len() != 32
        || !digest.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return None;
    }
    // The DISTURL authority is the OBS name, not a URL to connect to.
    Some((project, repository, digest, package))
}

fn manifest(listing: &DirectoryListing) -> Result<BTreeMap<String, String>, GeectlError> {
    let mut files = BTreeMap::new();
    for file in &listing.entries {
        let md5 = file
            .md5
            .as_deref()
            .ok_or_else(|| detection_error("source listing is missing a file checksum"))?;
        if files
            .insert(file.name.clone(), md5.to_ascii_lowercase())
            .is_some()
        {
            return Err(detection_error("source listing has duplicate file names"));
        }
    }
    if files.is_empty() {
        return Err(detection_error("source listing is empty"));
    }
    Ok(files)
}

fn match_build_counter(
    history: &[BuildHistoryEntry],
    digest: &str,
    version: &str,
    release: &str,
    config: &str,
) -> Result<u32, GeectlError> {
    let templates: Vec<_> = config
        .lines()
        .filter_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.trim()
                .eq_ignore_ascii_case("Release")
                .then(|| value.trim())
        })
        .collect();
    let template = match templates.as_slice() {
        [] => "<CI_CNT>.<B_CNT>",
        [template] if template.matches("<B_CNT>").count() == 1 => template,
        _ => {
            return Err(detection_error(
                "OBS build configuration has no unambiguous build-counter template",
            ));
        }
    };
    let builds: BTreeSet<_> = history
        .iter()
        .filter(|entry| entry.srcmd5.eq_ignore_ascii_case(digest))
        .filter_map(|entry| {
            let (built_version, checkin) = entry.versrel.rsplit_once('-')?;
            if built_version != version {
                return None;
            }
            let rendered = template
                .replace("<CI_CNT>", checkin)
                .replace("<B_CNT>", &entry.bcnt.to_string());
            (rendered == release).then_some(entry.bcnt)
        })
        .collect();
    let mut builds = builds.into_iter();
    match (builds.next(), builds.next()) {
        (Some(counter), None) => Ok(counter),
        (None, _) => Err(detection_error(
            "no successful build matches the released RPM's source, version and Release",
        )),
        _ => Err(detection_error(
            "more than one original build counter matches the released RPM",
        )),
    }
}

fn detection_error(reason: &str) -> GeectlError {
    GeectlError::new(
        ErrorKind::InvalidInput,
        format!("cannot detect base build: {reason}"),
    )
    .with_remediation("pass --base-build with the original build counter")
}

/// The old and requested Release values and whether they differ.
#[derive(Debug)]
pub struct ReleaseChange {
    pub old: String,
    pub new: String,
    pub changed: bool,
}

/// Find the only spec in the package directory.
pub fn find_single_spec(dir: &Path) -> Result<PathBuf, GeectlError> {
    let entries = std::fs::read_dir(dir).map_err(|err| spec_io("list", dir, err))?;
    let mut specs = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|err| spec_io("list", dir, err))?;
        let path = entry.path();
        if path
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("spec"))
            && !entry
                .file_type()
                .map_err(|err| spec_io("inspect", &path, err))?
                .is_dir()
        {
            specs.push(path);
        }
    }
    match specs.as_slice() {
        [spec] => Ok(spec.clone()),
        [] => Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!("no .spec file in {}", path_text(dir)),
        )),
        _ => {
            specs.sort();
            let names: Vec<_> = specs
                .iter()
                .filter_map(|path| path.file_name())
                .map(|name| flatten_one_line(&name.to_string_lossy()))
                .collect();
            Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!(
                    "several .spec files in {}: {}",
                    path_text(dir),
                    names.join(", ")
                ),
            ))
        }
    }
}

/// Preview or apply the PTF Release value in a spec file.
pub fn set_release(
    spec: &Path,
    bug: &str,
    base_build: &str,
    seq: u32,
    mode: &DryRun,
) -> Result<ReleaseChange, GeectlError> {
    let new = format_release(bug, base_build, seq)?;
    let parent = spec
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let dir_lock = if mode.live() {
        Some(lock_package_dir(parent)?)
    } else {
        None
    };
    let metadata = regular_spec_metadata(spec)?;
    let content = std::fs::read(spec).map_err(|err| spec_io("read", spec, err))?;
    let range = release_value_range(&content)?;
    let old_value = &content[range.clone()];
    let changed = old_value != new.as_bytes();
    let old = String::from_utf8_lossy(old_value).into_owned();
    let path_text = path_text(spec);
    if !changed {
        mode.note(&format!(
            "would skip: {path_text} already has Release `{new}`"
        ));
    } else if mode.allow(&format!("set Release in {path_text} to `{new}`")) {
        let write = || -> io::Result<_> {
            let mut temp = tempfile::NamedTempFile::new_in(parent)?;
            temp.write_all(&content[..range.start])?;
            temp.write_all(new.as_bytes())?;
            temp.write_all(&content[range.end..])?;
            temp.as_file().set_permissions(metadata.permissions())?;
            temp.as_file().sync_all()?;
            Ok(temp)
        };
        let temp = write().map_err(|err| spec_io("write", spec, err))?;
        regular_spec_metadata(spec)?;
        if std::fs::read(spec).map_err(|err| spec_io("read", spec, err))? != content {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("{path_text} changed during the rewrite"),
            )
            .with_remediation("run ptf set-release again once the spec is stable"));
        }
        temp.persist(spec)
            .map_err(|err| spec_io("replace", spec, err.error))?;
        if let Some(dir) = dir_lock.as_ref().filter(|_| cfg!(unix)) {
            let _ = dir.sync_all();
        }
    }
    Ok(ReleaseChange { old, new, changed })
}

fn lock_package_dir(dir: &Path) -> Result<std::fs::File, GeectlError> {
    // On Unix the directory inode survives the rename without a lock file.
    #[cfg(unix)]
    let file = std::fs::File::open(dir);
    // Windows uses a persistent lock outside the package sources.
    #[cfg(not(unix))]
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(crate::env::temp_dir().join("geectl-ptf-release.lock"));
    let file = file.map_err(|err| spec_io("open rewrite lock for", dir, err))?;
    file.lock().map_err(|err| spec_io("lock", dir, err))?;
    Ok(file)
}

fn path_text(path: &Path) -> String {
    flatten_one_line(&path.to_string_lossy())
}

fn regular_spec_metadata(spec: &Path) -> Result<std::fs::Metadata, GeectlError> {
    let metadata = std::fs::symlink_metadata(spec).map_err(|err| spec_io("inspect", spec, err))?;
    if !metadata.is_file() {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!("{} is not a regular spec file", path_text(spec)),
        ));
    }
    Ok(metadata)
}

fn spec_io(action: &str, path: &Path, err: io::Error) -> GeectlError {
    let kind = match err.kind() {
        io::ErrorKind::NotFound | io::ErrorKind::InvalidData | io::ErrorKind::NotADirectory => {
            ErrorKind::InvalidInput
        }
        _ => ErrorKind::InternalError,
    };
    GeectlError::new(kind, format!("cannot {action} {}: {err}", path_text(path)))
}

fn decimal(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit())
}

pub(crate) fn validate_bug(bug: &str) -> Result<(), GeectlError> {
    if !decimal(bug) {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            "--bug must contain only digits",
        ));
    }
    Ok(())
}

fn format_release(bug: &str, base_build: &str, seq: u32) -> Result<String, GeectlError> {
    validate_bug(bug)?;
    if !base_build.split('.').all(decimal) {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            "--base-build must be a dot-separated build number",
        ));
    }
    Ok(format!("<CI_CNT>.{base_build}.PTF.{bug}.{seq}"))
}

/// One physical spec line as the shared preamble scan reads it:
/// the Release scan here and the patch-placement scan in
/// create.rs both consume this, so line splitting, continuation
/// and macro nesting, directive extraction, and conditional
/// tracking cannot drift between them. Each consumer keeps its
/// own policy over the classified lines (the Release scan stops
/// at the first unconditional section and refuses a conditional
/// Release; patch placement tracks `%prep` / `%autosetup` and
/// Patch tags across sections).
struct PreambleLine<'a> {
    /// Byte offset of the line in the spec.
    start: usize,
    /// The line without its trailing whitespace (the newline
    /// included).
    line: &'a [u8],
    /// The directive token as written: the first
    /// whitespace-delimited token, truncated at a second `%`
    /// so `%prep%{?foo}` reads as `%prep`. Case is kept, and
    /// every compare judges it as rpm and the spec model do:
    /// section names case-insensitively, conditional and
    /// parser directives and a relied-on `%autosetup`
    /// exact-case. Empty on a blank line.
    directive: &'a [u8],
    /// The first token as written, before truncation: a
    /// consumer that relies on the exact directive (patch
    /// placement's `%prep` / `%autosetup`) judges this, not
    /// the truncated form.
    raw_directive: &'a [u8],
    /// The raw token carried a macro suffix the directive
    /// truncated away (`%autosetup%{?foo:-N}`).
    truncated: bool,
    /// A comment line ending in a backslash: it does not open a
    /// continuation here, but whether rpm swallows the next
    /// physical line is not provable from the spec, so a
    /// consumer that would misplace on either reading refuses.
    comment_continuation: bool,
    /// Conditional nesting after this line's own conditional
    /// directive, if any.
    conditional_depth: usize,
    /// Inside a literal `%if 0` block (before its `%else` /
    /// `%elif` / `%endif`), after this line's own update.
    inactive: bool,
    /// A continuation of the previous logical line (backslash
    /// continuation or unclosed macro nesting): the line carries
    /// no classification of its own, only the state update.
    skipped: bool,
    /// The line leaves a continuation open: it ends with a
    /// backslash or macro nesting is still unclosed after it.
    open_continuation: bool,
}

/// The shared preamble scanner over spec bytes. Conditional
/// state updates only on lines that are not continuations, in
/// the order the Release scan always applied: a conditional
/// open increments before the line is judged, `%else` and
/// the `%elif` forms clear a literal-`%if 0` inactive block
/// at their own depth, and `%endif` decrements after
/// clearing. Conditional
/// spellings are exact-case, like rpm: `%IF` opens nothing and
/// `%ENDIF` closes nothing.
struct PreambleScanner<'a> {
    rest: &'a [u8],
    offset: usize,
    continued: bool,
    macro_depths: [usize; 3],
    conditional_depth: usize,
    inactive_depth: Option<usize>,
    section: Option<crate::spec::SectionKind>,
}

impl<'a> PreambleScanner<'a> {
    fn new(content: &'a [u8]) -> Self {
        PreambleScanner {
            rest: content,
            offset: 0,
            continued: false,
            macro_depths: [0; 3],
            conditional_depth: 0,
            inactive_depth: None,
            section: None,
        }
    }
}

impl<'a> Iterator for PreambleScanner<'a> {
    type Item = PreambleLine<'a>;

    fn next(&mut self) -> Option<PreambleLine<'a>> {
        let end = self
            .rest
            .iter()
            .position(|&byte| byte == b'\n')
            .map_or(self.rest.len(), |idx| idx + 1);
        if end == 0 {
            return None;
        }
        let (raw, rest) = self.rest.split_at(end);
        self.rest = rest;
        let line = raw.trim_ascii_end();
        let start = self.offset;
        self.offset += raw.len();
        let skipped = self.continued || self.macro_depths != [0; 3];
        // A comment does not open a backslash continuation: the
        // next line keeps its own classification, and the flag
        // lets a consumer refuse where either reading of the
        // comment would misplace it. A continued tag value is
        // not a comment, so its continuation still swallows the
        // next physical line.
        let comment = !skipped && line.trim_ascii_start().starts_with(b"#");
        let comment_continuation = comment && line.ends_with(b"\\");
        self.continued = line.ends_with(b"\\") && !comment;
        scan_macro_nesting(line, &mut self.macro_depths);
        let raw_directive = line
            .trim_ascii_start()
            .split(|byte| byte.is_ascii_whitespace())
            .next()
            .unwrap_or_default();
        let truncated_token = raw_directive.get(1..).and_then(|rest| {
            rest.iter()
                .position(|&byte| byte == b'%')
                .map(|idx| &raw_directive[..idx + 1])
        });
        let truncated = truncated_token.is_some();
        let directive = truncated_token.unwrap_or(raw_directive);
        if !skipped {
            let section = std::str::from_utf8(directive)
                .ok()
                .and_then(crate::spec::SectionKind::classify);
            match conditional_kind(raw_directive, self.section) {
                Some(kind) if kind.is_opener() => {
                    self.conditional_depth += 1;
                    if (directive == b"%if" && line.trim_ascii_start()[3..].trim_ascii() == b"0"
                        || raw_directive == b"%if0")
                        && self.inactive_depth.is_none()
                    {
                        self.inactive_depth = Some(self.conditional_depth);
                    }
                }
                Some(kind) if kind.is_branch() || kind.is_closer() => {
                    if self.inactive_depth == Some(self.conditional_depth) {
                        self.inactive_depth = None;
                    }
                    if kind.is_closer() {
                        self.conditional_depth = self.conditional_depth.saturating_sub(1);
                    }
                }
                _ => {}
            }
            // A section header on a dead line opens no section:
            // recording it would misclassify later conditional
            // openers (a dead `%post` hides `%ifcustom`).
            if section.is_some() && self.inactive_depth.is_none() {
                self.section = section;
            }
        }
        Some(PreambleLine {
            start,
            line,
            directive,
            raw_directive,
            truncated,
            comment_continuation,
            conditional_depth: self.conditional_depth,
            inactive: self.inactive_depth.is_some(),
            skipped,
            open_continuation: self.continued || self.macro_depths != [0; 3],
        })
    }
}

fn release_value_range(content: &[u8]) -> Result<std::ops::Range<usize>, GeectlError> {
    let mut range = None;
    // A section directive inside a live conditional poisons the scan for good:
    // when the conditional is true, a Release after its %endif belongs to
    // the subpackage, not the main package, and the scanner cannot tell
    // which branch rpm takes, so the refusal stays fail-closed.
    let mut conditional_section = false;
    for scanned in PreambleScanner::new(content) {
        // Before the main Release is identified, a comment
        // continuation may swallow the tag or the section
        // boundary that scopes it: refuse rather than guess.
        // After it, the range already names the main tag.
        if scanned.comment_continuation && range.is_none() {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "cannot identify an unconditional Release: comment continuation in the spec preamble",
            ));
        }
        if scanned.skipped || scanned.inactive {
            continue;
        }
        let line = scanned.line;
        if is_spec_section(scanned.directive) {
            if scanned.conditional_depth == 0 {
                break;
            }
            conditional_section = true;
            continue;
        }
        let Some(colon) = line.iter().position(|&byte| byte == b':') else {
            continue;
        };
        let tag = &line[..colon];
        if !tag.trim_ascii().eq_ignore_ascii_case(b"release") {
            continue;
        }
        if conditional_section {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "cannot identify an unconditional Release: tag after a conditional section",
            ));
        }
        if scanned.conditional_depth != 0 {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "cannot identify an unconditional Release: tag in the spec preamble",
            ));
        }
        // obs-build substitutes <CI_CNT> only on Release lines at column one.
        if tag[0].is_ascii_whitespace() {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "Release: must start at the beginning of the line for OBS substitution",
            ));
        }
        if range.is_some() {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "several Release: tags in the spec preamble",
            ));
        }
        let old = line[colon + 1..].trim_ascii_start();
        if scanned.open_continuation || old.is_empty() {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "Release: must have a nonempty single-line value",
            ));
        }
        let value_start = scanned.start + line.len() - old.len();
        range = Some(value_start..value_start + old.len());
    }
    range.ok_or_else(|| {
        GeectlError::new(
            ErrorKind::InvalidInput,
            "no Release: tag in the spec preamble",
        )
    })
}

/// The conditional kind of a raw directive token, for the
/// shared preamble scanner: the spec model's one grammar —
/// native, glued (`%if0%{?suse_version}`,
/// `%elif0%{?fedora}`), and macro-defined (`%ifpython2`)
/// forms — exact-case, like rpm. An unknown macro spelling
/// in a shell section is shell text, not a guard, mirroring
/// the document model; a known one guards there too.
fn conditional_kind(
    directive: &[u8],
    section: Option<crate::spec::SectionKind>,
) -> Option<crate::spec::ConditionalKind> {
    let token = std::str::from_utf8(directive).ok()?;
    crate::spec::ConditionalKind::classify(token)
        .or_else(|| {
            crate::spec::conditional_opener(token)
                .filter(|opener| {
                    !opener.macro_defined
                        || opener.known_macro
                        || !section.is_some_and(|section| section.is_scriptlet())
                })
                .map(|opener| opener.kind)
        })
        .or_else(|| crate::spec::conditional_branch(token))
}

/// Whether a directive token opens a spec section.
/// Case-insensitive, like rpm: `SectionKind::classify` in
/// the spec model, `%PREP` and `%Package` are sections.
fn is_spec_section(directive: &[u8]) -> bool {
    std::str::from_utf8(directive)
        .ok()
        .and_then(crate::spec::SectionKind::classify)
        .is_some()
}

// RPM counts braces, parentheses, and brackets independently across physical lines.
fn scan_macro_nesting(line: &[u8], depths: &mut [usize; 3]) {
    const DELIMITERS: [(u8, u8); 3] = [(b'{', b'}'), (b'(', b')'), (b'[', b']')];
    let mut bytes = line.iter().copied().peekable();
    while let Some(byte) = bytes.next() {
        match byte {
            b'%' => {
                if bytes.next_if_eq(&b'%').is_some() {
                    continue;
                }
                for (depth, (open, _)) in depths.iter_mut().zip(DELIMITERS) {
                    if bytes.next_if_eq(&open).is_some() {
                        *depth += 1;
                        break;
                    }
                }
            }
            b'\\' => {
                bytes.next();
            }
            _ => {
                for (depth, (open, close)) in depths.iter_mut().zip(DELIMITERS) {
                    if *depth != 0 && byte == open {
                        *depth += 1;
                    } else if byte == close {
                        *depth = depth.saturating_sub(1);
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::obs::test_support::{FakeHttp, basic_credentials};

    #[test]
    fn detects_a_copied_release_by_its_origin_and_full_source_manifest() {
        let origin = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let copy = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let file = "cccccccccccccccccccccccccccccccc";
        let other_file = "dddddddddddddddddddddddddddddddd";
        let rpm = "example-2.0-product.4.2.7.src.rpm";
        let build = "https://api.opensuse.org/build";
        let source = "https://api.opensuse.org/source";
        let listing = |digest, file| {
            format!(
                "<directory srcmd5=\"{digest}\"><entry name=\"example.spec\" md5=\"{file}\"/></directory>"
            )
        };
        let entry = |count| {
            format!(
                "<entry rev=\"5\" srcmd5=\"{origin}\" versrel=\"2.0-4.2\" bcnt=\"{count}\" time=\"1\"/>"
            )
        };
        for (copy_file, release, history, expected) in [
            (file, "product.4.2.7", entry(7), Some(7)),
            (other_file, "product.4.2.7", entry(7), None),
            (file, "product.4.2.8", entry(7), None),
            (
                file,
                "product.4.2.7",
                format!("{}{}", entry(7), entry(8)),
                Some(7),
            ),
            (file, "product.4.2.7", String::new(), None),
        ] {
            let http = FakeHttp::new()
                .with_get(&format!("{source}/Updates/example?expand=1&rev={copy}"), &listing(copy, copy_file))
                .with_get(&format!("{build}/Updates/standard/x86_64/example"), &format!("<binarylist><binary filename=\"{rpm}\"/></binarylist>"))
                .with_get(&format!("{build}/Updates/standard/x86_64/example/{rpm}?view=fileinfo"), &format!("<fileinfo filename=\"{rpm}\"><version>2.0</version><release>{release}</release><disturl>obs://example.test/Origin/build/{origin}-example</disturl></fileinfo>"))
                .with_get(&format!("{source}/Origin/example?expand=1&rev={origin}"), &listing(origin, file))
                .with_get(&format!("{build}/Origin/build/x86_64/example/_history"), &format!("<buildhistory>{history}</buildhistory>"))
                .with_get(&format!("{build}/Origin/build/_buildconfig"), "Release: product.<CI_CNT>.<B_CNT>");
            let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
            let pinned = pinned_source(&client, "Updates", "example", copy).unwrap();
            let released = ReleasedBuild {
                project: "Updates",
                package: "example",
                repository: "standard",
                arch: "x86_64",
            };
            let result = detect_base_build(&client, &released, &manifest(&pinned).unwrap());
            match expected {
                Some(count) => assert_eq!(result.unwrap(), count),
                None => assert_eq!(result.unwrap_err().kind, ErrorKind::InvalidInput),
            }
            assert!(http.mutation_calls().is_empty());
        }
    }

    #[test]
    fn pinned_source_binds_to_the_expanded_digest() {
        // The build-origin digest names the expanded tree: a
        // linked listing whose srcmd5 is that digest binds to it
        // although its link binding names the unexpanded
        // revision, and a listing whose link binding alone
        // matches does not.
        let unexpanded = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let expanded = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let other = "cccccccccccccccccccccccccccccccc";
        for (srcmd5, lsrcmd5, binds) in [(expanded, unexpanded, true), (other, expanded, false)] {
            let http = FakeHttp::new().with_get(
                &format!(
                    "https://api.opensuse.org/source/Origin/example?expand=1&rev={expanded}"
                ),
                &format!(
                    "<directory name=\"example\" srcmd5=\"{srcmd5}\"><linkinfo project=\"Devel\" package=\"example\" xsrcmd5=\"{srcmd5}\" lsrcmd5=\"{lsrcmd5}\" /><entry name=\"example.spec\" md5=\"{other}\"/></directory>"
                ),
            );
            let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
            let result = pinned_source(&client, "Origin", "example", expanded);
            if binds {
                assert_eq!(result.unwrap().srcmd5.as_deref(), Some(expanded));
            } else {
                assert_eq!(result.unwrap_err().kind(), ErrorKind::ServerError);
            }
        }
    }

    #[test]
    fn refuses_two_counters_rendering_the_same_release() {
        let entry = |checkin, bcnt| BuildHistoryEntry {
            srcmd5: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
            versrel: format!("2.0-{checkin}"),
            bcnt,
            rev: "1".into(),
            time: 1,
            duration: None,
        };
        let first = entry(1, 23);
        let second = entry(12, 3);
        assert!(
            match_build_counter(
                &[first.clone(), second],
                &first.srcmd5,
                "2.0",
                "123",
                "Release: <CI_CNT><B_CNT>",
            )
            .is_err()
        );
    }

    #[test]
    fn replaces_only_the_main_release_value() {
        let spec = b"Name: foo\r\n# legacy byte: \xe9\r\n%global notes %{expand:\r\nRelease: sample\r\n}\r\nrElease :   2%{?dist} \r\n%DESCRIPTION\r\nRelease: prose";
        assert_eq!(&spec[release_value_range(spec).unwrap()], b"2%{?dist}");
        let scriptlet = b"Release: 1\n%post\ncat <<EOF\nRelease: prose\nEOF\n%description\nfoo\n";
        assert_eq!(&scriptlet[release_value_range(scriptlet).unwrap()], b"1");
        let inactive = b"%if 0\nRelease: 9\n%description\n%endif\nRelease: 1\n";
        assert_eq!(&inactive[release_value_range(inactive).unwrap()], b"1");
        // Conditional directives are exact-case, like rpm and
        // the spec model: %IF opens no inactive block, so both
        // Release tags stand unconditional and the scan refuses
        // rather than skipping the first as dead.
        let inactive_upper = b"%IF 0\nRelease: 9\n%ENDIF\nRelease: 1\n";
        assert!(
            release_value_range(inactive_upper)
                .unwrap_err()
                .to_string()
                .contains("several Release: tags"),
            "{}",
            release_value_range(inactive_upper).unwrap_err()
        );
        // %ELSE is no branch either: it does not clear the
        // literal-%if 0 inactive block, so the Release after it
        // stays dead and no main Release is identified.
        let else_upper = b"%if 0\nRelease: 9\n%ELSE\nRelease: 1\n%endif\n";
        assert!(
            release_value_range(else_upper)
                .unwrap_err()
                .to_string()
                .contains("no Release: tag"),
            "{}",
            release_value_range(else_upper).unwrap_err()
        );
    }

    #[test]
    fn macro_and_glued_conditionals_guard_release_scan() {
        for spec in [
            "%ifpython2\nRelease: 9\n%endif\nRelease: 1\n",
            "%if0%{?suse_version}\nRelease: 9\n%endif\nRelease: 1\n",
        ] {
            assert!(
                release_value_range(spec.as_bytes()).is_err(),
                "{spec:?} guarded Release must not read unconditional"
            );
        }
        // A glued `%elif` clears the literal-`%if 0`
        // inactive block like `%else`: the Release after
        // it is live but conditional, so the scan refuses
        // it as conditional rather than reporting none.
        let spec = "%if 0\nRelease: 9\n%elif0%{?fedora}\nRelease: 1\n%endif\n";
        assert!(
            release_value_range(spec.as_bytes())
                .unwrap_err()
                .to_string()
                .contains("unconditional Release"),
            "{}",
            release_value_range(spec.as_bytes()).unwrap_err()
        );
    }

    #[test]
    fn inactive_section_header_does_not_hide_macro_conditional() {
        // The dead `%post` must not become the current section:
        // `%ifcustom` after the inactive block is a macro-defined
        // conditional opener in the preamble, so its Release is
        // guarded and the scan refuses it.
        let spec = "%if 0\n%post\n%endif\n%ifcustom\nRelease: 1\n%endif\n";
        assert!(release_value_range(spec.as_bytes()).is_err());
    }

    #[test]
    fn elifnarch_and_elifnos_do_not_clear_inactive_release_block() {
        // rpm has no `%elifnarch` / `%elifnos` branch: neither
        // clears the literal-`%if 0` block, so the dead
        // `Release: 1` stays dead and `Release: 3` is the one.
        for spec in [
            "%if 0\nRelease: 9\n%elifnarch x86_64\nRelease: 1\n%endif\nRelease: 3\n",
            "%if 0\nRelease: 9\n%elifnos linux\nRelease: 1\n%endif\nRelease: 3\n",
        ] {
            let range = release_value_range(spec.as_bytes()).expect("release");
            assert_eq!(&spec[range], "3");
        }
    }

    #[test]
    fn refuses_missing_ambiguous_or_continued_release() {
        for spec in [
            "Name: foo\n%package sub\nRelease: 2\n",
            "%if 0\nRelease: 1\n%else\nRelease: 2\n%endif\n",
            "Release: 1\\\n.2\n",
            "Release: %{lua:\nprint(7)\n}\n",
            "Release: %{lua: print(7) -- %( { ) }\n}\n",
            "%if 0\nRelease: 9\n%endif\n%define reltag Release\n%{reltag}: 1\n",
            "%if%{nil} 0\nRelease: 9\n%endif\n%{expand:Release: 1}\n",
            "  Release: 1\n",
            "# comment \\\nRelease: 1\n",
            "# comment \\\n%package sub\nRelease: 2\n",
            "Release: \n",
        ] {
            assert_eq!(
                release_value_range(spec.as_bytes()).unwrap_err().kind(),
                ErrorKind::InvalidInput
            );
        }
    }

    #[test]
    fn refuses_release_after_a_conditional_section_closes() {
        // The conditional may be true, in which case the Release after its
        // %endif belongs to the subpackage, so the refusal stays fail-closed.
        for spec in [
            "Name: foo\nVersion: 1\n%if %{with bar}\n%package bar\nSummary: bar\n%endif\nRelease: 1\n",
            "Name: foo\nVersion: 1\n%if %{with bar}\n%description bar\nSummary: bar\n%endif\nRelease: 1\n",
        ] {
            let err = release_value_range(spec.as_bytes()).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidInput);
            assert!(
                err.to_string().contains("tag after a conditional section"),
                "unexpected refusal: {err}"
            );
        }
    }

    #[test]
    fn refuses_release_while_a_conditional_section_is_open() {
        let inside_section = release_value_range(
            b"Name: foo\n%if %{with bar}\n%package bar\nRelease: 2\n%endif\n".as_slice(),
        )
        .unwrap_err();
        assert_eq!(inside_section.kind(), ErrorKind::InvalidInput);
        assert!(
            inside_section
                .to_string()
                .contains("tag after a conditional section"),
            "unexpected refusal: {inside_section}"
        );
        // The inner conditional closed, but the section poison never lifts.
        let inside_outer = release_value_range(
            b"Name: foo\n%if %{with a}\n%if %{with b}\n%package sub\n%endif\nRelease: 2\n%endif\n"
                .as_slice(),
        )
        .unwrap_err();
        assert_eq!(inside_outer.kind(), ErrorKind::InvalidInput);
        assert!(
            inside_outer
                .to_string()
                .contains("tag after a conditional section"),
            "unexpected refusal: {inside_outer}"
        );
        let plain_conditional =
            release_value_range(b"%if %{with a}\nRelease: 2\n%endif\n".as_slice()).unwrap_err();
        assert_eq!(plain_conditional.kind(), ErrorKind::InvalidInput);
        assert!(
            plain_conditional
                .to_string()
                .contains("tag in the spec preamble"),
            "unexpected refusal: {plain_conditional}"
        );
    }

    #[test]
    fn rejects_non_numeric_coordinates() {
        for base in ["", "3.", "3..1", "%{release}"] {
            assert!(format_release("123", base, 0).is_err());
        }
        assert!(format_release("bsc#123", "3", 0).is_err());
        assert_eq!(
            format_release("123", "3.1", 0).unwrap(),
            "<CI_CNT>.3.1.PTF.123.0"
        );
    }
}
