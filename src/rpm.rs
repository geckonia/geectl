//! Reading built RPMs: the RPM header format, and the soname audit.
//!
//! The soname check: a versioned symlink whose name is
//! not the SONAME is a cross-version file conflict — its path does
//! not change between releases, so two consecutive library packages
//! both own it and conflict on install. The build log's rpmlint and
//! the source validator both pass such a package, because the defect
//! is invisible with only one version installed.
//!
//! RPMs are read with the `rpm` crate: the lead plus the signature
//! and main headers, which carry the package name, the provides
//! (the SONAMEs rpm recorded), and the file list with modes and
//! link targets. The payload is never read — the audit needs
//! header data only. No `rpm` binary is required, so the check
//! runs on every host geectl ships on.
//!
//! The crate decodes the header store; geectl keeps a structural
//! pre-pass over the lead and both header intros and the index
//! (see `read_header_bytes`): the crate has no size caps, ignores
//! the reserved header bytes, and indexes the store with the
//! entry's signed offset, so the bounds, the strictness, and the
//! duplicate-tag and provides-degradation policies stay geectl's
//! own. Every crate parse in geectl runs on bytes this pre-pass
//! validated: the audit read below, and the whole-package read
//! `read_package` the source-RPM import uses. The claim
//! validation inside the pre-pass — per-entry counts fitting the
//! store, the aggregate parsed size aliased entries claim, the
//! payload-file count — is the shared bounded-reading leaf
//! (`validate_rpm_header_claims`), exported for consumers that
//! hold RPM bytes in memory, with the payload claim scan
//! (`validate_rpm_payload_claims_by_format`) bounding cpio
//! entry claims before the crate's streaming reader
//! allocates from them. The
//! bound numbers stay each consumer's policy; the validation
//! runs once, here.
//!
//! The same module also carries the install-conflict join over the
//! file lists `read_rpm` returns, following Factory installcheck
//! (`findfileconflicts` in openSUSE-release-tools): a shared path
//! conflicts unless both sides ship it as the same directory, the
//! same symlink, or the same ghost. Two regular files with
//! identical mode and flags still conflict — no checksums are
//! compared, so identical content cannot be established. Ghosts
//! are normalised the way installcheck does: a ghost directory
//! loses the ghost flag, a ghost file's link target is ignored,
//! and a ghost file recorded with no permission bits (mode 100000)
//! reads as 100644. Paths under `/etc/uefi/certs/` whose rest
//! contains `crt` are excluded, as installcheck excludes them;
//! the match is anchored and normalised here, narrower than
//! installcheck's unanchored regex.
//!
//! Known gaps against installcheck: directory/file overlaps (one
//! side ships a file where the other ships a directory below it)
//! are not reported; `/bin`, `/sbin`, `/lib`, `/lib64` are not
//! merged into `/usr` on usrmerged systems; and pairs where one
//! package Conflicts with or Obsoletes the other and `-32bit` pairs
//! are not suppressed.

use crate::error::{ErrorKind, GeectlError};
use rpm::IndexTag;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{Cursor, Read};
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
const TAG_VERSION: u32 = 1001;
const TAG_RELEASE: u32 = 1002;
const TAG_EPOCH: u32 = 1003;
const TAG_ARCH: u32 = 1022;
const TAG_SOURCERPM: u32 = 1044;
const TAG_FILEDIGESTS: u32 = 1035;
const TAG_PROVIDENAME: u32 = 1047;
const TAG_BASENAMES: u32 = 1117;
const TAG_DIRNAMES: u32 = 1118;
const TAG_DIRINDEXES: u32 = 1116;
const TAG_FILEMODES: u32 = 1030;
const TAG_FILELINKTOS: u32 = 1036;
const TAG_FILEFLAGS: u32 = 1037;
const TAG_FILEUSERNAME: u32 = 1039;
const TAG_FILEGROUPNAME: u32 = 1040;

/// RPMTAG_ENCODING (5062): a main-header tag declaring the
/// header's string encoding; modern rpmbuild writes "utf-8".
const TAG_ENCODING: u32 = 5062;

/// The RPM string type (6): the type `neutralise_encoding`
/// matches on before patching the declared encoding.
const RPM_TYPE_STRING: u32 = 6;

/// The RPM string-array (8) and I18N-string (9) types: the
/// types a string-array tag may carry, and the types the
/// unterminated-string scan distinguishes from a plain string.
const RPM_TYPE_STRING_ARRAY: u32 = 8;
const RPM_TYPE_I18NSTRING: u32 = 9;

/// The ghost bit of the file flags (`RPMFILE_GHOST`).
pub(crate) const FLAG_GHOST: u32 = 64;

fn invalid(message: String) -> GeectlError {
    GeectlError::new(ErrorKind::InvalidInput, message)
}

fn internal(message: String) -> GeectlError {
    GeectlError::new(ErrorKind::InternalError, message)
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
    /// The file mode (the `FILEMODES` value, type bits included).
    pub mode: u16,
    /// The file flags (the `FILEFLAGS` value).
    pub flags: u32,
    /// The file owner (the `FILEUSERNAME` value).
    pub owner: String,
    /// The file group (the `FILEGROUPNAME` value).
    pub group: String,
    /// The file digest (the `FILEDIGESTS` value as recorded,
    /// without its algorithm tag), when the header carries one
    /// for this file. Directories and symlinks record an empty
    /// digest, which reads as `None`.
    pub digest: Option<String>,
}

/// An RPM read from disk: the header data the audit needs.
#[derive(Debug, Clone)]
pub struct RpmPackage {
    /// The package name (`%{NAME}`).
    pub name: String,
    /// The package architecture (`%{ARCH}`), when the header
    /// carries it.
    pub arch: Option<String>,
    /// The package epoch, when the header carries it.
    pub epoch: Option<String>,
    /// The package version (`%{VERSION}`), when the header
    /// carries it.
    pub version: Option<String>,
    /// The package release (`%{RELEASE}`), when the header
    /// carries it.
    pub release: Option<String>,
    /// The source RPM filename (`%{SOURCERPM}`), when the
    /// header carries it: `name-version-release.src.rpm` as
    /// recorded, unparsed.
    pub source_rpm: Option<String>,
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
                format!(
                    "DEVEL-IN-RUNTIME {package} ships a bare {path} (unversioned) -- belongs in -devel"
                )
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

    /// True when part of the input could not be judged: a skipped
    /// candidate or compared-against input leaves the audit over a
    /// subset, so it is unjudged, never a clean verdict.
    pub fn has_unjudged(&self) -> bool {
        !self.skipped.is_empty()
    }
}

/// The largest lead-plus-headers the RPM reader will accept, in
/// bytes: real RPM headers are kilobytes; a declared size past
/// this is malformed, not a reason to allocate. The cap is total
/// across the lead and both headers, the way the old file-list
/// reader capped the header set — a per-header cap alone would
/// let a 17-64 MiB header allocate before any check fired.
const MAX_HEADER_BYTES: usize = 16 * 1024 * 1024;

/// No header carries more than ten thousand index entries, and no
/// header store is larger than 64 MiB: real headers are far
/// smaller, and the crate allocates from the declared sizes
/// unchecked, so the pre-pass refuses an implausible size before
/// anything is allocated for it.
const MAX_HEADER_INDEX_ENTRIES: u32 = 10_000;
const MAX_HEADER_STORE_BYTES: u32 = 64 * 1024 * 1024;

/// Bounds for [`validate_rpm_header_claims`]: the consumer's
/// policy numbers, judged by the one shared validation. The
/// header bound caps each header (index plus data section) and
/// the claims must fit the bytes actually present; the
/// claimed-parsed bound caps the aggregate parsed size every
/// entry of both headers claims, because aliased entries each
/// retain a full parsed copy in the crate, so per-entry bounds
/// alone amplify quadratically in header size; the
/// payload-file bound caps the per-file header arrays before
/// file entries expand downstream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RpmClaimBounds {
    /// The largest single header (index plus data section).
    pub max_header_bytes: u64,
    /// The largest aggregate claimed parsed size across every
    /// entry of both headers.
    pub max_claimed_parsed_bytes: u64,
    /// The most payload files a main-header per-file array may
    /// claim.
    pub max_payload_files: u64,
}

/// Bounds for [`validate_rpm_payload_claims`] and
/// [`validate_rpm_payload_claims_by_format`]: the consumer's
/// policy numbers for the payload claim scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RpmPayloadClaimBounds {
    /// The largest total payload (header file sizes) judged;
    /// scanned decompressed bytes are bounded by this plus
    /// per-entry header/name overhead.
    pub max_payload_bytes: u64,
    /// The longest payload path judged: a legacy cpio entry
    /// name claiming more refuses before the streaming reader
    /// allocates from the claim.
    pub max_path_bytes: u64,
}

/// One header entry for [`validate_rpm_payload_claims`]: the
/// header path (absolute for a binary package, flat for a
/// source package) a legacy cpio entry binds to by normalised
/// name, and its payload presence and content size — `None`
/// absent from the payload (ghosts), `Some(size)` present with
/// that many content bytes, judged at the same size in both
/// payload formats. Non-regular entries (a symlink included)
/// and hardlink non-content members are present at zero.
/// Build the list with [`rpm_payload_entries`], which judges
/// presence, hardlink grouping, and the name form together.
/// A legacy cpio symlink entry carries its link target as the
/// body, so a payload holding one needs
/// [`RpmPayloadEntryByFormat`] and
/// [`validate_rpm_payload_claims_by_format`] instead.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RpmPayloadEntry {
    /// The header path of the entry.
    pub name: String,
    /// The payload content size, or `None` when absent.
    pub size: Option<u64>,
}

/// One header entry for
/// [`validate_rpm_payload_claims_by_format`]: the header path
/// (absolute for a binary package, flat for a source package)
/// a legacy cpio entry binds to by normalised name, and its
/// payload presence and content size in each payload format —
/// `None` absent from the payload in that format (ghosts are
/// absent from both), `Some(size)` present with that many
/// content bytes. The formats differ for a symlink: a
/// stripped entry carries no body, a legacy entry carries the
/// link target at the header size. Every other non-regular
/// entry and hardlink non-content members are present at
/// zero in both formats. Build the list with
/// [`rpm_payload_entries_by_format`], which judges presence,
/// hardlink grouping, and the name form together.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RpmPayloadEntryByFormat {
    /// The header path of the entry.
    pub name: String,
    /// The stripped cpio content size, or `None` when absent.
    pub stripped_size: Option<u64>,
    /// The legacy cpio content size, or `None` when absent.
    pub legacy_size: Option<u64>,
}

/// Why RPM header or payload claims refuse: a claim past its
/// bound or past the bytes present, judged before the `rpm`
/// crate allocates from it. Exotic shapes fail closed here or
/// at the crate parse that follows; nothing is judged leniently
/// into a pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RpmClaimError {
    /// The lead magic does not parse, or the input is too short
    /// to carry a lead and a header intro.
    LeadDoesNotParse,
    /// A header intro does not parse.
    HeaderDoesNotParse,
    /// A header claims more bytes than the bound.
    HeaderTooLarge {
        /// The claimed header size in bytes.
        claimed: u64,
        /// The bound it exceeded.
        bound: u64,
    },
    /// A header claim fits the bound but runs past the bytes
    /// present: the input is truncated inside the header.
    HeaderTruncated {
        /// The claimed header size in bytes.
        claimed: u64,
        /// The bytes present from the header start.
        available: u64,
    },
    /// An entry offset lies outside its header's data section.
    EntryOffsetOutsideStore {
        /// The entry's tag.
        tag: u32,
    },
    /// An entry's item count claims past its data section.
    EntryPastDataSection {
        /// The entry's tag.
        tag: u32,
    },
    /// A per-file header array claims more payload files than
    /// the bound.
    PayloadFilesOverBound {
        /// The claimed file count.
        count: u64,
        /// The bound it exceeded.
        bound: u64,
    },
    /// The entries claim more parsed bytes in aggregate than
    /// the bound.
    AggregateParsedOverBound {
        /// The aggregate claimed parsed size.
        claimed: u64,
        /// The bound it exceeded.
        bound: u64,
    },
    /// The payload stream does not decompress or read.
    PayloadUnreadable(String),
    /// The payload is not cpio.
    PayloadNotCpio,
    /// The payload ends before its cpio trailer.
    PayloadTruncated,
    /// A cpio entry header does not parse.
    PayloadCpioHeaderDoesNotParse,
    /// A stripped cpio entry names a header index past the
    /// header entries, or one absent from the payload.
    PayloadEntryIndexPastHeader,
    /// A legacy cpio entry names no present header entry: the
    /// name is unknown, or it names an absent (ghost) entry.
    PayloadEntryNotInHeader,
    /// A cpio entry repeats a header entry or a legacy entry
    /// name.
    PayloadDuplicateEntry,
    /// A legacy cpio entry claims different content bytes than
    /// the header entry it binds to.
    PayloadEntrySizeMismatch {
        /// The content size the cpio entry claims.
        claimed: u64,
        /// The header entry's payload content size for the
        /// entry's format.
        expected: u64,
    },
    /// A cpio entry claims content past the payload end.
    PayloadEntryPastEnd,
    /// The payload carries more entries than the header file
    /// count plus a trailer.
    PayloadEntriesOverBound {
        /// The entry bound exceeded.
        bound: usize,
    },
    /// The payload entries claim more scanned bytes than the
    /// bound.
    PayloadScannedOverBound {
        /// The claimed scanned size.
        scanned: u64,
    },
    /// A legacy cpio entry name claims more than the path
    /// bound.
    PayloadNameOverBound {
        /// The claimed name size.
        claimed: u64,
        /// The bound it exceeded.
        bound: u64,
    },
}

impl std::fmt::Display for RpmClaimError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::LeadDoesNotParse => write!(f, "RPM lead does not parse"),
            Self::HeaderDoesNotParse => write!(f, "RPM header does not parse"),
            Self::HeaderTooLarge { claimed, bound } => write!(
                f,
                "RPM header claims {claimed} bytes, over the {bound}-byte bound"
            ),
            Self::HeaderTruncated { claimed, available } => write!(
                f,
                "RPM header claims {claimed} bytes, but only {available} bytes are present"
            ),
            Self::EntryOffsetOutsideStore { .. } => {
                write!(f, "RPM header entry offset outside its data section")
            }
            Self::EntryPastDataSection { .. } => {
                write!(f, "RPM header entry claims past its data section")
            }
            Self::PayloadFilesOverBound { count, bound } => write!(
                f,
                "RPM header claims {count} payload files, over the {bound}-file bound"
            ),
            Self::AggregateParsedOverBound { claimed, bound } => write!(
                f,
                "RPM header entries claim {claimed} parsed bytes in aggregate, \
                 over the {bound}-byte bound"
            ),
            Self::PayloadUnreadable(error) => write!(f, "RPM payload unreadable: {error}"),
            Self::PayloadNotCpio => write!(f, "RPM payload is not cpio"),
            Self::PayloadTruncated => {
                write!(f, "RPM payload ends before its cpio trailer")
            }
            Self::PayloadCpioHeaderDoesNotParse => {
                write!(f, "RPM payload cpio header does not parse")
            }
            Self::PayloadEntryIndexPastHeader => {
                write!(f, "RPM payload entry index past the header entries")
            }
            Self::PayloadEntryNotInHeader => {
                write!(
                    f,
                    "RPM payload entry name does not match a present header entry"
                )
            }
            Self::PayloadDuplicateEntry => {
                write!(f, "RPM payload repeats a header entry")
            }
            Self::PayloadEntrySizeMismatch { claimed, expected } => write!(
                f,
                "RPM payload entry claims {claimed} content bytes, \
                 but the header entry carries {expected}"
            ),
            Self::PayloadEntryPastEnd => {
                write!(f, "RPM payload entry extracts past the payload end")
            }
            Self::PayloadEntriesOverBound { bound } => {
                write!(f, "RPM payload carries more than {bound} entries")
            }
            Self::PayloadScannedOverBound { scanned } => write!(
                f,
                "RPM payload entries claim {scanned} scanned bytes, over the bound"
            ),
            Self::PayloadNameOverBound { claimed, bound } => write!(
                f,
                "RPM payload entry name claims {claimed} bytes, over the {bound}-byte bound"
            ),
        }
    }
}

impl std::error::Error for RpmClaimError {}

/// The per-entry claim validation both header readers share:
/// geectl's streaming pre-pass (`scan_index`) and the in-memory
/// [`validate_rpm_header_claims`]. One validator spans both
/// headers, because the aggregate claimed parsed size does.
pub(crate) struct HeaderClaimValidator<'a> {
    bounds: &'a RpmClaimBounds,
    claimed_parsed: u64,
}

impl<'a> HeaderClaimValidator<'a> {
    pub(crate) fn new(bounds: &'a RpmClaimBounds) -> Self {
        Self {
            bounds,
            claimed_parsed: 0,
        }
    }

    /// Judge one entry's offset alone: inside the data section.
    /// The audit read's provides exemption (see `scan_index`)
    /// still runs this, because the provides sanitiser slices
    /// the store by that offset.
    pub(crate) fn check_offset(
        &self,
        tag: u32,
        offset: i64,
        data_bytes: u64,
    ) -> Result<(), RpmClaimError> {
        if offset < 0 || offset as u64 > data_bytes {
            return Err(RpmClaimError::EntryOffsetOutsideStore { tag });
        }
        Ok(())
    }

    /// Judge one index entry's claims against its header's data
    /// section (`store`): the offset inside the section, the
    /// item count fitting it (numeric arrays by element size,
    /// string arrays by at least one byte per string), the
    /// payload-file count on the main header's per-file arrays,
    /// and the aggregate claimed parsed size. String entries
    /// weigh the bytes their strings actually occupy in the
    /// store plus a slot per string, so a legit large header
    /// aggregates near its store size while aliased entries
    /// still each claim a full retained copy. Claims only;
    /// parsing stays with the crate.
    pub(crate) fn check_entry(
        &mut self,
        tag: u32,
        kind: u32,
        offset: i64,
        count: u64,
        store: &[u8],
        main: bool,
    ) -> Result<(), RpmClaimError> {
        let data_bytes = store.len() as u64;
        self.check_offset(tag, offset, data_bytes)?;
        let entry_offset = offset as u64;
        let element_bytes = match kind {
            3 => 2,
            4 => 4,
            5 => 8,
            _ => 1,
        };
        if (kind != 6
            && kind != 9
            && entry_offset.saturating_add(count.saturating_mul(element_bytes)) > data_bytes)
            || ((kind == 8 || kind == 9) && count > data_bytes)
        {
            return Err(RpmClaimError::EntryPastDataSection { tag });
        }
        // Claimed file count is bounded before file entries
        // expand downstream: per-file header arrays past the
        // payload-file bound refuse.
        if main
            && matches!(
                tag,
                1028..=1045
                    | 1095..=1097
                    | 1116..=1121
                    | 1140
                    | 1141
                    | 1143
                    | 1144
                    | 1147
                    | 5000
                    | 5007
                    | 5008
                    | 5010
                    | 5040
                    | 5045
            )
            && count > self.bounds.max_payload_files
        {
            return Err(RpmClaimError::PayloadFilesOverBound {
                count,
                bound: self.bounds.max_payload_files,
            });
        }
        // Per-entry retained overhead plus the claimed parsed
        // payload, saturating so absurd consumer bounds cannot
        // overflow the accounting.
        let claimed = match kind {
            6 | 8 | 9 => string_claimed_bytes(store, entry_offset, count),
            _ => count.saturating_mul(element_bytes),
        };
        self.claimed_parsed = self
            .claimed_parsed
            .saturating_add(64)
            .saturating_add(claimed);
        if self.claimed_parsed > self.bounds.max_claimed_parsed_bytes {
            return Err(RpmClaimError::AggregateParsedOverBound {
                claimed: self.claimed_parsed,
                bound: self.bounds.max_claimed_parsed_bytes,
            });
        }
        Ok(())
    }
}

/// The parsed bytes a string entry claims: the bytes its
/// `count` NUL-terminated strings occupy from `offset` in the
/// store, plus a retained slot per string. An unterminated or
/// missing string weighs the store remainder it would scan;
/// the crate parse refuses it after this claim pass.
fn string_claimed_bytes(store: &[u8], offset: u64, count: u64) -> u64 {
    let mut pos = offset.min(store.len() as u64) as usize;
    let mut bytes: u64 = 0;
    for _ in 0..count {
        match store[pos..].iter().position(|byte| *byte == 0) {
            Some(end) => {
                bytes = bytes.saturating_add(end as u64 + 1);
                pos += end + 1;
            }
            None => {
                bytes = bytes.saturating_add((store.len() - pos) as u64);
                break;
            }
        }
    }
    bytes.saturating_add(count.saturating_mul(16))
}

/// Validate RPM lead/signature/main header claims in `bytes`
/// against the input and `bounds`, before the `rpm` crate
/// parses: claimed index/data sizes and per-entry item counts
/// must fit the bytes actually present, so no allocation is
/// sized by an unchecked claim. Returns the payload offset.
/// This judges claims only; parsing stays with the crate, and
/// strictness beyond claims (reserved bytes, duplicated tags)
/// stays the caller's policy.
pub fn validate_rpm_header_claims(
    bytes: &[u8],
    bounds: &RpmClaimBounds,
) -> Result<usize, RpmClaimError> {
    // Lead: 96 bytes, then the signature header padded to an
    // 8-byte boundary, then the main header.
    if bytes.len() < 96 + 16 || bytes[..4] != RPM_LEAD_MAGIC {
        return Err(RpmClaimError::LeadDoesNotParse);
    }
    let mut offset = 96usize;
    let mut claims = HeaderClaimValidator::new(bounds);
    for main in [false, true] {
        if bytes.len() < offset + 16 || bytes[offset..offset + 3] != RPM_HEADER_MAGIC[..3] {
            return Err(RpmClaimError::HeaderDoesNotParse);
        }
        let read_u32 =
            |at: usize| u32::from_be_bytes(bytes[at..at + 4].try_into().expect("4 bytes")) as u64;
        let entries = read_u32(offset + 8);
        let data_bytes = read_u32(offset + 12);
        let header_bytes = 16 + entries * 16 + data_bytes;
        if header_bytes > bounds.max_header_bytes {
            return Err(RpmClaimError::HeaderTooLarge {
                claimed: header_bytes,
                bound: bounds.max_header_bytes,
            });
        }
        if offset as u64 + header_bytes > bytes.len() as u64 {
            return Err(RpmClaimError::HeaderTruncated {
                claimed: header_bytes,
                available: (bytes.len() - offset) as u64,
            });
        }
        let store_start = offset + 16 + entries as usize * 16;
        let store = &bytes[store_start..store_start + data_bytes as usize];
        for index in 0..entries as usize {
            let at = offset + 16 + index * 16;
            claims.check_entry(
                read_u32(at) as u32,
                read_u32(at + 4) as u32,
                // The offset is signed, as `scan_index` reads
                // it: a negative offset refuses here, never
                // wraps to a huge positive one a large enough
                // store could satisfy.
                i64::from(read_u32(at + 8) as u32 as i32),
                read_u32(at + 12),
                store,
                main,
            )?;
        }
        offset += header_bytes as usize;
        if !main {
            offset = offset.div_ceil(8) * 8;
        }
    }
    Ok(offset)
}

/// The header entries for
/// [`validate_rpm_payload_claims_by_format`], in
/// header order: each entry's header path beside its payload
/// presence and per-format content sizes. `None` is absent
/// from the payload in both formats (ghosts), `Some(size)` is
/// present with that many content bytes — a regular file at
/// its header size in both formats, a symlink at zero stripped
/// and at its header size legacy (the target body), every
/// other non-regular entry at zero in both, and hardlink
/// non-content members at zero in both with the last member
/// of a hardlink group (same nonzero device and inode)
/// carrying the bytes. Device and inode both zero is no
/// hardlink identity and never groups. Presence is what lets
/// the scan refuse an early trailer instead of reading it as
/// complete; the name is what a legacy cpio entry binds to,
/// because payload order is not header order. The name joins
/// dirname and basename with `/` directly, never through a
/// host path type, so it keeps the RPM form on every host.
pub fn rpm_payload_entries_by_format(
    metadata: &rpm::PackageMetadata,
    header_entries: &[rpm::FileEntry<'_>],
) -> Vec<RpmPayloadEntryByFormat> {
    let devices = metadata
        .header
        .get_entry_data_as_u32_array(IndexTag::RPMTAG_FILEDEVICES)
        .unwrap_or_default();
    let inodes = metadata
        .header
        .get_entry_data_as_u32_array(IndexTag::RPMTAG_FILEINODES)
        .unwrap_or_default();
    let mut payload_sizes: Vec<(Option<u64>, Option<u64>)> = header_entries
        .iter()
        .map(|entry| {
            if entry.flags().contains(rpm::FileFlags::GHOST) {
                (None, None)
            } else if matches!(entry.file_type(), rpm::FileType::Regular) {
                let size = Some(entry.size() as u64);
                (size, size)
            } else if matches!(entry.file_type(), rpm::FileType::SymbolicLink) {
                (Some(0), Some(entry.size() as u64))
            } else {
                (Some(0), Some(0))
            }
        })
        .collect();
    let mut groups: BTreeMap<(u32, u32), Vec<usize>> = BTreeMap::new();
    for (index, entry) in header_entries.iter().enumerate() {
        // Ghosts carry no payload and the crate's layout
        // excludes them from hardlink groups: grouping one as
        // the last member would zero the real member's size.
        if matches!(entry.file_type(), rpm::FileType::Regular)
            && !entry.flags().contains(rpm::FileFlags::GHOST)
            && let (Some(device), Some(inode)) = (devices.get(index), inodes.get(index))
            && (*device, *inode) != (0, 0)
        {
            groups.entry((*device, *inode)).or_default().push(index);
        }
    }
    for indexes in groups.values() {
        if indexes.len() > 1 {
            for index in &indexes[..indexes.len() - 1] {
                payload_sizes[*index] = (Some(0), Some(0));
            }
        }
    }
    header_entries
        .iter()
        .zip(payload_sizes)
        .map(|(entry, (stripped_size, legacy_size))| {
            let (dirname, basename) = (entry.dirname(), entry.basename());
            let name = if dirname.is_empty() {
                basename.to_string()
            } else if dirname.ends_with('/') {
                format!("{dirname}{basename}")
            } else {
                format!("{dirname}/{basename}")
            };
            RpmPayloadEntryByFormat {
                name,
                stripped_size,
                legacy_size,
            }
        })
        .collect()
}

/// The header entries for [`validate_rpm_payload_claims`], in
/// header order, each at the single size judged in both
/// payload formats: the stripped size
/// [`rpm_payload_entries_by_format`] judges, so a symlink is
/// present at zero and a legacy payload carrying its target
/// body refuses. A consumer whose legacy payloads carry
/// symlink target bodies uses
/// [`rpm_payload_entries_by_format`] with
/// [`validate_rpm_payload_claims_by_format`].
pub fn rpm_payload_entries(
    metadata: &rpm::PackageMetadata,
    header_entries: &[rpm::FileEntry<'_>],
) -> Vec<RpmPayloadEntry> {
    rpm_payload_entries_by_format(metadata, header_entries)
        .into_iter()
        .map(|entry| RpmPayloadEntry {
            name: entry.name,
            size: entry.stripped_size,
        })
        .collect()
}

/// The normalised form a legacy cpio name and a header path
/// bind by: components joined with `/`, empty and `.`
/// components dropped — so `./a`, `a`, `/a`, `./a/`, and
/// `././a` are one name — and a `..` component refused, so a
/// traversal name never binds. `None` is a name with no
/// component left (`.`, `./`, `/`) or a traversal: it binds
/// to nothing.
fn normalise_payload_name(name: &[u8]) -> Option<Vec<u8>> {
    let mut components: Vec<&[u8]> = Vec::new();
    for component in name.split(|byte| *byte == b'/') {
        match component {
            b"" | b"." => {}
            b".." => return None,
            _ => components.push(component),
        }
    }
    if components.is_empty() {
        return None;
    }
    Some(components.join(&b'/'))
}

/// Validate cpio payload claims before the crate's streaming
/// reader touches them: its legacy entry reader allocates from
/// the claimed name size before checking it, past every
/// extracted-byte budget. Every entry is scanned, stripped or
/// legacy, so a legacy entry after a stripped one carries the
/// same bound. The payload is scanned entry by entry through
/// the decompressor, name sizes and claimed content bytes
/// bounded against `bounds` and the header entries
/// (`header_entries`, from
/// [`rpm_payload_entries_by_format`]). A stripped
/// entry binds by its header index, its body judged at the
/// entry's stripped size. A legacy entry binds by
/// normalised name (see `normalise_payload_name`) to the
/// first header entry of that name, which must be present, in
/// whatever order the payload carries it — payload order is
/// not header order, and rpmbuild puts hardlink members last
/// — and its claimed content size must equal that entry's
/// legacy payload size. A legacy name that is a traversal,
/// carries no component, repeats a normalised name already
/// seen, or names no present header entry (unknown, or a
/// ghost) refuses. The trailer must follow every present
/// entry — an early trailer is truncated, never complete;
/// claims only are judged, extraction stays with the crate.
/// Returns the scanned decompressed bytes beside the verdict,
/// on every exit, so a caller charging an extraction
/// budget charges the scan's work even when it refuses.
pub fn validate_rpm_payload_claims_by_format(
    bytes: &[u8],
    payload_offset: usize,
    compressor: rpm::CompressionType,
    header_entries: &[RpmPayloadEntryByFormat],
    bounds: &RpmPayloadClaimBounds,
) -> (u64, Result<(), RpmClaimError>) {
    let payload = &bytes[payload_offset.min(bytes.len())..];
    let mut stream: Box<dyn Read> = match compressor {
        rpm::CompressionType::None => Box::new(payload),
        rpm::CompressionType::Gzip => Box::new(flate2::read::GzDecoder::new(payload)),
        rpm::CompressionType::Bzip2 => Box::new(bzip2::read::BzDecoder::new(payload)),
        rpm::CompressionType::Xz => Box::new(liblzma::read::XzDecoder::new(payload)),
        rpm::CompressionType::Zstd => match zstd::Decoder::new(payload) {
            Ok(decoder) => Box::new(decoder),
            Err(error) => {
                return (0, Err(RpmClaimError::PayloadUnreadable(error.to_string())));
            }
        },
    };
    // Scanned decompressed bytes (headers, names, padding,
    // content) and entry count are bounded like extraction: at
    // most the header file count plus a trailer, and the
    // payload byte bound plus per-entry header/name overhead.
    let scanned_bound = bounds.max_payload_bytes.saturating_add(
        (header_entries.len() as u64 + 1)
            .saturating_mul(118u64.saturating_add(bounds.max_path_bytes)),
    );
    let mut scanned: u64 = 0;
    let result = (|| -> Result<(), RpmClaimError> {
        // EOF inside an entry is truncated wherever the exact
        // read hits it — magic, stripped index, legacy header
        // or name — never unreadable; content ending early is
        // past-end, the verdict a clean short copy already
        // gives on an uncompressed payload.
        let exact_read = |error: std::io::Error| match error.kind() {
            std::io::ErrorKind::UnexpectedEof => RpmClaimError::PayloadTruncated,
            _ => RpmClaimError::PayloadUnreadable(error.to_string()),
        };
        let content_read = |error: std::io::Error| match error.kind() {
            std::io::ErrorKind::UnexpectedEof => RpmClaimError::PayloadEntryPastEnd,
            _ => RpmClaimError::PayloadUnreadable(error.to_string()),
        };
        // Present in either format counts toward the trailer
        // completeness judgement: an entry present in only one
        // format still has to appear, in that format.
        let expected = header_entries
            .iter()
            .filter(|entry| entry.stripped_size.is_some() || entry.legacy_size.is_some())
            .count();
        // Header names normalised once: a header name that does
        // not normalise (traversal, no component) binds to no
        // legacy name, so a legacy entry naming it refuses as
        // not in the header; stripped entries bind by index
        // and are unaffected.
        let header_names: Vec<Option<Vec<u8>>> = header_entries
            .iter()
            .map(|entry| normalise_payload_name(entry.name.as_bytes()))
            .collect();
        let mut seen = 0usize;
        let mut seen_indexes = vec![false; header_entries.len()];
        let mut seen_names: BTreeSet<Vec<u8>> = BTreeSet::new();
        let mut entries = 0usize;
        loop {
            entries += 1;
            if entries > expected + 1 {
                return Err(RpmClaimError::PayloadEntriesOverBound {
                    bound: expected + 1,
                });
            }
            let mut magic = [0u8; 6];
            stream.read_exact(&mut magic).map_err(exact_read)?;
            scanned += 6;
            if &magic == b"07070X" {
                // Stripped entry: 8-byte hex index plus padding,
                // then header-sized content. Scanning continues
                // past it: a legacy entry after a stripped one
                // carries the same name claim.
                let mut index_text = [0u8; 10];
                stream.read_exact(&mut index_text).map_err(exact_read)?;
                scanned += 10;
                let index = u64::from_str_radix(
                    std::str::from_utf8(&index_text[..8])
                        .map_err(|_| RpmClaimError::PayloadCpioHeaderDoesNotParse)?,
                    16,
                )
                .map_err(|_| RpmClaimError::PayloadCpioHeaderDoesNotParse)?;
                if index == u64::from(u32::MAX) {
                    return if seen == expected {
                        Ok(())
                    } else {
                        Err(RpmClaimError::PayloadTruncated)
                    };
                }
                let size = header_entries
                    .get(index as usize)
                    .and_then(|entry| entry.stripped_size)
                    .ok_or(RpmClaimError::PayloadEntryIndexPastHeader)?;
                if seen_indexes[index as usize] {
                    return Err(RpmClaimError::PayloadDuplicateEntry);
                }
                seen_indexes[index as usize] = true;
                seen += 1;
                let skip = size.saturating_add(3) / 4 * 4;
                scanned = scanned.saturating_add(skip);
                if scanned > scanned_bound {
                    return Err(RpmClaimError::PayloadScannedOverBound { scanned });
                }
                let skipped = std::io::copy(&mut stream.by_ref().take(skip), &mut std::io::sink())
                    .map_err(content_read)?;
                if skipped != skip {
                    return Err(RpmClaimError::PayloadEntryPastEnd);
                }
                continue;
            }
            if &magic != b"070701" && &magic != b"070702" {
                return Err(RpmClaimError::PayloadNotCpio);
            }
            let mut header = [0u8; 110];
            header[..6].copy_from_slice(&magic);
            stream.read_exact(&mut header[6..]).map_err(exact_read)?;
            scanned += 104;
            let field = |index: usize| -> Result<u64, RpmClaimError> {
                let text = std::str::from_utf8(&header[6 + index * 8..6 + (index + 1) * 8])
                    .map_err(|_| RpmClaimError::PayloadCpioHeaderDoesNotParse)?;
                u64::from_str_radix(text, 16)
                    .map_err(|_| RpmClaimError::PayloadCpioHeaderDoesNotParse)
            };
            // c_filesize is field 6, c_namesize field 11.
            let file_size = field(6)?;
            let name_size = field(11)?;
            if name_size > bounds.max_path_bytes.saturating_add(1) {
                return Err(RpmClaimError::PayloadNameOverBound {
                    claimed: name_size,
                    bound: bounds.max_path_bytes,
                });
            }
            let name_padded = 110u64.saturating_add(name_size).saturating_add(3) / 4 * 4 - 110;
            // Read the name in bounded chunks, never a buffer
            // sized by the claim: only the exact trailer name
            // ends the scan, as the streaming reader judges it —
            // the name bytes (the claimed size, NUL terminator
            // and any NUL padding inside it included) are
            // `TRAILER!!!` and nothing else. An entry merely
            // starting with it is a regular entry whose claim is
            // bounded below.
            let mut trailer = name_size > 10;
            let mut remaining = name_padded;
            let mut position: u64 = 0;
            let mut chunk = [0u8; 8192];
            // The name bytes actually read, never a buffer sized
            // by the claim alone: the claimed size is already
            // bounded by the path bound, and the buffer grows
            // only as the stream yields the name.
            let mut name_bytes = Vec::with_capacity(name_size.min(8192) as usize);
            while remaining > 0 {
                let want = remaining.min(chunk.len() as u64) as usize;
                stream.read_exact(&mut chunk[..want]).map_err(exact_read)?;
                for byte in &chunk[..want] {
                    if position < name_size {
                        name_bytes.push(*byte);
                        trailer &= if position < 10 {
                            *byte == b"TRAILER!!!"[position as usize]
                        } else {
                            *byte == 0
                        };
                    }
                    position += 1;
                }
                remaining -= want as u64;
            }
            scanned = scanned.saturating_add(name_padded);
            if trailer {
                if file_size != 0 {
                    return Err(RpmClaimError::PayloadCpioHeaderDoesNotParse);
                }
                return if seen == expected {
                    Ok(())
                } else {
                    Err(RpmClaimError::PayloadTruncated)
                };
            }
            // The claimed name size includes the NUL terminator
            // and may carry further NUL padding inside it: the
            // entry name is the bytes before that padding. An
            // empty name, an interior NUL, or no terminator at
            // all does not parse.
            let Some(name_end) = name_bytes
                .iter()
                .rposition(|byte| *byte != 0)
                .map(|index| index + 1)
            else {
                return Err(RpmClaimError::PayloadCpioHeaderDoesNotParse);
            };
            if name_bytes.last() != Some(&0) || name_bytes[..name_end].contains(&0) {
                return Err(RpmClaimError::PayloadCpioHeaderDoesNotParse);
            }
            // Bind by normalised name, never stream order: a
            // traversal or componentless name does not parse, a
            // normalised repeat is a duplicate however it is
            // spelled, and a name matching no present header
            // entry — unknown, or a ghost — is not in the
            // header. The claimed content size is judged
            // against the named entry before any content is
            // skipped.
            let Some(name) = normalise_payload_name(&name_bytes[..name_end]) else {
                return Err(RpmClaimError::PayloadCpioHeaderDoesNotParse);
            };
            if !seen_names.insert(name.clone()) {
                return Err(RpmClaimError::PayloadDuplicateEntry);
            }
            let Some(index) = header_names
                .iter()
                .position(|header_name| header_name.as_deref() == Some(name.as_slice()))
            else {
                return Err(RpmClaimError::PayloadEntryNotInHeader);
            };
            if seen_indexes[index] {
                return Err(RpmClaimError::PayloadDuplicateEntry);
            }
            let Some(expected_size) = header_entries[index].legacy_size else {
                return Err(RpmClaimError::PayloadEntryNotInHeader);
            };
            if file_size != expected_size {
                return Err(RpmClaimError::PayloadEntrySizeMismatch {
                    claimed: file_size,
                    expected: expected_size,
                });
            }
            seen_indexes[index] = true;
            seen += 1;
            let skip = file_size.saturating_add(3) / 4 * 4;
            scanned = scanned.saturating_add(skip);
            if scanned > scanned_bound {
                return Err(RpmClaimError::PayloadScannedOverBound { scanned });
            }
            let skipped = std::io::copy(&mut stream.by_ref().take(skip), &mut std::io::sink())
                .map_err(content_read)?;
            if skipped != skip {
                return Err(RpmClaimError::PayloadEntryPastEnd);
            }
        }
    })();
    (scanned, result)
}

/// Validate cpio payload claims at one size per entry, judged
/// in both payload formats: each [`RpmPayloadEntry`] size is
/// the stripped and the legacy size alike, so a legacy
/// symlink entry carrying its target body refuses against a
/// zero size. [`validate_rpm_payload_claims_by_format`]
/// judges the per-format sizes a legacy symlink needs.
/// Returns the scanned decompressed bytes beside the verdict,
/// on every exit, like the by-format scan.
pub fn validate_rpm_payload_claims(
    bytes: &[u8],
    payload_offset: usize,
    compressor: rpm::CompressionType,
    header_entries: &[RpmPayloadEntry],
    bounds: &RpmPayloadClaimBounds,
) -> (u64, Result<(), RpmClaimError>) {
    let by_format: Vec<RpmPayloadEntryByFormat> = header_entries
        .iter()
        .map(|entry| RpmPayloadEntryByFormat {
            name: entry.name.clone(),
            stripped_size: entry.size,
            legacy_size: entry.size,
        })
        .collect();
    validate_rpm_payload_claims_by_format(bytes, payload_offset, compressor, &by_format, bounds)
}

/// One claim refusal in the streaming pre-pass, in the wording
/// the audit and import reads report: the path and header name
/// the in-memory leaf does not know.
fn claim_error(path: &Path, what: &str, error: RpmClaimError) -> GeectlError {
    match error {
        RpmClaimError::EntryOffsetOutsideStore { tag } => invalid(format!(
            "{}: RPM {what} header tag {tag} has an offset outside the store",
            path.display()
        )),
        RpmClaimError::EntryPastDataSection { tag } => invalid(format!(
            "{}: RPM {what} header tag {tag} claims past its data section",
            path.display()
        )),
        RpmClaimError::PayloadFilesOverBound { count, bound } => invalid(format!(
            "{}: RPM {what} header claims {count} payload files, over the {bound}-file bound",
            path.display()
        )),
        RpmClaimError::AggregateParsedOverBound { claimed, bound } => invalid(format!(
            "{}: RPM {what} header entries claim {claimed} parsed bytes in aggregate, \
             over the {bound}-byte bound",
            path.display()
        )),
        other => invalid(format!("{}: {other}", path.display())),
    }
}

/// Read the lead plus both headers into one buffer, enforcing the
/// structural policy the `rpm` crate does not: the header magic
/// (all four bytes, version included), the zero reserved bytes,
/// the per-header size caps, the 16 MiB total cap, one million
/// values per tag, an entry offset inside the store, and no
/// duplicated name, identity, provides, or file-list tag. The crate has
/// none of these — it ignores the reserved bytes, allocates from
/// the declared sizes unchecked, and indexes the store with the
/// entry's signed offset, so a negative offset panics and a huge
/// numeric count reserves gigabytes before any read fails. The
/// checks run here, before the crate sees the bytes, so the
/// errors are geectl's own, with the wording the suite pins.
///
/// The buffer holds exactly lead + signature header (+ padding)
/// + main header, in file order; the payload is never read.
///
/// `buffer` says how the buffered copy may differ from the file.
/// The audit read patches it (see `neutralise_encoding` and
/// `sanitise_provides`): the audit needs lossy file names and a
/// corrupt provides list degrading to empty, and it never checks
/// a digest over the header. A whole-package read must not patch
/// it: the header digests are computed over the header as
/// written, so rewriting the declared encoding would mismatch
/// every well-formed package that declares one, and a corrupt
/// provides tag refuses instead of degrading. The bounds and
/// strictness checks are the same either way.
#[derive(Clone, Copy, PartialEq, Eq)]
enum HeaderBuffer {
    /// Patch the buffered copy for the audit's lenient reads.
    Audit,
    /// Keep the buffered copy byte-identical to the file.
    Exact,
}

/// The streaming header read's state across both headers: the
/// buffered bytes in file order, the total-cap accounting, and
/// the claim validator whose aggregate spans both headers.
struct HeaderReadState<'a> {
    buf: Vec<u8>,
    used: usize,
    claims: HeaderClaimValidator<'a>,
}

fn read_header_bytes(
    file: &mut File,
    path: &Path,
    buffer: HeaderBuffer,
) -> Result<Vec<u8>, GeectlError> {
    let mut lead = [0u8; 96];
    file.read_exact(&mut lead)
        .map_err(|_| invalid(format!("{}: truncated RPM lead", path.display())))?;
    if lead[..4] != RPM_LEAD_MAGIC {
        return Err(invalid(format!("{}: not an RPM file", path.display())));
    }
    // The lead counts toward the 16 MiB total header cap, the way
    // the old file-list reader counted it. The aggregate
    // claimed-parsed bound is the per-header store cap: string
    // entries weigh their actual bytes, so a legit header
    // aggregates near its store size (well under the bound),
    // while aliased entries amplifying retained copies past it
    // refuse. The
    // payload-file bound is the tag-count cap the audit already
    // enforces per entry.
    let bounds = RpmClaimBounds {
        max_header_bytes: MAX_HEADER_BYTES as u64,
        max_claimed_parsed_bytes: u64::from(MAX_HEADER_STORE_BYTES),
        max_payload_files: u64::from(MAX_HEADER_TAG_COUNT),
    };
    let mut state = HeaderReadState {
        buf: lead.to_vec(),
        used: lead.len(),
        claims: HeaderClaimValidator::new(&bounds),
    };
    read_one_header(file, path, "signature", false, buffer, &mut state)?;
    read_one_header(file, path, "main", true, buffer, &mut state)?;
    Ok(state.buf)
}

/// Read one header — its 16-byte intro, the index, the store —
/// into the buffer, validating the intro and the index as it goes.
/// The signature header's padding to a multiple of 8 bytes is
/// read too, so the buffer stays in file order for the crate.
fn read_one_header(
    file: &mut File,
    path: &Path,
    what: &str,
    main: bool,
    buffer: HeaderBuffer,
    state: &mut HeaderReadState<'_>,
) -> Result<(), GeectlError> {
    let mut intro = [0u8; 16];
    file.read_exact(&mut intro)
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
    if nindex > MAX_HEADER_INDEX_ENTRIES || hsize > MAX_HEADER_STORE_BYTES {
        return Err(invalid(format!(
            "{}: implausible RPM {what} header size",
            path.display()
        )));
    }
    // The per-header caps above bound this sum (16 + 10,000 * 16 +
    // 64 MiB), so it cannot overflow; refuse the header set before
    // allocating anything for it when the total is past the cap.
    let header_len = 16 + nindex as usize * 16 + hsize as usize;
    if state.used + header_len > MAX_HEADER_BYTES {
        return Err(invalid(format!(
            "{}: RPM headers exceed 16 MiB",
            path.display()
        )));
    }
    let index_start = state.buf.len() + 16;
    state.buf.extend_from_slice(&intro);
    let mut index_bytes = vec![0u8; nindex as usize * 16];
    file.read_exact(&mut index_bytes).map_err(|_| {
        invalid(format!(
            "{}: truncated RPM {what} header index",
            path.display()
        ))
    })?;
    let mut store = vec![0u8; hsize as usize];
    file.read_exact(&mut store).map_err(|_| {
        invalid(format!(
            "{}: truncated RPM {what} header store",
            path.display()
        ))
    })?;
    // The claim validation weighs string entries by the bytes
    // they occupy, so it runs with the store in hand; the
    // buffer still appends index then store, in file order.
    let provides = scan_index(
        &index_bytes,
        &store,
        path,
        what,
        main,
        buffer,
        &mut state.claims,
    )?;
    state.buf.extend_from_slice(&index_bytes);
    state.buf.extend_from_slice(&store);
    state.used += header_len;
    if main {
        if buffer == HeaderBuffer::Audit {
            neutralise_encoding(&mut state.buf, index_start, nindex, hsize);
            sanitise_provides(&mut state.buf, index_start, provides, hsize);
        }
    } else {
        // The signature section is padded to a multiple of 8 bytes
        // before the main header.
        let padded = header_len.div_ceil(8) * 8;
        if padded > header_len {
            let mut pad = vec![0u8; padded - header_len];
            file.read_exact(&mut pad).map_err(|_| {
                invalid(format!(
                    "{}: truncated RPM signature padding",
                    path.display()
                ))
            })?;
            state.buf.extend_from_slice(&pad);
            // The signature padding counts toward the cap too.
            state.used += padded - header_len;
        }
    }
    Ok(())
}

/// Validate one header's index entries: every count within the
/// million-value bound, every entry's claims fitting the store
/// and the aggregate claimed-parsed bound (the shared claim
/// validation, `HeaderClaimValidator`), and — for the main
/// header — no duplicated name, identity, provides, or
/// file-list tag, and no file-list string-array tag stored as a plain
/// string. PROVIDENAME is excepted from that refusal in the
/// audit read: a non-array provides tag degrades to empty there
/// instead — see sanitise_provides. An exact read patches
/// nothing and exempts nothing, so the claim validation
/// refuses a corrupt provides tag. The count bound runs on the
/// signature
/// header too: the crate parses numeric entries eagerly and
/// reserves the full count up front, so an unchecked count there
/// would allocate before any read fails. An offset outside the
/// store would panic the crate's store indexing, which takes the
/// entry's signed offset as-is. A duplicated tag is malformed:
/// the first copy would silently win, so refuse instead of
/// guessing which one the packager meant. A string-array tag
/// stored as a plain string is malformed too: the crate reads it
/// leniently as a one-element array, where the old reader
/// required the array type and errored. Returns the PROVIDENAME
/// entry's count and the position of its count field within the
/// index, when the header carries one.
fn scan_index(
    index: &[u8],
    store: &[u8],
    path: &Path,
    what: &str,
    main: bool,
    buffer: HeaderBuffer,
    claims: &mut HeaderClaimValidator<'_>,
) -> Result<Option<(usize, u32)>, GeectlError> {
    let mut provides = None;
    let mut seen: Vec<u32> = Vec::new();
    for (entry_index, chunk) in index.as_chunks::<16>().0.iter().enumerate() {
        let tag = u32::from_be_bytes(chunk[0..4].try_into().unwrap());
        let typ = u32::from_be_bytes(chunk[4..8].try_into().unwrap());
        let offset = i32::from_be_bytes(chunk[8..12].try_into().unwrap());
        let count = u32::from_be_bytes(chunk[12..16].try_into().unwrap());
        if count > MAX_HEADER_TAG_COUNT {
            return Err(invalid(format!(
                "{}: RPM {what} header tag {tag} has implausible count {count}",
                path.display()
            )));
        }
        // The shared claim validation: offset inside the store,
        // count fitting it, aggregate claimed parsed size. The
        // audit read's PROVIDENAME is exempt: a corrupt provides
        // count degrades to empty there (see sanitise_provides,
        // which patches it before the crate parses), so refusing
        // it here would break the degradation the audit relies
        // on. An exact read patches nothing and judges it.
        if main && buffer == HeaderBuffer::Audit && tag == TAG_PROVIDENAME {
            claims
                .check_offset(tag, i64::from(offset), store.len() as u64)
                .map_err(|error| claim_error(path, what, error))?;
        } else {
            claims
                .check_entry(tag, typ, i64::from(offset), u64::from(count), store, main)
                .map_err(|error| claim_error(path, what, error))?;
        }
        // The caller only sanitises the main header's provides,
        // so the signature header's PROVIDENAME — never present in
        // practice — is not tracked.
        if main && tag == TAG_PROVIDENAME {
            provides = Some((entry_index * 16 + 12, count));
        }
        // A file-list string-array tag stored as a plain string
        // reads leniently in the crate as a one-element array;
        // the old reader required the array type, so refuse it
        // here with the tag-read wording. Other wrong types need
        // no pre-pass check: the crate's getters refuse them and
        // the tag reads report them the same way. PROVIDENAME is
        // excepted: in the audit read a non-array provides tag
        // degrades to empty instead — see sanitise_provides.
        if main
            && matches!(
                tag,
                TAG_BASENAMES
                    | TAG_DIRNAMES
                    | TAG_FILEDIGESTS
                    | TAG_FILELINKTOS
                    | TAG_FILEUSERNAME
                    | TAG_FILEGROUPNAME
            )
            && typ == RPM_TYPE_STRING
        {
            return Err(invalid(format!(
                "{}: RPM tag {} ({tag}) is present but unparsable",
                path.display(),
                file_list_tag_name(tag)
            )));
        }
        if main
            && [
                TAG_NAME,
                TAG_VERSION,
                TAG_RELEASE,
                TAG_EPOCH,
                TAG_ARCH,
                TAG_SOURCERPM,
                TAG_FILEDIGESTS,
                TAG_PROVIDENAME,
                TAG_BASENAMES,
                TAG_DIRNAMES,
                TAG_DIRINDEXES,
                TAG_FILEMODES,
                TAG_FILEFLAGS,
                TAG_FILELINKTOS,
                TAG_FILEUSERNAME,
                TAG_FILEGROUPNAME,
            ]
            .contains(&tag)
        {
            if seen.contains(&tag) {
                return Err(invalid(format!(
                    "{}: RPM header carries a duplicate {} tag",
                    path.display(),
                    file_list_tag_name(tag)
                )));
            }
            seen.push(tag);
        }
    }
    Ok(provides)
}

/// PROVIDENAME keeps degrading to empty: the tag is read
/// leniently, so a corrupt provides list reads as no provides
/// instead of failing the parse — the crate validates string
/// arrays eagerly and would refuse the whole header on a count
/// the store cannot satisfy, or on a provides string that is not
/// valid UTF-8. Walk the tag's strings in the buffered store the
/// way the old reader did, and patch the count to zero in the
/// buffered copy (the file on disk is untouched) whenever the
/// walk fails, so the crate parses the header and the provides
/// read below finds an empty tag. The walk needs only
/// termination and UTF-8, not the values: an unterminated string,
/// or one that is not valid UTF-8, is corrupt in exactly the
/// cases the old strict reader degraded on — a count larger than
/// the store included, since each string needs at least its NUL
/// byte. A provides tag that is not a string array at all
/// degrades the same way: the old reader's string-array read
/// accepted only STRING_ARRAY and I18NSTRING, so any other type
/// read as no provides — and the walk cannot run on it, since
/// its store bytes are not strings (an INT32 provides walks as
/// strings and then fails the crate's numeric parse). Rewrite
/// such an entry to an empty string array in the buffered copy
/// instead.
fn sanitise_provides(
    buf: &mut [u8],
    index_start: usize,
    provides: Option<(usize, u32)>,
    hsize: u32,
) {
    let Some((count_at, count)) = provides else {
        return;
    };
    // The entry's type field sits eight bytes before its count
    // field. A provides tag that is not a string array degrades
    // to empty: rewrite it to an empty string array in the
    // buffered copy (the file on disk is untouched) and return —
    // the walk below only runs on array types, whose store bytes
    // are strings at all.
    let type_at = index_start + count_at - 8;
    let typ = u32::from_be_bytes(buf[type_at..type_at + 4].try_into().unwrap());
    if typ != RPM_TYPE_STRING_ARRAY && typ != RPM_TYPE_I18NSTRING {
        buf[type_at..type_at + 4].copy_from_slice(&RPM_TYPE_STRING_ARRAY.to_be_bytes());
        buf[index_start + count_at..index_start + count_at + 4]
            .copy_from_slice(&0u32.to_be_bytes());
        return;
    }
    // The entry's offset field sits four bytes before its count
    // field; the pre-pass already refused a negative or
    // out-of-store offset, so this slice is in bounds.
    let offset = i32::from_be_bytes(
        buf[index_start + count_at - 4..index_start + count_at]
            .try_into()
            .unwrap(),
    );
    let corrupt = {
        let store = &buf[buf.len() - hsize as usize..];
        let mut pos = offset as usize;
        let mut corrupt = false;
        for _ in 0..count {
            let Some(nul) = store[pos..].iter().position(|byte| *byte == 0) else {
                corrupt = true;
                break;
            };
            if std::str::from_utf8(&store[pos..pos + nul]).is_err() {
                corrupt = true;
                break;
            }
            pos += nul + 1;
        }
        corrupt
    };
    if corrupt {
        buf[index_start + count_at..index_start + count_at + 4]
            .copy_from_slice(&0u32.to_be_bytes());
    }
}

/// Geectl reads filenames lossily, unconditionally: a non-UTF-8
/// basename reads with U+FFFD, never fails the package. The crate
/// does the same only when the header does NOT declare itself
/// utf-8 — a header carrying RPMTAG_ENCODING=utf-8 (what modern
/// rpmbuild writes) makes its getters strict, so one bad byte in
/// a filename would fail the whole read. Neutralise the declared
/// encoding in the buffered copy (the file on disk is untouched)
/// so the crate takes its lossy path, the way it does for a
/// header with no encoding tag at all. Only the declaration is
/// changed, its `8` to `9`: no string is rewritten, and the tag
/// is never read by geectl, so no output changes for a header
/// whose strings are valid UTF-8. Every spelling of the
/// declaration is neutralised — any case, with a hyphen,
/// underscore, or space separator or none, surrounded by
/// whitespace or matching quotes — so no spelling leaves a
/// strict path in force. Every ENCODING entry is checked: the tag may be duplicated, and
/// the crate treats the header as utf-8 when any entry declares
/// it, so stopping at the first would leave a later declaration
/// in force.
fn neutralise_encoding(buf: &mut [u8], index_start: usize, nindex: u32, hsize: u32) {
    let store_start = buf.len() - hsize as usize;
    for entry_index in 0..nindex as usize {
        let start = index_start + entry_index * 16;
        let tag = u32::from_be_bytes(buf[start..start + 4].try_into().unwrap());
        if tag != TAG_ENCODING {
            continue;
        }
        let typ = u32::from_be_bytes(buf[start + 4..start + 8].try_into().unwrap());
        if typ != RPM_TYPE_STRING {
            continue;
        }
        let offset = i32::from_be_bytes(buf[start + 8..start + 12].try_into().unwrap());
        // The pre-pass already refused a negative or out-of-store
        // offset, so this slice is in bounds; a value shorter
        // than "utf-8\0" simply does not match.
        let value = &mut buf[store_start + offset as usize..];
        // The declared value up to its NUL, trimmed of
        // surrounding whitespace and one pair of matching
        // quotes: what remains must be exactly a utf-8
        // spelling, so a value merely starting with one is
        // untouched.
        let digit = (|| {
            let end = value.iter().position(|byte| *byte == 0)?;
            let (mut start, mut end) = (0, end);
            loop {
                while start < end && matches!(value[start], b' ' | b'\t') {
                    start += 1;
                }
                while end > start && matches!(value[end - 1], b' ' | b'\t') {
                    end -= 1;
                }
                if end - start >= 2
                    && matches!(value[start], b'"' | b'\'')
                    && value[end - 1] == value[start]
                {
                    start += 1;
                    end -= 1;
                } else {
                    break;
                }
            }
            let core = &value[start..end];
            let spelling = (core.len() == 4 && core[3] == b'8')
                || (core.len() == 5 && matches!(core[3], b'-' | b'_' | b' ') && core[4] == b'8');
            (spelling && core[..3].eq_ignore_ascii_case(b"utf")).then_some(end - 1)
        })();
        if let Some(digit) = digit {
            value[digit] = b'9';
        }
    }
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
fn read_tag<T>(
    path: &Path,
    name: &str,
    tag: u32,
    read: impl FnOnce() -> Result<Vec<T>, rpm::Error>,
) -> Result<Vec<T>, GeectlError> {
    match read() {
        Ok(values) => Ok(values),
        Err(rpm::Error::TagNotFound(_)) => Ok(Vec::new()),
        Err(_) => Err(invalid(format!(
            "{}: RPM tag {name} ({tag}) is present but unparsable",
            path.display()
        ))),
    }
}

/// Read one optional string tag: absent (or empty) is `None`, a
/// present tag the crate cannot decode is an error, like the
/// file-list tags `read_tag` reads.
fn read_string_tag(
    path: &Path,
    name: &str,
    tag: u32,
    read: impl FnOnce() -> Result<String, rpm::Error>,
) -> Result<Option<String>, GeectlError> {
    match read() {
        Ok(value) if !value.is_empty() => Ok(Some(value)),
        Ok(_) => Ok(None),
        Err(rpm::Error::TagNotFound(_)) => Ok(None),
        Err(_) => Err(invalid(format!(
            "{}: RPM tag {name} ({tag}) is present but unparsable",
            path.display()
        ))),
    }
}

/// The name of a file-list tag, for error messages.
fn file_list_tag_name(tag: u32) -> &'static str {
    match tag {
        TAG_BASENAMES => "basenames",
        TAG_DIRNAMES => "dirnames",
        TAG_DIRINDEXES => "dirindexes",
        TAG_FILEMODES => "file modes",
        TAG_FILEFLAGS => "file flags",
        TAG_FILELINKTOS => "link targets",
        TAG_FILEUSERNAME => "usernames",
        TAG_FILEGROUPNAME => "groupnames",
        TAG_NAME => "name",
        TAG_PROVIDENAME => "provides",
        TAG_FILEDIGESTS => "file digests",
        TAG_VERSION => "version",
        TAG_RELEASE => "release",
        TAG_EPOCH => "epoch",
        TAG_ARCH => "arch",
        TAG_SOURCERPM => "sourcerpm",
        _ => "file list",
    }
}

/// The main header's layout within the buffered lead-plus-headers:
/// the signature header's intro gives its size, and the section is
/// padded to a multiple of 8 bytes before the main header. Returns
/// the index start, the entry count, and the store start and size.
/// The pre-pass already refused a malformed pair of headers, so
/// this only runs on a buffer it accepted; it still returns
/// nothing rather than panicking when the layout does not fit.
fn main_header_layout(bytes: &[u8]) -> Option<(usize, u32, usize, u32)> {
    let sig_nindex = u32::from_be_bytes(bytes.get(96 + 8..96 + 12)?.try_into().ok()?);
    let sig_hsize = u32::from_be_bytes(bytes.get(96 + 12..96 + 16)?.try_into().ok()?);
    let sig_len = 16 + sig_nindex as usize * 16 + sig_hsize as usize;
    let main_intro = 96 + sig_len.div_ceil(8) * 8;
    let main_nindex = u32::from_be_bytes(
        bytes
            .get(main_intro + 8..main_intro + 12)?
            .try_into()
            .ok()?,
    );
    let main_hsize = u32::from_be_bytes(
        bytes
            .get(main_intro + 12..main_intro + 16)?
            .try_into()
            .ok()?,
    );
    let index_start = main_intro + 16;
    let store_start = index_start + main_nindex as usize * 16;
    if store_start.checked_add(main_hsize as usize)? > bytes.len() {
        return None;
    }
    Some((index_start, main_nindex, store_start, main_hsize))
}

/// One main-header index entry, by tag: its type, its offset into
/// the store, and its count. Nothing when the tag is absent.
fn main_header_entry(bytes: &[u8], want: u32) -> Option<(u32, i32, u32)> {
    let (index_start, nindex, _, _) = main_header_layout(bytes)?;
    for entry_index in 0..nindex as usize {
        let start = index_start + entry_index * 16;
        let tag = u32::from_be_bytes(bytes[start..start + 4].try_into().unwrap());
        if tag != want {
            continue;
        }
        let typ = u32::from_be_bytes(bytes[start + 4..start + 8].try_into().unwrap());
        let offset = i32::from_be_bytes(bytes[start + 8..start + 12].try_into().unwrap());
        let count = u32::from_be_bytes(bytes[start + 12..start + 16].try_into().unwrap());
        return Some((typ, offset, count));
    }
    None
}

/// Whether a main-header string tag's strings all terminate
/// inside the store, the way the crate's eager validation checks
/// them: one string for a plain string tag, `count` strings for a
/// string-array or I18NSTRING tag. `Some(true)` terminates,
/// `Some(false)` does not, `None` when the tag is absent, is not
/// a string tag, or its offset lies outside the store — the
/// pre-pass already refused those.
fn main_string_tag_terminates(bytes: &[u8], tag: u32) -> Option<bool> {
    let (_, _, store_start, hsize) = main_header_layout(bytes)?;
    let (typ, offset, count) = main_header_entry(bytes, tag)?;
    if typ != RPM_TYPE_STRING && typ != RPM_TYPE_STRING_ARRAY && typ != RPM_TYPE_I18NSTRING {
        return None;
    }
    if offset < 0 || offset as usize > hsize as usize {
        return None;
    }
    let store = &bytes[store_start..store_start + hsize as usize];
    let items = if typ == RPM_TYPE_STRING { 1 } else { count };
    let mut pos = offset as usize;
    for _ in 0..items {
        match store[pos..].iter().position(|byte| *byte == 0) {
            Some(nul) => pos += nul + 1,
            None => return Some(false),
        }
    }
    Some(true)
}

/// Whether the NAME entry's first string is valid UTF-8, read
/// from the raw store bytes. `None` when the tag is absent or its
/// offset lies outside the store — the name getter already
/// reported those.
fn main_name_is_valid_utf8(bytes: &[u8]) -> Option<bool> {
    let (_, _, store_start, hsize) = main_header_layout(bytes)?;
    let (_, offset, _) = main_header_entry(bytes, TAG_NAME)?;
    if offset < 0 || offset as usize > hsize as usize {
        return None;
    }
    let store = &bytes[store_start..store_start + hsize as usize];
    let nul = store[offset as usize..]
        .iter()
        .position(|byte| *byte == 0)?;
    Some(std::str::from_utf8(&store[offset as usize..offset as usize + nul]).is_ok())
}

/// Read a whole RPM package — headers and payload — for a caller
/// that needs the payload files and the digests, the source-RPM
/// import. The bounded header validation runs before the crate
/// parses anything, and the crate parses the same validated
/// bytes: the file is opened once, the lead and both headers are
/// read and checked by `read_header_bytes`, the payload is read
/// from the same handle under `max_payload_bytes`, and the
/// metadata is parsed from the validated header bytes with that
/// payload moved in — the package the caller checks digests and
/// files on is built from exactly the bytes that were validated
/// and bounded, never re-read. There
/// is no second open for a swapped file to slip an unchecked
/// header past the validation, and no `Package::open` path where
/// the crate allocates from declared header sizes unchecked.
///
/// The buffered headers are exact, never patched the way the
/// audit read patches them, so the header digests verify over
/// the header as written. The payload bound is the caller's:
/// the crate reads the payload whole, so an unbounded read would
/// allocate the file's size before any of the caller's own
/// payload limits could refuse it. Reading in chunks keeps the
/// allocation at the bytes actually read, never a reservation
/// from the declared cap or the file size.
///
/// An open or read failure is invalid input naming the path:
/// the path is the caller's own input argument, unlike the
/// audit read's downloaded files.
pub(crate) fn read_package(
    path: &Path,
    max_payload_bytes: u64,
) -> Result<rpm::Package, GeectlError> {
    // A directory is never an RPM: opening one succeeds on unix
    // and the lead read then fails, misreporting it as a
    // truncated RPM.
    if path.is_dir() {
        return Err(invalid(format!(
            "{}: is a directory, not an RPM file",
            path.display()
        )));
    }
    let mut file = File::open(path).map_err(|e| {
        invalid(format!(
            "cannot read {} as an RPM package: {e}",
            path.display()
        ))
    })?;
    let bytes = read_header_bytes(&mut file, path, HeaderBuffer::Exact)?;
    let mut payload: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 64 * 1024];
    loop {
        let read = file.read(&mut chunk).map_err(|e| {
            invalid(format!(
                "cannot read {} as an RPM package: {e}",
                path.display()
            ))
        })?;
        if read == 0 {
            break;
        }
        if payload.len() as u64 + read as u64 > max_payload_bytes {
            return Err(invalid(format!(
                "{}: RPM payload is larger than {max_payload_bytes} bytes",
                path.display()
            )));
        }
        payload.extend_from_slice(&chunk[..read]);
    }
    // Parse the metadata from the validated header bytes and
    // move the bounded payload in: the same package
    // `rpm::Package::parse` would build from the concatenated
    // file, without holding the payload twice.
    let mut cursor = Cursor::new(bytes.as_slice());
    let metadata = rpm::PackageMetadata::parse(&mut cursor).map_err(|e| {
        invalid(format!(
            "cannot read {} as an RPM package: {e}",
            path.display()
        ))
    })?;
    Ok(rpm::Package { metadata, payload })
}

/// Read one RPM file: the lead plus the signature and main headers.
/// The payload is never read.
pub fn read_rpm(path: &Path) -> Result<RpmPackage, GeectlError> {
    // A directory is never an RPM: opening one succeeds on unix
    // and the lead read then fails, misreporting it as a
    // truncated RPM.
    if path.is_dir() {
        return Err(invalid(format!(
            "{}: is a directory, not an RPM file",
            path.display()
        )));
    }
    // An open failure is the local disk, not the input: a missing
    // or unreadable file is an internal error, so a caller that
    // rewraps parse defects as server errors passes it through
    // instead of reporting a local failure as "retry later".
    let mut file =
        File::open(path).map_err(|e| internal(format!("cannot read {}: {e}", path.display())))?;
    let bytes = read_header_bytes(&mut file, path, HeaderBuffer::Audit)?;
    let mut cursor = Cursor::new(bytes.as_slice());
    let meta = rpm::PackageMetadata::parse(&mut cursor).map_err(|err| {
        // The pre-pass already refused every structural defect it
        // can name; what is left is a store the crate cannot
        // decode. An unterminated string is a present tag that
        // cannot be read, in the tag-read taxonomy below.
        match err {
            rpm::Error::UnterminatedHeaderString => {
                // Name the tag when the old reader would have
                // named it: the first read string tag, in read
                // order, whose strings do not terminate. An
                // unread tag, or a signature-header string, has
                // no old message to restore, so it keeps the
                // generic one.
                let tag = [
                    TAG_NAME,
                    TAG_PROVIDENAME,
                    TAG_BASENAMES,
                    TAG_DIRNAMES,
                    TAG_FILELINKTOS,
                    TAG_FILEUSERNAME,
                    TAG_FILEGROUPNAME,
                    TAG_FILEDIGESTS,
                    TAG_ARCH,
                    TAG_VERSION,
                    TAG_RELEASE,
                ]
                .into_iter()
                .find(|tag| main_string_tag_terminates(&bytes, *tag) == Some(false));
                match tag {
                    Some(tag) => invalid(format!(
                        "{}: RPM tag {} ({tag}) is present but unparsable",
                        path.display(),
                        file_list_tag_name(tag)
                    )),
                    None => invalid(format!(
                        "{}: RPM header string is present but unparsable",
                        path.display()
                    )),
                }
            }
            err => invalid(format!(
                "{}: RPM header is unparsable: {err}",
                path.display()
            )),
        }
    })?;
    // The name reads as an I18N string, the way the old reader
    // read it: a NAME stored as an I18NSTRING table reads, and a
    // NAME stored as a plain string reads; anything else is no
    // name at all.
    let name = meta
        .header
        .get_entry_data_as_i18n_string(IndexTag::RPMTAG_NAME)
        .map_err(|_| {
            invalid(format!(
                "{}: RPM header has no package name",
                path.display()
            ))
        })?;
    // An empty, whitespace-only, or non-UTF-8 name is no name:
    // the old reader errored on the latter, and the crate's
    // lossy fallback would otherwise read it with U+FFFD.
    if name.trim().is_empty() || main_name_is_valid_utf8(&bytes) == Some(false) {
        return Err(invalid(format!(
            "{}: RPM header has no package name",
            path.display()
        )));
    }
    // PROVIDENAME keeps degrading to empty: losing the SONAMEs can
    // only add findings, never hide them — the name advisory is the
    // one output lost when the SONAMEs are lost — so a corrupt
    // provides tag does not fail the audit open (see
    // read_rpm_survives_a_provides_count_larger_than_the_store).
    let provides: Vec<String> = meta
        .header
        .get_entry_data_as_string_array(IndexTag::RPMTAG_PROVIDENAME)
        .map(|values| values.into_iter().map(|value| value.to_owned()).collect())
        .unwrap_or_default();
    let basenames: Vec<String> = read_tag(path, "BASENAMES", TAG_BASENAMES, || {
        meta.header
            .get_entry_data_as_string_array(IndexTag::RPMTAG_BASENAMES)
            .map(|values| values.into_iter().map(|value| value.to_owned()).collect())
    })?;
    let dirnames: Vec<String> = read_tag(path, "DIRNAMES", TAG_DIRNAMES, || {
        meta.header
            .get_entry_data_as_string_array(IndexTag::RPMTAG_DIRNAMES)
            .map(|values| values.into_iter().map(|value| value.to_owned()).collect())
    })?;
    let dirindexes = read_tag(path, "DIRINDEXES", TAG_DIRINDEXES, || {
        meta.header
            .get_entry_data_as_u32_array(IndexTag::RPMTAG_DIRINDEXES)
    })?;
    let modes = read_tag(path, "FILEMODES", TAG_FILEMODES, || {
        meta.header
            .get_entry_data_as_u16_array(IndexTag::RPMTAG_FILEMODES)
    })?;
    let flags = read_tag(path, "FILEFLAGS", TAG_FILEFLAGS, || {
        meta.header
            .get_entry_data_as_u32_array(IndexTag::RPMTAG_FILEFLAGS)
    })?;
    let linktos: Vec<String> = read_tag(path, "FILELINKTOS", TAG_FILELINKTOS, || {
        meta.header
            .get_entry_data_as_string_array(IndexTag::RPMTAG_FILELINKTOS)
            .map(|values| values.into_iter().map(|value| value.to_owned()).collect())
    })?;
    let usernames: Vec<String> = read_tag(path, "FILEUSERNAME", TAG_FILEUSERNAME, || {
        meta.header
            .get_entry_data_as_string_array(IndexTag::RPMTAG_FILEUSERNAME)
            .map(|values| values.into_iter().map(|value| value.to_owned()).collect())
    })?;
    let groupnames: Vec<String> = read_tag(path, "FILEGROUPNAME", TAG_FILEGROUPNAME, || {
        meta.header
            .get_entry_data_as_string_array(IndexTag::RPMTAG_FILEGROUPNAME)
            .map(|values| values.into_iter().map(|value| value.to_owned()).collect())
    })?;
    let digests: Vec<String> = read_tag(path, "FILEDIGESTS", TAG_FILEDIGESTS, || {
        meta.header
            .get_entry_data_as_string_array(IndexTag::RPMTAG_FILEDIGESTS)
            .map(|values| values.into_iter().map(|value| value.to_owned()).collect())
    })?;
    // The identity tags are optional in this read (the audit
    // needs only the name), but a present one must decode: a
    // caller cross-checking the header identity against another
    // source must not read a corrupt tag as an absent one.
    let arch = read_string_tag(path, "ARCH", TAG_ARCH, || {
        meta.header
            .get_entry_data_as_string(IndexTag::RPMTAG_ARCH)
            .map(str::to_owned)
    })?;
    let version = read_string_tag(path, "VERSION", TAG_VERSION, || {
        meta.header
            .get_entry_data_as_string(IndexTag::RPMTAG_VERSION)
            .map(str::to_owned)
    })?;
    let release = read_string_tag(path, "RELEASE", TAG_RELEASE, || {
        meta.header
            .get_entry_data_as_string(IndexTag::RPMTAG_RELEASE)
            .map(str::to_owned)
    })?;
    let source_rpm = read_string_tag(path, "SOURCERPM", TAG_SOURCERPM, || {
        meta.header
            .get_entry_data_as_string(IndexTag::RPMTAG_SOURCERPM)
            .map(str::to_owned)
    })?;
    let epoch = match meta.header.get_entry_data_as_u32(IndexTag::RPMTAG_EPOCH) {
        Ok(epoch) => Some(epoch.to_string()),
        Err(rpm::Error::TagNotFound(_)) => None,
        Err(_) => {
            return Err(invalid(format!(
                "{}: RPM tag EPOCH ({TAG_EPOCH}) is present but unparsable",
                path.display()
            )));
        }
    };
    // Any file-list tag without basenames is a partial tag set,
    // not a package with no files: DIRNAMES is never compared to
    // anything else, so a lone DIRNAMES would otherwise read as
    // an empty file list and let a corrupt RPM pass the audit
    // with nothing to check.
    if basenames.is_empty()
        && (!dirnames.is_empty()
            || !dirindexes.is_empty()
            || !modes.is_empty()
            || !flags.is_empty()
            || !linktos.is_empty()
            || !usernames.is_empty()
            || !groupnames.is_empty()
            || !digests.is_empty())
    {
        return Err(invalid(format!(
            "{}: RPM file list tags present without basenames",
            path.display()
        )));
    }
    if basenames.len() != dirindexes.len()
        || basenames.len() != modes.len()
        || basenames.len() != flags.len()
        || basenames.len() != linktos.len()
    {
        return Err(invalid(format!(
            "{}: RPM file list tags disagree on length",
            path.display()
        )));
    }
    // The owner and group tags are optional: absent reads as empty
    // owners, but a present tag must agree on length with the file
    // list, the way the other tags must.
    if meta.header.entry_is_present(IndexTag::RPMTAG_FILEUSERNAME)
        && usernames.len() != basenames.len()
    {
        return Err(invalid(format!(
            "{}: RPM file list tags disagree on length",
            path.display()
        )));
    }
    if meta.header.entry_is_present(IndexTag::RPMTAG_FILEGROUPNAME)
        && groupnames.len() != basenames.len()
    {
        return Err(invalid(format!(
            "{}: RPM file list tags disagree on length",
            path.display()
        )));
    }
    // The digest tag is optional the same way: absent reads as
    // no digests, a present tag must agree on length.
    if meta.header.entry_is_present(IndexTag::RPMTAG_FILEDIGESTS)
        && digests.len() != basenames.len()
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
        let mut file = RpmFile {
            path: format!("{dirname}{base}"),
            mode: modes[index],
            flags: flags[index],
            owner: usernames.get(index).cloned().unwrap_or_default(),
            group: groupnames.get(index).cloned().unwrap_or_default(),
            digest: digests
                .get(index)
                .filter(|digest| !digest.is_empty())
                .cloned(),
            is_dir: false,
            is_symlink: false,
            link_target: linktos[index].clone(),
        };
        normalise_ghost(&mut file);
        file.is_dir = (file.mode as u32 & 0o170000) == 0o040000;
        file.is_symlink = (file.mode as u32 & 0o170000) == 0o120000;
        files.push(file);
    }
    Ok(RpmPackage {
        name: name.to_owned(),
        arch,
        epoch,
        version,
        release,
        source_rpm,
        path: path.to_path_buf(),
        sonames: sonames_from_provides(&provides),
        files,
    })
}

/// Normalise a ghost entry the way installcheck does: a ghost
/// directory loses the ghost flag, so it compares as a plain
/// directory; a ghost file's link target is ignored, and a ghost
/// file recorded with no permission bits (mode 100000) reads as
/// 100644 — the mode rpmbuild records for a ghost file with no
/// `%attr`, rewritten the way installcheck's `s/^100000/100644/`
/// rewrites it. A mode of 0 is left alone, as installcheck leaves
/// it: only the 100000 form is rewritten.
fn normalise_ghost(file: &mut RpmFile) {
    if file.flags & FLAG_GHOST == 0 {
        return;
    }
    file.link_target.clear();
    if file.mode & 0o170000 == 0o040000 {
        file.flags &= !FLAG_GHOST;
    } else if file.mode == 0o100000 {
        file.mode = 0o100644;
    }
}

/// The file flags, in installcheck's `beautify_mode` letter order:
/// doc, config, missingok, noreplace, ghost, license, readme. A set
/// bit with no letter in that table (icon, specfile, exclude,
/// unpatched, pubkey, policy) renders as its octal value, so no flag
/// is ever silently dropped from the rendering.
const FLAG_LETTERS: [(u32, char); 7] = [
    (1 << 1, 'd'),
    (1 << 0, 'c'),
    (1 << 3, 'm'),
    (1 << 4, 'n'),
    (1 << 6, 'g'),
    (1 << 7, 'l'),
    (1 << 8, 'r'),
];

/// Render the file flags as installcheck's `beautify_mode` letters:
/// `g` for a ghost, `c` for a config file, and so on; empty when no
/// flag is set.
pub fn render_fflags(flags: u32) -> String {
    let mut letters = String::new();
    let mut known: u32 = 0;
    for (bit, letter) in FLAG_LETTERS {
        known |= bit;
        if flags & bit != 0 {
            letters.push(letter);
        }
    }
    let leftover = flags & !known;
    if leftover != 0 {
        letters.push_str(&format!("{leftover:o}"));
    }
    letters
}

/// Render the file mode the way Factory installcheck does: the file
/// type character (`-` regular, `d` directory, `l` symlink, `c`
/// character device, `b` block device, `p` fifo, `s` socket) plus
/// the permission bits as three octal digits (`-644`, `l777`).
pub fn render_perms(mode: u16) -> String {
    let type_char = match mode & 0o170000 {
        0o100000 => '-',
        0o040000 => 'd',
        0o120000 => 'l',
        0o020000 => 'c',
        0o060000 => 'b',
        0o010000 => 'p',
        0o140000 => 's',
        _ => '?',
    };
    format!("{type_char}{:03o}", mode & 0o7777)
}

/// The file type bits of a mode (`S_IFMT`).
fn file_type(mode: u16) -> u16 {
    mode & 0o170000
}

/// Whether a mode is a directory, a symlink, or a regular file.
fn is_directory(mode: u16) -> bool {
    file_type(mode) == 0o040000
}

fn is_symlink(mode: u16) -> bool {
    file_type(mode) == 0o120000
}

fn is_regular(mode: u16) -> bool {
    file_type(mode) == 0o100000
}

/// Whether the flags carry the ghost bit.
fn is_ghost(flags: u32) -> bool {
    flags & FLAG_GHOST != 0
}

/// One shared path the two packages conflict over, with each side's
/// entry as parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallConflict {
    /// The shared path.
    pub path: String,
    /// The entry the first package ships the path with.
    pub a: RpmFile,
    /// The entry the second package ships the path with.
    pub b: RpmFile,
}

/// The comparison key of one file entry: mode, flags, owner,
/// group, and the link target for symlinks, compared as
/// separate fields. A joined string would let a colon or
/// separator inside one field alias a different split of the
/// same text into an equal key.
type ModeKey<'a> = (u16, u32, &'a str, &'a str, &'a str);

fn mode_key(file: &RpmFile) -> ModeKey<'_> {
    let link = if is_symlink(file.mode) && !file.link_target.is_empty() {
        file.link_target.as_str()
    } else {
        ""
    };
    (
        file.mode,
        file.flags,
        file.owner.as_str(),
        file.group.as_str(),
        link,
    )
}

/// Render one side of a shared path the way installcheck's
/// `beautify_mode` does: the flags letters, when any, then the
/// permissions, then the owner and group, then the link target for
/// symlinks (`g -644 root:root`, `l777 root:root ->
/// /etc/alternatives/rexx`).
pub fn render_file_side(file: &RpmFile) -> String {
    let fflags = render_fflags(file.flags);
    let perms = render_perms(file.mode);
    let owner = format!("{}:{}", file.owner, file.group);
    let link = if is_symlink(file.mode) && !file.link_target.is_empty() {
        format!(" -> {}", file.link_target)
    } else {
        String::new()
    };
    if fflags.is_empty() {
        format!("{perms} {owner}{link}")
    } else {
        format!("{fflags} {perms} {owner}{link}")
    }
}

/// Installcheck excludes UEFI certificates: `/etc/uefi/certs/`
/// followed by anything containing `crt`. Upstream's regex is
/// unanchored, matching that text anywhere in the path; here
/// the match is anchored at the start of the normalised path
/// (`.` dropped, `..` resolved lexically), so a path merely
/// containing the text — or reaching it through a traversal
/// that leaves the certs tree — is judged like any other
/// path. The exclusion feeds the cross-set join as well as
/// the install-conflict join, so it stays the narrow shape.
fn is_uefi_cert(path: &str) -> bool {
    let absolute = path.starts_with('/');
    let mut components: Vec<&str> = Vec::new();
    for component in path.split('/') {
        match component {
            "" | "." => {}
            ".." => {
                // A `..` with nothing to pop stays at the root
                // of an absolute path; on a relative path it
                // escapes the unknown base, so what follows
                // never anchors at the certs tree.
                if components.pop().is_none() && !absolute {
                    return false;
                }
            }
            _ => components.push(component),
        }
    }
    components.len() > 3
        && components[..3] == ["etc", "uefi", "certs"]
        && components[3..].join("/").contains("crt")
}

/// Render one conflict the way Factory installcheck does: the bare
/// path when the two sides agree on the mode key (an identical
/// regular file) or differ only as regular files or symlinks, and
/// the `mode mismatch:` bracket otherwise — for sides that are
/// directories, devices, or ghosts.
pub fn render_conflict(conflict: &InstallConflict) -> String {
    if mode_key(&conflict.a) == mode_key(&conflict.b) {
        return format!("  {}", conflict.path);
    }
    let a = render_file_side(&conflict.a);
    let b = render_file_side(&conflict.b);
    let bracket = [&conflict.a, &conflict.b]
        .iter()
        .any(|file| !(is_regular(file.mode) || is_symlink(file.mode)) || is_ghost(file.flags));
    if bracket {
        format!("  {} [mode mismatch: {a}, {b}]", conflict.path)
    } else {
        format!("  {}", conflict.path)
    }
}

/// Join the two sorted file lists, following installcheck's
/// `findfileconflicts`: a shared path conflicts unless both sides
/// ship it as the same directory, the same symlink, or the same
/// ghost. Two regular files with identical mode and flags still
/// conflict — no checksums are compared, so identical content
/// cannot be established. A path only one side ships is not a
/// conflict. Within one side, the same path twice pairs against
/// every matching entry on the other side — the `join` semantics of
/// the recipe this replaces. The lists arrive as `read_rpm`
/// returned them: ghost entries are already normalised there — a
/// ghost directory reads as a plain directory, a ghost file with
/// no permission bits reads as 100644 — so the join compares
/// normalised modes and flags, never raw header values.
pub fn find_install_conflicts(a: &[RpmFile], b: &[RpmFile]) -> Vec<InstallConflict> {
    // The comparison key is computed once per entry: the sorts and
    // the pair loop compare keys, never re-format them.
    let mut a: Vec<(ModeKey<'_>, &RpmFile)> = a.iter().map(|file| (mode_key(file), file)).collect();
    let mut b: Vec<(ModeKey<'_>, &RpmFile)> = b.iter().map(|file| (mode_key(file), file)).collect();
    a.sort_by(|x, y| (x.1.path.as_str(), x.0).cmp(&(y.1.path.as_str(), y.0)));
    b.sort_by(|x, y| (x.1.path.as_str(), x.0).cmp(&(y.1.path.as_str(), y.0)));
    let mut conflicts = Vec::new();
    let (mut i, mut j) = (0, 0);
    while i < a.len() && j < b.len() {
        match a[i].1.path.as_str().cmp(b[j].1.path.as_str()) {
            std::cmp::Ordering::Less => i += 1,
            std::cmp::Ordering::Greater => j += 1,
            std::cmp::Ordering::Equal => {
                let path = a[i].1.path.clone();
                let mut a_group: Vec<&(ModeKey<'_>, &RpmFile)> = Vec::new();
                while i < a.len() && a[i].1.path == path {
                    a_group.push(&a[i]);
                    i += 1;
                }
                let mut b_group: Vec<&(ModeKey<'_>, &RpmFile)> = Vec::new();
                while j < b.len() && b[j].1.path == path {
                    b_group.push(&b[j]);
                    j += 1;
                }
                if is_uefi_cert(&path) {
                    continue;
                }
                // The groups arrive sorted by (path, key), so
                // same-key entries are adjacent: dedup each side by
                // key before the cross product, or a path shipped
                // twice on both sides clones one conflict per pair
                // and the rendered-line dedup throws all but one
                // away. A same-key entry is indistinguishable from
                // the one it replaces — the key captures mode,
                // flags, owner, group, and link target, and
                // is_dir/is_symlink derive from the mode — so the
                // surviving pair renders exactly like the dropped
                // ones.
                a_group.dedup_by(|x, y| x.0 == y.0);
                b_group.dedup_by(|x, y| x.0 == y.0);
                for x in &a_group {
                    for y in &b_group {
                        if x.0 == y.0
                            && (is_directory(x.1.mode)
                                || is_symlink(x.1.mode)
                                || is_ghost(x.1.flags))
                        {
                            continue;
                        }
                        conflicts.push(InstallConflict {
                            path: path.clone(),
                            a: (*x.1).clone(),
                            b: (*y.1).clone(),
                        });
                    }
                }
            }
        }
    }
    // A duplicate path on one side pairs against every match on the
    // other, but the same line is reported once: distinct pairs can
    // render as the same bare line (two regular files, or two
    // symlinks, print just the path), so sort by the rendered line
    // first, then dedup on it — a conflict line is exactly its
    // rendering.
    let mut rendered: Vec<(String, InstallConflict)> = conflicts
        .into_iter()
        .map(|conflict| (render_conflict(&conflict), conflict))
        .collect();
    rendered
        .sort_by(|x, y| (x.1.path.as_str(), x.0.as_str()).cmp(&(y.1.path.as_str(), y.0.as_str())));
    rendered.dedup_by(|x, y| x.0 == y.0);
    rendered.into_iter().map(|(_, conflict)| conflict).collect()
}

/// Count the paths both file lists ship, whether or not they agree
/// on mode and flags. UEFI certificates are not counted: the join
/// excludes them, so they are not part of the compared surface.
pub fn count_shared_paths(a: &[RpmFile], b: &[RpmFile]) -> usize {
    let mut a: Vec<&str> = a
        .iter()
        .map(|file| file.path.as_str())
        .filter(|path| !is_uefi_cert(path))
        .collect();
    let mut b: Vec<&str> = b
        .iter()
        .map(|file| file.path.as_str())
        .filter(|path| !is_uefi_cert(path))
        .collect();
    a.sort_unstable();
    b.sort_unstable();
    a.dedup();
    b.dedup();
    let (mut i, mut j, mut shared) = (0, 0, 0);
    while i < a.len() && j < b.len() {
        match a[i].cmp(b[j]) {
            std::cmp::Ordering::Less => i += 1,
            std::cmp::Ordering::Greater => j += 1,
            std::cmp::Ordering::Equal => {
                shared += 1;
                i += 1;
                j += 1;
            }
        }
    }
    shared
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
/// different package names, is an install conflict when either side
/// ships it as a non-directory — a file against a directory at the
/// same path conflicts, directories co-own freely. The same package
/// name in both sets is an upgrade, not a conflict. UEFI
/// certificates are excluded, as in the install-conflict join.
fn cross_conflicts(a: &[RpmPackage], b: &[RpmPackage]) -> Vec<SonameFinding> {
    // Per path, per package name: whether that package ships the
    // path as a directory, and whether as a non-directory.
    fn owners(packages: &[RpmPackage]) -> BTreeMap<&str, BTreeMap<&str, (bool, bool)>> {
        let mut owners: BTreeMap<&str, BTreeMap<&str, (bool, bool)>> = BTreeMap::new();
        for package in packages {
            for file in &package.files {
                if is_uefi_cert(&file.path) {
                    continue;
                }
                let entry = owners
                    .entry(file.path.as_str())
                    .or_default()
                    .entry(package.name.as_str())
                    .or_insert((false, false));
                if file.is_dir {
                    entry.0 = true;
                } else {
                    entry.1 = true;
                }
            }
        }
        owners
    }
    let owners_a = owners(a);
    let owners_b = owners(b);
    let mut findings = Vec::new();
    for (path, names_a) in &owners_a {
        let Some(names_b) = owners_b.get(path) else {
            continue;
        };
        if names_a.iter().any(|(name_a, (_, non_dir_a))| {
            names_b
                .iter()
                .any(|(name_b, (_, non_dir_b))| name_a != name_b && (*non_dir_a || *non_dir_b))
        }) {
            let mut owners: Vec<String> = names_a
                .keys()
                .chain(names_b.keys())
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

/// The metadata of a path whose presence or shape decides where
/// RPMs are listed, judged whole: `None` only when the path is
/// absent (or an ancestor is not a directory, so it cannot
/// exist), `Some` with the followed metadata when it is present
/// — a symlink is judged by its target. A dangling symlink and
/// any other stat failure are an error, never absence: reading
/// them as absent would fall back to a different directory and
/// audit that subset as the whole.
fn judged_metadata(path: &Path) -> Result<Option<std::fs::Metadata>, GeectlError> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            std::fs::metadata(path).map(Some).map_err(|e| {
                let message = format!(
                    "cannot inspect {}: {e}; the listing is unjudged",
                    path.display()
                );
                if e.kind() == std::io::ErrorKind::NotFound {
                    invalid(message)
                } else {
                    internal(message)
                }
            })
        }
        Ok(meta) => Ok(Some(meta)),
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
            ) =>
        {
            Ok(None)
        }
        Err(e) => Err(internal(format!(
            "cannot inspect {}: {e}; the listing is unjudged",
            path.display()
        ))),
    }
}

/// The RPMs under a directory, recursively: `*.rpm` except
/// debuginfo, debugsource, and source RPMs, as the script filters
/// them. The extension and the exclusions judge
/// case-insensitively. Sorted, so the audit order is stable.
///
/// The listing is complete or it is an error: a directory that
/// cannot be listed, an entry that cannot be read, a symlinked
/// directory (never followed, so whatever RPMs it holds are
/// unjudged), a dangling symlink (it may have named such a
/// directory), and a non-regular `*.rpm` entry all fail the
/// listing instead of returning the subset that could be read — a
/// soname audit over that subset could pass clean over RPMs it
/// never saw. A symlinked `*.rpm` file is listed: the audit reads
/// through the link, and a dangling one is a skipped input there.
/// A symlink to a regular non-RPM file holds no RPMs and is
/// judged.
pub fn rpms_in_dir(dir: &Path) -> Result<Vec<PathBuf>, GeectlError> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(current) = stack.pop() {
        let entries = std::fs::read_dir(&current)
            .map_err(|e| internal(format!("cannot list RPMs in {}: {e}", current.display())))?;
        for entry in entries {
            let entry = entry
                .map_err(|e| internal(format!("cannot list RPMs in {}: {e}", current.display())))?;
            let path = entry.path();
            let file_type = entry.file_type().map_err(|e| {
                internal(format!(
                    "cannot inspect {} while listing RPMs: {e}",
                    path.display()
                ))
            })?;
            let name = entry.file_name();
            let name = name.to_string_lossy().to_ascii_lowercase();
            let is_rpm = name.ends_with(".rpm")
                && !name.contains("debuginfo")
                && !name.contains("debugsource")
                && !name.ends_with(".src.rpm")
                && !name.ends_with(".nosrc.rpm");
            if file_type.is_dir() {
                stack.push(path);
            } else if is_rpm && (file_type.is_file() || file_type.is_symlink()) {
                out.push(path);
            } else if is_rpm {
                return Err(invalid(format!(
                    "{}: not a regular file; the RPM listing is unjudged",
                    path.display()
                )));
            } else if file_type.is_symlink() {
                match judged_metadata(&path)? {
                    Some(meta) if meta.is_dir() => {
                        return Err(invalid(format!(
                            "{}: symlinked directory is not followed; the RPM listing is unjudged",
                            path.display()
                        )));
                    }
                    Some(_) => {}
                    None => {
                        return Err(invalid(format!(
                            "{}: cannot inspect the symlink target; the RPM listing is unjudged",
                            path.display()
                        )));
                    }
                }
            }
        }
    }
    out.sort();
    Ok(out)
}

/// Lexically normalise a path: `.` components dropped, `..`
/// resolved against the preceding normal component without
/// touching the filesystem, so a `..` behind a nonexistent
/// component still moves the path where it names. A `..` with
/// nothing to pop stays on a relative path and drops at a
/// root.
fn lexical_normalise_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            std::path::Component::Prefix(prefix) => out.push(prefix.as_os_str()),
            std::path::Component::RootDir => out.push(std::path::MAIN_SEPARATOR.to_string()),
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                if matches!(
                    out.components().next_back(),
                    Some(std::path::Component::Normal(_))
                ) {
                    out.pop();
                } else if !out.has_root() {
                    out.push("..");
                }
            }
            std::path::Component::Normal(part) => out.push(part),
        }
    }
    out
}

/// Judge one `BUILD_ROOT` declaration value: one absolute path
/// with no whitespace, control characters, or `..` component,
/// optionally quoted with matching single or double quotes.
/// The path is returned lexically normalised, so repeats
/// spelled with a trailing slash or a `.` component are the
/// same declaration. `None` is malformed: a relative value
/// would resolve against the process working directory, not
/// the root, and a `..` could name a tree outside the root
/// through a component that does not exist.
fn parse_build_root_value(value: &str) -> Option<PathBuf> {
    let mut value = value.trim().trim_start_matches('\u{feff}').trim();
    if let Some(quote) = value.chars().next().filter(|c| matches!(c, '"' | '\'')) {
        value = value.strip_prefix(quote)?.strip_suffix(quote)?.trim();
        if value.contains(quote) {
            return None;
        }
    } else if value.ends_with(['"', '\'']) {
        return None;
    }
    if value.is_empty()
        || value
            .chars()
            .any(|character| character.is_whitespace() || character.is_control())
    {
        return None;
    }
    let path = Path::new(value);
    // The declaration names a Linux build root, so a leading
    // slash is absolute on every host: Path::is_absolute
    // follows host semantics and a Windows host reads a
    // slash-rooted value as relative. A native absolute
    // spelling (drive or UNC on Windows) is judged the same.
    if !(value.starts_with('/') || path.is_absolute())
        || path
            .components()
            .any(|component| component == std::path::Component::ParentDir)
    {
        return None;
    }
    Some(lexical_normalise_path(path))
}

/// The directory holding a build root's built RPMs: the `.build.log`
/// `BUILD_ROOT` when the log names one, the `.mount` tree for a
/// kvm root, else the root's own `.build.packages/RPMS`. Only an
/// anchored `Using BUILD_ROOT=` line declares the root; a mention
/// inside another line does not. The declaration must be one
/// absolute path with no `..` component (see
/// `parse_build_root_value`), and repeated declarations must
/// agree after normalisation: a malformed or ambiguous
/// declaration is an error, never a verbatim path or a first-wins
/// pick. The whole log is scanned, streamed line by line with
/// bounded memory, so a declaration anywhere in it is judged —
/// a reused or appended log naming a second root is ambiguous
/// however far in the second declaration sits, and a late
/// declaration decides like an early one. A declaration line
/// past the line bound is malformed; other overlong lines are
/// skipped whole. A log that exists but cannot be read is the
/// same error. A dangling `.build.log`, `img`, or `.mount`
/// symlink is an error, never an absent marker: each decides
/// which tree holds the RPMs, so an unjudgeable marker leaves
/// the choice unjudged. The log reads lossily, so a non-UTF-8
/// build log still yields its `BUILD_ROOT` line, and a byte
/// order mark before the first line does not hide it.
pub fn rpmdir_of(root: &Path) -> Result<PathBuf, GeectlError> {
    use std::io::{BufRead as _, BufReader};
    /// The longest log line judged whole: a declaration naming
    /// a longer path is malformed, any other longer line is
    /// drained and skipped.
    const BUILD_LOG_LINE_BYTES: usize = 8192;
    const ANCHOR: &[u8] = b"Using BUILD_ROOT=";
    let log_path = root.join(".build.log");
    if let Some(meta) = judged_metadata(&log_path)? {
        if !meta.is_file() {
            return Err(invalid(format!(
                "{}: not a regular file; the RPM listing is unjudged",
                log_path.display()
            )));
        }
        let file = File::open(&log_path).map_err(|e| {
            internal(format!(
                "cannot read build log {}: {e}; the RPM listing is unjudged",
                log_path.display()
            ))
        })?;
        let read_error = |e: std::io::Error| {
            internal(format!(
                "cannot read build log {}: {e}; the RPM listing is unjudged",
                log_path.display()
            ))
        };
        let mut reader = BufReader::new(file);
        let mut build_root: Option<PathBuf> = None;
        let mut first_line = true;
        let mut line = Vec::new();
        let mut chunk = Vec::new();
        loop {
            line.clear();
            let read = reader
                .by_ref()
                .take(BUILD_LOG_LINE_BYTES as u64 + 1)
                .read_until(b'\n', &mut line)
                .map_err(read_error)?;
            if read == 0 {
                break;
            }
            let complete = line.ends_with(b"\n");
            let mut text: &[u8] = &line;
            if first_line && text.starts_with(&[0xef, 0xbb, 0xbf]) {
                text = &text[3..];
            }
            first_line = false;
            if !complete && line.len() > BUILD_LOG_LINE_BYTES {
                // An overlong line: drain the rest of it before
                // judging, so the next line starts clean. A
                // declaration this long is malformed; any other
                // line is skipped whole.
                let declaration = text.starts_with(ANCHOR);
                loop {
                    chunk.clear();
                    let drained = reader
                        .by_ref()
                        .take(BUILD_LOG_LINE_BYTES as u64)
                        .read_until(b'\n', &mut chunk)
                        .map_err(read_error)?;
                    if drained == 0 || chunk.ends_with(b"\n") {
                        break;
                    }
                }
                if declaration {
                    return Err(invalid(format!(
                        "{}: malformed BUILD_ROOT declaration; the RPM listing is unjudged",
                        log_path.display()
                    )));
                }
                continue;
            }
            if let Some(value) = text.strip_prefix(ANCHOR) {
                if line.len() > BUILD_LOG_LINE_BYTES {
                    return Err(invalid(format!(
                        "{}: malformed BUILD_ROOT declaration; the RPM listing is unjudged",
                        log_path.display()
                    )));
                }
                let value = String::from_utf8_lossy(value);
                let Some(value) = parse_build_root_value(&value) else {
                    return Err(invalid(format!(
                        "{}: malformed BUILD_ROOT declaration; the RPM listing is unjudged",
                        log_path.display()
                    )));
                };
                match &build_root {
                    None => build_root = Some(value),
                    Some(existing) if *existing != value => {
                        return Err(invalid(format!(
                            "{}: ambiguous BUILD_ROOT declarations; \
                             the RPM listing is unjudged",
                            log_path.display()
                        )));
                    }
                    _ => {}
                }
            }
            if !complete {
                break;
            }
        }
        if let Some(build_root) = build_root {
            return Ok(build_root.join(".build.packages").join("RPMS"));
        }
    }
    let img = judged_metadata(&root.join("img"))?;
    let mount = judged_metadata(&root.join(".mount"))?;
    if img.is_some() && mount.is_some_and(|meta| meta.is_dir()) {
        return Ok(root.join(".mount").join(".build.packages").join("RPMS"));
    }
    Ok(root.join(".build.packages").join("RPMS"))
}

/// True when a directory is a build root: it carries a build log, a
/// packages tree, or an image. A marker that cannot be judged
/// — a dangling symlink, a stat failure — is an error, never an
/// absent marker: reading it as absent would scan the directory
/// itself and audit that subset as the whole.
pub fn is_build_root(dir: &Path) -> Result<bool, GeectlError> {
    for marker in [".build.log", ".build.packages", "img"] {
        if judged_metadata(&dir.join(marker))?.is_some() {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The canonical form of `path`, or the nearest existing
/// ancestor canonicalised with the remainder rejoined. A
/// symlink component is judged by its target even when the
/// target does not exist yet — a dangling link still names
/// where the path leads, so keeping its spelling would judge
/// an outside tree as inside. The joined target is resolved
/// as spelled, never lexically pre-normalised: a `..` after
/// a symlink component in the target pops that component's
/// target parent, not the link spelling, and only the
/// parent walk — judging each intermediate component as it
/// goes — may pop it. A `..` past a component that does not
/// exist yet pops that component the same way. `None` when
/// link resolution passes the depth bound (a cycle or an
/// overlong chain): the path names no tree a containment or
/// identity check may claim, so callers fail closed instead
/// of judging the lexical spelling.
pub(crate) fn canonicalize_or_absolute(path: &Path) -> Option<PathBuf> {
    fn resolve(path: &Path, depth: usize) -> Option<PathBuf> {
        if let Ok(canonical) = std::fs::canonicalize(path) {
            return Some(canonical);
        }
        if depth > 40 {
            return None;
        }
        if let Ok(meta) = std::fs::symlink_metadata(path)
            && meta.file_type().is_symlink()
            && let Ok(target) = std::fs::read_link(path)
        {
            let target = if target.is_absolute() {
                target
            } else {
                path.parent()
                    .map(|parent| parent.join(&target))
                    .unwrap_or(target)
            };
            return resolve(&target, depth + 1);
        }
        match path.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => {
                let mut base = resolve(parent, depth)?;
                match path.components().next_back() {
                    Some(std::path::Component::Normal(name)) => {
                        let joined = base.join(name);
                        // The appended component may itself be a
                        // link the parent walk never named (a
                        // `..` popped the missing component
                        // before it): judge it by its target.
                        if std::fs::symlink_metadata(&joined)
                            .is_ok_and(|meta| meta.file_type().is_symlink())
                        {
                            resolve(&joined, depth + 1)
                        } else {
                            Some(joined)
                        }
                    }
                    // A trailing `..` pops the resolved parent
                    // component — a missing component's
                    // spelling, or a link target's last
                    // component; at the filesystem root it
                    // stays there.
                    Some(std::path::Component::ParentDir) => {
                        base.pop();
                        Some(base)
                    }
                    _ => Some(base),
                }
            }
            _ => Some(
                std::path::absolute(path)
                    .map(|absolute| lexical_normalise_path(&absolute))
                    .unwrap_or_else(|_| path.to_path_buf()),
            ),
        }
    }
    resolve(path, 0)
}

/// True when the resolved RPMS directory sits inside the root
/// tree the root scan covers, judging symlinks by their
/// target (see [`canonicalize_or_absolute`]): a resolved
/// path that links out of the root is external even when its
/// name sits inside, the same root named through `..`
/// components is still itself, a `..` after a symlink
/// component or past a missing component cannot spell an
/// external tree as an inside one, and a link cycle or
/// overlong chain is never inside.
fn resolved_inside_root(root: &Path, dir: &Path) -> bool {
    let Some(resolved) = canonicalize_or_absolute(dir) else {
        return false;
    };
    let Ok(canonical_root) = std::fs::canonicalize(root) else {
        return resolved.starts_with(lexical_normalise_path(root));
    };
    resolved.starts_with(&canonical_root)
}

/// The directory to scan for a build root's RPMs: the resolved
/// RPMS dir when it is a directory holding RPMs, else the root
/// itself when the resolved dir sits inside the root. An osc
/// chroot root keeps its RPMs under `home/abuild/rpmbuild/RPMS`,
/// which the resolved dir does not name, so scanning the root is
/// what the replaced script's `find` did. An empty resolved dir
/// inside the root falls back the same way: a root reused across
/// build methods can hold its RPMs elsewhere while the resolved
/// dir sits empty. An external resolved dir — an external
/// `BUILD_ROOT` tree, or a resolved path linking out of the
/// root — that is absent, not a directory, or empty is an
/// error, never the fallback: the root scan cannot see the
/// external tree, so falling back would audit a stale root
/// subset as the whole. A dangling symlink at the resolved
/// path, a stat failure on it, and a listing that cannot be
/// read whole are errors the same way.
pub fn rpmdir_of_or_root(root: &Path) -> Result<PathBuf, GeectlError> {
    let dir = rpmdir_of(root)?;
    match judged_metadata(&dir)? {
        Some(meta) if meta.is_dir() && !rpms_in_dir(&dir)?.is_empty() => Ok(dir),
        _ if resolved_inside_root(root, &dir) => Ok(root.to_path_buf()),
        _ => Err(invalid(format!(
            "{}: resolved RPMS directory outside {} is absent, not a directory, \
             or empty; the RPM listing is unjudged",
            dir.display(),
            root.display()
        ))),
    }
}

/// The built RPMs of a build root — or, when the directory is no
/// build root, the RPMs of the directory itself. When the resolved
/// RPMS dir is absent, or not a directory holding RPMs, the root
/// itself is scanned instead. The listing is complete or an error
/// (see [`rpms_in_dir`]).
pub fn rpms_in_build_root(root: &Path) -> Result<Vec<PathBuf>, GeectlError> {
    if is_build_root(root)? {
        rpms_in_dir(&rpmdir_of_or_root(root)?)
    } else {
        rpms_in_dir(root)
    }
}

/// List one level of the build-roots tree for
/// [`newest_build_root`]: the real subdirectories, complete or an
/// error. A symlinked directory is unjudged — never followed, so a
/// root behind it would be silently dropped from the candidates
/// and an older root audited as the newest — and a dangling
/// symlink is the same refusal, never an absent level. A plain
/// file is not a directory level and is judged as holding no
/// roots. A missing base level is empty only when it is judged
/// absent; a dangling base symlink is unjudged, not no-roots.
fn build_root_subdirs(dir: &Path, missing_is_empty: bool) -> Result<Vec<PathBuf>, GeectlError> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e)
            if missing_is_empty
                && matches!(
                    e.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                ) =>
        {
            if judged_metadata(dir)?.is_none() {
                return Ok(Vec::new());
            }
            return Err(internal(format!(
                "cannot list build roots in {}: {e}",
                dir.display()
            )));
        }
        Err(e) => {
            return Err(internal(format!(
                "cannot list build roots in {}: {e}",
                dir.display()
            )));
        }
    };
    let mut out = Vec::new();
    for entry in entries {
        let entry = entry
            .map_err(|e| internal(format!("cannot list build roots in {}: {e}", dir.display())))?;
        let path = entry.path();
        let file_type = entry.file_type().map_err(|e| {
            internal(format!(
                "cannot inspect {} while listing build roots: {e}",
                path.display()
            ))
        })?;
        if file_type.is_dir() {
            out.push(path);
        } else if file_type.is_symlink() {
            match judged_metadata(&path)? {
                Some(meta) if meta.is_dir() => {
                    return Err(invalid(format!(
                        "{}: symlinked directory is not followed; the build-root listing is unjudged",
                        path.display()
                    )));
                }
                Some(_) => {}
                None => {
                    return Err(invalid(format!(
                        "{}: cannot inspect the symlink target; the build-root listing is unjudged",
                        path.display()
                    )));
                }
            }
        }
    }
    Ok(out)
}

/// The newest build root under a cache directory: the newest
/// `build-roots/<project>/<package>/<root>` by the modification
/// time of the directory holding its RPMs. A root with no RPMs to
/// check is not a candidate; an osc-shaped root resolves to the
/// root itself (see [`rpmdir_of_or_root`]). The candidate listing
/// is complete or an error: a level that cannot be listed, or a
/// candidate whose RPM listing or holding-directory time cannot
/// be read, is unjudged — picking another root instead would
/// audit a subset as if it were the newest whole.
pub fn newest_build_root(cache_dir: &Path) -> Result<Option<PathBuf>, GeectlError> {
    let base = cache_dir.join("build-roots");
    let mut candidates: Vec<PathBuf> = Vec::new();
    for project in build_root_subdirs(&base, true)? {
        for package in build_root_subdirs(&project, false)? {
            candidates.extend(build_root_subdirs(&package, false)?);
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
    let mut resolved: Vec<(PathBuf, std::time::SystemTime)> = Vec::new();
    for candidate in candidates {
        if walked {
            let dir = rpmdir_of_or_root(&candidate)?;
            let rpms = rpms_in_dir(&dir)?;
            if rpms.is_empty() {
                continue;
            }
            let mut holding_mtime: Option<std::time::SystemTime> = None;
            for rpm in &rpms {
                let parent = rpm.parent().ok_or_else(|| {
                    internal(format!(
                        "cannot order build root {}: {} has no holding directory",
                        candidate.display(),
                        rpm.display()
                    ))
                })?;
                let modified = std::fs::metadata(parent)
                    .and_then(|metadata| metadata.modified())
                    .map_err(|e| {
                        internal(format!(
                            "cannot read the modification time of {} while ordering build roots: {e}",
                            parent.display()
                        ))
                    })?;
                holding_mtime = Some(holding_mtime.map_or(modified, |best| best.max(modified)));
            }
            if let Some(mtime) = holding_mtime {
                resolved.push((dir, mtime));
            }
        } else {
            // The synthetic base fallback: a judged absent or
            // not-a-directory RPMS path yields no root, but a
            // dangling symlink or a stat failure there is
            // unjudged, never no-roots.
            let dir = rpmdir_of(&candidate)?;
            if judged_metadata(&dir)?.is_some_and(|meta| meta.is_dir()) {
                let modified = std::fs::metadata(&dir)
                    .and_then(|metadata| metadata.modified())
                    .map_err(|e| {
                        internal(format!(
                            "cannot read the modification time of {} while ordering build roots: {e}",
                            dir.display()
                        ))
                    })?;
                resolved.push((dir, modified));
            }
        }
    }
    resolved.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    Ok(resolved.into_iter().next().map(|(dir, _)| dir))
}

/// Header value types the test builders write.
#[cfg(test)]
const TYPE_INT16: u32 = 3;
#[cfg(test)]
const TYPE_INT32: u32 = 4;
#[cfg(test)]
const TYPE_STRING: u32 = 6;
#[cfg(test)]
const TYPE_STRING_ARRAY: u32 = 8;
#[cfg(test)]
const TYPE_I18NSTRING: u32 = 9;

/// One header index entry: tag, type, offset into the store, count.
///
/// Test-only: the builders below assemble headers by hand.
#[cfg(test)]
struct HeaderEntry {
    tag: u32,
    typ: u32,
    offset: u32,
    count: u32,
}

/// Build a minimal RPM file in memory: a lead, an empty
/// signature header, and a main header carrying the tags the
/// audit reads. The payload is a few zero bytes; the parser
/// never reads it.
///
/// Test-only: the CLI tests reuse it for end-to-end fixtures.
#[cfg(test)]
pub(crate) fn build_rpm(name: &str, provides: &[&str], files: &[(&str, u16, &str)]) -> Vec<u8> {
    let full: Vec<(&str, u16, u32, &str, &str, &str)> = files
        .iter()
        .map(|(path, mode, target)| (*path, *mode, 0, *target, "root", "root"))
        .collect();
    build_rpm_impl(name, provides, &full, false, true, None, None)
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
    let full: Vec<(&str, u16, u32, &str, &str, &str)> = files
        .iter()
        .map(|(path, mode, target)| (*path, *mode, 0, *target, "root", "root"))
        .collect();
    build_rpm_impl(name, provides, &full, true, true, None, None)
}

/// Build a minimal RPM file in memory carrying file flags: a lead,
/// an empty signature header, and a main header carrying the tags
/// the audit reads plus the flags. Every file is owned by
/// root:root; the tuple is path, mode, flags, link target.
///
/// Test-only: the install-conflict CLI tests reuse it for
/// end-to-end fixtures.
#[cfg(test)]
pub(crate) fn build_rpm_with_flags(
    name: &str,
    provides: &[&str],
    files: &[(&str, u16, u32, &str)],
) -> Vec<u8> {
    let full: Vec<(&str, u16, u32, &str, &str, &str)> = files
        .iter()
        .map(|(path, mode, flag, target)| (*path, *mode, *flag, *target, "root", "root"))
        .collect();
    build_rpm_impl(name, provides, &full, false, true, None, None)
}

/// The identity tags a test RPM header carries beside the
/// name: arch, epoch, version, release, and the sourcerpm
/// filename, each optional the way a real header's are.
///
/// Test-only: the merged-repo tests reuse it for candidate
/// fixtures.
#[cfg(test)]
pub(crate) struct RpmIdentity<'a> {
    pub arch: &'a str,
    pub epoch: Option<u32>,
    pub version: &'a str,
    pub release: &'a str,
    pub source_rpm: Option<&'a str>,
}

/// Build a minimal RPM carrying the identity tags and per-file
/// digests beside the file list: the merged-repo candidate
/// cross-check reads those. The file tuple is path, mode,
/// flags, link target, digest.
///
/// Test-only: the merged-repo tests reuse it for candidate
/// fixtures.
#[cfg(test)]
pub(crate) fn build_rpm_with_identity(
    name: &str,
    identity: &RpmIdentity<'_>,
    provides: &[&str],
    files: &[(&str, u16, u32, &str, &str)],
) -> Vec<u8> {
    let full: Vec<(&str, u16, u32, &str, &str, &str)> = files
        .iter()
        .map(|(path, mode, flag, target, _digest)| (*path, *mode, *flag, *target, "root", "root"))
        .collect();
    let digests: Vec<String> = files
        .iter()
        .map(|(_path, _mode, _flag, _target, digest)| (*digest).to_string())
        .collect();
    build_rpm_impl(
        name,
        provides,
        &full,
        false,
        true,
        Some(identity),
        Some(digests),
    )
}

/// Build a minimal RPM with no file-list tags at all: only the
/// name and the provides. Real rpmbuild output omits the tags for
/// a package that ships no files.
#[cfg(test)]
pub(crate) fn build_rpm_without_file_tags(name: &str, provides: &[&str]) -> Vec<u8> {
    build_rpm_impl(name, provides, &[], false, false, None, None)
}

#[cfg(test)]
fn build_rpm_impl(
    name: &str,
    provides: &[&str],
    files: &[(&str, u16, u32, &str, &str, &str)],
    signed: bool,
    file_tags: bool,
    identity: Option<&RpmIdentity<'_>>,
    digests: Option<Vec<String>>,
) -> Vec<u8> {
    let mut dirnames: Vec<String> = Vec::new();
    let mut basenames: Vec<String> = Vec::new();
    let mut dirindexes: Vec<i32> = Vec::new();
    let mut modes: Vec<i16> = Vec::new();
    let mut flags: Vec<i32> = Vec::new();
    let mut linktos: Vec<String> = Vec::new();
    let mut usernames: Vec<String> = Vec::new();
    let mut groupnames: Vec<String> = Vec::new();
    for (path, mode, flag, target, owner, group) in files {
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
        flags.push(*flag as i32);
        linktos.push((*target).to_string());
        usernames.push((*owner).to_string());
        groupnames.push((*group).to_string());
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
        put_i32_array(&mut store, &mut entries, TAG_FILEFLAGS, &flags);
        put_string_array(&mut store, &mut entries, TAG_FILELINKTOS, &linktos);
        put_string_array(&mut store, &mut entries, TAG_FILEUSERNAME, &usernames);
        put_string_array(&mut store, &mut entries, TAG_FILEGROUPNAME, &groupnames);
        if let Some(digests) = &digests {
            put_string_array(&mut store, &mut entries, TAG_FILEDIGESTS, digests);
        }
    }
    if let Some(identity) = identity {
        put_string(&mut store, &mut entries, TAG_ARCH, identity.arch);
        put_string(&mut store, &mut entries, TAG_VERSION, identity.version);
        put_string(&mut store, &mut entries, TAG_RELEASE, identity.release);
        if let Some(source_rpm) = identity.source_rpm {
            put_string(&mut store, &mut entries, TAG_SOURCERPM, source_rpm);
        }
        if let Some(epoch) = identity.epoch {
            put_i32_array(&mut store, &mut entries, TAG_EPOCH, &[epoch as i32]);
        }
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
        crate::env::temp_dir().join(format!("geectl-soname-test-{}-{n}", std::process::id()))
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

    /// One legacy newc cpio entry: the 110-byte header, the
    /// NUL-terminated name padded to four bytes, then the content
    /// padded the same way.
    fn legacy_cpio_entry(name: &str, content: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"070701");
        for field in [
            1,
            0o100644,
            0,
            0,
            1,
            0,
            content.len() as u32,
            0,
            0,
            0,
            0,
            name.len() as u32 + 1,
            0,
        ] {
            out.extend_from_slice(format!("{field:08x}").as_bytes());
        }
        out.extend_from_slice(name.as_bytes());
        out.push(0);
        while out.len() % 4 != 0 {
            out.push(0);
        }
        out.extend_from_slice(content);
        while out.len() % 4 != 0 {
            out.push(0);
        }
        out
    }

    /// Header entries for the payload claim scan, from name and
    /// payload size pairs, the size judged in both formats.
    fn header_entries(entries: &[(&str, Option<u64>)]) -> Vec<RpmPayloadEntry> {
        entries
            .iter()
            .map(|(name, size)| RpmPayloadEntry {
                name: (*name).to_string(),
                size: *size,
            })
            .collect()
    }

    /// Layout of the fixture RPMs from `build_rpm`: a 96-byte lead,
    /// an empty signature header (16-byte intro, no entries, no
    /// store), then the main header — 16-byte intro, ten 16-byte
    /// entries, then the store. Entry order: NAME, PROVIDENAME,
    /// BASENAMES, DIRNAMES, DIRINDEXES, FILEMODES, FILEFLAGS,
    /// FILELINKTOS, FILEUSERNAME, FILEGROUPNAME.
    const MAIN_INTRO: usize = 96 + 16;
    const MAIN_INDEX: usize = MAIN_INTRO + 16;
    const MAIN_STORE: usize = MAIN_INDEX + 10 * 16;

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

    /// Patch one main-header index entry's count, finding the entry
    /// by tag instead of assuming the builder's entry order.
    fn patch_entry_count(bytes: &mut [u8], tag: u32, new_count: u32) {
        let nindex = read_u32(bytes, MAIN_INTRO + 8) as usize;
        for index in 0..nindex {
            let start = MAIN_INDEX + index * 16;
            if read_u32(bytes, start) == tag {
                patch_u32(bytes, start + 12, new_count);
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
        assert_eq!(package.files[0].mode, REGULAR);
        assert_eq!(package.files[0].flags, 0);
        assert_eq!(package.files[0].owner, "root");
        assert_eq!(package.files[0].group, "root");
        assert_eq!(package.files[1].path, "/usr/lib64/libmupdf.so.28");
        assert!(package.files[1].is_symlink);
        assert_eq!(package.files[1].mode, SYMLINK);
        assert_eq!(package.files[1].link_target, "libmupdf.so.28.1");
    }

    #[test]
    fn rpm_round_trip_reads_identity_and_digests() {
        let bytes = build_rpm_with_identity(
            "bash",
            &RpmIdentity {
                arch: "x86_64",
                epoch: Some(2),
                version: "5.3.21",
                release: "1.1",
                source_rpm: Some("bash-5.3.21-1.1.src.rpm"),
            },
            &["bash = 5.3.21-1.1"],
            &[
                ("/bin/bash", REGULAR, 0, "", "abc123"),
                ("/etc/bash_completion.d", DIRECTORY, 0, "", ""),
            ],
        );
        let package = read_bytes(&bytes).unwrap();
        assert_eq!(package.arch.as_deref(), Some("x86_64"));
        assert_eq!(package.epoch.as_deref(), Some("2"));
        assert_eq!(package.version.as_deref(), Some("5.3.21"));
        assert_eq!(package.release.as_deref(), Some("1.1"));
        assert_eq!(
            package.source_rpm.as_deref(),
            Some("bash-5.3.21-1.1.src.rpm")
        );
        assert_eq!(package.files[0].digest.as_deref(), Some("abc123"));
        // An empty recorded digest (directories, symlinks) is
        // no digest, never an empty-string digest.
        assert_eq!(package.files[1].digest, None);
        // A header without the identity tags reads them absent.
        let plain = round_trip("bash", &[], &[("/bin/bash", REGULAR, "")]);
        assert_eq!(plain.arch, None);
        assert_eq!(plain.epoch, None);
        assert_eq!(plain.version, None);
        assert_eq!(plain.release, None);
        assert_eq!(plain.source_rpm, None);
        assert_eq!(plain.files[0].digest, None);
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
    fn read_rpm_open_failure_is_an_internal_error() {
        // A file that cannot be opened is the local disk, not
        // the input — a missing file must not read as an invalid
        // RPM, or the caller rewraps it as a server error ("retry
        // later") for a failure no retry fixes.
        let dir = test_dir();
        std::fs::create_dir_all(&dir).unwrap();
        let error = read_rpm(&dir.join("missing.rpm")).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InternalError);
        assert!(error.to_string().contains("cannot read"), "got: {error}");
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
        assert!(
            error
                .to_string()
                .contains("implausible RPM main header size")
        );
    }

    #[test]
    fn read_rpm_refuses_a_main_header_size_past_the_total_cap() {
        // 17 MiB passes the per-header cap (64 MiB) but breaks
        // the 16 MiB total across the lead and both headers.
        let mut bytes = build_rpm("libfoo1", &["libfoo.so.1"], &[]);
        patch_u32(&mut bytes, MAIN_INTRO + 12, 17 * 1024 * 1024);
        let error = read_bytes(&bytes).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
        assert!(error.to_string().contains("exceed 16 MiB"), "got: {error}");
    }

    #[test]
    fn read_rpm_refuses_a_signature_header_size_past_the_total_cap() {
        // The cap is total, not main-only: a 17 MiB signature
        // header is refused before anything is allocated for it.
        // The signature intro sits at offset 96, after the lead.
        let mut bytes = build_rpm("libfoo1", &["libfoo.so.1"], &[]);
        patch_u32(&mut bytes, 96 + 12, 17 * 1024 * 1024);
        let error = read_bytes(&bytes).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
        assert!(error.to_string().contains("exceed 16 MiB"), "got: {error}");
    }

    #[test]
    fn read_rpm_refuses_a_header_with_the_wrong_version_byte() {
        // The version byte is the last byte of the header magic:
        // anything but 1 is not an RPM header.
        let mut bytes = build_rpm("libfoo1", &["libfoo.so.1"], &[]);
        bytes[MAIN_INTRO + 3] = 2;
        let error = read_bytes(&bytes).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
        assert!(error.to_string().contains("bad RPM main header magic"));
    }

    #[test]
    fn read_rpm_refuses_a_truncated_main_header_store() {
        // Cut the last byte of the main store: the 8 trailing
        // payload bytes do not count, so the cut must land in
        // the store itself.
        let mut bytes = build_rpm(
            "libfoo1",
            &["libfoo.so.1"],
            &[("/usr/lib64/libfoo.so.1", REGULAR, "")],
        );
        let hsize = read_u32(&bytes, MAIN_INTRO + 12) as usize;
        bytes.truncate(MAIN_STORE + hsize - 1);
        let error = read_bytes(&bytes).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
        assert!(
            error
                .to_string()
                .contains("truncated RPM main header store")
        );
    }

    #[test]
    fn read_rpm_refuses_an_unterminated_file_list_string() {
        // The last byte of the main store is the NUL ending the
        // final group name: overwrite it, and the string array
        // has no terminator to stop at.
        let mut bytes = build_rpm(
            "libfoo1",
            &["libfoo.so.1"],
            &[("/usr/lib64/libfoo.so.1", REGULAR, "")],
        );
        let hsize = read_u32(&bytes, MAIN_INTRO + 12) as usize;
        bytes[MAIN_STORE + hsize - 1] = b'x';
        let error = read_bytes(&bytes).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
        assert!(
            error.to_string().contains("present but unparsable"),
            "got: {error}"
        );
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
    fn read_rpm_survives_a_provides_count_the_store_cannot_satisfy() {
        // A PROVIDENAME count the store cannot satisfy — fewer
        // NUL-terminated strings than the count claims — degrades
        // to no provides too, not just a count larger than the
        // store: the crate validates string arrays eagerly and
        // would refuse the whole header on it.
        let mut bytes = build_rpm("libfoo1", &["libfoo.so.1"], &[]);
        patch_u32(&mut bytes, MAIN_INDEX + 16 + 12, 3);
        let package = read_bytes(&bytes).unwrap();
        assert!(package.sonames.is_empty());
    }

    #[test]
    fn read_rpm_refuses_a_file_list_count_past_the_store() {
        // A BASENAMES count the store cannot satisfy refuses in
        // the pre-pass claim validation, before the crate
        // reserves the claimed array: the count is under the
        // million-value bound, so only the claim check catches
        // it. PROVIDENAME degrades instead (see
        // read_rpm_survives_a_provides_count_larger_than_the_store);
        // the file list never does.
        let mut bytes = build_rpm(
            "libfoo1",
            &["libfoo.so.1"],
            &[("/usr/lib64/libfoo.so.1", REGULAR, "")],
        );
        patch_entry_count(&mut bytes, TAG_BASENAMES, 500_000);
        let error = read_bytes(&bytes).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
        assert!(
            error.to_string().contains("claims past its data section"),
            "got: {error}"
        );
    }

    /// One synthetic header: `(tag, kind, offset, count)` entries
    /// over a zeroed data section.
    fn claim_header(entries: &[(u32, u32, u32, u32)], data: usize) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&[0x8e, 0xad, 0xe8, 1, 0, 0, 0, 0]);
        out.extend_from_slice(&(entries.len() as u32).to_be_bytes());
        out.extend_from_slice(&(data as u32).to_be_bytes());
        for (tag, kind, offset, count) in entries {
            out.extend_from_slice(&tag.to_be_bytes());
            out.extend_from_slice(&kind.to_be_bytes());
            out.extend_from_slice(&offset.to_be_bytes());
            out.extend_from_slice(&count.to_be_bytes());
        }
        out.resize(out.len() + data, 0);
        out
    }

    /// RPM bytes carrying `signature` and an empty main header.
    fn claim_rpm_bytes(signature: Vec<u8>) -> Vec<u8> {
        let mut bytes = vec![0u8; 96];
        bytes[..4].copy_from_slice(&RPM_LEAD_MAGIC);
        bytes.extend(signature);
        while !bytes.len().is_multiple_of(8) {
            bytes.push(0);
        }
        bytes.extend(claim_header(&[], 0));
        bytes
    }

    #[test]
    fn aggregate_and_string_header_claims_are_bounded() {
        // Aliased entries each retain a parsed copy, so claimed
        // parsed size aggregates across entries; string-array
        // counts and offsets into an empty data section are
        // bounded before parse too. The bounds are a consumer's
        // (64 MiB headers, 8192 payload files); the validation
        // is the shared leaf's.
        let bounds = RpmClaimBounds {
            max_header_bytes: 64 * 1024 * 1024,
            max_claimed_parsed_bytes: 64 * 1024 * 1024,
            max_payload_files: 8192,
        };
        // 1000 int64 entries aliasing one 128 KiB region claim
        // 128 MiB parsed in aggregate.
        let aliased = claim_rpm_bytes(claim_header(&vec![(1, 5, 0, 16_384); 1000], 128 * 1024));
        let error = validate_rpm_header_claims(&aliased, &bounds).unwrap_err();
        assert!(error.to_string().contains("aggregate"), "{error}");
        // The streaming pre-pass judges the same aggregate with
        // geectl's bounds: the header fits the total cap, the
        // aliased claim does not fit the aggregate bound.
        let error = read_bytes(&aliased).unwrap_err();
        assert!(error.to_string().contains("in aggregate"), "got: {error}");
        // Aliased string entries claim a retained copy each
        // too: 1000 entries over one 128 KiB string aggregate
        // past the bound, where a slots-only weighting passes.
        let mut header = claim_header(&vec![(1, 8, 0, 1); 1000], 128 * 1024);
        let data_start = 16 + 1000 * 16;
        for byte in &mut header[data_start..] {
            *byte = b'x';
        }
        header[data_start + 128 * 1024 - 1] = 0;
        let aliased_strings = claim_rpm_bytes(header);
        let error = validate_rpm_header_claims(&aliased_strings, &bounds).unwrap_err();
        assert!(error.to_string().contains("aggregate"), "{error}");
        // I18N string count past the data section.
        let i18n = claim_rpm_bytes(claim_header(&[(1, 9, 0, u32::MAX)], 16));
        assert!(validate_rpm_header_claims(&i18n, &bounds).is_err());
        // String offset into an empty data section.
        let empty = claim_rpm_bytes(claim_header(&[(1, 6, 100, 1)], 0));
        assert!(validate_rpm_header_claims(&empty, &bounds).is_err());
        // A negative entry offset refuses as outside the store,
        // the signed verdict `scan_index` gives; it never wraps
        // to a huge positive offset.
        let negative = claim_rpm_bytes(claim_header(&[(1, 4, u32::MAX, 1)], 16));
        assert_eq!(
            validate_rpm_header_claims(&negative, &bounds).unwrap_err(),
            RpmClaimError::EntryOffsetOutsideStore { tag: 1 }
        );
        // A per-file array past the payload-file bound, sized to
        // fit its data section so only the file bound catches it.
        let mut bytes = vec![0u8; 96];
        bytes[..4].copy_from_slice(&RPM_LEAD_MAGIC);
        bytes.extend(claim_header(&[], 0));
        while !bytes.len().is_multiple_of(8) {
            bytes.push(0);
        }
        bytes.extend(claim_header(&[(TAG_BASENAMES, 8, 0, 8193)], 16_384));
        let error = validate_rpm_header_claims(&bytes, &bounds).unwrap_err();
        assert!(error.to_string().contains("8193 payload files"), "{error}");
    }

    #[test]
    fn legit_large_store_string_entries_fit_the_aggregate_bound() {
        // A kernel/texlive-class header: a multi-MiB store with
        // dozens of string entries at sequential offsets. Each
        // entry retains only its own strings, so the aggregate
        // claimed parsed size is near the store size, not the
        // store remainder summed per entry.
        let bounds = RpmClaimBounds {
            max_header_bytes: 16 * 1024 * 1024,
            max_claimed_parsed_bytes: 64 * 1024 * 1024,
            max_payload_files: 1_000_000,
        };
        let store = 4 * 1024 * 1024usize;
        let entries: Vec<(u32, u32, u32, u32)> =
            (0..35u32).map(|i| (2000 + i, 8, i * 100_000, 10)).collect();
        let mut header = claim_header(&entries, store);
        // Real strings, not a zeroed store: each entry's ten
        // strings fill its 100,000-byte slice, so the aggregate
        // is near the store size.
        let data_start = 16 + entries.len() * 16;
        for byte in &mut header[data_start..] {
            *byte = b'x';
        }
        for i in 0..35usize {
            for j in 0..10usize {
                header[data_start + i * 100_000 + (j + 1) * 10_000 - 1] = 0;
            }
        }
        let bytes = claim_rpm_bytes(header);
        validate_rpm_header_claims(&bytes, &bounds)
            .expect("legit large store fits the aggregate bound");
        // The streaming pre-pass judges the same header clean.
        let error = read_bytes(&bytes).expect_err("synthetic header is not a real package");
        assert!(
            !error.to_string().contains("in aggregate"),
            "streaming pre-pass refused on aggregate: {error}"
        );
    }

    #[test]
    fn trailer_prefixed_entry_name_is_not_the_trailer() {
        // Only the exact trailer name ends the claim scan: an
        // entry merely starting with it is a regular entry whose
        // claimed size is bounded like any other, never a scan
        // exit that leaves its claim (and every later entry's)
        // unvalidated. Scanned bytes report on every exit.
        fn newc(name: &str, claimed: u32, content: &[u8]) -> Vec<u8> {
            let mut out = Vec::new();
            out.extend_from_slice(b"070701");
            for field in [
                1,
                0o100644,
                0,
                0,
                1,
                0,
                claimed,
                0,
                0,
                0,
                0,
                name.len() as u32 + 1,
                0,
            ] {
                out.extend_from_slice(format!("{field:08x}").as_bytes());
            }
            out.extend_from_slice(name.as_bytes());
            out.push(0);
            while out.len() % 4 != 0 {
                out.push(0);
            }
            out.extend_from_slice(content);
            while out.len() % 4 != 0 {
                out.push(0);
            }
            out
        }
        let bounds = RpmPayloadClaimBounds {
            max_payload_bytes: 512 * 1024 * 1024,
            max_path_bytes: 4096,
        };
        let mut payload = newc("TRAILER!!!evil", 0x4000_0000, b"hi");
        payload.extend(newc("TRAILER!!!", 0, &[]));
        let (scanned, result) = validate_rpm_payload_claims(
            &payload,
            0,
            rpm::CompressionType::None,
            &header_entries(&[("TRAILER!!!evil", Some(2))]),
            &bounds,
        );
        let error = result.unwrap_err();
        assert_eq!(
            error,
            RpmClaimError::PayloadEntrySizeMismatch {
                claimed: 0x4000_0000,
                expected: 2,
            }
        );
        assert!(scanned > 0, "the refused scan still reports its work");
        // The exact trailer still ends the scan, and a regular
        // entry before it scans clean.
        let mut payload = newc("./usr/share/doc/readme", 2, b"hi");
        payload.extend(newc("TRAILER!!!", 0, &[]));
        let (_, result) = validate_rpm_payload_claims(
            &payload,
            0,
            rpm::CompressionType::None,
            &header_entries(&[("/usr/share/doc/readme", Some(2))]),
            &bounds,
        );
        result.expect("exact trailer ends the scan");
    }

    #[test]
    fn payload_claim_scan_covers_stripped_compressed_and_truncated() {
        let bounds = RpmPayloadClaimBounds {
            max_payload_bytes: 1024 * 1024,
            max_path_bytes: 4096,
        };
        // Stripped entries: index, padding, header-sized
        // content; the all-ones index is the trailer.
        let mut stripped = Vec::new();
        stripped.extend_from_slice(b"07070X00000000");
        stripped.extend_from_slice(&[0, 0]);
        stripped.extend_from_slice(b"hi");
        stripped.extend_from_slice(&[0, 0]);
        stripped.extend_from_slice(b"07070Xffffffff");
        stripped.extend_from_slice(&[0, 0]);
        let (_, result) = validate_rpm_payload_claims(
            &stripped,
            0,
            rpm::CompressionType::None,
            &header_entries(&[("a", Some(2))]),
            &bounds,
        );
        result.expect("stripped payload scans clean");
        // A stripped index past the header entries refuses.
        let mut past = stripped.clone();
        past[6..14].copy_from_slice(b"00000005");
        let (_, result) = validate_rpm_payload_claims(
            &past,
            0,
            rpm::CompressionType::None,
            &header_entries(&[("a", Some(2))]),
            &bounds,
        );
        assert!(result.is_err());
        // Compressed payloads scan through the decompressor.
        use std::io::Write as _;
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        encoder.write_all(&stripped).unwrap();
        let gzipped = encoder.finish().unwrap();
        let (_, result) = validate_rpm_payload_claims(
            &gzipped,
            0,
            rpm::CompressionType::Gzip,
            &header_entries(&[("a", Some(2))]),
            &bounds,
        );
        result.expect("gzip payload scans clean");
        // EOF before the trailer is truncated, never a pass:
        // empty, partial magic, and entries without a trailer.
        for truncated in [&[][..], b"0707", &stripped[..20]] {
            let (_, result) = validate_rpm_payload_claims(
                truncated,
                0,
                rpm::CompressionType::None,
                &header_entries(&[("a", Some(2))]),
                &bounds,
            );
            let error = result.unwrap_err();
            assert!(
                error.to_string().contains("before its cpio trailer"),
                "{error}"
            );
        }
        // An early trailer is truncated, never complete; a
        // duplicate stripped index and a stripped index naming
        // an absent (ghost) entry refuse.
        let (_, result) = validate_rpm_payload_claims(
            &stripped[20..],
            0,
            rpm::CompressionType::None,
            &header_entries(&[("a", Some(2)), ("b", Some(2)), ("c", Some(2))]),
            &bounds,
        );
        assert!(result.unwrap_err().to_string().contains("trailer"));
        let mut duplicate = stripped[..20].to_vec();
        duplicate.extend_from_slice(&stripped[..20]);
        duplicate.extend_from_slice(&stripped[20..]);
        let (_, result) = validate_rpm_payload_claims(
            &duplicate,
            0,
            rpm::CompressionType::None,
            &header_entries(&[("a", Some(2)), ("b", Some(2))]),
            &bounds,
        );
        assert!(result.unwrap_err().to_string().contains("repeats"));
        let (_, result) = validate_rpm_payload_claims(
            &stripped,
            0,
            rpm::CompressionType::None,
            &header_entries(&[("a", None)]),
            &bounds,
        );
        assert!(result.is_err());
        // Every decompressor scans, not only gzip.
        let mut bz = bzip2::write::BzEncoder::new(Vec::new(), bzip2::Compression::fast());
        bz.write_all(&stripped).unwrap();
        let (_, result) = validate_rpm_payload_claims(
            &bz.finish().unwrap(),
            0,
            rpm::CompressionType::Bzip2,
            &header_entries(&[("a", Some(2))]),
            &bounds,
        );
        result.expect("bzip2 payload scans clean");
        let mut xz = liblzma::write::XzEncoder::new(Vec::new(), 1);
        xz.write_all(&stripped).unwrap();
        let (_, result) = validate_rpm_payload_claims(
            &xz.finish().unwrap(),
            0,
            rpm::CompressionType::Xz,
            &header_entries(&[("a", Some(2))]),
            &bounds,
        );
        result.expect("xz payload scans clean");
        let zstd = zstd::encode_all(&stripped[..], 1).unwrap();
        let (_, result) = validate_rpm_payload_claims(
            &zstd,
            0,
            rpm::CompressionType::Zstd,
            &header_entries(&[("a", Some(2))]),
            &bounds,
        );
        result.expect("zstd payload scans clean");
        // Legacy shape carries the same pins: an early legacy
        // trailer refuses, and absurd bounds over a legacy
        // payload saturate (the name-bound arithmetic lives in
        // the legacy branch).
        fn legacy(name: &str, content: &[u8]) -> Vec<u8> {
            let mut out = Vec::new();
            out.extend_from_slice(b"070701");
            for field in [
                1,
                0o100644,
                0,
                0,
                1,
                0,
                content.len() as u32,
                0,
                0,
                0,
                0,
                name.len() as u32 + 1,
                0,
            ] {
                out.extend_from_slice(format!("{field:08x}").as_bytes());
            }
            out.extend_from_slice(name.as_bytes());
            out.push(0);
            while out.len() % 4 != 0 {
                out.push(0);
            }
            out.extend_from_slice(content);
            while out.len() % 4 != 0 {
                out.push(0);
            }
            out
        }
        let mut legacy_payload = legacy("./usr/share/doc/readme", b"hi");
        legacy_payload.extend(legacy("TRAILER!!!", &[]));
        let (_, result) = validate_rpm_payload_claims(
            &legacy_payload,
            0,
            rpm::CompressionType::None,
            &header_entries(&[("/usr/share/doc/readme", Some(2)), ("b", Some(2))]),
            &bounds,
        );
        assert!(result.unwrap_err().to_string().contains("trailer"));
        // Absurd consumer bounds saturate, never overflow.
        let absurd = RpmPayloadClaimBounds {
            max_payload_bytes: u64::MAX,
            max_path_bytes: u64::MAX,
        };
        let (_, result) = validate_rpm_payload_claims(
            &stripped,
            0,
            rpm::CompressionType::None,
            &header_entries(&[("a", Some(2))]),
            &absurd,
        );
        result.expect("absurd bounds do not overflow");
        let (_, result) = validate_rpm_payload_claims(
            &legacy_payload,
            0,
            rpm::CompressionType::None,
            &header_entries(&[("/usr/share/doc/readme", Some(2))]),
            &absurd,
        );
        result.expect("absurd bounds over legacy payload do not overflow");
        // Per-file tags beyond the classic file list carry the
        // payload-file bound too (FILENAMES 5000 here).
        let bounds = RpmClaimBounds {
            max_header_bytes: 64 * 1024 * 1024,
            max_claimed_parsed_bytes: 64 * 1024 * 1024,
            max_payload_files: 8192,
        };
        let mut bytes = vec![0u8; 96];
        bytes[..4].copy_from_slice(&RPM_LEAD_MAGIC);
        bytes.extend(claim_header(&[], 0));
        while !bytes.len().is_multiple_of(8) {
            bytes.push(0);
        }
        bytes.extend(claim_header(&[(5000, 8, 0, 8193)], 16_384));
        let error = validate_rpm_header_claims(&bytes, &bounds).unwrap_err();
        assert!(error.to_string().contains("8193 payload files"), "{error}");
    }

    #[test]
    fn truncated_header_claim_fitting_the_bound_is_not_over_bound() {
        // A header claiming 1 KiB with only 200 bytes present
        // under a 64 MiB bound is truncated, not over the bound:
        // the short-input verdict must not print the configured
        // limit as if the claim exceeded it. Both headers judge
        // the same way.
        let bounds = RpmClaimBounds {
            max_header_bytes: 64 * 1024 * 1024,
            max_claimed_parsed_bytes: 64 * 1024 * 1024,
            max_payload_files: 8192,
        };
        let mut signature = vec![0u8; 96];
        signature[..4].copy_from_slice(&RPM_LEAD_MAGIC);
        signature.extend(claim_header(&[], 1008));
        signature.truncate(96 + 200);
        let mut main = vec![0u8; 96];
        main[..4].copy_from_slice(&RPM_LEAD_MAGIC);
        main.extend(claim_header(&[], 0));
        main.extend(claim_header(&[], 1008));
        main.truncate(96 + 16 + 200);
        for bytes in [signature, main] {
            let error = validate_rpm_header_claims(&bytes, &bounds).unwrap_err();
            assert_eq!(
                error,
                RpmClaimError::HeaderTruncated {
                    claimed: 1024,
                    available: 200
                }
            );
            assert!(
                error
                    .to_string()
                    .contains("claims 1024 bytes, but only 200 bytes are present"),
                "{error}"
            );
            assert!(!error.to_string().contains("67108864"), "{error}");
        }
        // A claim past the configured bound still reports the
        // bound, whether the input carries it or not.
        let tight = RpmClaimBounds {
            max_header_bytes: 512,
            ..bounds
        };
        let full = claim_rpm_bytes(claim_header(&[], 1008));
        let error = validate_rpm_header_claims(&full, &tight).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("1024 bytes, over the 512-byte bound"),
            "{error}"
        );
        let mut short = full;
        short.truncate(96 + 200);
        let error = validate_rpm_header_claims(&short, &tight).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("1024 bytes, over the 512-byte bound"),
            "{error}"
        );
    }

    #[test]
    fn payload_eof_inside_an_entry_is_truncated_not_unreadable() {
        // EOF inside an entry — stripped index, legacy header,
        // legacy name — is the same truncated verdict as EOF
        // inside the magic, never unreadable. Content cut short
        // is entry-past-end in both shapes, compressed or not.
        let bounds = RpmPayloadClaimBounds {
            max_payload_bytes: 1024 * 1024,
            max_path_bytes: 4096,
        };
        fn legacy(name: &str, content: &[u8]) -> Vec<u8> {
            let mut out = Vec::new();
            out.extend_from_slice(b"070701");
            for field in [
                1,
                0o100644,
                0,
                0,
                1,
                0,
                content.len() as u32,
                0,
                0,
                0,
                0,
                name.len() as u32 + 1,
                0,
            ] {
                out.extend_from_slice(format!("{field:08x}").as_bytes());
            }
            out.extend_from_slice(name.as_bytes());
            out.push(0);
            while out.len() % 4 != 0 {
                out.push(0);
            }
            out.extend_from_slice(content);
            while out.len() % 4 != 0 {
                out.push(0);
            }
            out
        }
        let entry = legacy("./usr/share/doc/readme", b"hi");
        for cut in [
            &b"07070X"[..],
            b"07070X0000",
            b"070701",
            &entry[..60],
            &entry[..115],
        ] {
            let (_, result) = validate_rpm_payload_claims(
                cut,
                0,
                rpm::CompressionType::None,
                &header_entries(&[("/usr/share/doc/readme", Some(2))]),
                &bounds,
            );
            assert_eq!(
                result.unwrap_err(),
                RpmClaimError::PayloadTruncated,
                "cut at {} bytes",
                cut.len()
            );
        }
        // Content cut short: stripped and legacy alike.
        let mut stripped = Vec::new();
        stripped.extend_from_slice(b"07070X00000000");
        stripped.extend_from_slice(&[0, 0]);
        stripped.extend_from_slice(b"h");
        for cut in [&stripped[..], &entry[..137]] {
            let (_, result) = validate_rpm_payload_claims(
                cut,
                0,
                rpm::CompressionType::None,
                &header_entries(&[("/usr/share/doc/readme", Some(2))]),
                &bounds,
            );
            assert_eq!(
                result.unwrap_err(),
                RpmClaimError::PayloadEntryPastEnd,
                "content cut at {} bytes",
                cut.len()
            );
        }
        // The same content cut through a decompressor: the
        // gzip stream ends mid-content, which is entry-past-end,
        // not unreadable.
        use std::io::Write as _;
        let content: Vec<u8> = (0..8192u32).map(|i| (i * 31 % 251) as u8).collect();
        let mut payload = Vec::new();
        payload.extend_from_slice(b"07070X00000000");
        payload.extend_from_slice(&[0, 0]);
        payload.extend_from_slice(&content);
        payload.extend_from_slice(b"07070Xffffffff");
        payload.extend_from_slice(&[0, 0]);
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        encoder.write_all(&payload).unwrap();
        let gzipped = encoder.finish().unwrap();
        let cut = &gzipped[..gzipped.len() / 2];
        let (_, result) = validate_rpm_payload_claims(
            cut,
            0,
            rpm::CompressionType::Gzip,
            &header_entries(&[("a", Some(8192))]),
            &bounds,
        );
        assert_eq!(result.unwrap_err(), RpmClaimError::PayloadEntryPastEnd);
    }

    #[test]
    fn legacy_payload_entries_bind_names_and_sizes() {
        let bounds = RpmPayloadClaimBounds {
            max_payload_bytes: 1024 * 1024,
            max_path_bytes: 4096,
        };
        let trailer = legacy_cpio_entry("TRAILER!!!", &[]);
        let validate = |payload: &[u8], entries: &[(&str, Option<u64>)]| {
            validate_rpm_payload_claims(
                payload,
                0,
                rpm::CompressionType::None,
                &header_entries(entries),
                &bounds,
            )
            .1
        };

        // Legacy entries bind by name, not stream order: the
        // payload carries b before a, and the header sizes are
        // judged per name.
        let mut payload = legacy_cpio_entry("./b", b"bye");
        payload.extend(legacy_cpio_entry("./a", b"hi"));
        payload.extend(&trailer);
        validate(&payload, &[("a", Some(2)), ("b", Some(3))])
            .expect("payload order differing from header order scans clean");
        // Swapped per-name sizes refuse: a claims b's size and
        // b claims a's, which stream order would pass.
        let mut payload = legacy_cpio_entry("./a", b"bye");
        payload.extend(legacy_cpio_entry("./b", b"hi"));
        payload.extend(&trailer);
        let error = validate(&payload, &[("a", Some(2)), ("b", Some(3))]).unwrap_err();
        assert_eq!(
            error,
            RpmClaimError::PayloadEntrySizeMismatch {
                claimed: 3,
                expected: 2
            }
        );

        // Hardlink members last, as rpmbuild writes them: the
        // ordinary file first in the payload, the hardlink
        // group after it, the content on the group's last
        // member.
        let mut payload = legacy_cpio_entry("./ordinary", b"bye");
        payload.extend(legacy_cpio_entry("./link-a", &[]));
        payload.extend(legacy_cpio_entry("./link-b", b"hello"));
        payload.extend(&trailer);
        validate(
            &payload,
            &[
                ("link-a", Some(0)),
                ("ordinary", Some(3)),
                ("link-b", Some(5)),
            ],
        )
        .expect("hardlink members last in the payload scan clean");

        // A ghost between present entries is skipped by name,
        // and a legacy entry naming the ghost refuses instead
        // of binding the next present entry.
        let mut payload = legacy_cpio_entry("./b", b"bye");
        payload.extend(legacy_cpio_entry("./a", b"hi"));
        payload.extend(&trailer);
        validate(&payload, &[("a", Some(2)), ("ghost", None), ("b", Some(3))])
            .expect("legacy entries around a ghost scan clean");
        let mut payload = legacy_cpio_entry("./ghost", b"hi");
        payload.extend(legacy_cpio_entry("./a", b"hi"));
        payload.extend(&trailer);
        let error = validate(&payload, &[("ghost", None), ("a", Some(2))]).unwrap_err();
        assert_eq!(error, RpmClaimError::PayloadEntryNotInHeader);
        // An unknown name refuses the same way, however well
        // formed the stream is.
        let mut payload = legacy_cpio_entry("./other", &[]);
        payload.extend(&trailer);
        let error = validate(&payload, &[("a", Some(0))]).unwrap_err();
        assert_eq!(error, RpmClaimError::PayloadEntryNotInHeader);

        // Header and payload name spellings bind by normalised
        // name: an absolute header path, a trailing slash, and
        // a flat source name all match their cpio spellings.
        let mut payload = legacy_cpio_entry("./usr/share/doc/readme", b"hi");
        payload.extend(legacy_cpio_entry("pkg.spec", b"bye"));
        payload.extend(legacy_cpio_entry("./usr/share/dir", &[]));
        payload.extend(&trailer);
        validate(
            &payload,
            &[
                ("/usr/share/doc/readme", Some(2)),
                ("pkg.spec", Some(3)),
                ("/usr/share/dir/", Some(0)),
            ],
        )
        .expect("normalised name spellings scan clean");

        // A legacy entry claiming different content bytes than
        // the header entry it names refuses.
        let mut payload = legacy_cpio_entry("./a", &[]);
        payload.extend(&trailer);
        let error = validate(&payload, &[("a", Some(100))]).unwrap_err();
        assert_eq!(
            error,
            RpmClaimError::PayloadEntrySizeMismatch {
                claimed: 0,
                expected: 100
            }
        );

        // Duplicate legacy names refuse under every spelling,
        // including a duplicate hidden behind extra NUL padding
        // inside the claimed name size.
        for second in ["./a", "a", "./a/", "/a", "././a", "./a\0"] {
            let mut payload = legacy_cpio_entry("./a", b"hi");
            payload.extend(legacy_cpio_entry(second, b"hi"));
            payload.extend(&trailer);
            let error = validate(&payload, &[("a", Some(2)), ("b", Some(2))]).unwrap_err();
            assert_eq!(
                error,
                RpmClaimError::PayloadDuplicateEntry,
                "second spelling {second:?}"
            );
        }

        // Empty, interior-NUL, unterminated, dot-only, and
        // traversal legacy names do not parse as payload
        // entries.
        for name in ["", "./a\0b", ".", "./", "/", "../a", "./../a", "a/../b"] {
            let mut payload = legacy_cpio_entry(name, &[]);
            payload.extend(&trailer);
            let error = validate(&payload, &[("a", Some(0))]).unwrap_err();
            assert_eq!(
                error,
                RpmClaimError::PayloadCpioHeaderDoesNotParse,
                "name {name:?}"
            );
        }
        let mut unterminated = legacy_cpio_entry("./a", &[]);
        unterminated[113] = b'b';
        unterminated.extend(&trailer);
        let error = validate(&unterminated, &[("a", Some(0))]).unwrap_err();
        assert!(error.to_string().contains("does not parse"), "{error}");

        // A trailer naming content is not a trailer.
        let payload = legacy_cpio_entry("TRAILER!!!", b"hi");
        let error = validate(&payload, &[]).unwrap_err();
        assert!(error.to_string().contains("does not parse"), "{error}");

        // A legacy entry past the present header entries
        // refuses as not in the header, not as a complete scan.
        let mut payload = legacy_cpio_entry("./a", b"hi");
        payload.extend(legacy_cpio_entry("./b", b"hi"));
        payload.extend(&trailer);
        let error = validate(&payload, &[("a", Some(2))]).unwrap_err();
        assert_eq!(error, RpmClaimError::PayloadEntryNotInHeader);

        // Stripped and legacy entries share the seen set: the
        // legacy entry binds by name past the stripped entry,
        // and naming the stripped entry again is a duplicate.
        let mut payload = Vec::new();
        payload.extend_from_slice(b"07070X00000000");
        payload.extend_from_slice(&[0, 0]);
        payload.extend_from_slice(b"hi");
        payload.extend_from_slice(&[0, 0]);
        payload.extend(legacy_cpio_entry("./b", b"bye"));
        payload.extend(&trailer);
        validate(&payload, &[("a", Some(2)), ("ghost", None), ("b", Some(3))])
            .expect("mixed stripped and legacy entries scan clean");
        let mut payload = Vec::new();
        payload.extend_from_slice(b"07070X00000000");
        payload.extend_from_slice(&[0, 0]);
        payload.extend_from_slice(b"hi");
        payload.extend_from_slice(&[0, 0]);
        payload.extend(legacy_cpio_entry("./a", b"hi"));
        payload.extend(&trailer);
        let error = validate(&payload, &[("a", Some(2)), ("b", Some(2))]).unwrap_err();
        assert_eq!(error, RpmClaimError::PayloadDuplicateEntry);
    }

    /// Payload entries for a hand-built header whose entries
    /// are basename, mode, size, flags, device, and inode. The
    /// header dirname is `/usr/`, so each entry name is
    /// `/usr/<basename>`.
    fn payload_entry_lists_for(
        entries: &[(&str, u16, i32, i32, i32, i32)],
    ) -> (Vec<RpmPayloadEntry>, Vec<RpmPayloadEntryByFormat>) {
        let mut store: Vec<u8> = Vec::new();
        let mut index: Vec<(u32, u32, u32, u32)> = Vec::new();
        let mut put_strings = |store: &mut Vec<u8>, tag: u32, values: &[&str]| {
            let offset = store.len() as u32;
            for value in values {
                store.extend_from_slice(value.as_bytes());
                store.push(0);
            }
            index.push((tag, 8, offset, values.len() as u32));
        };
        let basenames: Vec<&str> = entries.iter().map(|entry| entry.0).collect();
        let empty: Vec<&str> = entries.iter().map(|_| "").collect();
        let root: Vec<&str> = entries.iter().map(|_| "root").collect();
        put_strings(&mut store, 1000, &["pkg"]);
        put_strings(&mut store, 1117, &basenames);
        put_strings(&mut store, 1118, &["/usr/"]);
        put_strings(&mut store, 1036, &empty);
        put_strings(&mut store, 1039, &root);
        put_strings(&mut store, 1035, &empty);
        put_strings(&mut store, 1040, &root);
        let mut put_i32 = |store: &mut Vec<u8>, tag: u32, values: &[i32]| {
            while !store.len().is_multiple_of(4) {
                store.push(0);
            }
            let offset = store.len() as u32;
            for value in values {
                store.extend_from_slice(&value.to_be_bytes());
            }
            index.push((tag, 4, offset, values.len() as u32));
        };
        let zeros: Vec<i32> = entries.iter().map(|_| 0).collect();
        let flags: Vec<i32> = entries.iter().map(|entry| entry.3).collect();
        let sizes: Vec<i32> = entries.iter().map(|entry| entry.2).collect();
        let devices: Vec<i32> = entries.iter().map(|entry| entry.4).collect();
        let inodes: Vec<i32> = entries.iter().map(|entry| entry.5).collect();
        put_i32(&mut store, 1116, &zeros);
        put_i32(&mut store, 1037, &flags);
        put_i32(&mut store, 1028, &sizes);
        put_i32(&mut store, 1095, &devices);
        put_i32(&mut store, 1034, &zeros);
        put_i32(&mut store, 1096, &inodes);
        while !store.len().is_multiple_of(2) {
            store.push(0);
        }
        let modes: Vec<u16> = entries.iter().map(|entry| entry.1).collect();
        let rdevs: Vec<u16> = entries.iter().map(|_| 0).collect();
        for (tag, values) in [(1030, modes), (1033, rdevs)] {
            let offset = store.len() as u32;
            for value in &values {
                store.extend_from_slice(&value.to_be_bytes());
            }
            index.push((tag, 3, offset, values.len() as u32));
        }
        let mut bytes = vec![0u8; 96];
        bytes[..4].copy_from_slice(&RPM_LEAD_MAGIC);
        bytes.extend(claim_header(&[], 0));
        while !bytes.len().is_multiple_of(8) {
            bytes.push(0);
        }
        let mut main = Vec::new();
        main.extend_from_slice(&[0x8e, 0xad, 0xe8, 1, 0, 0, 0, 0]);
        main.extend_from_slice(&(index.len() as u32).to_be_bytes());
        main.extend_from_slice(&(store.len() as u32).to_be_bytes());
        for (tag, kind, offset, count) in &index {
            main.extend_from_slice(&tag.to_be_bytes());
            main.extend_from_slice(&kind.to_be_bytes());
            main.extend_from_slice(&offset.to_be_bytes());
            main.extend_from_slice(&count.to_be_bytes());
        }
        main.extend_from_slice(&store);
        bytes.extend(main);
        let mut cursor = Cursor::new(bytes.as_slice());
        let metadata = rpm::PackageMetadata::parse(&mut cursor).unwrap();
        let header_entries = metadata.get_file_entries().unwrap();
        let payload_entries = rpm_payload_entries(&metadata, &header_entries);
        let by_format = rpm_payload_entries_by_format(&metadata, &header_entries);
        for (entry, (basename, ..)) in by_format.iter().zip(entries) {
            assert_eq!(entry.name, format!("/usr/{basename}"));
        }
        (payload_entries, by_format)
    }

    fn payload_entries_for(
        entries: &[(&str, u16, i32, i32, i32, i32)],
    ) -> Vec<RpmPayloadEntryByFormat> {
        payload_entry_lists_for(entries).1
    }

    /// The per-format payload sizes, stripped beside legacy,
    /// for the hand-built header entries.
    fn payload_sizes_for(
        entries: &[(&str, u16, i32, i32, i32, i32)],
    ) -> Vec<(Option<u64>, Option<u64>)> {
        payload_entries_for(entries)
            .iter()
            .map(|entry| (entry.stripped_size, entry.legacy_size))
            .collect()
    }

    #[test]
    fn payload_sizes_exclude_ghosts_from_hardlink_groups() {
        // Real, hardlink, ghost-last sharing device+inode: the
        // ghost is absent and must not zero the real member
        // that carries the content.
        assert_eq!(
            payload_sizes_for(&[
                ("real", 0o100644, 5, 0, 1, 7),
                ("link", 0o100644, 5, 0, 1, 7),
                ("ghost", 0o100644, 5, FLAG_GHOST as i32, 1, 7),
            ]),
            vec![(Some(0), Some(0)), (Some(5), Some(5)), (None, None)]
        );
    }

    #[test]
    fn payload_sizes_do_not_group_zero_device_and_inode() {
        // Device and inode both zero is no hardlink identity:
        // regular files carrying it keep their own content
        // sizes instead of zeroing all but the last.
        assert_eq!(
            payload_sizes_for(&[("a", 0o100644, 5, 0, 0, 0), ("b", 0o100644, 7, 0, 0, 0),]),
            vec![(Some(5), Some(5)), (Some(7), Some(7))]
        );
    }

    #[test]
    fn payload_sizes_judge_non_regular_bodies_by_format() {
        // A symlink body is the target in a legacy entry and
        // empty in a stripped entry. Directory, device, fifo,
        // and socket header sizes are not payload content
        // bytes in either format: those entries are present at
        // zero beside the regular file's bytes. A ghost of any
        // type is absent from both formats.
        assert_eq!(
            payload_sizes_for(&[
                ("dir", DIRECTORY, 4096, 0, 1, 7),
                ("link", SYMLINK, 12, 0, 1, 8),
                ("char", 0o020666, 12, 0, 1, 9),
                ("block", 0o060660, 12, 0, 1, 10),
                ("fifo", 0o010644, 12, 0, 1, 11),
                ("socket", 0o140755, 12, 0, 1, 12),
                ("file", 0o100644, 5, 0, 1, 13),
                ("ghost-link", SYMLINK, 12, FLAG_GHOST as i32, 1, 14),
                ("ghost-dir", DIRECTORY, 4096, FLAG_GHOST as i32, 1, 15),
            ]),
            vec![
                (Some(0), Some(0)),
                (Some(0), Some(12)),
                (Some(0), Some(0)),
                (Some(0), Some(0)),
                (Some(0), Some(0)),
                (Some(0), Some(0)),
                (Some(5), Some(5)),
                (None, None),
                (None, None),
            ]
        );
    }

    #[test]
    fn payload_claim_scan_judges_symlink_bodies_by_format() {
        // A legacy cpio symlink entry carries its target as the
        // body, at the header size; a stripped symlink entry
        // carries no body. Directory and device entries carry
        // no body in either format, beside the regular file.
        let entries = payload_entries_for(&[
            ("dir", DIRECTORY, 4096, 0, 1, 7),
            ("libz.so.1", SYMLINK, 13, 0, 1, 8),
            ("null", 0o020666, 0, 0, 1, 9),
            ("file", 0o100644, 5, 0, 1, 10),
        ]);
        let bounds = RpmPayloadClaimBounds {
            max_payload_bytes: 1024 * 1024,
            max_path_bytes: 4096,
        };
        let trailer = legacy_cpio_entry("TRAILER!!!", &[]);
        let mut legacy = legacy_cpio_entry("./usr/dir", &[]);
        legacy.extend(legacy_cpio_entry("./usr/libz.so.1", b"libz.so.1.3.1"));
        legacy.extend(legacy_cpio_entry("./usr/null", &[]));
        legacy.extend(legacy_cpio_entry("./usr/file", b"hello"));
        legacy.extend(&trailer);
        let (_, result) = validate_rpm_payload_claims_by_format(
            &legacy,
            0,
            rpm::CompressionType::None,
            &entries,
            &bounds,
        );
        result.expect("legacy symlink target body scans clean");
        // A legacy symlink body at any other size refuses,
        // empty included: the claimed size is judged against
        // the header size, never waved through at zero.
        for body in [&b""[..], b"libz.so.1", b"libz.so.1.3.1.4"] {
            let mut legacy = legacy_cpio_entry("./usr/dir", &[]);
            legacy.extend(legacy_cpio_entry("./usr/libz.so.1", body));
            legacy.extend(legacy_cpio_entry("./usr/null", &[]));
            legacy.extend(legacy_cpio_entry("./usr/file", b"hello"));
            legacy.extend(&trailer);
            let (_, result) = validate_rpm_payload_claims_by_format(
                &legacy,
                0,
                rpm::CompressionType::None,
                &entries,
                &bounds,
            );
            assert_eq!(
                result.unwrap_err(),
                RpmClaimError::PayloadEntrySizeMismatch {
                    claimed: body.len() as u64,
                    expected: 13,
                },
                "legacy symlink body {body:?}"
            );
        }
        // The stripped shape of the same entries: index-bound,
        // the symlink, directory, and device bodies empty, the
        // regular file carrying its bytes.
        let mut stripped = Vec::new();
        for (index, content) in [(0u32, &b""[..]), (1, b""), (2, b""), (3, b"hello")] {
            stripped.extend_from_slice(format!("07070X{index:08x}").as_bytes());
            stripped.extend_from_slice(&[0, 0]);
            stripped.extend_from_slice(content);
            while stripped.len() % 4 != 0 {
                stripped.push(0);
            }
        }
        stripped.extend_from_slice(b"07070Xffffffff");
        stripped.extend_from_slice(&[0, 0]);
        let (_, result) = validate_rpm_payload_claims_by_format(
            &stripped,
            0,
            rpm::CompressionType::None,
            &entries,
            &bounds,
        );
        result.expect("stripped symlink empty body scans clean");
        // A stripped symlink entry carrying the target body
        // refuses: the body bytes are not the next entry.
        let mut stripped = Vec::new();
        for (index, content) in [
            (0u32, &b""[..]),
            (1, b"libz.so.1.3.1"),
            (2, b""),
            (3, b"hello"),
        ] {
            stripped.extend_from_slice(format!("07070X{index:08x}").as_bytes());
            stripped.extend_from_slice(&[0, 0]);
            stripped.extend_from_slice(content);
            while stripped.len() % 4 != 0 {
                stripped.push(0);
            }
        }
        stripped.extend_from_slice(b"07070Xffffffff");
        stripped.extend_from_slice(&[0, 0]);
        let (_, result) = validate_rpm_payload_claims_by_format(
            &stripped,
            0,
            rpm::CompressionType::None,
            &entries,
            &bounds,
        );
        assert_eq!(result.unwrap_err(), RpmClaimError::PayloadNotCpio);
        // A legacy device entry claiming a body refuses at
        // zero, the same judgement as a directory body.
        let mut legacy = legacy_cpio_entry("./usr/dir", &[]);
        legacy.extend(legacy_cpio_entry("./usr/libz.so.1", b"libz.so.1.3.1"));
        legacy.extend(legacy_cpio_entry("./usr/null", b"x"));
        legacy.extend(legacy_cpio_entry("./usr/file", b"hello"));
        legacy.extend(&trailer);
        let (_, result) = validate_rpm_payload_claims_by_format(
            &legacy,
            0,
            rpm::CompressionType::None,
            &entries,
            &bounds,
        );
        assert_eq!(
            result.unwrap_err(),
            RpmClaimError::PayloadEntrySizeMismatch {
                claimed: 1,
                expected: 0,
            }
        );
    }

    #[test]
    fn payload_claim_scan_judges_hardlink_and_ghost_bodies_by_format() {
        // Hardlink non-content members carry no body in either
        // format and the last member carries the bytes; a ghost
        // symlink is absent from both, so neither format may
        // name it.
        let entries = payload_entries_for(&[
            ("link-a", 0o100644, 5, 0, 1, 7),
            ("ghost-link", SYMLINK, 12, FLAG_GHOST as i32, 1, 8),
            ("link-b", 0o100644, 5, 0, 1, 7),
            ("file", 0o100644, 3, 0, 1, 9),
        ]);
        let bounds = RpmPayloadClaimBounds {
            max_payload_bytes: 1024 * 1024,
            max_path_bytes: 4096,
        };
        let trailer = legacy_cpio_entry("TRAILER!!!", &[]);
        let mut legacy = legacy_cpio_entry("./usr/file", b"bye");
        legacy.extend(legacy_cpio_entry("./usr/link-a", &[]));
        legacy.extend(legacy_cpio_entry("./usr/link-b", b"hello"));
        legacy.extend(&trailer);
        let (_, result) = validate_rpm_payload_claims_by_format(
            &legacy,
            0,
            rpm::CompressionType::None,
            &entries,
            &bounds,
        );
        result.expect("legacy hardlink bodies around a ghost scan clean");
        // Content on a hardlink non-content member, and no
        // content on the carrying member, both refuse.
        for (first, second, claimed, expected) in [
            (&b"hello"[..], &b"hello"[..], 5, 0),
            (&b""[..], &b""[..], 0, 5),
        ] {
            let mut legacy = legacy_cpio_entry("./usr/link-a", first);
            legacy.extend(legacy_cpio_entry("./usr/link-b", second));
            legacy.extend(legacy_cpio_entry("./usr/file", b"bye"));
            legacy.extend(&trailer);
            let (_, result) = validate_rpm_payload_claims_by_format(
                &legacy,
                0,
                rpm::CompressionType::None,
                &entries,
                &bounds,
            );
            assert_eq!(
                result.unwrap_err(),
                RpmClaimError::PayloadEntrySizeMismatch { claimed, expected }
            );
        }
        // A legacy entry naming the ghost symlink refuses.
        let mut legacy = legacy_cpio_entry("./usr/ghost-link", b"target-target");
        legacy.extend(&trailer);
        let (_, result) = validate_rpm_payload_claims_by_format(
            &legacy,
            0,
            rpm::CompressionType::None,
            &entries,
            &bounds,
        );
        assert_eq!(result.unwrap_err(), RpmClaimError::PayloadEntryNotInHeader);
        // The stripped shape: the carrying hardlink member and
        // the ordinary file carry bytes, the non-content member
        // is empty, and the ghost index never appears.
        let mut stripped = Vec::new();
        for (index, content) in [(3u32, &b"bye"[..]), (0, b""), (2, b"hello")] {
            stripped.extend_from_slice(format!("07070X{index:08x}").as_bytes());
            stripped.extend_from_slice(&[0, 0]);
            stripped.extend_from_slice(content);
            while stripped.len() % 4 != 0 {
                stripped.push(0);
            }
        }
        stripped.extend_from_slice(b"07070Xffffffff");
        stripped.extend_from_slice(&[0, 0]);
        let (_, result) = validate_rpm_payload_claims_by_format(
            &stripped,
            0,
            rpm::CompressionType::None,
            &entries,
            &bounds,
        );
        result.expect("stripped hardlink bodies around a ghost scan clean");
        // A stripped entry naming the ghost index refuses.
        let mut stripped = Vec::new();
        stripped.extend_from_slice(b"07070X00000001");
        stripped.extend_from_slice(&[0, 0]);
        stripped.extend_from_slice(b"07070Xffffffff");
        stripped.extend_from_slice(&[0, 0]);
        let (_, result) = validate_rpm_payload_claims_by_format(
            &stripped,
            0,
            rpm::CompressionType::None,
            &entries,
            &bounds,
        );
        assert_eq!(
            result.unwrap_err(),
            RpmClaimError::PayloadEntryIndexPastHeader
        );
    }

    #[test]
    fn payload_claim_scan_counts_presence_in_either_format() {
        // An entry present in only one format counts toward
        // trailer completeness and scans clean in that format;
        // naming it in the other format refuses.
        let bounds = RpmPayloadClaimBounds {
            max_payload_bytes: 1024 * 1024,
            max_path_bytes: 4096,
        };
        let legacy_only = [RpmPayloadEntryByFormat {
            name: "/usr/libz.so.1".to_string(),
            stripped_size: None,
            legacy_size: Some(13),
        }];
        let mut legacy = legacy_cpio_entry("./usr/libz.so.1", b"libz.so.1.3.1");
        legacy.extend(legacy_cpio_entry("TRAILER!!!", &[]));
        let (_, result) = validate_rpm_payload_claims_by_format(
            &legacy,
            0,
            rpm::CompressionType::None,
            &legacy_only,
            &bounds,
        );
        result.expect("legacy-only entry scans clean in a legacy payload");
        let stripped_only = [RpmPayloadEntryByFormat {
            name: "/usr/libz.so.1".to_string(),
            stripped_size: Some(0),
            legacy_size: None,
        }];
        let mut stripped = Vec::new();
        stripped.extend_from_slice(b"07070X00000000");
        stripped.extend_from_slice(&[0, 0]);
        stripped.extend_from_slice(b"07070Xffffffff");
        stripped.extend_from_slice(&[0, 0]);
        let (_, result) = validate_rpm_payload_claims_by_format(
            &stripped,
            0,
            rpm::CompressionType::None,
            &stripped_only,
            &bounds,
        );
        result.expect("stripped-only entry scans clean in a stripped payload");
        let (_, result) = validate_rpm_payload_claims_by_format(
            &legacy,
            0,
            rpm::CompressionType::None,
            &stripped_only,
            &bounds,
        );
        assert_eq!(result.unwrap_err(), RpmClaimError::PayloadEntryNotInHeader);
        let (_, result) = validate_rpm_payload_claims_by_format(
            &stripped,
            0,
            rpm::CompressionType::None,
            &legacy_only,
            &bounds,
        );
        assert_eq!(
            result.unwrap_err(),
            RpmClaimError::PayloadEntryIndexPastHeader
        );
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
        // A present-but-unparsable tag errors at the first read,
        // so corrupting all eight still fails at BASENAMES; the test
        // pins that a fully corrupt file list fails outright.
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
        patch_entry_type(&mut bytes, TAG_FILEFLAGS, TYPE_STRING);
        patch_entry_type(&mut bytes, TAG_FILEUSERNAME, TYPE_INT32);
        patch_entry_type(&mut bytes, TAG_FILEGROUPNAME, TYPE_INT32);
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
    fn read_package_refuses_a_payload_past_the_cap() {
        // The whole-package read bounds the stored payload while
        // reading it: the fixture carries eight payload bytes, so
        // a cap below that refuses and a cap at it parses the
        // same validated bytes.
        let dir = test_dir();
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("patched.rpm");
        std::fs::write(&path, build_rpm("libfoo1", &["libfoo.so.1"], &[])).unwrap();
        let error = read_package(&path, 4).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
        assert!(
            error
                .to_string()
                .contains("RPM payload is larger than 4 bytes"),
            "got: {error}"
        );
        let package = read_package(&path, 8).unwrap();
        assert_eq!(package.payload.len(), 8);
        assert_eq!(package.metadata.get_name().unwrap(), "libfoo1");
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
    fn read_rpm_refuses_a_main_header_entry_with_a_negative_offset() {
        // A negative offset would panic the crate's store indexing,
        // which takes the entry's signed offset as-is: the pre-pass
        // refuses it first.
        let mut bytes = build_rpm("libfoo1", &["libfoo.so.1"], &[]);
        // BASENAMES is entry 2; its store offset is the third word.
        patch_u32(&mut bytes, MAIN_INDEX + 2 * 16 + 8, 0xffff_ffff);
        let error = read_bytes(&bytes).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
        assert!(
            error.to_string().contains("offset outside the store"),
            "got: {error}"
        );
    }

    #[test]
    fn read_rpm_refuses_a_signature_entry_with_an_implausible_count() {
        // The crate parses numeric entries eagerly and reserves the
        // full count up front, so an unchecked count in the signature
        // header would allocate before any read fails — the bound
        // runs there too.
        let mut bytes = build_rpm_signed("libfoo1", &["libfoo.so.1"], &[]);
        // The signature header carries one entry (SIGTAG_SIZE); its
        // count field is the last word of the entry at offset 96 + 16.
        patch_u32(&mut bytes, 96 + 16 + 12, 1_000_001);
        let error = read_bytes(&bytes).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
        assert!(
            error.to_string().contains("implausible count"),
            "got: {error}"
        );
    }

    #[test]
    fn read_rpm_refuses_a_nonzero_reserved_header_byte() {
        let mut bytes = build_rpm("libfoo1", &["libfoo.so.1"], &[]);
        bytes[MAIN_INTRO + 4] = 1;
        let error = read_bytes(&bytes).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
        assert!(
            error
                .to_string()
                .contains("bad RPM main header reserved bytes")
        );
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
        assert!(
            findings
                .iter()
                .all(|finding| finding.kind() == SonameFindingKind::DevelInRuntime)
        );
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
    fn cross_conflicts_exclude_uefi_certs_and_judge_file_against_dir() {
        // UEFI certificates are excluded from the cross-set
        // join the same way the install-conflict join excludes
        // them.
        let a = round_trip("certs-a", &[], &[("/etc/uefi/certs/foo.crt", REGULAR, "")]);
        let b = round_trip("certs-b", &[], &[("/etc/uefi/certs/foo.crt", REGULAR, "")]);
        assert!(cross_conflicts(std::slice::from_ref(&a), std::slice::from_ref(&b)).is_empty());
        // The exclusion is anchored and normalised: a path
        // merely containing the certs text, or leaving the
        // certs tree through a traversal, conflicts like any
        // other path, in the cross-set join and the
        // install-conflict join alike.
        for path in [
            "/usr/share/x/etc/uefi/certs/evilcrt",
            "/etc/uefi/certs/foo.crt/../../etc/shadow",
            "../etc/uefi/certs/foo.crt",
        ] {
            let a = round_trip("a-pkg", &[], &[(path, REGULAR, "")]);
            let b = round_trip("b-pkg", &[], &[(path, REGULAR, "")]);
            assert_eq!(
                cross_conflicts(std::slice::from_ref(&a), std::slice::from_ref(&b)).len(),
                1,
                "{path}"
            );
            assert_eq!(
                find_install_conflicts(&a.files, &b.files).len(),
                1,
                "{path}"
            );
            assert_eq!(count_shared_paths(&a.files, &b.files), 1, "{path}");
        }
        // A cert below a subdirectory, and one reached through
        // a traversal that stays in the tree, stay excluded.
        for path in [
            "/etc/uefi/certs/sub/foo.crt",
            "/etc/uefi/certs/../certs/foo.crt",
        ] {
            let a = round_trip("a-pkg", &[], &[(path, REGULAR, "")]);
            let b = round_trip("b-pkg", &[], &[(path, REGULAR, "")]);
            assert!(
                cross_conflicts(std::slice::from_ref(&a), std::slice::from_ref(&b)).is_empty(),
                "{path}"
            );
        }

        // A file in one set against a directory at the same
        // path in the other is a conflict under different
        // package names, in either order.
        let file = round_trip("foo-file", &[], &[("/usr/share/foo", REGULAR, "")]);
        let dir = round_trip("foo-dir", &[], &[("/usr/share/foo", DIRECTORY, "")]);
        for (a, b) in [(&file, &dir), (&dir, &file)] {
            let conflicts = cross_conflicts(std::slice::from_ref(a), std::slice::from_ref(b));
            assert_eq!(conflicts.len(), 1);
            assert_eq!(conflicts[0].kind(), SonameFindingKind::CrossConflict);
            assert_eq!(
                conflicts[0].line(),
                "CONFLICT /usr/share/foo owned by foo-dir and foo-file"
            );
        }

        // The same package name in both sets is an upgrade,
        // even file against directory; directories under
        // different names co-own freely.
        let old = round_trip("foo", &[], &[("/usr/share/foo", REGULAR, "")]);
        let new = round_trip("foo", &[], &[("/usr/share/foo", DIRECTORY, "")]);
        assert!(cross_conflicts(std::slice::from_ref(&old), std::slice::from_ref(&new)).is_empty());
        let a = round_trip("foo-a", &[], &[("/usr/share/foo", DIRECTORY, "")]);
        let b = round_trip("foo-b", &[], &[("/usr/share/foo", DIRECTORY, "")]);
        assert!(cross_conflicts(std::slice::from_ref(&a), std::slice::from_ref(&b)).is_empty());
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
            rpmdir_of(&root).unwrap(),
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
            "libfoo1-1.0.nosrc.rpm",
            // The extension and the exclusions judge
            // case-insensitively: an uppercase RPM is listed,
            // uppercase debug/source RPMs stay excluded.
            "libbar1-1.0.x86_64.RPM",
            "libbar1-DEBUGINFO-1.0.x86_64.RPM",
            "libbar1-DEBUGSOURCE-1.0.x86_64.RPM",
            "libbar1-1.0.SRC.RPM",
            "libbar1-1.0.NOSRC.RPM",
        ] {
            std::fs::write(rpms.join(name), b"x").unwrap();
        }
        assert_eq!(
            rpms_in_dir(&rpms).unwrap(),
            vec![
                rpms.join("libbar1-1.0.x86_64.RPM"),
                rpms.join("libfoo1-1.0.x86_64.rpm"),
            ]
        );
    }

    #[test]
    #[cfg(unix)]
    fn rpms_in_dir_refuses_an_unreadable_subdirectory() {
        // A subdirectory that cannot be listed may hold RPMs the
        // audit never sees: the listing is unjudged, never the
        // readable subset.
        use std::os::unix::fs::PermissionsExt;
        let dir = test_dir();
        let rpms = dir.join("rpms");
        let hidden = rpms.join("hidden");
        std::fs::create_dir_all(&hidden).unwrap();
        std::fs::write(rpms.join("a-1-1.x86_64.rpm"), b"x").unwrap();
        std::fs::write(hidden.join("b-1-1.x86_64.rpm"), b"x").unwrap();
        std::fs::set_permissions(&hidden, std::fs::Permissions::from_mode(0o000)).unwrap();
        // Root bypasses the mode: only assert the refusal when the
        // fixture is actually denied.
        let denied = std::fs::read_dir(&hidden).is_err();
        let listed = rpms_in_dir(&rpms);
        std::fs::set_permissions(&hidden, std::fs::Permissions::from_mode(0o755)).unwrap();
        if denied {
            let err = listed.unwrap_err();
            assert!(err.to_string().contains("cannot list RPMs"), "got: {err}");
            assert!(err.to_string().contains("hidden"), "got: {err}");
        } else {
            assert_eq!(listed.unwrap().len(), 2);
        }
    }

    #[test]
    #[cfg(unix)]
    fn rpms_in_dir_refuses_a_symlinked_subdirectory_and_lists_a_symlinked_rpm() {
        // A symlinked directory is never followed, so RPMs behind
        // it are unjudged; a symlinked RPM file is listed and read
        // through the link by the audit.
        let dir = test_dir();
        let rpms = dir.join("rpms");
        let outside = dir.join("outside");
        std::fs::create_dir_all(&rpms).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("b-1-1.x86_64.rpm"), b"x").unwrap();
        std::os::unix::fs::symlink(
            outside.join("b-1-1.x86_64.rpm"),
            rpms.join("b-1-1.x86_64.rpm"),
        )
        .unwrap();
        assert_eq!(
            rpms_in_dir(&rpms).unwrap(),
            vec![rpms.join("b-1-1.x86_64.rpm")]
        );
        std::os::unix::fs::symlink(&outside, rpms.join("linked")).unwrap();
        let err = rpms_in_dir(&rpms).unwrap_err();
        assert!(err.to_string().contains("unjudged"), "got: {err}");
        assert!(err.to_string().contains("linked"), "got: {err}");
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
    #[cfg(unix)]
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
        assert_eq!(newest_build_root(&cache).unwrap(), Some(new));
    }

    #[test]
    #[cfg(unix)]
    fn newest_build_root_breaks_mtime_ties_by_path() {
        let cache = test_dir();
        let a = write_build_root(&cache, "proj", "pkg", "root-a");
        let b = write_build_root(&cache, "proj", "pkg", "root-b");
        set_mtime(&a, 1_700_000_000);
        set_mtime(&b, 1_700_000_000);
        assert_eq!(newest_build_root(&cache).unwrap(), Some(a));
    }

    #[test]
    fn newest_build_root_returns_none_without_roots() {
        let cache = test_dir();
        std::fs::create_dir_all(&cache).unwrap();
        assert_eq!(newest_build_root(&cache).unwrap(), None);
        // A build-roots tree whose only root has no RPMS dir is
        // not a root either.
        let root = cache
            .join("build-roots")
            .join("proj")
            .join("pkg")
            .join("root");
        std::fs::create_dir_all(&root).unwrap();
        assert_eq!(newest_build_root(&cache).unwrap(), None);
        // A file where a project dir belongs is skipped, not read.
        let cache = test_dir();
        let file = cache.join("build-roots").join("proj");
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, b"x").unwrap();
        assert_eq!(newest_build_root(&cache).unwrap(), None);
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
        assert_eq!(newest_build_root(&cache).unwrap(), Some(root));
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
        assert_eq!(newest_build_root(&cache).unwrap(), Some(root_a));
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
        assert_eq!(rpmdir_of_or_root(&root).unwrap(), root);
        assert_eq!(
            rpms_in_build_root(&root).unwrap(),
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
        assert_eq!(rpmdir_of_or_root(&root).unwrap(), rpms);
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
        assert_eq!(rpmdir_of_or_root(&root).unwrap(), root);
        assert_eq!(
            rpms_in_build_root(&root).unwrap(),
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
        assert_eq!(rpmdir_of_or_root(&root).unwrap(), root);
    }

    #[test]
    fn rpmdir_of_reads_build_root_from_a_non_utf8_log() {
        // The log reads lossily: non-UTF-8 bytes elsewhere in it
        // must not lose the BUILD_ROOT line.
        let dir = test_dir();
        let root = dir.join("root");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(
            root.join(".build.log"),
            b"\xff\xfe noise\nUsing BUILD_ROOT=/srv/roots/x86_64\n",
        )
        .unwrap();
        assert_eq!(
            rpmdir_of(&root).unwrap(),
            PathBuf::from("/srv/roots/x86_64/.build.packages/RPMS")
        );
    }

    #[test]
    fn rpmdir_of_judges_only_anchored_build_root_lines() {
        // A mention of the marker inside another line is not a
        // declaration: the anchored line decides.
        let dir = test_dir();
        let root = dir.join("root");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(
            root.join(".build.log"),
            "echo Using BUILD_ROOT=/wrong\nUsing BUILD_ROOT=/srv/roots/right\n",
        )
        .unwrap();
        assert_eq!(
            rpmdir_of(&root).unwrap(),
            PathBuf::from("/srv/roots/right/.build.packages/RPMS")
        );
        // Malformed and ambiguous anchored declarations are
        // unjudged, never a verbatim path or a first-wins pick.
        for (name, log) in [
            ("empty", "Using BUILD_ROOT=\n"),
            ("junk", "Using BUILD_ROOT=/srv/root extra\n"),
            ("control", "Using BUILD_ROOT=/srv/ro\tot\n"),
            // A relative value would resolve against the
            // process working directory, and a `..` component
            // can escape through a component that does not
            // exist: both malformed, never judged paths.
            ("relative", "Using BUILD_ROOT=../outside\n"),
            ("relative-plain", "Using BUILD_ROOT=outside\n"),
            ("dotdot", "Using BUILD_ROOT=/srv/root/../outside\n"),
            (
                "dotdot-nonexistent",
                "Using BUILD_ROOT=/srv/root/nonexistent/../../outside\n",
            ),
            ("unbalanced-quote", "Using BUILD_ROOT=\"/srv/root\n"),
            (
                "ambiguous",
                "Using BUILD_ROOT=/srv/a\nUsing BUILD_ROOT=/srv/b\n",
            ),
        ] {
            let root = dir.join(name);
            std::fs::create_dir_all(&root).unwrap();
            std::fs::write(root.join(".build.log"), log).unwrap();
            let err = rpmdir_of(&root).unwrap_err();
            assert!(err.to_string().contains("unjudged"), "{name}: {err}");
        }
        // The same declaration repeated is one declaration,
        // under every normalised spelling: trailing slash, a
        // `.` component, matching quotes, and a byte order
        // mark before the first line.
        let root = dir.join("repeated");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(
            root.join(".build.log"),
            "\u{feff}Using BUILD_ROOT=\"/srv/root\"\n\
             Using BUILD_ROOT=/srv/root/\n\
             Using BUILD_ROOT='/srv/./root'\n",
        )
        .unwrap();
        assert_eq!(
            rpmdir_of(&root).unwrap(),
            PathBuf::from("/srv/root/.build.packages/RPMS")
        );
    }

    #[test]
    fn rpmdir_of_judges_the_whole_build_log() {
        // The whole log is judged, streamed with bounded
        // memory: a second, different declaration past any
        // prefix of the log is ambiguous, a late declaration
        // decides, and a log with no declaration falls back
        // however long it runs.
        let filler = "x".repeat(1024 * 1024 + 1);
        let dir = test_dir();
        for (name, log, expected) in [
            (
                "early",
                format!("Using BUILD_ROOT=/srv/root\n{filler}\n"),
                Some("/srv/root/.build.packages/RPMS"),
            ),
            (
                "late",
                format!("{filler}\nUsing BUILD_ROOT=/srv/root\n"),
                Some("/srv/root/.build.packages/RPMS"),
            ),
            ("none", format!("{filler}\n"), None),
            (
                "late-ambiguous",
                format!("Using BUILD_ROOT=/srv/a\n{filler}\nUsing BUILD_ROOT=/srv/b\n"),
                None,
            ),
            (
                "late-malformed",
                format!("Using BUILD_ROOT=/srv/a\n{filler}\nUsing BUILD_ROOT=relative\n"),
                None,
            ),
        ] {
            let root = dir.join(name);
            std::fs::create_dir_all(&root).unwrap();
            std::fs::write(root.join(".build.log"), log).unwrap();
            match expected {
                Some(expected) => {
                    assert_eq!(rpmdir_of(&root).unwrap(), PathBuf::from(expected), "{name}");
                }
                None if name == "none" => {
                    assert_eq!(
                        rpmdir_of(&root).unwrap(),
                        root.join(".build.packages").join("RPMS"),
                        "{name}"
                    );
                }
                None => {
                    let err = rpmdir_of(&root).unwrap_err();
                    assert!(err.to_string().contains("unjudged"), "{name}: {err}");
                }
            }
        }
        // An overlong non-declaration line is skipped whole,
        // and the declaration after it still decides; an
        // overlong declaration is malformed.
        let root = dir.join("overlong-line");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(
            root.join(".build.log"),
            format!("{}\nUsing BUILD_ROOT=/srv/root\n", "y".repeat(64 * 1024)),
        )
        .unwrap();
        assert_eq!(
            rpmdir_of(&root).unwrap(),
            PathBuf::from("/srv/root/.build.packages/RPMS")
        );
        let root = dir.join("overlong-declaration");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(
            root.join(".build.log"),
            format!("Using BUILD_ROOT=/srv/{}\n", "y".repeat(64 * 1024)),
        )
        .unwrap();
        let err = rpmdir_of(&root).unwrap_err();
        assert!(err.to_string().contains("malformed"), "{err}");
    }

    #[test]
    #[cfg(unix)]
    fn rpmdir_of_refuses_an_unreadable_build_log() {
        // A log that exists but cannot be read may name a
        // different BUILD_ROOT: unjudged, never the fallback dir.
        use std::os::unix::fs::PermissionsExt;
        let dir = test_dir();
        let root = dir.join("root");
        std::fs::create_dir_all(&root).unwrap();
        let log = root.join(".build.log");
        std::fs::write(&log, "Using BUILD_ROOT=/elsewhere\n").unwrap();
        std::fs::set_permissions(&log, std::fs::Permissions::from_mode(0o000)).unwrap();
        // Root bypasses the mode: only assert the refusal when the
        // fixture is actually denied.
        let denied = std::fs::read(&log).is_err();
        let resolved = rpmdir_of(&root);
        std::fs::set_permissions(&log, std::fs::Permissions::from_mode(0o644)).unwrap();
        if denied {
            let err = resolved.unwrap_err();
            assert!(err.to_string().contains("unjudged"), "got: {err}");
            assert!(err.to_string().contains(".build.log"), "got: {err}");
        } else {
            assert!(resolved.is_ok());
        }
        // A directory where the log belongs is present but
        // unreadable as a log on every host: same refusal.
        let root = dir.join("root-dir-log");
        std::fs::create_dir_all(root.join(".build.log")).unwrap();
        let err = rpmdir_of(&root).unwrap_err();
        assert!(err.to_string().contains("unjudged"), "got: {err}");
    }

    #[test]
    #[cfg(unix)]
    fn rpmdir_of_or_root_refuses_a_dangling_resolved_rpms_dir() {
        // The log names an external BUILD_ROOT whose RPMS path is
        // a dangling symlink: falling back to the root would audit
        // the root subset as the whole and pass clean.
        let dir = test_dir();
        let root = dir.join("root");
        let elsewhere = dir.join("elsewhere");
        std::fs::create_dir_all(root.join(".build.packages")).unwrap();
        std::fs::create_dir_all(elsewhere.join(".build.packages")).unwrap();
        std::fs::write(root.join("libfoo1-1.0.x86_64.rpm"), b"x").unwrap();
        std::os::unix::fs::symlink(
            dir.join("missing"),
            elsewhere.join(".build.packages").join("RPMS"),
        )
        .unwrap();
        std::fs::write(
            root.join(".build.log"),
            format!("Using BUILD_ROOT={}\n", elsewhere.display()),
        )
        .unwrap();
        let err = rpmdir_of_or_root(&root).unwrap_err();
        assert!(err.to_string().contains("unjudged"), "got: {err}");
        assert!(err.to_string().contains("RPMS"), "got: {err}");
        assert!(rpms_in_build_root(&root).is_err());
    }

    #[test]
    #[cfg(unix)]
    fn rpmdir_of_or_root_refuses_a_resolved_rpms_dir_behind_a_no_exec_ancestor() {
        // A stat failure on the resolved dir is not absence: the
        // external tree may hold RPMs the root subset never shows.
        use std::os::unix::fs::PermissionsExt;
        let dir = test_dir();
        let root = dir.join("root");
        let elsewhere = dir.join("elsewhere");
        let rpms = elsewhere.join(".build.packages").join("RPMS");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&rpms).unwrap();
        std::fs::write(root.join("libfoo1-1.0.x86_64.rpm"), b"x").unwrap();
        std::fs::write(rpms.join("libbar1-1.0.x86_64.rpm"), b"x").unwrap();
        std::fs::write(
            root.join(".build.log"),
            format!("Using BUILD_ROOT={}\n", elsewhere.display()),
        )
        .unwrap();
        std::fs::set_permissions(&elsewhere, std::fs::Permissions::from_mode(0o000)).unwrap();
        // Root bypasses the mode: only assert the refusal when the
        // fixture is actually denied.
        let denied = std::fs::metadata(&rpms).is_err();
        let resolved = rpmdir_of_or_root(&root);
        std::fs::set_permissions(&elsewhere, std::fs::Permissions::from_mode(0o755)).unwrap();
        if denied {
            let err = resolved.unwrap_err();
            assert!(err.to_string().contains("unjudged"), "got: {err}");
        } else {
            assert_eq!(resolved.unwrap(), rpms);
        }
    }

    #[test]
    fn rpmdir_of_or_root_refuses_an_external_unusable_rpms_dir() {
        // An external BUILD_ROOT whose RPMS dir is empty,
        // absent, or not a directory is unjudged: the root scan
        // cannot see the external tree, so falling back would
        // audit the stale root subset as the whole.
        for shape in ["empty", "absent", "file"] {
            let dir = test_dir();
            let root = dir.join("root");
            let elsewhere = dir.join("elsewhere");
            std::fs::create_dir_all(&root).unwrap();
            std::fs::write(root.join("libfoo1-1.0.x86_64.rpm"), b"x").unwrap();
            match shape {
                "empty" => {
                    std::fs::create_dir_all(elsewhere.join(".build.packages").join("RPMS"))
                        .unwrap();
                }
                "file" => {
                    std::fs::create_dir_all(elsewhere.join(".build.packages")).unwrap();
                    std::fs::write(elsewhere.join(".build.packages").join("RPMS"), b"not a dir")
                        .unwrap();
                }
                _ => {}
            }
            std::fs::write(
                root.join(".build.log"),
                format!("Using BUILD_ROOT={}\n", elsewhere.display()),
            )
            .unwrap();
            let err = rpmdir_of_or_root(&root).unwrap_err();
            assert!(err.to_string().contains("unjudged"), "{shape}: {err}");
            assert!(rpms_in_build_root(&root).is_err(), "{shape}");
        }
        // The same root named through a `..` component is still
        // inside itself: its empty RPMS dir keeps the root
        // fallback.
        let dir = test_dir();
        let root = dir.join("root");
        let rpms = root.join(".build.packages").join("RPMS");
        std::fs::create_dir_all(&rpms).unwrap();
        std::fs::write(
            root.join(".build.log"),
            format!("Using BUILD_ROOT={}\n", root.display()),
        )
        .unwrap();
        let root_arg = dir.join("root").join("..").join("root");
        assert_eq!(rpmdir_of_or_root(&root_arg).unwrap(), root_arg);
    }

    #[test]
    fn rpmdir_of_or_root_refuses_an_external_build_root_behind_a_missing_dotdot() {
        // A BUILD_ROOT spelled through a missing component and
        // `..` segments that land outside the root names an
        // external absent RPMS dir: the `..` segments resolve
        // against the missing component lexically, so the root
        // scan fallback must not claim it.
        for spelling in ["nope/../../outside", "a/b/../../../outside"] {
            let dir = test_dir();
            let root = dir.join("root");
            std::fs::create_dir_all(&root).unwrap();
            std::fs::write(root.join("libfoo1-1.0.x86_64.rpm"), b"x").unwrap();
            std::fs::write(
                root.join(".build.log"),
                format!("Using BUILD_ROOT={}/{spelling}\n", root.display()),
            )
            .unwrap();
            let err = rpmdir_of_or_root(&root).unwrap_err();
            assert!(err.to_string().contains("unjudged"), "{spelling}: {err}");
            assert!(rpms_in_build_root(&root).is_err(), "{spelling}");
        }
        // A `..` spelling landing back inside the root is
        // refused the same way: a declaration carrying `..`
        // is malformed wherever it lands.
        let dir = test_dir();
        let root = dir.join("root");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(
            root.join(".build.log"),
            format!("Using BUILD_ROOT={}/nope/..\n", root.display()),
        )
        .unwrap();
        assert!(rpmdir_of_or_root(&root).is_err());
    }

    #[test]
    fn resolved_inside_root_judges_dotdot_lexically() {
        // A `..` behind a nonexistent component still escapes:
        // the remainder past the nearest existing ancestor is
        // normalised before the containment check, so the
        // escape is external, while a `..` that stays inside
        // is inside.
        let dir = test_dir();
        let root = dir.join("root");
        std::fs::create_dir_all(&root).unwrap();
        assert!(!resolved_inside_root(
            &root,
            &root
                .join("nonexistent")
                .join("..")
                .join("..")
                .join("outside")
                .join(".build.packages")
                .join("RPMS")
        ));
        assert!(resolved_inside_root(
            &root,
            &root
                .join("nonexistent")
                .join("..")
                .join(".build.packages")
                .join("RPMS")
        ));
    }

    #[test]
    #[cfg(unix)]
    fn resolved_inside_root_judges_remainder_symlinks_by_target() {
        // A symlink in the remainder past the nearest existing
        // ancestor is judged by its target, dangling included:
        // a link out of the root is external however it is
        // spelled, and a link back inside stays inside.
        let dir = test_dir();
        let root = dir.join("root");
        let outside = dir.join("outside");
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, root.join("escape")).unwrap();
        std::os::unix::fs::symlink(dir.join("missing"), root.join("dangling")).unwrap();
        std::os::unix::fs::symlink(root.join("sub"), root.join("inside")).unwrap();
        std::os::unix::fs::symlink("../outside", root.join("relative")).unwrap();
        for spelling in [
            root.join("escape").join("RPMS"),
            root.join("dangling").join("RPMS"),
            root.join("relative").join("RPMS"),
            root.join("nope").join("..").join("escape").join("RPMS"),
            root.join("nope").join("..").join("dangling").join("RPMS"),
        ] {
            assert!(
                !resolved_inside_root(&root, &spelling),
                "{}",
                spelling.display()
            );
        }
        assert!(resolved_inside_root(
            &root,
            &root.join("inside").join("RPMS")
        ));
        assert!(resolved_inside_root(
            &root,
            &root.join("nope").join("..").join("inside").join("RPMS")
        ));
        // The same shapes through a BUILD_ROOT declaration: a
        // dangling or escaping link names an external tree, so
        // the root scan fallback must not claim it.
        for name in ["escape", "dangling"] {
            std::fs::write(
                root.join(".build.log"),
                format!("Using BUILD_ROOT={}/{name}\n", root.display()),
            )
            .unwrap();
            assert!(rpmdir_of_or_root(&root).is_err(), "{name}");
        }
    }

    #[test]
    #[cfg(unix)]
    fn rpmdir_of_or_root_judges_dotdot_after_a_symlink_component_by_target() {
        // A `..` after a symlink component in a link target
        // pops the target's parent, not the link spelling:
        // every hop shape below names a missing tree outside
        // the root, so the root scan must not claim it.
        let dir = test_dir();
        let root = dir.join("root");
        let outside = dir.join("outside");
        std::fs::create_dir_all(outside.join("deep")).unwrap();
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::write(root.join("libfoo1-1.0.x86_64.rpm"), b"x").unwrap();
        std::os::unix::fs::symlink(outside.join("deep"), root.join("hop")).unwrap();
        std::os::unix::fs::symlink("hop/../missing-outside", root.join("link")).unwrap();
        std::os::unix::fs::symlink(
            root.join("hop").join("..").join("missing2"),
            root.join("link2"),
        )
        .unwrap();
        std::os::unix::fs::symlink("hop/../link3", root.join("link3")).unwrap();
        std::os::unix::fs::symlink("../missing", outside.join("deep").join("link")).unwrap();
        std::os::unix::fs::symlink("hop/nope/../../missing4", root.join("link4")).unwrap();
        for name in ["link", "link2", "link3", "hop/link", "link4"] {
            assert!(
                !resolved_inside_root(&root, &root.join(name).join(".build.packages").join("RPMS")),
                "{name}"
            );
            std::fs::write(
                root.join(".build.log"),
                format!("Using BUILD_ROOT={}/{name}\n", root.display()),
            )
            .unwrap();
            let err = rpmdir_of_or_root(&root).unwrap_err();
            assert!(err.to_string().contains("unjudged"), "{name}: {err}");
        }
        // A hop that lands back inside the root stays inside:
        // the `..` segments resolve through the target, and
        // the tree they name is the root's own.
        std::os::unix::fs::symlink("hop/../../root/sub", root.join("back")).unwrap();
        assert!(resolved_inside_root(
            &root,
            &root.join("back").join(".build.packages").join("RPMS")
        ));
        std::fs::write(
            root.join(".build.log"),
            format!("Using BUILD_ROOT={}/back\n", root.display()),
        )
        .unwrap();
        assert_eq!(rpmdir_of_or_root(&root).unwrap(), root);
    }

    #[test]
    #[cfg(unix)]
    fn rpmdir_of_or_root_refuses_a_link_cycle_or_overlong_chain() {
        // A cycle or a chain past the resolution bound names
        // no tree the root scan can claim: keeping the lexical
        // spelling would judge it inside the root.
        let dir = test_dir();
        std::fs::create_dir_all(&dir).unwrap();
        // Canonical spelling: a lexical spelling under a
        // symlinked temp dir would read as outside for the
        // wrong reason and mask the cycle claim.
        let dir = std::fs::canonicalize(&dir).unwrap();
        let root = dir.join("root");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("libfoo1-1.0.x86_64.rpm"), b"x").unwrap();
        std::os::unix::fs::symlink("loop", root.join("loop")).unwrap();
        for index in 0..45 {
            std::os::unix::fs::symlink(
                format!("chain{}", index + 1),
                root.join(format!("chain{index}")),
            )
            .unwrap();
        }
        for name in ["loop", "chain0"] {
            assert!(
                !resolved_inside_root(&root, &root.join(name).join(".build.packages").join("RPMS")),
                "{name}"
            );
            std::fs::write(
                root.join(".build.log"),
                format!("Using BUILD_ROOT={}/{name}\n", root.display()),
            )
            .unwrap();
            assert!(rpmdir_of_or_root(&root).is_err(), "{name}");
        }
    }

    #[test]
    #[cfg(unix)]
    fn rpmdir_of_or_root_refuses_an_rpms_symlink_out_of_the_root() {
        // The resolved RPMS path sits inside the root by name
        // but links to an empty external tree: the root scan
        // cannot judge that tree, so the empty target is
        // unjudged rather than a root fallback.
        let dir = test_dir();
        let root = dir.join("root");
        let elsewhere = dir.join("elsewhere");
        std::fs::create_dir_all(root.join(".build.packages")).unwrap();
        std::fs::create_dir_all(&elsewhere).unwrap();
        std::fs::write(root.join("libfoo1-1.0.x86_64.rpm"), b"x").unwrap();
        std::os::unix::fs::symlink(&elsewhere, root.join(".build.packages").join("RPMS")).unwrap();
        let err = rpmdir_of_or_root(&root).unwrap_err();
        assert!(err.to_string().contains("unjudged"), "got: {err}");
    }

    #[test]
    #[cfg(unix)]
    fn rpmdir_of_refuses_dangling_log_and_mount_markers() {
        // A dangling marker symlink is present but unjudgeable:
        // the log may have named an external BUILD_ROOT, and the
        // img/.mount pair decides the kvm tree. Neither reads as
        // absent and falls back to a subset.
        let dir = test_dir();
        let root = dir.join("root-dangling-log");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("libfoo1-1.0.x86_64.rpm"), b"x").unwrap();
        std::os::unix::fs::symlink(dir.join("missing"), root.join(".build.log")).unwrap();
        let err = rpmdir_of(&root).unwrap_err();
        assert!(err.to_string().contains("unjudged"), "got: {err}");
        assert!(rpms_in_build_root(&root).is_err());

        let root = dir.join("root-dangling-mount");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("img"), b"image").unwrap();
        std::os::unix::fs::symlink(dir.join("missing"), root.join(".mount")).unwrap();
        let err = rpmdir_of(&root).unwrap_err();
        assert!(err.to_string().contains("unjudged"), "got: {err}");
        assert!(err.to_string().contains(".mount"), "got: {err}");

        let root = dir.join("root-dangling-img");
        std::fs::create_dir_all(root.join(".mount")).unwrap();
        std::os::unix::fs::symlink(dir.join("missing"), root.join("img")).unwrap();
        let err = rpmdir_of(&root).unwrap_err();
        assert!(err.to_string().contains("unjudged"), "got: {err}");
        assert!(err.to_string().contains("img"), "got: {err}");

        // A dangling .mount with no img still names a tree that
        // may hold the RPMs: unjudged, not a judged absence.
        let root = dir.join("root-mount-only");
        std::fs::create_dir_all(&root).unwrap();
        std::os::unix::fs::symlink(dir.join("missing"), root.join(".mount")).unwrap();
        assert!(rpmdir_of(&root).is_err());
    }

    #[test]
    #[cfg(unix)]
    fn rpms_in_dir_refuses_a_dangling_symlink_and_judges_a_file_link() {
        // A symlink to a regular non-RPM file holds no RPMs and
        // is judged; a dangling symlink may have named a
        // directory of RPMs and is unjudged.
        let dir = test_dir();
        let rpms = dir.join("rpms");
        std::fs::create_dir_all(&rpms).unwrap();
        std::fs::write(rpms.join("a-1-1.x86_64.rpm"), b"x").unwrap();
        std::fs::write(dir.join("notes.txt"), b"notes").unwrap();
        std::os::unix::fs::symlink(dir.join("notes.txt"), rpms.join("notes")).unwrap();
        assert_eq!(
            rpms_in_dir(&rpms).unwrap(),
            vec![rpms.join("a-1-1.x86_64.rpm")]
        );
        std::os::unix::fs::symlink(dir.join("missing"), rpms.join("x86_64")).unwrap();
        let err = rpms_in_dir(&rpms).unwrap_err();
        assert!(err.to_string().contains("unjudged"), "got: {err}");
        assert!(err.to_string().contains("x86_64"), "got: {err}");
    }

    #[test]
    #[cfg(unix)]
    fn newest_build_root_refuses_symlinked_levels() {
        // A symlinked project, package, or root level is never
        // followed, so a root behind it would be silently dropped
        // and an older root audited as the newest: unjudged. A
        // dangling level symlink is the same refusal, not an
        // absent level.
        for level in ["project", "package", "root", "dangling"] {
            let cache = test_dir();
            let outside = cache.join("outside");
            let outside_rpms = outside.join(".build.packages").join("RPMS");
            std::fs::create_dir_all(&outside_rpms).unwrap();
            std::fs::write(outside_rpms.join("libfoo1-1.0.x86_64.rpm"), b"x").unwrap();
            let base = cache.join("build-roots");
            match level {
                "project" => {
                    std::fs::create_dir_all(&base).unwrap();
                    // outside stands in for the project dir: the
                    // walk refuses the link before descending.
                    std::os::unix::fs::symlink(&outside, base.join("proj")).unwrap();
                }
                "package" => {
                    std::fs::create_dir_all(base.join("proj")).unwrap();
                    std::os::unix::fs::symlink(&outside, base.join("proj").join("pkg")).unwrap();
                }
                "root" => {
                    std::fs::create_dir_all(base.join("proj").join("pkg")).unwrap();
                    std::os::unix::fs::symlink(
                        &outside,
                        base.join("proj").join("pkg").join("root"),
                    )
                    .unwrap();
                }
                _ => {
                    std::fs::create_dir_all(&base).unwrap();
                    std::os::unix::fs::symlink(cache.join("missing"), base.join("proj")).unwrap();
                }
            }
            let err = newest_build_root(&cache).unwrap_err();
            assert!(err.to_string().contains("unjudged"), "{level}: got: {err}");
        }
    }

    #[test]
    #[cfg(unix)]
    fn newest_build_root_refuses_an_unreadable_level_and_candidate_listing() {
        // A level that cannot be listed, and a candidate whose
        // RPM listing cannot be read whole, are unjudged: picking
        // another root would audit a subset as the newest whole.
        use std::os::unix::fs::PermissionsExt;
        let cache = test_dir();
        write_build_root(&cache, "proj", "pkg", "root");
        let package = cache.join("build-roots").join("proj").join("pkg");
        std::fs::set_permissions(&package, std::fs::Permissions::from_mode(0o000)).unwrap();
        // Root bypasses the mode: only assert the refusal when the
        // fixture is actually denied.
        let denied = std::fs::read_dir(&package).is_err();
        let found = newest_build_root(&cache);
        std::fs::set_permissions(&package, std::fs::Permissions::from_mode(0o755)).unwrap();
        if denied {
            let err = found.unwrap_err();
            assert!(err.to_string().contains("cannot list"), "got: {err}");
        } else {
            assert!(found.unwrap().is_some());
        }

        let cache = test_dir();
        let rpms = write_build_root(&cache, "proj", "pkg", "root");
        std::fs::set_permissions(&rpms, std::fs::Permissions::from_mode(0o000)).unwrap();
        let denied = std::fs::read_dir(&rpms).is_err();
        let found = newest_build_root(&cache);
        std::fs::set_permissions(&rpms, std::fs::Permissions::from_mode(0o755)).unwrap();
        if denied {
            let err = found.unwrap_err();
            assert!(err.to_string().contains("cannot list"), "got: {err}");
        } else {
            assert_eq!(found.unwrap(), Some(rpms));
        }

        // The non-walked base fallback: a dangling RPMS symlink
        // under build-roots itself is unjudged, never no-roots.
        let cache = test_dir();
        let packages = cache.join("build-roots").join(".build.packages");
        std::fs::create_dir_all(&packages).unwrap();
        std::os::unix::fs::symlink(cache.join("missing"), packages.join("RPMS")).unwrap();
        let err = newest_build_root(&cache).unwrap_err();
        assert!(err.to_string().contains("unjudged"), "got: {err}");
    }

    #[test]
    #[cfg(unix)]
    fn is_build_root_judges_markers_whole() {
        // Absent markers are no build root and a present marker
        // is one; a dangling marker symlink is unjudged, never an
        // absent marker that scans the directory itself.
        let dir = test_dir();
        let root = dir.join("root");
        std::fs::create_dir_all(&root).unwrap();
        assert!(!is_build_root(&root).unwrap());
        std::fs::write(root.join("img"), b"image").unwrap();
        assert!(is_build_root(&root).unwrap());
        for marker in [".build.log", ".build.packages", "img"] {
            let root = dir.join(format!("root-dangling-{marker}"));
            std::fs::create_dir_all(&root).unwrap();
            std::os::unix::fs::symlink(dir.join("missing"), root.join(marker)).unwrap();
            let err = is_build_root(&root).unwrap_err();
            assert!(err.to_string().contains("unjudged"), "{marker}: got: {err}");
        }
    }

    /// A parsed file entry owned by root:root with no link target,
    /// as a parsed regular file or directory reads.
    fn entry(path: &str, mode: u16, flags: u32) -> RpmFile {
        entry_full(path, mode, flags, "root", "root", "")
    }

    fn entry_full(
        path: &str,
        mode: u16,
        flags: u32,
        owner: &str,
        group: &str,
        link: &str,
    ) -> RpmFile {
        RpmFile {
            path: path.to_string(),
            mode,
            flags,
            owner: owner.to_string(),
            group: group.to_string(),
            digest: None,
            is_dir: (mode as u32 & 0o170000) == 0o040000,
            is_symlink: (mode as u32 & 0o170000) == 0o120000,
            link_target: link.to_string(),
        }
    }

    /// Build one RPM header from index entries, so a malformed
    /// header can be assembled exactly.
    fn build_header(entries: &[(u32, u32, Vec<u8>)]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&RPM_HEADER_MAGIC);
        out.extend_from_slice(&[0; 4]);
        out.extend_from_slice(&(entries.len() as u32).to_be_bytes());
        let store_len: usize = entries.iter().map(|(_, _, data)| data.len()).sum();
        out.extend_from_slice(&(store_len as u32).to_be_bytes());
        let mut offset = 0u32;
        for (tag, data_type, data) in entries {
            out.extend_from_slice(&tag.to_be_bytes());
            out.extend_from_slice(&data_type.to_be_bytes());
            out.extend_from_slice(&offset.to_be_bytes());
            let count = match *data_type {
                TYPE_INT16 => (data.len() / 2) as u32,
                TYPE_INT32 => (data.len() / 4) as u32,
                TYPE_STRING_ARRAY => data.iter().filter(|byte| **byte == 0).count() as u32,
                _ => 0,
            };
            out.extend_from_slice(&count.to_be_bytes());
            offset += data.len() as u32;
        }
        for (_, _, data) in entries {
            out.extend_from_slice(data);
        }
        out
    }

    /// Build a minimal RPM from a ready main header: the 96-byte
    /// lead and an empty signature header, then the header given.
    fn build_rpm_with_main(main: &[u8]) -> Vec<u8> {
        let mut lead = vec![0u8; 96];
        lead[..4].copy_from_slice(&RPM_LEAD_MAGIC);
        let mut out = lead;
        out.extend_from_slice(&build_header(&[]));
        out.extend_from_slice(main);
        out
    }

    /// The name tag every raw-header fixture carries: `read_rpm`
    /// requires a package name before it reaches the file list.
    fn name_tag() -> (u32, u32, Vec<u8>) {
        (TAG_NAME, TYPE_STRING, b"test\0".to_vec())
    }

    #[test]
    fn read_rpm_reads_the_file_list_tags() {
        let package = read_bytes(&build_rpm_with_flags(
            "test",
            &[],
            &[
                ("/usr/bin/rexx", 0o100755, 0, ""),
                ("/etc/alternatives/rexx", 0o100644, 64, ""),
                ("/usr/lib64/libmupdf.so.28", 0o120777, 0, "libmupdf.so.28.1"),
            ],
        ))
        .unwrap();
        assert_eq!(
            package.files,
            vec![
                entry("/usr/bin/rexx", 0o100755, 0),
                entry("/etc/alternatives/rexx", 0o100644, 64),
                entry_full(
                    "/usr/lib64/libmupdf.so.28",
                    0o120777,
                    0,
                    "root",
                    "root",
                    "libmupdf.so.28.1"
                ),
            ]
        );
    }

    #[test]
    fn read_rpm_reads_headers_only() {
        // Trailing payload bytes are never read.
        let mut rpm = build_rpm_with_flags("x", &[], &[("/usr/bin/x", 0o100644, 0, "")]);
        rpm.extend_from_slice(b"trailing payload bytes, never read");
        let package = read_bytes(&rpm).unwrap();
        assert_eq!(package.files, vec![entry("/usr/bin/x", 0o100644, 0)]);
    }

    #[test]
    fn read_rpm_reads_non_utf8_file_names_lossily() {
        let main = build_header(&[
            name_tag(),
            (TAG_DIRNAMES, TYPE_STRING_ARRAY, b"/usr/bin/\0".to_vec()),
            (TAG_BASENAMES, TYPE_STRING_ARRAY, b"\xff\0".to_vec()),
            (TAG_DIRINDEXES, TYPE_INT32, 0u32.to_be_bytes().to_vec()),
            (
                TAG_FILEMODES,
                TYPE_INT16,
                0o100644u16.to_be_bytes().to_vec(),
            ),
            (TAG_FILEFLAGS, TYPE_INT32, 0u32.to_be_bytes().to_vec()),
            (TAG_FILELINKTOS, TYPE_STRING_ARRAY, b"\0".to_vec()),
        ]);
        let package = read_bytes(&build_rpm_with_main(&main)).unwrap();
        assert_eq!(
            package.files,
            vec![entry_full("/usr/bin/\u{fffd}", 0o100644, 0, "", "", "")]
        );
    }

    #[test]
    fn neutralise_encoding_covers_utf8_spellings() {
        // Every spelling of the utf-8 declaration is
        // neutralised, not only the exact lowercase form: a
        // case-insensitive or hyphenless declaration must not
        // leave the crate's strict filename path in force.
        // Other declarations, and values that merely start
        // with a spelling, stay untouched.
        let neutralised = |value: &[u8]| {
            let mut buf = vec![0u8; 16 + value.len()];
            buf[0..4].copy_from_slice(&TAG_ENCODING.to_be_bytes());
            buf[4..8].copy_from_slice(&RPM_TYPE_STRING.to_be_bytes());
            buf[16..].copy_from_slice(value);
            neutralise_encoding(&mut buf, 0, 1, value.len() as u32);
            buf[16..].to_vec()
        };
        for (value, expected) in [
            (&b"utf-8\0"[..], &b"utf-9\0"[..]),
            (&b"UTF-8\0"[..], &b"UTF-9\0"[..]),
            (&b"Utf-8\0"[..], &b"Utf-9\0"[..]),
            (&b"utf8\0"[..], &b"utf9\0"[..]),
            (&b"UTF8\0"[..], &b"UTF9\0"[..]),
            (&b"utf_8\0"[..], &b"utf_9\0"[..]),
            (&b"utf 8\0"[..], &b"utf 9\0"[..]),
            (&b" utf-8 \0"[..], &b" utf-9 \0"[..]),
            (&b"\"utf-8\"\0"[..], &b"\"utf-9\"\0"[..]),
            (&b"'utf_8'\0"[..], &b"'utf_9'\0"[..]),
            (&b"latin-1\0"[..], &b"latin-1\0"[..]),
            (&b"utf-8x\0"[..], &b"utf-8x\0"[..]),
            (&b"utf8x\0"[..], &b"utf8x\0"[..]),
        ] {
            assert_eq!(neutralised(value), expected, "value {value:?}");
        }
    }

    #[test]
    fn read_rpm_reads_non_utf8_file_names_lossily_with_an_encoding_tag() {
        // A header declaring RPMTAG_ENCODING=utf-8 — what modern
        // rpmbuild writes — must still read a non-UTF-8 filename
        // lossily: geectl reads filenames lossily unconditionally,
        // and the crate's getters go strict on a utf-8-declared
        // header. The uppercase and hyphenless spellings read
        // the same way.
        for encoding in [&b"utf-8\0"[..], &b"UTF-8\0"[..], &b"utf8\0"[..]] {
            let main = build_header(&[
                name_tag(),
                (TAG_ENCODING, TYPE_STRING, encoding.to_vec()),
                (TAG_DIRNAMES, TYPE_STRING_ARRAY, b"/usr/bin/\0".to_vec()),
                (TAG_BASENAMES, TYPE_STRING_ARRAY, b"\xff\0".to_vec()),
                (TAG_DIRINDEXES, TYPE_INT32, 0u32.to_be_bytes().to_vec()),
                (
                    TAG_FILEMODES,
                    TYPE_INT16,
                    0o100644u16.to_be_bytes().to_vec(),
                ),
                (TAG_FILEFLAGS, TYPE_INT32, 0u32.to_be_bytes().to_vec()),
                (TAG_FILELINKTOS, TYPE_STRING_ARRAY, b"\0".to_vec()),
            ]);
            let package = read_bytes(&build_rpm_with_main(&main)).unwrap();
            assert_eq!(
                package.files,
                vec![entry_full("/usr/bin/\u{fffd}", 0o100644, 0, "", "", "")],
                "encoding {encoding:?}"
            );
        }
    }

    #[test]
    fn read_rpm_reads_a_name_stored_as_i18n_string() {
        // The old reader accepted a NAME stored as an I18NSTRING
        // table; the crate's plain string getter does not, so the
        // name reads through the I18N-string getter.
        let main = build_header(&[
            (TAG_NAME, TYPE_I18NSTRING, b"test\0".to_vec()),
            (TAG_DIRNAMES, TYPE_STRING_ARRAY, b"/usr/bin/\0".to_vec()),
            (TAG_BASENAMES, TYPE_STRING_ARRAY, b"x\0".to_vec()),
            (TAG_DIRINDEXES, TYPE_INT32, 0u32.to_be_bytes().to_vec()),
            (
                TAG_FILEMODES,
                TYPE_INT16,
                0o100644u16.to_be_bytes().to_vec(),
            ),
            (TAG_FILEFLAGS, TYPE_INT32, 0u32.to_be_bytes().to_vec()),
            (TAG_FILELINKTOS, TYPE_STRING_ARRAY, b"\0".to_vec()),
        ]);
        let package = read_bytes(&build_rpm_with_main(&main)).unwrap();
        assert_eq!(package.name, "test");
        assert_eq!(
            package.files,
            vec![entry_full("/usr/bin/x", 0o100644, 0, "", "", "")]
        );
    }

    #[test]
    fn read_rpm_refuses_a_file_list_tag_stored_as_a_plain_string() {
        // A string-array tag stored as a plain string is
        // malformed: the crate reads it leniently as a
        // one-element array, where the old reader required the
        // array type and errored.
        let main = build_header(&[
            name_tag(),
            (TAG_DIRNAMES, TYPE_STRING_ARRAY, b"/usr/bin/\0".to_vec()),
            (TAG_BASENAMES, TYPE_STRING, b"x\0".to_vec()),
            (TAG_DIRINDEXES, TYPE_INT32, 0u32.to_be_bytes().to_vec()),
            (
                TAG_FILEMODES,
                TYPE_INT16,
                0o100644u16.to_be_bytes().to_vec(),
            ),
            (TAG_FILEFLAGS, TYPE_INT32, 0u32.to_be_bytes().to_vec()),
            (TAG_FILELINKTOS, TYPE_STRING_ARRAY, b"\0".to_vec()),
        ]);
        let error = read_bytes(&build_rpm_with_main(&main)).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
        assert!(
            error
                .to_string()
                .contains("RPM tag basenames (1117) is present but unparsable"),
            "got: {error}"
        );
    }

    #[test]
    fn read_rpm_refuses_duplicate_identity_and_digest_tags() {
        // A duplicated identity or digest tag is malformed the
        // same way a duplicated file-list tag is: the first
        // copy would silently win when checking candidate
        // identity or file digests, so refuse instead of
        // guessing which one the packager meant.
        for (tag, typ, data, name) in [
            (
                TAG_FILEDIGESTS,
                TYPE_STRING_ARRAY,
                b"aaa\0".to_vec(),
                "file digests",
            ),
            (TAG_ARCH, TYPE_STRING, b"x86_64\0".to_vec(), "arch"),
            (TAG_VERSION, TYPE_STRING, b"1.0\0".to_vec(), "version"),
            (TAG_RELEASE, TYPE_STRING, b"1\0".to_vec(), "release"),
            (TAG_EPOCH, TYPE_INT32, 1u32.to_be_bytes().to_vec(), "epoch"),
        ] {
            let main = build_header(&[name_tag(), (tag, typ, data.clone()), (tag, typ, data)]);
            let error = read_bytes(&build_rpm_with_main(&main)).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::InvalidInput);
            assert!(
                error
                    .to_string()
                    .contains(&format!("RPM header carries a duplicate {name} tag")),
                "tag {tag}: got: {error}"
            );
        }
        // FILEDIGESTS stored as a plain string is refused like
        // the other file-list string arrays, not read leniently
        // as a one-element array.
        let main = build_header(&[
            name_tag(),
            (TAG_FILEDIGESTS, TYPE_STRING, b"aaa\0".to_vec()),
        ]);
        let error = read_bytes(&build_rpm_with_main(&main)).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
        assert!(
            error
                .to_string()
                .contains("RPM tag file digests (1035) is present but unparsable"),
            "got: {error}"
        );
    }

    #[test]
    fn read_rpm_names_the_tag_with_an_unterminated_string() {
        // An unterminated string in a tag geectl reads fails the
        // crate's eager parse without naming the tag; the error
        // names it the way the old per-tag reader did. BASENAMES
        // is the last entry so no later NUL byte can terminate
        // it by accident.
        let main = build_header(&[
            name_tag(),
            (TAG_DIRNAMES, TYPE_STRING_ARRAY, b"/usr/bin/\0".to_vec()),
            (TAG_DIRINDEXES, TYPE_INT32, 0u32.to_be_bytes().to_vec()),
            (
                TAG_FILEMODES,
                TYPE_INT16,
                0o100644u16.to_be_bytes().to_vec(),
            ),
            (TAG_FILEFLAGS, TYPE_INT32, 0u32.to_be_bytes().to_vec()),
            (TAG_FILELINKTOS, TYPE_STRING_ARRAY, b"\0".to_vec()),
            (TAG_BASENAMES, TYPE_STRING_ARRAY, b"xyz".to_vec()),
        ]);
        let mut rpm = build_rpm_with_main(&main);
        patch_entry_count(&mut rpm, TAG_BASENAMES, 1);
        let error = read_bytes(&rpm).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
        assert!(
            error
                .to_string()
                .contains("RPM tag basenames (1117) is present but unparsable"),
            "got: {error}"
        );
    }

    #[test]
    fn read_rpm_refuses_a_non_utf8_package_name() {
        // A package name that is not valid UTF-8 is no name: the
        // old reader errored, and the crate's lossy fallback
        // would otherwise read it with U+FFFD.
        let main = build_header(&[(TAG_NAME, TYPE_STRING, b"\xff\0".to_vec())]);
        let error = read_bytes(&build_rpm_with_main(&main)).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
        assert!(
            error.to_string().contains("has no package name"),
            "got: {error}"
        );
    }

    #[test]
    fn read_rpm_refuses_an_empty_package_name() {
        // An empty or whitespace-only NAME is no name, the same
        // refusal a missing or non-UTF-8 name gets: an empty
        // package name would alias every other empty-named
        // package downstream.
        for name in [&b"\0"[..], b" \0", b"\t \0"] {
            let main = build_header(&[(TAG_NAME, TYPE_STRING, name.to_vec())]);
            let error = read_bytes(&build_rpm_with_main(&main)).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::InvalidInput);
            assert!(
                error.to_string().contains("has no package name"),
                "name {name:?}: {error}"
            );
        }
        let main = build_header(&[(TAG_NAME, TYPE_STRING, b"\0".to_vec())]);
        let error = read_bytes(&build_rpm_with_main(&main)).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
        assert!(
            error.to_string().contains("has no package name"),
            "got: {error}"
        );
    }

    #[test]
    fn read_rpm_survives_a_provides_tag_stored_as_a_plain_string() {
        // A PROVIDENAME stored as a plain string degrades to no
        // provides, the way the old reader degraded it: its
        // string-array read accepted only STRING_ARRAY and
        // I18NSTRING. The type refusal for file-list tags does
        // not apply to provides.
        let main = build_header(&[
            name_tag(),
            (TAG_PROVIDENAME, TYPE_STRING, b"libfoo.so.1\0".to_vec()),
        ]);
        let package = read_bytes(&build_rpm_with_main(&main)).unwrap();
        assert_eq!(package.name, "test");
        assert!(package.sonames.is_empty());
    }

    #[test]
    fn read_rpm_survives_a_provides_tag_stored_as_int32() {
        // A PROVIDENAME stored as INT32 degrades to no provides
        // too: the walk cannot run on it, since its store bytes
        // are not strings — an INT32 count the store cannot
        // satisfy as numbers would fail the crate's numeric
        // parse outright.
        let main = build_header(&[
            name_tag(),
            (TAG_PROVIDENAME, TYPE_INT32, b"a\0b\0c\0d\0".to_vec()),
        ]);
        let mut rpm = build_rpm_with_main(&main);
        patch_entry_count(&mut rpm, TAG_PROVIDENAME, 4);
        let package = read_bytes(&rpm).unwrap();
        assert!(package.sonames.is_empty());
    }

    #[test]
    fn read_rpm_reads_non_utf8_file_names_lossily_with_a_duplicated_encoding_tag() {
        // A duplicated RPMTAG_ENCODING — a non-utf-8 declaration
        // first, a utf-8 declaration second — must still read a
        // non-UTF-8 filename lossily: the crate treats the header
        // as utf-8 when any entry declares it, so every entry is
        // neutralised, not just the first.
        let main = build_header(&[
            name_tag(),
            (TAG_ENCODING, TYPE_STRING, b"latin-1\0".to_vec()),
            (TAG_ENCODING, TYPE_STRING, b"utf-8\0".to_vec()),
            (TAG_DIRNAMES, TYPE_STRING_ARRAY, b"/usr/bin/\0".to_vec()),
            (TAG_BASENAMES, TYPE_STRING_ARRAY, b"\xff\0".to_vec()),
            (TAG_DIRINDEXES, TYPE_INT32, 0u32.to_be_bytes().to_vec()),
            (
                TAG_FILEMODES,
                TYPE_INT16,
                0o100644u16.to_be_bytes().to_vec(),
            ),
            (TAG_FILEFLAGS, TYPE_INT32, 0u32.to_be_bytes().to_vec()),
            (TAG_FILELINKTOS, TYPE_STRING_ARRAY, b"\0".to_vec()),
        ]);
        let package = read_bytes(&build_rpm_with_main(&main)).unwrap();
        assert_eq!(
            package.files,
            vec![entry_full("/usr/bin/\u{fffd}", 0o100644, 0, "", "", "")]
        );
    }

    #[test]
    fn read_rpm_refuses_a_duplicate_file_list_tag() {
        let main = build_header(&[
            name_tag(),
            (TAG_DIRNAMES, TYPE_STRING_ARRAY, b"/usr/bin/\0".to_vec()),
            (TAG_BASENAMES, TYPE_STRING_ARRAY, b"x\0".to_vec()),
            (TAG_BASENAMES, TYPE_STRING_ARRAY, b"y\0".to_vec()),
            (TAG_DIRINDEXES, TYPE_INT32, 0u32.to_be_bytes().to_vec()),
            (
                TAG_FILEMODES,
                TYPE_INT16,
                0o100644u16.to_be_bytes().to_vec(),
            ),
            (TAG_FILEFLAGS, TYPE_INT32, 0u32.to_be_bytes().to_vec()),
            (TAG_FILELINKTOS, TYPE_STRING_ARRAY, b"\0".to_vec()),
        ]);
        let error = read_bytes(&build_rpm_with_main(&main)).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
        assert!(
            error.to_string().contains("duplicate basenames tag"),
            "got: {error}"
        );
    }

    #[test]
    fn read_rpm_refuses_a_duplicate_name_tag() {
        let main = build_header(&[
            name_tag(),
            name_tag(),
            (TAG_DIRNAMES, TYPE_STRING_ARRAY, b"/usr/bin/\0".to_vec()),
            (TAG_BASENAMES, TYPE_STRING_ARRAY, b"x\0".to_vec()),
            (TAG_DIRINDEXES, TYPE_INT32, 0u32.to_be_bytes().to_vec()),
            (
                TAG_FILEMODES,
                TYPE_INT16,
                0o100644u16.to_be_bytes().to_vec(),
            ),
            (TAG_FILEFLAGS, TYPE_INT32, 0u32.to_be_bytes().to_vec()),
            (TAG_FILELINKTOS, TYPE_STRING_ARRAY, b"\0".to_vec()),
        ]);
        let error = read_bytes(&build_rpm_with_main(&main)).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
        assert!(
            error.to_string().contains("duplicate name tag"),
            "got: {error}"
        );
    }

    #[test]
    fn read_rpm_refuses_a_duplicate_provides_tag() {
        let main = build_header(&[
            name_tag(),
            (
                TAG_PROVIDENAME,
                TYPE_STRING_ARRAY,
                b"libfoo.so.1\0".to_vec(),
            ),
            (
                TAG_PROVIDENAME,
                TYPE_STRING_ARRAY,
                b"libfoo.so.1\0".to_vec(),
            ),
            (TAG_DIRNAMES, TYPE_STRING_ARRAY, b"/usr/bin/\0".to_vec()),
            (TAG_BASENAMES, TYPE_STRING_ARRAY, b"x\0".to_vec()),
            (TAG_DIRINDEXES, TYPE_INT32, 0u32.to_be_bytes().to_vec()),
            (
                TAG_FILEMODES,
                TYPE_INT16,
                0o100644u16.to_be_bytes().to_vec(),
            ),
            (TAG_FILEFLAGS, TYPE_INT32, 0u32.to_be_bytes().to_vec()),
            (TAG_FILELINKTOS, TYPE_STRING_ARRAY, b"\0".to_vec()),
        ]);
        let error = read_bytes(&build_rpm_with_main(&main)).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
        assert!(
            error.to_string().contains("duplicate provides tag"),
            "got: {error}"
        );
    }

    #[test]
    fn read_rpm_refuses_a_duplicate_optional_file_list_tag() {
        let main = build_header(&[
            name_tag(),
            (TAG_DIRNAMES, TYPE_STRING_ARRAY, b"/usr/bin/\0".to_vec()),
            (TAG_BASENAMES, TYPE_STRING_ARRAY, b"x\0".to_vec()),
            (TAG_DIRINDEXES, TYPE_INT32, 0u32.to_be_bytes().to_vec()),
            (
                TAG_FILEMODES,
                TYPE_INT16,
                0o100644u16.to_be_bytes().to_vec(),
            ),
            (TAG_FILEFLAGS, TYPE_INT32, 0u32.to_be_bytes().to_vec()),
            (TAG_FILELINKTOS, TYPE_STRING_ARRAY, b"\0".to_vec()),
            (TAG_FILELINKTOS, TYPE_STRING_ARRAY, b"\0".to_vec()),
        ]);
        let error = read_bytes(&build_rpm_with_main(&main)).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
        assert!(
            error.to_string().contains("duplicate link targets tag"),
            "got: {error}"
        );
    }

    #[test]
    fn read_rpm_refuses_file_list_tags_without_names() {
        // One single-tag header per file-list tag: a tag without
        // basenames is a partial tag set, not a package with no
        // files. DIRNAMES is the sharp case: no length check
        // compares it to anything, so only this check catches it.
        for tag in [
            (TAG_DIRNAMES, TYPE_STRING_ARRAY, b"/usr/bin/\0".to_vec()),
            (TAG_DIRINDEXES, TYPE_INT32, 0u32.to_be_bytes().to_vec()),
            (TAG_FILEFLAGS, TYPE_INT32, 0u32.to_be_bytes().to_vec()),
            (
                TAG_FILEMODES,
                TYPE_INT16,
                0o100644u16.to_be_bytes().to_vec(),
            ),
            (TAG_FILELINKTOS, TYPE_STRING_ARRAY, b"\0".to_vec()),
            (TAG_FILEUSERNAME, TYPE_STRING_ARRAY, b"root\0".to_vec()),
            (TAG_FILEGROUPNAME, TYPE_STRING_ARRAY, b"root\0".to_vec()),
        ] {
            let main = build_header(&[name_tag(), (tag.0, tag.1, tag.2)]);
            let error = read_bytes(&build_rpm_with_main(&main)).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::InvalidInput);
            assert!(
                error.to_string().contains("present without basenames"),
                "got: {error}"
            );
        }
    }

    #[test]
    fn read_rpm_refuses_a_partial_file_list_tag_set() {
        // Names without the rest of the tag set: the modes, flags,
        // and link targets are missing while names are present.
        let main = build_header(&[
            name_tag(),
            (TAG_BASENAMES, TYPE_STRING_ARRAY, b"x\0".to_vec()),
        ]);
        let error = read_bytes(&build_rpm_with_main(&main)).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
        assert!(
            error.to_string().contains("disagree on length"),
            "got: {error}"
        );
    }

    #[test]
    fn read_rpm_refuses_file_flags_that_disagree_on_length() {
        // Every tag agrees but the flags: two files, one flag.
        let main = build_header(&[
            name_tag(),
            (TAG_DIRNAMES, TYPE_STRING_ARRAY, b"/usr/bin/\0".to_vec()),
            (TAG_BASENAMES, TYPE_STRING_ARRAY, b"x\0y\0".to_vec()),
            (
                TAG_DIRINDEXES,
                TYPE_INT32,
                [0u32, 0u32]
                    .iter()
                    .flat_map(|v| v.to_be_bytes())
                    .collect::<Vec<u8>>(),
            ),
            (
                TAG_FILEMODES,
                TYPE_INT16,
                [0o100644u16, 0o100644u16]
                    .iter()
                    .flat_map(|v| v.to_be_bytes())
                    .collect::<Vec<u8>>(),
            ),
            (TAG_FILEFLAGS, TYPE_INT32, 0u32.to_be_bytes().to_vec()),
            (TAG_FILELINKTOS, TYPE_STRING_ARRAY, b"\0\0".to_vec()),
        ]);
        let error = read_bytes(&build_rpm_with_main(&main)).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
        assert!(
            error.to_string().contains("disagree on length"),
            "got: {error}"
        );
    }

    #[test]
    fn perms_render_like_installcheck() {
        assert_eq!(render_perms(0o100644), "-644");
        assert_eq!(render_perms(0o120777), "l777");
        assert_eq!(render_perms(0o040755), "d755");
        assert_eq!(render_perms(0o020644), "c644");
        assert_eq!(render_perms(0o104755), "-4755");
    }

    #[test]
    fn fflags_render_installcheck_letters() {
        assert_eq!(render_fflags(0), "");
        assert_eq!(render_fflags(64), "g");
        assert_eq!(render_fflags(1 | 16 | 64), "cng");
        assert_eq!(render_fflags(2 | 1), "dc");
        assert_eq!(render_fflags(4), "4");
        assert_eq!(render_fflags(1 << 12), "10000");
    }

    #[test]
    fn join_reports_mode_and_flag_differences() {
        let a = vec![
            entry("/etc/alternatives/rexx", 0o100644, 64),
            entry("/usr/bin/rexx", 0o120777, 0),
            entry("/usr/bin/only-a", 0o100755, 0),
        ];
        let b = vec![
            entry("/etc/alternatives/rexx", 0o100755, 64),
            entry("/usr/bin/rexx", 0o120777, 64),
            entry("/usr/bin/only-b", 0o100755, 0),
        ];
        assert_eq!(
            find_install_conflicts(&a, &b),
            vec![
                InstallConflict {
                    path: "/etc/alternatives/rexx".to_string(),
                    a: entry("/etc/alternatives/rexx", 0o100644, 64),
                    b: entry("/etc/alternatives/rexx", 0o100755, 64),
                },
                InstallConflict {
                    path: "/usr/bin/rexx".to_string(),
                    a: entry("/usr/bin/rexx", 0o120777, 0),
                    b: entry("/usr/bin/rexx", 0o120777, 64),
                },
            ]
        );
        assert_eq!(count_shared_paths(&a, &b), 2);
    }

    #[test]
    fn identical_regular_files_conflict() {
        // Installcheck has no checksums: two regular files with
        // identical mode and flags still conflict.
        let a = vec![entry("/usr/bin/x", 0o100755, 0)];
        let b = vec![entry("/usr/bin/x", 0o100755, 0)];
        let conflicts = find_install_conflicts(&a, &b);
        assert_eq!(conflicts.len(), 1);
        assert_eq!(render_conflict(&conflicts[0]), "  /usr/bin/x");
        assert_eq!(count_shared_paths(&a, &b), 1);
    }

    #[test]
    fn identical_directories_symlinks_and_ghosts_are_not_conflicts() {
        let a = vec![
            entry("/usr/share/doc", 0o040755, 0),
            entry_full(
                "/usr/bin/rexx",
                0o120777,
                0,
                "root",
                "root",
                "/etc/alternatives/rexx",
            ),
            entry("/etc/alternatives/rexx", 0o100644, 64),
        ];
        let b = a.clone();
        assert!(find_install_conflicts(&a, &b).is_empty());
        assert_eq!(count_shared_paths(&a, &b), 3);
    }

    #[test]
    fn symlink_target_and_owner_differences_conflict() {
        let a = vec![
            entry_full(
                "/usr/bin/rexx",
                0o120777,
                0,
                "root",
                "root",
                "/etc/alternatives/rexx",
            ),
            entry_full("/usr/bin/x", 0o100755, 0, "root", "root", ""),
        ];
        let b = vec![
            entry_full("/usr/bin/rexx", 0o120777, 0, "root", "root", "/other/rexx"),
            entry_full("/usr/bin/x", 0o100755, 0, "bin", "bin", ""),
        ];
        let conflicts = find_install_conflicts(&a, &b);
        assert_eq!(conflicts.len(), 2);
        // Differing regular files and symlinks print bare.
        assert_eq!(render_conflict(&conflicts[0]), "  /usr/bin/rexx");
        assert_eq!(render_conflict(&conflicts[1]), "  /usr/bin/x");
    }

    #[test]
    fn conflict_key_fields_cannot_alias_across_boundaries() {
        // Owner and group compare as separate fields: a colon
        // inside one must not alias a different owner/group
        // split into the same key, or two differently owned
        // directories read as the same co-owned directory.
        let a = vec![entry_full("/usr/share/doc", 0o040755, 0, "a:b", "c", "")];
        let b = vec![entry_full("/usr/share/doc", 0o040755, 0, "a", "b:c", "")];
        let conflicts = find_install_conflicts(&a, &b);
        assert_eq!(conflicts.len(), 1);
        assert_eq!(
            render_conflict(&conflicts[0]),
            "  /usr/share/doc [mode mismatch: d755 a:b:c, d755 a:b:c]"
        );
        // The link target is its own field too: a group carrying
        // the separator text must not alias a different target.
        let a = vec![entry_full("/usr/bin/rexx", 0o120777, 0, "a", "b -> c", "d")];
        let b = vec![entry_full("/usr/bin/rexx", 0o120777, 0, "a", "b", "c -> d")];
        assert_eq!(find_install_conflicts(&a, &b).len(), 1);
    }

    #[test]
    fn duplicate_paths_pair_against_every_match() {
        // Directories render their modes, so the two pairs are two
        // distinct lines: a duplicate pairs against every match.
        let a = vec![
            entry("/usr/share/doc", 0o040700, 0),
            entry("/usr/share/doc", 0o040600, 0),
        ];
        let b = vec![entry("/usr/share/doc", 0o040755, 0)];
        let conflicts = find_install_conflicts(&a, &b);
        assert_eq!(conflicts.len(), 2);
        assert_eq!(
            render_conflict(&conflicts[0]),
            "  /usr/share/doc [mode mismatch: d600 root:root, d755 root:root]"
        );
        assert_eq!(
            render_conflict(&conflicts[1]),
            "  /usr/share/doc [mode mismatch: d700 root:root, d755 root:root]"
        );
    }

    #[test]
    fn ghost_directory_loses_its_flag_on_parse() {
        let a = read_bytes(&build_rpm_with_flags(
            "a",
            &[],
            &[("/etc/foo", 0o040755, 64, "")],
        ))
        .unwrap()
        .files;
        let b = read_bytes(&build_rpm_with_flags(
            "b",
            &[],
            &[("/etc/foo", 0o040755, 0, "")],
        ))
        .unwrap()
        .files;
        assert!(find_install_conflicts(&a, &b).is_empty());
    }

    #[test]
    fn ghost_file_with_no_permissions_reads_as_plain_mode() {
        let a = read_bytes(&build_rpm_with_flags(
            "a",
            &[],
            &[("/usr/bin/x", 0o100000, 64, "")],
        ))
        .unwrap()
        .files;
        let b = read_bytes(&build_rpm_with_flags(
            "b",
            &[],
            &[("/usr/bin/x", 0o100644, 64, "")],
        ))
        .unwrap()
        .files;
        assert!(find_install_conflicts(&a, &b).is_empty());
    }

    #[test]
    fn ghost_file_with_mode_zero_is_not_normalised() {
        // Only the 100000 form is rewritten, as installcheck's
        // `s/^100000/100644/` rewrites it: a ghost recorded with
        // mode 0 keeps mode 0, so it still conflicts with a 100644
        // ghost.
        let a = read_bytes(&build_rpm_with_flags(
            "a",
            &[],
            &[("/usr/bin/x", 0, 64, "")],
        ))
        .unwrap()
        .files;
        let b = read_bytes(&build_rpm_with_flags(
            "b",
            &[],
            &[("/usr/bin/x", 0o100644, 64, "")],
        ))
        .unwrap()
        .files;
        let conflicts = find_install_conflicts(&a, &b);
        assert_eq!(conflicts.len(), 1);
        assert_eq!(
            render_conflict(&conflicts[0]),
            "  /usr/bin/x [mode mismatch: g ?000 root:root, g -644 root:root]"
        );
    }

    #[test]
    fn ghost_against_plain_file_conflicts() {
        let a = vec![entry("/usr/bin/x", 0o100644, 64)];
        let b = vec![entry("/usr/bin/x", 0o100644, 0)];
        let conflicts = find_install_conflicts(&a, &b);
        assert_eq!(conflicts.len(), 1);
        assert_eq!(
            render_conflict(&conflicts[0]),
            "  /usr/bin/x [mode mismatch: g -644 root:root, -644 root:root]"
        );
    }

    #[test]
    fn uefi_certificates_are_excluded() {
        let a = vec![
            entry("/etc/uefi/certs/foo.crt", 0o100644, 0),
            entry("/etc/uefi/certs/foo.crt.bak", 0o100644, 0),
            entry("/etc/uefi/certs/crt-list", 0o100644, 0),
        ];
        let b = vec![
            entry("/etc/uefi/certs/foo.crt", 0o100755, 0),
            entry("/etc/uefi/certs/foo.crt.bak", 0o100755, 0),
            entry("/etc/uefi/certs/crt-list", 0o100755, 0),
        ];
        assert!(find_install_conflicts(&a, &b).is_empty());
        // But a sibling under the same prefix without `crt` still
        // conflicts: the exclusion is the `crt` match, not the
        // prefix alone.
        let a = vec![entry("/etc/uefi/certs/foo", 0o100644, 0)];
        let b = vec![entry("/etc/uefi/certs/foo", 0o100755, 0)];
        assert_eq!(find_install_conflicts(&a, &b).len(), 1);
    }

    #[test]
    fn uefi_certificates_are_not_counted_as_shared() {
        let a = vec![
            entry("/etc/uefi/certs/foo.crt", 0o100644, 0),
            entry("/usr/bin/x", 0o100755, 0),
        ];
        let b = vec![
            entry("/etc/uefi/certs/foo.crt", 0o100755, 0),
            entry("/usr/bin/x", 0o100755, 0),
        ];
        // The cert is shared but excluded from the join, so the
        // count covers only the compared surface.
        assert_eq!(count_shared_paths(&a, &b), 1);
    }

    #[test]
    fn duplicate_paths_do_not_repeat_conflict_lines() {
        // Two RPMs on one side shipping the same file pair against
        // one match, but the line is reported once.
        let a = vec![
            entry("/usr/bin/x", 0o100644, 0),
            entry("/usr/bin/x", 0o100644, 0),
        ];
        let b = vec![entry("/usr/bin/x", 0o100755, 0)];
        let conflicts = find_install_conflicts(&a, &b);
        assert_eq!(conflicts.len(), 1);
        // Against several matches the pairs render as the same bare
        // line — regular files print just the path — so all six
        // pairs collapse to one line, not four: the dedup is on the
        // rendered line, not on the mode-key triple.
        let a = vec![
            entry("/usr/bin/x", 0o100644, 0),
            entry("/usr/bin/x", 0o100644, 0),
            entry("/usr/bin/x", 0o100755, 0),
        ];
        let b = vec![
            entry("/usr/bin/x", 0o100644, 0),
            entry("/usr/bin/x", 0o100755, 0),
        ];
        let conflicts = find_install_conflicts(&a, &b);
        assert_eq!(conflicts.len(), 1);
        assert_eq!(render_conflict(&conflicts[0]), "  /usr/bin/x");
        // Mirror case: the same path with different modes on the
        // first side only renders as the same bare line too.
        let a = vec![
            entry("/usr/bin/x", 0o100644, 0),
            entry("/usr/bin/x", 0o100755, 0),
        ];
        let b = vec![entry("/usr/bin/x", 0o100644, 0)];
        let conflicts = find_install_conflicts(&a, &b);
        assert_eq!(conflicts.len(), 1);
        // Distinct rendered lines for one path are kept: two
        // directory modes against one match are two brackets.
        let a = vec![
            entry("/usr/share/doc", 0o040700, 0),
            entry("/usr/share/doc", 0o040600, 0),
        ];
        let b = vec![entry("/usr/share/doc", 0o040755, 0)];
        let conflicts = find_install_conflicts(&a, &b);
        assert_eq!(conflicts.len(), 2);
    }

    #[test]
    fn conflict_renders_like_installcheck() {
        // Differing regular files print bare.
        let mode_conflict = InstallConflict {
            path: "/etc/alternatives/rexx".to_string(),
            a: entry("/etc/alternatives/rexx", 0o100644, 0),
            b: entry("/etc/alternatives/rexx", 0o100755, 0),
        };
        assert_eq!(render_conflict(&mode_conflict), "  /etc/alternatives/rexx");
        // Differing ghosts carry the bracket.
        let ghost_conflict = InstallConflict {
            path: "/etc/alternatives/rexx".to_string(),
            a: entry("/etc/alternatives/rexx", 0o100644, 64),
            b: entry("/etc/alternatives/rexx", 0o100755, 64),
        };
        assert_eq!(
            render_conflict(&ghost_conflict),
            "  /etc/alternatives/rexx [mode mismatch: g -644 root:root, g -755 root:root]"
        );
        // A ghost side carries the mode-mismatch bracket.
        let flag_conflict = InstallConflict {
            path: "/usr/bin/rexx".to_string(),
            a: entry("/usr/bin/rexx", 0o120777, 0),
            b: entry("/usr/bin/rexx", 0o120777, 64),
        };
        assert_eq!(
            render_conflict(&flag_conflict),
            "  /usr/bin/rexx [mode mismatch: l777 root:root, g l777 root:root]"
        );
        // An identical regular file conflicts, bare.
        let identical = InstallConflict {
            path: "/usr/bin/x".to_string(),
            a: entry("/usr/bin/x", 0o100644, 0),
            b: entry("/usr/bin/x", 0o100644, 0),
        };
        assert_eq!(render_conflict(&identical), "  /usr/bin/x");
    }
    #[test]
    fn payload_entry_single_size_api_keeps_its_shape() {
        // The single-size entry keeps its literal shape and
        // size read, and the single-size builder judges a
        // symlink at zero beside the regular file's bytes and
        // the ghost's absence; the by-format builder beside it
        // carries the legacy target size.
        let literal = RpmPayloadEntry {
            name: "/usr/libz.so.1".to_string(),
            size: Some(0),
        };
        assert_eq!(literal.size, Some(0));
        let (entries, by_format) = payload_entry_lists_for(&[
            ("libz.so.1", SYMLINK, 13, 0, 1, 7),
            ("file", 0o100644, 5, 0, 1, 8),
            ("ghost", 0o100644, 5, FLAG_GHOST as i32, 1, 9),
        ]);
        assert_eq!(
            entries
                .iter()
                .map(|entry| (entry.name.as_str(), entry.size))
                .collect::<Vec<_>>(),
            vec![
                ("/usr/libz.so.1", Some(0)),
                ("/usr/file", Some(5)),
                ("/usr/ghost", None),
            ]
        );
        assert_eq!(by_format[0].stripped_size, Some(0));
        assert_eq!(by_format[0].legacy_size, Some(13));
        // The single-size scan judges the same size in both
        // formats: a legacy regular entry at its size scans
        // clean, and a legacy symlink target body refuses
        // against the zero size.
        let bounds = RpmPayloadClaimBounds {
            max_payload_bytes: 1024 * 1024,
            max_path_bytes: 4096,
        };
        let trailer = legacy_cpio_entry("TRAILER!!!", &[]);
        let mut legacy = legacy_cpio_entry("./usr/libz.so.1", &[]);
        legacy.extend(legacy_cpio_entry("./usr/file", b"hello"));
        legacy.extend(&trailer);
        let (_, result) =
            validate_rpm_payload_claims(&legacy, 0, rpm::CompressionType::None, &entries, &bounds);
        result.expect("single-size legacy scan at zero symlink body scans clean");
        let mut legacy = legacy_cpio_entry("./usr/libz.so.1", b"libz.so.1.3.1");
        legacy.extend(legacy_cpio_entry("./usr/file", b"hello"));
        legacy.extend(&trailer);
        let (_, result) =
            validate_rpm_payload_claims(&legacy, 0, rpm::CompressionType::None, &entries, &bounds);
        assert_eq!(
            result.unwrap_err(),
            RpmClaimError::PayloadEntrySizeMismatch {
                claimed: 13,
                expected: 0,
            }
        );
        let (_, result) = validate_rpm_payload_claims_by_format(
            &legacy,
            0,
            rpm::CompressionType::None,
            &by_format,
            &bounds,
        );
        result.expect("by-format legacy scan judges the symlink target body");
    }
}
