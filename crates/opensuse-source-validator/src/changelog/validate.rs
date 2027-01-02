//! The validation rules over a package snapshot.
//!
//! spec-has-changes-file, submission-carries-entry, spec-has-changelog and
//! patches-mentioned-in-changelog are the `factory-auto` bot (`check_source.py`,
//! `detect_mentioned_patches`); entry-sequence, changes-file-belongs-to-package,
//! files-referenced-in-spec and version-tag the source validator service;
//! entry-needs-detail, license-matches-spec, changes-file-format, bug-references,
//! upstream-releases, entry-author-matches-submitter, spec-change-coverage,
//! entry-claims-match-diff and future-entry-date the review-team rules. entry-needs-detail is a heuristic,
//! the rest are exact. upstream-releases is a port of the skill's
//! `changes-range.py`, simplified where the script prints an undated release as
//! `None`: here it prints `release`. Where a rule is already owned by the packaging
//! skill, the rule text here stays minimal and the skill file owns the detail:
//! format and content in `changelog-rules.md`, mechanics in
//! `changelog-entry.md`, the mechanical gates in `changes-lint.sh` /
//! `changes-guard.sh` / `changes-patches.sh` — the patches-mentioned-in-changelog,
//! changes-file-format and bug-references checks below are ports of those scripts,
//! simplified where the full script carries attribution logic no deterministic layer
//! needs (the simplifications are named at each check).
//!
//! A check that needs the target and has none is skipped with a
//! reason, never passed silently. A failed lookup (the target cannot
//! be read at all) is the caller's error, not a skip — see the CLI.

use super::files::needs_no_source_line;
use super::version::{VersionKey, is_version_token, normalize_version_token, same_version};
use crate::changelog::changes::{
    ARCHIVE_SUFFIXES, Entry, ParsedChanges, SEPARATOR_LEN, added_parsed_spans, bullet_marker,
    canonical_changes_ending, is_separator, normalize_changes_content, parse_borrowed,
    trim_trailing_ascii_whitespace,
};
use crate::changelog::spec::{SpecInfo, parse_spec, source_value_matches};
use crate::changelog::upstream::{Release, UpstreamReleases};
use crate::error::{Error, ErrorKind};
use crate::text::{
    canonical_ref_id, canonicalize_ref_tokens, has_suffix_ci, mentions_standalone_id,
};
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// One validation rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Rule {
    SpecHasChangesFile,
    SubmissionCarriesEntry,
    SpecHasChangelog,
    PatchesMentionedInChangelog,
    EntrySequence,
    ChangesFileBelongsToPackage,
    FilesReferencedInSpec,
    VersionTag,
    EntryNeedsDetail,
    LicenseMatchesSpec,
    ChangesFileFormat,
    BugReferences,
    UpstreamReleases,
    EntryAuthorMatchesSubmitter,
    SpecChangeCoverage,
    EntryClaimsMatchDiff,
    FutureEntryDate,
    DuplicateFileName,
}

impl Rule {
    /// The id printed in findings, kebab-case like the other validators' ids.
    pub fn id(self) -> &'static str {
        match self {
            Rule::SpecHasChangesFile => "spec-has-changes-file",
            Rule::SubmissionCarriesEntry => "submission-carries-entry",
            Rule::SpecHasChangelog => "spec-has-changelog",
            Rule::PatchesMentionedInChangelog => "patches-mentioned-in-changelog",
            Rule::EntrySequence => "entry-sequence",
            Rule::ChangesFileBelongsToPackage => "changes-file-belongs-to-package",
            Rule::FilesReferencedInSpec => "files-referenced-in-spec",
            Rule::VersionTag => "version-tag",
            Rule::EntryNeedsDetail => "entry-needs-detail",
            Rule::LicenseMatchesSpec => "license-matches-spec",
            Rule::ChangesFileFormat => "changes-file-format",
            Rule::BugReferences => "bug-references",
            Rule::UpstreamReleases => "upstream-releases",
            Rule::EntryAuthorMatchesSubmitter => "entry-author-matches-submitter",
            Rule::SpecChangeCoverage => "spec-change-coverage",
            Rule::EntryClaimsMatchDiff => "entry-claims-match-diff",
            Rule::FutureEntryDate => "future-entry-date",
            Rule::DuplicateFileName => "duplicate-file-name",
        }
    }
}

/// One finding: the rule, the file, the 1-based line (0 when the
/// finding is about the file as a whole), and the message. A
/// descending-order entry-sequence also carries the upper entry's header line
/// (`upper_line`); every other finding leaves it `None`, so the
/// gate reads the attribution structurally and never parses the
/// message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub rule: Rule,
    pub file: String,
    pub line: usize,
    pub message: String,
    /// For a descending-order entry-sequence finding, the header line of the
    /// upper entry of the pair — the entry the added entry is dated
    /// against. `None` for every other finding.
    pub upper_line: Option<usize>,
}

/// A rule that did not run, with the reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Skipped {
    pub rule: Rule,
    pub reason: String,
}

/// The result of [`validate`].
#[derive(Debug, Clone, Default)]
pub struct ValidationReport {
    pub findings: Vec<Finding>,
    pub skipped: Vec<Skipped>,
}

impl ValidationReport {
    /// True when no rule failed.
    pub fn passed(&self) -> bool {
        self.findings.is_empty()
    }
}

/// A package directory: file name to text content. Content is
/// carried only for `.spec` and `.changes` files (UTF-8 lossy);
/// every other file maps to `""` — it is present by name only, which
/// is all files-referenced-in-spec needs, and a source tarball is never read into memory
/// as text. Only top-level regular files; the directory reader
/// skips hidden files (`.`-prefixed) except the ones it judges
/// (`.spec`/`.changes`, the byte-judged set, and a signed
/// payload a detached signature in the same listing signs),
/// which a listing
/// would carry and the local gate must not drop.
#[derive(Debug, Clone, Default)]
pub struct PackageSnapshot {
    pub files: BTreeMap<String, String>,
    /// Names carried more than once with differing content:
    /// no single copy is the file, so validation reports
    /// each instead of judging whichever copy came last.
    /// Identical duplicates are one copy and never land
    /// here. The directory reader refuses name collisions
    /// outright, so only an API-built snapshot carries any.
    /// Adding this field breaks exhaustive struct literals
    /// downstream: construct with `..Default::default()` or
    /// [`PackageSnapshot::from_pairs`] instead of naming
    /// every field.
    pub ambiguous_names: Vec<String>,
}

/// The largest validator content file accepted (100 MiB): the same
/// bound the HTTP transport applies to a file read off the server
/// (`MAX_BODY_BYTES`), so the local gate and the filing check agree
/// on what a `.spec` or `.changes` file may hold — a file over the
/// cap refuses on both sides instead of one. Real files stay far
/// under it: the largest Factory `.changes` file measured,
/// kernel-source, is ~11 MiB.
pub const MAX_VALIDATOR_FILE_BYTES: usize = 100 * 1024 * 1024;

/// The most directory entries a snapshot load enumerates
/// (100,000): the per-file cap bounds one file, this bounds
/// the listing itself, so a directory of millions of names
/// refuses instead of allocating for all of them. Real
/// packages carry at most a few thousand top-level files.
pub const MAX_SNAPSHOT_ENTRIES: usize = 100_000;

/// The most content bytes a snapshot load reads in total
/// (512 MiB), across `.spec`/`.changes` content, byte-judged
/// files, and signed payloads: the per-file cap alone lets
/// many files at the cap accumulate without bound. Real
/// packages stay far under it — the largest Factory
/// `.changes` file measured is ~11 MiB and a signed payload
/// is one source tarball.
pub const MAX_SNAPSHOT_TOTAL_BYTES: usize = 512 * 1024 * 1024;

/// Read one validator content file (`.spec` or `.changes`) from a
/// package directory, bounded and symlink-safe: the shared guarded
/// read ([`crate::support::read_bounded_file_production`]) capped at
/// [`MAX_VALIDATOR_FILE_BYTES`]. A symlink — a `.spec` pointing
/// outside the package directory, say — is refused, not followed;
/// a non-regular file (a FIFO, a device) is refused before any
/// read, so it cannot hang the gate or return unbounded data; a
/// file over the cap fails instead of reading whole into memory.
/// A file that vanishes between the directory listing and the read
/// fails with `NotFound`: the snapshot fails, it never reads as an
/// empty file — the same rule the server side applies to a listed
/// file that cannot be read.
#[cfg(not(target_os = "linux"))]
fn read_validator_file(path: &std::path::Path) -> std::io::Result<Vec<u8>> {
    crate::support::read_bounded_file_production(path, MAX_VALIDATOR_FILE_BYTES)
        .map(|(_, bytes)| bytes)
}

/// The typed cause a failed `/proc/self/fd` listing carries
/// for a missing procfs: `proc_fd_listing_error` wraps the
/// listing failure in this type, and `is_missing_procfs`
/// classifies on the type, not on the `NotFound` kind — a file
/// that vanishes between the listing and the read also fails
/// with `NotFound` — and not on the rendered diagnostic, so
/// rewording the message, or a message that happens to mention
/// procfs, cannot change the classification.
#[derive(Debug)]
#[cfg(target_os = "linux")]
struct MissingProcfs {
    proc_dir: String,
    source: std::io::Error,
}

#[cfg(target_os = "linux")]
impl std::fmt::Display for MissingProcfs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "cannot list directory through {}: the snapshot read resolves the listing against the opened directory handle, which needs procfs mounted at /proc ({})",
            self.proc_dir, self.source
        )
    }
}

#[cfg(target_os = "linux")]
impl std::error::Error for MissingProcfs {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}

/// Whether this read failure is a missing procfs, as reported by
/// `proc_fd_listing_error`: the caller classifies on the typed
/// cause the listing error carries. False on platforms without
/// the procfs listing, where the snapshot read never produces
/// this failure.
#[doc(hidden)]
pub fn is_missing_procfs(e: &std::io::Error) -> bool {
    #[cfg(target_os = "linux")]
    {
        e.get_ref().is_some_and(|cause| cause.is::<MissingProcfs>())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = e;
        false
    }
}

/// The diagnostic for a failed `/proc/self/fd` listing on
/// Linux: the snapshot read resolves the listing against the
/// opened directory handle, which needs procfs mounted at
/// `/proc`. A `NotFound` here means the procfs path itself is
/// missing — the directory handle was just opened, so the
/// `/proc/self/fd/<fd>` entry exists whenever procfs is
/// mounted. Any other failure passes through unchanged, so a
/// permission error is never misreported as a missing procfs.
/// The caller classifies on `is_missing_procfs`, not on the
/// kind: a file that vanishes between the listing and the read
/// fails with `NotFound` too.
#[cfg(target_os = "linux")]
#[doc(hidden)]
pub fn proc_fd_listing_error(proc_dir: &str, e: std::io::Error) -> std::io::Error {
    if e.kind() == std::io::ErrorKind::NotFound {
        std::io::Error::new(
            e.kind(),
            MissingProcfs {
                proc_dir: proc_dir.to_string(),
                source: e,
            },
        )
    } else {
        e
    }
}

/// A validator content read failure with the offending entry's
/// name: the diagnostic names the file, and the underlying I/O
/// error stays the cause, so a caller classifying on the read
/// failure — or reporting the chain — still sees it instead of a
/// bare formatted message.
#[derive(Debug)]
struct NamedReadError {
    file_name: String,
    source: std::io::Error,
}

impl std::fmt::Display for NamedReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The displayed name escapes: a newline in it must
        // not break the diagnostic across lines. The stored
        // name stays raw for callers that judge it.
        write!(
            f,
            "{}: {}",
            crate::support::escape_display_name(&self.file_name),
            self.source
        )
    }
}

impl std::error::Error for NamedReadError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}

/// Name a failed validator content read after its entry, keeping
/// the underlying I/O error as the cause.
fn named_read_error(file_name: &std::ffi::OsStr, e: std::io::Error) -> std::io::Error {
    std::io::Error::new(
        e.kind(),
        NamedReadError {
            file_name: file_name.to_string_lossy().into_owned(),
            source: e,
        },
    )
}

/// Account one content read against the snapshot total cap
/// ([`MAX_SNAPSHOT_TOTAL_BYTES`]): commits the running total
/// only when the read fits, so a refused optional read (a
/// signed payload) leaves the total unchanged for the files
/// after it.
fn check_snapshot_total(
    total: &mut usize,
    len: usize,
    max_total_bytes: usize,
    name: &str,
) -> std::io::Result<()> {
    let next = total
        .checked_add(len)
        .filter(|next| *next <= max_total_bytes);
    match next {
        Some(next) => {
            *total = next;
            Ok(())
        }
        None => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "snapshot content exceeds {max_total_bytes} bytes at {}",
                crate::support::escape_display_name(name)
            ),
        )),
    }
}

impl PackageSnapshot {
    /// Build a snapshot from `(name, content)` pairs, as the
    /// validator registry passes them: the content rules mirror
    /// [`PackageSnapshot::from_dir`] — a `.changes` file is
    /// normalized, a `.spec` file keeps its text, every other file
    /// is present by name only with empty content. The suffixes
    /// match case-insensitively, like the reads that decode them:
    /// a `FOO.SPEC` is a spec file, not an empty one.
    pub fn from_pairs(files: &[(String, String)]) -> Self {
        let mut snapshot = PackageSnapshot::default();
        for (name, content) in files {
            let content = if has_suffix_ci(name, ".changes") {
                normalize_changes_content(content.as_bytes())
            } else if has_suffix_ci(name, ".spec") {
                content.clone()
            } else {
                String::new()
            };
            match snapshot.files.entry(name.clone()) {
                std::collections::btree_map::Entry::Vacant(entry) => {
                    entry.insert(content);
                }
                std::collections::btree_map::Entry::Occupied(entry) => {
                    // A duplicate with differing content is
                    // ambiguous: keep the first copy and
                    // record the name for the report, never
                    // silently judge the last copy.
                    if entry.get() != &content && !snapshot.ambiguous_names.contains(name) {
                        snapshot.ambiguous_names.push(name.clone());
                    }
                }
            }
        }
        snapshot
    }

    /// Refuse when the directory at `dir` is no longer the one
    /// the enumeration started from — as far as this platform can
    /// tell. On unix the identity is (device, inode) from the
    /// opened handle, a real identity, but the re-check still
    /// leaves a check-then-use window: a swap between the check
    /// and the read is not closed, only a handle-relative open
    /// would close it, and the crate forbids `unsafe`. On Windows
    /// the identity is (volume serial number, file index,
    /// creation time) from `GetFileInformationByHandle` — std
    /// exposes the index and serial only behind the unstable
    /// `windows_by_handle` feature, so the safe `winapi-util`
    /// wrapper supplies them (see
    /// `crate::support::windows_path_information`). That is a real
    /// identity like the unix pair, with the same check-then-use
    /// window; the creation time keeps a filesystem without a
    /// file index (a zero index, such as FAT) from matching
    /// every replacement on the volume.
    #[cfg(all(unix, not(target_os = "linux")))]
    fn check_dir_identity(dir: &std::path::Path, expected: (u64, u64)) -> std::io::Result<()> {
        use std::os::unix::fs::MetadataExt;
        let meta = std::fs::metadata(dir)?;
        if (meta.dev(), meta.ino()) != expected {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "directory replaced during enumeration",
            ));
        }
        Ok(())
    }

    /// The Windows re-check: (volume serial number, file index,
    /// creation time) against the captured identity — see the
    /// doc above.
    #[cfg(windows)]
    fn check_dir_identity(
        dir: &std::path::Path,
        expected: (u64, u64, Option<u64>),
    ) -> std::io::Result<()> {
        let info = crate::support::windows_path_information(dir)?;
        if (
            info.volume_serial_number(),
            info.file_index(),
            info.creation_time(),
        ) != expected
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "directory replaced during enumeration",
            ));
        }
        Ok(())
    }

    /// Read a directory into a snapshot.
    ///
    /// What binds the listing to the reads depends on the
    /// platform. On Linux the directory is opened once and the
    /// listing and the reads both resolve through that opened
    /// handle (`/proc/self/fd`), so replacing the directory
    /// between the listing and a read cannot mix names from one
    /// directory with content from another — and the read needs
    /// procfs mounted at `/proc` (see `proc_fd_listing_error`:
    /// without it the listing fails with a diagnostic naming
    /// the dependency). On macOS the opened directory's
    /// (device, inode) identity is re-checked before each entry
    /// is used, so an ordinary swap is refused instead of read,
    /// but the check-then-use window stays open. On Windows the
    /// re-check compares the (volume serial number, file index,
    /// creation time) identity from `GetFileInformationByHandle`,
    /// with the same window. Only Linux binds the listing and the reads to the
    /// same directory; the other platforms re-check an identity
    /// because safe code has no handle-relative open (`openat`
    /// needs `unsafe`, which the crate forbids). On
    /// unix the open is non-blocking and opens the path as a
    /// directory, so a non-directory is refused by the open itself
    /// before any open handler runs or `read_dir` is reached.
    pub fn from_dir(dir: &std::path::Path) -> std::io::Result<Self> {
        Self::from_dir_impl(
            dir,
            None,
            false,
            MAX_SNAPSHOT_ENTRIES,
            MAX_SNAPSHOT_TOTAL_BYTES,
        )
        .map(|(snapshot, _)| snapshot)
    }

    /// Read a directory into a snapshot plus the raw bytes of
    /// its byte-judged files (patches, zips, signatures,
    /// keyrings, `baselibs.conf`, `_service` — the set
    /// `crate::validators` judges by bytes) and of every file
    /// a detached signature in the directory signs, so
    /// signature verification judges the signed bytes and not
    /// only the signature,
    /// for [`crate::validators::EffectivePackage::with_file_bytes`].
    /// The byte reads carry the same bound and symlink refusal
    /// as the `.spec`/`.changes` reads
    /// ([`MAX_VALIDATOR_FILE_BYTES`]): an oversized or linked
    /// byte-judged file fails the load naming itself, never
    /// reads as empty and never passes unjudged. The plain
    /// [`Self::from_dir`] reads no byte-judged file, so a
    /// changelog-only caller never pays for — or fails on —
    /// bytes it does not judge.
    pub fn from_dir_with_bytes(
        dir: &std::path::Path,
    ) -> std::io::Result<(Self, std::collections::BTreeMap<String, Vec<u8>>)> {
        Self::from_dir_impl(
            dir,
            None,
            true,
            MAX_SNAPSHOT_ENTRIES,
            MAX_SNAPSHOT_TOTAL_BYTES,
        )
    }

    /// Test-only entry: the same load, but runs `hook` once after
    /// the directory is opened and before anything is enumerated.
    /// The hook is the synchronization point for the
    /// directory-replacement test: the replacement lands exactly
    /// at the post-open, pre-enumeration boundary, so the test
    /// proves the binding instead of observing it from outside.
    /// `from_dir` passes no hook, so the call below never runs on
    /// the normal path.
    #[cfg(all(test, unix))]
    fn from_dir_with_post_open_hook(
        dir: &std::path::Path,
        mut hook: impl FnMut(),
    ) -> std::io::Result<Self> {
        Self::from_dir_impl(
            dir,
            Some(&mut hook),
            false,
            MAX_SNAPSHOT_ENTRIES,
            MAX_SNAPSHOT_TOTAL_BYTES,
        )
        .map(|(snapshot, _)| snapshot)
    }

    /// Test-only entry: the byte-collecting load under
    /// explicit entry/total bounds, so the bound refusals
    /// test without creating 100,000 files or 512 MiB.
    #[cfg(test)]
    fn from_dir_with_limits(
        dir: &std::path::Path,
        max_entries: usize,
        max_total_bytes: usize,
    ) -> std::io::Result<(Self, BTreeMap<String, Vec<u8>>)> {
        Self::from_dir_impl(dir, None, true, max_entries, max_total_bytes)
    }

    /// The directory load, with an optional post-open hook (see
    /// `from_dir_with_post_open_hook`): the hook, when present,
    /// runs once after the open — and after the identity capture
    /// on platforms that re-check it — and before the listing, so
    /// the replacement it performs precedes enumeration and every
    /// content read.
    fn from_dir_impl(
        dir: &std::path::Path,
        hook: Option<&mut dyn FnMut()>,
        collect_bytes: bool,
        max_entries: usize,
        max_total_bytes: usize,
    ) -> std::io::Result<(Self, BTreeMap<String, Vec<u8>>)> {
        let mut files = BTreeMap::new();
        let mut file_bytes = BTreeMap::new();
        // Open the directory once, non-blocking, as a directory:
        // the open itself refuses a non-directory, so a device at
        // the path never runs its open handler and a FIFO never
        // blocks. The handle pins the directory: replacing the
        // path afterwards does not move the reads.
        #[cfg(unix)]
        let dir_file = {
            // `O_DIRECTORY` refuses a non-directory at open time
            // (ENOTDIR); map that refusal to the invalid-input
            // result the callers pin for a non-directory path.
            crate::support::open_dir_nonblocking(dir).map_err(|e| {
                if e.raw_os_error() == Some(libc::ENOTDIR) {
                    std::io::Error::new(std::io::ErrorKind::InvalidInput, "not a directory")
                } else {
                    e
                }
            })?
        };
        // The identity of the opened directory, re-checked before
        // each entry on platforms without a handle-relative open
        // (see `check_dir_identity`): the capture comes from the
        // opened handle on unix, from the handle information on
        // Windows.
        #[cfg(all(unix, not(target_os = "linux")))]
        let dir_identity = {
            use std::os::unix::fs::MetadataExt;
            let meta = dir_file.metadata()?;
            (meta.dev(), meta.ino())
        };
        #[cfg(windows)]
        let dir_identity = {
            if !std::fs::metadata(dir)?.is_dir() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "not a directory",
                ));
            }
            let info = crate::support::windows_path_information(dir)?;
            (
                info.volume_serial_number(),
                info.file_index(),
                info.creation_time(),
            )
        };
        #[cfg(not(any(unix, windows)))]
        {
            if !std::fs::metadata(dir)?.is_dir() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "not a directory",
                ));
            }
        }
        // The post-open, pre-enumeration boundary: the test hook
        // runs here and nowhere else, so a replacement it performs
        // precedes the listing and every content read. Production
        // passes no hook, so this is a no-op on the normal path.
        if let Some(hook) = hook {
            hook();
        }
        // The listing resolves against the opened directory on
        // Linux; elsewhere it opens by path, and the identity
        // re-check in the loop below is what binds each entry to
        // the directory the listing started from.
        #[cfg(target_os = "linux")]
        let entries = {
            use std::os::unix::io::AsRawFd;
            let proc_dir = format!("/proc/self/fd/{}", dir_file.as_raw_fd());
            std::fs::read_dir(&proc_dir).map_err(|e| proc_fd_listing_error(&proc_dir, e))?
        };
        #[cfg(not(target_os = "linux"))]
        let entries = std::fs::read_dir(dir)?;
        // Read one validator content file, bounded and
        // symlink-safe, with the entry name in the diagnostic:
        // a refused or oversized file names itself instead of
        // surfacing as a bare read error.
        // The read opens the entry's exact name, so a non-UTF8
        // name still resolves; the lossy string below is only the
        // map key, the suffix check, and the diagnostic.
        let read_content = |file_name: &std::ffi::OsStr| -> std::io::Result<Vec<u8>> {
            #[cfg(target_os = "linux")]
            {
                crate::support::read_bounded_file_at(&dir_file, file_name, MAX_VALIDATOR_FILE_BYTES)
                    .map(|(_, bytes)| bytes)
                    .map_err(|e| named_read_error(file_name, e))
            }
            #[cfg(not(target_os = "linux"))]
            {
                read_validator_file(&dir.join(file_name))
                    .map_err(|e| named_read_error(file_name, e))
            }
        };
        // The listing itself is bounded: enumeration stops
        // and refuses past the entry cap instead of
        // allocating for an unbounded directory.
        let mut bounded_entries = Vec::new();
        for entry in entries {
            bounded_entries.push(entry?);
            if bounded_entries.len() > max_entries {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("snapshot directory carries more than {max_entries} entries"),
                ));
            }
        }
        let entries = bounded_entries;
        // The signed payloads: every file a detached signature
        // present in the directory signs, so the byte load
        // carries the bytes verification judges. Derived from
        // the listing alone, before any read.
        // Derived from names alone on every load, not only a
        // byte-collecting one: a hidden signed payload is
        // present by name in the snapshot either way, like
        // the git-ref reader, so files-referenced-in-spec
        // judges the same package from both.
        let signed_payloads: std::collections::HashSet<String> = {
            let names: Vec<String> = entries
                .iter()
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
                .collect();
            crate::validators::signed_payload_names(names.iter().map(String::as_str))
        };
        // Content bytes read so far, against the total cap:
        // every read below accounts before its bytes are
        // kept, so many files at the per-file cap refuse
        // instead of accumulating.
        let mut total_bytes = 0usize;
        // The raw entry name behind each lossy map key: two
        // distinct non-UTF-8 names mapping to one lossy
        // spelling collide and refuse, never overwrite.
        let mut seen_names: HashMap<String, std::ffi::OsString> = HashMap::new();
        for entry in entries {
            // Without a handle-relative open, an entry is only
            // usable while the directory at the path is still the
            // directory the enumeration started from: refuse the
            // entry when the re-check shows it was replaced,
            // instead of reading names from one directory and
            // content from another. On Linux this cannot happen — the
            // listing and the reads both resolve through the
            // opened handle — so there is nothing to re-check
            // here. The check-then-use window that remains on
            // macOS and Windows is the price of safe code: only a
            // handle-relative open would close it entirely, and
            // the crate forbids `unsafe`.
            #[cfg(any(all(unix, not(target_os = "linux")), windows))]
            Self::check_dir_identity(dir, dir_identity)?;
            let file_name = entry.file_name();
            let name = file_name.to_string_lossy().into_owned();
            // Hidden files skip, except the ones the gate
            // judges: a dot-prefixed spec, changes,
            // byte-judged file, or signed payload a listing
            // would carry is judged locally, not dropped.
            let judged_hidden = crate::validators::is_byte_judged_file(&name)
                || has_suffix_ci(&name, ".spec")
                || has_suffix_ci(&name, ".changes")
                || signed_payloads.contains(&name);
            if name.starts_with('.') && !judged_hidden {
                continue;
            }
            match seen_names.entry(name.clone()) {
                std::collections::hash_map::Entry::Vacant(seen) => {
                    seen.insert(file_name.clone());
                }
                std::collections::hash_map::Entry::Occupied(seen) if seen.get() != &file_name => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!(
                            "directory entries collide as {}: distinct names map to one spelling",
                            crate::support::escape_display_name(&name)
                        ),
                    ));
                }
                std::collections::hash_map::Entry::Occupied(_) => {}
            }
            let path = entry.path();
            // Only .spec and .changes files are ever parsed; every
            // other file is needed by name alone (files-referenced-in-spec), so its content
            // stays empty — a source tarball must not be read into
            // memory as text. A `.changes` file is normalized at
            // load (the whole-file normalization `generate --write`
            // applies), so changes-file-format compares what the target holds after
            // that normalization instead of a lossy re-decode: a
            // Latin-1 entry and its UTF-8 twin read as the same
            // entry. A `.spec` file is UTF-8 and keeps the lossy
            // read. The suffixes match case-insensitively, like the
            // reads that decode them.
            //
            // The content reads are bounded and symlink-safe
            // (`read_content`): a symlinked `.spec` or `.changes`
            // — including one pointing outside the package
            // directory — is refused rather than followed, a
            // non-regular file is refused before any read, and a
            // file over the cap fails instead of reading whole into
            // memory. On Linux the listing and the reads both
            // resolve through the opened directory handle, so
            // replacing the directory between the listing and a
            // read cannot redirect either to a different file than
            // the one listed. A refused or oversized file fails
            // the snapshot with its name in the diagnostic: it
            // never reads as an empty file, and it is never
            // silently skipped. Every other file is present by
            // name only when it is a file — a symlink to a file
            // still names the file the spec references.
            let content = if has_suffix_ci(&name, ".changes") {
                let bytes = read_content(&file_name)?;
                check_snapshot_total(&mut total_bytes, bytes.len(), max_total_bytes, &name)?;
                if collect_bytes && signed_payloads.contains(&name) {
                    file_bytes.insert(name.clone(), bytes.clone());
                }
                normalize_changes_content(&bytes)
            } else if has_suffix_ci(&name, ".spec") {
                let bytes = read_content(&file_name)?;
                check_snapshot_total(&mut total_bytes, bytes.len(), max_total_bytes, &name)?;
                if collect_bytes && signed_payloads.contains(&name) {
                    file_bytes.insert(name.clone(), bytes.clone());
                }
                String::from_utf8_lossy(&bytes).into_owned()
            } else {
                // Present by name only when it is a file. A missing
                // entry — it vanished between the listing and the
                // check, or its link's target is gone — is skipped,
                // like a broken name-only link. Any other metadata
                // failure fails the snapshot instead of silently
                // dropping the entry.
                match std::fs::metadata(&path) {
                    Ok(meta) => {
                        if !meta.is_file() {
                            continue;
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(e) => return Err(named_read_error(&file_name, e)),
                }
                if collect_bytes && crate::validators::is_byte_judged_file(&name) {
                    let bytes = read_content(&file_name)?;
                    check_snapshot_total(&mut total_bytes, bytes.len(), max_total_bytes, &name)?;
                    file_bytes.insert(name.clone(), bytes);
                } else if collect_bytes && signed_payloads.contains(&name) {
                    // A signed payload is carried for verification
                    // only: a payload that cannot be read under
                    // the bound (oversized, symlinked, a
                    // directory a clearsigned sibling names)
                    // omits its bytes and verification reports
                    // skipped, instead of failing the whole load
                    // over a file nothing else judges.
                    if let Ok(bytes) = read_content(&file_name)
                        && check_snapshot_total(
                            &mut total_bytes,
                            bytes.len(),
                            max_total_bytes,
                            &name,
                        )
                        .is_ok()
                    {
                        file_bytes.insert(name.clone(), bytes);
                    }
                }
                String::new()
            };
            files.insert(name, content);
        }
        Ok((
            PackageSnapshot {
                files,
                ambiguous_names: Vec::new(),
            },
            file_bytes,
        ))
    }

    pub fn spec_names(&self) -> Vec<&str> {
        self.files
            .keys()
            .filter(|name| has_suffix_ci(name, ".spec"))
            .map(String::as_str)
            .collect()
    }

    /// The first spec file, in `spec_names` order: the spec the
    /// generator, the NEWS lookup, and the upstream lookup all
    /// read as "the spec" of a snapshot.
    pub fn first_spec_name(&self) -> Option<&str> {
        self.spec_names().first().copied()
    }

    /// The first spec, parsed: the same prelude every reader
    /// shares, instead of each resolving `spec_names().first()`
    /// and parsing it again.
    pub fn first_spec(&self) -> Option<SpecInfo> {
        self.first_spec_name()
            .map(|name| parse_spec(&self.files[name]))
    }

    /// The `.changes` file the first spec names: the actual file
    /// paired with the spec when one exists, matched by stem
    /// case-insensitively — `FOO.SPEC` pairs with `FOO.CHANGES`,
    /// and the write path must land on the real file, not a
    /// synthesized lowercase twin — else the spec stem with
    /// `.changes`, the fallback the generate leaf and the
    /// submission-carries-entry file both use.
    pub fn first_spec_changes_name(&self) -> Option<String> {
        let spec = self.first_spec_name()?;
        let wanted = stem(spec, ".spec");
        if let Some(actual) = self
            .changes_names()
            .iter()
            .find(|name| stem(name, ".changes").eq_ignore_ascii_case(wanted))
        {
            return Some(actual.to_string());
        }
        Some(format!("{wanted}.changes"))
    }

    pub fn changes_names(&self) -> Vec<&str> {
        self.files
            .keys()
            .filter(|name| has_suffix_ci(name, ".changes"))
            .map(String::as_str)
            .collect()
    }

    /// Whether a `.changes` file pairs with the spec, matched by
    /// stem case-insensitively: `FOO.SPEC` pairs with
    /// `FOO.CHANGES`, as the collection already does.
    pub fn has_changes_for_spec(&self, spec_name: &str) -> bool {
        let wanted = stem(spec_name, ".spec");
        self.changes_names()
            .iter()
            .any(|name| stem(name, ".changes").eq_ignore_ascii_case(wanted))
    }
}

/// The caller's recorded overrides for one validation run: the
/// one mechanism every deliberate bypass rides, whichever leaf
/// or call site records it — `changelog validate`, the
/// precommit gate, SR filing, the accept/merge forward,
/// `pull-request submit` / `validate`, and
/// `opensuse-source-check` all set the same fields, and a
/// bypass is never silent: the rule it names reports skipped
/// with the reason, or (for `force`, in a registry run) its
/// findings downgrade to warnings and stay reported. Every
/// field defaults to false:
/// a caller that records nothing gets every rule enforced.
/// The overrides ride beside [`ValidateOptions`], never inside
/// it, so the options literal a consumer constructs keeps its
/// shape and no second bypass source hides in the context.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ValidationOverrides {
    /// Bypass validator refusals in a registry run
    /// (`ValidatorRegistry::run`): error findings downgrade to
    /// warnings, still reported (`--force` on a filing leaf).
    /// The direct changelog APIs
    /// ([`validate_with_overrides`] and kin) report findings
    /// without severity, so there is nothing to downgrade
    /// there and this field changes nothing in their report;
    /// a caller that needs the downgrade runs the registry.
    pub force: bool,
    /// A deliberate changelog-history rewrite is allowed
    /// (`--allow-history-rewrite`): previous entries normally
    /// survive byte-identical up to the whole-file
    /// normalization and the canonical ending, closing blank
    /// line included, and a difference is the
    /// history-preservation finding. With this recorded, that
    /// finding reports skipped with a reason instead.
    pub history_rewrite_allowed: bool,
    /// A deliberate version downgrade is allowed: the
    /// version-downgrade guard and the upstream-releases OLDER
    /// finding report skipped with a reason instead. An
    /// unjudgeable EVR comparison still refuses — the allowance
    /// covers a proven downgrade, never an unreadable one.
    pub downgrade_allowed: bool,
}

/// Options for [`validate`].
pub struct ValidateOptions<'a> {
    /// Newest N entries to lint for format (changes-file-format), and the number of
    /// new entries the submission may carry vs the target. Default 1:
    /// one entry per SR.
    pub entries: usize,
    /// The extracted upstream NEWS section for the new version, when
    /// the tarball has one. `None` means no news was found — the entry-needs-detail
    /// finding then says nothing about upstream news, only that the
    /// entry carries no summary of the changes. Whether NEWS exists
    /// only changes the message, never whether the rule fires: the
    /// author, not NEWS, decides there is nothing to say.
    pub news_section: Option<&'a str>,
    /// The upstream release list for the upstream-releases rule, fetched by the
    /// caller. `None` means no upstream release list was supplied — the rule
    /// is skipped with a reason, never passed silently.
    pub releases: Option<UpstreamReleases>,
    /// The resolved submitter identity (`Name <email>`) for the entry-author-matches-submitter
    /// author check. `None` means no identity resolved — the rule
    /// is skipped with a reason, never passed silently.
    pub expected_author: Option<&'a str>,
    /// Ignored: a recorded downgrade decision rides
    /// [`ValidationOverrides::downgrade_allowed`] and reaches
    /// the run through [`validate_with_overrides`]. Kept so
    /// code constructing this struct with the field keeps
    /// compiling; setting it bypasses nothing.
    #[deprecated = "ignored; record the decision in ValidationOverrides and pass validate_with_overrides"]
    pub downgrade_allowed: bool,
    /// The current time as Unix seconds, for future-entry-date:
    /// an entry header dated after it refuses. Injected, never
    /// read from the system clock here, so a validation run is
    /// deterministic in its inputs; production callers pass
    /// [`system_now`]. `None` (the default) skips the rule with
    /// a reason, never passes it silently.
    pub now: Option<i64>,
    /// The version validator owns the downgrade verdict: the
    /// upstream-releases OLDER finding is skipped with a reason
    /// instead of refusing, so one downgrade is never refused
    /// twice and an epoch bump covering a version drop is not
    /// refused here. Default false — the standalone leaf keeps
    /// refusing OLDER unless the caller defers it; the registry
    /// defers whenever a base exists.
    pub downgrade_deferred: bool,
    /// Ignored: the entry-needs-detail rule reads `news_section` only. Kept so code
    /// constructing this struct with the field keeps compiling.
    #[deprecated = "ignored; the entry-needs-detail rule reads `news_section` only"]
    pub tarball_present: bool,
    /// Ignored: the entry-needs-detail rule reads `news_section` only. Kept so code
    /// constructing this struct with the field keeps compiling.
    #[deprecated = "ignored; the entry-needs-detail rule reads `news_section` only"]
    pub news_lookup_failed: bool,
}

impl Default for ValidateOptions<'_> {
    fn default() -> Self {
        #[allow(deprecated)]
        ValidateOptions {
            entries: 1,
            news_section: None,
            releases: None,
            expected_author: None,
            now: None,
            downgrade_allowed: false,
            downgrade_deferred: false,
            tarball_present: false,
            news_lookup_failed: false,
        }
    }
}

/// The current time as Unix seconds: the clock production
/// callers inject as [`ValidateOptions::now`], so the
/// future-entry-date rule judges against the system time while
/// the validation itself stays deterministic in its inputs. A
/// system clock before the epoch reads as the negative offset.
pub fn system_now() -> i64 {
    match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
        Ok(elapsed) => i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX),
        Err(before) => -i64::try_from(before.duration().as_secs()).unwrap_or(i64::MAX),
    }
}

/// Expected CVE and bug references the submission's new entries
/// must mention, as canonical strings — CVE ids uppercase
/// `CVE-YYYY-NNNNN` with no leading zeros, bug references
/// lowercase `boo#N` / `bsc#N` / `gh#N` (see
/// [`parse_expected_bug_ref`]). Separate from [`ValidateOptions`]
/// so adding expectations never changes the options struct's
/// construction surface: existing `ValidateOptions` literals keep
/// compiling, and callers that never pass expectations call
/// [`validate`] unchanged. The match is a standalone id,
/// case-insensitive — a longer id merely starting with an expected
/// one does not count, and neither does the id inside a longer
/// token.
#[derive(Debug, Default)]
pub struct ExpectedRefs<'a> {
    /// CVE ids the submission's new entries must mention. `None`
    /// (the default) means the caller supplies no expected CVEs:
    /// the completeness half of bug-references does not run, and
    /// no skip is recorded — the rule still runs its format half,
    /// so nothing is passed silently, and a caller that did not ask
    /// for the check (the precommit gate, which has no CVE input)
    /// does not read Note for it. A caller that knows the CVEs a
    /// security fix claims (the review queue entry, the
    /// `--expect-cve` flags) passes them here; the check then
    /// refuses a new entry that mentions none of them.
    pub cves: Option<&'a BTreeSet<String>>,
    /// Bug references the submission's new entries must mention.
    /// Same opt-in shape as `cves`, same standalone match.
    pub bugs: Option<&'a BTreeSet<String>>,
}

struct Parsed<'a> {
    specs: BTreeMap<String, SpecInfo>,
    changes: BTreeMap<String, ParsedChanges<'a>>,
}

impl Parsed<'_> {
    /// The spec paired with a `.changes` file, matched by stem
    /// case-insensitively: `FOO.CHANGES` pairs with `foo.spec`,
    /// as the collection already does. The returned name is the
    /// spec file name as collected.
    fn spec_for_changes(&self, changes_name: &str) -> Option<(&str, &SpecInfo)> {
        let wanted = stem(changes_name, ".changes");
        self.specs
            .iter()
            .find(|(name, _)| stem(name, ".spec").eq_ignore_ascii_case(wanted))
            .map(|(name, spec)| (name.as_str(), spec))
    }

    /// The `.changes` file paired with a local one, matched by
    /// stem case-insensitively: `FOO.CHANGES` pairs with
    /// `foo.changes`.
    fn changes_for(&self, changes_name: &str) -> Option<&ParsedChanges<'_>> {
        let wanted = stem(changes_name, ".changes");
        self.changes
            .iter()
            .find(|(name, _)| stem(name, ".changes").eq_ignore_ascii_case(wanted))
            .map(|(_, file)| file)
    }
}

fn parse_snapshot(snapshot: &PackageSnapshot) -> Parsed<'_> {
    let mut specs = BTreeMap::new();
    let mut changes = BTreeMap::new();
    for name in snapshot.spec_names() {
        specs.insert(name.to_string(), parse_spec(&snapshot.files[name]));
    }
    for name in snapshot.changes_names() {
        changes.insert(name.to_string(), parse_borrowed(&snapshot.files[name]));
    }
    Parsed { specs, changes }
}

fn stem<'a>(file: &'a str, suffix: &str) -> &'a str {
    // The suffix match is case-insensitive: `spec_names` /
    // `changes_names` already collect `FOO.SPEC` / `FOO.CHANGES`,
    // so the stem of such a file must drop its suffix too —
    // otherwise spec-has-changes-file wants a literal
    // `FOO.SPEC.changes` for a `FOO.SPEC` file. The cut uses
    // `get`, never indexing: a non-ASCII name whose suffix-length
    // cut lands mid-character keeps its suffix instead of panicking.
    if has_suffix_ci(file, suffix) {
        file.get(..file.len() - suffix.len()).unwrap_or(file)
    } else {
        file
    }
}

fn is_patch_file(name: &str) -> bool {
    name.ends_with(".patch") || name.ends_with(".diff") || name.ends_with(".dif")
}

/// The LCS table is capped: past this many cells the diff falls back
/// to a count-aware set diff (patches-mentioned-in-changelog only needs membership with
/// multiplicity, not hunk structure). A `.changes` file pair past
/// the cap is already absurd; the table would be O(n*m) time and
/// memory with no bound.
const MAX_LCS_CELLS: usize = 1_000_000;

/// Lines in `from` beyond their count in `to`, in `from` order:
/// each line appears `count(from) - count(to)` times (zero when `to`
/// has at least as many). The multiplicity-sensitive half of the
/// past-the-cap fallback for [`diff_added_removed`].
fn count_diff(from: &[String], to: &[String]) -> Vec<String> {
    let mut from_counts: HashMap<&str, usize> = HashMap::new();
    for line in from {
        *from_counts.entry(line.as_str()).or_default() += 1;
    }
    let mut to_counts: HashMap<&str, usize> = HashMap::new();
    for line in to {
        *to_counts.entry(line.as_str()).or_default() += 1;
    }
    let mut remaining: HashMap<&str, usize> = HashMap::new();
    for (line, count) in &from_counts {
        let in_to = to_counts.get(*line).copied().unwrap_or(0);
        if *count > in_to {
            remaining.insert(*line, *count - in_to);
        }
    }
    let mut out = Vec::new();
    for line in from {
        if let Some(left) = remaining.get_mut(line.as_str())
            && *left > 0
        {
            *left -= 1;
            out.push(line.clone());
        }
    }
    out
}

/// Line-based diff: the added lines (in `new` only) and the removed
/// lines (in `old` only), via a longest-common-subsequence table.
/// Only membership with multiplicity matters for patches-mentioned-in-changelog, not hunk
/// structure: a line twice in `new` and once in `old` is one
/// addition, and the fallback must match the LCS path there, or patches-mentioned-in-changelog
/// misfires on long-lived `.changes` files that reach the cap.
/// (The two paths still split whenever line order prevents matching
/// all shared copies — a pure reorder is the simplest case, but any
/// reorder mixed with additions or removals splits them too. The
/// fallback's set is always a subset of the LCS set, so past the cap
/// patches-mentioned-in-changelog can only gain findings, never lose them.)
fn diff_added_removed(old: &[String], new: &[String]) -> (Vec<String>, Vec<String>) {
    let n = old.len();
    let m = new.len();
    if n.saturating_mul(m) > MAX_LCS_CELLS {
        return (count_diff(new, old), count_diff(old, new));
    }
    let mut table = vec![vec![0usize; m + 1]; n + 1];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            table[i][j] = if old[i] == new[j] {
                table[i + 1][j + 1] + 1
            } else {
                table[i + 1][j].max(table[i][j + 1])
            };
        }
    }
    let mut added = Vec::new();
    let mut removed = Vec::new();
    let (mut i, mut j) = (0, 0);
    while i < n && j < m {
        if old[i] == new[j] {
            i += 1;
            j += 1;
        } else if table[i + 1][j] >= table[i][j + 1] {
            removed.push(old[i].clone());
            i += 1;
        } else {
            added.push(new[j].clone());
            j += 1;
        }
    }
    removed.extend_from_slice(&old[i..]);
    added.extend_from_slice(&new[j..]);
    (added, removed)
}

/// Case-insensitive substring search.
fn contains_ci(haystack: &str, needle: &str) -> bool {
    haystack.to_lowercase().contains(&needle.to_lowercase())
}

/// The newest entry of a `.changes` file, if it has one.
fn newest_entry<'a>(file: &'a ParsedChanges<'_>) -> Option<&'a Entry> {
    file.entries.first()
}

fn newest_timestamp(file: &ParsedChanges<'_>) -> Option<i64> {
    newest_entry(file).and_then(|e| e.header.as_ref().map(|h| h.timestamp))
}

#[doc(hidden)]
pub struct PreparedValidation<'a> {
    local: &'a PackageSnapshot,
    target: Option<&'a PackageSnapshot>,
    parsed: Parsed<'a>,
    target_parsed: Option<Parsed<'a>>,
}

impl<'a> PreparedValidation<'a> {
    #[doc(hidden)]
    pub fn new(local: &'a PackageSnapshot, target: Option<&'a PackageSnapshot>) -> Self {
        Self {
            local,
            target,
            parsed: parse_snapshot(local),
            target_parsed: target.map(parse_snapshot),
        }
    }

    #[doc(hidden)]
    pub fn has_version_delta(&self) -> bool {
        self.target_parsed
            .as_ref()
            .is_some_and(|target| needs_releases(&self.parsed, target))
    }
}

/// Validate a local package snapshot, optionally against the target
/// snapshot (the target project's current files). `None` as the
/// target means local-only mode: the target-relative rules are
/// skipped with a reason.
pub fn validate(
    local: &PackageSnapshot,
    target: Option<&PackageSnapshot>,
    options: &ValidateOptions,
) -> ValidationReport {
    validate_with_overrides(local, target, options, ValidationOverrides::default())
}

/// Validate a local package snapshot, optionally against the
/// target snapshot, under the caller's recorded
/// [`ValidationOverrides`]: a deliberate history rewrite or
/// downgrade the overrides allow reports skipped with a
/// reason instead of refusing, and with default overrides
/// every rule enforces exactly as [`validate`] does.
/// [`ValidationOverrides::force`] is not applied here: this
/// report's findings carry no severity to downgrade, so a
/// forced run still reports every finding — the downgrade
/// is a registry-run behaviour.
pub fn validate_with_overrides(
    local: &PackageSnapshot,
    target: Option<&PackageSnapshot>,
    options: &ValidateOptions,
    overrides: ValidationOverrides,
) -> ValidationReport {
    validate_prepared_with_overrides(
        PreparedValidation::new(local, target),
        options,
        &ExpectedRefs::default(),
        false,
        overrides,
    )
}

/// Validate a local package snapshot, optionally against the
/// target snapshot, requiring the new entries to mention the
/// expected CVE and bug references. Same as [`validate`] with the
/// completeness half of bug-references enabled for `expected`.
pub fn validate_with_expected_refs(
    local: &PackageSnapshot,
    target: Option<&PackageSnapshot>,
    options: &ValidateOptions,
    expected: &ExpectedRefs,
) -> ValidationReport {
    validate_with_expected_refs_and_overrides(
        local,
        target,
        options,
        expected,
        ValidationOverrides::default(),
    )
}

/// Validate a local package snapshot, optionally against the
/// target snapshot, requiring the new entries to mention the
/// expected CVE and bug references and honouring the caller's
/// recorded [`ValidationOverrides`]: the expected-refs and
/// overrides forms in one run, so neither decision rides a
/// second mechanism. As in [`validate_with_overrides`],
/// [`ValidationOverrides::force`] changes nothing here.
pub fn validate_with_expected_refs_and_overrides(
    local: &PackageSnapshot,
    target: Option<&PackageSnapshot>,
    options: &ValidateOptions,
    expected: &ExpectedRefs,
    overrides: ValidationOverrides,
) -> ValidationReport {
    validate_prepared_with_overrides(
        PreparedValidation::new(local, target),
        options,
        expected,
        false,
        overrides,
    )
}

#[doc(hidden)]
pub fn validate_prepared(
    prepared: PreparedValidation<'_>,
    options: &ValidateOptions,
    expected: &ExpectedRefs,
    submission: bool,
) -> ValidationReport {
    validate_prepared_with_overrides(
        prepared,
        options,
        expected,
        submission,
        ValidationOverrides::default(),
    )
}

/// The prepared form of [`validate_with_overrides`]: the
/// history and downgrade overrides apply,
/// [`ValidationOverrides::force`] does not (see there).
#[doc(hidden)]
pub fn validate_prepared_with_overrides(
    prepared: PreparedValidation<'_>,
    options: &ValidateOptions,
    expected: &ExpectedRefs,
    submission: bool,
    overrides: ValidationOverrides,
) -> ValidationReport {
    let PreparedValidation {
        local,
        target,
        parsed,
        target_parsed,
    } = prepared;
    let mut report = ValidationReport::default();
    let entries = options.entries.max(1);

    // Duplicate names with differing content: which copy
    // builds is unjudged, on either side of the comparison.
    for name in &local.ambiguous_names {
        report.findings.push(Finding {
            rule: Rule::DuplicateFileName,
            file: name.clone(),
            line: 0,
            upper_line: None,
            message: "duplicate entries carry this name with differing content, so which copy builds is unjudged"
                .to_string(),
        });
    }
    if let Some(target) = target {
        for name in &target.ambiguous_names {
            report.findings.push(Finding {
                rule: Rule::DuplicateFileName,
                file: name.clone(),
                line: 0,
                upper_line: None,
                message: "duplicate entries in the target carry this name with differing content, so which copy builds is unjudged"
                    .to_string(),
            });
        }
    }

    // The package names: spec `Name:` tags plus subpackages.
    let mut package_names: BTreeSet<String> = BTreeSet::new();
    for spec in parsed.specs.values() {
        if spec.name_conditional {
            // The spec builds whichever branch holds: the
            // built set is unjudged, so no `.changes` stem
            // is refused against one branch's names.
            package_names.insert("*".to_string());
        }
        if let Some(name) = &spec.name {
            package_names.insert(name.clone());
        }
        for sub in &spec.subpackages {
            package_names.insert(sub.clone());
        }
    }
    let source_values: BTreeSet<String> = parsed
        .specs
        .values()
        .flat_map(|spec| spec.sources.iter().cloned())
        .collect();

    // spec-has-changes-file: every spec has a matching `<name>.changes` file.
    for spec_name in local.spec_names() {
        let wanted = stem(spec_name, ".spec");
        if !local.has_changes_for_spec(spec_name) {
            report.findings.push(Finding {
                rule: Rule::SpecHasChangesFile,
                file: spec_name.to_string(),
                line: 0,
                upper_line: None,
                message: format!("no matching {wanted}.changes file for this spec"),
            });
        }
    }

    // spec-has-changelog: every spec contains a `%changelog` line. version-tag: `Version:` is
    // present and a single token (leading whitespace before the tag is skipped, like rpm).
    for (spec_name, spec) in &parsed.specs {
        if !spec.has_changelog {
            report.findings.push(Finding {
                rule: Rule::SpecHasChangelog,
                file: spec_name.clone(),
                line: 0,
                upper_line: None,
                message: "no %changelog line in this spec".to_string(),
            });
        }
        // The check reads the raw remainder: `version` already
        // holds the first token, so a multi-token line is only
        // visible here.
        match &spec.version_raw {
            None => report.findings.push(Finding {
                rule: Rule::VersionTag,
                file: spec_name.clone(),
                line: 0,
                upper_line: None,
                message: "no Version: tag in this spec".to_string(),
            }),
            Some(version) if version.split_whitespace().count() != 1 => {
                report.findings.push(Finding {
                    rule: Rule::VersionTag,
                    file: spec_name.clone(),
                    line: 0,
                    upper_line: None,
                    message: format!("Version: {version:?} is not a single token"),
                });
            }
            _ => {}
        }
    }

    // changes-file-belongs-to-package: every `.changes` file matches a subpackage or is referenced
    // as a `Source:` in the spec. The Source: comparison is the files-referenced-in-spec
    // glob (`%{...}` is a wildcard), over the value's basename, so a
    // macro or URL source exempts its `.changes` file too. The
    // package-name comparison is the same glob: a `Name:` built from
    // macros (a `_multibuild` flavor suffix, `%{origname}%{psuffix}`)
    // matches the `.changes` stem its macros expand to, and is never
    // failed over a macro the leaf cannot resolve — a macro-built
    // name wildcards, so changes-file-belongs-to-package cannot judge a stray `.changes` file for
    // such a package, and does not try.
    for changes_name in local.changes_names() {
        let name = stem(changes_name, ".changes");
        let named_as_source = source_values.iter().any(|value| {
            let base = value.rsplit('/').next().unwrap_or(value);
            source_value_matches(base, &format!("{name}.changes"))
                || source_value_matches(base, name)
        });
        let matches_package = package_names
            .iter()
            .any(|package| source_value_matches(package, name));
        if !matches_package && !named_as_source {
            report.findings.push(Finding {
                rule: Rule::ChangesFileBelongsToPackage,
                file: changes_name.to_string(),
                line: 0,
                upper_line: None,
                message: format!(
                    "{changes_name} matches no subpackage of the spec and is not a Source: in it"
                ),
            });
        }
    }

    // files-referenced-in-spec: every file in the directory is referenced in the spec as a
    // source or a patch. The exemption set is the shared one in
    // `super::files`: the server source validator's skip list plus
    // geectl's established exemptions, so the rule cannot drift from
    // `check source-files` again.
    let referenced: BTreeSet<&str> = parsed
        .specs
        .values()
        .flat_map(|spec| {
            spec.sources
                .iter()
                .chain(spec.patches.iter())
                .map(String::as_str)
        })
        .collect();
    for file in local.files.keys() {
        if needs_no_source_line(file) {
            continue;
        }
        let named = referenced
            .iter()
            .any(|value| source_value_matches(value, file));
        if !named {
            report.findings.push(Finding {
                rule: Rule::FilesReferencedInSpec,
                file: file.clone(),
                line: 0,
                upper_line: None,
                message: "file is in the package directory but referenced by no Source: or Patch: in the spec"
                    .to_string(),
            });
        }
    }

    // entry-sequence (file-global), future-entry-date
    // (file-global, against the injected clock) and
    // changes-file-format (newest N entries, plus the file
    // ending), per `.changes` file. With no clock supplied the
    // future-date rule cannot run: skipped with a reason once,
    // never passed silently.
    if options.now.is_none() && !parsed.changes.is_empty() {
        report.skipped.push(Skipped {
            rule: Rule::FutureEntryDate,
            reason: "no clock supplied — entry dates were not compared against the current time"
                .to_string(),
        });
    }
    for (changes_name, file) in &parsed.changes {
        check_sequence(changes_name, file, &mut report);
        if let Some(now) = options.now {
            check_future_entry_dates(changes_name, file, now, &mut report);
        }
        check_entry_format(changes_name, file, entries, &mut report);
        if let Some(text) = local.files.get(changes_name) {
            check_file_ending(changes_name, file, text, &mut report);
        }
    }

    // Target-relative rules. `target` and `target_parsed` are built
    // together, so the snapshot is present exactly when the parse is;
    // the match on the pair keeps that total instead of an expect in
    // a library path.
    match (target, target_parsed.as_ref()) {
        (None, _) | (_, None) => {
            for (rule, reason) in [
                (
                    Rule::SubmissionCarriesEntry,
                    "no base given — nothing to compare against",
                ),
                (
                    Rule::PatchesMentionedInChangelog,
                    "no base given — nothing to compare against",
                ),
                (
                    Rule::EntrySequence,
                    "no base given — the newest-entry-vs-base check did not run",
                ),
                (
                    Rule::ChangesFileFormat,
                    "no base given — the history-preservation check did not run",
                ),
                (
                    Rule::UpstreamReleases,
                    "no base given — nothing to compare against",
                ),
                (
                    Rule::SpecChangeCoverage,
                    "no base given — nothing to compare against",
                ),
                (
                    Rule::EntryClaimsMatchDiff,
                    "no base given — nothing to compare against",
                ),
            ] {
                report.skipped.push(Skipped {
                    rule,
                    reason: reason.to_string(),
                });
            }
        }
        (Some(target_snapshot), Some(target_parsed)) => {
            check_target_rules(
                local,
                &parsed,
                target_snapshot,
                target_parsed,
                entries,
                overrides.history_rewrite_allowed,
                &mut report,
            );
            check_spec_change_coverage(local, &parsed, target_snapshot, target_parsed, &mut report);
            check_entry_claims(local, &parsed, target_snapshot, target_parsed, &mut report);
            check_release_coverage(
                &parsed,
                target_parsed,
                options.releases.as_ref(),
                overrides.downgrade_allowed,
                options.downgrade_deferred,
                &mut report,
            );
        }
    }

    // entry-author-matches-submitter: the newest entry's author against the resolved
    // submitter identity. Without an identity the rule cannot run
    // — skipped with a reason, never passed silently.
    if options.expected_author.is_none() {
        report.skipped.push(Skipped {
            rule: Rule::EntryAuthorMatchesSubmitter,
            reason: "no submitter identity resolved — the entry author was not compared"
                .to_string(),
        });
    }

    // entry-needs-detail, license-matches-spec, bug-references, entry-author-matches-submitter: the newest entry of each `.changes` file —
    // the entry this submission adds.
    for (changes_name, file) in &parsed.changes {
        let Some(entry) = newest_entry(file) else {
            continue;
        };
        let spec = parsed.spec_for_changes(changes_name).map(|(_, spec)| spec);
        let target_spec = target_parsed
            .as_ref()
            .and_then(|parsed| parsed.spec_for_changes(changes_name))
            .map(|(_, spec)| spec);
        check_bare_update(changes_name, entry, spec, target_spec, options, &mut report);
        check_url_only_body(changes_name, entry, &mut report);
        if let Some(spec) = spec {
            check_license(changes_name, entry, spec, target_spec, &mut report);
        }
        check_bug_refs(changes_name, entry, &mut report);
        if let Some(expected) = options.expected_author {
            check_entry_author(changes_name, entry, expected, &mut report);
        }
    }

    // bug-references, completeness half: once, over the union of
    // the new entries across all `.changes` files — the expected
    // set is per package, not per file.
    let empty_missing = check_expected_refs(
        &parsed,
        entries,
        target_parsed.as_ref(),
        submission,
        expected,
        &mut report,
    );

    let mut report = if submission {
        scope_parsed(report, local, target, &parsed, target_parsed.as_ref())
    } else {
        report
    };
    // With no searched entry there is no entry for a missing-id
    // finding to sit on. These findings are submission-level — the
    // submission carries no entry that could mention the id — so
    // they are placed after report scoping, at line 0 (file level)
    // of the first `.changes` file, one per missing id.
    if let Some((file, missing)) = empty_missing {
        for id in missing {
            report.findings.push(Finding {
                rule: Rule::BugReferences,
                file: file.clone(),
                line: 0,
                upper_line: None,
                message: format!("new entries do not mention expected {id} — cite it in the entry"),
            });
        }
    }
    report
}

/// entry-sequence: headers parse as `Day Mon DD HH:MM:SS UTC YYYY` and are
/// strictly descending; the duplicated-header pair (a full-timestamp
/// header followed by a short `* Day Mon DD YYYY Name` header for the
/// same entry, same date and author) is an invalid date the source
/// validator rejects. A body line that merely quotes a date is not
/// the pair: the date and the author must match the entry's header.
/// An unparsable header is a finding wherever it sits, newest or
/// old: the source validator reads the line after every separator
/// the same way, so tolerating an old foreign-style header here
/// would only move the refusal to the Factory submission. The
/// repair is the minimal edit to the old header (adding a missing
/// ` - ` separator, and a time where the header carries none) — a
/// sanctioned exception to leaving old entries alone.
fn check_sequence(changes_name: &str, file: &ParsedChanges<'_>, report: &mut ValidationReport) {
    let mut last_timestamp: Option<(i64, usize)> = None;
    for entry in &file.entries {
        match &entry.header {
            None => report.findings.push(Finding {
                rule: Rule::EntrySequence,
                file: changes_name.to_string(),
                line: entry.header_line,
                upper_line: None,
                message: format!(
                    "header does not parse as 'Day Mon DD HH:MM:SS UTC YYYY - Name <email>': {} — the source validator rejects an unparsable header anywhere in the file, so repair this header instead of deleting the entry",
                    entry.header_raw.trim()
                ),
            }),
            Some(header) => {
                if let Some((prev, prev_line)) = last_timestamp
                    && header.timestamp >= prev {
                        report.findings.push(Finding {
                            rule: Rule::EntrySequence,
                            file: changes_name.to_string(),
                            line: entry.header_line,
                            upper_line: Some(prev_line),
                            message: format!(
                                "entry headers are not strictly descending (this entry is not older than the one at line {prev_line})"
                            ),
                        });
                    }
                last_timestamp = Some((header.timestamp, entry.header_line));
            }
        }
        // The duplicated-header pair: a short `* Day Mon DD YYYY
        // Name` header line inside the body, matching this entry's
        // full header (same date and author).
        let header = entry.header.as_ref();
        for (line_no, line) in entry.body_nonblank() {
            let trimmed = line.trim_start();
            if let Some(('*', after)) = bullet_marker(trimmed) {
                let mut tokens = after.split_whitespace();
                let weekday = tokens.next().unwrap_or("");
                let month = tokens.next().unwrap_or("");
                let day: Result<u32, _> = tokens.next().unwrap_or("").parse();
                let year: Result<i32, _> = tokens.next().unwrap_or("").parse();
                let author = after
                    .split_whitespace()
                    .skip(4)
                    .collect::<Vec<_>>()
                    .join(" ");
                let is_pair = match (header, day, year) {
                    (Some(header), Ok(day), Ok(year)) => {
                        let months = [
                            "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct",
                            "Nov", "Dec",
                        ];
                        header.weekday == weekday
                            && header
                                .month
                                .checked_sub(1)
                                .and_then(|index| months.get(index as usize))
                                .is_some_and(|name| *name == month)
                            && header.day == day
                            && header.year == year
                            && !author.is_empty()
                            && header.author.starts_with(&author)
                    }
                    _ => false,
                };
                if is_pair {
                    report.findings.push(Finding {
                        rule: Rule::EntrySequence,
                        file: changes_name.to_string(),
                        line: line_no,
                        upper_line: None,
                        message: "short '* Day Mon DD YYYY Name' header after a full-timestamp header — the duplicated-header pair the source validator rejects as an invalid date"
                            .to_string(),
                    });
                }
            }
        }
    }
}

/// future-entry-date: an entry header dated after the injected
/// `now` refuses — the source validator declines a future-dated
/// entry at submission, so the gate names it first. File-global
/// like entry-sequence; submission scoping drops a finding in
/// frozen history the submission does not touch. An unparsable
/// header carries no date to compare: entry-sequence already
/// refuses it, so this rule stays quiet there. The message
/// spells the parsed date fields, never the raw header, so an
/// author string cannot carry terminal controls into the
/// diagnostic.
fn check_future_entry_dates(
    changes_name: &str,
    file: &ParsedChanges<'_>,
    now: i64,
    report: &mut ValidationReport,
) {
    for entry in &file.entries {
        let Some(header) = &entry.header else {
            continue;
        };
        if header.timestamp > now {
            report.findings.push(Finding {
                rule: Rule::FutureEntryDate,
                file: changes_name.to_string(),
                line: entry.header_line,
                upper_line: None,
                message: format!(
                    "entry is dated {:04}-{:02}-{:02} {:02}:{:02}:{:02} UTC, in the future — a .changes entry cannot be dated after the current time",
                    header.year,
                    header.month,
                    header.day,
                    header.hour,
                    header.minute,
                    header.second
                ),
            });
        }
    }
}

/// Whether an entry-sequence finding refuses the submission, given the added-entry
/// spans of its file. A finding inside an added span refuses. A descending-order
/// entry-sequence refuses when the upper entry of its pair is added — the finding
/// carries that line structurally (`upper_line`), never parsed out of its message,
/// so rewording the message cannot change the verdict. Anything else is frozen
/// history: the validator concerns itself only with new entries, so an
/// unparsable-header entry-sequence on an old line never refuses, whatever the old
/// header's format — no time, a zone the canonical shape does not know, a garbage
/// zone, a separator-less Meego form. Old entries change only through the
/// whole-file normalization, which already ran on the snapshots.
#[doc(hidden)]
pub fn entry_sequence_finding_refuses(finding: &Finding, spans: &[(usize, usize)]) -> bool {
    if spans
        .iter()
        .any(|(lo, hi)| finding.line >= *lo && finding.line <= *hi)
    {
        return true;
    }
    // A descending-order entry-sequence is attributed to the lower entry's
    // header line, so when the added entry is the upper one — dated
    // older than the entry below it — the finding lands on the old
    // entry's line, outside all added spans. The finding carries
    // the upper entry's line; the finding refuses when that line
    // is added.
    if let Some(upper) = finding.upper_line
        && spans.iter().any(|(lo, hi)| upper >= *lo && upper <= *hi)
    {
        return true;
    }
    false
}

/// One local `.changes` file's place in the submission: the spans
/// of the entries it adds over the target, plus whether it has any
/// parsable entries left to span-check against. A file identical
/// to the target has no scope and contributes nothing; a file that
/// differs is in the submission even when it adds no entry —
/// entries removed — and a file the target lacks is the submission
/// whole, even with no parsable entries.
struct SubmissionScope {
    /// Line spans of the added entries; the whole file when the
    /// target has no such file.
    spans: Vec<(usize, usize)>,
    /// The local file has no parsable entries: there is no entry
    /// structure to span-check against, so a line-attributed
    /// finding describes the file as the submission left it.
    no_entries: bool,
}

/// Scope a validation report to the submission: keep only the
/// findings the local snapshot's diff over the target snapshot is
/// responsible for. A `.changes` file the submission does not
/// touch contributes no findings. A file it touches keeps its
/// file-level findings (entries removed, too many new entries, an
/// empty file) and the line-attributed findings inside its added
/// entry spans — a format lint on an old entry is frozen history,
/// even when `--entries` lints it. An entry-sequence finding in an old entry
/// is kept only when `entry_sequence_finding_refuses` says the submission is
/// responsible (inside an added span, or the upper entry of a
/// descending pair). A file the target lacks is the submission whole, even
/// with no parsable entries, so its empty-file/first-line findings
/// survive. A file the submission deletes counts as touched too:
/// the report names the deletion (spec-has-changes-file) instead of passing silently.
/// Spec-file findings (spec-has-changes-file/spec-has-changelog/changes-file-belongs-to-package/files-referenced-in-spec/version-tag) cannot be
/// span-checked; they belong to the submission when it touches a
/// `.changes` file, or when there is no target (or an empty one)
/// and the whole local package is the submission.
/// submission-carries-entry and patches-mentioned-in-changelog are submission-level findings,
/// computed from the local/target comparison itself, so scoping
/// never drops them: submission-carries-entry is the report that the submission is
/// empty, patches-mentioned-in-changelog that a patch changed without a changelog mention.
/// duplicate-file-name is never dropped either, on either
/// snapshot: which copy of the name builds is unjudged, and the
/// retained copy happening to equal the target (or the duplicate
/// sitting in the target) does not judge it — input order must
/// not change the verdict.
/// Old entries change only through the whole-file normalization,
/// which already ran on the snapshots, so a unicode-converted old
/// entry matches its target twin and is not added.
fn scope_parsed(
    mut report: ValidationReport,
    local: &PackageSnapshot,
    target: Option<&PackageSnapshot>,
    parsed: &Parsed,
    target_parsed: Option<&Parsed>,
) -> ValidationReport {
    // The scope per local `.changes` file, against the target's
    // copy of the file. A file identical to the target has no
    // scope; a file the target lacks is the submission whole.
    let mut scopes: HashMap<&str, SubmissionScope> = HashMap::new();
    for name in local.changes_names() {
        let local_text = &local.files[name];
        let target_text = target.and_then(|t| t.files.get(name)).map(String::as_str);
        let new_file = target_text.is_none();
        if !new_file && Some(local_text.as_str()) == target_text {
            continue;
        }
        let file = &parsed.changes[name];
        // The target pair is matched by stem,
        // case-insensitively (`changes_for`), like the checks:
        // an exact lookup would treat a case-only rename as a new
        // file and give it the whole file's scope.
        let spans = match target_parsed.and_then(|t| t.changes_for(name)) {
            None => vec![(0, usize::MAX)],
            Some(base) => added_parsed_spans(file, base),
        };
        let no_entries = file.entries.is_empty();
        scopes.insert(name, SubmissionScope { spans, no_entries });
    }
    // A `.changes` file the target has and local lacks was
    // deleted by the submission: it touches the submission even
    // though no local file carries a scope for it.
    // With no target (or an empty one) the whole local package
    // is the submission: spec-file findings belong to it even
    // when it carries no `.changes` file at all — otherwise a
    // spec with no `.changes` would pass clean in exactly the
    // no-base mode a packager runs before submission.
    let any_touched = target.is_none_or(|t| t.files.is_empty())
        || !scopes.is_empty()
        || target.is_some_and(|t| {
            t.changes_names()
                .iter()
                .any(|name| !local.files.contains_key(*name))
        });
    report.findings.retain(|finding| {
        // submission-carries-entry and patches-mentioned-in-changelog are submission-level findings, computed from
        // the local/target comparison itself: submission-carries-entry fires only when
        // no `.changes` file differs, patches-mentioned-in-changelog when a patch changes
        // without a changelog mention. Neither belongs to one
        // file's added entries, so scoping never drops them.
        // duplicate-file-name likewise: the ambiguity is in the
        // snapshot itself, whichever copy was retained.
        if finding.rule == Rule::SubmissionCarriesEntry
            || finding.rule == Rule::PatchesMentionedInChangelog
            || finding.rule == Rule::DuplicateFileName
        {
            return true;
        }
        let Some(scope) = scopes.get(finding.file.as_str()) else {
            // No scope for this file: a `.changes` file the
            // submission does not touch contributes nothing, while
            // a spec or other file belongs to the submission when
            // it touches any `.changes` file. changes-file-belongs-to-package is a spec-file
            // finding by rule even though its file is a `.changes`
            // name, so it is kept on the same terms.
            return (!has_suffix_ci(finding.file.as_str(), ".changes")
                || finding.rule == Rule::ChangesFileBelongsToPackage)
                && any_touched;
        };
        if finding.rule == Rule::EntrySequence {
            return entry_sequence_finding_refuses(finding, &scope.spans);
        }
        if finding.line == 0 {
            // A file-level finding (entries removed, too many new
            // entries, an empty file): the file is touched, so the
            // submission owns it.
            return true;
        }
        // A line-attributed finding belongs to the submission when
        // its line sits in an added span — or when the file has no
        // parsable entries left, so there is no entry structure
        // to span-check against and the line describes the file as
        // the submission left it.
        scope.no_entries
            || scope
                .spans
                .iter()
                .any(|(lo, hi)| finding.line >= *lo && finding.line <= *hi)
    });
    report
}

/// The entry-length ceiling (non-blank body lines): the skill's
/// summarise-every-bump rule caps an entry at ~20 lines.
const MAX_ENTRY_BODY_LINES: usize = 20;

/// changes-file-format, newest N entries: the format port of `changes-lint.sh`
/// (separators, blank lines, bullets, line length, author form, no
/// request/staging/status mentions). Historical entries are out of
/// scope, as in the script — except the blank line closing the newest
/// entry, which sits on the boundary and is checked.
fn check_entry_format(
    changes_name: &str,
    file: &ParsedChanges<'_>,
    entries: usize,
    report: &mut ValidationReport,
) {
    if file.entries.is_empty() {
        if file.lines.is_empty() {
            report.findings.push(Finding {
                rule: Rule::ChangesFileFormat,
                file: changes_name.to_string(),
                line: 0,
                upper_line: None,
                message: "empty .changes file — a submission carries an entry".to_string(),
            });
        } else {
            report.findings.push(Finding {
                rule: Rule::ChangesFileFormat,
                file: changes_name.to_string(),
                line: 1,
                upper_line: None,
                message: "first line is not a separator".to_string(),
            });
        }
        return;
    }
    for (k, entry) in file.entries.iter().take(entries).enumerate() {
        // Separator dash count. Trailing whitespace after the
        // dashes is the parser's separator definition
        // (`is_separator` trims it): normalize preserves a
        // Unicode-whitespace tail as content, so counting it
        // here would flag a written file for keeping the
        // target's separator byte-identical.
        let sep = file.lines[entry.separator_line - 1].trim_end();
        if sep.len() != SEPARATOR_LEN || !sep.chars().all(|c| c == '-') {
            report.findings.push(Finding {
                rule: Rule::ChangesFileFormat,
                file: changes_name.to_string(),
                line: entry.separator_line,
                upper_line: None,
                message: format!(
                    "separator is {} dashes, must be exactly {SEPARATOR_LEN}",
                    sep.len()
                ),
            });
        }
        // Blank line after the header; a body of blank lines only is no body at all.
        if entry.body_nonblank().is_empty() {
            report.findings.push(Finding {
                rule: Rule::ChangesFileFormat,
                file: changes_name.to_string(),
                line: entry.header_line,
                upper_line: None,
                message: "entry has no body — describe the change".to_string(),
            });
        } else if let Some((_, first)) = entry.body.first()
            && !first.trim().is_empty()
        {
            report.findings.push(Finding {
                rule: Rule::ChangesFileFormat,
                file: changes_name.to_string(),
                line: entry.header_line + 1,
                upper_line: None,
                message: "missing blank line after the entry header".to_string(),
            });
        }
        // Entry length: the skill's summarise-every-bump rule caps
        // an entry at ~20 lines. Non-blank body lines are the
        // content; blank lines are not counted.
        let body_lines = entry.body_nonblank().len();
        if body_lines > MAX_ENTRY_BODY_LINES {
            report.findings.push(Finding {
                rule: Rule::ChangesFileFormat,
                file: changes_name.to_string(),
                line: entry.header_line,
                upper_line: None,
                message: format!(
                    "entry has {body_lines} non-blank body lines, over the ~20-line ceiling — summarise the changes instead of listing every item"
                ),
            });
        }
        // Blank line before the next separator (the boundary after
        // the newest entry is in scope even when the next entry is
        // not linted).
        let next_sep = file.entries.get(k + 1).map(|e| e.separator_line);
        if let Some(next_sep) = next_sep
            && next_sep >= 2
        {
            let before = &file.lines[next_sep - 2];
            if !before.trim().is_empty() {
                report.findings.push(Finding {
                    rule: Rule::ChangesFileFormat,
                    file: changes_name.to_string(),
                    line: next_sep - 1,
                    upper_line: None,
                    message: "missing blank line before the separator".to_string(),
                });
            }
        }
        // Author form: the date part is entry-sequence's; the `Name <email>`
        // form is changes-file-format's.
        if let Some(header) = &entry.header {
            if !header.author_is_full_form() {
                report.findings.push(Finding {
                    rule: Rule::ChangesFileFormat,
                    file: changes_name.to_string(),
                    line: entry.header_line,
                    upper_line: None,
                    message: format!(
                        "bare email in author field — use 'Name <email>', not '{}'",
                        header.author
                    ),
                });
            }
            // Day form: the canonical header writes the day
            // space-padded (`Jul  9`, as `generate` writes it); a
            // zero-padded day (`Jul 09`) is a changes-file-format finding on the
            // newest entries only — old entries are never rewritten.
            if header.day_zero_padded {
                report.findings.push(Finding {
                    rule: Rule::ChangesFileFormat,
                    file: changes_name.to_string(),
                    line: entry.header_line,
                    upper_line: None,
                    message: "header day is zero-padded — use the space-padded form ('Jul  9', not 'Jul 09') the generator writes"
                        .to_string(),
                });
            }
        }
        // Body lines: bullets or continuations, no trailing
        // whitespace, wrapped at 67. Bullet levels are the `.changes`
        // convention: `- ` at indent 0, `* ` nested at indent 2
        // under it. `last_bullet` tracks the nearest valid bullet
        // (level, indent); an invalid bullet never becomes a parent,
        // so one bad bullet does not cascade onto the next.
        let mut last_bullet: Option<(u8, usize)> = None;
        for (line_no, line) in &entry.body {
            // Trailing whitespace is the ASCII set normalize strips
            // (space/tab/CR): Unicode whitespace is content it
            // preserves, never a finding on a written file.
            if line.as_str() != trim_trailing_ascii_whitespace(line) {
                report.findings.push(Finding {
                    rule: Rule::ChangesFileFormat,
                    file: changes_name.to_string(),
                    line: *line_no,
                    upper_line: None,
                    message: "trailing whitespace".to_string(),
                });
            }
            if line.trim().is_empty() {
                continue;
            }
            let trimmed = line.trim_start();
            let indent = line.len() - trimmed.len();
            let marker = bullet_marker(trimmed).map(|(marker, _)| marker);
            if marker == Some('+') {
                report.findings.push(Finding {
                    rule: Rule::ChangesFileFormat,
                    file: changes_name.to_string(),
                    line: *line_no,
                    upper_line: None,
                    message: "third-level '+' bullet — use '-' for the first level and '*' for the second only"
                        .to_string(),
                });
            } else if marker == Some('-') {
                if indent == 0 {
                    last_bullet = Some((0, 0));
                } else {
                    report.findings.push(Finding {
                        rule: Rule::ChangesFileFormat,
                        file: changes_name.to_string(),
                        line: *line_no,
                        upper_line: None,
                        message: format!(
                            "first-level '-' bullet is indented (indent {indent}) — top-level bullets start at column 0"
                        ),
                    });
                }
            } else if marker == Some('*') {
                match last_bullet {
                    Some((0, 0)) | Some((1, 2)) if indent == 2 => {
                        last_bullet = Some((1, 2));
                    }
                    _ => {
                        let message = if indent == 0 {
                            "'*' bullet at the top level — use '-' for the first level and '*' only nested under it"
                                .to_string()
                        } else if last_bullet.is_none() {
                            "second-level '*' bullet has no '-' bullet above it".to_string()
                        } else {
                            "second-level '*' bullet must sit at indent 2 under a '-' bullet"
                                .to_string()
                        };
                        report.findings.push(Finding {
                            rule: Rule::ChangesFileFormat,
                            file: changes_name.to_string(),
                            line: *line_no,
                            upper_line: None,
                            message,
                        });
                    }
                }
            } else if indent == 0 && !line.starts_with('\t') {
                report.findings.push(Finding {
                    rule: Rule::ChangesFileFormat,
                    file: changes_name.to_string(),
                    line: *line_no,
                    upper_line: None,
                    message: format!(
                        "top-level line is neither bullet nor continuation: {:?}",
                        line.chars().take(50).collect::<String>()
                    ),
                });
            }
            // Line length: a word too long for 67 excuses the line
            // only when it is all of it.
            if line.chars().count() > SEPARATOR_LEN {
                let words: Vec<&str> = line.split_whitespace().collect();
                let lead = indent
                    + if words.first().is_some_and(|w| ["-", "*", "+"].contains(w)) {
                        2
                    } else {
                        0
                    };
                let text = if words.first().is_some_and(|w| ["-", "*", "+"].contains(w)) {
                    &words[1..]
                } else {
                    &words[..]
                };
                let single_long_word =
                    text.len() == 1 && text[0].chars().count() + lead > SEPARATOR_LEN;
                if !single_long_word {
                    report.findings.push(Finding {
                        rule: Rule::ChangesFileFormat,
                        file: changes_name.to_string(),
                        line: *line_no,
                        upper_line: None,
                        message: format!(
                            "line is {} characters: wrap it at {SEPARATOR_LEN}, the .changes convention",
                            line.chars().count()
                        ),
                    });
                }
            }
        }
        // No request numbers, staging orders, review status, or
        // branch/scratch-project names in the entry: those go in
        // the SR message, not in the shipped file. Signal handling
        // is fixed, never documented: a denylisted phrasing is a
        // finding too. The signal check reads a bullet joined over
        // its continuation lines: a 67-col wrap splits a phrasing
        // across physical lines, and neither line alone contains
        // it. One finding per line: a signal phrasing takes
        // precedence, so a line naming both a signal phrasing and
        // a request reports the signal.
        let signal_by_line: HashMap<usize, &'static str> = entry
            .bullets()
            .iter()
            .filter_map(|(line_no, text, _)| {
                mentions_signal_handling(text).map(|term| (*line_no, term))
            })
            .collect();
        for (line_no, text) in entry.body_nonblank() {
            let signal = signal_by_line.get(&line_no).copied();
            if let Some(term) = signal {
                report.findings.push(Finding {
                    rule: Rule::ChangesFileFormat,
                    file: changes_name.to_string(),
                    line: line_no,
                    upper_line: None,
                    message: format!(
                        "bullet mentions signal handling ({term}) — signal handling is fixed, never documented in .changes"
                    ),
                });
            } else if names_request(text) {
                report.findings.push(Finding {
                    rule: Rule::ChangesFileFormat,
                    file: changes_name.to_string(),
                    line: line_no,
                    upper_line: None,
                    message: "bullet names a submit request or a staging order — put it in the SR message, not in .changes"
                        .to_string(),
                });
            } else if mentions_review_status(text) {
                report.findings.push(Finding {
                    rule: Rule::ChangesFileFormat,
                    file: changes_name.to_string(),
                    line: line_no,
                    upper_line: None,
                    message: "bullet reports submission or review status — that goes in the SR message, not in .changes, which ships in the RPM"
                        .to_string(),
                });
            } else if let Some(project) = names_branch_project(text) {
                report.findings.push(Finding {
                    rule: Rule::ChangesFileFormat,
                    file: changes_name.to_string(),
                    line: line_no,
                    upper_line: None,
                    message: format!(
                        "bullet names a branch or scratch project ({project}) — put it in the SR message, not in .changes, which ships in the RPM"
                    ),
                });
            }
        }
        // Tarball bookkeeping lines and flat detail bullets after
        // the update line: the mangled-entry shape. Both read the entry's
        // bullets, so they run here, on the same newest entries the
        // rest of the format lint covers.
        for (line_no, archive) in tarball_noise_lines(entry) {
            report.findings.push(Finding {
                rule: Rule::ChangesFileFormat,
                file: changes_name.to_string(),
                line: line_no,
                upper_line: None,
                message: format!(
                    "bullet records a tarball add/drop ({archive}) the version line already implies — drop the packaging-noise line"
                ),
            });
        }
        for (line_no, update) in unnested_detail_lines(entry) {
            report.findings.push(Finding {
                rule: Rule::ChangesFileFormat,
                file: changes_name.to_string(),
                line: line_no,
                upper_line: None,
                message: format!(
                    "detail bullet after `{update}` is not nested under it — group the update's changes as `* ` sub-bullets under the update line"
                ),
            });
        }
    }
}

/// A bullet names a branch or scratch project: a `home:` project
/// path (`home:user:branches:...`, or a bare `home:user` scratch
/// project) or any `:branches:` project. The entry ships in the
/// RPM and outlives the branch, so the name goes in the SR message,
/// not in `.changes`. Returns the project name as written.
fn names_branch_project(text: &str) -> Option<String> {
    for token in text.split_whitespace() {
        let token = token
            .trim_matches(|c: char| matches!(c, '(' | ')' | '<' | '>' | '"' | '\'' | ',' | ';'));
        let token = token.trim_end_matches('.');
        let lower = token.to_lowercase();
        if (lower.starts_with("home:") && lower.len() > "home:".len())
            || lower.contains(":branches:")
        {
            return Some(token.to_string());
        }
    }
    None
}

/// A bullet names an OBS request (`sr#N`, `SR N`, `rq N`,
/// `request #N` with 6+ digits — upstream "pull request #N" excepted)
/// or a staging order (`lands after`, `stage together`).
fn names_request(text: &str) -> bool {
    let lower = text.to_lowercase();
    if contains_ci(&lower, "lands after")
        || contains_ci(&lower, "lands before")
        || contains_ci(&lower, "landing after")
        || contains_ci(&lower, "stage together")
        || contains_ci(&lower, "stages together")
        || contains_ci(&lower, "staged together")
        || contains_ci(&lower, "goes in after")
        || contains_ci(&lower, "goes in before")
    {
        return true;
    }
    // `sr#123456` / `SR 123456` / `rq 123456` / `request #123456`.
    // Byte offsets, but a whole character at a time: stepping one
    // byte would slice inside a multi-byte character (`Tomáš`) and
    // panic, so a non-ASCII bullet must not crash the validator.
    let bytes = lower.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let rest = &lower[i..];
        let (prefix, advance) = if rest.starts_with("sr#")
            || rest.starts_with("sr ")
            || rest.starts_with("rq#")
            || rest.starts_with("rq ")
        {
            (true, 3)
        } else if rest.starts_with("request #") {
            (true, 9)
        } else if rest.starts_with("request ") {
            (true, 8)
        } else {
            (false, 1)
        };
        if prefix {
            let digits: String = rest[advance..]
                .chars()
                .take_while(char::is_ascii_digit)
                .collect();
            // "pull request #N" is upstream's, not OBS's.
            let before = lower[..i].trim_end();
            let upstream = before.ends_with("pull") || before.ends_with("merge");
            if digits.len() >= 6 && !upstream {
                return true;
            }
        }
        i += rest.chars().next().map_or(1, |c| c.len_utf8());
    }
    false
}

fn mentions_review_status(text: &str) -> bool {
    contains_ci(text, "factory-auto")
        || contains_ci(text, "source validator")
        || contains_ci(text, "source-validator")
        || contains_ci(text, "source_url validation")
        || contains_ci(text, "factory forward")
        || contains_ci(text, "forwarded to factory")
        || contains_ci(text, "forwarding to factory")
}

/// The denylisted signal-termination phrasings: the wording from
/// the incident (`a SIGTERM cuts the run off the same way`)
/// and its closest documenting variants — a SIGTERM ending the run.
/// Plain case-insensitive substring match on the text, at word
/// boundaries: no stemming, no verb or clause analysis, no fuzzy
/// matching. The phrasing must start and end on a word boundary —
/// `SIGTERM ends the running job` does not contain `sigterm ends
/// the run`, and neither does `sigterm ends the runs`.
///
/// Accepted limitation: the denylist catches repeats of the
/// known-bad phrasing, not rewordings — a differently worded
/// description of the same behaviour passes, and content judgement
/// stays with the entry author and review, not the validator. A fix
/// description that quotes the bad phrasing verbatim still trips
/// it; reword to the gerund form (`Fix SIGTERM cutting the run
/// off`), which does not contain the phrasing. Returns the matched
/// entry, for the message.
#[doc(hidden)]
pub fn mentions_signal_handling(text: &str) -> Option<&'static str> {
    const DENYLIST: [&str; 5] = [
        "sigterm cuts the run off",
        "sigterm terminates the run",
        "sigterm kills the run",
        "sigterm ends the run",
        "sigterm stops the run",
    ];
    let lower = text.to_lowercase();
    DENYLIST
        .iter()
        .find(|entry| {
            lower.match_indices(*entry).any(|(start, _)| {
                let before_ok = start == 0
                    || !lower[..start]
                        .chars()
                        .last()
                        .is_some_and(|c| c.is_alphanumeric());
                let end = start + entry.len();
                let after_ok = end == lower.len()
                    || !lower[end..]
                        .chars()
                        .next()
                        .is_some_and(|c| c.is_alphanumeric());
                before_ok && after_ok
            })
        })
        .copied()
}

/// A release archive by extension: the tarballs and zips a version
/// bump renames. The same set `generate` skips in G4. The tarball
/// suffixes are the shared [`ARCHIVE_SUFFIXES`]; `.zip` is the one
/// extra — an archive, not a tarball — so it is added here, not in
/// the shared list.
#[doc(hidden)]
pub fn is_archive_file(name: &str) -> bool {
    let lower = name.to_lowercase();
    ARCHIVE_SUFFIXES
        .iter()
        .any(|suffix| lower.ends_with(suffix))
        || lower.ends_with(".zip")
}

/// The archive filename minus its archive suffix: `foo-2.0` for
/// `foo-2.0.tar.zst`. The longest suffix wins, so a `.tar.gz`
/// keeps its `.tar` out of the stem.
#[doc(hidden)]
pub fn archive_stem(archive: &str) -> &str {
    let lower = archive.to_lowercase();
    for suffix in ARCHIVE_SUFFIXES {
        if lower.ends_with(suffix) {
            return &archive[..archive.len() - suffix.len()];
        }
    }
    if lower.ends_with(".zip") {
        return &archive[..archive.len() - ".zip".len()];
    }
    archive
}

/// The stem with its version-like components stripped:
/// `foo-2.0` reads as `foo`, `geectl-2.0` as `geectl`. Two
/// archives with the same stripped stem and different stems are a
/// rename pair — the version line is the record of it.
fn strip_version_components(stem: &str) -> String {
    stem.split(['-', '_'])
        .filter(|component| !is_version_token(&normalize_version_token(component)))
        .collect::<Vec<_>>()
        .join("-")
}

/// Whether the archive names the claimed version: some
/// `-`/`_`-separated component of its stem reads as that version
/// under the one RPM ordering.
fn archive_names_version(archive: &str, claimed: &str) -> bool {
    archive_stem(archive).split(['-', '_']).any(|component| {
        let token = normalize_version_token(component);
        is_version_token(&token) && VersionKey::new(&token) == VersionKey::new(claimed)
    })
}

/// The add/drop records a bullet carries, when the bullet is an
/// add/drop of release archives: `- Add foo-2.0.tar.zst`, `* Drop
/// foo-1.0.tar.zst` — one record per archive on the line. The verb
/// reads in either tense and case-insensitively (`added`,
/// `dropped`), with an optional `also` before it and an optional
/// determiner after it (`Add the foo-2.0.tar.zst`, `Also add
/// foo-2.0.tar.zst`), and the archive is the first token after
/// those, with surrounding punctuation stripped — so a trailing
/// period (`foo-2.0.tar.zst.`), a trailing parenthetical
/// (`foo-2.0.tar.zst (boo#1234567)`), and a lowercase verb (`add
/// foo-2.0.tar.zst`) still read as bookkeeping. Everything after
/// the archive must be a parenthetical, another archive, or a
/// joiner word (`and`, a second `add`/`drop`, `also`, a
/// determiner) — anything else is prose, not a bookkeeping line.
/// A second verb in the remainder switches the direction for the
/// archives after it, so one line carrying both halves of a rename
/// (`Add foo-2.0.tar.zst and drop foo-1.0.tar.zst`) reads as an add
/// and a drop, not just the add: the drop half is the counterpart
/// the add needs to count as noise.
fn archive_bookkeeping_line(text: &str) -> Vec<(&'static str, String)> {
    let trimmed = text.trim_start();
    let rest = match bullet_marker(trimmed) {
        Some(('-' | '*', content)) => content,
        _ => trimmed,
    };
    let mut words = rest.split_whitespace();
    let Some(first) = words.next() else {
        return Vec::new();
    };
    let mut direction = match first.to_lowercase().as_str() {
        "also" => match words.next().map(|w| w.to_lowercase()) {
            Some(second) if second == "add" || second == "added" => "added",
            Some(second) if second == "drop" || second == "dropped" => "dropped",
            _ => return Vec::new(),
        },
        "add" | "added" => "added",
        "drop" | "dropped" => "dropped",
        _ => return Vec::new(),
    };
    let Some(mut token) = words.next() else {
        return Vec::new();
    };
    if token.eq_ignore_ascii_case("the")
        || token.eq_ignore_ascii_case("a")
        || token.eq_ignore_ascii_case("an")
    {
        let Some(next) = words.next() else {
            return Vec::new();
        };
        token = next;
    }
    let archive = token
        .trim_start_matches(['(', '['])
        .trim_end_matches(['.', ',', ';', ':', '!', '?', ')', ']']);
    if archive.is_empty() || !is_archive_file(archive) {
        return Vec::new();
    }
    let mut records = vec![(direction, archive.to_string())];
    let remainder: String = words.collect::<Vec<_>>().join(" ");
    let remainder = strip_parenthesized(&remainder);
    for token in remainder.split_whitespace() {
        let token = token.trim_end_matches(['.', ',', ';', ':', '!', '?']);
        if token.is_empty()
            || token.eq_ignore_ascii_case("and")
            || token.eq_ignore_ascii_case("also")
            || token.eq_ignore_ascii_case("the")
            || token.eq_ignore_ascii_case("a")
            || token.eq_ignore_ascii_case("an")
        {
            continue;
        }
        if token.eq_ignore_ascii_case("add") || token.eq_ignore_ascii_case("added") {
            direction = "added";
            continue;
        }
        if token.eq_ignore_ascii_case("drop") || token.eq_ignore_ascii_case("dropped") {
            direction = "dropped";
            continue;
        }
        if is_archive_file(token) {
            records.push((direction, token.to_string()));
            continue;
        }
        return Vec::new();
    }
    records
}

/// `text` with its parenthesized groups removed: `(boo#1234567)`
/// and `(see boo#1234567)` both read as nothing, so the remainder
/// of a bookkeeping line is only archives and joiners.
fn strip_parenthesized(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut depth = 0;
    for c in text.chars() {
        match c {
            '(' | '[' => depth += 1,
            ')' | ']' if depth > 0 => depth -= 1,
            _ if depth == 0 => out.push(c),
            _ => {}
        }
    }
    out
}

/// Whether two archives are the two halves of one rename: the
/// same stem modulo the version component, with different stems —
/// `foo-2.0.tar.zst` and `foo-1.0.tar.zst` rename; the same file
/// twice, or two different families, do not.
fn same_rename_pair(a: &str, b: &str) -> bool {
    let a_stem = archive_stem(a);
    let b_stem = archive_stem(b);
    strip_version_components(a_stem) == strip_version_components(b_stem) && a_stem != b_stem
}

/// Tarball bookkeeping lines in an entry: (line, archive) for every
/// add/drop line recording a release archive the version line
/// already implies. An added archive is noise when it names any
/// version the entry claims — the main update line or a second one
/// (`- Update to 3.0` after `- Update to 2.0`), or a component
/// update (`Update bar to 3.0`) — AND pairs with a dropped archive
/// of the same stem modulo the version component: the rename the
/// version line records. A lone add naming a claimed version is a
/// real source addition, not bookkeeping — the version line implies
/// a rename, not a new archive — and generate only skips renames,
/// so the validator must not flag what generate lists. A dropped
/// one is noise when it pairs with such an added archive. Without
/// a claimed version there is no version line to imply anything:
/// an add/drop pair is the only record of a real tarball change (a
/// re-roll), not noise — and a drop paired with a non-noise add is
/// a real removal, not bookkeeping.
fn tarball_noise_lines(entry: &Entry) -> Vec<(usize, String)> {
    let bullets = entry.bullets();
    let claimed: Vec<String> = bullets
        .iter()
        .filter_map(|(_, text, _)| {
            claimed_update_version(text).or_else(|| component_update_version(text))
        })
        .collect();
    let mut adds: Vec<(usize, String)> = Vec::new();
    let mut drops: Vec<(usize, String)> = Vec::new();
    for (line_no, text, _) in &bullets {
        for (direction, archive) in archive_bookkeeping_line(text) {
            match direction {
                "added" => adds.push((*line_no, archive)),
                _ => drops.push((*line_no, archive)),
            }
        }
    }
    let mut lines: Vec<(usize, String)> = Vec::new();
    let mut noise_adds: Vec<(usize, String)> = Vec::new();
    for (line_no, archive) in &adds {
        let paired = drops
            .iter()
            .any(|(_, dropped)| same_rename_pair(archive, dropped));
        if paired
            && claimed
                .iter()
                .any(|version| archive_names_version(archive, version))
        {
            noise_adds.push((*line_no, archive.clone()));
        }
    }
    lines.extend(noise_adds.iter().cloned());
    for (line_no, archive) in &drops {
        let paired = noise_adds
            .iter()
            .any(|(_, added)| same_rename_pair(added, archive));
        if paired {
            lines.push((*line_no, archive.clone()));
        }
    }
    lines
}

/// Flat detail bullets after the entry's version-update line:
/// (line, update line) for every first-level `- ` bullet that is
/// substantive detail of the update but is not nested under it as
/// a `* ` sub-bullet. Only the flat bullets before the update
/// group's first sub-bullet count: once the group has a sub-bullet,
/// a flat bullet starts a new group — a separate packaging change,
/// or a second component update, has a legitimate flat form there.
/// A second update line starts a new group of its own, so its flat
/// details count again, against its own line. A flat bullet before
/// that was not nested: the mangled-entry shape. Mechanical lines stay flat
/// — the generator's mechanical record — as do URL-only lines,
/// degenerate bullets, and a flat bullet that heads its own
/// sub-bullet group (a `:`-terminated header, or any flat bullet
/// with `* ` bullets under it before the next flat bullet). The
/// anchor is the update line at any indent: a nested update line
/// still heads its group.
fn unnested_detail_lines(entry: &Entry) -> Vec<(usize, String)> {
    let bullets = entry.bullets();
    let Some(update_at) = bullets
        .iter()
        .position(|(_, text, _)| update_line(text).is_some())
    else {
        return Vec::new();
    };
    let update_line_text = bullets[update_at].1.clone();
    let mut lines = Vec::new();
    let mut group_started = false;
    let mut current_update = update_line_text;
    for i in update_at + 1..bullets.len() {
        let (line_no, text, indent) = &bullets[i];
        if *indent > 0 {
            // The update group has a sub-bullet: later flat bullets
            // are new groups, not unnested details of the update.
            group_started = true;
            continue;
        }
        if bullet_marker(text).map(|(marker, _)| marker) != Some('-') {
            continue;
        }
        if update_line(text).is_some() || component_update_version(text).is_some() {
            // A second update line starts a new update group: its
            // own flat details count again, against its own line.
            // A component update (`Update bar to 3.0`) is an update
            // line in its own right, not a detail of the main bump.
            current_update = text.clone();
            group_started = false;
            continue;
        }
        if group_started {
            continue;
        }
        // A flat bullet that heads its own group is a header, not
        // a stray detail: it ends with a colon, or sub-bullets sit
        // under it before the next flat bullet.
        let heads_group = text.trim_end().ends_with(':')
            || bullets[i + 1..]
                .iter()
                .take_while(|(_, _, indent)| *indent != 0)
                .any(|(_, _, indent)| *indent == 2);
        if heads_group
            || is_mechanical_bullet(text)
            || is_url_only_line(text)
            || is_degenerate_bullet(text)
        {
            continue;
        }
        lines.push((*line_no, current_update.clone()));
    }
    lines
}

/// Whether `local` preserves the changelog history in `target`:
/// the target text survives as the exact suffix of the local
/// text — verbatim, or in the canonical-ending form a prepend
/// writes — and only added entries sit above it. The prefix
/// above the suffix must be empty (an unchanged file, whatever
/// its ending or inherited preamble) or start with a separator
/// line and meet the suffix at a line boundary: junk or a blank
/// line added before the first separator, or text glued onto
/// the history's first line, is a preamble the submission added,
/// not an entry. Every candidate form is judged — verbatim,
/// canonical-ending, and both after the whole-file normalization
/// (snapshots loaded from disk or pairs already carry normalized
/// text; an API-built snapshot may not) — and any one with a
/// valid prefix preserves the history: a blank-only target reads
/// as empty in canonical form even when its verbatim text also
/// strips, and a difference normalization alone explains (a BOM,
/// CRLF) is no rewrite.
fn history_preserved(local: &str, target: &str) -> bool {
    fn added_entries_only(prefix: &str, suffix: &str) -> bool {
        prefix.is_empty()
            || (prefix.lines().next().is_some_and(is_separator)
                && (prefix.ends_with('\n') || suffix.is_empty() || suffix.starts_with('\n')))
    }
    fn preserved_against(local: &str, target: &str) -> bool {
        let canonical = canonical_changes_ending(target);
        [target, canonical.as_str()].iter().any(|suffix| {
            local
                .strip_suffix(suffix)
                .is_some_and(|prefix| added_entries_only(prefix, suffix))
        })
    }
    if preserved_against(local, target) {
        return true;
    }
    let local_normalized = normalize_changes_content(local.as_bytes());
    let target_normalized = normalize_changes_content(target.as_bytes());
    preserved_against(&local_normalized, &target_normalized)
}

/// submission-carries-entry, patches-mentioned-in-changelog, entry-sequence-target, changes-file-format history preservation, and the entry count — the
/// rules that compare the local snapshot against the target.
#[allow(clippy::too_many_arguments)]
fn check_target_rules(
    local: &PackageSnapshot,
    parsed: &Parsed,
    target: &PackageSnapshot,
    target_parsed: &Parsed,
    entries: usize,
    history_rewrite_allowed: bool,
    report: &mut ValidationReport,
) {
    // submission-carries-entry: at least one `.changes` file differs from the target
    // (byte-compare; a new or deleted file counts as changed).
    let mut any_changes_differs = false;
    let mut all_changes: BTreeSet<&str> = BTreeSet::new();
    all_changes.extend(local.changes_names());
    all_changes.extend(target.changes_names());
    for name in &all_changes {
        let local_text = local.files.get(*name);
        let target_text = target.files.get(*name);
        if local_text != target_text {
            any_changes_differs = true;
        }
    }
    if !any_changes_differs {
        report.findings.push(Finding {
            rule: Rule::SubmissionCarriesEntry,
            file: local
                .changes_names()
                .first()
                .copied()
                .map(str::to_string)
                .or_else(|| local.first_spec_changes_name())
                .unwrap_or_default(),
            line: 0,
            upper_line: None,
            message:
                "no .changes file differs from the target — every submit request carries an entry"
                    .to_string(),
        });
    }

    // A target that exists but is empty is not a new package:
    // the fetch returns None for a missing target, and the
    // no-target arm skips then — so a snapshot here means the
    // target exists. The rules below degrade to their no-pair
    // skips on an empty target, except patches-mentioned-in-changelog,
    // which flags every added patch, like changes-patches.sh.
    // The pair-based rules below have no target pair to compare
    // on an empty target — record the skips with their no-pair
    // reasons, like the no-target arm, instead of silently
    // continuing past them.
    if !parsed.changes.is_empty() && target_parsed.changes.is_empty() {
        for (rule, reason) in [
            (
                Rule::EntrySequence,
                "target exists but has no .changes files — the newest-entry-vs-target check did not run",
            ),
            (
                Rule::ChangesFileFormat,
                "target exists but has no .changes files — the history-preservation check did not run",
            ),
        ] {
            report.skipped.push(Skipped {
                rule,
                reason: reason.to_string(),
            });
        }
    }

    // patches-mentioned-in-changelog: every patch added or removed appears as a substring in an
    // added or removed line of the `.changes` diff. Exempt when the
    // filename appears as a `Source:` value in either spec. This is
    // the `changes-patches.sh` algorithm against the target
    // snapshot (not the checkout's last commit).
    let old_patches: BTreeSet<&str> = target
        .files
        .keys()
        .filter(|name| is_patch_file(name))
        .map(String::as_str)
        .collect();
    let new_patches: BTreeSet<&str> = local
        .files
        .keys()
        .filter(|name| is_patch_file(name))
        .map(String::as_str)
        .collect();
    let mut to_mention: BTreeMap<&str, &str> = BTreeMap::new();
    for patch in old_patches.difference(&new_patches) {
        to_mention.insert(patch, "deleted");
    }
    for patch in new_patches.difference(&old_patches) {
        to_mention.insert(patch, "added");
    }
    if !to_mention.is_empty() {
        // The +/- lines of the `.changes` diffs, from the local
        // (new-side) files only: a deleted `.changes` file's
        // removed lines are not mention lines — the script
        // builds its `.changes` diff from new-side files only,
        // so a patch mentioned only in a deleted file counts as
        // unmentioned. The submission-carries-entry union above
        // stays untouched: a deleted file counts as changed there.
        let mut plus_minus: Vec<String> = Vec::new();
        let all_changes: BTreeSet<&str> = local.changes_names().into_iter().collect();
        for name in &all_changes {
            let old_lines: Vec<String> = target
                .files
                .get(*name)
                .map(|text| text.lines().map(str::to_string).collect())
                .unwrap_or_default();
            let new_lines: Vec<String> = local
                .files
                .get(*name)
                .map(|text| text.lines().map(str::to_string).collect())
                .unwrap_or_default();
            let (added, removed) = diff_added_removed(&old_lines, &new_lines);
            plus_minus.extend(added.into_iter().map(|line| line.trim().to_string()));
            plus_minus.extend(removed.into_iter().map(|line| line.trim().to_string()));
        }
        for patch in to_mention.keys() {
            if !plus_minus.iter().any(|line| line.contains(patch)) {
                let verb = if to_mention[patch] == "added" {
                    "added"
                } else {
                    "deleted"
                };
                let noun = if to_mention[patch] == "added" {
                    "addition"
                } else {
                    "removal"
                };
                // The Source: exemption (either spec): exact
                // equality with the `Source:` value, like
                // factory-auto (`check_source.py`,
                // `detect_mentioned_patches`) and the skill's
                // `changes-patches.sh`. A patch carried as a macro
                // or URL source is NOT exempt: the bot declines
                // it, so the validator flags it too.
                let exempt = parsed
                    .specs
                    .values()
                    .chain(target_parsed.specs.values())
                    .flat_map(|spec| spec.sources.iter())
                    .any(|value| value.trim() == *patch);
                if !exempt {
                    let glued: String = plus_minus.concat();
                    let spaced: String = plus_minus.join(" ");
                    let hint = if glued.contains(patch) || spaced.contains(patch) {
                        " (it is there, but wrapped across lines — keep the filename on one line)"
                    } else {
                        ""
                    };
                    report.findings.push(Finding {
                        rule: Rule::PatchesMentionedInChangelog,
                        file: local
                            .changes_names()
                            .first()
                            .copied()
                            .unwrap_or("")
                            .to_string(),
                        line: 0,
                        upper_line: None,
                        message: format!(
                            "A patch ({patch}) is being {verb} without this {noun} being mentioned in the changelog.{hint}"
                        ),
                    });
                }
            }
        }
    }

    // entry-sequence target-relative: the newest local entry must be newer than
    // the target's newest entry; a stale-base filing surfaces as a
    // sequence failure, and re-filing is the fix.
    for (name, file) in &parsed.changes {
        let Some(local_newest) = newest_timestamp(file) else {
            // No parseable newest timestamp: the check cannot run
            // for this file — record the skip, like the no-target-pair
            // case below, instead of dropping it silently (the
            // empty-target case is covered by the rule-level skip above).
            if !target_parsed.changes.is_empty() {
                report.skipped.push(Skipped {
                    rule: Rule::EntrySequence,
                    reason: format!(
                        "local .changes file {name} has no parseable newest timestamp — the newest-entry-vs-target check did not run"
                    ),
                });
            }
            continue;
        };
        if let Some(target_file) = target_parsed.changes_for(name) {
            if let Some(target_newest) = newest_timestamp(target_file)
                && local_newest <= target_newest
            {
                report.findings.push(Finding {
                        rule: Rule::EntrySequence,
                        file: name.clone(),
                        line: file.entries.first().map(|e| e.header_line).unwrap_or(1),
                        upper_line: None,
                        message: "newest local entry is not newer than the target's newest entry — re-file against the current target"
                            .to_string(),
                    });
            }
        } else if !target_parsed.changes.is_empty() {
            // No target pair for this file: the check cannot run
            // for it — record the skip (the empty-target case is
            // covered by the rule-level skip above).
            report.skipped.push(Skipped {
                rule: Rule::EntrySequence,
                reason: format!(
                    "target has no .changes file named {name} — the newest-entry-vs-target check did not run"
                ),
            });
        }
    }

    // changes-file-format: the number of new entries, and history
    // preservation — the target's `.changes` text survives as the
    // exact suffix of the local text, up to the whole-file
    // normalization both snapshots already carry and the canonical
    // ending a prepend writes. That one comparison covers every
    // history rewrite the entry-by-entry match forgave or never
    // saw: an edited, re-headed, reordered or removed older entry,
    // a dropped preamble, and a dropped or added closing blank
    // line at EOF. A deliberate rewrite (a typo fix, an added bug
    // reference, a header the source validator itself rejects, a
    // pruned tail) is the caller's recorded decision: with
    // `history_rewrite_allowed` the finding is skipped with a
    // reason instead of refusing.
    for (name, file) in &parsed.changes {
        let Some(target_file) = target_parsed.changes_for(name) else {
            // No target pair for this file: the check cannot run
            // for it — record the skip, like the entry-sequence
            // loop above (the empty-target case is covered by the
            // rule-level skip above).
            if !target_parsed.changes.is_empty() {
                report.skipped.push(Skipped {
                    rule: Rule::ChangesFileFormat,
                    reason: format!(
                        "target has no .changes file named {name} — the history-preservation check did not run"
                    ),
                });
            }
            continue;
        };
        let local_count = file.entries.len();
        let target_count = target_file.entries.len();
        if local_count > target_count && local_count - target_count > entries {
            let new_entries = local_count - target_count;
            report.findings.push(Finding {
                rule: Rule::ChangesFileFormat,
                file: name.clone(),
                line: 0,
                upper_line: None,
                message: format!(
                    "{new_entries} new entries vs the target, expected at most {entries} — fold a fix-up into the top entry (one entry per SR); pass --entries {new_entries} for deliberate per-version entries"
                ),
            });
        }
        // The target text, matched by stem case-insensitively
        // like the parse pair above: an exact-name lookup would
        // miss a case-only rename and judge no history at all.
        let target_text = target
            .changes_names()
            .into_iter()
            .find(|candidate| {
                stem(candidate, ".changes").eq_ignore_ascii_case(stem(name, ".changes"))
            })
            .and_then(|candidate| target.files.get(candidate));
        let (Some(local_text), Some(target_text)) = (local.files.get(name), target_text) else {
            continue;
        };
        // History preservation: the target text survives as
        // the exact suffix of the local text, verbatim or in
        // canonical-ending form, with only added entries above
        // it — see `history_preserved`.
        let preserved = history_preserved(local_text, target_text);
        if preserved {
            continue;
        }
        if history_rewrite_allowed {
            report.skipped.push(Skipped {
                rule: Rule::ChangesFileFormat,
                reason: format!(
                    "{name} rewrites changelog history vs the target, but a history rewrite is allowed for this run"
                ),
            });
            continue;
        }
        report.findings.push(Finding {
            rule: Rule::ChangesFileFormat,
            file: name.clone(),
            line: 0,
            upper_line: None,
            message: "changelog history is not preserved vs the target — an older entry differs or was removed, or the preamble or closing blank line changed, beyond the whole-file normalization; never alter previous entries (a deliberate rewrite — a typo fix, an added bug reference, a header the source validator itself rejects — passes with --allow-history-rewrite)"
                .to_string(),
        });
    }
}

/// spec-change-coverage — spec-change coverage (target only): a spec change that
/// alters the built package needs coverage in the new entries.
/// The new entries are the reconciled added set (`added_entries`),
/// not the first net-growth entries.
/// The version bump itself is the coverage for a version change,
/// so the check runs only when the `Version:` tag is unchanged —
/// the spec-only change: a `Requires:`/`BuildRequires:` floor, a
/// `%check` section, or `baselibs.conf`. Patches are patches-mentioned-in-changelog's, the
/// license is license-matches-spec's, the version is upstream-releases's. A change is covered when
/// the new entries name the dependency, the `%check` section, or
/// `baselibs.conf` — or name dependencies, checks, or 32-bit
/// libraries generically. `baselibs.conf` is compared by presence
/// only: the snapshot carries other files by name, never content,
/// so a modified `baselibs.conf` with the same name is invisible
/// here. A pair with no new entries is skipped silently: submission-carries-entry
/// already reports the missing entry.
fn check_spec_change_coverage(
    local: &PackageSnapshot,
    parsed: &Parsed,
    target: &PackageSnapshot,
    target_parsed: &Parsed,
    report: &mut ValidationReport,
) {
    // No early return on an empty target: a snapshot means the
    // target exists, and the pair loop below degrades to the
    // no-pair skip when no .changes file has a spec on both sides.
    let mut any_pair = false;
    // `baselibs.conf` is a package-level fact, not a per-file one:
    // its presence check runs once over all new entries' bodies,
    // or a package with several .changes files reports it twice.
    let mut baselibs_texts: Vec<String> = Vec::new();
    let mut baselibs_loc: Option<(String, usize)> = None;
    for (name, file) in &parsed.changes {
        let Some(target_file) = target_parsed.changes_for(name) else {
            continue;
        };
        let (Some((_, spec)), Some((_, target_spec))) = (
            parsed.spec_for_changes(name),
            target_parsed.spec_for_changes(name),
        ) else {
            continue;
        };
        any_pair = true;
        // The new entries are the reconciled added set, not the
        // first net-growth entries: a submission that also removes
        // a target entry adds past the growth, and a Requires
        // mention only in the (growth+1)th addition is coverage
        // the old take(growth) prefix never saw. An empty added
        // set still skips: with no new entries
        // submission-carries-entry already reports the missing
        // entry.
        let new_entries: Vec<&Entry> = added_entries(file, target_file);
        if new_entries.is_empty() {
            continue;
        }
        if !same_version(spec.version.as_deref(), target_spec.version.as_deref()) {
            continue;
        }
        let text = entries_body_text(&new_entries).to_lowercase();
        let line = new_entries.first().map(|e| e.header_line).unwrap_or(1);
        baselibs_texts.push(text.clone());
        if baselibs_loc.is_none() {
            baselibs_loc = Some((name.clone(), line));
        }
        let mut flag = |message: String| {
            report.findings.push(Finding {
                rule: Rule::SpecChangeCoverage,
                file: name.clone(),
                line,
                upper_line: None,
                message,
            });
        };
        for (label, local_values, target_values) in [
            ("Requires", &spec.requires, &target_spec.requires),
            (
                "BuildRequires",
                &spec.build_requires,
                &target_spec.build_requires,
            ),
        ] {
            let local_map = requirement_map(local_values);
            let target_map = requirement_map(target_values);
            let mut deps: BTreeSet<&str> = BTreeSet::new();
            deps.extend(local_map.keys().map(String::as_str));
            deps.extend(target_map.keys().map(String::as_str));
            for dep in deps {
                let local_here = local_map.get(dep);
                let target_there = target_map.get(dep);
                if local_here == target_there {
                    continue;
                }
                if entry_covers_requirement(&text, label, dep) {
                    continue;
                }
                let change = match (target_there, local_here) {
                    (None, Some(new)) => format!(
                        "adds {label}: {}",
                        new.iter().cloned().collect::<Vec<_>>().join(", ")
                    ),
                    (Some(old), None) => format!(
                        "drops {label}: {}",
                        old.iter().cloned().collect::<Vec<_>>().join(", ")
                    ),
                    (Some(old), Some(new)) => format!(
                        "changes {label} for {dep}: {} -> {}",
                        old.iter().cloned().collect::<Vec<_>>().join(", "),
                        new.iter().cloned().collect::<Vec<_>>().join(", ")
                    ),
                    (None, None) => continue,
                };
                flag(format!(
                    "spec {change} but no new entry mentions it — a spec-only change needs entry coverage"
                ));
            }
        }
        if spec.has_check != target_spec.has_check {
            let covered = text.contains("%check")
                || contains_word(&text, "check")
                || contains_word(&text, "test")
                || contains_word(&text, "tests")
                || text.contains("test suite");
            if !covered {
                let verb = if spec.has_check { "adds" } else { "drops" };
                flag(format!(
                    "spec {verb} a %check section but no new entry mentions it — a spec-only change needs entry coverage"
                ));
            }
        }
    }
    if let Some((name, line)) = baselibs_loc {
        let local_baselibs = local.files.contains_key("baselibs.conf");
        let target_baselibs = target.files.contains_key("baselibs.conf");
        if local_baselibs != target_baselibs {
            let text = baselibs_texts.join("\n");
            let covered =
                text.contains("baselibs") || text.contains("32-bit") || text.contains("32bit");
            if !covered {
                let verb = if local_baselibs { "adds" } else { "drops" };
                report.findings.push(Finding {
                    rule: Rule::SpecChangeCoverage,
                    file: name,
                    line,
                    upper_line: None,
                    message: format!(
                        "spec {verb} baselibs.conf but no new entry mentions it — a spec-only change needs entry coverage"
                    ),
                });
            }
        }
    }
    if !any_pair {
        report.skipped.push(Skipped {
            rule: Rule::SpecChangeCoverage,
            reason: "no .changes file with a spec in both snapshots — no spec diff to cover"
                .to_string(),
        });
    }
}

/// The dependency a `Requires:`/`BuildRequires:` value names: the
/// first token, or the package inside `pkgconfig(...)`.
fn requirement_name(value: &str) -> String {
    let first = value.split_whitespace().next().unwrap_or("");
    if let Some(inner) = first.strip_prefix("pkgconfig(")
        && let Some(inner) = inner.strip_suffix(')')
    {
        return inner.to_string();
    }
    first.to_string()
}

/// `Requires:`/`BuildRequires:` values grouped by the dependency
/// they name (lowercased), each with the values naming it.
fn requirement_map(values: &[String]) -> BTreeMap<String, BTreeSet<String>> {
    let mut map: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for value in values {
        map.entry(requirement_name(value).to_lowercase())
            .or_default()
            .insert(value.clone());
    }
    map
}

/// Whether the new entries' text covers a requirement change: it
/// names the dependency, or names dependencies generically
/// (`Requires:` also accepts a `requires` word; `BuildRequires:`
/// a `buildrequires` word or a build-dependencies phrase).
fn entry_covers_requirement(text: &str, label: &str, dep: &str) -> bool {
    // A dependency name must appear as a whole word: a substring
    // match lets `mon` be covered by `Monday` and `utc` by any
    // word containing it.
    if contains_word(text, dep) {
        return true;
    }
    if label == "BuildRequires" {
        contains_word(text, "buildrequires")
            || text.contains("build dependenc")
            || text.contains("build-dependenc")
    } else {
        text.contains("dependenc") || contains_word(text, "requires")
    }
}

/// entry-claims-match-diff — entry claims against the diff (target only): the new
/// entries' claims must match what the diff does. The new entries
/// are the reconciled added set (`added_entries`), not the first
/// net-growth entries. An update line
/// naming a version the spec does not carry, or a version bump
/// with no `Version:` change behind it, is a finding; so is a
/// patch the entry says is added or dropped when the file list
/// shows otherwise, or a patch the entry names that is in neither
/// the package directory nor the spec. The CVE direction — a CVE
/// the entry lists that the patch does not fix — is out of scope:
/// the snapshot carries patch files by name only, never content,
/// so no deterministic check can tell what a patch fixes. A pair
/// with no new entries is skipped silently: submission-carries-entry already reports
/// the missing entry.
fn check_entry_claims(
    local: &PackageSnapshot,
    parsed: &Parsed,
    target: &PackageSnapshot,
    target_parsed: &Parsed,
    report: &mut ValidationReport,
) {
    // No early return on an empty target: a snapshot means the
    // target exists, and the pair loop below degrades to the
    // no-pair skip when no .changes file has a spec on both sides.
    let mut any_pair = false;
    for (name, file) in &parsed.changes {
        let Some(target_file) = target_parsed.changes_for(name) else {
            continue;
        };
        let (Some((_, spec)), Some((_, target_spec))) = (
            parsed.spec_for_changes(name),
            target_parsed.spec_for_changes(name),
        ) else {
            continue;
        };
        any_pair = true;
        // The new entries are the reconciled added set, not the
        // first net-growth entries: a submission that also removes
        // a target entry adds past the growth, and a bogus claim
        // in the (growth+1)th addition went unchecked under the
        // old take(growth) prefix — fail-open, the same direction
        // as the CVE bug. An empty added set still skips: with no
        // new entries submission-carries-entry already reports the
        // missing entry.
        let new_entries: Vec<&Entry> = added_entries(file, target_file);
        if new_entries.is_empty() {
            continue;
        }
        for entry in &new_entries {
            check_version_claim(
                name,
                entry,
                spec.version.as_deref(),
                target_spec.version.as_deref(),
                report,
            );
            check_patch_claims(name, entry, local, target, spec, target_spec, report);
        }
    }
    if !any_pair {
        report.skipped.push(Skipped {
            rule: Rule::EntryClaimsMatchDiff,
            reason:
                "no .changes file with a spec in both snapshots — no diff to check claims against"
                    .to_string(),
        });
    }
}

/// The version an update line claims, when it names one: the first
/// token after the update prefix, normalised for comparison. The
/// house header names the version after the word `version`
/// (`- Update to version 2.0:`) — the same read the generator's
/// bullet reader makes, so the claim check applies to it too.
fn claimed_update_version(text: &str) -> Option<String> {
    let rest = update_line(text)?;
    // Skip the `version` word itself, in any case: `version 2.0:`
    // and `Version 2.0:` both claim `2.0`, while a bare `version`
    // with nothing after it claims nothing. `get(..7)` is None
    // when byte 7 is not a char boundary, so the slice below is
    // safe.
    let rest = if rest
        .get(.."version".len())
        .is_some_and(|word| word.eq_ignore_ascii_case("version"))
    {
        let after = &rest["version".len()..];
        if after.starts_with([' ', '\t', ':']) {
            after.trim_start_matches([' ', '\t', ':'])
        } else {
            rest
        }
    } else {
        rest
    };
    let first = rest.split_whitespace().next()?;
    let claimed = normalize_version_token(first);
    if is_version_token(&claimed) {
        Some(claimed)
    } else {
        None
    }
}

/// The version a component update claims: `Update bar to 3.0`
/// claims `3.0`, with an optional `version` word after `to`, and
/// the component name may be several words with a determiner
/// (`Update the bar to 3.0`, `Update foo bar to 3.0`). The claimed
/// version must be dotted: `Update the timeout to 30 seconds` is
/// prose, not a component update — a bare number after `to` is a
/// count or a limit, not a release. A component at a bare-integer
/// version (`Update bar to 3`) claims nothing, so its tarballs pass;
/// that is the price of not flagging every timeout change as a
/// version claim. Tarball-only — `check_version_claim` must not
/// read it, because a component update is not a claim about the
/// spec's `Version:`; the main update line (`- Update to 30`) is an
/// explicit version statement and keeps reading a bare number.
/// Only the `Update <name> to <version>` shape reads this way:
/// `Update the docs` has no `to <version>` tail, and `Update to
/// 2.0` is the main update line, already read above.
fn component_update_version(text: &str) -> Option<String> {
    let stripped = text.trim_start();
    let stripped = bullet_marker(stripped).map_or(stripped, |(_, content)| content);
    let tokens: Vec<&str> = stripped.split_whitespace().collect();
    if tokens.len() < 4 || !tokens[0].eq_ignore_ascii_case("update") {
        return None;
    }
    // The component name is one or more tokens, then `to`, then the
    // version. `Update to 2.0` has `to` at index 1 and is the main
    // update line, not a component.
    let to_at = tokens.iter().position(|t| t.eq_ignore_ascii_case("to"))?;
    if to_at < 2 {
        return None;
    }
    let mut idx = to_at + 1;
    if idx < tokens.len()
        && (tokens[idx].eq_ignore_ascii_case("version")
            || tokens[idx].eq_ignore_ascii_case("version:"))
    {
        idx += 1;
    }
    let token = tokens.get(idx)?;
    let claimed = normalize_version_token(token);
    if claimed.contains('.') && is_version_token(&claimed) {
        Some(claimed)
    } else {
        None
    }
}

/// entry-claims-match-diff, version direction: the new entry's update line must name
/// the spec's `Version:`, and a version bump needs a `Version:`
/// change behind it. One finding per entry at most.
fn check_version_claim(
    changes_name: &str,
    entry: &Entry,
    local_version: Option<&str>,
    target_version: Option<&str>,
    report: &mut ValidationReport,
) {
    let Some(local_version) = local_version else {
        return;
    };
    let Some(target_version) = target_version else {
        return;
    };
    for (_, text, _) in entry.bullets() {
        let Some(claimed) = claimed_update_version(&text) else {
            continue;
        };
        // Versions compare by the one RPM ordering: the claimed
        // version is normalised first (a leading `v` is not a
        // difference), but a trailing `.0` is — rpmvercmp orders
        // `1.0 < 1.0.0`.
        if VersionKey::new(&claimed) != VersionKey::new(local_version) {
            report.findings.push(Finding {
                rule: Rule::EntryClaimsMatchDiff,
                file: changes_name.to_string(),
                line: entry.header_line,
                upper_line: None,
                message: format!(
                    "entry claims an update to {claimed} but the spec Version: is {local_version}"
                ),
            });
        } else if VersionKey::new(local_version) == VersionKey::new(target_version) {
            report.findings.push(Finding {
                rule: Rule::EntryClaimsMatchDiff,
                file: changes_name.to_string(),
                line: entry.header_line,
                upper_line: None,
                message: format!(
                    "entry claims an update to {claimed} but the spec Version: tag is unchanged vs the target ({local_version})"
                ),
            });
        }
        break;
    }
}

/// A patch filename token, stripped of surrounding punctuation
/// and a trailing sentence-final period — or `None` when the token
/// is not a patch file.
fn patch_token(token: &str) -> Option<&str> {
    let token = token
        .trim_matches(|c: char| !(c.is_alphanumeric() || matches!(c, '.' | '-' | '_' | '+' | '/')));
    // A sentence-final period is not part of the filename: "Drop
    // fix-crash.patch." names fix-crash.patch, and the suffix test
    // below would otherwise fail silently.
    let token = token.strip_suffix('.').unwrap_or(token);
    if is_patch_file(token) {
        Some(token)
    } else {
        None
    }
}

/// The direction a bullet claims for a patch: the nearest add/drop
/// verb before the patch token in the same bullet, if any.
fn patch_claim_direction(words: &[&str], at: usize) -> Option<&'static str> {
    for word in words[..at].iter().rev() {
        let word = word
            .trim_matches(|c: char| !c.is_alphanumeric())
            .to_lowercase();
        match word.as_str() {
            "add" | "added" | "adds" | "adding" => return Some("added"),
            "drop" | "dropped" | "drops" | "dropping" | "remove" | "removed" | "removes"
            | "removing" | "delete" | "deleted" | "deletes" | "deleting" => {
                return Some("dropped");
            }
            _ => {}
        }
    }
    None
}

/// entry-claims-match-diff, patch direction: a patch the entry says is added or
/// dropped must be added or dropped in the file list, and a patch
/// the entry names with no verb must exist in the package
/// directory or the spec. One finding per patch per entry.
fn check_patch_claims(
    changes_name: &str,
    entry: &Entry,
    local: &PackageSnapshot,
    target: &PackageSnapshot,
    spec: &SpecInfo,
    target_spec: &SpecInfo,
    report: &mut ValidationReport,
) {
    let mut flagged: BTreeSet<String> = BTreeSet::new();
    for (line_no, text, _) in entry.bullets() {
        let words: Vec<&str> = text.split_whitespace().collect();
        for (at, word) in words.iter().enumerate() {
            let Some(patch) = patch_token(word) else {
                continue;
            };
            if !flagged.insert(patch.to_string()) {
                continue;
            }
            let in_local = local.files.contains_key(patch);
            let in_target = target.files.contains_key(patch);
            match patch_claim_direction(&words, at) {
                Some("added") if !in_local => {
                    report.findings.push(Finding {
                        rule: Rule::EntryClaimsMatchDiff,
                        file: changes_name.to_string(),
                        line: line_no,
                        upper_line: None,
                        message: format!(
                            "entry says patch {patch} is added but the package carries no such file"
                        ),
                    });
                }
                Some("added") if in_target => {
                    report.findings.push(Finding {
                        rule: Rule::EntryClaimsMatchDiff,
                        file: changes_name.to_string(),
                        line: line_no,
                        upper_line: None,
                        message: format!(
                            "entry says patch {patch} is added but it is already in the target"
                        ),
                    });
                }
                Some("dropped") if in_local => {
                    report.findings.push(Finding {
                        rule: Rule::EntryClaimsMatchDiff,
                        file: changes_name.to_string(),
                        line: line_no,
                        upper_line: None,
                        message: format!(
                            "entry says patch {patch} is dropped but the package still carries it"
                        ),
                    });
                }
                Some("dropped") if !in_local && !in_target => {
                    report.findings.push(Finding {
                        rule: Rule::EntryClaimsMatchDiff,
                        file: changes_name.to_string(),
                        line: line_no,
                        upper_line: None,
                        message: format!(
                            "entry says patch {patch} is dropped but the package never carried it"
                        ),
                    });
                }
                None => {
                    let in_spec = spec
                        .patches
                        .iter()
                        .chain(target_spec.patches.iter())
                        .any(|value| value.rsplit('/').next().unwrap_or(value) == patch);
                    if !in_local && !in_target && !in_spec {
                        report.findings.push(Finding {
                            rule: Rule::EntryClaimsMatchDiff,
                            file: changes_name.to_string(),
                            line: line_no,
                            upper_line: None,
                            message: format!(
                                "entry names patch {patch}, which is in neither the package directory nor the spec"
                            ),
                        });
                    }
                }
                _ => {}
            }
        }
    }
}

/// The content after a bullet marker (`-`, `*`, or `+`) and the
/// whitespace run following it, or `None` when the line carries
/// no marker. The run is any whitespace, not the single space
/// `generate` emits: a hand edit that leaves `-  Add ...` or a
/// tab after the marker still heads the same bullet, and the
/// slot/mechanical predicates below must not lose it over the
/// spacing. A marker glued to its word (`-foo`) is no marker.
fn bullet_marker_content(text: &str) -> Option<&str> {
    bullet_marker(text).map(|(_, content)| content)
}

/// A bullet that only names a mechanical file, dependency, or
/// license operation — it says nothing about what the new version
/// brings upstream, so it never counts as substantive detail for
/// entry-needs-detail. Mirrors the exact lines `generate` emits:
/// patch add/drop (G2), source add/drop (G4), dependency add/drop
/// (G3), license change (G5) — verb plus filename, label plus
/// value, nothing after. Spacing a hand edit leaves at any joint
/// (after the marker, after the verb, around a label's colon)
/// does not change the shape, and neither does a space inside
/// the filename itself: flattening a tab in a patch name leaves
/// `Add my fix.patch`, still the generated line. A multi-word
/// addition with words after the filename (`Add fix.patch
/// handling for empty archives`), or a longer phrase ending in
/// one (`Add support for foo.patch`), is a real statement.
#[doc(hidden)]
pub fn is_mechanical_bullet(text: &str) -> bool {
    // Mechanical lines nest under the version header now, so
    // every marker reads the same. Judged on whitespace-split
    // words, so spacing does not turn the line substantive — or
    // hide the `reason: TODO` slot hanging under it.
    let rest = bullet_marker_content(text).unwrap_or_else(|| text.trim_start());
    let rest = strip_numbered_marker(rest).unwrap_or(rest);
    let lower = rest.to_lowercase();
    let words: Vec<&str> = lower.split_whitespace().collect();
    match words.as_slice() {
        ["add" | "drop", rest @ ..] if !rest.is_empty() => {
            is_labelled_value(rest, &["requires", "buildrequires"]) || is_filename_words(rest)
        }
        ["change", rest @ ..] if !rest.is_empty() => is_labelled_value(rest, &["license"]),
        _ => false,
    }
}

/// The `label: value` tail of a generated dependency or license
/// line, colon spacing aside: `Requires: libfoo`, `Requires :
/// libfoo`, and `Requires:libfoo` are the same shape. A value
/// must follow the label — the bare label names nothing. The
/// tail is bounded to the value shape `generate` emits: a
/// dependency name with its constraint or rich-dependency
/// operators (`libfoo >= 1.0`, `(libfoo or libbar) >= 1.0`), or
/// an SPDX expression either side of the license arrow
/// (`Apache-2.0 AND MIT -> GPL-3.0-only WITH
/// Classpath-exception-2.0`). A prose tail after the value
/// (`Add Requires: libfoo for the new parser backend`, `Change
/// License: MIT -> Apache-2.0 to match upstream`) is a
/// statement, not the generated line, however it starts.
fn is_labelled_value(words: &[&str], labels: &[&str]) -> bool {
    labels.iter().any(|label| {
        let Some(first) = words.first() else {
            return false;
        };
        let value: Vec<&str> =
            if let Some(glued) = first.strip_prefix(label).and_then(|r| r.strip_prefix(':')) {
                // `label:value` carries its value glued on;
                // `label:` needs the value in the next word.
                let mut value = Vec::new();
                if !glued.is_empty() {
                    value.push(glued);
                }
                value.extend_from_slice(&words[1..]);
                value
            } else if *first == *label && words.get(1) == Some(&":") {
                // `label : value`: the colon is its own word.
                words[2..].to_vec()
            } else {
                return false;
            };
        is_bounded_labelled_value(&value)
    })
}

/// The bound on a labelled value's tail: at most twelve words —
/// two SPDX expressions with a `WITH` exception each, or a
/// nested rich dependency, fit; a sentence does not — no prose
/// function word (`for`, `to`, `the`, ...: a value expression
/// carries only its boolean operators `and`/`or`/`with`/`if`),
/// and no run of more than three plain words (a license name
/// like `Apache License` is two; a clause is longer).
fn is_bounded_labelled_value(value: &[&str]) -> bool {
    if value.is_empty() || value.len() > 12 {
        return false;
    }
    let mut plain_run = 0;
    for word in value {
        let core = word.trim_matches(|c: char| !c.is_alphanumeric());
        if matches!(
            core,
            "for"
                | "to"
                | "the"
                | "a"
                | "an"
                | "by"
                | "from"
                | "into"
                | "over"
                | "under"
                | "after"
                | "before"
                | "because"
                | "so"
                | "that"
                | "this"
                | "it"
                | "its"
                | "when"
                | "where"
                | "which"
                | "while"
                | "without"
                | "within"
                | "per"
                | "via"
        ) {
            return false;
        }
        if !core.is_empty()
            && core.chars().all(|c| c.is_alphabetic())
            && !matches!(core, "and" | "or" | "with" | "if" | "else" | "not")
        {
            plain_run += 1;
            if plain_run > 3 {
                return false;
            }
        } else {
            plain_run = 0;
        }
    }
    true
}

/// The filename tail of a generated file add/drop line: one
/// token carrying an extension (or an extensionless filename
/// shape), or two filename-like tokens ending in an extension
/// or an extensionless shape — a filename carrying one space.
/// A longer tail is a phrase that names the file (`Add support
/// for foo.patch`, `Add support for _service`), prose however
/// filename-like its words are. A version-shaped tail (`Add
/// support for TLS 1.3`) is prose too: the extension must not
/// be all digits.
fn is_filename_words(words: &[&str]) -> bool {
    if words.len() > 2 {
        return false;
    }
    // An article before the name is a sentence (`Add the
    // Makefile`, `Add a fix.patch`), not the generated
    // verb-plus-filename line — a filename carrying one space
    // (`Add my fix.patch`) carries no article.
    if words.len() == 2 && matches!(words[0], "a" | "an" | "the") {
        return false;
    }
    let Some(last) = words.last() else {
        return false;
    };
    let last = last.trim_end_matches(['.', ',', ':', ';']);
    if is_extensionless_filename(last) {
        return is_filename_token(last)
            && words[..words.len() - 1]
                .iter()
                .all(|word| is_filename_token(word));
    }
    // A path is a filename whatever its last component's
    // extension: `src/Makefile`, `src/fix.patch`. The token
    // check still applies, and the component must name
    // something (`Add 1.3` is a version, not a path).
    if words.len() == 1 && last.contains('/') {
        return is_filename_token(last)
            && last
                .rsplit('/')
                .next()
                .is_some_and(|name| name.chars().any(|c| c.is_alphabetic()));
    }
    let Some((stem, extension)) = last.rsplit_once('.') else {
        return false;
    };
    // A dotfile (`.gitignore`) has no stem; every other name
    // needs a stem naming something, so a version-shaped
    // token (`1.3`, `v1.3`) is prose, not a filename. The
    // token check rejects parenthesised prose (`(foo.bar)`).
    (stem.chars().any(|c| c.is_alphabetic()) || stem.is_empty())
        && !extension.is_empty()
        && extension.len() <= 10
        && extension.chars().all(|c| c.is_ascii_alphanumeric())
        && !extension.chars().all(|c| c.is_ascii_digit())
        && is_filename_token(last)
        && words[..words.len() - 1]
            .iter()
            .all(|word| is_filename_token(word))
}

/// An extensionless filename shape: a known source name
/// (`Makefile`, `Dockerfile`, `LICENSE`), or an identifier-shaped
/// token carrying `_` or `-` — the OBS special files (`_service`,
/// `_link`, `_multibuild`, `_constraints`), a `foo-rpmlintrc`, a
/// `check-version` script. G4 lists every package file, so these
/// are generated lines, not summaries. A plain word (`Add
/// parser`) carries neither mark and stays prose.
fn is_extensionless_filename(word: &str) -> bool {
    const EXTENSIONLESS: &[&str] = &[
        "license",
        "licence",
        "copying",
        "readme",
        "news",
        "changelog",
        "authors",
        "install",
        "makefile",
        "dockerfile",
        "containerfile",
        "gemfile",
        "rakefile",
        "vagrantfile",
        "justfile",
        "notice",
        "version",
        "hacking",
        "maintainers",
        "manifest",
        "todo",
        "rpmlintrc",
        // Build-system entry points with no extension: the
        // autotools and SCons/Waf scripts a package dir carries.
        "configure",
        "sconstruct",
        "sconscript",
        "wscript",
        "kbuild",
        "kconfig",
        "earthfile",
        "brewfile",
        "podfile",
        "procfile",
        "fastfile",
    ];
    EXTENSIONLESS.contains(&word)
        || (is_filename_token(word)
            && word.starts_with(|c: char| c.is_alphabetic() || c == '_')
            && word.chars().any(|c| c.is_alphabetic())
            && word.contains(['_', '-']))
}

/// A token that can ride in a filename: no sentence punctuation.
/// The dot rides along (extensions, version components); a
/// trailing sentence period is stripped by the caller.
fn is_filename_token(word: &str) -> bool {
    !word.is_empty()
        && word
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '.' | '-' | '_' | '+' | '/'))
}

/// Whether a line's content is a TODO marker, in one of the
/// shapes `generate` emits or a bare marker: `TODO`, `TODO: ...`,
/// `reason: TODO`, or the upstream-highlights header
/// (`Upstream highlights (TODO: ...):`). Ordinary prose mentioning
/// TODO (`Document the TODO: marker syntax`, `Explain the
/// reason: TODO slot shape`) is not a marker — a substring test
/// flagged prose `generate` preserves as detail. This is the one
/// predicate both sides judge by: `generate` imports it, so the
/// shapes it writes and the shapes validation flags cannot drift.
pub fn is_todo_marker(content: &str) -> bool {
    let content = content.trim();
    // A numbered marker heads the same slot a bullet marker
    // does (`- 1. TODO: ...`, `1. reason: TODO`): strip it
    // here, in the one predicate both sides judge by, as
    // `is_degenerate_bullet` strips it after the bullet.
    let content = strip_numbered_marker(content).unwrap_or(content);
    is_reason_todo(content) || is_todo_word_marker(content) || is_highlights_marker(content)
}

/// `content` after the word `word`, case aside, when the word
/// stands alone — the next character is not alphanumeric, so
/// `todos:` and `upstreamx` carry no marker word.
fn strip_marker_word<'a>(content: &'a str, word: &str) -> Option<&'a str> {
    let head = content.get(..word.len())?;
    if !head.eq_ignore_ascii_case(word) {
        return None;
    }
    let rest = &content[word.len()..];
    (!rest.starts_with(|c: char| c.is_alphanumeric() || c == '_')).then_some(rest)
}

/// The bare/`TODO:` marker, case and spacing aside: `todo`,
/// `ToDo.`, `Todo : summarize`, and `TODO: summarize` are the
/// slot `generate` emitted, hand-edited. Prose that merely
/// starts with the word (`TODO comments are documented`) is
/// no marker: the colon or the end must follow the word.
fn is_todo_word_marker(content: &str) -> bool {
    let Some(rest) = strip_marker_word(content, "todo") else {
        return false;
    };
    let rest = rest.trim_start();
    rest.is_empty() || rest == "." || rest.starts_with(':')
}

/// The upstream-highlights header, case and spacing aside:
/// `upstream highlights (todo : ...)` is the same slot.
fn is_highlights_marker(content: &str) -> bool {
    let Some(rest) = strip_marker_word(content, "upstream") else {
        return false;
    };
    let rest = rest.trim_start();
    let Some(rest) = strip_marker_word(rest, "highlights") else {
        return false;
    };
    let Some(rest) = rest.trim_start().strip_prefix('(') else {
        return false;
    };
    let rest = rest.trim_start();
    strip_marker_word(rest, "todo").is_some_and(|rest| rest.trim_start().starts_with(':'))
}

/// The `reason: TODO` slot shape, spacing and case aside:
/// `reason:  TODO`, `reason:TODO`, `reason : TODO`, and
/// `Reason: TODO.` are still the slot `generate` emitted.
/// Whole-content only, so prose carrying the words (`Explain
/// the reason: TODO slot shape`) is no marker.
fn is_reason_todo(content: &str) -> bool {
    let content = content.trim();
    let content = content.strip_suffix('.').unwrap_or(content);
    let Some((label, value)) = content.split_once(':') else {
        return false;
    };
    label.trim().eq_ignore_ascii_case("reason")
        && value
            .trim()
            .strip_suffix('.')
            .unwrap_or(value.trim())
            .trim()
            .eq_ignore_ascii_case("todo")
}

/// Whether a rendered bullet carries an unfilled generation
/// slot: the bullet marker is stripped, then the same
/// marker-shaped predicate judges the content. The text judged
/// is the bullet joined over its continuation lines, never a
/// physical line: a prose bullet wrapped so `TODO:` starts a
/// continuation line is still prose, and a wrapped marker is
/// still a marker.
pub fn is_todo_marker_line(line: &str) -> bool {
    let trimmed = line.trim();
    let content = bullet_marker_content(trimmed).unwrap_or(trimmed);
    is_todo_marker(content)
}

/// Whether an entry still carries an unfilled generation slot,
/// judged on bullets joined over their continuations. The one
/// slot shape joining hides is the `reason: TODO` continuation
/// under a mechanical add/drop bullet — joined, it reads as part
/// of that bullet — so that shape is judged on its physical
/// line, but only under the mechanical parent `generate` emits
/// it under: the same words wrapped out of a prose bullet are
/// prose, not a slot.
pub fn entry_has_todo_slot(entry: &Entry) -> bool {
    if entry
        .bullets()
        .iter()
        .any(|(_, text, _)| is_todo_marker_line(text))
    {
        return true;
    }
    // The parent bullet joined over its continuations, judged
    // whole like every other bullet: a parent wrapped at the
    // verb or inside its filename (`Add` / `fix.patch`, `Add
    // fix-` / `crash.patch`) is still the mechanical line
    // `generate` emitted, and a prose parent whose first line
    // alone is that shape (`Add fix.patch` / `handling for
    // empty archives`) is a statement, not a slot's parent.
    // The physical first line alone would lose the first and
    // flag the second.
    let mut parent_text = String::new();
    for (_, line) in entry.body_nonblank() {
        let trimmed = line.trim_start();
        let indent = line.len() - trimmed.len();
        if indent == 0 || bullet_marker_content(trimmed).is_some() {
            // A new bullet (or an unbulleted top-level line, which
            // `bullets()` reads as a bullet of its own): it is the
            // parent any following continuation hangs under.
            parent_text = trimmed.to_string();
        } else if is_reason_todo(strip_numbered_marker(trimmed).unwrap_or(trimmed))
            && is_mechanical_bullet(&parent_text)
        {
            return true;
        } else {
            parent_text.push(' ');
            parent_text.push_str(trimmed);
        }
    }
    false
}

/// changes-file-format (file-global): the file ends with a newline, and
/// at most one blank line after the last entry. That single trailing
/// blank line is the last entry's closing blank line, optional at
/// EOF: keeping the target's is never a finding and trimming it
/// is never required, and forcing the trim would put an
/// unrelated deletion hunk at the bottom of every submission
/// whose devel file ends blank. A missing
/// final newline and excess trailing blank lines are findings; a
/// trailing line holding only ASCII whitespace counts as a blank
/// line — the same definition `normalize_changes_content` strips
/// by, so a Unicode-whitespace line (NBSP, U+3000) is content the
/// write path preserves and this check never counts.
/// An empty file is already a changes-file-format finding in
/// `check_entry_format`, so it is skipped here. `lines()` cannot
/// see the ending, so this reads the raw snapshot text (the load
/// normalization keeps the trailing-newline state, so the check
/// sees what the file holds).
fn check_file_ending(
    changes_name: &str,
    file: &ParsedChanges<'_>,
    text: &str,
    report: &mut ValidationReport,
) {
    if text.is_empty() {
        return;
    }
    if !text.ends_with('\n') {
        report.findings.push(Finding {
            rule: Rule::ChangesFileFormat,
            file: changes_name.to_string(),
            line: file.lines.len(),
            upper_line: None,
            message: "missing newline at end of file".to_string(),
        });
    } else if text
        .lines()
        .rev()
        .take_while(|line| trim_trailing_ascii_whitespace(line).is_empty())
        .count()
        > 1
    {
        report.findings.push(Finding {
            rule: Rule::ChangesFileFormat,
            file: changes_name.to_string(),
            line: file.lines.len(),
            upper_line: None,
            message: "trailing blank line(s) at end of file".to_string(),
        });
    }
}

/// entry-needs-detail: a version update carries more than a bare version line. The
/// author, not NEWS, decides there is nothing to say: a bare update
/// with no substantive line and no no-visible-changes statement is
/// a finding whether or not an upstream NEWS section exists for the
/// new version. NEWS only changes the message — when a section was
/// found, the finding names it as the material to distill.
/// A draft marker left by `generate` (`TODO` slots) is also a
/// needs-detail finding, update line or not: the human step has not
/// run yet.
fn check_bare_update(
    changes_name: &str,
    entry: &Entry,
    spec: Option<&SpecInfo>,
    target_spec: Option<&SpecInfo>,
    options: &ValidateOptions<'_>,
    report: &mut ValidationReport,
) {
    // A leftover generation slot is never a finished entry, update line or not.
    let has_todo_slot = entry_has_todo_slot(entry);
    if has_todo_slot {
        report.findings.push(Finding {
            rule: Rule::EntryNeedsDetail,
            file: changes_name.to_string(),
            line: entry.bullets().first().map(|(n, _, _)| *n).unwrap_or(entry.header_line),
            upper_line: None,
            message: "entry still carries unfilled generation slots (TODO) — fill in the reasons and the upstream highlights before filing"
                .to_string(),
        });
        return;
    }
    let bullets = entry.bullets();
    let update_lines: Vec<&(usize, String, usize)> = bullets
        .iter()
        .filter(|(_, text, _)| update_line(text).is_some())
        .collect();
    if update_lines.is_empty() {
        return;
    }
    // The version moved (target) or the entry is an update line at
    // all (local-only: the newest entry is presumed this SR's).
    let version_moved = match (spec, target_spec) {
        (Some(spec), Some(target)) => {
            !same_version(spec.version.as_deref(), target.version.as_deref())
        }
        _ => true,
    };
    if !version_moved {
        return;
    }
    // A URL-only bullet is not substantive detail either: a link
    // points at detail, it is not the detail — so an update line
    // plus only release-note links is still a bare update.
    let other: Vec<&(usize, String, usize)> = bullets
        .iter()
        .filter(|(_, text, _)| is_substantive_bullet(text))
        .collect();
    let states_no_change = entry.body_nonblank().iter().any(|(_, line)| {
        contains_ci(line, "no user-visible change")
            || contains_ci(line, "no user visible change")
            || contains_ci(line, "no visible change")
    });
    if other.is_empty() && !states_no_change {
        // NEWS only changes the message, never whether the rule
        // fires: with a section the author has material to distill,
        // without one the entry still needs its own summary. A
        // version-named update line keeps the version message; a
        // bare `Update ...` line without one gets the generic one.
        // The read is `claimed_update_version`, so the house header
        // (`- Update to version 2.0:`) names its version here too.
        let names_version = update_lines
            .iter()
            .any(|(_, text, _)| claimed_update_version(text).is_some());
        let message = if names_version {
            match options.news_section {
                Some(section) if !section.trim().is_empty() => {
                    "bare 'Update to <version>' with no summary of the upstream changes — upstream news exists for the new version; add substantive bullets, or state '* No user-visible changes'"
                }
                _ => {
                    "bare 'Update to <version>' with no summary of the changes — add substantive bullets, or state '* No user-visible changes'"
                }
            }
        } else {
            "bare update line with no summary of the changes — add substantive bullets, or state '* No user-visible changes'"
        };
        report.findings.push(Finding {
            rule: Rule::EntryNeedsDetail,
            file: changes_name.to_string(),
            line: entry
                .bullets()
                .first()
                .map(|(n, _, _)| *n)
                .unwrap_or(entry.header_line),
            upper_line: None,
            message: message.to_string(),
        });
    }
}

/// The update phrasing of a bullet line, if it is one: the text
/// after the update prefix. The prefix is one of `update to`,
/// `updated to`, `upgrade to`, `upgraded to`, `bump to`,
/// `bumped to`, or bare `update`, after an optional bullet marker
/// (a `-`/`*`/`+` marker plus any whitespace, or a numbered
/// `N.` / `N)` marker likewise). A bare
/// `Update 2.0` (no "to"), `Upgrade to 2.0`, `Bump to 2.0`, and an
/// unbulleted `Update to 2.0` line are update lines too —
/// `bullets()` already yields an unbulleted top-level line as a
/// bullet of its own, so the marker is optional here. The prefix
/// must be a word: `updates the docs` is not an update line, and
/// neither is `update the docs` — a bare `update` only names an
/// update when the next token looks like a version. The
/// longer prefixes run first, so `update to 2.0` reports the
/// remainder `2.0`, not `to 2.0`.
fn update_line(text: &str) -> Option<&str> {
    let rest = text.trim_start();
    let rest = bullet_marker_content(rest).unwrap_or(rest);
    let rest = strip_numbered_marker(rest).unwrap_or(rest);
    // The prefix words, whitespace between them aside: a tab
    // heads the same update line a space does, at every joint.
    let words: Vec<&str> = rest.split_whitespace().collect();
    for prefix in [
        ["updated", "to"],
        ["update", "to"],
        ["upgraded", "to"],
        ["upgrade", "to"],
        ["bumped", "to"],
        ["bump", "to"],
    ] {
        if words.len() >= 2
            && words[0].eq_ignore_ascii_case(prefix[0])
            && words[1].eq_ignore_ascii_case(prefix[1])
        {
            // The remainder after the second prefix word.
            let after_first = rest[words[0].len()..].trim_start();
            return Some(after_first[words[1].len()..].trim_start());
        }
    }
    // A bare `update` only names an update when the next token
    // looks like a version (`Update 2.0`); `Update the docs` is a
    // plain bullet, not an update line. The token is normalized
    // first, as `claimed_update_version` normalizes it: `- Update
    // 2.0,` names `2.0`, and the trailing punctuation must not
    // unmake the update line.
    if words
        .first()
        .is_some_and(|w| w.eq_ignore_ascii_case("update"))
    {
        let rest = rest[words[0].len()..].trim_start();
        let first = rest.split_whitespace().next().unwrap_or("");
        if is_version_token(&normalize_version_token(first)) {
            return Some(rest);
        }
    }
    None
}

/// Whether a bullet is substantive detail for
/// entry-needs-detail: text that is not an update line, a
/// mechanical generated line, a bare URL, a degenerate empty
/// bullet, or an unfilled TODO slot. The one detail predicate
/// both sides judge by — `generate` imports it, so a `-m`
/// message the validator would not count cannot clear
/// needs-detail on the generate side either.
#[doc(hidden)]
pub fn is_substantive_bullet(text: &str) -> bool {
    !text.trim().is_empty()
        && update_line(text).is_none()
        && !is_mechanical_bullet(text)
        && !is_url_only_line(text)
        && !is_degenerate_bullet(text)
        && !is_todo_marker_line(text)
}

/// A bullet that carries no text: a bare marker (`- ` alone) or a
/// bare numbered marker (`1. ` alone). It is not substantive detail
/// for entry-needs-detail, and it does not stop a URL-only body from reading as
/// one — a body of URLs plus one empty bullet is still only URLs.
fn is_degenerate_bullet(text: &str) -> bool {
    // Only the leading whitespace goes: the trailing space of a
    // numbered marker (`1. `) is part of the marker, and trimming
    // it first would leave `1.` unstrippable.
    let rest = text.trim_start();
    let rest = bullet_marker_content(rest)
        .or_else(|| (rest.trim() == "-" || rest.trim() == "*" || rest.trim() == "+").then_some(""))
        .unwrap_or(rest);
    let rest = strip_numbered_marker(rest).unwrap_or(rest);
    rest.trim().is_empty()
}

/// entry-needs-detail: an entry whose body is only URLs carries no human-readable
/// summary — a link points at detail, it is not the detail. Blank
/// lines and bullet markers do not count as text: every non-blank
/// body line must hold nothing but URLs for the finding to fire, so
/// any human-readable line alongside the URLs passes. A leftover
/// generation slot fires its own entry-needs-detail finding instead — one finding
/// per entry.
fn check_url_only_body(changes_name: &str, entry: &Entry, report: &mut ValidationReport) {
    let lines = entry.body_nonblank();
    // A leftover generation slot already fires its own entry-needs-detail finding
    // in `check_bare_update`: one finding per entry, not two.
    if entry_has_todo_slot(entry) {
        return;
    }
    // A degenerate empty bullet carries no text: it neither counts
    // as human-readable nor as a URL, so a body of URLs plus one
    // empty bullet is still only URLs.
    let lines: Vec<(usize, &str)> = lines
        .into_iter()
        .filter(|(_, line)| !is_degenerate_bullet(line))
        .collect();
    if lines.is_empty() || !lines.iter().all(|(_, line)| is_url_only_line(line)) {
        return;
    }
    report.findings.push(Finding {
        rule: Rule::EntryNeedsDetail,
        file: changes_name.to_string(),
        line: lines.first().map(|(n, _)| *n).unwrap_or(entry.header_line),
        upper_line: None,
        message: "entry body is only URLs — add a human-readable summary of the changes; a link is not a summary"
            .to_string(),
    });
}

/// A body line that holds nothing but URLs: one or more `http://`
/// or `https://` links with no other text on the line. An optional
/// bullet marker — `-`, `*`, `+`, or a numbered `N. ` / `N) ` — is
/// stripped, as is one layer each of angle brackets and parentheses
/// around the links. Schemes are case-insensitive (RFC 3986); a
/// bare domain without a scheme is not a URL.
fn is_url_only_line(line: &str) -> bool {
    let mut rest = line.trim();
    rest = bullet_marker_content(rest).unwrap_or(rest);
    rest = strip_numbered_marker(rest).unwrap_or(rest);
    rest = rest.trim();
    // One wrapper layer around the links, re-trimmed: `< https://…
    // >` holds spaces inside the brackets.
    if let Some(inner) = strip_one_wrapper(rest, '<', '>') {
        rest = inner;
    }
    if let Some(inner) = strip_one_wrapper(rest, '(', ')') {
        rest = inner;
    }
    !rest.is_empty() && rest.split_whitespace().all(is_url_token)
}

/// A numbered-list marker: leading digits plus `.` or `)`
/// followed by any whitespace — or a bare `.` / `)` at the end
/// of the line. The load normalization trims trailing
/// whitespace, so an empty numbered bullet arrives as `1.`,
/// not `1. `, and the marker still has to strip. A version
/// token (`2.0`) is no marker: the digit after the dot is
/// neither whitespace nor the end.
fn strip_numbered_marker(line: &str) -> Option<&str> {
    let end = line.find(|c: char| !c.is_ascii_digit())?;
    if end == 0 {
        return None;
    }
    let rest = line[end..].strip_prefix(['.', ')'])?;
    (rest.is_empty() || rest.starts_with(char::is_whitespace)).then(|| rest.trim_start())
}

/// Strip one wrapper layer (`<…>` or `(…)`) when the inside holds
/// no further closer of the same kind — a genuinely wrapped group,
/// not two wrapped URLs side by side.
fn strip_one_wrapper(rest: &str, open: char, close: char) -> Option<&str> {
    let inner = rest.strip_prefix(open)?.strip_suffix(close)?;
    if inner.contains(close) {
        None
    } else {
        Some(inner.trim())
    }
}

/// One token that is nothing but a URL, with one layer each of angle
/// brackets and parentheses stripped. The scheme is matched
/// case-insensitively (RFC 3986) and must carry an address after
/// it — a bare `https://` is not a URL.
fn is_url_token(token: &str) -> bool {
    let mut token = token;
    if let Some(inner) = strip_one_wrapper(token, '<', '>') {
        token = inner;
    }
    if let Some(inner) = strip_one_wrapper(token, '(', ')') {
        token = inner;
    }
    let lower = token.to_ascii_lowercase();
    lower
        .strip_prefix("https://")
        .or_else(|| lower.strip_prefix("http://"))
        .is_some_and(|after| !after.is_empty())
}

/// license-matches-spec: a license named in the entry matches the spec `License:`
/// tag; a license change in the entry without a matching spec change
/// fails. License tokens are recognised two ways: a token in a line
/// that names a license (`Change LICENSE: GPLv3 -> SEGV-1.1`), or a
/// token that is itself a known license id. Normalisation maps the
/// common spellings to one form (`GPLv3` → `GPL-3.0`, `-only` /
/// `-or-later` stripped), so the comparison is on the license, not
/// the spelling.
fn check_license(
    changes_name: &str,
    entry: &Entry,
    spec: &SpecInfo,
    target_spec: Option<&SpecInfo>,
    report: &mut ValidationReport,
) {
    let Some(spec_license) = &spec.license else {
        return;
    };
    let spec_tokens = license_tokens_in_tag(spec_license);
    let mut flagged: BTreeSet<String> = BTreeSet::new();
    for (line_no, text) in entry.body_nonblank() {
        let mentions_license = contains_ci(text, "license") || contains_ci(text, "licence");
        for token in entry_tokens(text) {
            let Some(normalized) = normalize_license(&token) else {
                continue;
            };
            if !mentions_license && !is_known_license(&normalized) {
                continue;
            }
            if !spec_tokens.contains(&normalized) && !flagged.contains(&normalized) {
                flagged.insert(normalized.clone());
                report.findings.push(Finding {
                    rule: Rule::LicenseMatchesSpec,
                    file: changes_name.to_string(),
                    line: line_no,
                    upper_line: None,
                    message: format!(
                        "entry names license {normalized}, which the spec License: tag ({spec_license}) does not carry — a license change in the entry needs the matching spec change"
                    ),
                });
            }
        }
    }
    // The change directions, only when no token finding fired
    // above: the entry claims a license change while the spec
    // `License:` is unchanged vs the target — and the reverse, a
    // spec `License:` changed vs the target with an entry that
    // never mentions a license change.
    if flagged.is_empty()
        && let Some(target_spec) = target_spec
    {
        if spec.license == target_spec.license {
            for (line_no, text) in entry.body_nonblank() {
                let lower = text.to_lowercase();
                // "change" as a word: "changes" claims a change,
                // "exchange" and "unchanged" do not. A line that
                // states there is no change is not a claim.
                let claims_change = lower.contains("->")
                    || contains_word(&lower, "change")
                    || contains_word(&lower, "changes");
                let negated = contains_word(&lower, "unchanged") || lower.contains("no change");
                if (lower.contains("license") || lower.contains("licence"))
                    && claims_change
                    && !negated
                {
                    report.findings.push(Finding {
                            rule: Rule::LicenseMatchesSpec,
                            file: changes_name.to_string(),
                            line: line_no,
                            upper_line: None,
                            message: "entry claims a license change but the spec License: tag is unchanged vs the target"
                                .to_string(),
                        });
                    break;
                }
            }
        } else if !entry_mentions_license(entry) {
            let old = target_spec
                .license
                .as_deref()
                .unwrap_or("(no License: tag)");
            let new = spec.license.as_deref().unwrap_or("(no License: tag)");
            report.findings.push(Finding {
                    rule: Rule::LicenseMatchesSpec,
                    file: changes_name.to_string(),
                    line: entry.header_line,
                    upper_line: None,
                    message: format!(
                        "spec License: tag changed vs the target ({old} -> {new}) but the entry does not mention a license change"
                    ),
                });
        }
    }
}

/// Whether the entry mentions a license change at all: a line
/// containing `license` or `licence`, or a known license id.
fn entry_mentions_license(entry: &Entry) -> bool {
    entry.body_nonblank().iter().any(|(_, text)| {
        contains_ci(text, "license")
            || contains_ci(text, "licence")
            || entry_tokens(text)
                .iter()
                .any(|token| normalize_license(token).is_some_and(|n| is_known_license(&n)))
    })
}

/// Tokens of a text: runs of letters, digits, `+`, `-`, `.`.
fn entry_tokens(text: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    for ch in text.chars() {
        if ch.is_alphanumeric() || ch == '+' || ch == '-' || ch == '.' {
            current.push(ch);
        } else if !current.is_empty() {
            tokens.push(std::mem::take(&mut current));
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

/// Normalise a license spelling to one form, or `None` when the
/// token does not look like a license id at all.
fn normalize_license(token: &str) -> Option<String> {
    let upper = token.to_uppercase();
    let base = upper
        .strip_suffix("-ONLY")
        .or_else(|| upper.strip_suffix("-OR-LATER"))
        .unwrap_or(&upper);
    let mapped = match base {
        "GPLV2" => "GPL-2.0",
        "GPLV3" => "GPL-3.0",
        "LGPLV2" => "LGPL-2.0",
        "LGPLV2.1" => "LGPL-2.1",
        "LGPLV3" => "LGPL-3.0",
        "AGPLV3" => "AGPL-3.0",
        "GPL-2" => "GPL-2.0",
        "GPL-3" => "GPL-3.0",
        "LGPL-2" => "LGPL-2.0",
        "LGPL-3" => "LGPL-3.0",
        "AGPL-1" => "AGPL-1.0",
        "AGPL-3" => "AGPL-3.0",
        other => other,
    };
    // A license id carries a letter and a digit, or is a known short
    // name. A bare version number ("2.0") is neither.
    let known_short = ["MIT", "ISC", "ZLIB", "BSD", "WTFPL", "UNLICENSE", "APACHE"];
    if (mapped.chars().any(|c| c.is_ascii_alphabetic())
        && mapped.chars().any(|c| c.is_ascii_digit()))
        || known_short.contains(&mapped)
    {
        Some(mapped.to_string())
    } else {
        None
    }
}

fn is_known_license(normalized: &str) -> bool {
    let known = [
        "GPL-2.0",
        "GPL-3.0",
        "LGPL-2.0",
        "LGPL-2.1",
        "LGPL-3.0",
        "AGPL-1.0",
        "AGPL-3.0",
        "MIT",
        "ISC",
        "ZLIB",
        "BSD",
        "BSD-2-CLAUSE",
        "BSD-3-CLAUSE",
        "APACHE-2.0",
        "MPL-2.0",
        "MPL-1.1",
        "ARTISTIC-2.0",
        "CC-BY-4.0",
        "CC0-1.0",
        "EPL-2.0",
        "EUPL-1.2",
        "OPENSSL",
        "PYTHON-2.0",
        "PHP-3.0",
        "PHP-3.01",
        "WTFPL",
        "UNLICENSE",
        "BSL-1.0",
        "CDDL-1.0",
    ];
    known.contains(&normalized)
}

/// The license ids a `License:` tag carries, normalised.
fn license_tokens_in_tag(tag: &str) -> BTreeSet<String> {
    tag.split(|c: char| c == '&' || c == '|' || c == '(' || c == ')' || c.is_whitespace())
        .filter(|token| {
            let upper = token.to_uppercase();
            upper != "AND" && upper != "OR" && upper != "WITH" && !token.is_empty()
        })
        .filter_map(normalize_license)
        .collect()
}

/// entry-author-matches-submitter: the newest entry's author matches the resolved submitter
/// identity. The email identifies the submitter: when both the
/// entry author and the resolved identity carry an `<email>`, the
/// emails compare case-insensitively (a name spelled without
/// diacritics is the same submitter); otherwise the whole author
/// lines compare case-insensitively. An entry with no parsable
/// header has no author to compare — entry-sequence already flags it.
fn check_entry_author(
    changes_name: &str,
    entry: &Entry,
    expected_author: &str,
    report: &mut ValidationReport,
) {
    let Some(header) = &entry.header else {
        return;
    };
    if author_matches_identity(&header.author, expected_author) {
        return;
    }
    report.findings.push(Finding {
        rule: Rule::EntryAuthorMatchesSubmitter,
        file: changes_name.to_string(),
        line: entry.header_line,
        upper_line: None,
        message: format!(
            "entry author '{}' does not match the resolved submitter identity '{}' — file the entry under the submitter's identity",
            header.author, expected_author
        ),
    });
}

/// The `<email>` of an author line, when it carries one.
fn author_email(author: &str) -> Option<&str> {
    let start = author.find('<')?;
    let rest = &author[start + 1..];
    let end = rest.find('>')?;
    let email = &rest[..end];
    if email.is_empty() { None } else { Some(email) }
}

fn author_matches_identity(author: &str, expected: &str) -> bool {
    match (author_email(author), author_email(expected)) {
        (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
        _ => author.trim().eq_ignore_ascii_case(expected.trim()),
    }
}

/// bug-references: bug references use the tracker abbreviations (`boo#`,
/// `bsc#`, `CVE-...`). Simplified port of `changes-lint.sh`: the
/// full script's not-affected attribution (which id a phrase names,
/// which sub-bullets a header lists) stays in the skill — this check
/// flags the shapes that need no attribution to decide.
fn check_bug_refs(changes_name: &str, entry: &Entry, report: &mut ValidationReport) {
    for (line_no, text) in entry.groups() {
        // `bnc#`: the old SUSE bugzilla abbreviation — use
        // `boo#`/`bsc#` instead.
        for id in bug_refs(&text, "bnc") {
            report.findings.push(Finding {
                rule: Rule::BugReferences,
                file: changes_name.to_string(),
                line: line_no,
                upper_line: None,
                message: format!(
                    "bug reference {id} uses the old bnc# abbreviation — use boo# (openSUSE) or bsc# (SUSE)"
                ),
            });
        }
        // Incomplete CVE ids: the bare-CVE arm below strips these first, so a partial id is not also a bare mention.
        let partials = partial_cve_ids(&text);
        for partial in &partials {
            report.findings.push(Finding {
                rule: Rule::BugReferences,
                file: changes_name.to_string(),
                line: line_no,
                upper_line: None,
                message: format!(
                    "incomplete CVE id ({partial}) — cite the full CVE-YYYY-NNNN, or leave it out"
                ),
            });
        }
        // A bare `CVE`/`CVEs` or a security claim with no full CVE id
        // in the group. A bug ref or GHSA stands in for a security
        // claim, never for bare `CVEs`; `CVE pending` claims nothing,
        // and neither does a negated claim (`no security fixes`).
        let has_full_cve = !full_cve_ids(&text).is_empty();
        let has_ref = !bug_refs(&text, "boo").is_empty()
            || !bug_refs(&text, "bsc").is_empty()
            || !bug_refs(&text, "bnc").is_empty()
            || text.to_uppercase().contains("GHSA-");
        let lower = text.to_lowercase();
        // A partial id reads as a bare `CVE` word to `contains_word`; strip the covered ids first.
        let mut stripped = lower.clone();
        for partial in &partials {
            stripped = stripped.replace(&partial.to_lowercase(), " ");
        }
        let bare_cve = contains_word(&stripped, "cve") || contains_word(&stripped, "cves");
        let security_claim = [
            "security fix",
            "security fixes",
            "security issue",
            "security issues",
            "security bug",
            "security bugs",
            "security problem",
            "security flaw",
            "security update",
            "security release",
            "vulnerability",
            "vulnerabilities",
        ]
        .iter()
        .any(|phrase| {
            let mut start = 0;
            while let Some(idx) = lower[start..].find(phrase) {
                let pos = start + idx;
                let before = &lower[..pos];
                let negated = before.ends_with("no ")
                    || before.ends_with("non-")
                    || before.ends_with("non ")
                    || before.ends_with("not a ")
                    || before.ends_with("without ");
                if !negated {
                    return true;
                }
                start = pos + phrase.len();
            }
            false
        });
        if bare_cve && !has_full_cve && !lower.contains("cve pending") {
            report.findings.push(Finding {
                rule: Rule::BugReferences,
                file: changes_name.to_string(),
                line: line_no,
                upper_line: None,
                message: "bullet says 'CVE'/'CVEs' without a full CVE id — cite each CVE-YYYY-NNNN, or describe the fix itself"
                    .to_string(),
            });
        } else if security_claim && !has_full_cve && !has_ref {
            report.findings.push(Finding {
                rule: Rule::BugReferences,
                file: changes_name.to_string(),
                line: line_no,
                upper_line: None,
                message: "bullet claims security fixes without a full CVE id — cite each CVE-YYYY-NNNN (with its boo#/bsc#), or describe the fix itself without the security claim"
                    .to_string(),
            });
        }
        // A CVE id named as not fixed, or cited for an issue the
        // entry says is not affected: every id in `.changes` reads
        // as fixed here, so the assessment belongs in the bug.
        let ids: Vec<String> = full_cve_ids(&text)
            .into_iter()
            .chain(bug_refs(&text, "boo"))
            .chain(bug_refs(&text, "bsc"))
            .chain(bug_refs(&text, "bnc"))
            .collect();
        if !ids.is_empty() {
            let not_fixed = NOT_FIXED.iter().any(|phrase| lower.contains(phrase));
            let not_affected = NOT_AFFECTED.iter().any(|phrase| lower.contains(phrase));
            // A fix statement is a fix verb that survives the
            // not-fixed / not-affected phrases being stripped: "is
            // not fixed yet" contains "fixed" as a substring, so a
            // plain substring search would read it as a fix. The
            // `- CVE-` carve-out (a fix laid out as a bare id line)
            // applies only when the group states no not-fixed /
            // not-affected phrase — `- CVE-… is not affected` is the
            // not-affected statement, not a fix.
            let plain = strip_phrases(&lower, &NOT_FIXED);
            let plain = strip_phrases(&plain, &NOT_AFFECTED);
            let states_a_fix = [
                "fix",
                "fixes",
                "fixed",
                "fixing",
                "address",
                "addresses",
                "addressed",
                "resolves",
                "resolved",
                "closes",
                "closed",
            ]
            .iter()
            .any(|verb| contains_word(&plain, verb))
                || (matches!(bullet_marker(&text), Some(('-' | '*', content)) if content.starts_with("CVE-"))
                    && !not_fixed
                    && !not_affected);
            if (not_fixed || not_affected) && !states_a_fix {
                report.findings.push(Finding {
                    rule: Rule::BugReferences,
                    file: changes_name.to_string(),
                    line: line_no,
                    upper_line: None,
                    message: format!(
                        "bullet cites {} for an issue it says is not fixed / not affected — the trackers read any CVE/boo#/bsc#/bnc# in .changes as fixed here; put the assessment in the bug comment",
                        ids.join(", ")
                    ),
                });
            }
        }
    }
}

/// Parse one expected bug reference into its canonical lowercase
/// form: `boo#N`, `bsc#N` or `gh#N` (prefix case-insensitive,
/// number digits only). `bnc#` is refused — use `boo#` (openSUSE)
/// or `bsc#` (SUSE) instead. Anything else is refused as invalid
/// input, so a misspelled `--expect-bug` fails at the boundary
/// instead of never matching.
pub fn parse_expected_bug_ref(value: &str) -> Result<String, Error> {
    let (prefix, number) = value.split_once('#').unwrap_or(("", ""));
    let prefix = prefix.to_ascii_lowercase();
    if !matches!(prefix.as_str(), "boo" | "bsc" | "gh") {
        if prefix == "bnc" {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                format!(
                    "invalid bug reference {value:?}: bnc# is the old abbreviation — use boo# or bsc#"
                ),
            ));
        }
        return Err(Error::new(
            ErrorKind::InvalidInput,
            format!("invalid bug reference {value:?}: expected boo#N, bsc#N or gh#N"),
        ));
    }
    if number.is_empty() || !number.chars().all(|c| c.is_ascii_digit()) {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            format!("invalid bug reference {value:?}: expected boo#N, bsc#N or gh#N"),
        ));
    }
    // Canonical ids never carry leading zeros: boo#00123 is boo#123.
    // An all-zero number is not a bug id at all — refuse it instead
    // of canonicalizing to the unmatchable boo#0.
    let number = number.trim_start_matches('0');
    if number.is_empty() {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            format!("invalid bug reference {value:?}: bug number must not be zero"),
        ));
    }
    Ok(format!("{prefix}#{number}"))
}

/// bug-references, completeness half: every expected CVE and bug
/// reference must be mentioned in the submission's new entries.
/// The expected set is per package, so the check runs once over
/// the union of the new entries across all `.changes` files: one
/// finding per missing ref, on the newest entry's header line of
/// the first file that contributes searched entries. Which entries
/// those are depends on the mode: in submission mode the entries
/// the submission demonstrably adds over the target (see
/// [`added_entries`]) — a mention in frozen history never
/// satisfies it, not even in an edited old entry. A file the
/// target snapshot lacks is the submission whole, so every entry
/// counts. With no target snapshot at all there is no added set
/// to demonstrate and the file may carry full history, so the
/// newest `entries` entries are searched, like local-only: the
/// submission may carry that many new entries, and a mention
/// deeper in the file is history, not the submission. The searched text joins
/// the entries' bullet groups — the same text `check_bug_refs` reads,
/// so an id sitting whole on a bullet's continuation line still
/// counts (an id split mid-token across lines does not — neither
/// half sees it). With no expected refs supplied the half does not
/// run:
/// the caller did not ask for it, and the rule's format half still
/// runs, so no skip is recorded (a skip here would read Note in
/// every consumer that never passes expected refs).
/// With no searched entry at all — zero added entries, or no
/// parsable entry in any file — there is no entry for a finding to
/// sit on: the missing ids are returned for the caller to place one
/// finding per missing id at the fallback location, line 0 of the
/// first `.changes` file, after report scoping.
fn check_expected_refs(
    parsed: &Parsed<'_>,
    entries: usize,
    target_parsed: Option<&Parsed<'_>>,
    submission: bool,
    expected: &ExpectedRefs,
    report: &mut ValidationReport,
) -> Option<(String, Vec<String>)> {
    let no_cves = expected.cves.is_none_or(BTreeSet::is_empty);
    let no_bugs = expected.bugs.is_none_or(BTreeSet::is_empty);
    if no_cves && no_bugs {
        return None;
    }
    // One check over the union of the new entries across files
    // (`parsed.changes` is a BTreeMap, so the first contributing
    // file is deterministic). The finding sits on that file's
    // newest entry — in submission mode an added entry, so the
    // submission scoping keeps it.
    let mut groups: Vec<String> = Vec::new();
    let mut location: Option<(String, usize)> = None;
    for (changes_name, file) in &parsed.changes {
        let searched: Vec<&Entry> = if submission {
            // The target pair is matched by stem,
            // case-insensitively (`changes_for`): an exact lookup
            // would treat a case-only rename as a new file and let
            // the old entries satisfy the expected refs.
            match target_parsed {
                Some(target) => match target.changes_for(changes_name) {
                    Some(base) => added_entries(file, base),
                    None => file.entries.iter().collect(),
                },
                None => file.entries.iter().take(entries).collect(),
            }
        } else {
            file.entries.iter().take(entries).collect()
        };
        if searched.is_empty() {
            continue;
        }
        if location.is_none() {
            location = searched
                .first()
                .map(|newest| (changes_name.clone(), newest.header_line));
        }
        groups.extend(
            searched
                .iter()
                .flat_map(|entry| entry.groups())
                .map(|(_, group)| group),
        );
    }
    let text = groups.join("\n");
    let mut missing: Vec<String> = Vec::new();
    if let Some(cves) = expected.cves {
        for cve in cves {
            if !mentions_standalone_id(&text, cve.as_str()) {
                missing.push(cve.as_str().to_string());
            }
        }
    }
    if let Some(bugs) = expected.bugs {
        for bug in bugs {
            if !mentions_standalone_id(&text, bug) {
                missing.push(bug.clone());
            }
        }
    }
    let Some((file, line)) = location else {
        // Nothing was searched, so every expected id is missing
        // and none has an entry to sit on. The caller places one
        // finding per missing id at the fallback location; without
        // a `.changes` file there is no fallback location and the
        // submission is already refused by spec-has-changes-file.
        let fallback = parsed.changes.keys().next().cloned();
        return fallback.map(|file| (file, missing));
    };
    for id in missing {
        report.findings.push(Finding {
            rule: Rule::BugReferences,
            file: file.clone(),
            line,
            upper_line: None,
            message: format!("new entries do not mention expected {id} — cite it in the entry"),
        });
    }
    None
}

/// The entries of `file` the submission demonstrably adds over
/// `base`: the entries strictly newer than the newest target
/// entry, located in the local file by header. An entry counts
/// only when it sits above the first local entry whose header
/// matches a target entry's header — a bullet edit to old history
/// keeps its header, so the edited entry still bounds the added
/// set instead of widening it to the whole file. When no local
/// entry's header matches any target header, nothing bounds the
/// set, so every local entry is a candidate: the net growth alone
/// cannot bound it, because a removed target entry hides an
/// addition behind it — with target [old] and local [new1, new2]
/// the growth is one but both entries are new. The candidates are
/// then reconciled against that growth: while they exceed the
/// growth, the bottom-most entry whose body matches a target
/// entry's body that has not already explained a drop is dropped —
/// one target entry explains at most one dropped candidate, so
/// duplicated bodies cannot shield a re-headed entry past the
/// growth floor. Target entries retained in the local file are
/// reserved before matching: a local entry carrying a target
/// entry's header already accounts for that entry, so the target
/// cannot also explain a drop — a genuinely new entry repeating
/// a retained entry's body counts, its citation included. The
/// match runs exact first, then near: a body
/// that keeps at least half of the shorter body's lines still
/// matches its target entry, so a header edit combined with a
/// small body edit — a corrected header plus a typo fix in one
/// bullet — is dropped like the header edit alone instead of
/// supplying its old citation with zero additions. A line counts
/// as shared when it is identical or near-identical — the same
/// CVE/bug ids (leading zeros stripped, so CVE-2026-012345 is
/// CVE-2026-12345), sharing at least half of the shorter line's
/// words — so a typo fix on the sole CVE-bearing bullet of a
/// one-line body matches too, and so does a rewording that keeps
/// the line's substance. At the floor,
/// where the candidates already number the growth, no drop is
/// demanded, so a re-headed old entry in the prefix counts as
/// added: the boundary and the growth agree, so there is no excess
/// to reconcile, and the candidates are returned as-is there,
/// before the reservation pass, so the ordinary prepend stays
/// linear. That needs a misplaced boundary (two entries
/// sharing one header, see below) or a new entry below it; with
/// the boundary placed right, a re-headed entry in the prefix
/// always leaves the candidates above the growth. A header edit to
/// an old entry must not widen the set, or the edited entry would
/// supply an old citation — a corrected header on the entry
/// carrying the expected CVE would satisfy the expected-refs check
/// with zero additions. What remains past the growth is explained
/// by removed target entries, which hide no addition: both added
/// entries count when one is removed. The edit itself is policed by
/// older-entries-unchanged, and a header the source validator
/// rejects is a sanctioned fix. Body identity is the limit, exact
/// first and then near: a genuinely new entry whose body is
/// identical to — or shares at least half of the shorter body's
/// lines with — a target entry's body is dropped conservatively
/// when the growth demands it and that target entry is not
/// retained in the local file — the safe direction, a missing-ID
/// finding, never a false pass except where every candidate
/// matches a single target entry. A retained target entry
/// already accounts for its body, so a new entry repeating it
/// cannot be the retained one and counts. Known limit: two entries sharing
/// one header (same timestamp and author) can hide an added entry
/// behind the boundary — the finding then lands at the fallback
/// location instead of passing.
fn added_entries<'a>(file: &'a ParsedChanges<'a>, base: &ParsedChanges<'_>) -> Vec<&'a Entry> {
    // The net growth bounds the prefix only through
    // reconciliation below: the prefix can legitimately exceed it
    // when the submission also removes a target entry.
    let growth = file.entries.len().saturating_sub(base.entries.len());
    let mut prefix: Option<Vec<&'a Entry>> = None;
    for (index, entry) in file.entries.iter().enumerate() {
        let Some(header) = &entry.header else {
            continue;
        };
        if base
            .entries
            .iter()
            .any(|other| other.header.as_ref() == Some(header))
        {
            prefix = Some(file.entries.iter().take(index).collect());
            break;
        }
    }
    let mut added = match prefix {
        Some(prefix) => prefix,
        // No header survives: every local entry is a candidate.
        // The net growth alone would discard a real addition
        // whenever a target entry was removed — with target [old]
        // and local [new1, new2] it keeps only new1 — while an
        // unchanged older entry appended to both files would keep
        // both. Reconciliation below drops the re-headed old
        // entries instead, so the verdict no longer depends on
        // unrelated older history.
        None => file.entries.iter().collect(),
    };
    // The common path is an ordinary prepend: the candidates
    // already number the growth or fewer, so neither drop loop
    // below can run — both are guarded by `added.len() > growth`
    // — and the reservation pass only feeds those loops. Return
    // the candidates here, before reservation: that pass scans
    // the local history from the beginning for each target entry,
    // which is quadratic over a long history and runs on every
    // submission check, including `check_entry_claims` without
    // expectation flags. The result is identical: at or below the
    // growth floor no drop is demanded, so a re-headed old entry
    // in the prefix counts as added either way.
    if added.len() <= growth {
        return added;
    }
    // Reconcile the candidates against the demonstrated growth:
    // while they exceed the growth, drop the bottom-most entry
    // whose body matches a target entry's body — a header-corrected
    // old entry, not an addition. Entries nearest the boundary are
    // the edited old ones, so the drop scans from the bottom. What
    // remains past the growth is explained by removed target
    // entries. In the no-header case the candidates start as the
    // whole file, so this is what keeps a re-headed old entry from
    // supplying a citation while a genuinely new entry past the
    // growth still counts.
    // One target entry explains at most one dropped candidate:
    // two local entries with bodies identical to one target entry
    // cannot both be that entry, so the second is a genuine
    // addition — dropping both would let a re-headed old entry
    // above them survive past the growth floor and supply a
    // citation. The drop still scans from the bottom: entries
    // nearest the boundary are the edited old ones.
    // Reserve the target entries retained in the local file
    // before either drop pass: a local entry carrying a target
    // entry's header already accounts for that entry, so the
    // target must not also explain a candidate's drop — with
    // target [A, B] and local [N, B], N repeating B's body is a
    // genuinely new entry and its citation counts, not a
    // re-headed B. One local entry accounts for at most one
    // target entry, paired exact (same header and body) first,
    // then header-only, so a retained entry with a typo-fixed
    // body still reserves its target while two target entries
    // sharing one header do not both reserve on one local entry.
    let mut used = vec![false; base.entries.len()];
    let mut claimed = vec![false; file.entries.len()];
    for (target_pos, target_entry) in base.entries.iter().enumerate() {
        let exact = file.entries.iter().enumerate().find(|(local_pos, local)| {
            !claimed[*local_pos]
                && local.header.is_some()
                && local.header == target_entry.header
                && same_body(local, target_entry)
        });
        if let Some((local_pos, _)) = exact {
            used[target_pos] = true;
            claimed[local_pos] = true;
        }
    }
    for (target_pos, target_entry) in base.entries.iter().enumerate() {
        if used[target_pos] {
            continue;
        }
        let header_only = file.entries.iter().enumerate().find(|(local_pos, local)| {
            !claimed[*local_pos] && local.header.is_some() && local.header == target_entry.header
        });
        if let Some((local_pos, _)) = header_only {
            used[target_pos] = true;
            claimed[local_pos] = true;
        }
    }
    while added.len() > growth {
        let Some((pos, target_pos)) = added.iter().enumerate().rev().find_map(|(pos, entry)| {
            body_match_target_index(entry, base, &used).map(|target_pos| (pos, target_pos))
        }) else {
            break;
        };
        used[target_pos] = true;
        added.remove(pos);
    }
    // Then the near pass: a header-corrected old entry whose body
    // also carries a small edit — a typo fix, or an added bug
    // reference on its own line — matches no target body exactly,
    // so the exact pass leaves it, and its old citation would
    // satisfy the expected-refs check with zero additions. A body
    // that keeps
    // at least half of the shorter body's lines is the same entry
    // edited, not a new one: drop it the same way, bottom-most
    // first, one target entry per drop. Exact matches go first so
    // a near match never consumes a target entry an exact match
    // needs. A genuinely new entry that shares at least half its
    // lines with a target entry is dropped too when the growth
    // demands it — the same safe direction as the exact rule, a
    // missing-ID finding, never a false pass.
    while added.len() > growth {
        let Some((pos, target_pos)) = added.iter().enumerate().rev().find_map(|(pos, entry)| {
            near_body_match_target_index(entry, base, &used).map(|target_pos| (pos, target_pos))
        }) else {
            break;
        };
        used[target_pos] = true;
        added.remove(pos);
    }
    added
}

/// The entry's non-blank body lines, trailing whitespace
/// ignored — blank lines carry no content. Empty for a body-less
/// entry.
fn entry_body_lines(entry: &Entry) -> Vec<&str> {
    entry
        .body_nonblank()
        .iter()
        .map(|(_, line)| line.trim_end())
        .collect()
}

/// Whether two entries carry the same (non-empty) body. A
/// body-less entry never matches: it carries no citation either
/// way, so there is nothing for the match to protect — and two
/// empty bodies would match each other for no reason.
fn same_body(a: &Entry, b: &Entry) -> bool {
    let body = entry_body_lines(a);
    !body.is_empty() && entry_body_lines(b) == body
}

/// Whether two entries carry near-identical (non-empty) bodies:
/// the bodies share at least half of the shorter body's non-blank
/// lines, where a line counts as shared when it is identical or
/// near-identical (`near_same_line`). A header-corrected old entry
/// with a typo fix in one bullet keeps most of its lines, so it
/// still matches its target entry; a genuinely new entry shares few
/// lines with any target entry, so it does not. The half is a line
/// count, not a similarity score. A one-line body matches when its
/// sole line keeps the target line's ids and shares at least half
/// of the shorter line's words — a typo fix on the CVE-bearing
/// bullet, or a rewording that keeps the line's substance — not
/// only when it is the identical twin the exact rule already drops.
/// A body-less entry never matches, like `same_body`.
fn near_same_body(a: &Entry, b: &Entry) -> bool {
    let a_lines = entry_body_lines(a);
    let b_lines = entry_body_lines(b);
    if a_lines.is_empty() || b_lines.is_empty() {
        return false;
    }
    // Multiset intersection: a line repeated in one body must be
    // repeated in the other to count twice.
    let mut b_remaining: Vec<&str> = b_lines.clone();
    let mut shared = 0;
    for line in &a_lines {
        if let Some(pos) = b_remaining
            .iter()
            .position(|other| near_same_line(line, other))
        {
            b_remaining.remove(pos);
            shared += 1;
        }
    }
    let shorter = a_lines.len().min(b_lines.len());
    shared * 2 >= shorter
}

/// The CVE and bug ids a line carries, for `near_same_line`:
/// full CVE ids plus `boo#`/`bsc#`/`bnc#`/`gh#` refs, in canonical
/// form — leading zeros stripped, so `CVE-2026-012345` is
/// `CVE-2026-12345`, the same normalization
/// `mentions_standalone_id` applies when it matches a citation.
/// Only standalone citations count: `full_cve_ids` and `bug_refs`
/// scan substrings, so `xCVE-2026-12345` would contribute the CVE
/// even though the citation check refuses it — a re-headed entry
/// that turns the embedded token into a standalone citation would
/// then near-match its target and the new citation would never
/// satisfy the expectation. Each extracted id is kept only when
/// `mentions_standalone_id` accepts it in this line, so the
/// near-match sets and the citation check agree on what counts as
/// a mention. The shared scanners keep their substring behaviour
/// for the format checks, which report embedded ids as citations.
/// The ids anchor a typo-fixed line to its original — a line that
/// shares none of them is a different line, however similar its words.
fn line_ids(text: &str) -> BTreeSet<String> {
    let mut ids = BTreeSet::new();
    ids.extend(
        full_cve_ids(text)
            .into_iter()
            .filter(|id| mentions_standalone_id(text, id))
            .map(|id| canonical_ref_id(&id)),
    );
    for prefix in ["boo", "bsc", "bnc", "gh"] {
        ids.extend(
            bug_refs(text, prefix)
                .into_iter()
                .filter(|id| mentions_standalone_id(text, id))
                .map(|id| canonical_ref_id(&id)),
        );
    }
    ids
}

/// Whether two non-blank body lines are near-identical: equal, or
/// carrying the same CVE/bug ids — leading zeros stripped, so
/// `CVE-2026-012345` is `CVE-2026-12345`, and reference tokens
/// normalized before the word overlap, so a padding-only change
/// on two ids in one line still near-matches — while sharing at
/// least half of the shorter line's words. A typo fix on the sole CVE-bearing
/// bullet keeps its ids and changes one word, so it still matches
/// its target entry, and so does a rewording that keeps the line's
/// substance; a version-bump replacement line
/// ("- Update to 9.9" vs "- Update to 1.0") shares no id and never
/// matches, and a reworded line citing the same ids that shares
/// less than half of the shorter line's words is a genuine
/// replacement and still counts. An added
/// id on the line breaks the match — the line now mentions an id
/// the old line never did, so it is a new mention, not a typo fix,
/// and the entry carrying it counts, its new citation included.
fn near_same_line(a: &str, b: &str) -> bool {
    if a == b {
        return true;
    }
    let a_ids = line_ids(a);
    let b_ids = line_ids(b);
    if a_ids.is_empty() || a_ids != b_ids {
        return false;
    }
    // Reference tokens are normalized before the overlap: a
    // zero-padded id names the same id, so a line that changes
    // only the padding of its ids still counts the same words —
    // without this, the padded words are not shared, and a short
    // line heavy with ids falls below half. Anything that
    // is not a reference token compares as written.
    let a_words: Vec<String> = a.split_whitespace().map(canonicalize_ref_tokens).collect();
    let b_words: Vec<String> = b.split_whitespace().map(canonicalize_ref_tokens).collect();
    if a_words.is_empty() || b_words.is_empty() {
        return false;
    }
    // Multiset word intersection, like `near_same_body`: a word
    // repeated in one line must be repeated in the other to count
    // twice. Sharing at least half of the shorter line's words
    // means the same line edited — a typo fix, or a rewording that
    // keeps the line's substance — not a new mention: a genuinely
    // new line citing the same ids shares few words with the old
    // one, so it still counts. The half is a word count, not a
    // similarity score, like the line-count half in
    // `near_same_body`.
    let mut b_remaining: Vec<String> = b_words.clone();
    let mut shared = 0;
    for word in &a_words {
        if let Some(pos) = b_remaining.iter().position(|other| other == word) {
            b_remaining.remove(pos);
            shared += 1;
        }
    }
    shared * 2 >= a_words.len().min(b_words.len())
}

/// The first target entry `entry`'s body matches whose body has
/// not already explained a drop, if any — the index
/// `added_entries` marks used when it drops the candidate.
fn body_match_target_index(
    entry: &Entry,
    base: &ParsedChanges<'_>,
    used: &[bool],
) -> Option<usize> {
    base.entries
        .iter()
        .enumerate()
        .find(|(index, other)| {
            used.get(*index).is_some_and(|used| !used) && same_body(entry, other)
        })
        .map(|(index, _)| index)
}

/// The first target entry `entry`'s body near-matches whose body
/// has not already explained a drop, if any — the near half of
/// `body_match_target_index`, run only after the exact pass.
fn near_body_match_target_index(
    entry: &Entry,
    base: &ParsedChanges<'_>,
    used: &[bool],
) -> Option<usize> {
    base.entries
        .iter()
        .enumerate()
        .find(|(index, other)| {
            used.get(*index).is_some_and(|used| !used) && near_same_body(entry, other)
        })
        .map(|(index, _)| index)
}

/// Full `CVE-YYYY-NNNN` ids in a text (4+ digits in the second group).
/// Byte offsets, but a whole character at a time: stepping one byte
/// would slice inside a multi-byte character and panic, so a
/// non-ASCII bullet must not crash the validator.
fn full_cve_ids(text: &str) -> Vec<String> {
    let mut ids = Vec::new();
    let upper = text.to_uppercase();
    let bytes = upper.as_bytes();
    let mut i = 0;
    while i + 4 <= bytes.len() {
        if upper[i..].starts_with("CVE-") {
            let after = &upper[i + 4..];
            let year: String = after.chars().take_while(char::is_ascii_digit).collect();
            if year.len() == 4 {
                let rest = &after[4..];
                if let Some(number) = rest.strip_prefix('-') {
                    let digits: String = number.chars().take_while(char::is_ascii_digit).collect();
                    if digits.len() >= 4 {
                        ids.push(format!("CVE-{year}-{digits}"));
                        i += 4 + 4 + 1 + digits.len();
                        continue;
                    }
                }
            }
        }
        i += upper[i..].chars().next().map_or(1, |c| c.len_utf8());
    }
    ids
}

/// `CVE-` occurrences that are not full ids. Byte offsets, but a
/// whole character at a time (see `full_cve_ids`): a non-ASCII
/// bullet must not crash the validator.
fn partial_cve_ids(text: &str) -> Vec<String> {
    let full = full_cve_ids(text);
    let mut partials = Vec::new();
    let upper = text.to_uppercase();
    let mut i = 0;
    while i + 4 <= upper.len() {
        if upper[i..].starts_with("CVE-") {
            let token: String = upper[i + 4..]
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == 'X' || *c == 'x')
                .collect();
            let id = format!("CVE-{token}");
            if !full.iter().any(|full| full == &id) && !partials.contains(&id) {
                partials.push(id);
            }
            i += 4 + token.len();
        } else {
            i += upper[i..].chars().next().map_or(1, |c| c.len_utf8());
        }
    }
    partials
}

/// `boo#123456` style references for one tracker prefix.
fn bug_refs(text: &str, prefix: &str) -> Vec<String> {
    let lower = text.to_lowercase();
    let mut ids = Vec::new();
    let needle = format!("{prefix}#");
    let mut start = 0;
    while let Some(idx) = lower[start..].find(&needle) {
        let pos = start + idx;
        let after = &lower[pos + needle.len()..];
        let digits: String = after.chars().take_while(char::is_ascii_digit).collect();
        if !digits.is_empty() {
            ids.push(format!("{prefix}#{digits}"));
        }
        start = pos + needle.len();
    }
    ids
}

/// Phrases that state an issue is not fixed here.
const NOT_FIXED: [&str; 17] = [
    "not fixed",
    "not yet fixed",
    "not addressed",
    "not yet addressed",
    "unfixed",
    "unpatched",
    "not patched",
    "still vulnerable",
    "still affected",
    "tracked separately",
    "does not fix",
    "did not fix",
    "do not fix",
    "doesn't fix",
    "remains open",
    "remains unfixed",
    "remains vulnerable",
];

/// Phrases that state an issue does not affect this package.
const NOT_AFFECTED: [&str; 11] = [
    "not affected",
    "does not affect",
    "doesn't affect",
    "is not affected by",
    "unaffected",
    "not vulnerable",
    "not impacted",
    "above the fixed version",
    "above the patched version",
    "already fixed upstream",
    "already fixed in",
];

/// A text with every occurrence of each phrase replaced by a space.
fn strip_phrases(text: &str, phrases: &[&str]) -> String {
    let mut out = text.to_string();
    for phrase in phrases {
        out = out.replace(phrase, " ");
    }
    out
}

/// A whole word in a lowercased text.
fn contains_word(lower: &str, word: &str) -> bool {
    let mut start = 0;
    while let Some(idx) = lower[start..].find(word) {
        let pos = start + idx;
        let before_ok = pos == 0 || !lower.as_bytes()[pos - 1].is_ascii_alphanumeric();
        let end = pos + word.len();
        let after_ok = end >= lower.len() || !lower.as_bytes()[end].is_ascii_alphanumeric();
        if before_ok && after_ok {
            return true;
        }
        start = pos + word.len();
    }
    false
}

/// One `.changes` file present in both snapshots with a spec pair:
/// the versions each side reads, when it can. The pairs
/// `check_release_coverage` ranges over, and the gate for the
/// upstream fetch — one pairing, so the gate and the check cannot
/// drift apart.
struct ReleasePair<'a> {
    name: &'a str,
    spec_name: String,
    file: &'a ParsedChanges<'a>,
    target_file: &'a ParsedChanges<'a>,
    old: Option<&'a str>,
    new: Option<&'a str>,
}

fn release_pairs<'a>(parsed: &'a Parsed, target_parsed: &'a Parsed) -> Vec<ReleasePair<'a>> {
    let mut out = Vec::new();
    for (name, file) in &parsed.changes {
        let Some(target_file) = target_parsed.changes_for(name) else {
            continue;
        };
        let (Some((spec_name, spec)), Some((_, target_spec))) = (
            parsed.spec_for_changes(name),
            target_parsed.spec_for_changes(name),
        ) else {
            continue;
        };
        out.push(ReleasePair {
            name,
            spec_name: spec_name.to_string(),
            file,
            target_file,
            old: target_spec.version.as_deref(),
            new: spec.version.as_deref(),
        });
    }
    out
}

/// Whether any pair the upstream-releases check ranges over needs a release
/// list: readable versions, the checkout newer than the target's,
/// neither a snapshot, and the local `.changes` has at least one
/// entry. The gate for the upstream fetch — a same-version
/// validate, a downgrade, a snapshot validate, and a bump with an
/// empty `.changes` all resolve without a list (the check returns
/// OLDER, or the snapshot skip, or no entries, before touching
/// it), so none of them burns anonymous quota. The predicates are
/// the check's own, so gate and check cannot drift apart.
fn needs_releases(parsed: &Parsed, target_parsed: &Parsed) -> bool {
    release_pairs(parsed, target_parsed).iter().any(|pair| {
        matches!((pair.old, pair.new), (Some(old), Some(new))
            if !old.contains('%')
                && !new.contains('%')
                && VersionKey::new(new) > VersionKey::new(old)
                && !is_snapshot(old)
                && !is_snapshot(new)
                && !pair.file.entries.is_empty())
    })
}

/// upstream-releases — upstream-release coverage. A port of the skill's
/// `changes-range.py`, in the deterministic half only: the versions
/// the range crosses must each be named in the new entries, a version
/// heading the new entries describe must not already be in the
/// target's `.changes`, and the checkout version must not be older
/// than the target's.
///
/// The script prints an undated release as `None`; here it prints
/// `release` instead.
fn check_release_coverage(
    parsed: &Parsed,
    target_parsed: &Parsed,
    releases: Option<&UpstreamReleases>,
    downgrade_allowed: bool,
    downgrade_deferred: bool,
    report: &mut ValidationReport,
) {
    // No early return on an empty target: a snapshot means the
    // target exists, and the pair loop below degrades to the
    // no-pair skip when no .changes file has a readable Version
    // on both sides.
    let mut any_pair = false;
    for pair in release_pairs(parsed, target_parsed) {
        let (old, new) = match (pair.old, pair.new) {
            (Some(old), Some(new)) if !old.contains('%') && !new.contains('%') => (old, new),
            (old, new) => {
                // An unreadable Version is a per-pair skip naming
                // it — the script raises UNKNOWN here — not a
                // silent `continue`, or a multi-spec check goes
                // partially silent. The target's Version is
                // reported first, as the script checks it first.
                let unreadable =
                    |v: Option<&str>| v.is_none() || v.is_some_and(|v| v.contains('%'));
                let (side, value) = if unreadable(old) {
                    ("the target", old)
                } else {
                    ("here", new)
                };
                let shown = match value {
                    Some(v) => format!("{v:?}"),
                    None => "None".to_string(),
                };
                report.skipped.push(Skipped {
                    rule: Rule::UpstreamReleases,
                    reason: format!(
                        "cannot read the Version of {} in {}: {}",
                        pair.spec_name, side, shown
                    ),
                });
                any_pair = true;
                continue;
            }
        };
        any_pair = true;
        check_release_range(
            pair.name,
            pair.file,
            pair.target_file,
            old,
            new,
            releases,
            downgrade_allowed,
            downgrade_deferred,
            report,
        );
    }
    if !any_pair {
        report.skipped.push(Skipped {
            rule: Rule::UpstreamReleases,
            reason: "no .changes file with a readable Version in both snapshots — no range \
                to check"
                .to_string(),
        });
    }
}

/// One `.changes` file's version range, in the script's order:
/// no change → new entries + `REPEATED` → `OLDER` (alone, dropping
/// `REPEATED` on that path) → `REPEATED` → snapshot skip → the
/// release-list handling → `MISSING`.
#[allow(clippy::too_many_arguments)]
fn check_release_range(
    name: &str,
    file: &ParsedChanges<'_>,
    target_file: &ParsedChanges<'_>,
    old: &str,
    new: &str,
    releases: Option<&UpstreamReleases>,
    downgrade_allowed: bool,
    downgrade_deferred: bool,
    report: &mut ValidationReport,
) {
    let old_key = VersionKey::new(old);
    let new_key = VersionKey::new(new);
    if old_key == new_key {
        return;
    }
    if new_key < old_key {
        // `OLDER`: the checkout version is older than the target's.
        // The one finding for the pair — the repeats drop on this
        // path, as the new entries describe the older version, not
        // a second copy of it — and it needs no entries at all, so
        // a separator-less `.changes` still reports it. Where a
        // recorded decision allows the downgrade, or the version
        // validator owns the verdict, the finding is skipped with
        // a reason instead: the version validator is the one
        // place a downgrade refuses, judging the full EVR.
        if downgrade_allowed {
            report.skipped.push(Skipped {
                rule: Rule::UpstreamReleases,
                reason: format!(
                    "{new} here is older than {old} in the target, but a downgrade is allowed for this run"
                ),
            });
            return;
        }
        if downgrade_deferred {
            report.skipped.push(Skipped {
                rule: Rule::UpstreamReleases,
                reason: format!(
                    "{new} here is older than {old} in the target, but the version validator refuses downgrades on this target"
                ),
            });
            return;
        }
        report.findings.push(Finding {
            rule: Rule::UpstreamReleases,
            file: name.to_string(),
            line: file.entries.first().map(|e| e.header_line).unwrap_or(0),
            upper_line: None,
            message: format!(
                "{new} here is older than {old} in the target: a downgrade, or a checkout the \
                target has moved past"
            ),
        });
        return;
    }
    // The new entries are the reconciled added set
    // (`added_entries`), not the header-boundary prefix: a
    // re-headed old entry naming a crossed release in its body is
    // not new, so it must not satisfy MISSING — or trigger
    // REPEATED — for a release the submission never names in a new
    // entry. The amended-top fallback below still applies when the
    // reconciled set is empty and the top entry carries a target
    // header; a re-headed top keeps only its header for the
    // finding location, with coverage empty.
    let mut fresh: Vec<&Entry> = added_entries(file, target_file);
    // Whether the amended-top fallback restored the top entry.
    // The amendment is recognized by parsed header equality, so
    // the exclusion below follows the same decision — it skips
    // exactly the target's first entry — rather than filtering by
    // raw header text, which a re-spaced header would survive.
    let mut amended_top = false;
    // A fallback location for a nonempty prefix reconciled down
    // to zero: the top entry is a re-headed old entry, not a new
    // one, so it must not supply coverage — but the findings
    // still need a location, and that is the top header.
    let mut location: Option<usize> = None;
    if fresh.is_empty()
        && let Some(top) = file.entries.first()
    {
        // Restore the top entry only for a same-header
        // amendment of the target's top entry: the top entry
        // carries the target top entry's header, so it is the
        // amended top entry and its coverage counts. Any other
        // top entry — its header matches no target header, it
        // matches only an older target entry's header, or it
        // has no parsed header at all — is a re-headed old
        // entry: the prefix held it, and reconciliation
        // dropped it. A mangled header line is itself such a
        // re-head, yielding no parsed header, so a headerless
        // top cannot be a same-header amendment. Keep coverage
        // empty and still run MISSING, using only its header
        // for the finding location.
        if top.header.is_some()
            && target_file
                .entries
                .first()
                .is_some_and(|e| e.header == top.header)
        {
            fresh.push(top);
            amended_top = true;
        } else {
            location = Some(top.header_line);
        }
    }
    let line = match fresh.first() {
        Some(first) => first.header_line,
        None => match location {
            Some(line) => line,
            None => return,
        },
    };
    // `REPEATED`: a version heading the new entries describe that
    // the target's `.changes` already does. The target headings
    // exclude the amended top entry, whose version moved — its
    // heading is the new one, not a repeat. Skip exactly the first
    // target entry when the amendment branch succeeded: the branch
    // matched it by parsed header, and older entries sharing the
    // same header stay in `known`.
    let known: BTreeMap<VersionKey, String> = target_file
        .entries
        .iter()
        .skip(usize::from(amended_top))
        .flat_map(|e| heading_versions(&entry_text(e)))
        .collect();
    let mut repeated: Vec<(VersionKey, String)> = heading_versions(&entries_text(&fresh))
        .into_iter()
        .filter(|(key, _)| known.contains_key(key))
        .collect();
    repeated.sort();
    for (key, version) in repeated {
        let _ = key;
        report.findings.push(Finding {
            rule: Rule::UpstreamReleases,
            file: name.to_string(),
            line,
            upper_line: None,
            message: format!(
                "{version}: the new entries describe it, and the target's {name} already does"
            ),
        });
    }
    if is_snapshot(old) || is_snapshot(new) {
        report.skipped.push(Skipped {
            rule: Rule::UpstreamReleases,
            reason: "a snapshot version: no upstream release range to check".to_string(),
        });
        return;
    }
    let (fetched, tag_prefix) = match releases {
        None => {
            report.skipped.push(Skipped {
                rule: Rule::UpstreamReleases,
                reason: "no upstream release list supplied".to_string(),
            });
            return;
        }
        Some(UpstreamReleases::LookupFailed(reason)) => {
            report.skipped.push(Skipped {
                rule: Rule::UpstreamReleases,
                reason: reason.clone(),
            });
            return;
        }
        Some(UpstreamReleases::NoUpstream) => {
            report.skipped.push(Skipped {
                rule: Rule::UpstreamReleases,
                reason: "no upstream to ask: neither Source0, URL nor a _service obs_scm url \
                    names GitHub, GitLab, PyPI, npm or crates.io"
                    .to_string(),
            });
            return;
        }
        Some(UpstreamReleases::Fetched {
            releases,
            tag_prefix,
        }) => (releases, tag_prefix),
    };
    let crossed = match crossed_releases(fetched, tag_prefix.as_deref(), old, new) {
        Ok(crossed) => crossed,
        Err(reason) => {
            report.skipped.push(Skipped {
                rule: Rule::UpstreamReleases,
                reason,
            });
            return;
        }
    };
    // `MISSING`: a crossed release the new entries never name.
    let covered = named_versions(&entries_text(&fresh));
    for release in crossed {
        if covered.contains(&VersionKey::new(&release.version)) {
            continue;
        }
        let how = if !release.object {
            format!("tag {}, no release object", release.tag)
        } else if let Some(date) = &release.date {
            date.chars().take(10).collect()
        } else {
            "release".to_string()
        };
        report.findings.push(Finding {
            rule: Rule::UpstreamReleases,
            file: name.to_string(),
            line,
            upper_line: None,
            message: format!(
                "{} ({}): crossed, and the new entries never name it",
                release.version, how
            ),
        });
    }
}

/// The header line plus the body lines of one entry, as the script's
/// `entries()` chunks the file text.
fn entry_text(entry: &Entry) -> String {
    let mut text = entry.header_raw.clone();
    for (_, line) in &entry.body {
        text.push('\n');
        text.push_str(line);
    }
    text
}

fn entries_text(entries: &[&Entry]) -> String {
    entries
        .iter()
        .map(|e| entry_text(e))
        .collect::<Vec<_>>()
        .join("\n")
}

/// The body lines of the new entries only — no header lines. The
/// header names the author and the date, whose words must never
/// satisfy coverage: a `Requires: utc` is not covered by `UTC` in
/// the header, and a `%check` addition is not covered by an author
/// named `Test User`.
fn entries_body_text(entries: &[&Entry]) -> String {
    entries
        .iter()
        .flat_map(|e| e.body.iter().map(|(_, line)| line.as_str()))
        .collect::<Vec<_>>()
        .join("\n")
}

/// A snapshot version: `+`/`~` plus a VCS marker and a date, as in
/// `1.2+git20240101` or `1.2~hg20240101`.
fn is_snapshot(version: &str) -> bool {
    let bytes = version.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if matches!(bytes[i], b'+' | b'~') {
            let rest = &version[i + 1..];
            let lower = rest.to_ascii_lowercase();
            for marker in ["git", "hg"] {
                if let Some(after) = lower.strip_prefix(marker) {
                    let after = after.strip_prefix('.').unwrap_or(after);
                    if after.len() >= 8 && after.as_bytes()[..8].iter().all(|b| b.is_ascii_digit())
                    {
                        return true;
                    }
                }
            }
        }
        i += 1;
    }
    false
}

/// A word the script's `HEADING`/`LEAD` allows before the version
/// in a heading line.
fn is_heading_word(token: &str) -> bool {
    matches!(
        token.to_ascii_lowercase().as_str(),
        "update"
            | "updates"
            | "updated"
            | "upgrade"
            | "upgraded"
            | "bump"
            | "bumped"
            | "to"
            | "the"
            | "new"
            | "upstream"
            | "version"
            | "versions"
            | "release"
            | "releases"
            | "change"
            | "changes"
            | "in"
            | "for"
            | "from"
            | "of"
            | "with"
            | "include"
            | "includes"
            | "including"
            | "also"
            | "and"
    )
}

/// The script's `HEADING`: a line that opens a version section —
/// the prefix plus a terminator (`:`, `(`, `,`, end of line,
/// ` - `, or ` \u2014 `).
fn heading_version(line: &str) -> Option<String> {
    let (version, rest) = heading_prefix_with_rest(line, true)?;
    let rest = rest.strip_prefix(']').unwrap_or(rest);
    let trimmed = rest.trim_start_matches([' ', '\t']);
    // The `-` / `—` alternatives demand a space before them: the
    // script's lookahead is `[ \t]-[ \t]`, not a bare dash, so
    // `1.2- foo` is no heading.
    let spaced = trimmed.len() < rest.len();
    let ok = trimmed.is_empty()
        || trimmed.starts_with(':')
        || trimmed.starts_with('(')
        || trimmed.starts_with(',')
        || (spaced && trimmed.starts_with('-') && trimmed[1..].starts_with([' ', '\t']))
        || (spaced
            && trimmed.starts_with('\u{2014}')
            && trimmed['\u{2014}'.len_utf8()..].starts_with([' ', '\t']));
    if ok { Some(version) } else { None }
}

/// The script's `LEAD`: a line that starts a version section — the
/// prefix with no terminator needed (a pasted NEWS heading such as
/// `  4.0.7 (released ...)`).
fn lead_version(line: &str) -> Option<String> {
    heading_prefix_with_rest(line, false).map(|(version, _)| version)
}

/// The version the heading prefix carries, with the text after
/// it for the terminator check. An indented line needs the bullet
/// for a heading; a lead also matches a bare indented version, as
/// in a pasted NEWS heading (`  4.0.7 (released ...)`).
fn heading_prefix_with_rest(line: &str, bullet_required: bool) -> Option<(String, &str)> {
    let mut rest = line;
    if rest.starts_with([' ', '\t']) {
        let trimmed = rest.trim_start_matches([' ', '\t']);
        if let Some(after) = trimmed.strip_prefix(['-', '*', '+']) {
            rest = after.trim_start_matches([' ', '\t']);
        } else if bullet_required {
            return None;
        } else {
            rest = trimmed;
        }
    } else if rest.starts_with(['-', '*', '+']) {
        rest = rest[1..].trim_start_matches([' ', '\t']);
    }
    if rest.starts_with('#') {
        rest = rest.trim_start_matches('#').trim_start_matches([' ', '\t']);
        if rest.is_empty() {
            return None;
        }
    }
    if let Some(after) = rest.strip_prefix('[') {
        rest = after;
    }
    let mut words = 0;
    while words < 6 {
        let token_end = rest.find([' ', '\t']).unwrap_or(rest.len());
        let token = &rest[..token_end];
        if !is_heading_word(token) {
            break;
        }
        words += 1;
        rest = rest[token_end..].trim_start_matches([' ', '\t']);
        if rest.is_empty() {
            return None;
        }
    }
    let rest = rest.strip_prefix(['v', 'V']).unwrap_or(rest);
    let bytes = rest.as_bytes();
    let mut j = 0;
    while j < bytes.len() && bytes[j].is_ascii_digit() {
        j += 1;
    }
    if j == 0 {
        return None;
    }
    let mut dots = 0;
    while j + 1 < bytes.len() && bytes[j] == b'.' && bytes[j + 1].is_ascii_digit() {
        dots += 1;
        j += 1;
        while j < bytes.len() && bytes[j].is_ascii_digit() {
            j += 1;
        }
    }
    if dots == 0 {
        return None;
    }
    Some((rest[..j].to_string(), &rest[j..]))
}

/// All versions a text's heading lines carry, keyed by
/// [`VersionKey`]; a later heading for the same key wins, as in
/// the script's dict.
fn heading_versions(text: &str) -> BTreeMap<VersionKey, String> {
    let mut out = BTreeMap::new();
    for line in text.lines() {
        if let Some(version) = heading_version(line) {
            out.insert(VersionKey::new(&version), version);
        }
    }
    out
}

/// The script's `MENTION`: a bare version anywhere in a text, not
/// inside a longer number (`10.9.98` yields `10.9.98`, not `9.98`)
/// and not after a dash-digit (`1.2-3` yields nothing).
fn find_mentions(text: &str) -> Vec<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let (start, digit_at) = if bytes[i].is_ascii_digit() {
            (i, i)
        } else if bytes[i] == b'v' && i + 1 < bytes.len() && bytes[i + 1].is_ascii_digit() {
            // Lowercase `v` only: the script's MENTION has no `re.I`,
            // so `V1.1` is never a mention.
            (i, i + 1)
        } else {
            i += 1;
            continue;
        };
        if start > 0 {
            let prev = bytes[start - 1];
            if prev.is_ascii_alphanumeric() || matches!(prev, b'.' | b'_' | b'-') {
                i += 1;
                continue;
            }
        }
        let mut j = digit_at;
        while j < bytes.len() && bytes[j].is_ascii_digit() {
            j += 1;
        }
        while j + 1 < bytes.len() && bytes[j] == b'.' && bytes[j + 1].is_ascii_digit() {
            j += 1;
            while j < bytes.len() && bytes[j].is_ascii_digit() {
                j += 1;
            }
        }
        if j < bytes.len() {
            let next = bytes[j];
            if next.is_ascii_alphanumeric() || next == b'_' {
                i += 1;
                continue;
            }
            if next == b'.' && j + 1 < bytes.len() && bytes[j + 1].is_ascii_digit() {
                i += 1;
                continue;
            }
            if next == b'-' && j + 1 < bytes.len() && bytes[j + 1].is_ascii_digit() {
                i += 1;
                continue;
            }
        }
        out.push(text[digit_at..j].to_string());
        i = j;
    }
    out
}

/// The versions a text names, by the script's `named()`: a line
/// starts an item when it is a bullet or matches `LEAD` (or is the
/// first line); a non-blank line otherwise continues the last item;
/// a version is named when any item starting with `LEAD` mentions
/// it, anywhere in the joined item.
fn named_versions(text: &str) -> BTreeSet<VersionKey> {
    let mut items: Vec<String> = Vec::new();
    for line in text.lines() {
        let is_bullet = {
            let trimmed = line.trim_start_matches([' ', '\t']);
            trimmed.starts_with(['-', '*', '+']) && trimmed[1..].starts_with([' ', '\t'])
        };
        if is_bullet || lead_version(line).is_some() || items.is_empty() {
            items.push(line.to_string());
        } else if !line.trim().is_empty()
            && let Some(last) = items.last_mut()
        {
            last.push('\n');
            last.push_str(line);
        }
    }
    let mut out = BTreeSet::new();
    for item in items {
        if lead_version(item.lines().next().unwrap_or("")).is_some() {
            for mention in find_mentions(&item) {
                out.insert(VersionKey::new(&mention));
            }
        }
    }
    out
}

/// The releases strictly between the old and the new version, in
/// the script's `between()`: deduped by key (a release object wins
/// over a bare tag), the flagged track kept only when the old or
/// the new release is flagged itself, and releases dated after the
/// new one dropped. When the tag prefix is unknown, the list is
/// first filtered to the tag scheme of the tag carrying the new
/// version, per `in_scheme()`.
fn crossed_releases(
    releases: &[Release],
    tag_prefix: Option<&str>,
    old: &str,
    new: &str,
) -> Result<Vec<Release>, String> {
    let releases: Vec<Release> = match tag_prefix {
        Some(_) => releases.to_vec(),
        None => in_scheme(releases, new),
    };
    let mut by_key: BTreeMap<VersionKey, &Release> = BTreeMap::new();
    for release in &releases {
        let key = VersionKey::new(&release.version);
        if !key.has_numeric_release() {
            continue;
        }
        match by_key.get(&key) {
            Some(existing) if existing.object || !release.object => {}
            _ => {
                by_key.insert(key, release);
            }
        }
    }
    let lo = VersionKey::new(old);
    let hi = VersionKey::new(new);
    let Some(top) = by_key.get(&hi) else {
        return Err(format!(
            "{new} is not an upstream release there (a pre-release, a draft, or a tag outside \
            the Source0 tag scheme): no range to check"
        ));
    };
    let flagged_track = top.flagged || by_key.get(&lo).is_some_and(|r| r.flagged);
    let mut out = Vec::new();
    for (key, release) in &by_key {
        if !(lo < *key && *key < hi) {
            continue;
        }
        if release.flagged && !flagged_track {
            continue;
        }
        if let (Some(date), Some(top_date)) = (&release.date, &top.date)
            && date > top_date
        {
            continue;
        }
        out.push((*release).clone());
    }
    Ok(out)
}

/// The script's `in_scheme()`: when no tag prefix is known, keep
/// only the releases whose tag scheme matches the tag carrying the
/// new version — the shortest lead, preferring a release object.
/// The tag before its version, by length — the script's
/// `r["tag"][:len(tag) - len(version)]`, not a suffix check.
fn tag_lead<'a>(tag: &'a str, version: &str) -> &'a str {
    tag.get(..tag.len().saturating_sub(version.len()))
        .unwrap_or("")
}

fn in_scheme(releases: &[Release], new: &str) -> Vec<Release> {
    let new_key = VersionKey::new(new);
    let mut own: Vec<(bool, usize, String)> = releases
        .iter()
        .filter(|r| VersionKey::new(&r.version) == new_key)
        .map(|r| {
            let lead = tag_lead(&r.tag, &r.version).to_string();
            (!r.object, lead.len(), lead)
        })
        .collect();
    own.sort();
    let Some((_, _, lead)) = own.first() else {
        return releases.to_vec();
    };
    let lead = lead.clone();
    releases
        .iter()
        .filter(|r| tag_lead(&r.tag, &r.version) == lead.as_str())
        .cloned()
        .collect()
}

#[cfg(test)]
mod tests {
    fn has_version_delta(local: &PackageSnapshot, target: &PackageSnapshot) -> bool {
        PreparedValidation::new(local, Some(target)).has_version_delta()
    }

    fn scope_to_submission(
        report: ValidationReport,
        local: &PackageSnapshot,
        target: Option<&PackageSnapshot>,
    ) -> ValidationReport {
        let prepared = PreparedValidation::new(local, target);
        scope_parsed(
            report,
            local,
            target,
            &prepared.parsed,
            prepared.target_parsed.as_ref(),
        )
    }

    use super::*;

    fn snapshot(files: &[(&str, &str)]) -> PackageSnapshot {
        PackageSnapshot {
            files: files
                .iter()
                .map(|(name, content)| ((*name).to_string(), (*content).to_string()))
                .collect(),
            ambiguous_names: Vec::new(),
        }
    }

    fn header(day: &str) -> String {
        format!("{day} - Jane Packager <jane@example.com>")
    }

    /// A `.changes` file whose top entry carries the given header
    /// line verbatim. The spacing variant below exercises the
    /// parsed-header comparison: a double space after the weekday
    /// parses to the same header but keeps a different raw string.
    fn changes_file_top(newest_header: &str, newest_body: &str, older: &str) -> String {
        let sep = "-".repeat(67);
        format!(
            "{sep}\n{newest_header}\n\n{newest_body}\n\n{sep}\n{}\n\n{older}\n",
            header("Tue May 26 10:00:00 UTC 2026"),
        )
    }

    fn changes_file(newest_body: &str, older: &str) -> String {
        changes_file_top(&header("Wed May 27 16:31:48 UTC 2026"), newest_body, older)
    }

    /// A `.changes` file with one newer top entry than
    /// `changes_file`: the top entry is dated Jun 2, the two older
    /// entries are the ones `changes_file` writes.
    fn changes_file_with_newest(newest_body: &str) -> String {
        let sep = "-".repeat(67);
        format!(
            "{sep}\nTue Jun  2 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n{newest_body}\n\n{sep}\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 1.0\n\n{sep}\nTue May 26 10:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n- Initial package\n"
        )
    }

    const SPEC: &str = "Name:           foo\nVersion:        2.0\nLicense:        GPL-3.0-only\nSource0:        foo-2.0.tar.gz\nPatch0:         fix-crash.patch\n%changelog\n";

    const SPEC_NO_CHANGELOG: &str = "Name:           foo\nVersion:        2.0\nLicense:        GPL-3.0-only\nSource0:        foo-2.0.tar.gz\n";

    #[test]
    fn validate_flags_cet_old_headers_the_gate_scopes_away() {
        // The premise behind the gate's frozen-history rule: the
        // source validator flags a non-UTC old header wherever it
        // sits — it does not exit clean on pure-ftpd-shaped
        // content. The gate, not the validator, is what passes
        // pure-ftpd: it scopes entry-sequence to the entries the commit adds.
        let sep = "-".repeat(67);
        let changes = format!(
            "{sep}\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.0\n\n{sep}\nTue Jun 17 07:57:50 UTC 2025 - Peter Simons <psimons@suse.com>\n\n- Initial package\n\n{sep}\nThu Nov 29 19:06:23 CET 2012 - sbrabec@suse.cz\n\n- Initial package\n\n{sep}\nFri Jun  5 13:38:32 CEST 2009 - coolo@novell.com\n\n- Initial package\n"
        );
        let local = snapshot(&[("foo.spec", SPEC), ("foo.changes", &changes)]);
        let report = validate(&local, None, &ValidateOptions::default());
        let entry_sequence: Vec<_> = report
            .findings
            .iter()
            .filter(|f| f.rule == Rule::EntrySequence)
            .collect();
        assert_eq!(entry_sequence.len(), 2, "findings: {:?}", report.findings);
        assert!(
            entry_sequence
                .iter()
                .all(|f| f.message.starts_with("header does not parse as "))
        );
        assert!(entry_sequence.iter().any(|f| f.line == 12));
        assert!(entry_sequence.iter().any(|f| f.line == 17));
    }

    #[test]
    fn clean_package_passes() {
        let local = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file(
                    "- Update to 2.0\n  * Fix a crash (boo#123456)",
                    "- Initial package",
                ),
            ),
            ("foo-2.0.tar.gz", "binary"),
            ("fix-crash.patch", "diff"),
        ]);
        let report = validate(&local, None, &ValidateOptions::default());
        assert!(report.passed(), "findings: {:?}", report.findings);
        // Local-only mode skips the target-relative rules, plus
        // entry-author-matches-submitter (no identity passed) and
        // future-entry-date (no clock passed).
        assert_eq!(report.skipped.len(), 9);
    }

    #[test]
    fn spec_has_changes_file_flags_a_spec_without_a_changes_file() {
        let local = snapshot(&[("foo.spec", SPEC)]);
        let report = validate(&local, None, &ValidateOptions::default());
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule == Rule::SpecHasChangesFile)
        );
    }

    #[test]
    fn spec_has_changelog_and_version_tag_flag_a_bare_spec() {
        let local = snapshot(&[("foo.spec", "Name: foo\n"), ("foo.changes", "")]);
        let report = validate(&local, None, &ValidateOptions::default());
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule == Rule::SpecHasChangelog)
        );
        assert!(report.findings.iter().any(|f| f.rule == Rule::VersionTag));
    }

    #[test]
    fn entry_sequence_flags_out_of_sequence_and_bad_dates() {
        let sep = "-".repeat(67);
        let text = format!(
            "{sep}\n{}\n\n- Update to 2.0\n\n{sep}\n{}\n\n- Initial package\n",
            header("Tue May 26 10:00:00 UTC 2026"),
            header("Wed May 27 16:31:48 UTC 2026"),
        );
        let local = snapshot(&[("foo.spec", SPEC), ("foo.changes", &text)]);
        let report = validate(&local, None, &ValidateOptions::default());
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule == Rule::EntrySequence)
        );
    }

    #[test]
    fn future_entry_date_refuses_a_header_after_the_injected_now() {
        // changes_file's newest entry is Wed May 27 16:31:48 UTC
        // 2026 (timestamp 1779899508); the older is May 26.
        let local = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file("- Update to 2.0", "- Initial package"),
            ),
            ("foo-2.0.tar.gz", "binary"),
            ("fix-crash.patch", "diff"),
        ]);
        // One second before the newest header: that entry is in
        // the future, the older is not.
        let options = ValidateOptions {
            now: Some(1_779_899_507),
            ..ValidateOptions::default()
        };
        let report = validate(&local, None, &options);
        let future: Vec<_> = report
            .findings
            .iter()
            .filter(|f| f.rule == Rule::FutureEntryDate)
            .collect();
        assert_eq!(future.len(), 1, "findings: {:?}", report.findings);
        assert_eq!(future[0].file, "foo.changes");
        assert_eq!(future[0].line, 2);
        assert!(
            future[0].message.contains("2026-05-27 16:31:48 UTC"),
            "message: {}",
            future[0].message
        );
        assert!(
            !report
                .skipped
                .iter()
                .any(|s| s.rule == Rule::FutureEntryDate),
            "a supplied clock runs the rule, never skips it: {:?}",
            report.skipped
        );
        // Exactly at the header, and after it: no finding. The
        // boundary is strictly after now.
        for now in [1_779_899_508, 1_779_899_509] {
            let options = ValidateOptions {
                now: Some(now),
                ..ValidateOptions::default()
            };
            let report = validate(&local, None, &options);
            assert!(
                !report
                    .findings
                    .iter()
                    .any(|f| f.rule == Rule::FutureEntryDate),
                "now {now} passes: {:?}",
                report.findings
            );
        }
    }

    #[test]
    fn future_entry_date_skips_without_a_clock() {
        let local = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file("- Update to 2.0", "- Initial package"),
            ),
        ]);
        let report = validate(&local, None, &ValidateOptions::default());
        assert!(
            !report
                .findings
                .iter()
                .any(|f| f.rule == Rule::FutureEntryDate),
            "no clock, no finding: {:?}",
            report.findings
        );
        assert!(
            report
                .skipped
                .iter()
                .any(|s| s.rule == Rule::FutureEntryDate && s.reason.contains("no clock supplied")),
            "the skip is recorded, never silent: {:?}",
            report.skipped
        );
    }

    #[test]
    fn entry_sequence_flags_the_duplicated_header_pair() {
        let local = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file(
                    "- Update to 2.0\n  * Wed May 27 2026 Jane Packager",
                    "- Initial package",
                ),
            ),
        ]);
        let report = validate(&local, None, &ValidateOptions::default());
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule == Rule::EntrySequence && f.message.contains("duplicated-header"))
        );
    }

    #[test]
    fn entry_sequence_flags_a_meego_style_old_header() {
        // A canonical entry prepended over a
        // Meego-style old entry (separator, but a header with no
        // ` - ` separator and no time). The prepend succeeds, but
        // the local-only validate run flags the file: entry-sequence
        // fires on the old header line, and nothing else fires —
        // the new entry is clean. The strictness is correct: the
        // source validator reads the line after every separator
        // the same way, so tolerating the old header here would
        // only move the refusal to the Factory submission.
        let sep = "-".repeat(67);
        let text = format!(
            "{sep}\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.0\n  * Fix a crash\n\n{sep}\nSat Apr 14 2007 Tobias Blomberg <t@example.com>\n\n- Initial package\n"
        );
        let local = snapshot(&[("foo.spec", SPEC), ("foo.changes", &text)]);
        let report = validate(&local, None, &ValidateOptions::default());
        let entry_sequence: Vec<_> = report
            .findings
            .iter()
            .filter(|f| f.rule == Rule::EntrySequence)
            .collect();
        assert_eq!(entry_sequence.len(), 1, "findings: {:?}", report.findings);
        assert_eq!(entry_sequence[0].file, "foo.changes");
        assert_eq!(entry_sequence[0].line, 8);
        assert!(
            entry_sequence[0]
                .message
                .contains("Sat Apr 14 2007 Tobias Blomberg")
        );
        // The refusal names the remedy: repair the header, do not
        // delete the entry.
        assert!(
            entry_sequence[0].message.contains("source validator")
                && entry_sequence[0].message.contains("repair this header"),
            "message: {}",
            entry_sequence[0].message
        );
        assert!(
            !report
                .findings
                .iter()
                .any(|f| f.rule == Rule::ChangesFileFormat),
            "findings: {:?}",
            report.findings
        );
        assert!(!report.passed());
    }

    #[test]
    fn repairing_a_meego_style_old_header_clears_entry_sequence() {
        // The svxlink remedy: the old header carries a time but no
        // ` - ` separator; adding the separator alone makes it
        // parse, and the whole file passes.
        let sep = "-".repeat(67);
        let text = format!(
            "{sep}\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.0\n  * Fix a crash\n\n{sep}\nSat Apr 14 10:00:00 UTC 2007 - Tobias Blomberg <t@example.com>\n\n- Initial package\n"
        );
        let local = snapshot(&[("foo.spec", SPEC), ("foo.changes", &text)]);
        let report = validate(&local, None, &ValidateOptions::default());
        assert!(report.passed(), "findings: {:?}", report.findings);
    }

    #[test]
    fn a_dateless_meego_header_needs_a_time_as_well() {
        // The dateless Meego header cannot be repaired by the
        // separator alone: with ` - ` added but no time it still
        // does not parse, so entry-sequence still fires. Supplying midnight UTC
        // with the separator clears it.
        let sep = "-".repeat(67);
        let unrepaired = format!(
            "{sep}\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.0\n  * Fix a crash\n\n{sep}\nSat Apr 14 2007 - Tobias Blomberg <t@example.com>\n\n- Initial package\n"
        );
        let local = snapshot(&[("foo.spec", SPEC), ("foo.changes", &unrepaired)]);
        let report = validate(&local, None, &ValidateOptions::default());
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule == Rule::EntrySequence),
            "findings: {:?}",
            report.findings
        );
        let repaired = unrepaired.replace(
            "Sat Apr 14 2007 - Tobias Blomberg",
            "Sat Apr 14 00:00:00 UTC 2007 - Tobias Blomberg",
        );
        let local = snapshot(&[("foo.spec", SPEC), ("foo.changes", &repaired)]);
        let report = validate(&local, None, &ValidateOptions::default());
        assert!(report.passed(), "findings: {:?}", report.findings);
    }

    #[test]
    fn separator_less_meego_history_is_refused_by_changes_file_format_not_entry_sequence() {
        // The pure Meego shape prepended over: the parser sees a
        // single entry (the new one) whose body is the whole old
        // file, so no old header exists for entry-sequence to fire on — but changes-file-format
        // lints the newest entry's body, and the old
        // `* Day Mon DD YYYY Name` lines are top-level `*` bullets
        // with no `-` above them. The gate still refuses; the remedy
        // is converting the old history to separated entries.
        let sep = "-".repeat(67);
        let old = "* Sat Apr 14 2007 Tobias Blomberg <t@example.com>\n- Old Meego change\n\n* Fri Apr 13 2007 Tobias Blomberg <t@example.com>\n- Older change\n";
        let text = format!(
            "{sep}\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.0\n\n{old}"
        );
        let local = snapshot(&[("foo.spec", SPEC), ("foo.changes", &text)]);
        let report = validate(&local, None, &ValidateOptions::default());
        assert!(
            !report
                .findings
                .iter()
                .any(|f| f.rule == Rule::EntrySequence),
            "findings: {:?}",
            report.findings
        );
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule == Rule::ChangesFileFormat
                    && f.message.contains("'*' bullet at the top level")),
            "findings: {:?}",
            report.findings
        );
        assert!(!report.passed());
    }

    #[test]
    fn changes_file_belongs_to_package_flags_a_changes_file_for_no_subpackage() {
        let local = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file("- Update to 2.0", "- Initial package"),
            ),
            (
                "foo-doc.changes",
                &changes_file("- Update to 2.0", "- Initial package"),
            ),
        ]);
        let report = validate(&local, None, &ValidateOptions::default());
        assert!(report
            .findings
            .iter()
            .any(|f| f.rule == Rule::ChangesFileBelongsToPackage && f.file == "foo-doc.changes"));
    }

    #[test]
    fn files_referenced_in_spec_flags_an_unreferenced_file() {
        let local = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file("- Update to 2.0", "- Initial package"),
            ),
            ("foo-2.0.tar.gz", "binary"),
            ("fix-crash.patch", "diff"),
            ("stray.txt", "nothing references me"),
        ]);
        let report = validate(&local, None, &ValidateOptions::default());
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule == Rule::FilesReferencedInSpec && f.file == "stray.txt")
        );
    }

    #[test]
    fn files_referenced_in_spec_exempts_the_service_archives() {
        // The npm `node_modules` service layout (devel:tools/codenomad):
        // the `.obscpio` archive and its `.obsinfo` metadata sit next
        // to the tarball the spec names, and the server source validator
        // skips both — so does this rule, along with the rest of the
        // validator's skip list.
        let local = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file("- Update to 2.0", "- Initial package"),
            ),
            ("foo-2.0.tar.gz", "binary"),
            ("fix-crash.patch", "diff"),
            ("node_modules.obscpio", "archive"),
            ("node_modules.obsinfo", "metadata"),
            ("foo.dsc", "debian"),
            ("foo.orig", "orig"),
            ("backup~", "backup"),
            ("PKGBUILD", "arch"),
            ("appimage.yml", "appimage"),
            ("debian.series", "series"),
            ("debian.foo.install", "install"),
        ]);
        let report = validate(&local, None, &ValidateOptions::default());
        assert!(
            !report
                .findings
                .iter()
                .any(|f| f.rule == Rule::FilesReferencedInSpec),
            "findings: {:?}",
            report.findings
        );
    }

    #[test]
    fn changes_file_format_flags_format_defects_in_the_newest_entry() {
        let sep = "-".repeat(67);
        // 66 dashes, no blank line after the header, a 70-char line,
        // a `+` bullet, and a bare prose line.
        let bad_sep = "-".repeat(66);
        let text = format!(
            "{bad_sep}\n{}\n- Update to 2.0, a very long line that runs past sixty-seven characters for sure\n  + third level\nbare prose\n\n{sep}\n{}\n\n- Initial package\n",
            header("Wed May 27 16:31:48 UTC 2026"),
            header("Tue May 26 10:00:00 UTC 2026"),
        );
        let local = snapshot(&[("foo.spec", SPEC), ("foo.changes", &text)]);
        let report = validate(&local, None, &ValidateOptions::default());
        let changes_file_format: Vec<&Finding> = report
            .findings
            .iter()
            .filter(|f| f.rule == Rule::ChangesFileFormat)
            .collect();
        assert!(
            changes_file_format
                .iter()
                .any(|f| f.message.contains("66 dashes"))
        );
        assert!(
            changes_file_format
                .iter()
                .any(|f| f.message.contains("blank line after"))
        );
        assert!(changes_file_format.iter().any(|f| f.message.contains("67")));
        assert!(
            changes_file_format
                .iter()
                .any(|f| f.message.contains("third-level"))
        );
        assert!(
            changes_file_format
                .iter()
                .any(|f| f.message.contains("neither bullet"))
        );
    }

    #[test]
    fn changes_file_format_flags_a_request_number_in_the_entry() {
        let local = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file(
                    "- Update to 2.0 (lands after sr#1385697)",
                    "- Initial package",
                ),
            ),
        ]);
        let report = validate(&local, None, &ValidateOptions::default());
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule == Rule::ChangesFileFormat && f.message.contains("submit request"))
        );
    }

    #[test]
    fn entry_needs_detail_does_not_fire_when_only_the_v_spelling_moved() {
        // Local `Version: v2.0` against target `Version: 2.0`:
        // the version did not move, so a bare update line in the
        // new entry needs no detail.
        let target = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file("- Update to 1.0", "- Initial package"),
            ),
        ]);
        let local_spec = SPEC.replace("Version:        2.0", "Version:        v2.0");
        let local = snapshot(&[
            ("foo.spec", &local_spec),
            ("foo.changes", &changes_file_with_newest("- Update to v2.0")),
        ]);
        let report = validate(&local, Some(&target), &ValidateOptions::default());
        assert!(
            !report
                .findings
                .iter()
                .any(|f| f.rule == Rule::EntryNeedsDetail),
            "findings: {:?}",
            report.findings
        );
    }

    #[test]
    fn entry_needs_detail_uses_the_generic_message_for_a_token_the_claim_check_rejects() {
        // `- Update to 2.0!junk` is an update line, but the token
        // is not a version the claim check reads — the message
        // must not call it version-named.
        let local = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file("- Update to 2.0!junk", "- Initial package"),
            ),
        ]);
        let report = validate(&local, None, &ValidateOptions::default());
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule == Rule::EntryNeedsDetail
                    && f.message.starts_with("bare update line"))
        );
        assert!(
            !report
                .findings
                .iter()
                .any(|f| f.rule == Rule::EntryNeedsDetail
                    && f.message.contains("bare 'Update to <version>'"))
        );
    }

    #[test]
    fn entry_needs_detail_flags_a_bare_update_when_news_exists() {
        let local = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file("- Update to 2.0", "- Initial package"),
            ),
        ]);
        let options = ValidateOptions {
            entries: 1,
            news_section: Some("## 2.0\n\n- Fix a crash\n"),
            ..Default::default()
        };
        let report = validate(&local, None, &options);
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule == Rule::EntryNeedsDetail && f.message.contains("bare 'Update"))
        );
    }

    #[test]
    fn entry_needs_detail_flags_a_bare_update_when_no_news_exists() {
        // No NEWS section: the author, not NEWS, decides there is
        // nothing to say — the bare update is still a finding, with
        // a message that does not claim upstream news exists.
        let local = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file("- Update to 2.0", "- Initial package"),
            ),
        ]);
        let report = validate(&local, None, &ValidateOptions::default());
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule == Rule::EntryNeedsDetail
                    && f.message.contains("bare 'Update")
                    && !f.message.contains("upstream news exists"))
        );
        assert!(
            !report
                .skipped
                .iter()
                .any(|s| s.rule == Rule::EntryNeedsDetail)
        );
    }

    #[test]
    #[allow(deprecated)]
    fn deprecated_option_fields_are_ignored() {
        // The published nine fields keep compiling as a full
        // struct literal, with no `..Default::default()`; the
        // deprecated ones change nothing — entry-needs-detail
        // reads `news_section`
        // alone, so the same input yields the same report whether
        // the fields are set or not.
        let local = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file("- Update to 2.0", "- Initial package"),
            ),
        ]);
        let baseline = validate(&local, None, &ValidateOptions::default());
        let with_fields = validate(
            &local,
            None,
            &ValidateOptions {
                entries: 1,
                news_section: None,
                releases: None,
                expected_author: None,
                now: None,
                downgrade_allowed: false,
                downgrade_deferred: false,
                tarball_present: true,
                news_lookup_failed: true,
            },
        );
        for report in [baseline, with_fields] {
            assert!(report
                .findings
                .iter()
                .any(|f| f.rule == Rule::EntryNeedsDetail && f.message.contains("bare 'Update")));
            assert!(
                !report
                    .skipped
                    .iter()
                    .any(|s| s.rule == Rule::EntryNeedsDetail)
            );
        }
    }

    #[test]
    #[allow(deprecated)]
    fn deprecated_bypass_option_field_bypasses_nothing() {
        // The recorded-override mechanism is the only bypass:
        // a history rewrite refuses with no override recorded
        // (there is no options field for it), and the
        // deprecated downgrade field keeps compiling but is
        // ignored, so a downgrade still refuses when only it
        // is set.
        let target = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &format!("{}\n", changes_file("- Update to 1.0", "- Initial package")),
            ),
        ]);
        let local = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file_with_newest("- Update to 2.0\n  * Fix a crash (boo#123456)"),
            ),
        ]);
        let report = validate(
            &local,
            Some(&target),
            &ValidateOptions {
                downgrade_allowed: true,
                ..ValidateOptions::default()
            },
        );
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule == Rule::ChangesFileFormat
                    && f.message.contains("history is not preserved")),
            "history rewrite refuses without a recorded override: {:?}",
            report.findings
        );
        let local = snapshot(&[
            ("foo.spec", &spec_with("1.1")),
            (
                "foo.changes",
                &changes_file_dated(LOCAL_HEADER, "- Update to 1.1", "- Initial package"),
            ),
        ]);
        let target = snapshot(&[
            ("foo.spec", &spec_with("1.2")),
            (
                "foo.changes",
                &changes_file_dated(TARGET_HEADER, "- Update to 1.2", "- Initial package"),
            ),
        ]);
        let report = validate(
            &local,
            Some(&target),
            &ValidateOptions {
                downgrade_allowed: true,
                ..ValidateOptions::default()
            },
        );
        assert!(
            !upstream_releases_findings(&report).is_empty(),
            "deprecated downgrade field bypasses nothing: {:?}",
            report.findings
        );
    }

    #[test]
    fn entry_needs_detail_passes_when_the_entry_states_no_visible_changes() {
        let local = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file(
                    "- Update to 2.0\n  * No user-visible changes",
                    "- Initial package",
                ),
            ),
        ]);
        let options = ValidateOptions {
            entries: 1,
            news_section: Some("## 2.0\n\n- Fix a crash\n"),
            ..Default::default()
        };
        let report = validate(&local, None, &options);
        assert!(
            !report
                .findings
                .iter()
                .any(|f| f.rule == Rule::EntryNeedsDetail)
        );
    }

    #[test]
    fn license_matches_spec_flags_a_license_the_spec_does_not_carry() {
        let local = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file(
                    "- Update to 2.0\n  * Change LICENSE: GPLv3 -> SEGV-1.1",
                    "- Initial package",
                ),
            ),
        ]);
        let report = validate(&local, None, &ValidateOptions::default());
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule == Rule::LicenseMatchesSpec && f.message.contains("SEGV-1.1"))
        );
        // GPLv3 normalises to GPL-3.0, which the spec carries.
        assert!(
            !report
                .findings
                .iter()
                .any(|f| f.rule == Rule::LicenseMatchesSpec && f.message.contains("GPL-3.0,"))
        );
    }

    #[test]
    fn bug_references_flags_bnc_incomplete_cve_and_bare_cve_claims() {
        let local = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file(
                    "- Update to 2.0\n  * Fix a crash (bnc#123456)\n  * Security fixes, see CVE-2026\n  * Fixes CVEs",
                    "- Initial package",
                ),
            ),
        ]);
        let report = validate(&local, None, &ValidateOptions::default());
        let bug_references: Vec<&Finding> = report
            .findings
            .iter()
            .filter(|f| f.rule == Rule::BugReferences)
            .collect();
        assert!(bug_references.iter().any(|f| f.message.contains("bnc#")));
        assert!(
            bug_references
                .iter()
                .any(|f| f.message.contains("incomplete CVE"))
        );
        assert!(
            bug_references
                .iter()
                .any(|f| f.message.contains("without a full CVE id"))
        );
    }

    #[test]
    fn bug_references_reports_one_incomplete_cve_id_once() {
        let local = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file("- Update to 2.0\n- Fix CVE-2026-12", "- Initial package"),
            ),
        ]);
        let report = validate(&local, None, &ValidateOptions::default());
        let bug_references: Vec<&Finding> = report
            .findings
            .iter()
            .filter(|f| f.rule == Rule::BugReferences)
            .collect();
        assert_eq!(bug_references.len(), 1, "findings: {:?}", report.findings);
        assert!(bug_references[0].message.contains("incomplete CVE"));
    }

    #[test]
    fn bug_references_flags_a_cve_named_as_not_fixed() {
        let local = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file(
                    "- Update to 2.0\n  * CVE-2026-12345 is not fixed yet, tracked separately",
                    "- Initial package",
                ),
            ),
        ]);
        let report = validate(&local, None, &ValidateOptions::default());
        assert!(report.findings.iter().any(
            |f| f.rule == Rule::BugReferences && f.message.contains("not fixed / not affected")
        ));
    }

    /// The expected CVE/bug sets for the completeness tests: parsed
    /// the way the CLI parses `--expect-cve` / `--expect-bug`.
    fn expected_sets(cves: &[&str], bugs: &[&str]) -> (BTreeSet<String>, BTreeSet<String>) {
        (
            cves.iter().map(|id| (*id).to_string()).collect(),
            bugs.iter()
                .map(|bug| parse_expected_bug_ref(bug).unwrap())
                .collect(),
        )
    }

    #[test]
    fn expected_cves_pass_when_the_new_entry_names_each_cve() {
        let local = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file(
                    "- Update to 2.0\n  * Fix a heap overflow (CVE-2026-12345, boo#1234567)",
                    "- Initial package",
                ),
            ),
        ]);
        let (cves, bugs) = expected_sets(&["CVE-2026-12345"], &["boo#1234567"]);
        let expected = ExpectedRefs {
            cves: Some(&cves),
            bugs: Some(&bugs),
        };
        let report =
            validate_with_expected_refs(&local, None, &ValidateOptions::default(), &expected);
        assert!(
            report
                .findings
                .iter()
                .all(|f| f.rule != Rule::BugReferences),
            "findings: {:?}",
            report.findings
        );
    }

    #[test]
    fn expected_cves_flag_each_missing_cve() {
        let local = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file(
                    "- Update to 2.0\n  * Fix a heap overflow (CVE-2026-12345)",
                    "- Initial package",
                ),
            ),
        ]);
        let (cves, _) = expected_sets(&["CVE-2026-12345", "CVE-2026-99999"], &[]);
        let expected = ExpectedRefs {
            cves: Some(&cves),
            ..Default::default()
        };
        let report =
            validate_with_expected_refs(&local, None, &ValidateOptions::default(), &expected);
        let missing: Vec<&Finding> = report
            .findings
            .iter()
            .filter(|f| {
                f.rule == Rule::BugReferences && f.message.contains("do not mention expected")
            })
            .collect();
        assert_eq!(missing.len(), 1, "findings: {:?}", report.findings);
        assert!(missing[0].message.contains("CVE-2026-99999"));
        // The finding sits on the newest entry's header line.
        assert_eq!(missing[0].line, 2);
        assert_eq!(missing[0].file, "foo.changes");
    }

    #[test]
    fn expected_bugs_flag_each_missing_bug_ref() {
        let local = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file(
                    "- Update to 2.0\n  * Fix a crash (boo#1234567)",
                    "- Initial package",
                ),
            ),
        ]);
        let (_, bugs) = expected_sets(&[], &["boo#1234567", "bsc#7654321", "gh#123"]);
        let expected = ExpectedRefs {
            bugs: Some(&bugs),
            ..Default::default()
        };
        let report =
            validate_with_expected_refs(&local, None, &ValidateOptions::default(), &expected);
        let missing: Vec<&Finding> = report
            .findings
            .iter()
            .filter(|f| {
                f.rule == Rule::BugReferences && f.message.contains("do not mention expected")
            })
            .collect();
        assert_eq!(missing.len(), 2, "findings: {:?}", report.findings);
        assert!(missing.iter().any(|f| f.message.contains("bsc#7654321")));
        assert!(missing.iter().any(|f| f.message.contains("gh#123")));
    }

    #[test]
    fn expected_cve_does_not_match_a_longer_cve_number() {
        // CVE-2026-123456 names a different CVE than CVE-2026-12345.
        let local = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file(
                    "- Update to 2.0\n  * Fix a heap overflow (CVE-2026-123456)",
                    "- Initial package",
                ),
            ),
        ]);
        let (cves, _) = expected_sets(&["CVE-2026-12345"], &[]);
        let expected = ExpectedRefs {
            cves: Some(&cves),
            ..Default::default()
        };
        let report =
            validate_with_expected_refs(&local, None, &ValidateOptions::default(), &expected);
        assert!(report.findings.iter().any(|f| f.rule == Rule::BugReferences
            && f.message.contains("do not mention expected CVE-2026-12345")));
    }

    #[test]
    fn expected_cve_does_not_match_inside_a_longer_token() {
        // XCVE-2026-12345 is a longer token, not the CVE id — even
        // though the format half reads a full id out of it.
        let local = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file(
                    "- Update to 2.0\n  * Fix XCVE-2026-12345",
                    "- Initial package",
                ),
            ),
        ]);
        let (cves, _) = expected_sets(&["CVE-2026-12345"], &[]);
        let expected = ExpectedRefs {
            cves: Some(&cves),
            ..Default::default()
        };
        let report =
            validate_with_expected_refs(&local, None, &ValidateOptions::default(), &expected);
        assert!(report.findings.iter().any(|f| f.rule == Rule::BugReferences
            && f.message.contains("do not mention expected CVE-2026-12345")));
    }

    #[test]
    fn expected_bug_does_not_match_a_longer_bug_number() {
        // boo#1234 is a different bug than boo#123.
        let local = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file(
                    "- Update to 2.0\n  * Fix a crash (boo#1234)",
                    "- Initial package",
                ),
            ),
        ]);
        let (_, bugs) = expected_sets(&[], &["boo#123"]);
        let expected = ExpectedRefs {
            bugs: Some(&bugs),
            ..Default::default()
        };
        let report =
            validate_with_expected_refs(&local, None, &ValidateOptions::default(), &expected);
        assert!(report.findings.iter().any(|f| f.rule == Rule::BugReferences
            && f.message.contains("do not mention expected boo#123")));
    }

    #[test]
    fn expected_cve_does_not_match_a_letter_suffixed_cve() {
        // CVE-2026-12345a is a longer token, not CVE-2026-12345 —
        // the trailing boundary is alphanumeric, matching
        // changelog_names_cve.
        let local = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file(
                    "- Update to 2.0\n  * Fix a heap overflow (CVE-2026-12345a)",
                    "- Initial package",
                ),
            ),
        ]);
        let (cves, _) = expected_sets(&["CVE-2026-12345"], &[]);
        let expected = ExpectedRefs {
            cves: Some(&cves),
            ..Default::default()
        };
        let report =
            validate_with_expected_refs(&local, None, &ValidateOptions::default(), &expected);
        assert!(report.findings.iter().any(|f| f.rule == Rule::BugReferences
            && f.message.contains("do not mention expected CVE-2026-12345")));
    }

    #[test]
    fn expected_bug_does_not_match_a_letter_suffixed_bug_ref() {
        // boo#123a and gh#123x are longer tokens, not boo#123 / gh#123.
        let local = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file(
                    "- Update to 2.0\n  * Fix a crash (boo#123a, gh#123x)",
                    "- Initial package",
                ),
            ),
        ]);
        let (_, bugs) = expected_sets(&[], &["boo#123", "gh#123"]);
        let expected = ExpectedRefs {
            bugs: Some(&bugs),
            ..Default::default()
        };
        let report =
            validate_with_expected_refs(&local, None, &ValidateOptions::default(), &expected);
        let missing: Vec<&Finding> = report
            .findings
            .iter()
            .filter(|f| {
                f.rule == Rule::BugReferences && f.message.contains("do not mention expected")
            })
            .collect();
        assert_eq!(missing.len(), 2, "findings: {:?}", report.findings);
        assert!(missing.iter().any(|f| f.message.contains("boo#123")));
        assert!(missing.iter().any(|f| f.message.contains("gh#123")));
    }

    #[test]
    fn expected_cve_does_not_match_a_letter_suffixed_cve_in_an_older_entry() {
        // The suffixed CVE lives in the second-newest entry: with
        // entries: 2 it still does not count — the format half's
        // partial-id flag only covers the newest entry.
        let local = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file("- Update to 2.0", "- Fix the overflow (CVE-2026-12345a)"),
            ),
        ]);
        let (cves, _) = expected_sets(&["CVE-2026-12345"], &[]);
        let expected = ExpectedRefs {
            cves: Some(&cves),
            ..Default::default()
        };
        let report = validate_with_expected_refs(
            &local,
            None,
            &ValidateOptions {
                entries: 2,
                ..Default::default()
            },
            &expected,
        );
        assert!(report.findings.iter().any(|f| f.rule == Rule::BugReferences
            && f.message.contains("do not mention expected CVE-2026-12345")));
    }

    #[test]
    fn expected_bug_does_not_match_a_letter_suffixed_bug_ref_in_an_older_entry() {
        // boo#1234567a in the second-newest entry is a longer token,
        // not boo#1234567.
        let local = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file("- Update to 2.0", "- Fix a crash (boo#1234567a)"),
            ),
        ]);
        let (_, bugs) = expected_sets(&[], &["boo#1234567"]);
        let expected = ExpectedRefs {
            bugs: Some(&bugs),
            ..Default::default()
        };
        let report = validate_with_expected_refs(
            &local,
            None,
            &ValidateOptions {
                entries: 2,
                ..Default::default()
            },
            &expected,
        );
        assert!(report.findings.iter().any(|f| f.rule == Rule::BugReferences
            && f.message.contains("do not mention expected boo#1234567")));
    }

    #[test]
    fn expected_cve_matches_case_insensitively() {
        let local = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file(
                    "- Update to 2.0\n  * Fix a heap overflow (cve-2026-12345)",
                    "- Initial package",
                ),
            ),
        ]);
        let (cves, _) = expected_sets(&["CVE-2026-12345"], &[]);
        let expected = ExpectedRefs {
            cves: Some(&cves),
            ..Default::default()
        };
        let report =
            validate_with_expected_refs(&local, None, &ValidateOptions::default(), &expected);
        assert!(
            report
                .findings
                .iter()
                .all(|f| f.rule != Rule::BugReferences),
            "findings: {:?}",
            report.findings
        );
    }

    #[test]
    fn expected_refs_are_checked_across_the_newest_entries() {
        // The CVE lives in the second-newest entry: with entries: 2
        // it counts; with the default 1 it does not.
        let local = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file("- Update to 2.0", "- Fix the overflow (CVE-2026-12345)"),
            ),
        ]);
        let (cves, _) = expected_sets(&["CVE-2026-12345"], &[]);
        let expected = ExpectedRefs {
            cves: Some(&cves),
            ..Default::default()
        };
        let report_two = validate_with_expected_refs(
            &local,
            None,
            &ValidateOptions {
                entries: 2,
                ..Default::default()
            },
            &expected,
        );
        assert!(
            report_two
                .findings
                .iter()
                .all(|f| !f.message.contains("do not mention expected")),
            "findings: {:?}",
            report_two.findings
        );
        let report_one =
            validate_with_expected_refs(&local, None, &ValidateOptions::default(), &expected);
        assert!(
            report_one
                .findings
                .iter()
                .any(|f| f.rule == Rule::BugReferences
                    && f.message.contains("do not mention expected CVE-2026-12345"))
        );
    }

    #[test]
    fn expected_cve_in_frozen_history_does_not_satisfy_a_submission() {
        // The CVE lives in the target's newest entry; the local
        // submission adds one entry that never mentions it. Under
        // --submission with entries: 2 the frozen entry must not
        // satisfy the check — only the submission's own entries count.
        let sep = "-".repeat(67);
        let target_changes = format!(
            "{sep}\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.0\n  * Fix a heap overflow (CVE-2026-12345)\n\n{sep}\nTue May 26 10:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n- Initial package\n"
        );
        let local_changes = format!(
            "{sep}\nTue Jun  2 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.1\n\n{target_changes}"
        );
        let target = snapshot(&[("foo.spec", SPEC), ("foo.changes", &target_changes)]);
        let local = snapshot(&[("foo.spec", SPEC), ("foo.changes", &local_changes)]);
        let (cves, _) = expected_sets(&["CVE-2026-12345"], &[]);
        let options = ValidateOptions {
            entries: 2,
            ..Default::default()
        };
        let expected = ExpectedRefs {
            cves: Some(&cves),
            ..Default::default()
        };
        let submitted = validate_prepared(
            PreparedValidation::new(&local, Some(&target)),
            &options,
            &expected,
            true,
        );
        assert!(
            submitted
                .findings
                .iter()
                .any(|f| f.rule == Rule::BugReferences
                    && f.message.contains("do not mention expected CVE-2026-12345"))
        );
        // Control: the same pair without --submission searches the
        // newest two local entries, where the CVE sits — no finding.
        let local_only = validate_with_expected_refs(&local, Some(&target), &options, &expected);
        assert!(
            local_only
                .findings
                .iter()
                .all(|f| !f.message.contains("do not mention expected")),
            "findings: {:?}",
            local_only.findings
        );
    }

    #[test]
    fn expected_cve_in_the_submissions_own_entry_satisfies_it() {
        // The local submission adds an entry that mentions the CVE:
        // under --submission with entries: 2 there is no finding.
        let sep = "-".repeat(67);
        let target_changes = format!(
            "{sep}\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.0\n\n{sep}\nTue May 26 10:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n- Initial package\n"
        );
        let local_changes = format!(
            "{sep}\nTue Jun  2 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.1\n  * Fix a heap overflow (CVE-2026-12345)\n\n{target_changes}"
        );
        let target = snapshot(&[("foo.spec", SPEC), ("foo.changes", &target_changes)]);
        let local = snapshot(&[("foo.spec", SPEC), ("foo.changes", &local_changes)]);
        let (cves, _) = expected_sets(&["CVE-2026-12345"], &[]);
        let expected = ExpectedRefs {
            cves: Some(&cves),
            ..Default::default()
        };
        let submitted = validate_prepared(
            PreparedValidation::new(&local, Some(&target)),
            &ValidateOptions {
                entries: 2,
                ..Default::default()
            },
            &expected,
            true,
        );
        assert!(
            submitted
                .findings
                .iter()
                .all(|f| !f.message.contains("do not mention expected")),
            "findings: {:?}",
            submitted.findings
        );
    }

    #[test]
    fn expected_cve_in_a_header_corrected_entry_does_not_satisfy_a_submission() {
        // Target [A, B] with the CVE only in A. The submission
        // corrects A's header (one second later) and adds nothing:
        // with zero growth no entry is searched, so the CVE must
        // still be reported missing — the edited entry must not
        // supply the citation, whatever older-entries-unchanged
        // says about the edit.
        let sep = "-".repeat(67);
        let target_changes = format!(
            "{sep}\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.0\n  * Fix a heap overflow (CVE-2026-12345)\n\n{sep}\nTue May 26 10:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n- Initial package\n"
        );
        let local_changes = target_changes.replace(
            "Wed May 27 16:31:48 UTC 2026",
            "Wed May 27 16:31:49 UTC 2026",
        );
        let target = snapshot(&[("foo.spec", SPEC), ("foo.changes", &target_changes)]);
        let local = snapshot(&[("foo.spec", SPEC), ("foo.changes", &local_changes)]);
        let (cves, _) = expected_sets(&["CVE-2026-12345"], &[]);
        let expected = ExpectedRefs {
            cves: Some(&cves),
            ..Default::default()
        };
        let submitted = validate_prepared(
            PreparedValidation::new(&local, Some(&target)),
            &ValidateOptions {
                entries: 2,
                ..Default::default()
            },
            &expected,
            true,
        );
        assert!(
            submitted
                .findings
                .iter()
                .any(|f| f.rule == Rule::BugReferences
                    && f.message.contains("do not mention expected CVE-2026-12345")),
            "findings: {:?}",
            submitted.findings
        );
    }

    #[test]
    fn expected_cve_in_a_header_corrected_entry_does_not_satisfy_a_submission_with_a_new_entry() {
        // [new, corrected A, B] where new omits the CVE: the
        // searched prefix is bounded by the one demonstrated
        // addition, so only the new entry is searched and the CVE
        // in the corrected A must still be reported missing.
        let sep = "-".repeat(67);
        let target_changes = format!(
            "{sep}\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.0\n  * Fix a heap overflow (CVE-2026-12345)\n\n{sep}\nTue May 26 10:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n- Initial package\n"
        );
        let corrected_a = target_changes.replace(
            "Wed May 27 16:31:48 UTC 2026",
            "Wed May 27 16:31:49 UTC 2026",
        );
        let local_changes = format!(
            "{sep}\nTue Jun  2 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.1\n\n{corrected_a}"
        );
        let target = snapshot(&[("foo.spec", SPEC), ("foo.changes", &target_changes)]);
        let local = snapshot(&[("foo.spec", SPEC), ("foo.changes", &local_changes)]);
        let (cves, _) = expected_sets(&["CVE-2026-12345"], &[]);
        let expected = ExpectedRefs {
            cves: Some(&cves),
            ..Default::default()
        };
        let submitted = validate_prepared(
            PreparedValidation::new(&local, Some(&target)),
            &ValidateOptions {
                entries: 2,
                ..Default::default()
            },
            &expected,
            true,
        );
        assert!(
            submitted
                .findings
                .iter()
                .any(|f| f.rule == Rule::BugReferences
                    && f.message.contains("do not mention expected CVE-2026-12345")),
            "findings: {:?}",
            submitted.findings
        );
    }

    #[test]
    fn expected_cve_in_the_new_entry_satisfies_a_submission_despite_a_header_correction() {
        // Control for the bound: [new, corrected A, B] where the
        // new entry cites the CVE — the one demonstrated addition
        // satisfies the check, so there is no finding.
        let sep = "-".repeat(67);
        let target_changes = format!(
            "{sep}\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.0\n  * Fix a heap overflow (CVE-2026-12345)\n\n{sep}\nTue May 26 10:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n- Initial package\n"
        );
        let corrected_a = target_changes.replace(
            "Wed May 27 16:31:48 UTC 2026",
            "Wed May 27 16:31:49 UTC 2026",
        );
        let local_changes = format!(
            "{sep}\nTue Jun  2 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.1\n  * Fix a heap overflow (CVE-2026-12345)\n\n{corrected_a}"
        );
        let target = snapshot(&[("foo.spec", SPEC), ("foo.changes", &target_changes)]);
        let local = snapshot(&[("foo.spec", SPEC), ("foo.changes", &local_changes)]);
        let (cves, _) = expected_sets(&["CVE-2026-12345"], &[]);
        let expected = ExpectedRefs {
            cves: Some(&cves),
            ..Default::default()
        };
        let submitted = validate_prepared(
            PreparedValidation::new(&local, Some(&target)),
            &ValidateOptions {
                entries: 2,
                ..Default::default()
            },
            &expected,
            true,
        );
        assert!(
            submitted
                .findings
                .iter()
                .all(|f| !f.message.contains("do not mention expected")),
            "findings: {:?}",
            submitted.findings
        );
    }

    #[test]
    fn expected_cve_counts_anywhere_in_a_new_changes_file() {
        // The target has no copy of the file: the whole local file
        // is the submission, so a CVE in its second-newest entry
        // counts even with entries: 1.
        let target = snapshot(&[("foo.spec", SPEC)]);
        let local = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file("- Update to 2.0", "- Fix the overflow (CVE-2026-12345)"),
            ),
        ]);
        let (cves, _) = expected_sets(&["CVE-2026-12345"], &[]);
        let expected = ExpectedRefs {
            cves: Some(&cves),
            ..Default::default()
        };
        let submitted = validate_prepared(
            PreparedValidation::new(&local, Some(&target)),
            &ValidateOptions {
                entries: 1,
                ..Default::default()
            },
            &expected,
            true,
        );
        assert!(
            submitted
                .findings
                .iter()
                .all(|f| !f.message.contains("do not mention expected")),
            "findings: {:?}",
            submitted.findings
        );
    }

    #[test]
    fn expected_cve_in_any_changes_file_satisfies_the_package() {
        // Two .changes files: foo's new entry cites the CVE, bar's
        // does not. The expected set is per package, so the union of
        // the new entries satisfies it — no finding on either file.
        let bar_spec = SPEC.replace("foo", "bar");
        let local = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file(
                    "- Update to 2.0\n  * Fix a heap overflow (CVE-2026-12345)",
                    "- Initial package",
                ),
            ),
            ("bar.spec", &bar_spec),
            (
                "bar.changes",
                &changes_file("- Update to 2.0", "- Initial package"),
            ),
        ]);
        let (cves, _) = expected_sets(&["CVE-2026-12345"], &[]);
        let expected = ExpectedRefs {
            cves: Some(&cves),
            ..Default::default()
        };
        let report =
            validate_with_expected_refs(&local, None, &ValidateOptions::default(), &expected);
        assert!(
            report
                .findings
                .iter()
                .all(|f| !f.message.contains("do not mention expected")),
            "findings: {:?}",
            report.findings
        );
    }

    #[test]
    fn expected_cve_missing_from_all_changes_files_is_flagged_once() {
        // Neither file cites the CVE: exactly one finding, on the
        // first file in sorted order — not one per file.
        let bar_spec = SPEC.replace("foo", "bar");
        let local = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file("- Update to 2.0", "- Initial package"),
            ),
            ("bar.spec", &bar_spec),
            (
                "bar.changes",
                &changes_file("- Update to 2.0", "- Initial package"),
            ),
        ]);
        let (cves, _) = expected_sets(&["CVE-2026-12345"], &[]);
        let expected = ExpectedRefs {
            cves: Some(&cves),
            ..Default::default()
        };
        let report =
            validate_with_expected_refs(&local, None, &ValidateOptions::default(), &expected);
        let missing: Vec<&Finding> = report
            .findings
            .iter()
            .filter(|f| {
                f.rule == Rule::BugReferences && f.message.contains("do not mention expected")
            })
            .collect();
        assert_eq!(missing.len(), 1, "findings: {:?}", report.findings);
        assert_eq!(missing[0].file, "bar.changes");
        assert_eq!(missing[0].line, 2);
    }

    #[test]
    fn expected_cve_in_any_added_entry_satisfies_a_submission() {
        // Two files under --submission: only foo's added entry cites
        // the CVE, bar's does not — the union still satisfies it.
        let bar_spec = SPEC.replace("foo", "bar");
        let target = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file("- Update to 2.0", "- Initial package"),
            ),
            ("bar.spec", &bar_spec),
            (
                "bar.changes",
                &changes_file("- Update to 2.0", "- Initial package"),
            ),
        ]);
        let local = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file_with_newest(
                    "- Update to 2.1\n  * Fix a heap overflow (CVE-2026-12345)",
                ),
            ),
            ("bar.spec", &bar_spec),
            ("bar.changes", &changes_file_with_newest("- Update to 2.1")),
        ]);
        let (cves, _) = expected_sets(&["CVE-2026-12345"], &[]);
        let expected = ExpectedRefs {
            cves: Some(&cves),
            ..Default::default()
        };
        let submitted = validate_prepared(
            PreparedValidation::new(&local, Some(&target)),
            &ValidateOptions {
                entries: 2,
                ..Default::default()
            },
            &expected,
            true,
        );
        assert!(
            submitted
                .findings
                .iter()
                .all(|f| !f.message.contains("do not mention expected")),
            "findings: {:?}",
            submitted.findings
        );
    }

    #[test]
    fn expected_cve_missing_from_a_submission_is_flagged_once() {
        // Neither added entry cites the CVE: one finding, on the
        // first contributing file — and the submission scoping keeps
        // it, since that file's newest entry is an added one.
        let bar_spec = SPEC.replace("foo", "bar");
        let target = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file("- Update to 2.0", "- Initial package"),
            ),
            ("bar.spec", &bar_spec),
            (
                "bar.changes",
                &changes_file("- Update to 2.0", "- Initial package"),
            ),
        ]);
        let local = snapshot(&[
            ("foo.spec", SPEC),
            ("foo.changes", &changes_file_with_newest("- Update to 2.1")),
            ("bar.spec", &bar_spec),
            ("bar.changes", &changes_file_with_newest("- Update to 2.1")),
        ]);
        let (cves, _) = expected_sets(&["CVE-2026-12345"], &[]);
        let expected = ExpectedRefs {
            cves: Some(&cves),
            ..Default::default()
        };
        let submitted = validate_prepared(
            PreparedValidation::new(&local, Some(&target)),
            &ValidateOptions {
                entries: 2,
                ..Default::default()
            },
            &expected,
            true,
        );
        let missing: Vec<&Finding> = submitted
            .findings
            .iter()
            .filter(|f| {
                f.rule == Rule::BugReferences && f.message.contains("do not mention expected")
            })
            .collect();
        assert_eq!(missing.len(), 1, "findings: {:?}", submitted.findings);
        assert_eq!(missing[0].file, "bar.changes");
        assert_eq!(missing[0].line, 2);
    }

    #[test]
    fn expected_cve_in_an_edited_old_entry_does_not_satisfy_a_submission() {
        // The reviewer's case: the submission adds one entry that
        // never mentions the CVE, and the only citation sits in an
        // old entry edited to carry it. The citation is frozen
        // history — only the submission's own entries count, so the
        // CVE is still missing. (The edit itself is a separate
        // changes-file-format finding; it does not report the
        // missing id.)
        let sep = "-".repeat(67);
        let target_changes = format!(
            "{sep}\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.0\n\n{sep}\nTue May 26 10:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n- Initial package\n"
        );
        let local_changes = format!(
            "{sep}\nTue Jun  2 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.1\n\n{sep}\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.0\n  * Fix a heap overflow (CVE-2026-12345)\n\n{sep}\nTue May 26 10:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n- Initial package\n"
        );
        let target = snapshot(&[("foo.spec", SPEC), ("foo.changes", &target_changes)]);
        let local = snapshot(&[("foo.spec", SPEC), ("foo.changes", &local_changes)]);
        let (cves, _) = expected_sets(&["CVE-2026-12345"], &[]);
        let expected = ExpectedRefs {
            cves: Some(&cves),
            ..Default::default()
        };
        let submitted = validate_prepared(
            PreparedValidation::new(&local, Some(&target)),
            &ValidateOptions {
                entries: 2,
                ..Default::default()
            },
            &expected,
            true,
        );
        let missing: Vec<&Finding> = submitted
            .findings
            .iter()
            .filter(|f| {
                f.rule == Rule::BugReferences && f.message.contains("do not mention expected")
            })
            .collect();
        assert_eq!(missing.len(), 1, "findings: {:?}", submitted.findings);
        assert!(missing[0].message.contains("CVE-2026-12345"));
        // The finding sits on the new entry's header line, not the
        // edited old entry's.
        assert_eq!(missing[0].line, 2);
        assert_eq!(missing[0].file, "foo.changes");
    }

    #[test]
    fn expected_cve_in_the_oldest_edited_entry_does_not_satisfy_a_submission() {
        // Same shape with the edit at the oldest entry: the suffix
        // match breaks at the bottom and widens the search to the
        // whole file, so the old citation satisfies the check until
        // the search is restricted to added entries.
        let sep = "-".repeat(67);
        let target_changes = format!(
            "{sep}\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.0\n\n{sep}\nTue May 26 10:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n- Initial package\n"
        );
        let local_changes = format!(
            "{sep}\nTue Jun  2 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.1\n\n{sep}\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.0\n\n{sep}\nTue May 26 10:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n- Initial package\n  * Fix a heap overflow (CVE-2026-12345)\n"
        );
        let target = snapshot(&[("foo.spec", SPEC), ("foo.changes", &target_changes)]);
        let local = snapshot(&[("foo.spec", SPEC), ("foo.changes", &local_changes)]);
        let (cves, _) = expected_sets(&["CVE-2026-12345"], &[]);
        let expected = ExpectedRefs {
            cves: Some(&cves),
            ..Default::default()
        };
        let submitted = validate_prepared(
            PreparedValidation::new(&local, Some(&target)),
            &ValidateOptions {
                entries: 2,
                ..Default::default()
            },
            &expected,
            true,
        );
        let missing: Vec<&Finding> = submitted
            .findings
            .iter()
            .filter(|f| {
                f.rule == Rule::BugReferences && f.message.contains("do not mention expected")
            })
            .collect();
        assert_eq!(missing.len(), 1, "findings: {:?}", submitted.findings);
        assert!(missing[0].message.contains("CVE-2026-12345"));
        assert_eq!(missing[0].line, 2);
        assert_eq!(missing[0].file, "foo.changes");
    }

    #[test]
    fn expected_cve_in_the_second_added_entry_satisfies_a_submission_that_removes_one() {
        // The submission adds two entries and drops the target's
        // newest: the net growth is one, but both added entries
        // count — a citation in the second one satisfies the check.
        let sep = "-".repeat(67);
        let target_changes = format!(
            "{sep}\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.0\n\n{sep}\nTue May 26 10:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n- Initial package\n"
        );
        let local_changes = format!(
            "{sep}\nWed Jun  3 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.2\n\n{sep}\nTue Jun  2 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.1\n  * Fix a heap overflow (CVE-2026-12345)\n\n{sep}\nTue May 26 10:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n- Initial package\n"
        );
        let target = snapshot(&[("foo.spec", SPEC), ("foo.changes", &target_changes)]);
        let local = snapshot(&[("foo.spec", SPEC), ("foo.changes", &local_changes)]);
        let (cves, _) = expected_sets(&["CVE-2026-12345"], &[]);
        let expected = ExpectedRefs {
            cves: Some(&cves),
            ..Default::default()
        };
        let submitted = validate_prepared(
            PreparedValidation::new(&local, Some(&target)),
            &ValidateOptions {
                entries: 2,
                ..Default::default()
            },
            &expected,
            true,
        );
        assert!(
            submitted
                .findings
                .iter()
                .all(|f| !f.message.contains("do not mention expected")),
            "findings: {:?}",
            submitted.findings
        );
    }

    #[test]
    fn expected_cve_in_the_second_added_entry_satisfies_a_submission_that_removes_the_last_target_entry()
     {
        // The last-target-entry case of the two-additions /
        // one-removal regression: the target holds a single entry
        // and the submission replaces it with two new entries, so
        // no header survives. The net growth is one, but both
        // added entries count — a citation in the second one
        // satisfies the check, exactly as when an unchanged older
        // entry survives to bound the prefix.
        let sep = "-".repeat(67);
        let target_changes = format!(
            "{sep}\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.0\n"
        );
        let local_changes = format!(
            "{sep}\nWed Jun  3 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.2\n\n{sep}\nTue Jun  2 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.1\n  * Fix a heap overflow (CVE-2026-12345)\n"
        );
        let target = snapshot(&[("foo.spec", SPEC), ("foo.changes", &target_changes)]);
        let local = snapshot(&[("foo.spec", SPEC), ("foo.changes", &local_changes)]);
        let (cves, _) = expected_sets(&["CVE-2026-12345"], &[]);
        let expected = ExpectedRefs {
            cves: Some(&cves),
            ..Default::default()
        };
        let submitted = validate_prepared(
            PreparedValidation::new(&local, Some(&target)),
            &ValidateOptions {
                entries: 2,
                ..Default::default()
            },
            &expected,
            true,
        );
        assert!(
            submitted
                .findings
                .iter()
                .all(|f| !f.message.contains("do not mention expected")),
            "findings: {:?}",
            submitted.findings
        );
    }

    #[test]
    fn expected_cve_in_a_reheaded_last_target_entry_does_not_satisfy_a_submission() {
        // Adversarial counterpart: the target's single entry
        // carries the CVE, and the submission re-heads it (one
        // second later) alongside two genuinely new entries that
        // never mention it. The re-headed entry's body still
        // matches the target's, so reconciliation drops it and the
        // CVE is still reported missing — a re-headed old entry
        // cannot supply the citation even when no header survives.
        let sep = "-".repeat(67);
        let target_changes = format!(
            "{sep}\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.0\n  * Fix a heap overflow (CVE-2026-12345)\n"
        );
        let local_changes = format!(
            "{sep}\nWed Jun  3 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.2\n\n{sep}\nTue Jun  2 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.1\n\n{sep}\nWed May 27 16:31:49 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.0\n  * Fix a heap overflow (CVE-2026-12345)\n"
        );
        let target = snapshot(&[("foo.spec", SPEC), ("foo.changes", &target_changes)]);
        let local = snapshot(&[("foo.spec", SPEC), ("foo.changes", &local_changes)]);
        let (cves, _) = expected_sets(&["CVE-2026-12345"], &[]);
        let expected = ExpectedRefs {
            cves: Some(&cves),
            ..Default::default()
        };
        let submitted = validate_prepared(
            PreparedValidation::new(&local, Some(&target)),
            &ValidateOptions {
                entries: 2,
                ..Default::default()
            },
            &expected,
            true,
        );
        assert!(
            submitted
                .findings
                .iter()
                .any(|f| f.rule == Rule::BugReferences
                    && f.message.contains("do not mention expected CVE-2026-12345")),
            "findings: {:?}",
            submitted.findings
        );
    }

    #[test]
    fn expected_cve_duplicate_bodies_do_not_shield_a_reheaded_old_entry() {
        // Target [A(CVE), B]; the submission re-heads A (one
        // second later) and adds two entries X and Y whose bodies
        // are both identical to B's — and the duplicates predate
        // the re-headed entry, so it sits above them. The growth
        // is one, but one target entry explains at most one
        // dropped candidate: the old bottom-most-first drop took
        // Y then X on B's account and kept the re-headed A, which
        // then supplied the citation. The CVE must still be
        // reported missing.
        let sep = "-".repeat(67);
        let target_changes = format!(
            "{sep}\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.0\n  * Fix a heap overflow (CVE-2026-12345)\n\n{sep}\nTue May 26 10:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n- Initial package\n"
        );
        let local_changes = format!(
            "{sep}\nWed May 27 16:31:49 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.0\n  * Fix a heap overflow (CVE-2026-12345)\n\n{sep}\nMon May 25 10:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n- Initial package\n\n{sep}\nSun May 24 10:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n- Initial package\n"
        );
        let target = snapshot(&[("foo.spec", SPEC), ("foo.changes", &target_changes)]);
        let local = snapshot(&[("foo.spec", SPEC), ("foo.changes", &local_changes)]);
        let (cves, _) = expected_sets(&["CVE-2026-12345"], &[]);
        let expected = ExpectedRefs {
            cves: Some(&cves),
            ..Default::default()
        };
        let submitted = validate_prepared(
            PreparedValidation::new(&local, Some(&target)),
            &ValidateOptions {
                entries: 2,
                ..Default::default()
            },
            &expected,
            true,
        );
        assert!(
            submitted
                .findings
                .iter()
                .any(|f| f.rule == Rule::BugReferences
                    && f.message.contains("do not mention expected CVE-2026-12345")),
            "findings: {:?}",
            submitted.findings
        );
    }

    #[test]
    fn expected_cve_duplicate_bodies_still_drop_a_reheaded_old_entry_below_new_additions() {
        // Guard for the same corner in the usual layout: the
        // duplicates are newer than the re-headed entry, so it
        // sits at the bottom and the old drop order already took
        // it first. The per-target-use fix must not change that.
        let sep = "-".repeat(67);
        let target_changes = format!(
            "{sep}\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.0\n  * Fix a heap overflow (CVE-2026-12345)\n\n{sep}\nTue May 26 10:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n- Initial package\n"
        );
        let local_changes = format!(
            "{sep}\nWed Jun  3 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Initial package\n\n{sep}\nTue Jun  2 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Initial package\n\n{sep}\nWed May 27 16:31:49 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.0\n  * Fix a heap overflow (CVE-2026-12345)\n"
        );
        let target = snapshot(&[("foo.spec", SPEC), ("foo.changes", &target_changes)]);
        let local = snapshot(&[("foo.spec", SPEC), ("foo.changes", &local_changes)]);
        let (cves, _) = expected_sets(&["CVE-2026-12345"], &[]);
        let expected = ExpectedRefs {
            cves: Some(&cves),
            ..Default::default()
        };
        let submitted = validate_prepared(
            PreparedValidation::new(&local, Some(&target)),
            &ValidateOptions {
                entries: 2,
                ..Default::default()
            },
            &expected,
            true,
        );
        assert!(
            submitted
                .findings
                .iter()
                .any(|f| f.rule == Rule::BugReferences
                    && f.message.contains("do not mention expected CVE-2026-12345")),
            "findings: {:?}",
            submitted.findings
        );
    }

    #[test]
    fn expected_cve_in_reheaded_entries_does_not_satisfy_a_submission_with_no_surviving_header() {
        // Both target entries are re-headed (one second later) and
        // one genuinely new entry is added that never mentions the
        // CVE. No header survives, so every local entry is a
        // candidate — but reconciliation drops both re-headed
        // entries down to the net growth of one, and the CVE in the
        // re-headed entry still does not satisfy the check.
        let sep = "-".repeat(67);
        let target_changes = format!(
            "{sep}\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.0\n  * Fix a heap overflow (CVE-2026-12345)\n\n{sep}\nTue May 26 10:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n- Initial package\n"
        );
        let local_changes = format!(
            "{sep}\nTue Jun  2 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.1\n\n{sep}\nWed May 27 16:31:49 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.0\n  * Fix a heap overflow (CVE-2026-12345)\n\n{sep}\nTue May 26 10:00:01 UTC 2026 - Jane Packager <jane@example.com>\n\n- Initial package\n"
        );
        let target = snapshot(&[("foo.spec", SPEC), ("foo.changes", &target_changes)]);
        let local = snapshot(&[("foo.spec", SPEC), ("foo.changes", &local_changes)]);
        let (cves, _) = expected_sets(&["CVE-2026-12345"], &[]);
        let expected = ExpectedRefs {
            cves: Some(&cves),
            ..Default::default()
        };
        let submitted = validate_prepared(
            PreparedValidation::new(&local, Some(&target)),
            &ValidateOptions {
                entries: 2,
                ..Default::default()
            },
            &expected,
            true,
        );
        assert!(
            submitted
                .findings
                .iter()
                .any(|f| f.rule == Rule::BugReferences
                    && f.message.contains("do not mention expected CVE-2026-12345")),
            "findings: {:?}",
            submitted.findings
        );
    }

    #[test]
    fn expected_cve_missing_from_both_added_entries_is_flagged_when_the_last_target_entry_is_removed()
     {
        // Control: the target's single entry is removed and both
        // new entries omit the CVE — the wider candidate set must
        // not pass the check by itself; the missing id is still
        // reported once, on the newest entry's header line.
        let sep = "-".repeat(67);
        let target_changes = format!(
            "{sep}\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.0\n"
        );
        let local_changes = format!(
            "{sep}\nWed Jun  3 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.2\n\n{sep}\nTue Jun  2 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.1\n"
        );
        let target = snapshot(&[("foo.spec", SPEC), ("foo.changes", &target_changes)]);
        let local = snapshot(&[("foo.spec", SPEC), ("foo.changes", &local_changes)]);
        let (cves, _) = expected_sets(&["CVE-2026-12345"], &[]);
        let expected = ExpectedRefs {
            cves: Some(&cves),
            ..Default::default()
        };
        let submitted = validate_prepared(
            PreparedValidation::new(&local, Some(&target)),
            &ValidateOptions {
                entries: 2,
                ..Default::default()
            },
            &expected,
            true,
        );
        let missing: Vec<&Finding> = submitted
            .findings
            .iter()
            .filter(|f| {
                f.rule == Rule::BugReferences && f.message.contains("do not mention expected")
            })
            .collect();
        assert_eq!(missing.len(), 1, "findings: {:?}", submitted.findings);
        assert!(missing[0].message.contains("CVE-2026-12345"));
        assert_eq!(missing[0].line, 2);
        assert_eq!(missing[0].file, "foo.changes");
    }

    #[test]
    fn expected_cve_in_the_only_added_entry_satisfies_a_submission_that_removes_two_target_entries()
    {
        // Net growth is zero — the submission removes both target
        // entries and adds one that cites the CVE. The old
        // fallback kept zero entries, so the genuine addition's
        // citation never counted; the reconciled candidate set
        // keeps it.
        let sep = "-".repeat(67);
        let target_changes = format!(
            "{sep}\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.0\n\n{sep}\nTue May 26 10:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n- Initial package\n"
        );
        let local_changes = format!(
            "{sep}\nTue Jun  2 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.1\n  * Fix a heap overflow (CVE-2026-12345)\n"
        );
        let target = snapshot(&[("foo.spec", SPEC), ("foo.changes", &target_changes)]);
        let local = snapshot(&[("foo.spec", SPEC), ("foo.changes", &local_changes)]);
        let (cves, _) = expected_sets(&["CVE-2026-12345"], &[]);
        let expected = ExpectedRefs {
            cves: Some(&cves),
            ..Default::default()
        };
        let submitted = validate_prepared(
            PreparedValidation::new(&local, Some(&target)),
            &ValidateOptions {
                entries: 2,
                ..Default::default()
            },
            &expected,
            true,
        );
        assert!(
            submitted
                .findings
                .iter()
                .all(|f| !f.message.contains("do not mention expected")),
            "findings: {:?}",
            submitted.findings
        );
    }

    #[test]
    fn expected_cve_in_a_reheaded_only_entry_does_not_satisfy_a_submission_with_no_surviving_header()
     {
        // Fallback analogue of the header-correction test: the
        // target's single entry is re-headed and nothing is added.
        // No header survives, so the corrected entry is the only
        // candidate — reconciliation drops it against zero growth
        // and the CVE is still reported missing.
        let sep = "-".repeat(67);
        let target_changes = format!(
            "{sep}\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.0\n  * Fix a heap overflow (CVE-2026-12345)\n"
        );
        let local_changes = format!(
            "{sep}\nWed May 27 16:31:49 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.0\n  * Fix a heap overflow (CVE-2026-12345)\n"
        );
        let target = snapshot(&[("foo.spec", SPEC), ("foo.changes", &target_changes)]);
        let local = snapshot(&[("foo.spec", SPEC), ("foo.changes", &local_changes)]);
        let (cves, _) = expected_sets(&["CVE-2026-12345"], &[]);
        let expected = ExpectedRefs {
            cves: Some(&cves),
            ..Default::default()
        };
        let submitted = validate_prepared(
            PreparedValidation::new(&local, Some(&target)),
            &ValidateOptions {
                entries: 2,
                ..Default::default()
            },
            &expected,
            true,
        );
        assert!(
            submitted
                .findings
                .iter()
                .any(|f| f.rule == Rule::BugReferences
                    && f.message.contains("do not mention expected CVE-2026-12345")),
            "findings: {:?}",
            submitted.findings
        );
    }

    #[test]
    fn expected_cve_in_a_reheaded_and_typo_fixed_old_entry_does_not_satisfy() {
        // Plusky CR on 6ea50b2: a one-entry target with a CVE
        // bullet and a second unrelated bullet; the submission
        // corrects the header and fixes a typo (a duplicated
        // word) in the second bullet, leaving the CVE bullet
        // untouched. No header
        // survives, so the whole file is a candidate - but the
        // edited entry is the old one with a one-line fix, not an
        // addition: the CVE must still be reported missing, at the
        // fallback location, independently of the history finding
        // on the edited entry.
        let sep = "-".repeat(67);
        let target_changes = format!(
            "{sep}\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Fix a heap overflow (CVE-2026-12345)\n- Fix a typo in the the documentation\n"
        );
        let local_changes = format!(
            "{sep}\nWed May 27 16:31:49 UTC 2026 - Jane Packager <jane@example.com>\n\n- Fix a heap overflow (CVE-2026-12345)\n- Fix a typo in the documentation\n"
        );
        let target = snapshot(&[("foo.spec", SPEC), ("foo.changes", &target_changes)]);
        let local = snapshot(&[("foo.spec", SPEC), ("foo.changes", &local_changes)]);
        let (cves, _) = expected_sets(&["CVE-2026-12345"], &[]);
        let expected = ExpectedRefs {
            cves: Some(&cves),
            ..Default::default()
        };
        let submitted = validate_prepared(
            PreparedValidation::new(&local, Some(&target)),
            &ValidateOptions {
                entries: 2,
                ..Default::default()
            },
            &expected,
            true,
        );
        let missing: Vec<&Finding> = submitted
            .findings
            .iter()
            .filter(|f| {
                f.rule == Rule::BugReferences && f.message.contains("do not mention expected")
            })
            .collect();
        assert_eq!(missing.len(), 1, "findings: {:?}", submitted.findings);
        assert!(missing[0].message.contains("CVE-2026-12345"));
        assert_eq!(missing[0].file, "foo.changes");
        assert_eq!(missing[0].line, 0);
        // The missing id is reported independently of the history
        // error: the edited old entry is flagged as well, and the
        // missing-id finding does not depend on it.
        assert!(
            submitted
                .findings
                .iter()
                .any(|f| f.rule == Rule::ChangesFileFormat),
            "findings: {:?}",
            submitted.findings
        );
    }

    #[test]
    fn expected_cve_in_a_reheaded_and_typo_fixed_old_entry_above_a_surviving_header_does_not_satisfy()
     {
        // Prefix sibling of the combined edit: the same
        // re-headed, typo-fixed old entry sits above a surviving
        // header, so the candidates are the prefix, not the whole
        // file - the near body match must drop it there too.
        let sep = "-".repeat(67);
        let target_changes = format!(
            "{sep}\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.0\n  * Fix a heap overflow (CVE-2026-12345)\n  * Fix a typo in the the documentation\n\n{sep}\nTue May 26 10:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n- Initial package\n"
        );
        let local_changes = format!(
            "{sep}\nWed May 27 16:31:49 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.0\n  * Fix a heap overflow (CVE-2026-12345)\n  * Fix a typo in the documentation\n\n{sep}\nTue May 26 10:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n- Initial package\n"
        );
        let target = snapshot(&[("foo.spec", SPEC), ("foo.changes", &target_changes)]);
        let local = snapshot(&[("foo.spec", SPEC), ("foo.changes", &local_changes)]);
        let (cves, _) = expected_sets(&["CVE-2026-12345"], &[]);
        let expected = ExpectedRefs {
            cves: Some(&cves),
            ..Default::default()
        };
        let submitted = validate_prepared(
            PreparedValidation::new(&local, Some(&target)),
            &ValidateOptions {
                entries: 2,
                ..Default::default()
            },
            &expected,
            true,
        );
        let missing: Vec<&Finding> = submitted
            .findings
            .iter()
            .filter(|f| {
                f.rule == Rule::BugReferences && f.message.contains("do not mention expected")
            })
            .collect();
        assert_eq!(missing.len(), 1, "findings: {:?}", submitted.findings);
        assert!(missing[0].message.contains("CVE-2026-12345"));
        assert_eq!(missing[0].file, "foo.changes");
        assert_eq!(missing[0].line, 0);
        assert!(
            submitted
                .findings
                .iter()
                .any(|f| f.rule == Rule::ChangesFileFormat),
            "findings: {:?}",
            submitted.findings
        );
    }

    #[test]
    fn expected_cve_repeated_in_a_new_entry_counts_when_the_old_entry_survives() {
        // Plusky CR 6386233797 case 1: target [A, B], local [N, B],
        // where B survives unchanged, N has a new header and
        // repeats B's CVE-bearing body, and A has a different body.
        // The prefix contains N alone. B is retained, so it must
        // not also explain N's drop: N is a genuinely new entry
        // and its repeated citation counts.
        let sep = "-".repeat(67);
        let target_changes = format!(
            "{sep}\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.0\n\n{sep}\nTue May 26 10:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 1.0\n  * Fix a heap overflow (CVE-2026-12345)\n"
        );
        let local_changes = format!(
            "{sep}\nWed Jun  3 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 1.0\n  * Fix a heap overflow (CVE-2026-12345)\n\n{sep}\nTue May 26 10:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 1.0\n  * Fix a heap overflow (CVE-2026-12345)\n"
        );
        let target = snapshot(&[("foo.spec", SPEC), ("foo.changes", &target_changes)]);
        let local = snapshot(&[("foo.spec", SPEC), ("foo.changes", &local_changes)]);
        let (cves, _) = expected_sets(&["CVE-2026-12345"], &[]);
        let expected = ExpectedRefs {
            cves: Some(&cves),
            ..Default::default()
        };
        let submitted = validate_prepared(
            PreparedValidation::new(&local, Some(&target)),
            &ValidateOptions {
                entries: 2,
                ..Default::default()
            },
            &expected,
            true,
        );
        assert!(
            submitted
                .findings
                .iter()
                .all(|f| !f.message.contains("do not mention expected")),
            "findings: {:?}",
            submitted.findings
        );
    }

    #[test]
    fn expected_cve_repeated_in_a_new_entry_counts_when_the_old_entry_survives_typo_fixed() {
        // Area-audit sibling of case 1: the retained entry's body
        // is typo-fixed under its surviving header while a new
        // entry repeats the original body. The header still
        // accounts for the old entry, so the new entry's repeated
        // citation counts — reservation is by header, not by
        // identical body.
        let sep = "-".repeat(67);
        let target_changes = format!(
            "{sep}\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.0\n\n{sep}\nTue May 26 10:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 1.0\n  * Fix a heap overflow (CVE-2026-12345)\n  * Fix a typo in the the documentation\n"
        );
        let local_changes = format!(
            "{sep}\nWed Jun  3 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 1.0\n  * Fix a heap overflow (CVE-2026-12345)\n  * Fix a typo in the the documentation\n\n{sep}\nTue May 26 10:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 1.0\n  * Fix a heap overflow (CVE-2026-12345)\n  * Fix a typo in the documentation\n"
        );
        let target = snapshot(&[("foo.spec", SPEC), ("foo.changes", &target_changes)]);
        let local = snapshot(&[("foo.spec", SPEC), ("foo.changes", &local_changes)]);
        let (cves, _) = expected_sets(&["CVE-2026-12345"], &[]);
        let expected = ExpectedRefs {
            cves: Some(&cves),
            ..Default::default()
        };
        let submitted = validate_prepared(
            PreparedValidation::new(&local, Some(&target)),
            &ValidateOptions {
                entries: 2,
                ..Default::default()
            },
            &expected,
            true,
        );
        assert!(
            submitted
                .findings
                .iter()
                .all(|f| !f.message.contains("do not mention expected")),
            "findings: {:?}",
            submitted.findings
        );
    }

    #[test]
    fn expected_cve_in_a_reheaded_and_typo_fixed_old_entry_below_a_new_entry_does_not_satisfy() {
        // Plusky CR 6386233797 case 2: a one-entry target whose
        // entry is re-headed and typo-fixed in a separate bullet,
        // CVE bullet untouched, with a new entry prepended that
        // never mentions the CVE. Neither header survives, so both
        // entries are candidates — but the near body match drops
        // the edited old entry and the CVE is still reported
        // missing, on the new entry's header line.
        let sep = "-".repeat(67);
        let target_changes = format!(
            "{sep}\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Fix a heap overflow (CVE-2026-12345)\n- Fix a typo in the the documentation\n"
        );
        let local_changes = format!(
            "{sep}\nTue Jun  2 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.1\n\n{sep}\nWed May 27 16:31:49 UTC 2026 - Jane Packager <jane@example.com>\n\n- Fix a heap overflow (CVE-2026-12345)\n- Fix a typo in the documentation\n"
        );
        let target = snapshot(&[("foo.spec", SPEC), ("foo.changes", &target_changes)]);
        let local = snapshot(&[("foo.spec", SPEC), ("foo.changes", &local_changes)]);
        let (cves, _) = expected_sets(&["CVE-2026-12345"], &[]);
        let expected = ExpectedRefs {
            cves: Some(&cves),
            ..Default::default()
        };
        let submitted = validate_prepared(
            PreparedValidation::new(&local, Some(&target)),
            &ValidateOptions {
                entries: 2,
                ..Default::default()
            },
            &expected,
            true,
        );
        let missing: Vec<&Finding> = submitted
            .findings
            .iter()
            .filter(|f| {
                f.rule == Rule::BugReferences && f.message.contains("do not mention expected")
            })
            .collect();
        assert_eq!(missing.len(), 1, "findings: {:?}", submitted.findings);
        assert!(missing[0].message.contains("CVE-2026-12345"));
        assert_eq!(missing[0].file, "foo.changes");
        assert_eq!(missing[0].line, 2);
        assert!(
            submitted
                .findings
                .iter()
                .any(|f| f.rule == Rule::ChangesFileFormat),
            "findings: {:?}",
            submitted.findings
        );
    }

    #[test]
    fn expected_cve_in_a_reheaded_and_typo_fixed_single_line_entry_does_not_satisfy() {
        // Plusky CR 6387339635 case 2: a one-entry target whose
        // sole body line is the CVE-bearing bullet; the submission
        // corrects the header and fixes a typo on that bullet
        // without changing its id. A one-line body needs an exact
        // line match in the old near rule, so neither pass
        // recognized the edit and the historical CVE satisfied the
        // check at zero growth. The near line match must drop the
        // edited entry, and the missing id is reported at the
        // fallback location, independently of the history finding
        // on the edited entry.
        let sep = "-".repeat(67);
        let target_changes = format!(
            "{sep}\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Fix a heep overflow (CVE-2026-12345)\n"
        );
        let local_changes = format!(
            "{sep}\nWed May 27 16:31:49 UTC 2026 - Jane Packager <jane@example.com>\n\n- Fix a heap overflow (CVE-2026-12345)\n"
        );
        let target = snapshot(&[("foo.spec", SPEC), ("foo.changes", &target_changes)]);
        let local = snapshot(&[("foo.spec", SPEC), ("foo.changes", &local_changes)]);
        let (cves, _) = expected_sets(&["CVE-2026-12345"], &[]);
        let expected = ExpectedRefs {
            cves: Some(&cves),
            ..Default::default()
        };
        let submitted = validate_prepared(
            PreparedValidation::new(&local, Some(&target)),
            &ValidateOptions {
                entries: 2,
                ..Default::default()
            },
            &expected,
            true,
        );
        let missing: Vec<&Finding> = submitted
            .findings
            .iter()
            .filter(|f| {
                f.rule == Rule::BugReferences && f.message.contains("do not mention expected")
            })
            .collect();
        assert_eq!(missing.len(), 1, "findings: {:?}", submitted.findings);
        assert!(missing[0].message.contains("CVE-2026-12345"));
        assert_eq!(missing[0].file, "foo.changes");
        assert_eq!(missing[0].line, 0);
        // The missing id is reported independently of the history
        // error: the edited old entry is flagged as well, and the
        // missing-id finding does not depend on it.
        assert!(
            submitted
                .findings
                .iter()
                .any(|f| f.rule == Rule::ChangesFileFormat),
            "findings: {:?}",
            submitted.findings
        );
    }

    #[test]
    fn expected_cve_in_a_reheaded_and_typo_fixed_single_bullet_entry_does_not_satisfy() {
        // Plusky CR 6387535655 case 1: a one-entry target whose
        // only bullet is the CVE-bearing one; the submission
        // changes the header timestamp and fixes the typo on
        // that bullet, with no other changes. The historical
        // entry survives neither pass as an addition, so the
        // expected CVE is reported missing — and the finding
        // accompanies the history error on the edited entry.
        let sep = "-".repeat(67);
        let target_changes = format!(
            "{sep}\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Fix teh overflow (CVE-2026-12345)\n"
        );
        let local_changes = format!(
            "{sep}\nWed May 27 16:31:49 UTC 2026 - Jane Packager <jane@example.com>\n\n- Fix the overflow (CVE-2026-12345)\n"
        );
        let target = snapshot(&[("foo.spec", SPEC), ("foo.changes", &target_changes)]);
        let local = snapshot(&[("foo.spec", SPEC), ("foo.changes", &local_changes)]);
        let (cves, _) = expected_sets(&["CVE-2026-12345"], &[]);
        let expected = ExpectedRefs {
            cves: Some(&cves),
            ..Default::default()
        };
        let submitted = validate_prepared(
            PreparedValidation::new(&local, Some(&target)),
            &ValidateOptions {
                entries: 2,
                ..Default::default()
            },
            &expected,
            true,
        );
        let missing: Vec<&Finding> = submitted
            .findings
            .iter()
            .filter(|f| {
                f.rule == Rule::BugReferences && f.message.contains("do not mention expected")
            })
            .collect();
        assert_eq!(missing.len(), 1, "findings: {:?}", submitted.findings);
        assert!(missing[0].message.contains("CVE-2026-12345"));
        assert_eq!(missing[0].file, "foo.changes");
        assert_eq!(missing[0].line, 0);
        assert!(
            submitted
                .findings
                .iter()
                .any(|f| f.rule == Rule::ChangesFileFormat),
            "findings: {:?}",
            submitted.findings
        );
    }

    #[test]
    fn expected_cve_in_a_case_renamed_changes_file_is_not_satisfied_from_history() {
        // Plusky CR 6387535655 case 2: a case-only rename from
        // foo.changes to Foo.changes is not a new file — the
        // target pair is matched case-insensitively, like the
        // sibling checks, so an unchanged old CVE cannot satisfy
        // --expect-cve. An unrelated entry prepended above the
        // old one is the only addition, and it never mentions
        // the CVE, so the missing id is flagged on its header.
        let sep = "-".repeat(67);
        let target_changes = format!(
            "{sep}\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Fix a heap overflow (CVE-2026-12345)\n"
        );
        let local_changes = format!(
            "{sep}\nTue Jun  2 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Fix a crash in the parser\n\n{sep}\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Fix a heap overflow (CVE-2026-12345)\n"
        );
        let target = snapshot(&[("foo.spec", SPEC), ("foo.changes", &target_changes)]);
        let local = snapshot(&[("foo.spec", SPEC), ("Foo.changes", &local_changes)]);
        let (cves, _) = expected_sets(&["CVE-2026-12345"], &[]);
        let expected = ExpectedRefs {
            cves: Some(&cves),
            ..Default::default()
        };
        let submitted = validate_prepared(
            PreparedValidation::new(&local, Some(&target)),
            &ValidateOptions {
                entries: 2,
                ..Default::default()
            },
            &expected,
            true,
        );
        let missing: Vec<&Finding> = submitted
            .findings
            .iter()
            .filter(|f| {
                f.rule == Rule::BugReferences && f.message.contains("do not mention expected")
            })
            .collect();
        assert_eq!(missing.len(), 1, "findings: {:?}", submitted.findings);
        assert!(missing[0].message.contains("CVE-2026-12345"));
        assert_eq!(missing[0].file, "Foo.changes");
        assert_eq!(missing[0].line, 2);
    }

    #[test]
    fn case_renamed_changes_file_scopes_old_findings_like_its_target_pair() {
        // Sibling of Plusky CR 6387535655 case 2: the submission
        // scope pairs `.changes` files the same case-insensitive
        // way, so a pure case-only rename carries no added
        // entries and findings on the old history are scoped
        // away — a renamed file is not a new file's worth of
        // scope.
        let sep = "-".repeat(67);
        let changes = format!(
            "{sep}\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.0\n\n{sep}\nThu Nov 29 19:06:23 CET 2012 - sbrabec@suse.cz\n\n- Initial package\n"
        );
        let target = snapshot(&[("foo.spec", SPEC), ("foo.changes", &changes)]);
        let local = snapshot(&[("foo.spec", SPEC), ("Foo.changes", &changes)]);
        let submitted = validate_prepared(
            PreparedValidation::new(&local, Some(&target)),
            &ValidateOptions {
                entries: 2,
                ..Default::default()
            },
            &ExpectedRefs::default(),
            true,
        );
        assert!(
            submitted
                .findings
                .iter()
                .all(|f| f.rule != Rule::EntrySequence),
            "findings: {:?}",
            submitted.findings
        );
    }

    #[test]
    fn expected_cve_in_a_reworded_one_line_replacement_entry_counts() {
        // Guard for the one-line near match: a genuinely new
        // one-line entry that cites the expected CVE in different
        // words is a replacement, not a typo fix — its line shares
        // the id but only 2 of the shorter line's 5 words, below
        // half, so it is not near-identical and its citation counts.
        let sep = "-".repeat(67);
        let target_changes = format!(
            "{sep}\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Fix a heap overflow (CVE-2026-12345)\n"
        );
        let local_changes = format!(
            "{sep}\nTue Jun  2 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.1 (CVE-2026-12345)\n"
        );
        let target = snapshot(&[("foo.spec", SPEC), ("foo.changes", &target_changes)]);
        let local = snapshot(&[("foo.spec", SPEC), ("foo.changes", &local_changes)]);
        let (cves, _) = expected_sets(&["CVE-2026-12345"], &[]);
        let expected = ExpectedRefs {
            cves: Some(&cves),
            ..Default::default()
        };
        let submitted = validate_prepared(
            PreparedValidation::new(&local, Some(&target)),
            &ValidateOptions {
                entries: 2,
                ..Default::default()
            },
            &expected,
            true,
        );
        assert!(
            submitted
                .findings
                .iter()
                .all(|f| !f.message.contains("do not mention expected")),
            "findings: {:?}",
            submitted.findings
        );
    }

    #[test]
    fn expected_cve_in_a_reheaded_and_reworded_old_entry_does_not_satisfy() {
        // OCR nit 2 on merged #1256 (head ecd576b): a re-headed old
        // entry whose body is reworded by more than one word
        // counted as added, so its old citation satisfied the
        // expected-refs check. A reworded line that keeps the ids
        // and at least half of the shorter line's words is the same
        // entry edited, not a new one - the entry drops in
        // reconciliation and the expected CVE is reported missing.
        // The genuinely-new guard is
        // expected_cve_in_a_reworded_one_line_replacement_entry_counts,
        // whose rewording shares too few words to match.
        let sep = "-".repeat(67);
        let target_changes = format!(
            "{sep}\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Fix teh crash (CVE-2026-12345)\n"
        );
        let local_changes = format!(
            "{sep}\nTue Jun  2 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Fix the CVE-2026-12345 crash issue now in parser module\n"
        );
        let target = snapshot(&[("foo.spec", SPEC), ("foo.changes", &target_changes)]);
        let local = snapshot(&[("foo.spec", SPEC), ("foo.changes", &local_changes)]);
        let (cves, _) = expected_sets(&["CVE-2026-12345"], &[]);
        let expected = ExpectedRefs {
            cves: Some(&cves),
            ..Default::default()
        };
        let submitted = validate_prepared(
            PreparedValidation::new(&local, Some(&target)),
            &ValidateOptions {
                entries: 2,
                ..Default::default()
            },
            &expected,
            true,
        );
        let missing: Vec<&Finding> = submitted
            .findings
            .iter()
            .filter(|f| {
                f.rule == Rule::BugReferences && f.message.contains("do not mention expected")
            })
            .collect();
        assert_eq!(missing.len(), 1, "findings: {:?}", submitted.findings);
        assert!(missing[0].message.contains("CVE-2026-12345"));
        assert_eq!(missing[0].file, "foo.changes");
        assert_eq!(missing[0].line, 0);
    }

    #[test]
    fn expected_cve_added_to_a_reheaded_one_line_entry_counts() {
        // Plusky CR 6387773964 item 1: a re-headed one-line entry
        // that keeps its old CVE bullet and appends a second CVE
        // to the same line is a new mention, not a typo fix — the
        // line's id sets differ and it differs by more than one
        // word on its own side, so it is not near-identical and
        // the second CVE counts. The typo-only control is
        // expected_cve_in_a_reheaded_and_typo_fixed_single_bullet_entry_does_not_satisfy,
        // where the same shape with one word changed still drops
        // the entry and the old CVE is reported missing.
        let sep = "-".repeat(67);
        let target_changes = format!(
            "{sep}\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Fix CVE-2026-12345\n"
        );
        let local_changes = format!(
            "{sep}\nTue Jun  2 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Fix CVE-2026-12345 and address a separate regression CVE-2026-56789\n"
        );
        let target = snapshot(&[("foo.spec", SPEC), ("foo.changes", &target_changes)]);
        let local = snapshot(&[("foo.spec", SPEC), ("foo.changes", &local_changes)]);
        let (cves, _) = expected_sets(&["CVE-2026-56789"], &[]);
        let expected = ExpectedRefs {
            cves: Some(&cves),
            ..Default::default()
        };
        let submitted = validate_prepared(
            PreparedValidation::new(&local, Some(&target)),
            &ValidateOptions {
                entries: 2,
                ..Default::default()
            },
            &expected,
            true,
        );
        assert!(
            submitted
                .findings
                .iter()
                .all(|f| !f.message.contains("do not mention expected")),
            "findings: {:?}",
            submitted.findings
        );
    }

    #[test]
    fn expected_cve_with_only_padding_changed_on_a_reheaded_entry_is_missing() {
        // Plusky CR 6389700809 item 1: a zero-padded citation names
        // the same id as its unpadded form (see
        // `mentions_standalone_id`), so re-heading a one-bullet
        // entry and changing only CVE-2026-012345 to CVE-2026-12345
        // is an edit to old history, not a new mention: the entry
        // must drop in reconciliation and the expected CVE is
        // reported missing.
        let sep = "-".repeat(67);
        let target_changes = format!(
            "{sep}\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Fix overflow (CVE-2026-012345)\n"
        );
        let local_changes = format!(
            "{sep}\nWed May 27 16:31:49 UTC 2026 - Jane Packager <jane@example.com>\n\n- Fix overflow (CVE-2026-12345)\n"
        );
        let target = snapshot(&[("foo.spec", SPEC), ("foo.changes", &target_changes)]);
        let local = snapshot(&[("foo.spec", SPEC), ("foo.changes", &local_changes)]);
        let (cves, _) = expected_sets(&["CVE-2026-12345"], &[]);
        let expected = ExpectedRefs {
            cves: Some(&cves),
            ..Default::default()
        };
        let submitted = validate_prepared(
            PreparedValidation::new(&local, Some(&target)),
            &ValidateOptions {
                entries: 2,
                ..Default::default()
            },
            &expected,
            true,
        );
        let missing: Vec<&Finding> = submitted
            .findings
            .iter()
            .filter(|f| {
                f.rule == Rule::BugReferences && f.message.contains("do not mention expected")
            })
            .collect();
        assert_eq!(missing.len(), 1, "findings: {:?}", submitted.findings);
        assert!(missing[0].message.contains("CVE-2026-12345"));
        assert_eq!(missing[0].file, "foo.changes");
        assert_eq!(missing[0].line, 0);
    }

    #[test]
    fn expected_cve_embedded_in_a_token_reheaded_standalone_satisfies() {
        // Plusky CR 6397503771: the target cites the CVE only
        // embedded in a longer token (`xCVE-2026-12345`), which
        // `mentions_standalone_id` does not count as a citation —
        // but the near-match id sets scanned substrings, so the
        // extracted sets agreed and padding normalization left only
        // one changed word, and the re-headed standalone citation
        // was dropped as a typo fix of the old line. The near-match
        // id sets use the same standalone boundaries as the
        // citation check, so the re-headed entry counts and the
        // expected CVE is satisfied. A padding-only re-head still
        // does not satisfy it (see
        // `expected_cve_with_only_padding_changed_on_a_reheaded_entry_is_missing`).
        let sep = "-".repeat(67);
        let target_changes = format!(
            "{sep}\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Fix xCVE-2026-12345 boo#123\n"
        );
        let local_changes = format!(
            "{sep}\nWed May 27 16:31:49 UTC 2026 - Jane Packager <jane@example.com>\n\n- Fix CVE-2026-12345 boo#00123\n"
        );
        let target = snapshot(&[("foo.spec", SPEC), ("foo.changes", &target_changes)]);
        let local = snapshot(&[("foo.spec", SPEC), ("foo.changes", &local_changes)]);
        let (cves, _) = expected_sets(&["CVE-2026-12345"], &[]);
        let expected = ExpectedRefs {
            cves: Some(&cves),
            ..Default::default()
        };
        let submitted = validate_prepared(
            PreparedValidation::new(&local, Some(&target)),
            &ValidateOptions {
                entries: 2,
                ..Default::default()
            },
            &expected,
            true,
        );
        assert!(
            submitted
                .findings
                .iter()
                .all(|f| !f.message.contains("do not mention expected")),
            "findings: {:?}",
            submitted.findings
        );
    }

    #[test]
    fn expected_bug_with_only_padding_changed_on_a_reheaded_entry_is_missing() {
        // Same root cause as the CVE padding case, for bug refs:
        // boo#00123 is boo#123, so re-heading a one-bullet entry
        // and changing only the padding is an edit to old history,
        // not a new mention.
        let sep = "-".repeat(67);
        let target_changes = format!(
            "{sep}\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Fix crash (boo#00123)\n"
        );
        let local_changes = format!(
            "{sep}\nWed May 27 16:31:49 UTC 2026 - Jane Packager <jane@example.com>\n\n- Fix crash (boo#123)\n"
        );
        let target = snapshot(&[("foo.spec", SPEC), ("foo.changes", &target_changes)]);
        let local = snapshot(&[("foo.spec", SPEC), ("foo.changes", &local_changes)]);
        let (_, bugs) = expected_sets(&[], &["boo#123"]);
        let expected = ExpectedRefs {
            bugs: Some(&bugs),
            ..Default::default()
        };
        let submitted = validate_prepared(
            PreparedValidation::new(&local, Some(&target)),
            &ValidateOptions {
                entries: 2,
                ..Default::default()
            },
            &expected,
            true,
        );
        let missing: Vec<&Finding> = submitted
            .findings
            .iter()
            .filter(|f| {
                f.rule == Rule::BugReferences && f.message.contains("do not mention expected")
            })
            .collect();
        assert_eq!(missing.len(), 1, "findings: {:?}", submitted.findings);
        assert!(missing[0].message.contains("boo#123"));
        assert_eq!(missing[0].file, "foo.changes");
        assert_eq!(missing[0].line, 0);
    }

    #[test]
    fn expected_bug_embedded_in_a_token_reheaded_standalone_satisfies() {
        // Same root cause as the CVE case, for bug refs: the target
        // cites the bug only embedded in a longer token (`xboo#123`),
        // which `mentions_standalone_id` does not count as a
        // citation — but `bug_refs` scanned substrings, so the
        // near-match id sets agreed and the re-headed standalone
        // citation was dropped as a typo fix of the old line. With
        // the same standalone boundaries in the near-match id sets,
        // the re-headed entry counts and the expected bug is
        // satisfied.
        let sep = "-".repeat(67);
        let target_changes = format!(
            "{sep}\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Fix crash xboo#123\n"
        );
        let local_changes = format!(
            "{sep}\nWed May 27 16:31:49 UTC 2026 - Jane Packager <jane@example.com>\n\n- Fix crash boo#00123\n"
        );
        let target = snapshot(&[("foo.spec", SPEC), ("foo.changes", &target_changes)]);
        let local = snapshot(&[("foo.spec", SPEC), ("foo.changes", &local_changes)]);
        let (_, bugs) = expected_sets(&[], &["boo#123"]);
        let expected = ExpectedRefs {
            bugs: Some(&bugs),
            ..Default::default()
        };
        let submitted = validate_prepared(
            PreparedValidation::new(&local, Some(&target)),
            &ValidateOptions {
                entries: 2,
                ..Default::default()
            },
            &expected,
            true,
        );
        assert!(
            submitted
                .findings
                .iter()
                .all(|f| !f.message.contains("do not mention expected")),
            "findings: {:?}",
            submitted.findings
        );
    }

    #[test]
    fn expected_cve_and_bug_with_only_padding_changed_on_a_reheaded_entry_are_missing() {
        // Plusky CR 6395130621: the CVE padding case and the bug
        // padding case combined — both ids on one bullet, both
        // re-padded. The canonical id sets agree and the line
        // matches, so the entry drops in reconciliation and both
        // ids are reported missing at zero growth. (The
        // normalization mechanism itself is pinned by the
        // near_same_line unit test — this four-word line shares
        // half its words even unnormalized.)
        let sep = "-".repeat(67);
        let target_changes = format!(
            "{sep}\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Fix CVE-2026-12345 boo#123\n"
        );
        let local_changes = format!(
            "{sep}\nTue Jun  2 16:31:49 UTC 2026 - Jane Packager <jane@example.com>\n\n- Fix CVE-2026-012345 boo#00123\n"
        );
        let target = snapshot(&[("foo.spec", SPEC), ("foo.changes", &target_changes)]);
        let local = snapshot(&[("foo.spec", SPEC), ("foo.changes", &local_changes)]);
        let (cves, bugs) = expected_sets(&["CVE-2026-12345"], &["boo#123"]);
        let expected = ExpectedRefs {
            cves: Some(&cves),
            bugs: Some(&bugs),
        };
        let submitted = validate_prepared(
            PreparedValidation::new(&local, Some(&target)),
            &ValidateOptions {
                entries: 2,
                ..Default::default()
            },
            &expected,
            true,
        );
        let missing: Vec<&Finding> = submitted
            .findings
            .iter()
            .filter(|f| {
                f.rule == Rule::BugReferences && f.message.contains("do not mention expected")
            })
            .collect();
        assert_eq!(missing.len(), 2, "findings: {:?}", submitted.findings);
        assert!(missing.iter().any(|f| f.message.contains("CVE-2026-12345")));
        assert!(missing.iter().any(|f| f.message.contains("boo#123")));
        assert!(
            missing
                .iter()
                .all(|f| f.file == "foo.changes" && f.line == 0)
        );
    }

    #[test]
    fn expected_cve_and_bug_with_only_case_changed_on_a_reheaded_entry_are_missing() {
        // OCR NO-GO on 099a5cc: same failure mode as the padding
        // case, on the case axis — the id sets compare
        // case-insensitively (full_cve_ids uppercases, bug_refs
        // lowercases) but the word overlap did not, so a re-headed
        // entry with both ids re-cased counted as new and supplied
        // both historical citations. With the prefix emitted in
        // canonical lowercase, the entry drops in reconciliation
        // and both ids are reported missing at zero growth.
        let sep = "-".repeat(67);
        let target_changes = format!(
            "{sep}\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Fix CVE-2026-12345 boo#123\n"
        );
        let local_changes = format!(
            "{sep}\nTue Jun  2 16:31:49 UTC 2026 - Jane Packager <jane@example.com>\n\n- Fix cve-2026-12345 BOO#123\n"
        );
        let target = snapshot(&[("foo.spec", SPEC), ("foo.changes", &target_changes)]);
        let local = snapshot(&[("foo.spec", SPEC), ("foo.changes", &local_changes)]);
        let (cves, bugs) = expected_sets(&["CVE-2026-12345"], &["boo#123"]);
        let expected = ExpectedRefs {
            cves: Some(&cves),
            bugs: Some(&bugs),
        };
        let submitted = validate_prepared(
            PreparedValidation::new(&local, Some(&target)),
            &ValidateOptions {
                entries: 2,
                ..Default::default()
            },
            &expected,
            true,
        );
        let missing: Vec<&Finding> = submitted
            .findings
            .iter()
            .filter(|f| {
                f.rule == Rule::BugReferences && f.message.contains("do not mention expected")
            })
            .collect();
        assert_eq!(missing.len(), 2, "findings: {:?}", submitted.findings);
        assert!(missing.iter().any(|f| f.message.contains("CVE-2026-12345")));
        assert!(missing.iter().any(|f| f.message.contains("boo#123")));
        assert!(
            missing
                .iter()
                .all(|f| f.file == "foo.changes" && f.line == 0)
        );
    }

    #[test]
    fn near_same_line_treats_zero_padded_ids_as_the_same_id() {
        // Plusky CR 6389700809 item 1, at the comparison: padding
        // is insignificant, so only the padding changing must still
        // near-match; a genuinely different id must not.
        assert!(near_same_line(
            "- Fix overflow (CVE-2026-012345)",
            "- Fix overflow (CVE-2026-12345)"
        ));
        assert!(near_same_line(
            "- Fix crash (boo#00123)",
            "- Fix crash (boo#123)"
        ));
        assert!(!near_same_line(
            "- Fix overflow (CVE-2026-012345)",
            "- Fix overflow (CVE-2026-12346)"
        ));
        assert!(!near_same_line(
            "- Fix crash (boo#00123)",
            "- Fix crash (boo#124)"
        ));
        // Plusky CR 6395130621: two ids padded on one bullet —
        // both raw words differ, so only the padding changing
        // must still near-match.
        assert!(near_same_line(
            "- Fix CVE-2026-12345 boo#123",
            "- Fix CVE-2026-012345 boo#00123"
        ));
        assert!(near_same_line(
            "- Fix CVE-2026-012345 boo#00123",
            "- Fix CVE-2026-12345 boo#123"
        ));
        // Half-rule note (OCR nit on merged #1256): a four-word
        // line with two padded ids shares half its words even
        // unnormalized, so the padding cases above no longer
        // discriminate the normalization — this shorter line does:
        // without it only "-" is shared (1 of 3), with it all
        // three words match.
        assert!(near_same_line(
            "- CVE-2026-012345 boo#00123",
            "- CVE-2026-12345 boo#123"
        ));
        // OCR NO-GO on 099a5cc: case is normalized for the id
        // sets but not for the words — a re-cased id must still
        // near-match: without the normalization the "Fixes" pair
        // below shares only "-", below half, so the match would
        // fail.
        assert!(near_same_line(
            "- Fix CVE-2026-12345 boo#123",
            "- Fix cve-2026-12345 BOO#123"
        ));
        assert!(near_same_line(
            "- Fixes CVE-2026-12345 boo#123",
            "- Fix cve-2026-12345 BOO#123"
        ));
    }

    #[test]
    fn near_same_line_matches_a_reworded_line_sharing_half_its_words() {
        // OCR nit 2 on merged #1256 (head ecd576b): the one-word
        // budget only matched a typo fix, so a reworded line
        // citing the same ids counted as new. A line counts as
        // near-identical when it keeps the ids and shares at
        // least half of the shorter line's words - the reworded
        // probe shares 3 of 5, the genuinely-new replacement
        // shares 2 of 5 and still does not match.
        assert!(near_same_line(
            "- Fix the CVE-2026-12345 crash issue now in parser module",
            "- Fix teh crash (CVE-2026-12345)"
        ));
        assert!(!near_same_line(
            "- Update to 2.1 (CVE-2026-12345)",
            "- Fix a heap overflow (CVE-2026-12345)"
        ));
    }

    #[test]
    fn ordinary_prepend_over_a_long_history_counts_only_the_new_entry() {
        // Plusky CR 6389700809 item 2, behaviour pin: an ordinary
        // prepend (added.len() == growth) must count exactly the
        // prepended entry — the reservation pass the early return
        // skips cannot change the result, since neither drop loop
        // can run at the growth floor.
        let sep = "-".repeat(67);
        let mut target_changes = String::new();
        for i in 0..120 {
            let h = i / 3600;
            let m = (i / 60) % 60;
            let s = i % 60;
            target_changes.push_str(&format!(
                "{sep}\nWed May 27 {h:02}:{m:02}:{s:02} UTC 2026 - Jane Packager <jane@example.com>\n\n- Fix thing {i} (boo#{})\n",
                1000 + i
            ));
        }
        let mut local_changes = format!(
            "{sep}\nTue Jun  2 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Fix a heap overflow (CVE-2026-12345)\n"
        );
        local_changes.push_str(&target_changes);
        let target = snapshot(&[("foo.spec", SPEC), ("foo.changes", &target_changes)]);
        let local = snapshot(&[("foo.spec", SPEC), ("foo.changes", &local_changes)]);
        let (cves, _) = expected_sets(&["CVE-2026-12345"], &[]);
        let expected = ExpectedRefs {
            cves: Some(&cves),
            ..Default::default()
        };
        let submitted = validate_prepared(
            PreparedValidation::new(&local, Some(&target)),
            &ValidateOptions {
                entries: 2,
                ..Default::default()
            },
            &expected,
            true,
        );
        assert!(
            submitted
                .findings
                .iter()
                .all(|f| !f.message.contains("do not mention expected")),
            "findings: {:?}",
            submitted.findings
        );
    }

    #[test]
    fn expected_cve_missing_from_a_one_line_replacement_entry_is_flagged_on_its_header() {
        // Guard for the one-line near match: a genuinely new
        // one-line entry citing a different CVE shares no id with
        // the target line, so it is not near-identical — it stays
        // in the added set and the missing id is flagged on its
        // header line, not at the fallback location.
        let sep = "-".repeat(67);
        let target_changes = format!(
            "{sep}\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Fix a heap overflow (CVE-2026-12345)\n"
        );
        let local_changes = format!(
            "{sep}\nTue Jun  2 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Fix a heap overflow (CVE-2026-99999)\n"
        );
        let target = snapshot(&[("foo.spec", SPEC), ("foo.changes", &target_changes)]);
        let local = snapshot(&[("foo.spec", SPEC), ("foo.changes", &local_changes)]);
        let (cves, _) = expected_sets(&["CVE-2026-12345"], &[]);
        let expected = ExpectedRefs {
            cves: Some(&cves),
            ..Default::default()
        };
        let submitted = validate_prepared(
            PreparedValidation::new(&local, Some(&target)),
            &ValidateOptions {
                entries: 2,
                ..Default::default()
            },
            &expected,
            true,
        );
        let missing: Vec<&Finding> = submitted
            .findings
            .iter()
            .filter(|f| {
                f.rule == Rule::BugReferences && f.message.contains("do not mention expected")
            })
            .collect();
        assert_eq!(missing.len(), 1, "findings: {:?}", submitted.findings);
        assert!(missing[0].message.contains("CVE-2026-12345"));
        assert_eq!(missing[0].file, "foo.changes");
        assert_eq!(missing[0].line, 2);
    }

    #[test]
    fn expected_refs_in_an_unchanged_changelog_are_flagged_at_the_fallback_location() {
        // No added entry exists to sit the finding on: one finding
        // per missing id, at line 0 (file level) of the first
        // `.changes` file — and the submission scoping keeps them,
        // since they are submission-level findings.
        let changes = changes_file("- Update to 2.0", "- Initial package");
        let target = snapshot(&[("foo.spec", SPEC), ("foo.changes", &changes)]);
        let local = snapshot(&[("foo.spec", SPEC), ("foo.changes", &changes)]);
        let (cves, bugs) = expected_sets(&["CVE-2026-12345"], &["boo#1234567"]);
        let expected = ExpectedRefs {
            cves: Some(&cves),
            bugs: Some(&bugs),
        };
        let submitted = validate_prepared(
            PreparedValidation::new(&local, Some(&target)),
            &ValidateOptions {
                entries: 1,
                ..Default::default()
            },
            &expected,
            true,
        );
        let missing: Vec<&Finding> = submitted
            .findings
            .iter()
            .filter(|f| {
                f.rule == Rule::BugReferences && f.message.contains("do not mention expected")
            })
            .collect();
        assert_eq!(missing.len(), 2, "findings: {:?}", submitted.findings);
        assert!(
            missing
                .iter()
                .all(|f| f.file == "foo.changes" && f.line == 0),
            "findings: {:?}",
            submitted.findings
        );
        assert!(missing.iter().any(|f| f.message.contains("CVE-2026-12345")));
        assert!(missing.iter().any(|f| f.message.contains("boo#1234567")));
    }

    #[test]
    fn expected_cve_with_no_added_entry_is_flagged_at_the_fallback_location() {
        // The submission only edits an old entry to carry the
        // citation: no entry is added, so the citation cannot
        // satisfy the check and the finding lands at the fallback
        // location.
        let sep = "-".repeat(67);
        let target_changes = format!(
            "{sep}\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.0\n\n{sep}\nTue May 26 10:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n- Initial package\n"
        );
        let local_changes = format!(
            "{sep}\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.0\n  * Fix a heap overflow (CVE-2026-12345)\n\n{sep}\nTue May 26 10:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n- Initial package\n"
        );
        let target = snapshot(&[("foo.spec", SPEC), ("foo.changes", &target_changes)]);
        let local = snapshot(&[("foo.spec", SPEC), ("foo.changes", &local_changes)]);
        let (cves, _) = expected_sets(&["CVE-2026-12345"], &[]);
        let expected = ExpectedRefs {
            cves: Some(&cves),
            ..Default::default()
        };
        let submitted = validate_prepared(
            PreparedValidation::new(&local, Some(&target)),
            &ValidateOptions {
                entries: 1,
                ..Default::default()
            },
            &expected,
            true,
        );
        let missing: Vec<&Finding> = submitted
            .findings
            .iter()
            .filter(|f| {
                f.rule == Rule::BugReferences && f.message.contains("do not mention expected")
            })
            .collect();
        assert_eq!(missing.len(), 1, "findings: {:?}", submitted.findings);
        assert!(missing[0].message.contains("CVE-2026-12345"));
        assert_eq!(missing[0].file, "foo.changes");
        assert_eq!(missing[0].line, 0);
    }

    #[test]
    fn expected_refs_do_not_run_without_expected_ids() {
        let local = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file("- Update to 2.0\n  * Fix a crash", "- Initial package"),
            ),
        ]);
        let report = validate(&local, None, &ValidateOptions::default());
        assert!(
            report
                .findings
                .iter()
                .all(|f| !f.message.contains("do not mention expected")),
            "findings: {:?}",
            report.findings
        );
        // And no skip is recorded for the completeness half: the
        // rule ran its format half.
        assert!(
            report.skipped.iter().all(|s| s.rule != Rule::BugReferences),
            "skipped: {:?}",
            report.skipped
        );
    }

    #[test]
    fn parse_expected_bug_ref_accepts_boo_bsc_gh_and_normalizes_case() {
        assert_eq!(
            parse_expected_bug_ref("boo#1234567").unwrap(),
            "boo#1234567"
        );
        assert_eq!(
            parse_expected_bug_ref("BSC#7654321").unwrap(),
            "bsc#7654321"
        );
        assert_eq!(parse_expected_bug_ref("Gh#123").unwrap(), "gh#123");
        // Canonical ids never carry leading zeros: they are stripped.
        assert_eq!(parse_expected_bug_ref("boo#00123").unwrap(), "boo#123");
        assert_eq!(parse_expected_bug_ref("BOO#000123").unwrap(), "boo#123");
    }

    #[test]
    fn parse_expected_bug_ref_refuses_bnc_and_malformed_refs() {
        let bnc = parse_expected_bug_ref("bnc#1234567").unwrap_err();
        assert!(bnc.to_string().contains("boo# or bsc#"), "error: {bnc}");
        assert!(parse_expected_bug_ref("boo#").is_err());
        assert!(parse_expected_bug_ref("boo#0000").is_err());
        assert!(parse_expected_bug_ref("boo#0").is_err());
        assert!(parse_expected_bug_ref("boo#12a").is_err());
        assert!(parse_expected_bug_ref("1234567").is_err());
        assert!(parse_expected_bug_ref("boo1234567").is_err());
        assert!(parse_expected_bug_ref("").is_err());
    }

    #[test]
    fn target_rules_submission_carries_entry_patches_mentioned_in_changelog_entry_sequence() {
        let target_spec = SPEC.replace("Version:        2.0", "Version:        1.0");
        let target = snapshot(&[
            ("foo.spec", &target_spec),
            (
                "foo.changes",
                &changes_file("- Update to 1.0", "- Initial package"),
            ),
            ("foo-1.0.tar.gz", "binary"),
            ("old.patch", "diff"),
        ]);
        // Local: version bump, old patch dropped, new patch added but
        // not mentioned; .changes identical to the target.
        let local_spec = SPEC.replace(
            "Patch0:         fix-crash.patch",
            "Patch0:         new.patch",
        );
        let local = snapshot(&[
            ("foo.spec", &local_spec),
            (
                "foo.changes",
                &changes_file("- Update to 1.0", "- Initial package"),
            ),
            ("foo-2.0.tar.gz", "binary"),
            ("new.patch", "diff"),
        ]);
        let report = validate(&local, Some(&target), &ValidateOptions::default());
        // submission-carries-entry: no .changes differs. patches-mentioned-in-changelog: old.patch dropped and
        // new.patch added, neither named.
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule == Rule::SubmissionCarriesEntry)
        );
        let patches_mentioned: Vec<&Finding> = report
            .findings
            .iter()
            .filter(|f| f.rule == Rule::PatchesMentionedInChangelog)
            .collect();
        assert_eq!(patches_mentioned.len(), 2);
        // entry-sequence target-relative: the newest local entry is not newer
        // than the target's (same timestamp).
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule == Rule::EntrySequence)
        );
    }

    #[test]
    fn target_rules_patches_mentioned_in_changelog_passes_when_patches_are_named() {
        let target_spec = SPEC.replace("Version:        2.0", "Version:        1.0");
        let target = snapshot(&[
            ("foo.spec", &target_spec),
            (
                "foo.changes",
                &changes_file("- Update to 1.0", "- Initial package"),
            ),
            ("foo-1.0.tar.gz", "binary"),
            ("old.patch", "diff"),
        ]);
        let local_spec = SPEC.replace(
            "Patch0:         fix-crash.patch",
            "Patch0:         new.patch",
        );
        let local = snapshot(&[
            ("foo.spec", &local_spec),
            (
                "foo.changes",
                &changes_file(
                    "- Update to 2.0\n  * Drop old.patch, add new.patch",
                    "- Initial package",
                ),
            ),
            ("foo-2.0.tar.gz", "binary"),
            ("new.patch", "diff"),
        ]);
        let report = validate(&local, Some(&target), &ValidateOptions::default());
        assert!(
            !report
                .findings
                .iter()
                .any(|f| f.rule == Rule::PatchesMentionedInChangelog)
        );
        assert!(
            !report
                .findings
                .iter()
                .any(|f| f.rule == Rule::SubmissionCarriesEntry)
        );
    }

    #[test]
    fn target_rules_empty_existing_target_flags_added_patches() {
        // An existing-but-empty target is not a new package:
        // the fetch returns None for a missing target, so a
        // snapshot here means the target exists. Every added
        // patch is unmentioned, like changes-patches.sh on the
        // same pair; the pair-based rules have no target pair
        // to compare and skip with their no-pair reasons.
        let target = snapshot(&[]);
        let local_spec = SPEC.replace(
            "Patch0:         fix-crash.patch",
            "Patch0:         new.patch",
        );
        let local = snapshot(&[
            ("foo.spec", &local_spec),
            (
                "foo.changes",
                &changes_file("- Update to 2.0", "- Initial package"),
            ),
            ("foo-2.0.tar.gz", "binary"),
            ("new.patch", "diff"),
        ]);
        let report = validate(&local, Some(&target), &ValidateOptions::default());
        let patches_mentioned: Vec<&Finding> = report
            .findings
            .iter()
            .filter(|f| f.rule == Rule::PatchesMentionedInChangelog)
            .collect();
        assert_eq!(
            patches_mentioned.len(),
            1,
            "findings: {:?}",
            report.findings
        );
        assert!(
            patches_mentioned[0].message.contains("new.patch"),
            "{}",
            patches_mentioned[0].message
        );
        assert!(
            !report
                .skipped
                .iter()
                .any(|s| s.reason.contains("new package")),
            "skipped: {:?}",
            report.skipped
        );
        assert!(report.skipped.iter().any(|s| {
            s.rule == Rule::SpecChangeCoverage
                && s.reason
                    .contains("no .changes file with a spec in both snapshots")
        }));
        assert!(report.skipped.iter().any(|s| {
            s.rule == Rule::EntryClaimsMatchDiff
                && s.reason
                    .contains("no .changes file with a spec in both snapshots")
        }));
        assert!(report.skipped.iter().any(|s| s.rule == Rule::EntrySequence
            && s.reason.contains("target exists but has no .changes files")));
        assert!(
            report
                .skipped
                .iter()
                .any(|s| s.rule == Rule::ChangesFileFormat
                    && s.reason.contains("target exists but has no .changes files"))
        );
    }

    #[test]
    fn target_rules_skip_per_file_without_a_target_pair() {
        // The target has .changes files, but none named like the
        // local one (a renamed package, or a second local file the
        // target lacks): the pair-based rules cannot run for that
        // file — they skip naming it, like the empty-target
        // rule-level skips, instead of silently continuing.
        let target = snapshot(&[(
            "bar.changes",
            &changes_file("- Old entry", "- Initial package"),
        )]);
        let local = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file("- Update to 2.0", "- Initial package"),
            ),
        ]);
        let report = validate(&local, Some(&target), &ValidateOptions::default());
        assert!(report.skipped.iter().any(|s| {
            s.rule == Rule::EntrySequence
                && s.reason
                    .contains("target has no .changes file named foo.changes")
        }));
        assert!(report.skipped.iter().any(|s| {
            s.rule == Rule::ChangesFileFormat
                && s.reason
                    .contains("target has no .changes file named foo.changes")
        }));
    }

    #[test]
    fn target_rules_skip_per_file_without_a_parseable_newest_timestamp() {
        // A local .changes file whose newest entry's header does not
        // parse has no newest timestamp to compare, and an empty
        // .changes file has no entries at all: the
        // newest-entry-vs-target check cannot run for either file —
        // they skip naming the file, like the no-target-pair skip,
        // instead of silently continuing.
        let sep = "-".repeat(67);
        let target = snapshot(&[
            (
                "foo.changes",
                &changes_file("- Update to 1.0", "- Initial package"),
            ),
            (
                "bar.changes",
                &changes_file("- Update to 1.0", "- Initial package"),
            ),
        ]);
        let local = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &format!("{sep}\nnot a header line\n\n- Update to 2.0\n"),
            ),
            ("bar.changes", ""),
        ]);
        let report = validate(&local, Some(&target), &ValidateOptions::default());
        assert!(report.skipped.iter().any(|s| s.rule == Rule::EntrySequence
            && s.reason.contains("foo.changes")
            && s.reason.contains("no parseable newest timestamp")));
        assert!(report.skipped.iter().any(|s| s.rule == Rule::EntrySequence
            && s.reason.contains("bar.changes")
            && s.reason.contains("no parseable newest timestamp")));

        // An empty target is covered by the rule-level skip above:
        // no per-file skip is recorded for the same non-run.
        let empty_target = snapshot(&[]);
        let report = validate(&local, Some(&empty_target), &ValidateOptions::default());
        assert!(report.skipped.iter().any(|s| s.rule == Rule::EntrySequence
            && s.reason.contains("target exists but has no .changes files")));
        assert!(
            !report.skipped.iter().any(|s| s.rule == Rule::EntrySequence
                && s.reason.contains("no parseable newest timestamp"))
        );
    }

    #[test]
    fn target_rules_deleted_changes_file_lines_are_not_mentions() {
        // A patch mentioned only in a deleted `.changes` file
        // is unmentioned: the +/- lines come from the local
        // (new-side) files only, like changes-patches.sh.
        let target = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file("- Update to 1.0", "- Initial package"),
            ),
            (
                "extra.changes",
                &changes_file("- Fix fix.patch", "- Initial package"),
            ),
            ("fix.patch", "diff"),
        ]);
        // Local: extra.changes and fix.patch both deleted; the
        // newest foo.changes entry does not mention fix.patch.
        let local = snapshot(&[
            ("foo.spec", SPEC),
            ("foo.changes", &changes_file_with_newest("- Update to 2.0")),
        ]);
        let report = validate(&local, Some(&target), &ValidateOptions::default());
        let patches_mentioned: Vec<&Finding> = report
            .findings
            .iter()
            .filter(|f| f.rule == Rule::PatchesMentionedInChangelog)
            .collect();
        assert_eq!(
            patches_mentioned.len(),
            1,
            "findings: {:?}",
            report.findings
        );
        assert!(
            patches_mentioned[0].message.contains("fix.patch"),
            "{}",
            patches_mentioned[0].message
        );
    }

    #[test]
    fn target_rules_deleted_changes_file_lines_are_not_mentions_when_named_locally() {
        // Control: the same deleted file, but the local newest
        // entry names the dropped patch — mentioned, no finding.
        let target = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file("- Update to 1.0", "- Initial package"),
            ),
            (
                "extra.changes",
                &changes_file("- Fix fix.patch", "- Initial package"),
            ),
            ("fix.patch", "diff"),
        ]);
        let local = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file_with_newest("- Update to 2.0\n  * Drop fix.patch"),
            ),
        ]);
        let report = validate(&local, Some(&target), &ValidateOptions::default());
        assert!(
            !report
                .findings
                .iter()
                .any(|f| f.rule == Rule::PatchesMentionedInChangelog)
        );
    }

    #[test]
    fn target_rules_old_entries_must_match_after_normalization() {
        let target = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file("- Update to 1.0", "- Initial package"),
            ),
        ]);
        let local = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file("- Update to 2.0", "- Initial package (edited)"),
            ),
        ]);
        let report = validate(&local, Some(&target), &ValidateOptions::default());
        assert!(report.findings.iter().any(
            |f| f.rule == Rule::ChangesFileFormat && f.message.contains("older entry differs")
        ));
    }

    #[test]
    fn target_rules_replacing_the_only_old_entry_rewrites_history() {
        // The target holds a single entry and
        // the submission replaces it with two new entries: the
        // inherited history is gone, reported as the one history
        // finding — never by comparing a new entry against the
        // removed one.
        let sep = "-".repeat(67);
        let target_changes = format!(
            "{sep}\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.0\n"
        );
        let local_changes = format!(
            "{sep}\nWed Jun  3 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.2\n\n{sep}\nTue Jun  2 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.1\n"
        );
        let target = snapshot(&[("foo.spec", SPEC), ("foo.changes", &target_changes)]);
        let local = snapshot(&[("foo.spec", SPEC), ("foo.changes", &local_changes)]);
        let report = validate(
            &local,
            Some(&target),
            &ValidateOptions {
                entries: 2,
                ..Default::default()
            },
        );
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule == Rule::ChangesFileFormat
                    && f.message.contains("history is not preserved")),
            "findings: {:?}",
            report.findings
        );
    }

    #[test]
    fn target_rules_reheaded_and_typo_fixed_old_entry_rewrites_history() {
        // OCR nit 1 on merged #1256 (head ecd576b): a re-headed old
        // entry whose body also differs - a typo fix - has no
        // header twin and no exact body twin, so the loop fell
        // through to the 'removed' branch. The entry is present
        // and edited, so it reports as differing, like the
        // header-twin and body-twin branches; a genuinely removed
        // entry still reports as removed (see
        // target_rules_old_entries_do_not_compare_a_new_entry_against_a_removed_old_entry).
        let sep = "-".repeat(67);
        let target_changes = format!(
            "{sep}\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Fix teh crash (CVE-2026-12345)\n"
        );
        let local_changes = format!(
            "{sep}\nTue Jun  2 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Fix the crash (CVE-2026-12345)\n"
        );
        let target = snapshot(&[("foo.spec", SPEC), ("foo.changes", &target_changes)]);
        let local = snapshot(&[("foo.spec", SPEC), ("foo.changes", &local_changes)]);
        let report = validate(&local, Some(&target), &ValidateOptions::default());
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule == Rule::ChangesFileFormat
                    && f.message.contains("history is not preserved")),
            "findings: {:?}",
            report.findings
        );
    }

    #[test]
    fn target_rules_old_entries_still_flag_an_edited_old_entry_above_the_matched_suffix() {
        // Guard: suffix alignment must not lose edit detection.
        // The submission adds one entry and edits the older entry
        // above the surviving last entry — the edit still flags,
        // compared against its own header twin, not positionally.
        let target = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file("- Update to 1.0", "- Initial package"),
            ),
        ]);
        let local = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file_with_newest("- Update to 2.0")
                    .replace("- Update to 1.0", "- Update to 1.0 (edited)"),
            ),
        ]);
        let report = validate(&local, Some(&target), &ValidateOptions::default());
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule == Rule::ChangesFileFormat
                    && f.message.contains("older entry differs")),
            "findings: {:?}",
            report.findings
        );
    }

    #[test]
    fn target_rules_old_entries_flag_a_reheaded_old_entry_above_the_matched_suffix() {
        // Guard: the submission adds one entry and corrects the
        // header of the older entry above the surviving last entry
        // (one second later). The re-head still flags — the edit
        // is policed here, so the expected-refs check can rely on
        // reconciliation dropping the re-headed entry.
        let target = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file("- Update to 1.0", "- Initial package"),
            ),
        ]);
        let local_changes = changes_file_with_newest("- Update to 2.0").replace(
            "Wed May 27 16:31:48 UTC 2026",
            "Wed May 27 16:31:49 UTC 2026",
        );
        let local = snapshot(&[("foo.spec", SPEC), ("foo.changes", &local_changes)]);
        let report = validate(&local, Some(&target), &ValidateOptions::default());
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule == Rule::ChangesFileFormat
                    && f.message.contains("older entry differs")),
            "findings: {:?}",
            report.findings
        );
    }

    #[test]
    fn target_rules_old_entries_match_when_only_normalization_differs() {
        // The older entry differs only by trailing whitespace —
        // exactly what `generate --write` strips — so changes-file-format stays
        // silent. (CRLF never reaches the comparison: `lines()`
        // strips it at parse time.) The local file carries one
        // genuinely new entry on top, so the comparison runs over
        // the two older entries, headers included.
        let target = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file("- Update to 1.0", "- Initial package"),
            ),
        ]);
        let sep = "-".repeat(67);
        let local_changes = format!(
            "{sep}\nThu May 28 10:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.0\n\n{sep}\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 1.0\n\n{sep}\nTue May 26 10:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n- Initial package   \n"
        );
        let local = snapshot(&[("foo.spec", SPEC), ("foo.changes", &local_changes)]);
        let report = validate(&local, Some(&target), &ValidateOptions::default());
        assert!(!report.findings.iter().any(
            |f| f.rule == Rule::ChangesFileFormat && f.message.contains("older entry differs")
        ));
    }

    #[test]
    fn target_rules_dropping_the_trailing_blank_line_rewrites_history() {
        // The target's .changes ends in a blank line and the local
        // file does not: the inherited closing blank line was
        // dropped, an unrelated deletion hunk at the file tail.
        // History preservation refuses it; the file-ending check
        // alone passes on both forms, and a recorded deliberate
        // rewrite passes with the finding skipped, not silent.
        let target = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &format!("{}\n", changes_file("- Update to 1.0", "- Initial package")),
            ),
        ]);
        let local = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file_with_newest("- Update to 2.0\n  * Fix a crash (boo#123456)"),
            ),
        ]);
        let report = validate(&local, Some(&target), &ValidateOptions::default());
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule == Rule::ChangesFileFormat
                    && f.message.contains("history is not preserved"))
        );
        assert!(!report.findings.iter().any(
            |f| f.rule == Rule::ChangesFileFormat && f.message.contains("trailing blank line")
        ));
        let report = validate_with_overrides(
            &local,
            Some(&target),
            &ValidateOptions::default(),
            ValidationOverrides {
                history_rewrite_allowed: true,
                ..ValidationOverrides::default()
            },
        );
        assert!(
            !report
                .findings
                .iter()
                .any(|f| f.rule == Rule::ChangesFileFormat
                    && f.message.contains("history is not preserved"))
        );
        assert!(
            report
                .skipped
                .iter()
                .any(|s| s.rule == Rule::ChangesFileFormat
                    && s.reason.contains("history rewrite is allowed"))
        );
    }

    #[test]
    fn force_changes_nothing_in_the_direct_report() {
        // The direct report has no severity to downgrade:
        // `force` leaves every finding standing, exactly as
        // the default overrides report it. The downgrade to
        // warnings is the registry run's behaviour.
        let target = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &format!("{}\n", changes_file("- Update to 1.0", "- Initial package")),
            ),
        ]);
        let local = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file_with_newest("- Update to 2.0\n  * Fix a crash (boo#123456)"),
            ),
        ]);
        let baseline = validate(&local, Some(&target), &ValidateOptions::default());
        assert!(!baseline.findings.is_empty());
        let forced = validate_with_overrides(
            &local,
            Some(&target),
            &ValidateOptions::default(),
            ValidationOverrides {
                force: true,
                ..ValidationOverrides::default()
            },
        );
        assert_eq!(forced.findings, baseline.findings);
        assert_eq!(forced.skipped, baseline.skipped);
    }

    #[test]
    fn target_rules_trailing_blank_line_is_kept_without_a_finding() {
        // Keeping the target's trailing blank line is not a
        // finding: the single blank line closing the last entry is
        // optional at EOF, and requiring its trim put an unrelated
        // deletion hunk into the submission (tmux 3.8a). The older
        // entries match and the ending is accepted as inherited.
        let target = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &format!("{}\n", changes_file("- Update to 1.0", "- Initial package")),
            ),
        ]);
        let local = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &format!(
                    "{}\n",
                    changes_file_with_newest("- Update to 2.0\n  * Fix a crash (boo#123456)")
                ),
            ),
        ]);
        let report = validate(&local, Some(&target), &ValidateOptions::default());
        assert!(!report.findings.iter().any(
            |f| f.rule == Rule::ChangesFileFormat && f.message.contains("trailing blank line")
        ));
        assert!(!report.findings.iter().any(
            |f| f.rule == Rule::ChangesFileFormat && f.message.contains("older entry differs")
        ));
    }

    #[test]
    fn target_rules_history_covers_preamble_reorder_and_canonical_ending() {
        // The suffix comparison sees what the entry match could
        // not: a dropped preamble and reordered older entries
        // rewrite history, while the canonical ending a prepend
        // writes — excess blank lines collapsed to one, a missing
        // final newline added — preserves it.
        let sep = "-".repeat(67);
        let newest = format!(
            "{sep}\nTue Jun  2 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.0\n  * Fix a crash (boo#123456)\n\n"
        );
        let history = changes_file("- Update to 1.0", "- Initial package");
        let target = snapshot(&[
            ("foo.spec", SPEC),
            ("foo.changes", &format!("preamble\n{history}")),
        ]);
        let dropped_preamble = snapshot(&[
            ("foo.spec", SPEC),
            ("foo.changes", &format!("{newest}{history}")),
        ]);
        let report = validate(
            &dropped_preamble,
            Some(&target),
            &ValidateOptions::default(),
        );
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule == Rule::ChangesFileFormat
                    && f.message.contains("history is not preserved")),
            "findings: {:?}",
            report.findings
        );

        // Reordered older entries: every entry survives, the
        // history does not.
        let entry_a = format!(
            "{sep}\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 1.0\n\n"
        );
        let entry_b = format!(
            "{sep}\nTue May 26 10:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n- Initial package\n"
        );
        let target = snapshot(&[
            ("foo.spec", SPEC),
            ("foo.changes", &format!("{entry_a}{entry_b}")),
        ]);
        let reordered = snapshot(&[
            ("foo.spec", SPEC),
            ("foo.changes", &format!("{newest}{entry_b}{entry_a}")),
        ]);
        let report = validate(
            &reordered,
            Some(&target),
            &ValidateOptions {
                entries: 3,
                ..Default::default()
            },
        );
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule == Rule::ChangesFileFormat
                    && f.message.contains("history is not preserved")),
            "findings: {:?}",
            report.findings
        );

        // Canonical endings preserve: excess trailing blanks
        // collapse to the one closing blank, and a missing final
        // newline is added — exactly what a prepend writes.
        for (target_text, local_text) in [
            (format!("{history}\n\n"), format!("{newest}{history}\n")),
            (
                history.trim_end_matches('\n').to_string(),
                format!("{newest}{history}"),
            ),
        ] {
            let target = snapshot(&[("foo.spec", SPEC), ("foo.changes", &target_text)]);
            let local = snapshot(&[("foo.spec", SPEC), ("foo.changes", &local_text)]);
            let report = validate(&local, Some(&target), &ValidateOptions::default());
            assert!(
                !report
                    .findings
                    .iter()
                    .any(|f| f.rule == Rule::ChangesFileFormat
                        && f.message.contains("history is not preserved")),
                "findings: {:?}",
                report.findings
            );
        }
    }

    #[test]
    fn target_rules_added_preamble_and_verbatim_ending() {
        // Only the entries a submission adds sit above the
        // inherited history: junk or a blank line added before
        // the first separator rewrites it, even though the
        // target text survives as the exact suffix. An inherited
        // preamble kept as-is (up to normalization) does not,
        // and neither does keeping the target ending verbatim
        // when a prepend would canonicalize it — the ending
        // check judges that form on its own.
        let sep = "-".repeat(67);
        let newest = format!(
            "{sep}\nTue Jun  2 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.0\n\n"
        );
        let history = changes_file("- Update to 1.0", "- Initial package");
        let target = snapshot(&[("foo.spec", SPEC), ("foo.changes", &history)]);
        for local_text in [
            format!("junk\n{newest}{history}"),
            format!("\n{newest}{history}"),
            format!("junk\n{history}"),
        ] {
            let local = snapshot(&[("foo.spec", SPEC), ("foo.changes", &local_text)]);
            let report = validate(&local, Some(&target), &ValidateOptions::default());
            assert!(
                report
                    .findings
                    .iter()
                    .any(|f| f.rule == Rule::ChangesFileFormat
                        && f.message.contains("history is not preserved")),
                "findings: {:?}",
                report.findings
            );
        }
        let target = snapshot(&[
            ("foo.spec", SPEC),
            ("foo.changes", &format!("preamble  \n{history}")),
        ]);
        let local = snapshot(&[
            ("foo.spec", SPEC),
            ("foo.changes", &format!("preamble\n{history}")),
        ]);
        let report = validate(&local, Some(&target), &ValidateOptions::default());
        assert!(
            !report
                .findings
                .iter()
                .any(|f| f.rule == Rule::ChangesFileFormat
                    && f.message.contains("history is not preserved")),
            "findings: {:?}",
            report.findings
        );
        // A blank-only or empty target carries no history to
        // rewrite: the canonical form reads it as empty, so a
        // standard entry above it preserves history even when
        // the verbatim blank text also strips as a suffix, and
        // an entry missing its final newline over an empty
        // target is the file-ending check's finding alone. A
        // BOM before the added entry is a normalization-only
        // difference. Text glued onto the history's first line
        // is an added preamble and fires.
        for (target_text, local_text, preserved) in [
            ("\n\n".to_string(), newest.clone(), true),
            (
                String::new(),
                newest.trim_end_matches('\n').to_string(),
                true,
            ),
            (history.clone(), format!("\u{feff}{newest}{history}"), true),
            (history.clone(), format!("junk{history}"), false),
        ] {
            let target = snapshot(&[("foo.spec", SPEC), ("foo.changes", &target_text)]);
            let local = snapshot(&[("foo.spec", SPEC), ("foo.changes", &local_text)]);
            let report = validate(&local, Some(&target), &ValidateOptions::default());
            assert_eq!(
                !report
                    .findings
                    .iter()
                    .any(|f| f.rule == Rule::ChangesFileFormat
                        && f.message.contains("history is not preserved")),
                preserved,
                "target {target_text:?} findings: {:?}",
                report.findings
            );
        }
        for target_text in [
            format!("{history}\n\n"),
            history.trim_end_matches('\n').to_string(),
        ] {
            let local_text = format!("{newest}{target_text}");
            let target = snapshot(&[("foo.spec", SPEC), ("foo.changes", &target_text)]);
            let local = snapshot(&[("foo.spec", SPEC), ("foo.changes", &local_text)]);
            let report = validate(&local, Some(&target), &ValidateOptions::default());
            assert!(
                !report
                    .findings
                    .iter()
                    .any(|f| f.rule == Rule::ChangesFileFormat
                        && f.message.contains("history is not preserved")),
                "findings: {:?}",
                report.findings
            );
        }
    }

    #[test]
    fn target_rules_old_entries_still_differ_when_the_last_entry_is_edited() {
        // Trimming the blank line forgives only the blank line: an
        // edited bullet in the last entry still flags, even on a
        // file whose trailing blank line was trimmed.
        let target = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &format!("{}\n", changes_file("- Update to 1.0", "- Initial package")),
            ),
        ]);
        let local = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file_with_newest("- Update to 2.0\n  * Fix a crash (boo#123456)")
                    .replace("- Initial package", "- Initial package (edited)"),
            ),
        ]);
        let report = validate(&local, Some(&target), &ValidateOptions::default());
        assert!(report.findings.iter().any(
            |f| f.rule == Rule::ChangesFileFormat && f.message.contains("older entry differs")
        ));
    }

    #[test]
    fn target_rules_dropping_a_whitespace_only_tail_rewrites_history() {
        // A trailing whitespace-only line is the closing blank
        // line once the whole-file normalization trims each line,
        // so dropping it rewrites history like dropping a blank
        // line; the local file ending alone is clean.
        let target = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &format!(
                    "{}   \n",
                    changes_file("- Update to 1.0", "- Initial package")
                ),
            ),
        ]);
        let local = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file_with_newest("- Update to 2.0\n  * Fix a crash (boo#123456)"),
            ),
        ]);
        let report = validate(&local, Some(&target), &ValidateOptions::default());
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule == Rule::ChangesFileFormat
                    && f.message.contains("history is not preserved"))
        );
        assert!(!report.findings.iter().any(
            |f| f.rule == Rule::ChangesFileFormat && f.message.contains("trailing blank line")
        ));
    }

    #[test]
    fn target_rules_adding_a_whitespace_only_tail_rewrites_history() {
        // Symmetric: the local file's trailing whitespace-only line
        // is a closing blank line the target does not carry, added
        // at the file tail; history preservation refuses it even
        // though the file-ending check accepts the form.
        let target = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file("- Update to 1.0", "- Initial package"),
            ),
        ]);
        let local = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &format!(
                    "{}   \n",
                    changes_file_with_newest("- Update to 2.0\n  * Fix a crash (boo#123456)")
                ),
            ),
        ]);
        let report = validate(&local, Some(&target), &ValidateOptions::default());
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule == Rule::ChangesFileFormat
                    && f.message.contains("history is not preserved"))
        );
        assert!(!report.findings.iter().any(
            |f| f.rule == Rule::ChangesFileFormat && f.message.contains("trailing blank line")
        ));
    }

    #[test]
    fn target_rules_old_entries_match_across_legacy_encodings() {
        // PROBE3: the local older entry is Latin-1 (`- Fix the
        // thé` with a 0xE9 byte) and the target's is UTF-8. The
        // local snapshot is normalized at load, so the two read as
        // the same entry and changes-file-format stays silent — a lossy re-decode
        // (U+FFFD) would have flagged it.
        let target = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file("- Update to 1.0", "- Fix the thé"),
            ),
        ]);
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("foo.spec"), SPEC).unwrap();
        let sep = "-".repeat(67);
        let local_changes = format!(
            "{sep}\nThu May 28 10:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.0\n\n{sep}\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 1.0\n\n{sep}\nTue May 26 10:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n- Fix the thé\n"
        );
        // The older entry's `thé` is Latin-1: its UTF-8 bytes
        // C3 A9 become the single byte E9.
        let mut local_bytes = local_changes.into_bytes();
        let needle = "thé".as_bytes();
        let pos = local_bytes
            .windows(needle.len())
            .position(|window| window == needle)
            .expect("the older entry carries thé");
        local_bytes.splice(pos + 2..pos + 4, [0xE9]);
        std::fs::write(dir.path().join("foo.changes"), &local_bytes).unwrap();
        let local = PackageSnapshot::from_dir(dir.path()).unwrap();
        assert!(local.files["foo.changes"].contains("Fix the thé"));
        assert!(!local.files["foo.changes"].contains('\u{FFFD}'));
        let report = validate(&local, Some(&target), &ValidateOptions::default());
        assert!(!report.findings.iter().any(
            |f| f.rule == Rule::ChangesFileFormat && f.message.contains("older entry differs")
        ));
    }

    #[test]
    fn from_dir_with_bytes_reads_baselibs_and_service() {
        // The byte view carries baselibs.conf and _service for
        // their validators; the plain load reads neither.
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("foo.spec"), SPEC).unwrap();
        std::fs::write(dir.path().join("baselibs.conf"), "foo\n").unwrap();
        std::fs::write(dir.path().join("_service"), "<services/>\n").unwrap();
        std::fs::write(dir.path().join("foo-2.0.tar.gz"), "binary").unwrap();
        let (snapshot, bytes) = PackageSnapshot::from_dir_with_bytes(dir.path()).unwrap();
        assert_eq!(bytes["baselibs.conf"], b"foo\n");
        assert_eq!(bytes["_service"], b"<services/>\n");
        assert!(
            !bytes.contains_key("foo-2.0.tar.gz"),
            "tarball bytes are not read"
        );
        assert_eq!(snapshot.files["baselibs.conf"], "");
        let plain = PackageSnapshot::from_dir(dir.path()).unwrap();
        assert!(plain.files.contains_key("_service"));
    }

    #[test]
    fn from_pairs_duplicate_names_report_ambiguous() {
        // Duplicate names with differing content collapse to
        // no single copy: validation reports the ambiguity
        // instead of judging whichever copy came last.
        // Identical duplicates are one copy and stay quiet.
        let local = PackageSnapshot::from_pairs(&[
            ("foo.spec".to_string(), SPEC.to_string()),
            ("foo.spec".to_string(), SPEC_NO_CHANGELOG.to_string()),
            (
                "foo.changes".to_string(),
                changes_file("- Update to 2.0", "- Initial package"),
            ),
        ]);
        let report = validate(&local, None, &ValidateOptions::default());
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule.id() == "duplicate-file-name" && f.file == "foo.spec"),
            "findings: {:?}",
            report.findings
        );
        let local = PackageSnapshot::from_pairs(&[
            ("foo.spec".to_string(), SPEC.to_string()),
            ("foo.spec".to_string(), SPEC.to_string()),
            (
                "foo.changes".to_string(),
                changes_file("- Update to 2.0", "- Initial package"),
            ),
        ]);
        let report = validate(&local, None, &ValidateOptions::default());
        assert!(
            !report
                .findings
                .iter()
                .any(|f| f.rule.id() == "duplicate-file-name"),
            "findings: {:?}",
            report.findings
        );
    }

    #[test]
    fn submission_scoping_keeps_duplicate_file_name_in_both_orders() {
        // The retained copy of a duplicated `foo.changes`
        // equalling the target gives the file no submission
        // scope; scoping must still keep the duplicate finding,
        // in either input order, and for a duplicate in the
        // target snapshot too. Another changelog changed, so
        // the submission is not empty.
        let target_changes = changes_file("- Update to 2.0", "- Initial package");
        let other_changes = changes_file("- Update to 2.1", "- Initial package");
        let bar_target = changes_file("- Update to 1.0", "- Initial package");
        let bar_local = changes_file("- Update to 1.1", "- Initial package");
        let target = PackageSnapshot::from_pairs(&[
            ("foo.spec".to_string(), SPEC.to_string()),
            ("foo.changes".to_string(), target_changes.clone()),
            ("bar.changes".to_string(), bar_target.clone()),
        ]);
        for copies in [
            [target_changes.clone(), other_changes.clone()],
            [other_changes.clone(), target_changes.clone()],
        ] {
            let local = PackageSnapshot::from_pairs(&[
                ("foo.spec".to_string(), SPEC.to_string()),
                ("foo.changes".to_string(), copies[0].clone()),
                ("foo.changes".to_string(), copies[1].clone()),
                ("bar.changes".to_string(), bar_local.clone()),
            ]);
            let report = validate_prepared(
                PreparedValidation::new(&local, Some(&target)),
                &ValidateOptions::default(),
                &ExpectedRefs::default(),
                true,
            );
            assert!(
                report
                    .findings
                    .iter()
                    .any(|f| { f.rule == Rule::DuplicateFileName && f.file == "foo.changes" }),
                "findings: {:?}",
                report.findings
            );
        }
        // Duplicate in the target, local copy equal to the
        // retained target copy.
        let dup_target = PackageSnapshot::from_pairs(&[
            ("foo.spec".to_string(), SPEC.to_string()),
            ("foo.changes".to_string(), target_changes.clone()),
            ("foo.changes".to_string(), other_changes),
            ("bar.changes".to_string(), bar_target),
        ]);
        let local = PackageSnapshot::from_pairs(&[
            ("foo.spec".to_string(), SPEC.to_string()),
            ("foo.changes".to_string(), target_changes),
            ("bar.changes".to_string(), bar_local),
        ]);
        let report = validate_prepared(
            PreparedValidation::new(&local, Some(&dup_target)),
            &ValidateOptions::default(),
            &ExpectedRefs::default(),
            true,
        );
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule == Rule::DuplicateFileName && f.file == "foo.changes"),
            "findings: {:?}",
            report.findings
        );
    }

    #[test]
    fn from_dir_judges_hidden_judged_files_and_refuses_name_collisions() {
        // A dot-prefixed spec/keyring/signature the listing
        // would carry is judged locally, not dropped; an
        // ordinary hidden file stays skipped.
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("foo.spec"), SPEC).unwrap();
        std::fs::write(dir.path().join(".foo.keyring"), "keyring").unwrap();
        std::fs::write(dir.path().join(".src.tar.gz.asc"), "signature").unwrap();
        std::fs::write(dir.path().join(".src.tar.gz"), "payload").unwrap();
        std::fs::write(dir.path().join(".gitignore"), "target\n").unwrap();
        let (snapshot, bytes) = PackageSnapshot::from_dir_with_bytes(dir.path()).unwrap();
        assert!(
            snapshot.files.contains_key(".foo.keyring"),
            "{:?}",
            snapshot.files
        );
        assert!(
            snapshot.files.contains_key(".src.tar.gz.asc"),
            "{:?}",
            snapshot.files
        );
        assert!(
            !snapshot.files.contains_key(".gitignore"),
            "{:?}",
            snapshot.files
        );
        assert_eq!(bytes[".foo.keyring"], b"keyring");
        assert_eq!(bytes[".src.tar.gz.asc"], b"signature");
        assert!(
            snapshot.files.contains_key(".src.tar.gz"),
            "{:?}",
            snapshot.files
        );
        // The name-only load carries the hidden signed
        // payload too: presence by name does not depend on
        // collecting bytes.
        let plain = PackageSnapshot::from_dir(dir.path()).unwrap();
        assert!(plain.files.contains_key(".src.tar.gz"), "{:?}", plain.files);
        assert!(!plain.files.contains_key(".gitignore"));
        // Two distinct non-UTF-8 names mapping to one lossy
        // spelling refuse instead of overwriting each other.
        // Linux only: the macOS filesystem refuses such names
        // at creation, so the collision cannot arise there.
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::ffi::OsStrExt as _;
            let dir = tempfile::tempdir().unwrap();
            std::fs::write(dir.path().join("foo.spec"), SPEC).unwrap();
            for raw in [b"bad\xff.spec".as_slice(), b"bad\xfe.spec".as_slice()] {
                let name = std::ffi::OsStr::from_bytes(raw);
                std::fs::write(dir.path().join(name), SPEC).unwrap();
            }
            let err = PackageSnapshot::from_dir(dir.path()).unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput, "{err}");
            assert!(err.to_string().contains("collide"), "{err}");
        }
    }

    #[test]
    fn from_dir_bounds_entries_and_total_bytes() {
        // The listing and the total content read are bounded
        // beside the per-file cap: many entries, or many
        // files whose bytes add up past the total, refuse
        // instead of accumulating.
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("foo.spec"), SPEC).unwrap();
        std::fs::write(dir.path().join("foo.changes"), "x".repeat(64)).unwrap();
        std::fs::write(dir.path().join("foo-2.0.tar.gz"), "binary").unwrap();
        // Under both bounds the load succeeds.
        PackageSnapshot::from_dir_with_limits(dir.path(), 3, usize::MAX).unwrap();
        // One entry past the entry bound refuses.
        let err = PackageSnapshot::from_dir_with_limits(dir.path(), 2, usize::MAX).unwrap_err();
        assert!(err.to_string().contains("more than 2 entries"), "{err}");
        // Content past the total bound refuses, naming the
        // file that crossed it.
        let err = PackageSnapshot::from_dir_with_limits(dir.path(), 3, 32).unwrap_err();
        assert!(err.to_string().contains("exceeds 32 bytes"), "{err}");
    }

    #[test]
    #[cfg(unix)]
    fn from_dir_refuses_a_symlinked_spec() {
        // A `.spec` that is a symlink — including one pointing at a
        // perfectly readable file outside the package directory —
        // is refused, not followed: the validator must never read
        // content from outside the directory it was pointed at.
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(&outside, "Name: outside\n").unwrap();
        symlink(outside.path(), dir.path().join("foo.spec")).unwrap();
        let err = PackageSnapshot::from_dir(dir.path()).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[test]
    #[cfg(unix)]
    fn from_dir_refuses_a_dangling_symlinked_spec() {
        // A `.spec` symlink with nothing behind it fails the
        // snapshot as invalid input: the no-follow open refuses
        // the link itself, and a dangling symlink is a broken
        // link, not a missing file. A listed file that cannot be
        // read fails the check, it never reads as an empty file.
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        symlink(dir.path().join("gone.spec"), dir.path().join("foo.spec")).unwrap();
        let err = PackageSnapshot::from_dir(dir.path()).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn missing_procfs_classifies_on_the_typed_cause_not_the_message() {
        // The classification rides on the typed cause the listing
        // error carries: a plain `NotFound` is not a missing
        // procfs even when its message mentions procfs, and the
        // listing error is one even though its kind is the same
        // `NotFound` a vanished file carries. A failure of any
        // other kind is not one either.
        let listed = proc_fd_listing_error(
            "/proc/self/fd/3",
            std::io::Error::new(std::io::ErrorKind::NotFound, "No such file or directory"),
        );
        assert!(is_missing_procfs(&listed));
        let spoof = std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "needs procfs mounted at /proc",
        );
        assert!(!is_missing_procfs(&spoof));
        let vanished =
            std::io::Error::new(std::io::ErrorKind::NotFound, "No such file or directory");
        assert!(!is_missing_procfs(&vanished));
        let denied = std::io::Error::new(std::io::ErrorKind::PermissionDenied, "denied");
        assert!(!is_missing_procfs(&denied));
    }

    #[test]
    // APFS rejects a non-UTF-8 name at creation (EILSEQ), so this
    // behaviour cannot be exercised on macOS at all.
    #[cfg(all(unix, not(target_os = "macos")))]
    fn from_dir_reads_a_non_utf8_spec_name() {
        // A `.spec` whose name is not valid UTF-8 still reads:
        // the content open uses the entry's exact name, not the
        // lossy string used as the map key.
        use std::os::unix::ffi::OsStrExt;
        let dir = tempfile::tempdir().unwrap();
        let raw = [b'f', b'o', b'o', 0xff, b'.', b's', b'p', b'e', b'c'];
        let name = std::ffi::OsStr::from_bytes(&raw);
        std::fs::write(dir.path().join(name), "Name: foo\n").unwrap();
        let snapshot = PackageSnapshot::from_dir(dir.path()).unwrap();
        assert_eq!(snapshot.files.len(), 1);
        let (key, content) = snapshot.files.iter().next().unwrap();
        assert_eq!(key.as_str(), &*name.to_string_lossy());
        assert!(content.contains("Name: foo"));
    }

    #[test]
    #[cfg(all(unix, not(target_os = "macos")))]
    fn from_dir_refuses_a_colliding_pair_with_a_newline_escaped() {
        // Distinct non-UTF-8 names mapping to one lossy
        // spelling refuse, and the newline in the displayed
        // name escapes instead of breaking the diagnostic.
        use std::os::unix::ffi::OsStrExt;
        let dir = tempfile::tempdir().unwrap();
        for raw in [b"bad\n\xff.spec".as_slice(), b"bad\n\xfe.spec".as_slice()] {
            std::fs::write(
                dir.path().join(std::ffi::OsStr::from_bytes(raw)),
                "Name: bad\n",
            )
            .unwrap();
        }
        let err = PackageSnapshot::from_dir(dir.path()).unwrap_err();
        assert!(err.to_string().contains("collide"), "{err}");
        assert!(err.to_string().contains(r"bad\n"), "{err}");
        assert!(!err.to_string().contains("bad\n"), "{err}");
    }

    #[test]
    fn from_dir_over_cap_refusal_names_file_and_keeps_cause() {
        // One fixture write covers the whole refusal: the kind
        // still classifies it, the diagnostic names the file, and
        // the underlying read failure stays the cause.
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("foo.spec"),
            vec![b'x'; MAX_VALIDATOR_FILE_BYTES + 1],
        )
        .unwrap();
        let err = PackageSnapshot::from_dir(dir.path()).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("foo.spec"), "{err}");
        let named = err
            .get_ref()
            .expect("refusal carries its cause")
            .downcast_ref::<NamedReadError>()
            .expect("cause is the named read error");
        assert_eq!(named.file_name, "foo.spec");
        assert_eq!(named.source.kind(), std::io::ErrorKind::InvalidInput);
        assert!(named.source.to_string().contains("exceeds"), "{err}");
    }

    #[test]
    #[cfg(unix)]
    #[allow(clippy::disallowed_methods)] // test-only mkfifo; the crate has no env seam
    fn from_dir_refuses_a_fifo_spec() {
        // A FIFO named `foo.spec` with no writer blocks a plain
        // open forever; the non-blocking open returns at once, and
        // the regular-file check refuses it. If the open ever
        // blocked, this test would hang rather than fail — that is
        // the signal.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("foo.spec");
        let status = std::process::Command::new("mkfifo")
            .arg(&path)
            .status()
            .expect("mkfifo must be available to create the test FIFO");
        assert!(status.success(), "mkfifo must create the test FIFO");
        let err = PackageSnapshot::from_dir(dir.path()).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[test]
    fn from_dir_refuses_a_regular_file_snapshot_path() {
        // The snapshot path itself must be a directory: a regular
        // file is not a package directory, and the open must
        // refuse it instead of listing nothing or reading it.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("not-a-dir");
        std::fs::write(&path, "Name: foo\n").unwrap();
        let err = PackageSnapshot::from_dir(&path).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[test]
    #[cfg(unix)]
    #[allow(clippy::disallowed_methods)] // test-only mkfifo; the crate has no env seam
    fn from_dir_refuses_a_fifo_snapshot_path() {
        // A FIFO as the snapshot path must not block the open:
        // the directory open refuses it at once, before any read.
        // If the open ever blocked, this test would hang rather
        // than fail — that is the signal.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fifo-dir");
        let status = std::process::Command::new("mkfifo")
            .arg(&path)
            .status()
            .expect("mkfifo must be available to create the test FIFO");
        assert!(status.success(), "mkfifo must create the test FIFO");
        let err = PackageSnapshot::from_dir(&path).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[test]
    #[cfg(unix)]
    fn from_dir_refuses_a_device_snapshot_path() {
        // A device as the snapshot path is refused with invalid
        // input: the snapshot root must be a directory. The
        // mechanism — refused by the open itself, before the
        // device's open handler runs — is pinned at the opener
        // (`open_dir_nonblocking`); this test pins the result
        // the snapshot reports.
        let err = PackageSnapshot::from_dir(std::path::Path::new("/dev/null")).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[test]
    fn from_dir_refuses_a_directory_named_spec() {
        // A directory named `*.spec` (or `*.changes`) is a
        // directory, not a spec file: on Windows the content open
        // itself fails with access denied before the non-regular
        // check can run, so the shared reader must report it as
        // an input refusal, not a permission error — and precommit
        // must classify it as expected input, not an internal bug.
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("foo.spec")).unwrap();
        std::fs::create_dir(dir.path().join("foo.changes")).unwrap();
        let err = PackageSnapshot::from_dir(dir.path()).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("foo"), "{err}");
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn dir_listing_through_handle_survives_path_replacement() {
        // The Linux binding, pinned at the primitive: a directory
        // listing through `/proc/self/fd` on the opened handle
        // lists the directory that was opened, even after the
        // path is rebound to a different directory.
        use std::os::unix::io::AsRawFd;
        let base = tempfile::tempdir().unwrap();
        let path = base.path().join("pkg");
        std::fs::create_dir(&path).unwrap();
        std::fs::write(path.join("a.spec"), "Name: a\n").unwrap();
        let handle = std::fs::File::open(&path).unwrap();
        std::fs::rename(&path, base.path().join("pkg-old")).unwrap();
        std::fs::create_dir(&path).unwrap();
        std::fs::write(path.join("b.spec"), "Name: b\n").unwrap();
        let listed: Vec<String> =
            std::fs::read_dir(format!("/proc/self/fd/{}", handle.as_raw_fd()))
                .unwrap()
                .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .collect();
        assert_eq!(listed, vec!["a.spec".to_string()]);
        let rebound: Vec<String> = std::fs::read_dir(&path)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(rebound, vec!["b.spec".to_string()]);
    }

    /// Load a symlinked package directory while its path is
    /// rebound to a populated replacement: the replacement lands
    /// exactly at the post-open, pre-enumeration boundary of the
    /// production loader, through its test seam — after the loader
    /// opened its directory, before it enumerates anything — so
    /// the load cannot finish before the replacement lands and no
    /// observer can miss the window. The rebind replaces one
    /// symlink with another by rename, which is atomic, so the
    /// path always names a populated directory — no instant where
    /// it is absent, so no failure can come from the gap instead
    /// of from the replacement. Returns the load result, the
    /// opened directory's exact contents, and the fixture
    /// directory, so the caller can check what the path names
    /// after the load.
    #[cfg(unix)]
    fn load_with_replacement_after_open() -> (
        std::io::Result<PackageSnapshot>,
        BTreeMap<String, String>,
        tempfile::TempDir,
    ) {
        let base = tempfile::tempdir().unwrap();
        let dir_a = base.path().join("pkg-a");
        let dir_b = base.path().join("pkg-b");
        std::fs::create_dir(&dir_a).unwrap();
        std::fs::create_dir(&dir_b).unwrap();
        // A few entries are enough for the exact-map assertion to
        // be a real check: the replacement is synchronized — the
        // hook runs before enumeration — so the loader reads the
        // opened directory or the replacement wholesale, never a
        // mix; any single entry from the wrong side changes the
        // map.
        let mut expected = BTreeMap::new();
        for i in 0..3 {
            let name = format!("f{i:04}.spec");
            let content = format!("Name: f{i:04}\n");
            std::fs::write(dir_a.join(&name), &content).unwrap();
            expected.insert(name, content);
        }
        std::fs::write(dir_b.join("replacement.spec"), "Name: replacement\n").unwrap();
        let path = base.path().join("pkg");
        std::os::unix::fs::symlink(&dir_a, &path).unwrap();
        let replacement_link = base.path().join("pkg-replacement");
        std::os::unix::fs::symlink(&dir_b, &replacement_link).unwrap();
        let result = PackageSnapshot::from_dir_with_post_open_hook(&path, || {
            std::fs::rename(&replacement_link, &path).unwrap();
        });
        (result, expected, base)
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn from_dir_binds_listing_and_reads_to_the_opened_directory() {
        // The production binding, driven through the loader test
        // seam: the replacement lands at the post-open,
        // pre-enumeration boundary — after the loader opened its
        // directory, before it enumerates anything — so the
        // listing and the reads resolve through the opened handle.
        // The snapshot holds the opened directory exactly — names
        // and contents — never the replacement: either side
        // switching to the replacement changes the map. The
        // replacement check below is what makes that assertion
        // prove the binding: without it the test would pass on
        // an unreplaced directory, the hook never invoked.
        let (snapshot, expected, base) = load_with_replacement_after_open();
        let snapshot = snapshot.expect("a replacement after the open cannot fail the bound load");
        assert_eq!(
            snapshot.files, expected,
            "snapshot mixes the opened directory with its replacement"
        );
        assert_eq!(
            std::fs::read_link(base.path().join("pkg")).unwrap(),
            base.path().join("pkg-b"),
            "the post-open hook never replaced the directory"
        );
    }

    #[test]
    #[cfg(all(unix, not(target_os = "linux")))]
    fn from_dir_swap_after_open_is_refused() {
        // The same replacement, refused instead of read: without
        // a handle-relative open the identity re-check before each
        // entry is what binds the snapshot, so a directory rebound
        // after the open fails the load. The replacement lands at
        // the post-open, pre-enumeration boundary, before the
        // listing, so the first entry re-check already sees the
        // replacement and refuses it as invalid input.
        let (snapshot, _expected, _base) = load_with_replacement_after_open();
        let err = snapshot.expect_err("a replacement after the open must be refused");
        assert_eq!(
            err.kind(),
            std::io::ErrorKind::InvalidInput,
            "unexpected failure for a replaced directory: {err}"
        );
    }

    #[test]
    #[cfg(all(unix, not(target_os = "linux")))]
    fn dir_identity_check_refuses_a_replaced_directory() {
        // The non-Linux binding, pinned at the primitive: the
        // identity captured from a directory no longer matches
        // once the path is rebound to a different directory. The
        // (device, inode) identity is real, so the replacement
        // always differs.
        let base = tempfile::tempdir().unwrap();
        let path = base.path().join("pkg");
        std::fs::create_dir(&path).unwrap();
        let identity = {
            use std::os::unix::fs::MetadataExt;
            let meta = std::fs::metadata(&path).unwrap();
            (meta.dev(), meta.ino())
        };
        PackageSnapshot::check_dir_identity(&path, identity).unwrap();
        std::fs::rename(&path, base.path().join("pkg-old")).unwrap();
        std::fs::create_dir(&path).unwrap();
        let err = PackageSnapshot::check_dir_identity(&path, identity).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[test]
    #[cfg(windows)]
    fn windows_dir_identity_check_refuses_a_replaced_directory() {
        // The Windows binding, pinned at the primitive like the
        // macOS one: the (volume serial, file index, creation
        // time) identity captured from a directory no longer
        // matches once the path is rebound to a different
        // directory. The identity is real, so the replacement
        // always differs — no timestamp quantum can hide it.
        let base = tempfile::tempdir().unwrap();
        let path = base.path().join("pkg");
        std::fs::create_dir(&path).unwrap();
        let identity = {
            let info = crate::support::windows_path_information(&path).unwrap();
            (
                info.volume_serial_number(),
                info.file_index(),
                info.creation_time(),
            )
        };
        PackageSnapshot::check_dir_identity(&path, identity).unwrap();
        std::fs::rename(&path, base.path().join("pkg-old")).unwrap();
        std::fs::create_dir(&path).unwrap();
        let err = PackageSnapshot::check_dir_identity(&path, identity).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn proc_fd_listing_error_names_the_procfs_dependency() {
        // A missing `/proc/self/fd` path fails the listing with a
        // diagnostic naming the dependency, not a bare "No such
        // file or directory" for a directory that exists.
        let err = proc_fd_listing_error(
            "/proc/self/fd/3",
            std::io::Error::new(std::io::ErrorKind::NotFound, "No such file or directory"),
        );
        assert_eq!(err.kind(), std::io::ErrorKind::NotFound);
        let message = err.to_string();
        assert!(message.contains("/proc/self/fd/3"), "{message}");
        assert!(message.contains("procfs"), "{message}");
        // Any other failure passes through unchanged, so a
        // permission error is never misreported as a missing procfs.
        let other = std::io::Error::new(std::io::ErrorKind::PermissionDenied, "denied");
        assert_eq!(
            proc_fd_listing_error("/proc/self/fd/3", other).to_string(),
            "denied"
        );
    }

    #[test]
    #[cfg(unix)]
    fn from_dir_still_lists_a_symlinked_tarball_by_name() {
        // The refusal applies to content reads only: a symlinked
        // tarball is still present by name, which is all the
        // file-reference checks need.
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("foo.spec"), "Name: foo\n").unwrap();
        let outside = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(&outside, "tarball").unwrap();
        symlink(outside.path(), dir.path().join("foo-1.0.tar.gz")).unwrap();
        let snapshot = PackageSnapshot::from_dir(dir.path()).unwrap();
        assert_eq!(snapshot.files["foo-1.0.tar.gz"], "");
        assert!(snapshot.files["foo.spec"].contains("Name: foo"));
    }

    #[test]
    #[cfg(unix)]
    fn from_dir_skips_a_dangling_name_only_symlink() {
        // A name-only link with nothing behind it is a missing
        // entry: the name is skipped, and the snapshot still
        // loads — the link contributes a name, not content, so
        // there is nothing to read from it.
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("foo.spec"), "Name: foo\n").unwrap();
        symlink(
            dir.path().join("gone.tar.gz"),
            dir.path().join("foo.tar.gz"),
        )
        .unwrap();
        let snapshot = PackageSnapshot::from_dir(dir.path()).unwrap();
        assert_eq!(snapshot.spec_names(), vec!["foo.spec"]);
        assert!(!snapshot.files.contains_key("foo.tar.gz"));
    }

    #[test]
    #[cfg(unix)]
    fn from_dir_fails_a_name_only_entry_whose_metadata_errors() {
        // A name-only entry whose metadata fails for a reason
        // other than missing — a symlink loop has no target to
        // resolve — fails the snapshot instead of being silently
        // skipped: only a missing entry reads as absent.
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("foo.spec"), "Name: foo\n").unwrap();
        symlink(
            dir.path().join("loop.tar.gz"),
            dir.path().join("loop.tar.gz"),
        )
        .unwrap();
        let err = PackageSnapshot::from_dir(dir.path()).unwrap_err();
        assert!(err.to_string().contains("loop.tar.gz"), "{err}");
        let named = err
            .get_ref()
            .expect("failure carries its cause")
            .downcast_ref::<NamedReadError>()
            .expect("cause is the named read error");
        assert_eq!(named.file_name, "loop.tar.gz");
        assert_eq!(named.source.raw_os_error(), Some(libc::ELOOP));
    }

    #[test]
    fn new_package_skips_the_diff_rules() {
        // A genuinely new package has no target at all: the
        // fetch returns None, and the no-target arm skips the
        // target-relative rules. An empty snapshot is an
        // existing-but-empty target, not a new package.
        let local = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file("- Update to 2.0", "- Initial package"),
            ),
            ("foo-2.0.tar.gz", "binary"),
        ]);
        let report = validate(&local, None, &ValidateOptions::default());
        assert!(
            report
                .skipped
                .iter()
                .any(|s| s.rule == Rule::PatchesMentionedInChangelog)
        );
        assert!(
            !report
                .findings
                .iter()
                .any(|f| f.rule == Rule::PatchesMentionedInChangelog)
        );
    }

    #[test]
    fn diff_added_removed_finds_both_sides() {
        let old: Vec<String> = ["a", "b", "c"].iter().map(|s| s.to_string()).collect();
        let new: Vec<String> = ["a", "x", "c", "d"].iter().map(|s| s.to_string()).collect();
        let (added, removed) = diff_added_removed(&old, &new);
        assert_eq!(added, ["x", "d"]);
        assert_eq!(removed, ["b"]);
    }

    #[test]
    fn license_normalisation_maps_spellings() {
        assert_eq!(normalize_license("GPLv3").as_deref(), Some("GPL-3.0"));
        assert_eq!(
            normalize_license("GPL-3.0-only").as_deref(),
            Some("GPL-3.0")
        );
        assert_eq!(normalize_license("MIT").as_deref(), Some("MIT"));
        assert_eq!(normalize_license("SEGV-1.1").as_deref(), Some("SEGV-1.1"));
        assert_eq!(normalize_license("change"), None);
        let tags = license_tokens_in_tag("GPL-3.0-only AND LGPL-2.1-or-later");
        assert!(tags.contains("GPL-3.0"));
        assert!(tags.contains("LGPL-2.1"));
    }

    #[test]
    fn first_spec_names_the_first_spec_and_its_changes_file() {
        let local = snapshot(&[
            ("foo.spec", SPEC),
            ("bar.spec", "Name: bar\nVersion: 1.0\n"),
            (
                "foo.changes",
                &changes_file("- Update to 2.0", "- Initial package"),
            ),
        ]);
        // `spec_names` orders the names, so the alphabetically
        // first spec is the snapshot's spec.
        assert_eq!(local.first_spec_name(), Some("bar.spec"));
        assert_eq!(
            local.first_spec().and_then(|spec| spec.name),
            Some("bar".to_string())
        );
        assert_eq!(
            local.first_spec_changes_name().as_deref(),
            Some("bar.changes")
        );
        let empty = snapshot(&[("foo.changes", &changes_file("- Update to 2.0", "- Initial"))]);
        assert_eq!(empty.first_spec_name(), None);
        assert_eq!(empty.first_spec(), None);
        assert_eq!(empty.first_spec_changes_name(), None);
    }

    #[test]
    fn first_spec_changes_name_returns_the_actual_paired_file() {
        // `FOO.SPEC` pairs with `FOO.CHANGES`: the name is the
        // real file, so the generate write path lands on it
        // instead of a synthesized `FOO.changes` twin.
        let upper = snapshot(&[
            ("FOO.SPEC", SPEC),
            (
                "FOO.CHANGES",
                &changes_file("- Update to 2.0", "- Initial package"),
            ),
        ]);
        assert_eq!(
            upper.first_spec_changes_name().as_deref(),
            Some("FOO.CHANGES")
        );
        let unpaired = snapshot(&[("FOO.SPEC", SPEC)]);
        assert_eq!(
            unpaired.first_spec_changes_name().as_deref(),
            Some("FOO.changes")
        );
    }

    #[test]
    fn archive_read_covers_the_gate_only_suffixes_and_zip() {
        // Suffixes the precommit gate knew but the changelog list
        // did not are archives now; `.zip` stays an archive too.
        for name in [
            "foo-2.0.tar.z",
            "foo-2.0.tbz",
            "foo-2.0.tlz",
            "foo-2.0.taz",
            "foo-2.0.tzst",
            "foo-2.0.zip",
        ] {
            assert!(is_archive_file(name), "{name} is an archive");
        }
        assert_eq!(archive_stem("foo-2.0.tar.z"), "foo-2.0");
        assert_eq!(archive_stem("foo-2.0.tbz"), "foo-2.0");
        assert_eq!(archive_stem("foo-2.0.tzst"), "foo-2.0");
        assert_eq!(archive_stem("foo-2.0.zip"), "foo-2.0");
        assert!(!is_archive_file("foo-2.0.txt"));
        assert_eq!(archive_stem("foo-2.0.txt"), "foo-2.0.txt");
    }

    #[test]
    fn entry_needs_detail_flags_a_bare_update_with_only_a_tarball_line() {
        // A version line plus a tarball rename is still a bare
        // entry: the file-list line says nothing about what the new
        // version brings.
        let local = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file("- Update to 2.0\n- Add foo-2.0.tar.gz", "- Initial package"),
            ),
        ]);
        let options = ValidateOptions {
            entries: 1,
            news_section: Some("## 2.0\n\n- Fix a crash\n"),
            ..Default::default()
        };
        let report = validate(&local, None, &options);
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule == Rule::EntryNeedsDetail && f.message.contains("bare 'Update"))
        );
    }

    #[test]
    fn entry_needs_detail_flags_a_bare_update_with_only_extensionless_file_lines() {
        // G4 lists every added/removed package file, extensionless
        // ones included (OBS special files, a rpmlintrc, a script):
        // those lines are the mechanical record, not a summary of
        // what the new version brings.
        for body in [
            "- Update to 2.0\n- Add _service",
            "- Update to 2.0\n  * Drop _constraints",
            "- Update to 2.0\n  * Add foo-rpmlintrc",
            "- Update to 2.0\n  * Add check-version",
            "- Update to 2.0\n  * Add SConstruct",
            "- Update to 2.0\n  * Drop configure",
            "- Update to 2.0\n  * Add SConscript",
            "- Update to 2.0\n  * Add wscript",
        ] {
            let local = snapshot(&[
                ("foo.spec", SPEC),
                ("foo.changes", &changes_file(body, "- Initial package")),
            ]);
            let options = ValidateOptions {
                entries: 1,
                news_section: Some("## 2.0\n\n- Fix a crash\n"),
                ..Default::default()
            };
            let report = validate(&local, None, &options);
            assert!(
                report
                    .findings
                    .iter()
                    .any(|f| f.rule == Rule::EntryNeedsDetail && f.message.contains("bare 'Update")),
                "body {body:?} findings: {:?}",
                report.findings
            );
        }
    }

    #[test]
    fn entry_needs_detail_todo_slot_is_a_finding_but_quoted_todo_text_is_not() {
        let local = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file("- Update to 2.0\n  * reason: TODO", "- Initial package"),
            ),
        ]);
        let options = ValidateOptions {
            entries: 1,
            news_section: Some("## 2.0\n\n- Fix a crash\n"),
            ..Default::default()
        };
        let report = validate(&local, None, &options);
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule == Rule::EntryNeedsDetail
                    && f.message.contains("unfilled generation slots"))
        );
        // Prose mentioning TODO is not a slot, in the same shapes
        // `generate` preserves as detail: only a marker-shaped
        // bullet (bare `TODO`, `TODO: ...`, `reason: TODO`, or the
        // upstream-highlights header) is an unfilled slot. A
        // substring test flagged every one of these.
        for body in [
            "- Update to 2.0\n- Fix the TODO parser",
            "- Update to 2.0\n  * Document the TODO: marker syntax",
            "- Update to 2.0\n  * Explain the reason: TODO slot shape",
            "- Update to 2.0\n  * Remove stale TODO comments from the spec",
            "- Update to 2.0\n  * TODO comments are now documented",
            "- Update to 2.0\n  * See https://example.com/TODO:release-notes for the details",
            "- Update to 2.0\n  * Document the Upstream highlights (TODO: distill) header shape",
            // Wrapped prose: the wrap lands a marker shape at a
            // continuation's start, but the bullet joined over its
            // continuations is ordinary prose — judging physical
            // lines flagged every one of these as a slot.
            "- Update to 2.0\n  * Document the marker syntax used by the generator in full detail\n    TODO: is how a slot starts",
            "- Update to 2.0\n  * Document the marker syntax used by the generator in full detail\n    TODO",
            "- Update to 2.0\n  * Explain the slot shape used by the generator\n    reason: TODO",
            // A spaced marker on a prose parent does not turn its
            // wrapped `reason: TODO` into a slot either.
            "- Update to 2.0\n  *  Explain the slot shape used by the generator\n    reason: TODO",
            // A multi-word addition that is a real statement stays
            // prose even when it names a patch: only the exact
            // generate shape (verb plus filename, nothing after)
            // is the mechanical parent.
            "- Update to 2.0\n  * Add support for the new parser\n    reason: TODO",
            "- Update to 2.0\n  * Add fix.patch handling for empty archives\n    reason: TODO",
            // Prose ending in a filename is still prose: only a
            // filename carrying one space (`Add my fix.patch`)
            // is the generated shape, a longer tail is a phrase
            // that names the file.
            "- Update to 2.0\n  * Add support for foo.patch\n    reason: TODO",
            "- Update to 2.0\n  * Add handling for config.yaml\n    reason: TODO",
            "- Update to 2.0\n  * Drop support for old-format.patch\n    reason: TODO",
            "- Update to 2.0\n  * Add the new parser.patch\n    reason: TODO",
            "- Update to 2.0\n  * Add support for README\n    reason: TODO",
            "- Update to 2.0\n  * Add support for _service\n    reason: TODO",
            "- Update to 2.0\n  * Add parser\n    reason: TODO",
            // An article makes it a sentence, not the generated
            // verb-plus-filename line.
            "- Update to 2.0\n  * Add the Makefile\n    reason: TODO",
            "- Update to 2.0\n  * Add a fix.patch\n    reason: TODO",
            "- Update to 2.0\n  * Drop the _service\n    reason: TODO",
            // Wrapped prose parent: the first line alone is the
            // mechanical shape, the joined bullet is a statement.
            "- Update to 2.0\n  * Add fix.patch\n    handling for empty archives\n    reason: TODO",
            "- Update to 2.0\n  * Drop _service\n    handling for offline builds\n    reason: TODO",
            "- Update to 2.0\n  * Explain the slot shape used by the generator\n    Reason: TODO is the marker",
            // A labelled value with a prose tail is a statement,
            // not the generated label-plus-value line: the tail
            // is bounded to the value shape `generate` emits.
            "- Update to 2.0\n  * Add Requires: libfoo for the new parser backend\n    reason: TODO",
            "- Update to 2.0\n  * Add BuildRequires: pkgconfig(libfoo) >= 1.0 for the new parser\n    reason: TODO",
            "- Update to 2.0\n  * Change License: MIT -> Apache-2.0 to match upstream relicensing\n    reason: TODO",
            "- Update to 2.0\n  * Document the todo : marker syntax\n    reason: TODO",
            // A dot alone is no filename: version-shaped and
            // parenthesised tokens are prose parents.
            "- Update to 2.0\n  * Add 1.3\n    reason: TODO",
            "- Update to 2.0\n  * Add (foo.bar)\n    reason: TODO",
        ] {
            let local = snapshot(&[
                ("foo.spec", SPEC),
                ("foo.changes", &changes_file(body, "- Initial package")),
            ]);
            let report = validate(&local, None, &options);
            assert!(
                !report
                    .findings
                    .iter()
                    .any(|f| f.rule == Rule::EntryNeedsDetail),
                "body {body:?} findings: {:?}",
                report.findings
            );
        }
    }

    #[test]
    fn entry_needs_detail_flags_every_todo_slot_shape_generate_emits() {
        // Each marker shape on its own is a leftover slot: the
        // bare marker, the `TODO: ...` bullet, the `reason: TODO`
        // continuation, and the upstream-highlights header left
        // above already-filled bullets.
        for body in [
            "- TODO",
            "- Fix the crash on startup\n  * TODO",
            "- Fix the crash on startup\n  * TODO: summarize the upstream changes",
            "- Add fix-crash.patch\n    reason: TODO",
            "- Fix the crash on startup\n  * Upstream highlights (TODO: distill to the user-facing items; drop CI, test-only and non-Linux noise):\n  * Fix a crash upstream",
            "- Upstream highlights (TODO: distill to the user-facing items; drop CI, test-only and non-Linux noise):\n  * Fix a crash upstream",
            // Wrapped markers: the bullet joined over its
            // continuations is still marker-shaped, and the
            // `reason: TODO` continuation under a mechanical
            // add/drop bullet is still the generated slot.
            "- Fix the crash on startup\n  * TODO: summarize the upstream changes in full detail\n    for the user-facing items",
            "- Update to 2.0\n  * Upstream highlights (TODO: distill to the user-facing items;\n    drop CI, test-only and non-Linux noise):\n  * Fix a crash upstream",
            "- Update to 2.0\n  * Add fix-crash.patch\n    reason: TODO",
            // Spacing a hand edit leaves in the mechanical parent
            // (after the marker, after the verb, or a tab for
            // either) does not hide the slot under it.
            "-  Add fix-crash.patch\n    reason: TODO",
            "- Update to 2.0\n  *  Add fix-crash.patch\n    reason: TODO",
            "-\tAdd fix-crash.patch\n    reason: TODO",
            "- Add\tfix-crash.patch\n    reason: TODO",
            "-  Add Requires: libfoo\n    reason: TODO",
            "- Add fix-crash.patch\n    reason:  TODO",
            // The exact generate shapes with the spacing moved:
            // a patch filename carrying a space (flattening a
            // tab in the name leaves one), a parent wrapped at
            // the verb or inside the filename, the dependency
            // label's colon spaced or glued to its value, and
            // the slot's own colon spaced, glued, capitalised,
            // or sentence-terminated.
            "- Update to 2.0\n  * Add my fix.patch\n    reason: TODO",
            "- Drop old fix.diff\n    reason: TODO",
            "- Update to 2.0\n  * Add\n    fix.patch\n    reason: TODO",
            "- Update to 2.0\n  * Add fix-\n    crash.patch\n    reason: TODO",
            "- Update to 2.0\n  * Add Requires : libfoo\n    reason: TODO",
            "- Update to 2.0\n  * Add Requires:libfoo\n    reason: TODO",
            "- Update to 2.0\n  * Drop BuildRequires : libfoo\n    reason: TODO",
            "- Add fix-crash.patch\n    reason:TODO",
            "- Add fix-crash.patch\n    reason : TODO",
            "- Add fix-crash.patch\n    Reason: TODO",
            "- Add fix-crash.patch\n    reason: TODO.",
            "- Update to 2.0\n  * Add my fix.patch:\n    reason: TODO",
            // Extensionless package files are the same mechanical
            // parent: OBS special files, a rpmlintrc, a Dockerfile,
            // and an extensionless filename carrying one space.
            "- Add _service\n    reason: TODO",
            "- Drop _link\n    reason: TODO",
            "- Update to 2.0\n  * Add _multibuild\n    reason: TODO",
            "- Add foo-rpmlintrc\n    reason: TODO",
            "- Add Dockerfile\n    reason: TODO",
            "- Add my _service\n    reason: TODO",
            "- Add SConstruct\n    reason: TODO",
            "- Drop configure\n    reason: TODO",
            // A tab after the sub-bullet marker still heads its
            // own bullet: the slot is not a continuation of the
            // parent above it.
            "- Update to 2.0\n  *\tTODO: summarize the upstream changes",
            "- Update to 2.0\n  *\treason: TODO",
            "- Fix the crash on startup\n  *\tTODO",
            // TODO case and spacing aside, like `reason: TODO`
            // already reads: a hand-edited marker is still a slot.
            "- Fix the crash on startup\n  * todo: summarize the upstream changes",
            "- Fix the crash on startup\n  * Todo : summarize the upstream changes",
            "- Fix the crash on startup\n  * TODO : summarize the upstream changes",
            "- Fix the crash on startup\n  * todo",
            "- Fix the crash on startup\n  * ToDo.",
            "- Fix the crash on startup\n  * upstream highlights (todo: distill the items):\n  * Fix a crash upstream",
            "- Fix the crash on startup\n  * Upstream highlights (TODO : distill the items):\n  * Fix a crash upstream",
            // Generated labelled values at their longest plausible
            // shape stay mechanical parents: a versioned or rich
            // dependency, and an SPDX expression either side of
            // the license arrow.
            "- Add Requires: libfoo >= 1.0\n    reason: TODO",
            "- Add Requires: (libfoo or libbar) >= 1.0\n    reason: TODO",
            "- Change License: Apache-2.0 AND MIT -> GPL-3.0-only WITH Classpath-exception-2.0\n    reason: TODO",
            // A numbered marker after the bullet marker is the
            // same slot/mechanical parent, and a slot in a
            // middle continuation is not hidden by detail after it.
            "- 1. TODO: summarize the upstream changes",
            "- Update to 2.0\n  * Add fix.patch\n    reason: TODO\n    Fix a crash",
            "- 1. Add fix.patch\n    reason: TODO",
            "- Add fix.patch\n    1. reason: TODO",
            // Legitimate path parents stay mechanical.
            "- Add src/fix.patch\n    reason: TODO",
            "- Add src/Makefile\n    reason: TODO",
        ] {
            let local = snapshot(&[
                ("foo.spec", SPEC),
                ("foo.changes", &changes_file(body, "- Initial package")),
            ]);
            let report = validate(&local, None, &ValidateOptions::default());
            assert!(
                report
                    .findings
                    .iter()
                    .any(|f| f.rule == Rule::EntryNeedsDetail
                        && f.message.contains("unfilled generation slots")),
                "body {body:?} findings: {:?}",
                report.findings
            );
        }
    }

    #[test]
    fn tab_bullets_read_the_same_in_every_predicate() {
        // The shared bullet parser heads a bullet on marker plus
        // any whitespace; every predicate that strips a marker
        // must read the same bullet, not only `bullets()`.
        assert_eq!(
            claimed_update_version("-\tUpdate\tto\t9.9").as_deref(),
            Some("9.9")
        );
        assert_eq!(
            component_update_version("-\tUpdate bar to 3.0").as_deref(),
            Some("3.0")
        );
        assert!(is_url_only_line("-\thttps://example.com/release-notes"));
        assert!(is_url_only_line("1.\thttps://example.com/release-notes"));
        assert!(is_degenerate_bullet("1.\t"));
        assert_eq!(
            archive_bookkeeping_line("*\tAdd foo-2.0.tar.gz"),
            vec![("added", "foo-2.0.tar.gz".to_string())]
        );
        for (body, needle) in [
            (
                "- Update to 2.0\n  * Fix a crash\n  +\tNested too deep",
                "third-level",
            ),
            ("- Update to 2.0\n-\tFix a crash", "not nested"),
            (
                "- Update to 2.0\n  *\tAdd foo-2.0.tar.gz\n  *\tDrop foo-1.0.tar.gz",
                "tarball add/drop",
            ),
        ] {
            let local = snapshot(&[
                ("foo.spec", SPEC),
                ("foo.changes", &changes_file(body, "- Initial package")),
            ]);
            let report = validate(&local, None, &ValidateOptions::default());
            assert!(
                report.findings.iter().any(|f| f.message.contains(needle)),
                "body {body:?} needle {needle:?} findings: {:?}",
                report.findings
            );
        }
        // The duplicated short header after a tab marker is
        // the same pair a space marker heads.
        let local = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file(
                    "- Update to 2.0\n*\tWed May 27 2026 Jane Packager",
                    "- Initial package",
                ),
            ),
        ]);
        let report = validate(&local, None, &ValidateOptions::default());
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.message.contains("duplicated-header")),
            "findings: {:?}",
            report.findings
        );
    }

    #[test]
    fn entry_needs_detail_todo_slot_is_a_finding_without_an_update_line() {
        let local = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file(
                    "- Fix the crash on startup\n- Upstream highlights (TODO: distill to the user-facing items; drop CI, test-only and non-Linux noise):\n  * TODO: summarize the upstream changes, or state '* No user-visible changes' if the release truly has none",
                    "- Initial package",
                ),
            ),
        ]);
        let report = validate(&local, None, &ValidateOptions::default());
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule == Rule::EntryNeedsDetail
                    && f.message.contains("unfilled generation slots")),
            "findings: {:?}",
            report.findings
        );
        // A `reason: TODO` sub-bullet in a non-update entry is likewise a leftover slot.
        let local = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file(
                    "- Fix the crash on startup\n  * reason: TODO",
                    "- Initial package",
                ),
            ),
        ]);
        let report = validate(&local, None, &ValidateOptions::default());
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule == Rule::EntryNeedsDetail
                    && f.message.contains("unfilled generation slots")),
            "findings: {:?}",
            report.findings
        );
    }

    #[test]
    fn entry_needs_detail_flags_an_entry_body_of_only_urls() {
        // A body of bare links carries no human-readable summary:
        // blank lines and bullet markers around the URLs do not
        // count as text.
        let local = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file(
                    "- https://github.com/example/foo/releases/tag/v2.0\n- https://github.com/example/foo/compare/v1.0...v2.0",
                    "- Initial package",
                ),
            ),
        ]);
        let report = validate(&local, None, &ValidateOptions::default());
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule == Rule::EntryNeedsDetail && f.message.contains("only URLs")),
            "findings: {:?}",
            report.findings
        );
        // A single angle-bracketed URL and a bare continuation line
        // are the same shape.
        let local = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file(
                    "- <https://example.com/foo-2.0-release-notes>\n\n  https://example.com/foo-2.0-changelog",
                    "- Initial package",
                ),
            ),
        ]);
        let report = validate(&local, None, &ValidateOptions::default());
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule == Rule::EntryNeedsDetail && f.message.contains("only URLs")),
            "findings: {:?}",
            report.findings
        );
    }

    #[test]
    fn entry_needs_detail_passes_when_a_url_sits_beside_human_text() {
        // Any human-readable line alongside the URLs is a summary:
        // the link is a pointer, not the whole entry.
        let local = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file(
                    "- Fix a crash (boo#123456)\n- https://github.com/example/foo/releases/tag/v2.0",
                    "- Initial package",
                ),
            ),
        ]);
        let report = validate(&local, None, &ValidateOptions::default());
        assert!(
            !report
                .findings
                .iter()
                .any(|f| f.rule == Rule::EntryNeedsDetail),
            "findings: {:?}",
            report.findings
        );
        // A URL with words on its own line is prose, not a bare link.
        let local = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file(
                    "- See https://example.com/foo-2.0-notes for details",
                    "- Initial package",
                ),
            ),
        ]);
        let report = validate(&local, None, &ValidateOptions::default());
        assert!(
            !report
                .findings
                .iter()
                .any(|f| f.rule == Rule::EntryNeedsDetail),
            "findings: {:?}",
            report.findings
        );
    }

    #[test]
    fn entry_needs_detail_flags_a_bare_update_with_only_url_bullets() {
        // The most likely real-world shape: a version bump as an
        // update line plus release-note links. Links are not detail,
        // so the bare-update finding fires — once, with its accurate
        // message, not the URL-only one.
        let local = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file(
                    "- Update to 2.0\n- https://github.com/example/foo/releases/tag/v2.0",
                    "- Initial package",
                ),
            ),
        ]);
        let report = validate(&local, None, &ValidateOptions::default());
        let entry_needs_detail: Vec<_> = report
            .findings
            .iter()
            .filter(|f| f.rule == Rule::EntryNeedsDetail)
            .collect();
        assert_eq!(
            entry_needs_detail.len(),
            1,
            "findings: {:?}",
            report.findings
        );
        assert!(
            entry_needs_detail[0].message.contains("bare 'Update"),
            "findings: {:?}",
            report.findings
        );
        // A URL bullet wrapped over two lines joins to one bullet
        // holding two URLs — still not substantive detail.
        let local = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file(
                    "- Update to 2.0\n- https://example.com/foo-2.0-notes\n  https://example.com/foo-2.0-changelog",
                    "- Initial package",
                ),
            ),
        ]);
        let report = validate(&local, None, &ValidateOptions::default());
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule == Rule::EntryNeedsDetail && f.message.contains("bare 'Update")),
            "findings: {:?}",
            report.findings
        );
        assert!(
            !report
                .findings
                .iter()
                .any(|f| f.rule == Rule::EntryNeedsDetail && f.message.contains("only URLs")),
            "findings: {:?}",
            report.findings
        );
    }

    #[test]
    fn entry_needs_detail_flags_url_only_bodies_in_other_shapes() {
        // Uppercase schemes, several URLs on one line, numbered
        // lists, parenthesised and spaced-angle URLs are the same
        // shape: a body of bare links, no human-readable summary.
        for body in [
            "- HTTPS://example.com/foo-2.0-notes\n- HTTP://example.com/foo-2.0-changelog",
            "- https://example.com/a https://example.com/b",
            "1. https://example.com/foo-2.0-notes\n2. https://example.com/foo-2.0-changelog",
            "- (https://example.com/foo-2.0-notes)\n- (https://example.com/foo-2.0-changelog)",
            "- < https://example.com/foo-2.0-notes >\n- < https://example.com/foo-2.0-changelog >",
        ] {
            let local = snapshot(&[
                ("foo.spec", SPEC),
                ("foo.changes", &changes_file(body, "- Initial package")),
            ]);
            let report = validate(&local, None, &ValidateOptions::default());
            assert!(
                report
                    .findings
                    .iter()
                    .any(|f| f.rule == Rule::EntryNeedsDetail && f.message.contains("only URLs")),
                "body {body:?} findings: {:?}",
                report.findings
            );
        }
    }

    #[test]
    fn entry_needs_detail_flags_bare_update_in_other_phrasings() {
        // `Update 2.0` (no "to"), `Upgrade to 2.0`,
        // `Bump to 2.0`, and an unbulleted `Update to 2.0` line are
        // update lines too — each fires the bare-update finding on
        // its own. A version-named line keeps the version message.
        // A bare `Update ...` line without a version-like token
        // (`Update the docs`) is not an update line at all.
        for body in [
            "- Update 2.0",
            "- Upgrade to 2.0",
            "- Bump to 2.0",
            "Update to 2.0",
        ] {
            let local = snapshot(&[
                ("foo.spec", SPEC),
                ("foo.changes", &changes_file(body, "- Initial package")),
            ]);
            let report = validate(&local, None, &ValidateOptions::default());
            assert!(
                report
                    .findings
                    .iter()
                    .any(|f| f.rule == Rule::EntryNeedsDetail),
                "body {body:?} findings: {:?}",
                report.findings
            );
        }
        let local = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file("- Update 2.0", "- Initial package"),
            ),
        ]);
        let report = validate(&local, None, &ValidateOptions::default());
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule == Rule::EntryNeedsDetail && f.message.contains("bare 'Update")),
            "findings: {:?}",
            report.findings
        );
        // `Update the docs` is not an update line: a bare `update`
        // needs a version-like first token, so it fires no entry-needs-detail
        // finding on its own. `updates the docs` is not one either,
        // and a substantive bullet alongside the update line clears entry-needs-detail.
        for body in [
            "- Update the docs",
            "- Updates the docs",
            "- Update to 2.0\n- Fix a crash",
        ] {
            let local = snapshot(&[
                ("foo.spec", SPEC),
                ("foo.changes", &changes_file(body, "- Initial package")),
            ]);
            let report = validate(&local, None, &ValidateOptions::default());
            assert!(
                !report
                    .findings
                    .iter()
                    .any(|f| f.rule == Rule::EntryNeedsDetail),
                "body {body:?} findings: {:?}",
                report.findings
            );
        }
    }

    #[test]
    fn entry_needs_detail_url_only_body_pins_wrapped_pairs_and_ignores_empty_bullets() {
        // two wrapped URLs side by side on one line, one
        // layer each of angle brackets and parentheses, and a body
        // of URLs plus a degenerate empty bullet line, are still
        // only URLs.
        for body in [
            "- (https://example.com/a) (https://example.com/b)",
            "- <https://example.com/a> <https://example.com/b>",
            "- https://example.com/a\n- ",
            "- https://example.com/a\n1. ",
            "- https://example.com/a\n1.",
            "- <(https://example.com/a)>",
        ] {
            let local = snapshot(&[
                ("foo.spec", SPEC),
                ("foo.changes", &changes_file(body, "- Initial package")),
            ]);
            let report = validate(&local, None, &ValidateOptions::default());
            assert!(
                report
                    .findings
                    .iter()
                    .any(|f| f.rule == Rule::EntryNeedsDetail && f.message.contains("only URLs")),
                "body {body:?} findings: {:?}",
                report.findings
            );
        }
        // A body of only a degenerate bullet is not a URL-only body.
        let local = snapshot(&[
            ("foo.spec", SPEC),
            ("foo.changes", &changes_file("- ", "- Initial package")),
        ]);
        let report = validate(&local, None, &ValidateOptions::default());
        assert!(
            !report
                .findings
                .iter()
                .any(|f| f.rule == Rule::EntryNeedsDetail && f.message.contains("only URLs")),
            "findings: {:?}",
            report.findings
        );
    }

    #[test]
    fn entry_needs_detail_todo_slot_suppresses_the_url_only_finding() {
        // A URL line beside a generation slot is both shapes at
        // once: the TODO finding fires and the URL-only one is
        // suppressed — one entry-needs-detail finding per entry.
        // (A `TODO:` inside the URL itself is prose, not a slot.)
        let local = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file(
                    "- https://example.com/release-notes\n  * TODO: summarize the upstream changes",
                    "- Initial package",
                ),
            ),
        ]);
        let report = validate(&local, None, &ValidateOptions::default());
        let entry_needs_detail: Vec<_> = report
            .findings
            .iter()
            .filter(|f| f.rule == Rule::EntryNeedsDetail)
            .collect();
        assert_eq!(
            entry_needs_detail.len(),
            1,
            "findings: {:?}",
            report.findings
        );
        assert!(
            entry_needs_detail[0]
                .message
                .contains("unfilled generation slots"),
            "findings: {:?}",
            report.findings
        );
    }

    #[test]
    fn license_matches_spec_flags_a_license_change_the_entry_does_not_mention() {
        // the reverse direction — a spec License: tag changed
        // vs the target with an entry that never mentions a license
        // change is a finding. Mentioning the license, by word or
        // by a known license id, covers it.
        let target_spec = SPEC.replace("GPL-3.0-only", "MIT");
        let target = snapshot(&[
            ("foo.spec", &target_spec),
            (
                "foo.changes",
                &changes_file("- Update to 1.0", "- Initial package"),
            ),
            ("foo-2.0.tar.gz", "binary"),
            ("fix-crash.patch", "diff"),
        ]);
        for (body, fires) in [
            ("- Update to 2.0\n  * Fix a crash", true),
            ("- Update to 2.0\n  * Change License to GPL-3.0", false),
            ("- Update to 2.0\n  * Switch to GPL-3.0-only", false),
            ("- Update to 2.0\n  * Change the licence", false),
        ] {
            let local = snapshot(&[
                ("foo.spec", SPEC),
                ("foo.changes", &changes_file_with_newest(body)),
                ("foo-2.0.tar.gz", "binary"),
                ("fix-crash.patch", "diff"),
            ]);
            let report = validate(&local, Some(&target), &ValidateOptions::default());
            assert_eq!(
                report
                    .findings
                    .iter()
                    .any(|f| f.rule == Rule::LicenseMatchesSpec
                        && f.message.contains("does not mention a license change")),
                fires,
                "body {body:?} findings: {:?}",
                report.findings
            );
        }
        // Without a target the reverse direction cannot run.
        let local = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file_with_newest("- Update to 2.0\n  * Fix a crash"),
            ),
            ("foo-2.0.tar.gz", "binary"),
            ("fix-crash.patch", "diff"),
        ]);
        let report = validate(&local, None, &ValidateOptions::default());
        assert!(
            !report
                .findings
                .iter()
                .any(|f| f.rule == Rule::LicenseMatchesSpec
                    && f.message.contains("does not mention a license change")),
            "findings: {:?}",
            report.findings
        );
    }

    #[test]
    fn license_matches_spec_direction_ignores_a_line_saying_no_change() {
        let target = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file("- Update to 1.0", "- Initial package"),
            ),
        ]);
        let local = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file(
                    "- Update to 2.0\n- License unchanged, still GPL-3.0-only",
                    "- Initial package",
                ),
            ),
        ]);
        let report = validate(&local, Some(&target), &ValidateOptions::default());
        assert!(
            !report
                .findings
                .iter()
                .any(|f| f.rule == Rule::LicenseMatchesSpec)
        );
        // The same shape with a real change claim fires.
        let local = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file(
                    "- Update to 2.0\n- License change: the license changed",
                    "- Initial package",
                ),
            ),
        ]);
        let report = validate(&local, Some(&target), &ValidateOptions::default());
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule == Rule::LicenseMatchesSpec
                    && f.message.contains("claims a license change"))
        );
    }

    #[test]
    fn license_matches_spec_licence_spelling_claims_a_change() {
        // The `licence` spelling counts like `license` in both
        // directions: a claim with an unchanged spec License: fires,
        // and a licence-named token the spec does not carry fires.
        let target = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file("- Update to 1.0", "- Initial package"),
            ),
        ]);
        let local = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file("- Update to 2.0\n- Change the licence", "- Initial package"),
            ),
        ]);
        let report = validate(&local, Some(&target), &ValidateOptions::default());
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule == Rule::LicenseMatchesSpec
                    && f.message.contains("claims a license change"))
        );
        let local = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file(
                    "- Update to 2.0\n  * Change Licence: GPLv3 -> SEGV-1.1",
                    "- Initial package",
                ),
            ),
        ]);
        let report = validate(&local, None, &ValidateOptions::default());
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule == Rule::LicenseMatchesSpec && f.message.contains("SEGV-1.1"))
        );
    }

    #[test]
    fn changes_file_format_flags_a_star_at_the_top_level_and_an_indented_dash() {
        let local = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file(
                    "- Update to 2.0\n* Fix a crash\n  * Sub item\n    - deep detail",
                    "- Initial package",
                ),
            ),
        ]);
        let report = validate(&local, None, &ValidateOptions::default());
        let bullet_findings: Vec<&Finding> = report
            .findings
            .iter()
            .filter(|f| {
                f.rule == Rule::ChangesFileFormat
                    && (f.message.contains("top level") || f.message.contains("indented"))
            })
            .collect();
        assert_eq!(bullet_findings.len(), 2);
    }

    #[test]
    fn changes_file_format_flags_a_missing_newline_at_end_of_file() {
        // The skill's `--all` end-of-file check: a file whose last
        // line carries no newline is a changes-file-format finding on that line.
        let text = changes_file("- Update to 2.0\n  * Fix a crash", "- Initial package")
            .trim_end_matches('\n')
            .to_string();
        let local = snapshot(&[("foo.spec", SPEC), ("foo.changes", &text)]);
        let report = validate(&local, None, &ValidateOptions::default());
        let eof: Vec<&Finding> = report
            .findings
            .iter()
            .filter(|f| f.rule == Rule::ChangesFileFormat && f.message.contains("missing newline"))
            .collect();
        assert_eq!(eof.len(), 1, "findings: {:?}", report.findings);
        assert_eq!(eof[0].line, 10);
    }

    #[test]
    fn changes_file_format_accepts_one_trailing_blank_line_at_end_of_file() {
        // The single blank line closing the last entry is optional
        // at EOF: a file ending that way (the tmux devel form) is
        // not a finding, so no submission is forced to trim it.
        let text = format!(
            "{}\n",
            changes_file("- Update to 2.0\n  * Fix a crash", "- Initial package")
        );
        let local = snapshot(&[("foo.spec", SPEC), ("foo.changes", &text)]);
        let report = validate(&local, None, &ValidateOptions::default());
        assert!(
            !report.findings.iter().any(|f| {
                f.rule == Rule::ChangesFileFormat && f.message.contains("trailing blank line")
            }),
            "findings: {:?}",
            report.findings
        );
    }

    #[test]
    fn changes_file_format_flags_excess_trailing_blank_lines_at_end_of_file() {
        // More than the one optional closing blank line is still a
        // finding, on the last line.
        let text = format!(
            "{}\n\n",
            changes_file("- Update to 2.0\n  * Fix a crash", "- Initial package")
        );
        let local = snapshot(&[("foo.spec", SPEC), ("foo.changes", &text)]);
        let report = validate(&local, None, &ValidateOptions::default());
        let eof: Vec<&Finding> = report
            .findings
            .iter()
            .filter(|f| {
                f.rule == Rule::ChangesFileFormat && f.message.contains("trailing blank line")
            })
            .collect();
        assert_eq!(eof.len(), 1, "findings: {:?}", report.findings);
        assert_eq!(eof[0].line, 12);
    }

    #[test]
    fn changes_file_format_accepts_a_trailing_whitespace_only_line_at_end_of_file() {
        // A last line holding only whitespace is the single
        // optional closing blank line once normalized: accepted,
        // like a truly empty one.
        let text = format!(
            "{}   \n",
            changes_file("- Update to 2.0\n  * Fix a crash", "- Initial package")
        );
        let local = snapshot(&[("foo.spec", SPEC), ("foo.changes", &text)]);
        let report = validate(&local, None, &ValidateOptions::default());
        assert!(
            !report.findings.iter().any(|f| {
                f.rule == Rule::ChangesFileFormat && f.message.contains("trailing blank line")
            }),
            "findings: {:?}",
            report.findings
        );
    }

    #[test]
    fn changes_file_format_treats_a_unicode_whitespace_last_line_as_content() {
        // Normalize keeps NBSP as content (ASCII-only strip), so
        // the ending check counts blank lines the same way: a
        // blank line plus an NBSP-only last line is not excess —
        // counting it blank would flag a file `generate --write`
        // just wrote preserving that line.
        let text = format!(
            "{}\n\u{a0}\n",
            changes_file("- Update to 2.0\n  * Fix a crash", "- Initial package")
        );
        let local = snapshot(&[("foo.spec", SPEC), ("foo.changes", &text)]);
        let report = validate(&local, None, &ValidateOptions::default());
        assert!(
            !report.findings.iter().any(|f| {
                f.rule == Rule::ChangesFileFormat && f.message.contains("trailing blank line")
            }),
            "findings: {:?}",
            report.findings
        );
    }

    #[test]
    fn changes_file_format_unicode_whitespace_line_is_not_trailing_whitespace() {
        // The body trailing-whitespace check shares normalize's
        // ASCII definition: an NBSP-only line closing the oldest
        // entry is content, clean even when the format lint
        // reaches that entry.
        let sep = "-".repeat(67);
        let text = format!(
            "{sep}\nThu May 28 10:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.0\n\n{sep}\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 1.0\n\n{sep}\nTue May 26 10:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n- Initial package\n\n\u{a0}\n"
        );
        let local = snapshot(&[("foo.spec", SPEC), ("foo.changes", &text)]);
        let report = validate(
            &local,
            None,
            &ValidateOptions {
                entries: 3,
                ..Default::default()
            },
        );
        assert!(
            !report.findings.iter().any(|f| {
                f.rule == Rule::ChangesFileFormat && f.message.contains("trailing whitespace")
            }),
            "findings: {:?}",
            report.findings
        );
    }

    #[test]
    fn changes_file_format_flags_a_newest_entry_whose_body_is_only_blank_lines() {
        // The newest entry carries no content, only the blank line(s) before the next separator.
        let local = snapshot(&[
            ("foo.spec", SPEC),
            ("foo.changes", &changes_file("", "- Initial package")),
        ]);
        let report = validate(&local, None, &ValidateOptions::default());
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule == Rule::ChangesFileFormat
                    && f.message.contains("entry has no body")),
            "findings: {:?}",
            report.findings
        );
    }

    #[test]
    fn changes_file_format_flags_an_entry_over_the_20_line_ceiling() {
        // the ~20-line summarise rule is a check now, over
        // non-blank body lines. 21 lines flag; 20 pass.
        let long_body = (1..=21)
            .map(|n| format!("- Item {n}"))
            .collect::<Vec<_>>()
            .join("\n");
        let local = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file(&long_body, "- Initial package"),
            ),
        ]);
        let report = validate(&local, None, &ValidateOptions::default());
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule == Rule::ChangesFileFormat
                    && f.message.contains("21 non-blank body lines")
                    && f.message.contains("~20-line ceiling")),
            "findings: {:?}",
            report.findings
        );
        let at_ceiling = (1..=20)
            .map(|n| format!("- Item {n}"))
            .collect::<Vec<_>>()
            .join("\n");
        let local = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file(&at_ceiling, "- Initial package"),
            ),
        ]);
        let report = validate(&local, None, &ValidateOptions::default());
        assert!(
            !report
                .findings
                .iter()
                .any(|f| f.rule == Rule::ChangesFileFormat && f.message.contains("ceiling")),
            "findings: {:?}",
            report.findings
        );
    }

    #[test]
    fn changes_file_format_flags_a_zero_padded_day_in_the_newest_entry() {
        // the canonical header writes the day space-padded
        // (`Jul  9`); a zero-padded day (`Jul 09`) is a changes-file-format
        // finding on the newest entry, while a space-padded
        // single-digit day passes. An old entry keeps its form —
        // changes-file-format lints the newest entries only.
        let sep = "-".repeat(67);
        let zero_padded = format!(
            "{sep}\nMon Jun 01 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.0\n  * Fix a crash\n\n{sep}\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Initial package\n"
        );
        let local = snapshot(&[("foo.spec", SPEC), ("foo.changes", &zero_padded)]);
        let report = validate(&local, None, &ValidateOptions::default());
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule == Rule::ChangesFileFormat && f.message.contains("zero-padded")),
            "findings: {:?}",
            report.findings
        );
        let space_padded = format!(
            "{sep}\nMon Jun  1 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.0\n  * Fix a crash\n\n{sep}\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Initial package\n"
        );
        let local = snapshot(&[("foo.spec", SPEC), ("foo.changes", &space_padded)]);
        let report = validate(&local, None, &ValidateOptions::default());
        assert!(
            !report
                .findings
                .iter()
                .any(|f| f.rule == Rule::ChangesFileFormat && f.message.contains("zero-padded")),
            "findings: {:?}",
            report.findings
        );
        let old_entry = format!(
            "{sep}\nTue Jun  2 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.0\n  * Fix a crash\n\n{sep}\nThu May 07 10:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n- Initial package\n"
        );
        let local = snapshot(&[("foo.spec", SPEC), ("foo.changes", &old_entry)]);
        let report = validate(&local, None, &ValidateOptions::default());
        assert!(
            !report
                .findings
                .iter()
                .any(|f| f.rule == Rule::ChangesFileFormat && f.message.contains("zero-padded")),
            "findings: {:?}",
            report.findings
        );
    }

    #[test]
    fn entry_author_matches_submitter_flags_an_entry_authored_under_another_name() {
        // the newest entry's author is matched against the
        // resolved submitter identity. A different name and email
        // flags; the same identity, an email that differs only by
        // case, and a name spelled differently with the same email
        // all pass.
        let local = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file(
                    "- Update to 2.0\n  * Fix a crash (boo#123456)",
                    "- Initial package",
                ),
            ),
        ]);
        for (expected, fires) in [
            ("John Packager <john@example.com>", true),
            ("Jane Packager <jane@example.com>", false),
            ("Jane Packager <JANE@EXAMPLE.COM>", false),
            ("J Packager <jane@example.com>", false),
            // No `<email>` on the expected side takes the
            // whole-line fallback: the entry still carries its
            // email, so the lines differ and entry-author-matches-submitter fires — a
            // name-prefix match must not pass this silently.
            ("Jane Packager", true),
        ] {
            let options = ValidateOptions {
                expected_author: Some(expected),
                ..Default::default()
            };
            let report = validate(&local, None, &options);
            assert_eq!(
                report
                    .findings
                    .iter()
                    .any(|f| f.rule == Rule::EntryAuthorMatchesSubmitter),
                fires,
                "expected {expected:?} findings: {:?}",
                report.findings
            );
        }
        // The no-email fallback: when either side carries no
        // `<email>`, the whole author lines compare. A bare name
        // matches only itself — not by prefix, and not across a
        // one-sided email. (The bare author also trips changes-file-format's
        // full-form rule; this assertion only reads entry-author-matches-submitter.)
        let sep = "-".repeat(67);
        let bare_author = format!(
            "{sep}\nWed May 27 16:31:48 UTC 2026 - Jane Packager\n\n- Update to 2.0\n\n{sep}\nTue May 26 10:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n- Initial package\n"
        );
        let local = snapshot(&[("foo.spec", SPEC), ("foo.changes", &bare_author)]);
        for (expected, fires) in [
            ("Jane Packager", false),
            ("Jane Packager <jane@example.com>", true),
        ] {
            let options = ValidateOptions {
                expected_author: Some(expected),
                ..Default::default()
            };
            let report = validate(&local, None, &options);
            assert_eq!(
                report
                    .findings
                    .iter()
                    .any(|f| f.rule == Rule::EntryAuthorMatchesSubmitter),
                fires,
                "expected {expected:?} findings: {:?}",
                report.findings
            );
        }
        // An entry with no parsable header has no author to compare
        // — entry-sequence flags it, entry-author-matches-submitter stays silent.
        let sep = "-".repeat(67);
        let bad_header = format!(
            "{sep}\nNot a header\n\n- Update to 2.0\n\n{sep}\nTue May 26 10:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n- Initial package\n"
        );
        let local = snapshot(&[("foo.spec", SPEC), ("foo.changes", &bad_header)]);
        let options = ValidateOptions {
            expected_author: Some("John Packager <john@example.com>"),
            ..Default::default()
        };
        let report = validate(&local, None, &options);
        assert!(
            !report
                .findings
                .iter()
                .any(|f| f.rule == Rule::EntryAuthorMatchesSubmitter),
            "findings: {:?}",
            report.findings
        );
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule == Rule::EntrySequence),
            "findings: {:?}",
            report.findings
        );
    }

    #[test]
    fn entry_author_matches_submitter_skips_without_an_identity() {
        // with no resolved identity the rule is skipped with
        // a reason, never passed silently.
        let local = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file(
                    "- Update to 2.0\n  * Fix a crash (boo#123456)",
                    "- Initial package",
                ),
            ),
        ]);
        let report = validate(&local, None, &ValidateOptions::default());
        assert!(
            report
                .skipped
                .iter()
                .any(|s| s.rule == Rule::EntryAuthorMatchesSubmitter),
            "skipped: {:?}",
            report.skipped
        );
    }

    #[test]
    fn changes_file_format_flags_a_branch_or_scratch_project_name_in_the_entry() {
        // a branch or scratch-project name in the entry body
        // is a changes-file-format finding, like an SR number — the entry ships in
        // the RPM and outlives the branch.
        for body in [
            "- Update to 2.0 (from home:packager:branches:foo)",
            "- Fix the build in home:packager",
            "- Backport from openSUSE:Factory:branches:foo",
        ] {
            let local = snapshot(&[
                ("foo.spec", SPEC),
                ("foo.changes", &changes_file(body, "- Initial package")),
            ]);
            let report = validate(&local, None, &ValidateOptions::default());
            assert!(
                report
                    .findings
                    .iter()
                    .any(|f| f.rule == Rule::ChangesFileFormat
                        && f.message.contains("branch or scratch project")),
                "body {body:?} findings: {:?}",
                report.findings
            );
        }
        for body in [
            "- Update to 2.0\n  * Fix a crash",
            "- Fix the home directory handling",
            "- Homemade fix for the crash",
        ] {
            let local = snapshot(&[
                ("foo.spec", SPEC),
                ("foo.changes", &changes_file(body, "- Initial package")),
            ]);
            let report = validate(&local, None, &ValidateOptions::default());
            assert!(
                !report
                    .findings
                    .iter()
                    .any(|f| f.rule == Rule::ChangesFileFormat
                        && f.message.contains("branch or scratch project")),
                "body {body:?} findings: {:?}",
                report.findings
            );
        }
    }

    #[test]
    fn spec_change_coverage_treats_a_v_prefixed_version_as_unchanged() {
        // `Version: v2.0` and `Version: 2.0` name the same
        // release, so a spec-only change on top of it is still a
        // same-version change needing coverage — a plain string
        // comparison reads it as a bump and skips the check entirely.
        let target = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file("- Update to 1.0", "- Initial package"),
            ),
            ("foo-2.0.tar.gz", "binary"),
            ("fix-crash.patch", "diff"),
        ]);
        let local_spec = SPEC
            .replace("Version:        2.0", "Version:        v2.0")
            .replace(
                "Patch0:         fix-crash.patch\n",
                "Patch0:         fix-crash.patch\nRequires:       libfoo >= 2.0\n",
            );
        let local = snapshot(&[
            ("foo.spec", &local_spec),
            (
                "foo.changes",
                &changes_file_with_newest("- Fix the crash on startup"),
            ),
            ("foo-2.0.tar.gz", "binary"),
            ("fix-crash.patch", "diff"),
        ]);
        let report = validate(&local, Some(&target), &ValidateOptions::default());
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule == Rule::SpecChangeCoverage),
            "findings: {:?}",
            report.findings
        );
    }

    #[test]
    fn spec_change_coverage_flags_an_uncovered_requires_floor() {
        // a same-version spec change that alters the built
        // package needs coverage in the new entry. A Requires floor
        // the entry never mentions flags; naming the dependency, or
        // dependencies generically, covers it.
        let target = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file("- Update to 1.0", "- Initial package"),
            ),
            ("foo-2.0.tar.gz", "binary"),
            ("fix-crash.patch", "diff"),
        ]);
        let local_spec = SPEC.replace(
            "Patch0:         fix-crash.patch\n",
            "Patch0:         fix-crash.patch\nRequires:       libfoo >= 2.0\n",
        );
        for (body, fires) in [
            ("- Fix the crash on startup", true),
            (
                "- Fix the crash on startup\n  * Raise the libfoo requirement",
                false,
            ),
            (
                "- Fix the crash on startup\n  * Update the dependencies",
                false,
            ),
        ] {
            let local = snapshot(&[
                ("foo.spec", &local_spec),
                ("foo.changes", &changes_file_with_newest(body)),
                ("foo-2.0.tar.gz", "binary"),
                ("fix-crash.patch", "diff"),
            ]);
            let report = validate(&local, Some(&target), &ValidateOptions::default());
            assert_eq!(
                report
                    .findings
                    .iter()
                    .any(|f| f.rule == Rule::SpecChangeCoverage),
                fires,
                "body {body:?} findings: {:?}",
                report.findings
            );
        }
    }

    #[test]
    fn spec_change_coverage_mentions_in_the_second_added_entry_count_when_one_is_removed() {
        // The submission adds two entries and drops the target's
        // newest: the net growth is one, but the Requires mention
        // in the second addition still covers the spec change —
        // the old take(growth) prefix never searched it and
        // spuriously flagged the change uncovered.
        let target = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file("- Update to 1.0", "- Initial package"),
            ),
            ("foo-2.0.tar.gz", "binary"),
            ("fix-crash.patch", "diff"),
        ]);
        let local_spec = SPEC.replace(
            "Patch0:         fix-crash.patch\n",
            "Patch0:         fix-crash.patch\nRequires:       libfoo >= 2.0\n",
        );
        let sep = "-".repeat(67);
        for (second_body, fires) in [
            ("- Fix the crash on startup", true),
            (
                "- Fix the crash on startup\n  * Raise the libfoo requirement",
                false,
            ),
        ] {
            let local_changes = format!(
                "{sep}\nWed Jun  3 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Fix the crash on startup\n\n{sep}\nTue Jun  2 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n{second_body}\n\n{sep}\nTue May 26 10:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n- Initial package\n"
            );
            let local = snapshot(&[
                ("foo.spec", &local_spec),
                ("foo.changes", &local_changes),
                ("foo-2.0.tar.gz", "binary"),
                ("fix-crash.patch", "diff"),
            ]);
            let report = validate(&local, Some(&target), &ValidateOptions::default());
            assert_eq!(
                report
                    .findings
                    .iter()
                    .any(|f| f.rule == Rule::SpecChangeCoverage),
                fires,
                "second body {second_body:?} findings: {:?}",
                report.findings
            );
        }
    }

    #[test]
    fn spec_change_coverage_checks_a_replacement_entry_at_zero_growth() {
        // Guard decision: the old `len <= target.len -> skip`
        // skipped a one-for-one replacement entirely, so a
        // Requires change covered only by the replacement entry
        // never counted. The added set is empty only when nothing
        // was added — a replacement entry is added, so it is
        // searched.
        let target = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file("- Update to 1.0", "- Initial package"),
            ),
            ("foo-2.0.tar.gz", "binary"),
            ("fix-crash.patch", "diff"),
        ]);
        let local_spec = SPEC.replace(
            "Patch0:         fix-crash.patch\n",
            "Patch0:         fix-crash.patch\nRequires:       libfoo >= 2.0\n",
        );
        let sep = "-".repeat(67);
        for (body, fires) in [
            ("- Fix the crash on startup", true),
            (
                "- Fix the crash on startup\n  * Raise the libfoo requirement",
                false,
            ),
        ] {
            let local_changes = format!(
                "{sep}\nWed Jun  3 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n{body}\n\n{sep}\nTue May 26 10:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n- Initial package\n"
            );
            let local = snapshot(&[
                ("foo.spec", &local_spec),
                ("foo.changes", &local_changes),
                ("foo-2.0.tar.gz", "binary"),
                ("fix-crash.patch", "diff"),
            ]);
            let report = validate(&local, Some(&target), &ValidateOptions::default());
            assert_eq!(
                report
                    .findings
                    .iter()
                    .any(|f| f.rule == Rule::SpecChangeCoverage),
                fires,
                "body {body:?} findings: {:?}",
                report.findings
            );
        }
    }

    #[test]
    fn spec_change_coverage_flags_an_uncovered_check_section_and_baselibs() {
        // a %check addition and a baselibs.conf addition are
        // spec-only changes too. Mentioning the tests or baselibs
        // covers them.
        let target = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file("- Update to 1.0", "- Initial package"),
            ),
            ("foo-2.0.tar.gz", "binary"),
            ("fix-crash.patch", "diff"),
        ]);
        let local_spec = SPEC.replace("%changelog\n", "%check\nmake test\n\n%changelog\n");
        let local = snapshot(&[
            ("foo.spec", &local_spec),
            (
                "foo.changes",
                &changes_file_with_newest("- Fix the crash on startup"),
            ),
            ("foo-2.0.tar.gz", "binary"),
            ("fix-crash.patch", "diff"),
        ]);
        let report = validate(&local, Some(&target), &ValidateOptions::default());
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule == Rule::SpecChangeCoverage && f.message.contains("%check")),
            "findings: {:?}",
            report.findings
        );
        let local = snapshot(&[
            ("foo.spec", &local_spec),
            (
                "foo.changes",
                &changes_file_with_newest("- Fix the crash on startup\n  * Run the test suite"),
            ),
            ("foo-2.0.tar.gz", "binary"),
            ("fix-crash.patch", "diff"),
        ]);
        let report = validate(&local, Some(&target), &ValidateOptions::default());
        assert!(
            !report
                .findings
                .iter()
                .any(|f| f.rule == Rule::SpecChangeCoverage),
            "findings: {:?}",
            report.findings
        );
        let local = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file_with_newest("- Fix the crash on startup"),
            ),
            ("foo-2.0.tar.gz", "binary"),
            ("fix-crash.patch", "diff"),
            ("baselibs.conf", ""),
        ]);
        let report = validate(&local, Some(&target), &ValidateOptions::default());
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule == Rule::SpecChangeCoverage && f.message.contains("baselibs.conf")),
            "findings: {:?}",
            report.findings
        );
        let local = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file_with_newest(
                    "- Fix the crash on startup\n  * Add baselibs.conf for 32-bit",
                ),
            ),
            ("foo-2.0.tar.gz", "binary"),
            ("fix-crash.patch", "diff"),
            ("baselibs.conf", ""),
        ]);
        let report = validate(&local, Some(&target), &ValidateOptions::default());
        assert!(
            !report
                .findings
                .iter()
                .any(|f| f.rule == Rule::SpecChangeCoverage),
            "findings: {:?}",
            report.findings
        );
    }

    #[test]
    fn spec_change_coverage_header_words_do_not_cover_requirements() {
        // the coverage text is the new entries' bodies only —
        // the header's author and date words must never satisfy
        // coverage: `Requires: utc` is not covered by `UTC` in the
        // header, `Requires: mon` is not covered by a Monday
        // weekday, and a `%check` addition is not covered by an
        // author named `Test User`.
        let target = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file("- Update to 1.0", "- Initial package"),
            ),
            ("foo-2.0.tar.gz", "binary"),
            ("fix-crash.patch", "diff"),
        ]);
        // `utc`: the header carries `UTC`, the body never names it.
        let local_spec = SPEC.replace(
            "Patch0:         fix-crash.patch\n",
            "Patch0:         fix-crash.patch\nRequires:       utc\n",
        );
        let local = snapshot(&[
            ("foo.spec", &local_spec),
            (
                "foo.changes",
                &changes_file_with_newest("- Fix the crash on startup"),
            ),
            ("foo-2.0.tar.gz", "binary"),
            ("fix-crash.patch", "diff"),
        ]);
        let report = validate(&local, Some(&target), &ValidateOptions::default());
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule == Rule::SpecChangeCoverage && f.message.contains("utc")),
            "findings: {:?}",
            report.findings
        );
        // `mon` + `%check`: a Monday entry authored by Test User.
        let sep = "-".repeat(67);
        let dated = format!(
            "{sep}\nMon Jun  1 16:31:48 UTC 2026 - Test User <test@example.com>\n\n- Fix the crash on startup\n\n{sep}\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 1.0\n\n{sep}\nTue May 26 10:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n- Initial package\n"
        );
        let local_spec = SPEC.replace(
            "Patch0:         fix-crash.patch\n",
            "Patch0:         fix-crash.patch\nRequires:       mon\n",
        );
        let local = snapshot(&[
            ("foo.spec", &local_spec),
            ("foo.changes", &dated),
            ("foo-2.0.tar.gz", "binary"),
            ("fix-crash.patch", "diff"),
        ]);
        let report = validate(&local, Some(&target), &ValidateOptions::default());
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule == Rule::SpecChangeCoverage && f.message.contains("mon")),
            "findings: {:?}",
            report.findings
        );
        let local_spec = SPEC.replace("%changelog\n", "%check\nmake test\n\n%changelog\n");
        let local = snapshot(&[
            ("foo.spec", &local_spec),
            ("foo.changes", &dated),
            ("foo-2.0.tar.gz", "binary"),
            ("fix-crash.patch", "diff"),
        ]);
        let report = validate(&local, Some(&target), &ValidateOptions::default());
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule == Rule::SpecChangeCoverage && f.message.contains("%check")),
            "findings: {:?}",
            report.findings
        );
    }

    #[test]
    fn spec_change_coverage_a_word_containing_the_dependency_does_not_cover_it() {
        // coverage needs the dependency as a whole word — a
        // body word merely containing it (`library` for `lib`)
        // does not cover the requirement.
        let target = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file("- Update to 1.0", "- Initial package"),
            ),
            ("foo-2.0.tar.gz", "binary"),
            ("fix-crash.patch", "diff"),
        ]);
        let local_spec = SPEC.replace(
            "Patch0:         fix-crash.patch\n",
            "Patch0:         fix-crash.patch\nRequires:       lib\n",
        );
        for (body, fires) in [
            ("- Fix the library crash", true),
            ("- Fix the lib crash", false),
        ] {
            let local = snapshot(&[
                ("foo.spec", &local_spec),
                ("foo.changes", &changes_file_with_newest(body)),
                ("foo-2.0.tar.gz", "binary"),
                ("fix-crash.patch", "diff"),
            ]);
            let report = validate(&local, Some(&target), &ValidateOptions::default());
            assert_eq!(
                report
                    .findings
                    .iter()
                    .any(|f| f.rule == Rule::SpecChangeCoverage),
                fires,
                "body {body:?} findings: {:?}",
                report.findings
            );
        }
    }

    #[test]
    fn spec_change_coverage_build_dependencies_phrase_covers_buildrequires() {
        // a `build-dependencies` phrase (hyphenated) covers a
        // BuildRequires change like the spaced phrase does.
        let target = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file("- Update to 1.0", "- Initial package"),
            ),
            ("foo-2.0.tar.gz", "binary"),
            ("fix-crash.patch", "diff"),
        ]);
        let local_spec = SPEC.replace(
            "Patch0:         fix-crash.patch\n",
            "Patch0:         fix-crash.patch\nBuildRequires:  gcc\n",
        );
        for (body, fires) in [
            ("- Fix the crash on startup", true),
            (
                "- Fix the crash on startup\n  * Update the build-dependencies",
                false,
            ),
            (
                "- Fix the crash on startup\n  * Update the build dependencies",
                false,
            ),
        ] {
            let local = snapshot(&[
                ("foo.spec", &local_spec),
                ("foo.changes", &changes_file_with_newest(body)),
                ("foo-2.0.tar.gz", "binary"),
                ("fix-crash.patch", "diff"),
            ]);
            let report = validate(&local, Some(&target), &ValidateOptions::default());
            assert_eq!(
                report
                    .findings
                    .iter()
                    .any(|f| f.rule == Rule::SpecChangeCoverage),
                fires,
                "body {body:?} findings: {:?}",
                report.findings
            );
        }
    }

    #[test]
    fn spec_change_coverage_baselibs_change_reports_once_across_changes_files() {
        // `baselibs.conf` is a package-level fact — a package
        // with two .changes files reports its addition once, not
        // once per file.
        let bar_spec = SPEC.replace("Name:           foo", "Name:           bar");
        let target = snapshot(&[
            ("foo.spec", SPEC),
            ("bar.spec", &bar_spec),
            (
                "foo.changes",
                &changes_file("- Update to 1.0", "- Initial package"),
            ),
            (
                "bar.changes",
                &changes_file("- Update to 1.0", "- Initial package"),
            ),
            ("foo-2.0.tar.gz", "binary"),
            ("fix-crash.patch", "diff"),
        ]);
        let local = snapshot(&[
            ("foo.spec", SPEC),
            ("bar.spec", &bar_spec),
            (
                "foo.changes",
                &changes_file_with_newest("- Fix the crash on startup"),
            ),
            (
                "bar.changes",
                &changes_file_with_newest("- Fix the crash on startup"),
            ),
            ("foo-2.0.tar.gz", "binary"),
            ("fix-crash.patch", "diff"),
            ("baselibs.conf", ""),
        ]);
        let report = validate(&local, Some(&target), &ValidateOptions::default());
        assert_eq!(
            report
                .findings
                .iter()
                .filter(
                    |f| f.rule == Rule::SpecChangeCoverage && f.message.contains("baselibs.conf")
                )
                .count(),
            1,
            "findings: {:?}",
            report.findings
        );
    }

    #[test]
    fn spec_change_coverage_skips_a_version_bump_a_missing_entry_and_no_target() {
        // a version bump is the coverage for a version change;
        // with no new entries submission-carries-entry already reports the missing entry;
        // without a target the rule is skipped with a reason.
        let target_spec = SPEC.replace("Version:        2.0", "Version:        1.0");
        let target = snapshot(&[
            ("foo.spec", &target_spec),
            (
                "foo.changes",
                &changes_file("- Update to 1.0", "- Initial package"),
            ),
            ("foo-1.0.tar.gz", "binary"),
            ("old.patch", "diff"),
        ]);
        let local_spec = SPEC.replace(
            "Patch0:         fix-crash.patch\n",
            "Patch0:         fix-crash.patch\nRequires:       libfoo >= 2.0\n",
        );
        let local = snapshot(&[
            ("foo.spec", &local_spec),
            (
                "foo.changes",
                &changes_file_with_newest("- Fix the crash on startup"),
            ),
            ("foo-2.0.tar.gz", "binary"),
            ("fix-crash.patch", "diff"),
        ]);
        let report = validate(&local, Some(&target), &ValidateOptions::default());
        assert!(
            !report
                .findings
                .iter()
                .any(|f| f.rule == Rule::SpecChangeCoverage),
            "findings: {:?}",
            report.findings
        );
        let target = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file("- Update to 1.0", "- Initial package"),
            ),
            ("foo-2.0.tar.gz", "binary"),
            ("fix-crash.patch", "diff"),
        ]);
        let local = snapshot(&[
            ("foo.spec", &local_spec),
            (
                "foo.changes",
                &changes_file("- Update to 1.0", "- Initial package"),
            ),
            ("foo-2.0.tar.gz", "binary"),
            ("fix-crash.patch", "diff"),
        ]);
        let report = validate(&local, Some(&target), &ValidateOptions::default());
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule == Rule::SubmissionCarriesEntry),
            "findings: {:?}",
            report.findings
        );
        assert!(
            !report
                .findings
                .iter()
                .any(|f| f.rule == Rule::SpecChangeCoverage),
            "findings: {:?}",
            report.findings
        );
        let report = validate(&local, None, &ValidateOptions::default());
        assert!(
            report
                .skipped
                .iter()
                .any(|s| s.rule == Rule::SpecChangeCoverage),
            "skipped: {:?}",
            report.skipped
        );
    }

    #[test]
    fn claimed_update_version_reads_a_bare_update_with_trailing_punctuation() {
        assert_eq!(
            claimed_update_version("- Update 2.0,").as_deref(),
            Some("2.0")
        );
        assert_eq!(
            claimed_update_version("- Update 2.0)").as_deref(),
            Some("2.0")
        );
        assert_eq!(
            claimed_update_version("- Update v2.0,").as_deref(),
            Some("2.0")
        );
        assert_eq!(
            claimed_update_version("- Update 2.0!").as_deref(),
            Some("2.0")
        );
        assert_eq!(
            claimed_update_version("- Update 2.0?").as_deref(),
            Some("2.0")
        );
        // A leading dot is not trimmed, so the token names no
        // version: the claim reader rejects it.
        assert_eq!(claimed_update_version("- Update to .2.0"), None);
        assert_eq!(
            claimed_update_version("- Update to 2.0").as_deref(),
            Some("2.0")
        );
        assert_eq!(claimed_update_version("- Update the docs"), None);
    }

    #[test]
    fn entry_claims_match_diff_flags_a_version_claim_with_no_version_change() {
        // an entry claiming a version bump with no Version
        // change behind it is a finding — the bump did not happen
        // in this diff. An entry without an update line is not a
        // version claim at all.
        let target = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file("- Update to 1.0", "- Initial package"),
            ),
            ("foo-2.0.tar.gz", "binary"),
            ("fix-crash.patch", "diff"),
        ]);
        let local = snapshot(&[
            ("foo.spec", SPEC),
            ("foo.changes", &changes_file_with_newest("- Update to 2.0")),
            ("foo-2.0.tar.gz", "binary"),
            ("fix-crash.patch", "diff"),
        ]);
        let report = validate(&local, Some(&target), &ValidateOptions::default());
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule == Rule::EntryClaimsMatchDiff
                    && f.message.contains("unchanged vs the target")),
            "findings: {:?}",
            report.findings
        );
        let local = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file_with_newest("- Fix the crash on startup"),
            ),
            ("foo-2.0.tar.gz", "binary"),
            ("fix-crash.patch", "diff"),
        ]);
        let report = validate(&local, Some(&target), &ValidateOptions::default());
        assert!(
            !report
                .findings
                .iter()
                .any(|f| f.rule == Rule::EntryClaimsMatchDiff),
            "findings: {:?}",
            report.findings
        );
    }

    #[test]
    fn entry_claims_match_diff_flags_a_version_claim_that_does_not_match_the_spec() {
        // an update line naming a version the spec does not
        // carry is a finding; naming the spec's Version passes.
        let target_spec = SPEC.replace("Version:        2.0", "Version:        1.0");
        let target = snapshot(&[
            ("foo.spec", &target_spec),
            (
                "foo.changes",
                &changes_file("- Update to 1.0", "- Initial package"),
            ),
            ("foo-1.0.tar.gz", "binary"),
            ("fix-crash.patch", "diff"),
        ]);
        for (body, fires) in [
            ("- Update to 3.0", true),
            ("- Update to 2.0", false),
            ("- Update to latest", false),
        ] {
            let local = snapshot(&[
                ("foo.spec", SPEC),
                ("foo.changes", &changes_file_with_newest(body)),
                ("foo-2.0.tar.gz", "binary"),
                ("fix-crash.patch", "diff"),
            ]);
            let report = validate(&local, Some(&target), &ValidateOptions::default());
            assert_eq!(
                report
                    .findings
                    .iter()
                    .any(|f| f.rule == Rule::EntryClaimsMatchDiff),
                fires,
                "body {body:?} findings: {:?}",
                report.findings
            );
        }
    }

    #[test]
    fn entry_claims_match_diff_checks_a_version_claim_in_the_second_added_entry_when_one_is_removed()
     {
        // Same removal shape for entry claims: a bogus version
        // claim in the second addition went unchecked under
        // take(growth) — fail-open, the same direction as the CVE
        // bug — while an entry with no version claim passes.
        let target = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file("- Update to 1.0", "- Initial package"),
            ),
            ("foo-2.0.tar.gz", "binary"),
            ("fix-crash.patch", "diff"),
        ]);
        let sep = "-".repeat(67);
        for (second_body, fires) in [
            ("- Update to 9.9", true),
            ("- Fix the crash on startup", false),
        ] {
            let local_changes = format!(
                "{sep}\nWed Jun  3 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Fix the crash on startup\n\n{sep}\nTue Jun  2 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n{second_body}\n\n{sep}\nTue May 26 10:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n- Initial package\n"
            );
            let local = snapshot(&[
                ("foo.spec", SPEC),
                ("foo.changes", &local_changes),
                ("foo-2.0.tar.gz", "binary"),
                ("fix-crash.patch", "diff"),
            ]);
            let report = validate(&local, Some(&target), &ValidateOptions::default());
            assert_eq!(
                report
                    .findings
                    .iter()
                    .any(|f| f.rule == Rule::EntryClaimsMatchDiff),
                fires,
                "second body {second_body:?} findings: {:?}",
                report.findings
            );
        }
    }

    #[test]
    fn entry_claims_match_diff_checks_a_replacement_entry_at_zero_growth() {
        // Same guard decision for entry claims: a bogus version
        // claim in a one-for-one replacement entry went
        // unchecked under the zero-growth skip.
        let target = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file("- Update to 1.0", "- Initial package"),
            ),
            ("foo-2.0.tar.gz", "binary"),
            ("fix-crash.patch", "diff"),
        ]);
        let sep = "-".repeat(67);
        for (body, fires) in [
            ("- Update to 9.9", true),
            ("- Fix the crash on startup", false),
        ] {
            let local_changes = format!(
                "{sep}\nWed Jun  3 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n{body}\n\n{sep}\nTue May 26 10:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n- Initial package\n"
            );
            let local = snapshot(&[
                ("foo.spec", SPEC),
                ("foo.changes", &local_changes),
                ("foo-2.0.tar.gz", "binary"),
                ("fix-crash.patch", "diff"),
            ]);
            let report = validate(&local, Some(&target), &ValidateOptions::default());
            assert_eq!(
                report
                    .findings
                    .iter()
                    .any(|f| f.rule == Rule::EntryClaimsMatchDiff),
                fires,
                "body {body:?} findings: {:?}",
                report.findings
            );
        }
    }

    #[test]
    fn entry_claims_match_diff_version_claim_ignores_a_leading_v() {
        // the claimed version and the spec Version compare by
        // the script's ordering, like upstream-releases — a leading `v` on either
        // side is not a difference, and a spec that only gains a
        // `v` prefix has not changed its Version.
        let target_spec = SPEC.replace("Version:        2.0", "Version:        1.0");
        let target = snapshot(&[
            ("foo.spec", &target_spec),
            (
                "foo.changes",
                &changes_file("- Update to 1.0", "- Initial package"),
            ),
            ("foo-1.0.tar.gz", "binary"),
            ("fix-crash.patch", "diff"),
        ]);
        for (spec_version, body) in [
            ("v2.0", "- Update to 2.0"),
            ("2.0", "- Update to v2.0"),
            ("v2.0", "- Update to v2.0"),
        ] {
            let local_spec = SPEC.replace(
                "Version:        2.0",
                &format!("Version:        {spec_version}"),
            );
            let local = snapshot(&[
                ("foo.spec", &local_spec),
                ("foo.changes", &changes_file_with_newest(body)),
                ("foo-2.0.tar.gz", "binary"),
                ("fix-crash.patch", "diff"),
            ]);
            let report = validate(&local, Some(&target), &ValidateOptions::default());
            assert!(
                !report
                    .findings
                    .iter()
                    .any(|f| f.rule == Rule::EntryClaimsMatchDiff),
                "spec {spec_version} body {body:?} findings: {:?}",
                report.findings
            );
        }
        // The unchanged-version arm compares the same way.
        let target_spec = SPEC.replace("Version:        2.0", "Version:        v2.0");
        let target = snapshot(&[
            ("foo.spec", &target_spec),
            (
                "foo.changes",
                &changes_file("- Update to 1.0", "- Initial package"),
            ),
            ("foo-2.0.tar.gz", "binary"),
            ("fix-crash.patch", "diff"),
        ]);
        let local = snapshot(&[
            ("foo.spec", SPEC),
            ("foo.changes", &changes_file_with_newest("- Update to 2.0")),
            ("foo-2.0.tar.gz", "binary"),
            ("fix-crash.patch", "diff"),
        ]);
        let report = validate(&local, Some(&target), &ValidateOptions::default());
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule == Rule::EntryClaimsMatchDiff
                    && f.message.contains("unchanged vs the target")),
            "findings: {:?}",
            report.findings
        );
    }

    #[test]
    fn entry_claims_match_diff_flags_patch_claims_the_diff_does_not_show() {
        // a patch the entry says is added or dropped must be
        // added or dropped in the file list, and a patch named with
        // no verb must exist in the package or the spec.
        let target = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file("- Update to 1.0", "- Initial package"),
            ),
            ("foo-2.0.tar.gz", "binary"),
            ("fix-crash.patch", "diff"),
            ("old.patch", "diff"),
        ]);
        for (body, extra, expect) in [
            ("- Add ghost.patch", &[][..], Some("carries no such file")),
            (
                "- Add old.patch",
                &[("old.patch", "diff")][..],
                Some("already in the target"),
            ),
            ("- Drop fix-crash.patch", &[][..], Some("still carries it")),
            ("- Drop fix-crash.patch.", &[][..], Some("still carries it")),
            ("- Drop ghost.patch", &[][..], Some("never carried it")),
            (
                "- Fix the crash in ghost.patch",
                &[][..],
                Some("in neither the package directory nor the spec"),
            ),
            ("- Drop old.patch, add new.patch", &[][..], None),
            ("- Fix the crash in fix-crash.patch", &[][..], None),
        ] {
            let newest = changes_file_with_newest(body);
            let mut files: Vec<(&str, &str)> = vec![
                ("foo.spec", SPEC),
                ("foo.changes", &newest),
                ("foo-2.0.tar.gz", "binary"),
                ("fix-crash.patch", "diff"),
                ("new.patch", "diff"),
            ];
            files.extend_from_slice(extra);
            let local = snapshot(&files);
            let report = validate(&local, Some(&target), &ValidateOptions::default());
            match expect {
                Some(part) => assert!(
                    report
                        .findings
                        .iter()
                        .any(|f| f.rule == Rule::EntryClaimsMatchDiff && f.message.contains(part)),
                    "body {body:?} findings: {:?}",
                    report.findings
                ),
                None => assert!(
                    !report
                        .findings
                        .iter()
                        .any(|f| f.rule == Rule::EntryClaimsMatchDiff),
                    "body {body:?} findings: {:?}",
                    report.findings
                ),
            }
        }
    }

    #[test]
    fn entry_claims_match_diff_skips_without_a_target() {
        // without a target there is no diff to check claims
        // against — the rule is skipped with a reason.
        let local = snapshot(&[
            ("foo.spec", SPEC),
            ("foo.changes", &changes_file_with_newest("- Update to 3.0")),
            ("foo-2.0.tar.gz", "binary"),
            ("fix-crash.patch", "diff"),
        ]);
        let report = validate(&local, None, &ValidateOptions::default());
        assert!(
            report
                .skipped
                .iter()
                .any(|s| s.rule == Rule::EntryClaimsMatchDiff),
            "skipped: {:?}",
            report.skipped
        );
        assert!(
            !report
                .findings
                .iter()
                .any(|f| f.rule == Rule::EntryClaimsMatchDiff),
            "findings: {:?}",
            report.findings
        );
    }

    #[test]
    fn bug_references_flags_a_top_level_cve_named_as_not_affected() {
        let local = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file(
                    "- Update to 2.0\n- CVE-2026-12345 is not affected by this update",
                    "- Initial package",
                ),
            ),
        ]);
        let report = validate(&local, None, &ValidateOptions::default());
        assert!(report.findings.iter().any(
            |f| f.rule == Rule::BugReferences && f.message.contains("not fixed / not affected")
        ));
    }

    #[test]
    fn bug_references_flags_a_cve_the_entry_says_does_not_affect_the_package() {
        for bullet in [
            "- CVE-2026-12345 does not affect this package",
            "- CVE-2026-12345 doesn't affect this package",
        ] {
            let local = snapshot(&[
                ("foo.spec", SPEC),
                (
                    "foo.changes",
                    &changes_file(&format!("- Update to 2.0\n{bullet}"), "- Initial package"),
                ),
            ]);
            let report = validate(&local, None, &ValidateOptions::default());
            assert!(
                report.findings.iter().any(|f| f.rule == Rule::BugReferences
                    && f.message.contains("not fixed / not affected")),
                "bullet {bullet:?} findings: {:?}",
                report.findings
            );
        }
    }

    #[test]
    fn bug_references_flags_a_pure_security_claim() {
        let local = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file("- Update to 2.0\n- Security fixes", "- Initial package"),
            ),
        ]);
        let report = validate(&local, None, &ValidateOptions::default());
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule == Rule::BugReferences
                    && f.message.contains("claims security fixes"))
        );
    }

    #[test]
    fn patches_mentioned_in_changelog_source_exemption_covers_a_patch_named_as_source() {
        let target_spec = SPEC.replace("Version:        2.0", "Version:        1.0");
        let target = snapshot(&[
            ("foo.spec", &target_spec),
            (
                "foo.changes",
                &changes_file("- Update to 1.0", "- Initial package"),
            ),
            ("foo-1.0.tar.gz", "binary"),
            ("old.patch", "diff"),
        ]);
        // Local: old.patch dropped and new.patch added, both named;
        // data.patch added, named only as a Source: — exempt.
        let local_spec = SPEC
            .replace(
                "Patch0:         fix-crash.patch",
                "Patch0:         new.patch",
            )
            .replace(
                "Source0:        foo-2.0.tar.gz",
                "Source0:        foo-2.0.tar.gz\nSource1:        data.patch",
            );
        let local = snapshot(&[
            ("foo.spec", &local_spec),
            (
                "foo.changes",
                &changes_file(
                    "- Update to 2.0\n  * Drop old.patch, add new.patch",
                    "- Initial package",
                ),
            ),
            ("foo-2.0.tar.gz", "binary"),
            ("new.patch", "diff"),
            ("data.patch", "diff"),
        ]);
        let report = validate(&local, Some(&target), &ValidateOptions::default());
        assert!(
            !report
                .findings
                .iter()
                .any(|f| f.rule == Rule::PatchesMentionedInChangelog)
        );
        // Without the Source: declaration the same file is a patches-mentioned-in-changelog
        // finding.
        let local_spec = SPEC.replace(
            "Patch0:         fix-crash.patch",
            "Patch0:         new.patch",
        );
        let local = snapshot(&[
            ("foo.spec", &local_spec),
            (
                "foo.changes",
                &changes_file(
                    "- Update to 2.0\n  * Drop old.patch, add new.patch",
                    "- Initial package",
                ),
            ),
            ("foo-2.0.tar.gz", "binary"),
            ("new.patch", "diff"),
            ("data.patch", "diff"),
        ]);
        let report = validate(&local, Some(&target), &ValidateOptions::default());
        assert!(report.findings.iter().any(
            |f| f.rule == Rule::PatchesMentionedInChangelog && f.message.contains("data.patch")
        ));
    }

    #[test]
    fn changes_file_format_entry_count_and_entries_removed() {
        let sep = "-".repeat(67);
        let target = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &format!(
                    "{sep}\nMon May 25 09:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 1.0\n\n{sep}\nSun May 24 09:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n- Initial package\n"
                ),
            ),
        ]);
        // Local: two new entries on top of the target's two, the
        // older entries byte-identical — only the count fires.
        let local = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &format!(
                    "{sep}\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.0\n\n{sep}\nTue May 26 10:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 1.9\n\n{sep}\nMon May 25 09:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 1.0\n\n{sep}\nSun May 24 09:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n- Initial package\n"
                ),
            ),
        ]);
        let report = validate(&local, Some(&target), &ValidateOptions::default());
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule == Rule::ChangesFileFormat
                    && f.message.contains("new entries vs the target"))
        );
        assert!(!report.findings.iter().any(
            |f| f.rule == Rule::ChangesFileFormat && f.message.contains("older entry differs")
        ));
        // Local with fewer entries than the target: entries removed.
        let local = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &format!(
                    "{sep}\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.0\n"
                ),
            ),
        ]);
        let report = validate(&local, Some(&target), &ValidateOptions::default());
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule == Rule::ChangesFileFormat
                    && f.message.contains("history is not preserved"))
        );
    }

    #[test]
    fn entry_sequence_pair_needs_a_matching_date_and_author() {
        // The date matches the entry header but the author does not:
        // a quoted date, not the duplicated-header pair.
        let local = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file(
                    "- Update to 2.0\n  * Wed May 27 2026 release",
                    "- Initial package",
                ),
            ),
        ]);
        let report = validate(&local, None, &ValidateOptions::default());
        assert!(
            !report
                .findings
                .iter()
                .any(|f| f.rule == Rule::EntrySequence && f.message.contains("duplicated-header"))
        );
    }

    #[test]
    fn changes_file_belongs_to_package_macro_source_exempts_its_changes_file() {
        // `foo-2.0.changes` matches no subpackage (the spec names
        // only `foo`), but it is the macro Source: value
        // `%{name}-%{version}.changes` — the files-referenced-in-spec glob exempts it.
        let spec = SPEC.replace(
            "Source0:        foo-2.0.tar.gz",
            "Source0:        foo-2.0.tar.gz\nSource1:        %{name}-%{version}.changes",
        );
        let local = snapshot(&[
            ("foo.spec", &spec),
            (
                "foo-2.0.changes",
                &changes_file("- Update to 2.0", "- Initial package"),
            ),
        ]);
        let report = validate(&local, None, &ValidateOptions::default());
        assert!(
            !report
                .findings
                .iter()
                .any(|f| f.rule == Rule::ChangesFileBelongsToPackage)
        );
    }

    #[test]
    fn changes_file_belongs_to_package_macro_built_name_exempts_the_flavor_changes_files() {
        // A `_multibuild` spec whose `Name:` is built from a flavor
        // macro, as in python-uv: `%{origname}%{psuffix}` with
        // `origname` defined and `psuffix` set by the flavor. For the
        // default flavor the package is `python-uv`; for the `test`
        // flavor it is `python-uv-test`. Both `.changes` files match
        // the macro-built name through the changes-file-belongs-to-package glob, so neither is
        // flagged — an unresolved macro in `Name:` is never a changes-file-belongs-to-package
        // finding.
        let spec = "%global flavor @BUILD_FLAVOR@%{nil}\n%if \"%{flavor}\" == \"test\"\n%define psuffix -test\n%else\n%define psuffix %{nil}\n%endif\n%define origname python-uv\nName:           %{origname}%{psuffix}\nVersion:        2.0\nLicense:        GPL-3.0-only\nSource0:        python-uv-2.0.tar.gz\n%changelog\n";
        let local = snapshot(&[
            ("python-uv.spec", spec),
            (
                "python-uv.changes",
                &changes_file("- Update to 2.0", "- Initial package"),
            ),
            (
                "python-uv-test.changes",
                &changes_file("- Update to 2.0", "- Initial package"),
            ),
        ]);
        let report = validate(&local, None, &ValidateOptions::default());
        assert!(
            !report
                .findings
                .iter()
                .any(|f| f.rule == Rule::ChangesFileBelongsToPackage)
        );
    }

    #[test]
    fn diff_added_removed_falls_back_to_membership_past_the_lcs_cap() {
        // 2000 x 2000 lines is 4M cells, past the cap: no table is
        // built, and the added/removed lines still come out.
        let old: Vec<String> = (0..2000).map(|i| format!("line {i}")).collect();
        let mut new = old.clone();
        new.push("line 2000".to_string());
        new.remove(0);
        let (added, removed) = diff_added_removed(&old, &new);
        assert_eq!(added, vec!["line 2000".to_string()]);
        assert_eq!(removed, vec!["line 0".to_string()]);
        // Under the cap the LCS path reports the same lines.
        let (added, removed) = diff_added_removed(&old[..10], &new[..10]);
        assert_eq!(added, vec!["line 10".to_string()]);
        assert_eq!(removed, vec!["line 0".to_string()]);
        // Duplicates stay multiplicity-sensitive past the cap: two
        // copies in `old`, one in `new` is one removal, not none —
        // and the reverse is one addition.
        let mut old: Vec<String> = vec!["a".to_string(), "a".to_string()];
        old.extend((0..1998).map(|i| format!("line {i}")));
        let mut new: Vec<String> = vec!["a".to_string()];
        new.extend((0..1998).map(|i| format!("line {i}")));
        new.push("line 2000".to_string());
        let (added, removed) = diff_added_removed(&old, &new);
        assert_eq!(added, vec!["line 2000".to_string()]);
        assert_eq!(removed, vec!["a".to_string()]);
        let mut old: Vec<String> = vec!["a".to_string()];
        old.extend((0..1999).map(|i| format!("line {i}")));
        let mut new: Vec<String> = vec!["a".to_string(), "a".to_string()];
        new.extend((0..1998).map(|i| format!("line {i}")));
        let (added, removed) = diff_added_removed(&old, &new);
        assert_eq!(added, vec!["a".to_string()]);
        assert_eq!(removed, vec!["line 1998".to_string()]);
    }

    #[test]
    fn patches_mentioned_in_changelog_source_exemption_is_exact_not_macro_or_url() {
        // A patch carried as a Source: via a macro or a URL is NOT
        // exempt: factory-auto compares the `Source:` value for
        // exact equality with the filename, so the bot declines
        // it — and the validator flags it too. Only the literal
        // filename is exempt.
        let target_spec = SPEC.replace("Version:        2.0", "Version:        1.0");
        let target = snapshot(&[
            ("foo.spec", &target_spec),
            (
                "foo.changes",
                &changes_file("- Update to 1.0", "- Initial package"),
            ),
            ("foo-1.0.tar.gz", "binary"),
        ]);
        let local_spec = SPEC
            .replace(
                "Patch0:         fix-crash.patch",
                "Patch0:         new.patch",
            )
            .replace(
                "Source0:        foo-2.0.tar.gz",
                "Source0:        foo-2.0.tar.gz\nSource1:        https://example.com/files/data.patch\nSource2:        %{name}-extra.patch",
            );
        let local = snapshot(&[
            ("foo.spec", &local_spec),
            (
                "foo.changes",
                &changes_file(
                    "- Update to 2.0\n  * Drop old.patch, add new.patch",
                    "- Initial package",
                ),
            ),
            ("foo-2.0.tar.gz", "binary"),
            ("new.patch", "diff"),
            ("data.patch", "diff"),
            ("foo-extra.patch", "diff"),
        ]);
        let report = validate(&local, Some(&target), &ValidateOptions::default());
        let mentioned: Vec<&Finding> = report
            .findings
            .iter()
            .filter(|f| f.rule == Rule::PatchesMentionedInChangelog)
            .collect();
        assert_eq!(mentioned.len(), 2, "findings: {:?}", report.findings);
        assert!(mentioned.iter().any(|f| f.message.contains("data.patch")));
        assert!(
            mentioned
                .iter()
                .any(|f| f.message.contains("foo-extra.patch"))
        );
    }

    /// Prepend one new entry to an existing `.changes` text, leaving
    /// the older entries byte-identical — the shape a submission
    /// has against its target.
    fn prepend_entry(body: &str, rest: &str) -> String {
        let sep = "-".repeat(67);
        format!(
            "{sep}\nTue Jun  2 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n{body}\n\n{rest}"
        )
    }

    #[test]
    fn patches_mentioned_in_changelog_rename_glob_flags_the_new_names_only() {
        // The skill's rename-glob fixture: three patches renamed,
        // the old names dropped literally, the new ones named only
        // as a glob — three added findings, none deleted.
        let spec = "Name:           zoo\nVersion:        2.10.1\nLicense:        GPL-3.0-only\nSource0:        zoo-2.10pl1.tar.gz\nPatch0:         zoo.patch\n%changelog\n";
        let target_changes = changes_file(
            "- Add zoo-64bit-header-check.patch: fix the header check on 64-bit",
            "- Initial package",
        );
        let target = snapshot(&[
            ("zoo.spec", spec),
            ("zoo.changes", &target_changes),
            ("zoo-2.10-CAN-2005-2349.patch", "diff"),
            ("zoo-2.10-security-infinite_loop.patch", "diff"),
            ("zoo-2.10-tempfile.patch", "diff"),
            ("zoo.patch", "diff"),
        ]);
        let local_changes = prepend_entry(
            "- Update to version 2.10.1\n- Drop zoo-2.10-tempfile.patch, zoo-2.10-CAN-2005-2349.patch and\n  zoo-2.10-security-infinite_loop.patch; add the same patches\n  renamed to zoo-2.10.1-*.patch (byte-identical, no content change).",
            &target_changes,
        );
        let local = snapshot(&[
            ("zoo.spec", spec),
            ("zoo.changes", &local_changes),
            ("zoo-2.10.1-CAN-2005-2349.patch", "diff"),
            ("zoo-2.10.1-security-infinite_loop.patch", "diff"),
            ("zoo-2.10.1-tempfile.patch", "diff"),
            ("zoo.patch", "diff"),
        ]);
        let report = validate(&local, Some(&target), &ValidateOptions::default());
        let mentioned: Vec<&Finding> = report
            .findings
            .iter()
            .filter(|f| f.rule == Rule::PatchesMentionedInChangelog)
            .collect();
        assert_eq!(mentioned.len(), 3, "findings: {:?}", report.findings);
        assert!(
            mentioned
                .iter()
                .all(|f| f.message.contains("is being added"))
        );
    }

    #[test]
    fn patches_mentioned_in_changelog_diff_and_dif_extensions_count() {
        // The skill's diff-dif fixture: x.diff removed, y.dif
        // added, neither mentioned — one deleted, one added.
        let spec = "Name:           zoo\nVersion:        2.10.1\nLicense:        GPL-3.0-only\nSource0:        zoo-2.10pl1.tar.gz\nPatch0:         zoo.patch\n%changelog\n";
        let target_changes = changes_file(
            "- Add zoo-64bit-header-check.patch: fix the header check on 64-bit",
            "- Initial package",
        );
        let target = snapshot(&[
            ("zoo.spec", spec),
            ("zoo.changes", &target_changes),
            ("x.diff", "diff"),
            ("zoo.patch", "diff"),
        ]);
        let local_changes = prepend_entry("- Refresh the fixes", &target_changes);
        let local = snapshot(&[
            ("zoo.spec", spec),
            ("zoo.changes", &local_changes),
            ("y.dif", "diff"),
            ("zoo.patch", "diff"),
        ]);
        let report = validate(&local, Some(&target), &ValidateOptions::default());
        let mentioned: Vec<&Finding> = report
            .findings
            .iter()
            .filter(|f| f.rule == Rule::PatchesMentionedInChangelog)
            .collect();
        assert_eq!(mentioned.len(), 2, "findings: {:?}", report.findings);
        assert!(
            mentioned
                .iter()
                .any(|f| f.message.contains("x.diff") && f.message.contains("is being deleted"))
        );
        assert!(
            mentioned
                .iter()
                .any(|f| f.message.contains("y.dif") && f.message.contains("is being added"))
        );
    }

    #[test]
    fn patches_mentioned_in_changelog_mention_in_an_old_entry_does_not_count() {
        // The skill's old-entry-only fixture: the patch name sits
        // only in the untouched older entry — still a finding.
        let spec = "Name:           zoo\nVersion:        2.10.1\nLicense:        GPL-3.0-only\nSource0:        zoo-2.10pl1.tar.gz\nPatch0:         zoo.patch\n%changelog\n";
        let target_changes = changes_file(
            "- Add zoo-64bit-header-check.patch: fix the header check on 64-bit",
            "- Initial package",
        );
        let target = snapshot(&[
            ("zoo.spec", spec),
            ("zoo.changes", &target_changes),
            ("zoo.patch", "diff"),
        ]);
        let local_changes = prepend_entry("- Update to version 2.10.1", &target_changes);
        let local = snapshot(&[
            ("zoo.spec", spec),
            ("zoo.changes", &local_changes),
            ("zoo-64bit-header-check.patch", "diff"),
            ("zoo.patch", "diff"),
        ]);
        let report = validate(&local, Some(&target), &ValidateOptions::default());
        let mentioned: Vec<&Finding> = report
            .findings
            .iter()
            .filter(|f| f.rule == Rule::PatchesMentionedInChangelog)
            .collect();
        assert_eq!(mentioned.len(), 1, "findings: {:?}", report.findings);
        assert!(
            mentioned[0]
                .message
                .contains("zoo-64bit-header-check.patch")
        );
    }

    #[test]
    fn patches_mentioned_in_changelog_wrapped_name_carries_the_hint() {
        // The skill's wrapped fixture: the added patch name is
        // split by the 67-column wrap — a finding with the hint.
        let spec = "Name:           zoo\nVersion:        2.10.1\nLicense:        GPL-3.0-only\nSource0:        zoo-2.10pl1.tar.gz\nPatch0:         zoo.patch\n%changelog\n";
        let target_changes = changes_file(
            "- Add zoo-64bit-header-check.patch: fix the header check on 64-bit",
            "- Initial package",
        );
        let target = snapshot(&[
            ("zoo.spec", spec),
            ("zoo.changes", &target_changes),
            ("zoo.patch", "diff"),
        ]);
        let local_changes = prepend_entry(
            "- Add zoo-some-rather-long-descriptive-\n  fix.patch: keep the header check from misfiring on empty archives",
            &target_changes,
        );
        let local = snapshot(&[
            ("zoo.spec", spec),
            ("zoo.changes", &local_changes),
            ("zoo-some-rather-long-descriptive-fix.patch", "diff"),
            ("zoo.patch", "diff"),
        ]);
        let report = validate(&local, Some(&target), &ValidateOptions::default());
        let mentioned: Vec<&Finding> = report
            .findings
            .iter()
            .filter(|f| f.rule == Rule::PatchesMentionedInChangelog)
            .collect();
        assert_eq!(mentioned.len(), 1, "findings: {:?}", report.findings);
        assert!(mentioned[0].message.contains("wrapped across lines"));
    }

    #[test]
    fn patches_mentioned_in_changelog_name_split_at_a_space_carries_the_hint() {
        // A filename holding a space, split at the space: the
        // glued lines do not hold it, the spaced join does.
        let spec = "Name:           zoo\nVersion:        2.10.1\nLicense:        GPL-3.0-only\nSource0:        zoo-2.10pl1.tar.gz\nPatch0:         zoo.patch\n%changelog\n";
        let target_changes = changes_file(
            "- Add zoo-64bit-header-check.patch: fix the header check on 64-bit",
            "- Initial package",
        );
        let target = snapshot(&[
            ("zoo.spec", spec),
            ("zoo.changes", &target_changes),
            ("zoo.patch", "diff"),
        ]);
        let local_changes = prepend_entry("- mention foo\n  bar.patch", &target_changes);
        let local = snapshot(&[
            ("zoo.spec", spec),
            ("zoo.changes", &local_changes),
            ("foo bar.patch", "diff"),
            ("zoo.patch", "diff"),
        ]);
        let report = validate(&local, Some(&target), &ValidateOptions::default());
        let mentioned: Vec<&Finding> = report
            .findings
            .iter()
            .filter(|f| f.rule == Rule::PatchesMentionedInChangelog)
            .collect();
        assert_eq!(mentioned.len(), 1, "findings: {:?}", report.findings);
        assert!(mentioned[0].message.contains("foo bar.patch"));
        assert!(mentioned[0].message.contains("wrapped across lines"));
    }

    fn spec_with(version: &str) -> String {
        format!(
            "Name:           foo\nVersion:        {version}\nLicense:        GPL-3.0-only\nSource0:        foo-{version}.tar.gz\nPatch0:         fix-crash.patch\n%changelog\n"
        )
    }

    /// A two-entry `.changes` file with distinct headers, so the
    /// local newest entry is new against the target's (the plain
    /// `changes_file` helper shares one header pair, which is the
    /// amended-top shape, not the usual one).
    fn changes_file_dated(newest_header: &str, newest_body: &str, older_body: &str) -> String {
        let sep = "-".repeat(67);
        format!(
            "{sep}\n{newest_header}\n\n{newest_body}\n\n{sep}\nTue May 26 10:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n{older_body}\n"
        )
    }

    const LOCAL_HEADER: &str = "Wed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>";
    const TARGET_HEADER: &str = "Tue May 26 10:00:00 UTC 2026 - Jane Packager <jane@example.com>";

    fn release(version: &str, date: Option<&str>) -> Release {
        Release {
            version: version.to_string(),
            tag: version.to_string(),
            date: date.map(str::to_string),
            object: true,
            flagged: false,
        }
    }

    fn fetched(rels: Vec<Release>) -> UpstreamReleases {
        UpstreamReleases::Fetched {
            releases: rels,
            tag_prefix: None,
        }
    }

    fn upstream_releases(
        local_version: &str,
        target_version: &str,
        local_body: &str,
        target_body: &str,
        releases: Option<UpstreamReleases>,
    ) -> ValidationReport {
        let local = snapshot(&[
            ("foo.spec", &spec_with(local_version)),
            (
                "foo.changes",
                &changes_file_dated(LOCAL_HEADER, local_body, "- Initial package"),
            ),
        ]);
        let target = snapshot(&[
            ("foo.spec", &spec_with(target_version)),
            (
                "foo.changes",
                &changes_file_dated(TARGET_HEADER, target_body, "- Initial package"),
            ),
        ]);
        let options = ValidateOptions {
            releases,
            ..ValidateOptions::default()
        };
        validate(&local, Some(&target), &options)
    }

    fn upstream_releases_findings(report: &ValidationReport) -> Vec<&Finding> {
        report
            .findings
            .iter()
            .filter(|f| f.rule == Rule::UpstreamReleases)
            .collect()
    }

    #[test]
    fn upstream_releases_missing_names_the_crossed_release() {
        let report = upstream_releases(
            "1.2",
            "1.0",
            "- Update to 1.2",
            "- Update to 1.0",
            Some(fetched(vec![
                release("1.0", Some("2026-01-01T00:00:00+00:00")),
                release("1.1", Some("2026-03-01T00:00:00+00:00")),
                release("1.2", Some("2026-05-20T00:00:00+00:00")),
            ])),
        );
        let findings = upstream_releases_findings(&report);
        assert_eq!(findings.len(), 1, "findings: {findings:?}");
        assert!(findings[0].message.contains("1.1"));
        assert!(findings[0].message.contains("never name it"));
    }

    #[test]
    fn upstream_releases_missing_not_satisfied_by_a_reheaded_old_entry() {
        // OCR nit 3 on merged #1256 (head ecd576b):
        // check_release_range computed its `fresh` new-entry set
        // by header_raw boundary only, so a re-headed old entry
        // naming a crossed release in its body satisfied
        // upstream-releases MISSING. The fresh set is the
        // reconciled added set now, so the re-headed entry drops
        // and the crossed release is reported missing.
        let sep = "-".repeat(67);
        let target_changes = format!(
            "{sep}\nTue May 26 10:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 1.0\n\n{sep}\nTue May 26 10:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n- Initial package\n"
        );
        let local_changes = format!(
            "{sep}\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 1.2\n\n{sep}\nTue May 26 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 1.0\n- Version 1.1:\n\n{sep}\nTue May 26 10:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n- Initial package\n"
        );
        let local = snapshot(&[
            ("foo.spec", &spec_with("1.2")),
            ("foo.changes", &local_changes),
        ]);
        let target = snapshot(&[
            ("foo.spec", &spec_with("1.0")),
            ("foo.changes", &target_changes),
        ]);
        let options = ValidateOptions {
            releases: Some(fetched(vec![
                release("1.0", Some("2026-01-01T00:00:00+00:00")),
                release("1.1", Some("2026-03-01T00:00:00+00:00")),
                release("1.2", Some("2026-05-20T00:00:00+00:00")),
            ])),
            ..ValidateOptions::default()
        };
        let report = validate(&local, Some(&target), &options);
        let findings = upstream_releases_findings(&report);
        assert_eq!(findings.len(), 1, "findings: {findings:?}");
        assert!(findings[0].message.contains("1.1"));
        assert!(findings[0].message.contains("never name it"));
    }

    #[test]
    fn upstream_releases_missing_when_a_reheaded_top_is_the_only_candidate() {
        // Plusky CR on #1265 (review 6399405397): a zero-growth
        // re-headed top entry — the target's "- Update to 1.1" with
        // only its header changed — reconciles the prefix down to
        // zero, and the amended-top fallback restored it, so 1.1
        // counted as covered and reported REPEATED instead of
        // MISSING. A same-header amendment still restores the top
        // (see the amended-top controls below); a re-headed top
        // keeps only its header for the finding location, with
        // coverage empty so MISSING still runs.
        let report = upstream_releases(
            "1.2",
            "1.0",
            "- Update to 1.1",
            "- Update to 1.1",
            Some(fetched(vec![
                release("1.0", Some("2026-01-01T00:00:00+00:00")),
                release("1.1", Some("2026-03-01T00:00:00+00:00")),
                release("1.2", Some("2026-05-20T00:00:00+00:00")),
            ])),
        );
        let findings = upstream_releases_findings(&report);
        assert_eq!(findings.len(), 1, "findings: {findings:?}");
        assert!(findings[0].message.contains("1.1"));
        assert!(findings[0].message.contains("never name it"));
        assert_eq!(findings[0].line, 2, "findings: {findings:?}");
    }

    #[test]
    fn upstream_releases_missing_when_a_headerless_top_is_the_only_candidate() {
        // OCR NO-GO on #1265 (head 8f61d6e, medium): a top entry
        // whose header does not parse (header None) took the
        // amended-top path, so its body supplied coverage and
        // reported REPEATED instead of MISSING. A headerless top
        // cannot be a same-header amendment — there is no header
        // to match — so it takes the location-only path like any
        // other re-headed top. The unparsable header itself is
        // refused by the EntrySequence rule; this pins only the
        // release-range verdict.
        let sep = "-".repeat(67);
        let target_changes = format!(
            "{sep}\nTue May 26 10:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 1.1\n\n{sep}\nTue May 26 10:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n- Initial package\n"
        );
        let local_changes = format!(
            "{sep}\nWed May 27 99:99:99 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 1.1\n\n{sep}\nTue May 26 10:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n- Initial package\n"
        );
        let local = snapshot(&[
            ("foo.spec", &spec_with("1.2")),
            ("foo.changes", &local_changes),
        ]);
        let target = snapshot(&[
            ("foo.spec", &spec_with("1.0")),
            ("foo.changes", &target_changes),
        ]);
        let options = ValidateOptions {
            releases: Some(fetched(vec![
                release("1.0", Some("2026-01-01T00:00:00+00:00")),
                release("1.1", Some("2026-03-01T00:00:00+00:00")),
                release("1.2", Some("2026-05-20T00:00:00+00:00")),
            ])),
            ..ValidateOptions::default()
        };
        let report = validate(&local, Some(&target), &options);
        let findings = upstream_releases_findings(&report);
        assert_eq!(findings.len(), 1, "findings: {findings:?}");
        assert!(findings[0].message.contains("1.1"));
        assert!(findings[0].message.contains("never name it"));
        assert_eq!(findings[0].line, 2, "findings: {findings:?}");
    }

    #[test]
    fn upstream_releases_missing_when_top_reuses_an_older_target_header() {
        // OCR NO-GO on #1265 (head 756f2af, low): the restore
        // matched any target header, so a top entry re-headed with
        // the exact header of an older (non-top) target entry was
        // restored as amended-top and reported REPEATED instead of
        // MISSING. Only the target's top header marks a same-header
        // amendment. The submission is refused anyway — the newest
        // local entry predates the target's newest — but the
        // release-range verdict must still be MISSING, not REPEATED.
        let sep = "-".repeat(67);
        let target_changes = format!(
            "{sep}\nTue May 26 10:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 1.1\n\n{sep}\nMon May 25 10:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n- Initial package\n"
        );
        let local_changes = format!(
            "{sep}\nMon May 25 10:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 1.1\n\n{sep}\nTue May 26 10:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n- Initial package\n"
        );
        let local = snapshot(&[
            ("foo.spec", &spec_with("1.2")),
            ("foo.changes", &local_changes),
        ]);
        let target = snapshot(&[
            ("foo.spec", &spec_with("1.0")),
            ("foo.changes", &target_changes),
        ]);
        let options = ValidateOptions {
            releases: Some(fetched(vec![
                release("1.0", Some("2026-01-01T00:00:00+00:00")),
                release("1.1", Some("2026-03-01T00:00:00+00:00")),
                release("1.2", Some("2026-05-20T00:00:00+00:00")),
            ])),
            ..ValidateOptions::default()
        };
        let report = validate(&local, Some(&target), &options);
        let findings = upstream_releases_findings(&report);
        assert_eq!(findings.len(), 1, "findings: {findings:?}");
        assert!(findings[0].message.contains("1.1"));
        assert!(findings[0].message.contains("never name it"));
        assert_eq!(findings[0].line, 2, "findings: {findings:?}");
    }

    #[test]
    fn upstream_releases_clean_when_every_crossed_release_is_named() {
        let report = upstream_releases(
            "1.2",
            "1.0",
            "- Update to 1.2\n  - Includes 1.1",
            "- Update to 1.0",
            Some(fetched(vec![
                release("1.0", Some("2026-01-01T00:00:00+00:00")),
                release("1.1", Some("2026-03-01T00:00:00+00:00")),
                release("1.2", Some("2026-05-20T00:00:00+00:00")),
            ])),
        );
        assert!(
            upstream_releases_findings(&report).is_empty(),
            "findings: {:?}",
            report.findings
        );
        assert!(
            !report
                .skipped
                .iter()
                .any(|s| s.rule == Rule::UpstreamReleases),
            "skipped: {:?}",
            report.skipped
        );
    }

    #[test]
    fn upstream_releases_repeated_flags_a_version_the_target_already_describes() {
        let report = upstream_releases(
            "1.2",
            "1.0",
            "- Update to 1.2\n- Version 1.1:",
            "- Update to 1.1",
            Some(fetched(vec![
                release("1.0", Some("2026-01-01T00:00:00+00:00")),
                release("1.1", Some("2026-03-01T00:00:00+00:00")),
                release("1.2", Some("2026-05-20T00:00:00+00:00")),
            ])),
        );
        let findings = upstream_releases_findings(&report);
        assert_eq!(findings.len(), 1, "findings: {findings:?}");
        assert!(findings[0].message.contains("1.1"));
        assert!(findings[0].message.contains("already does"));
    }

    #[test]
    fn upstream_releases_older_flags_a_downgrade_and_drops_the_repeats() {
        let report = upstream_releases(
            "1.1",
            "1.2",
            "- Update to 1.1\n- Version 1.2:",
            "- Update to 1.2",
            Some(fetched(vec![
                release("1.1", Some("2026-03-01T00:00:00+00:00")),
                release("1.2", Some("2026-05-20T00:00:00+00:00")),
            ])),
        );
        let findings = upstream_releases_findings(&report);
        assert_eq!(findings.len(), 1, "findings: {findings:?}");
        assert!(findings[0].message.contains("older than"));
        assert!(
            findings[0]
                .message
                .contains("checkout the target has moved past")
        );
    }

    #[test]
    fn upstream_releases_skips_without_a_release_list() {
        let report = upstream_releases("1.2", "1.0", "- Update to 1.2", "- Update to 1.0", None);
        assert!(upstream_releases_findings(&report).is_empty());
        assert!(
            report
                .skipped
                .iter()
                .any(|s| s.rule == Rule::UpstreamReleases
                    && s.reason.contains("no upstream release list supplied")),
            "skipped: {:?}",
            report.skipped
        );
    }

    #[test]
    fn upstream_releases_skips_when_the_new_version_is_not_upstream() {
        let report = upstream_releases(
            "1.2",
            "1.0",
            "- Update to 1.2",
            "- Update to 1.0",
            Some(fetched(vec![
                release("1.0", Some("2026-01-01T00:00:00+00:00")),
                release("1.1", Some("2026-03-01T00:00:00+00:00")),
            ])),
        );
        assert!(upstream_releases_findings(&report).is_empty());
        assert!(
            report
                .skipped
                .iter()
                .any(|s| s.rule == Rule::UpstreamReleases
                    && s.reason.contains("not an upstream release")),
            "skipped: {:?}",
            report.skipped
        );
    }

    #[test]
    fn upstream_releases_skips_for_a_snapshot_version() {
        let report = upstream_releases(
            "1.2+git20260527",
            "1.0",
            "- Update to 1.2+git20260527",
            "- Update to 1.0",
            Some(fetched(vec![
                release("1.0", Some("2026-01-01T00:00:00+00:00")),
                release("1.2", Some("2026-05-20T00:00:00+00:00")),
            ])),
        );
        assert!(upstream_releases_findings(&report).is_empty());
        assert!(
            report
                .skipped
                .iter()
                .any(|s| s.rule == Rule::UpstreamReleases && s.reason.contains("snapshot version")),
            "skipped: {:?}",
            report.skipped
        );
    }

    #[test]
    fn upstream_releases_skips_lookup_failures_and_a_missing_upstream() {
        let failed = upstream_releases(
            "1.2",
            "1.0",
            "- Update to 1.2",
            "- Update to 1.0",
            Some(UpstreamReleases::LookupFailed(
                "the forge was unreachable".to_string(),
            )),
        );
        assert!(upstream_releases_findings(&failed).is_empty());
        assert!(
            failed
                .skipped
                .iter()
                .any(|s| s.rule == Rule::UpstreamReleases && s.reason.contains("unreachable")),
            "skipped: {:?}",
            failed.skipped
        );
        let none = upstream_releases(
            "1.2",
            "1.0",
            "- Update to 1.2",
            "- Update to 1.0",
            Some(UpstreamReleases::NoUpstream),
        );
        assert!(upstream_releases_findings(&none).is_empty());
        assert!(
            none.skipped.iter().any(
                |s| s.rule == Rule::UpstreamReleases && s.reason.contains("no upstream to ask")
            ),
            "skipped: {:?}",
            none.skipped
        );
    }

    #[test]
    fn upstream_releases_flagged_releases_cross_only_on_a_flagged_track() {
        // A flagged 1.1-rc.1 between a plain 1.0 and 1.2 is not
        // crossed: neither end of the range is flagged itself.
        let plain = upstream_releases(
            "1.2",
            "1.0",
            "- Update to 1.2",
            "- Update to 1.0",
            Some(fetched(vec![
                release("1.0", Some("2026-01-01T00:00:00+00:00")),
                Release {
                    flagged: true,
                    ..release("1.1-rc.1", Some("2026-03-01T00:00:00+00:00"))
                },
                release("1.2", Some("2026-05-20T00:00:00+00:00")),
            ])),
        );
        assert!(
            upstream_releases_findings(&plain).is_empty(),
            "findings: {:?}",
            plain.findings
        );
        // The same flagged release IS crossed when the new version
        // is flagged too: the range is on the pre-release track.
        let flagged = upstream_releases(
            "1.2-rc.1",
            "1.0",
            "- Update to 1.2-rc.1",
            "- Update to 1.0",
            Some(fetched(vec![
                release("1.0", Some("2026-01-01T00:00:00+00:00")),
                Release {
                    flagged: true,
                    ..release("1.1-rc.1", Some("2026-03-01T00:00:00+00:00"))
                },
                Release {
                    flagged: true,
                    ..release("1.2-rc.1", Some("2026-05-20T00:00:00+00:00"))
                },
            ])),
        );
        let findings = upstream_releases_findings(&flagged);
        assert_eq!(findings.len(), 1, "findings: {findings:?}");
        assert!(findings[0].message.contains("1.1-rc.1"));
    }

    #[test]
    fn upstream_releases_drops_releases_dated_after_the_new_one() {
        let report = upstream_releases(
            "1.2",
            "1.0",
            "- Update to 1.2",
            "- Update to 1.0",
            Some(fetched(vec![
                release("1.0", Some("2026-01-01T00:00:00+00:00")),
                release("1.1", Some("2026-06-01T00:00:00+00:00")),
                release("1.2", Some("2026-05-20T00:00:00+00:00")),
            ])),
        );
        assert!(
            upstream_releases_findings(&report).is_empty(),
            "findings: {:?}",
            report.findings
        );
    }

    #[test]
    fn upstream_releases_filters_to_the_tag_scheme_of_the_new_version() {
        // The `release-1.1` bare tag is crossed only on its own
        // scheme; the new version's tag carries the `v` scheme, so
        // the range crosses nothing.
        let report = upstream_releases(
            "1.2",
            "1.0",
            "- Update to 1.2",
            "- Update to 1.0",
            Some(fetched(vec![
                Release {
                    tag: "v1.0".to_string(),
                    ..release("1.0", Some("2026-01-01T00:00:00+00:00"))
                },
                Release {
                    tag: "release-1.1".to_string(),
                    object: false,
                    ..release("1.1", Some("2026-03-01T00:00:00+00:00"))
                },
                Release {
                    tag: "v1.2".to_string(),
                    ..release("1.2", Some("2026-05-20T00:00:00+00:00"))
                },
            ])),
        );
        assert!(
            upstream_releases_findings(&report).is_empty(),
            "findings: {:?}",
            report.findings
        );
    }

    #[test]
    fn upstream_releases_amended_top_entry_is_the_new_one() {
        // Both files share one header pair, so the local top entry
        // carries the target's header: the version moved, no new
        // header exists, and the top entry is the new one.
        let local = snapshot(&[
            ("foo.spec", &spec_with("1.2")),
            (
                "foo.changes",
                &changes_file("- Update to 1.2", "- Initial package"),
            ),
        ]);
        let target = snapshot(&[
            ("foo.spec", &spec_with("1.0")),
            (
                "foo.changes",
                &changes_file("- Update to 1.1", "- Initial package"),
            ),
        ]);
        let options = ValidateOptions {
            releases: Some(fetched(vec![
                release("1.0", Some("2026-01-01T00:00:00+00:00")),
                release("1.1", Some("2026-03-01T00:00:00+00:00")),
                release("1.2", Some("2026-05-20T00:00:00+00:00")),
            ])),
            ..ValidateOptions::default()
        };
        let report = validate(&local, Some(&target), &options);
        let findings = upstream_releases_findings(&report);
        assert_eq!(findings.len(), 1, "findings: {findings:?}");
        assert!(findings[0].message.contains("1.1"));
    }

    #[test]
    fn upstream_releases_amended_top_entry_does_not_repeat_itself() {
        // Both files share one header pair, so the local top entry
        // is the amended one. Its `- Version 1.1:` heading would
        // read as REPEATED against the target's top entry describing
        // 1.1 — unless the amended header is excluded from `known`.
        // The amendment is recognized by parsed header equality, so
        // the variant with a double space after the weekday parses
        // to the same header and must exclude the target top the
        // same way — the raw strings differ, so a raw-text filter
        // would leave it in `known` and report 1.1 as REPEATED.
        for local_header in [
            "Wed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>",
            "Wed  May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>",
        ] {
            let local = snapshot(&[
                ("foo.spec", &spec_with("1.2")),
                (
                    "foo.changes",
                    &changes_file_top(
                        local_header,
                        "- Update to 1.2\n- Version 1.1:",
                        "- Initial package",
                    ),
                ),
            ]);
            let target = snapshot(&[
                ("foo.spec", &spec_with("1.0")),
                (
                    "foo.changes",
                    &changes_file("- Update to 1.1", "- Initial package"),
                ),
            ]);
            let options = ValidateOptions {
                releases: Some(fetched(vec![
                    release("1.0", Some("2026-01-01T00:00:00+00:00")),
                    release("1.1", Some("2026-03-01T00:00:00+00:00")),
                    release("1.2", Some("2026-05-20T00:00:00+00:00")),
                ])),
                ..ValidateOptions::default()
            };
            let report = validate(&local, Some(&target), &options);
            assert!(
                upstream_releases_findings(&report).is_empty(),
                "header {local_header}: findings: {:?}",
                report.findings
            );
        }
    }

    #[test]
    fn upstream_releases_older_skipped_when_a_downgrade_is_allowed() {
        // The same downgrade under a recorded caller decision
        // allowing it: no finding, and the rule is skipped with
        // a reason naming the downgrade — never passed silently.
        let local = snapshot(&[
            ("foo.spec", &spec_with("1.1")),
            (
                "foo.changes",
                &changes_file_dated(LOCAL_HEADER, "- Update to 1.1", "- Initial package"),
            ),
        ]);
        let target = snapshot(&[
            ("foo.spec", &spec_with("1.2")),
            (
                "foo.changes",
                &changes_file_dated(TARGET_HEADER, "- Update to 1.2", "- Initial package"),
            ),
        ]);
        let report = validate_with_overrides(
            &local,
            Some(&target),
            &ValidateOptions::default(),
            ValidationOverrides {
                downgrade_allowed: true,
                ..ValidationOverrides::default()
            },
        );
        assert!(
            upstream_releases_findings(&report).is_empty(),
            "findings: {:?}",
            report.findings
        );
        assert!(
            report
                .skipped
                .iter()
                .any(|s| s.rule == Rule::UpstreamReleases
                    && s.reason.contains("older than")
                    && s.reason.contains("allowed")),
            "skipped: {:?}",
            report.skipped
        );
    }

    #[test]
    fn upstream_releases_older_skipped_when_the_downgrade_defers_to_the_version_validator() {
        // The same downgrade where the version validator owns
        // the refusal: no finding, and the rule is skipped with
        // a reason naming the version validator — never passed
        // silently, and never a second refusal of the same
        // downgrade.
        let local = snapshot(&[
            ("foo.spec", &spec_with("1.1")),
            (
                "foo.changes",
                &changes_file_dated(LOCAL_HEADER, "- Update to 1.1", "- Initial package"),
            ),
        ]);
        let target = snapshot(&[
            ("foo.spec", &spec_with("1.2")),
            (
                "foo.changes",
                &changes_file_dated(TARGET_HEADER, "- Update to 1.2", "- Initial package"),
            ),
        ]);
        let options = ValidateOptions {
            downgrade_deferred: true,
            ..ValidateOptions::default()
        };
        let report = validate(&local, Some(&target), &options);
        assert!(
            upstream_releases_findings(&report).is_empty(),
            "findings: {:?}",
            report.findings
        );
        assert!(
            report
                .skipped
                .iter()
                .any(|s| s.rule == Rule::UpstreamReleases
                    && s.reason.contains("older than")
                    && s.reason.contains("version validator")),
            "skipped: {:?}",
            report.skipped
        );
    }

    #[test]
    fn stem_keeps_a_non_ascii_name_without_panicking() {
        // The suffix-length cut of a non-ASCII name can land
        // mid-character: the stem keeps its suffix instead of
        // panicking on the slice.
        assert_eq!(stem("xöyyyy", ".spec"), "xöyyyy");
        assert_eq!(stem("FOO.SPEC", ".spec"), "FOO");
        assert_eq!(stem("FOO.CHANGES", ".changes"), "FOO");
    }

    #[test]
    fn uppercase_spec_and_changes_pair_across_case() {
        // FOO.SPEC + FOO.CHANGES locally, foo.spec + foo.changes
        // on the target: the pair is the same package, so the
        // OLDER finding fires across the case difference instead
        // of the no-pair skip, and no spec-has-changes-file fires
        // for the uppercase spec.
        let local = snapshot(&[
            ("FOO.SPEC", &spec_with("1.0")),
            (
                "FOO.CHANGES",
                &changes_file_dated(LOCAL_HEADER, "- Update to 1.0", "- Initial package"),
            ),
        ]);
        let target = snapshot(&[
            ("foo.spec", &spec_with("2.0")),
            (
                "foo.changes",
                &changes_file_dated(TARGET_HEADER, "- Update to 2.0", "- Initial package"),
            ),
        ]);
        let report = validate(&local, Some(&target), &ValidateOptions::default());
        assert!(
            report
                .findings
                .iter()
                .any(|finding| finding.rule == Rule::UpstreamReleases
                    && finding.message.contains("older than")),
            "findings: {:?}",
            report.findings
        );
        assert!(
            !report
                .findings
                .iter()
                .any(|finding| finding.rule == Rule::SpecHasChangesFile),
            "findings: {:?}",
            report.findings
        );
    }

    #[test]
    fn upstream_releases_older_reports_on_an_empty_changes_file() {
        // No entries at all: the version comparison still reports
        // the downgrade, at line 0.
        let local = snapshot(&[("foo.spec", &spec_with("1.1")), ("foo.changes", "")]);
        let target = snapshot(&[
            ("foo.spec", &spec_with("1.2")),
            (
                "foo.changes",
                &changes_file_dated(TARGET_HEADER, "- Update to 1.2", "- Initial package"),
            ),
        ]);
        let report = validate(&local, Some(&target), &ValidateOptions::default());
        let findings = upstream_releases_findings(&report);
        assert_eq!(findings.len(), 1, "findings: {findings:?}");
        assert!(findings[0].message.contains("older than"));
        assert_eq!(findings[0].line, 0);
    }

    #[test]
    fn upstream_releases_skips_for_a_new_package() {
        // A genuinely new package has no target at all: the
        // fetch returns None for a missing target, and the
        // no-target arm skips the target-relative rules. An
        // empty snapshot is an existing-but-empty target, not
        // a new package.
        let local = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file("- Update to 2.0", "- Initial package"),
            ),
        ]);
        let report = validate(&local, None, &ValidateOptions::default());
        assert!(
            report
                .skipped
                .iter()
                .any(|s| s.rule == Rule::UpstreamReleases && s.reason.contains("no base given")),
            "skipped: {:?}",
            report.skipped
        );
    }

    #[test]
    fn upstream_releases_skips_naming_an_unreadable_version() {
        // The script raises UNKNOWN here; the port skips per pair,
        // naming the unreadable Version, instead of silently
        // continuing past the pair.
        let report = upstream_releases(
            "1.0%{?dist}",
            "1.0",
            "- Update to 1.0",
            "- Update to 1.0",
            None,
        );
        let skips: Vec<&Skipped> = report
            .skipped
            .iter()
            .filter(|s| s.rule == Rule::UpstreamReleases)
            .collect();
        assert_eq!(skips.len(), 1, "skipped: {:?}", report.skipped);
        assert!(
            skips[0]
                .reason
                .contains("cannot read the Version of foo.spec"),
            "{}",
            skips[0].reason
        );
        assert!(skips[0].reason.contains("here"), "{}", skips[0].reason);
        assert!(
            skips[0].reason.contains("1.0%{?dist}"),
            "{}",
            skips[0].reason
        );
        assert!(upstream_releases_findings(&report).is_empty());

        // A missing Version tag names the same way.
        let local = snapshot(&[
            (
                "foo.spec",
                "Name:           foo\nLicense:        GPL-3.0-only\nSource0:        foo-1.0.tar.gz\n%changelog\n",
            ),
            (
                "foo.changes",
                &changes_file_dated(LOCAL_HEADER, "- Update to 1.0", "- Initial package"),
            ),
        ]);
        let target = snapshot(&[
            ("foo.spec", &spec_with("1.0")),
            (
                "foo.changes",
                &changes_file_dated(TARGET_HEADER, "- Update to 1.0", "- Initial package"),
            ),
        ]);
        let report = validate(&local, Some(&target), &ValidateOptions::default());
        let skips: Vec<&Skipped> = report
            .skipped
            .iter()
            .filter(|s| s.rule == Rule::UpstreamReleases)
            .collect();
        assert_eq!(skips.len(), 1, "skipped: {:?}", report.skipped);
        assert!(
            skips[0]
                .reason
                .contains("cannot read the Version of foo.spec"),
            "{}",
            skips[0].reason
        );
        assert!(skips[0].reason.contains("None"), "{}", skips[0].reason);
    }

    #[test]
    fn upstream_releases_unreadable_version_in_one_pair_does_not_silence_the_other() {
        // Two pairs: foo's Version is unreadable, bar's has a delta
        // with a crossed release the entries never name. The foo
        // skip names its Version and the bar MISSING still fires.
        let local = snapshot(&[
            ("foo.spec", &spec_with("1.0%{?dist}")),
            (
                "foo.changes",
                &changes_file_dated(LOCAL_HEADER, "- Update to 1.0", "- Initial package"),
            ),
            ("bar.spec", &spec_with("2.0")),
            (
                "bar.changes",
                &changes_file_dated(LOCAL_HEADER, "- Update to 2.0", "- Initial package"),
            ),
        ]);
        let target = snapshot(&[
            ("foo.spec", &spec_with("1.0")),
            (
                "foo.changes",
                &changes_file_dated(TARGET_HEADER, "- Update to 1.0", "- Initial package"),
            ),
            ("bar.spec", &spec_with("1.0")),
            (
                "bar.changes",
                &changes_file_dated(TARGET_HEADER, "- Update to 1.0", "- Initial package"),
            ),
        ]);
        let options = ValidateOptions {
            releases: Some(fetched(vec![
                release("1.0", Some("2026-01-01T00:00:00+00:00")),
                release("1.5", Some("2026-03-01T00:00:00+00:00")),
                release("2.0", Some("2026-05-20T00:00:00+00:00")),
            ])),
            ..ValidateOptions::default()
        };
        let report = validate(&local, Some(&target), &options);
        let skips: Vec<&Skipped> = report
            .skipped
            .iter()
            .filter(|s| s.rule == Rule::UpstreamReleases)
            .collect();
        assert_eq!(skips.len(), 1, "skipped: {:?}", report.skipped);
        assert!(
            skips[0]
                .reason
                .contains("cannot read the Version of foo.spec"),
            "{}",
            skips[0].reason
        );
        let findings = upstream_releases_findings(&report);
        assert_eq!(findings.len(), 1, "findings: {findings:?}");
        assert_eq!(findings[0].file, "bar.changes");
        assert!(
            findings[0].message.contains("1.5"),
            "{}",
            findings[0].message
        );
        assert!(
            findings[0].message.contains("crossed"),
            "{}",
            findings[0].message
        );
    }

    #[test]
    fn upstream_releases_checks_every_pair_against_the_one_fetched_list() {
        // The fetch runs once, for the first spec's upstream; every
        // pair is ranged against that list.
        let local = snapshot(&[
            ("foo.spec", &spec_with("2.0")),
            (
                "foo.changes",
                &changes_file_dated(LOCAL_HEADER, "- Update to 2.0", "- Initial package"),
            ),
            ("bar.spec", &spec_with("3.0")),
            (
                "bar.changes",
                &changes_file_dated(LOCAL_HEADER, "- Update to 3.0", "- Initial package"),
            ),
        ]);
        let target = snapshot(&[
            ("foo.spec", &spec_with("1.0")),
            (
                "foo.changes",
                &changes_file_dated(TARGET_HEADER, "- Update to 1.0", "- Initial package"),
            ),
            ("bar.spec", &spec_with("1.0")),
            (
                "bar.changes",
                &changes_file_dated(TARGET_HEADER, "- Update to 1.0", "- Initial package"),
            ),
        ]);
        let options = ValidateOptions {
            releases: Some(fetched(vec![
                release("1.0", Some("2026-01-01T00:00:00+00:00")),
                release("1.5", Some("2026-02-01T00:00:00+00:00")),
                release("2.0", Some("2026-03-01T00:00:00+00:00")),
                release("2.5", Some("2026-04-01T00:00:00+00:00")),
                release("3.0", Some("2026-05-20T00:00:00+00:00")),
            ])),
            ..ValidateOptions::default()
        };
        let report = validate(&local, Some(&target), &options);
        let findings = upstream_releases_findings(&report);
        let missing: Vec<&Finding> = findings
            .iter()
            .filter(|f| f.message.contains("crossed"))
            .copied()
            .collect();
        assert_eq!(missing.len(), 4, "findings: {findings:?}");
        assert!(
            missing
                .iter()
                .any(|f| f.file == "foo.changes" && f.message.contains("1.5"))
        );
        assert!(
            missing
                .iter()
                .any(|f| f.file == "bar.changes" && f.message.contains("1.5"))
        );
        assert!(
            missing
                .iter()
                .any(|f| f.file == "bar.changes" && f.message.contains("2.0"))
        );
        assert!(
            missing
                .iter()
                .any(|f| f.file == "bar.changes" && f.message.contains("2.5"))
        );
    }

    #[test]
    fn has_version_delta_gates_the_fetch() {
        // Only a pair the check ranges against a release list
        // fetches: a same-version pair, a downgrade, a snapshot
        // pair, an unreadable pair, a pair with no spec on one
        // side, and a pair with an empty local `.changes` need no
        // release list.
        let pair = |local_version: &str, target_version: &str| {
            (
                snapshot(&[
                    ("foo.spec", &spec_with(local_version)),
                    (
                        "foo.changes",
                        &changes_file_dated(LOCAL_HEADER, "- Update", "- Initial package"),
                    ),
                ]),
                snapshot(&[
                    ("foo.spec", &spec_with(target_version)),
                    (
                        "foo.changes",
                        &changes_file_dated(TARGET_HEADER, "- Update", "- Initial package"),
                    ),
                ]),
            )
        };
        let (local, target) = pair("1.0", "1.0");
        assert!(!has_version_delta(&local, &target));
        let (local, target) = pair("1.0", "1.0.0");
        assert!(!has_version_delta(&local, &target));
        let (local, target) = pair("2.0", "1.0");
        assert!(has_version_delta(&local, &target));
        // A version bump with an empty local `.changes` has no
        // entries to range, so it needs no list either.
        let local = snapshot(&[("foo.spec", &spec_with("2.0")), ("foo.changes", "")]);
        let target = snapshot(&[
            ("foo.spec", &spec_with("1.0")),
            (
                "foo.changes",
                &changes_file_dated(TARGET_HEADER, "- Update", "- Initial package"),
            ),
        ]);
        assert!(!has_version_delta(&local, &target));
        let (local, target) = pair("1.0%{?dist}", "1.0");
        assert!(!has_version_delta(&local, &target));
        // A downgrade resolves as OLDER without a list, and a
        // snapshot pair resolves as a skip without one — neither
        // fetches, even though the versions differ.
        let (local, target) = pair("1.0", "2.0");
        assert!(!has_version_delta(&local, &target));
        let (local, target) = pair("2.0~git20260101", "1.0");
        assert!(!has_version_delta(&local, &target));
        let (local, target) = pair("2.0", "1.0~git20260101");
        assert!(!has_version_delta(&local, &target));
        // A downgrade pair does not fetch on its own, but a real
        // delta in another pair still does.
        let local = snapshot(&[
            ("foo.spec", &spec_with("1.0")),
            (
                "foo.changes",
                &changes_file_dated(LOCAL_HEADER, "- Update", "- Initial package"),
            ),
            ("bar.spec", &spec_with("2.0")),
            (
                "bar.changes",
                &changes_file_dated(LOCAL_HEADER, "- Update", "- Initial package"),
            ),
        ]);
        let target = snapshot(&[
            ("foo.spec", &spec_with("2.0")),
            (
                "foo.changes",
                &changes_file_dated(TARGET_HEADER, "- Update", "- Initial package"),
            ),
            ("bar.spec", &spec_with("1.0")),
            (
                "bar.changes",
                &changes_file_dated(TARGET_HEADER, "- Update", "- Initial package"),
            ),
        ]);
        assert!(has_version_delta(&local, &target));
        let local = snapshot(&[
            ("foo.spec", &spec_with("2.0")),
            (
                "foo.changes",
                &changes_file_dated(LOCAL_HEADER, "- Update", "- Initial package"),
            ),
        ]);
        let target = snapshot(&[(
            "foo.changes",
            &changes_file_dated(TARGET_HEADER, "- Update", "- Initial package"),
        )]);
        assert!(!has_version_delta(&local, &target));
    }

    #[test]
    fn upstream_releases_silent_when_the_version_does_not_change() {
        let report = upstream_releases(
            "1.0",
            "1.0",
            "- Update to 1.0",
            "- Update to 1.0",
            Some(fetched(vec![release(
                "1.0",
                Some("2026-01-01T00:00:00+00:00"),
            )])),
        );
        assert!(upstream_releases_findings(&report).is_empty());
        assert!(
            !report
                .skipped
                .iter()
                .any(|s| s.rule == Rule::UpstreamReleases),
            "skipped: {:?}",
            report.skipped
        );
    }

    #[test]
    fn version_key_orders_releases_like_rpm() {
        // The one ordering is rpmvercmp: a trailing `.0` is a
        // difference, and a further segment is newer — only `~`
        // sorts before the release. The script's old ordering
        // (trailing zeros dropped, `-rc` a pre-release) disagreed
        // with RPM on all three.
        assert!(VersionKey::new("1.0") < VersionKey::new("1.0.0"));
        assert!(VersionKey::new("1.0.0") < VersionKey::new("1.0.1-rc.1"));
        assert!(VersionKey::new("1.0.1-rc.1") > VersionKey::new("1.0.1"));
        assert!(VersionKey::new("1.0.1") < VersionKey::new("1.1"));
        assert!(VersionKey::new("1.2rc1") > VersionKey::new("1.2"));
        assert!(VersionKey::new("1.0.1.RC1") > VersionKey::new("1.0.1"));
        assert!(VersionKey::new("1.0~rc1") < VersionKey::new("1.0"));
        assert_eq!(VersionKey::new("1.0"), VersionKey::new("1.00"));
    }

    #[test]
    fn find_mentions_skips_versions_inside_longer_numbers() {
        assert_eq!(find_mentions("10.9.98"), vec!["10.9.98"]);
        assert!(find_mentions("1.2-3").is_empty());
        assert_eq!(
            find_mentions("see v1.2 and 1.3"),
            vec!["1.2".to_string(), "1.3".to_string()]
        );
        // A capital `V` is never a mention: the script's MENTION
        // has no `re.I`.
        assert_eq!(find_mentions("see V1.2 and 1.3"), vec!["1.3".to_string()]);
    }

    #[test]
    fn heading_version_ignores_a_dotless_version_like_the_script() {
        // The script's HEADING needs a dotted version
        // (`(\d+(?:\.\d+)+)`), so `- Update to 2:` names nothing
        // there — and nothing here either. A dotless version is
        // found only as a mention inside a dotted lead, as the
        // script's MENTION finds it there.
        assert_eq!(heading_version("- Update to 2:"), None);
        assert_eq!(lead_version("- Update to 2:"), None);
        assert!(heading_versions("- Update to 2:").is_empty());
        assert!(named_versions("- Update to 2:").is_empty());
        assert!(
            named_versions("- Update to 1.3 (with 2):").contains(&VersionKey::new("2")),
            "a dotless mention inside a dotted lead still counts"
        );
    }

    #[test]
    fn heading_version_needs_a_terminator_and_lead_does_not() {
        assert_eq!(heading_version("- Update to 1.2:"), Some("1.2".to_string()));
        assert_eq!(
            heading_version("- Update to 1.2 - foo"),
            Some("1.2".to_string())
        );
        assert_eq!(heading_version("- Update to 1.2 and more"), None);
        // A dash with no space before it is no terminator.
        assert_eq!(heading_version("- Update to 1.2- foo"), None);
        assert_eq!(heading_version("- Update to 1.2— foo"), None);
        assert_eq!(heading_version("  4.0.7 (released ...)"), None);
        assert_eq!(
            lead_version("  4.0.7 (released ...)"),
            Some("4.0.7".to_string())
        );
    }

    fn scoped_entry_sequence(local_changes: &str, target_changes: &str) -> Vec<Finding> {
        let local = snapshot(&[("foo.spec", SPEC), ("foo.changes", local_changes)]);
        let target = snapshot(&[("foo.spec", SPEC), ("foo.changes", target_changes)]);
        let scoped = validate_prepared(
            PreparedValidation::new(&local, Some(&target)),
            &ValidateOptions::default(),
            &ExpectedRefs::default(),
            true,
        );
        scoped
            .findings
            .into_iter()
            .filter(|f| f.rule == Rule::EntrySequence)
            .collect()
    }

    #[test]
    fn submission_keeps_a_bad_new_entry() {
        // The new entry's CEST header is unparsable and sits in the
        // added span, so the submission refuses.
        let sep = "-".repeat(67);
        let local_changes = format!(
            "{sep}\nWed May 27 16:31:48 CEST 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.0\n\n{sep}\nTue May 26 10:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n- Initial package\n"
        );
        let target_changes = format!(
            "{sep}\nTue May 26 10:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n- Initial package\n"
        );
        let entry_sequence = scoped_entry_sequence(&local_changes, &target_changes);
        assert_eq!(entry_sequence.len(), 1, "findings: {entry_sequence:?}");
        assert!(entry_sequence[0].message.contains("header does not parse"));
    }

    #[test]
    fn submission_keeps_a_garbage_zone_new_entry() {
        // Issue #843's new-entry side: a garbage zone in an entry
        // the submission itself adds still refuses — the validator
        // concerns itself with new entries, and the new entry is
        // unparsable.
        let sep = "-".repeat(67);
        let local_changes = format!(
            "{sep}\nThu Nov 29 19:06:23 XXX 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.0\n\n{sep}\nTue May 26 10:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n- Initial package\n"
        );
        let target_changes = format!(
            "{sep}\nTue May 26 10:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n- Initial package\n"
        );
        let entry_sequence = scoped_entry_sequence(&local_changes, &target_changes);
        assert_eq!(entry_sequence.len(), 1, "findings: {entry_sequence:?}");
        assert!(entry_sequence[0].message.contains("header does not parse"));
    }

    #[test]
    fn submission_ignores_timestamp_shaped_old_headers() {
        // The old CET/CEST headers are frozen history: the
        // submission adds a valid new entry over them and the entry-sequence
        // findings on the old entries are not reported.
        let sep = "-".repeat(67);
        let local_changes = format!(
            "{sep}\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.0\n\n{sep}\nTue Jun 17 07:57:50 UTC 2025 - Peter Simons <psimons@suse.com>\n\n- Initial package\n\n{sep}\nThu Nov 29 19:06:23 CET 2012 - sbrabec@suse.cz\n\n- Initial package\n\n{sep}\nFri Jun  5 13:38:32 CEST 2009 - coolo@novell.com\n\n- Initial package\n"
        );
        let target_changes = format!(
            "{sep}\nTue Jun 17 07:57:50 UTC 2025 - Peter Simons <psimons@suse.com>\n\n- Initial package\n\n{sep}\nThu Nov 29 19:06:23 CET 2012 - sbrabec@suse.cz\n\n- Initial package\n\n{sep}\nFri Jun  5 13:38:32 CEST 2009 - coolo@novell.com\n\n- Initial package\n"
        );
        let entry_sequence = scoped_entry_sequence(&local_changes, &target_changes);
        assert!(entry_sequence.is_empty(), "findings: {entry_sequence:?}");
    }

    #[test]
    fn submission_ignores_source_validator_accepted_old_headers() {
        // Issue #1068: the `changelog validate --target-dir` path
        // scopes the same way as the commit gate — old headers the
        // source validator accepts (no time, an EST zone) are frozen
        // history under a valid new entry.
        let sep = "-".repeat(67);
        let local_changes = format!(
            "{sep}\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.0\n\n{sep}\nTue Jun 17 07:57:50 UTC 2025 - Peter Simons <psimons@suse.com>\n\n- Initial package\n\n{sep}\nWed Mar 14 2007 - a@example.org\n\n- Initial package\n\n{sep}\nThu Nov 29 19:06:23 EST 2012 - a@example.org\n\n- Initial package\n"
        );
        let target_changes = format!(
            "{sep}\nTue Jun 17 07:57:50 UTC 2025 - Peter Simons <psimons@suse.com>\n\n- Initial package\n\n{sep}\nWed Mar 14 2007 - a@example.org\n\n- Initial package\n\n{sep}\nThu Nov 29 19:06:23 EST 2012 - a@example.org\n\n- Initial package\n"
        );
        let entry_sequence = scoped_entry_sequence(&local_changes, &target_changes);
        assert!(entry_sequence.is_empty(), "findings: {entry_sequence:?}");
    }

    #[test]
    fn submission_ignores_a_foreign_style_old_header() {
        // Issue #1068: an old header with no timestamp shape is
        // frozen history like any other old header — the validator
        // concerns itself only with new entries, so the submission
        // ignores it.
        let sep = "-".repeat(67);
        let local_changes = format!(
            "{sep}\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.0\n\n{sep}\nSat Apr 14 2007 Tobias Blomberg <t@example.com>\n\n- Initial package\n"
        );
        let target_changes = format!(
            "{sep}\nSat Apr 14 2007 Tobias Blomberg <t@example.com>\n\n- Initial package\n"
        );
        let entry_sequence = scoped_entry_sequence(&local_changes, &target_changes);
        assert!(entry_sequence.is_empty(), "findings: {entry_sequence:?}");
    }

    #[test]
    fn submission_reports_nothing_when_nothing_is_added() {
        // Local and target are identical: no entry is added, so a
        // entry-sequence finding on the old CET header is not part of the
        // submission and is not reported — even though validate
        // flags it before scoping.
        let sep = "-".repeat(67);
        let changes = format!(
            "{sep}\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.0\n\n{sep}\nThu Nov 29 19:06:23 CET 2012 - sbrabec@suse.cz\n\n- Initial package\n"
        );
        let local = snapshot(&[("foo.spec", SPEC), ("foo.changes", &changes)]);
        let target = snapshot(&[("foo.spec", SPEC), ("foo.changes", &changes)]);
        let report = validate(&local, Some(&target), &ValidateOptions::default());
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule == Rule::EntrySequence),
            "findings: {:?}",
            report.findings
        );
        let scoped = scope_to_submission(report, &local, Some(&target));
        let entry_sequence: Vec<_> = scoped
            .findings
            .iter()
            .filter(|f| f.rule == Rule::EntrySequence)
            .collect();
        assert!(entry_sequence.is_empty(), "findings: {entry_sequence:?}");
    }

    #[test]
    fn submission_keeps_history_finding_for_a_removal_only_file() {
        // Deleting the newest entry adds nothing — the suffix
        // match yields no added spans — but the file differs from
        // the target, so it is still part of the submission: the
        // changes-file-format history finding survives, while the
        // newest-vs-target entry-sequence does not (that entry is old, and its
        // header parses).
        let sep = "-".repeat(67);
        let entry_a = format!(
            "{sep}\nThu May 28 10:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.1\n\n"
        );
        let entry_b = format!(
            "{sep}\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.0\n\n"
        );
        let entry_c = format!(
            "{sep}\nTue May 26 10:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n- Initial package\n"
        );
        let local_changes = format!("{entry_b}{entry_c}");
        let target_changes = format!("{entry_a}{entry_b}{entry_c}");
        let local = snapshot(&[("foo.spec", SPEC), ("foo.changes", &local_changes)]);
        let target = snapshot(&[("foo.spec", SPEC), ("foo.changes", &target_changes)]);
        let report = validate(&local, Some(&target), &ValidateOptions::default());
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule == Rule::ChangesFileFormat
                    && f.message.contains("history is not preserved")),
            "findings: {:?}",
            report.findings
        );
        let scoped = scope_to_submission(report, &local, Some(&target));
        assert!(
            scoped
                .findings
                .iter()
                .any(|f| f.rule == Rule::ChangesFileFormat
                    && f.message.contains("history is not preserved")),
            "findings: {:?}",
            scoped.findings
        );
        assert!(
            scoped
                .findings
                .iter()
                .all(|f| f.rule != Rule::EntrySequence),
            "findings: {:?}",
            scoped.findings
        );
    }

    #[test]
    fn submission_keeps_a_new_changes_file_with_no_parsable_entries() {
        // A new `.changes` file is the submission whole, even when
        // it parses to zero entries: the empty-file finding (and
        // the first-line finding for a non-empty one) survive.
        let target = snapshot(&[("foo.spec", SPEC)]);
        let local = snapshot(&[("foo.spec", SPEC), ("foo.changes", "")]);
        let report = validate(&local, Some(&target), &ValidateOptions::default());
        let scoped = scope_to_submission(report, &local, Some(&target));
        assert!(
            scoped
                .findings
                .iter()
                .any(|f| f.rule == Rule::ChangesFileFormat
                    && f.message.contains("empty .changes file")),
            "findings: {:?}",
            scoped.findings
        );
        let local = snapshot(&[("foo.spec", SPEC), ("foo.changes", "not a changes file\n")]);
        let report = validate(&local, Some(&target), &ValidateOptions::default());
        let scoped = scope_to_submission(report, &local, Some(&target));
        assert!(
            scoped
                .findings
                .iter()
                .any(|f| f.rule == Rule::ChangesFileFormat
                    && f.message.contains("first line is not a separator")),
            "findings: {:?}",
            scoped.findings
        );
        // And the whole-file span itself: a new file whose second
        // entry carries a CEST header keeps that entry-sequence — with empty
        // spans the timestamp-shaped header would be frozen
        // history, so this pins the span value, not just the
        // scope's existence.
        let sep = "-".repeat(67);
        let local_changes = format!(
            "{sep}\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.0\n\n{sep}\nTue May 26 10:00:00 CEST 2026 - Jane Packager <jane@example.com>\n\n- Initial package\n"
        );
        let local = snapshot(&[("foo.spec", SPEC), ("foo.changes", &local_changes)]);
        let report = validate(&local, Some(&target), &ValidateOptions::default());
        let scoped = scope_to_submission(report, &local, Some(&target));
        let entry_sequence: Vec<_> = scoped
            .findings
            .iter()
            .filter(|f| f.rule == Rule::EntrySequence)
            .collect();
        assert_eq!(entry_sequence.len(), 1, "findings: {:?}", scoped.findings);
        assert_eq!(entry_sequence[0].line, 7, "findings: {:?}", scoped.findings);
    }

    #[test]
    fn submission_span_checks_format_lints_to_the_added_entry() {
        // `--entries 5` with one added entry lints five newest
        // entries before scoping; after scoping only the added
        // entry's format finding survives — the zero-padded day in
        // the old entry is frozen history.
        let sep = "-".repeat(67);
        let new_entry = format!(
            "{sep}\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.0\n\n"
        );
        let old_entry = format!(
            "{sep}\nTue May 06 10:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n- Initial package\n"
        );
        // Both entries carry a zero-padded day; only the new one
        // is the submission's. (The day is zero-padded in the
        // header text, not the parsed date.)
        let new_entry = new_entry.replace("May 27", "May 07");
        let local_changes = format!("{new_entry}{old_entry}");
        let target_changes = old_entry.clone();
        let local = snapshot(&[("foo.spec", SPEC), ("foo.changes", &local_changes)]);
        let target = snapshot(&[("foo.spec", SPEC), ("foo.changes", &target_changes)]);
        let options = ValidateOptions {
            entries: 5,
            ..Default::default()
        };
        let report = validate(&local, Some(&target), &options);
        let zero_padded: Vec<_> = report
            .findings
            .iter()
            .filter(|f| f.rule == Rule::ChangesFileFormat && f.message.contains("zero-padded"))
            .collect();
        assert_eq!(zero_padded.len(), 2, "findings: {:?}", report.findings);
        let scoped = scope_to_submission(report, &local, Some(&target));
        let zero_padded: Vec<_> = scoped
            .findings
            .iter()
            .filter(|f| f.rule == Rule::ChangesFileFormat && f.message.contains("zero-padded"))
            .collect();
        assert_eq!(zero_padded.len(), 1, "findings: {:?}", scoped.findings);
        assert_eq!(zero_padded[0].line, 2, "findings: {:?}", scoped.findings);
    }

    #[test]
    fn submission_keeps_spec_findings_when_it_touches_changes() {
        // A spec finding (spec-has-changelog: no %changelog line) cannot be
        // span-checked, so it belongs to the submission when the
        // submission touches a `.changes` file.
        let sep = "-".repeat(67);
        let local_changes = format!(
            "{sep}\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.0\n\n{sep}\nTue May 26 10:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n- Initial package\n"
        );
        let target_changes = format!(
            "{sep}\nTue May 26 10:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n- Initial package\n"
        );
        let local = snapshot(&[
            ("foo.spec", SPEC_NO_CHANGELOG),
            ("foo.changes", &local_changes),
        ]);
        let target = snapshot(&[
            ("foo.spec", SPEC_NO_CHANGELOG),
            ("foo.changes", &target_changes),
        ]);
        let report = validate(&local, Some(&target), &ValidateOptions::default());
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule == Rule::SpecHasChangelog),
            "findings: {:?}",
            report.findings
        );
        let scoped = scope_to_submission(report, &local, Some(&target));
        assert!(
            scoped
                .findings
                .iter()
                .any(|f| f.rule == Rule::SpecHasChangelog),
            "findings: {:?}",
            scoped.findings
        );
    }

    #[test]
    fn submission_keeps_submission_carries_entry_and_drops_spec_findings_when_nothing_is_added() {
        // Identical trees: no `.changes` file differs, so submission-carries-entry is the
        // report that the submission is empty — scoping keeps it —
        // while the spec finding on the untouched package drops.
        let sep = "-".repeat(67);
        let changes = format!(
            "{sep}\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.0\n"
        );
        let local = snapshot(&[("foo.spec", SPEC_NO_CHANGELOG), ("foo.changes", &changes)]);
        let target = snapshot(&[("foo.spec", SPEC_NO_CHANGELOG), ("foo.changes", &changes)]);
        let report = validate(&local, Some(&target), &ValidateOptions::default());
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule == Rule::SubmissionCarriesEntry),
            "findings: {:?}",
            report.findings
        );
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule == Rule::SpecHasChangelog),
            "findings: {:?}",
            report.findings
        );
        let scoped = scope_to_submission(report, &local, Some(&target));
        assert!(
            scoped
                .findings
                .iter()
                .all(|f| f.rule == Rule::SubmissionCarriesEntry),
            "findings: {:?}",
            scoped.findings
        );
    }

    #[test]
    fn submission_keeps_spec_has_changes_file_when_the_changes_file_is_deleted() {
        // Deleting the package's `.changes` file touches the
        // submission even though no local file carries a scope:
        // spec-has-changes-file (no matching `.changes` file for the spec) survives
        // instead of the scoped report passing silently.
        let sep = "-".repeat(67);
        let changes = format!(
            "{sep}\nTue May 26 10:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n- Initial package\n"
        );
        let local = snapshot(&[("foo.spec", SPEC)]);
        let target = snapshot(&[("foo.spec", SPEC), ("foo.changes", &changes)]);
        let report = validate(&local, Some(&target), &ValidateOptions::default());
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule == Rule::SpecHasChangesFile),
            "findings: {:?}",
            report.findings
        );
        let scoped = scope_to_submission(report, &local, Some(&target));
        assert!(
            scoped
                .findings
                .iter()
                .all(|f| f.rule == Rule::SpecHasChangesFile),
            "findings: {:?}",
            scoped.findings
        );
        assert!(
            !scoped.findings.is_empty(),
            "findings: {:?}",
            scoped.findings
        );
    }

    #[test]
    fn submission_keeps_changes_file_belongs_to_package_when_the_spec_orphans_an_untouched_changes_file()
     {
        // changes-file-belongs-to-package is a spec-file finding by rule even though its file is
        // a `.changes` name: the spec drops nothing here, but the
        // orphaned `foo-doc.changes` is reported when the submission
        // touches `foo.changes`, like spec-has-changes-file/spec-has-changelog/files-referenced-in-spec/version-tag.
        let sep = "-".repeat(67);
        let new_entry = format!(
            "{sep}\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.0\n\n"
        );
        let old_entry = format!(
            "{sep}\nTue May 26 10:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n- Initial package\n"
        );
        let doc_entry = old_entry.clone();
        let local_changes = format!("{new_entry}{old_entry}");
        let local = snapshot(&[
            ("foo.spec", SPEC),
            ("foo.changes", &local_changes),
            ("foo-doc.changes", &doc_entry),
        ]);
        let target = snapshot(&[
            ("foo.spec", SPEC),
            ("foo.changes", &old_entry),
            ("foo-doc.changes", &doc_entry),
        ]);
        let report = validate(&local, Some(&target), &ValidateOptions::default());
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule == Rule::ChangesFileBelongsToPackage && f.file == "foo-doc.changes"),
            "findings: {:?}",
            report.findings
        );
        let scoped = scope_to_submission(report, &local, Some(&target));
        assert!(
            scoped
                .findings
                .iter()
                .any(|f| f.rule == Rule::ChangesFileBelongsToPackage && f.file == "foo-doc.changes"),
            "findings: {:?}",
            scoped.findings
        );
    }

    #[test]
    fn submission_refuses_a_descending_pair_whose_upper_entry_is_added() {
        // The new entry is dated older than the entry below it, so
        // the pair is not strictly descending. The finding is
        // attributed to the lower (old) entry's line, but the upper
        // (added) entry's line is carried structurally, so the
        // submission refuses. The newest-vs-target entry-sequence fires too:
        // the local newest is not newer than the target's.
        let sep = "-".repeat(67);
        let local_changes = format!(
            "{sep}\nTue May 26 10:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.0\n\n{sep}\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Initial package\n"
        );
        let target_changes = format!(
            "{sep}\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Initial package\n"
        );
        let entry_sequence = scoped_entry_sequence(&local_changes, &target_changes);
        assert_eq!(entry_sequence.len(), 2, "findings: {entry_sequence:?}");
        assert!(
            entry_sequence
                .iter()
                .any(|f| f.message.contains("not strictly descending")),
            "findings: {entry_sequence:?}"
        );
    }

    #[test]
    fn submission_treats_a_unicode_converted_old_entry_as_old() {
        // The old entry's body is Latin-1 locally and UTF-8 in the
        // target; the whole-file normalization transcodes it, so the
        // old entry matches its target twin and is not added — the
        // entry-sequence finding on its CET header is frozen history.
        let dir = tempfile::tempdir().unwrap();
        let local_dir = dir.path().join("local");
        let target_dir = dir.path().join("target");
        std::fs::create_dir_all(&local_dir).unwrap();
        std::fs::create_dir_all(&target_dir).unwrap();
        let sep = "-".repeat(67);
        let new_entry = format!(
            "{sep}\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.0\n\n"
        );
        let old_header = "Thu Nov 29 19:06:23 CET 2012 - sbrabec@suse.cz";
        // Local old entry body carries the Latin-1 byte 0xE9.
        let mut local_old = format!("{sep}\n{old_header}\n\n- Update the th").into_bytes();
        local_old.push(0xE9);
        local_old.extend_from_slice(b"\n");
        let mut local_changes = new_entry.into_bytes();
        local_changes.extend_from_slice(&local_old);
        // Target old entry body is the UTF-8 twin.
        let target_changes = format!("{sep}\n{old_header}\n\n- Update the th\u{e9}\n");
        std::fs::write(local_dir.join("foo.spec"), SPEC).unwrap();
        std::fs::write(local_dir.join("foo.changes"), &local_changes).unwrap();
        std::fs::write(target_dir.join("foo.spec"), SPEC).unwrap();
        std::fs::write(target_dir.join("foo.changes"), target_changes).unwrap();
        let local = PackageSnapshot::from_dir(&local_dir).unwrap();
        let target = PackageSnapshot::from_dir(&target_dir).unwrap();
        let report = validate(&local, Some(&target), &ValidateOptions::default());
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule == Rule::EntrySequence),
            "findings: {:?}",
            report.findings
        );
        let scoped = scope_to_submission(report, &local, Some(&target));
        let entry_sequence: Vec<_> = scoped
            .findings
            .iter()
            .filter(|f| f.rule == Rule::EntrySequence)
            .collect();
        assert!(entry_sequence.is_empty(), "findings: {entry_sequence:?}");
    }

    /// The entry as filed in SR 1405177, with the package
    /// renamed to foo 2.0: a bare version line, tarball bookkeeping,
    /// flat detail bullets, and a SIGTERM clause. `validate`
    /// passed it with zero findings — the hole this fix closes.
    const MANGLED_037_BODY: &str = "- Update to 2.0\n- Add foo-2.0.tar.zst\n- Drop foo-1.0.tar.zst\n- Build verdict: never-built is judged from the origin job history;\n  a failed cell with no recorded job waits when the origin matches\n- Changelog: server-side changelog target resolution for the\n  worktree-less daemon; the changelog gate V5 refusal is scoped to\n  added entries.\n- Request forward-check: --deadline-secs deadline, partial output,\n  and exit codes 48/49; a SIGTERM cuts the run off the same way.";

    /// The same entry in the file's established shape: one version
    /// header with nested sub-bullets, no tarball lines, no signal
    /// clause — the corrected entry as it stands in devel:tools.
    const CORRECTED_037_BODY: &str = "- Update to version 2.0:\n  * Build verdict: never-built is judged from the origin job\n    history; a failed cell with no recorded job waits when the\n    origin matches; --require-all gates an all-green verdict; reds\n    are compared against the submit target when there is no link\n    origin; an all-pre-existing verdict is GREEN without\n    --require-all.\n  * Changelog: server-side target resolution for the\n    worktree-less daemon; the changelog gate V5 refusal is scoped\n    to added entries.\n  * Request forward-check: --deadline-secs deadline, partial\n    output, and exit codes 48/49.";

    #[test]
    fn changes_file_format_flags_the_mangled_037_entry_shape() {
        let local = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file(MANGLED_037_BODY, "- Initial package"),
            ),
        ]);
        let report = validate(&local, None, &ValidateOptions::default());
        let format: Vec<&Finding> = report
            .findings
            .iter()
            .filter(|f| f.rule == Rule::ChangesFileFormat)
            .collect();
        // Three flat detail bullets after the version line, two
        // tarball bookkeeping lines, one signal clause.
        assert_eq!(
            format
                .iter()
                .filter(|f| f.message.contains("not nested under it"))
                .count(),
            3,
            "findings: {:?}",
            report.findings
        );
        assert_eq!(
            format
                .iter()
                .filter(|f| f.message.contains("tarball"))
                .count(),
            2,
            "findings: {:?}",
            report.findings
        );
        assert!(
            format.iter().any(|f| f
                .message
                .contains("signal handling (sigterm cuts the run off)")),
            "findings: {:?}",
            report.findings
        );
    }

    #[test]
    fn changes_file_format_accepts_the_corrected_037_entry_shape() {
        let local = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file(CORRECTED_037_BODY, "- Initial package"),
            ),
        ]);
        let report = validate(&local, None, &ValidateOptions::default());
        assert!(
            !report
                .findings
                .iter()
                .any(|f| f.rule == Rule::ChangesFileFormat),
            "findings: {:?}",
            report.findings
        );
    }

    #[test]
    fn changes_file_format_flags_denylisted_signal_phrasings() {
        // The denylist: the incident wording and its closest
        // documenting variants — a SIGTERM ending the run. The match
        // is a plain case-insensitive substring, so the incident
        // wording flags in any case.
        for bullet in [
            "  * a SIGTERM cuts the run off the same way",
            "  * A SIGTERM cuts the run off the same way",
            "  * a sigterm cuts the run off the same way",
            "  * SIGTERM cuts the run off",
            "  * SIGTERM terminates the run",
            "  * SIGTERM kills the run",
            "  * SIGTERM ends the run",
            "  * SIGTERM stops the run",
            // A word boundary after the phrasing is enough: a
            // trailing period, comma, or closing paren still
            // flags, and a leading paren does too.
            "  * SIGTERM ends the run.",
            "  * SIGTERM ends the run, and restarts",
            "  * (SIGTERM ends the run)",
        ] {
            let local = snapshot(&[
                ("foo.spec", SPEC),
                (
                    "foo.changes",
                    &changes_file(&format!("- Update to 2.0\n{bullet}"), "- Initial package"),
                ),
            ]);
            let report = validate(&local, None, &ValidateOptions::default());
            assert!(
                report
                    .findings
                    .iter()
                    .any(|f| f.rule == Rule::ChangesFileFormat
                        && f.message.contains("signal handling")),
                "bullet {bullet:?} findings: {:?}",
                report.findings
            );
        }
        // A phrasing wrapped across a bullet and its continuation
        // still flags: the check reads the bullet joined over its
        // continuation lines, not each physical line alone — a
        // 67-col wrap splits the phrasing, and neither line alone
        // contains it.
        for body in [
            "- Update to 2.0\n  * The run ends when a SIGTERM cuts the run\n    off the same way.",
            "- Update to 2.0\n  * A SIGTERM ends the\n    run on shutdown.",
        ] {
            let local = snapshot(&[
                ("foo.spec", SPEC),
                ("foo.changes", &changes_file(body, "- Initial package")),
            ]);
            let report = validate(&local, None, &ValidateOptions::default());
            assert!(
                report
                    .findings
                    .iter()
                    .any(|f| f.rule == Rule::ChangesFileFormat
                        && f.message.contains("signal handling")),
                "body {body:?} findings: {:?}",
                report.findings
            );
        }
        // The denylist must not flag entries that say the behaviour
        // was FIXED: a fix wording uses the gerund, the infinitive,
        // or the passive, none of which contains the documenting
        // phrasing — and a bare SIGTERM mention is not a finding.
        // Other signal mentions pass too: the denylist catches the
        // known-bad phrasing, not rewordings. A phrasing that is a
        // prefix of a longer word is not the phrasing: the match
        // needs a word boundary after it, so `the running job`,
        // `the runway`, `the runner`, and `the runs` all pass.
        for body in [
            "- Update to 2.0\n  * Fix SIGTERM cutting the run off",
            "- Update to 2.0\n  * Stop SIGTERM from cutting the run off",
            "- Update to 2.0\n  * Fix the run being cut off by SIGTERM",
            "- Update to 2.0\n  * Prevent SIGTERM from terminating the run",
            "- Update to 2.0\n  * Fix SIGTERM terminating the run early",
            "- Update to 2.0\n  * Do not let SIGTERM kill the run",
            "- Update to 2.0\n  * Fix SIGTERM handling so the run completes",
            "- Update to 2.0\n  * Fix the run being cut off",
            "- Update to 2.0\n  * Fix a SIGTERM crash on start",
            "- Update to 2.0\n  * Check the SIGINT flag after the lookups",
            "- Update to 2.0\n  * Fix signal delivery on shutdown",
            "- Update to 2.0\n  * Handle signals from the supervisor",
            "- Update to 2.0\n  * Fix how the daemon handles incoming signals",
            "- Update to 2.0\n  * Fix the signal handlers in the settings dialog",
            "- Update to 2.0\n  * Handle signals from the worker thread",
            "- Update to 2.0\n  * Fix signal strength reporting in the wifi driver",
            "- Update to 2.0\n- Add signal-handler.patch",
            "- Update to 2.0\n  * SIGTERM ends the running job",
            "- Update to 2.0\n  * SIGTERM ends the runway",
            "- Update to 2.0\n  * SIGTERM ends the runner",
            "- Update to 2.0\n  * SIGTERM terminates the runs",
            "- Update to 2.0\n  * SIGTERM kills the runner",
            "- Update to 2.0\n  * SIGTERM stops the running process",
            "- Update to 2.0\n  * a SIGTERM ends the runaway process",
        ] {
            let local = snapshot(&[
                ("foo.spec", SPEC),
                ("foo.changes", &changes_file(body, "- Initial package")),
            ]);
            let report = validate(&local, None, &ValidateOptions::default());
            assert!(
                !report
                    .findings
                    .iter()
                    .any(|f| f.rule == Rule::ChangesFileFormat
                        && f.message.contains("signal handling")),
                "body {body:?} findings: {:?}",
                report.findings
            );
        }
    }

    #[test]
    fn changes_file_format_survives_non_ascii_bullets() {
        // The request/CVE scans step through the line: stepping one
        // byte would slice inside a multi-byte character (`café`)
        // and panic, so a non-ASCII bullet must validate, not crash.
        // A request after the non-ASCII word still reads.
        let local = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file(
                    "- Update to 2.0\n  * Fix the café crash\n  * See sr#123456",
                    "- Initial package",
                ),
            ),
        ]);
        let report = validate(&local, None, &ValidateOptions::default());
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule == Rule::ChangesFileFormat && f.message.contains("submit request")),
            "findings: {:?}",
            report.findings
        );
    }

    #[test]
    fn changes_file_format_flags_tarball_rename_lines() {
        // The rename pair: the added tarball names the claimed
        // version, the dropped one is its same-stem counterpart.
        let local = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file(
                    "- Update to 2.0\n  * Fix a crash\n- Add foo-2.0.tar.zst\n- Drop foo-1.0.tar.zst",
                    "- Initial package",
                ),
            ),
        ]);
        let report = validate(&local, None, &ValidateOptions::default());
        assert_eq!(
            report
                .findings
                .iter()
                .filter(|f| f.rule == Rule::ChangesFileFormat && f.message.contains("tarball"))
                .count(),
            2,
            "findings: {:?}",
            report.findings
        );
        // An archive that names no claimed version and pairs with
        // nothing is a real source change, not bookkeeping.
        for body in [
            "- Update to 2.0\n  * Fix a crash\n- Add other-9.9.tar.gz",
            "- Add other-9.9.tar.gz",
            // A prose timeout claims no version: `bar-30` is not the
            // tarball of a claimed 30, so the add passes.
            "- Update to 2.0\n  * Fix a crash\n- Update the timeout to 30 seconds\n- Add bar-30.tar.gz",
        ] {
            let local = snapshot(&[
                ("foo.spec", SPEC),
                ("foo.changes", &changes_file(body, "- Initial package")),
            ]);
            let report = validate(&local, None, &ValidateOptions::default());
            assert!(
                !report
                    .findings
                    .iter()
                    .any(|f| f.rule == Rule::ChangesFileFormat && f.message.contains("tarball")),
                "body {body:?} findings: {:?}",
                report.findings
            );
        }
        // Punctuation, a parenthetical, a lowercase verb, a
        // determiner, and an `also` do not hide a bookkeeping line:
        // the archive is the first token after the verb, with
        // surrounding punctuation stripped — and the drop half of
        // the rename is its counterpart, so the pair is two
        // findings.
        for body in [
            "- Update to 2.0\n  * Fix a crash\n  * Add foo-2.0.tar.zst.\n  * Drop foo-1.0.tar.zst",
            "- Update to 2.0\n  * Fix a crash\n  * Add foo-2.0.tar.zst (boo#1234567)\n  * Drop foo-1.0.tar.zst",
            "- Update to 2.0\n  * Fix a crash\n  * add foo-2.0.tar.zst\n  * Drop foo-1.0.tar.zst",
            "- Update to 2.0\n  * Fix a crash\n  * Add the foo-2.0.tar.zst\n  * Drop foo-1.0.tar.zst",
            "- Update to 2.0\n  * Fix a crash\n  * Also add foo-2.0.tar.zst\n  * Drop foo-1.0.tar.zst",
        ] {
            let local = snapshot(&[
                ("foo.spec", SPEC),
                ("foo.changes", &changes_file(body, "- Initial package")),
            ]);
            let report = validate(&local, None, &ValidateOptions::default());
            assert_eq!(
                report
                    .findings
                    .iter()
                    .filter(|f| f.rule == Rule::ChangesFileFormat && f.message.contains("tarball"))
                    .count(),
                2,
                "body {body:?} findings: {:?}",
                report.findings
            );
        }
        // A lone add naming a claimed version is a real source
        // addition, not bookkeeping: it has no rename counterpart,
        // and the version line records a rename, not a new archive
        // — generate lists it, so the validator must not flag it.
        // Two adds on one line are two new archives, not a rename
        // either.
        for body in [
            "- Update to 2.0\n  * Fix a crash\n  * Add foo-2.0.tar.zst",
            "- Update to 2.0\n  * Fix a crash\n  * Add the foo-2.0.tar.zst",
            "- Update to 2.0\n  * Fix a crash\n  * Also add foo-2.0.tar.zst",
            "- Update to 2.0\n  * Fix a crash\n  * Add foo-2.0.tar.zst and foo-1.0.tar.zst",
        ] {
            let local = snapshot(&[
                ("foo.spec", SPEC),
                ("foo.changes", &changes_file(body, "- Initial package")),
            ]);
            let report = validate(&local, None, &ValidateOptions::default());
            assert!(
                !report
                    .findings
                    .iter()
                    .any(|f| f.rule == Rule::ChangesFileFormat && f.message.contains("tarball")),
                "body {body:?} findings: {:?}",
                report.findings
            );
        }
        // Either verb tense: the tense does not change the meaning
        // of the line. Prose after the verb is not bookkeeping.
        for (body, expected) in [
            (
                "- Update to 2.0\n  * Fix a crash\n  * Added foo-2.0.tar.zst\n  * Dropped foo-1.0.tar.zst",
                2,
            ),
            // A second verb in the remainder is still bookkeeping:
            // the add and the drop of one rename on one line — two
            // records on that line, so two findings, one naming the
            // add and one the drop.
            (
                "- Update to 2.0\n  * Fix a crash\n  * Add foo-2.0.tar.zst, drop foo-1.0.tar.zst",
                2,
            ),
            (
                "- Update to 2.0\n  * Fix a crash\n  * Add foo-2.0.tar.zst and drop foo-1.0.tar.zst",
                2,
            ),
        ] {
            let local = snapshot(&[
                ("foo.spec", SPEC),
                ("foo.changes", &changes_file(body, "- Initial package")),
            ]);
            let report = validate(&local, None, &ValidateOptions::default());
            assert_eq!(
                report
                    .findings
                    .iter()
                    .filter(|f| f.rule == Rule::ChangesFileFormat && f.message.contains("tarball"))
                    .count(),
                expected,
                "body {body:?} findings: {:?}",
                report.findings
            );
        }
        // Prose naming an archive is not a bookkeeping line: the
        // first token after the verb is not the archive.
        let local = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file(
                    "- Update to 2.0\n  * Fix a crash\n  * Add support for foo-2.0.tar.zst extraction",
                    "- Initial package",
                ),
            ),
        ]);
        let report = validate(&local, None, &ValidateOptions::default());
        assert!(
            !report
                .findings
                .iter()
                .any(|f| f.rule == Rule::ChangesFileFormat && f.message.contains("tarball")),
            "findings: {:?}",
            report.findings
        );
        // A second claimed version counts too: the bar-3.0 add
        // names 3.0, claimed by the second update line, and the
        // drop pairs with it.
        for body in [
            "- Update to 2.0\n  * Fix a crash\n- Update to 3.0\n- Add bar-3.0.tar.gz\n- Drop bar-2.0.tar.gz",
            "- Update to 2.0\n  * Fix a crash\n- Update bar to 3.0\n- Add bar-3.0.tar.gz\n- Drop bar-2.0.tar.gz",
        ] {
            let local = snapshot(&[
                ("foo.spec", SPEC),
                ("foo.changes", &changes_file(body, "- Initial package")),
            ]);
            let report = validate(&local, None, &ValidateOptions::default());
            assert_eq!(
                report
                    .findings
                    .iter()
                    .filter(|f| f.rule == Rule::ChangesFileFormat && f.message.contains("tarball"))
                    .count(),
                2,
                "body {body:?} findings: {:?}",
                report.findings
            );
        }
        // No version line, no noise: an add/drop pair with no update
        // line is the only record of a real tarball change (a
        // re-roll), not bookkeeping the version line implies.
        let local = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file(
                    "- Add foo-2.0.tar.zst\n- Drop foo-1.0.tar.zst",
                    "- Initial package",
                ),
            ),
        ]);
        let report = validate(&local, None, &ValidateOptions::default());
        assert!(
            !report
                .findings
                .iter()
                .any(|f| f.rule == Rule::ChangesFileFormat && f.message.contains("tarball")),
            "findings: {:?}",
            report.findings
        );
        // A drop paired with a non-noise add is a real removal: the
        // add names no claimed version, so the version line implies
        // neither half of the pair.
        let local = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file(
                    "- Update to 2.0\n  * Fix a crash\n- Add other-9.9.tar.gz\n- Drop other-1.0.tar.gz",
                    "- Initial package",
                ),
            ),
        ]);
        let report = validate(&local, None, &ValidateOptions::default());
        assert!(
            !report
                .findings
                .iter()
                .any(|f| f.rule == Rule::ChangesFileFormat && f.message.contains("tarball")),
            "findings: {:?}",
            report.findings
        );
    }

    #[test]
    fn changes_file_format_flags_flat_details_after_the_update_line() {
        // A flat detail bullet after the version line must nest.
        let local = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file("- Update to 2.0\n- Fix a crash", "- Initial package"),
            ),
        ]);
        let report = validate(&local, None, &ValidateOptions::default());
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule == Rule::ChangesFileFormat
                    && f.message.contains("not nested under it")),
            "findings: {:?}",
            report.findings
        );
        // Nested, mechanical, URL-only, and own-group headers pass.
        for body in [
            "- Update to 2.0\n  * Fix a crash",
            "- Update to 2.0\n- Add fix-crash.patch",
            // Mechanical reads case-insensitively: a lowercase verb
            // is the same file operation, not an unnested detail.
            "- Update to 2.0\n- add fix-crash.patch",
            "- Update to 2.0\n- https://example.com/foo-2.0-notes",
            "- Update to 2.0\n  * Fix a crash\n- Spec cleanup\n  * Modernize macros",
            // Once the update group has a sub-bullet, a flat bullet
            // starts a new group: a separate packaging change, or a
            // second component update, has a legitimate flat form.
            "- Update to 2.0\n  * Fix a crash\n- Drop the obsolete %check section",
            "- Update to 2.0\n  * Fix a crash\n- Update bar to 3.0",
        ] {
            let local = snapshot(&[
                ("foo.spec", SPEC),
                ("foo.changes", &changes_file(body, "- Initial package")),
            ]);
            let report = validate(&local, None, &ValidateOptions::default());
            assert!(
                !report
                    .findings
                    .iter()
                    .any(|f| f.rule == Rule::ChangesFileFormat
                        && f.message.contains("not nested under it")),
                "body {body:?} findings: {:?}",
                report.findings
            );
        }
        // A nested update line still anchors the check: a flat
        // detail after it, before any sub-bullet of its own, is
        // unnested.
        let local = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file(
                    "- Something\n  * Update to version 2.0:\n- Fix a crash",
                    "- Initial package",
                ),
            ),
        ]);
        let report = validate(&local, None, &ValidateOptions::default());
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule == Rule::ChangesFileFormat
                    && f.message.contains("not nested under it")),
            "findings: {:?}",
            report.findings
        );
        // A second update line starts a new group of its own: its
        // flat details count again, against its own line — the
        // finding names `- Update to 3.0`, not the first update.
        let local = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file(
                    "- Update to 2.0\n  * Fix a crash\n- Update to 3.0\n- Fix a bar crash",
                    "- Initial package",
                ),
            ),
        ]);
        let report = validate(&local, None, &ValidateOptions::default());
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule == Rule::ChangesFileFormat
                    && f.message.contains("not nested under it")
                    && f.message.contains("after `- Update to 3.0`")),
            "findings: {:?}",
            report.findings
        );
        // A component update line is an update line in its own
        // right: it restarts the group too, so its flat detail is
        // unnested against it, not passed as a new group of the
        // first update.
        let local = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file(
                    "- Update to 2.0\n  * Fix a crash\n- Update bar to 3.0\n- Fix a bar crash",
                    "- Initial package",
                ),
            ),
        ]);
        let report = validate(&local, None, &ValidateOptions::default());
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule == Rule::ChangesFileFormat
                    && f.message.contains("not nested under it")
                    && f.message.contains("after `- Update bar to 3.0`")),
            "findings: {:?}",
            report.findings
        );
        // A prose timeout is not a component update: it does not
        // restart the group, so the flat detail after it counts
        // against the main update line, not against the timeout.
        let local = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file(
                    "- Update to 2.0\n- Update the timeout to 30 seconds\n- Fix a crash",
                    "- Initial package",
                ),
            ),
        ]);
        let report = validate(&local, None, &ValidateOptions::default());
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule == Rule::ChangesFileFormat
                    && f.message.contains("not nested under it")
                    && f.message.contains("after `- Update to 2.0`")),
            "findings: {:?}",
            report.findings
        );
        // No update line, no grouping requirement: a packaging-only
        // entry keeps its flat bullets.
        let local = snapshot(&[
            ("foo.spec", SPEC),
            (
                "foo.changes",
                &changes_file("- Fix a crash\n- Modernize macros", "- Initial package"),
            ),
        ]);
        let report = validate(&local, None, &ValidateOptions::default());
        assert!(
            !report
                .findings
                .iter()
                .any(|f| f.rule == Rule::ChangesFileFormat
                    && f.message.contains("not nested under it")),
            "findings: {:?}",
            report.findings
        );
    }

    #[test]
    fn component_update_version_reads_a_component_update() {
        assert_eq!(
            component_update_version("- Update bar to 3.0").as_deref(),
            Some("3.0")
        );
        assert_eq!(
            component_update_version("- Update bar to version 3.0").as_deref(),
            Some("3.0")
        );
        // The component name may be several words with a determiner.
        assert_eq!(
            component_update_version("- Update the bar to 3.0").as_deref(),
            Some("3.0")
        );
        assert_eq!(
            component_update_version("- Update foo bar to 3.0").as_deref(),
            Some("3.0")
        );
        assert_eq!(component_update_version("- Update the docs"), None);
        assert_eq!(component_update_version("- Update to 2.0"), None);
        assert_eq!(component_update_version("- Update version 2.0"), None);
        assert_eq!(
            component_update_version("- Update the bar to the new release"),
            None
        );
        // A bare number after `to` is prose, not a version: a
        // timeout of 30 seconds and a component at version 3 claim
        // nothing, so their tarballs pass.
        assert_eq!(
            component_update_version("- Update the timeout to 30 seconds"),
            None
        );
        assert_eq!(component_update_version("- Update bar to 3"), None);
    }

    #[test]
    fn claimed_update_version_reads_the_version_word_form() {
        assert_eq!(
            claimed_update_version("- Update to version 2.0:").as_deref(),
            Some("2.0")
        );
        assert_eq!(
            claimed_update_version("- Update to version 2.0 (through 1.0):").as_deref(),
            Some("2.0")
        );
        assert_eq!(
            claimed_update_version("- Update to Version 2.0:").as_deref(),
            Some("2.0")
        );
        assert_eq!(claimed_update_version("- Update version 2.0"), None);
    }
}
