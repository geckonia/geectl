//! Merged-repo metadata: one judged cell's candidate binaries
//! beside the whole published target repository they would
//! merge into, for an installcheck judge.
//!
//! The candidate side is the package's succeeded build-results
//! cells, read through `list_binaries`, the fileinfo file list,
//! and each candidate RPM's own header. The target side is the
//! published repodata (primary and filelists,
//! checksum-verified and joined by pkgid) of the rpmmd
//! download-on-demand sources reachable through the target
//! repository's paths and downloads.
//!
//! `complete` means exactly that whole published target
//! repository: the union of the published repodata of every
//! reachable source that serves the cell. Binaries built in the
//! target or an intermediate path repository but not published
//! into that repodata are not in the published repository and
//! are not enumerated; that is the definition of the judged
//! set, not incompleteness. Any reachable source that cannot
//! be fully read — an unsupported repotype, unreadable or
//! malformed repodata, an incomplete join — is an error. A
//! cell is returned only when both sides were fully read:
//! incompleteness is an error, never a partial cell.
//!
//! The target side also stands alone as a reusable snapshot:
//! [`ObsClient::target_repo_snapshot`] returns the whole
//! published repository with its [`RepoSnapshotIdentity`]
//! attached, and [`ObsClient::repo_snapshot_identity`] is the
//! cheap repomd-only probe of that identity, so a consumer
//! can cache an index of the snapshot keyed by identity and
//! revalidate it without re-reading whole-distro metadata.
//! An unreadable source is an error from both, never a
//! partial identity or snapshot.
//!
//! The candidate side also stands alone:
//! [`ObsClient::candidate_repo_cells`] returns the judged
//! cells' candidate binaries beside the target snapshot
//! identity, probed repomd-only, without reading target
//! repodata. A consumer holding a cached index of that
//! identity judges with no target re-read; a consumer
//! without one reads the target through
//! [`ObsClient::target_repo_snapshot`] or
//! [`ObsClient::merged_repo_cells`].
//!
//! The same-name reads judge every succeeded cell against
//! the target repository of the same name. The mapped reads
//! ([`ObsClient::candidate_repo_cells_mapped`] and
//! [`ObsClient::merged_repo_cells_mapped`]) judge only the
//! succeeded cells a [`RepoCellMapping`] names, each
//! against the mapping's target project and repository, so
//! a branch repository that the target project does not
//! define maps onto the repository it would merge into.

use super::ObsClient;
use super::ProjectMeta;
use super::ResultsQuery;
use super::common::validate_obs_names;
use super::remote::CappedReader;
use super::remote::MAX_PRIMARY_BYTES;
use super::remote::MAX_PRIMARY_FIELD_BYTES;
use super::remote::MAX_PRIMARY_OPEN_BYTES;
use super::remote::MAX_PUBLISHED_VERSION_REPOSITORIES;
use super::remote::MAX_REPOMD_BYTES;
use super::remote::RepomdEntry;
use super::remote::archfilter_allows;
use super::remote::archfilter_malformed;
use super::remote::check_element_attrs;
use super::remote::decompress_metadata;
use super::remote::metadata_attr;
use super::remote::metadata_packages_count;
use super::remote::normalize_epoch;
use super::remote::parse_repomd;
use super::remote::resolve_repodata_href;
use super::remote::verify_metadata_checksum;
use super::resolve_general_ref;
use crate::error::ErrorKind;
use crate::error::GeectlError;
use crate::xml::xml_unescape;
use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::collections::HashMap;
use std::collections::VecDeque;
use std::io::Read;

/// One file a binary package carries. Metadata the source does
/// not report is `None` (unknown), never a fabricated default:
/// candidate files come from the candidate RPM's header, which
/// reports the directory/ghost kind, digest, link target, mode,
/// and owner; target files come from repodata filelists, which
/// report the directory/ghost kind and nothing else. In a
/// merged cell, a target binary co-owning a candidate path
/// carries the same header identity, read from its own RPM
/// after the download verifies against its primary pkgid; every
/// other target file's digest, link target, mode, and owner are
/// `None`. Digests carry no algorithm tag on either side:
/// comparing two digests assumes both headers record the same
/// `FILEDIGESTALGO`, the judged precondition stated in
/// `docs/merged-repo-file-identity-design.md`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct RepoFile {
    /// The file path.
    pub path: String,
    /// Whether the path is a directory, when the source says.
    pub is_dir: Option<bool>,
    /// Whether the path is a ghost file, when the source says.
    pub ghost: Option<bool>,
    /// The file digest, when the source reports one: the
    /// candidate header's `FILEDIGESTS` value as recorded
    /// (without its algorithm tag). A co-owning target binary
    /// in a merged cell carries its header's value; other
    /// target files are `None` here.
    pub digest: Option<String>,
    /// The link target, when the source reports one: a
    /// candidate symlink's target, or a co-owning target
    /// binary's header value in a merged cell; other target
    /// files are `None` here.
    pub link_target: Option<String>,
    /// The file mode, when the source reports one, as an octal
    /// string with the type bits included (`100644`, `40755`,
    /// `120777`): the candidate header's `FILEMODES` value
    /// formatted in octal. A co-owning target binary in a
    /// merged cell carries its header's value; other target
    /// files are `None` here.
    pub mode: Option<String>,
    /// The file owner, when the source reports one.
    pub owner: Option<String>,
}

/// The source identity of one binary package: the source
/// package it was built from, as its sourcerpm filename spells
/// it. The filename carries no epoch, so the version and
/// release are the source package's own, which a subpackage
/// `%version` override can make differ from the binary's.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct RepoSource {
    /// The source package name.
    pub name: String,
    /// The source package version.
    pub version: String,
    /// The source package release.
    pub release: String,
}

/// One binary package in a repository snapshot: its identity,
/// dependency capabilities as `name [operator EVR]` strings, and
/// the files it carries.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct RepoBinary {
    /// The binary package name.
    pub name: String,
    /// The binary architecture (`x86_64`, `noarch`, ...).
    pub arch: String,
    /// The epoch-version-release: `epoch:version-release` with a
    /// non-zero epoch, `version-release` without one.
    pub evr: String,
    /// The source package the binary was built from, when the
    /// metadata reports one: a target row's `rpm:sourcerpm`, a
    /// candidate header's `SOURCERPM` tag. `None` is unknown,
    /// never a name guessed from the binary name; a reported
    /// sourcerpm that does not parse is malformed metadata, an
    /// error, never a guessed identity either.
    pub source: Option<RepoSource>,
    /// The provided capabilities.
    pub provides: Vec<String>,
    /// The required capabilities. Candidate prerequires merge
    /// in here; repodata marks them on the requires entries.
    pub requires: Vec<String>,
    /// The conflicting capabilities.
    pub conflicts: Vec<String>,
    /// The obsoleted capabilities.
    pub obsoletes: Vec<String>,
    /// The files the binary carries.
    pub files: Vec<RepoFile>,
}

/// One repodata metadata checksum as `repomd.xml` states it:
/// the digest algorithm and the hex value. A snapshot read
/// verifies the downloaded metadata against exactly this
/// checksum; an identity probe only reports it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct RepoSnapshotChecksum {
    /// The digest algorithm (`sha256` or `sha512`: the types
    /// a snapshot read can verify; anything else is an error,
    /// never an identity for unverifiable metadata).
    pub algorithm: String,
    /// The hex digest value, lower-case.
    pub value: String,
}

/// One rpmmd download-on-demand source of a repository
/// snapshot, as identity material: where it is read from, the
/// architecture and archfilter that decide which of its rows
/// the snapshot carries, and its `repomd.xml` revision and
/// primary/filelists checksums. The arch and archfilter are
/// part of the identity because the same repodata under a
/// different filter is a different snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct RepoSnapshotSource {
    /// The download-on-demand source URL.
    pub url: String,
    /// The architecture the download names, when it names
    /// one. A download for another architecture than the
    /// snapshot's contributes its `noarch` rows only.
    pub arch: Option<String>,
    /// The download's archfilter, when it carries one.
    pub archfilter: Option<String>,
    /// The `repomd.xml` revision, when the document carries
    /// one. Identity material only: the checksums below are
    /// what a snapshot read verifies.
    pub repomd_revision: Option<String>,
    /// The primary metadata checksum.
    pub primary_checksum: RepoSnapshotChecksum,
    /// The filelists metadata checksum.
    pub filelists_checksum: RepoSnapshotChecksum,
}

/// The identity of one published repository snapshot: the
/// project, repository, and architecture it was read for, and
/// every rpmmd source that serves it, sorted. Two snapshots
/// with the same identity carry the same binaries; a consumer
/// caches by this identity and revalidates with
/// [`ObsClient::repo_snapshot_identity`]. The identity is
/// only ever returned whole: any reachable source that cannot
/// be read is an error, never a partial identity, and no
/// reachable source is an error, never an empty identity.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct RepoSnapshotIdentity {
    /// The project the repository belongs to.
    pub project: String,
    /// The repository name.
    pub repository: String,
    /// The architecture the snapshot was read for.
    pub arch: String,
    /// Every serving rpmmd source, sorted by URL, arch, and
    /// archfilter, exact duplicates dropped.
    pub sources: Vec<RepoSnapshotSource>,
}

/// One whole published repository snapshot: its identity and
/// every binary the published repodata carries for the
/// architecture, read and checksum-verified whole.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct RepoSnapshot {
    /// The snapshot identity, from the same repomd documents
    /// whose checksums this read verified.
    pub identity: RepoSnapshotIdentity,
    /// The whole published repository was fully read: the
    /// union of every reachable serving source. A snapshot
    /// that cannot be fully read is an error from
    /// [`ObsClient::target_repo_snapshot`], never a returned
    /// snapshot with `complete` false.
    pub complete: bool,
    /// The whole published repository binaries, in source
    /// order: multilib architectures and duplicate
    /// name-and-architecture versions are kept, and only an
    /// exact duplicate binary (the same pkgid in two sources,
    /// with identical metadata) is deduplicated, first source
    /// winning; the same pkgid with differing metadata is an
    /// error.
    pub binaries: Vec<RepoBinary>,
}

/// One explicit mapping from a candidate build-results cell
/// to the target repository it would merge into: the
/// candidate repository and architecture select the cell,
/// the target project and repository name the published
/// repository judged beside it. The mapped reads judge a
/// succeeded cell only when a mapping names it, and a
/// mapping whose cell did not succeed selects nothing.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RepoCellMapping {
    /// The candidate repository name.
    pub candidate_repository: String,
    /// The candidate cell architecture.
    pub arch: String,
    /// The target project the target repository belongs to.
    pub target_project: String,
    /// The target repository name.
    pub target_repository: String,
}

/// One judged merged-repo cell: the candidate binaries built for
/// one repository/architecture cell beside the whole published
/// target repository (`target_repository` in `target_project`):
/// every installable architecture row the published repodata
/// carries (source `src`/`nosrc` rows excluded), multilib and
/// duplicate name-and-architecture versions included.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct MergedRepoCell {
    /// The candidate project the cell was built in.
    pub candidate_project: String,
    /// The target project the target repository belongs to.
    pub target_project: String,
    /// The candidate repository name.
    pub repository: String,
    /// The target repository name: the mapping's target, or
    /// the candidate repository name on the same-name read.
    pub target_repository: String,
    /// The cell architecture.
    pub arch: String,
    /// Both sides were fully read, and the target side is the
    /// whole published target repository: the union of the
    /// published repodata of every reachable download-on-demand
    /// source serving the cell. Binaries built in the target or
    /// an intermediate path repository but not published into
    /// that repodata are not in the published repository and
    /// are not enumerated. A cell that cannot be fully read —
    /// any reachable source unsupported, unreadable, or
    /// incomplete — is an error from
    /// [`ObsClient::merged_repo_cells`], never a returned cell
    /// with `complete` false. This is snapshot completeness as
    /// of the read, not a claim that the candidate build is
    /// settled.
    pub complete: bool,
    /// The cell is in the judged scope: the package succeeded
    /// in it. Every returned cell is judged; cells where the
    /// package did not succeed are not returned.
    pub judged: bool,
    /// The identity of the target snapshot this cell was
    /// judged against, from the same repomd documents whose
    /// checksums the target read verified.
    pub target_identity: RepoSnapshotIdentity,
    /// The candidate binaries, sorted by name, arch, and EVR.
    pub candidate: Vec<RepoBinary>,
    /// The whole published target repository binaries, in
    /// source order: multilib architectures and duplicate
    /// name-and-architecture versions are kept, and only an
    /// exact duplicate binary (the same pkgid in two sources,
    /// with identical metadata) is deduplicated, first source
    /// winning; the same pkgid with differing metadata is an
    /// error.
    pub target: Vec<RepoBinary>,
}

/// One judged candidate-only cell: the candidate binaries
/// built for one repository/architecture cell beside the
/// identity of the whole published target repository
/// (`target_repository` in `target_project`), with no target
/// binaries read. The candidate side is fully read exactly as in
/// [`MergedRepoCell`]; the target side is the repomd-only
/// identity probe, so a consumer holding a cached index of
/// that identity can judge without a target repodata
/// re-read, and a consumer without one must still read the
/// target ([`ObsClient::target_repo_snapshot`] or
/// [`ObsClient::merged_repo_cells`]): the identity alone
/// never proves the target snapshot's content.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CandidateRepoCell {
    /// The candidate project the cell was built in.
    pub candidate_project: String,
    /// The target project the target repository belongs to.
    pub target_project: String,
    /// The candidate repository name.
    pub repository: String,
    /// The target repository name: the mapping's target, or
    /// the candidate repository name on the same-name read.
    pub target_repository: String,
    /// The cell architecture.
    pub arch: String,
    /// The cell is in the judged scope: the package succeeded
    /// in it. Every returned cell is judged; cells where the
    /// package did not succeed are not returned.
    pub judged: bool,
    /// The identity of the target snapshot, from the repomd
    /// documents the probe read. The primary and filelists
    /// metadata it identifies was not downloaded or verified
    /// by this read.
    pub target_identity: RepoSnapshotIdentity,
    /// The candidate binaries, sorted by name, arch, and EVR.
    pub candidate: Vec<RepoBinary>,
}

/// The byte cap on downloaded filelists metadata, compressed.
const MAX_FILELISTS_BYTES: u64 = 256 * 1024 * 1024;

/// The byte cap on filelists metadata as parsed, decompressed.
const MAX_FILELISTS_OPEN_BYTES: u64 = 2 * 1024 * 1024 * 1024;

/// How many package rows one metadata document may carry before
/// the parse refuses.
const MAX_REPO_PACKAGES: usize = 250_000;

/// How many files one package may carry before the parse
/// refuses.
const MAX_PACKAGE_FILES: usize = 1_000_000;

/// How many files one metadata document may carry in total
/// before the parse refuses.
const MAX_REPO_FILES: usize = 20_000_000;

/// How many capability entries one package may carry in one
/// list before the parse refuses.
const MAX_PACKAGE_CAPABILITIES: usize = 100_000;

/// How many candidate binaries one cell may carry before the
/// read refuses.
const MAX_CANDIDATE_BINARIES: usize = 10_000;

/// The byte cap on one candidate RPM download, enforced
/// during the stream: a larger candidate is an error, never a
/// partial candidate side, whatever size the binary listing
/// reports (or does not report). Debuginfo and debugsource
/// binaries are excluded before any download (they publish to
/// the separate debug repository, not the target repository),
/// so the cap bounds ordinary binaries only.
const MAX_CANDIDATE_RPM_BYTES: u64 = 4 * 1024 * 1024 * 1024;

/// Whether a component string (a package name, architecture,
/// version, release, or capability name) is well-formed enough
/// to carry into a capability or EVR string: non-empty, within
/// the captured-field cap, and free of control characters.
/// Whitespace, `-`, and `:` are judged per component by the
/// callers below, because a rich-dependency capability name
/// legitimately carries spaces and parentheses.
fn valid_component(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_PRIMARY_FIELD_BYTES
        && !value.chars().any(char::is_control)
}

/// Whether a version or release component is well-formed: a
/// valid component with no whitespace, `-`, or `:`, which would
/// make the `epoch:version-release` spelling ambiguous.
fn valid_version_component(value: &str) -> bool {
    valid_component(value)
        && !value
            .chars()
            .any(|ch| ch.is_whitespace() || ch == '-' || ch == ':')
}

/// Whether a package name or architecture is well-formed: a
/// valid component with no whitespace or path separator.
fn valid_name_component(value: &str) -> bool {
    valid_component(value)
        && !value
            .chars()
            .any(|ch| ch.is_whitespace() || ch == '/' || ch == ':')
}

/// The source identity a sourcerpm filename spells:
/// `name-version-release.src.rpm` (or `.nosrc.rpm`). Only the
/// final two hyphen segments are the version and release —
/// neither carries a hyphen — so a hyphenated source name
/// survives whole, and nothing assumes the binary
/// version/release equals the source one. Anything else is
/// malformed, never a guessed name: a missing suffix, a
/// missing or empty segment, or a segment carrying whitespace,
/// a path separator, or an epoch colon.
fn parse_source_rpm(value: &str) -> Result<RepoSource, String> {
    let malformed = || format!("a malformed sourcerpm {value:?}");
    let stem = value
        .strip_suffix(".nosrc.rpm")
        .or_else(|| value.strip_suffix(".src.rpm"))
        .ok_or_else(malformed)?;
    let (rest, release) = stem.rsplit_once('-').ok_or_else(malformed)?;
    let (name, version) = rest.rsplit_once('-').ok_or_else(malformed)?;
    if !valid_name_component(name)
        || name.starts_with('-')
        || name.ends_with('-')
        || !name.chars().any(|ch| ch.is_ascii_alphanumeric())
        || !valid_version_component(version)
        || !valid_version_component(release)
        || version.contains('/')
        || release.contains('/')
    {
        return Err(malformed());
    }
    Ok(RepoSource {
        name: name.to_string(),
        version: version.to_string(),
        release: release.to_string(),
    })
}

/// Whether a capability name is well-formed for the
/// `name [operator EVR]` spelling: a valid component with
/// no whitespace anywhere in a non-rich name and no
/// operator spelling at signed parenthesis depth zero
/// or below. A rich
/// dependency is the whole name
/// parenthesised — `(bash or zsh)`, `(foo >= 1.0 or bar)` —
/// and legitimately carries spaces and operators inside the
/// parentheses. A parenthesised non-rich name
/// (`perl(Foo::Bar)`, `libc.so.6()(64bit)`) carries no
/// whitespace, but a parenthesised qualifier may carry an
/// operator spelling inside the parentheses
/// (`font(:lang=aa)`, as real Tumbleweed primary metadata
/// provides): the parentheses delimit it, so the emitted
/// string still parses as that one capability. Plain-name
/// parentheses need not balance: real primary metadata
/// provides fragments in both directions
/// (`4-compute-module.txt)`,
/// `firmware(brcm/brcmfmac43241b4-sdio.Intel`,
/// `locale(texlive-asternote-doc:en`), and a plain name is
/// one whitespace-free token either way, so balance does
/// not affect the parse. The operator gate uses signed
/// depth, though: an operator is inside a qualifier only
/// at signed depth above zero, so unmatched closes count
/// against later opens and only a net-positive depth
/// reopens a qualifier, while one-direction fragments
/// and an operator in a never-closed qualifier
/// (`foo(bar=1`) stay accepted. Whitespace anywhere in a
/// non-rich name, or an operator at signed depth zero or
/// below, would make the emitted string parse as a
/// different capability.
fn valid_capability_name(name: &str) -> bool {
    if !valid_component(name) {
        return false;
    }
    // A name opening with a parenthesis is a rich-dependency
    // expression or malformed: the opening parenthesis must
    // close at the final character, the inside must be
    // non-empty, and the parentheses must balance. Spaces and
    // operators inside are the expression itself.
    if name.starts_with('(') {
        let mut depth = 0usize;
        for (index, ch) in name.char_indices() {
            match ch {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 && index + ch.len_utf8() != name.len() {
                        return false;
                    }
                }
                _ => {}
            }
        }
        return depth == 0 && name.len() > 2;
    }
    // Signed depth: unbalanced plain-name parentheses are
    // real metadata, not ambiguity, and depth need not
    // return to zero — but an unmatched close counts
    // against a later open, so only an operator at signed
    // depth above zero is inside a qualifier.
    let mut depth = 0isize;
    for ch in name.chars() {
        match ch {
            '(' => depth = depth.saturating_add(1),
            ')' => depth = depth.saturating_sub(1),
            _ if ch.is_whitespace() => return false,
            _ if depth <= 0 && matches!(ch, '<' | '>' | '=') => return false,
            _ => {}
        }
    }
    true
}

/// Whether a capability EVR string is well-formed as the
/// third token of the `name operator EVR` spelling: one
/// whitespace-free token carrying no operator spelling.
/// Hyphens and colons inside it are real primary metadata,
/// not ambiguity: a dependency EVR is one string in the RPM
/// header, and createrepo splits it at the first hyphen, so
/// `pkgconfig(libfec) = 3.0.0-git-8b843ea-dirty` reports
/// version `3.0.0` with release `git-8b843ea-dirty`,
/// `kernel-uname-r = 7.3.10-1-default` likewise, and
/// `pkgconfig(ftgl) = 2:4:0` carries a colon in the version
/// component. Whether the EVR orders is the judge's call
/// (an unparsable EVR reads Unknown there, never a guessed
/// ordering); refusing it here would fail the whole
/// snapshot on real input. Package rows keep the strict
/// component rule: a package version/release carries no
/// hyphen or colon.
fn valid_evr_string(evr: &str) -> bool {
    valid_component(evr)
        && !evr
            .chars()
            .any(|ch| ch.is_whitespace() || matches!(ch, '<' | '>' | '='))
}

/// Whether one capability version/release component, as
/// repodata splits the dependency EVR, is well-formed: the
/// same bound as [`valid_evr_string`] on each part, so the
/// rejoined spelling is exactly the reported EVR.
fn valid_capability_evr_component(value: &str) -> bool {
    valid_evr_string(value)
}

/// Whether a whole capability string, as the fileinfo
/// dependency lists spell it, is well-formed: a capability
/// name alone, a rich-dependency expression, or
/// `name operator EVR` with single spaces. Anything else —
/// a name carrying whitespace or an operator, a second
/// operator, a malformed EVR — would parse as a different
/// capability than the one reported.
fn valid_capability_string(capability: &str) -> bool {
    if !valid_component(capability) {
        return false;
    }
    if valid_capability_name(capability) {
        return true;
    }
    let mut parts = capability.split(' ');
    let (Some(name), Some(operator), Some(evr), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    valid_capability_name(name)
        && matches!(operator, "=" | "<" | ">" | "<=" | ">=")
        && valid_evr_string(evr)
}

/// An epoch-version-release string: a non-zero epoch rides in
/// front, a zero or absent epoch does not.
fn format_evr(epoch: Option<&str>, version: &str, release: &str) -> String {
    match epoch.and_then(|epoch| normalize_epoch(epoch.to_string())) {
        Some(epoch) => format!("{epoch}:{version}-{release}"),
        None => format!("{version}-{release}"),
    }
}

/// One repodata capability entry as a `name [operator EVR]`
/// string, the spelling the fileinfo dependency lists use. An
/// entry whose flags and version disagree (one without the
/// other, an unknown flag, an epoch without a version) is
/// malformed, never a guessed capability.
fn format_capability(
    name: &str,
    flags: Option<&str>,
    epoch: Option<&str>,
    version: Option<&str>,
    release: Option<&str>,
) -> Result<String, String> {
    if !valid_capability_name(name) {
        return Err(format!(
            "a capability entry carries a malformed name {name:?}"
        ));
    }
    let Some(flags) = flags else {
        if version.is_some() || release.is_some() || epoch.is_some() {
            return Err(format!(
                "capability {name:?} carries a version without flags"
            ));
        }
        return Ok(name.to_string());
    };
    let operator = match flags {
        "EQ" => "=",
        "LT" => "<",
        "GT" => ">",
        "LE" => "<=",
        "GE" => ">=",
        other => {
            return Err(format!(
                "capability {name:?} carries unknown flags {other:?}"
            ));
        }
    };
    let Some(version) = version else {
        return Err(format!(
            "capability {name:?} carries flags without a version"
        ));
    };
    // An empty release attribute is repodata spelling an
    // absent release (`pkgconfig(ftgl)` reports `rel=""`),
    // never a release component.
    let release = release.filter(|release| !release.is_empty());
    if !valid_capability_evr_component(version)
        || release.is_some_and(|release| !valid_capability_evr_component(release))
    {
        return Err(format!(
            "capability {name:?} carries a malformed version or release"
        ));
    }
    if let Some(epoch) = epoch
        && !epoch.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(format!(
            "capability {name:?} carries a non-numeric epoch {epoch:?}"
        ));
    }
    let evr = match release {
        Some(release) => format_evr(epoch, version, release),
        None => match epoch.and_then(|epoch| normalize_epoch(epoch.to_string())) {
            Some(epoch) => format!("{epoch}:{version}"),
            None => version.to_string(),
        },
    };
    Ok(format!("{name} {operator} {evr}"))
}

/// Merge one file into a package's file list, by path. A second
/// report of the same path must agree on every field both
/// reports know; a disagreement is malformed metadata, never a
/// first-wins guess.
fn merge_file(
    files: &mut Vec<RepoFile>,
    index: &mut HashMap<String, usize>,
    file: RepoFile,
) -> Result<(), String> {
    if let Some(&at) = index.get(&file.path) {
        let existing = &mut files[at];
        for (known, reported, what) in [
            (&mut existing.is_dir, file.is_dir, "directory"),
            (&mut existing.ghost, file.ghost, "ghost"),
        ] {
            match (*known, reported) {
                (Some(a), Some(b)) if a != b => {
                    return Err(format!(
                        "file {:?} is reported as both {what} and not {what}",
                        file.path
                    ));
                }
                (None, Some(_)) => *known = reported,
                _ => {}
            }
        }
        for (known, reported, what) in [
            (&mut existing.digest, file.digest, "digest"),
            (&mut existing.link_target, file.link_target, "link target"),
            (&mut existing.mode, file.mode, "mode"),
            (&mut existing.owner, file.owner, "owner"),
        ] {
            match (&*known, &reported) {
                (Some(a), Some(b)) if a != b => {
                    return Err(format!(
                        "file {:?} is reported with two different {what} values",
                        file.path
                    ));
                }
                (None, Some(_)) => *known = reported,
                _ => {}
            }
        }
        return Ok(());
    }
    if files.len() >= MAX_PACKAGE_FILES {
        return Err(format!(
            "a package carries more than {MAX_PACKAGE_FILES} files"
        ));
    }
    index.insert(file.path.clone(), files.len());
    files.push(file);
    Ok(())
}

/// Merge one RPM-header file into a co-owning target binary's
/// repodata file list. The one reconciliation ordinary merges
/// refuse: repodata spells a ghost directory `type="ghost"`
/// (not a directory, ghost) and the header read normalises it
/// the installcheck way (directory, not ghost), so that pair
/// reconciles to the header spelling. The reverse pair is an
/// error: a normalized header `(false, true)` describes a
/// ghost file, never a directory the repodata called plain.
fn merge_coowner_header_file(
    files: &mut Vec<RepoFile>,
    index: &mut HashMap<String, usize>,
    file: RepoFile,
) -> Result<(), String> {
    if let Some(&at) = index.get(&file.path) {
        let existing = &mut files[at];
        if (existing.is_dir, existing.ghost) == (Some(false), Some(true))
            && (file.is_dir, file.ghost) == (Some(true), Some(false))
        {
            existing.is_dir = Some(true);
            existing.ghost = Some(false);
        }
    }
    merge_file(files, index, file)
}

/// The file a repodata `<file>` element reports: the `type`
/// attribute names the kind (`dir`, `ghost`, or absent for a
/// plain file); any other type is malformed. The path itself
/// must be a valid component, the same check the candidate
/// fileinfo and header paths pass: an embedded control
/// character is malformed metadata, never a judged file.
fn repodata_file(path: String, kind: Option<&str>) -> Result<RepoFile, String> {
    if !valid_component(&path) {
        return Err(format!("a file carries a malformed path {path:?}"));
    }
    let (is_dir, ghost) = match kind {
        None => (Some(false), Some(false)),
        Some("dir") => (Some(true), Some(false)),
        Some("ghost") => (Some(false), Some(true)),
        Some(other) => return Err(format!("file {path:?} carries unknown type {other:?}")),
    };
    Ok(RepoFile {
        path,
        is_dir,
        ghost,
        digest: None,
        link_target: None,
        mode: None,
        owner: None,
    })
}

/// One primary-metadata package row, before the filelists join.
/// Beside the pkgid, the row retains the binding material a
/// bounded per-file identity read needs to fetch this exact
/// binary and prove it got it: the checksum type the pkgid is
/// spelled in, the location href the binary is fetched from
/// (relative to the source base, resolved and origin-checked
/// at fetch time), and the declared package size, when the
/// row carries one, for the fetch cap check before any
/// download. None of it is public surface: `RepoBinary` stays
/// the judged row, and a fetch leaf decides what it exposes.
struct PrimaryPackage {
    pkgid: String,
    checksum_type: String,
    location_href: String,
    package_size: Option<u64>,
    binary: RepoBinary,
}

/// The text field a streaming metadata parse is capturing.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Capture {
    Name,
    Arch,
    Checksum,
    File,
    SourceRpm,
}

/// Shared streaming state for the primary and filelists parses:
/// the root/package envelope, the element stack inside the
/// current package, and the text capture.
struct MetadataParse {
    root_open: bool,
    root_closed: bool,
    expected_packages: Option<u64>,
    package_count: usize,
    total_files: usize,
    in_package: bool,
    stack: Vec<String>,
    capturing: Option<Capture>,
    captured: String,
}

impl MetadataParse {
    fn new() -> Self {
        MetadataParse {
            root_open: false,
            root_closed: false,
            expected_packages: None,
            package_count: 0,
            total_files: 0,
            in_package: false,
            stack: Vec::new(),
            capturing: None,
            captured: String::new(),
        }
    }

    fn capture_text(&mut self, text: &str) -> Result<(), String> {
        self.captured.push_str(text);
        if self.captured.len() > MAX_PRIMARY_FIELD_BYTES {
            return Err(format!(
                "a captured field exceeds the {MAX_PRIMARY_FIELD_BYTES}-byte limit"
            ));
        }
        Ok(())
    }

    /// Text outside a capture: whitespace is layout; anything
    /// else is stray where the document shape carries no text
    /// (outside a package, or directly inside the package, its
    /// `<format>`, or a capability section). Text inside an
    /// element the parse does not read (a summary, say) is
    /// ignored.
    fn stray_text(&self, text: &str) -> Result<(), String> {
        if text.trim().is_empty() {
            return Ok(());
        }
        let stray = !self.in_package
            || self.stack.is_empty()
            || self.stack == ["format"]
            || (self.stack.len() == 2
                && self.stack[0] == "format"
                && is_capability_section(&self.stack[1]));
        if stray {
            return Err("text where the metadata shape carries none".to_string());
        }
        Ok(())
    }

    fn finish(&self, root: &str) -> Result<(), String> {
        if !self.root_open || !self.root_closed || self.in_package {
            return Err(format!("the document is not a complete <{root}> document"));
        }
        if let Some(expected) = self.expected_packages
            && expected != self.package_count as u64
        {
            return Err(format!(
                "the document declares {expected} packages and carries {} rows",
                self.package_count
            ));
        }
        Ok(())
    }
}

/// The capability section a `<format>` child names, with the
/// `rpm:` namespace prefix stripped, when it is one of the four
/// lists the snapshot carries.
fn capability_section(tag: &str) -> Option<&'static str> {
    match tag.strip_prefix("rpm:").unwrap_or(tag) {
        "provides" => Some("provides"),
        "requires" => Some("requires"),
        "conflicts" => Some("conflicts"),
        "obsoletes" => Some("obsoletes"),
        _ => None,
    }
}

fn is_capability_section(tag: &str) -> bool {
    capability_section(tag).is_some()
}

/// The in-progress primary package row.
#[derive(Default)]
struct PrimaryRow {
    name: Option<String>,
    arch: Option<String>,
    epoch: Option<String>,
    version: Option<String>,
    release: Option<String>,
    checksum: Option<String>,
    checksum_type: Option<String>,
    location_href: Option<String>,
    package_size: Option<u64>,
    seen_size: bool,
    seen_version: bool,
    seen_location: bool,
    seen_format: bool,
    source: Option<RepoSource>,
    sections: BTreeSet<&'static str>,
    provides: Vec<String>,
    requires: Vec<String>,
    conflicts: Vec<String>,
    obsoletes: Vec<String>,
    files: Vec<RepoFile>,
    file_index: HashMap<String, usize>,
    file_kind: Option<String>,
}

impl PrimaryRow {
    fn capabilities(&mut self, section: &str) -> &mut Vec<String> {
        match section {
            "provides" => &mut self.provides,
            "requires" => &mut self.requires,
            "conflicts" => &mut self.conflicts,
            _ => &mut self.obsoletes,
        }
    }

    fn finish(self) -> Result<PrimaryPackage, String> {
        let (Some(name), Some(arch), Some(version), Some(release), Some(pkgid)) = (
            self.name,
            self.arch,
            self.version,
            self.release,
            self.checksum,
        ) else {
            return Err(
                "a package row carries no name, architecture, version, release or checksum"
                    .to_string(),
            );
        };
        if !valid_name_component(&name)
            || !valid_name_component(&arch)
            || !valid_version_component(&version)
            || !valid_version_component(&release)
        {
            return Err(
                "a package row carries a malformed name, architecture, version or release"
                    .to_string(),
            );
        }
        if !self.seen_format {
            return Err("a package row carries no <format> element".to_string());
        }
        if !self.seen_location {
            return Err("a package row carries no <location> element".to_string());
        }
        if pkgid.is_empty() {
            return Err("a package row carries an empty checksum".to_string());
        }
        // The pkgid binding a per-file identity fetch verifies
        // against: only the digest types a fetch can verify,
        // spelled exactly, and a location href that is a plain
        // relative path under the source base. Anything else
        // is malformed metadata, never a row fetched on trust
        // or pointed outside its repository.
        let checksum_type = match self.checksum_type.as_deref() {
            Some(kind @ ("sha256" | "sha512")) => kind.to_string(),
            _ => {
                return Err("a package row carries no verifiable checksum type".to_string());
            }
        };
        let location_href = self
            .location_href
            .filter(|href| valid_location_href(href))
            .ok_or_else(|| "a package row carries a malformed location href".to_string())?;
        if let Some(epoch) = &self.epoch
            && !epoch.bytes().all(|byte| byte.is_ascii_digit())
        {
            return Err(format!(
                "a package row carries a non-numeric epoch {epoch:?}"
            ));
        }
        Ok(PrimaryPackage {
            pkgid,
            checksum_type,
            location_href,
            package_size: self.package_size,
            binary: RepoBinary {
                name,
                arch,
                evr: format_evr(self.epoch.as_deref(), &version, &release),
                source: self.source,
                provides: self.provides,
                requires: self.requires,
                conflicts: self.conflicts,
                obsoletes: self.obsoletes,
                files: self.files,
            },
        })
    }
}

/// Parse primary repository metadata whole: every package row
/// with its capabilities and the files the primary carries,
/// streaming the decompression under the decompressed cap. A
/// malformed document, a decompression failure, or metadata
/// past a cap is an error, never a partial repository.
fn parse_primary_full(
    reader: impl Read + 'static,
    href: &str,
    project: &str,
    repository: &str,
) -> Result<Vec<PrimaryPackage>, GeectlError> {
    let malformed = |detail: String| {
        GeectlError::new(
            ErrorKind::ServerError,
            format!("unexpected primary metadata for {project}/{repository}: {detail}"),
        )
    };
    let decoded = decompress_metadata(reader, href, "primary", project, repository)?;
    let capped = CappedReader {
        inner: decoded,
        remaining: MAX_PRIMARY_OPEN_BYTES,
        cap: MAX_PRIMARY_OPEN_BYTES,
        label: "primary",
    };
    let mut xml = quick_xml::Reader::from_reader(std::io::BufReader::new(capped));
    let mut buf = Vec::new();
    let mut state = MetadataParse::new();
    let mut rows: Vec<PrimaryPackage> = Vec::new();
    let mut row = PrimaryRow::default();
    loop {
        let event = xml
            .read_event_into(&mut buf)
            .map_err(|err| malformed(err.to_string()))?;
        match event {
            quick_xml::events::Event::Start(start) => {
                check_element_attrs(&start).map_err(malformed)?;
                if state.capturing.is_some() {
                    return Err(malformed(
                        "a nested element inside a captured field".to_string(),
                    ));
                }
                let tag = start.name().as_ref().to_string();
                if state.root_closed {
                    return Err(malformed(
                        "content follows the </metadata> root".to_string(),
                    ));
                }
                if !state.root_open {
                    if tag != "metadata" {
                        return Err(malformed(format!(
                            "the root element is <{tag}>, not <metadata>"
                        )));
                    }
                    state.root_open = true;
                    state.expected_packages = metadata_packages_count(&start).map_err(malformed)?;
                } else if !state.in_package {
                    if tag != "package" {
                        return Err(malformed(format!(
                            "unexpected <{tag}> element in <metadata>"
                        )));
                    }
                    if metadata_attr(&start, "type").map_err(malformed)?.as_deref() != Some("rpm") {
                        return Err(malformed(
                            "a package row does not declare type=\"rpm\"".to_string(),
                        ));
                    }
                    state.in_package = true;
                    state.stack.clear();
                    row = PrimaryRow::default();
                } else {
                    if tag == "package" || tag == "metadata" {
                        return Err(malformed(format!(
                            "a nested <{tag}> element in a package row"
                        )));
                    }
                    let parent: Vec<&str> = state.stack.iter().map(String::as_str).collect();
                    match parent.as_slice() {
                        [] => match tag.as_str() {
                            "name" => state.capturing = Some(Capture::Name),
                            "arch" => state.capturing = Some(Capture::Arch),
                            "checksum" => {
                                if metadata_attr(&start, "pkgid")
                                    .map_err(malformed)?
                                    .as_deref()
                                    != Some("YES")
                                {
                                    return Err(malformed(
                                        "a package row checksum is not marked pkgid=\"YES\""
                                            .to_string(),
                                    ));
                                }
                                row.checksum_type =
                                    metadata_attr(&start, "type").map_err(malformed)?;
                                state.capturing = Some(Capture::Checksum);
                            }
                            "version" | "location" | "size" => {
                                return Err(malformed(format!(
                                    "a package row carries a non-empty <{tag}> element"
                                )));
                            }
                            "format" => {
                                if row.seen_format {
                                    return Err(malformed(
                                        "a package row carries two <format> elements".to_string(),
                                    ));
                                }
                                row.seen_format = true;
                            }
                            _ => {}
                        },
                        ["format"] => {
                            if let Some(section) = capability_section(&tag) {
                                if !row.sections.insert(section) {
                                    return Err(malformed(format!(
                                        "a package row carries two <{tag}> sections"
                                    )));
                                }
                            } else if tag.strip_prefix("rpm:").unwrap_or(&tag) == "sourcerpm" {
                                state.capturing = Some(Capture::SourceRpm);
                            } else if tag == "file" {
                                row.file_kind = metadata_attr(&start, "type").map_err(malformed)?;
                                state.capturing = Some(Capture::File);
                            }
                        }
                        ["format", section] if is_capability_section(section) => {
                            return Err(malformed(format!(
                                "a capability section carries a non-empty <{tag}> element"
                            )));
                        }
                        _ => {}
                    }
                    if state.capturing.is_some() {
                        state.captured.clear();
                    }
                    state.stack.push(tag);
                }
            }
            quick_xml::events::Event::Empty(empty) => {
                check_element_attrs(&empty).map_err(malformed)?;
                if state.capturing.is_some() {
                    return Err(malformed(
                        "a nested element inside a captured field".to_string(),
                    ));
                }
                let tag = empty.name().as_ref().to_string();
                if state.root_closed {
                    return Err(malformed(
                        "content follows the </metadata> root".to_string(),
                    ));
                }
                if !state.root_open {
                    if tag != "metadata" {
                        return Err(malformed(format!(
                            "the root element is <{tag}>, not <metadata>"
                        )));
                    }
                    state.root_open = true;
                    state.root_closed = true;
                    state.expected_packages = metadata_packages_count(&empty).map_err(malformed)?;
                } else if !state.in_package {
                    return Err(malformed(format!(
                        "unexpected <{tag}/> element in <metadata>"
                    )));
                } else {
                    let parent: Vec<&str> = state.stack.iter().map(String::as_str).collect();
                    match parent.as_slice() {
                        [] => match tag.as_str() {
                            "name" | "arch" | "checksum" | "package" | "metadata" => {
                                return Err(malformed(format!(
                                    "a package row carries an empty <{tag}/> element"
                                )));
                            }
                            "format" => {
                                if row.seen_format {
                                    return Err(malformed(
                                        "a package row carries two <format> elements".to_string(),
                                    ));
                                }
                                row.seen_format = true;
                            }
                            "version" => {
                                if row.seen_version {
                                    return Err(malformed(
                                        "a package row carries two <version> elements".to_string(),
                                    ));
                                }
                                row.seen_version = true;
                                row.epoch = metadata_attr(&empty, "epoch").map_err(malformed)?;
                                row.version = metadata_attr(&empty, "ver").map_err(malformed)?;
                                row.release = metadata_attr(&empty, "rel").map_err(malformed)?;
                            }
                            "location" => {
                                if row.seen_location {
                                    return Err(malformed(
                                        "a package row carries two <location> elements".to_string(),
                                    ));
                                }
                                let href = metadata_attr(&empty, "href").map_err(malformed)?;
                                if href.is_none() {
                                    return Err(malformed(
                                        "a package row carries a <location> with no href"
                                            .to_string(),
                                    ));
                                }
                                row.location_href = href;
                                row.seen_location = true;
                            }
                            "size" => {
                                if row.seen_size {
                                    return Err(malformed(
                                        "a package row carries two <size> elements".to_string(),
                                    ));
                                }
                                row.seen_size = true;
                                // The declared package size is
                                // fetch-cap material: a present
                                // but unparsable one is malformed,
                                // never an unknown size a cap
                                // check waves through. An absent
                                // attribute stays unknown.
                                if let Some(package) =
                                    metadata_attr(&empty, "package").map_err(malformed)?
                                {
                                    row.package_size = Some(
                                        package
                                            .parse::<u64>()
                                            .ok()
                                            .filter(|size| *size > 0)
                                            .ok_or_else(|| {
                                                malformed(format!(
                                                    "a package row carries a malformed package size {package:?}"
                                                ))
                                            })?,
                                    );
                                }
                            }
                            _ => {}
                        },
                        ["format"] => {
                            if tag == "file" {
                                return Err(malformed(
                                    "a package format carries an empty <file/> element".to_string(),
                                ));
                            }
                            if tag.strip_prefix("rpm:").unwrap_or(&tag) == "sourcerpm" {
                                return Err(malformed(
                                    "a package format carries an empty <rpm:sourcerpm/> element"
                                        .to_string(),
                                ));
                            }
                            if let Some(section) = capability_section(&tag)
                                && !row.sections.insert(section)
                            {
                                return Err(malformed(format!(
                                    "a package row carries two <{tag}/> sections"
                                )));
                            }
                        }
                        ["format", section] if is_capability_section(section) => {
                            if tag.strip_prefix("rpm:").unwrap_or(&tag) != "entry" {
                                return Err(malformed(format!(
                                    "a capability section carries an unexpected <{tag}/> element"
                                )));
                            }
                            let section = capability_section(section).unwrap();
                            let capability = format_capability(
                                metadata_attr(&empty, "name")
                                    .map_err(malformed)?
                                    .as_deref()
                                    .unwrap_or(""),
                                metadata_attr(&empty, "flags")
                                    .map_err(malformed)?
                                    .as_deref(),
                                metadata_attr(&empty, "epoch")
                                    .map_err(malformed)?
                                    .as_deref(),
                                metadata_attr(&empty, "ver").map_err(malformed)?.as_deref(),
                                metadata_attr(&empty, "rel").map_err(malformed)?.as_deref(),
                            )
                            .map_err(malformed)?;
                            let list = row.capabilities(section);
                            if list.len() >= MAX_PACKAGE_CAPABILITIES {
                                return Err(malformed(format!(
                                    "a package carries more than {MAX_PACKAGE_CAPABILITIES} {section} entries"
                                )));
                            }
                            list.push(capability);
                        }
                        _ => {
                            if matches!(tag.as_str(), "package" | "metadata" | "name" | "arch") {
                                return Err(malformed(format!(
                                    "a package row carries a nested empty <{tag}/> element"
                                )));
                            }
                        }
                    }
                }
            }
            quick_xml::events::Event::Text(text) => {
                if state.capturing.is_some() {
                    state
                        .capture_text(&xml_unescape(text.as_ref()))
                        .map_err(malformed)?;
                } else {
                    state.stray_text(text.as_ref()).map_err(malformed)?;
                }
            }
            quick_xml::events::Event::GeneralRef(reference) => {
                if state.capturing.is_some() {
                    let resolved = resolve_general_ref(reference.as_ref()).ok_or_else(|| {
                        malformed(format!(
                            "an unresolved entity reference &{};",
                            reference.as_ref()
                        ))
                    })?;
                    state.capture_text(&resolved).map_err(malformed)?;
                } else if !state.in_package {
                    return Err(malformed(
                        "text outside a package row in <metadata>".to_string(),
                    ));
                }
            }
            quick_xml::events::Event::CData(text) => {
                if state.capturing.is_some() {
                    state.capture_text(text.as_ref()).map_err(malformed)?;
                } else {
                    state.stray_text(text.as_ref()).map_err(malformed)?;
                }
            }
            quick_xml::events::Event::End(end) => {
                let tag = end.name().as_ref().to_string();
                if !state.in_package && tag == "metadata" {
                    if !state.root_open || state.root_closed {
                        return Err(malformed(
                            "the document is not a complete <metadata> document".to_string(),
                        ));
                    }
                    state.root_closed = true;
                } else if state.in_package && state.stack.is_empty() && tag == "package" {
                    state.in_package = false;
                    state.package_count += 1;
                    if state.package_count > MAX_REPO_PACKAGES {
                        return Err(malformed(format!(
                            "more than {MAX_REPO_PACKAGES} package rows"
                        )));
                    }
                    rows.push(std::mem::take(&mut row).finish().map_err(malformed)?);
                } else if state.in_package {
                    let Some(open) = state.stack.pop() else {
                        return Err(malformed(format!("an unmatched </{tag}> element")));
                    };
                    if open != tag {
                        return Err(malformed(format!("a </{tag}> element closes <{open}>")));
                    }
                    if let Some(capture) = state.capturing.take() {
                        let value = state.captured.trim().to_string();
                        match capture {
                            Capture::Name => {
                                if row.name.is_some() {
                                    return Err(malformed(
                                        "a package row carries two <name> elements".to_string(),
                                    ));
                                }
                                row.name = Some(value);
                            }
                            Capture::Arch => {
                                if row.arch.is_some() {
                                    return Err(malformed(
                                        "a package row carries two <arch> elements".to_string(),
                                    ));
                                }
                                row.arch = Some(value);
                            }
                            Capture::Checksum => {
                                if row.checksum.is_some() {
                                    return Err(malformed(
                                        "a package row carries two <checksum> elements".to_string(),
                                    ));
                                }
                                row.checksum = Some(value);
                            }
                            Capture::SourceRpm => {
                                if row.source.is_some() {
                                    return Err(malformed(
                                        "a package row carries two <rpm:sourcerpm> elements"
                                            .to_string(),
                                    ));
                                }
                                row.source = Some(parse_source_rpm(&value).map_err(malformed)?);
                            }
                            Capture::File => {
                                if value.is_empty() {
                                    return Err(malformed(
                                        "a package row carries an empty <file> element".to_string(),
                                    ));
                                }
                                state.total_files += 1;
                                if state.total_files > MAX_REPO_FILES {
                                    return Err(malformed(format!(
                                        "more than {MAX_REPO_FILES} files"
                                    )));
                                }
                                let file = repodata_file(value, row.file_kind.as_deref())
                                    .map_err(malformed)?;
                                row.file_kind = None;
                                merge_file(&mut row.files, &mut row.file_index, file)
                                    .map_err(malformed)?;
                            }
                        }
                    }
                } else {
                    return Err(malformed(format!(
                        "an unmatched </{tag}> element in <metadata>"
                    )));
                }
            }
            quick_xml::events::Event::Eof => break,
            _ => {}
        }
        buf.clear();
    }
    state.finish("metadata").map_err(malformed)?;
    Ok(rows)
}

/// One filelists-metadata package row, before the primary join.
struct FilelistsPackage {
    pkgid: String,
    name: String,
    arch: String,
    epoch: Option<String>,
    version: String,
    release: String,
    files: Vec<RepoFile>,
}

/// The in-progress filelists package row.
#[derive(Default)]
struct FilelistsRow {
    pkgid: Option<String>,
    name: Option<String>,
    arch: Option<String>,
    epoch: Option<String>,
    version: Option<String>,
    release: Option<String>,
    seen_version: bool,
    files: Vec<RepoFile>,
    file_index: HashMap<String, usize>,
    file_kind: Option<String>,
}

/// Parse filelists repository metadata whole: every package
/// row with the files it carries and their directory/ghost
/// kinds, streaming the decompression under the decompressed
/// cap. A malformed document, a decompression failure, or
/// metadata past a cap is an error, never a partial repository.
fn parse_filelists(
    reader: impl Read + 'static,
    href: &str,
    project: &str,
    repository: &str,
) -> Result<Vec<FilelistsPackage>, GeectlError> {
    let malformed = |detail: String| {
        GeectlError::new(
            ErrorKind::ServerError,
            format!("unexpected filelists metadata for {project}/{repository}: {detail}"),
        )
    };
    let decoded = decompress_metadata(reader, href, "filelists", project, repository)?;
    let capped = CappedReader {
        inner: decoded,
        remaining: MAX_FILELISTS_OPEN_BYTES,
        cap: MAX_FILELISTS_OPEN_BYTES,
        label: "filelists",
    };
    let mut xml = quick_xml::Reader::from_reader(std::io::BufReader::new(capped));
    let mut buf = Vec::new();
    let mut state = MetadataParse::new();
    let mut rows: Vec<FilelistsPackage> = Vec::new();
    let mut row = FilelistsRow::default();
    loop {
        let event = xml
            .read_event_into(&mut buf)
            .map_err(|err| malformed(err.to_string()))?;
        match event {
            quick_xml::events::Event::Start(start) => {
                check_element_attrs(&start).map_err(malformed)?;
                if state.capturing.is_some() {
                    return Err(malformed(
                        "a nested element inside a captured field".to_string(),
                    ));
                }
                let tag = start.name().as_ref().to_string();
                if state.root_closed {
                    return Err(malformed(
                        "content follows the </filelists> root".to_string(),
                    ));
                }
                if !state.root_open {
                    if tag != "filelists" {
                        return Err(malformed(format!(
                            "the root element is <{tag}>, not <filelists>"
                        )));
                    }
                    state.root_open = true;
                    state.expected_packages = metadata_packages_count(&start).map_err(malformed)?;
                } else if !state.in_package {
                    if tag != "package" {
                        return Err(malformed(format!(
                            "unexpected <{tag}> element in <filelists>"
                        )));
                    }
                    row = FilelistsRow {
                        pkgid: metadata_attr(&start, "pkgid").map_err(malformed)?,
                        name: metadata_attr(&start, "name").map_err(malformed)?,
                        arch: metadata_attr(&start, "arch").map_err(malformed)?,
                        ..FilelistsRow::default()
                    };
                    state.in_package = true;
                    state.stack.clear();
                } else if state.stack.is_empty() {
                    match tag.as_str() {
                        "file" => {
                            row.file_kind = metadata_attr(&start, "type").map_err(malformed)?;
                            state.capturing = Some(Capture::File);
                            state.captured.clear();
                        }
                        "version" => {
                            return Err(malformed(
                                "a package row carries a non-empty <version> element".to_string(),
                            ));
                        }
                        _ => {
                            return Err(malformed(format!(
                                "unexpected <{tag}> element in a package row"
                            )));
                        }
                    }
                    state.stack.push(tag);
                } else {
                    return Err(malformed(format!(
                        "a nested <{tag}> element in a package row"
                    )));
                }
            }
            quick_xml::events::Event::Empty(empty) => {
                check_element_attrs(&empty).map_err(malformed)?;
                if state.capturing.is_some() {
                    return Err(malformed(
                        "a nested element inside a captured field".to_string(),
                    ));
                }
                let tag = empty.name().as_ref().to_string();
                if state.root_closed {
                    return Err(malformed(
                        "content follows the </filelists> root".to_string(),
                    ));
                }
                if !state.root_open {
                    if tag != "filelists" {
                        return Err(malformed(format!(
                            "the root element is <{tag}>, not <filelists>"
                        )));
                    }
                    state.root_open = true;
                    state.root_closed = true;
                    state.expected_packages = metadata_packages_count(&empty).map_err(malformed)?;
                } else if !state.in_package {
                    return Err(malformed(format!(
                        "unexpected <{tag}/> element in <filelists>"
                    )));
                } else if state.stack.is_empty() && tag == "version" {
                    if row.seen_version {
                        return Err(malformed(
                            "a package row carries two <version> elements".to_string(),
                        ));
                    }
                    row.seen_version = true;
                    row.epoch = metadata_attr(&empty, "epoch").map_err(malformed)?;
                    row.version = metadata_attr(&empty, "ver").map_err(malformed)?;
                    row.release = metadata_attr(&empty, "rel").map_err(malformed)?;
                } else {
                    return Err(malformed(format!(
                        "unexpected <{tag}/> element in a package row"
                    )));
                }
            }
            quick_xml::events::Event::Text(text) => {
                if state.capturing.is_some() {
                    state
                        .capture_text(&xml_unescape(text.as_ref()))
                        .map_err(malformed)?;
                } else {
                    state.stray_text(text.as_ref()).map_err(malformed)?;
                }
            }
            quick_xml::events::Event::GeneralRef(reference) => {
                if state.capturing.is_some() {
                    let resolved = resolve_general_ref(reference.as_ref()).ok_or_else(|| {
                        malformed(format!(
                            "an unresolved entity reference &{};",
                            reference.as_ref()
                        ))
                    })?;
                    state.capture_text(&resolved).map_err(malformed)?;
                } else if !state.in_package {
                    return Err(malformed(
                        "text outside a package row in <filelists>".to_string(),
                    ));
                }
            }
            quick_xml::events::Event::CData(text) => {
                if state.capturing.is_some() {
                    state.capture_text(text.as_ref()).map_err(malformed)?;
                } else {
                    state.stray_text(text.as_ref()).map_err(malformed)?;
                }
            }
            quick_xml::events::Event::End(end) => {
                let tag = end.name().as_ref().to_string();
                if !state.in_package && tag == "filelists" {
                    if !state.root_open || state.root_closed {
                        return Err(malformed(
                            "the document is not a complete <filelists> document".to_string(),
                        ));
                    }
                    state.root_closed = true;
                } else if state.in_package && state.stack.is_empty() && tag == "package" {
                    state.in_package = false;
                    state.package_count += 1;
                    if state.package_count > MAX_REPO_PACKAGES {
                        return Err(malformed(format!(
                            "more than {MAX_REPO_PACKAGES} package rows"
                        )));
                    }
                    let finished = std::mem::take(&mut row);
                    let (Some(pkgid), Some(name), Some(arch)) =
                        (finished.pkgid, finished.name, finished.arch)
                    else {
                        return Err(malformed(
                            "a package row carries no pkgid, name or architecture".to_string(),
                        ));
                    };
                    if !valid_name_component(&name) || !valid_name_component(&arch) {
                        return Err(malformed(
                            "a package row carries a malformed name or architecture".to_string(),
                        ));
                    }
                    // The version element is required, with both
                    // version and release: the join cross-checks
                    // the EVR against the primary row, and a row
                    // without one would skip that check.
                    let (Some(version), Some(release)) = (finished.version, finished.release)
                    else {
                        return Err(malformed(
                            "a package row carries no version or release".to_string(),
                        ));
                    };
                    if !valid_version_component(&version) || !valid_version_component(&release) {
                        return Err(malformed(
                            "a package row carries a malformed version or release".to_string(),
                        ));
                    }
                    if let Some(epoch) = &finished.epoch
                        && !epoch.bytes().all(|byte| byte.is_ascii_digit())
                    {
                        return Err(malformed(format!(
                            "a package row carries a non-numeric epoch {epoch:?}"
                        )));
                    }
                    rows.push(FilelistsPackage {
                        pkgid,
                        name,
                        arch,
                        epoch: finished.epoch,
                        version,
                        release,
                        files: finished.files,
                    });
                } else if state.in_package {
                    let Some(open) = state.stack.pop() else {
                        return Err(malformed(format!("an unmatched </{tag}> element")));
                    };
                    if open != tag {
                        return Err(malformed(format!("a </{tag}> element closes <{open}>")));
                    }
                    if state.capturing.take() == Some(Capture::File) {
                        let value = state.captured.trim().to_string();
                        if value.is_empty() {
                            return Err(malformed(
                                "a package row carries an empty <file> element".to_string(),
                            ));
                        }
                        state.total_files += 1;
                        if state.total_files > MAX_REPO_FILES {
                            return Err(malformed(format!("more than {MAX_REPO_FILES} files")));
                        }
                        let file =
                            repodata_file(value, row.file_kind.as_deref()).map_err(malformed)?;
                        row.file_kind = None;
                        merge_file(&mut row.files, &mut row.file_index, file).map_err(malformed)?;
                    }
                } else {
                    return Err(malformed(format!(
                        "an unmatched </{tag}> element in <filelists>"
                    )));
                }
            }
            quick_xml::events::Event::Eof => break,
            _ => {}
        }
        buf.clear();
    }
    state.finish("filelists").map_err(malformed)?;
    Ok(rows)
}

/// One binary of one published repodata source, with the pkgid
/// that identifies the exact binary across sources: the union
/// deduplicates on it, and on nothing else.
#[derive(Debug)]
struct SourceBinary {
    pkgid: String,
    /// The digest type the pkgid is spelled in (`sha256` or
    /// `sha512`): the binding a per-file identity fetch
    /// verifies the fetched binary against.
    checksum_type: String,
    /// The location href the binary is fetched from, relative
    /// to the source base.
    location_href: String,
    /// The declared package size, when the primary row
    /// carries one, for the fetch cap check.
    package_size: Option<u64>,
    binary: RepoBinary,
}

/// Whether a primary `<location href>` is a plain relative
/// path a per-file identity fetch may resolve under its
/// source base: non-empty, a valid component, no scheme, no
/// leading slash, no backslash, and no `..` or empty segment.
/// Resolution and the same-origin check still happen at fetch
/// time; this refuses the shapes that must never reach it.
fn valid_location_href(href: &str) -> bool {
    valid_component(href)
        && !href.starts_with('/')
        && !href
            .chars()
            .any(|ch| ch.is_whitespace() || matches!(ch, '\\' | ':' | '%' | '?' | '#'))
        && href
            .split('/')
            .all(|segment| !segment.is_empty() && segment != ".." && segment != ".")
}

/// The usrmerge alias of one path, when it has one: `/bin`,
/// `/sbin`, `/lib`, and `/lib64` are symlinks into `/usr` on a
/// usrmerged system, so a candidate `/usr/bin/bash` and a
/// survivor `/bin/bash` co-own one path. Only the leading
/// component aliases; the rest of the path is literal.
fn usrmerge_alias(path: &str) -> Option<String> {
    for (from, to) in [
        ("/bin/", "/usr/bin/"),
        ("/sbin/", "/usr/sbin/"),
        ("/lib/", "/usr/lib/"),
        ("/lib64/", "/usr/lib64/"),
        ("/usr/bin/", "/bin/"),
        ("/usr/sbin/", "/sbin/"),
        ("/usr/lib/", "/lib/"),
        ("/usr/lib64/", "/lib64/"),
    ] {
        if let Some(rest) = path.strip_prefix(from) {
            return Some(format!("{to}{rest}"));
        }
    }
    // The alias directories themselves.
    match path {
        "/bin" => Some("/usr/bin".to_string()),
        "/sbin" => Some("/usr/sbin".to_string()),
        "/lib" => Some("/usr/lib".to_string()),
        "/lib64" => Some("/usr/lib64".to_string()),
        "/usr/bin" => Some("/bin".to_string()),
        "/usr/sbin" => Some("/sbin".to_string()),
        "/usr/lib" => Some("/lib".to_string()),
        "/usr/lib64" => Some("/lib64".to_string()),
        _ => None,
    }
}

/// Plan a bounded per-file identity read: the indices of the
/// target rows whose filelists paths overlap a candidate
/// non-directory path, usrmerge aliases included, in target
/// order. Known candidate directories never select a row. This is
/// path overlap only — which overlapping rows are co-owning
/// survivors (co-installable, not obsoleted, conflicting, or
/// replaced by the candidate) is the judge's call, made
/// before or after planning, never guessed here. Past `cap`
/// the plan refuses whole: a truncated selection read as the
/// whole co-owner set would judge the unplanned remainder on
/// missing identity, so the caller decides the cap and the
/// refusal, never a partial fetch.
fn coowning_survivors(
    candidate: &[RepoBinary],
    target: &[RepoBinary],
    cap: usize,
) -> Result<Vec<usize>, String> {
    let mut paths: BTreeSet<String> = BTreeSet::new();
    for binary in candidate {
        for file in &binary.files {
            // A shared directory alone never selects a download:
            // skip known candidate directories before inserting
            // either spelling, so 65 rows sharing only /usr/bin
            // cannot refuse the cell at the count cap.
            if file.is_dir == Some(true) {
                continue;
            }
            paths.insert(file.path.clone());
            if let Some(alias) = usrmerge_alias(&file.path) {
                paths.insert(alias);
            }
        }
    }
    let mut selected = Vec::new();
    for (at, binary) in target.iter().enumerate() {
        if binary.files.iter().any(|file| paths.contains(&file.path)) {
            if selected.len() >= cap {
                return Err(format!(
                    "more than {cap} target binaries co-own a candidate path: the per-file identity read refuses past its cap"
                ));
            }
            selected.push(at);
        }
    }
    Ok(selected)
}

/// Join primary and filelists rows by pkgid into the whole
/// repository snapshot. Every primary row must carry exactly
/// one filelists row naming the same package, architecture,
/// and version, and every filelists row must join: an
/// incomplete or contradictory join is an error, never a
/// partial repository.
fn join_repodata(
    primary: Vec<PrimaryPackage>,
    filelists: Vec<FilelistsPackage>,
    project: &str,
    repository: &str,
) -> Result<Vec<SourceBinary>, GeectlError> {
    let malformed = |detail: String| {
        GeectlError::new(
            ErrorKind::ServerError,
            format!("unexpected repository metadata for {project}/{repository}: {detail}"),
        )
    };
    let mut by_pkgid: HashMap<String, usize> = HashMap::new();
    let mut binaries: Vec<SourceBinary> = Vec::with_capacity(primary.len());
    for package in primary {
        if by_pkgid
            .insert(package.pkgid.clone(), binaries.len())
            .is_some()
        {
            return Err(malformed(format!(
                "primary metadata carries pkgid {:?} more than once",
                package.pkgid
            )));
        }
        binaries.push(SourceBinary {
            pkgid: package.pkgid,
            checksum_type: package.checksum_type,
            location_href: package.location_href,
            package_size: package.package_size,
            binary: package.binary,
        });
    }
    let mut joined = vec![false; binaries.len()];
    for package in filelists {
        let Some(&at) = by_pkgid.get(&package.pkgid) else {
            return Err(malformed(format!(
                "filelists metadata carries {} {} (pkgid {:?}) with no primary row",
                package.name, package.arch, package.pkgid
            )));
        };
        if joined[at] {
            return Err(malformed(format!(
                "filelists metadata carries pkgid {:?} more than once",
                package.pkgid
            )));
        }
        joined[at] = true;
        let binary = &mut binaries[at].binary;
        if binary.name != package.name || binary.arch != package.arch {
            return Err(malformed(format!(
                "filelists row {} {} does not name the primary row {} {} for pkgid {:?}",
                package.name, package.arch, binary.name, binary.arch, package.pkgid
            )));
        }
        let evr = format_evr(package.epoch.as_deref(), &package.version, &package.release);
        if evr != binary.evr {
            return Err(malformed(format!(
                "filelists row {} {} carries EVR {evr} and the primary row carries {}",
                package.name, package.arch, binary.evr
            )));
        }
        let mut index: HashMap<String, usize> = binary
            .files
            .iter()
            .enumerate()
            .map(|(at, file)| (file.path.clone(), at))
            .collect();
        for file in package.files {
            merge_file(&mut binary.files, &mut index, file).map_err(malformed)?;
        }
    }
    if let Some(at) = joined.iter().position(|joined| !joined) {
        let binary = &binaries[at].binary;
        return Err(malformed(format!(
            "primary row {} {} {} carries no filelists row: the join is incomplete",
            binary.name, binary.arch, binary.evr
        )));
    }
    Ok(binaries)
}

/// The target-side read cache one merged-repo or
/// candidate-only call shares across its cells: project
/// metas by project, whole repodata sources by download
/// URL, and repomd identity probes by download URL, so two
/// cells of one repository download its metadata (or probe
/// its repomd) once.
#[derive(Default)]
struct TargetCache {
    metas: BTreeMap<String, ProjectMeta>,
    sources: BTreeMap<String, CachedSource>,
    probed: BTreeMap<String, (Option<String>, RepoSnapshotChecksum, RepoSnapshotChecksum)>,
}

/// The most co-owning target RPMs one merged cell reads file
/// identity from. Past it the cell read refuses whole, never a
/// partial fill a judge would read as the whole co-owner set.
const MAX_COOWNER_IDENTITY_RPMS: usize = 64;

/// The largest co-owning target RPM one merged cell downloads
/// whole to verify against its primary pkgid and read its
/// header. Past it the cell read is an error, never a partial
/// header read as identity.
const MAX_COOWNER_RPM_BYTES: u64 = 2 * 1024 * 1024 * 1024;

/// The most bytes one merged cell downloads across every
/// co-owning target RPM it reads identity from.
const MAX_COOWNER_TOTAL_BYTES: u64 = 8 * 1024 * 1024 * 1024;

/// The retained binding material for one snapshot binary's
/// per-file identity read, parallel to the snapshot's binaries:
/// the source base its location resolves against, the location
/// itself, the pkgid checksum binding a downloaded RPM to the
/// row, and the declared package size when the row carries one.
struct CoownerRef {
    base: String,
    location: String,
    checksum_type: String,
    pkgid: String,
    package_size: Option<u64>,
}

/// One whole repodata source as read and verified: the
/// identity material of its `repomd.xml` beside its binaries,
/// so a snapshot's identity comes from the same document
/// whose checksums the read verified, never a re-probe.
struct CachedSource {
    base: String,
    repomd_revision: Option<String>,
    primary_checksum: RepoSnapshotChecksum,
    filelists_checksum: RepoSnapshotChecksum,
    binaries: Vec<SourceBinary>,
}

/// One serving download-on-demand source of a target
/// repository, as discovered through its paths and downloads:
/// the node that named it (for error context) and the
/// download's URL, architecture, and archfilter.
struct TargetSource {
    node_project: String,
    node_repository: String,
    url: String,
    arch: Option<String>,
    archfilter: Option<String>,
}

/// The identity of one snapshot from its per-source identity
/// material, sorted with exact duplicates dropped: download
/// order never changes the identity of the same snapshot.
fn snapshot_identity(
    project: &str,
    repository: &str,
    arch: &str,
    mut sources: Vec<RepoSnapshotSource>,
) -> RepoSnapshotIdentity {
    sources.sort_by(|a, b| {
        (&a.url, &a.arch, &a.archfilter, &a.repomd_revision).cmp(&(
            &b.url,
            &b.arch,
            &b.archfilter,
            &b.repomd_revision,
        ))
    });
    sources.dedup();
    RepoSnapshotIdentity {
        project: project.to_string(),
        repository: repository.to_string(),
        arch: arch.to_string(),
        sources,
    }
}

/// One repomd entry's checksum as snapshot identity material.
/// Only the digest types a snapshot read can verify, at their
/// exact hex shape: metadata that can never be read proven
/// gets no identity, at probe time exactly as at read time.
fn snapshot_checksum(
    label: &str,
    entry: &RepomdEntry,
    project: &str,
    repository: &str,
) -> Result<RepoSnapshotChecksum, GeectlError> {
    let (algorithm, value) = &entry.checksum;
    let hex_len = match algorithm.as_str() {
        "sha256" => 64,
        "sha512" => 128,
        other => {
            return Err(GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "unexpected repository metadata for {project}/{repository}: the {label} metadata carries an unsupported checksum type {other:?}"
                ),
            ));
        }
    };
    let value = value.trim().to_ascii_lowercase();
    if value.len() != hex_len || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(GeectlError::new(
            ErrorKind::ServerError,
            format!(
                "unexpected repository metadata for {project}/{repository}: the {label} metadata checksum is not a {algorithm} hex digest"
            ),
        ));
    }
    Ok(RepoSnapshotChecksum {
        algorithm: algorithm.clone(),
        value,
    })
}

/// The mappings keyed by candidate repository and
/// architecture, names validated: an invalid name or two
/// mappings for one cell is `InvalidInput`, never a
/// first-mapping guess at which target the cell merges into.
fn validate_repo_cell_mappings(
    mappings: &[RepoCellMapping],
) -> Result<BTreeMap<(&str, &str), &RepoCellMapping>, GeectlError> {
    let mut keyed = BTreeMap::new();
    for mapping in mappings {
        validate_obs_names(&[
            ("candidate repository", &mapping.candidate_repository),
            ("arch", &mapping.arch),
            ("target project", &mapping.target_project),
            ("target repository", &mapping.target_repository),
        ])?;
        if keyed
            .insert(
                (mapping.candidate_repository.as_str(), mapping.arch.as_str()),
                mapping,
            )
            .is_some()
        {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!(
                    "duplicate repo cell mapping for candidate repository {:?} arch {:?}",
                    mapping.candidate_repository, mapping.arch
                ),
            ));
        }
    }
    Ok(keyed)
}

/// The same-name mappings for the succeeded cells: each cell
/// judged against the repository of the same name in
/// `target_project`, the shape the unmapped reads keep.
fn same_name_repo_cell_mappings(
    cells: &BTreeMap<(String, String), BTreeSet<String>>,
    target_project: &str,
) -> Vec<RepoCellMapping> {
    cells
        .keys()
        .map(|(repository, arch)| RepoCellMapping {
            candidate_repository: repository.clone(),
            arch: arch.clone(),
            target_project: target_project.to_string(),
            target_repository: repository.clone(),
        })
        .collect()
}

impl<'a> ObsClient<'a> {
    /// The merged-repo cells for `package`: one cell per
    /// candidate build-results cell (repository/architecture)
    /// where the package, or one of its multibuild flavours,
    /// succeeded in `candidate_project`, carrying the candidate
    /// binaries beside the whole published target repository of
    /// the same name in `target_project`. Results naming
    /// another project never select a cell. No succeeded cell
    /// reads as an empty list.
    ///
    /// Candidate binaries are the cell's `.rpm` files excluding
    /// the source RPMs (`.src.rpm` and `.nosrc.rpm`) and the
    /// debuginfo/debugsource binaries, which
    /// publish to the separate debug repository rather than the
    /// target repository and are not part of the judged set.
    /// Each candidate is read through the fileinfo file list
    /// (name, arch, EVR, provides, requires with prerequires
    /// merged in, conflicts, obsoletes, file paths) and its own
    /// RPM header, downloaded to a temporary file and parsed
    /// header-only: the header carries the file directory/ghost
    /// kind, digest, link target, mode, and owner the fileinfo
    /// file list does not report. The two reads must agree on
    /// name, arch, EVR, and the file path set; a disagreement
    /// (including an empty fileinfo file list beside a
    /// non-empty header file list) is an error.
    ///
    /// Target binaries are the whole published target
    /// repository: the union of the published repodata of the
    /// rpmmd download-on-demand sources reachable through the
    /// target repository's paths and downloads that serve the
    /// cell. Every installable architecture row its download's
    /// archfilter allows is kept (source `src`/`nosrc` rows are
    /// not installable and never enter the target set),
    /// multilib and duplicate
    /// name-and-architecture versions included; only
    /// an exact duplicate binary (the same pkgid in two
    /// sources, with identical metadata) is deduplicated,
    /// first source winning; the same pkgid with differing
    /// metadata is an error. Primary
    /// and filelists are checksum-verified, parsed whole under
    /// caps, and joined by pkgid, so target files carry their
    /// directory/ghost kind. Repodata carries no per-file
    /// digest, link target, mode, or owner, so those fields
    /// are `None` except on a target binary co-owning a
    /// candidate non-directory path (usrmerge aliases
    /// included; a shared directory alone never triggers a
    /// read): its RPM is downloaded from its source
    /// repository, verified against the primary row, and its
    /// header per-file identity filled in. The read is
    /// bounded and refuses the whole cell past a bound, never
    /// a partial fill: at most 64 co-owning RPMs per cell,
    /// each at most 2 GiB, 8 GiB across the cell.
    ///
    /// `complete` is that whole published repository, fully
    /// read. Binaries built in the target or an intermediate
    /// path repository but not published into the repodata are
    /// not in the published repository and are not enumerated.
    /// A target repository with no rpmmd source reachable that
    /// way (an OBS-published-only repository) is an error, as
    /// is any reachable source that is unsupported, unreadable,
    /// or incomplete, and an empty published target: a returned
    /// cell is always `complete` and `judged`, and
    /// incompleteness never reads as a partial cell. Requires
    /// credentials; the repodata downloads themselves send
    /// none, like every mirror download.
    pub fn merged_repo_cells(
        &self,
        candidate_project: &str,
        package: &str,
        target_project: &str,
    ) -> Result<Vec<MergedRepoCell>, GeectlError> {
        validate_obs_names(&[
            ("candidate project", candidate_project),
            ("package", package),
            ("target project", target_project),
        ])?;
        let cells = self.succeeded_cells(candidate_project, package)?;
        let mappings = same_name_repo_cell_mappings(&cells, target_project);
        let mappings = validate_repo_cell_mappings(&mappings)?;
        self.merged_repo_cells_for_mappings(candidate_project, cells, &mappings)
    }

    /// The merged-repo cells for `package` under explicit
    /// cell mappings: one cell per candidate build-results
    /// cell (repository/architecture) where the package, or
    /// one of its multibuild flavours, succeeded in
    /// `candidate_project` and a mapping names the cell,
    /// carrying the candidate binaries beside the whole
    /// published target repository the mapping names. The
    /// candidate and target sides are read exactly as
    /// [`ObsClient::merged_repo_cells`] reads them; only the
    /// target selection differs, and the returned cell's
    /// `repository` stays the candidate repository while
    /// `target_project` and `target_repository` carry the
    /// mapping's target.
    ///
    /// A succeeded cell no mapping names is not judged: its
    /// candidate binaries are not read and no target is
    /// probed for it. A mapping whose cell did not succeed
    /// selects nothing, and no mappings is an empty list
    /// with no request. An invalid mapping name or two
    /// mappings for one candidate repository and architecture
    /// is `InvalidInput`, refused before any request.
    /// Requires credentials; the repodata downloads
    /// themselves send none, like every mirror download.
    pub fn merged_repo_cells_mapped(
        &self,
        candidate_project: &str,
        package: &str,
        mappings: &[RepoCellMapping],
    ) -> Result<Vec<MergedRepoCell>, GeectlError> {
        validate_obs_names(&[
            ("candidate project", candidate_project),
            ("package", package),
        ])?;
        let mappings = validate_repo_cell_mappings(mappings)?;
        if mappings.is_empty() {
            return Ok(Vec::new());
        }
        let cells = self.succeeded_cells(candidate_project, package)?;
        self.merged_repo_cells_for_mappings(candidate_project, cells, &mappings)
    }

    /// The merged cells for the succeeded cells a mapping
    /// names, sharing one target cache across the call. The
    /// caller validated the names and the mappings.
    fn merged_repo_cells_for_mappings(
        &self,
        candidate_project: &str,
        cells: BTreeMap<(String, String), BTreeSet<String>>,
        mappings: &BTreeMap<(&str, &str), &RepoCellMapping>,
    ) -> Result<Vec<MergedRepoCell>, GeectlError> {
        let mut cache = TargetCache::default();
        let mut merged = Vec::new();
        for ((repository, arch), packages) in cells {
            let Some(mapping) = mappings.get(&(repository.as_str(), arch.as_str())) else {
                continue;
            };
            let target_project = mapping.target_project.clone();
            let target_repository = mapping.target_repository.clone();
            let candidate = self.candidate_binaries(
                candidate_project,
                &packages.into_iter().collect::<Vec<_>>(),
                &repository,
                &arch,
            )?;
            let (mut snapshot, coowners) = self.target_snapshot_cached(
                &mut cache,
                &target_project,
                &target_repository,
                &arch,
            )?;
            self.fill_coowner_identity(&candidate, &mut snapshot.binaries, &coowners)?;
            merged.push(MergedRepoCell {
                candidate_project: candidate_project.to_string(),
                target_project,
                repository,
                target_repository,
                arch,
                complete: true,
                judged: true,
                target_identity: snapshot.identity,
                candidate,
                target: snapshot.binaries,
            });
        }
        Ok(merged)
    }

    /// The candidate-only cells for `package`: one cell per
    /// candidate build-results cell (repository/architecture)
    /// where the package, or one of its multibuild flavours,
    /// succeeded in `candidate_project`, carrying the
    /// candidate binaries beside the identity of the whole
    /// published target repository of the same name in
    /// `target_project`, without reading target repodata.
    /// Results naming another project never select a cell.
    /// No succeeded cell reads as an empty list, and the
    /// target is not probed for one.
    ///
    /// The candidate side is read exactly as
    /// [`ObsClient::merged_repo_cells`] reads it (the cell's
    /// `.rpm` files excluding source and debuginfo/debugsource
    /// binaries, fileinfo and RPM header cross-checked). The
    /// target side is the repomd-only identity probe of
    /// [`ObsClient::repo_snapshot_identity`], shared across
    /// the cells of one call: primary and filelists metadata
    /// is never downloaded, so a consumer holding a cached
    /// index of the returned identity judges a submission
    /// with no whole-distro re-read. The identity alone never
    /// proves the target snapshot's content: a consumer
    /// without a cached index for it must still read the
    /// target through [`ObsClient::target_repo_snapshot`] or
    /// [`ObsClient::merged_repo_cells`]. A cached target index
    /// carries no per-file co-owner identity, so on this path
    /// a co-owned file stays undecided, fail-closed, until the
    /// consumer re-reads the merged cell; it is never assumed
    /// identical or different from the candidate side alone.
    ///
    /// A cell is returned only when the candidate side fully
    /// read and the target identity is whole: a target
    /// repository with no rpmmd source reachable through its
    /// paths and downloads, and any reachable source that is
    /// unsupported, unreadable, malformed, or carries no
    /// verifiable primary/filelists checksum, is an error,
    /// never a cell carrying a partial or empty identity.
    /// Requires credentials; the repomd downloads themselves
    /// send none, like every mirror download.
    pub fn candidate_repo_cells(
        &self,
        candidate_project: &str,
        package: &str,
        target_project: &str,
    ) -> Result<Vec<CandidateRepoCell>, GeectlError> {
        validate_obs_names(&[
            ("candidate project", candidate_project),
            ("package", package),
            ("target project", target_project),
        ])?;
        let cells = self.succeeded_cells(candidate_project, package)?;
        let mappings = same_name_repo_cell_mappings(&cells, target_project);
        let mappings = validate_repo_cell_mappings(&mappings)?;
        self.candidate_repo_cells_for_mappings(candidate_project, cells, &mappings)
    }

    /// The candidate-only cells for `package` under explicit
    /// cell mappings: one cell per candidate build-results
    /// cell (repository/architecture) where the package, or
    /// one of its multibuild flavours, succeeded in
    /// `candidate_project` and a mapping names the cell,
    /// carrying the candidate binaries beside the identity of
    /// the whole published target repository the mapping
    /// names, without reading target repodata. The candidate
    /// side and the repomd-only target identity probe are
    /// read exactly as [`ObsClient::candidate_repo_cells`]
    /// reads them; only the target selection differs, and
    /// the returned cell's `repository` stays the candidate
    /// repository while `target_project` and
    /// `target_repository` carry the mapping's target.
    ///
    /// A succeeded cell no mapping names is not judged: its
    /// candidate binaries are not read and no target is
    /// probed for it. A mapping whose cell did not succeed
    /// selects nothing, and no mappings is an empty list
    /// with no request. An invalid mapping name or two
    /// mappings for one candidate repository and architecture
    /// is `InvalidInput`, refused before any request.
    /// Requires credentials; the repomd downloads themselves
    /// send none, like every mirror download.
    pub fn candidate_repo_cells_mapped(
        &self,
        candidate_project: &str,
        package: &str,
        mappings: &[RepoCellMapping],
    ) -> Result<Vec<CandidateRepoCell>, GeectlError> {
        validate_obs_names(&[
            ("candidate project", candidate_project),
            ("package", package),
        ])?;
        let mappings = validate_repo_cell_mappings(mappings)?;
        if mappings.is_empty() {
            return Ok(Vec::new());
        }
        let cells = self.succeeded_cells(candidate_project, package)?;
        self.candidate_repo_cells_for_mappings(candidate_project, cells, &mappings)
    }

    /// The candidate-only cells for the succeeded cells a
    /// mapping names, sharing one target cache across the
    /// call. The caller validated the names and the mappings.
    fn candidate_repo_cells_for_mappings(
        &self,
        candidate_project: &str,
        cells: BTreeMap<(String, String), BTreeSet<String>>,
        mappings: &BTreeMap<(&str, &str), &RepoCellMapping>,
    ) -> Result<Vec<CandidateRepoCell>, GeectlError> {
        let mut cache = TargetCache::default();
        let mut candidate_cells = Vec::new();
        for ((repository, arch), packages) in cells {
            let Some(mapping) = mappings.get(&(repository.as_str(), arch.as_str())) else {
                continue;
            };
            let target_project = mapping.target_project.clone();
            let target_repository = mapping.target_repository.clone();
            let candidate = self.candidate_binaries(
                candidate_project,
                &packages.into_iter().collect::<Vec<_>>(),
                &repository,
                &arch,
            )?;
            let target_identity = self.repo_snapshot_identity_cached(
                &mut cache,
                &target_project,
                &target_repository,
                &arch,
            )?;
            candidate_cells.push(CandidateRepoCell {
                candidate_project: candidate_project.to_string(),
                target_project,
                repository,
                target_repository,
                arch,
                judged: true,
                target_identity,
                candidate,
            });
        }
        Ok(candidate_cells)
    }

    /// The succeeded build-results cells of `package` (or
    /// one of its multibuild flavours) in
    /// `candidate_project`, keyed by repository and
    /// architecture with the package names that succeeded in
    /// each. Results naming another project never select a
    /// cell: the candidate binaries are read from
    /// `candidate_project`, so a foreign project's success
    /// cannot establish success for this one.
    fn succeeded_cells(
        &self,
        candidate_project: &str,
        package: &str,
    ) -> Result<BTreeMap<(String, String), BTreeSet<String>>, GeectlError> {
        let results = self.results(
            candidate_project,
            &ResultsQuery {
                package: Some(package.to_string()),
                multibuild: true,
                locallink: true,
                ..ResultsQuery::default()
            },
        )?;
        let mut cells: BTreeMap<(String, String), BTreeSet<String>> = BTreeMap::new();
        for result in &results.results {
            if result.project != candidate_project {
                continue;
            }
            for status in &result.statuses {
                let matches = status.package == package
                    || status
                        .package
                        .strip_prefix(package)
                        .is_some_and(|rest| rest.starts_with(':'));
                if matches && status.code == "succeeded" {
                    cells
                        .entry((result.repository.clone(), result.arch.clone()))
                        .or_default()
                        .insert(status.package.clone());
                }
            }
        }
        Ok(cells)
    }

    /// The candidate binaries of one succeeded cell: the
    /// `.rpm` files (excluding the `.src.rpm` and
    /// `.nosrc.rpm` source RPMs and the
    /// debuginfo/debugsource binaries that publish to the
    /// separate debug repository) of each succeeded package
    /// name, each read through the fileinfo file list and its
    /// own RPM header, cross-checked against each other. A
    /// succeeded cell carrying no candidate binary, a duplicate
    /// candidate name and architecture, a candidate arch
    /// outside the cell architecture plus `noarch`, or any
    /// disagreement between the fileinfo and header reads is an
    /// error: the candidate side did not fully read.
    fn candidate_binaries(
        &self,
        project: &str,
        packages: &[String],
        repository: &str,
        arch: &str,
    ) -> Result<Vec<RepoBinary>, GeectlError> {
        // Filename to the package name listing it, with the size
        // the listing reports. The same filename listed twice —
        // by two flavours, or twice by one — is an error, never
        // a first-flavour guess at which binary it names.
        let mut filenames: BTreeMap<String, (String, Option<u64>)> = BTreeMap::new();
        for package in packages {
            for file in self.list_binaries(project, Some(package), repository, arch)? {
                if file.name.ends_with(".rpm")
                    && !file.name.ends_with(".src.rpm")
                    && !file.name.ends_with(".nosrc.rpm")
                    && filenames
                        .insert(file.name.clone(), (package.clone(), file.size))
                        .is_some()
                {
                    return Err(GeectlError::new(
                        ErrorKind::ServerError,
                        format!(
                            "the succeeded cell {project}/{repository}/{arch} lists the binary {:?} more than once: the candidate side did not fully read",
                            file.name
                        ),
                    ));
                }
            }
        }
        if filenames.len() > MAX_CANDIDATE_BINARIES {
            return Err(GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "the succeeded cell {project}/{repository}/{arch} carries more than {MAX_CANDIDATE_BINARIES} candidate binaries: the candidate side did not fully read"
                ),
            ));
        }
        let dir = tempfile::tempdir().map_err(|err| {
            GeectlError::new(
                ErrorKind::InternalError,
                format!("cannot create a temporary directory for candidate binaries: {err}"),
            )
        })?;
        let mut binaries = Vec::new();
        let mut seen: BTreeSet<(String, String)> = BTreeSet::new();
        for (index, (filename, (package, size))) in filenames.into_iter().enumerate() {
            let info =
                self.fileinfo_with_filelist(project, &package, repository, arch, &filename)?;
            let malformed = |detail: String| {
                GeectlError::new(
                    ErrorKind::ServerError,
                    format!(
                        "unexpected OBS fileinfo response for {filename:?} in {project}/{repository}/{arch}: {detail}"
                    ),
                )
            };
            if info.filename != filename {
                return Err(malformed(format!("it names {:?}", info.filename)));
            }
            let (Some(name), Some(binary_arch), Some(version), Some(release)) =
                (info.name, info.arch, info.version, info.release)
            else {
                return Err(malformed(
                    "no name, architecture, version or release".to_string(),
                ));
            };
            if !valid_name_component(&name)
                || !valid_name_component(&binary_arch)
                || !valid_version_component(&version)
                || !valid_version_component(&release)
            {
                return Err(malformed(
                    "a malformed name, architecture, version or release".to_string(),
                ));
            }
            // Debuginfo and debugsource publish to the separate
            // debug repository, not the target repository: they
            // are not part of the judged candidate set, and
            // excluding them before the download keeps their
            // payloads off the wire.
            if is_debug_binary(&name) {
                continue;
            }
            if binary_arch != arch && binary_arch != "noarch" {
                return Err(malformed(format!(
                    "the candidate architecture {binary_arch} is outside the cell architecture {arch} plus noarch"
                )));
            }
            if !seen.insert((name.clone(), binary_arch.clone())) {
                return Err(malformed(format!(
                    "the cell carries the candidate {name} {binary_arch} more than once"
                )));
            }
            if size.is_some_and(|size| size > MAX_CANDIDATE_RPM_BYTES) {
                return Err(GeectlError::new(
                    ErrorKind::ContentTooLarge,
                    format!(
                        "the candidate binary {filename:?} in {project}/{repository}/{arch} exceeds the {MAX_CANDIDATE_RPM_BYTES}-byte limit: the candidate side did not fully read"
                    ),
                ));
            }
            let epoch = info.epoch.map(|epoch| epoch.to_string());
            let evr = format_evr(epoch.as_deref(), &version, &release);
            for list in [
                &info.provides,
                &info.requires,
                &info.prerequires,
                &info.conflicts,
                &info.obsoletes,
            ] {
                for capability in list {
                    if !valid_capability_string(capability) {
                        return Err(malformed(format!("a malformed capability {capability:?}")));
                    }
                }
            }
            // The header read: the RPM streams to a temporary
            // file (a single binary can pass the transport's
            // in-memory body cap) and only its header is parsed.
            // The destination name is ours, never the server's
            // filename. The byte cap is enforced during the
            // stream, so an absent or understated listing size
            // cannot stream unbounded to disk; the listing size
            // check above only fails the read before the
            // download when it already proves the candidate too
            // large.
            let dest = dir.path().join(format!("candidate-{index}.rpm"));
            self.download_binary_to_file_capped(
                project,
                &package,
                repository,
                arch,
                &filename,
                &dest,
                MAX_CANDIDATE_RPM_BYTES,
            )
            .map_err(|err| {
                if err.kind() == ErrorKind::ContentTooLarge {
                    GeectlError::new(
                        ErrorKind::ContentTooLarge,
                        format!(
                            "the candidate binary {filename:?} in {project}/{repository}/{arch} exceeds the {MAX_CANDIDATE_RPM_BYTES}-byte limit: the candidate side did not fully read"
                        ),
                    )
                } else {
                    err
                }
            })?;
            let header = crate::rpm::read_rpm(&dest).map_err(|err| {
                if err.kind() == ErrorKind::InternalError {
                    err
                } else {
                    // A downloaded RPM is the server's output: a
                    // malformed one is a server error naming the
                    // file, not the caller's invalid input.
                    GeectlError::new(
                        ErrorKind::ServerError,
                        format!("{filename}: {}", err.context),
                    )
                }
            })?;
            std::fs::remove_file(&dest).map_err(|err| {
                GeectlError::new(
                    ErrorKind::InternalError,
                    format!("cannot delete the downloaded candidate binary {filename:?}: {err}"),
                )
            })?;
            // The header and the fileinfo read must name the
            // same binary: a disagreement means one of the two
            // reads does not describe the candidate.
            let header_evr = match (&header.version, &header.release) {
                (Some(version), Some(release)) => {
                    Some(format_evr(header.epoch.as_deref(), version, release))
                }
                _ => None,
            };
            if header.name != name
                || header.arch.as_deref() != Some(binary_arch.as_str())
                || header_evr.as_deref() != Some(evr.as_str())
            {
                return Err(malformed(format!(
                    "the RPM header names {} {:?} {:?} and the fileinfo names {name} {binary_arch} {evr}",
                    header.name, header.arch, header_evr
                )));
            }
            // Prerequires merge into requires, first occurrence
            // winning and output order preserved: the set-based
            // `dedup` below does both, so extending is the whole
            // merge — a membership scan of the growing vector
            // would be quadratic in the prerequire count.
            let mut requires = info.requires;
            requires.extend(info.prerequires);
            // The fileinfo paths and the header paths must be
            // the same set. An empty fileinfo file list beside a
            // non-empty header list is the signature of a server
            // ignoring `withfilelist=1`, and reads as the
            // disagreement it is, never as a file-less package.
            let fileinfo_paths: BTreeSet<&str> = info.filelist.iter().map(String::as_str).collect();
            if fileinfo_paths.len() != info.filelist.len() {
                return Err(malformed(
                    "the fileinfo file list carries a path more than once".to_string(),
                ));
            }
            for path in &info.filelist {
                if !valid_component(path) {
                    return Err(malformed(format!("a malformed file path {path:?}")));
                }
            }
            let mut files: Vec<RepoFile> = Vec::new();
            let mut file_index: HashMap<String, usize> = HashMap::new();
            for file in &header.files {
                if !valid_component(&file.path) {
                    return Err(malformed(format!(
                        "the RPM header carries a malformed file path {:?}",
                        file.path
                    )));
                }
                // The header read normalises ghosts the
                // installcheck way: a ghost directory loses the
                // ghost flag and compares as a plain directory,
                // a ghost file's link target is cleared.
                let merged = RepoFile {
                    path: file.path.clone(),
                    is_dir: Some(file.is_dir),
                    ghost: Some(file.flags & crate::rpm::FLAG_GHOST != 0),
                    digest: file.digest.clone(),
                    link_target: if file.is_symlink && !file.link_target.is_empty() {
                        Some(file.link_target.clone())
                    } else {
                        None
                    },
                    mode: Some(format!("{:o}", file.mode)),
                    owner: if file.owner.is_empty() {
                        None
                    } else {
                        Some(file.owner.clone())
                    },
                };
                merge_file(&mut files, &mut file_index, merged).map_err(malformed)?;
            }
            let header_paths: BTreeSet<&str> =
                files.iter().map(|file| file.path.as_str()).collect();
            if header_paths != fileinfo_paths {
                return Err(malformed(format!(
                    "the fileinfo file list carries {} paths and the RPM header carries {} paths, and they disagree",
                    fileinfo_paths.len(),
                    header_paths.len()
                )));
            }
            let source = match &header.source_rpm {
                Some(sourcerpm) => Some(parse_source_rpm(sourcerpm).map_err(|detail| {
                    GeectlError::new(
                        ErrorKind::ServerError,
                        format!(
                            "the candidate binary {filename:?} in {project}/{repository}/{arch} carries {detail} in its RPM header"
                        ),
                    )
                })?),
                None => None,
            };
            binaries.push(RepoBinary {
                name,
                arch: binary_arch,
                evr,
                source,
                provides: dedup(info.provides),
                requires: dedup(requires),
                conflicts: dedup(info.conflicts),
                obsoletes: dedup(info.obsoletes),
                files,
            });
        }
        if binaries.is_empty() {
            return Err(GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "the succeeded cell {project}/{repository}/{arch} carries no binary RPM: the candidate side did not fully read"
                ),
            ));
        }
        binaries.sort_by(|a, b| (&a.name, &a.arch, &a.evr).cmp(&(&b.name, &b.arch, &b.evr)));
        Ok(binaries)
    }

    /// The identity of the published repository snapshot of
    /// `repository` in `project` for `arch`: a cheap probe
    /// that walks the repository's paths and downloads and
    /// reads each serving rpmmd source's `repomd.xml` only,
    /// never the primary or filelists metadata it identifies.
    /// A consumer caches a snapshot index keyed by this
    /// identity and revalidates it with this probe; an
    /// identity change means the cached snapshot is stale.
    ///
    /// The identity is only ever returned whole: a reachable
    /// source that is unsupported, unreadable, malformed, or
    /// carries no verifiable primary/filelists checksum is an
    /// error, never a partial identity, and no reachable
    /// source is an error, never an empty identity that reads
    /// as proven. The probe reports the checksums `repomd.xml`
    /// states; it does not verify the metadata against them
    /// (that is [`ObsClient::target_repo_snapshot`]), so an
    /// identity alone never proves a snapshot's content.
    /// Requires credentials; the repomd downloads themselves
    /// send none, like every mirror download.
    pub fn repo_snapshot_identity(
        &self,
        project: &str,
        repository: &str,
        arch: &str,
    ) -> Result<RepoSnapshotIdentity, GeectlError> {
        validate_obs_names(&[
            ("project", project),
            ("repository", repository),
            ("arch", arch),
        ])?;
        let mut cache = TargetCache::default();
        self.repo_snapshot_identity_cached(&mut cache, project, repository, arch)
    }

    /// [`ObsClient::repo_snapshot_identity`] sharing `cache`
    /// across the cells of one candidate-only call: project
    /// metas and one repomd probe per distinct source URL,
    /// however many cells or downloads name it. The caller
    /// validated the names.
    fn repo_snapshot_identity_cached(
        &self,
        cache: &mut TargetCache,
        project: &str,
        repository: &str,
        arch: &str,
    ) -> Result<RepoSnapshotIdentity, GeectlError> {
        let sources = self.target_sources(cache, project, repository, arch)?;
        let mut identity_sources = Vec::new();
        for source in &sources {
            if !cache.probed.contains_key(&source.url) {
                let (_, revision, primary, filelists) =
                    self.read_repomd(&source.url, &source.node_project, &source.node_repository)?;
                cache.probed.insert(
                    source.url.clone(),
                    (
                        revision,
                        snapshot_checksum(
                            "primary",
                            &primary,
                            &source.node_project,
                            &source.node_repository,
                        )?,
                        snapshot_checksum(
                            "filelists",
                            &filelists,
                            &source.node_project,
                            &source.node_repository,
                        )?,
                    ),
                );
            }
            let (revision, primary_checksum, filelists_checksum) = &cache.probed[&source.url];
            identity_sources.push(RepoSnapshotSource {
                url: source.url.clone(),
                arch: source.arch.clone(),
                archfilter: source.archfilter.clone(),
                repomd_revision: revision.clone(),
                primary_checksum: primary_checksum.clone(),
                filelists_checksum: filelists_checksum.clone(),
            });
        }
        Ok(snapshot_identity(
            project,
            repository,
            arch,
            identity_sources,
        ))
    }

    /// The whole published repository snapshot of
    /// `repository` in `project` for `arch`, reusable without
    /// a candidate: the union of the published repodata of
    /// the rpmmd download-on-demand sources reachable through
    /// the repository's paths and downloads that serve `arch`,
    /// with the snapshot identity attached from the same
    /// repomd documents whose checksums this read verified.
    /// Every installable architecture row a serving source
    /// carries that its archfilter allows is kept (source
    /// `src`/`nosrc` rows excluded), multilib and duplicate
    /// name-and-architecture versions included; only an exact
    /// duplicate binary (the same pkgid in two sources, with
    /// identical metadata) is deduplicated, first source
    /// winning, and the same pkgid with differing metadata is
    /// an error. A download for another architecture
    /// contributes its `noarch` rows only. Primary and
    /// filelists are checksum-verified, parsed whole under
    /// caps, and joined by pkgid, so files carry their
    /// directory/ghost kind and no per-file digest, link
    /// target, mode, or owner.
    ///
    /// `complete` is that whole published repository, fully
    /// read. Binaries built in the project or an intermediate
    /// path repository but not published into the repodata
    /// are not in the published repository and are not
    /// enumerated. No reachable rpmmd source, an unsupported
    /// or unreadable reachable source, an empty published
    /// repository, and any incomplete read are errors: a
    /// returned snapshot is always `complete`, never partial.
    /// Requires credentials; the repodata downloads
    /// themselves send none, like every mirror download.
    pub fn target_repo_snapshot(
        &self,
        project: &str,
        repository: &str,
        arch: &str,
    ) -> Result<RepoSnapshot, GeectlError> {
        validate_obs_names(&[
            ("project", project),
            ("repository", repository),
            ("arch", arch),
        ])?;
        let mut cache = TargetCache::default();
        // Without a candidate there is no co-ownership to bound
        // a per-file identity read by, so a snapshot alone fills
        // no target file identity.
        let (snapshot, _coowners) =
            self.target_snapshot_cached(&mut cache, project, repository, arch)?;
        Ok(snapshot)
    }

    /// The whole published target repository for one cell,
    /// identity attached, sharing `cache` across the cells of
    /// one `merged_repo_cells` call: the union of the
    /// published repodata of the download-on-demand sources
    /// reachable through the repository's paths and downloads
    /// that serve the cell (breadth-first in path order).
    /// Every installable architecture row a serving source
    /// carries that its archfilter allows is kept (source
    /// `src`/`nosrc` rows excluded), multilib and duplicate
    /// name-and-architecture versions included; only an exact
    /// duplicate binary (the same pkgid in two sources, with
    /// identical metadata) is deduplicated, first source
    /// winning, and the same pkgid naming a different binary
    /// or differing metadata in two sources is an error. A
    /// download for another architecture contributes its
    /// `noarch` rows only, which count for every architecture.
    /// An archfilter-allowed source of an unsupported repotype
    /// is an error, never silently ignored beside a readable
    /// source, and no reachable rpmmd source — or an empty
    /// published union — is an error, never an empty target:
    /// the lookup did not establish the repository.
    fn target_snapshot_cached(
        &self,
        cache: &mut TargetCache,
        target_project: &str,
        repository: &str,
        arch: &str,
    ) -> Result<(RepoSnapshot, Vec<CoownerRef>), GeectlError> {
        let sources = self.target_sources(cache, target_project, repository, arch)?;
        // pkgid to the index in `binaries` of the binary it
        // first named: deduplication is on the exact binary
        // only, and a pkgid that names a different binary —
        // another identity, or the same identity with
        // different capability or file metadata — in a later
        // source is contradictory published metadata, not a
        // first-source guess that drops a conflict or file
        // row. The index keeps `seen` from holding a third
        // copy of every binary beside the source cache and
        // the output.
        let mut seen: BTreeMap<String, usize> = BTreeMap::new();
        let mut binaries: Vec<RepoBinary> = Vec::new();
        let mut coowners: Vec<CoownerRef> = Vec::new();
        let mut identity_sources = Vec::new();
        for source in &sources {
            if !cache.sources.contains_key(&source.url) {
                let read = self.read_repodata_source(
                    &source.url,
                    &source.node_project,
                    &source.node_repository,
                )?;
                cache.sources.insert(source.url.clone(), read);
            }
            let cached = &cache.sources[&source.url];
            identity_sources.push(RepoSnapshotSource {
                url: source.url.clone(),
                arch: source.arch.clone(),
                archfilter: source.archfilter.clone(),
                repomd_revision: cached.repomd_revision.clone(),
                primary_checksum: cached.primary_checksum.clone(),
                filelists_checksum: cached.filelists_checksum.clone(),
            });
            // A download naming the cell architecture (or no
            // architecture) serves its whole published
            // repository; a download for another architecture
            // still carries `noarch` rows, which count for
            // every architecture, and only those.
            let whole = source
                .arch
                .as_deref()
                .is_none_or(|download_arch| download_arch == arch);
            for source_binary in &cached.binaries {
                let binary = &source_binary.binary;
                // Source rows are not installable: their
                // provides must not satisfy installcheck, so
                // they never enter the target set, whatever
                // the download architecture or archfilter says.
                if binary.arch == "src" || binary.arch == "nosrc" {
                    continue;
                }
                if !whole && binary.arch != "noarch" {
                    continue;
                }
                if !archfilter_allows(source.archfilter.as_deref(), &binary.arch) {
                    continue;
                }
                match seen.get(&source_binary.pkgid) {
                    Some(&first) if binaries[first] != *binary => {
                        return Err(GeectlError::new(
                            ErrorKind::ServerError,
                            format!(
                                "the published target repository carries pkgid {:?} as both {} {} {} and {} {} {} with differing metadata: the union is contradictory",
                                source_binary.pkgid,
                                binaries[first].name,
                                binaries[first].arch,
                                binaries[first].evr,
                                binary.name,
                                binary.arch,
                                binary.evr
                            ),
                        ));
                    }
                    Some(_) => {}
                    None => {
                        seen.insert(source_binary.pkgid.clone(), binaries.len());
                        coowners.push(CoownerRef {
                            base: cached.base.clone(),
                            location: source_binary.location_href.clone(),
                            checksum_type: source_binary.checksum_type.clone(),
                            pkgid: source_binary.pkgid.clone(),
                            package_size: source_binary.package_size,
                        });
                        binaries.push(binary.clone());
                    }
                }
            }
        }
        if binaries.is_empty() {
            return Err(GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "the published target repository {target_project}/{repository} is empty: the target side did not fully read"
                ),
            ));
        }
        Ok((
            RepoSnapshot {
                identity: snapshot_identity(target_project, repository, arch, identity_sources),
                complete: true,
                binaries,
            },
            coowners,
        ))
    }

    /// Fill per-file identity for the target binaries co-owning
    /// a candidate path: plan the overlapping rows (usrmerge
    /// aliases included, refusing whole past the count cap),
    /// download each planned RPM whole from its source
    /// repository, verify it against the primary row's pkgid
    /// checksum, cross-check its header against the row, and
    /// merge the header's per-file identity in. Every bound
    /// refuses whole: past the count cap, a declared or
    /// streamed size past the per-binary or total byte cap, a
    /// location resolving outside its source repository, a
    /// pkgid that does not verify, or a header disagreeing with
    /// the row is an error, never a partial fill a judge would
    /// read as the whole co-owner set. Downloads send no
    /// credentials, like every mirror download.
    fn fill_coowner_identity(
        &self,
        candidate: &[RepoBinary],
        target: &mut [RepoBinary],
        coowners: &[CoownerRef],
    ) -> Result<(), GeectlError> {
        self.fill_coowner_identity_capped(
            candidate,
            target,
            coowners,
            MAX_COOWNER_IDENTITY_RPMS,
            MAX_COOWNER_RPM_BYTES,
            MAX_COOWNER_TOTAL_BYTES,
        )
    }

    fn fill_coowner_identity_capped(
        &self,
        candidate: &[RepoBinary],
        target: &mut [RepoBinary],
        coowners: &[CoownerRef],
        max_rpms: usize,
        max_rpm_bytes: u64,
        max_total_bytes: u64,
    ) -> Result<(), GeectlError> {
        let planned = coowning_survivors(candidate, target, max_rpms)
            .map_err(|detail| GeectlError::new(ErrorKind::ContentTooLarge, detail))?;
        if planned.is_empty() {
            return Ok(());
        }
        let dir = tempfile::tempdir().map_err(|err| {
            GeectlError::new(
                ErrorKind::InternalError,
                format!("cannot create a temporary directory for co-owner binaries: {err}"),
            )
        })?;
        let mut total_bytes: u64 = 0;
        for at in planned {
            let coowner = &coowners[at];
            let binary = &target[at];
            let (name, arch, evr) = (binary.name.clone(), binary.arch.clone(), binary.evr.clone());
            if let Some(size) = coowner.package_size
                && (size > max_rpm_bytes || total_bytes.saturating_add(size) > max_total_bytes)
            {
                return Err(GeectlError::new(
                    ErrorKind::ContentTooLarge,
                    format!(
                        "the co-owning target binary {name} {arch} {evr} declares {size} bytes, past the per-file identity read cap"
                    ),
                ));
            }
            let url = resolve_repodata_href(&coowner.base, &coowner.location).ok_or_else(|| {
                GeectlError::new(
                    ErrorKind::ServerError,
                    format!(
                        "the co-owning target binary {name} {arch} {evr} carries a location {:?} that does not resolve inside its source repository",
                        coowner.location
                    ),
                )
            })?;
            let dest = dir.path().join(format!("coowner-{at}.rpm"));
            let cap = max_rpm_bytes.min(max_total_bytes.saturating_sub(total_bytes));
            let downloaded = match self.download_mirror_to_file(&url, &dest, cap) {
                Ok(downloaded) => downloaded,
                Err(err) => {
                    let _ = std::fs::remove_file(&dest);
                    return Err(err);
                }
            };
            total_bytes = total_bytes.saturating_add(downloaded);
            verify_metadata_checksum(&dest, "co-owner RPM", &coowner.checksum_type, &coowner.pkgid)
                .map_err(|err| {
                    GeectlError::new(
                        err.kind(),
                        format!(
                            "the co-owning target binary {name} {arch} {evr} does not verify against its primary pkgid: {}",
                            err.context
                        ),
                    )
                })?;
            let header = crate::rpm::read_rpm(&dest).map_err(|err| {
                if err.kind() == ErrorKind::InternalError {
                    err
                } else {
                    GeectlError::new(
                        ErrorKind::ServerError,
                        format!("{name} {arch} {evr}: {}", err.context),
                    )
                }
            })?;
            let header_evr = match (&header.version, &header.release) {
                (Some(version), Some(release)) => {
                    Some(format_evr(header.epoch.as_deref(), version, release))
                }
                _ => None,
            };
            if header.name != name
                || header.arch.as_deref() != Some(arch.as_str())
                || header_evr.as_deref() != Some(evr.as_str())
            {
                return Err(GeectlError::new(
                    ErrorKind::ServerError,
                    format!(
                        "the co-owning target binary {name} {arch} {evr} carries an RPM header naming {} {:?} {:?}: the identity read does not describe the row",
                        header.name, header.arch, header_evr
                    ),
                ));
            }
            let binary = &mut target[at];
            let repodata_paths: BTreeSet<&str> =
                binary.files.iter().map(|file| file.path.as_str()).collect();
            let header_paths: BTreeSet<&str> =
                header.files.iter().map(|file| file.path.as_str()).collect();
            if header_paths != repodata_paths || header_paths.len() != header.files.len() {
                return Err(GeectlError::new(
                    ErrorKind::ServerError,
                    format!(
                        "the co-owning target binary {name} {arch} {evr} carries {} repodata file paths and {} RPM header file paths, and they disagree",
                        repodata_paths.len(),
                        header.files.len()
                    ),
                ));
            }
            let mut index: HashMap<String, usize> = binary
                .files
                .iter()
                .enumerate()
                .map(|(at, file)| (file.path.clone(), at))
                .collect();
            for file in &header.files {
                if !valid_component(&file.path) {
                    return Err(GeectlError::new(
                        ErrorKind::ServerError,
                        format!(
                            "the co-owning target binary {name} {arch} {evr} carries a malformed RPM header file path {:?}",
                            file.path
                        ),
                    ));
                }
                // The same normalisation the candidate header
                // read applies, so both sides of a co-owned
                // file compare in one spelling.
                let identity = RepoFile {
                    path: file.path.clone(),
                    is_dir: Some(file.is_dir),
                    ghost: Some(file.flags & crate::rpm::FLAG_GHOST != 0),
                    digest: file.digest.clone(),
                    link_target: if file.is_symlink && !file.link_target.is_empty() {
                        Some(file.link_target.clone())
                    } else {
                        None
                    },
                    mode: Some(format!("{:o}", file.mode)),
                    owner: if file.owner.is_empty() {
                        None
                    } else {
                        Some(file.owner.clone())
                    },
                };
                merge_coowner_header_file(&mut binary.files, &mut index, identity).map_err(|detail| {
                    GeectlError::new(
                        ErrorKind::ServerError,
                        format!(
                            "the co-owning target binary {name} {arch} {evr} carries contradictory file identity: {detail}"
                        ),
                    )
                })?;
            }
            std::fs::remove_file(&dest).map_err(|err| {
                GeectlError::new(
                    ErrorKind::InternalError,
                    format!("cannot delete the downloaded co-owner binary {name}: {err}"),
                )
            })?;
        }
        Ok(())
    }

    /// The serving download-on-demand sources of one target
    /// repository: breadth-first through its paths and
    /// downloads in path order, sharing the project-meta
    /// cache. A malformed archfilter is an error, never a
    /// filter that reads as excluding the cell; a source
    /// filtered to other architectures (and not serving
    /// `noarch`) does not serve the cell and is not part of
    /// its published repository; an archfilter-allowed source
    /// of an unsupported repotype is an error, never silently
    /// ignored beside a readable source. No reachable rpmmd
    /// source is an error, never an empty source list: the
    /// lookup did not establish the repository.
    fn target_sources(
        &self,
        cache: &mut TargetCache,
        target_project: &str,
        repository: &str,
        arch: &str,
    ) -> Result<Vec<TargetSource>, GeectlError> {
        let mut queue: VecDeque<(String, String)> =
            VecDeque::from([(target_project.to_string(), repository.to_string())]);
        let mut visited: BTreeSet<(String, String)> =
            BTreeSet::from([(target_project.to_string(), repository.to_string())]);
        let mut explored = 0usize;
        let mut sources: Vec<TargetSource> = Vec::new();
        while let Some((node_project, node_repository)) = queue.pop_front() {
            explored += 1;
            if explored > MAX_PUBLISHED_VERSION_REPOSITORIES {
                return Err(GeectlError::new(
                    ErrorKind::ServerError,
                    format!(
                        "the repository paths of {target_project}/{repository} resolve through more than {MAX_PUBLISHED_VERSION_REPOSITORIES} repositories"
                    ),
                ));
            }
            let is_start = node_project == target_project && node_repository == repository;
            if !cache.metas.contains_key(&node_project) {
                let meta = self.project_meta(&node_project)?;
                cache.metas.insert(node_project.clone(), meta);
            }
            let meta = &cache.metas[&node_project];
            if meta
                .repositories
                .iter()
                .filter(|repo| repo.name == node_repository)
                .count()
                > 1
            {
                return Err(GeectlError::new(
                    ErrorKind::ServerError,
                    format!(
                        "project {node_project} defines repository {node_repository} more than once"
                    ),
                ));
            }
            let Some(repo) = meta
                .repositories
                .iter()
                .find(|repo| repo.name == node_repository)
            else {
                return Err(GeectlError::new(
                    if is_start {
                        ErrorKind::InvalidInput
                    } else {
                        ErrorKind::ServerError
                    },
                    format!(
                        "repository {node_repository} is not defined in project {node_project}"
                    ),
                ));
            };
            // The downloads and paths are read out before the
            // source reads borrow the cache mutably.
            let downloads = repo.downloads.clone();
            let paths = repo.paths.clone();
            for download in &downloads {
                if download
                    .archfilter
                    .as_deref()
                    .is_some_and(archfilter_malformed)
                {
                    return Err(GeectlError::new(
                        ErrorKind::ServerError,
                        format!(
                            "the download-on-demand source of {node_project}/{node_repository} carries a malformed archfilter"
                        ),
                    ));
                }
                // The archfilter decides whether the source
                // serves this cell: a source filtered to other
                // architectures (and not serving `noarch`) is not
                // part of this cell's published repository. It
                // also gates each row in the snapshot union, as
                // in `published_version`: a negated architecture
                // (e.g. `x86_64,-noarch`) excludes that
                // architecture's rows even from a serving
                // source, while allowed multilib rows are
                // retained.
                if !archfilter_allows(download.archfilter.as_deref(), arch)
                    && !archfilter_allows(download.archfilter.as_deref(), "noarch")
                {
                    continue;
                }
                if let Some(repotype) = download
                    .repotype
                    .as_deref()
                    .filter(|repotype| *repotype != "rpmmd")
                {
                    return Err(GeectlError::new(
                        ErrorKind::ServerError,
                        format!(
                            "the download-on-demand source of {node_project}/{node_repository} is a {repotype} repository, which the merged-repo read cannot scan, so the published target repository was not established"
                        ),
                    ));
                }
                sources.push(TargetSource {
                    node_project: node_project.clone(),
                    node_repository: node_repository.clone(),
                    url: download.url.clone(),
                    arch: download.arch.clone(),
                    archfilter: download.archfilter.clone(),
                });
            }
            for path in paths {
                if visited.insert(path.clone()) {
                    queue.push_back(path);
                }
            }
        }
        if sources.is_empty() {
            return Err(GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "no published repodata is reachable through the paths and downloads of {target_project}/{repository}: the published target repository was not established"
                ),
            ));
        }
        Ok(sources)
    }

    /// One download-on-demand source's `repomd.xml` whole:
    /// the repository base URL, the document revision, and
    /// the primary and filelists entries it names. A source
    /// whose repomd names no primary or no filelists entry is
    /// an error: unverified or file-less metadata never
    /// answers the snapshot or its identity. The download is
    /// a mirror download: no credentials, the mirror redirect
    /// guard, and a byte cap.
    fn read_repomd(
        &self,
        base_url: &str,
        project: &str,
        repository: &str,
    ) -> Result<(String, Option<String>, RepomdEntry, RepomdEntry), GeectlError> {
        if !crate::http::valid_mirror_url(base_url) {
            return Err(GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "the download-on-demand source of {project}/{repository} carries an unusable download URL: {}",
                    crate::url::sanitize_url_for_error(base_url)
                ),
            ));
        }
        let base = format!("{}/", base_url.trim_end_matches('/'));
        let dir = tempfile::tempdir().map_err(|err| {
            GeectlError::new(
                ErrorKind::InternalError,
                format!("cannot create a temporary directory for repository metadata: {err}"),
            )
        })?;
        let repomd_path = dir.path().join("repomd.xml");
        self.download_mirror_to_file(
            &format!("{base}repodata/repomd.xml"),
            &repomd_path,
            MAX_REPOMD_BYTES,
        )?;
        let repomd = std::fs::read_to_string(&repomd_path).map_err(|err| {
            GeectlError::new(
                ErrorKind::ServerError,
                format!("cannot read the downloaded repomd.xml of {project}/{repository}: {err}"),
            )
        })?;
        let mut document =
            parse_repomd(&repomd, &["primary", "filelists"]).ok_or_else(|| {
                GeectlError::new(
                    ErrorKind::ServerError,
                    format!(
                        "unexpected repository metadata for {project}/{repository}: repomd.xml is malformed"
                    ),
                )
            })?;
        let mut named = Vec::new();
        for label in ["primary", "filelists"] {
            let entry = document.entries.remove(label).ok_or_else(|| {
                GeectlError::new(
                    ErrorKind::ServerError,
                    format!(
                        "unexpected repository metadata for {project}/{repository}: repomd.xml names no checksum-verified {label} metadata"
                    ),
                )
            })?;
            // The identity checksums are judged here, at the
            // one repomd read both the probe and the snapshot
            // share: unverifiable metadata gets no identity.
            snapshot_checksum(label, &entry, project, repository)?;
            named.push(entry);
        }
        let filelists = named.pop().expect("filelists entry read");
        let primary = named.pop().expect("primary entry read");
        Ok((base, document.revision, primary, filelists))
    }

    /// One download-on-demand source whole: its `repomd.xml`,
    /// then the primary and filelists metadata it names (both
    /// checksum-verified), parsed whole and joined by pkgid,
    /// with the repomd identity material beside the binaries.
    /// The downloads are mirror downloads: no credentials, the
    /// mirror redirect guard, and a byte cap.
    fn read_repodata_source(
        &self,
        base_url: &str,
        project: &str,
        repository: &str,
    ) -> Result<CachedSource, GeectlError> {
        let (base, repomd_revision, primary_entry, filelists_entry) =
            self.read_repomd(base_url, project, repository)?;
        let primary_checksum = snapshot_checksum("primary", &primary_entry, project, repository)?;
        let filelists_checksum =
            snapshot_checksum("filelists", &filelists_entry, project, repository)?;
        let dir = tempfile::tempdir().map_err(|err| {
            GeectlError::new(
                ErrorKind::InternalError,
                format!("cannot create a temporary directory for repository metadata: {err}"),
            )
        })?;
        let wanted = [
            ("primary", MAX_PRIMARY_BYTES, primary_entry),
            ("filelists", MAX_FILELISTS_BYTES, filelists_entry),
        ];
        let mut downloaded = Vec::new();
        for (label, cap, entry) in wanted {
            if entry.size.is_some_and(|size| size > cap) {
                return Err(GeectlError::new(
                    ErrorKind::ContentTooLarge,
                    format!(
                        "the {label} metadata of {project}/{repository} exceeds the {cap}-byte limit"
                    ),
                ));
            }
            let url = resolve_repodata_href(&base, &entry.href).ok_or_else(|| {
                GeectlError::new(
                    ErrorKind::ServerError,
                    format!(
                        "unexpected repository metadata for {project}/{repository}: the {label} location {:?} does not resolve inside the repository",
                        entry.href
                    ),
                )
            })?;
            let path = dir.path().join(label);
            self.download_mirror_to_file(&url, &path, cap)?;
            let (checksum_type, expected) = &entry.checksum;
            verify_metadata_checksum(&path, label, checksum_type, expected).map_err(|err| {
                GeectlError::new(
                    err.kind(),
                    format!(
                        "the {label} metadata of {project}/{repository} does not verify: {}",
                        err.context
                    ),
                )
            })?;
            downloaded.push((label, entry.href, path));
        }
        let mut primary = None;
        let mut filelists = None;
        for (label, href, path) in downloaded {
            let file = std::fs::File::open(&path).map_err(|err| {
                GeectlError::new(
                    ErrorKind::InternalError,
                    format!("cannot open the downloaded {label} metadata: {err}"),
                )
            })?;
            if label == "primary" {
                primary = Some(parse_primary_full(file, &href, project, repository)?);
            } else {
                filelists = Some(parse_filelists(file, &href, project, repository)?);
            }
        }
        Ok(CachedSource {
            base,
            repomd_revision,
            primary_checksum,
            filelists_checksum,
            binaries: join_repodata(
                primary.expect("primary downloaded"),
                filelists.expect("filelists downloaded"),
                project,
                repository,
            )?,
        })
    }
}

/// Whether a binary name is a debuginfo or debugsource binary:
/// the `-debuginfo`/`-debugsource` subpackages (and their
/// `-32bit` forms) that publish to the separate debug
/// repository rather than the target repository. The published
/// target repodata carries no such rows, so the judged
/// candidate set excludes them to match the published set.
fn is_debug_binary(name: &str) -> bool {
    ["-debuginfo", "-debugsource"].iter().any(|suffix| {
        name.ends_with(suffix)
            || name
                .strip_suffix("-32bit")
                .is_some_and(|base| base.ends_with(suffix))
    })
}

/// A capability list with duplicates dropped, first occurrence
/// kept.
fn dedup(list: Vec<String>) -> Vec<String> {
    let mut seen: BTreeSet<String> = BTreeSet::new();
    list.into_iter()
        .filter(|entry| seen.insert(entry.clone()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::obs::test_support::FakeHttp;
    use crate::obs::test_support::basic_credentials;

    fn primary_fixture() -> String {
        concat!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>",
            "<metadata xmlns=\"http://linux.duke.edu/metadata/common\" xmlns:rpm=\"http://linux.duke.edu/metadata/rpm\" packages=\"3\">",
            "<package type=\"rpm\"><name>bash</name><arch>x86_64</arch>",
            "<version epoch=\"0\" ver=\"5.3.20\" rel=\"11.1\"/>",
            "<checksum type=\"sha256\" pkgid=\"YES\">aaa</checksum>",
            "<location href=\"x86_64/bash-5.3.20-11.1.x86_64.rpm\"/>",
            "<format><rpm:sourcerpm>bash-5.3.20-11.1.src.rpm</rpm:sourcerpm>",
            "<rpm:provides><rpm:entry name=\"bash\" flags=\"EQ\" epoch=\"0\" ver=\"5.3.20\" rel=\"11.1\"/><rpm:entry name=\"/bin/bash\"/></rpm:provides>",
            "<rpm:requires><rpm:entry name=\"libc.so.6()(64bit)\"/><rpm:entry name=\"rpmlib(FileDigests)\" flags=\"LE\" epoch=\"0\" ver=\"4.6.0\" rel=\"1\"/></rpm:requires>",
            "<rpm:conflicts><rpm:entry name=\"oldbash\" flags=\"LT\" epoch=\"1\" ver=\"2.0\" rel=\"1\"/></rpm:conflicts>",
            "<rpm:obsoletes><rpm:entry name=\"bash2\"/></rpm:obsoletes>",
            "<file>/bin/bash</file><file type=\"dir\">/etc/bash_completion.d</file>",
            "</format></package>",
            "<package type=\"rpm\"><name>bash-doc</name><arch>noarch</arch>",
            "<version epoch=\"2\" ver=\"5.3.20\" rel=\"11.1\"/>",
            "<checksum type=\"sha256\" pkgid=\"YES\">bbb</checksum>",
            "<location href=\"noarch/bash-doc-5.3.20-11.1.noarch.rpm\"/>",
            "<format><rpm:requires><rpm:entry name=\"bash\" flags=\"GE\" epoch=\"0\" ver=\"5.0\"/></rpm:requires></format></package>",
            "<package type=\"rpm\"><name>bash</name><arch>i586</arch>",
            "<version epoch=\"0\" ver=\"5.3.20\" rel=\"11.1\"/>",
            "<checksum type=\"sha256\" pkgid=\"YES\">ccc</checksum>",
            "<location href=\"i586/bash-5.3.20-11.1.i586.rpm\"/>",
            "<format/></package>",
            "</metadata>"
        )
        .to_string()
    }

    fn filelists_fixture() -> String {
        concat!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>",
            "<filelists xmlns=\"http://linux.duke.edu/metadata/filelists\" packages=\"3\">",
            "<package pkgid=\"aaa\" name=\"bash\" arch=\"x86_64\"><version epoch=\"0\" ver=\"5.3.20\" rel=\"11.1\"/>",
            "<file>/bin/bash</file><file type=\"dir\">/etc/bash_completion.d</file>",
            "<file type=\"ghost\">/run/bash.pid</file><file>/etc/bash.bashrc</file></package>",
            "<package pkgid=\"bbb\" name=\"bash-doc\" arch=\"noarch\"><version epoch=\"2\" ver=\"5.3.20\" rel=\"11.1\"/>",
            "<file>/usr/share/doc/packages/bash</file></package>",
            "<package pkgid=\"ccc\" name=\"bash\" arch=\"i586\"><version epoch=\"0\" ver=\"5.3.20\" rel=\"11.1\"/>",
            "<file>/bin/bash</file></package>",
            "</filelists>"
        )
        .to_string()
    }

    fn parse_primary(xml: &str) -> Result<Vec<PrimaryPackage>, GeectlError> {
        parse_primary_full(
            std::io::Cursor::new(xml.as_bytes().to_vec()),
            "repodata/x-primary.xml",
            "openSUSE:Tumbleweed",
            "dod",
        )
    }

    fn parse_lists(xml: &str) -> Result<Vec<FilelistsPackage>, GeectlError> {
        parse_filelists(
            std::io::Cursor::new(xml.as_bytes().to_vec()),
            "repodata/x-filelists.xml",
            "openSUSE:Tumbleweed",
            "dod",
        )
    }

    #[test]
    fn format_capability_spells_the_fileinfo_form() {
        assert_eq!(
            format_capability("bash", None, None, None, None).unwrap(),
            "bash"
        );
        assert_eq!(
            format_capability("bash", Some("EQ"), Some("0"), Some("5.3"), Some("11.1")).unwrap(),
            "bash = 5.3-11.1"
        );
        assert_eq!(
            format_capability("bash", Some("LT"), Some("1"), Some("2.0"), Some("1")).unwrap(),
            "bash < 1:2.0-1"
        );
        assert_eq!(
            format_capability("bash", Some("GE"), None, Some("5.0"), None).unwrap(),
            "bash >= 5.0"
        );
        assert_eq!(
            format_capability("bash", Some("LE"), Some("0"), Some("4.6.0"), Some("1")).unwrap(),
            "bash <= 4.6.0-1"
        );
        assert_eq!(
            format_capability("bash", Some("GT"), Some("00"), Some("1"), Some("1")).unwrap(),
            "bash > 1-1"
        );
        // Flags and version must agree; an unknown flag is
        // malformed, never a guessed operator.
        assert!(format_capability("", None, None, None, None).is_err());
        assert!(format_capability("bash", Some("EQ"), None, None, None).is_err());
        assert!(format_capability("bash", None, None, Some("1"), None).is_err());
        assert!(format_capability("bash", Some("NE"), None, Some("1"), None).is_err());
        assert!(format_capability("bash", Some("EQ"), Some("x"), Some("1"), None).is_err());
        // Whitespace or an operator spelling in a version or
        // release component would make the spelling
        // ambiguous; hyphens and colons inside the component
        // are real primary metadata (see `valid_evr_string`)
        // and rejoin into exactly the reported EVR.
        assert!(format_capability("bash", Some("EQ"), None, Some("1 2"), None).is_err());
        assert!(format_capability("bash", Some("EQ"), None, Some("1"), Some("1 2")).is_err());
        assert!(format_capability("bash", Some("EQ"), None, Some(">=1"), None).is_err());
        assert_eq!(
            format_capability(
                "pkgconfig(libfec)",
                Some("EQ"),
                Some("0"),
                Some("3.0.0"),
                Some("git-8b843ea-dirty"),
            )
            .unwrap(),
            "pkgconfig(libfec) = 3.0.0-git-8b843ea-dirty"
        );
        assert_eq!(
            format_capability(
                "kernel-uname-r",
                Some("EQ"),
                Some("0"),
                Some("7.3.10"),
                Some("1-default"),
            )
            .unwrap(),
            "kernel-uname-r = 7.3.10-1-default"
        );
        assert_eq!(
            format_capability(
                "pattern-icon()",
                Some("EQ"),
                Some("0"),
                Some("pattern"),
                Some("basis-addon"),
            )
            .unwrap(),
            "pattern-icon() = pattern-basis-addon"
        );
        // A colon in the version component and an empty
        // release attribute: the empty release is absent,
        // never a trailing hyphen.
        assert_eq!(
            format_capability(
                "pkgconfig(ftgl)",
                Some("EQ"),
                Some("2"),
                Some("4:0"),
                Some(""),
            )
            .unwrap(),
            "pkgconfig(ftgl) = 2:4:0"
        );
        // The fileinfo spelling of the same shapes validates
        // as one capability string.
        for capability in [
            "pkgconfig(libfec) = 3.0.0-git-8b843ea-dirty",
            "kernel-uname-r = 7.3.10-1-default",
            "pkgconfig(ftgl) = 2:4:0",
        ] {
            assert!(valid_capability_string(capability), "{capability}");
        }
        assert!(!valid_capability_string("bash = >=1"));
        assert!(!valid_capability_string("bash = 1 2"));
        // A rich-dependency name carries spaces legitimately.
        assert_eq!(
            format_capability("(bash or zsh)", None, None, None, None).unwrap(),
            "(bash or zsh)"
        );
        // Whitespace or an operator outside a parenthesised
        // rich-dependency expression makes the spelling
        // ambiguous: a judge parsing `name [operator EVR]`
        // would read a different capability.
        assert!(format_capability("foo bar", None, None, None, None).is_err());
        assert!(format_capability("foo = 1", None, None, None, None).is_err());
        assert!(format_capability("foo=1", None, None, None, None).is_err());
        assert!(format_capability("foo<2", Some("EQ"), None, Some("1"), None).is_err());
        assert!(format_capability("perl(Foo Bar)", None, None, None, None).is_err());
        assert!(format_capability("(bash or zsh", None, None, None, None).is_err());
        // Parenthesised non-rich names, sonames, and file names
        // stay valid, as does a rich expression carrying
        // operators inside the parentheses.
        assert_eq!(
            format_capability("perl(Foo::Bar)", None, None, None, None).unwrap(),
            "perl(Foo::Bar)"
        );
        // A parenthesised qualifier may carry an operator
        // spelling inside the parentheses: real Tumbleweed
        // primary metadata provides `font(:lang=aa)`, and the
        // parentheses delimit it, so the emitted string still
        // parses as that one capability. An operator at depth
        // zero, before or after a parenthesised part, stays
        // malformed.
        assert_eq!(
            format_capability("font(:lang=aa)", None, None, None, None).unwrap(),
            "font(:lang=aa)"
        );
        assert_eq!(
            format_capability("font(:lang=aa)", Some("EQ"), None, Some("1"), None).unwrap(),
            "font(:lang=aa) = 1"
        );
        assert!(valid_capability_string("font(:lang=aa)"));
        assert!(valid_capability_string("font(:lang=aa) = 1"));
        assert!(!valid_capability_string("font(:lang=aa)=1"));
        assert!(format_capability("foo(bar)=1", None, None, None, None).is_err());
        assert!(format_capability("foo(bar>=1)baz<2", None, None, None, None).is_err());
        // Unbalanced plain-name parentheses are real
        // Tumbleweed primary metadata, in both directions:
        // firmware and locale provides fragments. The name
        // stays one token, so it parses as that capability;
        // an operator after an unbalanced close is still at
        // depth zero and stays malformed.
        for name in [
            "4-compute-module.txt)",
            "400.txt)",
            "de)",
            "fr;fr-ca)",
            "firmware(brcm/brcmfmac43241b4-sdio.Intel",
            "locale(texlive-asternote-doc:en",
        ] {
            assert_eq!(
                format_capability(name, None, None, None, None).unwrap(),
                name
            );
            assert!(valid_capability_string(name));
            assert!(valid_capability_string(&format!("{name} = 1")));
        }
        assert!(format_capability("4-compute-module.txt)=1", None, None, None, None).is_err());
        assert!(!valid_capability_string("4-compute-module.txt)=1"));
        assert!(format_capability("firmware(brcm/foo bar", None, None, None, None).is_err());
        assert!(format_capability("4-compute module.txt)", None, None, None, None).is_err());
        assert!(format_capability("(bash or zsh))", None, None, None, None).is_err());
        assert!(format_capability("(bash)foo", None, None, None, None).is_err());
        // The operator gate uses signed depth: a fragment
        // that closes before it opens does not reopen a
        // qualifier, so an operator after the reopening
        // parenthesis is still at depth zero and refused.
        // Real fragments are one-direction (only closes or
        // only opens, as above) and stay accepted.
        for name in ["a)(=1", "foo)bar(=1", "))foo((=1"] {
            assert!(
                format_capability(name, None, None, None, None).is_err(),
                "{name}"
            );
            assert!(!valid_capability_string(name), "{name}");
        }
        // An operator inside a genuinely opened, never-closed
        // qualifier is accepted deliberately: it is the
        // `font(:lang=aa)` shape minus the closing
        // parenthesis, the same one-direction fragment class
        // as `firmware(brcm/...`, and signed depth is
        // positive at the operator, so the name stays one
        // unambiguous token.
        for name in ["foo(bar=1", "foo(bar(baz=1)", "a)((=1", ")"] {
            assert_eq!(
                format_capability(name, None, None, None, None).unwrap(),
                name
            );
            assert!(valid_capability_string(name), "{name}");
        }
        assert_eq!(
            format_capability("libc.so.6()(64bit)", None, None, None, None).unwrap(),
            "libc.so.6()(64bit)"
        );
        assert_eq!(
            format_capability("/bin/bash", None, None, None, None).unwrap(),
            "/bin/bash"
        );
        assert_eq!(
            format_capability("(foo >= 1.0 or bar)", None, None, None, None).unwrap(),
            "(foo >= 1.0 or bar)"
        );
    }

    #[test]
    fn primary_provides_carry_unbalanced_parenthesis_names() {
        // The unbalanced-parenthesis provides real primary
        // metadata carries, in both directions, survive the
        // primary parse instead of failing the whole
        // snapshot.
        let xml = primary_fixture().replace(
            "<rpm:entry name=\"/bin/bash\"/>",
            concat!(
                "<rpm:entry name=\"4-compute-module.txt)\"/>",
                "<rpm:entry name=\"firmware(brcm/brcmfmac43241b4-sdio.Intel\"/>",
            ),
        );
        let packages = parse_primary(&xml).unwrap();
        assert_eq!(
            packages[0].binary.provides,
            vec![
                "bash = 5.3.20-11.1",
                "4-compute-module.txt)",
                "firmware(brcm/brcmfmac43241b4-sdio.Intel",
            ]
        );
    }

    #[test]
    fn primary_provides_carry_hyphenated_capability_evrs() {
        // The capability EVRs real primary metadata carries
        // whose version/release components hold hyphens or a
        // colon, and the empty-release spelling, survive the
        // primary parse instead of failing the whole
        // snapshot.
        let xml = primary_fixture().replace(
            "<rpm:entry name=\"/bin/bash\"/>",
            concat!(
                "<rpm:entry name=\"pkgconfig(libfec)\" flags=\"EQ\" epoch=\"0\" ver=\"3.0.0\" rel=\"git-8b843ea-dirty\"/>",
                "<rpm:entry name=\"kernel-uname-r\" flags=\"EQ\" epoch=\"0\" ver=\"7.3.10\" rel=\"1-default\"/>",
                "<rpm:entry name=\"pkgconfig(ftgl)\" flags=\"EQ\" epoch=\"2\" ver=\"4:0\" rel=\"\"/>",
            ),
        );
        let packages = parse_primary(&xml).unwrap();
        assert_eq!(
            packages[0].binary.provides,
            vec![
                "bash = 5.3.20-11.1",
                "pkgconfig(libfec) = 3.0.0-git-8b843ea-dirty",
                "kernel-uname-r = 7.3.10-1-default",
                "pkgconfig(ftgl) = 2:4:0",
            ]
        );
    }

    #[test]
    fn primary_and_filelists_join_by_pkgid() {
        let binaries = join_repodata(
            parse_primary(&primary_fixture()).unwrap(),
            parse_lists(&filelists_fixture()).unwrap(),
            "openSUSE:Tumbleweed",
            "dod",
        )
        .unwrap();
        assert_eq!(binaries.len(), 3);
        assert_eq!(binaries[0].pkgid, "aaa");
        let bash = &binaries[0].binary;
        assert_eq!(bash.name, "bash");
        assert_eq!(bash.arch, "x86_64");
        assert_eq!(bash.evr, "5.3.20-11.1");
        assert_eq!(bash.provides, vec!["bash = 5.3.20-11.1", "/bin/bash"]);
        assert_eq!(
            bash.requires,
            vec!["libc.so.6()(64bit)", "rpmlib(FileDigests) <= 4.6.0-1"]
        );
        assert_eq!(bash.conflicts, vec!["oldbash < 1:2.0-1"]);
        assert_eq!(bash.obsoletes, vec!["bash2"]);
        // Primary files and filelists files union by path, with
        // the directory/ghost kinds filelists reports.
        let files: Vec<(&str, Option<bool>, Option<bool>)> = bash
            .files
            .iter()
            .map(|file| (file.path.as_str(), file.is_dir, file.ghost))
            .collect();
        assert_eq!(
            files,
            vec![
                ("/bin/bash", Some(false), Some(false)),
                ("/etc/bash_completion.d", Some(true), Some(false)),
                ("/run/bash.pid", Some(false), Some(true)),
                ("/etc/bash.bashrc", Some(false), Some(false)),
            ]
        );
        assert!(bash.files.iter().all(|file| file.digest.is_none()
            && file.link_target.is_none()
            && file.mode.is_none()
            && file.owner.is_none()));
        assert_eq!(binaries[1].binary.evr, "2:5.3.20-11.1");
        assert_eq!(binaries[1].binary.requires, vec!["bash >= 5.0"]);
        // The sourcerpm the primary row carries is the binary's
        // source identity; a row carrying none has none, never a
        // name guessed from the binary name.
        assert_eq!(
            bash.source,
            Some(RepoSource {
                name: "bash".to_string(),
                version: "5.3.20".to_string(),
                release: "11.1".to_string(),
            })
        );
        assert_eq!(binaries[1].binary.source, None);
        assert_eq!(binaries[2].binary.source, None);
    }

    #[test]
    fn sourcerpm_source_identity_shapes() {
        let source_of = |sourcerpm: &str| {
            let xml = primary_fixture().replace("bash-5.3.20-11.1.src.rpm", sourcerpm);
            parse_primary(&xml).map(|rows| rows[0].binary.source.clone())
        };
        // A hyphenated source name whose version and release
        // differ from the binary's (a subpackage %version
        // override): only the final two hyphen segments are the
        // source version and release.
        assert_eq!(
            source_of("my-hyphenated-source-9.9-2.3.src.rpm").unwrap(),
            Some(RepoSource {
                name: "my-hyphenated-source".to_string(),
                version: "9.9".to_string(),
                release: "2.3".to_string(),
            })
        );
        // The nosrc spelling carries the same identity.
        assert_eq!(
            source_of("bash-5.3.20-11.1.nosrc.rpm").unwrap(),
            Some(RepoSource {
                name: "bash".to_string(),
                version: "5.3.20".to_string(),
                release: "11.1".to_string(),
            })
        );
        // A row with no sourcerpm element has no source
        // identity.
        let xml = primary_fixture().replace(
            "<rpm:sourcerpm>bash-5.3.20-11.1.src.rpm</rpm:sourcerpm>",
            "",
        );
        assert_eq!(parse_primary(&xml).unwrap()[0].binary.source, None);
        // A present but malformed sourcerpm is malformed
        // metadata, never a guessed source name: no source
        // suffix, a missing segment, an empty segment, a name
        // or version carrying whitespace, a path separator, or
        // an epoch colon.
        for malformed in [
            "bash-5.3.20-11.1.rpm",
            "bash-5.3.20-11.1.src",
            ".src.rpm",
            "bash-5.3.src.rpm",
            "bash--11.1.src.rpm",
            "bash-5.3.20-.src.rpm",
            "-5.3.20-11.1.src.rpm",
            "bash doc-5.3.20-11.1.src.rpm",
            "foo/bar-5.3.20-11.1.src.rpm",
            "bash-1:5.3.20-11.1.src.rpm",
            "bash-5.3.20-11.1.src.rpm/extra",
        ] {
            assert!(
                source_of(malformed).is_err(),
                "malformed sourcerpm {malformed:?} must be an error"
            );
        }
        // An empty element, an empty text, and a second
        // sourcerpm element are malformed the same way.
        for xml in [
            primary_fixture().replace(
                "<rpm:sourcerpm>bash-5.3.20-11.1.src.rpm</rpm:sourcerpm>",
                "<rpm:sourcerpm/>",
            ),
            primary_fixture().replace(
                "<rpm:sourcerpm>bash-5.3.20-11.1.src.rpm</rpm:sourcerpm>",
                "<rpm:sourcerpm></rpm:sourcerpm>",
            ),
            primary_fixture().replace(
                "</rpm:sourcerpm>",
                "</rpm:sourcerpm><rpm:sourcerpm>other-1-1.src.rpm</rpm:sourcerpm>",
            ),
        ] {
            assert!(parse_primary(&xml).is_err());
        }
    }

    #[test]
    fn incomplete_or_contradictory_join_is_an_error() {
        let primary = || parse_primary(&primary_fixture()).unwrap();
        // A primary row without a filelists row.
        let lists = filelists_fixture().replace(
            "<package pkgid=\"ccc\" name=\"bash\" arch=\"i586\"><version epoch=\"0\" ver=\"5.3.20\" rel=\"11.1\"/><file>/bin/bash</file></package>",
            "",
        );
        let lists = lists.replace("packages=\"3\"", "packages=\"2\"");
        let err = join_repodata(primary(), parse_lists(&lists).unwrap(), "p", "r").unwrap_err();
        assert!(
            err.context.contains("join is incomplete"),
            "{}",
            err.context
        );
        // A filelists row with no primary row.
        let lists = filelists_fixture().replace("pkgid=\"ccc\"", "pkgid=\"ddd\"");
        assert!(join_repodata(primary(), parse_lists(&lists).unwrap(), "p", "r").is_err());
        // A filelists row naming another package.
        let lists = filelists_fixture().replace("name=\"bash-doc\"", "name=\"other\"");
        assert!(join_repodata(primary(), parse_lists(&lists).unwrap(), "p", "r").is_err());
        // A filelists row at another EVR.
        let lists = filelists_fixture().replace(
            "<package pkgid=\"bbb\" name=\"bash-doc\" arch=\"noarch\"><version epoch=\"2\" ver=\"5.3.20\" rel=\"11.1\"/>",
            "<package pkgid=\"bbb\" name=\"bash-doc\" arch=\"noarch\"><version epoch=\"2\" ver=\"5.3.21\" rel=\"11.1\"/>",
        );
        assert!(join_repodata(primary(), parse_lists(&lists).unwrap(), "p", "r").is_err());
        // A duplicated pkgid on either side.
        let lists = filelists_fixture().replace("pkgid=\"ccc\"", "pkgid=\"aaa\"");
        assert!(join_repodata(primary(), parse_lists(&lists).unwrap(), "p", "r").is_err());
        let dup_primary = primary_fixture().replace(">ccc</checksum>", ">aaa</checksum>");
        assert!(
            join_repodata(
                parse_primary(&dup_primary).unwrap(),
                parse_lists(&filelists_fixture()).unwrap(),
                "p",
                "r"
            )
            .is_err()
        );
        // A file reported as a directory on one side and a
        // plain file on the other.
        let lists = filelists_fixture().replace(
            "<file type=\"dir\">/etc/bash_completion.d</file>",
            "<file>/etc/bash_completion.d</file>",
        );
        assert!(join_repodata(primary(), parse_lists(&lists).unwrap(), "p", "r").is_err());
    }

    #[test]
    fn malformed_primary_and_filelists_are_errors() {
        // Packages count contradicting the rows.
        assert!(
            parse_primary(&primary_fixture().replace("packages=\"3\"", "packages=\"2\"")).is_err()
        );
        assert!(
            parse_lists(&filelists_fixture().replace("packages=\"3\"", "packages=\"4\"")).is_err()
        );
        // A row without a checksum cannot join.
        assert!(
            parse_primary(
                &primary_fixture()
                    .replace("<checksum type=\"sha256\" pkgid=\"YES\">aaa</checksum>", "")
            )
            .is_err()
        );
        // An unknown capability flag, and an entry without a name.
        assert!(parse_primary(&primary_fixture().replace("flags=\"EQ\"", "flags=\"NE\"")).is_err());
        assert!(
            parse_primary(
                &primary_fixture().replace("<rpm:entry name=\"/bin/bash\"/>", "<rpm:entry/>")
            )
            .is_err()
        );
        // An unknown file type, on either side.
        assert!(
            parse_primary(&primary_fixture().replace(
                "<file type=\"dir\">/etc/bash_completion.d</file>",
                "<file type=\"link\">/etc/bash_completion.d</file>"
            ))
            .is_err()
        );
        assert!(
            parse_lists(&filelists_fixture().replace(
                "<file type=\"ghost\">/run/bash.pid</file>",
                "<file type=\"link\">/run/bash.pid</file>"
            ))
            .is_err()
        );
        // A truncated document, and a wrong root.
        assert!(
            parse_primary("<metadata packages=\"1\"><package type=\"rpm\"><name>x</name>").is_err()
        );
        assert!(parse_lists("<metadata></metadata>").is_err());
        assert!(parse_primary("<filelists></filelists>").is_err());
        // A primary row without <format> or without <location>.
        assert!(
            parse_primary(&primary_fixture().replace(
                "<location href=\"x86_64/bash-5.3.20-11.1.x86_64.rpm\"/>",
                ""
            ))
            .is_err()
        );
        assert!(
            parse_primary(&primary_fixture().replace("<format/></package>", "</package>")).is_err()
        );
        // A filelists row without a version element, or with a
        // version but no release: the EVR join check must not
        // be skippable.
        assert!(
            parse_lists(&filelists_fixture().replace(
                "<package pkgid=\"ccc\" name=\"bash\" arch=\"i586\"><version epoch=\"0\" ver=\"5.3.20\" rel=\"11.1\"/>",
                "<package pkgid=\"ccc\" name=\"bash\" arch=\"i586\">"
            ))
            .is_err()
        );
        assert!(
            parse_lists(&filelists_fixture().replace(
                "<package pkgid=\"ccc\" name=\"bash\" arch=\"i586\"><version epoch=\"0\" ver=\"5.3.20\" rel=\"11.1\"/>",
                "<package pkgid=\"ccc\" name=\"bash\" arch=\"i586\"><version epoch=\"0\" ver=\"5.3.20\"/>"
            ))
            .is_err()
        );
        // A capability version carrying whitespace would
        // make the EVR spelling ambiguous (a hyphen inside
        // it is real metadata and parses, pinned by
        // `primary_provides_carry_hyphenated_capability_evrs`);
        // a capability name past the attribute cap is
        // refused like captured text.
        assert!(
            parse_primary(&primary_fixture().replace(
                "ver=\"5.0\"/></rpm:requires>",
                "ver=\"5.0 1\"/></rpm:requires>"
            ))
            .is_err()
        );
        let long_name = "x".repeat(MAX_PRIMARY_FIELD_BYTES + 1);
        assert!(
            parse_primary(
                &primary_fixture()
                    .replace("name=\"/bin/bash\"/>", &format!("name=\"{long_name}\"/>"))
            )
            .is_err()
        );
        // A file path carrying an embedded control character,
        // on either side: the candidate paths refuse these, and
        // a malformed target path must not enter the judged
        // file set either.
        assert!(
            parse_primary(
                &primary_fixture().replace("<file>/bin/bash</file>", "<file>/usr/bin/a\nb</file>")
            )
            .is_err()
        );
        assert!(
            parse_lists(
                &filelists_fixture()
                    .replace("<file>/bin/bash</file>", "<file>/usr/bin/a\nb</file>")
            )
            .is_err()
        );
        // A package name carrying whitespace.
        assert!(
            parse_primary(
                &primary_fixture().replace("<name>bash-doc</name>", "<name>bash doc</name>")
            )
            .is_err()
        );
    }

    fn sha256_hex(bytes: &[u8]) -> String {
        use sha2::Digest;
        sha2::Sha256::digest(bytes)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }

    fn sha512_hex(bytes: &[u8]) -> String {
        use sha2::Digest;
        sha2::Sha512::digest(bytes)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }

    /// The candidate RPM header fixture: bash 5.3.21-1.1
    /// x86_64 carrying a regular file with a digest, a
    /// directory, a ghost, and a symlink.
    fn candidate_rpm() -> Vec<u8> {
        candidate_rpm_version("5.3.21")
    }

    fn candidate_rpm_version(version: &str) -> Vec<u8> {
        let sourcerpm = format!("bash-{version}-1.1.src.rpm");
        candidate_rpm_sourcerpm(version, Some(&sourcerpm))
    }

    fn candidate_rpm_sourcerpm(version: &str, sourcerpm: Option<&str>) -> Vec<u8> {
        crate::rpm::build_rpm_with_identity(
            "bash",
            &crate::rpm::RpmIdentity {
                arch: "x86_64",
                epoch: None,
                version,
                release: "1.1",
                source_rpm: sourcerpm,
            },
            &["bash = 5.3.21-1.1"],
            &[
                ("/bin/bash", 0o100755, 0, "", "aaa111"),
                ("/etc/bash.bashrc", 0o100644, 0, "", "bbb222"),
                ("/etc/bash_completion.d", 0o040755, 0, "", ""),
                ("/run/bash.pid", 0o100644, 64, "", ""),
                ("/usr/bin/bash-link", 0o120777, 0, "../../bin/bash", ""),
            ],
        )
    }

    const CANDIDATE_FILEINFO: &str = "<fileinfo filename=\"bash-5.3.21-1.1.x86_64.rpm\"><name>bash</name><version>5.3.21</version><release>1.1</release><arch>x86_64</arch><provides>bash = 5.3.21-1.1</provides><requires>libc.so.6()(64bit)</requires><prerequires>libc.so.6()(64bit)</prerequires><prerequires>/bin/sh</prerequires><prerequires>/bin/sh</prerequires><conflicts>oldbash</conflicts><filelist>/bin/bash</filelist><filelist>/etc/bash.bashrc</filelist><filelist>/etc/bash_completion.d</filelist><filelist>/run/bash.pid</filelist><filelist>/usr/bin/bash-link</filelist></fileinfo>";

    /// The candidate side of the merged-repo fake: `home:alice`
    /// built `bash` successfully for standard/x86_64 (and
    /// failed aarch64), with the binary listing, the fileinfo
    /// file list, and the RPM download the header read uses.
    fn candidate_http() -> FakeHttp {
        FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/build/home:alice/_result?package=bash&multibuild=1&locallink=1",
                "<resultlist state=\"abc\"><result project=\"home:alice\" repository=\"standard\" arch=\"x86_64\" code=\"published\" state=\"published\"><status package=\"bash\" code=\"succeeded\"/></result><result project=\"home:alice\" repository=\"standard\" arch=\"aarch64\" code=\"published\" state=\"published\"><status package=\"bash\" code=\"failed\"/></result></resultlist>",
            )
            .with_get(
                "https://api.opensuse.org/build/home:alice/standard/x86_64/bash",
                "<binarylist><binary filename=\"bash-5.3.21-1.1.x86_64.rpm\" size=\"100\" mtime=\"1\"/><binary filename=\"bash-5.3.21-1.1.src.rpm\" size=\"100\" mtime=\"1\"/><binary filename=\"bash-5.3.21-1.1.nosrc.rpm\" size=\"100\" mtime=\"1\"/><binary filename=\"_buildenv\" size=\"10\" mtime=\"1\"/></binarylist>",
            )
            .with_get(
                "https://api.opensuse.org/build/home:alice/standard/x86_64/bash/bash-5.3.21-1.1.x86_64.rpm?view=fileinfo&withfilelist=1",
                CANDIDATE_FILEINFO,
            )
            .with_get_to_file(
                "https://api.opensuse.org/build/home:alice/standard/x86_64/bash/bash-5.3.21-1.1.x86_64.rpm",
                &candidate_rpm(),
            )
    }

    /// Register one rpmmd source at `base` serving the given
    /// primary and filelists documents, checksum-verified.
    fn with_source(http: FakeHttp, base: &str, primary: &str, filelists: &str) -> FakeHttp {
        let primary = zstd::encode_all(primary.as_bytes(), 3).unwrap();
        let filelists = filelists.as_bytes();
        let repomd = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><repomd xmlns=\"http://linux.duke.edu/metadata/repo\"><revision>1700000000</revision><data type=\"primary\"><checksum type=\"sha512\">{}</checksum><location href=\"repodata/abc-primary.xml.zst\"/><size>{}</size></data><data type=\"filelists\"><checksum type=\"sha512\">{}</checksum><location href=\"repodata/abc-filelists.xml\"/><size>{}</size></data></repomd>",
            sha512_hex(&primary),
            primary.len(),
            sha512_hex(filelists),
            filelists.len()
        );
        http.with_mirror_file(&format!("{base}/repodata/repomd.xml"), repomd.as_bytes())
            .with_mirror_file(&format!("{base}/repodata/abc-primary.xml.zst"), &primary)
            .with_mirror_file(&format!("{base}/repodata/abc-filelists.xml"), filelists)
    }

    /// A primary document for rows of (name, arch, version,
    /// release); the pkgid is the row identity, so the same row
    /// in two sources is the same binary.
    fn primary_doc(rows: &[(&str, &str, &str, &str)]) -> String {
        let mut doc = format!(
            "<metadata xmlns=\"http://linux.duke.edu/metadata/common\" xmlns:rpm=\"http://linux.duke.edu/metadata/rpm\" packages=\"{}\">",
            rows.len()
        );
        for (name, arch, version, release) in rows {
            doc.push_str(&format!(
                "<package type=\"rpm\"><name>{name}</name><arch>{arch}</arch><version epoch=\"0\" ver=\"{version}\" rel=\"{release}\"/><checksum type=\"sha256\" pkgid=\"YES\">{name}-{arch}-{version}-{release}</checksum><location href=\"{arch}/{name}-{version}-{release}.{arch}.rpm\"/><format/></package>"
            ));
        }
        doc.push_str("</metadata>");
        doc
    }

    /// The filelists document joining `primary_doc`'s rows.
    fn filelists_doc(rows: &[(&str, &str, &str, &str)]) -> String {
        let mut doc = format!(
            "<filelists xmlns=\"http://linux.duke.edu/metadata/filelists\" packages=\"{}\">",
            rows.len()
        );
        for (name, arch, version, release) in rows {
            doc.push_str(&format!(
                "<package pkgid=\"{name}-{arch}-{version}-{release}\" name=\"{name}\" arch=\"{arch}\"><version epoch=\"0\" ver=\"{version}\" rel=\"{release}\"/><file>/usr/share/{name}</file></package>"
            ));
        }
        doc.push_str("</filelists>");
        doc
    }

    /// The target side of the standard fake: `openSUSE:Tumbleweed`
    /// standard paths to `dod`, which downloads the fixture
    /// repodata.
    /// The target bash RPMs the merged fake serves for the
    /// co-owner identity read: the x86_64 row carrying the
    /// filelists paths, and the i586 multilib row.
    fn target_bash_rpm(arch: &str) -> Vec<u8> {
        let files: &[(&str, u16, u32, &str, &str)] = if arch == "i586" {
            &[("/bin/bash", 0o100755, 0, "", "ddd444")]
        } else {
            &[
                ("/bin/bash", 0o100755, 0, "", "ccc333"),
                ("/etc/bash_completion.d", 0o040755, 0, "", ""),
                ("/run/bash.pid", 0o100644, 64, "", ""),
                ("/etc/bash.bashrc", 0o100644, 0, "", "eee555"),
            ]
        };
        crate::rpm::build_rpm_with_identity(
            "bash",
            &crate::rpm::RpmIdentity {
                arch,
                epoch: None,
                version: "5.3.20",
                release: "11.1",
                source_rpm: Some("bash-5.3.20-11.1.src.rpm"),
            },
            &[],
            files,
        )
    }

    /// The merged fake's primary document: the fixture rows
    /// with the bash rows' pkgids bound to the RPMs the fake
    /// serves, so the co-owner identity read verifies.
    fn merged_primary() -> String {
        primary_fixture()
            .replace(
                ">aaa<",
                &format!(">{}<", sha256_hex(&target_bash_rpm("x86_64"))),
            )
            .replace(
                ">ccc<",
                &format!(">{}<", sha256_hex(&target_bash_rpm("i586"))),
            )
    }

    fn merged_filelists() -> String {
        filelists_fixture()
            .replace(
                "pkgid=\"aaa\"",
                &format!("pkgid=\"{}\"", sha256_hex(&target_bash_rpm("x86_64"))),
            )
            .replace(
                "pkgid=\"ccc\"",
                &format!("pkgid=\"{}\"", sha256_hex(&target_bash_rpm("i586"))),
            )
    }

    fn merged_http() -> FakeHttp {
        let http = candidate_http().with_get(
            "https://api.opensuse.org/source/openSUSE:Tumbleweed/_meta",
            "<project name=\"openSUSE:Tumbleweed\"><repository name=\"standard\"><path project=\"openSUSE:Tumbleweed\" repository=\"dod\"/><arch>x86_64</arch></repository><repository name=\"dod\"><download arch=\"x86_64\" url=\"https://download.example.com/tumbleweed/repo/oss\" repotype=\"rpmmd\"/><arch>x86_64</arch></repository></project>",
        );
        with_source(
            http,
            "https://download.example.com/tumbleweed/repo/oss",
            &merged_primary(),
            &merged_filelists(),
        )
        .with_mirror_file(
            "https://download.example.com/tumbleweed/repo/oss/x86_64/bash-5.3.20-11.1.x86_64.rpm",
            &target_bash_rpm("x86_64"),
        )
        .with_mirror_file(
            "https://download.example.com/tumbleweed/repo/oss/i586/bash-5.3.20-11.1.i586.rpm",
            &target_bash_rpm("i586"),
        )
    }

    #[test]
    fn merged_repo_cells_reads_candidate_and_target() {
        let http = merged_http();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let cells = client
            .merged_repo_cells("home:alice", "bash", "openSUSE:Tumbleweed")
            .unwrap();
        assert_eq!(cells.len(), 1, "{cells:?}");
        let cell = &cells[0];
        assert_eq!(cell.candidate_project, "home:alice");
        assert_eq!(cell.target_project, "openSUSE:Tumbleweed");
        assert_eq!(cell.repository, "standard");
        assert_eq!(cell.target_repository, "standard");
        assert_eq!(cell.arch, "x86_64");
        assert!(cell.complete);
        assert!(cell.judged);
        // Candidate: the binary RPM only, prerequires merged,
        // file kind/digest/link/mode/owner from the RPM header.
        assert_eq!(cell.candidate.len(), 1);
        let candidate = &cell.candidate[0];
        assert_eq!(candidate.name, "bash");
        assert_eq!(candidate.evr, "5.3.21-1.1");
        // The candidate header SOURCERPM tag is its source
        // identity, the same shape the target rows carry.
        assert_eq!(
            candidate.source,
            Some(RepoSource {
                name: "bash".to_string(),
                version: "5.3.21".to_string(),
                release: "1.1".to_string(),
            })
        );
        assert_eq!(candidate.requires, vec!["libc.so.6()(64bit)", "/bin/sh"]);
        assert_eq!(candidate.conflicts, vec!["oldbash"]);
        let files: Vec<(&str, Option<bool>, Option<bool>)> = candidate
            .files
            .iter()
            .map(|file| (file.path.as_str(), file.is_dir, file.ghost))
            .collect();
        assert_eq!(
            files,
            vec![
                ("/bin/bash", Some(false), Some(false)),
                ("/etc/bash.bashrc", Some(false), Some(false)),
                ("/etc/bash_completion.d", Some(true), Some(false)),
                ("/run/bash.pid", Some(false), Some(true)),
                ("/usr/bin/bash-link", Some(false), Some(false)),
            ]
        );
        assert_eq!(candidate.files[0].digest.as_deref(), Some("aaa111"));
        assert_eq!(candidate.files[0].mode.as_deref(), Some("100755"));
        assert_eq!(candidate.files[0].owner.as_deref(), Some("root"));
        assert_eq!(candidate.files[2].mode.as_deref(), Some("40755"));
        assert_eq!(
            candidate.files[4].link_target.as_deref(),
            Some("../../bin/bash")
        );
        assert_eq!(candidate.files[4].mode.as_deref(), Some("120777"));
        // Target: the whole published repository, the i586
        // multilib row kept beside x86_64 and noarch. The bash
        // rows co-own candidate paths, so their file identity
        // is filled from their verified RPM headers; bash-doc
        // co-owns nothing and stays unknown.
        let target: Vec<(&str, &str)> = cell
            .target
            .iter()
            .map(|binary| (binary.name.as_str(), binary.arch.as_str()))
            .collect();
        assert_eq!(
            target,
            vec![("bash", "x86_64"), ("bash-doc", "noarch"), ("bash", "i586")]
        );
        assert_eq!(cell.target[0].files[1].is_dir, Some(true));
        assert_eq!(cell.target[0].files[0].digest.as_deref(), Some("ccc333"));
        assert_eq!(cell.target[0].files[0].mode.as_deref(), Some("100755"));
        assert_eq!(cell.target[0].files[0].owner.as_deref(), Some("root"));
        assert_eq!(cell.target[2].files[0].digest.as_deref(), Some("ddd444"));
        assert!(cell.target[1].files.iter().all(|file| file.digest.is_none()
            && file.link_target.is_none()
            && file.mode.is_none()
            && file.owner.is_none()));
        // The metadata downloads send no credentials.
        assert!(
            http.mirror_calls().iter().all(|(_, authed)| !authed),
            "mirror downloads must not carry credentials: {:?}",
            http.mirror_calls()
        );
    }

    fn coowner_rpm(name: &str) -> Vec<u8> {
        crate::rpm::build_rpm_with_identity(
            name,
            &crate::rpm::RpmIdentity {
                arch: "x86_64",
                epoch: None,
                version: "1.0",
                release: "1",
                source_rpm: None,
            },
            &[],
            &[("/etc/bash.bashrc", 0o100644, 0, "", "ccc333")],
        )
    }

    /// One co-owning survivor row, `bash-compat`, with the given
    /// primary checksum element and extra primary elements.
    fn coowner_http(checksum: &str, extra: &str, filelists_files: &str) -> FakeHttp {
        let primary = format!(
            concat!(
                "<metadata packages=\"1\">",
                "<package type=\"rpm\"><name>bash-compat</name><arch>x86_64</arch>",
                "<version epoch=\"0\" ver=\"1.0\" rel=\"1\"/>{checksum}{extra}",
                "<location href=\"x86_64/bash-compat-1.0-1.x86_64.rpm\"/>",
                "<format/></package></metadata>"
            ),
            checksum = checksum,
            extra = extra
        );
        let pkgid = checksum
            .split('>')
            .nth(1)
            .and_then(|rest| rest.split('<').next())
            .unwrap_or("");
        let filelists = format!(
            concat!(
                "<filelists packages=\"1\">",
                "<package pkgid=\"{pkgid}\" name=\"bash-compat\" arch=\"x86_64\">",
                "<version epoch=\"0\" ver=\"1.0\" rel=\"1\"/>{files}</package></filelists>"
            ),
            pkgid = pkgid,
            files = filelists_files
        );
        let http = candidate_http().with_get(
            "https://api.opensuse.org/source/openSUSE:Tumbleweed/_meta",
            &target_meta(
                "<download arch=\"x86_64\" url=\"https://download.example.com/tumbleweed/repo/oss\" repotype=\"rpmmd\"/>",
            ),
        );
        with_source(
            http,
            "https://download.example.com/tumbleweed/repo/oss",
            &primary,
            &filelists,
        )
    }

    #[test]
    fn merged_repo_coowner_identity_mismatch_is_an_error() {
        // The downloaded RPM does not verify against the row's
        // pkgid: contradictory published metadata, never an
        // identity filled from an unbound download.
        let survivor = coowner_rpm("bash-compat");
        let wrong = sha256_hex(b"not the survivor");
        let http = coowner_http(
            &format!("<checksum type=\"sha256\" pkgid=\"YES\">{wrong}</checksum>"),
            "",
            "<file>/etc/bash.bashrc</file>",
        )
        .with_mirror_file(
            "https://download.example.com/tumbleweed/repo/oss/x86_64/bash-compat-1.0-1.x86_64.rpm",
            &survivor,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .merged_repo_cells("home:alice", "bash", "openSUSE:Tumbleweed")
            .unwrap_err();
        assert!(err.context.contains("does not verify"), "{}", err.context);

        // The pkgid verifies but the header names another
        // binary than the row: the identity read does not
        // describe the row.
        let other = coowner_rpm("other");
        let pkgid = sha256_hex(&other);
        let http = coowner_http(
            &format!("<checksum type=\"sha256\" pkgid=\"YES\">{pkgid}</checksum>"),
            "",
            "<file>/etc/bash.bashrc</file>",
        )
        .with_mirror_file(
            "https://download.example.com/tumbleweed/repo/oss/x86_64/bash-compat-1.0-1.x86_64.rpm",
            &other,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .merged_repo_cells("home:alice", "bash", "openSUSE:Tumbleweed")
            .unwrap_err();
        assert!(
            err.context.contains("does not describe the row"),
            "{}",
            err.context
        );
    }

    #[test]
    fn merged_repo_coowner_ghost_directory_reconciles_spellings() {
        // Repodata spells a ghost directory `type="ghost"`; the
        // header read normalises it to a plain directory. The
        // identity merge reconciles the two spellings of the
        // same file instead of refusing the cell, and a ghost
        // file keeps its ghost kind from both sources.
        let survivor = crate::rpm::build_rpm_with_identity(
            "bash-compat",
            &crate::rpm::RpmIdentity {
                arch: "x86_64",
                epoch: None,
                version: "1.0",
                release: "1",
                source_rpm: None,
            },
            &[],
            &[
                ("/etc/bash.bashrc", 0o100644, 0, "", "ccc333"),
                ("/run/bash-compat.pid", 0o100644, 64, "", ""),
                ("/var/lib/bash-compat", 0o40755, 64, "", ""),
            ],
        );
        let pkgid = sha256_hex(&survivor);
        let http = coowner_http(
            &format!("<checksum type=\"sha256\" pkgid=\"YES\">{pkgid}</checksum>"),
            "",
            "<file>/etc/bash.bashrc</file><file type=\"ghost\">/run/bash-compat.pid</file><file type=\"ghost\">/var/lib/bash-compat</file>",
        )
        .with_mirror_file(
            "https://download.example.com/tumbleweed/repo/oss/x86_64/bash-compat-1.0-1.x86_64.rpm",
            &survivor,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let cells = client
            .merged_repo_cells("home:alice", "bash", "openSUSE:Tumbleweed")
            .unwrap();
        let files: Vec<(&str, Option<bool>, Option<bool>)> = cells[0].target[0]
            .files
            .iter()
            .map(|file| (file.path.as_str(), file.is_dir, file.ghost))
            .collect();
        assert_eq!(
            files,
            vec![
                ("/etc/bash.bashrc", Some(false), Some(false)),
                ("/run/bash-compat.pid", Some(false), Some(true)),
                ("/var/lib/bash-compat", Some(true), Some(false)),
            ]
        );
        assert_eq!(
            cells[0].target[0].files[0].digest.as_deref(),
            Some("ccc333")
        );
    }

    #[test]
    fn merged_repo_coowner_past_caps_refuses_whole() {
        // More co-owners than the count cap: the cell read
        // refuses whole instead of filling a truncated set a
        // judge would read as every co-owner.
        let count = MAX_COOWNER_IDENTITY_RPMS + 1;
        let mut primary = format!("<metadata packages=\"{count}\">");
        let mut filelists = format!("<filelists packages=\"{count}\">");
        for at in 0..count {
            let name = format!("co{at:02}");
            let pkgid = sha256_hex(&coowner_rpm(&name));
            primary.push_str(&format!(
                "<package type=\"rpm\"><name>{name}</name><arch>x86_64</arch><version epoch=\"0\" ver=\"1.0\" rel=\"1\"/><checksum type=\"sha256\" pkgid=\"YES\">{pkgid}</checksum><location href=\"x86_64/{name}-1.0-1.x86_64.rpm\"/><format/></package>"
            ));
            filelists.push_str(&format!(
                "<package pkgid=\"{pkgid}\" name=\"{name}\" arch=\"x86_64\"><version epoch=\"0\" ver=\"1.0\" rel=\"1\"/><file>/etc/bash.bashrc</file></package>"
            ));
        }
        primary.push_str("</metadata>");
        filelists.push_str("</filelists>");
        let http = candidate_http().with_get(
            "https://api.opensuse.org/source/openSUSE:Tumbleweed/_meta",
            &target_meta(
                "<download arch=\"x86_64\" url=\"https://download.example.com/tumbleweed/repo/oss\" repotype=\"rpmmd\"/>",
            ),
        );
        let http = with_source(
            http,
            "https://download.example.com/tumbleweed/repo/oss",
            &primary,
            &filelists,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .merged_repo_cells("home:alice", "bash", "openSUSE:Tumbleweed")
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ContentTooLarge);
        assert!(
            http.mirror_calls()
                .iter()
                .all(|(url, _)| !url.ends_with(".rpm")),
            "no co-owner is fetched past the cap: {:?}",
            http.mirror_calls()
        );

        // A declared package size past the byte cap refuses
        // before any download.
        let survivor = coowner_rpm("bash-compat");
        let pkgid = sha256_hex(&survivor);
        let http = coowner_http(
            &format!("<checksum type=\"sha256\" pkgid=\"YES\">{pkgid}</checksum>"),
            &format!("<size package=\"{}\"/>", MAX_COOWNER_RPM_BYTES + 1),
            "<file>/etc/bash.bashrc</file>",
        )
        .with_mirror_file(
            "https://download.example.com/tumbleweed/repo/oss/x86_64/bash-compat-1.0-1.x86_64.rpm",
            &survivor,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .merged_repo_cells("home:alice", "bash", "openSUSE:Tumbleweed")
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ContentTooLarge);
        assert!(
            http.mirror_calls()
                .iter()
                .all(|(url, _)| !url.ends_with(".rpm")),
            "an oversize declared size is never fetched: {:?}",
            http.mirror_calls()
        );
    }

    #[test]
    fn candidate_repo_cells_reads_candidate_and_identity_without_target_repodata() {
        let http = merged_http();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let cells = client
            .candidate_repo_cells("home:alice", "bash", "openSUSE:Tumbleweed")
            .unwrap();
        assert_eq!(cells.len(), 1, "{cells:?}");
        let cell = &cells[0];
        assert_eq!(cell.candidate_project, "home:alice");
        assert_eq!(cell.target_project, "openSUSE:Tumbleweed");
        assert_eq!(cell.repository, "standard");
        assert_eq!(cell.target_repository, "standard");
        assert_eq!(cell.arch, "x86_64");
        assert!(cell.judged);
        assert_eq!(cell.candidate.len(), 1);
        assert_eq!(cell.candidate[0].name, "bash");
        assert_eq!(cell.candidate[0].evr, "5.3.21-1.1");
        // The target side is identity only: repomd is the one
        // mirror download, never primary or filelists, and the
        // downloads send no credentials.
        assert_eq!(
            http.mirror_calls(),
            vec![(
                "https://download.example.com/tumbleweed/repo/oss/repodata/repomd.xml".to_string(),
                false
            )]
        );
        // The identity is exactly the probe identity, and the
        // candidate side is exactly the merged read's candidate
        // side: the leaf drops the target read, nothing else.
        let identity = client
            .repo_snapshot_identity("openSUSE:Tumbleweed", "standard", "x86_64")
            .unwrap();
        assert_eq!(cell.target_identity, identity);
        let merged_http = merged_http();
        let merged_client = ObsClient::with_credentials(&merged_http, basic_credentials()).unwrap();
        let merged = merged_client
            .merged_repo_cells("home:alice", "bash", "openSUSE:Tumbleweed")
            .unwrap();
        assert_eq!(cell.candidate, merged[0].candidate);
        assert_eq!(cell.target_identity, merged[0].target_identity);
    }

    #[test]
    fn candidate_repo_cells_no_succeeded_cell_is_empty_and_reads_no_target() {
        // No target meta is registered: a target probe would
        // error, so an empty answer proves the target is not
        // probed without a judged cell.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/build/home:alice/_result?package=bash&multibuild=1&locallink=1",
            "<resultlist state=\"abc\"><result project=\"home:alice\" repository=\"standard\" arch=\"x86_64\" code=\"published\" state=\"published\"><status package=\"bash\" code=\"failed\"/></result></resultlist>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let cells = client
            .candidate_repo_cells("home:alice", "bash", "openSUSE:Tumbleweed")
            .unwrap();
        assert!(cells.is_empty());
        assert!(http.mirror_calls().is_empty());
    }

    #[test]
    fn candidate_repo_cells_unreachable_target_is_an_error_never_an_empty_identity() {
        let http = candidate_http().with_get(
            "https://api.opensuse.org/source/openSUSE:Factory/_meta",
            "<project name=\"openSUSE:Factory\"><repository name=\"standard\"><arch>x86_64</arch></repository></project>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .candidate_repo_cells("home:alice", "bash", "openSUSE:Factory")
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.context.contains("no published repodata"),
            "{}",
            err.context
        );
    }

    #[test]
    fn candidate_repo_cells_unreadable_source_is_an_error_never_partial() {
        // One readable source beside one whose repomd cannot
        // be read: no candidate cell with a partial identity
        // is ever returned.
        let rows = [("bash", "x86_64", "5.3.20", "11.1")];
        let http = candidate_http().with_get(
            "https://api.opensuse.org/source/openSUSE:Tumbleweed/_meta",
            &target_meta(
                "<download arch=\"x86_64\" url=\"https://download.example.com/a\" repotype=\"rpmmd\"/><download arch=\"x86_64\" url=\"https://download.example.com/b\" repotype=\"rpmmd\"/>",
            ),
        );
        let http = with_source(
            http,
            "https://download.example.com/a",
            &primary_doc(&rows),
            &filelists_doc(&rows),
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .candidate_repo_cells("home:alice", "bash", "openSUSE:Tumbleweed")
                .is_err()
        );
    }

    #[test]
    fn candidate_repo_cells_shares_the_identity_probe_across_cells() {
        // Two judged cells whose target repositories reach
        // the same rpmmd source: the repomd probe is shared,
        // so the mirror sees one repomd download for both.
        let mut http = FakeHttp::new().with_get(
            "https://api.opensuse.org/build/home:alice/_result?package=bash&multibuild=1&locallink=1",
            "<resultlist state=\"abc\"><result project=\"home:alice\" repository=\"standard\" arch=\"x86_64\" code=\"published\" state=\"published\"><status package=\"bash\" code=\"succeeded\"/></result><result project=\"home:alice\" repository=\"other\" arch=\"x86_64\" code=\"published\" state=\"published\"><status package=\"bash\" code=\"succeeded\"/></result></resultlist>",
        );
        for repository in ["standard", "other"] {
            http = http
                .with_get(
                    &format!(
                        "https://api.opensuse.org/build/home:alice/{repository}/x86_64/bash"
                    ),
                    "<binarylist><binary filename=\"bash-5.3.21-1.1.x86_64.rpm\" size=\"100\" mtime=\"1\"/></binarylist>",
                )
                .with_get(
                    &format!(
                        "https://api.opensuse.org/build/home:alice/{repository}/x86_64/bash/bash-5.3.21-1.1.x86_64.rpm?view=fileinfo&withfilelist=1"
                    ),
                    CANDIDATE_FILEINFO,
                )
                .with_get_to_file(
                    &format!(
                        "https://api.opensuse.org/build/home:alice/{repository}/x86_64/bash/bash-5.3.21-1.1.x86_64.rpm"
                    ),
                    &candidate_rpm(),
                );
        }
        let http = http.with_get(
            "https://api.opensuse.org/source/openSUSE:Tumbleweed/_meta",
            "<project name=\"openSUSE:Tumbleweed\"><repository name=\"standard\"><path project=\"openSUSE:Tumbleweed\" repository=\"dod\"/><arch>x86_64</arch></repository><repository name=\"other\"><path project=\"openSUSE:Tumbleweed\" repository=\"dod\"/><arch>x86_64</arch></repository><repository name=\"dod\"><download arch=\"x86_64\" url=\"https://download.example.com/tumbleweed/repo/oss\" repotype=\"rpmmd\"/><arch>x86_64</arch></repository></project>",
        );
        let http = with_source(
            http,
            "https://download.example.com/tumbleweed/repo/oss",
            &primary_fixture(),
            &filelists_fixture(),
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let cells = client
            .candidate_repo_cells("home:alice", "bash", "openSUSE:Tumbleweed")
            .unwrap();
        assert_eq!(cells.len(), 2, "{cells:?}");
        assert_eq!(cells[0].repository, "other");
        assert_eq!(cells[1].repository, "standard");
        assert_eq!(
            cells[0].target_identity.sources,
            cells[1].target_identity.sources
        );
        assert_eq!(cells[0].target_identity.repository, "other");
        assert_eq!(cells[1].target_identity.repository, "standard");
        assert_eq!(
            http.mirror_calls(),
            vec![(
                "https://download.example.com/tumbleweed/repo/oss/repodata/repomd.xml".to_string(),
                false
            )]
        );
    }

    /// The branch-shape fake: `home:alice` succeeded for
    /// `openSUSE_Tumbleweed`/x86_64 and `16.0`/x86_64, but
    /// only the Tumbleweed cell's candidate binaries and the
    /// `openSUSE:Factory`/`standard` target are registered.
    /// Reading the unmapped `16.0` cell, or probing a
    /// same-name `16.0` target repository in Factory, errors.
    fn branch_http() -> FakeHttp {
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/build/home:alice/_result?package=bash&multibuild=1&locallink=1",
                "<resultlist state=\"abc\"><result project=\"home:alice\" repository=\"openSUSE_Tumbleweed\" arch=\"x86_64\" code=\"published\" state=\"published\"><status package=\"bash\" code=\"succeeded\"/></result><result project=\"home:alice\" repository=\"16.0\" arch=\"x86_64\" code=\"published\" state=\"published\"><status package=\"bash\" code=\"succeeded\"/></result></resultlist>",
            )
            .with_get(
                "https://api.opensuse.org/build/home:alice/openSUSE_Tumbleweed/x86_64/bash",
                "<binarylist><binary filename=\"bash-5.3.21-1.1.x86_64.rpm\" size=\"100\" mtime=\"1\"/></binarylist>",
            )
            .with_get(
                "https://api.opensuse.org/build/home:alice/openSUSE_Tumbleweed/x86_64/bash/bash-5.3.21-1.1.x86_64.rpm?view=fileinfo&withfilelist=1",
                CANDIDATE_FILEINFO,
            )
            .with_get_to_file(
                "https://api.opensuse.org/build/home:alice/openSUSE_Tumbleweed/x86_64/bash/bash-5.3.21-1.1.x86_64.rpm",
                &candidate_rpm(),
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/_meta",
                "<project name=\"openSUSE:Factory\"><repository name=\"standard\"><download arch=\"x86_64\" url=\"https://download.example.com/factory/repo/oss\" repotype=\"rpmmd\"/><arch>x86_64</arch></repository></project>",
            );
        with_source(
            http,
            "https://download.example.com/factory/repo/oss",
            &merged_primary(),
            &merged_filelists(),
        )
        .with_mirror_file(
            "https://download.example.com/factory/repo/oss/x86_64/bash-5.3.20-11.1.x86_64.rpm",
            &target_bash_rpm("x86_64"),
        )
        .with_mirror_file(
            "https://download.example.com/factory/repo/oss/i586/bash-5.3.20-11.1.i586.rpm",
            &target_bash_rpm("i586"),
        )
    }

    fn tumbleweed_mapping() -> RepoCellMapping {
        RepoCellMapping {
            candidate_repository: "openSUSE_Tumbleweed".to_string(),
            arch: "x86_64".to_string(),
            target_project: "openSUSE:Factory".to_string(),
            target_repository: "standard".to_string(),
        }
    }

    #[test]
    fn candidate_repo_cells_mapped_judges_only_mapped_branch_cells() {
        let http = branch_http();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let cells = client
            .candidate_repo_cells_mapped("home:alice", "bash", &[tumbleweed_mapping()])
            .unwrap();
        assert_eq!(cells.len(), 1, "{cells:?}");
        let cell = &cells[0];
        assert_eq!(cell.candidate_project, "home:alice");
        assert_eq!(cell.repository, "openSUSE_Tumbleweed");
        assert_eq!(cell.arch, "x86_64");
        assert_eq!(cell.target_project, "openSUSE:Factory");
        assert_eq!(cell.target_repository, "standard");
        assert!(cell.judged);
        assert_eq!(cell.candidate.len(), 1);
        assert_eq!(cell.target_identity.project, "openSUSE:Factory");
        assert_eq!(cell.target_identity.repository, "standard");
        assert_eq!(cell.target_identity.arch, "x86_64");
        // The unmapped succeeded 16.0 cell is never read or
        // probed: no candidate or target request names it.
        assert!(
            http.get_calls()
                .iter()
                .all(|(url, _)| !url.contains("/16.0/")),
            "{:?}",
            http.get_calls()
        );
        assert_eq!(
            http.mirror_calls(),
            vec![(
                "https://download.example.com/factory/repo/oss/repodata/repomd.xml".to_string(),
                false
            )]
        );
    }

    #[test]
    fn candidate_repo_cells_mapped_absent_when_not_succeeded() {
        // No target meta is registered: probing the mapped
        // target for a cell that did not succeed would error.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/build/home:alice/_result?package=bash&multibuild=1&locallink=1",
            "<resultlist state=\"abc\"><result project=\"home:alice\" repository=\"openSUSE_Tumbleweed\" arch=\"x86_64\" code=\"published\" state=\"published\"><status package=\"bash\" code=\"failed\"/></result></resultlist>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let cells = client
            .candidate_repo_cells_mapped("home:alice", "bash", &[tumbleweed_mapping()])
            .unwrap();
        assert!(cells.is_empty());
        assert!(http.mirror_calls().is_empty());
    }

    #[test]
    fn mapped_repo_cells_reject_duplicate_and_invalid_mappings() {
        // No routes are registered: mapping validation happens
        // before any request.
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let duplicate = RepoCellMapping {
            target_repository: "other".to_string(),
            ..tumbleweed_mapping()
        };
        let err = client
            .candidate_repo_cells_mapped("home:alice", "bash", &[tumbleweed_mapping(), duplicate])
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.context.contains("duplicate"), "{}", err.context);
        let invalid = RepoCellMapping {
            target_repository: "bad/name".to_string(),
            ..tumbleweed_mapping()
        };
        let err = client
            .merged_repo_cells_mapped("home:alice", "bash", &[invalid])
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.get_calls().is_empty(), "{:?}", http.get_calls());
        assert!(http.mirror_calls().is_empty());
    }

    #[test]
    fn mapped_repo_cells_no_mappings_is_empty_without_requests() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .candidate_repo_cells_mapped("home:alice", "bash", &[])
                .unwrap()
                .is_empty()
        );
        assert!(
            client
                .merged_repo_cells_mapped("home:alice", "bash", &[])
                .unwrap()
                .is_empty()
        );
        assert!(http.get_calls().is_empty(), "{:?}", http.get_calls());
        assert!(http.mirror_calls().is_empty());
    }

    #[test]
    fn merged_repo_cells_mapped_binds_target_repository() {
        let http = branch_http();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let cells = client
            .merged_repo_cells_mapped("home:alice", "bash", &[tumbleweed_mapping()])
            .unwrap();
        assert_eq!(cells.len(), 1, "{cells:?}");
        let cell = &cells[0];
        assert_eq!(cell.candidate_project, "home:alice");
        assert_eq!(cell.repository, "openSUSE_Tumbleweed");
        assert_eq!(cell.arch, "x86_64");
        assert_eq!(cell.target_project, "openSUSE:Factory");
        assert_eq!(cell.target_repository, "standard");
        assert!(cell.complete);
        assert!(cell.judged);
        assert_eq!(cell.candidate.len(), 1);
        assert_eq!(cell.target.len(), 3);
        assert_eq!(cell.target_identity.project, "openSUSE:Factory");
        assert_eq!(cell.target_identity.repository, "standard");
        assert!(
            http.get_calls()
                .iter()
                .all(|(url, _)| !url.contains("/16.0/")),
            "{:?}",
            http.get_calls()
        );
    }

    #[test]
    fn repo_snapshot_identity_is_a_cheap_repomd_probe() {
        let http = merged_http();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let identity = client
            .repo_snapshot_identity("openSUSE:Tumbleweed", "standard", "x86_64")
            .unwrap();
        assert_eq!(identity.project, "openSUSE:Tumbleweed");
        assert_eq!(identity.repository, "standard");
        assert_eq!(identity.arch, "x86_64");
        assert_eq!(identity.sources.len(), 1, "{identity:?}");
        let source = &identity.sources[0];
        assert_eq!(
            source.url,
            "https://download.example.com/tumbleweed/repo/oss"
        );
        assert_eq!(source.arch.as_deref(), Some("x86_64"));
        assert_eq!(source.archfilter, None);
        assert_eq!(source.repomd_revision.as_deref(), Some("1700000000"));
        let primary = zstd::encode_all(merged_primary().as_bytes(), 3).unwrap();
        assert_eq!(source.primary_checksum.algorithm, "sha512");
        assert_eq!(source.primary_checksum.value, sha512_hex(&primary));
        assert_eq!(source.filelists_checksum.algorithm, "sha512");
        assert_eq!(
            source.filelists_checksum.value,
            sha512_hex(merged_filelists().as_bytes())
        );
        // Cheap: the probe downloads repomd only, never the
        // primary or filelists metadata it identifies.
        let calls: Vec<String> = http
            .mirror_calls()
            .into_iter()
            .map(|(url, _)| url)
            .collect();
        assert_eq!(
            calls,
            vec![
                "https://download.example.com/tumbleweed/repo/oss/repodata/repomd.xml".to_string()
            ]
        );
    }

    #[test]
    fn target_repo_snapshot_and_cell_carry_the_probe_identity() {
        let http = merged_http();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let identity = client
            .repo_snapshot_identity("openSUSE:Tumbleweed", "standard", "x86_64")
            .unwrap();
        let snapshot = client
            .target_repo_snapshot("openSUSE:Tumbleweed", "standard", "x86_64")
            .unwrap();
        assert!(snapshot.complete);
        assert_eq!(snapshot.identity, identity);
        let target: Vec<(&str, &str)> = snapshot
            .binaries
            .iter()
            .map(|binary| (binary.name.as_str(), binary.arch.as_str()))
            .collect();
        assert_eq!(
            target,
            vec![("bash", "x86_64"), ("bash-doc", "noarch"), ("bash", "i586")]
        );
        let cells = client
            .merged_repo_cells("home:alice", "bash", "openSUSE:Tumbleweed")
            .unwrap();
        assert_eq!(cells[0].target_identity, identity);
        // The snapshot alone fills no file identity; the merged
        // cell fills the co-owning bash rows from their RPMs.
        assert!(
            snapshot
                .binaries
                .iter()
                .flat_map(|binary| &binary.files)
                .all(|file| file.digest.is_none())
        );
        assert_eq!(
            cells[0].target[0].files[0].digest.as_deref(),
            Some("ccc333")
        );
    }

    #[test]
    fn repo_snapshot_identity_unreadable_source_is_an_error_never_partial() {
        // One readable source beside one whose repomd cannot be
        // read: no partial identity is ever returned.
        let rows = [("bash", "x86_64", "5.3.20", "11.1")];
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/openSUSE:Tumbleweed/_meta",
            &target_meta(
                "<download arch=\"x86_64\" url=\"https://download.example.com/a\" repotype=\"rpmmd\"/><download arch=\"x86_64\" url=\"https://download.example.com/b\" repotype=\"rpmmd\"/>",
            ),
        );
        let http = with_source(
            http,
            "https://download.example.com/a",
            &primary_doc(&rows),
            &filelists_doc(&rows),
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .repo_snapshot_identity("openSUSE:Tumbleweed", "standard", "x86_64")
                .is_err()
        );
        assert!(
            client
                .target_repo_snapshot("openSUSE:Tumbleweed", "standard", "x86_64")
                .is_err()
        );
        // No reachable source is an error, never an empty
        // identity that reads as proven.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/openSUSE:Factory/_meta",
            "<project name=\"openSUSE:Factory\"><repository name=\"standard\"><arch>x86_64</arch></repository></project>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .repo_snapshot_identity("openSUSE:Factory", "standard", "x86_64")
            .unwrap_err();
        assert!(
            err.context.contains("no published repodata"),
            "{}",
            err.context
        );
        // An unsupported repotype beside a readable source is
        // an error for the probe exactly as for the snapshot.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/openSUSE:Tumbleweed/_meta",
            &target_meta(
                "<download arch=\"x86_64\" url=\"https://download.example.com/a\" repotype=\"rpmmd\"/><download arch=\"x86_64\" url=\"https://download.example.com/b\" repotype=\"deb\"/>",
            ),
        );
        let http = with_source(
            http,
            "https://download.example.com/a",
            &primary_doc(&rows),
            &filelists_doc(&rows),
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .repo_snapshot_identity("openSUSE:Tumbleweed", "standard", "x86_64")
                .is_err()
        );
    }

    #[test]
    fn repo_snapshot_identity_rejects_unverifiable_metadata() {
        // A repomd naming no filelists, or a checksum the
        // snapshot read cannot verify (unsupported algorithm,
        // wrong hex shape), is an error at probe time: an
        // identity for metadata that can never be read proven
        // must not exist.
        for repomd in [
            "<repomd><data type=\"primary\"><checksum type=\"sha512\">".to_string()
                + &"a".repeat(128)
                + "</checksum><location href=\"repodata/x-primary.xml.zst\"/></data></repomd>",
            "<repomd><data type=\"primary\"><checksum type=\"md5\">".to_string()
                + &"a".repeat(32)
                + "</checksum><location href=\"repodata/x-primary.xml.zst\"/></data><data type=\"filelists\"><checksum type=\"sha512\">"
                + &"b".repeat(128)
                + "</checksum><location href=\"repodata/x-filelists.xml\"/></data></repomd>",
            "<repomd><data type=\"primary\"><checksum type=\"sha512\">abc</checksum><location href=\"repodata/x-primary.xml.zst\"/></data><data type=\"filelists\"><checksum type=\"sha512\">"
                .to_string()
                + &"b".repeat(128)
                + "</checksum><location href=\"repodata/x-filelists.xml\"/></data></repomd>",
        ] {
            let http = FakeHttp::new()
                .with_get(
                    "https://api.opensuse.org/source/openSUSE:Tumbleweed/_meta",
                    &target_meta(
                        "<download arch=\"x86_64\" url=\"https://download.example.com/repo\" repotype=\"rpmmd\"/>",
                    ),
                )
                .with_mirror_file(
                    "https://download.example.com/repo/repodata/repomd.xml",
                    repomd.as_bytes(),
                );
            let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
            assert!(
                client
                    .repo_snapshot_identity("openSUSE:Tumbleweed", "standard", "x86_64")
                    .is_err(),
                "{repomd}"
            );
        }
    }

    #[test]
    fn repo_snapshot_identity_is_sorted_and_binds_the_archfilter() {
        // Sources sort by URL whatever the download order, and
        // the archfilter that decides which rows the snapshot
        // carries is part of the identity: the same repodata
        // under a different filter is a different snapshot.
        let rows = [("bash", "x86_64", "5.3.20", "11.1")];
        let identity_for = |downloads: &str| {
            let http = FakeHttp::new().with_get(
                "https://api.opensuse.org/source/openSUSE:Tumbleweed/_meta",
                &target_meta(downloads),
            );
            let http = with_source(
                http,
                "https://download.example.com/b",
                &primary_doc(&rows),
                &filelists_doc(&rows),
            );
            let http = with_source(
                http,
                "https://download.example.com/a",
                &primary_doc(&rows),
                &filelists_doc(&rows),
            );
            let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
            client
                .repo_snapshot_identity("openSUSE:Tumbleweed", "standard", "x86_64")
                .unwrap()
        };
        let identity = identity_for(
            "<download arch=\"x86_64\" url=\"https://download.example.com/b\" repotype=\"rpmmd\"/><download arch=\"x86_64\" url=\"https://download.example.com/a\" repotype=\"rpmmd\"/>",
        );
        let urls: Vec<&str> = identity
            .sources
            .iter()
            .map(|source| source.url.as_str())
            .collect();
        assert_eq!(
            urls,
            vec![
                "https://download.example.com/a",
                "https://download.example.com/b"
            ]
        );
        let filtered = identity_for(
            "<download arch=\"x86_64\" url=\"https://download.example.com/b\" repotype=\"rpmmd\"><archfilter>x86_64,-i586</archfilter></download><download arch=\"x86_64\" url=\"https://download.example.com/a\" repotype=\"rpmmd\"/>",
        );
        assert_ne!(identity, filtered);
    }

    #[test]
    fn merged_repo_cells_no_succeeded_cell_is_empty() {
        // No target meta is registered: a read of the target
        // would error, so an empty answer proves the target is
        // not read without a judged cell.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/build/home:alice/_result?package=bash&multibuild=1&locallink=1",
            "<resultlist state=\"abc\"><result project=\"home:alice\" repository=\"standard\" arch=\"x86_64\" code=\"published\" state=\"published\"><status package=\"bash\" code=\"failed\"/></result></resultlist>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let cells = client
            .merged_repo_cells("home:alice", "bash", "openSUSE:Tumbleweed")
            .unwrap();
        assert!(cells.is_empty());
    }

    #[test]
    fn merged_repo_cells_unreachable_target_repodata_is_an_error() {
        let http = candidate_http().with_get(
            "https://api.opensuse.org/source/openSUSE:Factory/_meta",
            "<project name=\"openSUSE:Factory\"><repository name=\"standard\"><arch>x86_64</arch></repository></project>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .merged_repo_cells("home:alice", "bash", "openSUSE:Factory")
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.context.contains("no published repodata"),
            "{}",
            err.context
        );
    }

    #[test]
    fn merged_repo_cells_succeeded_without_binary_rpm_is_an_error() {
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/build/home:alice/_result?package=bash&multibuild=1&locallink=1",
                "<resultlist state=\"abc\"><result project=\"home:alice\" repository=\"standard\" arch=\"x86_64\" code=\"published\" state=\"published\"><status package=\"bash\" code=\"succeeded\"/></result></resultlist>",
            )
            .with_get(
                "https://api.opensuse.org/build/home:alice/standard/x86_64/bash",
                "<binarylist><binary filename=\"bash-5.3.21-1.1.src.rpm\" size=\"100\" mtime=\"1\"/></binarylist>",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .merged_repo_cells("home:alice", "bash", "openSUSE:Tumbleweed")
            .unwrap_err();
        assert!(err.context.contains("no binary RPM"), "{}", err.context);
    }

    #[test]
    fn merged_repo_cells_repomd_without_filelists_is_an_error() {
        let primary = zstd::encode_all(primary_fixture().as_bytes(), 3).unwrap();
        let repomd = format!(
            "<repomd><data type=\"primary\"><checksum type=\"sha512\">{}</checksum><location href=\"repodata/abc-primary.xml.zst\"/></data></repomd>",
            sha512_hex(&primary)
        );
        let http = candidate_http()
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Tumbleweed/_meta",
                "<project name=\"openSUSE:Tumbleweed\"><repository name=\"standard\"><download arch=\"x86_64\" url=\"https://download.example.com/repo\" repotype=\"rpmmd\"/><arch>x86_64</arch></repository></project>",
            )
            .with_mirror_file(
                "https://download.example.com/repo/repodata/repomd.xml",
                repomd.as_bytes(),
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .merged_repo_cells("home:alice", "bash", "openSUSE:Tumbleweed")
            .unwrap_err();
        assert!(err.context.contains("filelists"), "{}", err.context);
    }

    /// A target meta whose standard repository downloads the
    /// given `<download>` elements directly.
    fn target_meta(downloads: &str) -> String {
        format!(
            "<project name=\"openSUSE:Tumbleweed\"><repository name=\"standard\">{downloads}<arch>x86_64</arch></repository></project>"
        )
    }

    #[test]
    fn merged_repo_union_dedupes_pkgid_and_keeps_duplicates_and_multilib() {
        // Two sources: the same bash binary in both (same
        // pkgid, deduplicated first-source), a second bash
        // version in the second source (duplicate name+arch,
        // kept), and an i586 multilib row (kept).
        let rows_a = [
            ("bash", "x86_64", "5.3.20", "11.1"),
            ("bash", "i586", "5.3.20", "11.1"),
        ];
        let rows_b = [
            ("bash", "x86_64", "5.3.20", "11.1"),
            ("bash", "x86_64", "5.3.19", "11.1"),
            ("zsh", "noarch", "5.9", "1.1"),
        ];
        let http = candidate_http().with_get(
            "https://api.opensuse.org/source/openSUSE:Tumbleweed/_meta",
            &target_meta(
                "<download arch=\"x86_64\" url=\"https://download.example.com/a\" repotype=\"rpmmd\"/><download arch=\"x86_64\" url=\"https://download.example.com/b\" repotype=\"rpmmd\"/>",
            ),
        );
        let http = with_source(
            http,
            "https://download.example.com/a",
            &primary_doc(&rows_a),
            &filelists_doc(&rows_a),
        );
        let http = with_source(
            http,
            "https://download.example.com/b",
            &primary_doc(&rows_b),
            &filelists_doc(&rows_b),
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let cells = client
            .merged_repo_cells("home:alice", "bash", "openSUSE:Tumbleweed")
            .unwrap();
        let target: Vec<(&str, &str, &str)> = cells[0]
            .target
            .iter()
            .map(|binary| {
                (
                    binary.name.as_str(),
                    binary.arch.as_str(),
                    binary.evr.as_str(),
                )
            })
            .collect();
        assert_eq!(
            target,
            vec![
                ("bash", "x86_64", "5.3.20-11.1"),
                ("bash", "i586", "5.3.20-11.1"),
                ("bash", "x86_64", "5.3.19-11.1"),
                ("zsh", "noarch", "5.9-1.1"),
            ]
        );
    }

    #[test]
    fn merged_repo_same_pkgid_with_differing_metadata_is_an_error() {
        // The same pkgid with the same identity but different
        // capability or file metadata in a second source is
        // contradictory published metadata for one exact
        // binary, never a first-source guess that drops a
        // conflict or file row from the judged target.
        let rows = [("bash", "x86_64", "5.3.20", "11.1")];
        let build = |primary_b: String, filelists_b: String| {
            let http = candidate_http().with_get(
                "https://api.opensuse.org/source/openSUSE:Tumbleweed/_meta",
                &target_meta(
                    "<download arch=\"x86_64\" url=\"https://download.example.com/a\" repotype=\"rpmmd\"/><download arch=\"x86_64\" url=\"https://download.example.com/b\" repotype=\"rpmmd\"/>",
                ),
            );
            let http = with_source(
                http,
                "https://download.example.com/a",
                &primary_doc(&rows),
                &filelists_doc(&rows),
            );
            with_source(
                http,
                "https://download.example.com/b",
                &primary_b,
                &filelists_b,
            )
        };
        // A conflicts entry only the second source carries.
        let primary_b = primary_doc(&rows).replace(
            "<format/>",
            "<format><rpm:conflicts><rpm:entry name=\"oldbash\"/></rpm:conflicts></format>",
        );
        let http = build(primary_b, filelists_doc(&rows));
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .merged_repo_cells("home:alice", "bash", "openSUSE:Tumbleweed")
            .unwrap_err();
        assert!(err.context.contains("contradictory"), "{}", err.context);
        // A file only the second source carries.
        let filelists_b = filelists_doc(&rows).replace("/usr/share/bash", "/usr/share/other");
        let http = build(primary_doc(&rows), filelists_b);
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .merged_repo_cells("home:alice", "bash", "openSUSE:Tumbleweed")
            .unwrap_err();
        assert!(err.context.contains("contradictory"), "{}", err.context);
    }

    #[test]
    fn merged_repo_unsupported_source_is_an_error_even_beside_a_readable_one() {
        let rows = [("bash", "x86_64", "5.3.20", "11.1")];
        let http = candidate_http().with_get(
            "https://api.opensuse.org/source/openSUSE:Tumbleweed/_meta",
            &target_meta(
                "<download arch=\"x86_64\" url=\"https://download.example.com/a\" repotype=\"rpmmd\"/><download arch=\"x86_64\" url=\"https://download.example.com/deb\" repotype=\"deb\"/>",
            ),
        );
        let http = with_source(
            http,
            "https://download.example.com/a",
            &primary_doc(&rows),
            &filelists_doc(&rows),
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .merged_repo_cells("home:alice", "bash", "openSUSE:Tumbleweed")
            .unwrap_err();
        assert!(err.context.contains("deb repository"), "{}", err.context);
        assert!(err.context.contains("not established"), "{}", err.context);
    }

    #[test]
    fn merged_repo_target_excludes_source_rows() {
        // A matching download architecture with no archfilter
        // serves the whole repository, but `src` and `nosrc`
        // rows are not installable: their provides must not
        // satisfy installcheck, so they never enter the target
        // set beside the binary rows.
        let rows = [
            ("bash", "x86_64", "5.3.20", "11.1"),
            ("bash", "src", "5.3.20", "11.1"),
            ("bash", "nosrc", "5.3.20", "11.1"),
            ("bash-doc", "noarch", "5.3.20", "11.1"),
        ];
        let http = candidate_http().with_get(
            "https://api.opensuse.org/source/openSUSE:Tumbleweed/_meta",
            &target_meta(
                "<download arch=\"x86_64\" url=\"https://download.example.com/a\" repotype=\"rpmmd\"/>",
            ),
        );
        let http = with_source(
            http,
            "https://download.example.com/a",
            &primary_doc(&rows),
            &filelists_doc(&rows),
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let cells = client
            .merged_repo_cells("home:alice", "bash", "openSUSE:Tumbleweed")
            .unwrap();
        let target: Vec<(&str, &str)> = cells[0]
            .target
            .iter()
            .map(|binary| (binary.name.as_str(), binary.arch.as_str()))
            .collect();
        assert_eq!(target, vec![("bash", "x86_64"), ("bash-doc", "noarch")]);
        // The standalone snapshot excludes them the same way.
        let snapshot = client
            .target_repo_snapshot("openSUSE:Tumbleweed", "standard", "x86_64")
            .unwrap();
        assert_eq!(snapshot.binaries.len(), 2);
    }

    #[test]
    fn merged_repo_archfilter_gates_sources_and_malformed_archfilter_errors() {
        let rows = [("bash", "x86_64", "5.3.20", "11.1")];
        // An unsupported source filtered to another
        // architecture does not serve the cell and is ignored;
        // the rpmmd source serving x86_64 answers whole.
        let http = candidate_http().with_get(
            "https://api.opensuse.org/source/openSUSE:Tumbleweed/_meta",
            &target_meta(
                "<download arch=\"aarch64\" url=\"https://download.example.com/deb\" repotype=\"deb\"><archfilter>aarch64,-noarch</archfilter></download><download arch=\"x86_64\" url=\"https://download.example.com/a\" repotype=\"rpmmd\"><archfilter>x86_64</archfilter></download>",
            ),
        );
        let http = with_source(
            http,
            "https://download.example.com/a",
            &primary_doc(&rows),
            &filelists_doc(&rows),
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let cells = client
            .merged_repo_cells("home:alice", "bash", "openSUSE:Tumbleweed")
            .unwrap();
        assert_eq!(cells[0].target.len(), 1);
        // A malformed archfilter must not read as filtering the
        // cell out.
        let http = candidate_http().with_get(
            "https://api.opensuse.org/source/openSUSE:Tumbleweed/_meta",
            &target_meta(
                "<download arch=\"x86_64\" url=\"https://download.example.com/a\" repotype=\"rpmmd\"><archfilter>x86_64,,i586</archfilter></download>",
            ),
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .merged_repo_cells("home:alice", "bash", "openSUSE:Tumbleweed")
            .unwrap_err();
        assert!(
            err.context.contains("malformed archfilter"),
            "{}",
            err.context
        );
    }

    #[test]
    fn merged_repo_other_arch_download_contributes_noarch_only() {
        // A download for aarch64 beside the x86_64 download:
        // its noarch rows count for the cell, its aarch64 rows
        // do not enter the x86_64 published repository.
        let rows_a = [("bash", "x86_64", "5.3.20", "11.1")];
        let rows_b = [
            ("bash", "aarch64", "5.3.20", "11.1"),
            ("bash-doc", "noarch", "5.3.20", "11.1"),
        ];
        let http = candidate_http().with_get(
            "https://api.opensuse.org/source/openSUSE:Tumbleweed/_meta",
            &target_meta(
                "<download arch=\"x86_64\" url=\"https://download.example.com/a\" repotype=\"rpmmd\"/><download arch=\"aarch64\" url=\"https://download.example.com/b\" repotype=\"rpmmd\"/>",
            ),
        );
        let http = with_source(
            http,
            "https://download.example.com/a",
            &primary_doc(&rows_a),
            &filelists_doc(&rows_a),
        );
        let http = with_source(
            http,
            "https://download.example.com/b",
            &primary_doc(&rows_b),
            &filelists_doc(&rows_b),
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let cells = client
            .merged_repo_cells("home:alice", "bash", "openSUSE:Tumbleweed")
            .unwrap();
        let target: Vec<(&str, &str)> = cells[0]
            .target
            .iter()
            .map(|binary| (binary.name.as_str(), binary.arch.as_str()))
            .collect();
        assert_eq!(target, vec![("bash", "x86_64"), ("bash-doc", "noarch")]);
    }

    #[test]
    fn merged_repo_checksum_mismatch_is_an_error() {
        let rows = [("bash", "x86_64", "5.3.20", "11.1")];
        let primary = zstd::encode_all(primary_doc(&rows).as_bytes(), 3).unwrap();
        let filelists = filelists_doc(&rows);
        let repomd = format!(
            "<repomd><data type=\"primary\"><checksum type=\"sha512\">{}</checksum><location href=\"repodata/abc-primary.xml.zst\"/></data><data type=\"filelists\"><checksum type=\"sha512\">{}</checksum><location href=\"repodata/abc-filelists.xml\"/></data></repomd>",
            sha512_hex(b"not the primary"),
            sha512_hex(filelists.as_bytes())
        );
        let http = candidate_http()
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Tumbleweed/_meta",
                &target_meta(
                    "<download arch=\"x86_64\" url=\"https://download.example.com/a\" repotype=\"rpmmd\"/>",
                ),
            )
            .with_mirror_file(
                "https://download.example.com/a/repodata/repomd.xml",
                repomd.as_bytes(),
            )
            .with_mirror_file(
                "https://download.example.com/a/repodata/abc-primary.xml.zst",
                &primary,
            )
            .with_mirror_file(
                "https://download.example.com/a/repodata/abc-filelists.xml",
                filelists.as_bytes(),
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .merged_repo_cells("home:alice", "bash", "openSUSE:Tumbleweed")
            .unwrap_err();
        assert!(err.context.contains("does not verify"), "{}", err.context);
    }

    #[test]
    fn merged_repo_empty_published_target_is_an_error() {
        let http = candidate_http().with_get(
            "https://api.opensuse.org/source/openSUSE:Tumbleweed/_meta",
            &target_meta(
                "<download arch=\"x86_64\" url=\"https://download.example.com/a\" repotype=\"rpmmd\"/>",
            ),
        );
        let http = with_source(
            http,
            "https://download.example.com/a",
            &primary_doc(&[]),
            &filelists_doc(&[]),
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .merged_repo_cells("home:alice", "bash", "openSUSE:Tumbleweed")
            .unwrap_err();
        assert!(err.context.contains("is empty"), "{}", err.context);
    }

    #[test]
    fn merged_repo_multibuild_flavour_cell_reads_flavour_binaries() {
        // The package itself failed; its `bash:doc` flavour
        // succeeded, so the cell is judged on the flavour's
        // binaries.
        let rows = [("bash", "x86_64", "5.3.20", "11.1")];
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/build/home:alice/_result?package=bash&multibuild=1&locallink=1",
                "<resultlist state=\"abc\"><result project=\"home:alice\" repository=\"standard\" arch=\"x86_64\" code=\"published\" state=\"published\"><status package=\"bash\" code=\"failed\"/><status package=\"bash:doc\" code=\"succeeded\"/></result></resultlist>",
            )
            .with_get(
                "https://api.opensuse.org/build/home:alice/standard/x86_64/bash:doc",
                "<binarylist><binary filename=\"bash-5.3.21-1.1.x86_64.rpm\" size=\"100\" mtime=\"1\"/></binarylist>",
            )
            .with_get(
                "https://api.opensuse.org/build/home:alice/standard/x86_64/bash:doc/bash-5.3.21-1.1.x86_64.rpm?view=fileinfo&withfilelist=1",
                CANDIDATE_FILEINFO,
            )
            .with_get_to_file(
                "https://api.opensuse.org/build/home:alice/standard/x86_64/bash:doc/bash-5.3.21-1.1.x86_64.rpm",
                &candidate_rpm(),
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Tumbleweed/_meta",
                &target_meta(
                    "<download arch=\"x86_64\" url=\"https://download.example.com/a\" repotype=\"rpmmd\"/>",
                ),
            );
        let http = with_source(
            http,
            "https://download.example.com/a",
            &primary_doc(&rows),
            &filelists_doc(&rows),
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let cells = client
            .merged_repo_cells("home:alice", "bash", "openSUSE:Tumbleweed")
            .unwrap();
        assert_eq!(cells.len(), 1);
        assert_eq!(cells[0].candidate.len(), 1);
        assert_eq!(cells[0].candidate[0].name, "bash");
    }

    #[test]
    fn merged_repo_candidate_debuginfo_and_debugsource_are_excluded() {
        // No download is registered for the debug binaries:
        // exclusion happens before any download, and the
        // candidate set matches the published set, which carries
        // no debuginfo rows.
        let rows = [("bash", "x86_64", "5.3.20", "11.1")];
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/build/home:alice/_result?package=bash&multibuild=1&locallink=1",
                "<resultlist state=\"abc\"><result project=\"home:alice\" repository=\"standard\" arch=\"x86_64\" code=\"published\" state=\"published\"><status package=\"bash\" code=\"succeeded\"/></result></resultlist>",
            )
            .with_get(
                "https://api.opensuse.org/build/home:alice/standard/x86_64/bash",
                "<binarylist><binary filename=\"bash-5.3.21-1.1.x86_64.rpm\" size=\"100\" mtime=\"1\"/><binary filename=\"bash-debuginfo-5.3.21-1.1.x86_64.rpm\" size=\"999\" mtime=\"1\"/><binary filename=\"bash-debugsource-5.3.21-1.1.x86_64.rpm\" size=\"999\" mtime=\"1\"/></binarylist>",
            )
            .with_get(
                "https://api.opensuse.org/build/home:alice/standard/x86_64/bash/bash-5.3.21-1.1.x86_64.rpm?view=fileinfo&withfilelist=1",
                CANDIDATE_FILEINFO,
            )
            .with_get_to_file(
                "https://api.opensuse.org/build/home:alice/standard/x86_64/bash/bash-5.3.21-1.1.x86_64.rpm",
                &candidate_rpm(),
            )
            .with_get(
                "https://api.opensuse.org/build/home:alice/standard/x86_64/bash/bash-debuginfo-5.3.21-1.1.x86_64.rpm?view=fileinfo&withfilelist=1",
                "<fileinfo filename=\"bash-debuginfo-5.3.21-1.1.x86_64.rpm\"><name>bash-debuginfo</name><version>5.3.21</version><release>1.1</release><arch>x86_64</arch></fileinfo>",
            )
            .with_get(
                "https://api.opensuse.org/build/home:alice/standard/x86_64/bash/bash-debugsource-5.3.21-1.1.x86_64.rpm?view=fileinfo&withfilelist=1",
                "<fileinfo filename=\"bash-debugsource-5.3.21-1.1.x86_64.rpm\"><name>bash-debugsource</name><version>5.3.21</version><release>1.1</release><arch>x86_64</arch></fileinfo>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Tumbleweed/_meta",
                &target_meta(
                    "<download arch=\"x86_64\" url=\"https://download.example.com/a\" repotype=\"rpmmd\"/>",
                ),
            );
        let http = with_source(
            http,
            "https://download.example.com/a",
            &primary_doc(&rows),
            &filelists_doc(&rows),
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let cells = client
            .merged_repo_cells("home:alice", "bash", "openSUSE:Tumbleweed")
            .unwrap();
        assert_eq!(cells[0].candidate.len(), 1);
        assert_eq!(cells[0].candidate[0].name, "bash");
    }

    #[test]
    fn merged_repo_candidate_duplicate_and_outside_arch_are_errors() {
        // Two candidate binaries with the same name and arch.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/build/home:alice/_result?package=bash&multibuild=1&locallink=1",
                "<resultlist state=\"abc\"><result project=\"home:alice\" repository=\"standard\" arch=\"x86_64\" code=\"published\" state=\"published\"><status package=\"bash\" code=\"succeeded\"/></result></resultlist>",
            )
            .with_get(
                "https://api.opensuse.org/build/home:alice/standard/x86_64/bash",
                "<binarylist><binary filename=\"bash-5.3.21-1.1.x86_64.rpm\" size=\"100\" mtime=\"1\"/><binary filename=\"bash-5.3.20-1.1.x86_64.rpm\" size=\"100\" mtime=\"1\"/></binarylist>",
            )
            .with_get(
                "https://api.opensuse.org/build/home:alice/standard/x86_64/bash/bash-5.3.21-1.1.x86_64.rpm?view=fileinfo&withfilelist=1",
                CANDIDATE_FILEINFO,
            )
            .with_get_to_file(
                "https://api.opensuse.org/build/home:alice/standard/x86_64/bash/bash-5.3.21-1.1.x86_64.rpm",
                &candidate_rpm(),
            )
            .with_get(
                "https://api.opensuse.org/build/home:alice/standard/x86_64/bash/bash-5.3.20-1.1.x86_64.rpm?view=fileinfo&withfilelist=1",
                &CANDIDATE_FILEINFO.replace("5.3.21", "5.3.20"),
            )
            .with_get_to_file(
                "https://api.opensuse.org/build/home:alice/standard/x86_64/bash/bash-5.3.20-1.1.x86_64.rpm",
                &candidate_rpm_version("5.3.20"),
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .merged_repo_cells("home:alice", "bash", "openSUSE:Tumbleweed")
            .unwrap_err();
        assert!(err.context.contains("more than once"), "{}", err.context);
        // A candidate arch outside the cell plus noarch.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/build/home:alice/_result?package=bash&multibuild=1&locallink=1",
                "<resultlist state=\"abc\"><result project=\"home:alice\" repository=\"standard\" arch=\"x86_64\" code=\"published\" state=\"published\"><status package=\"bash\" code=\"succeeded\"/></result></resultlist>",
            )
            .with_get(
                "https://api.opensuse.org/build/home:alice/standard/x86_64/bash",
                "<binarylist><binary filename=\"bash-5.3.21-1.1.aarch64.rpm\" size=\"100\" mtime=\"1\"/></binarylist>",
            )
            .with_get(
                "https://api.opensuse.org/build/home:alice/standard/x86_64/bash/bash-5.3.21-1.1.aarch64.rpm?view=fileinfo&withfilelist=1",
                "<fileinfo filename=\"bash-5.3.21-1.1.aarch64.rpm\"><name>bash</name><version>5.3.21</version><release>1.1</release><arch>aarch64</arch></fileinfo>",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .merged_repo_cells("home:alice", "bash", "openSUSE:Tumbleweed")
            .unwrap_err();
        assert!(err.context.contains("outside the cell"), "{}", err.context);
    }

    #[test]
    fn merged_repo_candidate_download_cap_bounds_absent_or_understated_size() {
        // The listing size is absent in one cell and understated
        // in the other; the download itself is capped during
        // the stream (the fake models the transport refusing an
        // over-cap body), so the candidate read fails with the
        // typed kind naming the binary instead of streaming
        // unbounded to disk.
        for listing in [
            "<binarylist><binary filename=\"bash-5.3.21-1.1.x86_64.rpm\" mtime=\"1\"/></binarylist>",
            "<binarylist><binary filename=\"bash-5.3.21-1.1.x86_64.rpm\" size=\"100\" mtime=\"1\"/></binarylist>",
        ] {
            let http = FakeHttp::new()
                .with_get(
                    "https://api.opensuse.org/build/home:alice/_result?package=bash&multibuild=1&locallink=1",
                    "<resultlist state=\"abc\"><result project=\"home:alice\" repository=\"standard\" arch=\"x86_64\" code=\"published\" state=\"published\"><status package=\"bash\" code=\"succeeded\"/></result></resultlist>",
                )
                .with_get(
                    "https://api.opensuse.org/build/home:alice/standard/x86_64/bash",
                    listing,
                )
                .with_get(
                    "https://api.opensuse.org/build/home:alice/standard/x86_64/bash/bash-5.3.21-1.1.x86_64.rpm?view=fileinfo&withfilelist=1",
                    CANDIDATE_FILEINFO,
                )
                .with_get_to_file_cap_error(
                    "https://api.opensuse.org/build/home:alice/standard/x86_64/bash/bash-5.3.21-1.1.x86_64.rpm",
                );
            let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
            let err = client
                .merged_repo_cells("home:alice", "bash", "openSUSE:Tumbleweed")
                .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::ContentTooLarge);
            assert!(
                err.context.contains("bash-5.3.21-1.1.x86_64.rpm")
                    && err.context.contains("exceeds"),
                "{}",
                err.context
            );
        }
    }

    #[test]
    fn merged_repo_candidate_malformed_capability_is_an_error() {
        // A fileinfo capability carrying whitespace outside a
        // rich-dependency expression (or a second operator)
        // would parse as a different capability: malformed,
        // never passed through to the judge.
        for requires in ["foo bar", "foo = 1 = 2", "foo = >=1"] {
            let fileinfo = CANDIDATE_FILEINFO.replace(
                "<requires>libc.so.6()(64bit)</requires>",
                &format!("<requires>{requires}</requires>"),
            );
            let http = FakeHttp::new()
                .with_get(
                    "https://api.opensuse.org/build/home:alice/_result?package=bash&multibuild=1&locallink=1",
                    "<resultlist state=\"abc\"><result project=\"home:alice\" repository=\"standard\" arch=\"x86_64\" code=\"published\" state=\"published\"><status package=\"bash\" code=\"succeeded\"/></result></resultlist>",
                )
                .with_get(
                    "https://api.opensuse.org/build/home:alice/standard/x86_64/bash",
                    "<binarylist><binary filename=\"bash-5.3.21-1.1.x86_64.rpm\" size=\"100\" mtime=\"1\"/></binarylist>",
                )
                .with_get(
                    "https://api.opensuse.org/build/home:alice/standard/x86_64/bash/bash-5.3.21-1.1.x86_64.rpm?view=fileinfo&withfilelist=1",
                    &fileinfo,
                );
            let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
            let err = client
                .merged_repo_cells("home:alice", "bash", "openSUSE:Tumbleweed")
                .unwrap_err();
            assert!(
                err.context.contains("malformed capability"),
                "{requires}: {}",
                err.context
            );
        }
    }

    #[test]
    fn merged_repo_candidate_malformed_sourcerpm_is_an_error() {
        // A candidate header SOURCERPM tag that does not parse
        // is malformed metadata, never an unknown or guessed
        // source identity.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/build/home:alice/_result?package=bash&multibuild=1&locallink=1",
                "<resultlist state=\"abc\"><result project=\"home:alice\" repository=\"standard\" arch=\"x86_64\" code=\"published\" state=\"published\"><status package=\"bash\" code=\"succeeded\"/></result></resultlist>",
            )
            .with_get(
                "https://api.opensuse.org/build/home:alice/standard/x86_64/bash",
                "<binarylist><binary filename=\"bash-5.3.21-1.1.x86_64.rpm\" size=\"100\" mtime=\"1\"/></binarylist>",
            )
            .with_get(
                "https://api.opensuse.org/build/home:alice/standard/x86_64/bash/bash-5.3.21-1.1.x86_64.rpm?view=fileinfo&withfilelist=1",
                CANDIDATE_FILEINFO,
            )
            .with_get_to_file(
                "https://api.opensuse.org/build/home:alice/standard/x86_64/bash/bash-5.3.21-1.1.x86_64.rpm",
                &candidate_rpm_sourcerpm("5.3.21", Some("bash-5.3.21.rpm")),
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .merged_repo_cells("home:alice", "bash", "openSUSE:Tumbleweed")
            .unwrap_err();
        assert!(
            err.context.contains("malformed sourcerpm"),
            "{}",
            err.context
        );
    }

    #[test]
    fn merged_repo_foreign_project_result_does_not_select_a_cell() {
        // A succeeded status in a foreign project must not
        // establish success for the candidate project: the
        // candidate binaries are read from the candidate
        // project, so only its own results select cells. The
        // foreign aarch64 success beside the local x86_64
        // success selects no second cell (no aarch64 listing
        // is registered, so grouping it would error), and a
        // foreign success alone is an empty answer.
        let rows = [("bash", "x86_64", "5.3.20", "11.1")];
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/build/home:alice/_result?package=bash&multibuild=1&locallink=1",
                "<resultlist state=\"abc\"><result project=\"home:alice\" repository=\"standard\" arch=\"x86_64\" code=\"published\" state=\"published\"><status package=\"bash\" code=\"succeeded\"/></result><result project=\"home:bob\" repository=\"standard\" arch=\"aarch64\" code=\"published\" state=\"published\"><status package=\"bash\" code=\"succeeded\"/></result></resultlist>",
            )
            .with_get(
                "https://api.opensuse.org/build/home:alice/standard/x86_64/bash",
                "<binarylist><binary filename=\"bash-5.3.21-1.1.x86_64.rpm\" size=\"100\" mtime=\"1\"/></binarylist>",
            )
            .with_get(
                "https://api.opensuse.org/build/home:alice/standard/x86_64/bash/bash-5.3.21-1.1.x86_64.rpm?view=fileinfo&withfilelist=1",
                CANDIDATE_FILEINFO,
            )
            .with_get_to_file(
                "https://api.opensuse.org/build/home:alice/standard/x86_64/bash/bash-5.3.21-1.1.x86_64.rpm",
                &candidate_rpm(),
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Tumbleweed/_meta",
                &target_meta(
                    "<download arch=\"x86_64\" url=\"https://download.example.com/a\" repotype=\"rpmmd\"/>",
                ),
            );
        let http = with_source(
            http,
            "https://download.example.com/a",
            &primary_doc(&rows),
            &filelists_doc(&rows),
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let cells = client
            .merged_repo_cells("home:alice", "bash", "openSUSE:Tumbleweed")
            .unwrap();
        assert_eq!(cells.len(), 1, "{cells:?}");
        assert_eq!(cells[0].arch, "x86_64");
        // Foreign success alone: no cell, target never read.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/build/home:alice/_result?package=bash&multibuild=1&locallink=1",
            "<resultlist state=\"abc\"><result project=\"home:bob\" repository=\"standard\" arch=\"x86_64\" code=\"published\" state=\"published\"><status package=\"bash\" code=\"succeeded\"/></result></resultlist>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let cells = client
            .merged_repo_cells("home:alice", "bash", "openSUSE:Tumbleweed")
            .unwrap();
        assert!(cells.is_empty());
    }

    #[test]
    fn merged_repo_archfilter_applies_per_binary_row() {
        // A mixed source under `x86_64,i586,-noarch`: the
        // explicitly excluded noarch row must not enter the
        // target (it could supply an unavailable dependency
        // to installcheck), while the allowed i586 multilib
        // row is retained beside x86_64.
        let rows = [
            ("bash", "x86_64", "5.3.20", "11.1"),
            ("bash-doc", "noarch", "5.3.20", "11.1"),
            ("bash", "i586", "5.3.20", "11.1"),
        ];
        let http = candidate_http().with_get(
            "https://api.opensuse.org/source/openSUSE:Tumbleweed/_meta",
            &target_meta(
                "<download arch=\"x86_64\" url=\"https://download.example.com/a\" repotype=\"rpmmd\"><archfilter>x86_64,i586,-noarch</archfilter></download>",
            ),
        );
        let http = with_source(
            http,
            "https://download.example.com/a",
            &primary_doc(&rows),
            &filelists_doc(&rows),
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let cells = client
            .merged_repo_cells("home:alice", "bash", "openSUSE:Tumbleweed")
            .unwrap();
        let target: Vec<(&str, &str)> = cells[0]
            .target
            .iter()
            .map(|binary| (binary.name.as_str(), binary.arch.as_str()))
            .collect();
        assert_eq!(target, vec![("bash", "x86_64"), ("bash", "i586")]);
    }

    #[test]
    fn merged_repo_candidate_header_disagreement_is_an_error() {
        // An empty fileinfo file list beside a non-empty header
        // file list: the signature of a server ignoring
        // `withfilelist=1`, never a file-less package.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/build/home:alice/_result?package=bash&multibuild=1&locallink=1",
                "<resultlist state=\"abc\"><result project=\"home:alice\" repository=\"standard\" arch=\"x86_64\" code=\"published\" state=\"published\"><status package=\"bash\" code=\"succeeded\"/></result></resultlist>",
            )
            .with_get(
                "https://api.opensuse.org/build/home:alice/standard/x86_64/bash",
                "<binarylist><binary filename=\"bash-5.3.21-1.1.x86_64.rpm\" size=\"100\" mtime=\"1\"/></binarylist>",
            )
            .with_get(
                "https://api.opensuse.org/build/home:alice/standard/x86_64/bash/bash-5.3.21-1.1.x86_64.rpm?view=fileinfo&withfilelist=1",
                "<fileinfo filename=\"bash-5.3.21-1.1.x86_64.rpm\"><name>bash</name><version>5.3.21</version><release>1.1</release><arch>x86_64</arch></fileinfo>",
            )
            .with_get_to_file(
                "https://api.opensuse.org/build/home:alice/standard/x86_64/bash/bash-5.3.21-1.1.x86_64.rpm",
                &candidate_rpm(),
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .merged_repo_cells("home:alice", "bash", "openSUSE:Tumbleweed")
            .unwrap_err();
        assert!(err.context.contains("disagree"), "{}", err.context);
        // A header naming another EVR than the fileinfo.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/build/home:alice/_result?package=bash&multibuild=1&locallink=1",
                "<resultlist state=\"abc\"><result project=\"home:alice\" repository=\"standard\" arch=\"x86_64\" code=\"published\" state=\"published\"><status package=\"bash\" code=\"succeeded\"/></result></resultlist>",
            )
            .with_get(
                "https://api.opensuse.org/build/home:alice/standard/x86_64/bash",
                "<binarylist><binary filename=\"bash-5.3.21-1.1.x86_64.rpm\" size=\"100\" mtime=\"1\"/></binarylist>",
            )
            .with_get(
                "https://api.opensuse.org/build/home:alice/standard/x86_64/bash/bash-5.3.21-1.1.x86_64.rpm?view=fileinfo&withfilelist=1",
                &CANDIDATE_FILEINFO.replace("<version>5.3.21</version>", "<version>5.3.22</version>"),
            )
            .with_get_to_file(
                "https://api.opensuse.org/build/home:alice/standard/x86_64/bash/bash-5.3.21-1.1.x86_64.rpm",
                &candidate_rpm(),
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .merged_repo_cells("home:alice", "bash", "openSUSE:Tumbleweed")
            .unwrap_err();
        assert!(err.context.contains("RPM header names"), "{}", err.context);
    }
    #[test]
    fn primary_row_retains_pkgid_binding_for_file_identity() {
        // The bounded per-file identity read binds a
        // fetched survivor RPM to its snapshot row by the
        // primary checksum (type and pkgid value), the location
        // href it is fetched from, and the declared package
        // size the fetch cap is checked against before any
        // download. The parse retains all three; a row whose
        // binding material is missing or malformed is refused,
        // never carried as fetchable on trust.
        let xml = primary_fixture().replace(
            "<location href=\"x86_64/bash-5.3.20-11.1.x86_64.rpm\"/>",
            "<size package=\"12345\" installed=\"67890\" archive=\"12000\"/><location href=\"x86_64/bash-5.3.20-11.1.x86_64.rpm\"/>",
        );
        let rows = parse_primary(&xml).unwrap();
        assert_eq!(rows[0].pkgid, "aaa");
        assert_eq!(rows[0].checksum_type, "sha256");
        assert_eq!(rows[0].location_href, "x86_64/bash-5.3.20-11.1.x86_64.rpm");
        assert_eq!(rows[0].package_size, Some(12345));
        // A row with no <size> keeps an unknown size, never a
        // fabricated zero the cap check would wave through.
        assert_eq!(rows[1].package_size, None);
        // The join carries the binding through to the source
        // binary the planner selects from.
        let binaries = join_repodata(
            parse_primary(&xml).unwrap(),
            parse_lists(&filelists_fixture()).unwrap(),
            "openSUSE:Tumbleweed",
            "dod",
        )
        .unwrap();
        assert_eq!(binaries[0].checksum_type, "sha256");
        assert_eq!(
            binaries[0].location_href,
            "x86_64/bash-5.3.20-11.1.x86_64.rpm"
        );
        assert_eq!(binaries[0].package_size, Some(12345));
        for (label, mutated) in [
            (
                "unsupported checksum type",
                primary_fixture().replace(
                    "<checksum type=\"sha256\" pkgid=\"YES\">aaa</checksum>",
                    "<checksum type=\"md5\" pkgid=\"YES\">aaa</checksum>",
                ),
            ),
            (
                "checksum not marked pkgid",
                primary_fixture().replace(
                    "<checksum type=\"sha256\" pkgid=\"YES\">aaa</checksum>",
                    "<checksum type=\"sha256\">aaa</checksum>",
                ),
            ),
            (
                "checksum with no type",
                primary_fixture().replace(
                    "<checksum type=\"sha256\" pkgid=\"YES\">aaa</checksum>",
                    "<checksum pkgid=\"YES\">aaa</checksum>",
                ),
            ),
            (
                "absolute location href",
                primary_fixture().replace(
                    "href=\"x86_64/bash-5.3.20-11.1.x86_64.rpm\"",
                    "href=\"/x86_64/bash-5.3.20-11.1.x86_64.rpm\"",
                ),
            ),
            (
                "escaping location href",
                primary_fixture().replace(
                    "href=\"x86_64/bash-5.3.20-11.1.x86_64.rpm\"",
                    "href=\"../bash-5.3.20-11.1.x86_64.rpm\"",
                ),
            ),
            (
                "scheme location href",
                primary_fixture().replace(
                    "href=\"x86_64/bash-5.3.20-11.1.x86_64.rpm\"",
                    "href=\"https://example.invalid/bash.rpm\"",
                ),
            ),
            (
                "encoded traversal location href",
                primary_fixture().replace(
                    "href=\"x86_64/bash-5.3.20-11.1.x86_64.rpm\"",
                    "href=\"%2e%2e/bash-5.3.20-11.1.x86_64.rpm\"",
                ),
            ),
            (
                "query location href",
                primary_fixture().replace(
                    "href=\"x86_64/bash-5.3.20-11.1.x86_64.rpm\"",
                    "href=\"x86_64/bash-5.3.20-11.1.x86_64.rpm?x=1\"",
                ),
            ),
            (
                "malformed package size",
                primary_fixture().replace(
                    "<location href=\"x86_64/bash-5.3.20-11.1.x86_64.rpm\"/>",
                    "<size package=\"12x\"/><location href=\"x86_64/bash-5.3.20-11.1.x86_64.rpm\"/>",
                ),
            ),
            (
                "duplicated size element",
                primary_fixture().replace(
                    "<location href=\"x86_64/bash-5.3.20-11.1.x86_64.rpm\"/>",
                    "<size package=\"1\"/><size package=\"2\"/><location href=\"x86_64/bash-5.3.20-11.1.x86_64.rpm\"/>",
                ),
            ),
        ] {
            assert!(parse_primary(&mutated).is_err(), "{label} must be refused");
        }
    }

    #[test]
    fn coowning_survivor_planner_is_bounded_and_usrmerge_aware() {
        // The planner selects exactly the target rows whose
        // filelists paths overlap a candidate path, usrmerge
        // aliases included (/bin against /usr/bin and back),
        // and refuses past its cap instead of returning a
        // truncated partial selection a judge would read as
        // the whole co-owner set.
        let target = join_repodata(
            parse_primary(&primary_fixture()).unwrap(),
            parse_lists(&filelists_fixture()).unwrap(),
            "openSUSE:Tumbleweed",
            "dod",
        )
        .unwrap();
        let candidate_file = |path: &str| RepoFile {
            path: path.to_string(),
            is_dir: Some(false),
            ghost: Some(false),
            digest: None,
            link_target: None,
            mode: None,
            owner: None,
        };
        let candidate = vec![RepoBinary {
            name: "bash".to_string(),
            arch: "x86_64".to_string(),
            evr: "5.3.21-1.1".to_string(),
            source: None,
            provides: Vec::new(),
            requires: Vec::new(),
            conflicts: Vec::new(),
            obsoletes: Vec::new(),
            // /usr/bin/bash overlaps the /bin/bash both bash
            // rows carry through the usrmerge alias; nothing
            // overlaps bash-doc.
            files: vec![candidate_file("/usr/bin/bash")],
        }];
        let target: Vec<RepoBinary> = target
            .into_iter()
            .map(|source_binary| source_binary.binary)
            .collect();
        assert_eq!(
            coowning_survivors(&candidate, &target, 8).unwrap(),
            vec![0, 2]
        );
        // Past the cap the planner refuses whole.
        assert!(coowning_survivors(&candidate, &target, 1).is_err());
        // No overlap selects nothing, and a zero cap with no
        // overlap is still an empty selection, not an error.
        let disjoint = vec![RepoBinary {
            files: vec![candidate_file("/opt/nowhere")],
            ..candidate[0].clone()
        }];
        assert_eq!(
            coowning_survivors(&disjoint, &target, 0).unwrap(),
            Vec::<usize>::new()
        );
        // A shared directory alone never selects a download:
        // candidate /usr/bin (a known directory) overlaps the
        // target rows carrying /bin and /usr/bin only as a
        // directory, so even a zero cap selects nothing.
        let mut target = target;
        target[0].files.push(RepoFile {
            is_dir: Some(true),
            ..candidate_file("/bin")
        });
        let dir_only = vec![RepoBinary {
            files: vec![RepoFile {
                is_dir: Some(true),
                ..candidate_file("/usr/bin")
            }],
            ..candidate[0].clone()
        }];
        assert_eq!(
            coowning_survivors(&dir_only, &target, 0).unwrap(),
            Vec::<usize>::new()
        );
    }

    #[test]
    fn ordinary_file_merge_is_strict_on_ghost_directory_spellings() {
        // Two ordinary (repodata) reports disagreeing on the
        // ghost/directory kind are malformed in either order:
        // only the co-owner header merge reconciles a repodata
        // ghost against a normalized header directory.
        let file = |is_dir: bool, ghost: bool| RepoFile {
            path: "/var/lib/bash".to_string(),
            is_dir: Some(is_dir),
            ghost: Some(ghost),
            digest: None,
            link_target: None,
            mode: None,
            owner: None,
        };
        for (first, second) in [
            ((false, true), (true, false)),
            ((true, false), (false, true)),
        ] {
            let mut files = vec![file(first.0, first.1)];
            let mut index = HashMap::from([("/var/lib/bash".to_string(), 0)]);
            assert!(
                merge_file(&mut files, &mut index, file(second.0, second.1)).is_err(),
                "ordinary merge {first:?} then {second:?} must refuse"
            );
        }
        // The co-owner header merge reconciles only a repodata
        // ghost against a normalized header directory; the
        // reverse mismatch is an error.
        let mut files = vec![file(false, true)];
        let mut index = HashMap::from([("/var/lib/bash".to_string(), 0)]);
        merge_coowner_header_file(&mut files, &mut index, file(true, false)).unwrap();
        assert_eq!((files[0].is_dir, files[0].ghost), (Some(true), Some(false)));
        let mut files = vec![file(true, false)];
        let mut index = HashMap::from([("/var/lib/bash".to_string(), 0)]);
        assert!(merge_coowner_header_file(&mut files, &mut index, file(false, true)).is_err());
    }
}
