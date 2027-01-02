use super::find_element_tag;
use super::prjconf::PrjconfInjectResult;
use super::tag_attr;
use super::tag_has_duplicate_attr;
use super::valid_entity_refs;
use crate::auth::SecretValue;
use crate::debug::{Debug, strip_terminal_controls};
use crate::error::ErrorKind;
use crate::error::GeectlError;
use crate::text::mentions_standalone_id;
use crate::xml::xml_has_duplicate_descendant;
use crate::xml::xml_unescape;
use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::str::FromStr;

/// A CVE identifier, e.g. `CVE-2026-12345`. Stored in canonical
/// uppercase form. Serializes as the plain string; deserializing
/// validates through [`CveId::parse`], so an invalid id is refused
/// at the boundary instead of stored.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct CveId(String);

impl CveId {
    /// Parse and validate a CVE id: `CVE-<year>-<number>`, year 1999 or
    /// later, number at least 4 digits. Accepts lowercase input and
    /// normalizes it to uppercase.
    pub fn parse(s: &str) -> Result<Self, GeectlError> {
        let upper = s.to_ascii_uppercase();
        let parts: Vec<&str> = upper.split('-').collect();
        if parts.len() != 3 || parts[0] != "CVE" {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("invalid CVE id: {s:?}"),
            ));
        }
        let year = parts[1];
        let number = parts[2];
        let year_ok = year.len() == 4
            && year.chars().all(|c| c.is_ascii_digit())
            && year.parse::<u32>().map(|y| y >= 1999).unwrap_or(false);
        let number_ok = number.len() >= 4 && number.chars().all(|c| c.is_ascii_digit());
        if !year_ok || !number_ok {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("invalid CVE id: {s:?}"),
            ));
        }
        Ok(CveId(upper))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for CveId {
    type Err = GeectlError;

    /// Parse a CVE id from its string form; see [`CveId::parse`].
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl TryFrom<String> for CveId {
    type Error = GeectlError;

    /// Parse a CVE id from an owned string; see [`CveId::parse`].
    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

impl From<CveId> for String {
    fn from(value: CveId) -> Self {
        value.0
    }
}

impl std::fmt::Display for CveId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Does the changelog text reference this CVE?
///
/// Case-insensitive on the id. The match must be a standalone id: an
/// alphanumeric right after means the changelog names a longer token
/// that merely starts with this id (`CVE-2026-123` does not match a
/// changelog that names `CVE-2026-1234`, and `CVE-2026-12345a` does
/// not name `CVE-2026-12345`), and an alphanumeric right before means
/// the match is part of a longer token (`XCVE-2026-12345` does not
/// match `CVE-2026-12345`). Returns false for an empty changelog.
pub fn changelog_names_cve(changelog: &str, cve: &CveId) -> bool {
    mentions_standalone_id(changelog, cve.as_str())
}

/// Dry-run mode: the "say what you would do, do nothing" switch.
///
/// Every mutating operation goes through the single guard here
/// (`DryRun::allow`) before any write or API call. Reads are NOT
/// gated: the caller still reads (it has to, to say what it WOULD
/// do), and the dedup check still runs in live mode. Only writes
/// are gated. Dry-run is the default: a `DryRun` built with
/// `Default` files nothing.
#[derive(Debug)]
pub struct DryRun {
    enabled: bool,
    plan: RefCell<Vec<String>>,
    debug: Debug,
}

impl DryRun {
    /// A dry-run mode with the given setting. `true` = dry-run (do
    /// nothing, print the plan); `false` = live.
    pub fn new(enabled: bool) -> Self {
        DryRun {
            enabled,
            plan: RefCell::new(Vec::new()),
            debug: Debug::disabled(),
        }
    }

    /// Report the channel's decision lines to `debug` instead of
    /// dropping them. The sink is off by default; the caller that
    /// owns the debug channel passes its sink here.
    pub fn with_debug(mut self, debug: Debug) -> Self {
        self.debug = debug;
        self
    }

    /// True when dry-run is on (nothing is written or filed).
    pub fn enabled(&self) -> bool {
        self.enabled
    }

    /// True when live (dry-run off).
    pub fn live(&self) -> bool {
        !self.enabled
    }

    /// The would-do plan recorded so far (in order). Tests assert on
    /// this; production prints each entry to stderr as it is recorded.
    pub fn plan(&self) -> Vec<String> {
        self.plan.borrow().clone()
    }

    /// The guard. Call before any mutating operation. Returns true
    /// when the operation may proceed (live mode). In dry-run,
    /// records and prints the would-do action and returns false.
    pub fn allow(&self, action: &str) -> bool {
        if self.enabled {
            self.debug.emit(&format!(
                "decision: dry-run: mutation refused, plan only: {action}"
            ));
            self.note(&format!("would: {action}"));
            false
        } else {
            true
        }
    }

    /// Record (and print) a would-do decision, e.g. a would-skip with
    /// its reason. Does not gate anything; use `allow` for that.
    /// Terminal controls are stripped from the recorded line: notes
    /// carry caller-supplied free text (descriptions, changes
    /// entries, XML dumps) that no caller strips, and the line is
    /// printed verbatim to the terminal. Newlines survive — the
    /// would-be request dumps are multi-line by design.
    pub fn note(&self, message: &str) {
        if self.enabled {
            let line = format!("[dry-run] {}", strip_terminal_controls(message));
            eprintln!("{line}");
            self.plan.borrow_mut().push(line);
        }
    }
}

impl Default for DryRun {
    /// Dry-run is the default: a mode built without a setting files
    /// nothing. Live mode must be asked for explicitly.
    fn default() -> Self {
        DryRun::new(true)
    }
}

/// A single revision specifier: a revision number, a source md5,
/// or a git commit SHA. The `rev` parameter the API takes on source
/// reads (`?rev=N`) is a number; an md5 names the same revision by
/// content hash; a SHA pins a git-backed checkout or update to a
/// commit. Parsed by [`RevisionSpec::parse`]; a string that is
/// neither a positive number nor a 32-hex md5 nor a 40-hex SHA is
/// invalid, never silently a revision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RevisionSpec {
    /// Revision number (`rev` attribute).
    Rev(u64),
    /// Source md5 (32 hex digits, normalized to lowercase).
    Md5(String),
    /// Git commit SHA (40 hex digits, normalized to lowercase).
    /// No OBS source read accepts one: a SHA in an OBS position
    /// is refused, never sent as `?rev=`.
    Sha(String),
}

impl RevisionSpec {
    /// Parse a single revision specifier: `"1"` → `Rev(1)`; a 32-hex
    /// md5 → `Md5`; a 40-hex SHA → `Sha`. Anything else (empty, `0`,
    /// a short hash, a non-hex string) is an error.
    pub fn parse(s: &str) -> Result<Self, GeectlError> {
        if s.len() == 40 && s.chars().all(|c| c.is_ascii_hexdigit()) {
            return Ok(RevisionSpec::Sha(s.to_ascii_lowercase()));
        }
        if s.len() == 32 && s.chars().all(|c| c.is_ascii_hexdigit()) {
            return Ok(RevisionSpec::Md5(s.to_ascii_lowercase()));
        }
        match s.parse::<u64>() {
            Ok(0) | Err(_) => Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("invalid revision specifier: {s:?}"),
            )),
            Ok(n) => Ok(RevisionSpec::Rev(n)),
        }
    }

    /// Refuse a git SHA where an OBS revision belongs: the one
    /// error for every SHA refusal, so the wording changes in
    /// one place. `detail` names what the value should have
    /// been: a pin, a history range, a link revision.
    pub(crate) fn sha_not_obs_revision(detail: &str) -> GeectlError {
        GeectlError::new(
            ErrorKind::InvalidInput,
            format!("a git SHA is not an OBS revision: {detail}"),
        )
    }
}

impl std::fmt::Display for RevisionSpec {
    /// Render the specifier the way it goes into a `rev` query
    /// parameter: a number renders as itself, an md5 renders
    /// lowercase (already normalized by [`RevisionSpec::parse`]).
    /// A SHA renders the same way, but no OBS route accepts one
    /// (see the `Sha` guards on the source reads): the rendering
    /// exists so a parsed pin still prints, never so a SHA reaches
    /// the server.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RevisionSpec::Rev(n) => write!(f, "{n}"),
            RevisionSpec::Md5(md5) => write!(f, "{md5}"),
            RevisionSpec::Sha(sha) => write!(f, "{sha}"),
        }
    }
}

/// A revision range: an optional lower and upper bound, each a
/// [`RevisionSpec`]. Parsed by [`RevisionRange::parse`] from the
/// `rev` option form: `""` or `":"` → no bounds; `"1"` → only rev 1;
/// `"1:2"` → revs 1 through 2; a 32-hex md5 → only that md5;
/// `"hash1:hash2"` → the revisions between the two hashes, endpoints
/// included. More than one `:` or a part that is neither a revision
/// number nor a 32-hex md5 is an error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevisionRange {
    /// Lower bound (inclusive), or `None` for the oldest revision.
    pub from: Option<RevisionSpec>,
    /// Upper bound (inclusive), or `None` for the newest revision.
    pub to: Option<RevisionSpec>,
}

impl RevisionRange {
    /// Parse a revision range: `""`/`":"` → `(None, None)`; `"1"` →
    /// `(Rev(1), None)`; `"1:2"` → `(Rev(1), Rev(2))`; a 32-hex md5
    /// → `(Md5, None)`; `"hash1:hash2"` → `(Md5, Md5)`. `":::::"`,
    /// `"1:2:3:4:5"`, and three hashes are errors (more than one
    /// `:`); a part that is neither a revision number nor a 32-hex
    /// md5 is an error.
    pub fn parse(s: &str) -> Result<Self, GeectlError> {
        let invalid = || {
            GeectlError::new(
                ErrorKind::InvalidInput,
                format!("invalid revision range: {s:?}"),
            )
        };
        let parts: Vec<&str> = s.split(':').collect();
        if parts.len() > 2 {
            return Err(invalid());
        }
        let parse_part = |part: &str| -> Result<Option<RevisionSpec>, GeectlError> {
            if part.is_empty() {
                Ok(None)
            } else {
                // A SHA is not a range bound: OBS ranges name
                // revision numbers and md5s only. The SHA refusal
                // keeps the one SHA wording instead of the generic
                // range error.
                match RevisionSpec::parse(part).map_err(|_| invalid())? {
                    RevisionSpec::Sha(_) => Err(RevisionSpec::sha_not_obs_revision(
                        "a revision range bound must be a revision number or md5",
                    )),
                    spec => Ok(Some(spec)),
                }
            }
        };
        let from = parse_part(parts[0])?;
        let to = if parts.len() == 2 {
            parse_part(parts[1])?
        } else {
            None
        };
        Ok(RevisionRange { from, to })
    }
}

/// A file in an OBS source directory listing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceFile {
    /// File name.
    pub name: String,
    /// File size in bytes, when the listing carries it.
    pub size: Option<u64>,
    /// Modification time (seconds since the epoch), when the listing
    /// carries it.
    pub mtime: Option<u64>,
    /// Source md5, when the listing carries it.
    pub md5: Option<String>,
}

/// One entry of a `commitfilelist` file list: the file name, its
/// md5, and the sha256 the server asked for, when it challenged the
/// entry (`hash="sha256:..."` on the resent list).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitFileEntry {
    /// File name.
    pub name: String,
    /// md5 of the file content.
    pub md5: String,
    /// sha256 hex digest, when the server challenged this entry.
    pub sha256: Option<String>,
}

impl CommitFileEntry {
    /// An entry with a name and md5, no sha256 challenge answered.
    pub fn new(name: &str, md5: &str) -> Self {
        CommitFileEntry {
            name: name.to_string(),
            md5: md5.to_string(),
            sha256: None,
        }
    }
}

/// Options for one `commitfilelist` call: the commit message, the
/// user the commit is recorded as, and the link flags. `validate`
/// sends the `withvalidate=1` first pass; the final pass omits it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitFilelistOptions {
    /// Commit message (`comment`).
    pub comment: String,
    /// User the commit is recorded as. `None` resolves to the
    /// Basic-or-Signature username on the client.
    pub user: Option<String>,
    /// First (validation) pass: `withvalidate=1`.
    pub validate: bool,
    /// Keep the link (`keeplink=1`): the package stays linked after
    /// the commit.
    pub keeplink: bool,
    /// Link revision to keep (`linkrev`): the expanded srcmd5.
    pub linkrev: Option<String>,
    /// Repair the link (`repairlink=1`).
    pub repairlink: bool,
    /// Skip server-side services after the commit (`noservice=1`).
    pub noservice: bool,
}

impl CommitFilelistOptions {
    /// Options for a commit with this message: validation pass off,
    /// no link flags, services run.
    pub fn new(comment: &str) -> Self {
        CommitFilelistOptions {
            comment: comment.to_string(),
            user: None,
            validate: false,
            keeplink: false,
            linkrev: None,
            repairlink: false,
            noservice: false,
        }
    }
}

/// The parsed answer to one `commitfilelist` call: the new revision
/// (final pass only), the files the server does not have yet, the
/// files it challenged for a sha256, and whether a server-side
/// service run is still in progress.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitFilelistResponse {
    /// New revision number, when the call created one.
    pub rev: Option<u64>,
    /// Source md5 of the new revision, when the call created one.
    pub srcmd5: Option<String>,
    /// Files the server does not have yet (`error="missing"`): stage
    /// them with `rev=repository` and resend the list.
    pub missing: Vec<String>,
    /// Files the server challenged for a sha256 (`hash="new"`):
    /// resend the list with `hash="sha256:..."` on these entries.
    pub hash_challenge: Vec<String>,
    /// A server-side service run is still in progress
    /// (`<serviceinfo code="running">`): poll the directory until
    /// it settles before refreshing the base.
    pub service_running: bool,
}

/// A parsed OBS source directory listing: the files plus the link
/// target, when the package links another package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectoryListing {
    /// The files in the listing, in server order.
    pub entries: Vec<SourceFile>,
    /// `(project, package)` from `<linkinfo project package/>`, when
    /// the listing carries one.
    pub linkinfo: Option<(String, String)>,
    /// Whether the listing carries a `<linkinfo>` element at
    /// all. A linkinfo naming no target — no project, or a
    /// project with no package the listing cannot default —
    /// leaves `linkinfo` empty but is still a link, so link
    /// presence rides its own field instead of being inferred
    /// from the target.
    pub link_present: bool,
    /// The link expansion error from `<linkinfo error="..."/>`,
    /// when the listing carries one. A linkinfo can name its target
    /// and still carry an expansion error, so the error rides its
    /// own field instead of replacing the target: callers need both
    /// to tell a link that resolves from one that does not.
    pub link_error: Option<String>,
    /// The unexpanded revision the link expansion was computed
    /// from (`lsrcmd5` on `<linkinfo>`), when the listing carries
    /// one: the unexpanded-stage identity, the same stage the
    /// service `lsrcmd5` evidences. An expanded listing's
    /// `srcmd5` is the final expanded revision; this binds it to
    /// the package revision the expansion belongs to, so a
    /// caller pinning an unexpanded revision can tell the
    /// expansion is that revision's.
    pub link_lsrcmd5: Option<String>,
    /// The link-stage identity: the expanded revision the link
    /// expansion produced (`xsrcmd5` on `<linkinfo>`), when the
    /// listing carries one. It is not the final expanded
    /// identity when a service also expands — the final stage
    /// is the service `xsrcmd5` and, on an expanded listing,
    /// `srcmd5`. On a plain listing this names the link
    /// expansion as of that read while `srcmd5` names the
    /// unexpanded revision, so a caller capturing an expanded
    /// identity can tell a link retarget between the plain read
    /// and the expanded read from the expansion the plain
    /// listing named.
    pub link_xsrcmd5: Option<String>,
    /// The service run state from `<serviceinfo>`, when the listing
    /// carries one (a run is in progress, failed, or finished, or
    /// only the local service identity is recorded, with no run
    /// code).
    /// Its `xsrcmd5`, when present, names the final service
    /// output: on a plain listing it is the identity a caller
    /// capturing an expanded identity compares against the
    /// expanded listing's `srcmd5` — the service pairing, and
    /// on a service-only source the only one, since
    /// `link_xsrcmd5` is absent there.
    pub serviceinfo: Option<ServiceState>,
    /// Source md5 of the listing (`srcmd5` attribute on the
    /// `<directory>` element), when the listing carries one.
    /// What it names depends on the listing: on an expanded
    /// listing it is the final expanded revision the entries
    /// belong to — a download at this srcmd5 reads exactly the
    /// files listed, never a newer revision that landed between
    /// the listing and the download. On a plain listing it is
    /// the unexpanded revision, and the expansion identities
    /// ride `link_xsrcmd5` and the service state instead:
    /// stamping a plain `srcmd5` as the expanded identity names
    /// the wrong tree.
    pub srcmd5: Option<String>,
}

/// The three-way merged file listing of a link: the files OBS holds
/// for the package after expanding its `_link` the way OBS merges
/// it. A branch link (a `<branch/>` patch and a baserev) merges
/// three ways: a file the branch changed, added or removed against
/// the target at baserev is the branch's; any other is the target's
/// as it is now, or at the link's rev. A plain link overlays the
/// package's own files on the target's. A package that is not a
/// link carries its own files, no target, and `branch` false.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpandedLink {
    /// The merged files, sorted by name. Each file carries the
    /// size the listing of the level it merged from carries for
    /// it; a listing without a size leaves it absent. Mtimes are
    /// absent: the merge compares md5s only, like the listing it
    /// is computed from.
    pub files: Vec<SourceFile>,
    /// The link target (project, package), when the package is a
    /// link. None for a package that is not a link.
    pub target: Option<(String, String)>,
    /// The baserev the branch was made at, when the link is a
    /// branch link carrying one. None for a plain link, and for a
    /// branch link without a baserev.
    pub baserev: Option<String>,
    /// Whether the link carries a `<branch/>` patch.
    pub branch: bool,
    /// The levels the expansion walked, outermost first: the
    /// listing the merge already read at each step, so a caller
    /// that needs per-level files does not list the chain a second
    /// time. The base listing a branch merge reads at baserev is
    /// not a level: it is the branch's base, not a step of the chain.
    pub levels: Vec<ExpandedLinkLevel>,
}

/// One level of a link chain: where it points, the revision it was
/// listed at, and the md5 each of its files carries. The revision
/// is the one the link pointing at the level pins; the link package
/// itself is read at latest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpandedLinkLevel {
    pub project: String,
    pub package: String,
    pub rev: Option<RevisionSpec>,
    pub files: BTreeMap<String, Option<String>>,
}

/// A service run's state, from `<serviceinfo>` in the directory
/// listing (`BSXML.pm` `$serviceinfo`): the run's code, the source
/// md5s, and the failure text, when the server carries them. Read by
/// `ObsClient::service_state`; intended as the settlement read for the
/// commit path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceCode {
    /// A run is in progress.
    Running,
    /// A run finished with an error (see [`ServiceState::error`]).
    Failed,
    /// A run finished successfully.
    Succeeded,
}

impl std::fmt::Display for ServiceCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            ServiceCode::Running => "running",
            ServiceCode::Failed => "failed",
            ServiceCode::Succeeded => "succeeded",
        })
    }
}

/// A service run's state, from `<serviceinfo>` in the directory
/// listing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceState {
    /// The run's code, when the server recorded one. `None` is
    /// the identity-only shape: the listing carries the local
    /// service md5 (`lsrcmd5`) with no expanded service result,
    /// so no run state stands behind it — not running, not
    /// failed, and not a success to claim either.
    pub code: Option<ServiceCode>,
    /// The final expanded source md5 the service expansion
    /// produced, when the listing carries it: on an expanded
    /// listing it evidences the same final stage as the
    /// listing `srcmd5`. Exactly 32 hex digits, validated at
    /// parse — a listing carrying anything else is malformed,
    /// never a state.
    pub xsrcmd5: Option<String>,
    /// The local service md5, when the listing carries it.
    /// With a run code it is the unexpanded source md5 the
    /// expansion was computed from: the same unexpanded stage
    /// `link_lsrcmd5` evidences. Without a code it is only the
    /// local service identity the server recorded, not
    /// revision evidence. Exactly 32 hex digits, validated at
    /// parse — a listing carrying anything else is malformed,
    /// never a state.
    pub lsrcmd5: Option<String>,
    /// The `<error>` text, on failure. Multi-line; terminal control
    /// characters are stripped at parse, the rest verbatim from the
    /// server.
    pub error: Option<String>,
}

/// A package's version in one product: the product and the
/// package's Version there, or no version when the product does not
/// carry the package (or its spec carries no Version).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProductVersion {
    /// The product the version was read in.
    pub product: String,
    /// The package's Version in this product; None when the product
    /// does not carry the package, or its spec carries no Version.
    pub version: Option<String>,
}

/// One entry in a package's history (`<revision>` in
/// `<revisionlist>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryEntry {
    /// Revision number (`rev` attribute).
    pub rev: u64,
    /// Versioned revision (`vrev` attribute).
    pub vrev: u64,
    /// Source md5 of this revision, when the history carries it.
    pub srcmd5: Option<String>,
    /// Package version at this revision, when the history carries it.
    pub version: Option<String>,
    /// Commit time (seconds since the epoch), when the history
    /// carries it.
    pub time: Option<u64>,
    /// Who committed this revision, when the history carries it.
    pub user: Option<String>,
    /// Commit comment, when the history carries it.
    pub comment: Option<String>,
    /// The submit request that filed this revision, when the history
    /// carries it.
    pub request_id: Option<String>,
}

/// Whether a file was added, modified, or deleted between two
/// revisions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilePatchStatus {
    /// Present in the new revision only.
    Added,
    /// Present in both, with different contents.
    Modified,
    /// Present in the old revision only.
    Deleted,
}

/// One file's diff between two revisions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilePatch {
    /// File name.
    pub filename: String,
    /// Whether the file was added, modified, or deleted.
    pub status: FilePatchStatus,
    /// Unified diff of the file's contents (`---`/`+++`/`@@`
    /// form); empty for an unchanged file, which never appears here,
    /// and empty for a binary file (see `binary`).
    pub diff: String,
    /// Whether the file's contents are not valid UTF-8 (a binary
    /// file): no text diff is rendered for it; `md5` and `size`
    /// carry the file's identity instead.
    pub binary: bool,
    /// md5 of the file's contents, when the listing carries it. Set
    /// only for a binary file: for an added or modified binary file
    /// the new side's md5, for a deleted one the old side's.
    pub md5: Option<String>,
    /// Size in bytes, when the listing carries it. Set only for a
    /// binary file: for an added or modified binary file the new
    /// side's size, for a deleted one the old side's.
    pub size: Option<u64>,
}

/// The per-file diff of one revision against the previous one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevisionPatch {
    /// The revision the patch describes.
    pub rev: u64,
    /// The changed files, sorted by name.
    pub files: Vec<FilePatch>,
}

/// A person or group with a role on a project or package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamedRole {
    /// User login (`person`) or group id (`group`).
    pub name: String,
    /// Role (`maintainer`, `bugowner`, `reviewer`, ...).
    pub role: String,
    /// Email address, when the role came from an owner search: the
    /// search returns name and role only, so the email is filled in
    /// from `whois()`. `None` for groups and for roles read from
    /// package meta, which carry no email.
    pub email: Option<String>,
    /// Real name, when the role came from an owner search: filled
    /// in from `whois()` alongside the email. `None` for groups,
    /// for roles read from package meta, and for persons whose
    /// `whois()` carries no realname.
    pub realname: Option<String>,
}

/// A role grant or removal: a person and/or a group with a role.
/// At least one of `person` and `group` names someone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoleGrant {
    /// User login, when the role is granted to or removed from a person.
    pub person: Option<String>,
    /// Group id, when the role is granted to or removed from a group.
    pub group: Option<String>,
    /// Role: one of the local roles the server grants on projects
    /// and packages.
    pub role: String,
}

impl RoleGrant {
    /// A grant for a person and a group with the same role.
    pub fn new(person: Option<&str>, group: Option<&str>, role: &str) -> Self {
        RoleGrant {
            person: person.map(str::to_string),
            group: group.map(str::to_string),
            role: role.to_string(),
        }
    }

    /// A grant for one person.
    pub fn person(name: &str, role: &str) -> Self {
        RoleGrant::new(Some(name), None, role)
    }

    /// A grant for one group.
    pub fn group(name: &str, role: &str) -> Self {
        RoleGrant::new(None, Some(name), role)
    }
}

/// A download-on-demand source of a repository (`<download>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepositoryDownload {
    /// Architecture the download applies to, when set.
    pub arch: Option<String>,
    /// Download URL.
    pub url: String,
    /// Repository type, when set.
    pub repotype: Option<String>,
    /// Architecture filter, when set.
    pub archfilter: Option<String>,
    /// The download's public key, when set.
    pub pubkey: Option<String>,
    /// The download master, when the download names one.
    pub master: Option<DownloadMaster>,
}

/// The master of a download (`<master>` child of `<download>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DownloadMaster {
    /// Master URL.
    pub url: String,
    /// SSL fingerprint of the master, when set.
    pub sslfingerprint: Option<String>,
}

/// A release target of a repository (`<releasetarget>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseTarget {
    /// Target project.
    pub project: String,
    /// Target repository: required, like `hostsystem` — the server
    /// requires both `project` and `repository`, so the model cannot
    /// render a `<releasetarget>` the parser rejects.
    pub repository: String,
    /// Release trigger, when set.
    pub trigger: Option<String>,
}

/// A repository in a project meta.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Repository {
    /// Repository name.
    pub name: String,
    /// Architectures the repository builds for.
    pub arch: Vec<String>,
    /// Rebuild sources: `(project, repository)` pairs.
    pub paths: Vec<(String, String)>,
    /// Rebuild mode (`rebuild` attribute), when set.
    pub rebuild: Option<String>,
    /// Block mode (`block` attribute), when set.
    pub block: Option<String>,
    /// Linked-build mode (`linkedbuild` attribute), when set.
    pub linkedbuild: Option<String>,
    /// Download-on-demand sources.
    pub downloads: Vec<RepositoryDownload>,
    /// Release targets.
    pub release_targets: Vec<ReleaseTarget>,
    /// Host systems (`<hostsystem>`).
    pub hostsystem: Vec<(String, String)>,
}

/// A project meta (`<project>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectMeta {
    /// Project name.
    pub name: String,
    /// The project kind (`kind` attribute on `<project>`), when the
    /// meta carries one: `maintenance`, `maintenance_incident`, or
    /// `maintenance_release`. A canonical meta never carries
    /// `standard`: the server defaults an absent kind to `standard`
    /// on write, so `standard` is normalized to absent at
    /// construction (see `canonicalize`).
    pub kind: Option<String>,
    /// Title, when the meta carries one.
    pub title: Option<String>,
    /// Description, when the meta carries one.
    pub description: Option<String>,
    /// URL, when the meta carries one.
    pub url: Option<String>,
    /// The git source the project syncs from, when it is a
    /// git-backed (scmsync) project.
    pub scmsync: Option<String>,
    /// The devel project, when the meta names one.
    pub devel: Option<String>,
    /// Persons with roles on the project.
    pub persons: Vec<NamedRole>,
    /// Groups with roles on the project.
    pub groups: Vec<NamedRole>,
    /// Repositories.
    pub repositories: Vec<Repository>,
    /// The projects this project maintains (`<maintenance>` with
    /// `<maintains project="..."/>` children), in document order.
    pub maintenance: Vec<String>,
}

impl ProjectMeta {
    /// Canonical form: kind `standard` is absent. The server omits
    /// `standard` on read and defaults an absent kind to `standard`
    /// on write, so a canonical value never holds `Some("standard")`
    /// — on the current side or the desired side, from any entry
    /// point. Every construction point (server parse, file parse,
    /// flag merge) canonicalizes, and the write path canonicalizes
    /// defensively, so a compare can never see the unnormalized form.
    pub fn canonicalize(mut self) -> ProjectMeta {
        if self.kind.as_deref() == Some("standard") {
            self.kind = None;
        }
        self
    }
}

/// A package meta (`<package>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageMeta {
    /// Package name.
    pub name: String,
    /// The project the package lives in.
    pub project: String,
    /// Title, when the meta carries one.
    pub title: Option<String>,
    /// Description, when the meta carries one.
    pub description: Option<String>,
    /// URL, when the meta carries one.
    pub url: Option<String>,
    /// The git source the package syncs from, when it is a
    /// git-backed (scmsync) package.
    pub scmsync: Option<String>,
    /// Release name, when the meta carries one.
    pub releasename: Option<String>,
    /// The devel project and package, when the meta names one.
    pub devel: Option<(String, String)>,
    /// Persons with roles on the package.
    pub persons: Vec<NamedRole>,
    /// Groups with roles on the package.
    pub groups: Vec<NamedRole>,
    /// Build flags (`<build>`), in document order.
    pub build: Vec<BuildFlag>,
}

/// A build flag (`<disable>` / `<enable>`) inside a package meta
/// `<build>` block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildFlag {
    /// Whether the flag enables the build (`<enable>`) rather than
    /// disabling it (`<disable>`).
    pub enabled: bool,
    /// Repository the flag applies to, when set; absent means all
    /// repositories.
    pub repository: Option<String>,
    /// Architecture the flag applies to, when set; absent means all
    /// architectures.
    pub arch: Option<String>,
}

/// A package match from a package search.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageMatch {
    /// Package name.
    pub name: String,
    /// The project the package lives in.
    pub project: String,
    /// Title, when the match carries one.
    pub title: Option<String>,
    /// Description, when the match carries one.
    pub description: Option<String>,
}

/// A published binary from a published-binary search.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishedBinary {
    /// Binary name.
    pub name: String,
    /// The project the binary is published in.
    pub project: String,
    /// The repository the binary is published in.
    pub repository: String,
    /// The architecture the binary is published for.
    pub arch: String,
    /// The source package the binary was built from, when the
    /// search row carries it.
    pub package: Option<String>,
    /// The binary's version, when the search row carries it.
    pub version: Option<String>,
    /// The binary's release, when the search row carries it.
    pub release: Option<String>,
    /// The binary's file name, when the search row carries it.
    pub filename: Option<String>,
    /// The binary's epoch, when the search row carries it.
    pub epoch: Option<String>,
}

/// A published-binary search result: the rows that parsed, and
/// whether the response was incomplete — a malformed row was
/// skipped, the server truncated the result set, or the
/// advertised match count contradicts the parsed rows. An
/// incomplete result never proves the absence of a row class
/// the parsed rows do not show: a skipped or truncated row may
/// have held it. Callers whose question is the absence of a
/// class (for example a binary from another source package)
/// must read `incomplete` and fail closed on it;
/// [`ObsClient::search_published_binaries`](super::ObsClient::search_published_binaries)
/// already judges incompleteness for the narrower "any
/// installable binary" question.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishedBinarySearch {
    /// The published-binary rows that parsed.
    pub binaries: Vec<PublishedBinary>,
    /// True when the response was incomplete (see the type
    /// documentation): absence of a row class is unproven.
    pub incomplete: bool,
}

/// One published version of a package in a repository: the
/// version a distribution repository carries for one architecture.
/// A repository can carry several rows for one package (one per
/// architecture, or several versions side by side), so the read
/// returns a list; an empty list is no published version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishedVersion {
    /// The project whose repository carries this version: the
    /// queried project, or a repository-path target of it.
    pub project: String,
    /// The repository carrying this version.
    pub repository: String,
    /// The architecture this version is published for.
    pub arch: String,
    /// The epoch, when the version carries a non-zero one.
    pub epoch: Option<String>,
    /// The version.
    pub version: String,
    /// The release.
    pub release: String,
    /// The binary's file name, when the answering index carries it.
    pub filename: Option<String>,
    /// Which index answered.
    pub source: PublishedVersionSource,
}

/// Which index a [`PublishedVersion`] came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublishedVersionSource {
    /// The OBS published-binary search index.
    PublishedSearch,
    /// The repository metadata (`repodata`) of a
    /// download-on-demand repository.
    RepositoryMetadata,
}

impl PublishedVersionSource {
    /// The source as the `published-version` output reports it.
    pub fn as_str(self) -> &'static str {
        match self {
            PublishedVersionSource::PublishedSearch => "published-search",
            PublishedVersionSource::RepositoryMetadata => "repository-metadata",
        }
    }
}

impl PublishedBinary {
    /// Whether this entry is an installable binary: a `src` or
    /// `nosrc` entry is a source RPM, not an installable binary.
    /// OBS's publisher treats both `src` and `nosrc` as source RPMs,
    /// so neither resolves a dependency on a published binary.
    pub fn is_installable(&self) -> bool {
        self.arch != "src" && self.arch != "nosrc"
    }
}

/// A package's recorded devel project and package, with the index
/// that answered: the OBS package meta, or the Factory
/// devel-packages file when the meta records no devel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DevelRecord {
    /// The recorded devel project.
    pub project: String,
    /// The recorded devel package.
    pub package: String,
    /// Which index recorded it.
    pub source: DevelSource,
}

/// Which index a devel record came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DevelSource {
    /// The OBS package meta (`<devel>`).
    ObsMeta,
    /// The Factory `pkgs/_meta/devel_packages` file.
    DevelPackages,
}

impl DevelSource {
    /// The source as the `devel-project` output reports it.
    pub fn as_str(self) -> &'static str {
        match self {
            DevelSource::ObsMeta => "obs-meta",
            DevelSource::DevelPackages => "devel-packages",
        }
    }
}

/// A project match from a project search.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectMatch {
    /// Project name.
    pub name: String,
    /// Title, when the match carries one.
    pub title: Option<String>,
    /// Description, when the match carries one.
    pub description: Option<String>,
}

/// The projects whose scmsync URL starts with a prefix, as listed by
/// the id search: the project names on the returned page, the
/// server's total match count, and the page's offset in that total.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScmsyncProjectList {
    /// Project names on this page.
    pub projects: Vec<String>,
    /// The server's total match count.
    pub matches: u32,
    /// The offset of this page in the server's total: the page holds
    /// matches `offset..offset + projects.len()`.
    pub offset: u32,
}

impl ScmsyncProjectList {
    /// Whether more matches exist past this page: the page ends
    /// before the server's total.
    pub fn truncated(&self) -> bool {
        self.offset.saturating_add(self.projects.len() as u32) < self.matches
    }
}

/// An owner of a package or project: the project (and package, when
/// the ownership is package-scoped) the person or group owns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Owner {
    /// The root project the ownership resolves under.
    pub root_project: String,
    /// The project the ownership is in.
    pub project: String,
    /// The package, when the ownership is package-scoped.
    pub package: Option<String>,
    /// Persons with roles on it.
    pub persons: Vec<NamedRole>,
    /// Groups with roles on it.
    pub groups: Vec<NamedRole>,
}

/// A person (`<person>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Person {
    /// Login name.
    pub login: String,
    /// Email address, when the person carries one.
    pub email: Option<String>,
    /// Real name, when the person carries one.
    pub realname: Option<String>,
    /// Account state (`confirmed`, `locked`, ...).
    pub state: String,
}

/// A group definition (`<group>`): the whole document a group
/// write carries. The server rewrites the group from it — the
/// email, the maintainer list and the member list are replaced
/// wholesale, so a field left empty here is cleared there, never
/// preserved.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GroupDefinition {
    /// The group title: the group's name, and the path segment
    /// of the group route.
    pub title: String,
    /// The group email, when the group carries one.
    pub email: Option<String>,
    /// The member logins, in the order given.
    pub members: Vec<String>,
    /// The maintainer logins, in the order given. A maintainer
    /// may also be a member.
    pub maintainers: Vec<String>,
}

/// Whether a package is the same, different, or only on one side
/// of a project diff.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackageDiffStatus {
    /// Same files, same contents.
    Identical,
    /// Files added, removed, or changed.
    Differs,
    /// Only in the old project.
    OnlyInOld,
    /// Only in the new project.
    OnlyInNew,
}

/// One package's diff between two projects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageDiff {
    /// Package name.
    pub name: String,
    /// Whether the package is identical, differs, or is only on one
    /// side.
    pub status: PackageDiffStatus,
    /// The changed files, sorted by name (empty for identical
    /// packages and for packages only on one side).
    pub files: Vec<FilePatch>,
    /// The ids of the open submit requests involving this package in
    /// the new project, when the diff was annotated (empty
    /// otherwise).
    pub requests: Vec<String>,
}

/// Options for [`ObsClient::branch_package`]. All fields are optional
/// except through the method arguments: an unset target means the
/// server default, an unset flag means off. The defaults branch the
/// package into the caller's `home:<user>:branches:<project>` project
/// (the server default), resolving the link source through the devel
/// project when one is registered.
///
/// The flags are the server's `cmd=branch` parameters, named after the
/// behaviour rather than the wire spelling: `no_devel_project` is the
/// server's `ignoredevel`, `new_package` is `missingok` when the source
/// does not exist yet and `newinstance` when it already does (the source
/// is read first, see [`ObsClient::branch_package`]). `with_rpmcrab`
/// is the exception: it is client-side only and has no server
/// parameter.
#[derive(Debug, Clone, Default)]
pub struct BranchOptions {
    /// The branch project. None means the server default — usually
    /// `home:<user>:branches:<source project>`, but the server may
    /// pick another project (an incident project when branching as
    /// maintenance), so the key is omitted; the client derives
    /// the usual default only to probe it for the branch 5xx
    /// retry, never to name the target in the request.
    pub target_project: Option<String>,
    /// The branch package name. None means the source package name
    /// (the key is omitted and the server applies its default).
    pub target_package: Option<String>,
    /// Ignore the devel project when resolving the link source: the
    /// branch links at the project branched from instead of the devel
    /// project. The server's `ignoredevel`.
    pub no_devel_project: bool,
    /// Branch a package that does not exist yet (or that only exists
    /// through a project link): the server's `missingok` when the
    /// source does not exist yet, `newinstance` when it already
    /// does. See [`ObsClient::branch_package`].
    pub new_package: bool,
    /// Overwrite an existing target package. The server's `force`.
    pub force: bool,
    /// Branch from this source revision instead of the latest. The
    /// server's `rev`.
    pub revision: Option<String>,
    /// The link revision the branch records. The server's `linkrev`.
    pub linkrev: Option<String>,
    /// A comment recorded on the branch. The server's `comment`.
    pub comment: Option<String>,
    /// Do not give the branch read access to the source package's
    /// project. The server's `noaccess`.
    pub noaccess: bool,
    /// Add the source project's repositories to the branch project.
    /// The server's `add_repositories`.
    pub add_repositories: bool,
    /// Block the added repositories. Only sent with
    /// `add_repositories`. The server's `add_repositories_block`.
    pub add_repositories_block: Option<String>,
    /// Rebuild the added repositories. Only sent with
    /// `add_repositories`. The server's `add_repositories_rebuild`.
    pub add_repositories_rebuild: Option<String>,
    /// Extend the branch package names with the source project name.
    /// The server's `extend_package_names`.
    pub extend_package_names: bool,
    /// Branch as a maintenance incident. The server's `maintenance`.
    pub maintenance: bool,
    /// Inject the rpmcrab stanza into the branch project's prjconf
    /// after branching, so rpmcrab is the default linter for every
    /// package build in it. Client-side only: no server parameter.
    /// When the stanza is already there, nothing is written.
    pub with_rpmcrab: bool,
}

/// Where a branch landed: the source package and the branch package
/// the server created for it, as reported by the server's
/// `cmd=branch` response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BranchResult {
    /// The project branched from.
    pub source_project: String,
    /// The package branched from.
    pub source_package: String,
    /// The project the branch lives in.
    pub target_project: String,
    /// The branch package name.
    pub target_package: String,
    /// The rpmcrab inject into the branch project's prjconf, when
    /// the branch was asked for it (`BranchOptions::with_rpmcrab`).
    /// None otherwise.
    pub rpmcrab: Option<PrjconfInjectResult>,
}

/// The result of [`ObsClient::copy_package_to_instance`]: the target
/// revision when files were uploaded, plus how many files were
/// copied and how many were already identical on the target.
/// `_link` and `_service:` entries are excluded from both counts:
/// they are never copied, so they are neither copied nor skipped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrossInstanceCopyResult {
    /// The target revision after the copy, or None when nothing was
    /// uploaded: in dry-run, or when every file was already
    /// identical on the target.
    pub revision: Option<u64>,
    /// Files downloaded from the source and uploaded to the target.
    pub copied_files: usize,
    /// Files already identical on the target (same name and md5),
    /// skipped without a download.
    pub skipped_files: usize,
}

/// Options for [`ObsClient::delete_project`]. All fields are
/// optional: an unset flag means off, an unset comment means the
/// server's default.
#[derive(Debug, Clone, Default)]
pub struct DeleteProjectOptions {
    /// Delete the project with all its packages. Without this, a
    /// project holding packages is refused — the server deletes a
    /// non-empty project without complaint, so the guard is
    /// client-side.
    pub recursive: bool,
    /// Ignore other projects depending on this one. The server's
    /// `force`.
    pub force: bool,
    /// A comment recorded on the delete. The server's `comment`.
    pub comment: Option<String>,
}

/// Options for [`ObsClient::delete_package`]. All fields are
/// optional: an unset flag means off, an unset message means the
/// server's default.
#[derive(Debug, Clone, Default)]
pub struct DeletePackageOptions {
    /// Ignore open submit requests involving the package. The
    /// server's `force`.
    pub force: bool,
    /// A message recorded on the delete. The server's `comment`.
    pub message: Option<String>,
}

/// Options for [`ObsClient::aggregate_package`]. All fields are
/// optional: an unset flag means off, an empty repository map means
/// no repository mappings.
#[derive(Debug, Clone, Default)]
pub struct AggregateOptions {
    /// Map source repositories to target repositories, as
    /// (source, target) pairs: `<repository target="..." source="..."/>`
    /// entries on the `_aggregate` file.
    pub repository_map: Vec<(String, String)>,
    /// Aggregate binaries only, not the sources. The server's
    /// `<nosources/>`.
    pub no_sources: bool,
    /// Disable publishing of the aggregate package: a
    /// `<publish><disable/></publish>` is added to the target meta.
    pub disable_publish: bool,
    /// Bypass the opt-in devel-project write guard
    /// (`GEECTL_GUARD_DEVEL_WRITES=1`): aggregate into the
    /// package's devel project directly. Without it, an opted-in
    /// guard refuses the aggregation.
    pub force: DevelGuardBypass,
}

/// Options for [`ObsClient::release_package`] and
/// [`ObsClient::release_project`]. All fields are optional: an unset
/// value means the server's default.
#[derive(Debug, Clone, Default)]
pub struct ReleaseOptions {
    /// Release only binaries from this repository. The server's
    /// `repository`. Required when `target_project` is set.
    pub repository: Option<String>,
    /// Release only binaries for this architecture. The server's
    /// `arch`.
    pub architecture: Option<String>,
    /// Release only to this project. The server's `target_project`.
    /// Needs `repository` and `target_repository`.
    pub target_project: Option<String>,
    /// Release only to this repository in the target project. The
    /// server's `target_repository`. Needs `target_project`.
    pub target_repository: Option<String>,
    /// Rename binaries during the release using this release tag.
    /// The server's `setrelease`.
    pub set_release: Option<String>,
    /// Run the release immediately instead of queueing it as a job.
    /// The server's `nodelay`.
    pub no_delay: bool,
}

/// The operation a trigger token authorises: the server's
/// `operation` on `POST /person/<login>/token`. The API accepts
/// only these four; any other operation is refused by the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum TokenOperation {
    /// Run source services: the `runservice` trigger.
    Runservice,
    /// Rebuild packages: the `rebuild` trigger.
    Rebuild,
    /// Release packages: the `release` trigger.
    Release,
    /// Run SCM/CI workflows: the `workflow` trigger.
    Workflow,
}

impl Default for TokenOperation {
    /// The default exists only so `CreateTokenOptions` can derive
    /// `Default` for struct-update syntax; `create_token` always
    /// sends an operation, so the server's default for a missing
    /// operation is never exercised.
    fn default() -> Self {
        TokenOperation::Runservice
    }
}

impl TokenOperation {
    /// The wire spelling: the server's `operation` value.
    pub fn as_str(self) -> &'static str {
        match self {
            TokenOperation::Runservice => "runservice",
            TokenOperation::Rebuild => "rebuild",
            TokenOperation::Release => "release",
            TokenOperation::Workflow => "workflow",
        }
    }
}

/// Options for [`ObsClient::create_token`]. The project and the
/// package go together: both scope the token to a package, neither
/// leaves it global.
#[derive(Debug, Clone, Default)]
pub struct CreateTokenOptions {
    /// The operation the token authorises. The server's
    /// `operation`.
    pub operation: TokenOperation,
    /// The project of the package the token is scoped to. The
    /// server's `project`; sent only with a package.
    pub project: Option<String>,
    /// The package the token is scoped to. The server's `package`.
    pub package: Option<String>,
    /// A description identifying the token, at most 64 characters.
    /// The server's `description`.
    pub description: Option<String>,
    /// The SCM personal access token OBS uses to talk to the SCM on
    /// the user's behalf. The server's `scm_token`; meaningful only
    /// for workflow tokens.
    pub scm_token: Option<SecretValue>,
}

/// A token just created by [`ObsClient::create_token`]: the id and
/// the secret, which the server returns once, at creation — it is
/// never shown again.
#[derive(Clone, PartialEq, Eq)]
pub struct CreatedToken {
    /// The token's id, for listing and deleting it.
    pub id: u64,
    /// The token secret. Shown once, at creation.
    pub token: SecretValue,
    /// The operation the token authorises.
    pub operation: TokenOperation,
    /// The project of the package the token is scoped to, if any.
    pub project: Option<String>,
    /// The package the token is scoped to, if any.
    pub package: Option<String>,
    /// The description identifying the token, if any.
    pub description: Option<String>,
}

impl std::fmt::Debug for CreatedToken {
    /// The secret is never shown in debug output: it is printed
    /// once, at creation, and a `{created:?}` anywhere else must
    /// not leak it.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CreatedToken")
            .field("id", &self.id)
            .field("token", &"[redacted]")
            .field("operation", &self.operation)
            .field("project", &self.project)
            .field("package", &self.package)
            .field("description", &self.description)
            .finish()
    }
}

/// One token of the authenticated user, as listed by
/// [`ObsClient::list_tokens`]: the server's `<entry>` of
/// `GET /person/<login>/token`. The kind is the server's `kind`
/// verbatim — it is not always one of the four operations (an
/// older token lists as `token`), so it is not parsed into
/// [`TokenOperation`].
#[derive(Clone, PartialEq, Eq)]
pub struct TokenEntry {
    /// The token's id, for deleting it.
    pub id: u64,
    /// The token secret, as the server lists it.
    pub token: SecretValue,
    /// The kind of token, as the server lists it.
    pub kind: String,
    /// The description identifying the token, if any.
    pub description: Option<String>,
    /// Whether the token is enabled.
    pub enabled: bool,
    /// When the token last triggered, if ever.
    pub triggered_at: Option<String>,
    /// The project of the package the token is scoped to, if any.
    pub project: Option<String>,
    /// The package the token is scoped to, if any.
    pub package: Option<String>,
}

impl std::fmt::Debug for TokenEntry {
    /// The secret is never shown in debug output: the list result
    /// prints it, and a `{entry:?}` anywhere else must not leak it.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenEntry")
            .field("id", &self.id)
            .field("token", &"[redacted]")
            .field("kind", &self.kind)
            .field("description", &self.description)
            .field("enabled", &self.enabled)
            .field("triggered_at", &self.triggered_at)
            .field("project", &self.project)
            .field("package", &self.package)
            .finish()
    }
}

/// The status filter for [`ObsClient::wipe_binaries`]: wipe only
/// the binaries of packages in this build state. The server's
/// `code` parameter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WipeCode {
    /// Packages whose build is disabled. The server's
    /// `code=disabled`.
    Disabled,
    /// Packages whose build failed. The server's `code=failed`.
    Failed,
    /// Packages whose sources are bad. The server's `code=broken`.
    Broken,
    /// Packages with dependency errors. The server's
    /// `code=unresolvable`.
    Unresolvable,
}

impl WipeCode {
    /// The wire spelling: the server's `code` value.
    pub fn as_str(self) -> &'static str {
        match self {
            WipeCode::Disabled => "disabled",
            WipeCode::Failed => "failed",
            WipeCode::Broken => "broken",
            WipeCode::Unresolvable => "unresolvable",
        }
    }
}

/// Options for [`ObsClient::wipe_binaries`]. At least one scope
/// selector is required: `all`, `arch`, `repository`, or a
/// non-empty `codes` — an unscoped wipe would delete every binary
/// in the project, so osc refuses it too.
#[derive(Debug, Clone, Default)]
pub struct WipeBinariesOptions {
    /// The package to wipe. None wipes the whole project. The
    /// server's `package`.
    pub package: Option<String>,
    /// Wipe only binaries for this architecture. The server's
    /// `arch`.
    pub arch: Option<String>,
    /// Wipe only binaries for this repository. The server's
    /// `repository`.
    pub repository: Option<String>,
    /// Wipe all binaries regardless of package status. The
    /// unfiltered request: no `code` is sent. Combines with no
    /// status filter.
    pub all: bool,
    /// Wipe only binaries of packages in these build states: one
    /// request per code, in order. The server's `code` parameter.
    pub codes: Vec<WipeCode>,
}

/// Options for [`ObsClient::add_channels`]. Both fields are off
/// by default: the channels are added disabled, as the server's
/// default `add_disabled` mode.
#[derive(Debug, Clone, Default)]
pub struct AddChannelsOptions {
    /// Enable all added channels, including the ones disabled by
    /// default. The server's `mode=enable_all`. Mutually exclusive
    /// with `skip_disabled`.
    pub enable_all: bool,
    /// Skip disabled channels: add the channel packages but not
    /// their repositories. The server's `mode=skip_disabled`.
    /// Mutually exclusive with `enable_all`.
    pub skip_disabled: bool,
}

/// Options for [`ObsClient::add_containers`].
#[derive(Debug, Clone, Default)]
pub struct AddContainersOptions {
    /// Extend the package names with the container names when
    /// adding. The server's `extend_package_names=1`.
    pub extend_package_names: bool,
}

/// Options for [`ObsClient::create_package_with_options`]. All
/// fields are optional: no scmsync means an OBS-native package, no
/// force means an existing package is refused rather than
/// overwritten.
#[derive(Debug, Clone, Default)]
pub struct CreatePackageOptions {
    /// The git repository and branch the package syncs its sources
    /// from, as `url#branch`. The server's `<scmsync>`. The fragment
    /// (the branch name) is required.
    pub scmsync: Option<String>,
    /// Overwrite the package when it already exists. Without force
    /// an existing package is refused.
    pub force: bool,
}

/// Whether a write may bypass the opt-in devel-project write guard
/// (`GEECTL_GUARD_DEVEL_WRITES=1`): a named value instead of a bare
/// `force: bool`, so a call site cannot mistake the guard bypass for
/// another force (overwriting an existing package, replacing a link,
/// overriding open reviews). `Enforce` is the default: the guard
/// refuses a write into the package's devel project while it is on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DevelGuardBypass {
    /// Enforce the guard: refuse the write when the guard is on and
    /// the target is the package's devel project.
    #[default]
    Enforce,
    /// Bypass the guard: write into the devel project directly.
    Bypass,
}

impl DevelGuardBypass {
    /// From a guard-bypass flag: set means bypass, unset means enforce.
    /// The single conversion point from the CLI bool to the named
    /// value; library code never converts a bool itself.
    pub fn from_flag(bypass: bool) -> Self {
        if bypass { Self::Bypass } else { Self::Enforce }
    }

    /// True when the guard is bypassed.
    pub fn bypasses(self) -> bool {
        matches!(self, Self::Bypass)
    }
}

/// Options for [`ObsClient::copy_package`]. All fields are optional:
/// an unset revision means the latest, an unset flag means off.
#[derive(Debug, Clone, Default)]
pub struct CopyOptions {
    /// The source revision to copy (a number or an md5). None means
    /// the latest. The server's `orev`.
    pub revision: Option<String>,
    /// Keep the source package's link when copying a link package.
    /// The server's `keeplink`.
    pub keep_link: bool,
    /// Copy the expanded source (the link resolved) instead of the
    /// link itself. The server's `expand`.
    pub expand: bool,
    /// A comment recorded on the copy. The server's `comment`.
    pub comment: Option<String>,
    /// Do not run source services on the copied files. The server's
    /// `noservice`.
    pub noservice: bool,
    /// Do not update the source package when copying a link onto its
    /// target. The server's `dontupdatesource`.
    pub dont_update_source: bool,
    /// Carry the source revision's vrev over to the copy. The
    /// server's `withvrev`.
    pub with_vrev: bool,
    /// Bypass the opt-in devel-project write guard
    /// (`GEECTL_GUARD_DEVEL_WRITES=1`): copy into the package's
    /// devel project directly. Without it, an opted-in guard
    /// refuses the copy. Not a server option: the guard reads it
    /// client-side, so it never reaches the copy query.
    pub force: DevelGuardBypass,
}

/// Options for [`ObsClient::copy_project`]. All fields are optional:
/// an unset flag means off. The copy runs as a background job unless
/// `no_delay` is set.
#[derive(Debug, Clone, Default)]
pub struct CopyProjectOptions {
    /// Copy the built binaries as well. Admin-only on the server.
    /// The server's `withbinaries`.
    pub with_binaries: bool,
    /// Copy the full history. The server's `withhistory`.
    pub with_history: bool,
    /// Make the copied project older than the source (for rebuild
    /// ordering). The server's `makeolder`.
    pub make_older: bool,
    /// Make the origin older than the copy. The server's
    /// `makeoriginolder`.
    pub make_origin_older: bool,
    /// Do not run source services on the copied files. The server's
    /// `noservice`.
    pub noservice: bool,
    /// Re-sign the copied packages. The server's `resign`.
    pub resign: bool,
    /// A comment recorded on the copy. The server's `comment`.
    pub comment: Option<String>,
    /// Run the copy synchronously and wait for it, instead of the
    /// server default of queueing it as a job (which answers
    /// `invoked`). The server's `nodelay`.
    pub no_delay: bool,
}

/// Options for [`ObsClient::link_package`]. All fields are optional:
/// an unset revision means no pin, an unset flag means off.
#[derive(Debug, Clone, Default)]
pub struct LinkOptions {
    /// Replace an existing link in the target package. Without it,
    /// linking onto a package that already has a link is refused.
    pub force: bool,
    /// Pin the link at this source revision (a number or an md5).
    /// The server's `rev` attribute on the link.
    pub revision: Option<String>,
    /// The link's vrev attribute.
    pub vrev: Option<String>,
    /// The link's cicount attribute.
    pub cicount: Option<String>,
    /// Allow the link to point at a package that does not exist yet.
    /// The server's `missingok` attribute on the link.
    pub missing_target: bool,
    /// Disable building the target package. The server's
    /// `<build><disable/></build>` in the target meta.
    pub disable_build: bool,
    /// Disable publishing the target package. The server's
    /// `<publish><disable/></publish>` in the target meta.
    pub disable_publish: bool,
}

/// Which revision a link is set to by [`ObsClient::set_link_rev`].
/// The revision is the link target's revision the link expands at:
/// a number, an md5, or nothing (the link follows the target).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinkRevision {
    /// The link target's latest revision (its directory `rev`).
    Latest,
    /// Exactly this revision: a number or an md5. Set without
    /// fetching anything — the revision is taken as given.
    Pinned(String),
    /// The link target's latest revision, expanded: the directory
    /// `rev` at `expand=1` (the expanded srcmd5) with its `vrev`.
    Expanded,
    /// This revision, expanded: the directory `rev` at the pinned
    /// revision with `expand=1` (the expanded srcmd5) with its
    /// `vrev`.
    PinnedExpanded(String),
    /// No revision: the link follows its target. The `rev` and the
    /// `vrev` are both stripped from the link.
    Unset,
}

/// How a dedup search narrows the returned actions beyond their type,
/// checked client-side in [`parse_request_ids_for_action`]. The search
/// match cannot express these: a delete search cannot match "no target
/// package" (the whole-project form), so a package filing's search
/// would never see an open whole-project delete; the server's
/// incident identity includes the release project
/// (`BsRequestActionMaintenanceIncident#uniq_key`), which the search
/// does not match on; and the server's maintenance-release refusal
/// covers the target's prefix family (`<prefix>.<anything>` — the
/// incident extension files releases under
/// `<package>.<incident-number>`), which the search does not match
/// on. The forward supersede search narrows the same way, on the hop
/// identity — source plus target in one action.
#[derive(Debug, Clone, Copy)]
pub(crate) enum ActionShape<'a> {
    /// Any action of the type counts.
    Any,
    /// Only actions whose target release project is `release_project`,
    /// matched exactly: when it is `None`, only a stored action with
    /// no release project matches. A filing without a release project
    /// cannot prove the same identity against a stored value — the
    /// server resolves the filing-time value from the link, so an open
    /// incident carrying another release project is a different
    /// incident, not a duplicate to supersede. That under-matches the
    /// narrow case where the link resolves to the stored value (the
    /// filing then files fresh instead of superseding); resolving it
    /// client-side would need a link read the library has no
    /// operation for.
    ReleaseProject(Option<&'a str>),
    /// Only delete actions whose target shape conflicts with the
    /// filing target: a whole-project open delete blocks any delete in
    /// the project; a package open delete blocks the same package; a
    /// repository open delete blocks the same repository and a
    /// whole-project filing.
    DeleteTarget {
        package: Option<&'a str>,
        repository: Option<&'a str>,
    },
    /// Only submit actions for one forward hop: the action's
    /// `<source>` names `source_project`/`source_package` and its
    /// `<target>` names `target_project`/`target_package`, in the
    /// same action. An action whose source or target cannot be read
    /// does not count: superseding a request that cannot be verified
    /// as the same hop is the overbroad supersede this shape exists
    /// to prevent, so an unverifiable action slips past instead of
    /// blocking fail-closed.
    SubmitHop {
        source_project: &'a str,
        source_package: &'a str,
        target_project: &'a str,
        target_package: &'a str,
    },
    /// Only release actions whose `<source>` names `source_project` —
    /// and `source_package` when given — in the same action. A stored
    /// source with no package is a project-level release: it covers
    /// every package, so it matches a per-package check too. The
    /// search already narrows to requests with a release action and
    /// a matching source, but its predicates are request-level: a
    /// mixed-type multi-action request (a release for another source
    /// plus a submit from this one) matches the search while no
    /// single release action carries this source. The shape re-checks
    /// within one action, the way `SubmitHop` does for submits. An
    /// action with no `<source>` at all blocks fail-closed: a release
    /// action without a source is malformed, and slipping past the
    /// dedup would file a duplicate.
    ReleaseSource {
        source_project: &'a str,
        source_package: Option<&'a str>,
    },
    /// Only maintenance-release actions whose target package is the
    /// filing target, or — when `prefix_family` is set — starts with
    /// the filing target's prefix (the target minus a trailing
    /// numeric incident suffix, plus `.`): the server refuses a
    /// release on an exact target match, and for a non-patchinfo
    /// source also when an open release targets the same prefix
    /// (`BsRequestActionMaintenanceRelease#check_permissions!`:
    /// `target_package = ? or target_package like '<prefix>.%'`).
    /// A patchinfo source refuses on the exact match only, so
    /// `prefix_family` is false for it. A dotted base package keeps
    /// its whole name as the prefix: only a numeric last segment is
    /// an incident suffix.
    MaintenanceReleaseTarget {
        target_package: &'a str,
        prefix_family: bool,
    },
    /// Only add-role actions granting `group` the `role` on
    /// `target_project` itself — project-level, no target
    /// package. The required-maintainer remediation dedupes on
    /// this exact grant: an unrelated open add-role (another
    /// person or group, another role, or the same grant scoped
    /// to one package) does not satisfy a project-level
    /// requirement and must not block filing the remediation.
    /// The target project is re-checked in the action, not only
    /// in the search predicates, which are request-level.
    AddRoleGrantee {
        target_project: &'a str,
        group: &'a str,
        role: &'a str,
    },
}

/// Whether `inner` carries more than one `<element>`, through
/// the shared descendant walk: an element hidden in a comment or
/// CDATA section does not count, and a nested second element is
/// a duplicate, not part of the outer element whole. None when the
/// element is malformed — the action is malformed, never a match
/// or a non-match.
fn duplicate_action_element(inner: &str, element: &str) -> Option<bool> {
    xml_has_duplicate_descendant(inner, element)
}

impl<'a> ActionShape<'a> {
    /// True when an action whose inner XML is `inner` (None when the
    /// action tag is self-closing, so it has no target) counts for
    /// this shape. `ReleaseProject` matches the stored release project
    /// exactly: `None` matches only a stored action with no release
    /// project, so a filing without one never supersedes an open
    /// incident for another release project. A target-less action
    /// blocks for every other shape: for `DeleteTarget` it reads as
    /// carrying nothing, and for `ReleaseProject(Some(_))` a missing
    /// target is malformed, so it blocks fail-closed rather than
    /// slipping past the dedup. For `SubmitHop` and
    /// `MaintenanceReleaseTarget` the direction is the other way: an
    /// action that cannot be verified as the hop or the release never
    /// counts, because counting it would supersede a request that is
    /// not the same hop, or refuse a filing that is not the same
    /// release. `AddRoleGrantee` is exact the same way: only the
    /// named project-level grant counts, and a malformed
    /// person/group element fails closed. For `ReleaseSource` the
    /// direction is fail-closed like
    /// `ReleaseProject`: an action with no `<source>` counts, because
    /// a release action without a source is malformed, and a source
    /// with no package counts for any package, because a
    /// project-level release covers every package.
    pub(crate) fn matches_action(&self, inner: Option<&str>) -> Option<bool> {
        // A duplicate attribute or unknown entity on a source or
        // target tag would read first-wins or fabricated: the
        // action is malformed, never a match or a non-match.
        if let Some(inner) = inner {
            for element in ["source", "target"] {
                if duplicate_action_element(inner, element)? {
                    return None;
                }
                if let Some(tag) = find_element_tag(inner, element) {
                    if tag_has_duplicate_attr(tag) {
                        return None;
                    }
                    for attr in ["project", "package", "repository", "releaseproject"] {
                        if tag_attr(tag, attr).is_some_and(|value| !valid_entity_refs(&value)) {
                            return None;
                        }
                    }
                }
            }
        }
        // Attribute values compare resolved: a known entity in a
        // stored name is that name, not a non-match.
        let attr = |tag: &str, name: &str| {
            tag_attr(tag, name).map(|value| xml_unescape(&value).trim().to_string())
        };
        Some(match self {
            ActionShape::Any => true,
            ActionShape::ReleaseProject(expected) => {
                let target = inner.and_then(|inner| find_element_tag(inner, "target"));
                match target {
                    // No target element at all: the stored action
                    // carries no release project — it matches a filing
                    // that names none, and blocks fail-closed for one
                    // that names one, rather than slipping past the
                    // dedup.
                    None => true,
                    Some(tag) => attr(tag, "releaseproject").as_deref() == *expected,
                }
            }
            ActionShape::DeleteTarget {
                package,
                repository,
            } => {
                let target = inner.and_then(|inner| find_element_tag(inner, "target"));
                let open_package = target.and_then(|tag| attr(tag, "package"));
                let open_repository = target.and_then(|tag| attr(tag, "repository"));
                // A whole-project open delete (neither set) blocks any
                // delete; a package/repository open delete blocks only
                // the same target — and a repository open delete also
                // blocks a whole-project filing, whose target subsumes
                // it (the server's delete identity carries no
                // repository, so the two share the key).
                let open_whole_project = open_package.is_none() && open_repository.is_none();
                let same_package = open_package.is_some() && open_package.as_deref() == *package;
                let same_repository =
                    open_repository.is_some() && open_repository.as_deref() == *repository;
                let repo_blocks_whole_project =
                    open_repository.is_some() && package.is_none() && repository.is_none();
                open_whole_project || same_package || same_repository || repo_blocks_whole_project
            }
            ActionShape::SubmitHop {
                source_project,
                source_package,
                target_project,
                target_package,
            } => {
                let source = inner.and_then(|inner| find_element_tag(inner, "source"));
                let target = inner.and_then(|inner| find_element_tag(inner, "target"));
                let source_matches = source.is_some_and(|tag| {
                    attr(tag, "project").as_deref() == Some(source_project)
                        && attr(tag, "package").as_deref() == Some(source_package)
                });
                let target_matches = target.is_some_and(|tag| {
                    attr(tag, "project").as_deref() == Some(target_project)
                        && attr(tag, "package").as_deref() == Some(target_package)
                });
                source_matches && target_matches
            }
            ActionShape::ReleaseSource {
                source_project,
                source_package,
            } => {
                let source_package = *source_package;
                let source = inner.and_then(|inner| find_element_tag(inner, "source"));
                match source {
                    // No source element at all: fail closed — a
                    // release action with no source is malformed,
                    // and counting it as a match blocks the filing
                    // rather than slipping past the dedup.
                    None => true,
                    Some(tag) => {
                        attr(tag, "project").as_deref() == Some(*source_project)
                            && source_package.is_none_or(|package| {
                                // A stored source with no package is
                                // a project-level release: it covers
                                // every package, so it blocks a
                                // per-package filing too.
                                attr(tag, "package")
                                    .as_deref()
                                    .is_none_or(|found| found == package)
                            })
                    }
                }
            }
            ActionShape::MaintenanceReleaseTarget {
                target_package,
                prefix_family,
            } => {
                let target = inner.and_then(|inner| find_element_tag(inner, "target"));
                let open_package = target.and_then(|tag| attr(tag, "package"));
                // An action whose target package cannot be read never
                // counts: counting it would refuse a filing that is
                // not the same release.
                let Some(open_package) = open_package else {
                    return Some(false);
                };
                if open_package.as_str() == *target_package {
                    return Some(true);
                }
                if !*prefix_family {
                    return Some(false);
                }
                // The prefix is the filing target minus a trailing
                // numeric incident suffix (`foo.19707` -> `foo`,
                // `foo.bar.19707` -> `foo.bar`); a target whose last
                // segment is not numeric is a dotted base package and
                // keeps its whole name (`foo.bar` -> `foo.bar`), so
                // an open `foo.qux` does not block it. An open
                // release under `<prefix>.anything` blocks too. The
                // dot boundary matters: `foobar` shares the prefix
                // `foo` but is a different package, not a member of
                // the family. The match mirrors the server's `like
                // '<prefix>.%'`: `_` in the prefix matches any one
                // character, so an open `fooxbar.1` counts for a
                // filing target `foo_bar`.
                let prefix = release_prefix(target_package);
                like_family_match(&open_package, prefix)
            }
            ActionShape::AddRoleGrantee {
                target_project,
                group,
                role,
            } => {
                // A duplicate person/group element, a duplicate
                // attribute, or an unknown entity on a grantee
                // tag would read first-wins or fabricated: the
                // action is malformed, never a match or a
                // non-match, like the source/target pre-check.
                if let Some(inner) = inner {
                    for element in ["person", "group"] {
                        if duplicate_action_element(inner, element)? {
                            return None;
                        }
                        if let Some(tag) = find_element_tag(inner, element) {
                            if tag_has_duplicate_attr(tag) {
                                return None;
                            }
                            for attr in ["name", "role"] {
                                if tag_attr(tag, attr)
                                    .is_some_and(|value| !valid_entity_refs(&value))
                                {
                                    return None;
                                }
                            }
                        }
                    }
                }
                let target = inner.and_then(|inner| find_element_tag(inner, "target"));
                let target_matches = target.is_some_and(|tag| {
                    attr(tag, "project").as_deref() == Some(target_project)
                        && attr(tag, "package").is_none()
                });
                let group_matches = inner
                    .and_then(|inner| find_element_tag(inner, "group"))
                    .is_some_and(|tag| {
                        attr(tag, "name").as_deref() == Some(group)
                            && attr(tag, "role").as_deref() == Some(role)
                    });
                target_matches && group_matches
            }
        })
    }
}

/// The prefix of a maintenance-release filing target: the target
/// minus a trailing numeric incident suffix (`foo.19707` -> `foo`,
/// `foo.bar.19707` -> `foo.bar`); a target whose last segment is
/// not numeric keeps its whole name (`foo.bar` -> `foo.bar`). The
/// server strips the last segment unconditionally, so it refuses a
/// dotted base on a sibling's open release where this does not —
/// the server stays the backstop for that wider refusal.
fn release_prefix(target_package: &str) -> &str {
    match target_package.rsplit_once('.') {
        Some((prefix, suffix))
            if !suffix.is_empty() && suffix.bytes().all(|byte| byte.is_ascii_digit()) =>
        {
            prefix
        }
        _ => target_package,
    }
}

/// True when an open target package is in the prefix family: it
/// starts with `prefix` plus a `.` boundary, mirroring the
/// server's `like '<prefix>.%'` — `_` in the prefix matches any
/// one character, everything else matches literally, and the
/// trailing `%` matches anything.
fn like_family_match(open_package: &str, prefix: &str) -> bool {
    let mut open = open_package.chars();
    for expected in prefix.chars() {
        match open.next() {
            None => return false,
            Some(found) if expected == '_' || expected == found => {}
            Some(_) => return false,
        }
    }
    // The dot boundary: the open name must continue with `.` after
    // the prefix, so `foobar` is not in the family of `foo`.
    matches!(open.next(), Some('.'))
}

/// What a dedup check matches on: the action type plus the
/// source/target names of the action. Only the parts present are
/// matched — a delete request has no source, a whole-project delete
/// has neither a target package nor a repository, and a maintenance
/// incident target has no package. The `shape` narrows the returned
/// actions client-side where the search cannot. The struct keeps the
/// search and the filing-dedup helper from growing a parameter per part.
pub(crate) struct ActionTarget<'a> {
    pub(crate) action_type: &'a str,
    pub(crate) source_project: Option<&'a str>,
    pub(crate) source_package: Option<&'a str>,
    pub(crate) target_project: &'a str,
    pub(crate) target_package: Option<&'a str>,
    pub(crate) target_repository: Option<&'a str>,
    pub(crate) shape: ActionShape<'a>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::debug::Debug;

    #[test]
    fn action_shape_rejects_nested_singleton_duplicates() {
        // A nested second source/target/person/group is a
        // duplicate the shape check refuses, not part of the
        // outer element whole.
        for inner in [
            "<source project=\"a\" package=\"foo\"><source project=\"x\" package=\"foo\"/></source><target project=\"b\" package=\"foo\"/>",
            "<source project=\"a\" package=\"foo\"/><target project=\"b\" package=\"foo\"><target project=\"x\" package=\"foo\"/></target>",
        ] {
            assert_eq!(
                ActionShape::Any.matches_action(Some(inner)),
                None,
                "{inner}"
            );
        }
        let add_role = ActionShape::AddRoleGrantee {
            target_project: "b",
            group: "g",
            role: "maintainer",
        };
        for inner in [
            "<target project=\"b\"/><group name=\"g\" role=\"maintainer\"><group name=\"h\" role=\"maintainer\"/></group>",
            "<target project=\"b\"/><person name=\"p\" role=\"maintainer\"><person name=\"q\" role=\"maintainer\"/></person><group name=\"g\" role=\"maintainer\"/>",
        ] {
            assert_eq!(add_role.matches_action(Some(inner)), None, "{inner}");
        }
    }

    #[test]
    fn cve_id_parse_validates_shape() {
        assert_eq!(
            CveId::parse("CVE-2026-12345").unwrap().as_str(),
            "CVE-2026-12345"
        );
        // Lowercase input normalizes to uppercase.
        assert_eq!(
            CveId::parse("cve-2026-12345").unwrap().as_str(),
            "CVE-2026-12345"
        );
        assert!(CveId::parse("CVE-1998-12345").is_err());
        assert!(CveId::parse("CVE-2026-123").is_err());
        assert!(CveId::parse("CVE-2026-abc").is_err());
        assert!(CveId::parse("2026-12345").is_err());
        assert!(CveId::parse("CVE-2026").is_err());
    }

    #[test]
    fn cve_id_serde_round_trip_validates() {
        let cve: CveId = "CVE-2026-12345".parse().unwrap();
        let json = serde_json::to_string(&cve).unwrap();
        assert_eq!(json, "\"CVE-2026-12345\"");
        let back: CveId = serde_json::from_str(&json).unwrap();
        assert_eq!(back, cve);
        // The deserialization boundary refuses an invalid id, not stores it.
        assert!(serde_json::from_str::<CveId>("\"not-a-cve\"").is_err());
    }

    #[test]
    fn changelog_names_cve_present_absent_and_boundaries() {
        let cve = CveId::parse("CVE-2026-12345").unwrap();
        let changelog = "- CVE-2026-12345: fix the overflow (bsc#1234567)\n";
        assert!(changelog_names_cve(changelog, &cve));
        assert!(!changelog_names_cve("", &cve));
        assert!(!changelog_names_cve("- Update to version 2.0.\n", &cve));
        // Case-insensitive.
        assert!(changelog_names_cve("- fixed cve-2026-12345\n", &cve));
        // A longer number that merely starts with this id does not match.
        assert!(!changelog_names_cve(
            "- Fix CVE-2026-123456.\n",
            &CveId::parse("CVE-2026-12345").unwrap()
        ));
        // A longer token that merely contains the id does not match.
        assert!(!changelog_names_cve("- Fix XCVE-2026-12345.\n", &cve));
        // A trailing letter means a longer token, not this CVE.
        assert!(!changelog_names_cve("- Fix CVE-2026-12345a.\n", &cve));
        assert!(changelog_names_cve("- Fix (CVE-2026-12345).\n", &cve));
    }

    #[test]
    fn dry_run_is_the_default() {
        assert!(DryRun::default().enabled());
        assert!(!DryRun::default().live());
        assert!(DryRun::new(false).live());
    }

    #[test]
    fn dry_run_allow_blocks_and_records() {
        let dry = DryRun::new(true);
        assert!(!dry.allow("write the queue file"));
        assert_eq!(dry.plan(), vec!["[dry-run] would: write the queue file"]);
        let live = DryRun::new(false);
        assert!(live.allow("write the queue file"));
        assert!(live.plan().is_empty());
    }

    #[test]
    fn dry_run_note_strips_terminal_controls_but_keeps_newlines() {
        // A note carrying caller-supplied free text must not hand
        // the terminal a control character: the escape is stripped,
        // while the newline survives for the multi-line would-be
        // request dumps.
        let dry = DryRun::new(true);
        dry.note("description: a\x1bb\nc");
        assert_eq!(dry.plan(), vec!["[dry-run] description: a\nc"]);
    }

    #[test]
    fn revision_spec_parses_numbers_and_md5s() {
        assert_eq!(RevisionSpec::parse("1").unwrap(), RevisionSpec::Rev(1));
        assert_eq!(RevisionSpec::parse("123").unwrap(), RevisionSpec::Rev(123));
        let md5 = "0123456789abcdef0123456789abcdef";
        assert_eq!(
            RevisionSpec::parse(md5).unwrap(),
            RevisionSpec::Md5(md5.to_string())
        );
        // An uppercase hex md5 normalizes to lowercase.
        assert_eq!(
            RevisionSpec::parse("0123456789ABCDEF0123456789ABCDEF").unwrap(),
            RevisionSpec::Md5(md5.to_string())
        );
        // A 40-hex SHA parses, normalizing to lowercase.
        let sha = "0123456789abcdef0123456789abcdef01234567";
        assert_eq!(
            RevisionSpec::parse(sha).unwrap(),
            RevisionSpec::Sha(sha.to_string())
        );
        assert_eq!(
            RevisionSpec::parse("0123456789ABCDEF0123456789ABCDEF01234567").unwrap(),
            RevisionSpec::Sha(sha.to_string())
        );
        // A 39-hex string is neither an md5 nor a SHA.
        assert!(RevisionSpec::parse("0123456789abcdef0123456789abcdef0123456").is_err());
        assert!(RevisionSpec::parse("").is_err());
        assert!(RevisionSpec::parse("0").is_err());
        assert!(RevisionSpec::parse("abc").is_err());
        assert!(RevisionSpec::parse("0123456789abcdef").is_err());
        assert!(RevisionSpec::parse("1:2").is_err());
    }

    #[test]
    fn revision_range_parses_the_option_form() {
        // `""` / `":"` → (None, None).
        assert_eq!(
            RevisionRange::parse("").unwrap(),
            RevisionRange {
                from: None,
                to: None
            }
        );
        assert_eq!(
            RevisionRange::parse(":").unwrap(),
            RevisionRange {
                from: None,
                to: None
            }
        );
        // `"1"` → ("1", None); `"1:2"` → ("1", "2").
        assert_eq!(
            RevisionRange::parse("1").unwrap(),
            RevisionRange {
                from: Some(RevisionSpec::Rev(1)),
                to: None
            }
        );
        assert_eq!(
            RevisionRange::parse("1:2").unwrap(),
            RevisionRange {
                from: Some(RevisionSpec::Rev(1)),
                to: Some(RevisionSpec::Rev(2))
            }
        );
        // 32-hex md5 → (hash, None); hash1:hash2.
        let hash1 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let hash2 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        assert_eq!(
            RevisionRange::parse(hash1).unwrap(),
            RevisionRange {
                from: Some(RevisionSpec::Md5(hash1.to_string())),
                to: None
            }
        );
        assert_eq!(
            RevisionRange::parse(&format!("{hash1}:{hash2}")).unwrap(),
            RevisionRange {
                from: Some(RevisionSpec::Md5(hash1.to_string())),
                to: Some(RevisionSpec::Md5(hash2.to_string()))
            }
        );
        // A SHA is not a range bound — and the refusal keeps the one SHA wording, not the generic range error.
        let err = RevisionRange::parse("0123456789abcdef0123456789abcdef01234567")
            .expect_err("a SHA is not a range bound");
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.to_string().contains("a git SHA is not an OBS revision"),
            "got {err}"
        );
    }

    #[test]
    fn revision_spec_renders_as_the_rev_query_value() {
        assert_eq!(RevisionSpec::Rev(2).to_string(), "2");
        assert_eq!(
            RevisionSpec::Md5("0123456789abcdef0123456789abcdef".to_string()).to_string(),
            "0123456789abcdef0123456789abcdef"
        );
        assert_eq!(
            RevisionSpec::parse("AABBCCDDAABBCCDDAABBCCDDAABBCCDD")
                .unwrap()
                .to_string(),
            "aabbccddaabbccddaabbccddaabbccdd"
        );
        assert_eq!(
            RevisionSpec::Sha("0123456789abcdef0123456789abcdef01234567".to_string()).to_string(),
            "0123456789abcdef0123456789abcdef01234567"
        );
    }

    #[test]
    fn debug_dry_run_refusal_reports_the_guard() {
        let (debug, lines) = Debug::captured(true, false);
        let dry = DryRun::new(true).with_debug(debug);
        assert!(!dry.allow("file submit request for foo to devel:languages:python"));
        let got: Vec<String> = lines.lock().unwrap().clone();
        assert_eq!(
            got,
            ["decision: dry-run: mutation refused, plan only: file submit request for foo to devel:languages:python"
                .to_string()]
        );
        // The [dry-run] plan echo is unchanged: it is unconditional
        // narration, not a debug line.
        assert_eq!(
            dry.plan(),
            [
                "[dry-run] would: file submit request for foo to devel:languages:python"
                    .to_string()
            ]
        );
    }

    #[test]
    fn debug_dry_run_refusal_reports_nothing_when_debug_is_off() {
        let (debug, lines) = Debug::captured(false, false);
        let dry = DryRun::new(true).with_debug(debug);
        assert!(!dry.allow("file submit request for foo to devel:languages:python"));
        assert!(lines.lock().unwrap().is_empty());
        assert_eq!(dry.plan().len(), 1);
    }
}
