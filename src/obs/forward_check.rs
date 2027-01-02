//! The forward check: whether a devel package's current sources are
//! already on their way to openSUSE:Factory, and who may forward
//! them when they are not.
//!
//! The decision procedure of the skill's `forward-check.py` and
//! `autoforward-gate.sh`, as typed reads over the leaves that
//! already exist — request search, package/project meta, file
//! listings, package log, link target, Gitea raw files — so the
//! skill stops shelling out to scripts and reads verdicts instead.
//! A forward is filed only on `DUE`, or on `MINE-DECLINED` once the
//! decline is fixed.
//!
//! The verdicts, in the order the decision takes them:
//!
//! - `NOT-LANDED` — your own request to the devel project is still
//!   open; `DEVEL-DECLINED` — it was declined.
//! - `WRONG-DEVEL` — Factory develops the package in another
//!   project, or holds it under another spelling.
//! - `GONE` — the package is no longer in the devel project.
//! - `MINE-OPEN` / `FORWARDED` — an open forward for the hop, yours
//!   or someone else's, current or stale.
//! - `IN-FACTORY` — Factory already holds the devel package's
//!   files.
//! - `FORWARDED` (accepted) — an accepted forward since the last
//!   devel change carries the current sources.
//! - `MINE-DECLINED` / `DECLINED` — a declined forward of the
//!   current sources, yours or someone else's.
//! - Then the role step, from the maintainer/reviewer roles: an
//!   explicit reviewer anywhere gates the forward (`MAINTAINERS`);
//!   a maintainer of the package, or of the project when the package
//!   has none, may forward; anyone else may not (`MAINTAINERS`).
//!   When the role allows it and Factory never held the package:
//!   `NEW-IN-FACTORY`, unless an accepted request of yours created
//!   the devel package — then `DUE`, noting that. When Factory
//!   holds or held it: `FOREIGN-DECLINED` for an older declined
//!   forward of someone else's, else `DUE`.
//! - `UNKNOWN` — a lookup failed; never read as done. A verdict
//!   carrying the reason, not an error, so a batch run stays
//!   useful.
//!
//! Two places the scripts could not decide, the library can. The
//! scripts raised a lookup when they could not tell whether
//! Factory ever held a package (no typed leaf listed deleted
//! revisions); the include-deleted listing answers it here. And a
//! 404 on a file listing is only "gone" when the package meta
//! agrees — a package the meta still names is hidden, not gone,
//! and fails closed instead of reading as absent.
//!
//! Sources are equal when their files are: a linked devel
//! package's srcmd5 also covers the link, so it differs from
//! Factory's for the same files. A forward holds the current
//! sources when its source revision equals the devel srcmd5, or
//! the devel package's files at that revision equal its current
//! files. Listings never expand a link, so a listing that carries
//! `_link` is resolved by hand, up to five links deep; a link with
//! its own `_service` is the exception, its service results in
//! neither listing. A link that names no project or package reads
//! the missing attribute as the linking package's own, hop by hop;
//! a `<branch/>` link merges three ways against its `baserev` —
//! an unreadable base listing is UNKNOWN, never a guess.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use super::ObsClient;
use super::RequestAction;
use super::RequestSearch;
use super::RequestState;
use super::RevisionSpec;
use super::expanded_files_match;
use super::parse_link;
use super::{MaintainershipReadError, MaintainershipReader};
use crate::branch_marker::validate_git_branch_name;
use crate::debug::strip_terminal_controls;
use crate::error::{ErrorKind, GeectlError};
use crate::obs::remote::LinkFile;
use crate::obs_name::{RoleKind, spelling_key, valid_obs_login, valid_obs_name, valid_role_name};
use crate::url::percent_decode;

/// The Factory project: every forward targets it.
const FACTORY_PROJECT: &str = "openSUSE:Factory";

/// The forward-check verdict for one (devel project, package)
/// pair. The spellings are the script's, so a consumer reading
/// them needs no translation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForwardCheckVerdict {
    /// An open forward carries the current sources, or an accepted
    /// forward since the last devel change does.
    Forwarded,
    /// Your own forward is open.
    MineOpen,
    /// Factory already holds the devel package's files.
    InFactory,
    /// Your forward of the current sources was declined.
    MineDeclined,
    /// Someone else's forward of the current sources was declined.
    Declined,
    /// An older declined forward of someone else's.
    ForeignDeclined,
    /// Your devel request is not accepted yet.
    NotLanded,
    /// Your devel request was declined.
    DevelDeclined,
    /// The package is no longer in the devel project.
    Gone,
    /// Factory develops it elsewhere, or under another spelling.
    WrongDevel,
    /// Yours, not in Factory, and not created by an accepted
    /// request of yours (or Factory deleted it): ask before
    /// submitting it.
    NewInFactory,
    /// Yours to forward.
    Due,
    /// Not yours to forward: the devel maintainers do.
    Maintainers,
    /// A lookup failed; never read as done.
    Unknown,
}

impl ForwardCheckVerdict {
    /// The verdict as the script prints it.
    pub fn as_str(&self) -> &'static str {
        match self {
            ForwardCheckVerdict::Forwarded => "FORWARDED",
            ForwardCheckVerdict::MineOpen => "MINE-OPEN",
            ForwardCheckVerdict::InFactory => "IN-FACTORY",
            ForwardCheckVerdict::MineDeclined => "MINE-DECLINED",
            ForwardCheckVerdict::Declined => "DECLINED",
            ForwardCheckVerdict::ForeignDeclined => "FOREIGN-DECLINED",
            ForwardCheckVerdict::NotLanded => "NOT-LANDED",
            ForwardCheckVerdict::DevelDeclined => "DEVEL-DECLINED",
            ForwardCheckVerdict::Gone => "GONE",
            ForwardCheckVerdict::WrongDevel => "WRONG-DEVEL",
            ForwardCheckVerdict::NewInFactory => "NEW-IN-FACTORY",
            ForwardCheckVerdict::Due => "DUE",
            ForwardCheckVerdict::Maintainers => "MAINTAINERS",
            ForwardCheckVerdict::Unknown => "UNKNOWN",
        }
    }
}

impl std::fmt::Display for ForwardCheckVerdict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The forward-check outcome for one (devel project, package)
/// pair: the verdict, the detail line the script printed after it,
/// and the request the verdict names, when one is named.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForwardCheckResult {
    /// The devel project checked.
    pub project: String,
    /// The package checked.
    pub package: String,
    /// The verdict.
    pub verdict: ForwardCheckVerdict,
    /// The detail line: the request id and state, the decline
    /// reason, or the note, as the script printed it.
    pub detail: String,
    /// The request the verdict names, when one is named.
    pub request_id: Option<u64>,
    /// That request's creator, when one is named.
    pub request_creator: Option<String>,
    /// That request's state, when one is named.
    pub request_state: Option<String>,
    /// Whether that request carries the devel package's current
    /// sources, when the verdict turns on it.
    pub current: Option<bool>,
}

impl ForwardCheckResult {
    /// An `UNKNOWN` verdict carrying the lookup failure, so a batch
    /// run prints the row instead of failing on the package.
    pub fn unknown(project: &str, package: &str, reason: &str) -> Self {
        ForwardCheckResult {
            project: project.to_string(),
            package: package.to_string(),
            verdict: ForwardCheckVerdict::Unknown,
            detail: clean_text(reason, Some(160)),
            request_id: None,
            request_creator: None,
            request_state: None,
            current: None,
        }
    }
}

/// The role the gate assigns the user for one package: whether
/// they may forward it, and why not when they may not.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ForwardRole {
    /// The user may forward it.
    Eligible {
        /// Why: the maintainer scope that qualifies them.
        why: String,
    },
    /// An explicit reviewer is set: nobody forwards unattended.
    Blocked {
        /// The reviewers set, sorted.
        reviewers: Vec<String>,
    },
    /// The package has a maintainer and it is not the user, or
    /// neither package nor project names them.
    NotYours {
        /// Why: who maintains it instead, or that nobody does.
        why: String,
    },
    /// The roles could not be read: the meta, the project git, or
    /// the git files.
    Unreadable {
        /// What could not be read, and why.
        why: String,
    },
}

/// What Factory ever held of a package.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FactoryHeld {
    /// Factory never held it.
    NeverHeld,
    /// Factory holds it now.
    Held,
    /// Factory held it and deleted it.
    Deleted,
}

/// One devel package and what Factory holds for it: the decision
/// state, carried across the steps so a revision tree is read at
/// most once.
struct Checker<'a> {
    obs: &'a ObsClient<'a>,
    reader: Option<&'a dyn MaintainershipReader>,
    user: &'a str,
    project: &'a str,
    package: &'a str,
    /// The Factory package name the devel package forwards
    /// to: the devel name until the reverse devel lookup
    /// resolves a renamed devel package to its Factory name.
    /// Every Factory-side read keys on this name; devel-side
    /// reads keep `package`.
    factory_package: String,
    /// Whether the Factory devel record read proved the
    /// devel pair exactly (meta pair, or the git index
    /// mapping the Factory name to this project for a
    /// same-name package): the recorded-hop read is skipped
    /// for a proven name.
    factory_record_exact: bool,
    /// The devel package's tree at each source revision asked
    /// about, so a forward's revision is read at most once.
    rev_trees: HashMap<String, Option<ExpandedTree>>,
    /// The SIGTERM cut-off flag for this run: checked between the
    /// decision steps, so a signal during a lookup stops it at the
    /// next step instead of waiting for the whole decision.
    interrupted: &'a AtomicBool,
    /// Whether a listing 404 at a revision fails closed: only the new
    /// decline-carried API preserves a missing historical listing as an
    /// error. Forward-check keeps the legacy behavior — a missing
    /// historical listing falls back to the package meta: the meta
    /// still naming the package fails closed as hidden, a meta 404
    /// reads as absent, so the revision did not carry.
    missing_historical_listing_fails_closed: bool,
}

/// A package's sources, expanded: the source md5 of the listing
/// and its (name, md5) file set, `_link` excluded, link chains
/// resolved by hand.
struct ExpandedTree {
    srcmd5: Option<String>,
    files: BTreeSet<(String, Option<String>)>,
}

/// Your own request to the devel package: the latest one not
/// accepted after it was filed.
struct OwnRequest {
    id: u64,
    state: RequestState,
    who: String,
    comment: String,
}

/// One forward for the hop: an open, declined or accepted submit
/// request from the devel project to Factory for the package.
struct HopRequest {
    id: u64,
    creator: String,
    state: RequestState,
    when: String,
    who: String,
    comment: String,
    rev: Option<String>,
}

impl<'a> ObsClient<'a> {
    /// The forward check for one (devel project, package) pair:
    /// the verdict, with the detail line and the request it names.
    /// The full decision procedure: your own devel request, the
    /// Factory devel record, the open and declined forwards, the
    /// Factory copy, and the maintainer roles. `reader` serves
    /// the git-backed role read; a git-backed project with no
    /// reader reads `UNKNOWN`, never a guess. A SIGTERM during
    /// the check cuts it off at the next decision step:
    /// `interrupted` is checked between the steps, so the
    /// package reads UNKNOWN ("lookup cut off (interrupted)")
    /// instead of a half-decided verdict.
    pub fn forward_check(
        &self,
        project: &str,
        package: &str,
        user: &str,
        reader: Option<&dyn MaintainershipReader>,
        interrupted: &AtomicBool,
    ) -> Result<ForwardCheckResult, GeectlError> {
        validate_forward_check_user(user)?;
        for (label, value) in [("project", project), ("package", package)] {
            if !valid_obs_name(value) {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!("invalid OBS {label} name: {value:?}"),
                ));
            }
        }
        let mut checker = Checker {
            obs: self,
            reader,
            user,
            project,
            package,
            factory_package: package.to_string(),
            factory_record_exact: false,
            rev_trees: HashMap::new(),
            interrupted,
            missing_historical_listing_fails_closed: false,
        };
        checker.decide()
    }

    /// Does the source tree of `project`/`package` at revision `rev` still
    /// carry the package's current files?
    /// A revision equal to the current srcmd5 does; any other revision is read
    /// at that revision and compared
    /// by expanded files, link-expansion-aware, so a decline against an
    /// unchanged tree still applies even
    /// when the revision number moved. No revision reads nothing and is not
    /// carried; an absent package
    /// is not carried. An unparsable revision, or a revision the source listing
    /// cannot be read at, fails
    /// closed instead of guessing.
    pub fn source_revision_carries_current(
        &self,
        project: &str,
        package: &str,
        rev: Option<&str>,
    ) -> Result<bool, GeectlError> {
        for (label, value) in [("project", project), ("package", package)] {
            if !valid_obs_name(value) {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!("invalid OBS {label} name: {value:?}"),
                ));
            }
        }
        // No revision to compare against: nothing is carried, and
        // nothing is read — an OBS timeout or a broken link must
        // not turn the documented `Ok(false)` into an error.
        let Some(rev) = rev.filter(|rev| !rev.is_empty()) else {
            return Ok(false);
        };
        // The comparison never consults the interruption flag or
        // the maintainership reader: only the two tree reads run,
        // so both stay unset here.
        let interrupted = AtomicBool::new(false);
        let mut checker = Checker {
            obs: self,
            reader: None,
            user: "",
            project,
            package,
            factory_package: package.to_string(),
            factory_record_exact: false,
            rev_trees: HashMap::new(),
            interrupted: &interrupted,
            missing_historical_listing_fails_closed: true,
        };
        let Some(devel) = checker.expanded_tree(project, package, None)? else {
            return Ok(false);
        };
        checker.carries(&devel, Some(rev))
    }

    /// The (project, package) pairs your requests were accepted
    /// into since `since` (`YYYY-MM-DD`): the `--mine` listing.
    /// A request counts when its last state change is at or after
    /// the date; its actions count when they target a project that
    /// is neither `openSUSE:*` nor `home:*` and name a package.
    /// An action without a target package counts under its source
    /// package: on accept the server files it under the source
    /// package name, like osc.
    /// Sorted, deduplicated.
    pub fn forward_check_mine(
        &self,
        user: &str,
        since: &str,
    ) -> Result<Vec<(String, String)>, GeectlError> {
        validate_forward_check_user(user)?;
        if !valid_ymd_date(since) {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("--since takes YYYY-MM-DD: {since:?}"),
            ));
        }
        let search = RequestSearch::new()
            .creators(vec![user.to_string()])
            .states(vec![RequestState::Accepted])
            .types(vec!["submit".to_string()])
            .since(since.to_string());
        let requests = self.search_requests(&search)?;
        let mut found = BTreeSet::new();
        for request in &requests {
            // `--since` matches a history entry at or after the
            // date, so the state change itself is filtered here.
            if request.state.when.as_str() < since {
                continue;
            }
            for action in &request.actions {
                if let RequestAction::Submit {
                    target_project: Some(target_project),
                    target_package,
                    source_package,
                    ..
                } = action
                {
                    // An omitted target package defaults to the
                    // source package on accept, like osc: the
                    // landing is under the source package name.
                    let target_package = target_package
                        .as_deref()
                        .filter(|package| !package.is_empty())
                        .unwrap_or(source_package);
                    if !target_project.is_empty()
                        && !target_package.is_empty()
                        && !target_project.starts_with("openSUSE:")
                        && !target_project.starts_with("home:")
                    {
                        found.insert((target_project.clone(), target_package.to_string()));
                    }
                }
            }
        }
        Ok(found.into_iter().collect())
    }
}

/// The account a forward check is judged for: an OBS login, against
/// the server's format — the shared rule, so a login the server
/// accepts (`_alice`, `a+b`, `.alice`) is never refused here.
fn validate_forward_check_user(user: &str) -> Result<(), GeectlError> {
    if valid_obs_login(user) {
        Ok(())
    } else {
        Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!("invalid OBS account: {user:?}"),
        ))
    }
}

/// A git owner on src.opensuse.org: the gate's owner shape — the
/// first character a letter or digit, the rest also `_`, `.`, `-`.
/// A git path component, not an OBS login: it never shares the
/// login rule.
fn valid_git_owner(name: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(first) if first.is_ascii_alphanumeric() => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
}

/// A git repository on src.opensuse.org: the gate's repo shape —
/// the first character is a letter, digit or underscore, the rest
/// may also carry `.`, `+` and `-`.
fn valid_git_repo(name: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(first) if first.is_ascii_alphanumeric() || first == '_' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '+' | '-'))
}

/// Lowercase the scheme and host of a URL base, keeping the path
/// case: `HTTPS://SRC.OPENSUSE.ORG/owner/repo` matches the gate's
/// `https://src.opensuse.org/` prefix, while the owner and repo —
/// Gitea names — stay as written.
fn lowercase_scheme_and_host(base: &str) -> String {
    let Some((scheme, rest)) = base.split_once("://") else {
        return base.to_string();
    };
    let (host, path) = match rest.split_once('/') {
        Some((host, path)) => (host, format!("/{path}")),
        None => (rest, String::new()),
    };
    format!(
        "{}://{}{}",
        scheme.to_ascii_lowercase(),
        host.to_ascii_lowercase(),
        path
    )
}

/// Collapse the whitespace runs in third-party text to single
/// spaces and, with a width, truncate to it with an ellipsis —
/// the script's `clean`: the text is sanitized first (escape
/// sequences and smuggling characters stripped), so a decline
/// reason never splits the one-line verdict, and never runs past
/// the width.
pub(crate) fn clean_text(text: &str, width: Option<usize>) -> String {
    let sanitized = strip_terminal_controls(text);
    let collapsed: String = sanitized.split_whitespace().collect::<Vec<_>>().join(" ");
    let Some(width) = width else {
        return collapsed;
    };
    if collapsed.chars().count() <= width {
        return collapsed;
    }
    let mut out: String = collapsed.chars().take(width.saturating_sub(1)).collect();
    out.push('\u{2026}');
    out
}

// ---------- civil dates ----------
// The day math is the `time` crate's calendar; the `YYYY-MM-DD`
// shapes around it are this module's own policy.

/// The last instant the `time` calendar represents:
/// 9999-12-31T23:59:59Z.
const MAX_UNIX_SECS: u64 = 253402300799;

/// The UTC date of a Unix timestamp, `YYYY-MM-DD`, or `None` when
/// the instant falls outside the `time` calendar (past year 9999):
/// an out-of-range instant fails here instead of saturating to a
/// valid-looking epoch date.
pub(crate) fn ymd_from_unix(secs: u64) -> Option<String> {
    if secs > MAX_UNIX_SECS {
        return None;
    }
    let dt = time::OffsetDateTime::from_unix_timestamp_nanos(secs as i128 * 1_000_000_000).ok()?;
    let date = dt.date();
    Some(format!(
        "{:04}-{:02}-{:02}",
        date.year(),
        date.month() as u8,
        date.day()
    ))
}

/// The UTC date `days` ago, `YYYY-MM-DD`: the `--mine` default
/// cut-off (14 days).
pub(crate) fn ymd_days_ago(days: u64) -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    // The local clock is clamped to the calendar's range before the
    // subtraction, so the conversion below cannot fail and this
    // stays infallible.
    // The multiplication saturates: a huge `days` clamps to
    // the epoch instead of wrapping in release.
    let secs = now
        .min(MAX_UNIX_SECS)
        .saturating_sub(days.saturating_mul(86_400));
    ymd_from_unix(secs).expect("clamped now minus days is in range")
}

/// A real `YYYY-MM-DD` date: the shape and the ranges, proved by
/// the `time` calendar.
pub(crate) fn valid_ymd_date(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return false;
    }
    if !value
        .bytes()
        .enumerate()
        .all(|(i, c)| i == 4 || i == 7 || c.is_ascii_digit())
    {
        return false;
    }
    let year: i32 = value[0..4].parse().unwrap_or(-1);
    let month: u32 = value[5..7].parse().unwrap_or(0);
    let day: u32 = value[8..10].parse().unwrap_or(0);
    let Ok(month) = time::Month::try_from(month as u8) else {
        return false;
    };
    time::Date::from_calendar_date(year, month, day as u8).is_ok()
}

/// Parse JSON with comments and trailing commas — `workflow.config`
/// as autogits reads it — then parse the cleaned text. A comment
/// runs to the newline (`//`) or the closing `*/` (`/* */`); an
/// unterminated block comment, or JSON that still does not parse,
/// is an error, never a partial config.
fn parse_json_with_comments(text: &str) -> Result<serde_json::Value, GeectlError> {
    let invalid = |detail: String| {
        GeectlError::new(
            ErrorKind::ServerError,
            format!("workflow.config did not parse: {detail}"),
        )
    };
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' => {
                out.push(c);
                let mut escaped = false;
                for sc in chars.by_ref() {
                    out.push(sc);
                    if escaped {
                        escaped = false;
                    } else if sc == '\\' {
                        escaped = true;
                    } else if sc == '"' {
                        break;
                    }
                }
            }
            '/' => match chars.peek() {
                Some('/') => {
                    for sc in chars.by_ref() {
                        if sc == '\n' {
                            out.push('\n');
                            break;
                        }
                    }
                }
                Some('*') => {
                    chars.next();
                    let mut closed = false;
                    let mut prev = '\0';
                    for sc in chars.by_ref() {
                        if prev == '*' && sc == '/' {
                            closed = true;
                            break;
                        }
                        prev = sc;
                    }
                    if !closed {
                        return Err(invalid("unterminated comment".to_string()));
                    }
                }
                _ => out.push('/'),
            },
            ',' => {
                // A trailing comma: a comma followed only by
                // whitespace and comments, then `]` or `}`. The
                // lookahead skips comments in the original text,
                // so a comma before a commented `]` still drops.
                let mut ahead = chars.clone();
                let mut next = None;
                while let Some(&peeked) = ahead.peek() {
                    if peeked.is_whitespace() {
                        ahead.next();
                    } else if peeked == '/' {
                        let mut probe = ahead.clone();
                        probe.next();
                        match probe.peek() {
                            Some('/') => {
                                ahead.next();
                                ahead.next();
                                for sc in ahead.by_ref() {
                                    if sc == '\n' {
                                        break;
                                    }
                                }
                            }
                            Some('*') => {
                                ahead.next();
                                ahead.next();
                                let mut closed = false;
                                let mut prev = '\0';
                                for sc in ahead.by_ref() {
                                    if prev == '*' && sc == '/' {
                                        closed = true;
                                        break;
                                    }
                                    prev = sc;
                                }
                                if !closed {
                                    break;
                                }
                            }
                            _ => break,
                        }
                    } else {
                        next = Some(peeked);
                        break;
                    }
                }
                if !matches!(next, Some(']') | Some('}')) {
                    out.push(',');
                }
            }
            _ => out.push(c),
        }
    }
    serde_json::from_str(&out).map_err(|err| invalid(err.to_string()))
}

// ---------- the decision ----------

impl<'a> Checker<'a> {
    /// The UNKNOWN row for a lookup cut off by SIGTERM
    /// mid-decision: the flag is checked between the decision
    /// steps, so a signal during a lookup stops it at the next
    /// step instead of waiting for the whole decision to
    /// finish. The detail says the lookup was cut off, not that
    /// it never started: the loop's "not looked up" rows are the
    /// ones it never reached, and this row's package is not
    /// among them.
    fn cut_off_if_interrupted(&self) -> Option<ForwardCheckResult> {
        if self.interrupted.load(Ordering::Relaxed) {
            Some(self.result(
                ForwardCheckVerdict::Unknown,
                "lookup cut off (interrupted)".to_string(),
                None,
            ))
        } else {
            None
        }
    }

    /// The full verdict for the package: the decision steps, then
    /// the role step when no earlier step decides.
    fn decide(&mut self) -> Result<ForwardCheckResult, GeectlError> {
        if let Some(result) = self.cut_off_if_interrupted() {
            return Ok(result);
        }
        let (own, accepted) = self.one()?;
        if let Some(own) = own {
            if own.state.is_open() {
                return Ok(self.result(
                    ForwardCheckVerdict::NotLanded,
                    format!("{} {}", own.id, own.state.as_str()),
                    Some((
                        own.id,
                        self.user.to_string(),
                        own.state.as_str().to_string(),
                        None,
                    )),
                ));
            }
            if own.state == RequestState::Declined {
                return Ok(self.result(
                    ForwardCheckVerdict::DevelDeclined,
                    format!(
                        "{} by {}: {}",
                        own.id,
                        clean_text(&own.who, None),
                        clean_text(&own.comment, Some(120))
                    ),
                    Some((
                        own.id,
                        self.user.to_string(),
                        own.state.as_str().to_string(),
                        None,
                    )),
                ));
            }
        }
        // Resolve the Factory package name through the reverse
        // devel lookup: a renamed devel package is recorded
        // under its Factory name, so Factory-side reads keyed
        // by the devel name would miss the package Factory
        // holds and judge it new. Exactly one Factory
        // dependent is the name; none keeps the devel name
        // (the new-package path); several prove no single
        // name, so the verdict is UNKNOWN naming them.
        if let Some(result) = self.cut_off_if_interrupted() {
            return Ok(result);
        }
        // No git-index union: it only adds a same-name
        // candidate, which the Factory devel read below
        // covers by name, and fetching it would hard-require
        // a Gitea token for every package in the batch.
        let dependents =
            self.obs
                .factory_packages_developed_in(self.project, self.package, false)?;
        let renamed_resolved = match dependents.as_slice() {
            [] => false,
            [factory_package] => {
                self.factory_package = factory_package.clone();
                true
            }
            several => {
                return Ok(self.result(
                    ForwardCheckVerdict::Unknown,
                    format!(
                        "several openSUSE:Factory packages record devel {}/{}: {}",
                        self.project,
                        self.package,
                        several.join(", ")
                    ),
                    None,
                ));
            }
        };
        // The Factory devel record is read once here, and a wrong
        // devel returns before the role step: the role step never
        // re-reads it, so it can never name a wrong devel this
        // check never saw.
        if let Some(result) = self.cut_off_if_interrupted() {
            return Ok(result);
        }
        let mut wrong_devel = self.factory_devel()?;
        {
            // The recorded submit hop is consulted on every
            // resolution, not only when no meta records the
            // pair: a git-backed renamed devel package is
            // invisible to the reverse lookup, so beside a
            // single meta dependent or the exact by-name
            // record a second package verifying through the
            // hop is several across sources and reads
            // UNKNOWN naming them, never a silent judgement
            // of the meta or exact package. The verified
            // sets merge, deduped by name. With no meta or
            // exact name chosen, one candidate the current
            // record verifies is the Factory name — the hop
            // plus the current record prove the pair, so no
            // devel record is re-read under it (the git
            // index alone would name the Factory package,
            // not the devel package); several verified, or a
            // candidate no current record verifies, read
            // UNKNOWN naming them — never NEW-IN-FACTORY
            // past a plausible renamed Factory package, and
            // never WRONG-DEVEL from a same-name package
            // the renamed candidate supersedes. No candidate
            // keeps the by-name outcome: the new-package
            // path, or the wrong devel the record named.
            if let Some(result) = self.cut_off_if_interrupted() {
                return Ok(result);
            }
            let candidates = self
                .obs
                .factory_candidates_from_request_history(self.project, self.package)?;
            let chosen: Vec<String> = if renamed_resolved || self.factory_record_exact {
                vec![self.factory_package.clone()]
            } else {
                Vec::new()
            };
            let merged = candidates.merged_verified(&chosen);
            match merged.as_slice() {
                [factory_package] => {
                    if chosen.is_empty() {
                        self.factory_package = factory_package.clone();
                        self.factory_record_exact = true;
                        wrong_devel = None;
                    }
                }
                [] if candidates.is_empty() => {}
                [] => {
                    return Ok(self.result(
                        ForwardCheckVerdict::Unknown,
                        format!(
                            "request history names openSUSE:Factory package(s) {} for devel {}/{}, but no current Factory record verifies the pair",
                            candidates.names().join(", "),
                            self.project,
                            self.package
                        ),
                        None,
                    ));
                }
                several => {
                    return Ok(self.result(
                        ForwardCheckVerdict::Unknown,
                        format!(
                            "several openSUSE:Factory packages record devel {}/{}: {}",
                            self.project,
                            self.package,
                            several.join(", ")
                        ),
                        None,
                    ));
                }
            }
        }
        if let Some(wrong) = wrong_devel {
            return Ok(self.result(ForwardCheckVerdict::WrongDevel, wrong, None));
        }
        if let Some(result) = self.cut_off_if_interrupted() {
            return Ok(result);
        }
        let devel = match self.expanded_tree(self.project, self.package, None)? {
            Some(tree) => tree,
            None => {
                return Ok(self.result(
                    ForwardCheckVerdict::Gone,
                    format!("no longer in {}", self.project),
                    None,
                ));
            }
        };
        if let Some(result) = self.cut_off_if_interrupted() {
            return Ok(result);
        }
        let reqs = self.forwards(RequestState::open_or_declined_states(), None)?;
        for request in &reqs {
            if let Some(result) = self.cut_off_if_interrupted() {
                return Ok(result);
            }
            if request.state.is_open() {
                let current = self.carries(&devel, request.rev.as_deref())?;
                let age = if current { "current" } else { "stale" };
                if request.creator == self.user {
                    return Ok(self.result(
                        ForwardCheckVerdict::MineOpen,
                        format!("{} {} {age}", request.id, request.state.as_str()),
                        Some((
                            request.id,
                            request.creator.clone(),
                            request.state.as_str().to_string(),
                            Some(current),
                        )),
                    ));
                }
                return Ok(self.result(
                    ForwardCheckVerdict::Forwarded,
                    format!(
                        "{} by {} {} {age}",
                        request.id,
                        clean_text(&request.creator, None),
                        request.state.as_str()
                    ),
                    Some((
                        request.id,
                        request.creator.clone(),
                        request.state.as_str().to_string(),
                        Some(current),
                    )),
                ));
            }
        }
        if let Some(result) = self.cut_off_if_interrupted() {
            return Ok(result);
        }
        let factory = self.expanded_tree(FACTORY_PROJECT, &self.factory_package, None)?;
        if let Some(factory) = &factory
            && expanded_files_match(&factory.files, &devel.files)
        {
            return Ok(self.result(ForwardCheckVerdict::InFactory, String::new(), None));
        }
        if factory.is_some() {
            if let Some(result) = self.cut_off_if_interrupted() {
                return Ok(result);
            }
            let since = self.last_change()?;
            for request in &self.forwards(vec![RequestState::Accepted], Some(&since))? {
                if let Some(result) = self.cut_off_if_interrupted() {
                    return Ok(result);
                }
                if request.when.as_str() < since.as_str() {
                    continue;
                }
                if self.carries(&devel, request.rev.as_deref())? {
                    return Ok(self.result(
                        ForwardCheckVerdict::Forwarded,
                        format!(
                            "{} by {} accepted current",
                            request.id,
                            clean_text(&request.creator, None)
                        ),
                        Some((
                            request.id,
                            request.creator.clone(),
                            "accepted".to_string(),
                            Some(true),
                        )),
                    ));
                }
            }
        }
        let mut older: Vec<(&HopRequest, String)> = Vec::new();
        for request in &reqs {
            if let Some(result) = self.cut_off_if_interrupted() {
                return Ok(result);
            }
            if request.state != RequestState::Declined {
                continue;
            }
            let why = format!(
                "{} by {}: {}",
                request.id,
                clean_text(&request.who, None),
                clean_text(&request.comment, Some(120))
            );
            if self.carries(&devel, request.rev.as_deref())? {
                let verdict = if request.creator == self.user {
                    ForwardCheckVerdict::MineDeclined
                } else {
                    ForwardCheckVerdict::Declined
                };
                return Ok(self.result(
                    verdict,
                    why,
                    Some((
                        request.id,
                        request.creator.clone(),
                        "declined".to_string(),
                        Some(true),
                    )),
                ));
            }
            older.push((request, why));
        }
        if let Some(result) = self.cut_off_if_interrupted() {
            return Ok(result);
        }
        self.role(factory.is_none(), &accepted, &older)
    }

    /// The verdict once the role step has decided it. A wrong
    /// devel never reaches this step: `decide()` returns it
    /// before the role step runs.
    fn role(
        &self,
        factory_absent: bool,
        accepted: &HashSet<u64>,
        older: &[(&HopRequest, String)],
    ) -> Result<ForwardCheckResult, GeectlError> {
        if let Some(result) = self.cut_off_if_interrupted() {
            return Ok(result);
        }
        match self.resolve_role()? {
            ForwardRole::Blocked { reviewers } => Ok(self.result(
                ForwardCheckVerdict::Maintainers,
                format!("reviewer role set: {}", reviewers.join(", ")),
                None,
            )),
            ForwardRole::NotYours { why } => {
                Ok(self.result(ForwardCheckVerdict::Maintainers, why, None))
            }
            ForwardRole::Unreadable { why } => Ok(ForwardCheckResult::unknown(
                self.project,
                self.package,
                &why,
            )),
            ForwardRole::Eligible { .. } => {
                let mut notes: Vec<String> = Vec::new();
                if factory_absent {
                    // `yours_new` reads what Factory ever held
                    // once and carries it back: the Deleted check
                    // below never re-reads it.
                    if let Some(result) = self.cut_off_if_interrupted() {
                        return Ok(result);
                    }
                    let (created_by_you, held) = self.yours_new(accepted)?;
                    if !created_by_you {
                        if held == FactoryHeld::Deleted {
                            return Ok(self.result(
                                ForwardCheckVerdict::NewInFactory,
                                "deleted from openSUSE:Factory: ask before submitting it again"
                                    .to_string(),
                                None,
                            ));
                        }
                        return Ok(self.result(
                            ForwardCheckVerdict::NewInFactory,
                            "ask before submitting a new package".to_string(),
                            None,
                        ));
                    }
                    notes.push("NEW-IN-FACTORY, created by your request".to_string());
                }
                if let Some((request, why)) = older
                    .iter()
                    .find(|(request, _)| request.creator != self.user)
                {
                    return Ok(self.result(
                        ForwardCheckVerdict::ForeignDeclined,
                        why.clone(),
                        Some((
                            request.id,
                            request.creator.clone(),
                            "declined".to_string(),
                            Some(false),
                        )),
                    ));
                }
                if let Some((request, _)) = older
                    .iter()
                    .find(|(request, _)| request.creator == self.user)
                {
                    notes.push(format!("supersede {} with --supersede", request.id));
                }
                Ok(self.result(ForwardCheckVerdict::Due, notes.join("; "), None))
            }
        }
    }

    /// The result for this package: the verdict, the detail, and
    /// the request the verdict names, when one is named.
    fn result(
        &self,
        verdict: ForwardCheckVerdict,
        detail: String,
        request: Option<(u64, String, String, Option<bool>)>,
    ) -> ForwardCheckResult {
        let (request_id, request_creator, request_state, current) = match request {
            Some((id, creator, state, current)) => (Some(id), Some(creator), Some(state), current),
            None => (None, None, None, None),
        };
        ForwardCheckResult {
            project: self.project.to_string(),
            package: self.package.to_string(),
            verdict,
            detail,
            request_id,
            request_creator,
            request_state,
            current,
        }
    }

    /// Your latest pending request to the devel package, and the ids
    /// of yours to it that were accepted. New and review are truly
    /// open and block whatever their age: an open request filed
    /// before the latest accept still blocks the forward. A
    /// declined request is terminal: one declined before the latest
    /// accept is superseded by it and no longer blocks — a stale
    /// pre-accept decline would otherwise block the forward
    /// forever, after the change already landed in the devel
    /// project through a later accept. A decline stamped in the
    /// same second as the latest accept reads as superseded.
    fn one(&self) -> Result<(Option<OwnRequest>, HashSet<u64>), GeectlError> {
        let search = RequestSearch::new()
            .creators(vec![self.user.to_string()])
            .target_projects(vec![self.project.to_string()])
            .target_packages(vec![self.package.to_string()])
            .states(vec![
                RequestState::New,
                RequestState::Review,
                RequestState::Declined,
                RequestState::Accepted,
                RequestState::Revoked,
                RequestState::Superseded,
            ])
            .types(vec!["submit".to_string()]);
        let requests = self.obs.search_requests(&search)?;
        let landed = requests
            .iter()
            .filter(|request| request.state.name == RequestState::Accepted)
            .map(|request| request.state.when.as_str())
            .max()
            .unwrap_or("");
        let mut pending: Vec<&super::Request> = requests
            .iter()
            .filter(|request| match request.state.name {
                RequestState::New | RequestState::Review => true,
                RequestState::Declined => request.state.when.as_str() > landed,
                _ => false,
            })
            .collect();
        pending.sort_by_key(|request| request.id);
        let own = pending.last().map(|request| OwnRequest {
            id: request.id,
            state: request.state.name,
            who: request.state.who.clone(),
            comment: request.state.comment.clone(),
        });
        let accepted = requests
            .iter()
            .filter(|request| request.state.name == RequestState::Accepted)
            .map(|request| request.id)
            .collect();
        Ok((own, accepted))
    }

    /// The forwards for the hop, newest first: submit requests
    /// from the devel project to Factory for the package, in the
    /// given states, with the source revision of the action that
    /// names the hop. A request is a forward only when one action
    /// names the hop; a request for the same package aimed
    /// elsewhere is not one.
    fn forwards(
        &self,
        states: Vec<RequestState>,
        since: Option<&str>,
    ) -> Result<Vec<HopRequest>, GeectlError> {
        let mut search = RequestSearch::new()
            .source_projects(vec![self.project.to_string()])
            .target_projects(vec![FACTORY_PROJECT.to_string()])
            .target_packages(vec![self.factory_package.clone()])
            .states(states)
            .types(vec!["submit".to_string()]);
        if let Some(since) = since {
            search = search.since(since.to_string());
        }
        let requests = self.obs.search_requests(&search)?;
        let mut out: Vec<HopRequest> = Vec::new();
        for request in &requests {
            let Some(rev) = request.actions.iter().find_map(|action| match action {
                RequestAction::Submit {
                    source_project,
                    source_package,
                    source_rev,
                    target_project,
                    target_package,
                    ..
                } if source_project == self.project
                    && source_package == self.package
                    && target_project.as_deref() == Some(FACTORY_PROJECT)
                    && target_package.as_deref() == Some(self.factory_package.as_str()) =>
                {
                    Some(source_rev.clone())
                }
                _ => None,
            }) else {
                continue;
            };
            out.push(HopRequest {
                id: request.id,
                creator: request.creator.clone(),
                state: request.state.name,
                when: request.state.when.clone(),
                who: request.state.who.clone(),
                comment: request.state.comment.clone(),
                rev,
            });
        }
        out.sort_by_key(|request| std::cmp::Reverse(request.id));
        Ok(out)
    }

    /// Why Factory takes the package from elsewhere — another
    /// devel project than this one (whose package is no `_link`
    /// to this one), or the package under another spelling — else
    /// `None`.
    fn factory_devel(&mut self) -> Result<Option<String>, GeectlError> {
        let meta = match self
            .obs
            .package_meta(FACTORY_PROJECT, &self.factory_package)
        {
            Ok(meta) => meta,
            Err(err) if err.status() == Some(404) => {
                // Not in Factory by this name: check the other
                // spellings before calling it new.
                let packages = self.obs.list_packages(FACTORY_PROJECT)?;
                let want = spelling_key(&self.factory_package);
                let near: Vec<&str> = packages
                    .iter()
                    .map(String::as_str)
                    .filter(|name| !name.contains(':') && spelling_key(name) == want)
                    .collect();
                if near.is_empty() {
                    return Ok(None);
                }
                // The detail is capped at 160 characters: take
                // whole names only, so a long list ends on a full
                // name — with an ellipsis when names were dropped —
                // instead of cutting one mid-name.
                const DETAIL_WIDTH: usize = 160;
                let prefix = format!(
                    "NOT IN {FACTORY_PROJECT} as {}, but it has ",
                    self.factory_package
                );
                let suffix = " — the same package under another spelling: work on that one, never package it anew";
                // Shown names are a prefix of the list, so the
                // ellipsis means "more follow"; the first name is
                // always kept in the list, even when prefix and
                // suffix alone already exceed the width — the
                // detail shows it whole while package and name
                // together fit in 119 chars, and `clean_text`
                // truncates the tail beyond that.
                let mut shown: Vec<&str> = Vec::new();
                let mut shown_len = 0;
                for name in &near {
                    let add = name.chars().count() + usize::from(!shown.is_empty());
                    if !shown.is_empty()
                        && prefix.chars().count() + shown_len + add + suffix.chars().count()
                            > DETAIL_WIDTH
                    {
                        break;
                    }
                    shown.push(name);
                    shown_len += add;
                }
                let mut names = shown.join(" ");
                if shown.len() < near.len() {
                    // Make room for the marker by dropping whole
                    // names from the end, never by cutting one —
                    // and never the last one: the detail always
                    // shows at least one spelling.
                    while shown.len() > 1
                        && prefix.chars().count() + shown_len + suffix.chars().count() + 2
                            > DETAIL_WIDTH
                    {
                        let Some(last) = shown.pop() else {
                            break;
                        };
                        shown_len -= last.chars().count() + usize::from(!shown.is_empty());
                    }
                    names = shown.join(" ");
                    names.push_str(" …");
                }
                return Ok(Some(clean_text(
                    &format!("{prefix}{names}{suffix}"),
                    Some(DETAIL_WIDTH),
                )));
            }
            Err(err) => return Err(err),
        };
        let (devel_project, devel_package) = match meta.devel {
            Some(pair) => pair,
            None => {
                // No devel in the meta: the git index answers for a
                // Factory package — a git-backed devel package
                // carries no `<devel>` in its meta, only a line in
                // the file. No record in either index reads as no
                // wrong devel, and the verdict is None as before.
                match self.obs.devel_packages_lookup(&self.factory_package)? {
                    Some(pair) => pair,
                    None => return Ok(None),
                }
            }
        };
        if devel_project == self.project && devel_package == self.package {
            self.factory_record_exact = true;
            return Ok(None);
        }
        // The recorded pair decides, not the project alone: a
        // different package in the same devel project is a
        // wrong devel, named by its pair.
        let wrong = if devel_project == self.project {
            format!("openSUSE:Factory develops it as {devel_project}/{devel_package}")
        } else {
            format!("openSUSE:Factory develops it in {devel_project}")
        };
        // A listing and a `_link` that disagree fail closed instead of a possibly wrong verdict.
        // Coordinates only: an unparsable pin must not fail a hint that never reads the pin.
        match self
            .obs
            .resolve_link_target_coords(&devel_project, &devel_package)
        {
            Ok(Some((target_project, target_package)))
                if target_project == self.project && target_package == self.package =>
            {
                Ok(None)
            }
            Ok(_) => Ok(Some(wrong)),
            Err(err) if err.status() == Some(404) => Ok(Some(wrong)),
            Err(err) => Err(err),
        }
    }

    /// (srcmd5, files) of a package, expanded, at a revision: the
    /// listing's file set with `_link` resolved by hand — the target's
    /// listing at the pin, local files overlaying it — up to five links
    /// deep. A missing link attribute defaults to the linking package's
    /// own project/package, hop by hop; a `<branch/>` link with a
    /// `baserev` merges three ways against the target at `baserev`, and
    /// an unreadable base listing fails the expansion instead of
    /// guessing. `None` when the package is absent: a 404 on the
    /// listing, with the meta agreeing it is gone. A package the meta
    /// still names is hidden, not gone, and fails closed instead of
    /// reading as absent. A 404 on a listing read at a revision takes
    /// the same metadata fallback in forward-check: the meta still
    /// naming the package fails closed as hidden, a meta 404 reads as
    /// absent, so the revision did not carry. Only the new
    /// decline-carried API preserves the missing historical listing as
    /// an error instead, since the revision has no listing, which says
    /// nothing about whether the package exists now.
    fn expanded_tree(
        &self,
        project: &str,
        package: &str,
        rev: Option<&RevisionSpec>,
    ) -> Result<Option<ExpandedTree>, GeectlError> {
        let listing = match self.obs.list_files(project, package, rev, false) {
            Ok(listing) => listing,
            Err(err) if err.status() == Some(404) => {
                // A listing read at a revision 404s when that
                // revision has no listing — the package may well
                // exist now. Only the new decline-carried API
                // preserves the failure as an error. Forward-check
                // keeps the legacy metadata fallback for a
                // historical 404 too: the meta still naming the
                // package fails closed as hidden, a meta 404
                // reads as absent,
                // so the revision did not carry.
                if self.missing_historical_listing_fails_closed
                    && let Some(rev) = rev
                {
                    return Err(GeectlError::new(
                        ErrorKind::ServerError,
                        format!(
                            "cannot read the files of {project}/{package} at revision {rev}: the listing is not found"
                        ),
                    ));
                }
                match self.obs.package_meta(project, package) {
                    Ok(_) => {
                        return Err(GeectlError::new(
                            ErrorKind::ServerError,
                            format!(
                                "cannot read the files of {project}/{package}: the package is not publicly readable"
                            ),
                        ));
                    }
                    Err(meta_err) if meta_err.status() == Some(404) => {
                        return Ok(None);
                    }
                    Err(meta_err) => return Err(meta_err),
                }
            }
            Err(err) => return Err(err),
        };
        // Any error from the merge is the server's data, never the caller's
        // input, so it reads as ServerError at this boundary.
        let files: BTreeMap<String, LinkFile> = listing
            .entries
            .iter()
            .map(|entry| {
                (
                    entry.name.clone(),
                    LinkFile {
                        md5: entry.md5.clone(),
                        size: entry.size,
                    },
                )
            })
            .collect();
        // The parse stays raw: re-wrapping would print the kind and the prefix twice.
        let link = if files.contains_key("_link") {
            let tag_text = self.obs.cat(project, package, "_link", rev.cloned())?;
            Some(parse_link(&tag_text, project, package)?)
        } else {
            None
        };
        let files = self
            .obs
            .expand_link_merged(files, link, project, package, 0, &mut Vec::new())
            .map_err(|mut err| {
                err.kind = ErrorKind::ServerError;
                err.with_status_opt(None)
            })?;
        // The listing's srcmd5 is the revision it shows, the same value the log read returned.
        Ok(Some(ExpandedTree {
            srcmd5: listing.srcmd5,
            // Scmsync internals are server bookkeeping, not package content, so
            // they never count toward a match.
            files: files
                .into_iter()
                .filter(|(name, _)| !ObsClient::is_scmsync_internal_file(name))
                .map(|(name, file)| (name, file.md5))
                .collect(),
        }))
    }

    /// Does a forward of source revision `rev` hold the devel
    /// package's current files? A revision equal to the devel
    /// srcmd5 does; any other revision is read at that revision
    /// and compared by files.
    fn carries(&mut self, devel: &ExpandedTree, rev: Option<&str>) -> Result<bool, GeectlError> {
        let Some(rev) = rev.filter(|rev| !rev.is_empty()) else {
            return Ok(false);
        };
        // The specifier normalises to lowercase on parse, so the
        // shortcut and the cache key use the lowercase form: an
        // uppercase-md5 forward rev is the same revision as the
        // one the listing shows, and the listing's srcmd5 may
        // itself be uppercase — `is_md5` accepts either case —
        // so the shortcut compares case-insensitively.
        let rev_key = rev.to_ascii_lowercase();
        if devel
            .srcmd5
            .as_deref()
            .is_some_and(|srcmd5| srcmd5.eq_ignore_ascii_case(&rev_key))
        {
            return Ok(true);
        }
        if let Some(tree) = self.rev_trees.get(rev_key.as_str()) {
            return Ok(tree
                .as_ref()
                .is_some_and(|tree| expanded_files_match(&tree.files, &devel.files)));
        }
        // An unparsable `rev` is an unreadable source revision,
        // same as an unreadable base: ServerError, so the CLI
        // reads the package UNKNOWN instead of hard-failing
        // the batch run. A 40-hex SHA parses, but no OBS source
        // read accepts one, so it is the same unreadable
        // listing — never the listing read's InvalidInput.
        let spec = RevisionSpec::parse(rev).map_err(|err| {
            GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "cannot read the source listing of {}/{} at rev {rev}: {err}",
                    self.project, self.package
                ),
            )
        })?;
        if matches!(spec, RevisionSpec::Sha(_)) {
            return Err(GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "cannot read the source listing of {}/{} at rev {rev}: {}",
                    self.project,
                    self.package,
                    RevisionSpec::sha_not_obs_revision("pin an OBS revision number or srcmd5")
                ),
            ));
        }
        let tree = self.expanded_tree(self.project, self.package, Some(&spec))?;
        let current = tree
            .as_ref()
            .is_some_and(|tree| expanded_files_match(&tree.files, &devel.files));
        self.rev_trees.insert(rev_key, tree);
        Ok(current)
    }

    /// The day the devel package's latest revision was committed
    /// (`YYYY-MM-DD`).
    fn last_change(&self) -> Result<String, GeectlError> {
        let entries = self
            .obs
            .package_log(self.project, self.package, None, Some(1))?;
        let Some(when) = entries.first().and_then(|entry| entry.time) else {
            return Err(GeectlError::new(
                ErrorKind::ServerError,
                format!("unreadable {}/{} package log", self.project, self.package),
            ));
        };
        let Some(since) = ymd_from_unix(when) else {
            return Err(GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "{}/{} package log has an out-of-range timestamp: {when}",
                    self.project, self.package
                ),
            ));
        };
        Ok(since)
    }

    /// Whether an accepted request of yours created the devel
    /// package (its first revision's request) and Factory never
    /// held it — with what Factory ever held, read once, so the
    /// caller never re-reads it to tell a deleted package from
    /// a new one.
    fn yours_new(&self, accepted: &HashSet<u64>) -> Result<(bool, FactoryHeld), GeectlError> {
        let held = self.factory_held()?;
        if accepted.is_empty() {
            return Ok((false, held));
        }
        let entries = self
            .obs
            .package_log(self.project, self.package, None, None)?;
        let Some(first) = entries.last() else {
            return Ok((false, held));
        };
        let Some(request_id) = first
            .request_id
            .as_deref()
            .and_then(|id| id.parse::<u64>().ok())
        else {
            return Ok((false, held));
        };
        if !accepted.contains(&request_id) {
            return Ok((false, held));
        }
        Ok((held == FactoryHeld::NeverHeld, held))
    }

    /// What Factory ever held of the package: the meta says when
    /// it holds it now; the include-deleted listing says when it
    /// held it and deleted it.
    fn factory_held(&self) -> Result<FactoryHeld, GeectlError> {
        match self
            .obs
            .package_meta(FACTORY_PROJECT, &self.factory_package)
        {
            Ok(_) => Ok(FactoryHeld::Held),
            Err(err) if err.status() == Some(404) => {
                match self
                    .obs
                    .list_files(FACTORY_PROJECT, &self.factory_package, None, true)
                {
                    Ok(listing) if !listing.entries.is_empty() => Ok(FactoryHeld::Deleted),
                    Ok(_) => Ok(FactoryHeld::NeverHeld),
                    // Only a 404 listing proves Factory never
                    // held it: a 410 is gone for good, not
                    // never-held evidence.
                    Err(err) if err.status() == Some(404) => Ok(FactoryHeld::NeverHeld),
                    Err(err) => Err(err),
                }
            }
            Err(err) => Err(err),
        }
    }

    /// The role the gate assigns the user for the package.
    fn resolve_role(&self) -> Result<ForwardRole, GeectlError> {
        let package_meta = match self.obs.package_meta(self.project, self.package) {
            Ok(meta) => meta,
            Err(err) => {
                return Ok(ForwardRole::Unreadable {
                    why: format!(
                        "cannot read the {}/{} package meta: {err}",
                        self.project, self.package
                    ),
                });
            }
        };
        let project_meta = match self.obs.project_meta(self.project) {
            Ok(meta) => meta,
            Err(err) => {
                return Ok(ForwardRole::Unreadable {
                    why: format!("cannot read the {} project meta: {err}", self.project),
                });
            }
        };
        // The package maintainers are persons only — a group
        // maintainer does not make a user one — while reviewers
        // are persons and groups both, package and project.
        let maints: BTreeSet<String> = package_meta
            .persons
            .iter()
            .filter(|person| person.role == "maintainer")
            .map(|person| person.name.clone())
            .collect();
        let mut reviewers: BTreeSet<String> = BTreeSet::new();
        for meta in [&package_meta.persons, &project_meta.persons] {
            reviewers.extend(
                meta.iter()
                    .filter(|person| person.role == "reviewer")
                    .map(|person| person.name.clone()),
            );
        }
        for meta in [&package_meta.groups, &project_meta.groups] {
            reviewers.extend(
                meta.iter()
                    .filter(|group| group.role == "reviewer")
                    .map(|group| group.name.clone()),
            );
        }
        // OBS reviewers Block regardless of the git read, so they
        // are checked before it: a failed git read must not hide
        // a known reviewer behind UNKNOWN.
        if !reviewers.is_empty() {
            return Ok(ForwardRole::Blocked {
                reviewers: reviewers.iter().cloned().collect(),
            });
        }
        if let Some(url) = project_meta
            .scmsync
            .as_deref()
            .filter(|url| !url.is_empty())
        {
            return self.git_role(url, &reviewers);
        }
        if maints.contains(self.user) {
            return Ok(ForwardRole::Eligible {
                why: "package maintainer".to_string(),
            });
        }
        if maints.is_empty() {
            let project_maints: BTreeSet<String> = project_meta
                .persons
                .iter()
                .filter(|person| person.role == "maintainer")
                .map(|person| person.name.clone())
                .collect();
            if project_maints.contains(self.user) {
                return Ok(ForwardRole::Eligible {
                    why: "package unmaintained, project maintainer".to_string(),
                });
            }
            return Ok(ForwardRole::NotYours {
                why: "package unmaintained, not a project maintainer either".to_string(),
            });
        }
        Ok(ForwardRole::NotYours {
            why: "maintained by someone else".to_string(),
        })
    }

    /// The role from the project git the scmsync URL names: the
    /// maintainers in `_maintainership.json` at the branch or
    /// commit its `#fragment` names, and the reviewers in
    /// `workflow.config` beside it, unioned with the OBS
    /// reviewers. A URL or ref outside the shape the gate reads,
    /// a missing maintainership file, or an unparsable one, is
    /// unreadable — never a guess.
    fn git_role(
        &self,
        url: &str,
        obs_reviewers: &BTreeSet<String>,
    ) -> Result<ForwardRole, GeectlError> {
        let unreadable = |why: String| ForwardRole::Unreadable { why };
        // The scmsync URL comes from project meta: a credentialed
        // one must never reach a why-string. The raw URL still
        // drives the matching below; only the diagnostics name the
        // sanitized form.
        let display = crate::url::sanitize_url_for_error(url);
        // The gate reads `https://src.opensuse.org/<owner>/<repo>`
        // only: anything else — another host, a `scmsync://`
        // scheme, a path past the repo — its maintainers cannot be
        // read. The base is everything before the first `?` or
        // `#`; the ref is the `#fragment` alone.
        // Normalise before matching: a trailing slash, an
        // uppercase scheme or host, and a `.git` suffix all name
        // the same repo. The `.git` strip runs after the slash
        // strip, so `repo.git/` normalises too. Owner and repo
        // keep their case.
        let base = url.split(['?', '#']).next().unwrap_or("");
        let base = base.trim_end_matches('/');
        let base = base.strip_suffix(".git").unwrap_or(base);
        let base = lowercase_scheme_and_host(base);
        let Some(rest) = base.strip_prefix("https://src.opensuse.org/") else {
            return Ok(unreadable(format!(
                "{} is kept in {display}, whose maintainers this cannot read",
                self.project
            )));
        };
        let Some((owner, repo)) = rest.split_once('/') else {
            return Ok(unreadable(format!(
                "{} is kept in {display}, whose maintainers this cannot read",
                self.project
            )));
        };
        if repo.contains('/') || !valid_git_owner(owner) || !valid_git_repo(repo) {
            return Ok(unreadable(format!(
                "{} is kept in {display}, whose maintainers this cannot read",
                self.project
            )));
        }
        let fragment = url.split_once('#').map(|(_, fragment)| fragment);
        if let Some(fragment) = fragment {
            // A literal `/` is not the wire form — a slashed branch
            // travels percent-encoded (`#feature%2Fx`) — so it stays
            // refused.
            if fragment.contains('/') {
                return Ok(unreadable(format!(
                    "{} is kept in {display}, whose ref this cannot read",
                    self.project
                )));
            }
        }
        // The fragment carries the branch percent-encoded on the
        // wire; decode it with the shared helper, then validate the
        // decoded ref against git's ref rules — the same rule the
        // raw-file leaf applies — so `#feature%2Fx` reads the
        // branch `feature/x`.
        let git_ref: Option<String> = fragment.map(percent_decode);
        if let Some(git_ref) = git_ref.as_deref()
            && validate_git_branch_name(git_ref).is_err()
        {
            return Ok(unreadable(format!(
                "{} is kept in {display}, whose ref this cannot read",
                self.project
            )));
        }
        let Some(reader) = self.reader else {
            return Ok(unreadable(format!(
                "{} is kept in {display}, whose maintainers need a maintainership reader to read",
                self.project
            )));
        };
        let at = git_ref
            .as_deref()
            .map_or(String::new(), |git_ref| format!(" at {git_ref}"));
        let maintainership = match reader.maintainership(owner, repo, git_ref.as_deref()) {
            Ok(maintainership) => maintainership,
            Err(MaintainershipReadError::Parse(err)) => {
                return Ok(unreadable(format!(
                    "{owner}/{repo}'s _maintainership.json{at}: {err}"
                )));
            }
            Err(MaintainershipReadError::Read(err)) if err.status() == Some(404) => {
                return Ok(unreadable(format!(
                    "{owner}/{repo} has no _maintainership.json{at}"
                )));
            }
            Err(MaintainershipReadError::Read(err)) => {
                return Ok(unreadable(format!(
                    "cannot read {owner}/{repo}/_maintainership.json{at}: {err}"
                )));
            }
        };
        let workflow = match reader.workflow_config(owner, repo, git_ref.as_deref()) {
            Ok(Some(body)) => match parse_json_with_comments(&body) {
                Ok(value) => Some(value),
                Err(err) => {
                    return Ok(unreadable(format!(
                        "{owner}/{repo}'s workflow.config{at}: {err}"
                    )));
                }
            },
            Ok(None) => None,
            Err(err) => {
                return Ok(unreadable(format!(
                    "cannot read {owner}/{repo}/workflow.config{at}: {err}"
                )));
            }
        };
        // The package list when the package has one, else the
        // project list: the file's `""` entry. A list that is not
        // plain logins and `@`-prefixed groups, or a workflow
        // Reviewers that is not plain names, did not parse.
        let package_list = maintainership
            .packages
            .get(self.package)
            .map(|info| info.names())
            .unwrap_or_default();
        let project_list = maintainership.project_maintainers();
        for name in package_list.iter().chain(project_list.iter()) {
            let bare = name.strip_prefix('@').unwrap_or(name.as_str());
            // A `@`-prefixed name is a group, which keeps the OBS
            // name shape; a bare name is a login, against the
            // server's format.
            let kind = if name.starts_with('@') {
                RoleKind::Group
            } else {
                RoleKind::Person
            };
            let valid = valid_role_name(kind, bare);
            if !valid {
                return Ok(unreadable(format!(
                    "{owner}/{repo}'s _maintainership.json{at} did not parse"
                )));
            }
        }
        let maints: BTreeSet<String> = if package_list.is_empty() {
            project_list.into_iter().collect()
        } else {
            package_list.into_iter().collect()
        };
        let mut reviewers: BTreeSet<String> = obs_reviewers.clone();
        if let Some(workflow) = workflow {
            // Absent Reviewers is an empty list, as the gate reads
            // it; a present one must be a list or a dict of plain
            // names (a leading `+`, `-`, `*` or `~` is an autogits
            // marker, not part of the name).
            let Some(workflow) = workflow.as_object() else {
                return Ok(unreadable(format!(
                    "{owner}/{repo}'s workflow.config{at} did not parse"
                )));
            };
            let names: Vec<String> = match workflow.get("Reviewers") {
                None => Vec::new(),
                Some(serde_json::Value::Array(items)) => {
                    match items
                        .iter()
                        .map(|item| item.as_str().map(str::to_string))
                        .collect::<Option<Vec<_>>>()
                    {
                        Some(names) => names,
                        None => {
                            return Ok(unreadable(format!(
                                "{owner}/{repo}'s workflow.config{at} did not parse"
                            )));
                        }
                    }
                }
                Some(serde_json::Value::Object(map)) => map.keys().cloned().collect(),
                Some(_) => {
                    return Ok(unreadable(format!(
                        "{owner}/{repo}'s workflow.config{at} did not parse"
                    )));
                }
            };
            for name in &names {
                let stripped = name.trim_start_matches(['+', '-', '*', '~']);
                if !valid_obs_login(stripped) {
                    return Ok(unreadable(format!(
                        "{owner}/{repo}'s workflow.config{at} did not parse"
                    )));
                }
                reviewers.insert(stripped.to_string());
            }
        }
        if !reviewers.is_empty() {
            return Ok(ForwardRole::Blocked {
                reviewers: reviewers.into_iter().collect(),
            });
        }
        // Exact membership: a group entry stays "@<group>", so a
        // group named like the user never qualifies them — the
        // gate tests `user in maints` the same way. The
        // validation loop above still strips '@' — that only
        // checks a group name is itself a valid login.
        let in_maints = maints.contains(self.user);
        if in_maints {
            let scope = if maintainership
                .packages
                .get(self.package)
                .is_some_and(|info| !info.names().is_empty())
            {
                "package"
            } else {
                "project"
            };
            return Ok(ForwardRole::Eligible {
                why: format!("{scope} maintainer in {owner}/{repo}/_maintainership.json{at}"),
            });
        }
        Ok(ForwardRole::NotYours {
            why: format!("not a maintainer in {owner}/{repo}/_maintainership.json{at}"),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::maintainership::{Maintainership, parse_maintainership};
    use crate::obs::test_support::{FakeHttp, basic_credentials};
    use crate::url::build_url;
    use std::cell::RefCell;

    const BASE: &str = "https://api.opensuse.org";
    const PROJECT: &str = "devel:languages:python";
    const PACKAGE: &str = "python-foo";
    const USER: &str = "alice";
    const DEVEL_SRCMD5: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const SPEC_MD5: &str = "11111111111111111111111111111111";
    const OTHER_MD5: &str = "22222222222222222222222222222222";
    const BRANCH_MD5: &str = "33333333333333333333333333333333";
    const TARGET_MD5: &str = "55555555555555555555555555555555";

    /// The maintainership body the git-role tests read: alice
    /// maintains the package, carol the project.
    const GIT_ROLE_MAINTAINERSHIP: &str = "{\"header\": {\"document\": \"obs-maintainers\", \"version\": \"1.0\"}, \"project\": {\"users\": [\"carol\"], \"groups\": []}, \"packages\": {\"python-foo\": {\"users\": [\"alice\"], \"groups\": []}}}";

    fn obs_client(http: &FakeHttp) -> ObsClient<'_> {
        ObsClient::with_credentials(http, basic_credentials()).unwrap()
    }

    #[test]
    fn forward_check_preset_interrupt_returns_unknown_without_deciding() {
        // A SIGTERM that arrived before the decision started cuts
        // the lookup off at the first step: no OBS call is made,
        // and the package reads UNKNOWN with the cut-off detail
        // instead of a half-decided verdict. The detail says the
        // lookup was cut off, which holds whether the signal
        // arrived before the first step or mid-decision.
        let http = FakeHttp::new();
        let client = obs_client(&http);
        let interrupted = AtomicBool::new(true);
        let result = client
            .forward_check(PROJECT, PACKAGE, USER, None, &interrupted)
            .expect("an interrupted lookup is a row, not an error");
        assert_eq!(result.verdict, ForwardCheckVerdict::Unknown);
        assert_eq!(result.detail, "lookup cut off (interrupted)");
        assert_eq!(result.project, PROJECT);
        assert_eq!(result.package, PACKAGE);
    }

    /// A `MaintainershipReader` serving canned bodies: the
    /// maintainership body it parses, and the workflow config
    /// body (`None` when the repo carries none). A failing read
    /// is canned as its `ErrorKind`. Every read records its
    /// (owner, repo, ref), so a test pins the ref each leg was
    /// asked for.
    struct FakeMaintainershipReader {
        maintainership: Result<String, ErrorKind>,
        workflow: Result<Option<String>, ErrorKind>,
        maintainership_calls: RefCell<Vec<(String, String, Option<String>)>>,
        workflow_config_calls: RefCell<Vec<(String, String, Option<String>)>>,
    }

    impl FakeMaintainershipReader {
        fn new(
            maintainership: Result<&str, ErrorKind>,
            workflow: Result<Option<&str>, ErrorKind>,
        ) -> Self {
            Self {
                maintainership: maintainership.map(str::to_string),
                workflow: workflow.map(|body| body.map(str::to_string)),
                maintainership_calls: RefCell::new(Vec::new()),
                workflow_config_calls: RefCell::new(Vec::new()),
            }
        }

        /// The (owner, repo, ref) each maintainership read was
        /// asked for, in order.
        fn maintainership_calls(&self) -> Vec<(String, String, Option<String>)> {
            self.maintainership_calls.borrow().clone()
        }

        /// The (owner, repo, ref) each workflow config read was
        /// asked for, in order.
        fn workflow_config_calls(&self) -> Vec<(String, String, Option<String>)> {
            self.workflow_config_calls.borrow().clone()
        }
    }

    impl MaintainershipReader for FakeMaintainershipReader {
        fn maintainership(
            &self,
            owner: &str,
            repo: &str,
            git_ref: Option<&str>,
        ) -> Result<Maintainership, MaintainershipReadError> {
            self.maintainership_calls.borrow_mut().push((
                owner.to_string(),
                repo.to_string(),
                git_ref.map(str::to_string),
            ));
            match &self.maintainership {
                Ok(body) => {
                    parse_maintainership(body, owner, repo).map_err(MaintainershipReadError::Parse)
                }
                // A canned NotFound carries 404, as the real
                // reader's HTTP read does.
                Err(kind) => {
                    let err = GeectlError::new(*kind, "fake maintainership read failed");
                    Err(MaintainershipReadError::Read(
                        if *kind == ErrorKind::NotFound {
                            err.with_status(404)
                        } else {
                            err
                        },
                    ))
                }
            }
        }

        fn workflow_config(
            &self,
            owner: &str,
            repo: &str,
            git_ref: Option<&str>,
        ) -> Result<Option<String>, GeectlError> {
            self.workflow_config_calls.borrow_mut().push((
                owner.to_string(),
                repo.to_string(),
                git_ref.map(str::to_string),
            ));
            match &self.workflow {
                Ok(body) => Ok(body.clone()),
                Err(kind) => Err(GeectlError::new(*kind, "fake workflow read failed")),
            }
        }
    }

    fn search_url(search: &RequestSearch) -> String {
        build_url(
            BASE,
            &["search", "request"],
            &[("match", &search.match_expr().unwrap())],
        )
    }

    fn one_search_url() -> String {
        one_search_url_for(USER)
    }

    fn one_search_url_for(user: &str) -> String {
        search_url(
            &RequestSearch::new()
                .creators(vec![user.to_string()])
                .target_projects(vec![PROJECT.to_string()])
                .target_packages(vec![PACKAGE.to_string()])
                .states(vec![
                    RequestState::New,
                    RequestState::Review,
                    RequestState::Declined,
                    RequestState::Accepted,
                    RequestState::Revoked,
                    RequestState::Superseded,
                ])
                .types(vec!["submit".to_string()]),
        )
    }

    fn forwards_search_url(states: Vec<RequestState>, since: Option<&str>) -> String {
        let mut search = RequestSearch::new()
            .source_projects(vec![PROJECT.to_string()])
            .target_projects(vec![FACTORY_PROJECT.to_string()])
            .target_packages(vec![PACKAGE.to_string()])
            .states(states)
            .types(vec!["submit".to_string()]);
        if let Some(since) = since {
            search = search.since(since.to_string());
        }
        search_url(&search)
    }

    fn open_forwards_url() -> String {
        forwards_search_url(
            vec![
                RequestState::New,
                RequestState::Review,
                RequestState::Declined,
            ],
            None,
        )
    }

    fn mine_search_url(since: &str) -> String {
        search_url(
            &RequestSearch::new()
                .creators(vec![USER.to_string()])
                .states(vec![RequestState::Accepted])
                .types(vec!["submit".to_string()])
                .since(since.to_string()),
        )
    }

    fn directory_url(project: &str, package: &str) -> String {
        format!("{BASE}/source/{project}/{package}")
    }

    fn directory_rev_url(project: &str, package: &str, rev: &str) -> String {
        format!("{BASE}/source/{project}/{package}?rev={rev}")
    }

    fn link_rev_url(project: &str, package: &str, rev: &str) -> String {
        format!("{BASE}/source/{project}/{package}/_link?rev={rev}")
    }

    fn package_meta_url(project: &str, package: &str) -> String {
        format!("{BASE}/source/{project}/{package}/_meta")
    }

    fn authed_package_meta_url(project: &str, package: &str) -> String {
        format!("{BASE}/source/{project}/{package}/_meta")
    }

    fn project_meta_url(project: &str) -> String {
        format!("{BASE}/source/{project}/_meta")
    }

    fn history_url(project: &str, package: &str, limit: Option<u32>) -> String {
        match limit {
            Some(limit) => format!("{BASE}/source/{project}/{package}/_history?limit={limit}"),
            None => format!("{BASE}/source/{project}/{package}/_history"),
        }
    }

    fn deleted_listing_url(project: &str, package: &str) -> String {
        format!("{BASE}/source/{project}/{package}?deleted=1")
    }

    #[allow(clippy::too_many_arguments)]
    fn request_xml(
        id: u64,
        creator: &str,
        state: &str,
        when: &str,
        created: &str,
        who: &str,
        comment: &str,
        source_project: &str,
        source_package: &str,
        source_rev: Option<&str>,
        target_project: &str,
        target_package: &str,
    ) -> String {
        let rev = source_rev.map_or(String::new(), |rev| format!(" rev=\"{rev}\""));
        let comment = if comment.is_empty() {
            String::new()
        } else {
            format!("<comment>{comment}</comment>")
        };
        format!(
            "<request creator=\"{creator}\" id=\"{id}\"><action type=\"submit\"><source package=\"{source_package}\" project=\"{source_project}\"{rev}/><target package=\"{target_package}\" project=\"{target_project}\"/></action><state name=\"{state}\" when=\"{when}\" who=\"{who}\" created=\"{created}\">{comment}</state></request>"
        )
    }

    /// Like [`request_xml`] but without the `created` attribute:
    /// an older document that does not carry a filing time.
    #[allow(clippy::too_many_arguments)]
    fn request_xml_no_created(
        id: u64,
        creator: &str,
        state: &str,
        when: &str,
        who: &str,
        comment: &str,
        source_project: &str,
        source_package: &str,
        source_rev: Option<&str>,
        target_project: &str,
        target_package: &str,
    ) -> String {
        let rev = source_rev.map_or(String::new(), |rev| format!(" rev=\"{rev}\""));
        let comment = if comment.is_empty() {
            String::new()
        } else {
            format!("<comment>{comment}</comment>")
        };
        format!(
            "<request creator=\"{creator}\" id=\"{id}\"><action type=\"submit\"><source package=\"{source_package}\" project=\"{source_project}\"{rev}/><target package=\"{target_package}\" project=\"{target_project}\"/></action><state name=\"{state}\" when=\"{when}\" who=\"{who}\">{comment}</state></request>"
        )
    }

    fn collection(requests: &[String]) -> String {
        format!(
            "<collection matches=\"{}\">{}</collection>",
            requests.len(),
            requests.join("")
        )
    }

    fn directory_xml(srcmd5: &str, entries: &[(&str, &str)]) -> String {
        let mut out = format!(
            "<directory name=\"{PROJECT}/{PACKAGE}\" rev=\"2\" vrev=\"2\" srcmd5=\"{srcmd5}\">"
        );
        for (name, md5) in entries {
            out.push_str(&format!(
                "<entry name=\"{name}\" md5=\"{md5}\" size=\"120\" mtime=\"1700000000\"/>"
            ));
        }
        out.push_str("</directory>");
        out
    }

    fn package_meta_xml(
        project: &str,
        package: &str,
        devel: Option<(&str, &str)>,
        persons: &[(&str, &str)],
        groups: &[(&str, &str)],
        scmsync: Option<&str>,
    ) -> String {
        let mut out = format!("<package name=\"{package}\" project=\"{project}\">");
        if let Some(url) = scmsync {
            out.push_str(&format!("<scmsync>{url}</scmsync>"));
        }
        if let Some((devel_project, devel_package)) = devel {
            out.push_str(&format!(
                "<devel project=\"{devel_project}\" package=\"{devel_package}\"/>"
            ));
        }
        for (name, role) in persons {
            out.push_str(&format!("<person userid=\"{name}\" role=\"{role}\"/>"));
        }
        for (name, role) in groups {
            out.push_str(&format!("<group groupid=\"{name}\" role=\"{role}\"/>"));
        }
        out.push_str("</package>");
        out
    }

    fn project_meta_xml(
        project: &str,
        persons: &[(&str, &str)],
        groups: &[(&str, &str)],
        scmsync: Option<&str>,
    ) -> String {
        let mut out = format!("<project name=\"{project}\">");
        if let Some(url) = scmsync {
            out.push_str(&format!("<scmsync>{url}</scmsync>"));
        }
        for (name, role) in persons {
            out.push_str(&format!("<person userid=\"{name}\" role=\"{role}\"/>"));
        }
        for (name, role) in groups {
            out.push_str(&format!("<group groupid=\"{name}\" role=\"{role}\"/>"));
        }
        out.push_str("</project>");
        out
    }

    fn history_xml(entries: &[(u64, &str, u64, Option<u64>)]) -> String {
        let mut out = String::from("<revisionlist>");
        for (rev, srcmd5, time, request_id) in entries {
            out.push_str(&format!(
                "<revision rev=\"{rev}\" vrev=\"1\"><srcmd5>{srcmd5}</srcmd5><version>1.0</version><time>{time}</time><user>alice</user><comment>x</comment>"
            ));
            if let Some(id) = request_id {
                out.push_str(&format!("<requestid>{id}</requestid>"));
            }
            out.push_str("</revision>");
        }
        out.push_str("</revisionlist>");
        out
    }

    /// The request-history search for the devel pair,
    /// answering no recorded hop by default.
    fn history_search_url_for(package: &str) -> String {
        search_url(
            &RequestSearch::new()
                .source_projects(vec![PROJECT.to_string()])
                .source_packages(vec![package.to_string()])
                .target_projects(vec![FACTORY_PROJECT.to_string()])
                .states(vec![
                    RequestState::Accepted,
                    RequestState::New,
                    RequestState::Review,
                ])
                .types(vec!["submit".to_string()]),
        )
    }

    /// The base scenario: no own requests, the devel tree holds one
    /// spec, no forwards, and the user maintains the package. The
    /// Factory reads are added per test: a canned 404 shadows a
    /// body for the same URL in the fake, so the base registers
    /// no Factory 404 that a test would override with a body.
    fn base_http() -> FakeHttp {
        // The reverse devel lookup resolves no Factory
        // dependent by default: the Factory name is the devel
        // name. The git index stub serves the Factory devel
        // read's by-name fallback, never the reverse lookup,
        // which must not fetch it. No recorded hop names a
        // renamed candidate either.
        devel_search(FakeHttp::new(), "<collection matches=\"0\"></collection>")
            .with_get(&one_search_url(), &collection(&[]))
            .with_get(
                &directory_url(PROJECT, PACKAGE),
                &directory_xml(DEVEL_SRCMD5, &[("python-foo.spec", SPEC_MD5)]),
            )
            .with_get(&open_forwards_url(), &collection(&[]))
            .with_get(
                &package_meta_url(PROJECT, PACKAGE),
                &package_meta_xml(PROJECT, PACKAGE, None, &[(USER, "maintainer")], &[], None),
            )
            .with_get(
                &project_meta_url(PROJECT),
                &project_meta_xml(PROJECT, &[], &[], None),
            )
    }

    /// Factory has no meta for the package: the spelling check
    /// lists the project, which holds no match.
    fn factory_meta_absent(http: FakeHttp) -> FakeHttp {
        http.with_get_error(
            &package_meta_url(FACTORY_PROJECT, PACKAGE),
            ErrorKind::NotFound,
        )
        .with_get(
            &format!("{BASE}/source/{FACTORY_PROJECT}"),
            &directory_xml(OTHER_MD5, &[("python-bar", SPEC_MD5)]),
        )
    }

    /// Factory has no tree for the package: the listing 404s, and
    /// the hidden probe's authenticated meta 404s with it.
    fn factory_tree_absent(http: FakeHttp) -> FakeHttp {
        http.with_get_error(
            &directory_url(FACTORY_PROJECT, PACKAGE),
            ErrorKind::NotFound,
        )
        .with_get_error(
            &authed_package_meta_url(FACTORY_PROJECT, PACKAGE),
            ErrorKind::NotFound,
        )
    }

    /// Factory never held the package: the include-deleted
    /// listing 404s.
    fn factory_deleted_absent(http: FakeHttp) -> FakeHttp {
        http.with_get_error_status(
            &deleted_listing_url(FACTORY_PROJECT, PACKAGE),
            ErrorKind::NotFound,
            404,
        )
    }

    /// Factory holds the package with other files than the devel
    /// tree's.
    fn factory_tree_present(http: FakeHttp) -> FakeHttp {
        http.with_get(
            &directory_url(FACTORY_PROJECT, PACKAGE),
            &directory_xml(OTHER_MD5, &[("python-foo.spec", OTHER_MD5)]),
        )
    }

    /// The accepted-forwards read with no accepted forwards: the
    /// last-change read (2023-11-14) and the empty search for its
    /// date. A Factory copy that differs reaches this read before
    /// the role step.
    fn no_accepted_forwards(http: FakeHttp) -> FakeHttp {
        http.with_get(
            &history_url(PROJECT, PACKAGE, Some(1)),
            &history_xml(&[(2, DEVEL_SRCMD5, 1700000000, Some(99))]),
        )
        .with_get(
            &forwards_search_url(vec![RequestState::Accepted], Some("2023-11-14")),
            &collection(&[]),
        )
    }

    fn check(http: &FakeHttp) -> ForwardCheckResult {
        let client = obs_client(http);
        client
            .forward_check(PROJECT, PACKAGE, USER, None, &AtomicBool::new(false))
            .expect("forward check decides")
    }

    fn open_forward(id: u64, creator: &str, rev: &str) -> String {
        request_xml(
            id,
            creator,
            "review",
            "2026-11-20T10:00:00",
            "2026-11-20T10:00:00",
            creator,
            "",
            PROJECT,
            PACKAGE,
            Some(rev),
            FACTORY_PROJECT,
            PACKAGE,
        )
    }

    fn declined_forward(id: u64, creator: &str, rev: &str) -> String {
        request_xml(
            id,
            creator,
            "declined",
            "2026-11-20T10:00:00",
            "2026-11-20T10:00:00",
            "carol",
            "not yet",
            PROJECT,
            PACKAGE,
            Some(rev),
            FACTORY_PROJECT,
            PACKAGE,
        )
    }

    #[test]
    fn forward_check_not_landed_for_open_own_request() {
        let http = base_http().with_get(
            &one_search_url(),
            &collection(&[request_xml(
                123,
                USER,
                "new",
                "2026-11-20T10:00:00",
                "2026-11-20T10:00:00",
                USER,
                "",
                PROJECT,
                PACKAGE,
                None,
                PROJECT,
                PACKAGE,
            )]),
        );
        let result = check(&http);
        assert_eq!(result.verdict, ForwardCheckVerdict::NotLanded);
        assert_eq!(result.detail, "123 new");
        assert_eq!(result.request_id, Some(123));
    }

    #[test]
    fn forward_check_not_landed_for_open_own_request_older_than_latest_accept() {
        // Filed Friday, still open; another of your requests was
        // accepted Wednesday. The open one counts whatever its age.
        let http = base_http().with_get(
            &one_search_url(),
            &collection(&[
                request_xml(
                    120,
                    USER,
                    "accepted",
                    "2026-11-25T10:00:00",
                    "2026-11-24T10:00:00",
                    USER,
                    "",
                    PROJECT,
                    PACKAGE,
                    None,
                    PROJECT,
                    PACKAGE,
                ),
                request_xml(
                    123,
                    USER,
                    "new",
                    "2026-11-20T10:00:00",
                    "2026-11-20T10:00:00",
                    USER,
                    "",
                    PROJECT,
                    PACKAGE,
                    None,
                    PROJECT,
                    PACKAGE,
                ),
            ]),
        );
        let result = check(&http);
        assert_eq!(result.verdict, ForwardCheckVerdict::NotLanded);
        assert_eq!(result.detail, "123 new");
        assert_eq!(result.request_id, Some(123));
    }

    #[test]
    fn forward_check_devel_declined_for_own_request_declined_after_latest_accept() {
        // Filed Friday, declined Thursday, after another of your
        // requests was accepted Wednesday. The decline counts: it
        // is the newest word from the devel, after the latest
        // accept — the gate compares the decline time, not the
        // filing time.
        let http = base_http().with_get(
            &one_search_url(),
            &collection(&[
                request_xml(
                    120,
                    USER,
                    "accepted",
                    "2026-11-25T10:00:00",
                    "2026-11-24T10:00:00",
                    USER,
                    "",
                    PROJECT,
                    PACKAGE,
                    None,
                    PROJECT,
                    PACKAGE,
                ),
                request_xml(
                    124,
                    USER,
                    "declined",
                    "2026-11-26T10:00:00",
                    "2026-11-20T10:00:00",
                    "bob",
                    "needs a changelog entry",
                    PROJECT,
                    PACKAGE,
                    None,
                    PROJECT,
                    PACKAGE,
                ),
            ]),
        );
        let result = check(&http);
        assert_eq!(result.verdict, ForwardCheckVerdict::DevelDeclined);
        assert_eq!(result.detail, "124 by bob: needs a changelog entry");
        assert_eq!(result.request_id, Some(124));
    }

    #[test]
    fn forward_check_devel_declined_counts_without_filing_time() {
        // No `created` attribute at all: the decline still counts,
        // because the gate compares the decline time, which the
        // server always sends — never the filing time.
        let http = base_http().with_get(
            &one_search_url(),
            &collection(&[
                request_xml(
                    120,
                    USER,
                    "accepted",
                    "2026-11-25T10:00:00",
                    "2026-11-24T10:00:00",
                    USER,
                    "",
                    PROJECT,
                    PACKAGE,
                    None,
                    PROJECT,
                    PACKAGE,
                ),
                request_xml_no_created(
                    124,
                    USER,
                    "declined",
                    "2026-11-26T10:00:00",
                    "bob",
                    "needs a changelog entry",
                    PROJECT,
                    PACKAGE,
                    None,
                    PROJECT,
                    PACKAGE,
                ),
            ]),
        );
        let result = check(&http);
        assert_eq!(result.verdict, ForwardCheckVerdict::DevelDeclined);
        assert_eq!(result.detail, "124 by bob: needs a changelog entry");
        assert_eq!(result.request_id, Some(124));
    }

    #[test]
    fn forward_check_superseded_decline_does_not_block_after_accept() {
        // v1 declined Monday; v2 accepted Wednesday. The decline
        // is terminal and superseded by the accept, so it no longer
        // blocks — without the gate, one() would keep reporting
        // DevelDeclined(v1) after the change already landed in
        // the devel project through v2.
        let http = no_accepted_forwards(factory_tree_present(factory_meta_absent(base_http())))
            .with_get(
                &one_search_url(),
                &collection(&[
                    request_xml(
                        120,
                        USER,
                        "accepted",
                        "2026-11-25T10:00:00",
                        "2026-11-24T10:00:00",
                        USER,
                        "",
                        PROJECT,
                        PACKAGE,
                        None,
                        PROJECT,
                        PACKAGE,
                    ),
                    request_xml(
                        124,
                        USER,
                        "declined",
                        "2026-11-23T10:00:00",
                        "2026-11-20T10:00:00",
                        "bob",
                        "needs a changelog entry",
                        PROJECT,
                        PACKAGE,
                        None,
                        PROJECT,
                        PACKAGE,
                    ),
                ]),
            );
        let result = check(&http);
        assert_eq!(result.verdict, ForwardCheckVerdict::Due);
        assert_eq!(result.detail, "");
        assert_eq!(result.request_id, None);
    }

    #[test]
    fn forward_check_same_second_decline_reads_as_superseded_after_accept() {
        // v1 declined in the same second v2 was accepted. The
        // decline reads as superseded, not as the newest word
        // from the devel.
        let http = no_accepted_forwards(factory_tree_present(factory_meta_absent(base_http())))
            .with_get(
                &one_search_url(),
                &collection(&[
                    request_xml(
                        120,
                        USER,
                        "accepted",
                        "2026-11-25T10:00:00",
                        "2026-11-24T10:00:00",
                        USER,
                        "",
                        PROJECT,
                        PACKAGE,
                        None,
                        PROJECT,
                        PACKAGE,
                    ),
                    request_xml(
                        124,
                        USER,
                        "declined",
                        "2026-11-25T10:00:00",
                        "2026-11-20T10:00:00",
                        "bob",
                        "needs a changelog entry",
                        PROJECT,
                        PACKAGE,
                        None,
                        PROJECT,
                        PACKAGE,
                    ),
                ]),
            );
        let result = check(&http);
        assert_eq!(result.verdict, ForwardCheckVerdict::Due);
        assert_eq!(result.detail, "");
        assert_eq!(result.request_id, None);
    }

    #[test]
    fn forward_check_devel_declined_carries_the_reason() {
        let http = base_http().with_get(
            &one_search_url(),
            &collection(&[request_xml(
                124,
                USER,
                "declined",
                "2026-11-20T10:00:00",
                "2026-11-20T10:00:00",
                "bob",
                "needs a changelog entry",
                PROJECT,
                PACKAGE,
                None,
                PROJECT,
                PACKAGE,
            )]),
        );
        let result = check(&http);
        assert_eq!(result.verdict, ForwardCheckVerdict::DevelDeclined);
        assert_eq!(result.detail, "124 by bob: needs a changelog entry");
        assert_eq!(result.request_id, Some(124));
    }

    #[test]
    fn forward_check_gone_when_the_devel_tree_is_absent() {
        // The hidden probe reads the authenticated meta route:
        // it must 404 too, or the package reads as hidden.
        let http = factory_meta_absent(base_http())
            .with_get_error(&directory_url(PROJECT, PACKAGE), ErrorKind::NotFound)
            .with_get_error(
                &authed_package_meta_url(PROJECT, PACKAGE),
                ErrorKind::NotFound,
            );
        let client = obs_client(&http);
        let result = client
            .forward_check(PROJECT, PACKAGE, USER, None, &AtomicBool::new(false))
            .expect("forward check decides");
        assert_eq!(result.verdict, ForwardCheckVerdict::Gone);
        assert_eq!(result.detail, format!("no longer in {PROJECT}"));
    }

    #[test]
    fn forward_check_hidden_package_fails_closed_not_gone() {
        // The listing 404s, but the authenticated meta answers:
        // the package is hidden, not gone, so the check errors
        // instead of calling it GONE.
        let http = factory_meta_absent(base_http())
            .with_get_error(&directory_url(PROJECT, PACKAGE), ErrorKind::NotFound)
            .with_get(
                &authed_package_meta_url(PROJECT, PACKAGE),
                &package_meta_xml(PROJECT, PACKAGE, None, &[(USER, "maintainer")], &[], None),
            );
        let client = obs_client(&http);
        let err = client
            .forward_check(PROJECT, PACKAGE, USER, None, &AtomicBool::new(false))
            .expect_err("a hidden package fails closed");
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn forward_check_mine_open_current() {
        let http = factory_meta_absent(base_http()).with_get(
            &open_forwards_url(),
            &collection(&[open_forward(1001, USER, DEVEL_SRCMD5)]),
        );
        let result = check(&http);
        assert_eq!(result.verdict, ForwardCheckVerdict::MineOpen);
        assert_eq!(result.detail, "1001 review current");
        assert_eq!(result.request_id, Some(1001));
        assert_eq!(result.current, Some(true));
    }

    #[test]
    fn forward_check_forwarded_stale_by_files() {
        let http = factory_meta_absent(base_http())
            .with_get(
                &open_forwards_url(),
                &collection(&[open_forward(1002, "bob", OTHER_MD5)]),
            )
            .with_get(
                &directory_rev_url(PROJECT, PACKAGE, OTHER_MD5),
                &directory_xml(OTHER_MD5, &[("python-foo.spec", OTHER_MD5)]),
            );
        let result = check(&http);
        assert_eq!(result.verdict, ForwardCheckVerdict::Forwarded);
        assert_eq!(result.detail, "1002 by bob review stale");
        assert_eq!(result.request_id, Some(1002));
        assert_eq!(result.current, Some(false));
    }

    #[test]
    fn forward_check_open_forward_missing_historical_revision_is_stale() {
        // A forward whose revision has no listing: forward-check
        // keeps the base behavior, where the revision did not
        // carry — the missing historical read is not the new
        // API's fail-closed. The package reads stale, never
        // UNKNOWN. The authenticated meta agrees the package is
        // gone at the revision, so the revision is absent, not
        // hidden.
        let http = factory_meta_absent(base_http())
            .with_get(
                &open_forwards_url(),
                &collection(&[open_forward(1005, "bob", OTHER_MD5)]),
            )
            .with_get_error(
                &directory_rev_url(PROJECT, PACKAGE, OTHER_MD5),
                ErrorKind::NotFound,
            )
            .with_get_error(
                &authed_package_meta_url(PROJECT, PACKAGE),
                ErrorKind::NotFound,
            );
        let result = check(&http);
        assert_eq!(result.verdict, ForwardCheckVerdict::Forwarded);
        assert_eq!(result.detail, "1005 by bob review stale");
        assert_eq!(result.request_id, Some(1005));
        assert_eq!(result.current, Some(false));
    }

    #[test]
    fn carries_missing_historical_revision_is_not_carried() {
        // A missing historical revision, at the `carries` level:
        // the listing 404s and the authenticated meta read 404s
        // with it, so the revision did not carry — the base
        // behavior forward-check keeps.
        let http = FakeHttp::new()
            .with_get(
                &directory_url(PROJECT, PACKAGE),
                &directory_xml(DEVEL_SRCMD5, &[("python-foo.spec", SPEC_MD5)]),
            )
            .with_get_error(
                &directory_rev_url(PROJECT, PACKAGE, OTHER_MD5),
                ErrorKind::NotFound,
            )
            .with_get_error(&package_meta_url(PROJECT, PACKAGE), ErrorKind::NotFound);
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let mut checker = Checker {
            obs: &client,
            reader: None,
            user: USER,
            project: PROJECT,
            package: PACKAGE,
            factory_package: PACKAGE.to_string(),
            factory_record_exact: false,
            rev_trees: HashMap::new(),
            interrupted: &AtomicBool::new(false),
            missing_historical_listing_fails_closed: false,
        };
        let devel = checker
            .expanded_tree(PROJECT, PACKAGE, None)
            .expect("expansion succeeds")
            .expect("package present");
        assert!(!checker.carries(&devel, Some(OTHER_MD5)).unwrap());
    }

    #[test]
    fn forward_check_open_forward_unparsable_rev_is_server_error() {
        // A request `rev` no revision parses from is an unreadable
        // source revision, same as an unreadable base: the library
        // reports it, and the CLI reads that as UNKNOWN — it never
        // hard-fails the batch run.
        let http = factory_meta_absent(base_http()).with_get(
            &open_forwards_url(),
            &collection(&[open_forward(1003, "bob", "abc")]),
        );
        let client = obs_client(&http);
        let result = client.forward_check(PROJECT, PACKAGE, USER, None, &AtomicBool::new(false));
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(err.to_string().contains("source listing"));
    }

    #[test]
    fn forward_check_open_forward_sha_rev_is_server_error() {
        // A 40-hex SHA in a forward request `rev` parses, but no
        // OBS source read accepts one: the same unreadable source
        // revision as an unparsable rev — ServerError, so the CLI
        // reads the package UNKNOWN instead of hard-failing the
        // batch run on the listing read's InvalidInput.
        let sha = "b".repeat(40);
        let http = factory_meta_absent(base_http()).with_get(
            &open_forwards_url(),
            &collection(&[open_forward(1004, "bob", &sha)]),
        );
        let client = obs_client(&http);
        let result = client.forward_check(PROJECT, PACKAGE, USER, None, &AtomicBool::new(false));
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(err.to_string().contains("source listing"));
        assert!(err.to_string().contains(&format!("at rev {sha}")));
    }

    #[test]
    fn forward_check_in_factory_when_files_match() {
        let http = factory_meta_absent(base_http()).with_get(
            &directory_url(FACTORY_PROJECT, PACKAGE),
            &directory_xml(OTHER_MD5, &[("python-foo.spec", SPEC_MD5)]),
        );
        let result = check(&http);
        assert_eq!(result.verdict, ForwardCheckVerdict::InFactory);
        assert_eq!(result.detail, "");
    }

    /// The reverse devel search for the devel pair, answering
    /// with `matches` as the Factory packages recording it.
    fn devel_search(http: FakeHttp, matches: &str) -> FakeHttp {
        devel_search_for(http, PACKAGE, matches)
    }

    fn devel_search_for(http: FakeHttp, package: &str, matches: &str) -> FakeHttp {
        http.with_get(
            &FakeHttp::devel_package_search_url(BASE, PROJECT, package),
            matches,
        )
        .with_get(
            crate::obs::devel_packages::DEVEL_PACKAGES_URL,
            "bar devel:tools\n",
        )
        // No recorded hop names a renamed candidate by
        // default.
        .with_get(&history_search_url_for(package), &collection(&[]))
    }

    #[test]
    fn forward_check_in_factory_for_a_renamed_devel_package() {
        // Factory `foo` records its devel as the renamed
        // `devel:languages:python/python-foo`, and no Factory
        // package carries the devel name: the Factory copy is
        // read under the Factory name, so matching files read
        // IN-FACTORY, never NEW-IN-FACTORY for a new
        // `openSUSE:Factory/python-foo`.
        let http = devel_search(
            base_http(),
            "<collection matches=\"1\"><package name=\"foo\" project=\"openSUSE:Factory\"/></collection>",
        )
        .with_get(
            &package_meta_url(FACTORY_PROJECT, "foo"),
            &package_meta_xml(FACTORY_PROJECT, "foo", Some((PROJECT, PACKAGE)), &[], &[], None),
        )
        .with_get(
            &directory_url(FACTORY_PROJECT, "foo"),
            &directory_xml(OTHER_MD5, &[("python-foo.spec", SPEC_MD5)]),
        )
        .with_get(
            &search_url(
                &RequestSearch::new()
                    .source_projects(vec![PROJECT.to_string()])
                    .target_projects(vec![FACTORY_PROJECT.to_string()])
                    .target_packages(vec!["foo".to_string()])
                    .states(RequestState::open_or_declined_states())
                    .types(vec!["submit".to_string()]),
            ),
            &collection(&[]),
        );
        let result = check(&http);
        assert_eq!(result.verdict, ForwardCheckVerdict::InFactory);
        assert_eq!(result.detail, "");
        // The renamed resolution never fetched the git
        // index: the union only adds a same-name candidate,
        // so requiring its Gitea token here would hard-error
        // a batch the meta record already decides.
        assert!(
            http.get_calls()
                .iter()
                .all(|(url, _)| url != crate::obs::devel_packages::DEVEL_PACKAGES_URL),
            "calls: {:?}",
            http.get_calls()
        );
    }

    #[test]
    fn forward_check_forwarded_for_a_renamed_devel_package() {
        // An open forward of the renamed devel package targets
        // `openSUSE:Factory/foo`: the forwards search and the
        // action match read the Factory name, so the open
        // request reads FORWARDED.
        let forwards_url = search_url(
            &RequestSearch::new()
                .source_projects(vec![PROJECT.to_string()])
                .target_projects(vec![FACTORY_PROJECT.to_string()])
                .target_packages(vec!["foo".to_string()])
                .states(RequestState::open_or_declined_states())
                .types(vec!["submit".to_string()]),
        );
        let http = devel_search(
            base_http(),
            "<collection matches=\"1\"><package name=\"foo\" project=\"openSUSE:Factory\"/></collection>",
        )
        .with_get(
            &package_meta_url(FACTORY_PROJECT, "foo"),
            &package_meta_xml(FACTORY_PROJECT, "foo", Some((PROJECT, PACKAGE)), &[], &[], None),
        )
        .with_get(
            &forwards_url,
            &collection(&[request_xml(
                1001,
                "bob",
                "review",
                "2026-11-20T10:00:00",
                "2026-11-20T10:00:00",
                "bob",
                "",
                PROJECT,
                PACKAGE,
                Some(DEVEL_SRCMD5),
                FACTORY_PROJECT,
                "foo",
            )]),
        );
        let result = check(&http);
        assert_eq!(result.verdict, ForwardCheckVerdict::Forwarded);
        assert_eq!(result.request_id, Some(1001));
    }

    /// An accepted recorded hop from the devel pair to the
    /// Factory package `target_package`.
    fn accepted_hop(id: u64, target_package: &str) -> String {
        request_xml(
            id,
            "bob",
            "accepted",
            "2026-11-20T10:00:00",
            "2026-11-20T10:00:00",
            "bob",
            "",
            PROJECT,
            PACKAGE,
            Some(DEVEL_SRCMD5),
            FACTORY_PROJECT,
            target_package,
        )
    }

    #[test]
    fn forward_check_in_factory_for_a_git_backed_renamed_devel_package() {
        // Factory `foo` is git-backed: its meta records no
        // devel and the index line names the devel project
        // only, so the reverse lookup finds nothing and no
        // Factory package carries the devel name. The
        // accepted recorded hop supplies the devel package
        // the index omits; together they prove the pair, so
        // matching files read IN-FACTORY under the Factory
        // name, never NEW-IN-FACTORY.
        let http = factory_meta_absent(base_http())
            .with_get(
                &history_search_url_for(PACKAGE),
                &collection(&[accepted_hop(900, "foo")]),
            )
            .with_get(
                &package_meta_url(FACTORY_PROJECT, "foo"),
                &package_meta_xml(FACTORY_PROJECT, "foo", None, &[], &[], None),
            )
            .with_get(
                crate::obs::devel_packages::DEVEL_PACKAGES_URL,
                "foo devel:languages:python\n",
            )
            .with_get(
                &directory_url(FACTORY_PROJECT, "foo"),
                &directory_xml(OTHER_MD5, &[("python-foo.spec", SPEC_MD5)]),
            )
            .with_get(
                &search_url(
                    &RequestSearch::new()
                        .source_projects(vec![PROJECT.to_string()])
                        .target_projects(vec![FACTORY_PROJECT.to_string()])
                        .target_packages(vec!["foo".to_string()])
                        .states(RequestState::open_or_declined_states())
                        .types(vec!["submit".to_string()]),
                ),
                &collection(&[]),
            );
        let result = check(&http);
        assert_eq!(result.verdict, ForwardCheckVerdict::InFactory);
        assert_eq!(result.detail, "");
    }

    #[test]
    fn forward_check_unknown_for_an_unverified_recorded_hop_candidate() {
        // The recorded hop names Factory `foo`, but no
        // current record verifies the pair: the meta records
        // no devel and the index carries no line for it.
        // The verdict is UNKNOWN naming the candidate,
        // never NEW-IN-FACTORY past a plausible renamed
        // Factory package.
        let http = factory_meta_absent(base_http())
            .with_get(
                &history_search_url_for(PACKAGE),
                &collection(&[accepted_hop(900, "foo")]),
            )
            .with_get(
                &package_meta_url(FACTORY_PROJECT, "foo"),
                &package_meta_xml(FACTORY_PROJECT, "foo", None, &[], &[], None),
            );
        let result = check(&http);
        assert_eq!(result.verdict, ForwardCheckVerdict::Unknown);
        assert!(
            result.detail.contains("foo")
                && result.detail.contains("no current Factory record verifies"),
            "detail: {}",
            result.detail
        );
    }

    #[test]
    fn forward_check_unknown_when_several_recorded_hops_verify() {
        // Two recorded hops verify against the index: no
        // single Factory name is proven, so the verdict is
        // UNKNOWN naming both.
        let http = factory_meta_absent(base_http())
            .with_get(
                &history_search_url_for(PACKAGE),
                &collection(&[accepted_hop(900, "foo"), accepted_hop(901, "bar")]),
            )
            .with_get(
                &package_meta_url(FACTORY_PROJECT, "foo"),
                &package_meta_xml(FACTORY_PROJECT, "foo", None, &[], &[], None),
            )
            .with_get(
                &package_meta_url(FACTORY_PROJECT, "bar"),
                &package_meta_xml(FACTORY_PROJECT, "bar", None, &[], &[], None),
            )
            .with_get(
                crate::obs::devel_packages::DEVEL_PACKAGES_URL,
                "foo devel:languages:python\nbar devel:languages:python\n",
            );
        let result = check(&http);
        assert_eq!(result.verdict, ForwardCheckVerdict::Unknown);
        assert!(
            result.detail.contains("bar") && result.detail.contains("foo"),
            "detail: {}",
            result.detail
        );
    }

    #[test]
    fn forward_check_unknown_when_meta_and_git_backed_several() {
        // Factory `bar` records the devel pair in its meta
        // and git-backed Factory `foo` verifies through the
        // recorded hop plus its index line: several verified
        // across both sources, so the verdict is UNKNOWN
        // naming both instead of judging the meta package.
        let http = devel_search(
            base_http(),
            "<collection matches=\"1\"><package name=\"bar\" project=\"openSUSE:Factory\"/></collection>",
        )
        .with_get(
            &package_meta_url(FACTORY_PROJECT, "bar"),
            &package_meta_xml(FACTORY_PROJECT, "bar", Some((PROJECT, PACKAGE)), &[], &[], None),
        )
        .with_get(
            &history_search_url_for(PACKAGE),
            &collection(&[accepted_hop(900, "foo")]),
        )
        .with_get(
            &package_meta_url(FACTORY_PROJECT, "foo"),
            &package_meta_xml(FACTORY_PROJECT, "foo", None, &[], &[], None),
        )
        .with_get(
            crate::obs::devel_packages::DEVEL_PACKAGES_URL,
            "foo devel:languages:python\n",
        );
        let result = check(&http);
        assert_eq!(result.verdict, ForwardCheckVerdict::Unknown);
        assert!(
            result.detail.contains("several") && result.detail.contains("bar, foo"),
            "detail: {}",
            result.detail
        );
    }

    #[test]
    fn forward_check_unknown_when_exact_and_git_backed_several() {
        // Factory `python-foo` records the same-name devel
        // pair and git-backed Factory `foo` verifies through
        // the recorded hop plus its index line: several
        // verified across both sources, so the verdict is
        // UNKNOWN naming both instead of judging the exact
        // package.
        let http = base_http()
            .with_get(
                &package_meta_url(FACTORY_PROJECT, PACKAGE),
                &package_meta_xml(
                    FACTORY_PROJECT,
                    PACKAGE,
                    Some((PROJECT, PACKAGE)),
                    &[],
                    &[],
                    None,
                ),
            )
            .with_get(
                &history_search_url_for(PACKAGE),
                &collection(&[accepted_hop(900, "foo")]),
            )
            .with_get(
                &package_meta_url(FACTORY_PROJECT, "foo"),
                &package_meta_xml(FACTORY_PROJECT, "foo", None, &[], &[], None),
            )
            .with_get(
                crate::obs::devel_packages::DEVEL_PACKAGES_URL,
                "foo devel:languages:python\n",
            );
        let result = check(&http);
        assert_eq!(result.verdict, ForwardCheckVerdict::Unknown);
        assert!(
            result.detail.contains("several") && result.detail.contains("foo, python-foo"),
            "detail: {}",
            result.detail
        );
    }

    #[test]
    fn forward_check_unknown_when_several_factory_packages_record_the_devel() {
        // Two Factory packages record the same devel package:
        // no single Factory name is proven, so the verdict is
        // UNKNOWN naming both instead of judging one.
        let http = devel_search(
            base_http(),
            "<collection matches=\"2\"><package name=\"foo\" project=\"openSUSE:Factory\"/><package name=\"bar\" project=\"openSUSE:Factory\"/></collection>",
        )
        .with_get(
            &package_meta_url(FACTORY_PROJECT, "foo"),
            &package_meta_xml(FACTORY_PROJECT, "foo", Some((PROJECT, PACKAGE)), &[], &[], None),
        )
        .with_get(
            &package_meta_url(FACTORY_PROJECT, "bar"),
            &package_meta_xml(FACTORY_PROJECT, "bar", Some((PROJECT, PACKAGE)), &[], &[], None),
        );
        let result = check(&http);
        assert_eq!(result.verdict, ForwardCheckVerdict::Unknown);
        assert!(
            result.detail.contains("bar") && result.detail.contains("foo"),
            "detail: {}",
            result.detail
        );
    }

    #[test]
    fn forward_check_wrong_devel_when_factory_records_another_package_in_the_project() {
        // The Factory package records a different package in
        // the same devel project: the recorded pair decides,
        // not the project alone.
        let http = devel_search(base_http(), "<collection matches=\"0\"></collection>")
            .with_get(
                &package_meta_url(FACTORY_PROJECT, PACKAGE),
                &package_meta_xml(
                    FACTORY_PROJECT,
                    PACKAGE,
                    Some((PROJECT, "python-bar")),
                    &[],
                    &[],
                    None,
                ),
            )
            .with_get_error(&directory_url(PROJECT, "python-bar"), ErrorKind::NotFound);
        let result = check(&http);
        assert_eq!(result.verdict, ForwardCheckVerdict::WrongDevel);
        assert!(
            result.detail.contains("python-bar"),
            "detail: {}",
            result.detail
        );
    }

    #[test]
    fn forward_check_ignores_a_forward_from_another_source_package() {
        // An open forward from a different package in the same
        // devel project to the Factory package is not this
        // package's forward.
        let http = devel_search(base_http(), "<collection matches=\"0\"></collection>").with_get(
            &open_forwards_url(),
            &collection(&[request_xml(
                1001,
                "bob",
                "review",
                "2026-11-20T10:00:00",
                "2026-11-20T10:00:00",
                "bob",
                "",
                PROJECT,
                "python-bar",
                Some(DEVEL_SRCMD5),
                FACTORY_PROJECT,
                PACKAGE,
            )]),
        );
        let http = no_accepted_forwards(factory_tree_present(factory_meta_absent(http)));
        let result = check(&http);
        assert_eq!(result.verdict, ForwardCheckVerdict::Due);
    }

    #[test]
    fn forward_check_due_when_factory_holds_other_files() {
        let http = no_accepted_forwards(factory_tree_present(factory_meta_absent(base_http())));
        let result = check(&http);
        assert_eq!(result.verdict, ForwardCheckVerdict::Due);
        assert_eq!(result.detail, "");
    }

    #[test]
    fn forward_check_new_in_factory_when_factory_never_held_it() {
        let http = factory_deleted_absent(factory_tree_absent(factory_meta_absent(base_http())));
        let result = check(&http);
        assert_eq!(result.verdict, ForwardCheckVerdict::NewInFactory);
        assert_eq!(result.detail, "ask before submitting a new package");
    }

    #[test]
    fn forward_check_new_in_factory_deleted_names_the_deletion() {
        let http = factory_tree_absent(factory_meta_absent(base_http())).with_get(
            &deleted_listing_url(FACTORY_PROJECT, PACKAGE),
            &directory_xml(OTHER_MD5, &[("python-foo.spec", SPEC_MD5)]),
        );
        let result = check(&http);
        assert_eq!(result.verdict, ForwardCheckVerdict::NewInFactory);
        assert_eq!(
            result.detail,
            "deleted from openSUSE:Factory: ask before submitting it again"
        );
    }

    #[test]
    fn forward_check_maintainers_when_a_reviewer_is_set() {
        let http = no_accepted_forwards(factory_tree_present(factory_meta_absent(base_http())))
            .with_get(
                &project_meta_url(PROJECT),
                &project_meta_xml(PROJECT, &[("carol", "reviewer")], &[], None),
            );
        let result = check(&http);
        assert_eq!(result.verdict, ForwardCheckVerdict::Maintainers);
        assert_eq!(result.detail, "reviewer role set: carol");
    }

    #[test]
    fn forward_check_maintainers_when_someone_else_maintains_it() {
        let http = no_accepted_forwards(factory_tree_present(factory_meta_absent(base_http())))
            .with_get(
                &package_meta_url(PROJECT, PACKAGE),
                &package_meta_xml(PROJECT, PACKAGE, None, &[("bob", "maintainer")], &[], None),
            );
        let result = check(&http);
        assert_eq!(result.verdict, ForwardCheckVerdict::Maintainers);
        assert_eq!(result.detail, "maintained by someone else");
    }

    #[test]
    fn forward_check_wrong_devel_when_factory_develops_elsewhere() {
        // The decision stops at the Factory devel record: the
        // own-request search, the reverse devel lookup, and
        // the Factory meta are read.
        let http = devel_search(FakeHttp::new(), "<collection matches=\"0\"></collection>")
            .with_get(&one_search_url(), &collection(&[]))
            .with_get(
                &package_meta_url(FACTORY_PROJECT, PACKAGE),
                &package_meta_xml(
                    FACTORY_PROJECT,
                    PACKAGE,
                    Some(("devel:other", PACKAGE)),
                    &[],
                    &[],
                    None,
                ),
            )
            .with_get_error(&directory_url("devel:other", PACKAGE), ErrorKind::NotFound);
        let result = check(&http);
        assert_eq!(result.verdict, ForwardCheckVerdict::WrongDevel);
        assert_eq!(result.detail, "openSUSE:Factory develops it in devel:other");
    }

    #[test]
    fn forward_check_wrong_devel_when_the_git_index_develops_elsewhere() {
        // The Factory meta records no devel, but the git index
        // maps the package elsewhere: the verdict reads the file's
        // record the same way it reads the meta's. The
        // reverse lookup unions the same index in and finds
        // no dependent: the file keys the devel package by
        // the Factory name, which is not this package.
        let http = devel_search(FakeHttp::new(), "<collection matches=\"0\"></collection>")
            .with_get(&one_search_url(), &collection(&[]))
            .with_get(
                &package_meta_url(FACTORY_PROJECT, PACKAGE),
                &package_meta_xml(FACTORY_PROJECT, PACKAGE, None, &[], &[], None),
            )
            .with_get(
                crate::obs::devel_packages::DEVEL_PACKAGES_URL,
                &format!("{PACKAGE} devel:other\n"),
            )
            .with_get_error(&directory_url("devel:other", PACKAGE), ErrorKind::NotFound);
        let result = check(&http);
        assert_eq!(result.verdict, ForwardCheckVerdict::WrongDevel);
        assert_eq!(result.detail, "openSUSE:Factory develops it in devel:other");
    }

    #[test]
    fn forward_check_git_index_failure_is_an_error_not_a_verdict() {
        // A failed git index read must never read as "no devel
        // mapping": the Factory meta records none and the file
        // cannot be read, so the check errors instead of deciding.
        // The reverse search answers empty; its git-index
        // union is the read that fails.
        let http = FakeHttp::new()
            .with_get(
                &FakeHttp::devel_package_search_url(BASE, PROJECT, PACKAGE),
                "<collection matches=\"0\"></collection>",
            )
            .with_get(&one_search_url(), &collection(&[]))
            .with_get(
                &package_meta_url(FACTORY_PROJECT, PACKAGE),
                &package_meta_xml(FACTORY_PROJECT, PACKAGE, None, &[], &[], None),
            );
        let client = obs_client(&http);
        let err = client
            .forward_check(PROJECT, PACKAGE, USER, None, &AtomicBool::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NetworkError);
    }

    #[test]
    fn forward_check_wrong_devel_when_a_link_points_back_is_not_wrong() {
        // Factory's devel project links back to this package: the
        // forward is still this project's to file.
        // The Factory meta answers success for the early devel
        // check, NotFound for the expanded-tree fallback (so the
        // Factory tree reads as absent, not hidden), and success
        // again for the held read — one URL now, so a mixed
        // result sequence.
        let factory_meta = package_meta_xml(
            FACTORY_PROJECT,
            PACKAGE,
            Some(("devel:other", PACKAGE)),
            &[],
            &[],
            None,
        );
        let http = factory_deleted_absent(factory_tree_absent(base_http()))
            .with_get_result_sequence(
                &package_meta_url(FACTORY_PROJECT, PACKAGE),
                &[
                    Ok(factory_meta.as_str()),
                    Err(ErrorKind::NotFound),
                    Ok(factory_meta.as_str()),
                ],
            );
        let http = http
            .with_get(
                &directory_url("devel:other", PACKAGE),
                &format!(
                    "<directory name=\"devel:other/{PACKAGE}\" rev=\"1\" vrev=\"1\" srcmd5=\"{OTHER_MD5}\"><linkinfo project=\"{PROJECT}\" package=\"{PACKAGE}\" srcmd5=\"{OTHER_MD5}\" xsrcmd5=\"{OTHER_MD5}\"/></directory>"
                ),
            )
            .with_get(
                &format!("{BASE}/source/devel:other/{PACKAGE}/_link"),
                &format!("<link project=\"{PROJECT}\" package=\"{PACKAGE}\"/>"),
            );
        let result = check(&http);
        assert_eq!(result.verdict, ForwardCheckVerdict::NewInFactory);
    }

    #[test]
    fn forward_check_reads_the_factory_devel_record_once() {
        // The Factory devel record is evaluated once per check:
        // the Factory meta is read by the early check, by the
        // expanded-tree fallback, and once more by the held read,
        // and the Factory listing once — never twice each by a
        // second evaluation in the role step.
        let http = factory_deleted_absent(factory_tree_absent(factory_meta_absent(base_http())));
        let result = check(&http);
        assert_eq!(result.verdict, ForwardCheckVerdict::NewInFactory);
        assert_eq!(result.detail, "ask before submitting a new package");
        let calls = http.get_calls();
        let meta = package_meta_url(FACTORY_PROJECT, PACKAGE);
        let listing = format!("{BASE}/source/{FACTORY_PROJECT}");
        assert_eq!(
            calls.iter().filter(|(url, _)| url == &meta).count(),
            3,
            "Factory meta reads: {calls:?}"
        );
        assert_eq!(
            calls.iter().filter(|(url, _)| url == &listing).count(),
            1,
            "Factory listing reads: {calls:?}"
        );
    }

    #[test]
    fn forward_check_wrong_devel_spelling_list_ends_on_a_whole_name() {
        // Factory lists a dozen spellings of the package: the
        // detail is capped at 160 characters, and the cut falls
        // between names — the last token before the suffix is a
        // whole name, never a cut-off one.
        let near: Vec<&str> = vec![
            "python_Authlib",
            "python.Authlib",
            "Python-Authlib",
            "python--Authlib",
            "python3-authlib",
            "python3.authlib",
            "PYTHON_AUTHLIB",
            "python3.11-authlib",
            "python3-Authlib",
            "python3_Authlib",
            "Python_Authlib",
            "python3.10-Authlib",
        ];
        let entries: Vec<(&str, &str)> = near.iter().map(|name| (*name, SPEC_MD5)).collect();
        let one_url = search_url(
            &RequestSearch::new()
                .creators(vec![USER.to_string()])
                .target_projects(vec![PROJECT.to_string()])
                .target_packages(vec!["python-authlib".to_string()])
                .states(vec![
                    RequestState::New,
                    RequestState::Review,
                    RequestState::Declined,
                    RequestState::Accepted,
                    RequestState::Revoked,
                    RequestState::Superseded,
                ])
                .types(vec!["submit".to_string()]),
        );
        let http = devel_search_for(
            FakeHttp::new(),
            "python-authlib",
            "<collection matches=\"0\"></collection>",
        )
        .with_get(&one_url, &collection(&[]))
        .with_get_error(
            &package_meta_url(FACTORY_PROJECT, "python-authlib"),
            ErrorKind::NotFound,
        )
        .with_get(
            &format!("{BASE}/source/{FACTORY_PROJECT}"),
            &directory_xml(OTHER_MD5, &entries),
        );
        let client = obs_client(&http);
        let result = client
            .forward_check(
                PROJECT,
                "python-authlib",
                USER,
                None,
                &AtomicBool::new(false),
            )
            .expect("forward check decides");
        assert_eq!(result.verdict, ForwardCheckVerdict::WrongDevel);
        assert!(result.detail.chars().count() <= 160);
        let head = result.detail.split(" — ").next().unwrap();
        let mut tokens = head.split_whitespace().rev();
        let last = tokens.next().unwrap();
        // When names were dropped the head ends in an ellipsis;
        // the token before it is the last name shown.
        let shown = if last == "…" {
            tokens.next().unwrap()
        } else {
            last
        };
        assert!(
            near.iter().any(|name| name == &shown),
            "detail ends mid-name: {shown}"
        );
    }

    #[test]
    fn forward_check_wrong_devel_spelling_list_never_drops_the_only_name_for_a_long_package() {
        // Guard for the keep-one-name invariant, not a regression
        // test: with a single spelling the loop emits the same
        // string as a straight format. It pins that the detail
        // shows the one
        // spelling Factory lists — whole here, since package and
        // name together fit in 119 chars — with only the suffix
        // truncated. The 12-name sibling test is the
        // discriminating case.
        let package = "python-authlib-long-name";
        let one_url = search_url(
            &RequestSearch::new()
                .creators(vec![USER.to_string()])
                .target_projects(vec![PROJECT.to_string()])
                .target_packages(vec![package.to_string()])
                .states(vec![
                    RequestState::New,
                    RequestState::Review,
                    RequestState::Declined,
                    RequestState::Accepted,
                    RequestState::Revoked,
                    RequestState::Superseded,
                ])
                .types(vec!["submit".to_string()]),
        );
        let http = devel_search_for(
            FakeHttp::new(),
            package,
            "<collection matches=\"0\"></collection>",
        )
        .with_get(&one_url, &collection(&[]))
        .with_get_error(
            &package_meta_url(FACTORY_PROJECT, package),
            ErrorKind::NotFound,
        )
        .with_get(
            &format!("{BASE}/source/{FACTORY_PROJECT}"),
            &directory_xml(OTHER_MD5, &[("python_Authlib_Long_Name", SPEC_MD5)]),
        );
        let client = obs_client(&http);
        let result = client
            .forward_check(PROJECT, package, USER, None, &AtomicBool::new(false))
            .expect("forward check decides");
        assert_eq!(result.verdict, ForwardCheckVerdict::WrongDevel);
        assert!(result.detail.chars().count() <= 160);
        assert!(
            result.detail.contains("python_Authlib_Long_Name"),
            "detail shows no spelling: {}",
            result.detail
        );
    }

    #[test]
    fn forward_check_wrong_devel_under_another_spelling() {
        // The package under check is python-authlib, not
        // python-foo: its own scenario, not the base one. Factory
        // has no python-authlib meta, but lists python-Authlib.
        let one_url = search_url(
            &RequestSearch::new()
                .creators(vec![USER.to_string()])
                .target_projects(vec![PROJECT.to_string()])
                .target_packages(vec!["python-authlib".to_string()])
                .states(vec![
                    RequestState::New,
                    RequestState::Review,
                    RequestState::Declined,
                    RequestState::Accepted,
                    RequestState::Revoked,
                    RequestState::Superseded,
                ])
                .types(vec!["submit".to_string()]),
        );
        let http = devel_search_for(
            FakeHttp::new(),
            "python-authlib",
            "<collection matches=\"0\"></collection>",
        )
        .with_get(&one_url, &collection(&[]))
        .with_get_error(
            &package_meta_url(FACTORY_PROJECT, "python-authlib"),
            ErrorKind::NotFound,
        )
        .with_get(
            &format!("{BASE}/source/{FACTORY_PROJECT}"),
            &directory_xml(OTHER_MD5, &[("python-Authlib", SPEC_MD5)]),
        );
        let client = obs_client(&http);
        let result = client
            .forward_check(
                PROJECT,
                "python-authlib",
                USER,
                None,
                &AtomicBool::new(false),
            )
            .expect("forward check decides");
        assert_eq!(result.verdict, ForwardCheckVerdict::WrongDevel);
        assert!(
            result.detail.starts_with(
                "NOT IN openSUSE:Factory as python-authlib, but it has python-Authlib"
            )
        );
    }

    #[test]
    fn forward_check_declined_current_by_someone_else() {
        let http = factory_tree_absent(factory_meta_absent(base_http())).with_get(
            &open_forwards_url(),
            &collection(&[request_xml(
                1003,
                "bob",
                "declined",
                "2026-11-20T10:00:00",
                "2026-11-20T10:00:00",
                "carol",
                "breaks the build",
                PROJECT,
                PACKAGE,
                Some(DEVEL_SRCMD5),
                FACTORY_PROJECT,
                PACKAGE,
            )]),
        );
        let result = check(&http);
        assert_eq!(result.verdict, ForwardCheckVerdict::Declined);
        assert_eq!(result.detail, "1003 by carol: breaks the build");
        assert_eq!(result.current, Some(true));
    }

    #[test]
    fn forward_check_mine_declined_current() {
        let http = factory_tree_absent(factory_meta_absent(base_http())).with_get(
            &open_forwards_url(),
            &collection(&[request_xml(
                1004,
                USER,
                "declined",
                "2026-11-20T10:00:00",
                "2026-11-20T10:00:00",
                "carol",
                "fix the spec first",
                PROJECT,
                PACKAGE,
                Some(DEVEL_SRCMD5),
                FACTORY_PROJECT,
                PACKAGE,
            )]),
        );
        let result = check(&http);
        assert_eq!(result.verdict, ForwardCheckVerdict::MineDeclined);
        assert_eq!(result.detail, "1004 by carol: fix the spec first");
    }

    #[test]
    fn forward_check_foreign_declined_when_an_older_one_is_theirs() {
        let http = no_accepted_forwards(factory_tree_present(factory_meta_absent(base_http())))
            .with_get(
                &open_forwards_url(),
                &collection(&[declined_forward(1005, "bob", OTHER_MD5)]),
            )
            .with_get(
                &directory_rev_url(PROJECT, PACKAGE, OTHER_MD5),
                &directory_xml(OTHER_MD5, &[("python-foo.spec", OTHER_MD5)]),
            );
        let result = check(&http);
        assert_eq!(result.verdict, ForwardCheckVerdict::ForeignDeclined);
        assert_eq!(result.detail, "1005 by carol: not yet");
        assert_eq!(result.current, Some(false));
    }

    #[test]
    fn forward_check_due_notes_the_supersede_for_an_older_own_decline() {
        let http = no_accepted_forwards(factory_tree_present(factory_meta_absent(base_http())))
            .with_get(
                &open_forwards_url(),
                &collection(&[declined_forward(1006, USER, OTHER_MD5)]),
            )
            .with_get(
                &directory_rev_url(PROJECT, PACKAGE, OTHER_MD5),
                &directory_xml(OTHER_MD5, &[("python-foo.spec", OTHER_MD5)]),
            );
        let result = check(&http);
        assert_eq!(result.verdict, ForwardCheckVerdict::Due);
        assert_eq!(result.detail, "supersede 1006 with --supersede");
    }

    #[test]
    fn forward_check_due_created_by_your_request() {
        // The package was created by your accepted request and
        // Factory never held it: DUE, with the note that
        // distinguishes it from NEW-IN-FACTORY.
        let http = factory_deleted_absent(factory_tree_absent(factory_meta_absent(base_http())))
            .with_get(
                &one_search_url(),
                &collection(&[request_xml(
                    99,
                    USER,
                    "accepted",
                    "2023-11-14T10:00:00",
                    "2023-11-14T09:00:00",
                    USER,
                    "",
                    "home:alice",
                    PACKAGE,
                    None,
                    PROJECT,
                    PACKAGE,
                )]),
            )
            .with_get(
                &history_url(PROJECT, PACKAGE, None),
                &history_xml(&[(2, DEVEL_SRCMD5, 1700000000, Some(99))]),
            );
        let result = check(&http);
        assert_eq!(result.verdict, ForwardCheckVerdict::Due);
        assert_eq!(result.detail, "NEW-IN-FACTORY, created by your request");
    }

    #[test]
    fn forward_check_due_created_by_your_request_notes_the_supersede() {
        // The same, with an older own decline to supersede: both
        // notes join with "; ".
        let http = factory_deleted_absent(factory_tree_absent(factory_meta_absent(base_http())))
            .with_get(
                &one_search_url(),
                &collection(&[request_xml(
                    99,
                    USER,
                    "accepted",
                    "2023-11-14T10:00:00",
                    "2023-11-14T09:00:00",
                    USER,
                    "",
                    "home:alice",
                    PACKAGE,
                    None,
                    PROJECT,
                    PACKAGE,
                )]),
            )
            .with_get(
                &history_url(PROJECT, PACKAGE, None),
                &history_xml(&[(2, DEVEL_SRCMD5, 1700000000, Some(99))]),
            )
            .with_get(
                &open_forwards_url(),
                &collection(&[declined_forward(1006, USER, OTHER_MD5)]),
            )
            .with_get(
                &directory_rev_url(PROJECT, PACKAGE, OTHER_MD5),
                &directory_xml(OTHER_MD5, &[("python-foo.spec", OTHER_MD5)]),
            );
        let result = check(&http);
        assert_eq!(result.verdict, ForwardCheckVerdict::Due);
        assert_eq!(
            result.detail,
            "NEW-IN-FACTORY, created by your request; supersede 1006 with --supersede"
        );
    }

    #[test]
    fn forward_check_accepted_forward_current_since_the_last_change() {
        // 1700000000 is 2023-11-14 UTC.
        let http = factory_tree_present(factory_meta_absent(base_http()))
            .with_get(
                &history_url(PROJECT, PACKAGE, Some(1)),
                &history_xml(&[(2, DEVEL_SRCMD5, 1700000000, Some(99))]),
            )
            .with_get(
                &forwards_search_url(vec![RequestState::Accepted], Some("2023-11-14")),
                &collection(&[request_xml(
                    1007,
                    "bob",
                    "accepted",
                    "2023-11-15T10:00:00",
                    "2023-11-15T10:00:00",
                    "bob",
                    "",
                    PROJECT,
                    PACKAGE,
                    Some(DEVEL_SRCMD5),
                    FACTORY_PROJECT,
                    PACKAGE,
                )]),
            );
        let result = check(&http);
        assert_eq!(result.verdict, ForwardCheckVerdict::Forwarded);
        assert_eq!(result.detail, "1007 by bob accepted current");
        assert_eq!(result.current, Some(true));
    }

    #[test]
    fn forward_check_out_of_range_history_time_fails_closed() {
        // 253402300800 is one second past year 9999: the server
        // timestamp is out of the `time` calendar's range, so the
        // check fails closed instead of reading forwards since
        // the saturated epoch date. No forwards-search mock is
        // registered: last_change() fails before any search runs.
        let http = factory_tree_present(factory_meta_absent(base_http())).with_get(
            &history_url(PROJECT, PACKAGE, Some(1)),
            &history_xml(&[(2, DEVEL_SRCMD5, 253402300800, Some(99))]),
        );
        let client = obs_client(&http);
        let err = client
            .forward_check(PROJECT, PACKAGE, USER, None, &AtomicBool::new(false))
            .expect_err("out-of-range history time fails closed");
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn forward_check_uppercase_md5_rev_takes_the_carries_shortcut() {
        // The forward's revision is the devel srcmd5 in
        // uppercase: it is the same revision, so `carries`
        // takes the shortcut — no listing read at the
        // uppercase revision is registered, and the forward
        // reads current.
        let http = factory_meta_absent(base_http()).with_get(
            &open_forwards_url(),
            &collection(&[open_forward(1008, "bob", &DEVEL_SRCMD5.to_uppercase())]),
        );
        let result = check(&http);
        assert_eq!(result.verdict, ForwardCheckVerdict::Forwarded);
        assert_eq!(result.detail, "1008 by bob review current");
    }

    #[test]
    fn forward_check_uppercase_listing_srcmd5_takes_the_carries_shortcut() {
        // The mirror of the uppercase-rev case: the listing's
        // srcmd5 is uppercase while the forward's revision is
        // lowercase — the same revision, so `carries` takes the
        // shortcut. A verbatim compare misses it, and the
        // fallback reads the listing at that revision — unstubbed
        // here, so the check errors instead of reading current.
        let http = factory_meta_absent(base_http())
            .with_get(
                &directory_url(PROJECT, PACKAGE),
                &directory_xml(
                    &DEVEL_SRCMD5.to_uppercase(),
                    &[("python-foo.spec", SPEC_MD5)],
                ),
            )
            .with_get(
                &open_forwards_url(),
                &collection(&[open_forward(1008, "bob", DEVEL_SRCMD5)]),
            );
        let result = check(&http);
        assert_eq!(result.verdict, ForwardCheckVerdict::Forwarded);
        assert_eq!(result.detail, "1008 by bob review current");
    }

    #[test]
    fn forward_check_link_expansion_compares_expanded_files() {
        // The forward's revision is not the devel srcmd5, so
        // `carries` reads the devel package at that revision and
        // compares files: both listings are the same `_link`, and
        // the expansion — the link target's files — is what
        // matches, not the link itself.
        let link_listing = directory_xml(DEVEL_SRCMD5, &[("_link", SPEC_MD5)]);
        let http = factory_meta_absent(base_http())
            .with_get(&directory_url(PROJECT, PACKAGE), &link_listing)
            .with_get(
                &directory_rev_url(PROJECT, PACKAGE, OTHER_MD5),
                &link_listing,
            )
            .with_get(
                &format!("{BASE}/source/{PROJECT}/{PACKAGE}/_link"),
                &format!(
                    "<link project=\"devel:languages:python\" package=\"python-foo-base\" rev=\"{OTHER_MD5}\"/>"
                ),
            )
            .with_get(
                &link_rev_url(PROJECT, PACKAGE, OTHER_MD5),
                &format!(
                    "<link project=\"devel:languages:python\" package=\"python-foo-base\" rev=\"{OTHER_MD5}\"/>"
                ),
            )
            .with_get(
                &directory_rev_url("devel:languages:python", "python-foo-base", OTHER_MD5),
                &directory_xml(OTHER_MD5, &[("python-foo.spec", SPEC_MD5)]),
            )
            .with_get(
                &open_forwards_url(),
                &collection(&[open_forward(1008, "bob", OTHER_MD5)]),
            );
        let result = check(&http);
        assert_eq!(result.verdict, ForwardCheckVerdict::Forwarded);
        assert_eq!(result.detail, "1008 by bob review current");
    }

    #[test]
    fn forward_check_link_expansion_with_a_missing_md5_is_not_carried() {
        // The forward's revision is not the devel srcmd5, so
        // `carries` reads the devel package at that revision and
        // compares files — but a file both sides carry without an
        // md5 proves nothing: the names match, the contents may
        // not, so the forward is not carried.
        let link_listing = directory_xml(DEVEL_SRCMD5, &[("_link", SPEC_MD5)]);
        let target_without_md5 = format!(
            "<directory name=\"python-foo-base\" rev=\"9\" vrev=\"1\" srcmd5=\"{OTHER_MD5}\"><entry name=\"python-foo.spec\" size=\"120\" mtime=\"1700000000\"/></directory>"
        );
        let http = FakeHttp::new()
            .with_get(&directory_url(PROJECT, PACKAGE), &link_listing)
            .with_get(
                &directory_rev_url(PROJECT, PACKAGE, OTHER_MD5),
                &link_listing,
            )
            .with_get(
                &format!("{BASE}/source/{PROJECT}/{PACKAGE}/_link"),
                &format!(
                    "<link project=\"devel:languages:python\" package=\"python-foo-base\" rev=\"{OTHER_MD5}\"/>"
                ),
            )
            .with_get(
                &link_rev_url(PROJECT, PACKAGE, OTHER_MD5),
                &format!(
                    "<link project=\"devel:languages:python\" package=\"python-foo-base\" rev=\"{OTHER_MD5}\"/>"
                ),
            )
            .with_get(
                &directory_rev_url("devel:languages:python", "python-foo-base", OTHER_MD5),
                &target_without_md5,
            );
        let client = obs_client(&http);
        let mut checker = Checker {
            obs: &client,
            reader: None,
            user: USER,
            project: PROJECT,
            package: PACKAGE,
            factory_package: PACKAGE.to_string(),
            factory_record_exact: false,
            rev_trees: HashMap::new(),
            interrupted: &AtomicBool::new(false),
            missing_historical_listing_fails_closed: false,
        };
        let devel = checker
            .expanded_tree(PROJECT, PACKAGE, None)
            .expect("expansion succeeds")
            .expect("package present");
        assert!(!checker.carries(&devel, Some(OTHER_MD5)).unwrap());
    }

    #[test]
    fn source_revision_carries_current_when_rev_equals_current_srcmd5() {
        // The forward's revision is the devel srcmd5, so the
        // comparison takes the shortcut and never reads at the
        // revision: only the current listing is stubbed, and a
        // read at the revision would fail on the unstubbed URL.
        let listing = directory_xml(DEVEL_SRCMD5, &[("python-foo.spec", SPEC_MD5)]);
        let http = FakeHttp::new().with_get(&directory_url(PROJECT, PACKAGE), &listing);
        let client = obs_client(&http);
        assert!(
            client
                .source_revision_carries_current(PROJECT, PACKAGE, Some(DEVEL_SRCMD5))
                .unwrap()
        );
    }

    #[test]
    fn source_revision_carries_current_when_rev_files_differ() {
        // The forward's revision holds a different spec md5, so
        // the decline's tree is gone: the revision is not carried.
        let current = directory_xml(DEVEL_SRCMD5, &[("python-foo.spec", SPEC_MD5)]);
        let at_rev = format!(
            r#"<directory name="{PROJECT}/{PACKAGE}" rev="1" vrev="1" srcmd5="{OTHER_MD5}"><entry name="python-foo.spec" md5="33333333333333333333333333333333" size="120" mtime="1700000000"/></directory>"#
        );
        let http = FakeHttp::new()
            .with_get(&directory_url(PROJECT, PACKAGE), &current)
            .with_get(&directory_rev_url(PROJECT, PACKAGE, OTHER_MD5), &at_rev);
        let client = obs_client(&http);
        assert!(
            !client
                .source_revision_carries_current(PROJECT, PACKAGE, Some(OTHER_MD5))
                .unwrap()
        );
    }

    #[test]
    fn source_revision_carries_current_with_unparsable_revision_fails_closed() {
        // A revision that is neither a number, a srcmd5, nor a
        // SHA is unreadable: the wrapper fails closed as
        // ServerError instead of guessing, and a SHA is refused
        // the same way — no OBS source read accepts one. Only
        // the current listing is stubbed: neither case reads at
        // the revision.
        let listing = directory_xml(DEVEL_SRCMD5, &[("python-foo.spec", SPEC_MD5)]);
        let http = FakeHttp::new().with_get(&directory_url(PROJECT, PACKAGE), &listing);
        let client = obs_client(&http);
        let err = client
            .source_revision_carries_current(PROJECT, PACKAGE, Some("not-a-revision"))
            .expect_err("an unparsable revision fails closed");
        assert_eq!(err.kind(), ErrorKind::ServerError);
        let err = client
            .source_revision_carries_current(
                PROJECT,
                PACKAGE,
                Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
            )
            .expect_err("a SHA fails closed");
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn source_revision_carries_current_without_a_revision() {
        // No revision to compare against: nothing is carried —
        // and nothing is read, so an OBS timeout or a broken
        // link cannot turn the documented `Ok(false)` into an
        // error. No URL is stubbed: any read would fail on the
        // unstubbed URL, and the recorded calls prove none
        // happened.
        let http = FakeHttp::new();
        let client = obs_client(&http);
        assert!(
            !client
                .source_revision_carries_current(PROJECT, PACKAGE, None)
                .unwrap()
        );
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn source_revision_carries_current_with_an_absent_package() {
        // The current listing 404s, and the authenticated meta
        // agrees the package is gone: the package is absent, so
        // nothing is carried — `Ok(false)`, not an error. This is
        // the `Ok(false)` the historical-read failure must not
        // be confused with.
        let http = FakeHttp::new()
            .with_get_error(&directory_url(PROJECT, PACKAGE), ErrorKind::NotFound)
            .with_get_error(
                &authed_package_meta_url(PROJECT, PACKAGE),
                ErrorKind::NotFound,
            );
        let client = obs_client(&http);
        assert!(
            !client
                .source_revision_carries_current(PROJECT, PACKAGE, Some(OTHER_MD5))
                .unwrap()
        );
    }

    #[test]
    fn source_revision_carries_current_with_a_missing_historical_revision_fails_closed() {
        // The package exists now, but the revision has no
        // listing: the historical read fails instead of reading
        // as not carried — a 404 at the revision says nothing
        // about whether the decline still applies.
        let current = directory_xml(DEVEL_SRCMD5, &[("python-foo.spec", SPEC_MD5)]);
        let http = FakeHttp::new()
            .with_get(&directory_url(PROJECT, PACKAGE), &current)
            .with_get_error(
                &directory_rev_url(PROJECT, PACKAGE, OTHER_MD5),
                ErrorKind::NotFound,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .source_revision_carries_current(PROJECT, PACKAGE, Some(OTHER_MD5))
            .expect_err("a missing historical revision fails closed");
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(err.to_string().contains(OTHER_MD5));
    }

    #[test]
    fn source_revision_carries_current_with_a_missing_historical_revision_is_not_a_hidden_package()
    {
        // The same missing revision, with credentials — and the
        // authenticated meta still names the package, so the old
        // read reported it as not publicly readable. The failure
        // stays the historical read's: the package is public, the
        // revision is what has no listing.
        let current = directory_xml(DEVEL_SRCMD5, &[("python-foo.spec", SPEC_MD5)]);
        let http = FakeHttp::new()
            .with_get(&directory_url(PROJECT, PACKAGE), &current)
            .with_get_error(
                &directory_rev_url(PROJECT, PACKAGE, OTHER_MD5),
                ErrorKind::NotFound,
            )
            .with_get(
                &authed_package_meta_url(PROJECT, PACKAGE),
                &package_meta_xml(PROJECT, PACKAGE, None, &[(USER, "maintainer")], &[], None),
            );
        let client = obs_client(&http);
        let err = client
            .source_revision_carries_current(PROJECT, PACKAGE, Some(OTHER_MD5))
            .expect_err("a missing historical revision fails closed");
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(err.to_string().contains(OTHER_MD5));
        assert!(!err.to_string().contains("not publicly readable"));
    }

    #[test]
    fn expanded_tree_reports_an_unreadable_link_once() {
        // An unreadable starting `_link` fails the expansion as
        // ServerError, naming itself once: the parse error is
        // not re-wrapped, so the kind and the "unreadable _link"
        // prefix appear a single time.
        let link_listing = directory_xml(DEVEL_SRCMD5, &[("_link", SPEC_MD5)]);
        let http = FakeHttp::new()
            .with_get(&directory_url(PROJECT, PACKAGE), &link_listing)
            .with_get(
                &format!("{BASE}/source/{PROJECT}/{PACKAGE}/_link"),
                "<link/>",
            );
        let client = obs_client(&http);
        let checker = Checker {
            obs: &client,
            reader: None,
            user: USER,
            project: PROJECT,
            package: PACKAGE,
            factory_package: PACKAGE.to_string(),
            factory_record_exact: false,
            rev_trees: HashMap::new(),
            interrupted: &AtomicBool::new(false),
            missing_historical_listing_fails_closed: false,
        };
        let err = match checker.expanded_tree(PROJECT, PACKAGE, None) {
            Ok(_) => panic!("an unreadable _link must fail the expansion"),
            Err(err) => err,
        };
        assert_eq!(err.kind(), ErrorKind::ServerError);
        let rendered = err.to_string();
        assert_eq!(
            rendered.matches("unreadable _link").count(),
            1,
            "{rendered}"
        );
        assert!(!rendered.contains("server_error: unreadable"), "{rendered}");
    }

    #[test]
    fn factory_held_gone_deleted_listing_is_an_error_not_never_held() {
        // The include-deleted listing answering 410 is gone for
        // good, not proof Factory never held the package: the
        // held verdict must fail closed, never read NeverHeld.
        let http = FakeHttp::new()
            .with_get_error_status(
                &package_meta_url(FACTORY_PROJECT, PACKAGE),
                ErrorKind::NotFound,
                404,
            )
            .with_get_error_status(
                &deleted_listing_url(FACTORY_PROJECT, PACKAGE),
                ErrorKind::NotFound,
                410,
            );
        let client = obs_client(&http);
        let checker = Checker {
            obs: &client,
            reader: None,
            user: USER,
            project: PROJECT,
            package: PACKAGE,
            factory_package: PACKAGE.to_string(),
            factory_record_exact: false,
            rev_trees: HashMap::new(),
            interrupted: &AtomicBool::new(false),
            missing_historical_listing_fails_closed: false,
        };
        let err = checker.factory_held().unwrap_err();
        assert_eq!(err.status(), Some(410));
    }

    #[test]
    fn factory_held_gone_meta_is_an_error_not_never_held() {
        // A 410 Factory meta is gone for good — Factory held it —
        // so it must not fall through to the include-deleted
        // listing and read NeverHeld on a 404/empty listing.
        let http = FakeHttp::new()
            .with_get_error_status(
                &package_meta_url(FACTORY_PROJECT, PACKAGE),
                ErrorKind::NotFound,
                410,
            )
            .with_get_error_status(
                &deleted_listing_url(FACTORY_PROJECT, PACKAGE),
                ErrorKind::NotFound,
                404,
            );
        let client = obs_client(&http);
        let checker = Checker {
            obs: &client,
            reader: None,
            user: USER,
            project: PROJECT,
            package: PACKAGE,
            factory_package: PACKAGE.to_string(),
            factory_record_exact: false,
            rev_trees: HashMap::new(),
            interrupted: &AtomicBool::new(false),
            missing_historical_listing_fails_closed: false,
        };
        let err = checker.factory_held().unwrap_err();
        assert_eq!(err.status(), Some(410));
    }

    #[test]
    fn factory_devel_gone_meta_is_an_error_not_new() {
        // A 410 Factory meta is a gone Factory package, not
        // not-in-Factory: the spelling check must not turn it
        // into Ok(None) (new package).
        let http = FakeHttp::new().with_get_error_status(
            &package_meta_url(FACTORY_PROJECT, PACKAGE),
            ErrorKind::NotFound,
            410,
        );
        let client = obs_client(&http);
        let mut checker = Checker {
            obs: &client,
            reader: None,
            user: USER,
            project: PROJECT,
            package: PACKAGE,
            factory_package: PACKAGE.to_string(),
            factory_record_exact: false,
            rev_trees: HashMap::new(),
            interrupted: &AtomicBool::new(false),
            missing_historical_listing_fails_closed: false,
        };
        let err = checker.factory_devel().unwrap_err();
        assert_eq!(err.status(), Some(410));
    }

    #[test]
    fn forward_check_link_missing_project_defaults_to_linking_project() {
        // A `_link` that names no project links within the
        // linking package's own project — the same-project link
        // multi-spec packages carry — instead of reading as
        // unreadable and the package as UNKNOWN.
        let link_listing = directory_xml(DEVEL_SRCMD5, &[("_link", SPEC_MD5)]);
        let http = factory_meta_absent(base_http())
            .with_get(&directory_url(PROJECT, PACKAGE), &link_listing)
            .with_get(
                &directory_rev_url(PROJECT, PACKAGE, OTHER_MD5),
                &link_listing,
            )
            .with_get(
                &format!("{BASE}/source/{PROJECT}/{PACKAGE}/_link"),
                &format!("<link package=\"python-foo-base\" rev=\"{OTHER_MD5}\"/>"),
            )
            .with_get(
                &link_rev_url(PROJECT, PACKAGE, OTHER_MD5),
                &format!("<link package=\"python-foo-base\" rev=\"{OTHER_MD5}\"/>"),
            )
            .with_get(
                &directory_rev_url("devel:languages:python", "python-foo-base", OTHER_MD5),
                &directory_xml(OTHER_MD5, &[("python-foo.spec", SPEC_MD5)]),
            )
            .with_get(
                &open_forwards_url(),
                &collection(&[open_forward(1008, "bob", OTHER_MD5)]),
            );
        let result = check(&http);
        assert_eq!(result.verdict, ForwardCheckVerdict::Forwarded);
        assert_eq!(result.detail, "1008 by bob review current");
    }

    #[test]
    fn forward_check_link_missing_package_defaults_to_linking_package() {
        // A `_link` that names a project but no package links
        // the linking package's own package in that project.
        let link_listing = directory_xml(DEVEL_SRCMD5, &[("_link", SPEC_MD5)]);
        let http = factory_meta_absent(base_http())
            .with_get(&directory_url(PROJECT, PACKAGE), &link_listing)
            .with_get(
                &directory_rev_url(PROJECT, PACKAGE, OTHER_MD5),
                &link_listing,
            )
            .with_get(
                &format!("{BASE}/source/{PROJECT}/{PACKAGE}/_link"),
                &format!("<link project=\"devel:languages:python:base\" rev=\"{OTHER_MD5}\"/>"),
            )
            .with_get(
                &link_rev_url(PROJECT, PACKAGE, OTHER_MD5),
                &format!("<link project=\"devel:languages:python:base\" rev=\"{OTHER_MD5}\"/>"),
            )
            .with_get(
                &directory_rev_url("devel:languages:python:base", PACKAGE, OTHER_MD5),
                &directory_xml(OTHER_MD5, &[("python-foo.spec", SPEC_MD5)]),
            )
            .with_get(
                &open_forwards_url(),
                &collection(&[open_forward(1008, "bob", OTHER_MD5)]),
            );
        let result = check(&http);
        assert_eq!(result.verdict, ForwardCheckVerdict::Forwarded);
        assert_eq!(result.detail, "1008 by bob review current");
    }

    #[test]
    fn forward_check_link_chain_defaults_attribute_hop_by_hop() {
        // The intermediate link names no project: it resolves
        // in the intermediate package's own project, not the
        // first package's and not nowhere.
        let link_listing = directory_xml(DEVEL_SRCMD5, &[("_link", SPEC_MD5)]);
        let http = factory_meta_absent(base_http())
            .with_get(&directory_url(PROJECT, PACKAGE), &link_listing)
            .with_get(
                &directory_rev_url(PROJECT, PACKAGE, OTHER_MD5),
                &link_listing,
            )
            .with_get(
                &format!("{BASE}/source/{PROJECT}/{PACKAGE}/_link"),
                &format!(
                    "<link project=\"devel:languages:python\" package=\"python-foo-base\" rev=\"{OTHER_MD5}\"/>"
                ),
            )
            .with_get(
                &link_rev_url(PROJECT, PACKAGE, OTHER_MD5),
                &format!(
                    "<link project=\"devel:languages:python\" package=\"python-foo-base\" rev=\"{OTHER_MD5}\"/>"
                ),
            )
            .with_get(
                &directory_rev_url("devel:languages:python", "python-foo-base", OTHER_MD5),
                &directory_xml(OTHER_MD5, &[("_link", SPEC_MD5)]),
            )
            .with_get(
                &link_rev_url("devel:languages:python", "python-foo-base", OTHER_MD5),
                "<link package=\"python-foo-root\"/>",
            )
            .with_get(
                &directory_url("devel:languages:python", "python-foo-root"),
                &directory_xml(OTHER_MD5, &[("python-foo.spec", SPEC_MD5)]),
            )
            .with_get(
                &open_forwards_url(),
                &collection(&[open_forward(1008, "bob", OTHER_MD5)]),
            );
        let result = check(&http);
        assert_eq!(result.verdict, ForwardCheckVerdict::Forwarded);
        assert_eq!(result.detail, "1008 by bob review current");
    }

    #[test]
    fn forward_check_link_next_hop_reads_at_the_pin() {
        // The target's `_link` changed since the pin: the chain
        // follows the `_link` at the pin, never the latest — and
        // the devel package's own `_link` is read at the pin too
        // when the tree is read at a revision. The latest `_link`
        // points at an unstubbed package, so following it fails
        // loudly instead of silently reading the wrong tree.
        let link_listing = directory_xml(DEVEL_SRCMD5, &[("_link", SPEC_MD5)]);
        let http = factory_meta_absent(base_http())
            .with_get(&directory_url(PROJECT, PACKAGE), &link_listing)
            .with_get(
                &directory_rev_url(PROJECT, PACKAGE, OTHER_MD5),
                &link_listing,
            )
            .with_get(
                &format!("{BASE}/source/{PROJECT}/{PACKAGE}/_link"),
                &format!(
                    "<link project=\"devel:languages:python\" package=\"python-foo-base\" rev=\"{OTHER_MD5}\"/>"
                ),
            )
            .with_get(
                &link_rev_url(PROJECT, PACKAGE, OTHER_MD5),
                &format!(
                    "<link project=\"devel:languages:python\" package=\"python-foo-base\" rev=\"{OTHER_MD5}\"/>"
                ),
            )
            .with_get(
                &directory_rev_url("devel:languages:python", "python-foo-base", OTHER_MD5),
                &directory_xml(OTHER_MD5, &[("_link", SPEC_MD5)]),
            )
            .with_get(
                &link_rev_url("devel:languages:python", "python-foo-base", OTHER_MD5),
                "<link package=\"python-foo-root\"/>",
            )
            .with_get(
                &format!("{BASE}/source/devel:languages:python/python-foo-base/_link"),
                "<link project=\"devel:languages:python\" package=\"python-foo-WRONG\"/>",
            )
            .with_get(
                &directory_url("devel:languages:python", "python-foo-root"),
                &directory_xml(OTHER_MD5, &[("python-foo.spec", SPEC_MD5)]),
            )
            .with_get(
                &open_forwards_url(),
                &collection(&[open_forward(1008, "bob", OTHER_MD5)]),
            );
        let result = check(&http);
        assert_eq!(result.verdict, ForwardCheckVerdict::Forwarded);
        assert_eq!(result.detail, "1008 by bob review current");
        // The pinned reads happened: the devel `_link` at the
        // forward's revision and the target's `_link` at the pin.
        let calls = http.whole_file_get_calls();
        assert!(
            calls
                .iter()
                .any(|(url, _)| url == &link_rev_url(PROJECT, PACKAGE, OTHER_MD5))
        );
        assert!(
            calls.iter().any(|(url, _)| url
                == &link_rev_url("devel:languages:python", "python-foo-base", OTHER_MD5))
        );
    }

    #[test]
    fn forward_check_branch_link_merges_three_ways_against_baserev() {
        // The branch changed the spec, removed removed.spec and
        // added added.spec against the target at baserev 1; the
        // target moved stable.spec since. The expanded tree is
        // the branch's spec, the target's newer stable.spec and
        // the added file — removed.spec stays gone — so Factory
        // holding exactly that set reads IN-FACTORY.
        let branch_listing = directory_xml(
            DEVEL_SRCMD5,
            &[
                ("_link", SPEC_MD5),
                ("python-foo.spec", BRANCH_MD5),
                ("stable.spec", SPEC_MD5),
                ("added.spec", OTHER_MD5),
            ],
        );
        let http = factory_meta_absent(base_http())
            .with_get(&directory_url(PROJECT, PACKAGE), &branch_listing)
            .with_get(
                &format!("{BASE}/source/{PROJECT}/{PACKAGE}/_link"),
                &format!(
                    "<link project=\"devel:languages:python\" package=\"python-foo-base\" baserev=\"1\" rev=\"{OTHER_MD5}\"><patches><branch/></patches></link>"
                ),
            )
            .with_get(
                &directory_rev_url("devel:languages:python", "python-foo-base", OTHER_MD5),
                &directory_xml(OTHER_MD5, &[
                    ("python-foo.spec", TARGET_MD5),
                    ("removed.spec", SPEC_MD5),
                    ("stable.spec", TARGET_MD5),
                ]),
            )
            .with_get(
                &directory_rev_url("devel:languages:python", "python-foo-base", "1"),
                &directory_xml(OTHER_MD5, &[
                    ("python-foo.spec", SPEC_MD5),
                    ("removed.spec", SPEC_MD5),
                    ("stable.spec", SPEC_MD5),
                ]),
            )
            .with_get(
                &directory_url(FACTORY_PROJECT, PACKAGE),
                &directory_xml(OTHER_MD5, &[
                    ("python-foo.spec", BRANCH_MD5),
                    ("stable.spec", TARGET_MD5),
                    ("added.spec", OTHER_MD5),
                ]),
            );
        let result = check(&http);
        assert_eq!(result.verdict, ForwardCheckVerdict::InFactory);
    }

    #[test]
    fn forward_check_branch_link_unreadable_base_is_server_error() {
        // The base listing fails: the expansion fails closed —
        // the library reports the failure, and the CLI reads
        // that as UNKNOWN, never a guess at the merged tree.
        let branch_listing = directory_xml(
            DEVEL_SRCMD5,
            &[("_link", SPEC_MD5), ("python-foo.spec", BRANCH_MD5)],
        );
        let http = factory_meta_absent(base_http())
            .with_get(&directory_url(PROJECT, PACKAGE), &branch_listing)
            .with_get(
                &format!("{BASE}/source/{PROJECT}/{PACKAGE}/_link"),
                &format!(
                    "<link project=\"devel:languages:python\" package=\"python-foo-base\" baserev=\"1\" rev=\"{OTHER_MD5}\"><patches><branch/></patches></link>"
                ),
            )
            .with_get(
                &directory_rev_url("devel:languages:python", "python-foo-base", OTHER_MD5),
                &directory_xml(OTHER_MD5, &[("python-foo.spec", TARGET_MD5)]),
            )
            .with_get_error(
                &directory_rev_url("devel:languages:python", "python-foo-base", "1"),
                ErrorKind::ServerError,
            );
        let client = obs_client(&http);
        let result = client.forward_check(PROJECT, PACKAGE, USER, None, &AtomicBool::new(false));
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(err.to_string().contains("base listing"));
    }

    #[test]
    fn forward_check_branch_link_unparsable_baserev_is_server_error() {
        // A `baserev` no revision parses from is an unreadable
        // base, same as a failed base read: the library reports
        // it, and the CLI reads that as UNKNOWN — it never
        // hard-fails the batch run.
        let branch_listing = directory_xml(
            DEVEL_SRCMD5,
            &[("_link", SPEC_MD5), ("python-foo.spec", BRANCH_MD5)],
        );
        let http = factory_meta_absent(base_http())
            .with_get(&directory_url(PROJECT, PACKAGE), &branch_listing)
            .with_get(
                &format!("{BASE}/source/{PROJECT}/{PACKAGE}/_link"),
                &format!(
                    "<link project=\"devel:languages:python\" package=\"python-foo-base\" baserev=\"abc\" rev=\"{OTHER_MD5}\"><patches><branch/></patches></link>"
                ),
            )
            .with_get(
                &directory_rev_url("devel:languages:python", "python-foo-base", OTHER_MD5),
                &directory_xml(OTHER_MD5, &[("python-foo.spec", TARGET_MD5)]),
            );
        let client = obs_client(&http);
        let result = client.forward_check(PROJECT, PACKAGE, USER, None, &AtomicBool::new(false));
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(err.to_string().contains("the _link baserev"));
    }

    #[test]
    fn forward_check_link_unparsable_rev_is_server_error() {
        // A `rev` no revision parses from is an unreadable
        // link target, same as an unreadable base: the library
        // reports it, and the CLI reads that as UNKNOWN — it
        // never hard-fails the batch run.
        let link_listing = directory_xml(DEVEL_SRCMD5, &[("_link", SPEC_MD5)]);
        let http = factory_meta_absent(base_http())
            .with_get(&directory_url(PROJECT, PACKAGE), &link_listing)
            .with_get(
                &format!("{BASE}/source/{PROJECT}/{PACKAGE}/_link"),
                "<link project=\"devel:languages:python\" package=\"python-foo-base\" rev=\"abc\"/>",
            );
        let client = obs_client(&http);
        let result = client.forward_check(PROJECT, PACKAGE, USER, None, &AtomicBool::new(false));
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(err.to_string().contains("the _link rev"));
    }

    #[test]
    fn forward_check_link_sha_rev_is_server_error() {
        // A 40-hex SHA in `_link rev` parses, but no OBS source
        // read accepts one: the same unreadable target as an
        // unparsable rev — ServerError, so the CLI reads the
        // package UNKNOWN instead of hard-failing the batch run
        // on the listing read's InvalidInput.
        let link_listing = directory_xml(DEVEL_SRCMD5, &[("_link", SPEC_MD5)]);
        let sha = "b".repeat(40);
        let http = factory_meta_absent(base_http())
            .with_get(&directory_url(PROJECT, PACKAGE), &link_listing)
            .with_get(
                &format!("{BASE}/source/{PROJECT}/{PACKAGE}/_link"),
                &format!("<link project=\"devel:languages:python\" package=\"python-foo-base\" rev=\"{sha}\"/>"),
            );
        let client = obs_client(&http);
        let result = client.forward_check(PROJECT, PACKAGE, USER, None, &AtomicBool::new(false));
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(err.to_string().contains("the _link rev"));
    }

    #[test]
    fn forward_check_link_target_read_names_the_pin() {
        // A pinned target read names its pin: the error carries
        // `at rev <md5>`, so a refactor dropping the pin from the
        // message fails here instead of silently.
        let link_listing = directory_xml(DEVEL_SRCMD5, &[("_link", SPEC_MD5)]);
        let http = factory_meta_absent(base_http())
            .with_get(&directory_url(PROJECT, PACKAGE), &link_listing)
            .with_get(
                &format!("{BASE}/source/{PROJECT}/{PACKAGE}/_link"),
                &format!("<link project=\"devel:languages:python\" package=\"python-foo-base\" rev=\"{OTHER_MD5}\"/>"),
            )
            .with_get_error(
                &directory_rev_url("devel:languages:python", "python-foo-base", OTHER_MD5),
                ErrorKind::ServerError,
            );
        let client = obs_client(&http);
        let result = client.forward_check(PROJECT, PACKAGE, USER, None, &AtomicBool::new(false));
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(err.to_string().contains("target listing"));
        assert!(err.to_string().contains(&format!("at rev {OTHER_MD5}")));
    }

    #[test]
    fn forward_check_branch_link_base_read_names_the_pin() {
        // A pinned base read names its pin: the error carries
        // `at baserev 1`, so a refactor dropping the pin from the
        // message fails here instead of silently.
        let branch_listing = directory_xml(
            DEVEL_SRCMD5,
            &[("_link", SPEC_MD5), ("python-foo.spec", BRANCH_MD5)],
        );
        let http = factory_meta_absent(base_http())
            .with_get(&directory_url(PROJECT, PACKAGE), &branch_listing)
            .with_get(
                &format!("{BASE}/source/{PROJECT}/{PACKAGE}/_link"),
                &format!(
                    "<link project=\"devel:languages:python\" package=\"python-foo-base\" baserev=\"1\" rev=\"{OTHER_MD5}\"><patches><branch/></patches></link>"
                ),
            )
            .with_get(
                &directory_rev_url("devel:languages:python", "python-foo-base", OTHER_MD5),
                &directory_xml(OTHER_MD5, &[("python-foo.spec", TARGET_MD5)]),
            )
            .with_get_error(
                &directory_rev_url("devel:languages:python", "python-foo-base", "1"),
                ErrorKind::ServerError,
            );
        let client = obs_client(&http);
        let result = client.forward_check(PROJECT, PACKAGE, USER, None, &AtomicBool::new(false));
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(err.to_string().contains("base listing"));
        assert!(err.to_string().contains("at baserev 1"));
    }

    #[test]
    fn forward_check_link_missing_target_is_server_error() {
        // The link resolves to a package that is gone — a deleted
        // package, a pruned pinned rev — the linking package reads
        // UNKNOWN, never "absent" the way a missing starting
        // package does.
        let link_listing = directory_xml(DEVEL_SRCMD5, &[("_link", SPEC_MD5)]);
        let http = factory_meta_absent(base_http())
            .with_get(&directory_url(PROJECT, PACKAGE), &link_listing)
            .with_get(
                &format!("{BASE}/source/{PROJECT}/{PACKAGE}/_link"),
                &format!("<link project=\"devel:languages:python\" package=\"python-foo-base\" rev=\"{OTHER_MD5}\"/>"),
            )
            .with_get_error(
                &directory_rev_url("devel:languages:python", "python-foo-base", OTHER_MD5),
                ErrorKind::NotFound,
            );
        let client = obs_client(&http);
        let result = client.forward_check(PROJECT, PACKAGE, USER, None, &AtomicBool::new(false));
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(err.to_string().contains("target listing"));
    }

    #[test]
    fn expanded_tree_branch_merges_through_the_target_link_chain() {
        // P branches T1, T1 plain-links T2: the branch merge runs
        // against T1 expanded — T2 current through T1's present
        // link, T2 at the pin through T1's baserev link — so a
        // file P never touched takes T2 current, never the
        // branch's stale copy overlaid onto it at the next hop.
        let http = FakeHttp::new()
            .with_get(
                &directory_url(PROJECT, PACKAGE),
                &directory_xml(DEVEL_SRCMD5, &[
                    ("_link", SPEC_MD5),
                    ("python-foo.spec", SPEC_MD5),
                    ("stable.spec", SPEC_MD5),
                ]),
            )
            .with_get(
                &format!("{BASE}/source/{PROJECT}/{PACKAGE}/_link"),
                &format!("<link project=\"devel:languages:python\" package=\"python-foo-base\" baserev=\"1\" rev=\"{OTHER_MD5}\"><patches><branch/></patches></link>"),
            )
            .with_get(
                &directory_rev_url("devel:languages:python", "python-foo-base", OTHER_MD5),
                &directory_xml(OTHER_MD5, &[("_link", SPEC_MD5)]),
            )
            .with_get(
                &link_rev_url("devel:languages:python", "python-foo-base", OTHER_MD5),
                "<link package=\"python-foo-root\"/>",
            )
            .with_get(
                &directory_rev_url("devel:languages:python", "python-foo-base", "1"),
                &directory_xml(OTHER_MD5, &[("_link", SPEC_MD5)]),
            )
            .with_get(
                &link_rev_url("devel:languages:python", "python-foo-base", "1"),
                &format!("<link package=\"python-foo-root\" rev=\"{DEVEL_SRCMD5}\"/>"),
            )
            .with_get(
                &directory_url("devel:languages:python", "python-foo-root"),
                &directory_xml(OTHER_MD5, &[
                    ("python-foo.spec", TARGET_MD5),
                    ("stable.spec", SPEC_MD5),
                ]),
            )
            .with_get(
                &directory_rev_url("devel:languages:python", "python-foo-root", DEVEL_SRCMD5),
                &directory_xml(DEVEL_SRCMD5, &[
                    ("python-foo.spec", SPEC_MD5),
                    ("stable.spec", SPEC_MD5),
                ]),
            );
        let client = obs_client(&http);
        let checker = Checker {
            obs: &client,
            reader: None,
            user: USER,
            project: PROJECT,
            package: PACKAGE,
            factory_package: PACKAGE.to_string(),
            factory_record_exact: false,
            rev_trees: HashMap::new(),
            interrupted: &AtomicBool::new(false),
            missing_historical_listing_fails_closed: false,
        };
        let tree = checker
            .expanded_tree(PROJECT, PACKAGE, None)
            .expect("expansion succeeds")
            .expect("package present");
        assert_eq!(
            tree.files,
            BTreeSet::from([
                ("python-foo.spec".to_string(), Some(TARGET_MD5.to_string())),
                ("stable.spec".to_string(), Some(SPEC_MD5.to_string())),
            ])
        );
    }

    #[test]
    fn expanded_tree_branch_merge_keeps_the_first_hop_overlay() {
        // A plain-links B (f at BASE), B branch-links C, C moved f
        // to NEW: the hop-2 merge uses B's own files as local, so
        // A's BASE overlay survives — the merged tree from hop 1
        // never feeds back as local and takes NEW.
        let http = FakeHttp::new()
            .with_get(
                &directory_url(PROJECT, PACKAGE),
                &directory_xml(DEVEL_SRCMD5, &[
                    ("_link", SPEC_MD5),
                    ("python-foo.spec", SPEC_MD5),
                ]),
            )
            .with_get(
                &format!("{BASE}/source/{PROJECT}/{PACKAGE}/_link"),
                "<link project=\"devel:languages:python\" package=\"python-foo-base\"/>",
            )
            .with_get(
                &directory_url("devel:languages:python", "python-foo-base"),
                &directory_xml(OTHER_MD5, &[
                    ("_link", SPEC_MD5),
                    ("added.spec", OTHER_MD5),
                ]),
            )
            .with_get(
                &format!("{BASE}/source/devel:languages:python/python-foo-base/_link"),
                &format!("<link package=\"python-foo-root\" baserev=\"1\" rev=\"{OTHER_MD5}\"><patches><branch/></patches></link>"),
            )
            .with_get(
                &directory_rev_url("devel:languages:python", "python-foo-root", OTHER_MD5),
                &directory_xml(OTHER_MD5, &[
                    ("python-foo.spec", TARGET_MD5),
                    ("stable.spec", SPEC_MD5),
                ]),
            )
            .with_get(
                &directory_rev_url("devel:languages:python", "python-foo-root", "1"),
                &directory_xml(OTHER_MD5, &[
                    ("python-foo.spec", SPEC_MD5),
                    ("stable.spec", SPEC_MD5),
                ]),
            );
        let client = obs_client(&http);
        let checker = Checker {
            obs: &client,
            reader: None,
            user: USER,
            project: PROJECT,
            package: PACKAGE,
            factory_package: PACKAGE.to_string(),
            factory_record_exact: false,
            rev_trees: HashMap::new(),
            interrupted: &AtomicBool::new(false),
            missing_historical_listing_fails_closed: false,
        };
        let tree = checker
            .expanded_tree(PROJECT, PACKAGE, None)
            .expect("expansion succeeds")
            .expect("package present");
        assert_eq!(
            tree.files,
            BTreeSet::from([
                ("added.spec".to_string(), Some(OTHER_MD5.to_string())),
                ("python-foo.spec".to_string(), Some(SPEC_MD5.to_string())),
            ])
        );
    }

    #[test]
    fn expanded_tree_five_link_chain_succeeds() {
        // Five hops is the boundary: the chain still expands —
        // the sixth hop is the one that errors.
        let mut http = FakeHttp::new().with_get(
            &directory_url(PROJECT, PACKAGE),
            &directory_xml(DEVEL_SRCMD5, &[("_link", SPEC_MD5)]),
        );
        let mut prev = PACKAGE.to_string();
        for n in 1..=4 {
            let name = format!("python-foo-{n}");
            http = http
                .with_get(
                    &format!("{BASE}/source/{PROJECT}/{prev}/_link"),
                    &format!("<link package=\"{name}\"/>"),
                )
                .with_get(
                    &directory_url(PROJECT, &name),
                    &directory_xml(OTHER_MD5, &[("_link", SPEC_MD5)]),
                );
            prev = name;
        }
        http = http
            .with_get(
                &format!("{BASE}/source/{PROJECT}/{prev}/_link"),
                "<link package=\"python-foo-5\"/>",
            )
            .with_get(
                &directory_url(PROJECT, "python-foo-5"),
                &directory_xml(OTHER_MD5, &[("python-foo.spec", SPEC_MD5)]),
            );
        let client = obs_client(&http);
        let checker = Checker {
            obs: &client,
            reader: None,
            user: USER,
            project: PROJECT,
            package: PACKAGE,
            factory_package: PACKAGE.to_string(),
            factory_record_exact: false,
            rev_trees: HashMap::new(),
            interrupted: &AtomicBool::new(false),
            missing_historical_listing_fails_closed: false,
        };
        let tree = checker
            .expanded_tree(PROJECT, PACKAGE, None)
            .expect("expansion succeeds")
            .expect("package present");
        assert_eq!(
            tree.files,
            BTreeSet::from([("python-foo.spec".to_string(), Some(SPEC_MD5.to_string())),])
        );
    }

    #[test]
    fn expanded_tree_sixth_link_is_server_error() {
        // The sixth hop errors ServerError, so the CLI reads the
        // package UNKNOWN instead of following a cycle forever.
        let mut http = FakeHttp::new().with_get(
            &directory_url(PROJECT, PACKAGE),
            &directory_xml(DEVEL_SRCMD5, &[("_link", SPEC_MD5)]),
        );
        let mut prev = PACKAGE.to_string();
        for n in 1..=5 {
            let name = format!("python-foo-{n}");
            http = http
                .with_get(
                    &format!("{BASE}/source/{PROJECT}/{prev}/_link"),
                    &format!("<link package=\"{name}\"/>"),
                )
                .with_get(
                    &directory_url(PROJECT, &name),
                    &directory_xml(OTHER_MD5, &[("_link", SPEC_MD5)]),
                );
            prev = name;
        }
        // The sixth link exists; the expansion must stop before
        // following it.
        http = http.with_get(
            &format!("{BASE}/source/{PROJECT}/python-foo-5/_link"),
            "<link package=\"python-foo-6\"/>",
        );
        let client = obs_client(&http);
        let checker = Checker {
            obs: &client,
            reader: None,
            user: USER,
            project: PROJECT,
            package: PACKAGE,
            factory_package: PACKAGE.to_string(),
            factory_record_exact: false,
            rev_trees: HashMap::new(),
            interrupted: &AtomicBool::new(false),
            missing_historical_listing_fails_closed: false,
        };
        let err = checker
            .expanded_tree(PROJECT, PACKAGE, None)
            .err()
            .expect("sixth hop should error");
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(err.to_string().contains("deeper than 5"));
        assert_eq!(
            err.remediation(),
            "check the _link files for a cycle",
            "retrying never resolves a cyclic _link chain"
        );
    }

    #[test]
    fn expanded_tree_rekindled_error_carries_no_stale_status() {
        // A target listing that fails with a 404 re-kinds to
        // ServerError at the expansion boundary — and the re-kind
        // clears the HTTP status: a ServerError carrying status
        // 404 contradicts its kind.
        let link_listing = directory_xml(DEVEL_SRCMD5, &[("_link", SPEC_MD5)]);
        let http = FakeHttp::new()
            .with_get(&directory_url(PROJECT, PACKAGE), &link_listing)
            .with_get(
                &format!("{BASE}/source/{PROJECT}/{PACKAGE}/_link"),
                &format!(
                    "<link project=\"devel:languages:python\" package=\"python-foo-base\" rev=\"{OTHER_MD5}\"/>"
                ),
            )
            .with_get_error_status(
                &directory_rev_url("devel:languages:python", "python-foo-base", OTHER_MD5),
                ErrorKind::NotFound,
                404,
            );
        let client = obs_client(&http);
        let checker = Checker {
            obs: &client,
            reader: None,
            user: USER,
            project: PROJECT,
            package: PACKAGE,
            factory_package: PACKAGE.to_string(),
            factory_record_exact: false,
            rev_trees: HashMap::new(),
            interrupted: &AtomicBool::new(false),
            missing_historical_listing_fails_closed: false,
        };
        let err = match checker.expanded_tree(PROJECT, PACKAGE, None) {
            Ok(_) => panic!("a failing target listing must fail the expansion"),
            Err(err) => err,
        };
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert_eq!(err.status(), None, "{err}");
    }

    #[test]
    fn forward_check_branch_link_without_baserev_keeps_the_overlay() {
        // No `baserev` means no base to merge against: the old
        // overlay stands — a file the branch removed stays, and
        // the branch's copy overlays the target's.
        let branch_listing = directory_xml(
            DEVEL_SRCMD5,
            &[
                ("_link", SPEC_MD5),
                ("python-foo.spec", BRANCH_MD5),
                ("stable.spec", SPEC_MD5),
                ("added.spec", OTHER_MD5),
            ],
        );
        let http = factory_meta_absent(base_http())
            .with_get(&directory_url(PROJECT, PACKAGE), &branch_listing)
            .with_get(
                &format!("{BASE}/source/{PROJECT}/{PACKAGE}/_link"),
                &format!(
                    "<link project=\"devel:languages:python\" package=\"python-foo-base\" rev=\"{OTHER_MD5}\"><patches><branch/></patches></link>"
                ),
            )
            .with_get(
                &directory_rev_url("devel:languages:python", "python-foo-base", OTHER_MD5),
                &directory_xml(OTHER_MD5, &[
                    ("python-foo.spec", TARGET_MD5),
                    ("removed.spec", SPEC_MD5),
                    ("stable.spec", TARGET_MD5),
                ]),
            )
            .with_get(
                &directory_url(FACTORY_PROJECT, PACKAGE),
                &directory_xml(OTHER_MD5, &[
                    ("python-foo.spec", BRANCH_MD5),
                    ("removed.spec", SPEC_MD5),
                    ("stable.spec", SPEC_MD5),
                    ("added.spec", OTHER_MD5),
                ]),
            );
        let result = check(&http);
        assert_eq!(result.verdict, ForwardCheckVerdict::InFactory);
    }

    #[test]
    fn forward_check_git_role_eligible_from_the_project_git() {
        let http = no_accepted_forwards(factory_tree_present(factory_meta_absent(base_http())))
            .with_get(
                &project_meta_url(PROJECT),
                &project_meta_xml(
                    PROJECT,
                    &[],
                    &[],
                    Some("https://src.opensuse.org/openSUSE/factory#factory"),
                ),
            );
        let client = obs_client(&http);
        let reader = FakeMaintainershipReader::new(Ok(GIT_ROLE_MAINTAINERSHIP), Ok(None));
        let result = client
            .forward_check(
                PROJECT,
                PACKAGE,
                USER,
                Some(&reader),
                &AtomicBool::new(false),
            )
            .expect("forward check decides");
        assert_eq!(result.verdict, ForwardCheckVerdict::Due);
    }

    #[test]
    fn forward_check_git_role_blocked_by_workflow_reviewers() {
        let http = no_accepted_forwards(factory_tree_present(factory_meta_absent(base_http())))
            .with_get(
                &project_meta_url(PROJECT),
                &project_meta_xml(
                    PROJECT,
                    &[],
                    &[],
                    Some("https://src.opensuse.org/openSUSE/factory#factory"),
                ),
            );
        let client = obs_client(&http);
        let reader = FakeMaintainershipReader::new(
            Ok(GIT_ROLE_MAINTAINERSHIP),
            Ok(Some("// reviewers\n{\"Reviewers\": [\"+carol\"]}")),
        );
        let result = client
            .forward_check(
                PROJECT,
                PACKAGE,
                USER,
                Some(&reader),
                &AtomicBool::new(false),
            )
            .expect("forward check decides");
        assert_eq!(result.verdict, ForwardCheckVerdict::Maintainers);
        assert_eq!(result.detail, "reviewer role set: carol");
    }

    #[test]
    fn forward_check_git_role_unreadable_without_maintainership() {
        let http = no_accepted_forwards(factory_tree_present(factory_meta_absent(base_http())))
            .with_get(
                &project_meta_url(PROJECT),
                &project_meta_xml(
                    PROJECT,
                    &[],
                    &[],
                    Some("https://src.opensuse.org/openSUSE/factory#factory"),
                ),
            );
        let client = obs_client(&http);
        let reader = FakeMaintainershipReader::new(Err(ErrorKind::NotFound), Ok(None));
        let result = client
            .forward_check(
                PROJECT,
                PACKAGE,
                USER,
                Some(&reader),
                &AtomicBool::new(false),
            )
            .expect("forward check decides");
        assert_eq!(result.verdict, ForwardCheckVerdict::Unknown);
        assert!(result.detail.contains("has no _maintainership.json"));
    }

    #[test]
    fn forward_check_maintainers_when_reviewer_set_and_git_read_fails() {
        // The OBS reviewer Blocks before the git read is ever
        // attempted, so a failing maintainership read cannot hide
        // it behind UNKNOWN.
        let http = no_accepted_forwards(factory_tree_present(factory_meta_absent(base_http())))
            .with_get(
                &package_meta_url(PROJECT, PACKAGE),
                &package_meta_xml(PROJECT, PACKAGE, None, &[("carol", "reviewer")], &[], None),
            )
            .with_get(
                &project_meta_url(PROJECT),
                &project_meta_xml(
                    PROJECT,
                    &[],
                    &[],
                    Some("https://src.opensuse.org/openSUSE/factory#factory"),
                ),
            );
        let client = obs_client(&http);
        let reader = FakeMaintainershipReader::new(Err(ErrorKind::NotFound), Ok(None));
        let result = client
            .forward_check(
                PROJECT,
                PACKAGE,
                USER,
                Some(&reader),
                &AtomicBool::new(false),
            )
            .expect("forward check decides");
        assert_eq!(result.verdict, ForwardCheckVerdict::Maintainers);
        assert_eq!(result.detail, "reviewer role set: carol");
    }

    #[test]
    fn forward_check_maintainers_when_reviewer_set_and_no_reader() {
        // S2, the no-reader half: the role never gets a reader,
        // and the known reviewer still Blocks.
        let http = no_accepted_forwards(factory_tree_present(factory_meta_absent(base_http())))
            .with_get(
                &package_meta_url(PROJECT, PACKAGE),
                &package_meta_xml(PROJECT, PACKAGE, None, &[("carol", "reviewer")], &[], None),
            )
            .with_get(
                &project_meta_url(PROJECT),
                &project_meta_xml(
                    PROJECT,
                    &[],
                    &[],
                    Some("https://src.opensuse.org/openSUSE/factory#factory"),
                ),
            );
        let result = check(&http);
        assert_eq!(result.verdict, ForwardCheckVerdict::Maintainers);
        assert_eq!(result.detail, "reviewer role set: carol");
    }

    #[test]
    fn forward_check_maintainers_when_package_unmaintained() {
        // The NotYours why is rendered, not discarded.
        let http = no_accepted_forwards(factory_tree_present(factory_meta_absent(base_http())))
            .with_get(
                &package_meta_url(PROJECT, PACKAGE),
                &package_meta_xml(PROJECT, PACKAGE, None, &[], &[], None),
            );
        let result = check(&http);
        assert_eq!(result.verdict, ForwardCheckVerdict::Maintainers);
        assert_eq!(
            result.detail,
            "package unmaintained, not a project maintainer either"
        );
    }

    /// The git-role scenario with the project's scmsync URL
    /// varied: alice maintains the package in the project git,
    /// no workflow.config.
    fn git_role_http(scmsync: &str) -> FakeHttp {
        no_accepted_forwards(factory_tree_present(factory_meta_absent(base_http()))).with_get(
            &project_meta_url(PROJECT),
            &project_meta_xml(PROJECT, &[], &[], Some(scmsync)),
        )
    }

    #[test]
    fn forward_check_git_role_reads_trailing_slash_url() {
        // `.../factory/` names the same repo as `.../factory`.
        let http = git_role_http("https://src.opensuse.org/openSUSE/factory/#factory");
        let client = obs_client(&http);
        let reader = FakeMaintainershipReader::new(Ok(GIT_ROLE_MAINTAINERSHIP), Ok(None));
        let result = client
            .forward_check(
                PROJECT,
                PACKAGE,
                USER,
                Some(&reader),
                &AtomicBool::new(false),
            )
            .expect("forward check decides");
        assert_eq!(result.verdict, ForwardCheckVerdict::Due);
        assert_eq!(
            reader.maintainership_calls(),
            vec![(
                "openSUSE".to_string(),
                "factory".to_string(),
                Some("factory".to_string()),
            )]
        );
        assert_eq!(
            reader.workflow_config_calls(),
            vec![(
                "openSUSE".to_string(),
                "factory".to_string(),
                Some("factory".to_string()),
            )]
        );
    }

    #[test]
    fn forward_check_git_role_never_echoes_a_credentialed_scmsync_url() {
        // The git_role why-strings must not echo the
        // project-meta scmsync URL verbatim: a credentialed scmsync
        // URL must redact there while the host still names the
        // resource.
        let http = git_role_http("https://user:MARKER@github.com/openSUSE/foo#main");
        let client = obs_client(&http);
        let reader = FakeMaintainershipReader::new(Ok(GIT_ROLE_MAINTAINERSHIP), Ok(None));
        let result = client
            .forward_check(
                PROJECT,
                PACKAGE,
                USER,
                Some(&reader),
                &AtomicBool::new(false),
            )
            .expect("forward check decides");
        assert_eq!(result.verdict, ForwardCheckVerdict::Unknown);
        assert!(!result.detail.contains("MARKER"), "{}", result.detail);
        assert!(
            result.detail.contains("github.com"),
            "sanitized host must still name the resource: {}",
            result.detail
        );
        assert!(
            result.detail.contains("whose maintainers this cannot read"),
            "{}",
            result.detail
        );
    }

    #[test]
    fn forward_check_git_role_reads_uppercase_scheme_and_host_url() {
        // The scheme and host match case-insensitively; the
        // owner and repo keep their case.
        let http = git_role_http("HTTPS://SRC.OPENSUSE.ORG/openSUSE/factory#factory");
        let client = obs_client(&http);
        let reader = FakeMaintainershipReader::new(Ok(GIT_ROLE_MAINTAINERSHIP), Ok(None));
        let result = client
            .forward_check(
                PROJECT,
                PACKAGE,
                USER,
                Some(&reader),
                &AtomicBool::new(false),
            )
            .expect("forward check decides");
        assert_eq!(result.verdict, ForwardCheckVerdict::Due);
        assert_eq!(
            reader.maintainership_calls(),
            vec![(
                "openSUSE".to_string(),
                "factory".to_string(),
                Some("factory".to_string()),
            )]
        );
        assert_eq!(
            reader.workflow_config_calls(),
            vec![(
                "openSUSE".to_string(),
                "factory".to_string(),
                Some("factory".to_string()),
            )]
        );
    }

    #[test]
    fn forward_check_git_role_reads_git_suffix_slash_url() {
        // The `.git` strip runs after the slash strip, so
        // `.../factory.git/` normalises too.
        let http = git_role_http("https://src.opensuse.org/openSUSE/factory.git/#factory");
        let client = obs_client(&http);
        let reader = FakeMaintainershipReader::new(Ok(GIT_ROLE_MAINTAINERSHIP), Ok(None));
        let result = client
            .forward_check(
                PROJECT,
                PACKAGE,
                USER,
                Some(&reader),
                &AtomicBool::new(false),
            )
            .expect("forward check decides");
        assert_eq!(result.verdict, ForwardCheckVerdict::Due);
        assert_eq!(
            reader.maintainership_calls(),
            vec![(
                "openSUSE".to_string(),
                "factory".to_string(),
                Some("factory".to_string()),
            )]
        );
        assert_eq!(
            reader.workflow_config_calls(),
            vec![(
                "openSUSE".to_string(),
                "factory".to_string(),
                Some("factory".to_string()),
            )]
        );
    }

    #[test]
    fn forward_check_git_role_unreadable_names_the_maintainership_parse_error() {
        // The parse error is threaded into the reason instead
        // of swallowed.
        let http = no_accepted_forwards(factory_tree_present(factory_meta_absent(base_http())))
            .with_get(
                &project_meta_url(PROJECT),
                &project_meta_xml(
                    PROJECT,
                    &[],
                    &[],
                    Some("https://src.opensuse.org/openSUSE/factory#factory"),
                ),
            );
        let client = obs_client(&http);
        let reader = FakeMaintainershipReader::new(Ok("not json at all"), Ok(None));
        let result = client
            .forward_check(
                PROJECT,
                PACKAGE,
                USER,
                Some(&reader),
                &AtomicBool::new(false),
            )
            .expect("forward check decides");
        assert_eq!(result.verdict, ForwardCheckVerdict::Unknown);
        assert!(
            result
                .detail
                .contains("unexpected _maintainership.json content")
        );
        // A parse failure keeps the parse message, not the read
        // message: the detail names the file as the checker's
        // possessive, with no "cannot read".
        assert!(result.detail.contains("'s _maintainership.json"));
        assert!(!result.detail.contains("cannot read"));
    }

    #[test]
    fn forward_check_git_role_workflow_unreadable_names_the_parse_error() {
        // N2, the workflow.config half.
        let http = no_accepted_forwards(factory_tree_present(factory_meta_absent(base_http())))
            .with_get(
                &project_meta_url(PROJECT),
                &project_meta_xml(
                    PROJECT,
                    &[],
                    &[],
                    Some("https://src.opensuse.org/openSUSE/factory#factory"),
                ),
            );
        let client = obs_client(&http);
        let reader =
            FakeMaintainershipReader::new(Ok(GIT_ROLE_MAINTAINERSHIP), Ok(Some("{invalid")));
        let result = client
            .forward_check(
                PROJECT,
                PACKAGE,
                USER,
                Some(&reader),
                &AtomicBool::new(false),
            )
            .expect("forward check decides");
        assert_eq!(result.verdict, ForwardCheckVerdict::Unknown);
        assert!(result.detail.contains("workflow.config did not parse"));
    }

    #[test]
    fn validate_forward_check_user_accepts_server_logins() {
        // The V1 cases: server-valid, refused by the old narrower shape.
        assert!(validate_forward_check_user("_alice").is_ok());
        assert!(validate_forward_check_user("a+b").is_ok());
        assert!(validate_forward_check_user(".alice").is_ok());
        assert!(validate_forward_check_user("alice").is_ok());
        assert!(validate_forward_check_user("a b").is_ok());
        assert!(validate_forward_check_user("a").is_err());
        assert!(validate_forward_check_user("").is_err());
        // Whitespace-only is never a login.
        assert!(validate_forward_check_user("  ").is_err());
        assert!(validate_forward_check_user("a/b").is_err());
        assert!(validate_forward_check_user("a:b").is_err());
    }

    #[test]
    fn forward_check_checks_a_quoted_login() {
        // A server-valid login carrying
        // a single quote is checked, not refused — the creator
        // filter renders the quote with concat(), so the search
        // runs and the check decides.
        let user = "o'brien";
        let http = factory_meta_absent(base_http())
            .with_get(&one_search_url_for(user), &collection(&[]))
            .with_get_error(&directory_url(PROJECT, PACKAGE), ErrorKind::NotFound)
            .with_get_error(
                &authed_package_meta_url(PROJECT, PACKAGE),
                ErrorKind::NotFound,
            );
        let client = obs_client(&http);
        let result = client
            .forward_check(PROJECT, PACKAGE, user, None, &AtomicBool::new(false))
            .expect("forward check decides");
        assert_eq!(result.verdict, ForwardCheckVerdict::Gone);
        assert_eq!(result.detail, format!("no longer in {PROJECT}"));
    }

    #[test]
    fn forward_check_git_role_reads_a_percent_encoded_branch() {
        // The scmsync fragment carries the branch percent-encoded
        // on the wire (`#feature%2Fx` is the branch `feature/x`);
        // the role read decodes it before validating, and reads the
        // maintainership at the decoded ref.
        let http = no_accepted_forwards(factory_tree_present(factory_meta_absent(base_http())))
            .with_get(
                &project_meta_url(PROJECT),
                &project_meta_xml(
                    PROJECT,
                    &[],
                    &[],
                    Some("https://src.opensuse.org/openSUSE/factory#feature%2Fx"),
                ),
            );
        let client = obs_client(&http);
        let reader = FakeMaintainershipReader::new(Ok(GIT_ROLE_MAINTAINERSHIP), Ok(None));
        let result = client
            .forward_check(
                PROJECT,
                PACKAGE,
                USER,
                Some(&reader),
                &AtomicBool::new(false),
            )
            .expect("forward check decides");
        assert_eq!(result.verdict, ForwardCheckVerdict::Due);
        assert_eq!(
            reader.maintainership_calls(),
            vec![(
                "openSUSE".to_string(),
                "factory".to_string(),
                Some("feature/x".to_string()),
            )]
        );
        assert_eq!(
            reader.workflow_config_calls(),
            vec![(
                "openSUSE".to_string(),
                "factory".to_string(),
                Some("feature/x".to_string()),
            )]
        );
    }

    #[test]
    fn forward_check_git_role_accepts_a_short_group() {
        // A `@`-prefixed group keeps the OBS name shape: a 1-char
        // group is legal there, even though a 1-char login is not.
        let http = no_accepted_forwards(factory_tree_present(factory_meta_absent(base_http())))
            .with_get(
                &project_meta_url(PROJECT),
                &project_meta_xml(
                    PROJECT,
                    &[],
                    &[],
                    Some("https://src.opensuse.org/openSUSE/factory#feature%2Fx"),
                ),
            );
        let client = obs_client(&http);
        let reader = FakeMaintainershipReader::new(
            Ok(
                r#"{"header": {"document": "obs-maintainers", "version": "1.0"}, "project": {"users": ["carol"], "groups": ["x"]}, "packages": {"python-foo": {"users": ["alice"], "groups": []}}}"#,
            ),
            Ok(None),
        );
        let result = client
            .forward_check(
                PROJECT,
                PACKAGE,
                USER,
                Some(&reader),
                &AtomicBool::new(false),
            )
            .expect("forward check decides");
        assert_eq!(result.verdict, ForwardCheckVerdict::Due);
    }

    #[test]
    fn forward_check_git_role_refuses_a_literal_slash_fragment() {
        // A literal `/` is not the wire form — slashed branches
        // travel percent-encoded — so the ref stays unreadable.
        let http = no_accepted_forwards(factory_tree_present(factory_meta_absent(base_http())))
            .with_get(
                &project_meta_url(PROJECT),
                &project_meta_xml(
                    PROJECT,
                    &[],
                    &[],
                    Some("https://src.opensuse.org/openSUSE/factory#factory/standard"),
                ),
            );
        let client = obs_client(&http);
        let reader = FakeMaintainershipReader::new(Ok(GIT_ROLE_MAINTAINERSHIP), Ok(None));
        let result = client
            .forward_check(
                PROJECT,
                PACKAGE,
                USER,
                Some(&reader),
                &AtomicBool::new(false),
            )
            .expect("forward check decides");
        assert_eq!(result.verdict, ForwardCheckVerdict::Unknown);
        assert!(result.detail.contains("whose ref this cannot read"));
    }

    #[test]
    fn forward_check_git_role_refuses_an_encoded_dotdot_ref() {
        // Decoding must not smuggle a `..` past the ref rules:
        // `#feature%2F..%2Fevil` decodes to `feature/../evil`.
        let http = no_accepted_forwards(factory_tree_present(factory_meta_absent(base_http())))
            .with_get(
                &project_meta_url(PROJECT),
                &project_meta_xml(
                    PROJECT,
                    &[],
                    &[],
                    Some("https://src.opensuse.org/openSUSE/factory#feature%2F..%2Fevil"),
                ),
            );
        let client = obs_client(&http);
        let reader = FakeMaintainershipReader::new(Ok(GIT_ROLE_MAINTAINERSHIP), Ok(None));
        let result = client
            .forward_check(
                PROJECT,
                PACKAGE,
                USER,
                Some(&reader),
                &AtomicBool::new(false),
            )
            .expect("forward check decides");
        assert_eq!(result.verdict, ForwardCheckVerdict::Unknown);
        assert!(result.detail.contains("whose ref this cannot read"));
    }

    #[test]
    fn forward_check_mine_lists_accepted_targets() {
        let http = FakeHttp::new().with_get(
            &mine_search_url("2026-11-16"),
            &collection(&[
                request_xml(
                    2001,
                    USER,
                    "accepted",
                    "2026-11-20T10:00:00",
                    "2026-11-20T10:00:00",
                    USER,
                    "",
                    "devel:languages:python",
                    "python-foo",
                    None,
                    "devel:languages:python",
                    "python-foo",
                ),
                request_xml(
                    2002,
                    USER,
                    "accepted",
                    "2026-11-20T10:00:00",
                    "2026-11-20T10:00:00",
                    USER,
                    "",
                    "home:alice:branches:devel:languages:python",
                    "python-bar",
                    None,
                    "devel:languages:python",
                    "python-bar",
                ),
                // Before the cut-off: the state change is too old.
                request_xml(
                    2003,
                    USER,
                    "accepted",
                    "2026-11-10T10:00:00",
                    "2026-11-10T10:00:00",
                    USER,
                    "",
                    "devel:other",
                    "other-pkg",
                    None,
                    "devel:other",
                    "other-pkg",
                ),
                // A Factory target is not a devel landing.
                request_xml(
                    2004,
                    USER,
                    "accepted",
                    "2026-11-20T10:00:00",
                    "2026-11-20T10:00:00",
                    USER,
                    "",
                    "devel:languages:python",
                    "python-foo",
                    None,
                    "openSUSE:Factory",
                    "python-foo",
                ),
                // A home target is not a devel landing either.
                request_xml(
                    2005,
                    USER,
                    "accepted",
                    "2026-11-20T10:00:00",
                    "2026-11-20T10:00:00",
                    USER,
                    "",
                    "devel:languages:python",
                    "python-foo",
                    None,
                    "home:alice",
                    "python-foo",
                ),
                // A project-level submit names no package: it counts
                // under its source package.
                format!(
                    "<request creator=\"{USER}\" id=\"2006\"><action type=\"submit\"><source package=\"python-baz\" project=\"devel:languages:python\"/><target project=\"devel:languages:python\"/></action><state name=\"accepted\" when=\"2026-11-20T10:00:00\" who=\"{USER}\" created=\"2026-11-20T10:00:00\"></state></request>"
                ),
            ]),
        );
        let client = obs_client(&http);
        let found = client
            .forward_check_mine(USER, "2026-11-16")
            .expect("mine lists");
        assert_eq!(
            found,
            vec![
                (
                    "devel:languages:python".to_string(),
                    "python-bar".to_string()
                ),
                (
                    "devel:languages:python".to_string(),
                    "python-baz".to_string()
                ),
                (
                    "devel:languages:python".to_string(),
                    "python-foo".to_string()
                ),
            ]
        );
    }

    #[test]
    fn clean_text_collapses_whitespace_and_truncates() {
        assert_eq!(clean_text("  a\n b\t c  ", None), "a b c");
        assert_eq!(clean_text("abcdefghij", Some(5)), "abcd\u{2026}");
        assert_eq!(clean_text("abc", Some(5)), "abc");
    }

    #[test]
    fn clean_text_strips_escape_and_smuggling_characters() {
        // An ANSI colour sequence, an OSC 8 hyperlink, a bidi
        // override, a zero-width joiner and a Tags-block character
        // all vanish; non-ASCII text survives.
        assert_eq!(clean_text("\x1b[31mred\x1b[0m", None), "red");
        assert_eq!(
            clean_text(
                "a\x1b]8;;https://example.invalid\x07link\x1b]8;;\x07 b",
                None
            ),
            "alink b"
        );
        assert_eq!(clean_text("a\u{202e}b\u{200b}c", None), "abc");
        assert_eq!(clean_text("a\u{e0001}b", None), "ab");
        assert_eq!(clean_text("a\rb", None), "ab");
        // A colon sub-parameter SGR sequence strips whole, in
        // both the ESC and the C1 form.
        assert_eq!(clean_text("\x1b[38:5:1mred\x1b[0m", None), "red");
        assert_eq!(clean_text("a\u{9b}38:5:1mb", None), "ab");
        // A sequence that fails leaves its bytes behind: an
        // unterminated CSI, an OSC broken by a stray ESC, a C1
        // OSC that runs to the end of the text, and an ESC before
        // a newline.
        assert_eq!(clean_text("A\x1b[31", None), "A31");
        assert_eq!(clean_text("A\x1b[31\nB", None), "A31 B");
        assert_eq!(clean_text("X\x1b]payload\x1bYrest", None), "Xpayloadrest");
        assert_eq!(clean_text("X\u{9d}payload\x1b\\more", None), "X");
        assert_eq!(clean_text("a\x1b\nb", None), "a b");
        // An OSC that reaches the end of the line is terminated
        // there: its payload goes, the newline survives.
        assert_eq!(clean_text("X\x1b]payload\nmore", None), "X more");
        assert_eq!(
            clean_text("Tom\u{00e1}\u{0161} \u{202e}Chv\u{00e1}tal", None),
            "Tom\u{00e1}\u{0161} Chv\u{00e1}tal"
        );
        // A lone ESC eats one character; a C1 CSI the same way.
        assert_eq!(clean_text("a\x1bb", None), "a");
        assert_eq!(clean_text("a\u{9b}31mb", None), "ab");
    }

    #[test]
    fn valid_ymd_date_accepts_real_dates_only() {
        assert!(valid_ymd_date("2026-11-16"));
        assert!(valid_ymd_date("2024-02-29"));
        assert!(!valid_ymd_date("2026-02-29"));
        assert!(!valid_ymd_date("2026-13-01"));
        assert!(!valid_ymd_date("2026-11-32"));
        assert!(!valid_ymd_date("2026-11-1"));
        assert!(!valid_ymd_date("16-11-2026"));
    }

    #[test]
    fn ymd_from_unix_matches_known_dates() {
        assert_eq!(ymd_from_unix(1700000000), Some("2023-11-14".to_string()));
        assert_eq!(ymd_from_unix(0), Some("1970-01-01".to_string()));
        // The last representable instant, 9999-12-31T23:59:59Z.
        assert_eq!(ymd_from_unix(253402300799), Some("9999-12-31".to_string()));
        // One second past year 9999 is out of range, not the epoch.
        assert_eq!(ymd_from_unix(253402300800), None);
    }

    #[test]
    fn ymd_days_ago_saturates_on_huge_days() {
        // A huge `days` saturates instead of wrapping: the
        // multiplication clamps, the subtraction clamps, and
        // the date is the epoch.
        assert_eq!(ymd_days_ago(u64::MAX), "1970-01-01");
    }

    #[test]
    fn parse_json_with_comments_strips_comments_and_commas() {
        let value = parse_json_with_comments(
            "// a reviewer\n{\"Reviewers\": [\"alice\", /* trailing */ \"bob\",],}",
        )
        .expect("comments parse");
        assert_eq!(value["Reviewers"], serde_json::json!(["alice", "bob"]));
        assert!(parse_json_with_comments("{\"a\": 1,").is_err());
        assert!(parse_json_with_comments("{\"a\": /* never closed").is_err());
    }
}
