use super::DryRun;
use super::ObsClient;
use super::common::open_xml_document;
use super::elements;
use super::meta_envelope;
use super::parse_revision;
use super::parse_status_code;
use super::parse_status_ok;
use super::sole_element;
use super::tag_attr;
use crate::error::ErrorKind;
use crate::error::GeectlError;
use crate::obs_name::valid_obs_login;
use crate::obs_name::valid_obs_name;
use crate::url::build_url;
use crate::xml::skip_xml_prolog;
use crate::xml::xml_escape;
use crate::xml::xml_unescape;

/// A staged request in a staging project: the request id, its action
/// type, creator, state, and first target package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagedRequest {
    /// The request number.
    pub id: u64,
    /// The action type (`submit`, `delete`, ...).
    pub request_type: String,
    /// The login that created the request.
    pub creator: String,
    /// The request state (`new`, `review`, ...).
    pub state: String,
    /// The first target package, when the request names one.
    pub package: Option<String>,
    /// The request this one was superseded by, when it was superseded.
    pub superseded_by: Option<u64>,
}

/// A staging project in a staging workflow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagingProject {
    /// The staging project name (`openSUSE:Factory:Staging:A`).
    pub name: String,
    /// The overall state (`acceptable`, `testing`, ...), when the
    /// read asked for status.
    pub state: Option<String>,
    /// Staged requests, when the read asked for requests; None
    /// when it did not ask, so an absent list never reads as an
    /// empty one.
    pub staged_requests: Option<Vec<StagedRequest>>,
    /// Untracked requests, when the read asked for requests; None
    /// when it did not ask.
    pub untracked_requests: Option<Vec<StagedRequest>>,
    /// Obsolete staged requests, when the read asked for requests;
    /// None when it did not ask.
    pub obsolete_requests: Option<Vec<StagedRequest>>,
    /// Reviews the staging still waits for, when the read
    /// asked for requests (the server sends them with the
    /// request lists, not the status sections); None when it
    /// did not ask.
    pub missing_reviews: Option<Vec<MissingReview>>,
    /// Repository cells still building, when the read asked
    /// for status; None when it did not ask.
    pub building_repositories: Option<Vec<BuildingRepository>>,
    /// Broken packages, when the read asked for status; None
    /// when it did not ask.
    pub broken_packages: Option<Vec<BrokenPackage>>,
    /// Required checks that have not reported, when the read
    /// asked for status; None when it did not ask.
    pub missing_checks: Option<Vec<StagingCheck>>,
    /// Reported required checks, when the read asked for
    /// status; None when it did not ask.
    pub checks: Option<Vec<StagingCheck>>,
}
/// A review a staging project still waits for: the package and
/// request it blocks and who must review. Exactly the reviewer
/// fields the server sent are present; a review naming no
/// reviewer at all is a malformed response, never an anonymous
/// wait.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MissingReview {
    /// The package whose accept waits on the review.
    pub package: String,
    /// The request the review belongs to, when stated.
    pub request: Option<u64>,
    /// The review state (`new`, ...), when stated.
    pub state: Option<String>,
    /// The login that created the review, when stated.
    pub creator: Option<String>,
    /// The reviewing group, when the review is by group.
    pub by_group: Option<String>,
    /// The reviewing user, when the review is by user.
    pub by_user: Option<String>,
    /// The reviewing package, when the review is by package.
    pub by_package: Option<String>,
    /// The reviewing project, when the review is by project.
    pub by_project: Option<String>,
}

/// A repository cell of a staging project still building.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildingRepository {
    /// The repository name.
    pub repository: String,
    /// The architecture.
    pub arch: String,
    /// The cell state (`building`, `finished`, ...).
    pub state: String,
    /// The build code, when the server states it.
    pub code: Option<String>,
    /// Finished packages, when the server states the count.
    pub final_count: Option<u64>,
    /// Packages still to build, when the server states it.
    pub tobuild_count: Option<u64>,
}

/// A broken package in a staging project: the cell a releaser
/// rebuild decision judges from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrokenPackage {
    /// The project holding the package, when stated.
    pub project: Option<String>,
    /// The package name.
    pub package: String,
    /// The repository of the broken cell.
    pub repository: String,
    /// The architecture of the broken cell, when stated.
    pub arch: Option<String>,
    /// The breakage state (`failed`, `unresolvable`, ...).
    pub state: String,
}

/// One required check of a staging project: a missing check
/// carries its pending state, a reported check its state, the
/// short description, and the report URL when the server
/// sends them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagingCheck {
    /// The check name.
    pub name: String,
    /// The reported state (`success`, `failure`, ...), absent
    /// for a check that has not reported.
    pub state: Option<String>,
    /// The report URL, when stated.
    pub url: Option<String>,
    /// Whether the check is required, when stated.
    pub required: Option<bool>,
    /// The short description, when stated.
    pub short_description: Option<String>,
}

/// A request excluded from a staging workflow: parked out of
/// the backlog until the exclusion is removed, with the reason
/// the releaser recorded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExcludedRequest {
    /// The request number.
    pub id: u64,
    /// The request's first target package, when stated.
    pub package: Option<String>,
    /// Why it is excluded, when a reason was recorded.
    pub description: Option<String>,
}

/// Where a staging workflow's lock lives: the project carrying
/// the lock attribute (the workflow's staging container, e.g.
/// `openSUSE:Factory:Staging`) and the attribute namespace
/// (`openSUSE`). The attribute name is fixed (`LockedBy`): this
/// is the staging lock, not a generic attribute surface. Which
/// project and namespace a workflow uses is the caller's
/// configuration, stated here rather than derived.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagingLockTarget {
    /// The project carrying the lock attribute.
    pub project: String,
    /// The lock attribute's namespace.
    pub namespace: String,
}

/// A held staging lock: who holds it, why, and since when, in
/// the signature shape the staging tools write
/// (`<user>#<reason>@<timestamp>`). A reason starting `hold`
/// is a manual hold other commands must not interrupt; any
/// other reason names the running command. Judging expiry,
/// ownership, and stale locks is the caller's gate work; this
/// type only carries the recorded facts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagingLock {
    /// The login holding the lock.
    pub user: String,
    /// Why the lock is held (`hold`, `hold: <message>`, or the
    /// running command's name, optionally with a hold it runs
    /// under in parentheses).
    pub reason: String,
    /// When the lock was taken, UTC, in the written shape
    /// `YYYY-MM-DDTHH:MM:SS.ffffff`.
    pub timestamp: String,
}

impl StagingLock {
    /// The signature as written to the lock attribute.
    fn signature(&self) -> String {
        format!("{}#{}@{}", self.user, self.reason, self.timestamp)
    }
}

/// One frozen link of a staging project: a package of a
/// linked project pinned at the source revision the freeze
/// recorded. The wire shape groups packages under their
/// project (`<frozenlink project="..."><package
/// name="..." srcmd5="..." vrev="..."/></frozenlink>`), so
/// the package named here is the package in `project`;
/// there is no separate local name to carry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrozenLink {
    /// The linked project the package is frozen from.
    pub project: String,
    /// The package in `project`.
    pub package: String,
    /// The frozen source revision: the package's `srcmd5`
    /// at freeze time, 32 hex digits.
    pub srcmd5: String,
    /// The version revision within `srcmd5`, when recorded.
    pub vrev: Option<String>,
}

fn validate_frozen_links(links: &[FrozenLink]) -> Result<(), GeectlError> {
    if links.is_empty() {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            "setting frozen links requires a non-empty frozen link set",
        ));
    }
    let mut seen = std::collections::BTreeSet::new();
    for link in links {
        validate_staging_name("frozen link project", &link.project)?;
        validate_staging_name("frozen link package", &link.package)?;
        if link.srcmd5.len() != 32 || !link.srcmd5.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!(
                    "invalid frozen link srcmd5 for {}/{}: {:?}",
                    link.project, link.package, link.srcmd5
                ),
            ));
        }
        if let Some(vrev) = &link.vrev
            && (vrev.is_empty() || !vrev.bytes().all(|b| b.is_ascii_digit()))
        {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!(
                    "invalid frozen link vrev for {}/{}: {vrev:?}",
                    link.project, link.package
                ),
            ));
        }
        if !seen.insert((&link.project, &link.package)) {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!(
                    "frozen link set names {}/{} twice",
                    link.project, link.package
                ),
            ));
        }
    }
    Ok(())
}

/// The `_frozenlinks` document for `links`, grouped under
/// each linked project in first-seen order.
fn render_frozen_links(links: &[FrozenLink]) -> String {
    let mut projects: Vec<&str> = Vec::new();
    for link in links {
        if !projects.contains(&link.project.as_str()) {
            projects.push(&link.project);
        }
    }
    let mut body = String::from("<frozenlinks>");
    for project in projects {
        body.push_str(&format!("<frozenlink project=\"{}\">", xml_escape(project)));
        for link in links.iter().filter(|link| link.project == project) {
            body.push_str(&format!(
                "<package name=\"{}\" srcmd5=\"{}\"",
                xml_escape(&link.package),
                xml_escape(&link.srcmd5.to_ascii_lowercase())
            ));
            if let Some(vrev) = &link.vrev {
                body.push_str(&format!(" vrev=\"{}\"", xml_escape(vrev)));
            }
            body.push_str("/>");
        }
        body.push_str("</frozenlink>");
    }
    body.push_str("</frozenlinks>");
    body
}

/// A required-check name as recorded on a built repository:
/// bounded, one token, no control characters.
fn validate_required_checks(checks: &[String]) -> Result<(), GeectlError> {
    if checks.is_empty() {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            "setting staging required checks requires a non-empty check list",
        ));
    }
    let mut seen = std::collections::BTreeSet::new();
    for check in checks {
        if check.is_empty()
            || check.chars().count() > 128
            || check
                .chars()
                .any(|c| c.is_control() || c.is_whitespace() || c == '/')
        {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("invalid staging required check name: {check:?}"),
            ));
        }
        if !seen.insert(check) {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("staging required check list names {check} twice"),
            ));
        }
    }
    Ok(())
}

/// Parse a lock signature. None when it is not the written
/// shape: a lock nobody can parse is never read as no lock.
fn parse_staging_lock_signature(signature: &str) -> Option<StagingLock> {
    let (rest, timestamp) = signature.rsplit_once('@')?;
    let (user, reason) = rest.split_once('#')?;
    let lock = StagingLock {
        user: user.to_string(),
        reason: reason.to_string(),
        timestamp: timestamp.to_string(),
    };
    validate_staging_lock(&lock).ok()?;
    Some(lock)
}

/// The lock fields, judged before any write and on every read:
/// a user name, a bounded reason free of the signature's own
/// separators and control characters, and a timestamp in the
/// written shape with in-range fields.
fn validate_staging_lock(lock: &StagingLock) -> Result<(), GeectlError> {
    let invalid = |what: &str| {
        GeectlError::new(
            ErrorKind::InvalidInput,
            format!("invalid staging lock {what}"),
        )
    };
    // The server login shape, minus `#`: the signature's own
    // separator can never appear in the recorded user.
    if !valid_obs_login(&lock.user) || lock.user.contains('#') {
        return Err(invalid("user"));
    }
    let reason = lock.reason.trim();
    if reason.is_empty()
        || lock.reason.chars().count() > 4096
        || reason
            .chars()
            .any(|c| c.is_control() || c == '@' || c == '#')
    {
        return Err(invalid("reason"));
    }
    if !valid_lock_timestamp(&lock.timestamp) {
        return Err(invalid("timestamp"));
    }
    Ok(())
}

fn valid_lock_timestamp(timestamp: &str) -> bool {
    let bytes = timestamp.as_bytes();
    if bytes.len() != 26
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
        || bytes[19] != b'.'
    {
        return false;
    }
    // ASCII digits only in every numeric field: `parse`
    // alone accepts a leading `+`, which the staging tools'
    // strptime rejects, so a signed field would record a
    // lock they read as absent.
    let field = |range: std::ops::Range<usize>| -> Option<u32> {
        let text = timestamp.get(range)?;
        if !text.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        text.parse().ok()
    };
    let (Some(year), Some(month), Some(day), Some(hour), Some(minute), Some(second)) = (
        field(0..4),
        field(5..7),
        field(8..10),
        field(11..13),
        field(14..16),
        field(17..19),
    ) else {
        return false;
    };
    // A real calendar date: a signature the staging tools'
    // timestamp parser rejects reads there as no lock at all,
    // so writing one would record a lock nobody else honours.
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days_in_month = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return false,
    };
    timestamp[20..].chars().all(|c| c.is_ascii_digit())
        && year >= 1
        && (1..=days_in_month).contains(&day)
        && hour < 24
        && minute < 60
        && second < 60
}

fn validate_staging_lock_target(target: &StagingLockTarget) -> Result<(), GeectlError> {
    validate_staging_name("lock project", &target.project)?;
    if !valid_obs_name(&target.namespace) || target.namespace.contains(':') {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!("invalid staging lock namespace: {:?}", target.namespace),
        ));
    }
    Ok(())
}

/// Parse the lock attribute document for `target`: the recorded
/// lock, or None when no value is assigned (the server answers
/// a defined type with no value on this project as an empty
/// `<attributes/>` wrapper) or the value is cleared. A document
/// naming another attribute, carrying more than one attribute
/// or value, holding foreign content, or holding an unparsable
/// signature is an error, never an unlocked reading.
fn parse_staging_lock(
    body: &str,
    target: &StagingLockTarget,
) -> Result<Option<StagingLock>, GeectlError> {
    let unexpected = || {
        GeectlError::new(
            ErrorKind::ServerError,
            format!(
                "unexpected OBS staging lock response for {}",
                target.project
            ),
        )
    };
    let body = skip_xml_prolog(body).map_err(|_| unexpected())?;
    let doc =
        open_xml_document(body.trim(), "attributes", "staging lock").map_err(|_| unexpected())?;
    let inner = doc.inner.unwrap_or_default();
    // The single attribute must be the wrapper's only
    // non-whitespace content: a genuinely empty wrapper is
    // no value assigned, and anything beside (or around) the
    // attribute is foreign, never an unlocked reading.
    let Some((tag, inner)) = sole_element(inner, "attribute").map_err(|_| unexpected())? else {
        return Ok(None);
    };
    let (tag, inner) = (&tag, &inner);
    if tag_attr(tag, "namespace")
        .map(|v| xml_unescape(&v))
        .as_deref()
        != Some(target.namespace.as_str())
        || tag_attr(tag, "name").as_deref() != Some("LockedBy")
    {
        return Err(unexpected());
    }
    // Likewise the value: the attribute's only
    // non-whitespace content, or no value at all.
    let Some((_, value)) = sole_element(inner, "value").map_err(|_| unexpected())? else {
        return Ok(None);
    };
    let value = xml_unescape(value.trim());
    if value.trim().is_empty() {
        return Ok(None);
    }
    parse_staging_lock_signature(value.trim())
        .map(Some)
        .ok_or_else(unexpected)
}

/// Options for a staging read: which optional sections the server
/// sends back. Both default on: an agent watching its submission
/// wants the staged requests and the overall state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StagingReadOptions {
    /// Include the staged, untracked, and obsolete request
    /// lists and the missing reviews.
    pub requests: bool,
    /// Include the overall state of each staging project and
    /// its building repositories, broken packages, and checks.
    pub status: bool,
}

impl Default for StagingReadOptions {
    fn default() -> Self {
        StagingReadOptions {
            requests: true,
            status: true,
        }
    }
}

/// Parse a staging-projects document: either a `<staging_projects>`
/// collection (the list read) or a single `<staging_project>` (the
/// one-project read). None when the body is neither: an unexpected
/// response is an error, never an empty list. An empty collection
/// reads as an empty list.
pub(crate) fn parse_staging_projects(body: &str) -> Option<Vec<StagingProject>> {
    let body = skip_xml_prolog(body).ok()?;
    let body = body.trim();
    if body.starts_with("<staging_projects") {
        let doc = open_xml_document(body, "staging_projects", "staging").ok()?;
        let mut out = Vec::new();
        for (tag, inner) in elements(doc.inner.unwrap_or_default(), "staging_project").ok()? {
            out.push(staging_project_from(&tag, &inner)?);
        }
        Some(out)
    } else if body.starts_with("<staging_project") {
        let (tag, inner) = meta_envelope(body, "staging_project").ok()?;
        Some(vec![staging_project_from(&tag, inner)?])
    } else {
        None
    }
}

/// One staging project from its opening tag and inner XML. None when
/// the project carries no name: a staging project always has one, so
/// its absence means the server changed shape underneath us.
fn staging_project_from(open_tag: &str, inner: &str) -> Option<StagingProject> {
    let name = xml_unescape(&tag_attr(open_tag, "name")?);
    let state = tag_attr(open_tag, "state").map(|s| xml_unescape(&s));
    Some(StagingProject {
        name,
        state,
        staged_requests: parse_request_list(inner, "staged_requests").ok()?,
        untracked_requests: parse_request_list(inner, "untracked_requests").ok()?,
        obsolete_requests: parse_request_list(inner, "obsolete_requests").ok()?,
        missing_reviews: parse_missing_reviews(inner).ok()?,
        building_repositories: parse_building_repositories(inner).ok()?,
        broken_packages: parse_broken_packages(inner).ok()?,
        missing_checks: parse_staging_checks(inner, "missing_checks", "check").ok()?,
        checks: parse_staging_checks(inner, "checks", "check").ok()?,
    })
}

/// The requests in one list block (`<staged_requests>`,
/// `<untracked_requests>`, `<obsolete_requests>`). None when the
/// block is absent: the server sends it only when the read asked for
/// requests, so an absent list never reads as an empty one. A request
/// element missing its id, type, creator, or state is an error, not
/// a skip: the server changed shape underneath us. A request element
/// carrying a present-but-unparsable id or `superseded_by` is an
/// error too.
fn parse_request_list(inner: &str, list: &str) -> Result<Option<Vec<StagedRequest>>, GeectlError> {
    let mut out = Vec::new();
    let mut present = false;
    for (_, block_inner) in elements(inner, list)? {
        present = true;
        for (element, _) in elements(&block_inner, "request")? {
            out.push(parse_staged_request(&element)?);
        }
    }
    Ok(if present { Some(out) } else { None })
}

fn parse_staged_request(element: &str) -> Result<StagedRequest, GeectlError> {
    let missing = |attr: &str| {
        GeectlError::new(
            ErrorKind::ServerError,
            format!("unexpected OBS staging response: request is missing {attr}"),
        )
    };
    let Some(id_raw) = tag_attr(element, "id") else {
        return Err(missing("id"));
    };
    let id = id_raw.parse::<u64>().map_err(|_| {
        GeectlError::new(
            ErrorKind::ServerError,
            format!("unexpected OBS staging response: request id {id_raw:?} is not a number"),
        )
    })?;
    let Some(request_type) = tag_attr(element, "type") else {
        return Err(missing("type"));
    };
    let Some(creator) = tag_attr(element, "creator") else {
        return Err(missing("creator"));
    };
    let Some(state) = tag_attr(element, "state") else {
        return Err(missing("state"));
    };
    let package = staging_opt_attr(element, "package");
    let superseded_by = match tag_attr(element, "superseded_by") {
        Some(raw) if !raw.is_empty() => Some(raw.parse::<u64>().map_err(|_| {
            GeectlError::new(
                ErrorKind::ServerError,
                format!("unexpected OBS staging response: superseded_by {raw:?} is not a number"),
            )
        })?),
        _ => None,
    };
    Ok(StagedRequest {
        id,
        request_type: xml_unescape(&request_type),
        creator: xml_unescape(&creator),
        state: xml_unescape(&state),
        package,
        superseded_by,
    })
}

/// One section of a staging project: the child elements of
/// `<list>`, or None when the block is absent — the server
/// sends each section only when the read asked for the option
/// that carries it (missing reviews ride with requests; the
/// building, broken, and check sections ride with status), so
/// an absent section never reads as an empty one. A present
/// section whose children miss required attributes fails the
/// whole parse in the callers below, never a skipped row.
fn status_section(
    inner: &str,
    list: &str,
    child: &str,
) -> Result<Option<Vec<(String, String)>>, GeectlError> {
    let mut out = Vec::new();
    let mut present = false;
    for (_, block_inner) in elements(inner, list)? {
        present = true;
        out.extend(elements(&block_inner, child)?);
    }
    Ok(if present { Some(out) } else { None })
}

fn staging_attr(element: &str, section: &str, attr: &str) -> Result<String, GeectlError> {
    tag_attr(element, attr)
        .map(|value| xml_unescape(&value))
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            GeectlError::new(
                ErrorKind::ServerError,
                format!("unexpected OBS staging response: {section} is missing {attr}"),
            )
        })
}

fn staging_opt_attr(element: &str, attr: &str) -> Option<String> {
    tag_attr(element, attr)
        .map(|value| xml_unescape(&value))
        .filter(|value| !value.is_empty())
}

fn staging_opt_bool(element: &str, section: &str, attr: &str) -> Result<Option<bool>, GeectlError> {
    match tag_attr(element, attr).as_deref() {
        None | Some("") => Ok(None),
        Some("true") => Ok(Some(true)),
        Some("false") => Ok(Some(false)),
        Some(raw) => Err(GeectlError::new(
            ErrorKind::ServerError,
            format!("unexpected OBS staging response: {section} {attr} {raw:?} is not a boolean"),
        )),
    }
}

fn staging_opt_number(
    element: &str,
    section: &str,
    attr: &str,
) -> Result<Option<u64>, GeectlError> {
    match tag_attr(element, attr) {
        Some(raw) if !raw.is_empty() => raw.parse::<u64>().map(Some).map_err(|_| {
            GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "unexpected OBS staging response: {section} {attr} {raw:?} is not a number"
                ),
            )
        }),
        _ => Ok(None),
    }
}

fn parse_missing_reviews(inner: &str) -> Result<Option<Vec<MissingReview>>, GeectlError> {
    let Some(rows) = status_section(inner, "missing_reviews", "review")? else {
        return Ok(None);
    };
    let mut out = Vec::new();
    for (element, _) in rows {
        let review = MissingReview {
            package: staging_attr(&element, "missing review", "package")?,
            request: staging_opt_number(&element, "missing review", "request")?,
            state: staging_opt_attr(&element, "state"),
            creator: staging_opt_attr(&element, "creator"),
            by_group: staging_opt_attr(&element, "by_group"),
            by_user: staging_opt_attr(&element, "by_user"),
            by_package: staging_opt_attr(&element, "by_package"),
            by_project: staging_opt_attr(&element, "by_project"),
        };
        if review.by_group.is_none()
            && review.by_user.is_none()
            && review.by_package.is_none()
            && review.by_project.is_none()
        {
            return Err(GeectlError::new(
                ErrorKind::ServerError,
                "unexpected OBS staging response: missing review names no reviewer",
            ));
        }
        out.push(review);
    }
    Ok(Some(out))
}

fn parse_building_repositories(
    inner: &str,
) -> Result<Option<Vec<BuildingRepository>>, GeectlError> {
    let Some(rows) = status_section(inner, "building_repositories", "repo")? else {
        return Ok(None);
    };
    let mut out = Vec::new();
    for (element, _) in rows {
        out.push(BuildingRepository {
            repository: staging_attr(&element, "building repository", "name")?,
            arch: staging_attr(&element, "building repository", "arch")?,
            state: staging_attr(&element, "building repository", "state")?,
            code: staging_opt_attr(&element, "code"),
            final_count: staging_opt_number(&element, "building repository", "final")?,
            tobuild_count: staging_opt_number(&element, "building repository", "to_build")?,
        });
    }
    Ok(Some(out))
}

fn parse_broken_packages(inner: &str) -> Result<Option<Vec<BrokenPackage>>, GeectlError> {
    let Some(rows) = status_section(inner, "broken_packages", "package")? else {
        return Ok(None);
    };
    let mut out = Vec::new();
    for (element, _) in rows {
        out.push(BrokenPackage {
            project: staging_opt_attr(&element, "project"),
            package: staging_attr(&element, "broken package", "package")?,
            repository: staging_attr(&element, "broken package", "repository")?,
            arch: staging_opt_attr(&element, "arch"),
            state: staging_attr(&element, "broken package", "state")?,
        });
    }
    Ok(Some(out))
}

fn parse_staging_checks(
    inner: &str,
    list: &str,
    child: &str,
) -> Result<Option<Vec<StagingCheck>>, GeectlError> {
    let Some(rows) = status_section(inner, list, child)? else {
        return Ok(None);
    };
    let mut out = Vec::new();
    for (element, row_inner) in rows {
        let text_of = |tag: &str| -> Result<Option<String>, GeectlError> {
            let found = elements(&row_inner, tag)?;
            Ok(found
                .first()
                .map(|(_, text)| xml_unescape(text.trim()))
                .filter(|text| !text.is_empty()))
        };
        let attr_state = staging_opt_attr(&element, "state");
        let child_state = text_of("state")?;
        let state = match (attr_state, child_state) {
            (Some(attr), Some(child)) if attr != child => {
                return Err(GeectlError::new(
                    ErrorKind::ServerError,
                    "unexpected OBS staging response: staging check state disagrees with itself",
                ));
            }
            (Some(attr), _) => Some(attr),
            (None, child) => child,
        };
        out.push(StagingCheck {
            name: staging_attr(&element, "staging check", "name")?,
            state,
            url: text_of("url")?,
            required: staging_opt_bool(&element, "staging check", "required")?,
            short_description: text_of("short_description")?,
        });
    }
    Ok(Some(out))
}

/// Parse an `<excluded_requests>` document. None when the body
/// is not that document, and a row missing its id or carrying
/// an unparsable one fails the parse: an exclusion list that
/// silently dropped a row would read as a request back in the
/// backlog.
pub(crate) fn parse_excluded_requests(body: &str) -> Option<Vec<ExcludedRequest>> {
    let body = skip_xml_prolog(body).ok()?;
    let body = body.trim();
    if !body.starts_with("<excluded_requests") {
        return None;
    }
    let doc = open_xml_document(body, "excluded_requests", "staging").ok()?;
    let mut out = Vec::new();
    for (element, _) in elements(doc.inner.unwrap_or_default(), "request").ok()? {
        let id = tag_attr(&element, "id")?.parse::<u64>().ok()?;
        if id == 0 {
            return None;
        }
        out.push(ExcludedRequest {
            id,
            package: staging_opt_attr(&element, "package"),
            description: staging_opt_attr(&element, "description"),
        });
    }
    Some(out)
}

fn validate_staging_name(what: &str, name: &str) -> Result<(), GeectlError> {
    if valid_obs_name(name) {
        Ok(())
    } else {
        Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!("invalid OBS {what} name: {name:?}"),
        ))
    }
}

fn validate_staging_request(request: u64) -> Result<(), GeectlError> {
    if request == 0 {
        Err(GeectlError::new(
            ErrorKind::InvalidInput,
            "invalid OBS request id: 0",
        ))
    } else {
        Ok(())
    }
}

/// The recorded exclusion reason, trimmed: required, bounded,
/// and free of control characters, so the backlog listing
/// stays one readable line per exclusion.
fn validate_exclusion_description(description: &str) -> Result<&str, GeectlError> {
    let description = description.trim();
    if description.is_empty() {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            "excluding a request requires a description",
        ));
    }
    if description.chars().count() > 4096 {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            "exclusion description must be at most 4096 characters",
        ));
    }
    if description.chars().any(|c| c.is_control()) {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            "exclusion description must not contain control characters",
        ));
    }
    Ok(description)
}

fn staging_status_ok(body: &str, what: &str) -> Result<(), GeectlError> {
    if parse_status_ok(body) {
        Ok(())
    } else {
        Err(GeectlError::new(
            ErrorKind::ServerError,
            format!("unexpected OBS staging response for {what}"),
        ))
    }
}

impl<'a> ObsClient<'a> {
    /// List the staging projects of staging workflow `workflow_project`
    /// (`GET /staging/<workflow_project>/staging_projects`): one entry
    /// per staging project, with its staged requests and overall state
    /// when the options ask for them. Requires credentials (validated
    /// at client construction). A workflow project with no staging
    /// workflow is a NotFound error, never an empty list. An unexpected
    /// response is an error, never an empty list.
    ///
    /// An agent lists staging projects to see where its submission
    /// sits in the Factory pipeline: which staging holds it, and
    /// whether that staging is acceptable.
    pub fn list_staging_projects(
        &self,
        workflow_project: &str,
        options: StagingReadOptions,
    ) -> Result<Vec<StagingProject>, GeectlError> {
        if !valid_obs_name(workflow_project) {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("invalid OBS project name: {workflow_project:?}"),
            ));
        }
        let url = build_url(
            &self.base,
            &["staging", workflow_project, "staging_projects"],
            &staging_query(options),
        );
        let body = self.http.get_with(&url, &self.credentials)?;
        parse_staging_projects(&body).ok_or_else(|| {
            GeectlError::new(
                ErrorKind::ServerError,
                format!("unexpected OBS staging response for {workflow_project}"),
            )
        })
    }

    /// Read one staging project (`GET
    /// /staging/<workflow_project>/staging_projects/<name>`). Same
    /// options and failure terms as [`ObsClient::list_staging_projects`].
    pub fn staging_project(
        &self,
        workflow_project: &str,
        name: &str,
        options: StagingReadOptions,
    ) -> Result<StagingProject, GeectlError> {
        if !valid_obs_name(workflow_project) {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("invalid OBS project name: {workflow_project:?}"),
            ));
        }
        if !valid_obs_name(name) {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("invalid OBS project name: {name:?}"),
            ));
        }
        let url = build_url(
            &self.base,
            &["staging", workflow_project, "staging_projects", name],
            &staging_query(options),
        );
        let body = self.http.get_with(&url, &self.credentials)?;
        let mut projects = parse_staging_projects(&body).ok_or_else(|| {
            GeectlError::new(
                ErrorKind::ServerError,
                format!("unexpected OBS staging response for {workflow_project}/{name}"),
            )
        })?;
        if projects.len() != 1 {
            return Err(GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "unexpected OBS staging response for {workflow_project}/{name}: not one staging project"
                ),
            ));
        }
        Ok(projects.remove(0))
    }

    /// List the requests excluded from workflow project
    /// `workflow_project` (`GET
    /// /staging/<workflow_project>/excluded_requests`): the
    /// requests a releaser parked out of the backlog, with the
    /// recorded reason. Requires credentials. An unexpected
    /// response is an error, never an empty list.
    pub fn excluded_requests(
        &self,
        workflow_project: &str,
    ) -> Result<Vec<ExcludedRequest>, GeectlError> {
        validate_staging_name("workflow project", workflow_project)?;
        let url = build_url(
            &self.base,
            &["staging", workflow_project, "excluded_requests"],
            &[],
        );
        let body = self.http.get_with(&url, &self.credentials)?;
        parse_excluded_requests(&body).ok_or_else(|| {
            GeectlError::new(
                ErrorKind::ServerError,
                format!("unexpected OBS excluded-requests response for {workflow_project}"),
            )
        })
    }

    /// Exclude request `request` from workflow project
    /// `workflow_project` (`POST
    /// /staging/<workflow_project>/excluded_requests`), parking
    /// it out of the backlog with `description` as the recorded
    /// reason. The reason is required: an exclusion nobody can
    /// explain later is how requests vanish. Requires
    /// credentials; dry-run records the plan and posts nothing.
    /// Success is the `<status code="ok"/>` body; any other body
    /// is a server error, never success.
    pub fn exclude_request(
        &self,
        workflow_project: &str,
        request: u64,
        description: &str,
        dry_run: &DryRun,
    ) -> Result<(), GeectlError> {
        validate_staging_name("workflow project", workflow_project)?;
        validate_staging_request(request)?;
        let description = validate_exclusion_description(description)?;
        if !dry_run.allow(&format!(
            "exclude request {request} from the {workflow_project} staging backlog ({description})"
        )) {
            return Ok(());
        }
        let url = build_url(
            &self.base,
            &["staging", workflow_project, "excluded_requests"],
            &[],
        );
        let body = format!(
            "<excluded_requests><request id=\"{request}\" description=\"{}\"/></excluded_requests>",
            xml_escape(description)
        );
        let response = self.http.post(&url, &body, &self.credentials)?;
        staging_status_ok(&response, &format!("exclude request {request}"))
    }

    /// Remove request `request`'s exclusion from workflow
    /// project `workflow_project` (`DELETE
    /// /staging/<workflow_project>/excluded_requests` with the
    /// request named in the body), returning it to the backlog.
    /// Requires credentials; dry-run records the plan and sends
    /// nothing. Success is the `<status code="ok"/>` body; any
    /// other body is a server error, never success.
    pub fn unexclude_request(
        &self,
        workflow_project: &str,
        request: u64,
        dry_run: &DryRun,
    ) -> Result<(), GeectlError> {
        validate_staging_name("workflow project", workflow_project)?;
        validate_staging_request(request)?;
        if !dry_run.allow(&format!(
            "return excluded request {request} to the {workflow_project} staging backlog"
        )) {
            return Ok(());
        }
        let url = build_url(
            &self.base,
            &["staging", workflow_project, "excluded_requests"],
            &[],
        );
        let body = format!("<excluded_requests><request id=\"{request}\"/></excluded_requests>");
        let response = self
            .http
            .delete_xml_with_body(&url, &body, &self.credentials)?;
        staging_status_ok(&response, &format!("unexclude request {request}"))
    }

    /// Stage request `request` into staging project `staging`
    /// of workflow project `workflow_project` (`POST
    /// /staging/<workflow_project>/staging_projects/<staging>/staged_requests`):
    /// the select step of the staging workflow. The server
    /// links the request's submit into the staging project
    /// and opens its staging review; a delete request is
    /// recorded as staged without a link. `remove_exclusion`
    /// also lifts a backlog exclusion on the request in the
    /// same call — an explicit choice, never a side effect of
    /// selecting. Requires credentials; dry-run records the
    /// plan and posts nothing. Success is the
    /// `<status code="ok"/>` body; any other body is a server
    /// error, never success.
    pub fn stage_request(
        &self,
        workflow_project: &str,
        staging: &str,
        request: u64,
        remove_exclusion: bool,
        dry_run: &DryRun,
    ) -> Result<(), GeectlError> {
        validate_staging_name("workflow project", workflow_project)?;
        validate_staging_name("staging project", staging)?;
        validate_staging_request(request)?;
        let exclusion = if remove_exclusion {
            ", removing its backlog exclusion"
        } else {
            ""
        };
        if !dry_run.allow(&format!(
            "stage request {request} into {staging} of {workflow_project}{exclusion}"
        )) {
            return Ok(());
        }
        let query: &[(&str, &str)] = if remove_exclusion {
            &[("remove_exclusion", "1")]
        } else {
            &[]
        };
        let url = build_url(
            &self.base,
            &[
                "staging",
                workflow_project,
                "staging_projects",
                staging,
                "staged_requests",
            ],
            query,
        );
        let body = format!("<requests><request id=\"{request}\"/></requests>");
        let response = self.http.post(&url, &body, &self.credentials)?;
        staging_status_ok(&response, &format!("stage request {request}"))
    }

    /// Remove request `request` from staging project `staging`
    /// of workflow project `workflow_project` (`DELETE
    /// /staging/<workflow_project>/staging_projects/<staging>/staged_requests`
    /// with the request named in the body): the unselect step,
    /// returning the request to the backlog. The server
    /// removes the request from wherever it is staged and
    /// ignores the staging named in the route, so this leaf
    /// first reads the named staging and refuses when the
    /// request is not staged there: a typo must never unstage
    /// a request from another staging. Requires credentials;
    /// dry-run still reads the named staging, records the
    /// plan, and sends nothing. Success is the
    /// `<status code="ok"/>` body; any other body is a server
    /// error, never success.
    pub fn unstage_request(
        &self,
        workflow_project: &str,
        staging: &str,
        request: u64,
        dry_run: &DryRun,
    ) -> Result<(), GeectlError> {
        validate_staging_name("workflow project", workflow_project)?;
        validate_staging_name("staging project", staging)?;
        validate_staging_request(request)?;
        let project = self.staging_project(
            workflow_project,
            staging,
            StagingReadOptions {
                requests: true,
                status: false,
            },
        )?;
        let staged = project.staged_requests.as_deref().unwrap_or_default();
        if !staged.iter().any(|staged| staged.id == request) {
            return Err(GeectlError::new(
                ErrorKind::NotFound,
                format!("request {request} is not staged in {staging} of {workflow_project}"),
            ));
        }
        if !dry_run.allow(&format!(
            "remove request {request} from staging {staging} of {workflow_project}"
        )) {
            return Ok(());
        }
        let url = build_url(
            &self.base,
            &[
                "staging",
                workflow_project,
                "staging_projects",
                staging,
                "staged_requests",
            ],
            &[],
        );
        let body = format!("<requests><request id=\"{request}\"/></requests>");
        let response = self
            .http
            .delete_xml_with_body(&url, &body, &self.credentials)?;
        staging_status_ok(&response, &format!("unstage request {request}"))
    }

    /// Accept staging project `staging` of workflow project
    /// `workflow_project` (`POST
    /// /staging/<workflow_project>/staging_projects/<staging>/accept`):
    /// the server queues the accept as a background job, so a
    /// success body means the accept is queued, not that the
    /// staged requests have landed in the workflow project. `force` asks the server to
    /// accept past its own staging checks — a deliberate
    /// override the caller states, never a default; without it
    /// the server refuses a staging that is not acceptable.
    /// Judging acceptability (builds, checks, reviews) is the
    /// caller's gate work, read through
    /// [`ObsClient::staging_project`]; this leaf only performs
    /// the accept the caller decided. Requires credentials;
    /// dry-run records the plan and posts nothing. Success is
    /// the `<status code="ok"/>` body; any other body is a
    /// server error, never success.
    pub fn accept_staging_project(
        &self,
        workflow_project: &str,
        staging: &str,
        force: bool,
        dry_run: &DryRun,
    ) -> Result<(), GeectlError> {
        validate_staging_name("workflow project", workflow_project)?;
        validate_staging_name("staging project", staging)?;
        let forced = if force { " (force)" } else { "" };
        if !dry_run.allow(&format!(
            "queue the accept of staging {staging} into {workflow_project}{forced}"
        )) {
            return Ok(());
        }
        let query: &[(&str, &str)] = if force { &[("force", "1")] } else { &[] };
        let url = build_url(
            &self.base,
            &[
                "staging",
                workflow_project,
                "staging_projects",
                staging,
                "accept",
            ],
            query,
        );
        let response = self.http.post(&url, "", &self.credentials)?;
        staging_status_ok(&response, &format!("accept staging {staging}"))
    }

    /// Register staging project `staging` with the staging
    /// workflow of `workflow_project` (`POST
    /// /staging/<workflow_project>/staging_projects`): the step
    /// that makes an existing project a staging project of the
    /// workflow, as adi staging creation ends with. Creating
    /// the project itself, its links, and its frozen state are
    /// the caller's composition over the project leaves; this
    /// leaf only registers it. The server creates a missing
    /// project on this route, so this leaf first reads the
    /// staging project's meta and refuses when it does not
    /// exist: a typo must never create a project. Requires
    /// credentials; dry-run still reads the meta, records the
    /// plan, and posts nothing. Success is the
    /// `<status code="ok"/>` body; any other body is a server
    /// error, never success.
    pub fn register_staging_project(
        &self,
        workflow_project: &str,
        staging: &str,
        dry_run: &DryRun,
    ) -> Result<(), GeectlError> {
        validate_staging_name("workflow project", workflow_project)?;
        validate_staging_name("staging project", staging)?;
        match self.project_meta(staging) {
            Ok(_) => {}
            Err(err) if err.kind() == ErrorKind::NotFound => {
                return Err(GeectlError::new(
                    ErrorKind::NotFound,
                    format!(
                        "staging project {staging} does not exist; create it before registering it with {workflow_project}"
                    ),
                ));
            }
            Err(err) => return Err(err),
        }
        if !dry_run.allow(&format!(
            "register {staging} as a staging project of {workflow_project}"
        )) {
            return Ok(());
        }
        let url = build_url(
            &self.base,
            &["staging", workflow_project, "staging_projects"],
            &[],
        );
        let body = format!(
            "<workflow><staging_project>{}</staging_project></workflow>",
            xml_escape(staging)
        );
        let response = self.http.post(&url, &body, &self.credentials)?;
        staging_status_ok(&response, &format!("register staging {staging}"))
    }

    /// Refuse a lock target that cannot hold a lock: the
    /// project must exist and the `LockedBy` attribute type
    /// must be defined in the namespace, each absence named
    /// instead of surfacing as a bare lookup failure on the
    /// lock read or write itself.
    fn verify_staging_lock_target(&self, target: &StagingLockTarget) -> Result<(), GeectlError> {
        match self.project_meta(&target.project) {
            Ok(_) => {}
            Err(err) if err.kind() == ErrorKind::NotFound => {
                return Err(GeectlError::new(
                    ErrorKind::NotFound,
                    format!("staging lock project {} does not exist", target.project),
                ));
            }
            Err(err) => return Err(err),
        }
        let url = build_url(
            &self.base,
            &["attribute", &target.namespace, "LockedBy", "_meta"],
            &[],
        );
        match self.http.get_with(&url, &self.credentials) {
            Ok(_) => Ok(()),
            Err(err) if err.kind() == ErrorKind::NotFound => Err(GeectlError::new(
                ErrorKind::NotFound,
                format!(
                    "staging lock attribute {}:LockedBy is not defined",
                    target.namespace
                ),
            )),
            Err(err) => Err(err),
        }
    }

    /// Read the staging lock at `target` (`GET
    /// /source/<project>/_attribute/<namespace>:LockedBy`): the
    /// recorded holder, or None when no value is assigned (an
    /// empty `<attributes/>` wrapper) or the value is cleared.
    /// A failed lookup — including a 404 after the target
    /// preflight succeeded, when the project or attribute type
    /// vanished under us — propagates as an error, and an
    /// unparsable signature is a server error: neither is ever
    /// an unlocked reading, so a caller gating mutations on
    /// this fails closed. Requires credentials.
    pub fn staging_lock(
        &self,
        target: &StagingLockTarget,
    ) -> Result<Option<StagingLock>, GeectlError> {
        validate_staging_lock_target(target)?;
        self.verify_staging_lock_target(target)?;
        let attribute = format!("{}:LockedBy", target.namespace);
        let url = build_url(
            &self.base,
            &["source", &target.project, "_attribute", &attribute],
            &[],
        );
        let body = self.http.get_with(&url, &self.credentials)?;
        parse_staging_lock(&body, target)
    }

    /// Record `lock` as the staging lock at `target` (`POST
    /// /source/<project>/_attribute`): taking or refreshing the
    /// lock. Whether taking it is allowed — expiry, ownership,
    /// a standing hold — is the caller's gate judgement, read
    /// through [`ObsClient::staging_lock`] first; this leaf only
    /// writes the signature the caller decided. Requires
    /// credentials; dry-run still verifies the target, records
    /// the plan, and posts nothing. Success is the
    /// `<status code="ok"/>` body; any other body is a server
    /// error, never success.
    pub fn set_staging_lock(
        &self,
        target: &StagingLockTarget,
        lock: &StagingLock,
        dry_run: &DryRun,
    ) -> Result<(), GeectlError> {
        validate_staging_lock_target(target)?;
        validate_staging_lock(lock)?;
        self.verify_staging_lock_target(target)?;
        if !dry_run.allow(&format!(
            "take the staging lock on {} for {} ({})",
            target.project, lock.user, lock.reason
        )) {
            return Ok(());
        }
        self.write_staging_lock(target, &lock.signature())
    }

    /// Clear the staging lock at `target`, writing the empty
    /// value the staging tools release with. Whether clearing
    /// is allowed — ownership, a standing hold — is the
    /// caller's gate judgement. Requires credentials; dry-run
    /// still verifies the target, records the plan, and posts
    /// nothing. Success is the
    /// `<status code="ok"/>` body; any other body is a server
    /// error, never success.
    pub fn clear_staging_lock(
        &self,
        target: &StagingLockTarget,
        dry_run: &DryRun,
    ) -> Result<(), GeectlError> {
        validate_staging_lock_target(target)?;
        self.verify_staging_lock_target(target)?;
        if !dry_run.allow(&format!("clear the staging lock on {}", target.project)) {
            return Ok(());
        }
        self.write_staging_lock(target, "")
    }

    /// Set the frozen link set of staging project `project`
    /// (`PUT /source/<project>/_project/_frozenlinks?meta=1`):
    /// the whole `_frozenlinks` document is replaced with
    /// `links`, grouped under each linked project. Whether
    /// freezing is due — the set itself, the staging lock,
    /// build state — is the caller's gate judgement; this
    /// leaf only writes the set the caller decided. An empty
    /// or duplicated set, a malformed name, and a `srcmd5`
    /// that is not 32 hex digits are refused before anything
    /// is written: an accidental empty set must never wipe a
    /// freeze. Requires credentials; dry-run records the
    /// plan and puts nothing. Success is the `<status
    /// code="ok"/>` or `<revision>` body; any other body is
    /// a server error, never success, and an ambiguous
    /// failure may have landed and says so.
    pub fn set_frozen_links(
        &self,
        project: &str,
        links: &[FrozenLink],
        dry_run: &DryRun,
    ) -> Result<(), GeectlError> {
        validate_staging_name("staging project", project)?;
        validate_frozen_links(links)?;
        if !dry_run.allow(&format!("set {} frozen links on {project}", links.len())) {
            return Ok(());
        }
        let url = build_url(
            &self.base,
            &["source", project, "_project", "_frozenlinks"],
            &[("meta", "1")],
        );
        let body = self
            .http
            .put_file(&url, &render_frozen_links(links), &self.credentials)
            .map_err(|err| {
                if err.is_ambiguous_mutation_failure() {
                    err.with_may_have_applied()
                } else {
                    err
                }
            })?;
        if parse_status_ok(&body) || parse_revision(&body).is_some() {
            return Ok(());
        }
        let err = GeectlError::new(
            ErrorKind::ServerError,
            format!("unexpected OBS staging response for set frozen links on {project}"),
        );
        Err(if parse_status_code(&body).is_some() {
            err.with_definitively_not_applied()
        } else {
            err.with_may_have_applied()
        })
    }

    /// Record `checks` as required checks of `repository` in
    /// staging project `project`, for every architecture the
    /// repository builds for (`POST
    /// /status_reports/built_repositories/<project>/<repository>/<arch>/required_checks`,
    /// one check per post, the shape the staging tools
    /// write). Which checks a staging requires is the
    /// caller's supplied fact, never derived here; the
    /// repository is named by the caller because a project
    /// carries several and only one is the staging's main
    /// repository. The project meta is read first — in
    /// dry-run too — and a repository the meta does not
    /// carry, or one with no architecture, is refused naming
    /// it instead of posting nowhere. The posts apply in
    /// check-then-architecture order and may partially
    /// apply: a failure names the check and architecture it
    /// stopped at and how many posts already landed.
    /// Requires credentials. Success is the `<status
    /// code="ok"/>` body on every post; any other body is a
    /// server error, never success.
    pub fn set_staging_required_checks(
        &self,
        project: &str,
        repository: &str,
        checks: &[String],
        dry_run: &DryRun,
    ) -> Result<(), GeectlError> {
        validate_staging_name("staging project", project)?;
        validate_staging_name("repository", repository)?;
        validate_required_checks(checks)?;
        let meta = self.project_meta(project)?;
        let repo = meta
            .repositories
            .iter()
            .find(|repo| repo.name == repository)
            .ok_or_else(|| {
                GeectlError::new(
                    ErrorKind::NotFound,
                    format!("project {project} has no repository {repository}"),
                )
            })?;
        let mut archs: Vec<&str> = Vec::new();
        for arch in &repo.arch {
            if !archs.contains(&arch.as_str()) {
                archs.push(arch);
            }
        }
        if archs.is_empty() {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!(
                    "repository {repository} of {project} builds for no architecture; required checks have nowhere to record"
                ),
            ));
        }
        if !dry_run.allow(&format!(
            "record {} required checks on {project}/{repository} for {} architectures",
            checks.len(),
            archs.len()
        )) {
            return Ok(());
        }
        let mut landed = 0usize;
        for check in checks {
            for arch in &archs {
                let url = build_url(
                    &self.base,
                    &[
                        "status_reports",
                        "built_repositories",
                        project,
                        repository,
                        arch,
                        "required_checks",
                    ],
                    &[],
                );
                let body = format!(
                    "<required_checks><name>{}</name></required_checks>",
                    xml_escape(check)
                );
                let stopped = |err: GeectlError| {
                    err.with_context(format!(
                        "stopped recording required check {check} for {project}/{repository}/{arch}; {landed} posts already landed"
                    ))
                };
                let response = self
                    .http
                    .post(&url, &body, &self.credentials)
                    .map_err(stopped)?;
                staging_status_ok(
                    &response,
                    &format!("record required check {check} on {project}/{repository}/{arch}"),
                )
                .map_err(stopped)?;
                landed += 1;
            }
        }
        Ok(())
    }

    fn write_staging_lock(
        &self,
        target: &StagingLockTarget,
        signature: &str,
    ) -> Result<(), GeectlError> {
        let url = build_url(&self.base, &["source", &target.project, "_attribute"], &[]);
        let body = format!(
            "<attributes><attribute namespace=\"{}\" name=\"LockedBy\"><value>{}</value></attribute></attributes>",
            xml_escape(&target.namespace),
            xml_escape(signature)
        );
        let response = self.http.post(&url, &body, &self.credentials)?;
        staging_status_ok(
            &response,
            &format!("write the staging lock on {}", target.project),
        )
    }
}

/// The query pairs for a staging read: `requests=1` and `status=1`
/// only for the sections the options ask for.
fn staging_query(options: StagingReadOptions) -> Vec<(&'static str, &'static str)> {
    let mut query = Vec::new();
    if options.requests {
        query.push(("requests", "1"));
    }
    if options.status {
        query.push(("status", "1"));
    }
    query
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::ErrorKind;
    use crate::obs::test_support::{FakeHttp, basic_credentials};

    const LIST_BODY: &str = "<staging_projects><staging_project name=\"openSUSE:Factory:Staging:A\" state=\"acceptable\"><staged_requests count=\"1\"><request id=\"1398977\" type=\"submit\" creator=\"scarabeus_iv\" state=\"new\" package=\"patterns-network\"/></staged_requests><untracked_requests count=\"0\"/><obsolete_requests count=\"0\"/></staging_project><staging_project name=\"openSUSE:Factory:Staging:B\" state=\"testing\"><staged_requests count=\"1\"><request id=\"1398978\" type=\"submit\" creator=\"scarabeus_iv\" state=\"review\" package=\"patterns-cinnamon\" superseded_by=\"1398000\"/></staged_requests><untracked_requests count=\"1\"><request id=\"1399000\" type=\"submit\" creator=\"alice\" state=\"new\" package=\"shadow\"/></untracked_requests><obsolete_requests count=\"0\"/></staging_project></staging_projects>";

    #[test]
    fn parse_staging_projects_reads_names_states_and_requests() {
        let projects = parse_staging_projects(LIST_BODY).unwrap();
        assert_eq!(projects.len(), 2);
        assert_eq!(projects[0].name, "openSUSE:Factory:Staging:A");
        assert_eq!(projects[0].state.as_deref(), Some("acceptable"));
        let staged = projects[0].staged_requests.as_ref().unwrap();
        assert_eq!(staged.len(), 1);
        assert_eq!(staged[0].id, 1398977);
        assert_eq!(staged[0].request_type, "submit");
        assert_eq!(staged[0].creator, "scarabeus_iv");
        assert_eq!(staged[0].state, "new");
        assert_eq!(staged[0].package.as_deref(), Some("patterns-network"));
        assert_eq!(staged[0].superseded_by, None);
        assert!(projects[0].untracked_requests.as_ref().unwrap().is_empty());
        assert!(projects[0].obsolete_requests.as_ref().unwrap().is_empty());
        assert_eq!(projects[1].name, "openSUSE:Factory:Staging:B");
        assert_eq!(projects[1].state.as_deref(), Some("testing"));
        let staged = projects[1].staged_requests.as_ref().unwrap();
        assert_eq!(staged[0].superseded_by, Some(1398000));
        let untracked = projects[1].untracked_requests.as_ref().unwrap();
        assert_eq!(untracked.len(), 1);
        assert_eq!(untracked[0].id, 1399000);
    }

    #[test]
    fn parse_staging_projects_unescapes_a_name_exactly_once() {
        // The name arrives raw from `tag_attr` and is unescaped
        // once here: `&amp;amp;` reads as `&amp;`, never `&`.
        let body = "<staging_projects><staging_project name=\"A &amp;amp; B\" state=\"acceptable\"><staged_requests count=\"0\"/><untracked_requests count=\"0\"/><obsolete_requests count=\"0\"/></staging_project></staging_projects>";
        let projects = parse_staging_projects(body).unwrap();
        assert_eq!(projects.len(), 1);
        assert_eq!(projects[0].name, "A &amp; B");
    }

    #[test]
    fn parse_staging_projects_empty_collection_is_an_empty_list() {
        assert_eq!(
            parse_staging_projects("<staging_projects/>").unwrap(),
            Vec::new()
        );
        assert_eq!(
            parse_staging_projects("<staging_projects></staging_projects>").unwrap(),
            Vec::new()
        );
    }

    #[test]
    fn parse_staging_projects_single_document_reads_one_project() {
        let body = "<staging_project name=\"openSUSE:Factory:Staging:A\" state=\"acceptable\"><staged_requests count=\"0\"/><untracked_requests count=\"0\"/><obsolete_requests count=\"0\"/></staging_project>";
        let projects = parse_staging_projects(body).unwrap();
        assert_eq!(projects.len(), 1);
        assert_eq!(projects[0].name, "openSUSE:Factory:Staging:A");
        assert_eq!(projects[0].state.as_deref(), Some("acceptable"));
        assert!(projects[0].staged_requests.as_ref().unwrap().is_empty());
    }

    #[test]
    fn parse_staging_projects_lists_absent_when_not_asked_are_none() {
        let body = "<staging_projects><staging_project name=\"openSUSE:Factory:Staging:A\" state=\"acceptable\"/></staging_projects>";
        let projects = parse_staging_projects(body).unwrap();
        assert_eq!(projects.len(), 1);
        assert_eq!(projects[0].staged_requests, None);
        assert_eq!(projects[0].untracked_requests, None);
        assert_eq!(projects[0].obsolete_requests, None);
    }

    #[test]
    fn parse_staging_projects_malformed_request_numbers_fail_the_parse() {
        let bad_id = "<staging_projects><staging_project name=\"openSUSE:Factory:Staging:A\"><staged_requests count=\"1\"><request id=\"abc\" type=\"submit\" creator=\"alice\" state=\"new\"/></staged_requests><untracked_requests count=\"0\"/><obsolete_requests count=\"0\"/></staging_project></staging_projects>";
        assert!(parse_staging_projects(bad_id).is_none());
        let bad_superseded = "<staging_projects><staging_project name=\"openSUSE:Factory:Staging:A\"><staged_requests count=\"1\"><request id=\"7\" type=\"submit\" creator=\"alice\" state=\"new\" superseded_by=\"abc\"/></staged_requests><untracked_requests count=\"0\"/><obsolete_requests count=\"0\"/></staging_project></staging_projects>";
        assert!(parse_staging_projects(bad_superseded).is_none());
    }

    #[test]
    fn parse_staging_projects_rejects_a_foreign_document() {
        assert!(parse_staging_projects("<collection matches=\"0\"/>").is_none());
        // The collection envelope is checked whole: trailing junk,
        // an unclosed root, and a longer root name are not a list.
        assert!(parse_staging_projects("<staging_projects/>junk").is_none());
        assert!(parse_staging_projects("<staging_projects>").is_none());
        assert!(parse_staging_projects("<staging_projectsX/>").is_none());
        assert!(parse_staging_projects("").is_none());
        assert!(
            parse_staging_projects("<staging_projects><staging_project/></staging_projects>")
                .is_none()
        );
    }

    #[test]
    fn parse_staging_projects_request_missing_required_attributes_fails_the_parse() {
        for missing in ["id", "type", "creator", "state"] {
            let request = match missing {
                "id" => "<request type=\"submit\" creator=\"alice\" state=\"new\"/>",
                "type" => "<request id=\"7\" creator=\"alice\" state=\"new\"/>",
                "creator" => "<request id=\"7\" type=\"submit\" state=\"new\"/>",
                "state" => "<request id=\"7\" type=\"submit\" creator=\"alice\"/>",
                _ => unreachable!("unknown attribute {missing}"),
            };
            let body = format!(
                "<staging_projects><staging_project name=\"openSUSE:Factory:Staging:A\"><staged_requests count=\"1\">{request}</staged_requests><untracked_requests count=\"0\"/><obsolete_requests count=\"0\"/></staging_project></staging_projects>"
            );
            assert!(
                parse_staging_projects(&body).is_none(),
                "request missing {missing} must fail the parse"
            );
        }
    }

    #[test]
    fn parse_staged_request_missing_required_attributes_names_the_attribute() {
        for missing in ["id", "type", "creator", "state"] {
            let element = match missing {
                "id" => "<request type=\"submit\" creator=\"alice\" state=\"new\"/>",
                "type" => "<request id=\"7\" creator=\"alice\" state=\"new\"/>",
                "creator" => "<request id=\"7\" type=\"submit\" state=\"new\"/>",
                "state" => "<request id=\"7\" type=\"submit\" creator=\"alice\"/>",
                _ => unreachable!("unknown attribute {missing}"),
            };
            let err = parse_staged_request(element).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::ServerError);
            assert!(
                err.to_string()
                    .contains(&format!("request is missing {missing}")),
                "{err}"
            );
        }
    }

    #[test]
    fn list_staging_projects_builds_the_url_with_both_sections() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/staging/openSUSE:Factory/staging_projects?requests=1&status=1",
            LIST_BODY,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let projects = client
            .list_staging_projects("openSUSE:Factory", StagingReadOptions::default())
            .unwrap();
        assert_eq!(projects.len(), 2);
        assert_eq!(http.get_calls().len(), 1);
        assert!(http.get_calls()[0].1);
    }

    #[test]
    fn list_staging_projects_without_sections_sends_no_query() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/staging/openSUSE:Factory/staging_projects",
            "<staging_projects/>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let projects = client
            .list_staging_projects(
                "openSUSE:Factory",
                StagingReadOptions {
                    requests: false,
                    status: false,
                },
            )
            .unwrap();
        assert!(projects.is_empty());
    }

    #[test]
    fn staging_project_builds_the_member_url() {
        let body = "<staging_project name=\"openSUSE:Factory:Staging:A\" state=\"acceptable\"><staged_requests count=\"0\"/><untracked_requests count=\"0\"/><obsolete_requests count=\"0\"/></staging_project>";
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/staging/openSUSE:Factory/staging_projects/openSUSE:Factory:Staging:A?requests=1&status=1",
            body,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let project = client
            .staging_project(
                "openSUSE:Factory",
                "openSUSE:Factory:Staging:A",
                StagingReadOptions::default(),
            )
            .unwrap();
        assert_eq!(project.name, "openSUSE:Factory:Staging:A");
    }

    #[test]
    fn list_staging_projects_missing_workflow_is_not_found_not_empty() {
        let http = FakeHttp::new().with_get_error(
            "https://api.opensuse.org/staging/openSUSE:Factory/staging_projects?requests=1&status=1",
            ErrorKind::NotFound,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .list_staging_projects("openSUSE:Factory", StagingReadOptions::default())
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
    }

    #[test]
    fn list_staging_projects_rejects_invalid_names_and_missing_credentials_without_http() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .list_staging_projects("bad/project", StagingReadOptions::default())
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.get_calls().is_empty());
        use crate::auth::Credentials;
        let err = ObsClient::with_credentials(&http, Credentials::None)
            .err()
            .expect("a credential-less client must refuse");
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn parse_staging_projects_reads_status_sections() {
        let body = "<staging_project name=\"openSUSE:Factory:Staging:A\" state=\"testing\"><staged_requests count=\"0\"/><missing_reviews><review request=\"123\" state=\"new\" package=\"vim\" creator=\"alice\" by_group=\"factory-staging\"/></missing_reviews><building_repositories><repo name=\"standard\" arch=\"x86_64\" code=\"building\" state=\"building\" to_build=\"2\" final=\"10\"/></building_repositories><broken_packages><package project=\"openSUSE:Factory:Staging:A\" package=\"vim\" repository=\"standard\" arch=\"x86_64\" state=\"failed\"/></broken_packages><missing_checks><check name=\"openqa\" state=\"pending\" required=\"true\"/></missing_checks><checks><check name=\"installcheck\" required=\"true\"><state>success</state><short_description>install ok</short_description><url>https://example.invalid/report</url></check></checks></staging_project>";
        let projects = parse_staging_projects(body).unwrap();
        let project = &projects[0];
        let reviews = project.missing_reviews.as_ref().unwrap();
        assert_eq!(reviews.len(), 1);
        assert_eq!(reviews[0].package, "vim");
        assert_eq!(reviews[0].request, Some(123));
        assert_eq!(reviews[0].by_group.as_deref(), Some("factory-staging"));
        assert_eq!(reviews[0].state.as_deref(), Some("new"));
        assert_eq!(reviews[0].creator.as_deref(), Some("alice"));
        let repos = project.building_repositories.as_ref().unwrap();
        assert_eq!(repos[0].repository, "standard");
        assert_eq!(repos[0].code.as_deref(), Some("building"));
        assert_eq!(repos[0].final_count, Some(10));
        assert_eq!(repos[0].tobuild_count, Some(2));
        let broken = project.broken_packages.as_ref().unwrap();
        assert_eq!(broken[0].package, "vim");
        assert_eq!(broken[0].state, "failed");
        let missing = project.missing_checks.as_ref().unwrap();
        assert_eq!(missing[0].name, "openqa");
        assert_eq!(missing[0].state.as_deref(), Some("pending"));
        assert_eq!(missing[0].required, Some(true));
        let checks = project.checks.as_ref().unwrap();
        assert_eq!(checks[0].state.as_deref(), Some("success"));
        assert_eq!(checks[0].required, Some(true));
        assert_eq!(checks[0].short_description.as_deref(), Some("install ok"));
        assert_eq!(
            checks[0].url.as_deref(),
            Some("https://example.invalid/report")
        );
    }

    #[test]
    fn parse_staging_projects_status_sections_absent_are_none_and_malformed_fail() {
        let projects = parse_staging_projects(LIST_BODY).unwrap();
        assert_eq!(projects[0].missing_reviews, None);
        assert_eq!(projects[0].broken_packages, None);
        assert_eq!(projects[0].checks, None);
        for section in [
            "<missing_reviews><review package=\"vim\"/></missing_reviews>",
            "<missing_reviews><review request=\"1\" by_user=\"alice\"/></missing_reviews>",
            "<building_repositories><repo name=\"standard\" state=\"building\"/></building_repositories>",
            "<missing_reviews><review package=\"vim\" by_user=\"\"/></missing_reviews>",
            "<checks><check name=\"openqa\" required=\"yes\"/></checks>",
            "<checks><check name=\"openqa\" state=\"pending\"><state>success</state></check></checks>",
            "<broken_packages><package package=\"vim\" state=\"failed\"/></broken_packages>",
            "<checks><check><state>success</state></check></checks>",
        ] {
            let body = format!(
                "<staging_project name=\"openSUSE:Factory:Staging:A\">{section}</staging_project>"
            );
            assert!(
                parse_staging_projects(&body).is_none(),
                "malformed section must fail: {section}"
            );
        }
    }

    #[test]
    fn excluded_requests_reads_rows_and_rejects_foreign_documents() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/staging/openSUSE:Factory/excluded_requests",
            "<excluded_requests><request id=\"123\" package=\"vim\" description=\"waiting on upstream\"/><request id=\"124\"/></excluded_requests>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let excluded = client.excluded_requests("openSUSE:Factory").unwrap();
        assert_eq!(excluded.len(), 2);
        assert_eq!(excluded[0].id, 123);
        assert_eq!(
            excluded[0].description.as_deref(),
            Some("waiting on upstream")
        );
        assert_eq!(excluded[0].package.as_deref(), Some("vim"));
        assert_eq!(excluded[1].package, None);
        assert_eq!(excluded[1].description, None);
        assert!(parse_excluded_requests("<collection/>").is_none());
        assert!(
            parse_excluded_requests("<excluded_requests><request/></excluded_requests>").is_none()
        );
        assert_eq!(
            parse_excluded_requests("<excluded_requests/>").unwrap(),
            Vec::new()
        );
    }

    #[test]
    fn staging_mutations_post_the_typed_documents_and_dry_run_posts_nothing() {
        use crate::obs::DryRun;
        let base = "https://api.opensuse.org/staging/openSUSE:Factory";
        let http = FakeHttp::new()
            .with_get(
                &format!("{base}/staging_projects/openSUSE:Factory:Staging:A?requests=1"),
                "<staging_project name=\"openSUSE:Factory:Staging:A\"><staged_requests count=\"1\"><request id=\"123\" type=\"submit\" creator=\"alice\" state=\"new\" package=\"vim\"/></staged_requests><untracked_requests count=\"0\"/><obsolete_requests count=\"0\"/></staging_project>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory:Staging:A/_meta",
                "<project name=\"openSUSE:Factory:Staging:A\"><title>Staging A</title><description>staging</description></project>",
            )
            .with_post(&format!("{base}/excluded_requests"), "<status code=\"ok\"/>")
            .with_delete(&format!("{base}/excluded_requests"), "<status code=\"ok\"/>")
            .with_post(
                &format!(
                    "{base}/staging_projects/openSUSE:Factory:Staging:A/staged_requests?remove_exclusion=1"
                ),
                "<status code=\"ok\"/>",
            )
            .with_delete(
                &format!("{base}/staging_projects/openSUSE:Factory:Staging:A/staged_requests"),
                "<status code=\"ok\"/>",
            )
            .with_post(
                &format!("{base}/staging_projects/openSUSE:Factory:Staging:A/accept"),
                "<status code=\"ok\"/>",
            )
            .with_post(&format!("{base}/staging_projects"), "<status code=\"ok\"/>");
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let live = DryRun::new(false);
        client
            .exclude_request("openSUSE:Factory", 123, "waiting <upstream>", &live)
            .unwrap();
        client
            .unexclude_request("openSUSE:Factory", 123, &live)
            .unwrap();
        client
            .stage_request(
                "openSUSE:Factory",
                "openSUSE:Factory:Staging:A",
                123,
                true,
                &live,
            )
            .unwrap();
        client
            .unstage_request("openSUSE:Factory", "openSUSE:Factory:Staging:A", 123, &live)
            .unwrap();
        client
            .accept_staging_project(
                "openSUSE:Factory",
                "openSUSE:Factory:Staging:A",
                false,
                &live,
            )
            .unwrap();
        client
            .register_staging_project("openSUSE:Factory", "openSUSE:Factory:Staging:A", &live)
            .unwrap();
        let posts = http.post_calls();
        assert_eq!(posts.len(), 4);
        assert!(
            posts[0]
                .1
                .contains("description=\"waiting &lt;upstream&gt;\""),
            "exclusion description must be escaped: {}",
            posts[0].1
        );
        assert_eq!(posts[1].1, "<requests><request id=\"123\"/></requests>");
        assert_eq!(
            posts[3].1,
            "<workflow><staging_project>openSUSE:Factory:Staging:A</staging_project></workflow>"
        );
        let deletes = http.delete_xml_calls();
        assert_eq!(deletes.len(), 2);
        assert_eq!(
            deletes[0].1,
            "<excluded_requests><request id=\"123\"/></excluded_requests>"
        );
        assert_eq!(deletes[1].1, "<requests><request id=\"123\"/></requests>");
        // Dry-run validates and plans, sends nothing.
        let dry = DryRun::new(true);
        client
            .stage_request(
                "openSUSE:Factory",
                "openSUSE:Factory:Staging:A",
                124,
                false,
                &dry,
            )
            .unwrap();
        assert_eq!(http.post_calls().len(), 4);
        assert!(
            dry.plan()
                .iter()
                .any(|line| line.contains("stage request 124"))
        );
        // The accept is queued server-side, so the recorded
        // plan says queue, not a landed accept.
        client
            .accept_staging_project(
                "openSUSE:Factory",
                "openSUSE:Factory:Staging:A",
                false,
                &dry,
            )
            .unwrap();
        assert_eq!(http.post_calls().len(), 4);
        assert!(
            dry.plan().iter().any(|line| line.contains(
                "queue the accept of staging openSUSE:Factory:Staging:A into openSUSE:Factory"
            )),
            "dry-run plan must say the accept is queued: {:?}",
            dry.plan()
        );
    }

    #[test]
    fn staging_mutations_refuse_invalid_input_and_unexpected_bodies() {
        use crate::obs::DryRun;
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/staging/openSUSE:Factory/staging_projects/openSUSE:Factory:Staging:A/accept?force=1",
            "<status code=\"error\"/>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let live = DryRun::new(false);
        for err in [
            client.exclude_request("openSUSE:Factory", 0, "reason", &live),
            client.exclude_request("openSUSE:Factory", 1, "  ", &live),
            client.stage_request("bad/project", "openSUSE:Factory:Staging:A", 1, false, &live),
            client.unstage_request("openSUSE:Factory", "bad/name", 1, &live),
        ] {
            assert_eq!(err.unwrap_err().kind(), ErrorKind::InvalidInput);
        }
        assert!(http.post_calls().is_empty());
        assert!(http.delete_xml_calls().is_empty());
        let err = client
            .accept_staging_project(
                "openSUSE:Factory",
                "openSUSE:Factory:Staging:A",
                true,
                &live,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn unstage_refuses_a_request_staged_elsewhere_and_register_refuses_a_missing_project() {
        use crate::obs::DryRun;
        let base = "https://api.opensuse.org/staging/openSUSE:Factory";
        // Staging A holds request 999, not 123: unstaging 123
        // from A must refuse before the DELETE, because the
        // server would remove 123 from wherever it is staged.
        let http = FakeHttp::new()
            .with_get(
                &format!("{base}/staging_projects/openSUSE:Factory:Staging:A?requests=1"),
                "<staging_project name=\"openSUSE:Factory:Staging:A\"><staged_requests count=\"1\"><request id=\"999\" type=\"submit\" creator=\"alice\" state=\"new\"/></staged_requests><untracked_requests count=\"0\"/><obsolete_requests count=\"0\"/></staging_project>",
            )
            .with_get_error(
                "https://api.opensuse.org/source/openSUSE:Factory:Staging:Z/_meta",
                ErrorKind::NotFound,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        for dry_run in [DryRun::new(false), DryRun::new(true)] {
            let err = client
                .unstage_request(
                    "openSUSE:Factory",
                    "openSUSE:Factory:Staging:A",
                    123,
                    &dry_run,
                )
                .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::NotFound);
            assert!(err.to_string().contains("not staged in"), "{err}");
            // Registering a missing project refuses before the
            // POST that would create it, dry-run included.
            let err = client
                .register_staging_project(
                    "openSUSE:Factory",
                    "openSUSE:Factory:Staging:Z",
                    &dry_run,
                )
                .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::NotFound);
            assert!(err.to_string().contains("does not exist"), "{err}");
        }
        assert!(http.delete_xml_calls().is_empty());
        assert!(http.post_calls().is_empty());
    }
    fn lock_http() -> FakeHttp {
        FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory:Staging/_meta",
                "<project name=\"openSUSE:Factory:Staging\"><title>Staging</title><description>staging</description></project>",
            )
            .with_get(
                "https://api.opensuse.org/attribute/openSUSE/LockedBy/_meta",
                "<attribute name=\"LockedBy\" namespace=\"openSUSE\"/>",
            )
    }

    fn lock_target() -> StagingLockTarget {
        StagingLockTarget {
            project: "openSUSE:Factory:Staging".to_string(),
            namespace: "openSUSE".to_string(),
        }
    }

    #[test]
    fn staging_lock_reads_the_recorded_holder_and_absent_is_none() {
        let url =
            "https://api.opensuse.org/source/openSUSE:Factory:Staging/_attribute/openSUSE:LockedBy";
        let http = lock_http().with_get(
            url,
            "<attributes><attribute namespace=\"openSUSE\" name=\"LockedBy\"><value>alice#hold: release freeze@2027-01-01T08:00:00.123456</value></attribute></attributes>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let lock = client.staging_lock(&lock_target()).unwrap().unwrap();
        assert_eq!(lock.user, "alice");
        assert_eq!(lock.reason, "hold: release freeze");
        assert_eq!(lock.timestamp, "2027-01-01T08:00:00.123456");
        // A cleared lock carries an empty value; a defined
        // attribute type with no value assigned answers 200
        // with an empty wrapper. Both read as no lock.
        for http in [
            lock_http().with_get(
                url,
                "<attributes><attribute namespace=\"openSUSE\" name=\"LockedBy\"><value/></attribute></attributes>",
            ),
            lock_http().with_get(url, "<attributes/>"),
            lock_http().with_get(url, "<attributes>\n</attributes>"),
            lock_http().with_get(
                url,
                "<attributes>\n  <attribute namespace=\"openSUSE\" name=\"LockedBy\">\n    <value/>\n  </attribute>\n</attributes>",
            ),
        ] {
            let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
            assert_eq!(client.staging_lock(&lock_target()).unwrap(), None);
        }
    }

    #[test]
    fn staging_lock_unparsable_or_foreign_documents_fail_closed() {
        let url =
            "https://api.opensuse.org/source/openSUSE:Factory:Staging/_attribute/openSUSE:LockedBy";
        for body in [
            "<attributes><attribute namespace=\"openSUSE\" name=\"LockedBy\"><value>not a signature</value></attribute></attributes>",
            "<attributes><attribute namespace=\"openSUSE\" name=\"LockedBy\"><value>alice#select@2027-13-01T08:00:00.123456</value></attribute></attributes>",
            "<attributes><attribute namespace=\"OBS\" name=\"LockedBy\"><value>alice#select@2027-01-01T08:00:00.123456</value></attribute></attributes>",
            "<attributes><attribute namespace=\"openSUSE\" name=\"Other\"><value>alice#select@2027-01-01T08:00:00.123456</value></attribute></attributes>",
            "<attributes><attribute namespace=\"openSUSE\" name=\"LockedBy\"><value>alice#select@2027-01-01T08:00:00.123456</value><value>bob#select@2027-01-01T08:00:00.123456</value></attribute></attributes>",
            "<collection/>",
            "<attributes>junk</attributes>",
            "<attributes><unexpected/><attribute namespace=\"openSUSE\" name=\"LockedBy\"><value/></attribute></attributes>",
            "<attributes><attribute namespace=\"openSUSE\" name=\"LockedBy\"><value/></attribute><unexpected/></attributes>",
            "<attributes>junk<attribute namespace=\"openSUSE\" name=\"LockedBy\"><value/></attribute></attributes>",
            "<attributes><unexpected><attribute namespace=\"openSUSE\" name=\"LockedBy\"><value/></attribute></unexpected></attributes>",
            "<attributes><attribute namespace=\"openSUSE\" name=\"LockedBy\"><unexpected/><value/></attribute></attributes>",
            "<attributes><attribute namespace=\"openSUSE\" name=\"LockedBy\">junk<value/></attribute></attributes>",
            "<attributes><!--x--><attribute namespace=\"openSUSE\" name=\"LockedBy\"><value/></attribute></attributes>",
            "<attributes><?pi x?><attribute namespace=\"openSUSE\" name=\"LockedBy\"><value/></attribute></attributes>",
            "<attributes><![CDATA[x]]><attribute namespace=\"openSUSE\" name=\"LockedBy\"><value/></attribute></attributes>",
            "<attributes><attribute namespace=\"openSUSE\" name=\"LockedBy\"><!--x--><value/></attribute></attributes>",
            "<attributes><attribute namespace=\"openSUSE\" name=\"LockedBy\"><value>alice#select@2027-01-01T08:00:00.123456</value></attribute><attribute namespace=\"openSUSE\" name=\"LockedBy\"><value>bob#select@2027-01-01T08:00:00.123456</value></attribute></attributes>",
        ] {
            let http = lock_http().with_get(url, body);
            let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
            let err = client.staging_lock(&lock_target()).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::ServerError, "{body}");
        }
    }

    #[test]
    fn staging_lock_set_and_clear_post_the_typed_document_and_dry_run_posts_nothing() {
        use crate::obs::DryRun;
        let url = "https://api.opensuse.org/source/openSUSE:Factory:Staging/_attribute";
        let http = lock_http().with_post(url, "<status code=\"ok\"/>");
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let lock = StagingLock {
            user: "alice".to_string(),
            reason: "hold: a <b> & c".to_string(),
            timestamp: "2027-01-01T08:00:00.123456".to_string(),
        };
        let live = DryRun::new(false);
        client
            .set_staging_lock(&lock_target(), &lock, &live)
            .unwrap();
        client.clear_staging_lock(&lock_target(), &live).unwrap();
        let posts = http.post_calls();
        assert_eq!(posts.len(), 2);
        assert_eq!(
            posts[0].1,
            "<attributes><attribute namespace=\"openSUSE\" name=\"LockedBy\"><value>alice#hold: a &lt;b&gt; &amp; c@2027-01-01T08:00:00.123456</value></attribute></attributes>"
        );
        assert_eq!(
            posts[1].1,
            "<attributes><attribute namespace=\"openSUSE\" name=\"LockedBy\"><value></value></attribute></attributes>"
        );
        let dry = DryRun::new(true);
        client
            .set_staging_lock(&lock_target(), &lock, &dry)
            .unwrap();
        client.clear_staging_lock(&lock_target(), &dry).unwrap();
        assert_eq!(http.post_calls().len(), 2);
        assert!(
            dry.plan()
                .iter()
                .any(|line| line.contains("take the staging lock on openSUSE:Factory:Staging"))
        );
        assert!(
            dry.plan()
                .iter()
                .any(|line| line.contains("clear the staging lock on openSUSE:Factory:Staging"))
        );
    }

    #[test]
    fn staging_lock_refuses_invalid_input_before_any_write() {
        use crate::obs::DryRun;
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let live = DryRun::new(false);
        let good = StagingLock {
            user: "alice".to_string(),
            reason: "select".to_string(),
            timestamp: "2027-01-01T08:00:00.123456".to_string(),
        };
        for lock in [
            StagingLock {
                user: "al@ice".to_string(),
                ..good.clone()
            },
            StagingLock {
                reason: "se#lect".to_string(),
                ..good.clone()
            },
            StagingLock {
                reason: "  ".to_string(),
                ..good.clone()
            },
            StagingLock {
                timestamp: "2027-01-01 08:00:00".to_string(),
                ..good.clone()
            },
            StagingLock {
                timestamp: "2027-01-01T24:00:00.123456".to_string(),
                ..good.clone()
            },
            StagingLock {
                timestamp: "2027-+1-01T08:00:00.000000".to_string(),
                ..good.clone()
            },
        ] {
            let err = client
                .set_staging_lock(&lock_target(), &lock, &live)
                .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidInput);
        }
        for target in [
            StagingLockTarget {
                project: "bad/project".to_string(),
                namespace: "openSUSE".to_string(),
            },
            StagingLockTarget {
                project: "openSUSE:Factory:Staging".to_string(),
                namespace: "open:SUSE".to_string(),
            },
        ] {
            assert_eq!(
                client
                    .clear_staging_lock(&target, &live)
                    .unwrap_err()
                    .kind(),
                ErrorKind::InvalidInput
            );
            assert_eq!(
                client.staging_lock(&target).unwrap_err().kind(),
                ErrorKind::InvalidInput
            );
        }
        assert!(http.post_calls().is_empty());
    }
    #[test]
    fn staging_lock_typo_target_refuses_instead_of_reading_unlocked() {
        use crate::obs::DryRun;
        // A missing lock project and an undefined lock attribute
        // type both 404 like a cleared lock; both refuse.
        let http = FakeHttp::new().with_get_error(
            "https://api.opensuse.org/source/openSUSE:Factory:Staging/_meta",
            ErrorKind::NotFound,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client.staging_lock(&lock_target()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
        assert!(err.to_string().contains("does not exist"), "{err}");
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory:Staging/_meta",
                "<project name=\"openSUSE:Factory:Staging\"><title>Staging</title><description>staging</description></project>",
            )
            .with_get_error(
                "https://api.opensuse.org/attribute/openSUSE/LockedBy/_meta",
                ErrorKind::NotFound,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .clear_staging_lock(&lock_target(), &DryRun::new(true))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
        assert!(err.to_string().contains("is not defined"), "{err}");
        assert!(http.post_calls().is_empty());
        // A 404 on the lock read itself, after both preflight
        // reads succeeded, is a failed lookup (the project or
        // attribute type vanished under us), never an
        // unlocked reading.
        let http = lock_http().with_get_error(
            "https://api.opensuse.org/source/openSUSE:Factory:Staging/_attribute/openSUSE:LockedBy",
            ErrorKind::NotFound,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client.staging_lock(&lock_target()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
    }

    #[test]
    fn staging_lock_signature_judges_calendar_login_and_long_reasons() {
        // Real calendar dates only, leap years included.
        for timestamp in [
            "2027-02-31T08:00:00.123456",
            "2027-02-29T08:00:00.123456",
            "0000-01-01T08:00:00.123456",
            "2027-04-31T08:00:00.123456",
            // Signed numeric fields: the staging tools'
            // strptime rejects them, so they never round-trip.
            "2027-+1-01T08:00:00.000000",
            "+027-01-01T08:00:00.123456",
            "2027-01-01T+8:00:00.123456",
        ] {
            assert!(
                parse_staging_lock_signature(&format!("alice#select@{timestamp}")).is_none(),
                "{timestamp}"
            );
        }
        assert!(parse_staging_lock_signature("alice#select@2028-02-29T08:00:00.123456").is_some());
        // Server-valid logins round-trip; `#` never does.
        assert!(
            parse_staging_lock_signature("al ice$^#select@2027-01-01T08:00:00.123456").is_some()
        );
        assert!(parse_staging_lock_signature("a#select@2027-01-01T08:00:00.123456").is_none());
        // A long hold message is recorded, not refused.
        let reason = format!("hold: {}", "x".repeat(1000));
        let lock =
            parse_staging_lock_signature(&format!("alice#{reason}@2027-01-01T08:00:00.123456"))
                .unwrap();
        assert_eq!(lock.reason, reason);
    }
    fn frozen_link(project: &str, package: &str) -> FrozenLink {
        FrozenLink {
            project: project.to_string(),
            package: package.to_string(),
            srcmd5: "0123456789abcdef0123456789abcdef".to_string(),
            vrev: Some("3".to_string()),
        }
    }

    #[test]
    fn set_frozen_links_puts_the_grouped_document() {
        let url = "https://api.opensuse.org/source/openSUSE:Factory:Staging:A/_project/_frozenlinks?meta=1";
        let http = FakeHttp::new().with_put(url, "<status code=\"ok\"/>");
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let links = vec![
            frozen_link("openSUSE:Factory", "gcc"),
            frozen_link("openSUSE:Factory:Staging:adi:1", "binutils"),
            FrozenLink {
                vrev: None,
                ..frozen_link("openSUSE:Factory", "glibc")
            },
        ];
        client
            .set_frozen_links("openSUSE:Factory:Staging:A", &links, &DryRun::new(false))
            .unwrap();
        let calls = http.put_calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, url);
        assert_eq!(
            calls[0].1.as_str(),
            "<frozenlinks><frozenlink project=\"openSUSE:Factory\"><package name=\"gcc\" srcmd5=\"0123456789abcdef0123456789abcdef\" vrev=\"3\"/><package name=\"glibc\" srcmd5=\"0123456789abcdef0123456789abcdef\"/></frozenlink><frozenlink project=\"openSUSE:Factory:Staging:adi:1\"><package name=\"binutils\" srcmd5=\"0123456789abcdef0123456789abcdef\" vrev=\"3\"/></frozenlink></frozenlinks>"
        );
        // Dry-run records the plan and puts nothing.
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        client
            .set_frozen_links("openSUSE:Factory:Staging:A", &links, &DryRun::new(true))
            .unwrap();
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn set_frozen_links_refuses_empty_duplicate_and_malformed_sets() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        for links in [
            Vec::new(),
            vec![
                frozen_link("openSUSE:Factory", "gcc"),
                frozen_link("openSUSE:Factory", "gcc"),
            ],
            vec![FrozenLink {
                srcmd5: "42".to_string(),
                ..frozen_link("openSUSE:Factory", "gcc")
            }],
            vec![FrozenLink {
                vrev: Some("x".to_string()),
                ..frozen_link("openSUSE:Factory", "gcc")
            }],
        ] {
            let err = client
                .set_frozen_links("openSUSE:Factory:Staging:A", &links, &DryRun::new(false))
                .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidInput, "{err}");
        }
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn set_staging_required_checks_posts_per_check_and_arch() {
        let meta = "<project name=\"openSUSE:Factory:Staging:adi:12\"><title/><description/><repository name=\"standard\"><arch>x86_64</arch><arch>aarch64</arch></repository><repository name=\"images\"><arch>x86_64</arch></repository></project>";
        let mut http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/openSUSE:Factory:Staging:adi:12/_meta",
            meta,
        );
        for arch in ["x86_64", "aarch64"] {
            http = http.with_post(
                &format!(
                    "https://api.opensuse.org/status_reports/built_repositories/openSUSE:Factory:Staging:adi:12/standard/{arch}/required_checks"
                ),
                "<status code=\"ok\"/>",
            );
        }
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        client
            .set_staging_required_checks(
                "openSUSE:Factory:Staging:adi:12",
                "standard",
                &["openqa".to_string(), "repo-checker".to_string()],
                &DryRun::new(false),
            )
            .unwrap();
        let calls = http.post_calls();
        assert_eq!(calls.len(), 4);
        assert_eq!(
            calls[0].1,
            "<required_checks><name>openqa</name></required_checks>"
        );
        assert!(
            calls[0].0.ends_with("/x86_64/required_checks"),
            "{}",
            calls[0].0
        );
        assert!(
            calls[1].0.ends_with("/aarch64/required_checks"),
            "{}",
            calls[1].0
        );
        assert_eq!(
            calls[2].1,
            "<required_checks><name>repo-checker</name></required_checks>"
        );
        // A repository the meta does not carry refuses by
        // name, before any post; dry-run still reads meta.
        let err = client
            .set_staging_required_checks(
                "openSUSE:Factory:Staging:adi:12",
                "missing",
                &["openqa".to_string()],
                &DryRun::new(true),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
        assert!(err.to_string().contains("missing"), "{err}");
        assert_eq!(http.post_calls().len(), 4);
    }
}
