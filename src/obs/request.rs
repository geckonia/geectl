use super::ActionShape;
use super::ActionTarget;
use super::DeletePackageOptions;
use super::DeleteProjectOptions;
use super::DevelGuardBypass;
use super::DevelSource;
use super::DryRun;
use super::FACTORY_PROJECT;
use super::MaintenanceIncidentPayload;
use super::ObsClient;
use super::RevisionSpec;
use super::SourceUpdate;
use super::SrFiling;
use super::SrPayload;
use super::branch::clean_result_name;
use super::common::map_maintenance_permission_denied;
use super::common::status_data;
use super::parse_created_request;
use super::parse_request_ids;
use super::parse_request_ids_for_action;
use super::parse_request_ids_with_creators;
use super::parse_search_matches;
use super::parse_status_ok;
use super::parse_submit_request_ids;
use super::parse_submit_request_ids_for_forward_hop;
use super::payload::{
    ForwardLine, NoRecordedDevel, change_devel_remediation, git_devel_remediation, shell_quote,
    validate_description_lengths, validate_forwarded_description_lengths,
};
use super::remote::is_lowercase_md5;
use super::remote::is_md5;
use super::remote::parse_linkinfo;
use super::strip_xml_comments;
use super::tag_has_duplicate_attr;
use super::valid_entity_refs;
use super::{
    expanded_files, expanded_files_certainly_differ, expanded_files_match, expanded_files_uncertain,
};
use crate::auth::OBS_BEARER_USERNAME_GUIDANCE;
use crate::branch_marker::parse_branch_marker;
use crate::debug::strip_terminal_controls;
use crate::error::ErrorKind;
use crate::error::GeectlError;
use crate::obs_name::{valid_obs_login, valid_obs_name};
use crate::plan::truncate_plan_text;
use crate::text::has_visible_content;
use crate::url::build_url;
use crate::validators::{Finding, ValidatorRegistry};
use crate::xml::XmlChild;
use crate::xml::XmlChildren;
use crate::xml::find_attr_raw;
use crate::xml::scan_tag;
use crate::xml::skip_xml_prolog;
use crate::xml::xml_attr_names;
use crate::xml::xml_element_span;
use crate::xml::xml_escape;
use crate::xml::xml_root_element;
use crate::xml::xml_unescape;
use std::collections::HashSet;
use std::fmt;

/// Validate an OBS request id: a non-empty run of ASCII digits that
/// reads as a positive number. Returns the canonical number, so
/// `old != new` is a numeric comparison (a leading-zero spelling of
/// the same id still counts as the same request). The API only checks
/// the id is a positive number (`check_supersede_state`); the shape
/// check here keeps a malformed id from ever reaching a URL.
pub(crate) fn validate_request_id(id: &str) -> Result<u64, GeectlError> {
    validate_positive_id(id, "OBS request id")
}

/// Validate a positive numeric id under its own label, so the
/// refusal names the value that was wrong: a bad comment action
/// id is not a bad request id.
fn validate_positive_id(id: &str, label: &str) -> Result<u64, GeectlError> {
    if id.is_empty() || !id.chars().all(|c| c.is_ascii_digit()) {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!("invalid {label}: {id:?}"),
        ));
    }
    let number = id.parse::<u64>().map_err(|_| {
        GeectlError::new(ErrorKind::InvalidInput, format!("invalid {label}: {id:?}"))
    })?;
    if number == 0 {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!("invalid {label}: {id:?}"),
        ));
    }
    Ok(number)
}

/// Validate a comment's body before any read or post: an empty or blank body
/// says nothing — the shared body check for the OBS and Gitea comment paths.
pub(crate) fn validate_comment_body(body: &str) -> Result<(), GeectlError> {
    if body.trim().is_empty() {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            "a comment with no text says nothing; refusing an empty comment",
        ));
    }
    Ok(())
}

/// Validate a comment's body and parent before any read or post:
/// the parent is a comment id, so the same positive-number shape
/// as a request id applies. The body check is [`validate_comment_body`].
/// Returns the parsed parent, for the re-read match to compare against.
pub(crate) fn validate_comment_body_and_parent(
    body: &str,
    parent_id: Option<&str>,
) -> Result<Option<u64>, GeectlError> {
    let parent = match parent_id {
        Some(parent) => Some(validate_request_id(parent)?),
        None => None,
    };
    validate_comment_body(body)?;
    Ok(parent)
}

/// Validate a supersede pair: both ids well-formed and positive,
/// and the two different. The CLI validates before its dry-run
/// branch, so a malformed pair fails there instead of planning
/// success and failing only live.
pub(crate) fn validate_supersede_ids(
    old_id: &str,
    new_id: &str,
) -> Result<(u64, u64), GeectlError> {
    let old = validate_request_id(old_id)?;
    let new = validate_request_id(new_id)?;
    if old == new {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!("cannot supersede submit request {old_id} with itself"),
        ));
    }
    Ok((old, new))
}

/// The state name a changestate accepts for `state`: `new`, `review`,
/// `accepted`, `declined`, or `revoked`. `superseded` is refused:
/// superseding needs a replacement id, and
/// [`ObsClient::supersede_request`] is the path that carries it.
/// `deleted` is refused as well: deleting a request is an admin-only
/// server operation, and [`ObsClient::wipe_request`] is the guarded
/// path that carries it.
/// One source of truth for [`ObsClient::change_state`] and
/// [`ObsClient::try_change_state`], so both refuse an unusable target
/// before any read or POST.
fn change_state_target_name(state: RequestState) -> Result<&'static str, GeectlError> {
    match state {
        RequestState::New
        | RequestState::Review
        | RequestState::Accepted
        | RequestState::Declined
        | RequestState::Revoked => Ok(state.as_str()),
        RequestState::Superseded => Err(GeectlError::new(
            ErrorKind::InvalidInput,
            "superseding a submit request needs a replacement id; use supersede_request",
        )),
        RequestState::Deleted => Err(GeectlError::new(
            ErrorKind::InvalidInput,
            "deleting a submit request needs the guarded wipe path; use wipe_request with explicit confirmation, or revoke it instead",
        )),
    }
}

/// A single XML element found by scanning: its tag name, the raw
/// attribute text between the tag name and the closing `>` (without a
/// trailing `/` for a self-closing tag), and its inner XML (empty for
/// a self-closing tag). Borrowed from the document being parsed.
struct Element<'a> {
    pub(crate) name: &'a str,
    attrs: &'a str,
    inner: &'a str,
}

/// Split `xml` — the inner XML of one parent element — into its
/// top-level child elements, in document order. Text between elements
/// must be whitespace only: a request document never carries bare text
/// under a parent, so anything else is a shape change and the split
/// fails. The shared child walk scans each element whole (a `>`
/// inside a quoted attribute value does not end its tag, a nested
/// element of the same name does not end it early), and a missing
/// close tag fails the whole document rather than yielding a partial
/// element list. Comments and processing instructions are not
/// elements a request carries, so they fail the split too.
fn child_elements(xml: &str) -> Option<Vec<Element<'_>>> {
    let mut elements = Vec::new();
    for child in XmlChildren::new(xml) {
        match child {
            Ok(XmlChild::Text { text, .. }) if text.trim().is_empty() => {}
            Ok(XmlChild::Element {
                start,
                name,
                tag_end,
                close_start,
                self_closing,
                ..
            }) => {
                let attrs = &xml[start + 1 + name.len()..tag_end - 1];
                let (attrs, inner) = if self_closing {
                    (attrs.trim_end().strip_suffix('/').unwrap_or(attrs), "")
                } else {
                    (attrs, &xml[tag_end..close_start])
                };
                let attrs = attrs.trim_end();
                // A duplicate or malformed attribute refuses:
                // the element's values are never read
                // first-wins.
                if tag_has_duplicate_attr(attrs) {
                    return None;
                }
                elements.push(Element { name, attrs, inner });
            }
            _ => return None,
        }
    }
    Some(elements)
}

/// The value of the `name` attribute in an opening tag's attribute
/// text, in either quote style, order-tolerant, read through the
/// shared attribute scan, unescaped once: a creator rendered
/// `home&#58;alice` is the login `home:alice`, and storing the raw
/// spelling would double-escape it on the round-trip. A bare `&`
/// or an unknown entity is malformed XML, not a server rendering,
/// and reads as absent — every required-attribute caller then
/// fails the document. None when the attribute is absent,
/// unterminated, or entity-malformed.
fn attr_value(attrs: &str, name: &str) -> Option<String> {
    let raw = find_attr_raw(attrs, name)?;
    valid_entity_refs(raw).then(|| xml_unescape(raw))
}

/// An optional attribute value with a blank spelling normalised
/// to absent: `rev=""` and `rev=" "` name no revision, like a
/// missing `rev`.
fn attr_value_opt(attrs: &str, name: &str) -> Option<String> {
    attr_value(attrs, name).filter(|value| !value.trim().is_empty())
}

/// A present-but-blank optional value as absent, for the values
/// whose presence is judged before the blank normalisation (a
/// `repository` on an action that carries one, a source `rev`).
fn blank_to_none(value: Option<String>) -> Option<String> {
    value.filter(|value| !value.trim().is_empty())
}

/// Escape a value for an XML attribute: the five specials, plus
/// tab and newline as character references. A literal tab or
/// newline in an attribute value normalises to a space in a
/// real XML parser, so the reference spelling is the one that
/// round-trips through the server; a carriage return already
/// escapes as a reference in [`xml_escape`].
fn xml_attr_escape(value: &str) -> String {
    xml_escape(value)
        .replace('\t', "&#9;")
        .replace('\n', "&#10;")
}

/// An id as the server renders it: canonical decimal digits, no
/// sign, padding, or leading zero, and positive. A `042` or `+42`
/// spelling is not a server rendering of an id.
fn canonical_id(value: &str) -> Option<u64> {
    canonical_count(value).filter(|id| *id > 0)
}

/// The text of a leaf element's inner XML, unescaped. The inner XML
/// must be pure text: any `<` in it means the element carries markup
/// the model does not expect, and the leaf fails. An empty element
/// reads as the empty string.
fn leaf_text(inner: &str) -> Option<String> {
    if inner.contains('<') || !valid_entity_refs(inner) {
        return None;
    }
    Some(xml_unescape(inner))
}

/// The state a submit request is in. The values are exactly the
/// server's `VALID_REQUEST_STATES` (`BsRequest`): a request the
/// library reads can be in any of them, including `deleted`, which
/// only an admin can produce — the library never sends it (see
/// `ObsClient::change_state`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestState {
    /// Freshly filed; nobody has acted on it yet.
    New,
    /// Under review; reviewers have been asked.
    Review,
    /// Accepted; the change landed.
    Accepted,
    /// Declined; the change was refused.
    Declined,
    /// Revoked by its creator; withdrawn.
    Revoked,
    /// Superseded by a newer request.
    Superseded,
    /// Deleted by an admin.
    Deleted,
}

impl RequestState {
    /// The server's spelling of this state, as it appears in
    /// `<state name="…">` and in `newstate=` query values.
    pub fn as_str(&self) -> &'static str {
        match self {
            RequestState::New => "new",
            RequestState::Review => "review",
            RequestState::Accepted => "accepted",
            RequestState::Declined => "declined",
            RequestState::Revoked => "revoked",
            RequestState::Superseded => "superseded",
            RequestState::Deleted => "deleted",
        }
    }

    /// The states in which a request is still open: filed and
    /// awaiting a decision. The single home for the open rule —
    /// the `matches!` spellings, the search-default vecs, and the
    /// XPath strings all read from here, so a new open state lands
    /// in every spelling at once.
    pub const OPEN_STATES: &'static [RequestState] = &[RequestState::New, RequestState::Review];

    /// Whether this state is open: the request is filed and
    /// awaiting a decision (`new` or `review`).
    pub fn is_open(&self) -> bool {
        Self::OPEN_STATES.contains(self)
    }

    /// Whether this state is final: the request is closed for good
    /// (superseded, accepted, revoked, or deleted). Declined is
    /// neither open nor final: a declined request is decided, but
    /// the already-closed skip names only the four states above,
    /// so a declined request is still superseded rather than
    /// skipped.
    pub fn is_final(&self) -> bool {
        matches!(
            self,
            RequestState::Superseded
                | RequestState::Accepted
                | RequestState::Revoked
                | RequestState::Deleted
        )
    }

    /// The XPath `match` fragment selecting requests in `states` —
    /// `(state/@name='new' or state/@name='review')` for the open
    /// states. Built from the enum spellings, so a new state
    /// reaches every search string with the enum instead of a
    /// copied literal.
    pub fn states_xpath(states: &[RequestState]) -> String {
        let parts: Vec<String> = states
            .iter()
            .map(|state| format!("state/@name='{}'", state.as_str()))
            .collect();
        format!("({})", parts.join(" or "))
    }

    /// The states a default request search lists: the open states
    /// plus declined — a declined request is decided, not open,
    /// but still listed, so a default search sees it.
    pub fn open_or_declined_states() -> Vec<RequestState> {
        let mut states = Self::OPEN_STATES.to_vec();
        states.push(RequestState::Declined);
        states
    }

    /// Parse a state name the server sent. None for anything else:
    /// an unknown state is a server shape change, not a state the
    /// library can act on.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "new" => Some(RequestState::New),
            "review" => Some(RequestState::Review),
            "accepted" => Some(RequestState::Accepted),
            "declined" => Some(RequestState::Declined),
            "revoked" => Some(RequestState::Revoked),
            "superseded" => Some(RequestState::Superseded),
            "deleted" => Some(RequestState::Deleted),
            _ => None,
        }
    }
}

/// The state of one review on a request. The values are exactly the
/// server's `VALID_REVIEW_STATES` (`Review`) — a review's own states,
/// not the request's: `obsoleted` is set when the reviewer is removed
/// and never appears on a request, and a request's `review` and
/// `revoked` never appear on a review.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReviewState {
    /// Asked for; nobody has acted on it yet.
    New,
    /// Accepted by the reviewer.
    Accepted,
    /// Declined by the reviewer.
    Declined,
    /// Superseded by a newer review of the same target.
    Superseded,
    /// The reviewer was removed, so the review no longer applies.
    Obsoleted,
}

impl ReviewState {
    /// The server's spelling of this state, as it appears in
    /// `<review state="…">`.
    pub fn as_str(&self) -> &'static str {
        match self {
            ReviewState::New => "new",
            ReviewState::Accepted => "accepted",
            ReviewState::Declined => "declined",
            ReviewState::Superseded => "superseded",
            ReviewState::Obsoleted => "obsoleted",
        }
    }

    /// Parse a review state name the server sent. None for anything
    /// else: an unknown state is a server shape change, not a state
    /// the library can act on.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "new" => Some(ReviewState::New),
            "accepted" => Some(ReviewState::Accepted),
            "declined" => Some(ReviewState::Declined),
            "superseded" => Some(ReviewState::Superseded),
            "obsoleted" => Some(ReviewState::Obsoleted),
            _ => None,
        }
    }
}

/// Whether a request's pinned source still matches its source's
/// current files: the verdict `request show` reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestStalenessVerdict {
    /// The pinned revision is the source's current revision, or
    /// its files match the current files.
    Fresh,
    /// The source changed after the pinned revision.
    Stale,
    /// Nothing was checked: the request is closed, or it carries
    /// no submit, maintenance, or release action — the actions
    /// whose pinned source is judged. A change_devel action
    /// carries a source but is not judged, so a change-devel-only
    /// request reads `not_checked` too.
    NotChecked,
    /// A lookup failed, so freshness is unknown: never read as
    /// fresh.
    Unknown,
}

impl RequestStalenessVerdict {
    /// The verdict's spelling in the JSON payload.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Fresh => "fresh",
            Self::Stale => "stale",
            Self::NotChecked => "not_checked",
            Self::Unknown => "unknown",
        }
    }
}

/// One judged action's staleness — a submit, maintenance, or
/// release action: the pinned revision
/// against the source's current revision, and the refile command
/// when the source moved on and a refile path exists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionStaleness {
    /// The project the change comes from.
    pub source_project: String,
    /// The package in the source project, when the action names
    /// one: a maintenance or release action over a whole project
    /// names none.
    pub source_package: Option<String>,
    /// The revision the request pins, when it pins one.
    pub pinned_rev: Option<String>,
    /// The source's current revision number, when it was read.
    pub current_rev: Option<String>,
    /// The source's current srcmd5, when it was read.
    pub current_srcmd5: Option<String>,
    /// This action's verdict.
    pub verdict: RequestStalenessVerdict,
    /// Why this action is not fresh, when it is not: the lookup
    /// that failed, or why no refile command is given.
    pub reason: Option<String>,
    /// The command that refiles this action's source over the
    /// request (`geectl request refile ...` for a submit,
    /// `geectl request refile-maintenance-incident ...` for a
    /// maintenance incident), when the action is stale and one
    /// command reproduces the whole request.
    pub refile: Option<String>,
}

/// A request's staleness: the overall verdict plus one entry per
/// submit, maintenance, or release action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestStaleness {
    /// The overall verdict: stale when any action is stale,
    /// unknown when any action is unknown and none is stale.
    pub verdict: RequestStalenessVerdict,
    /// One entry per submit, maintenance, or release action, in
    /// request order.
    pub actions: Vec<ActionStaleness>,
    /// Why nothing was checked, when the verdict is `not_checked`.
    pub reason: Option<String>,
}

/// A refile over a devel project would also forward other
/// people's commits there, and filing to openSUSE:Factory needs
/// the source to be the recorded devel project and package. The
/// target package defaults to the source package when the action
/// names none. Cleanup follows the action's actual options, not
/// the source project spelling: `cleanup` deletes the source on
/// accept (the refile default), `update` — or no sourceupdate at
/// all, which keeps the source — carries `--without-cleanup`.
/// Options one refile filing cannot express (`noupdate`,
/// `updatelink`, `makeoriginolder`) withhold the command: a
/// superseding refile would silently drop them.
/// A submit action's accept options, as one value: what a refile
/// must reproduce (or withhold its command over).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SubmitOptions {
    pub(crate) sourceupdate: Option<SourceUpdate>,
    pub(crate) updatelink: bool,
    pub(crate) makeoriginolder: bool,
}

pub(crate) fn refile_command(
    request_id: u64,
    source_project: &str,
    source_package: &str,
    target_project: Option<&str>,
    target_package: Option<&str>,
    options: SubmitOptions,
) -> Option<String> {
    if !source_project.starts_with("home:") {
        return None;
    }
    let target_project = target_project?;
    if target_project == FACTORY_PROJECT {
        return None;
    }
    if options.updatelink || options.makeoriginolder {
        return None;
    }
    let without_cleanup = match options.sourceupdate {
        Some(SourceUpdate::Cleanup) => "",
        Some(SourceUpdate::Update) | None => " --without-cleanup",
        Some(SourceUpdate::NoUpdate) => return None,
    };
    let target_package = target_package.unwrap_or(source_package);
    Some(format!(
        "geectl request refile --source-project {} --source-package {} --target-project {} --target-package {} --description MSG --changes-entry MSG --supersede {request_id}{without_cleanup} --live",
        shell_quote(source_project),
        shell_quote(source_package),
        shell_quote(target_project),
        shell_quote(target_package),
    ))
}

/// Why no refile command is given for a stale action.
fn refile_unavailable_reason(
    source_project: &str,
    target_project: Option<&str>,
    options: SubmitOptions,
) -> String {
    if !source_project.starts_with("home:") {
        "source is not a home: branch; a refile would also forward other people's commits there"
            .to_string()
    } else if target_project == Some(FACTORY_PROJECT) {
        "the refile has no path: filing to openSUSE:Factory needs the source to be the recorded devel project and package"
            .to_string()
    } else if target_project.is_none() {
        "the submit action names no target project".to_string()
    } else if options.updatelink
        || options.makeoriginolder
        || options.sourceupdate == Some(SourceUpdate::NoUpdate)
    {
        "the submit action carries options one `geectl request refile` filing cannot reproduce: only source cleanup vs update is expressible (--without-cleanup)"
            .to_string()
    } else {
        // `refile_command` returns `None` exactly for the cases
        // above, and this function is only called when it returned
        // `None`: a home: source with a non-Factory target and
        // reproducible options always has a refile command.
        unreachable!("home: source with a non-Factory target has a refile path")
    }
}

/// The `geectl request refile-maintenance-incident` command that
/// refiles a maintenance incident over `request_id`: one
/// `--source-package` per incident action, `--release-project`
/// when the incident names its release project explicitly (so the
/// superseding filing keeps that destination instead of leaving
/// selection to the server), `--with-cleanup` only when the
/// incident deletes its source branch on accept, and a `MSG`
/// description placeholder, like the submit refile command.
pub(crate) fn refile_maintenance_incident_command(
    request_id: u64,
    source_project: &str,
    source_packages: &[String],
    target_project: &str,
    release_project: Option<&str>,
    with_cleanup: bool,
) -> String {
    let packages = source_packages
        .iter()
        .map(|package| format!(" --source-package {}", shell_quote(package)))
        .collect::<String>();
    let release = match release_project {
        Some(project) => format!(" --release-project {}", shell_quote(project)),
        None => String::new(),
    };
    let cleanup = if with_cleanup { " --with-cleanup" } else { "" };
    format!(
        "geectl request refile-maintenance-incident --source-project {}{packages} --target-project {}{release} --description MSG{cleanup} --supersede {request_id} --live",
        shell_quote(source_project),
        shell_quote(target_project),
    )
}

/// What a stale action offers instead of a fresh verdict: the
/// refile command that reproduces the whole request, or why no
/// single command does.
enum StaleRefiling {
    Command(String),
    Unavailable(String),
}

/// The refile a stale `action` of `request` offers. A refile
/// supersedes the whole request, so a command is given only when
/// it reproduces every action: a submit refile files one pair, a
/// maintenance-incident refile files one action per named package
/// from one source to one target with one cleanup choice. A
/// maintenance-release or release action has no refile at all:
/// the server refuses a second open release for the target, so
/// the reason names the decline-and-file-again path.
fn stale_refiling(request: &Request, action: &RequestAction) -> StaleRefiling {
    match action {
        RequestAction::Submit {
            source_project,
            source_package,
            target_project,
            target_package,
            sourceupdate,
            updatelink,
            makeoriginolder,
            ..
        } => {
            if request.actions.len() != 1 {
                return StaleRefiling::Unavailable(
                    "request carries other actions; `geectl request refile` supersedes the whole request with one submit pair and would drop them"
                        .to_string(),
                );
            }
            let options = SubmitOptions {
                sourceupdate: *sourceupdate,
                updatelink: *updatelink,
                makeoriginolder: *makeoriginolder,
            };
            match refile_command(
                request.id,
                source_project,
                source_package,
                target_project.as_deref(),
                target_package.as_deref(),
                options,
            ) {
                Some(command) => StaleRefiling::Command(command),
                None => StaleRefiling::Unavailable(refile_unavailable_reason(
                    source_project,
                    target_project.as_deref(),
                    options,
                )),
            }
        }
        RequestAction::MaintenanceIncident { .. } => {
            let mut incidents = Vec::new();
            for other in &request.actions {
                match other {
                    RequestAction::MaintenanceIncident {
                        source_project,
                        source_package,
                        target_project,
                        target_package,
                        target_release_project,
                        sourceupdate,
                        makeoriginolder,
                        ..
                    } => incidents.push((
                        source_project,
                        source_package,
                        target_project,
                        target_package,
                        target_release_project,
                        *sourceupdate,
                        *makeoriginolder,
                    )),
                    _ => {
                        return StaleRefiling::Unavailable(
                            "request carries other actions; `geectl request refile-maintenance-incident` supersedes the whole request and would drop them"
                                .to_string(),
                        );
                    }
                }
            }
            let (source_project, _, target_project, _, release_project, _, _) = incidents[0];
            if incidents.iter().any(|(source, _, target, _, _, _, _)| {
                *source != source_project || *target != target_project
            }) {
                return StaleRefiling::Unavailable(
                    "maintenance incident actions name different source or target projects; one `geectl request refile-maintenance-incident` filing carries one source and one target"
                        .to_string(),
                );
            }
            if incidents
                .iter()
                .any(|(_, _, _, _, release, _, _)| *release != release_project)
            {
                return StaleRefiling::Unavailable(
                    "maintenance incident actions name different release projects; one `geectl request refile-maintenance-incident` filing carries one --release-project choice"
                        .to_string(),
                );
            }
            if incidents
                .iter()
                .any(|(_, _, _, target_package, _, _, _)| target_package.is_some())
            {
                return StaleRefiling::Unavailable(
                    "a maintenance incident action names a target package; `geectl request refile-maintenance-incident` cannot preserve it"
                        .to_string(),
                );
            }
            if incidents.iter().any(|(_, _, _, _, _, sourceupdate, older)| {
                *older
                    || !matches!(sourceupdate, None | Some(SourceUpdate::Cleanup))
            }) {
                return StaleRefiling::Unavailable(
                    "a maintenance incident action carries options one `geectl request refile-maintenance-incident` filing cannot reproduce: only source cleanup is expressible (--with-cleanup)"
                        .to_string(),
                );
            }
            let with_cleanup = incidents[0].5 == Some(SourceUpdate::Cleanup);
            if incidents
                .iter()
                .any(|(_, _, _, _, _, sourceupdate, _)| {
                    (*sourceupdate == Some(SourceUpdate::Cleanup)) != with_cleanup
                })
            {
                return StaleRefiling::Unavailable(
                    "maintenance incident actions disagree on source cleanup; one `geectl request refile-maintenance-incident` filing carries one --with-cleanup choice"
                        .to_string(),
                );
            }
            let mut packages: Vec<String> = Vec::new();
            for (_, package, _, _, _, _, _) in &incidents {
                let Some(package) = package else {
                    return StaleRefiling::Unavailable(
                        "a maintenance incident action names no source package; `geectl request refile-maintenance-incident` files one action per named package"
                            .to_string(),
                    );
                };
                if packages.contains(package) {
                    return StaleRefiling::Unavailable(format!(
                        "maintenance incident actions name source package {package:?} twice; one `geectl request refile-maintenance-incident` filing refuses a duplicate package"
                    ));
                }
                packages.push(package.clone());
            }
            if with_cleanup && !source_project.starts_with("home:") {
                return StaleRefiling::Unavailable(
                    "the incident deletes its source branch on accept, but --with-cleanup applies to home projects only; no refile command reproduces it"
                        .to_string(),
                );
            }
            StaleRefiling::Command(refile_maintenance_incident_command(
                request.id,
                source_project,
                &packages,
                target_project,
                release_project.as_deref(),
                with_cleanup,
            ))
        }
        RequestAction::MaintenanceRelease { .. } => StaleRefiling::Unavailable(
            "no refile path for a maintenance_release action: decline it (`geectl request decline`) and file again (`geectl request file-maintenance-release`)"
                .to_string(),
        ),
        RequestAction::Release { .. } => StaleRefiling::Unavailable(
            "no refile path for a release action: decline it (`geectl request decline`) and file again (`geectl request file-release`)"
                .to_string(),
        ),
        _ => StaleRefiling::Unavailable(format!(
            "no refile path for a {} action",
            action.type_name()
        )),
    }
}

/// One request an [`ObsClient::approve_new_requests`] run
/// matched: whether its accept landed, and the refusal when it
/// did not. In dry-run `accepted` is false and `error` is `None`:
/// the request would be accepted, and nothing was posted. An
/// uncertain accept stops the run with an error instead of
/// returning an outcome, so a returned refusal is definite.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApproveNewOutcome {
    /// The request id.
    pub id: u64,
    /// Whether the accept landed. False in dry-run and on a
    /// refused accept.
    pub accepted: bool,
    /// The refusal, when the accept was attempted and refused.
    pub error: Option<String>,
    /// Whether the accept may have landed although its outcome
    /// could not be confirmed. Returned outcomes carry `false`:
    /// uncertainty stops the run on the error instead.
    pub may_have_applied: bool,
}

/// One source package a request checkout writes: the source
/// project and package of a submit or maintenance-release action,
/// at the revision the action pins when it pins one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestCheckoutSource {
    /// The project the change comes from.
    pub source_project: String,
    /// The package in the source project.
    pub source_package: String,
    /// The source revision the action pins, when it pins one.
    pub source_rev: Option<String>,
}

/// The source packages checking out `request` writes: one per
/// submit action, and one per maintenance-release action naming a
/// package, in action order. The same source named twice at the
/// same revision checks out once; the same source at two
/// revisions refuses, since one directory cannot hold both. A
/// request with no checkoutable action refuses: there is no
/// source package to write.
pub fn request_checkout_sources(
    request: &Request,
) -> Result<Vec<RequestCheckoutSource>, GeectlError> {
    let mut sources: Vec<RequestCheckoutSource> = Vec::new();
    for action in &request.actions {
        let source = match action {
            RequestAction::Submit {
                source_project,
                source_package,
                source_rev,
                ..
            } => Some(RequestCheckoutSource {
                source_project: source_project.clone(),
                source_package: source_package.clone(),
                source_rev: source_rev.clone(),
            }),
            RequestAction::MaintenanceRelease {
                source_project,
                source_package: Some(source_package),
                source_rev,
                ..
            } => Some(RequestCheckoutSource {
                source_project: source_project.clone(),
                source_package: source_package.clone(),
                source_rev: source_rev.clone(),
            }),
            _ => None,
        };
        let Some(source) = source else { continue };
        if let Some(existing) = sources.iter().find(|held| {
            held.source_project == source.source_project
                && held.source_package == source.source_package
        }) {
            if existing.source_rev != source.source_rev {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!(
                        "submit request {} names {}/{} at two revisions; one checkout cannot hold both",
                        request.id, source.source_project, source.source_package
                    ),
                ));
            }
            continue;
        }
        sources.push(source);
    }
    if sources.is_empty() {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!(
                "submit request {} has no submit or maintenance-release action naming a source package; nothing to check out",
                request.id
            ),
        ));
    }
    Ok(sources)
}

/// A request's priority. The values are exactly the server's
/// `VALID_REQUEST_PRIORITIES` (`BsRequest`): anything else is refused
/// by the server at creation, so a priority the parser does not
/// recognise is a shape change, not a priority. The server omits the
/// `<priority>` element for the default `moderate` on its own output;
/// the serializer renders the model as given, so a `Moderate` it was
/// told about is written out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestPriority {
    /// Below the default; handled when there is time.
    Low,
    /// The default; the server omits this value from its output.
    Moderate,
    /// Above the default; handled soon.
    Important,
    /// The highest; handled first.
    Critical,
}

impl RequestPriority {
    /// The server's spelling of this priority.
    pub fn as_str(&self) -> &'static str {
        match self {
            RequestPriority::Low => "low",
            RequestPriority::Moderate => "moderate",
            RequestPriority::Important => "important",
            RequestPriority::Critical => "critical",
        }
    }

    /// Parse a priority the server sent. None for anything else.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "low" => Some(RequestPriority::Low),
            "moderate" => Some(RequestPriority::Moderate),
            "important" => Some(RequestPriority::Important),
            "critical" => Some(RequestPriority::Critical),
            _ => None,
        }
    }
}

/// The `<acceptinfo>` of a submit action: the revision the request
/// was accepted at, when it was accepted. Only present on a request
/// that has been accepted; a request that is still open carries none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcceptInfo {
    /// The accepted source revision number.
    pub rev: String,
    /// The accepted source md5.
    pub srcmd5: String,
    /// The origin project, when the accepted revision came from
    /// elsewhere (a forwarded request).
    pub oproject: Option<String>,
    /// The origin package, when the accepted revision came from
    /// elsewhere.
    pub opackage: Option<String>,
    /// The origin source md5, when the accepted revision came from
    /// elsewhere.
    pub osrcmd5: Option<String>,
    /// The expanded source md5 at accept time.
    pub xsrcmd5: Option<String>,
    /// The origin expanded source md5, when the accepted revision
    /// came from elsewhere.
    pub oxsrcmd5: Option<String>,
}

/// One action of a submit request: what the request does. The
/// variants are the action types the server renders
/// (`BsRequestAction`): a document carrying an action type the
/// library does not know is refused at parse time, so a new server
/// action type surfaces as an error instead of silently dropping the
/// action that carries the change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RequestAction {
    /// Submit a package's changes from a source to a target. The
    /// target is optional: a submit action the server returns can
    /// carry no `<target>` element at all.
    Submit {
        /// The project the change comes from.
        source_project: String,
        /// The package in the source project.
        source_package: String,
        /// The source revision, when the request pins one.
        source_rev: Option<String>,
        /// The project the change goes to, when the action names one.
        target_project: Option<String>,
        /// The package in the target project, when the action names
        /// one.
        target_package: Option<String>,
        /// What happens to the source branch on accept, when the
        /// request sets it.
        sourceupdate: Option<SourceUpdate>,
        /// Whether the request updates the devel-project link on
        /// accept.
        updatelink: bool,
        /// Whether the request makes the origin older on accept.
        makeoriginolder: bool,
        /// The accept revision, when the request was accepted.
        acceptinfo: Option<AcceptInfo>,
    },
    /// Delete a project or a package.
    Delete {
        /// The project to delete.
        target_project: String,
        /// The package to delete; absent when the whole project goes.
        target_package: Option<String>,
        /// The repository to delete, when the request names one.
        target_repository: Option<String>,
    },
    /// Grant a person or a group a role on a project or a package.
    AddRole {
        /// The project the role is granted on.
        target_project: String,
        /// The package the role is granted on; absent for a
        /// project-level grant.
        target_package: Option<String>,
        /// The person and the role granted, when the action names one.
        person: Option<(String, String)>,
        /// The group and the role granted, when the action names one.
        group: Option<(String, String)>,
    },
    /// Set the bugowner of a project or a package.
    SetBugowner {
        /// The project the bugowner is set on.
        target_project: String,
        /// The package the bugowner is set on; absent for a
        /// project-level setting.
        target_package: Option<String>,
        /// The person set as bugowner, when the action names one.
        person_name: Option<String>,
        /// The group set as bugowner, when the action names one.
        group_name: Option<String>,
    },
    /// Change the devel project of a package.
    ChangeDevel {
        /// The project holding the new devel package.
        source_project: String,
        /// The new devel package.
        source_package: String,
        /// The project holding the package whose devel changes.
        target_project: String,
        /// The package whose devel changes.
        target_package: String,
    },
    /// Create a maintenance incident from a source package.
    MaintenanceIncident {
        /// The project the incident comes from.
        source_project: String,
        /// The package the incident is built from, when the action
        /// names one: an incident over a whole project names no
        /// package.
        source_package: Option<String>,
        /// The source revision, when the request pins one.
        source_rev: Option<String>,
        /// The maintenance project the incident goes to.
        target_project: String,
        /// The package in the target project, when the action names
        /// one.
        target_package: Option<String>,
        /// The repository in the target project, when the action
        /// names one (`repository` on the target).
        target_repository: Option<String>,
        /// The release project the update releases into, when the
        /// action names one explicitly (`releaseproject` on the
        /// target): the destination the server would otherwise
        /// resolve from the maintenance project.
        target_release_project: Option<String>,
        /// What happens to the source branch on accept, when the
        /// request sets it.
        sourceupdate: Option<SourceUpdate>,
        /// Whether the request makes the origin older on accept.
        makeoriginolder: bool,
        /// The accept revision, when the request was accepted.
        acceptinfo: Option<AcceptInfo>,
    },
    /// Release a maintenance incident to the maintenance project.
    MaintenanceRelease {
        /// The project the release comes from.
        source_project: String,
        /// The package the release is built from, when the action
        /// names one: a release over a whole project names no
        /// package.
        source_package: Option<String>,
        /// The source revision, when the request pins one.
        source_rev: Option<String>,
        /// The project the release goes to.
        target_project: String,
        /// The package in the target project, when the action names
        /// one.
        target_package: Option<String>,
        /// The repository in the target project, when the action
        /// names one (`repository` on the target): a filed release
        /// names the repository it releases into.
        target_repository: Option<String>,
        /// The release project the update releases into, when the
        /// action names one explicitly (`releaseproject` on the
        /// target).
        target_release_project: Option<String>,
        /// What happens to the source branch on accept, when the
        /// request sets it.
        sourceupdate: Option<SourceUpdate>,
        /// Whether the request makes the origin older on accept.
        makeoriginolder: bool,
        /// The accept revision, when the request was accepted.
        acceptinfo: Option<AcceptInfo>,
    },
    /// Release a package to another project.
    Release {
        /// The project the release comes from.
        source_project: String,
        /// The package being released, when the action names one:
        /// a release over a whole project names no package.
        source_package: Option<String>,
        /// The source revision, when the request pins one.
        source_rev: Option<String>,
        /// The project the release goes to.
        target_project: String,
        /// The package in the target project, when the action names
        /// one.
        target_package: Option<String>,
        /// The repository in the target project, when the action
        /// names one (`repository` on the target): a filed release
        /// names the repository it releases into.
        target_repository: Option<String>,
        /// The release project the update releases into, when the
        /// action names one explicitly (`releaseproject` on the
        /// target).
        target_release_project: Option<String>,
        /// What happens to the source branch on accept, when the
        /// request sets it.
        sourceupdate: Option<SourceUpdate>,
        /// Whether the request makes the origin older on accept.
        makeoriginolder: bool,
        /// The accept revision, when the request was accepted.
        acceptinfo: Option<AcceptInfo>,
    },
}

impl RequestAction {
    /// The server's spelling of this action's type, as it appears in
    /// `<action type="…">`.
    pub fn type_name(&self) -> &'static str {
        match self {
            RequestAction::Submit { .. } => "submit",
            RequestAction::Delete { .. } => "delete",
            RequestAction::AddRole { .. } => "add_role",
            RequestAction::SetBugowner { .. } => "set_bugowner",
            RequestAction::ChangeDevel { .. } => "change_devel",
            RequestAction::MaintenanceIncident { .. } => "maintenance_incident",
            RequestAction::MaintenanceRelease { .. } => "maintenance_release",
            RequestAction::Release { .. } => "release",
        }
    }
}

/// One side of a per-action source diff: the package the diff was
/// computed against (`old`, the action's target at diff time) or
/// from (`new`, the action's source), with the revision and the
/// srcmd5 the server diffed. The `old` srcmd5 is the exact target
/// revision the diff binds to: a consumer acting on the diff pins
/// it, so a target that moved after the diff was computed is a
/// different change, never silently the reviewed one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestActionDiffEndpoint {
    /// The project on this side of the diff.
    pub project: String,
    /// The package on this side of the diff.
    pub package: String,
    /// The revision the server diffed, as rendered.
    pub rev: String,
    /// The srcmd5 of the revision the server diffed.
    pub srcmd5: String,
}

/// One file side of a per-action diff entry: the file's name, md5,
/// and size on that side. An added file has no `old` side and a
/// deleted file no `new` side.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestActionDiffFileSide {
    /// The file name.
    pub name: String,
    /// The file's md5 on this side.
    pub md5: String,
    /// The file's size in bytes on this side.
    pub size: u64,
}

/// One file entry of a per-action source diff: how the file
/// changed (`state`, as the server spells it — `changed`, `added`,
/// `deleted`, …), both sides when they exist, and the unified diff
/// text the server rendered for the file (empty for a binary or
/// unchanged-content entry).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestActionDiffFile {
    /// The change state, as the server spells it.
    pub state: String,
    /// The target-side file, when it existed before.
    pub old: Option<RequestActionDiffFileSide>,
    /// The source-side file, when it exists after.
    pub new: Option<RequestActionDiffFileSide>,
    /// The diff line count the server reports for `diff_text`.
    pub diff_lines: u64,
    /// How many of `diff_lines` the server actually rendered,
    /// when it renders a `shown` count on a truncated diff.
    /// Absent reads as fully shown: the rendered text is the
    /// whole diff. The counts are the server's own and are
    /// not cross-checked against `diff_text` (only
    /// `shown <= lines` is enforced): a count understating
    /// the text reads as truncated, never as complete.
    pub diff_shown: Option<u64>,
    /// The unified diff text for this file, unescaped.
    pub diff_text: String,
}

/// One issue a per-action source diff names (from the changelog
/// entries the diff carries), as the server renders it. Carried
/// typed so a consumer never re-parses the diff XML for them; the
/// queue's own CVE judgement stays the consumer's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestActionDiffIssue {
    /// The issue state, as the server spells it.
    pub state: String,
    /// The tracker naming the issue.
    pub tracker: String,
    /// The issue name on the tracker.
    pub name: String,
    /// The rendered label.
    pub label: String,
    /// The issue URL, as rendered.
    pub url: String,
}

/// The typed per-action source diff the server injects into a
/// request document read with `cmd=diff&view=xml` (the
/// `<sourcediff>` element): the endpoints it diffed — `old` is the
/// action's target at its exact diffed revision, `new` the
/// action's source — the per-file entries, and the issues the
/// diff names. One entry per action, aligned with
/// [`Request::actions`] in [`Request::action_diffs`]; an action
/// the server renders no diff for (a role or bugowner action, or
/// any action in a plain `show_request` read) carries `None`
/// there, never a fabricated empty diff.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestActionDiff {
    /// The server's diff key for this action.
    pub key: String,
    /// The target side the diff was computed against, when the
    /// server renders one (absent for a brand-new package).
    pub old: Option<RequestActionDiffEndpoint>,
    /// The source side the diff was computed from, when the
    /// server renders one (absent for a deletion).
    pub new: Option<RequestActionDiffEndpoint>,
    /// The per-file diff entries, in server order.
    pub files: Vec<RequestActionDiffFile>,
    /// The issues the diff names, in server order.
    pub issues: Vec<RequestActionDiffIssue>,
}

/// The `<state>` element of a request: the state it is in now, who
/// put it there, and when. The `comment` is the message left with the
/// last state change; it is empty when the change carried none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestStateInfo {
    /// The state the request is in.
    pub name: RequestState,
    /// Who made the last state change.
    pub who: String,
    /// When the last state change happened.
    pub when: String,
    /// When the request was created. The server always sends this;
    /// older documents may not carry it.
    pub created: Option<String>,
    /// The request this one was superseded by, when it was superseded.
    pub superseded_by: Option<u64>,
    /// Who approved the request, when it carries an approval.
    pub approver: Option<String>,
    /// The message left with the last state change; empty when none.
    pub comment: String,
}

/// One `<review>` on a request: a review asked of a user, a group, a
/// project, or a package. The `comment` is the reason the review was
/// asked for, or the message left with it. The `history` is what
/// happened to the review since it was asked — accepted, declined,
/// assigned, reopened, obsoleted — one entry per change, in order;
/// a review nobody has acted on yet has none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestReview {
    /// The review's state.
    pub state: ReviewState,
    /// When the review was asked for or last changed.
    pub when: Option<String>,
    /// Who asked for or last changed the review.
    pub who: Option<String>,
    /// The user the review is asked of, when it names one.
    pub by_user: Option<String>,
    /// The group the review is asked of, when it names one.
    pub by_group: Option<String>,
    /// The project the review is asked of, when it names one.
    pub by_project: Option<String>,
    /// The package the review is asked of, when it names one.
    pub by_package: Option<String>,
    /// The reason for the review; empty when none was given.
    pub comment: String,
    /// What happened to the review since it was asked, in order.
    pub history: Vec<RequestHistory>,
}

/// One `<history>` entry of a request: a state change, who made it
/// and when, and what it was. The first entry is always the creation
/// (`description` "Request created", `comment` the request's
/// description); the rest are the state changes in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestHistory {
    /// Who made the change.
    pub who: String,
    /// When the change happened.
    pub when: String,
    /// What the change was; empty when the entry carries none.
    pub description: String,
    /// The message left with the change; empty when none.
    pub comment: String,
}

/// A submit request as the server renders it: its id and creator,
/// what it does, the state it is in, its reviews and history, and its
/// message. Read with `ObsClient::show_request`; a document the
/// parser does not recognise in full is refused rather than read
/// partially, so a caller never acts on a half-parsed request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    /// The request number.
    pub id: u64,
    /// Who filed the request.
    pub creator: String,
    /// The request's title, when the document carries one. The server
    /// does not render a title on its own output; older documents may
    /// carry one.
    pub title: Option<String>,
    /// The request's description (its message); empty when none.
    pub description: String,
    /// What the request does, in order.
    pub actions: Vec<RequestAction>,
    /// The typed per-action source diffs, aligned with `actions`
    /// by index: `Some` only where the document carried a
    /// `<sourcediff>` for that action (a `cmd=diff&view=xml`
    /// read — see [`ObsClient::show_request_with_action_diffs`]).
    /// Empty when the document carried no diffs at all (a plain
    /// `show_request` read): empty means "not read", never "no
    /// change", so a consumer that needs the diffs checks the
    /// length against `actions` and fails closed on a mismatch.
    pub action_diffs: Vec<Option<RequestActionDiff>>,
    /// The request's priority, when the document carries one. The
    /// server omits the default `moderate` from its output.
    pub priority: Option<RequestPriority>,
    /// The state the request is in now.
    pub state: RequestStateInfo,
    /// The reviews asked on the request, in order.
    pub reviews: Vec<RequestReview>,
    /// The request's history, in order, starting with its creation.
    /// Only present when the document was fetched with history (see
    /// `ObsClient::show_request`); empty otherwise.
    pub history: Vec<RequestHistory>,
    /// When the request is scheduled to be accepted, when one is set.
    pub accept_at: Option<String>,
}

impl Request {
    /// The actions of the given types, in order. An empty type list
    /// returns every action. A type name that matches no action
    /// simply returns nothing for it — filtering is the caller's
    /// choice, not a parse error.
    pub fn actions_of(&self, types: &[&str]) -> Vec<&RequestAction> {
        if types.is_empty() {
            return self.actions.iter().collect();
        }
        self.actions
            .iter()
            .filter(|action| types.contains(&action.type_name()))
            .collect()
    }

    /// Render this request as the XML the server renders: the same
    /// elements, in the server's order, with the same attribute
    /// order. Empty comments and descriptions are dropped (an empty
    /// `<comment></comment>` reads back as the empty string, so
    /// writing it out would add nothing). The round-trip is
    /// structural — `parse_request(&request.to_xml())` reads back the
    /// same request — not byte-identical to a server document, which
    /// may spell attributes in another order.
    pub fn to_xml(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "<request creator=\"{}\" id=\"{}\">\n",
            xml_attr_escape(&self.creator),
            self.id
        ));
        for (index, action) in self.actions.iter().enumerate() {
            let mut rendered = action_to_xml(action);
            // The sourcediff renders inside its action, before the
            // closing tag, so a diff document round-trips
            // structurally like every other part of the request.
            if let Some(Some(diff)) = self.action_diffs.get(index)
                && let Some(close) = rendered.rfind("</action>")
            {
                rendered.insert_str(close, &sourcediff_to_xml(diff));
            }
            out.push_str(&rendered);
        }
        if let Some(priority) = self.priority {
            out.push_str(&format!("  <priority>{}</priority>\n", priority.as_str()));
        }
        out.push_str(&state_to_xml(&self.state));
        for review in &self.reviews {
            out.push_str(&review_to_xml(review));
        }
        for entry in &self.history {
            out.push_str(&history_to_xml(entry, 2));
        }
        if let Some(accept_at) = &self.accept_at {
            out.push_str(&format!(
                "  <accept_at>{}</accept_at>\n",
                xml_escape(accept_at)
            ));
        }
        if let Some(title) = &self.title {
            out.push_str(&format!("  <title>{}</title>\n", xml_escape(title)));
        }
        if !self.description.is_empty() {
            out.push_str(&format!(
                "  <description>{}</description>\n",
                xml_escape(&self.description)
            ));
        }
        out.push_str("</request>");
        out
    }
}

/// One submit action's forward outcome: where the hop landed, or
/// why it did not happen. `new_id` is the filed request in live
/// mode, None in dry-run (nothing was filed).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ForwardActionResult {
    /// A new submit request filed to the link parent.
    Forwarded {
        /// The forwarded package, as `project/package` in the
        /// original request's target.
        source: String,
        /// The hop target the new request targets.
        target: String,
        /// The new request id.
        new_id: Option<String>,
        /// The source-vs-base validator findings the filing
        /// recorded for this hop: the warnings the forward filed
        /// with. An error finding refuses the filing before the
        /// hop is filed, so a filed hop carries warnings only.
        validator_findings: Vec<Finding>,
        /// The rules the registry could not run for this hop.
        validator_skipped: Vec<String>,
    },
    /// A maintenance incident filed instead: the link parent is a
    /// maintained project, so the submit would be refused.
    Incident {
        /// The forwarded package, as `project/package` in the
        /// original request's target.
        source: String,
        /// The maintenance project the incident targets.
        target: String,
        /// The maintained hop target the incident releases into.
        release_project: String,
        /// The new request id.
        new_id: Option<String>,
        /// The source-vs-base validator findings the filing
        /// recorded for this hop: the warnings the incident
        /// filed with, like [`ForwardActionResult::Forwarded`].
        validator_findings: Vec<Finding>,
        /// The rules the registry could not run for this hop.
        validator_skipped: Vec<String>,
    },
    /// Not forwarded: the action names no target, or neither a
    /// link parent nor a recorded Factory devel names a forward
    /// target.
    Skipped {
        /// The action's package, as `project/package` in the
        /// original request's target (or source, when the action
        /// names no target).
        source: String,
        /// Why the action was not forwarded.
        reason: String,
        /// The change-devel coordinates, when the skip is for a
        /// Factory target that records no devel project.
        no_recorded_devel: Option<NoRecordedDevel>,
    },
}

/// The result of forwarding one request: the original id and one
/// outcome per submit action, in action order. Non-submit actions
/// are ignored, so a request with no submit actions forwards
/// nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForwardResult {
    /// The forwarded request's id.
    pub id: u64,
    /// One outcome per submit action.
    pub actions: Vec<ForwardActionResult>,
    /// The validator findings across every filed hop, in hop
    /// order: the warnings the forward filed with. A skipped
    /// hop files nothing, so it contributes none.
    pub validator_findings: Vec<Finding>,
    /// The rules the registry could not run across every filed
    /// hop, in hop order.
    pub validator_skipped: Vec<String>,
}

/// One step of a branch cleanup: what happened to the home package
/// or to its test project. A step never fails the accept that
/// triggered it: a failure is a `Failed` step, reported with the
/// accept standing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CleanupStep {
    /// Deleted (live), or planned for deletion (dry-run).
    Deleted,
    /// Already gone: the server-side cleanup removed it first, or
    /// a concurrent cleanup did.
    AlreadyGone,
    /// Left in place; the reason says why.
    Skipped { reason: String },
    /// A delete was attempted and failed; the reason names the
    /// failure.
    Failed { reason: String },
}

/// The reason for a skip that says nothing on its own: the source
/// project was never a branch home, so there is nothing to clean up
/// and nothing to report in text. The payload still records it.
pub const NO_BRANCH_MARKER_REASON: &str = "no geectl branch marker in the test project description";

/// The reason a project fork is skipped by branch cleanup: a project
/// fork (`_project`) has no single home package to delete. Shared by
/// the accept-path skip and the `cleanup-forks` payload, like
/// [`NO_BRANCH_MARKER_REASON`], so the wording lives in one place.
pub const PROJECT_FORK_NO_HOME_PACKAGE_REASON: &str =
    "project fork: no single home package to delete";

impl CleanupStep {
    /// Whether this step is reported in text: a delete, an
    /// already-gone, a failure, or a skip with a reason to act on.
    /// A plain no-marker skip is silent in text — most accepts are
    /// not branch accepts, and reporting each one would bury the
    /// accepts that did clean something up. The payload records
    /// every step either way.
    pub fn report_in_text(&self) -> bool {
        match self {
            CleanupStep::Deleted | CleanupStep::AlreadyGone | CleanupStep::Failed { .. } => true,
            CleanupStep::Skipped { reason } => reason != NO_BRANCH_MARKER_REASON,
        }
    }
}

/// One submit action's cleanup: what happened to its home package
/// and its test project.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcceptCleanupOutcome {
    /// The project the change came from.
    pub source_project: String,
    /// The package in the source project.
    pub source_package: String,
    /// What happened to the home package.
    pub package: CleanupStep,
    /// What happened to the test project.
    pub project: CleanupStep,
}

/// The accept-time cleanup of a request: one outcome per distinct
/// submit source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcceptCleanup {
    /// The cleaned-up request's id.
    pub id: u64,
    /// One outcome per distinct submit source, in action order.
    pub outcomes: Vec<AcceptCleanupOutcome>,
}

/// One submit action's resolved hop: the filing coordinates, or
/// the skip with its reason. Resolution reads the target package's
/// directory listing for its `<linkinfo>` and, for a link parent,
/// the maintenance project maintaining it; a package with no link
/// resolves its hop from the Factory package's recorded devel
/// instead; it files nothing.
enum ForwardHop {
    Forward {
        source_project: String,
        source_package: String,
        target_project: String,
        target_package: String,
        /// The maintenance project maintaining the hop target, when
        /// one exists: the hop files an incident instead.
        maintenance: Option<String>,
    },
    Skipped {
        source: String,
        reason: String,
        /// The change-devel coordinates, when the skip is for a
        /// Factory target that records no devel project.
        no_recorded_devel: Option<NoRecordedDevel>,
    },
}

impl ForwardHop {
    /// The hop as `source -> target` (a skip as its source with its
    /// reason), for messages that name hops — the partial-forward
    /// error names only forwardable hops this way; skips are
    /// reported in the result, never as not filed.
    fn label(&self) -> String {
        match self {
            ForwardHop::Forward {
                source_project,
                source_package,
                target_project,
                target_package,
                ..
            } => {
                format!("{source_project}/{source_package} -> {target_project}/{target_package}")
            }
            ForwardHop::Skipped { source, reason, .. } => {
                format!("{source} (skipped: {reason})")
            }
        }
    }
}

/// Parse a `<request>` document into a [`Request`]. The document
/// must be a whole request: an `id` and a `creator` on the root, at
/// least one action, exactly one `<state>`. Anything the parser does
/// not recognise — an unknown action type, an unknown child element,
/// a missing required attribute, a duplicated singleton — fails the
/// whole document (None), never a partial request. An old-style
/// `<request type="submit"><submit>…` document parses to the modern
/// action form, and re-serialises as `<action>`; the `type`
/// attribute on the root is dropped on the way out. The root
/// `type` and the legacy `<submit>` element belong together: a
/// root type beside the modern `<action>` form, or a legacy
/// `<submit>` with no root type, is neither shape and fails.
pub fn parse_request(xml: &str) -> Option<Request> {
    let xml = xml.trim();
    let root = parse_root(xml, "request")?;
    if !attrs_within(&root, &["id", "creator", "type"]) {
        return None;
    }
    // The legacy root `type` is modelled only as `submit`; any
    // other value names a shape this parser does not carry.
    let root_type = attr_value(root.attrs, "type");
    if root_type.as_deref().is_some_and(|value| value != "submit") {
        return None;
    }
    let id = canonical_id(&attr_value(root.attrs, "id")?)?;
    let creator = attr_value(root.attrs, "creator")?;
    if creator.trim().is_empty() {
        return None;
    }
    let mut actions = Vec::new();
    let mut action_diffs: Vec<Option<RequestActionDiff>> = Vec::new();
    let mut has_action_element = false;
    let mut submit_elements = 0usize;
    let mut state: Option<RequestStateInfo> = None;
    let mut reviews = Vec::new();
    let mut history = Vec::new();
    let mut title: Option<String> = None;
    let mut description = String::new();
    let mut seen_description = false;
    let mut priority: Option<RequestPriority> = None;
    let mut accept_at: Option<String> = None;
    for child in child_elements(root.inner)? {
        match child.name {
            "action" => {
                has_action_element = true;
                let (action, diff) = parse_action(&child)?;
                actions.push(action);
                action_diffs.push(diff);
            }
            "submit" => {
                submit_elements += 1;
                actions.push(parse_legacy_submit(&child)?);
                action_diffs.push(None);
            }
            "state" => {
                if state.is_some() {
                    return None;
                }
                state = Some(parse_state(&child)?);
            }
            "review" => reviews.push(parse_review(&child)?),
            "history" => history.push(parse_request_history(&child)?),
            "title" => {
                if !attrs_within(&child, &[]) {
                    return None;
                }
                if title.is_some() {
                    return None;
                }
                // Terminal control characters are stripped from the
                // title: it is submitter text, and the title reaches
                // the terminal through the request render. The
                // description below is NOT stripped here — it
                // round-trips to the server when a request is
                // forwarded, so it is stripped at the render only.
                title = Some(strip_terminal_controls(&leaf_text(child.inner)?));
            }
            "description" => {
                if seen_description || !attrs_within(&child, &[]) {
                    return None;
                }
                seen_description = true;
                description = leaf_text(child.inner)?;
            }
            "priority" => {
                if !attrs_within(&child, &[]) {
                    return None;
                }
                if priority.is_some() {
                    return None;
                }
                priority = Some(RequestPriority::parse(&leaf_text(child.inner)?)?);
            }
            "accept_at" => {
                if !attrs_within(&child, &[]) {
                    return None;
                }
                if accept_at.is_some() {
                    return None;
                }
                accept_at = Some(leaf_text(child.inner)?);
            }
            _ => return None,
        }
    }
    // The legacy form carries exactly one `<submit>` element, no
    // `<action>` at all, and the root `type="submit"` naming it;
    // the modern form carries actions and no root type. A
    // document mixing the two shapes, or carrying only half of
    // the legacy shape, is neither, so it fails rather than
    // guessing which half to keep.
    if has_action_element && submit_elements > 0 {
        return None;
    }
    if (submit_elements > 0) != root_type.is_some() || submit_elements > 1 {
        return None;
    }
    if actions.is_empty() {
        return None;
    }
    Some(Request {
        id,
        creator,
        title,
        description,
        actions,
        // A document with no sourcediff anywhere reads as "diffs
        // not read" (empty), not as one None per action: the two
        // states must stay distinguishable for a consumer that
        // fails closed on unread diffs.
        action_diffs: if action_diffs.iter().all(Option::is_none) {
            Vec::new()
        } else {
            action_diffs
        },
        priority,
        state: state?,
        reviews,
        history,
        accept_at,
    })
}

/// The root element of a document: its attribute text and inner XML.
/// The document must start with `<name` and end with `</name>` (after
/// trimming). A self-closing root reads as an empty document of this
/// shape. A leading XML declaration (`<?xml …?>`) is skipped: the
/// server does not send one on these responses, but a document that
/// carries one is the same document.
fn parse_root<'a>(xml: &'a str, name: &'a str) -> Option<Element<'a>> {
    let xml = xml.trim();
    // A leading XML declaration is skipped; `<?xmlfoo` is not a
    // prolog, so it is not stripped — the `<` handling below rejects
    // it as not an element.
    let xml = match skip_xml_prolog(xml) {
        Ok(rest) => rest,
        Err(())
            if xml.starts_with("<?xml") && !xml[5..].starts_with([' ', '\t', '\r', '\n', '?']) =>
        {
            xml
        }
        Err(()) => return None,
    };
    let after_lt = xml.strip_prefix('<')?;
    if after_lt.starts_with('/') || after_lt.starts_with('!') || after_lt.starts_with('?') {
        return None;
    }
    if !after_lt.starts_with(name) {
        return None;
    }
    let after_name = &after_lt[name.len()..];
    match after_name.chars().next() {
        Some(c) if c.is_whitespace() || c == '/' || c == '>' => {}
        _ => return None,
    }
    let (tag_end, self_closing) = scan_tag(xml, 0)?;
    let attrs = &xml[1 + name.len()..tag_end - 1];
    if self_closing {
        // A slash separated from `>` is not self-closing at the root.
        if !xml[..tag_end - 1].ends_with('/') {
            return None;
        }
        // A self-closing root has no children: it is an empty
        // document of this shape (an empty `<comments />` reads as an
        // empty list; an empty `<request />` fails later, on its
        // missing actions and state).
        if !xml[tag_end..].trim().is_empty() {
            return None;
        }
        let attrs = attrs
            .trim_end()
            .strip_suffix('/')
            .unwrap_or(attrs)
            .trim_end();
        if tag_has_duplicate_attr(attrs) {
            return None;
        }
        return Some(Element {
            name,
            attrs,
            inner: "",
        });
    }
    let (close, elem_end) = xml_element_span(xml, 0, name)?;
    if !xml[elem_end..].trim().is_empty() || tag_has_duplicate_attr(attrs) {
        return None;
    }
    Some(Element {
        name,
        attrs,
        inner: &xml[tag_end..close],
    })
}

/// Parse one `<action>` element. The `type` attribute names the
/// variant; anything else fails. Each variant takes exactly the
/// children the server renders for it — a missing required child, a
/// duplicated singleton, or an unknown child fails the action.
fn parse_action(element: &Element<'_>) -> Option<(RequestAction, Option<RequestActionDiff>)> {
    if !attrs_within(element, &["type"]) {
        return None;
    }
    let action_type = attr_value(element.attrs, "type")?;
    // The sourcediff rides only the differ actions (submit,
    // delete, and the source/target maintenance and release
    // shapes): a sourcediff on any other action is a shape this
    // library does not model, so the document is refused rather
    // than the diff dropped or misattributed.
    let diff = match action_type.as_str() {
        "submit" | "delete" | "maintenance_incident" | "maintenance_release" | "release" => {
            action_sourcediff(element)?
        }
        "add_role" | "set_bugowner" | "change_devel" => {
            if child_elements(element.inner)?
                .iter()
                .any(|child| child.name == "sourcediff")
            {
                return None;
            }
            None
        }
        _ => return None,
    };
    let action = match action_type.as_str() {
        "submit" => parse_submit_action(element)?,
        "delete" => parse_delete_action(element)?,
        "add_role" => parse_add_role_action(element)?,
        "set_bugowner" => parse_set_bugowner_action(element)?,
        "change_devel" => parse_change_devel_action(element)?,
        "maintenance_incident" | "maintenance_release" | "release" => {
            parse_source_target_action(element, &action_type)?
        }
        _ => return None,
    };
    Some((action, diff))
}

/// Parse the `<sourcediff>` child of an action element, when it
/// carries one: at most one, and a malformed one fails the whole
/// action — a diff read partially is a change reviewed partially.
fn action_sourcediff(element: &Element<'_>) -> Option<Option<RequestActionDiff>> {
    let mut diff: Option<RequestActionDiff> = None;
    for child in child_elements(element.inner)? {
        if child.name != "sourcediff" {
            continue;
        }
        if diff.is_some() {
            return None;
        }
        diff = Some(parse_sourcediff(&child)?);
    }
    Some(diff)
}

/// Whether `element` carries only attributes in `allowed`, each
/// entity-well-formed when present: an attribute the model does
/// not carry is unmodelled content the typed read would drop
/// silently, and an entity-malformed optional value would read
/// as absent, so both fail like an unknown child element.
fn attrs_within(element: &Element<'_>, allowed: &[&str]) -> bool {
    xml_attr_names(element.attrs)
        .iter()
        .all(|name| allowed.contains(&name.as_str()))
        && allowed
            .iter()
            .all(|name| find_attr_raw(element.attrs, name).is_none_or(valid_entity_refs))
}

/// Whether an attribute value names something: empty and
/// whitespace-only values are the same absent name.
fn non_blank(value: &str) -> bool {
    !value.trim().is_empty()
}

/// Whether an identifier value is spelled as the server renders
/// it: non-blank and unpadded. A padded key, project, package,
/// state, tracker, or issue name fails every downstream exact
/// compare, so it refuses here rather than reading as a judged
/// diff. Free-text values (file name, issue label) are only
/// `non_blank`: internal spaces are part of the name.
fn unpadded(value: &str) -> bool {
    non_blank(value) && value.trim() == value
}

/// One sourcediff attribute, unescaped once: a tracker url with
/// a query string renders `&amp;` in the XML and must carry the
/// real `&`, or the stored value double-escapes on render and
/// the round-trip breaks. A bare `&` or an unknown entity is
/// malformed XML, not a server rendering, and refuses rather
/// than carrying fabricated text.
fn sourcediff_attr(element: &Element<'_>, name: &str) -> Option<String> {
    attr_value(element.attrs, name)
}

/// A count as the server renders it: canonical decimal digits,
/// no sign, no padding, no leading zero. A `+1` or `01` spelling
/// is not a server rendering of a size or a line count.
fn canonical_count(value: &str) -> Option<u64> {
    if value.is_empty()
        || !value.bytes().all(|byte| byte.is_ascii_digit())
        || (value.len() > 1 && value.starts_with('0'))
    {
        return None;
    }
    value.parse::<u64>().ok()
}

/// Whether a revision the server rendered in a diff endpoint
/// is a shape it renders: a canonical positive revision
/// number, or the endpoint's own srcmd5 spelled as the rev
/// (the live server renders rev equal to srcmd5 in that form).
/// An md5-form rev naming a different hash than the srcmd5
/// beside it, and the signed, leading-zero, and uppercase
/// spellings a user pin normalizes, are not server renderings.
fn canonical_rev(value: &str, srcmd5: &str) -> bool {
    (is_lowercase_md5(value) && value == srcmd5)
        || canonical_count(value).is_some_and(|rev| rev > 0)
}

/// Parse one `<sourcediff>` element: the `key` attribute, the
/// `old`/`new` endpoint children (each at most once, at least
/// one present: old absent is a brand-new package and new
/// absent a deletion, but both absent diffs nothing), the
/// `<files>` wrapper of `<file>` entries (always present,
/// empty when nothing changed), and the `<issues>`
/// wrapper of `<issue>` entries. Any other child, a duplicated
/// singleton, an unmodelled attribute, or a missing required
/// attribute fails — the same strict shape every other element
/// of the request document reads under, so an exotic diff shape
/// fails closed instead of being judged on a partial read.
fn parse_sourcediff(element: &Element<'_>) -> Option<RequestActionDiff> {
    if !attrs_within(element, &["key"]) {
        return None;
    }
    let key = sourcediff_attr(element, "key")?;
    if !unpadded(&key) {
        return None;
    }
    let mut old: Option<RequestActionDiffEndpoint> = None;
    let mut new: Option<RequestActionDiffEndpoint> = None;
    let mut files: Vec<RequestActionDiffFile> = Vec::new();
    let mut seen_files = false;
    let mut issues: Vec<RequestActionDiffIssue> = Vec::new();
    let mut seen_issues = false;
    for child in child_elements(element.inner)? {
        match child.name {
            "old" => {
                if old.is_some() {
                    return None;
                }
                old = Some(parse_sourcediff_endpoint(&child)?);
            }
            "new" => {
                if new.is_some() {
                    return None;
                }
                new = Some(parse_sourcediff_endpoint(&child)?);
            }
            "files" => {
                if seen_files || !attrs_within(&child, &[]) {
                    return None;
                }
                seen_files = true;
                for file in child_elements(child.inner)? {
                    if file.name != "file" {
                        return None;
                    }
                    files.push(parse_sourcediff_file(&file)?);
                }
            }
            "issues" => {
                if seen_issues || !attrs_within(&child, &[]) {
                    return None;
                }
                seen_issues = true;
                for issue in child_elements(child.inner)? {
                    if issue.name != "issue" {
                        return None;
                    }
                    issues.push(parse_sourcediff_issue(&issue)?);
                }
            }
            _ => return None,
        }
    }
    if (old.is_none() && new.is_none()) || !seen_files {
        return None;
    }
    Some(RequestActionDiff {
        key,
        old,
        new,
        files,
        issues,
    })
}

/// Parse one `<issue>` entry of a sourcediff: state, tracker,
/// name, label, and url are required, the identifier values
/// unpadded and the label non-blank, the url is an http(s)
/// URL, and the element carries no inner content — an issue
/// naming nothing, or carrying junk the model drops, is not a
/// judged issue reference.
fn parse_sourcediff_issue(element: &Element<'_>) -> Option<RequestActionDiffIssue> {
    if !attrs_within(element, &["state", "tracker", "name", "label", "url"])
        || !element.inner.trim().is_empty()
    {
        return None;
    }
    let state = sourcediff_attr(element, "state")?;
    let tracker = sourcediff_attr(element, "tracker")?;
    let name = sourcediff_attr(element, "name")?;
    let label = sourcediff_attr(element, "label")?;
    let url = sourcediff_attr(element, "url")?;
    if ![&state, &tracker, &name]
        .iter()
        .all(|value| unpadded(value))
        || !non_blank(&label)
        || !is_http_url(&url)
    {
        return None;
    }
    Some(RequestActionDiffIssue {
        state,
        tracker,
        name,
        label,
        url,
    })
}

/// Whether `url` is an http(s) URL with a host: the shape a
/// tracker renders for an issue. The scheme is
/// case-insensitive, as URL schemes are; whitespace and
/// control characters anywhere, userinfo in place of a host,
/// and a non-numeric port name no issue page a consumer could
/// follow. The url is follow/display only, never judged.
fn is_http_url(url: &str) -> bool {
    if url
        .chars()
        .any(|character| character.is_whitespace() || character.is_control())
    {
        return false;
    }
    let rest = if url
        .get(..8)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("https://"))
    {
        &url[8..]
    } else if url
        .get(..7)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("http://"))
    {
        &url[7..]
    } else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    // Split host and port, bracketed IPv6 included.
    let (host, port, bracketed) = if let Some(bracketed) = authority.strip_prefix('[') {
        let Some((host, after)) = bracketed.split_once(']') else {
            return false;
        };
        match after.strip_prefix(':') {
            Some(port) => (host, Some(port), true),
            None if after.is_empty() => (host, None, true),
            None => return false,
        }
    } else {
        match authority.split_once(':') {
            Some((host, port)) => (host, Some(port), false),
            None => (authority, None, false),
        }
    };
    if port.is_some_and(|port| {
        port.is_empty()
            || !port.bytes().all(|byte| byte.is_ascii_digit())
            || port.parse::<u16>().is_err()
    }) {
        return false;
    }
    if bracketed {
        return host.parse::<std::net::Ipv6Addr>().is_ok();
    }
    // A host is dot-separated labels of letters, digits, and
    // interior hyphens; an underscore, an empty label, or a
    // hyphen-edged label names no host a consumer could follow.
    !host.is_empty()
        && host.split('.').all(|label| {
            !label.is_empty()
                && label
                    .chars()
                    .all(|character| character.is_ascii_alphanumeric() || character == '-')
                && !label.starts_with('-')
                && !label.ends_with('-')
        })
}

/// Parse one `<old>`/`<new>` endpoint of a sourcediff: project
/// and package are required and unpadded, the rev is a
/// revision shape the server renders, and the srcmd5 is a
/// lowercase md5 — unlike the acceptinfo hashes, which keep
/// their either-case carried-verbatim tolerance, because the
/// endpoint srcmd5 is compared exactly as the pinned target
/// revision. An endpoint missing its srcmd5, or carrying a
/// garbage one, cannot bind a consumer to the exact revision
/// diffed, so it fails rather than reading as an unpinned side.
fn parse_sourcediff_endpoint(element: &Element<'_>) -> Option<RequestActionDiffEndpoint> {
    if !attrs_within(element, &["project", "package", "rev", "srcmd5"]) {
        return None;
    }
    let project = sourcediff_attr(element, "project")?;
    let package = sourcediff_attr(element, "package")?;
    let rev = sourcediff_attr(element, "rev")?;
    let srcmd5 = sourcediff_attr(element, "srcmd5")?;
    if !unpadded(&project)
        || !unpadded(&package)
        || !is_lowercase_md5(&srcmd5)
        || !canonical_rev(&rev, &srcmd5)
    {
        return None;
    }
    if !child_elements(element.inner)?.is_empty() {
        return None;
    }
    Some(RequestActionDiffEndpoint {
        project,
        package,
        rev,
        srcmd5,
    })
}

/// Parse one `<file>` entry of a sourcediff: the `state`
/// attribute, the `old`/`new` file sides (each at most once,
/// at least one present: old absent is an added file and new
/// absent a deleted one, but both absent names no file), and
/// the `<diff lines="…">` text (exactly one; a file entry
/// without its diff element is a partial read and fails).
fn parse_sourcediff_file(element: &Element<'_>) -> Option<RequestActionDiffFile> {
    if !attrs_within(element, &["state"]) {
        return None;
    }
    let state = sourcediff_attr(element, "state")?;
    if !unpadded(&state) {
        return None;
    }
    let mut old: Option<RequestActionDiffFileSide> = None;
    let mut new: Option<RequestActionDiffFileSide> = None;
    let mut diff: Option<(u64, Option<u64>, String)> = None;
    for child in child_elements(element.inner)? {
        match child.name {
            "old" => {
                if old.is_some() {
                    return None;
                }
                old = Some(parse_sourcediff_file_side(&child)?);
            }
            "new" => {
                if new.is_some() {
                    return None;
                }
                new = Some(parse_sourcediff_file_side(&child)?);
            }
            "diff" => {
                if diff.is_some() {
                    return None;
                }
                if !attrs_within(&child, &["lines", "shown"]) {
                    return None;
                }
                let lines = canonical_count(&sourcediff_attr(&child, "lines")?)?;
                // The server renders `shown` on a truncated diff:
                // how many of the `lines` it actually rendered.
                // It is a canonical count no larger than `lines`,
                // carried typed so a consumer judges completeness
                // from the server count, not by inference.
                // Absent `shown` is fully shown; a present but
                // malformed value refuses, never reads absent.
                let shown = match find_attr_raw(child.attrs, "shown") {
                    Some(_) => {
                        let shown = canonical_count(&sourcediff_attr(&child, "shown")?)?;
                        if shown > lines {
                            return None;
                        }
                        Some(shown)
                    }
                    None => None,
                };
                diff = Some((lines, shown, leaf_text(child.inner)?));
            }
            _ => return None,
        }
    }
    let (diff_lines, diff_shown, diff_text) = diff?;
    if old.is_none() && new.is_none() {
        return None;
    }
    Some(RequestActionDiffFile {
        state,
        old,
        new,
        diff_lines,
        diff_shown,
        diff_text,
    })
}

/// Parse one `<old>`/`<new>` file side of a sourcediff file
/// entry: name, md5, and size are required; the name is
/// non-blank, the md5 is a lowercase md5 like the endpoint
/// srcmd5, and the size is a canonical count.
fn parse_sourcediff_file_side(element: &Element<'_>) -> Option<RequestActionDiffFileSide> {
    if !attrs_within(element, &["name", "md5", "size"]) {
        return None;
    }
    let name = sourcediff_attr(element, "name")?;
    let md5 = sourcediff_attr(element, "md5")?;
    let size = canonical_count(&sourcediff_attr(element, "size")?)?;
    if !non_blank(&name) || !is_lowercase_md5(&md5) {
        return None;
    }
    if !child_elements(element.inner)?.is_empty() {
        return None;
    }
    Some(RequestActionDiffFileSide { name, md5, size })
}

/// Parse the `<source>` child of an action element: the project and
/// package are required, the revision optional. Exactly one source;
/// a missing or duplicated one fails. The revision keeps its
/// presence: a present-but-blank `rev` reads as `Some("")` here,
/// so a variant that carries no revision refuses it instead of
/// seeing it normalised away; carriers normalise it to absent.
fn action_source(element: &Element<'_>) -> Option<(String, String, Option<String>)> {
    let mut source: Option<(String, String, Option<String>)> = None;
    for child in child_elements(element.inner)? {
        if child.name != "source" {
            continue;
        }
        if source.is_some()
            || !attrs_within(&child, &["project", "package", "rev"])
            || !child.inner.trim().is_empty()
        {
            return None;
        }
        let project = attr_value(child.attrs, "project")?;
        let package = attr_value(child.attrs, "package")?;
        if project.trim().is_empty() || package.trim().is_empty() {
            return None;
        }
        source = Some((project, package, attr_value(child.attrs, "rev")));
    }
    source
}

/// Parse the `<source>` child of an incident, release, or
/// maintenance-release action: the project is required, the
/// package is not — an action over a whole project names no
/// package, and the server renders such requests. Exactly one
/// source; a missing or duplicated one fails. An empty package
/// reads as no package, like an absent one.
fn action_source_opt_package(
    element: &Element<'_>,
) -> Option<(String, Option<String>, Option<String>)> {
    let mut source: Option<(String, Option<String>, Option<String>)> = None;
    for child in child_elements(element.inner)? {
        if child.name != "source" {
            continue;
        }
        if source.is_some()
            || !attrs_within(&child, &["project", "package", "rev"])
            || !child.inner.trim().is_empty()
        {
            return None;
        }
        let project = attr_value(child.attrs, "project")?;
        if project.trim().is_empty() {
            return None;
        }
        source = Some((
            project,
            attr_value_opt(child.attrs, "package"),
            attr_value_opt(child.attrs, "rev"),
        ));
    }
    source
}

/// A target reference: the project, the package (when the action
/// names one), the repository (when it pins one), and the release
/// project (when a maintenance incident names one explicitly).
type TargetRef = (String, Option<String>, Option<String>, Option<String>);

/// Parse the `<target>` child of an action element: the project is
/// required, the package, repository, and release project
/// optional. At most one target; a duplicated one fails. None
/// when the action carries no target. The repository and release
/// project keep their presence, blank included, so a variant
/// that carries neither refuses a present-but-blank spelling
/// instead of seeing it normalised away; a carrier judges the
/// blank spelling itself.
fn action_target(element: &Element<'_>) -> Option<Option<TargetRef>> {
    let mut target: Option<TargetRef> = None;
    for child in child_elements(element.inner)? {
        if child.name != "target" {
            continue;
        }
        if target.is_some()
            || !attrs_within(
                &child,
                &["project", "package", "repository", "releaseproject"],
            )
            || !child.inner.trim().is_empty()
        {
            return None;
        }
        let project = attr_value(child.attrs, "project")?;
        if project.trim().is_empty() {
            return None;
        }
        target = Some((
            project,
            attr_value_opt(child.attrs, "package"),
            attr_value(child.attrs, "repository"),
            attr_value(child.attrs, "releaseproject"),
        ));
    }
    Some(target)
}

/// A target's release project belongs to the source-target
/// actions alone: an action of any other type carrying one, even
/// blank, names a destination this library does not model for
/// it, so the document is refused instead of dropping the
/// attribute.
fn refuse_release_project(release_project: &Option<String>) -> Option<()> {
    release_project.is_none().then_some(())
}

/// A target repository belongs to a delete action and the
/// source-target actions alone: any other action carrying one,
/// even blank, names a destination this library does not model
/// for it, so the document is refused instead of dropping the
/// attribute.
fn refuse_repository(repository: &Option<String>) -> Option<()> {
    repository.is_none().then_some(())
}

/// Parse an `<acceptinfo>` element: `rev` and `srcmd5` are required
/// and non-empty; the origin attributes are optional. Each hash it
/// carries (srcmd5 and the optional osrcmd5, xsrcmd5, oxsrcmd5) is
/// exactly 32 hex digits. The element carries no text.
fn parse_acceptinfo(element: &Element<'_>) -> Option<AcceptInfo> {
    if !element.inner.trim().is_empty()
        || !attrs_within(
            element,
            &[
                "rev", "srcmd5", "oproject", "opackage", "osrcmd5", "xsrcmd5", "oxsrcmd5",
            ],
        )
    {
        return None;
    }
    let rev = attr_value(element.attrs, "rev")?;
    let srcmd5 = attr_value(element.attrs, "srcmd5")?;
    if rev.trim().is_empty() || srcmd5.trim().is_empty() {
        return None;
    }
    // The hashes are checksums, not free text: a value that is
    // not exactly 32 hex digits is malformed, not a hash to carry
    // into the forward round-trip.
    if !is_md5(&srcmd5) {
        return None;
    }
    let osrcmd5 = attr_value_opt(element.attrs, "osrcmd5");
    let xsrcmd5 = attr_value_opt(element.attrs, "xsrcmd5");
    let oxsrcmd5 = attr_value_opt(element.attrs, "oxsrcmd5");
    for value in [&osrcmd5, &xsrcmd5, &oxsrcmd5].into_iter().flatten() {
        if !is_md5(value) {
            return None;
        }
    }
    Some(AcceptInfo {
        rev,
        srcmd5,
        oproject: attr_value_opt(element.attrs, "oproject"),
        opackage: attr_value_opt(element.attrs, "opackage"),
        osrcmd5,
        xsrcmd5,
        oxsrcmd5,
    })
}

/// Parse a `<submit>` action: a source, an optional target, optional
/// options, and an optional acceptinfo. Any other child fails.
fn parse_submit_action(element: &Element<'_>) -> Option<RequestAction> {
    let mut sourceupdate: Option<SourceUpdate> = None;
    let mut updatelink = false;
    let mut seen_updatelink = false;
    let mut makeoriginolder = false;
    let mut seen_makeoriginolder = false;
    let mut acceptinfo: Option<AcceptInfo> = None;
    let mut seen_options = false;
    let mut seen_acceptinfo = false;
    for child in child_elements(element.inner)? {
        match child.name {
            "source" | "target" | "sourcediff" => {}
            "options" => {
                if !attrs_within(&child, &[]) {
                    return None;
                }
                if seen_options {
                    return None;
                }
                seen_options = true;
                for option in child_elements(child.inner)? {
                    match option.name {
                        "sourceupdate" => {
                            if !attrs_within(&option, &[]) {
                                return None;
                            }
                            if sourceupdate.is_some() {
                                return None;
                            }
                            sourceupdate = Some(parse_sourceupdate(&leaf_text(option.inner)?)?);
                        }
                        "updatelink" => {
                            if !attrs_within(&option, &[]) {
                                return None;
                            }
                            if seen_updatelink {
                                return None;
                            }
                            seen_updatelink = true;
                            updatelink = parse_option_bool(&leaf_text(option.inner)?)?;
                        }
                        "makeoriginolder" => {
                            if !attrs_within(&option, &[]) {
                                return None;
                            }
                            if seen_makeoriginolder {
                                return None;
                            }
                            seen_makeoriginolder = true;
                            makeoriginolder = parse_option_bool(&leaf_text(option.inner)?)?;
                        }
                        _ => return None,
                    }
                }
            }
            "acceptinfo" => {
                if seen_acceptinfo {
                    return None;
                }
                seen_acceptinfo = true;
                acceptinfo = Some(parse_acceptinfo(&child)?);
            }
            _ => return None,
        }
    }
    let (source_project, source_package, source_rev) = action_source(element)?;
    let (target_project, target_package) = match action_target(element)? {
        Some((project, package, repository, release_project)) => {
            refuse_release_project(&release_project)?;
            refuse_repository(&repository)?;
            (Some(project), package)
        }
        None => (None, None),
    };
    Some(RequestAction::Submit {
        source_project,
        source_package,
        source_rev: blank_to_none(source_rev),
        target_project,
        target_package,
        sourceupdate,
        updatelink,
        makeoriginolder,
        acceptinfo,
    })
}

/// Parse a `<sourceupdate>` value: exactly the three values the
/// server accepts, as [`SourceUpdate`]. Anything else fails.
fn parse_sourceupdate(value: &str) -> Option<SourceUpdate> {
    match value {
        "cleanup" => Some(SourceUpdate::Cleanup),
        "update" => Some(SourceUpdate::Update),
        "noupdate" => Some(SourceUpdate::NoUpdate),
        _ => None,
    }
}

/// Parse an `<updatelink>` / `<makeoriginolder>` value. The server
/// writes `true`; documents produced elsewhere may write `1`. Both
/// spellings read as true, `false` and `0` as false; anything else
/// fails.
fn parse_option_bool(value: &str) -> Option<bool> {
    match value {
        "true" | "1" => Some(true),
        "false" | "0" => Some(false),
        _ => None,
    }
}

/// Parse a `<delete>` action: a target naming the project, and the
/// package when a package (rather than the whole project) goes.
fn parse_delete_action(element: &Element<'_>) -> Option<RequestAction> {
    for child in child_elements(element.inner)? {
        if child.name != "target" && child.name != "sourcediff" {
            return None;
        }
    }
    let (target_project, target_package, target_repository, release_project) =
        action_target(element)??;
    refuse_release_project(&release_project)?;
    Some(RequestAction::Delete {
        target_project,
        target_package,
        target_repository: blank_to_none(target_repository),
    })
}

/// Parse an `<add_role>` action: a target, and a person and/or a
/// group with the role each is granted. At least one of person and
/// group is required.
fn parse_add_role_action(element: &Element<'_>) -> Option<RequestAction> {
    let mut person: Option<(String, String)> = None;
    let mut group: Option<(String, String)> = None;
    for child in child_elements(element.inner)? {
        match child.name {
            "target" => {}
            "person" => {
                if person.is_some()
                    || !attrs_within(&child, &["name", "role"])
                    || !child.inner.trim().is_empty()
                {
                    return None;
                }
                let name = attr_value(child.attrs, "name")?;
                let role = attr_value(child.attrs, "role")?;
                if name.trim().is_empty() || role.trim().is_empty() {
                    return None;
                }
                person = Some((name, role));
            }
            "group" => {
                if group.is_some()
                    || !attrs_within(&child, &["name", "role"])
                    || !child.inner.trim().is_empty()
                {
                    return None;
                }
                let name = attr_value(child.attrs, "name")?;
                let role = attr_value(child.attrs, "role")?;
                if name.trim().is_empty() || role.trim().is_empty() {
                    return None;
                }
                group = Some((name, role));
            }
            _ => return None,
        }
    }
    if person.is_none() && group.is_none() {
        return None;
    }
    let (target_project, target_package, repository, release_project) = action_target(element)??;
    refuse_release_project(&release_project)?;
    refuse_repository(&repository)?;
    Some(RequestAction::AddRole {
        target_project,
        target_package,
        person,
        group,
    })
}

/// Parse a `<set_bugowner>` action: a target, and a person and/or a
/// group set as bugowner. The person and group carry a name only, no
/// role. At least one of person and group is required.
fn parse_set_bugowner_action(element: &Element<'_>) -> Option<RequestAction> {
    let mut person_name: Option<String> = None;
    let mut group_name: Option<String> = None;
    for child in child_elements(element.inner)? {
        match child.name {
            "target" => {}
            "person" => {
                if person_name.is_some()
                    || !attrs_within(&child, &["name"])
                    || !child.inner.trim().is_empty()
                {
                    return None;
                }
                let name = attr_value(child.attrs, "name")?;
                if name.trim().is_empty() {
                    return None;
                }
                person_name = Some(name);
            }
            "group" => {
                if group_name.is_some()
                    || !attrs_within(&child, &["name"])
                    || !child.inner.trim().is_empty()
                {
                    return None;
                }
                let name = attr_value(child.attrs, "name")?;
                if name.trim().is_empty() {
                    return None;
                }
                group_name = Some(name);
            }
            _ => return None,
        }
    }
    if person_name.is_none() && group_name.is_none() {
        return None;
    }
    let (target_project, target_package, repository, release_project) = action_target(element)??;
    refuse_release_project(&release_project)?;
    refuse_repository(&repository)?;
    Some(RequestAction::SetBugowner {
        target_project,
        target_package,
        person_name,
        group_name,
    })
}

/// Parse a `<change_devel>` action: a source and a target, both
/// naming a project and a package.
fn parse_change_devel_action(element: &Element<'_>) -> Option<RequestAction> {
    for child in child_elements(element.inner)? {
        if child.name != "source" && child.name != "target" {
            return None;
        }
    }
    let (source_project, source_package, source_rev) = action_source(element)?;
    if source_rev.is_some() {
        return None;
    }
    let (target_project, target_package, repository, release_project) = action_target(element)??;
    refuse_release_project(&release_project)?;
    refuse_repository(&repository)?;
    let target_package = target_package?;
    Some(RequestAction::ChangeDevel {
        source_project,
        source_package,
        target_project,
        target_package,
    })
}

/// Parse a `<maintenance_incident>`, `<maintenance_release>`, or
/// `<release>` action: a source, a target, optional options, and
/// an optional acceptinfo. The options name what the accept does
/// with the source: the source update and whether the origin is
/// made older. Any other child — and any other option — fails.
fn parse_source_target_action(element: &Element<'_>, action_type: &str) -> Option<RequestAction> {
    let mut sourceupdate: Option<SourceUpdate> = None;
    let mut makeoriginolder = false;
    let mut seen_makeoriginolder = false;
    let mut acceptinfo: Option<AcceptInfo> = None;
    let mut seen_options = false;
    let mut seen_acceptinfo = false;
    for child in child_elements(element.inner)? {
        match child.name {
            "source" | "target" | "sourcediff" => {}
            "options" => {
                if !attrs_within(&child, &[]) {
                    return None;
                }
                if seen_options {
                    return None;
                }
                seen_options = true;
                for option in child_elements(child.inner)? {
                    match option.name {
                        "sourceupdate" => {
                            if !attrs_within(&option, &[]) {
                                return None;
                            }
                            if sourceupdate.is_some() {
                                return None;
                            }
                            sourceupdate = Some(parse_sourceupdate(&leaf_text(option.inner)?)?);
                        }
                        "makeoriginolder" => {
                            if !attrs_within(&option, &[]) {
                                return None;
                            }
                            if seen_makeoriginolder {
                                return None;
                            }
                            seen_makeoriginolder = true;
                            makeoriginolder = parse_option_bool(&leaf_text(option.inner)?)?;
                        }
                        _ => return None,
                    }
                }
            }
            "acceptinfo" => {
                if seen_acceptinfo {
                    return None;
                }
                seen_acceptinfo = true;
                acceptinfo = Some(parse_acceptinfo(&child)?);
            }
            _ => return None,
        }
    }
    let (source_project, source_package, source_rev) = action_source_opt_package(element)?;
    let (target_project, target_package, target_repository, target_release_project) =
        action_target(element)??;
    // A blank repository names no repository, but a blank
    // release project is a malformed destination, never one to
    // preserve or drop.
    if target_release_project
        .as_deref()
        .is_some_and(|value| value.trim().is_empty())
    {
        return None;
    }
    let target_repository = blank_to_none(target_repository);
    match action_type {
        "maintenance_incident" => Some(RequestAction::MaintenanceIncident {
            source_project,
            source_package,
            source_rev,
            target_project,
            target_package,
            target_repository,
            target_release_project,
            sourceupdate,
            makeoriginolder,
            acceptinfo,
        }),
        "maintenance_release" => Some(RequestAction::MaintenanceRelease {
            source_project,
            source_package,
            source_rev,
            target_project,
            target_package,
            target_repository,
            target_release_project,
            sourceupdate,
            makeoriginolder,
            acceptinfo,
        }),
        "release" => Some(RequestAction::Release {
            source_project,
            source_package,
            source_rev,
            target_project,
            target_package,
            target_repository,
            target_release_project,
            sourceupdate,
            makeoriginolder,
            acceptinfo,
        }),
        _ => None,
    }
}

/// Parse an old-style `<submit>` element (the legacy request form):
/// a source and a target, no options. The caller lifts it into a
/// modern submit action.
fn parse_legacy_submit(element: &Element<'_>) -> Option<RequestAction> {
    if !attrs_within(element, &[]) {
        return None;
    }
    for child in child_elements(element.inner)? {
        if child.name != "source" && child.name != "target" {
            return None;
        }
    }
    let (source_project, source_package, source_rev) = action_source(element)?;
    let (target_project, target_package) = match action_target(element)? {
        Some((project, package, repository, release_project)) => {
            refuse_release_project(&release_project)?;
            refuse_repository(&repository)?;
            (Some(project), package)
        }
        None => (None, None),
    };
    Some(RequestAction::Submit {
        source_project,
        source_package,
        source_rev: blank_to_none(source_rev),
        target_project,
        target_package,
        sourceupdate: None,
        updatelink: false,
        makeoriginolder: false,
        acceptinfo: None,
    })
}

/// Parse a `<state>` element: the name, who, and when are required;
/// `created`, `superseded_by`, and `approver` are optional. The
/// comment child is optional and reads as empty when absent.
fn parse_state(element: &Element<'_>) -> Option<RequestStateInfo> {
    if !attrs_within(
        element,
        &[
            "name",
            "who",
            "when",
            "created",
            "superseded_by",
            "approver",
        ],
    ) {
        return None;
    }
    let name = RequestState::parse(&attr_value(element.attrs, "name")?)?;
    let who = attr_value(element.attrs, "who")?;
    let when = attr_value(element.attrs, "when")?;
    if who.trim().is_empty() || when.trim().is_empty() {
        return None;
    }
    let created = attr_value_opt(element.attrs, "created");
    let superseded_by = match attr_value_opt(element.attrs, "superseded_by") {
        // The server writes 0 when no request superseded this one;
        // that reads as absent, not as a malformed id. A blank
        // spelling reads as absent too, like every other blank
        // optional; a present id is spelled canonically.
        Some(value) if value.trim().is_empty() => None,
        Some(value) => Some(canonical_count(&value)?).filter(|id| *id > 0),
        None => None,
    };
    let approver = attr_value_opt(element.attrs, "approver");
    let mut comment = String::new();
    let mut seen_comment = false;
    for child in child_elements(element.inner)? {
        if child.name != "comment" {
            return None;
        }
        if seen_comment || !attrs_within(&child, &[]) {
            return None;
        }
        seen_comment = true;
        // Terminal control characters are stripped from the state
        // comment: reviewer text, rendered to the terminal.
        comment = strip_terminal_controls(&leaf_text(child.inner)?);
    }
    Some(RequestStateInfo {
        name,
        who,
        when,
        created,
        superseded_by,
        approver,
        comment,
    })
}

/// Parse a `<review>` element: the state is required; when, who, and
/// the `by_*` fields are optional. The comment child is optional and
/// reads as empty when absent. A review that was acted on carries
/// one `<history>` child per change, each with a description of what
/// happened; they read like request history entries.
fn parse_review(element: &Element<'_>) -> Option<RequestReview> {
    if !attrs_within(
        element,
        &[
            "state",
            "when",
            "who",
            "by_user",
            "by_group",
            "by_project",
            "by_package",
        ],
    ) {
        return None;
    }
    let state = ReviewState::parse(&attr_value(element.attrs, "state")?)?;
    let when = attr_value_opt(element.attrs, "when");
    let who = attr_value_opt(element.attrs, "who");
    let by_user = attr_value_opt(element.attrs, "by_user");
    let by_group = attr_value_opt(element.attrs, "by_group");
    let by_project = attr_value_opt(element.attrs, "by_project");
    let by_package = attr_value_opt(element.attrs, "by_package");
    let mut comment = String::new();
    let mut seen_comment = false;
    let mut history = Vec::new();
    for child in child_elements(element.inner)? {
        match child.name {
            "comment" => {
                if seen_comment || !attrs_within(&child, &[]) {
                    return None;
                }
                seen_comment = true;
                // Terminal control characters are stripped from the
                // review comment: reviewer text, rendered to the
                // terminal.
                comment = strip_terminal_controls(&leaf_text(child.inner)?);
            }
            // A review that was acted on carries one `<history>`
            // child per change (accepted, declined, assigned,
            // reopened, obsoleted), each with a description of what
            // happened — never empty, and never a placeholder. The
            // entries read like request history entries.
            "history" => history.push(parse_request_history(&child)?),
            _ => return None,
        }
    }
    Some(RequestReview {
        state,
        when,
        who,
        by_user,
        by_group,
        by_project,
        by_package,
        comment,
        history,
    })
}

/// Parse a `<history>` element: who and when are required; the
/// description and comment children are optional and read as empty
/// when absent.
fn parse_request_history(element: &Element<'_>) -> Option<RequestHistory> {
    if !attrs_within(element, &["who", "when"]) {
        return None;
    }
    let who = attr_value(element.attrs, "who")?;
    let when = attr_value(element.attrs, "when")?;
    if who.trim().is_empty() || when.trim().is_empty() {
        return None;
    }
    let mut description = String::new();
    let mut comment = String::new();
    let mut seen_description = false;
    let mut seen_comment = false;
    for child in child_elements(element.inner)? {
        match child.name {
            "description" => {
                if seen_description || !attrs_within(&child, &[]) {
                    return None;
                }
                seen_description = true;
                // Terminal control characters are stripped from the
                // history description: it is rendered to the
                // terminal.
                description = strip_terminal_controls(&leaf_text(child.inner)?);
            }
            "comment" => {
                if seen_comment || !attrs_within(&child, &[]) {
                    return None;
                }
                seen_comment = true;
                // Terminal control characters are stripped from the
                // history comment: it is rendered to the terminal.
                comment = strip_terminal_controls(&leaf_text(child.inner)?);
            }
            _ => return None,
        }
    }
    Some(RequestHistory {
        who,
        when,
        description,
        comment,
    })
}

/// Render one action as XML, in the server's shape: the same
/// elements, in the server's order, with the same attribute order
/// (`project` before `package`, `rev` last on a source).
/// Render an `<acceptinfo>` element: `rev` and `srcmd5` always,
/// the origin attributes only when set.
fn acceptinfo_to_xml(info: &AcceptInfo) -> String {
    let mut out = format!(
        "    <acceptinfo rev=\"{}\" srcmd5=\"{}\"",
        xml_attr_escape(&info.rev),
        xml_attr_escape(&info.srcmd5)
    );
    for (name, value) in [
        ("oproject", &info.oproject),
        ("opackage", &info.opackage),
        ("osrcmd5", &info.osrcmd5),
        ("xsrcmd5", &info.xsrcmd5),
        ("oxsrcmd5", &info.oxsrcmd5),
    ] {
        if let Some(value) = value {
            out.push_str(&format!(" {name}=\"{}\"", xml_attr_escape(value)));
        }
    }
    out.push_str(" />\n");
    out
}

/// Render one typed per-action diff as the `<sourcediff>` element
/// the server injects: the same elements and attributes
/// `parse_sourcediff` reads, so the round-trip is structural.
fn sourcediff_to_xml(diff: &RequestActionDiff) -> String {
    let mut out = format!("    <sourcediff key=\"{}\">\n", xml_attr_escape(&diff.key));
    for (name, endpoint) in [("old", &diff.old), ("new", &diff.new)] {
        if let Some(endpoint) = endpoint {
            out.push_str(&format!(
                "      <{name} project=\"{}\" package=\"{}\" rev=\"{}\" srcmd5=\"{}\"/>\n",
                xml_attr_escape(&endpoint.project),
                xml_attr_escape(&endpoint.package),
                xml_attr_escape(&endpoint.rev),
                xml_attr_escape(&endpoint.srcmd5),
            ));
        }
    }
    out.push_str("      <files>\n");
    for file in &diff.files {
        out.push_str(&format!(
            "        <file state=\"{}\">\n",
            xml_attr_escape(&file.state)
        ));
        for (name, side) in [("old", &file.old), ("new", &file.new)] {
            if let Some(side) = side {
                out.push_str(&format!(
                    "          <{name} name=\"{}\" md5=\"{}\" size=\"{}\"/>\n",
                    xml_attr_escape(&side.name),
                    xml_attr_escape(&side.md5),
                    side.size,
                ));
            }
        }
        let shown = file
            .diff_shown
            .map(|shown| format!(" shown=\"{shown}\""))
            .unwrap_or_default();
        out.push_str(&format!(
            "          <diff lines=\"{}\"{shown}>{}</diff>\n",
            file.diff_lines,
            xml_escape(&file.diff_text)
        ));
        out.push_str("        </file>\n");
    }
    out.push_str("      </files>\n");
    if !diff.issues.is_empty() {
        out.push_str("      <issues>\n");
        for issue in &diff.issues {
            out.push_str(&format!(
                "        <issue state=\"{}\" tracker=\"{}\" name=\"{}\" label=\"{}\" url=\"{}\"/>\n",
                xml_attr_escape(&issue.state),
                xml_attr_escape(&issue.tracker),
                xml_attr_escape(&issue.name),
                xml_attr_escape(&issue.label),
                xml_attr_escape(&issue.url),
            ));
        }
        out.push_str("      </issues>\n");
    }
    out.push_str("    </sourcediff>\n");
    out
}

fn action_to_xml(action: &RequestAction) -> String {
    let mut out = String::new();
    match action {
        RequestAction::Submit {
            source_project,
            source_package,
            source_rev,
            target_project,
            target_package,
            sourceupdate,
            updatelink,
            makeoriginolder,
            acceptinfo,
        } => {
            out.push_str("  <action type=\"submit\">\n");
            out.push_str(&source_to_xml(
                source_project,
                Some(source_package),
                source_rev.as_deref(),
            ));
            if let Some(target_project) = target_project {
                out.push_str(&target_to_xml(
                    target_project,
                    target_package.as_deref(),
                    None,
                    None,
                ));
            }
            if sourceupdate.is_some() || *updatelink || *makeoriginolder {
                out.push_str("    <options>\n");
                if let Some(update) = sourceupdate {
                    out.push_str(&format!(
                        "      <sourceupdate>{}</sourceupdate>\n",
                        update.as_str()
                    ));
                }
                if *updatelink {
                    out.push_str("      <updatelink>true</updatelink>\n");
                }
                if *makeoriginolder {
                    out.push_str("      <makeoriginolder>true</makeoriginolder>\n");
                }
                out.push_str("    </options>\n");
            }
            if let Some(info) = acceptinfo {
                out.push_str(&acceptinfo_to_xml(info));
            }
            out.push_str("  </action>\n");
        }
        RequestAction::Delete {
            target_project,
            target_package,
            target_repository,
        } => {
            out.push_str("  <action type=\"delete\">\n");
            out.push_str(&target_to_xml(
                target_project,
                target_package.as_deref(),
                target_repository.as_deref(),
                None,
            ));
            out.push_str("  </action>\n");
        }
        RequestAction::AddRole {
            target_project,
            target_package,
            person,
            group,
        } => {
            out.push_str("  <action type=\"add_role\">\n");
            out.push_str(&target_to_xml(
                target_project,
                target_package.as_deref(),
                None,
                None,
            ));
            if let Some((name, role)) = person {
                out.push_str(&format!(
                    "    <person name=\"{}\" role=\"{}\" />\n",
                    xml_attr_escape(name),
                    xml_attr_escape(role)
                ));
            }
            if let Some((name, role)) = group {
                out.push_str(&format!(
                    "    <group name=\"{}\" role=\"{}\" />\n",
                    xml_attr_escape(name),
                    xml_attr_escape(role)
                ));
            }
            out.push_str("  </action>\n");
        }
        RequestAction::SetBugowner {
            target_project,
            target_package,
            person_name,
            group_name,
        } => {
            out.push_str("  <action type=\"set_bugowner\">\n");
            out.push_str(&target_to_xml(
                target_project,
                target_package.as_deref(),
                None,
                None,
            ));
            if let Some(name) = person_name {
                out.push_str(&format!(
                    "    <person name=\"{}\" />\n",
                    xml_attr_escape(name)
                ));
            }
            if let Some(name) = group_name {
                out.push_str(&format!(
                    "    <group name=\"{}\" />\n",
                    xml_attr_escape(name)
                ));
            }
            out.push_str("  </action>\n");
        }
        RequestAction::ChangeDevel {
            source_project,
            source_package,
            target_project,
            target_package,
        } => {
            out.push_str("  <action type=\"change_devel\">\n");
            out.push_str(&source_to_xml(source_project, Some(source_package), None));
            out.push_str(&target_to_xml(
                target_project,
                Some(target_package),
                None,
                None,
            ));
            out.push_str("  </action>\n");
        }
        RequestAction::MaintenanceIncident {
            source_project,
            source_package,
            source_rev,
            target_project,
            target_package,
            sourceupdate,
            makeoriginolder,
            acceptinfo,
            ..
        }
        | RequestAction::MaintenanceRelease {
            source_project,
            source_package,
            source_rev,
            target_project,
            target_package,
            sourceupdate,
            makeoriginolder,
            acceptinfo,
            ..
        }
        | RequestAction::Release {
            source_project,
            source_package,
            source_rev,
            target_project,
            target_package,
            sourceupdate,
            makeoriginolder,
            acceptinfo,
            ..
        } => {
            out.push_str(&format!("  <action type=\"{}\">\n", action.type_name()));
            out.push_str(&source_to_xml(
                source_project,
                source_package.as_deref(),
                source_rev.as_deref(),
            ));
            let (target_repository, target_release_project) = match action {
                RequestAction::MaintenanceIncident {
                    target_repository,
                    target_release_project,
                    ..
                }
                | RequestAction::MaintenanceRelease {
                    target_repository,
                    target_release_project,
                    ..
                }
                | RequestAction::Release {
                    target_repository,
                    target_release_project,
                    ..
                } => (
                    target_repository.as_deref(),
                    target_release_project.as_deref(),
                ),
                _ => (None, None),
            };
            out.push_str(&target_to_xml(
                target_project,
                target_package.as_deref(),
                target_repository,
                target_release_project,
            ));
            if sourceupdate.is_some() || *makeoriginolder {
                out.push_str("    <options>\n");
                if let Some(update) = sourceupdate {
                    out.push_str(&format!(
                        "      <sourceupdate>{}</sourceupdate>\n",
                        update.as_str()
                    ));
                }
                if *makeoriginolder {
                    out.push_str("      <makeoriginolder>true</makeoriginolder>\n");
                }
                out.push_str("    </options>\n");
            }
            if let Some(info) = acceptinfo {
                out.push_str(&acceptinfo_to_xml(info));
            }
            out.push_str("  </action>\n");
        }
    }
    out
}

/// Render a `<source>` element: `project`, then `package` and
/// `rev`, each only when present.
fn source_to_xml(project: &str, package: Option<&str>, rev: Option<&str>) -> String {
    let mut out = format!("    <source project=\"{}\"", xml_attr_escape(project));
    if let Some(package) = package {
        out.push_str(&format!(" package=\"{}\"", xml_attr_escape(package)));
    }
    if let Some(rev) = rev {
        out.push_str(&format!(" rev=\"{}\"", xml_attr_escape(rev)));
    }
    out.push_str(" />\n");
    out
}

/// Render a `<target>` element: `project`, then `package`,
/// `repository`, and `releaseproject`, each only when present.
fn target_to_xml(
    project: &str,
    package: Option<&str>,
    repository: Option<&str>,
    release_project: Option<&str>,
) -> String {
    let mut out = format!("    <target project=\"{}\"", xml_attr_escape(project));
    if let Some(package) = package {
        out.push_str(&format!(" package=\"{}\"", xml_attr_escape(package)));
    }
    if let Some(repository) = repository {
        out.push_str(&format!(" repository=\"{}\"", xml_attr_escape(repository)));
    }
    if let Some(release_project) = release_project {
        out.push_str(&format!(
            " releaseproject=\"{}\"",
            xml_attr_escape(release_project)
        ));
    }
    out.push_str(" />\n");
    out
}

/// Render a `<state>` element: `name`, `who`, `when`, then `created`,
/// `superseded_by`, and `approver` when present. The comment child is
/// written only when non-empty; an empty comment reads back as the
/// empty string, so writing it out would add nothing.
fn state_to_xml(state: &RequestStateInfo) -> String {
    let mut out = format!(
        "  <state name=\"{}\" who=\"{}\" when=\"{}\"",
        state.name.as_str(),
        xml_attr_escape(&state.who),
        xml_attr_escape(&state.when)
    );
    if let Some(created) = &state.created {
        out.push_str(&format!(" created=\"{}\"", xml_attr_escape(created)));
    }
    if let Some(superseded_by) = state.superseded_by {
        out.push_str(&format!(" superseded_by=\"{superseded_by}\""));
    }
    if let Some(approver) = &state.approver {
        out.push_str(&format!(" approver=\"{}\"", xml_attr_escape(approver)));
    }
    if state.comment.is_empty() {
        out.push_str(" />\n");
    } else {
        out.push_str(&format!(
            ">\n    <comment>{}</comment>\n  </state>\n",
            xml_escape(&state.comment)
        ));
    }
    out
}

/// Render a `<review>` element: `state`, `when`, `who`, then the
/// `by_*` fields when present. The comment child is written only when
/// non-empty; the review's history entries follow it, in order.
fn review_to_xml(review: &RequestReview) -> String {
    let mut out = format!("  <review state=\"{}\"", review.state.as_str());
    if let Some(when) = &review.when {
        out.push_str(&format!(" when=\"{}\"", xml_attr_escape(when)));
    }
    if let Some(who) = &review.who {
        out.push_str(&format!(" who=\"{}\"", xml_attr_escape(who)));
    }
    if let Some(by_group) = &review.by_group {
        out.push_str(&format!(" by_group=\"{}\"", xml_attr_escape(by_group)));
    }
    if let Some(by_user) = &review.by_user {
        out.push_str(&format!(" by_user=\"{}\"", xml_attr_escape(by_user)));
    }
    if let Some(by_package) = &review.by_package {
        out.push_str(&format!(" by_package=\"{}\"", xml_attr_escape(by_package)));
    }
    if let Some(by_project) = &review.by_project {
        out.push_str(&format!(" by_project=\"{}\"", xml_attr_escape(by_project)));
    }
    out.push_str(">\n");
    if !review.comment.is_empty() {
        out.push_str(&format!(
            "    <comment>{}</comment>\n",
            xml_escape(&review.comment)
        ));
    }
    for entry in &review.history {
        out.push_str(&history_to_xml(entry, 4));
    }
    out.push_str("  </review>\n");
    out
}

/// Render a `<history>` element at `indent` spaces: `who`, then
/// `when`. The description and comment children are written only
/// when non-empty, indented two further spaces.
fn history_to_xml(entry: &RequestHistory, indent: usize) -> String {
    let pad = " ".repeat(indent);
    let child_pad = " ".repeat(indent + 2);
    if entry.description.is_empty() && entry.comment.is_empty() {
        return format!(
            "{pad}<history who=\"{}\" when=\"{}\" />\n",
            xml_attr_escape(&entry.who),
            xml_attr_escape(&entry.when)
        );
    }
    let mut out = format!(
        "{pad}<history who=\"{}\" when=\"{}\">\n",
        xml_attr_escape(&entry.who),
        xml_attr_escape(&entry.when)
    );
    if !entry.description.is_empty() {
        out.push_str(&format!(
            "{child_pad}<description>{}</description>\n",
            xml_escape(&entry.description)
        ));
    }
    if !entry.comment.is_empty() {
        out.push_str(&format!(
            "{child_pad}<comment>{}</comment>\n",
            xml_escape(&entry.comment)
        ));
    }
    out.push_str(&format!("{pad}</history>\n"));
    out
}

/// Parse a `<collection>` of whole `<request>` elements — the shape
/// the request search returns — into the requests it carries. Each
/// element is parsed with [`parse_request`]; any element that fails
/// fails the whole collection, since a search result the library
/// cannot read in full is not a result it can act on. The number of
/// elements parsed must equal the `matches` count: the server returns
/// every match in one response (over the limit it refuses with 403
/// rather than truncating), so a short collection is a server shape
/// change, not a partial result.
pub fn parse_request_collection(body: &str) -> Option<Vec<Request>> {
    parse_request_collection_limited(body, None)
}

/// Parse a `<collection>` of requests, with an explicit server-side
/// limit: the server reports the full match count in `matches` but
/// returns only the first `limit` requests, so the parse accepts
/// exactly `min(matches, limit)` requests instead of requiring
/// `parsed == matches`. Without a limit the strict form applies.
pub(crate) fn parse_request_collection_limited(
    body: &str,
    limit: Option<usize>,
) -> Option<Vec<Request>> {
    parse_request_collection_checked(body, limit, true)
}

/// Parse one page of a `<collection>` of requests: like
/// [`parse_request_collection_limited`], but a page may hold fewer
/// rows than the window asks for — the last page ends the list —
/// so the parse accepts up to `min(matches, limit)` requests
/// instead of exactly that many. More rows than the window asks
/// for still fails: the server answered a different window than
/// the one asked for.
pub(crate) fn parse_request_collection_page(body: &str, limit: usize) -> Option<Vec<Request>> {
    parse_request_collection_checked(body, Some(limit), false)
}

/// The shared collection parse: `exact` requires exactly
/// `min(matches, limit)` rows, the page form accepts up to that
/// many. The envelope is modelled in full: the root carries
/// `matches` and no other attribute, and its children are the
/// request rows and nothing else — an unknown child, a request
/// nested in another element, stray text, or a duplicated
/// request id is a shape change the typed read would otherwise
/// drop or double-count, so it fails like an unmodelled field
/// of a request document. A request hidden in a comment is not
/// a row, and a comment inside a row is misc the row parse
/// strips, as before.
fn parse_request_collection_checked(
    body: &str,
    limit: Option<usize>,
    exact: bool,
) -> Option<Vec<Request>> {
    // A limit of 0 asks for no rows. The search layers refuse it as
    // InvalidInput before parsing; the parser rejects it too, so a
    // zero limit never parses as an empty result.
    if limit == Some(0) {
        return None;
    }
    let root = xml_root_element(body, "collection")?;
    // A self-closing root's open tag still carries its slash;
    // the attribute text is what stands before it.
    let root_attrs = if root.self_closing {
        root.open_tag
            .trim_end()
            .strip_suffix('/')
            .unwrap_or(root.open_tag)
    } else {
        root.open_tag
    };
    let root_element = Element {
        name: "collection",
        attrs: root_attrs,
        inner: "",
    };
    if !attrs_within(&root_element, &["matches"]) {
        return None;
    }
    let matches = u32::try_from(canonical_count(&attr_value(root_attrs, "matches")?)?).ok()?;
    let inner = root.inner.unwrap_or_default();
    let mut requests = Vec::new();
    let mut seen_ids: HashSet<u64> = HashSet::new();
    for child in child_elements(inner)? {
        if child.name != "request" {
            return None;
        }
        // Comments inside a request are not elements the request
        // parser carries; the shared strip removes them as the
        // walk classifies them, and a construct inside a tag
        // stands as written for the parser to refuse. A
        // self-closing row reconstructs as an empty request and
        // fails the row parse: it is not a whole request.
        let element = format!("<request{}>{}</request>", child.attrs, child.inner);
        let element = strip_xml_comments(&element);
        let request = parse_request(&element)?;
        if !seen_ids.insert(request.id) {
            return None;
        }
        requests.push(request);
    }
    let parsed = requests.len();
    let expected = match limit {
        Some(limit) => (matches as usize).min(limit),
        None => matches as usize,
    };
    if exact && parsed != expected {
        return None;
    }
    if !exact && parsed > expected {
        return None;
    }
    Some(requests)
}

/// Where a diff comment is anchored: the target it discusses, the
/// file, and the line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffAnchor {
    /// The target the comment discusses, `project/package`.
    pub target: String,
    /// The file the comment is on.
    pub file: String,
    /// The line the comment is on.
    pub line: u64,
}

/// Which file in a request diff a new comment is on: its index in
/// the diff, or its name, which the server resolves to the index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiffFile {
    /// The file's index in the request diff
    /// (`diff_file_index`).
    Index(u64),
    /// The file's name in the request diff (`filename`).
    Name(String),
}

/// Where in a request diff a new comment is anchored: the file,
/// the line in it, and optionally the source and target revisions
/// the comment is made against. Built through
/// [`DiffPosition::new`], so a partial position fails before any
/// request is sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffPosition {
    /// The file the comment is on.
    pub file: DiffFile,
    /// The line in the file the comment is on, counting from 1.
    pub line: u64,
    /// The source revision the comment is made against, when the
    /// caller pins it; otherwise the server takes it from the
    /// request action.
    pub source_rev: Option<String>,
    /// The target revision the comment is made against, when the
    /// caller pins it; otherwise the server takes it from the
    /// request action.
    pub target_rev: Option<String>,
}

impl DiffPosition {
    /// Build a diff position from the create parameters. All
    /// absent reads as no position. A position needs a file — by
    /// index or by name, not both — and a line; a revision pin
    /// without a position is refused rather than dropped, since
    /// the server records revisions only on a diff comment.
    pub fn new(
        diff_file_index: Option<u64>,
        filename: Option<&str>,
        diff_line_number: Option<u64>,
        source_rev: Option<&str>,
        target_rev: Option<&str>,
    ) -> Result<Option<Self>, GeectlError> {
        if diff_file_index.is_none()
            && filename.is_none()
            && diff_line_number.is_none()
            && source_rev.is_none()
            && target_rev.is_none()
        {
            return Ok(None);
        }
        let file = match (diff_file_index, filename) {
            (Some(_), Some(_)) => {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    "a diff comment names its file by index or by name, not both",
                ));
            }
            (Some(index), None) => DiffFile::Index(index),
            (None, Some(filename)) => DiffFile::Name(validate_diff_filename(filename)?),
            (None, None) => {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    "a diff comment needs its file: --diff-file-index or --filename",
                ));
            }
        };
        let Some(line) = diff_line_number else {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "a diff comment needs its line: --diff-line-number",
            ));
        };
        let position = DiffPosition {
            file,
            line,
            source_rev: validate_diff_rev("source_rev", source_rev)?,
            target_rev: validate_diff_rev("target_rev", target_rev)?,
        };
        position.validate()?;
        Ok(Some(position))
    }

    /// Refuse a position whose fields do not form one: a zero
    /// line, an empty or control-carrying filename, or an empty
    /// or whitespace-carrying revision pin. [`DiffPosition::new`]
    /// validates on construction; this re-checks a position built
    /// field by field.
    pub fn validate(&self) -> Result<(), GeectlError> {
        if self.line == 0 {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "a diff comment line counts from 1",
            ));
        }
        if let DiffFile::Name(filename) = &self.file {
            validate_diff_filename(filename)?;
        }
        validate_diff_rev("source_rev", self.source_rev.as_deref())?;
        validate_diff_rev("target_rev", self.target_rev.as_deref())?;
        Ok(())
    }

    /// The position as a short phrase for logs and dry-run plans,
    /// e.g. `vim.spec:42` or `file index 0 line 42`.
    pub fn describe(&self) -> String {
        match &self.file {
            DiffFile::Index(index) => format!("file index {index} line {}", self.line),
            DiffFile::Name(filename) => format!("{filename}:{}", self.line),
        }
    }
}

/// Validate a diff filename: present and free of control
/// characters. The name is matched against the request diff by
/// the server, so its shape is the server's to judge.
fn validate_diff_filename(filename: &str) -> Result<String, GeectlError> {
    if filename.is_empty() || filename.chars().any(char::is_control) {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!("invalid diff filename: {filename:?}"),
        ));
    }
    Ok(filename.to_string())
}

/// Validate a diff revision pin: absent is fine, present must be
/// one token. The value is recorded verbatim by the server and
/// compared against the action's revisions, so its shape is the
/// server's to judge.
fn validate_diff_rev(label: &str, rev: Option<&str>) -> Result<Option<String>, GeectlError> {
    match rev {
        None => Ok(None),
        Some(value)
            if !value.is_empty() && !value.chars().any(|c| c.is_whitespace() || c.is_control()) =>
        {
            Ok(Some(value.to_string()))
        }
        Some(value) => Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!("invalid {label}: {value:?}"),
        )),
    }
}

/// Where a new request comment lands: the request action it is
/// created on, selected by target or by action id (never both:
/// a contradictory pair has no defined precedence), and the diff
/// position it is anchored to, when it is a diff comment. With no
/// selection the comment lands on the request itself, or on its
/// only action when a diff position is given. Built through
/// [`CommentAnchor::new`], so an invalid selection fails before
/// any request is sent.
///
/// The anchor parameters are the server's diff-comment create
/// parameters (openSUSE/open-build-service#20687, still open): a
/// server without them ignores the parameters and creates a
/// plain request comment. A diff anchor is checked by re-read
/// after the post and fails then when no new comment carries
/// the rendered target, file, and line; the list renders those
/// three only, so an index-named file, revision pins, an
/// action-id selection, and a target without its package are
/// not fully verifiable ([`CommentAnchor::diff_anchor_fully_verifiable`])
/// and callers must report such an anchor unverified. An
/// action-only anchor (target or action id, no diff position)
/// cannot be verified at all, because the comment list carries
/// no action placement.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CommentAnchor {
    /// The target project of the action the comment is created
    /// on, when the target selects it.
    pub target_project: Option<String>,
    /// The target package of the action the comment is created
    /// on; absent for a project-level action.
    pub target_package: Option<String>,
    /// The id of the action the comment is created on, when the
    /// id selects it.
    pub action_id: Option<u64>,
    /// The diff position the comment is anchored to, when it is
    /// a diff comment.
    pub diff: Option<DiffPosition>,
}

impl CommentAnchor {
    /// Build an anchor from its parts. Each part is optional; a
    /// target package needs its project, since a package name
    /// alone names nothing, target names must be valid OBS
    /// names, and the target and the action id are refused
    /// together.
    pub fn new(
        target_project: Option<&str>,
        target_package: Option<&str>,
        action_id: Option<&str>,
        diff: Option<DiffPosition>,
    ) -> Result<Self, GeectlError> {
        let anchor = CommentAnchor {
            target_project: target_project.map(str::to_string),
            target_package: target_package.map(str::to_string),
            action_id: match action_id {
                Some(action_id) => Some(validate_positive_id(action_id, "comment action id")?),
                None => None,
            },
            diff,
        };
        anchor.validate()?;
        Ok(anchor)
    }

    /// Refuse an anchor whose parts do not form one: a package
    /// without its project, a target beside an action id, an
    /// invalid target name, a zero action id, or an invalid diff
    /// position. [`CommentAnchor::new`] validates on
    /// construction; this re-checks an anchor built field by
    /// field.
    pub fn validate(&self) -> Result<(), GeectlError> {
        if self.target_project.is_some() && self.action_id.is_some() {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "a comment anchor selects its action by target or by action id, not both",
            ));
        }
        if self.target_package.is_some() && self.target_project.is_none() {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "a comment anchored to a target package needs its target project",
            ));
        }
        if let Some(project) = &self.target_project
            && !valid_obs_name(project)
        {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("invalid OBS project name: {project:?}"),
            ));
        }
        if let Some(package) = &self.target_package
            && !valid_obs_name(package)
        {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("invalid OBS package name: {package:?}"),
            ));
        }
        if self.action_id == Some(0) {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "a comment action id is a positive number",
            ));
        }
        if let Some(diff) = &self.diff {
            diff.validate()?;
        }
        Ok(())
    }

    /// True when the anchor selects nothing: the comment lands
    /// on the request itself.
    pub fn is_empty(&self) -> bool {
        self.target_project.is_none()
            && self.target_package.is_none()
            && self.action_id.is_none()
            && self.diff.is_none()
    }

    /// Whether a re-read comment carries this anchor's diff
    /// position: the line, the file when the anchor named it,
    /// and the target when the anchor named it (both halves
    /// exactly, a project alone as its prefix). False
    /// when the anchor has no diff position or the comment is
    /// plain — a server without diff-comment create ignores the
    /// anchor parameters, and the plain comment it creates
    /// matches nothing. An index-named file and revision pins
    /// cannot be checked: the list renders the filename, target,
    /// and line only.
    pub(crate) fn diff_anchor_matches(&self, diff: Option<&DiffAnchor>) -> bool {
        let Some(position) = &self.diff else {
            return false;
        };
        let Some(diff) = diff else {
            return false;
        };
        if diff.line != position.line {
            return false;
        }
        if let DiffFile::Name(filename) = &position.file
            && diff.file != *filename
        {
            return false;
        }
        if let (Some(project), Some(package)) = (&self.target_project, &self.target_package)
            && diff.target != format!("{project}/{package}")
        {
            return false;
        }
        if let (Some(project), None) = (&self.target_project, &self.target_package)
            && diff.target != *project
            && !diff.target.starts_with(&format!("{project}/"))
        {
            return false;
        }
        true
    }

    /// Whether the comment list renders every part of this
    /// anchor, so a re-read match verifies the whole landing:
    /// a diff position naming its file by name, no revision
    /// pins, and the target project and package both named.
    /// An index-named file, a revision pin, an action-id
    /// selection, a target without its package, and a diff
    /// position with no target are checked only in part by
    /// the re-read (rendered target, file, and line) and are
    /// not fully verifiable; an action-only anchor is not
    /// verifiable at all.
    pub fn diff_anchor_fully_verifiable(&self) -> bool {
        let Some(diff) = &self.diff else {
            return false;
        };
        matches!(diff.file, DiffFile::Name(_))
            && diff.source_rev.is_none()
            && diff.target_rev.is_none()
            && self.target_project.is_some()
            && self.target_package.is_some()
            && self.action_id.is_none()
    }

    /// The anchor as a short phrase for logs and dry-run plans,
    /// e.g. `openSUSE:Factory/vim vim.spec:42` or
    /// `action 7 file index 0 line 42`. Empty when the anchor
    /// selects nothing.
    pub fn describe(&self) -> String {
        let mut parts: Vec<String> = Vec::new();
        if let Some(project) = &self.target_project {
            match &self.target_package {
                Some(package) => parts.push(format!("{project}/{package}")),
                None => parts.push(project.clone()),
            }
        }
        if let Some(action_id) = self.action_id {
            parts.push(format!("action {action_id}"));
        }
        if let Some(diff) = &self.diff {
            parts.push(diff.describe());
        }
        parts.join(" ")
    }

    /// The anchor as create query pairs, in parameter order.
    pub(crate) fn query_pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs: Vec<(&'static str, String)> = Vec::new();
        if let Some(project) = &self.target_project {
            pairs.push(("target_project", project.clone()));
        }
        if let Some(package) = &self.target_package {
            pairs.push(("target_package", package.clone()));
        }
        if let Some(action_id) = self.action_id {
            pairs.push(("action_id", action_id.to_string()));
        }
        if let Some(diff) = &self.diff {
            match &diff.file {
                DiffFile::Index(index) => {
                    pairs.push(("diff_file_index", index.to_string()));
                }
                DiffFile::Name(filename) => {
                    pairs.push(("filename", filename.clone()));
                }
            }
            pairs.push(("diff_line_number", diff.line.to_string()));
            if let Some(source_rev) = &diff.source_rev {
                pairs.push(("source_rev", source_rev.clone()));
            }
            if let Some(target_rev) = &diff.target_rev {
                pairs.push(("target_rev", target_rev.clone()));
            }
        }
        pairs
    }
}

/// Split the diff anchor out of a comment body the server rendered
/// for a comment on a diff: `Inline comment for target: '<target>',
/// file: '<file>', and line: <line>:\n\n<body>`. The anchor is the
/// server's rendering of the comment's diff position — the API
/// carries no separate diff attributes — so the split is strict:
/// anything that is not exactly that shape reads as a plain comment
/// with its body untouched.
pub(crate) fn split_inline_comment(body: &str) -> (Option<DiffAnchor>, &str) {
    let Some(rest) = body.strip_prefix("Inline comment for target: '") else {
        return (None, body);
    };
    let Some((target, rest)) = rest.split_once("', file: '") else {
        return (None, body);
    };
    if target.is_empty() {
        return (None, body);
    }
    let Some((file, rest)) = rest.split_once("', and line: ") else {
        return (None, body);
    };
    if file.is_empty() {
        return (None, body);
    }
    let Some((line, rest)) = rest.split_once(":\n\n") else {
        return (None, body);
    };
    let Ok(line) = line.parse::<u64>() else {
        return (None, body);
    };
    if line == 0 {
        return (None, body);
    }
    (
        Some(DiffAnchor {
            target: target.to_string(),
            file: file.to_string(),
            line,
        }),
        rest,
    )
}

/// One comment on a request: who left it, when, what it says, and
/// which comment it replies to, when it is a reply. Comments on a
/// request and comments on its actions are listed together, in id
/// order — the server sorts them, and a threaded reply carries its
/// parent's id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestComment {
    /// The comment's id, for threading replies under it.
    pub id: u64,
    /// Who left the comment.
    pub who: String,
    /// When the comment was left.
    pub when: String,
    /// The comment this one replies to, when it is a reply.
    pub parent_id: Option<u64>,
    /// The comment's text.
    pub body: String,
    /// Where the comment is anchored, when it is a comment on a
    /// diff: the target it discusses, the file, and the line. `None`
    /// on a plain comment — the server renders the anchor into the
    /// body of a diff comment, and the parse splits it out.
    pub diff: Option<DiffAnchor>,
}

/// Parse a `<comments>` document — the shape the comment list returns
/// — into the comments it carries, in document order. The root
/// names its request (`request="…"`), as the server renders it;
/// a document naming none is not a comment list this parser
/// reads. An empty document reads as an empty list: a request
/// with no comments is a normal request. Anything the parser
/// does not recognise — an unknown child element, a missing
/// required attribute, a reply whose parent is not in the
/// document, a parent cycle — fails the whole document.
pub fn parse_comments(body: &str) -> Option<Vec<RequestComment>> {
    parse_comments_document(body).map(|(_, comments)| comments)
}

/// Parse a `<comments>` document with the request id it names:
/// the list leaf judges that identity against the request it
/// asked for, so a document naming no request — or another
/// one — never reads as the asked request's comments.
fn parse_comments_document(body: &str) -> Option<(u64, Vec<RequestComment>)> {
    if !body.contains("<comments") {
        return None;
    }
    let root = parse_root(body.trim(), "comments")?;
    if !attrs_within(&root, &["request"]) {
        return None;
    }
    let document_id = canonical_id(&attr_value(root.attrs, "request")?)?;
    let mut comments = Vec::new();
    let mut seen_ids: HashSet<u64> = HashSet::new();
    for child in child_elements(root.inner)? {
        if child.name != "comment" || !attrs_within(&child, &["id", "who", "when", "parent"]) {
            return None;
        }
        let id = canonical_id(&attr_value(child.attrs, "id")?)?;
        let who = attr_value(child.attrs, "who")?;
        let when = attr_value(child.attrs, "when")?;
        if who.trim().is_empty() || when.trim().is_empty() {
            return None;
        }
        let parent_id = match attr_value(child.attrs, "parent") {
            // A blank parent names no parent, like every other
            // blank optional.
            Some(value) if value.trim().is_empty() => None,
            Some(value) => Some(canonical_id(&value)?),
            None => None,
        };
        if !seen_ids.insert(id) {
            return None;
        }
        let body = leaf_text(child.inner)?;
        // A comment on a diff carries its anchor in the body the
        // server renders; the split recovers it, and the body keeps
        // only the commenter's text.
        let (diff, body) = split_inline_comment(&body);
        comments.push(RequestComment {
            id,
            who,
            when,
            parent_id,
            body: body.to_string(),
            diff,
        });
    }
    // Every reply threads onto a comment in the document, and
    // the threading is acyclic: a dangling parent or a cycle is
    // a shape a consumer walking the thread cannot judge, so
    // the document fails rather than handing it over.
    {
        use std::collections::HashMap;
        let parents: HashMap<u64, Option<u64>> = comments
            .iter()
            .map(|comment| (comment.id, comment.parent_id))
            .collect();
        if comments.iter().any(|comment| {
            comment
                .parent_id
                .is_some_and(|parent| !parents.contains_key(&parent))
        }) {
            return None;
        }
        let mut settled: HashSet<u64> = HashSet::new();
        for comment in &comments {
            let mut path: Vec<u64> = Vec::new();
            let mut seen: HashSet<u64> = HashSet::new();
            let mut current = Some(comment.id);
            while let Some(id) = current {
                if settled.contains(&id) {
                    break;
                }
                if !seen.insert(id) {
                    return None;
                }
                path.push(id);
                current = parents.get(&id).copied().flatten();
            }
            settled.extend(path);
        }
    }
    Some((document_id, comments))
}

/// Who a review is asked of: a user, a group, a project, or a
/// project/package pair. At least one of user, group, and project is
/// required — the server refuses a review asked of nobody — and a
/// package review needs its project, since a package name alone
/// names nothing. Built through [`ReviewTarget::new`], so an invalid
/// target fails before any request is sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReviewTarget {
    /// The user the review is asked of, when it names one.
    pub by_user: Option<String>,
    /// The group the review is asked of, when it names one.
    pub by_group: Option<String>,
    /// The project the review is asked of, when it names one.
    pub by_project: Option<String>,
    /// The package the review is asked of, when it names one.
    pub by_package: Option<String>,
}

impl ReviewTarget {
    /// Build a review target from its parts. Each part is optional;
    /// a blank string for a part is refused rather than silently
    /// dropped, a user must be a valid OBS login, a group a valid
    /// OBS name, and a project or package name a valid OBS name.
    pub fn new(
        by_user: Option<&str>,
        by_group: Option<&str>,
        by_project: Option<&str>,
        by_package: Option<&str>,
    ) -> Result<Self, GeectlError> {
        let by_user = validate_review_party("user", by_user)?;
        let by_group = validate_review_party("group", by_group)?;
        let by_project = match by_project {
            Some("") => {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    "a review project name must not be empty",
                ));
            }
            Some(value) if !valid_obs_name(value) => {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!("invalid OBS project name: {value:?}"),
                ));
            }
            Some(value) => Some(value.to_string()),
            None => None,
        };
        let by_package = match by_package {
            Some("") => {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    "a review package name must not be empty",
                ));
            }
            Some(value) if !valid_obs_name(value) => {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!("invalid OBS package name: {value:?}"),
                ));
            }
            Some(value) => Some(value.to_string()),
            None => None,
        };
        if by_user.is_none() && by_group.is_none() && by_project.is_none() {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "a review must be asked of a user, a group, or a project",
            ));
        }
        if by_package.is_some() && by_project.is_none() {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "a review asked of a package needs its project",
            ));
        }
        Ok(ReviewTarget {
            by_user,
            by_group,
            by_project,
            by_package,
        })
    }

    /// Re-validate a target built field by field (the fields are
    /// public): the same rules [`ReviewTarget::new`] enforces, so
    /// a literal target cannot send a bare or malformed review
    /// query the constructor would have refused.
    pub fn validate(&self) -> Result<(), GeectlError> {
        Self::new(
            self.by_user.as_deref(),
            self.by_group.as_deref(),
            self.by_project.as_deref(),
            self.by_package.as_deref(),
        )
        .map(|_| ())
    }
}

/// Validate one review party: absent is fine; a user must be a
/// valid OBS login and a group a valid OBS name. A blank or
/// padded spelling names nobody the server holds — a login may
/// carry an internal space, but never only spaces, and a padded
/// login is a different name than the one asked for.
fn validate_review_party(label: &str, value: Option<&str>) -> Result<Option<String>, GeectlError> {
    match value {
        Some(value) if value.trim().is_empty() => Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!("a review {label} name must not be empty"),
        )),
        Some(value) => {
            let valid = if label == "user" {
                valid_obs_login(value) && value.trim() == value
            } else {
                valid_obs_name(value)
            };
            if valid {
                Ok(Some(value.to_string()))
            } else {
                Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!("invalid OBS review {label} name: {value:?}"),
                ))
            }
        }
        None => Ok(None),
    }
}

impl ReviewTarget {
    /// The target as a short phrase for logs and dry-run plans, e.g.
    /// `user Admin`, `group reviewers`, `project openSUSE:Factory`,
    /// `project openSUSE:Factory/package foo`. The parts present are
    /// joined with `, `.
    pub fn describe(&self) -> String {
        let mut parts: Vec<String> = Vec::new();
        if let Some(by_user) = &self.by_user {
            parts.push(format!("user {by_user}"));
        }
        if let Some(by_group) = &self.by_group {
            parts.push(format!("group {by_group}"));
        }
        if let Some(by_project) = &self.by_project {
            match &self.by_package {
                Some(by_package) => {
                    parts.push(format!("project {by_project}/package {by_package}"));
                }
                None => parts.push(format!("project {by_project}")),
            }
        }
        parts.join(", ")
    }
}

/// One XPath predicate over the request XML, for the `match=`
/// parameter of the request search. The tree carries the precedence:
/// `and` binds tighter than `or`, and rendering parenthesises a child
/// whose operator differs from its parent's, so the string reads back
/// with the same grouping the tree has. A leaf is a single comparison
/// (`@name='foo'`, `contains(@name, 'foo')`); `Pred` is an element
/// predicate (`state[@name='new']`) — the brackets scope the inner
/// query, so it never needs parens of its own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum XpathQuery {
    /// No predicate; renders as the empty string.
    Empty,
    /// `path='value'`.
    Eq(String, String),
    /// `not(inner)`.
    Not(Box<XpathQuery>),
    /// `contains(path, 'value')`.
    Contains(String, String),
    /// `path>='value'`.
    Ge(String, String),
    /// `left and right`.
    And(Box<XpathQuery>, Box<XpathQuery>),
    /// `left or right`.
    Or(Box<XpathQuery>, Box<XpathQuery>),
    /// `element[inner]`.
    Pred(String, Box<XpathQuery>),
}

impl XpathQuery {
    /// The `and` of several queries, left-associated, skipping empty
    /// ones. No queries reads as the empty query.
    pub fn and_all(queries: Vec<XpathQuery>) -> XpathQuery {
        queries
            .into_iter()
            .filter(|query| *query != XpathQuery::Empty)
            .reduce(|left, right| XpathQuery::And(Box::new(left), Box::new(right)))
            .unwrap_or(XpathQuery::Empty)
    }

    /// The `or` of several queries, left-associated, skipping empty
    /// ones. No queries reads as the empty query.
    pub fn or_all(queries: Vec<XpathQuery>) -> XpathQuery {
        queries
            .into_iter()
            .filter(|query| *query != XpathQuery::Empty)
            .reduce(|left, right| XpathQuery::Or(Box::new(left), Box::new(right)))
            .unwrap_or(XpathQuery::Empty)
    }

    /// `path='value1' or path='value2' …` for a list of values. An
    /// empty list reads as the empty query.
    pub fn eq_list(path: &str, values: &[String]) -> XpathQuery {
        XpathQuery::or_all(
            values
                .iter()
                .map(|value| XpathQuery::Eq(path.to_string(), value.clone()))
                .collect(),
        )
    }
}

/// Render `value` as an XPath string literal. XPath 1.0 has no
/// string escape, so a value without a single quote reads as a
/// plain `'...'` literal, while a value carrying one — a
/// server-valid login like `o'brien` — reads as
/// `concat('o', "'", 'brien')`: the quote is a separate
/// double-quoted literal, never a break out of the string. A value
/// is never refused for carrying a quote; the literal builder owns
/// quoting, so no caller can interpolate a value raw.
pub(crate) fn xpath_string_literal(value: &str) -> String {
    if !value.contains('\'') {
        return format!("'{value}'");
    }
    let parts: Vec<String> = value.split('\'').map(|part| format!("'{part}'")).collect();
    format!("concat({})", parts.join(", \"'\", "))
}

impl fmt::Display for XpathQuery {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            XpathQuery::Empty => Ok(()),
            XpathQuery::Eq(path, value) => write!(f, "{path}={}", xpath_string_literal(value)),
            XpathQuery::Not(inner) => write!(f, "not({inner})"),
            XpathQuery::Contains(path, value) => {
                write!(f, "contains({path}, {})", xpath_string_literal(value))
            }
            XpathQuery::Ge(path, value) => write!(f, "{path}>={}", xpath_string_literal(value)),
            XpathQuery::And(left, right) => {
                let rendered_left = render_xpath_child(left, true);
                let rendered_right = render_xpath_child(right, true);
                write!(f, "{rendered_left} and {rendered_right}")
            }
            XpathQuery::Or(left, right) => {
                let rendered_left = render_xpath_child(left, false);
                let rendered_right = render_xpath_child(right, false);
                write!(f, "{rendered_left} or {rendered_right}")
            }
            XpathQuery::Pred(element, inner) => write!(f, "{element}[{inner}]"),
        }
    }
}

/// Render a child of an `and` (`is_and`) or `or` node: a child whose
/// operator differs from its parent's is parenthesised, so the
/// precedence the tree carries survives the flat string; a child with
/// the same operator, or a leaf, renders bare. An `and` of two `and`s
/// reads flat (`a and b and c`); an `or` under an `and` reads
/// parenthesised (`(a or b) and c`).
fn render_xpath_child(child: &XpathQuery, is_and: bool) -> String {
    let differs = match child {
        XpathQuery::And(..) => !is_and,
        XpathQuery::Or(..) => is_and,
        _ => false,
    };
    if differs {
        format!("({child})")
    } else {
        format!("{child}")
    }
}

/// The action types the request search can filter by: exactly the
/// types [`RequestAction`] parses. An unknown type in a search would
/// match nothing on the server, so the builder refuses it instead.
const KNOWN_ACTION_TYPES: &[&str] = &[
    "submit",
    "delete",
    "add_role",
    "set_bugowner",
    "change_devel",
    "maintenance_incident",
    "maintenance_release",
    "release",
];

/// A login's incoming-request queue, in the OBS UI's task
/// buckets (`User#tasks`): the requests awaiting that login's
/// action, split by why they await it. The buckets are
/// state-disjoint — declined, new, review — so [`Self::total`]
/// is the UI's open-request count with no double counting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncomingRequests {
    /// The login the queue was enumerated for.
    pub login: String,
    /// The groups the login belongs to, whose group-asked
    /// reviews and group-held maintainer roles count as the
    /// login's own.
    pub groups: Vec<String>,
    /// Projects the login maintains, directly or through a
    /// group: the implicit-review targets.
    pub maintained_projects: Vec<String>,
    /// `(project, package)` pairs the login maintains outside
    /// its maintained projects.
    pub maintained_packages: Vec<(String, String)>,
    /// Own requests in `declined` state: back with the creator.
    pub declined: Vec<Request>,
    /// Requests in `new` state targeting a maintained project
    /// or package: awaiting a maintainer decision, whoever
    /// filed them.
    pub incoming: Vec<Request>,
    /// Requests in `review` state with an open review addressed
    /// to the login, one of its groups, a maintained project,
    /// or a maintained package — excluding the login's own
    /// creations, as the UI does.
    pub reviews: Vec<Request>,
}

impl IncomingRequests {
    /// The UI task count: every bucket's requests.
    pub fn total(&self) -> usize {
        self.declined.len() + self.incoming.len() + self.reviews.len()
    }
}

/// A typed request search: the filters for `GET /search/request`,
/// built into the `match=` expression the server evaluates. Every
/// filter is a list, and a list matches when any of its values
/// matches; the filters themselves are `and`-joined. The clause order
/// is fixed (ids, projects, packages, source, target, creators, who,
/// reviewers, states, since, types, exclusions), so the same search always
/// builds the same expression.
///
/// The states default to the open states — `new`, `review`,
/// `declined` — the set a tool triaging open work wants. With a
/// reviewer or reviewer-group filter the default narrows to `new`
/// and `review`: a declined or accepted request keeps its open
/// reviews, so it is not awaiting review. Pass an explicit
/// (possibly empty) state list to override: an empty list means no
/// state filter at all.
///
/// The `source_packages` / `target_packages` filters use the
/// singular attribute (`source[@package='…']`): the search engine's
/// whitelist has `source/@package` and `target/@package` and no
/// plural form, so the plural is refused by the server with 400.
///
/// History: `with_history` adds the creation entry and the request
/// history to each result; `with_full_history` adds all history
/// elements. When both are set the server prefers the full history.
///
/// `since` matches requests with a history entry at or after the
/// date, or a last update at or after it: the
/// `history[@when >= ...] or state[@when >= ...]` predicate. The
/// history branch alone never matches a request that has no
/// request-history rows — filing one creates none (there is no
/// creation history element; the creation entry in rendered output
/// is synthesised from the filing time) — so any `--since` would
/// hide a freshly filed request. The state branch covers that
/// case: `state/@when` is the request row's last-update timestamp,
/// which is the filing time for an untouched request, and every
/// history-creating event also saves the row. The converse does not
/// hold: the timestamp also moves on touches that create no
/// request-history row (approver, review changes), so `--since` is
/// a superset of history activity.
#[derive(Debug, Clone, Default)]
pub struct RequestSearch {
    /// Match requests with one of these numbers.
    request_ids: Vec<u64>,
    /// Match requests whose source or target project is one of these.
    projects: Vec<String>,
    /// Match requests whose source or target package is one of these.
    packages: Vec<String>,
    /// Match requests whose source project is one of these.
    source_projects: Vec<String>,
    /// Match requests whose source package is one of these.
    source_packages: Vec<String>,
    /// Match requests whose target project is one of these.
    target_projects: Vec<String>,
    /// Match requests whose target package is one of these.
    target_packages: Vec<String>,
    /// Match requests whose target is exactly one of these
    /// `(project, package)` pairs. Unlike the separate project
    /// and package lists, pairs never cross-admit: a request
    /// targeting project A package Y does not match the pairs
    /// `(A, X)` and `(B, Y)`.
    target_pairs: Vec<(String, String)>,
    /// Match requests created by one of these users.
    creators: Vec<String>,
    /// Match requests one of these users interacted with (as the last
    /// actor on the state, or in the history).
    who: Vec<String>,
    /// Match requests with an open review addressed to one of these
    /// users (`by_user`, state `new`).
    reviewers: Vec<String>,
    /// Match requests with an open review addressed to one of these
    /// groups (`by_group`, state `new`).
    reviewer_groups: Vec<String>,
    /// Match requests with an open review addressed to one of
    /// these projects (`by_project`, state `new`): any maintainer
    /// of the project is asked. A review addressed to a package
    /// of the project also carries `by_project`, so this matches
    /// those too, as the OBS UI's involved-reviews queue does.
    reviewer_projects: Vec<String>,
    /// Match requests with an open review addressed to exactly
    /// one of these `(project, package)` pairs (`by_project` and
    /// `by_package` on the same review, state `new`): any
    /// maintainer of the package is asked. Pairs never
    /// cross-admit, unlike separate project/package lists.
    reviewer_pairs: Vec<(String, String)>,
    /// Match requests in one of these states. `None` is the default
    /// open states; `Some(vec![])` is no state filter.
    states: Option<Vec<RequestState>>,
    /// Match requests with an action of one of these types.
    types: Vec<String>,
    /// Exclude requests targeting one of these projects.
    exclude_target_projects: Vec<String>,
    /// Include the creation entry and the request history in each
    /// result.
    pub(crate) with_history: bool,
    /// Include all history elements in each result.
    with_full_history: bool,
    /// Match requests with a history entry at or after this date,
    /// or a last update at or after it, as `YYYY-MM-DD` or
    /// `YYYY-MM-DDTHH:MM:SS`. A date alone reads as midnight.
    since: Option<String>,
    /// Ask the server for at most this many matches. The server
    /// reports the full match count in `matches` and returns only
    /// the first `limit` requests, in the server's order.
    limit: Option<usize>,
}

impl RequestSearch {
    /// An empty search: the default open states, no other filter, no
    /// history.
    pub fn new() -> Self {
        RequestSearch::default()
    }

    /// Match requests with one of these numbers.
    pub fn request_ids(mut self, request_ids: Vec<u64>) -> Self {
        self.request_ids = request_ids;
        self
    }

    /// Match requests whose source or target project is one of these.
    pub fn projects(mut self, projects: Vec<String>) -> Self {
        self.projects = projects;
        self
    }

    /// Match requests whose source or target package is one of these.
    pub fn packages(mut self, packages: Vec<String>) -> Self {
        self.packages = packages;
        self
    }

    /// Match requests whose source project is one of these.
    pub fn source_projects(mut self, source_projects: Vec<String>) -> Self {
        self.source_projects = source_projects;
        self
    }

    /// Match requests whose source package is one of these.
    pub fn source_packages(mut self, source_packages: Vec<String>) -> Self {
        self.source_packages = source_packages;
        self
    }

    /// Match requests whose target project is one of these.
    pub fn target_projects(mut self, target_projects: Vec<String>) -> Self {
        self.target_projects = target_projects;
        self
    }

    /// Match requests whose target package is one of these.
    pub fn target_packages(mut self, target_packages: Vec<String>) -> Self {
        self.target_packages = target_packages;
        self
    }

    /// Match requests whose target is exactly one of these
    /// `(project, package)` pairs, never a cross product of the
    /// projects and packages named.
    pub fn target_pairs(mut self, target_pairs: Vec<(String, String)>) -> Self {
        self.target_pairs = target_pairs;
        self
    }

    /// Match requests created by one of these users.
    pub fn creators(mut self, creators: Vec<String>) -> Self {
        self.creators = creators;
        self
    }

    /// Match requests one of these users interacted with.
    pub fn who(mut self, who: Vec<String>) -> Self {
        self.who = who;
        self
    }

    /// Match requests with an open review addressed to one of these
    /// users.
    pub fn reviewers(mut self, reviewers: Vec<String>) -> Self {
        self.reviewers = reviewers;
        self
    }

    /// Match requests with an open review addressed to one of these
    /// groups.
    pub fn reviewer_groups(mut self, reviewer_groups: Vec<String>) -> Self {
        self.reviewer_groups = reviewer_groups;
        self
    }

    /// Match requests with an open review addressed to one of
    /// these projects.
    pub fn reviewer_projects(mut self, reviewer_projects: Vec<String>) -> Self {
        self.reviewer_projects = reviewer_projects;
        self
    }

    /// Match requests with an open review addressed to exactly
    /// one of these `(project, package)` pairs, never a cross
    /// product of the projects and packages named.
    pub fn reviewer_pairs(mut self, reviewer_pairs: Vec<(String, String)>) -> Self {
        self.reviewer_pairs = reviewer_pairs;
        self
    }

    /// Whether any reviewer filter is set: user, group, project,
    /// or package pair. The default state set narrows when one
    /// is, and the incoming queue builds on the same rule.
    fn has_reviewer_filter(&self) -> bool {
        !self.reviewers.is_empty()
            || !self.reviewer_groups.is_empty()
            || !self.reviewer_projects.is_empty()
            || !self.reviewer_pairs.is_empty()
    }

    /// The states this search will ask for: the explicit list, or
    /// the default for its filters (open states with a reviewer
    /// filter, open-or-declined without).
    fn resolved_states(&self) -> Vec<RequestState> {
        match &self.states {
            Some(states) => states.clone(),
            None if self.has_reviewer_filter() => RequestState::OPEN_STATES.to_vec(),
            None => RequestState::open_or_declined_states(),
        }
    }

    /// Match requests in one of these states. An empty list means no
    /// state filter at all.
    pub fn states(mut self, states: Vec<RequestState>) -> Self {
        self.states = Some(states);
        self
    }

    /// Match requests with an action of one of these types.
    pub fn types(mut self, types: Vec<String>) -> Self {
        self.types = types;
        self
    }

    /// Exclude requests targeting one of these projects.
    pub fn exclude_target_projects(mut self, exclude_target_projects: Vec<String>) -> Self {
        self.exclude_target_projects = exclude_target_projects;
        self
    }

    /// Include the creation entry and the request history in each
    /// result.
    pub fn with_history(mut self, with_history: bool) -> Self {
        self.with_history = with_history;
        self
    }

    /// Include all history elements in each result.
    pub fn with_full_history(mut self, with_full_history: bool) -> Self {
        self.with_full_history = with_full_history;
        self
    }

    /// Match requests with a history entry at or after this date,
    /// or a last update at or after it.
    /// The value is validated by [`RequestSearch::match_expr`]; an
    /// invalid date fails the search as `InvalidInput` before any
    /// request is made.
    pub fn since(mut self, since: String) -> Self {
        self.since = Some(since);
        self
    }

    /// Ask the server for at most this many matches. A limit of 0 is
    /// refused by [`ObsClient::search_requests`] as `InvalidInput`:
    /// the server reads an explicit `limit=0` as zero rows, never as
    /// unlimited.
    pub fn limit(mut self, limit: usize) -> Self {
        self.limit = Some(limit);
        self
    }

    /// The requested bound, when one was set.
    pub fn limit_value(&self) -> Option<usize> {
        self.limit
    }

    /// Whether the search asks for the request history.
    pub fn wants_history(&self) -> bool {
        self.with_history
    }

    /// Whether the search asks for the full history.
    pub fn wants_full_history(&self) -> bool {
        self.with_full_history
    }

    /// Build the `match=` expression for this search. Every value is
    /// validated first: project and package names must be valid OBS
    /// names, user names must be non-empty, and action types must be
    /// ones the server renders. A user name carrying a single quote
    /// is not refused: the literal renders it with `concat()`, so a
    /// server-valid login like `o'brien` is checked, never dropped.
    /// A search with no filter at all — no clause, not even a state —
    /// is refused too: the server answers an empty `match=` with 400
    /// (`empty_match`), so there is no unfiltered search.
    pub fn match_expr(&self) -> Result<String, GeectlError> {
        for (label, values) in [
            ("project", &self.projects),
            ("package", &self.packages),
            ("source project", &self.source_projects),
            ("source package", &self.source_packages),
            ("target project", &self.target_projects),
            ("target package", &self.target_packages),
            ("excluded target project", &self.exclude_target_projects),
        ] {
            for value in values {
                if !valid_obs_name(value) {
                    return Err(GeectlError::new(
                        ErrorKind::InvalidInput,
                        format!("invalid OBS {label} name: {value:?}"),
                    ));
                }
            }
        }
        for (project, package) in &self.target_pairs {
            for (label, value) in [("target project", project), ("target package", package)] {
                if !valid_obs_name(value) {
                    return Err(GeectlError::new(
                        ErrorKind::InvalidInput,
                        format!("invalid OBS {label} name: {value:?}"),
                    ));
                }
            }
        }
        for project in &self.reviewer_projects {
            if !valid_obs_name(project) {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!("invalid OBS reviewer project name: {project:?}"),
                ));
            }
        }
        for (project, package) in &self.reviewer_pairs {
            for (label, value) in [("reviewer project", project), ("reviewer package", package)] {
                if !valid_obs_name(value) {
                    return Err(GeectlError::new(
                        ErrorKind::InvalidInput,
                        format!("invalid OBS {label} name: {value:?}"),
                    ));
                }
            }
        }
        for (label, values) in [
            ("creator", &self.creators),
            ("user", &self.who),
            ("reviewer", &self.reviewers),
            ("reviewer group", &self.reviewer_groups),
        ] {
            for value in values {
                validate_xpath_value(label, value)?;
            }
        }
        for action_type in &self.types {
            if !KNOWN_ACTION_TYPES.contains(&action_type.as_str()) {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!(
                        "unknown request action type: {action_type:?} (known: {})",
                        KNOWN_ACTION_TYPES.join(", ")
                    ),
                ));
            }
        }
        if self.request_ids.contains(&0) {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "a request search id must be at least 1",
            ));
        }
        let mut clauses: Vec<XpathQuery> = Vec::new();
        if !self.request_ids.is_empty() {
            let ids: Vec<String> = self.request_ids.iter().map(|id| id.to_string()).collect();
            clauses.push(XpathQuery::eq_list("@id", &ids));
        }
        if !self.projects.is_empty() {
            clauses.push(XpathQuery::Or(
                Box::new(XpathQuery::Pred(
                    "source".to_string(),
                    Box::new(XpathQuery::eq_list("@project", &self.projects)),
                )),
                Box::new(XpathQuery::Pred(
                    "target".to_string(),
                    Box::new(XpathQuery::eq_list("@project", &self.projects)),
                )),
            ));
        }
        if !self.packages.is_empty() {
            clauses.push(XpathQuery::Or(
                Box::new(XpathQuery::Pred(
                    "source".to_string(),
                    Box::new(XpathQuery::eq_list("@package", &self.packages)),
                )),
                Box::new(XpathQuery::Pred(
                    "target".to_string(),
                    Box::new(XpathQuery::eq_list("@package", &self.packages)),
                )),
            ));
        }
        if !self.source_projects.is_empty() {
            clauses.push(XpathQuery::Pred(
                "source".to_string(),
                Box::new(XpathQuery::eq_list("@project", &self.source_projects)),
            ));
        }
        if !self.source_packages.is_empty() {
            clauses.push(XpathQuery::Pred(
                "source".to_string(),
                Box::new(XpathQuery::eq_list("@package", &self.source_packages)),
            ));
        }
        if !self.target_projects.is_empty() {
            clauses.push(XpathQuery::Pred(
                "target".to_string(),
                Box::new(XpathQuery::eq_list("@project", &self.target_projects)),
            ));
        }
        if !self.target_packages.is_empty() {
            clauses.push(XpathQuery::Pred(
                "target".to_string(),
                Box::new(XpathQuery::eq_list("@package", &self.target_packages)),
            ));
        }
        if !self.target_pairs.is_empty() {
            // One predicate per pair, or-joined: the project and
            // package of a pair must match the same target, so
            // the pairs never cross-admit another pair's package
            // in this pair's project.
            clauses.push(XpathQuery::or_all(
                self.target_pairs
                    .iter()
                    .map(|(project, package)| {
                        XpathQuery::Pred(
                            "target".to_string(),
                            Box::new(XpathQuery::and_all(vec![
                                XpathQuery::Eq("@project".to_string(), project.clone()),
                                XpathQuery::Eq("@package".to_string(), package.clone()),
                            ])),
                        )
                    })
                    .collect(),
            ));
        }
        if !self.creators.is_empty() {
            clauses.push(XpathQuery::eq_list("@creator", &self.creators));
        }
        if !self.who.is_empty() {
            clauses.push(XpathQuery::Or(
                Box::new(XpathQuery::Pred(
                    "state".to_string(),
                    Box::new(XpathQuery::eq_list("@who", &self.who)),
                )),
                Box::new(XpathQuery::Pred(
                    "history".to_string(),
                    Box::new(XpathQuery::eq_list("@who", &self.who)),
                )),
            ));
        }
        if self.has_reviewer_filter() {
            // An open review addressed to the user, one of their
            // groups, a project they maintain, or a package they
            // maintain: `by_user`/`by_group`/`by_project`/
            // `by_package` name who the review is addressed to,
            // and `new` is the open review state. The parties
            // or-join in the one predicate: a request matches when
            // any of its open reviews is addressed to a listed
            // party. A package pair pins both attributes on the
            // same review element, so pairs never cross-admit.
            let mut parties = vec![
                XpathQuery::eq_list("@by_user", &self.reviewers),
                XpathQuery::eq_list("@by_group", &self.reviewer_groups),
                XpathQuery::eq_list("@by_project", &self.reviewer_projects),
            ];
            for (project, package) in &self.reviewer_pairs {
                parties.push(XpathQuery::and_all(vec![
                    XpathQuery::Eq("@by_project".to_string(), project.clone()),
                    XpathQuery::Eq("@by_package".to_string(), package.clone()),
                ]));
            }
            clauses.push(XpathQuery::Pred(
                "review".to_string(),
                Box::new(XpathQuery::and_all(vec![
                    XpathQuery::or_all(parties),
                    XpathQuery::Eq("@state".to_string(), "new".to_string()),
                ])),
            ));
        }
        // With a reviewer filter the default narrows to the
        // states a request can still be reviewed in: a declined
        // or accepted request keeps its open reviews, so it is
        // not awaiting review.
        let states = self.resolved_states();
        if !states.is_empty() {
            let values: Vec<String> = states
                .iter()
                .map(|state| state.as_str().to_string())
                .collect();
            clauses.push(XpathQuery::Pred(
                "state".to_string(),
                Box::new(XpathQuery::eq_list("@name", &values)),
            ));
        }
        if let Some(since) = &self.since {
            let normalized = parse_since_date(since)?;
            clauses.push(XpathQuery::Or(
                Box::new(XpathQuery::Pred(
                    "history".to_string(),
                    Box::new(XpathQuery::Ge("@when".to_string(), normalized.clone())),
                )),
                Box::new(XpathQuery::Pred(
                    "state".to_string(),
                    Box::new(XpathQuery::Ge("@when".to_string(), normalized)),
                )),
            ));
        }
        if !self.types.is_empty() {
            clauses.push(XpathQuery::Pred(
                "action".to_string(),
                Box::new(XpathQuery::eq_list("@type", &self.types)),
            ));
        }
        for project in &self.exclude_target_projects {
            // `target[not(@project='X')]`: no target of the request
            // is project X. The outer form `not(target[@project='X'])`
            // is refused by the server with 400 — verified live
            // against the production API — so this predicate form is
            // the only one the dialect accepts. One caveat: the
            // server evaluates the match per joined action row, so a
            // multi-action request targeting both X and another
            // project still matches via the other row, and a request
            // with no target at all is not excluded. The form is
            // exact for the overwhelmingly common single-action case.
            clauses.push(XpathQuery::Pred(
                "target".to_string(),
                Box::new(XpathQuery::Not(Box::new(XpathQuery::Eq(
                    "@project".to_string(),
                    project.clone(),
                )))),
            ));
        }
        if clauses.is_empty() {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "a request search needs at least one filter; the server refuses an empty match",
            ));
        }
        Ok(XpathQuery::and_all(clauses).to_string())
    }
}

/// Parse and normalize a `--since` date: `YYYY-MM-DD` or
/// `YYYY-MM-DDTHH:MM:SS`. A date alone normalizes to midnight
/// (`T00:00:00`). The date must be a real calendar date and the time
/// in range; anything else — a garbage string, a timezone suffix, a
/// missing field — is refused. The normalized form contains only
/// digits, `-`, `T` and `:`, so it cannot break out of the
/// single-quoted XPath literal it lands in. The server coerces an
/// unparsable date to a zero date and matches everything, so an
/// invalid value must never reach the server.
pub(crate) fn parse_since_date(value: &str) -> Result<String, GeectlError> {
    fn digits(text: &str) -> bool {
        !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit())
    }
    fn days_in_month(year: u32, month: u32) -> u32 {
        match month {
            1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
            4 | 6 | 9 | 11 => 30,
            2 => {
                if year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400))
                {
                    29
                } else {
                    28
                }
            }
            _ => 0,
        }
    }
    fn invalid(value: &str) -> GeectlError {
        GeectlError::new(
            ErrorKind::InvalidInput,
            format!("invalid --since date: {value:?} (expected YYYY-MM-DD or YYYY-MM-DDTHH:MM:SS)"),
        )
    }
    let (date, time) = match value.split_once('T') {
        Some((date, time)) => (date, Some(time)),
        None => (value, None),
    };
    let parts: Vec<&str> = date.split('-').collect();
    if parts.len() != 3
        || parts[0].len() != 4
        || parts[1].len() != 2
        || parts[2].len() != 2
        || !parts.iter().all(|part| digits(part))
    {
        return Err(invalid(value));
    }
    let year: u32 = parts[0].parse().map_err(|_| invalid(value))?;
    let month: u32 = parts[1].parse().map_err(|_| invalid(value))?;
    let day: u32 = parts[2].parse().map_err(|_| invalid(value))?;
    if year == 0 || !(1..=12).contains(&month) || day == 0 || day > days_in_month(year, month) {
        return Err(invalid(value));
    }
    let time = match time {
        None => "00:00:00".to_string(),
        Some(time) => {
            let parts: Vec<&str> = time.split(':').collect();
            if parts.len() != 3 || parts.iter().any(|part| part.len() != 2 || !digits(part)) {
                return Err(invalid(value));
            }
            let hour: u32 = parts[0].parse().map_err(|_| invalid(value))?;
            let minute: u32 = parts[1].parse().map_err(|_| invalid(value))?;
            let second: u32 = parts[2].parse().map_err(|_| invalid(value))?;
            if hour > 23 || minute > 59 || second > 59 {
                return Err(invalid(value));
            }
            time.to_string()
        }
    };
    Ok(format!("{date}T{time}"))
}

/// Validate a value that goes into an XPath string literal: it
/// must be non-empty. A single quote needs no refusal — the
/// literal is rendered by [`xpath_string_literal`], which quotes
/// one with `concat()`, so a quote can never break out of the
/// string. The empty check stays: an empty value would match
/// nothing and only ever comes from a caller bug.
fn validate_xpath_value(label: &str, value: &str) -> Result<(), GeectlError> {
    if value.is_empty() {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!("an XPath {label} value must not be empty"),
        ));
    }
    Ok(())
}

impl<'a> ObsClient<'a> {
    /// True when an open submit request targets `package`.
    ///
    /// Uses the OBS search API, matching on submit actions
    /// targeting the package in the `new`/`review` states: the
    /// engine whitelists `action/@type`, so the type filter runs
    /// server-side, and `parse_submit_request_ids` re-checks it
    /// client-side as defence-in-depth. The search has no
    /// public equivalent: it runs authenticated with the client's
    /// validated credentials — a failed check is fail-closed (an
    /// error), never "no open SR". An unexpected response (no `matches`
    /// count) is an error, not false.
    pub fn has_open_sr(&self, package: &str) -> Result<bool, GeectlError> {
        Ok(!self.open_target_request_ids(package)?.is_empty())
    }

    /// The ids of the open submit requests targeting `package` (state
    /// `new` or `review`): the id-returning form of the
    /// [`ObsClient::has_open_sr`] search. Requires credentials; an
    /// unexpected response is an error, never an empty list.
    pub(crate) fn open_target_request_ids(
        &self,
        package: &str,
    ) -> Result<Vec<String>, GeectlError> {
        let url = self.search_url(package)?;
        let body = self.http.get_with(&url, &self.credentials)?;
        parse_submit_request_ids(&body).ok_or_else(|| {
            GeectlError::new(
                ErrorKind::ServerError,
                format!("unexpected OBS search response for package {package:?}"),
            )
        })
    }

    /// The ids of the open submit requests for the same forward hop
    /// — from `source_project`/`source_package` to `target_project`/
    /// `target_package`, state `new` or `review`, created by the
    /// authenticated user: the hop-scoped form of the open
    /// submit-request search. A forward filing
    /// supersedes an earlier forward for the same hop, never an open
    /// request for the same package aimed elsewhere (a staging flow,
    /// another devel target, another source). The search scopes
    /// source and target to one action, and the parser re-checks
    /// that one action names the hop, so a multi-action request
    /// cannot match by spreading the hop across actions. Requires
    /// credentials; an unexpected response is an error, never an
    /// empty list.
    pub(crate) fn open_own_target_request_ids_for_target(
        &self,
        source_project: &str,
        source_package: &str,
        target_project: &str,
        target_package: &str,
    ) -> Result<Vec<String>, GeectlError> {
        let Some(username) = self.credentials.username() else {
            return Err(GeectlError::new(
                ErrorKind::ConfigError,
                format!(
                    "checking for open submit requests requires an OBS username — an API token carries no username ({OBS_BEARER_USERNAME_GUIDANCE})"
                ),
            ));
        };
        let url = self.search_url_for_target(
            source_project,
            source_package,
            target_project,
            target_package,
        )?;
        let body = self.http.get_with(&url, &self.credentials)?;
        parse_submit_request_ids_for_forward_hop(
            &body,
            username,
            source_project,
            source_package,
            target_project,
            target_package,
        )
        .ok_or_else(|| {
            GeectlError::new(
                ErrorKind::ServerError,
                format!("unexpected OBS search response for package {target_package:?}"),
            )
        })
    }

    /// The raw body of the open-request search for `target`: one
    /// search, shared by the id list and the creator-partitioned
    /// list, so both read the same server state.
    fn search_action_request_body(&self, target: &ActionTarget<'_>) -> Result<String, GeectlError> {
        let states = RequestState::states_xpath(RequestState::OPEN_STATES);
        let mut action_parts: Vec<String> = Vec::new();
        if let Some(source_project) = target.source_project {
            if !valid_obs_name(source_project) {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!("invalid OBS project name for source project: {source_project:?}"),
                ));
            }
            action_parts.push(format!("source/@project='{source_project}'"));
        }
        if let Some(source_package) = target.source_package {
            if !valid_obs_name(source_package) {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!("invalid OBS package name for source package: {source_package:?}"),
                ));
            }
            action_parts.push(format!("source/@package='{source_package}'"));
        }
        if !valid_obs_name(target.target_project) {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!(
                    "invalid OBS project name for target project: {:?}",
                    target.target_project
                ),
            ));
        }
        action_parts.push(format!("target/@project='{}'", target.target_project));
        if let Some(target_package) = target.target_package {
            if !valid_obs_name(target_package) {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!("invalid OBS package name for target package: {target_package:?}"),
                ));
            }
            // A delete search leaves the package out: the whole-project
            // form has no target package, and a match on one would
            // never see an open whole-project delete. A
            // maintenance-release search leaves it out too: the server
            // refuses on the target's prefix family as well as the
            // exact target, and the search match cannot express that
            // family. The parser narrows by shape instead.
            if !matches!(
                target.shape,
                ActionShape::DeleteTarget { .. } | ActionShape::MaintenanceReleaseTarget { .. }
            ) {
                action_parts.push(format!("target/@package='{target_package}'"));
            }
        }
        if let Some(target_repository) = target.target_repository
            && !valid_obs_name(target_repository)
        {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("invalid OBS repository name for target repository: {target_repository:?}"),
            ));
        }
        // Validated but never added to the match: the search
        // whitelist has no `action/target/@repository`, and a
        // delete dedup matches the project — the parser narrows
        // by shape instead.
        let match_expr = format!(
            "{states} and action/@type='{}' and action[{}]",
            target.action_type,
            action_parts.join(" and ")
        );
        let url = build_url(
            &self.base,
            &["search", "request"],
            &[("match", &match_expr)],
        );
        let body = self.http.get_with(&url, &self.credentials)?;
        Ok(body)
    }

    /// The ids of the open requests (`new` or `review` state) whose
    /// single action matches `target` exactly. The search filters on
    /// source/target, state, and action type (`action/@type`); the
    /// parser re-checks the type and narrows by shape where the
    /// search cannot — a delete search cannot match "no target
    /// package", and the incident identity includes the release
    /// project. The match mirrors the server's action identity —
    /// delete shapes are compared by subsumption, not by key (a
    /// whole-project target subsumes package/repository targets):
    /// the incident keys on target, source package, and the release
    /// project matched exactly (a filing without one matches only a
    /// stored action with none) — and change-devel keys on
    /// the target alone. A declined request is closed
    /// and does not block a re-file, so it is not in the state set —
    /// only genuinely open requests block a filing. Requires
    /// credentials; an unexpected response is an error, never an
    /// empty list. A creator filter narrows to requests created by
    /// that user; None matches every creator.
    pub(crate) fn open_action_request_ids_for_creator(
        &self,
        target: &ActionTarget<'_>,
        creator: Option<&str>,
    ) -> Result<Vec<String>, GeectlError> {
        let body = self.search_action_request_body(target)?;
        parse_request_ids_for_action(&body, target.action_type, target.shape, creator).ok_or_else(
            || {
                GeectlError::new(
                    ErrorKind::ServerError,
                    format!(
                        "unexpected OBS search response for {} requests",
                        target.action_type
                    ),
                )
            },
        )
    }

    /// The ids of the open requests (`new` or `review` state) with
    /// a `release` action naming `source_project` — and
    /// `source_package` when given — from any creator. The
    /// source-scoped counterpart of [`open_action_request_ids`]: a
    /// release names no target at filing time (the server resolves
    /// the release target from the source project's release
    /// targets), so the target-scoped search cannot see it. A
    /// project-level search names no package: any open release from
    /// the project counts, because the server expands a
    /// project-level release into one action per package. Requires
    /// credentials; an unexpected response is an error, never an
    /// empty list.
    pub(crate) fn open_release_request_ids(
        &self,
        source_project: &str,
        source_package: Option<&str>,
    ) -> Result<Vec<String>, GeectlError> {
        let states = RequestState::states_xpath(RequestState::OPEN_STATES);
        if !valid_obs_name(source_project) {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("invalid OBS project name for source project: {source_project:?}"),
            ));
        }
        let mut action_parts = vec![format!("source/@project='{source_project}'")];
        if let Some(source_package) = source_package {
            if !valid_obs_name(source_package) {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!("invalid OBS package name for source package: {source_package:?}"),
                ));
            }
            action_parts.push(format!("source/@package='{source_package}'"));
        }
        let match_expr = format!(
            "{states} and action/@type='release' and action[{}]",
            action_parts.join(" and ")
        );
        let url = build_url(
            &self.base,
            &["search", "request"],
            &[("match", &match_expr)],
        );
        let body = self.http.get_with(&url, &self.credentials)?;
        parse_request_ids_for_action(
            &body,
            "release",
            ActionShape::ReleaseSource {
                source_project,
                source_package,
            },
            None,
        )
        .ok_or_else(|| {
            GeectlError::new(
                ErrorKind::ServerError,
                "unexpected OBS search response for release requests",
            )
        })
    }

    /// The ids of the open requests (`new` or `review` state) whose
    /// single action matches `target` exactly, each with the creator
    /// the search response names (`None` when the response names
    /// none): one search, so the open list and the ownership
    /// partition a caller derives from it cannot disagree — an
    /// incident that closes between two reads would read as foreign
    /// in the difference. Requires credentials; an unexpected
    /// response is an error, never an empty list.
    pub(crate) fn open_action_request_ids_with_creators(
        &self,
        target: &ActionTarget<'_>,
    ) -> Result<Vec<(String, Option<String>)>, GeectlError> {
        let body = self.search_action_request_body(target)?;
        parse_request_ids_with_creators(&body, target.action_type, target.shape).ok_or_else(|| {
            GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "unexpected OBS search response for {} requests",
                    target.action_type
                ),
            )
        })
    }

    /// The ids of the open requests (`new` or `review` state) whose
    /// single action matches `target` exactly, from any creator.
    pub(crate) fn open_action_request_ids(
        &self,
        target: &ActionTarget<'_>,
    ) -> Result<Vec<String>, GeectlError> {
        self.open_action_request_ids_for_creator(target, None)
    }

    /// The raw body of the open-request search for `target`: the same
    /// search [`open_action_request_ids`] runs, without parsing it —
    /// a filing with several actions on one target project (a
    /// maintenance release) fetches once and narrows per action by
    /// shape instead of re-issuing the identical search per action.
    /// Requires credentials, like the search itself.
    pub(crate) fn open_action_request_body(
        &self,
        target: &ActionTarget<'_>,
    ) -> Result<String, GeectlError> {
        self.search_action_request_body(target)
    }

    /// File `payload` as a submit request: render it and POST it to the
    /// OBS API (`POST /request?cmd=create&addrevision=1`) and return
    /// the new request id and its creator. Requires credentials
    /// (validated at client construction). The `addrevision=1` pins
    /// `source_rev` to the current expanded srcmd5 at filing time and
    /// refuses to file when the source is broken — a submit freezes the
    /// exact source it was filed against, like an incident or a
    /// release.
    ///
    /// Private: [`SrFiling`] is the only caller. Filing goes through
    /// the guarded workflow there (payload validation, the cleanup
    /// scope, dry-run, and the open-request supersede) — a direct
    /// call would bypass all four, so there is no direct call to
    /// bypass them with. The
    /// request XML is rendered here from the typed payload; no caller
    /// passes XML.
    pub(crate) fn create_request(
        &self,
        payload: &SrPayload,
    ) -> Result<(String, String), GeectlError> {
        // The rendering carries the filer's login: `update` renders
        // explicitly only from the filer's own branch project for
        // the target, where the server would otherwise backfill
        // `cleanup` — see [`SrPayload::to_xml_for_filer`]. The id
        // and the creator both come back: the submit sweep
        // classifies a concurrent filing's owner against the creator
        // the create response named when the credentials carry no
        // username of their own, like
        // [`create_request_with_add_revision`].
        // A pinned payload carries `rev=<pin>` in its XML, so the
        // create must not also freeze the current source with
        // `addrevision=1`: the filed tree is the checked tree.
        let query: &[(&str, &str)] = if payload.source_rev().is_some() {
            &[("cmd", "create")]
        } else {
            &[("cmd", "create"), ("addrevision", "1")]
        };
        self.create_request_with_query(
            &payload.to_xml_for_filer(self.credentials().username()),
            query,
        )
    }

    /// File a maintenance incident request: the same filing POST as
    /// [`ObsClient::create_request`], with `addrevision=1`, which pins
    /// `source_rev` to the current expanded srcmd5 at filing time and
    /// refuses to file when the source is broken. The server applies
    /// it to submit, release, maintenance_incident and
    /// maintenance_release actions (`RequestController#create` sets it,
    /// `BsRequest#set_add_revision`, enforced in
    /// `BsRequestAction#check_for_expand_errors!`); this library sends
    /// it for maintenance incidents, releases, and submits alike —
    /// each must freeze the exact source it was filed against.
    /// Same convention as `create_request`: [`SrFiling`] is the single
    /// permitted caller in this crate. Returns the new request id and
    /// its creator: the creator is the authenticated filer, which the
    /// maintenance sweep needs to classify a concurrent filing's
    /// owner when the credentials carry no username.
    pub(crate) fn create_request_with_add_revision(
        &self,
        xml: &str,
        pinned: bool,
    ) -> Result<(String, String), GeectlError> {
        // A permission denial on the incident filing names the
        // `:Update` fallback: branch the package from the `:Update`
        // project instead. The shared filing POST is untouched, so
        // other request kinds keep their error as-is. A pinned
        // filing carries `rev=<pin>` per action, so the create
        // must not also freeze the current sources with
        // `addrevision=1`: the filed trees are the checked trees.
        let query: &[(&str, &str)] = if pinned {
            &[("cmd", "create")]
        } else {
            &[("cmd", "create"), ("addrevision", "1")]
        };
        self.create_request_with_query(xml, query).map_err(|err| {
            map_maintenance_permission_denied(err, "filing the maintenance incident request")
        })
    }

    /// The shared filing POST: `POST /request` with the given query
    /// parameters and the request XML as the body, returning the new
    /// request id and its creator.
    pub(crate) fn create_request_with_query(
        &self,
        xml: &str,
        query: &[(&str, &str)],
    ) -> Result<(String, String), GeectlError> {
        let url = build_url(&self.base, &["request"], query);
        let body = self.http.post(&url, xml, &self.credentials)?;
        parse_created_request(&body).ok_or_else(|| {
            GeectlError::new(
                ErrorKind::ServerError,
                "unexpected OBS create-request response: no request id or creator",
            )
        })
    }

    /// Supersede submit request `old_id` with `new_id`: the old request
    /// moves to state `superseded`, with `superseded_by` set to the new
    /// id. Requires credentials (validated at client construction).
    /// Dry-run records the plan and posts nothing; the ids validate
    /// first, in dry-run as in live.
    ///
    /// Semantics, verified against the OBS API server
    /// (`BsRequest#change_state` and
    /// `BsRequestPermissionCheck#cmd_changestate_permissions`) and
    /// the live API — not taken from osc:
    /// - `superseded_by` is REQUIRED: the server refuses a supersede
    ///   without it (`PostRequestMissingParameter`), and the model
    ///   requires it to be a positive number. The library always
    ///   sends it.
    /// - Allowed from `new`, `review`, and `declined`. Refused from
    ///   `accepted`, `superseded`, or `revoked`: `accepted` cannot
    ///   change state at all, and `superseded` or `revoked` cannot
    ///   move to another final state. The library does not pre-check
    ///   the old request's state, so the server stays the authority
    ///   on the transition and its 403 is surfaced as-is.
    /// - The server does NOT verify that `superseded_by` points at a
    ///   real request — it only checks the number is positive. The
    ///   ordering guarantee (the new request exists first) belongs to
    ///   the caller; [`SrFiling::refile`] provides it.
    /// - Who may supersede: an admin, the request creator, or anyone
    ///   with write permission in the target or the source project.
    ///   Anyone else gets the server's 403.
    /// - The comment sent with the supersede is `superseded by
    ///   <new>`, the form osc sends and the form the live API shows
    ///   on superseded requests.
    /// - Success is the `<status code="ok"/>` body: any other body
    ///   is a server error, never success.
    pub fn supersede_request(
        &self,
        old_id: &str,
        new_id: &str,
        dry_run: &DryRun,
    ) -> Result<(), GeectlError> {
        let (old, new) = validate_supersede_ids(old_id, new_id)?;
        if !dry_run.allow(&format!("supersede request {old} with {new}")) {
            return Ok(());
        }
        let url = build_url(
            &self.base,
            &["request", &old.to_string()],
            &[
                ("cmd", "changestate"),
                ("newstate", "superseded"),
                ("superseded_by", &new.to_string()),
            ],
        );
        // The comment travels as the request body, as plain text:
        // the server's `RequestController#request_command` takes
        // `request.raw_post` as the comment
        // (openSUSE/open-build-service,
        // `src/api/app/controllers/request_controller.rb`), so the body
        // is the comment verbatim and its content type is its actual
        // type (`text/plain`), not the `application/xml` the filing
        // POST sends. The server reads the raw body regardless of
        // content type, so either would reach it — but the header
        // must say what the body is.
        let body = self
            .http
            .post_text(&url, &format!("superseded by {new}"), &self.credentials)?;
        if parse_status_ok(&body) {
            Ok(())
        } else {
            Err(GeectlError::new(
                ErrorKind::ServerError,
                format!("unexpected OBS supersede response for submit request {old}"),
            ))
        }
    }

    /// The request ids in `new`, `review`, or `declined` state that
    /// involve `project`/`package` as a submit source or target.
    /// Used by [`ObsClient::delete_package`]: deleting a package
    /// revokes/declines exactly these requests, so they block the
    /// delete until they are resolved or the caller forces it.
    /// Requires credentials; an unexpected response is an error,
    /// never an empty list.
    pub fn open_requests_for_package(
        &self,
        project: &str,
        package: &str,
    ) -> Result<Vec<String>, GeectlError> {
        let url = self.package_requests_search_url(project, package)?;
        let body = self.http.get_with(&url, &self.credentials)?;
        parse_request_ids(&body).ok_or_else(|| {
            GeectlError::new(
                ErrorKind::ServerError,
                format!("unexpected OBS search response for package {project}/{package}"),
            )
        })
    }

    /// Build the OBS search URL for requests involving a package:
    /// source or target is this project/package, in `new`, `review`,
    /// or `declined` state. The state set is exactly the set the
    /// API's package-delete callbacks touch
    /// (`Package#open_requests_with_package_as_source` /
    /// `#open_requests_with_package_as_target`): a delete revokes
    /// those as source and declines those as target. `superseded`,
    /// `revoked`, and `accepted` requests are already closed and are
    /// not touched by a delete.
    pub fn package_requests_search_url(
        &self,
        project: &str,
        package: &str,
    ) -> Result<String, GeectlError> {
        for (label, value) in [("project", project), ("package", package)] {
            if !valid_obs_name(value) {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!("invalid OBS {label} name: {value:?}"),
                ));
            }
        }
        let match_expr = format!(
            "(action/source/@project='{project}' and action/source/@package='{package}' or action/target/@project='{project}' and action/target/@package='{package}') and {}",
            RequestState::states_xpath(&RequestState::open_or_declined_states())
        );
        Ok(build_url(
            &self.base,
            &["search", "request"],
            &[("match", &match_expr)],
        ))
    }

    /// Read submit request `id` (`GET /request/:id`): what it does, the
    /// state it is in, its reviews, and its history. An agent reads a
    /// request before acting on it — to see what it changes, who filed
    /// it, what state it is in, and what has already been said about it
    /// — and after acting on it, to confirm the state it landed in.
    /// Requires credentials (validated at client construction). A
    /// request that does not exist reads as `NotFound`, and a document
    /// the parser does not recognise in full is a server error, never a
    /// partial request.
    ///
    /// The read asks for the history with the request
    /// (`withhistory=1`): the creation entry and the state changes
    /// are part of reading a request, not a separate operation — the
    /// separate operation ([`ObsClient::request_log`]) is for when
    /// the history alone is what the caller wants.
    ///
    /// The operation is the same whether the request's packages are
    /// OBS-native or git-backed: a request is a server object, and
    /// its actions name projects and packages without saying how
    /// their sources are stored, so nothing here branches on the
    /// backend.
    pub fn show_request(&self, id: &str) -> Result<Request, GeectlError> {
        self.fetch_request(id)
    }

    /// Read submit request `id` with its typed per-action source
    /// diffs (`POST /request/:id?cmd=diff&view=xml`): the whole
    /// request document with a `<sourcediff>` injected into each
    /// differ action, parsed into [`Request::action_diffs`]
    /// aligned with [`Request::actions`]. This is the read a
    /// consumer binds a multi-action act to: each diff's `old`
    /// endpoint names the action's target at the exact revision
    /// (srcmd5) the diff was computed against, and `new` its
    /// source, so every action — not just the first — carries a
    /// target revision and a diff. An action with no sourcediff
    /// in the answer (a role or bugowner action) reads `None` at
    /// its index; the consumer decides whether that action kind
    /// may proceed without one and fails closed otherwise.
    ///
    /// The diff is fetched with a POST because that is the only
    /// way the API offers it — but it changes nothing on the
    /// server, so it takes no [`DryRun`], like
    /// [`ObsClient::request_diff`]. A document the parser does
    /// not recognise in full, or one naming a different request
    /// id than asked, is a server error, never a partial read.
    pub fn show_request_with_action_diffs(&self, id: &str) -> Result<Request, GeectlError> {
        let id = validate_request_id(id)?;
        let url = build_url(
            &self.base,
            &["request", &id.to_string()],
            &[("cmd", "diff"), ("view", "xml")],
        );
        let body = self.http.post_text(&url, "", &self.credentials)?;
        let request = parse_request(&body).ok_or_else(|| {
            GeectlError::new(
                ErrorKind::ServerError,
                format!("unexpected OBS diff document for submit request {id}"),
            )
        })?;
        // The diff read was explicit: a document with no
        // sourcediff anywhere means every action read as no-diff,
        // aligned by index — not the plain read's "not read".
        let mut request = request;
        if request.action_diffs.is_empty() {
            request.action_diffs = vec![None; request.actions.len()];
        }
        if request.id != id {
            return Err(GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "OBS diff document names request {} where {id} was asked",
                    request.id
                ),
            ));
        }
        Ok(request)
    }

    /// Whether a request's pinned source still matches its source's
    /// current files, one entry per submit, maintenance, or release
    /// action:
    /// submit, maintenance-incident, maintenance-release, and
    /// release actions all pin their source the same way. Only
    /// open requests (new or review) are checked: a
    /// closed request's source has moved on by design and there is
    /// nothing to refile. A lookup failure reads as `unknown`,
    /// never as fresh, and never fails the read — so `request
    /// show` still renders the request when a source lookup
    /// fails.
    ///
    /// The pinned revision is compared with the source's current
    /// revision first: one call when nothing changed. The
    /// comparison covers the current revision, the current srcmd5,
    /// and the expanded md5s the listing carries — a link pins
    /// its expanded srcmd5, a server-side service its result's.
    /// A pin that matches none of those falls through to the
    /// expanded file sets: the link-expanded listings at the
    /// pinned revision and at head, compared as (name, md5) pairs
    /// without `_scmsync.obsinfo`, whose content changes while
    /// the sources stay the same commit.
    pub fn request_staleness(&self, request: &Request) -> RequestStaleness {
        if !request.state.name.is_open() {
            return RequestStaleness {
                verdict: RequestStalenessVerdict::NotChecked,
                actions: Vec::new(),
                reason: Some(format!("request is {}", request.state.name.as_str())),
            };
        }
        let mut actions = Vec::new();
        for action in &request.actions {
            // Every judged action pins the same way; what
            // a stale verdict offers (a refile command or the reason
            // none is given) is judged per action type against the
            // whole request.
            let (source_project, source_package, source_rev) = match action {
                RequestAction::Submit {
                    source_project,
                    source_package,
                    source_rev,
                    ..
                } => (source_project, Some(source_package.as_str()), source_rev),
                RequestAction::MaintenanceIncident {
                    source_project,
                    source_package,
                    source_rev,
                    ..
                }
                | RequestAction::MaintenanceRelease {
                    source_project,
                    source_package,
                    source_rev,
                    ..
                }
                | RequestAction::Release {
                    source_project,
                    source_package,
                    source_rev,
                    ..
                } => (source_project, source_package.as_deref(), source_rev),
                _ => continue,
            };
            let Some(pinned) = source_rev else {
                // No pin: the request tracks the latest source.
                actions.push(ActionStaleness {
                    source_project: source_project.clone(),
                    source_package: source_package.map(str::to_string),
                    pinned_rev: None,
                    current_rev: None,
                    current_srcmd5: None,
                    verdict: RequestStalenessVerdict::Fresh,
                    reason: None,
                    refile: None,
                });
                continue;
            };
            let Some(source_package) = source_package else {
                // A pin naming no package cannot be judged against
                // one source: unknown, never fresh.
                actions.push(ActionStaleness {
                    source_project: source_project.clone(),
                    source_package: None,
                    pinned_rev: Some(pinned.clone()),
                    current_rev: None,
                    current_srcmd5: None,
                    verdict: RequestStalenessVerdict::Unknown,
                    reason: Some("pinned revision names no source package".to_string()),
                    refile: None,
                });
                continue;
            };
            actions.push(self.pinned_action_staleness(
                source_project,
                source_package,
                pinned,
                stale_refiling(request, action),
            ));
        }
        if actions.is_empty() {
            return RequestStaleness {
                verdict: RequestStalenessVerdict::NotChecked,
                actions,
                reason: Some("no submit, maintenance, or release actions".to_string()),
            };
        }
        let verdict = if actions
            .iter()
            .any(|action| action.verdict == RequestStalenessVerdict::Stale)
        {
            RequestStalenessVerdict::Stale
        } else if actions
            .iter()
            .any(|action| action.verdict == RequestStalenessVerdict::Unknown)
        {
            RequestStalenessVerdict::Unknown
        } else {
            RequestStalenessVerdict::Fresh
        };
        RequestStaleness {
            verdict,
            actions,
            reason: None,
        }
    }

    /// The reason for a source the public directory read 404s on: the
    /// authenticated meta decides whether the source is really gone or
    /// merely hidden from the public route — a hidden source still
    /// answers there, so the reason says gone only for a source that is
    /// absent for this caller. Any other probe failure reads as not
    /// readable rather than as gone.
    fn source_not_found_reason(&self, source_project: &str, source_package: &str) -> String {
        match self.package_meta(source_project, source_package) {
            Ok(_) => format!("source not readable: {source_project}/{source_package}"),
            Err(err) if err.kind() == ErrorKind::NotFound => {
                format!("source gone: {source_project}/{source_package}")
            }
            Err(_) => format!("source not readable: {source_project}/{source_package}"),
        }
    }

    /// One pinned action's staleness: the pinned revision against
    /// the source's current revision — the current revision, the
    /// current srcmd5, and the listing's expanded md5s — falling
    /// through to the expanded file sets when the pin matches
    /// none of those. A stale verdict carries `refiling`: the
    /// refile command for the action type, or why none is given.
    fn pinned_action_staleness(
        &self,
        source_project: &str,
        source_package: &str,
        pinned: &str,
        refiling: StaleRefiling,
    ) -> ActionStaleness {
        let base = ActionStaleness {
            source_project: source_project.to_string(),
            source_package: Some(source_package.to_string()),
            pinned_rev: Some(pinned.to_string()),
            current_rev: None,
            current_srcmd5: None,
            verdict: RequestStalenessVerdict::Unknown,
            reason: None,
            refile: None,
        };
        let ((current_rev, _vrev, current_srcmd5), expanded_md5s) =
            match self.directory_rev_with_expanded(source_project, source_package) {
                Ok(rev) => rev,
                Err(err) if err.kind() == ErrorKind::NotFound => {
                    return ActionStaleness {
                        reason: Some(self.source_not_found_reason(source_project, source_package)),
                        ..base
                    };
                }
                Err(_) => {
                    return ActionStaleness {
                        reason: Some("source lookup failed".to_string()),
                        ..base
                    };
                }
            };
        let mut action = ActionStaleness {
            current_rev: current_rev.clone(),
            current_srcmd5: current_srcmd5.clone(),
            ..base
        };
        if Some(pinned) == current_rev.as_deref()
            || Some(pinned) == current_srcmd5.as_deref()
            || expanded_md5s.iter().any(|md5| md5 == pinned)
        {
            action.verdict = RequestStalenessVerdict::Fresh;
            return action;
        }
        let spec = match RevisionSpec::parse(pinned) {
            Ok(RevisionSpec::Sha(_)) | Err(_) => {
                action.reason = Some("pinned revision is not an OBS revision".to_string());
                return action;
            }
            Ok(spec) => spec,
        };
        let head = match self.list_files_expanded(source_project, source_package, None) {
            Ok(listing) => listing,
            Err(err) if err.kind() == ErrorKind::NotFound => {
                action.reason = Some(self.source_not_found_reason(source_project, source_package));
                return action;
            }
            Err(_) => {
                action.reason = Some("source lookup failed".to_string());
                return action;
            }
        };
        let pinned_listing =
            match self.list_files_expanded(source_project, source_package, Some(&spec)) {
                Ok(listing) => listing,
                Err(_) => {
                    action.reason = Some("pinned revision lookup failed".to_string());
                    return action;
                }
            };
        let head_files = expanded_files(&head);
        let pinned_files = expanded_files(&pinned_listing);
        if expanded_files_match(&head_files, &pinned_files) {
            action.verdict = RequestStalenessVerdict::Fresh;
            return action;
        }
        if !expanded_files_certainly_differ(&head_files, &pinned_files)
            && expanded_files_uncertain(&head_files, &pinned_files)
        {
            action.reason = Some("expanded file list is missing md5s".to_string());
            return action;
        }
        action.verdict = RequestStalenessVerdict::Stale;
        match refiling {
            StaleRefiling::Command(command) => action.refile = Some(command),
            StaleRefiling::Unavailable(reason) => action.reason = Some(reason),
        }
        action
    }

    /// Refuse unless `request` is accepted: only an accepted
    /// request can be {verb}. The dry-run gating stays at the
    /// caller: `forward_request` refuses regardless of mode, while
    /// `cleanup_accepted_request` gates on live mode because in
    /// dry-run the accept is only planned.
    fn require_accepted(request: &Request, verb: &str) -> Result<(), GeectlError> {
        if request.state.name != RequestState::Accepted {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!(
                    "only an accepted request can be {verb}: request {} is {}",
                    request.id,
                    request.state.name.as_str()
                ),
            ));
        }
        Ok(())
    }

    /// Forward an accepted submit request to the next project of
    /// each submit action's target package: its link parent, or
    /// openSUSE:Factory when the target has no link and the
    /// Factory package records it as its devel. The devel-to-Factory
    /// step, following osc `forward_request`. One new submit request
    /// per forwardable action, filed from the action's target to
    /// its link parent with description `Forwarded request
    /// #<id> from <creator>` plus the original description, and
    /// without cleanup (accept must not delete the devel package).
    /// The `.changes` entry is the original description, or
    /// `changes_entry` when the caller passes an override — an
    /// explicit override is used as given; when both are empty it
    /// falls back to `Forwarded request #{id} from {creator}`. A
    /// re-forward supersedes
    /// an earlier still-open forward: filing goes through
    /// [`SrFiling::file`].
    ///
    /// Only an accepted request may be forwarded; any other state
    /// is refused. An action whose target has no link resolves its
    /// hop from the Factory package's recorded devel instead, and
    /// is skipped and reported when that names no forward target;
    /// an action whose link is broken refuses the
    /// whole forward — the hops, link parent and maintenance
    /// decision alike, are resolved before anything is filed, so a
    /// refusal files nothing. The source must be the package's devel
    /// project and package as OBS records them in the link parent's
    /// package meta: a different recorded devel, or none, refuses
    /// the forward; a link-parent package that does not exist yet
    /// has no record to verify the source against, so the forward is
    /// refused fail-closed. A hop whose target
    /// is a maintained
    /// project files a maintenance incident instead (release
    /// project: the hop target). The forwarded description is
    /// refused when it breaks the guide's message lengths, on the
    /// incident arm as on the submit arm. Non-submit actions are
    /// ignored; a request with no submit actions forwards nothing.
    ///
    /// In dry-run the hops are resolved and the plan printed, but
    /// nothing is filed; the filed ids read None. The reads (the
    /// request, the linkinfo listings, the maintenance lookups on the
    /// link path) run in dry-run too — the plan cannot name the hops
    /// without them — so a forward dry-run reads authenticated, unlike
    /// a filing dry-run that plans from flags alone. The source-vs-base
    /// validator registry rides `validators`: the forwarded filing runs
    /// the same check as a direct filing — a forward without one
    /// refuses live, like [`SrFiling::check_source_validators`].
    pub fn forward_request(
        &self,
        id: &str,
        changes_entry: Option<&str>,
        allowed_missing_factory_deps: &[String],
        validators: &ValidatorRegistry,
        dry_run: &DryRun,
    ) -> Result<ForwardResult, GeectlError> {
        let request = self.show_request(id)?;
        Self::require_accepted(&request, "forwarded")?;
        if request.id == 0 || !valid_obs_login(&request.creator) {
            return Err(GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "the server returned request {} with creator {:?}, not a positive id and valid OBS login to forward",
                    request.id, request.creator
                ),
            ));
        }
        let forward_line = ForwardLine::for_request(request.id, &request.creator);
        let forwarded_description = forward_line.with_body(&request.description);
        // An explicit override is authoritative: it is used as
        // given, and the payload validation rejects it when it is
        // empty. Otherwise the original description, falling back
        // to geectl's own forwarding line when that is empty too.
        let changes_entry = match changes_entry {
            Some(entry) => entry.to_string(),
            None if !request.description.trim().is_empty() => request.description.clone(),
            None => forward_line.as_str().to_string(),
        };
        // Resolve every hop before filing anything: a broken link
        // refuses the whole forward, and must not leave earlier
        // actions filed.
        let hops = self.resolve_forward_hops(&request)?;
        let filing = SrFiling::new(self, dry_run, validators.clone())
            .with_allowed_missing_factory_deps(allowed_missing_factory_deps);
        let mut actions = Vec::new();
        // The validator report accumulates across hops: each
        // hop's filing overwrites the report, so the findings
        // are read off the filing right after the hop files.
        let mut validator_findings = Vec::new();
        let mut validator_skipped = Vec::new();
        let mut hops = hops.into_iter();
        while let Some(hop) = hops.next() {
            match hop {
                ForwardHop::Skipped {
                    source,
                    reason,
                    no_recorded_devel,
                } => {
                    self.debug
                        .emit(&format!("decision: skipping forward of {source}: {reason}"));
                    actions.push(ForwardActionResult::Skipped {
                        source,
                        reason,
                        no_recorded_devel,
                    });
                }
                ForwardHop::Forward {
                    source_project,
                    source_package,
                    target_project,
                    target_package,
                    maintenance,
                } => {
                    let source = format!("{source_project}/{source_package}");
                    let target = format!("{target_project}/{target_package}");
                    // A failure filing one hop must not drop the
                    // actions already filed: the error names them,
                    // the hop that failed, and the hops never
                    // attempted, so the caller finishes the forward
                    // manually instead of re-filing blind.
                    let outcome: Result<ForwardActionResult, GeectlError> = match maintenance {
                        Some(maintenance_project) => {
                            (|| -> Result<ForwardActionResult, GeectlError> {
                                validate_forwarded_description_lengths(
                                    forwarded_description.as_str(),
                                    "maintenance incident description",
                                )?;
                                let incident = MaintenanceIncidentPayload::new(
                                    &source_project,
                                    &[source_package.as_str()],
                                    &maintenance_project,
                                    forwarded_description.as_str(),
                                )?
                                .with_release_project(&target_project)?;
                                let filed = filing.file_maintenance_incident(&incident)?;
                                Ok(ForwardActionResult::Incident {
                                    source: source.clone(),
                                    target: maintenance_project,
                                    release_project: target_project,
                                    new_id: filed.map(|filed| filed.id),
                                    // The incident path runs no validator
                                    // check, so the shared filing cells
                                    // still hold the previous hop report:
                                    // an incident hop carries empty vecs,
                                    // never another hop findings.
                                    validator_findings: Vec::new(),
                                    validator_skipped: Vec::new(),
                                })
                            })()
                        }
                        None => (|| -> Result<ForwardActionResult, GeectlError> {
                            let payload = SrPayload::new_forward(
                                &source_project,
                                &source_package,
                                &target_project,
                                &target_package,
                                &forwarded_description,
                                &changes_entry,
                                &[],
                            )?
                            .without_cleanup();
                            let filed = filing.file_forward(&payload)?;
                            Ok(ForwardActionResult::Forwarded {
                                source: source.clone(),
                                target: target.clone(),
                                new_id: filed.map(|filed| filed.id),
                                validator_findings: filing.validator_findings(),
                                validator_skipped: filing.validator_skipped(),
                            })
                        })(),
                    };
                    match outcome {
                        Ok(action) => {
                            // The result carries the report across
                            // hops, in hop order, beside the
                            // per-action report on each filed hop.
                            if let ForwardActionResult::Forwarded {
                                validator_findings: findings,
                                validator_skipped: skipped,
                                ..
                            }
                            | ForwardActionResult::Incident {
                                validator_findings: findings,
                                validator_skipped: skipped,
                                ..
                            } = &action
                            {
                                validator_findings.extend(findings.iter().cloned());
                                validator_skipped.extend(skipped.iter().cloned());
                            }
                            actions.push(action);
                        }
                        Err(err) => {
                            // Only forwardable hops are named as not
                            // filed: a skipped hop was never going to
                            // be filed, so listing it as "not filed"
                            // would claim a loss that never existed.
                            let remaining = hops
                                .by_ref()
                                .filter(|hop| matches!(hop, ForwardHop::Forward { .. }))
                                .map(|hop| hop.label())
                                .collect();
                            return Err(Self::partial_forward_error(
                                request.id, &actions, &source, &target, remaining, err,
                            ));
                        }
                    }
                }
            }
        }
        Ok(ForwardResult {
            id: request.id,
            actions,
            validator_findings,
            validator_skipped,
        })
    }

    /// Delete the branch home package `project`/`package` and then
    /// its test project when it holds no other package — the
    /// package, then the project-if-empty, matching what OBS does
    /// on accept for a request filed with cleanup. The two steps are
    /// reported separately, so a deleted package with a kept project
    /// (other branches still live in it) reads as exactly that. A
    /// step never errors: a delete failure is a `Failed` step, a
    /// package or project already gone is `AlreadyGone`. The project
    /// delete is skipped when the package was not deleted, and when
    /// other packages still live in the project.
    ///
    /// In dry-run both deletes are planned (the plan lines are
    /// recorded by the delete calls) and the remaining-packages read
    /// still runs, so the plan names the project delete only when
    /// the project would be empty after the package delete.
    pub fn delete_branch_home(
        &self,
        project: &str,
        package: &str,
        dry_run: &DryRun,
    ) -> (CleanupStep, CleanupStep) {
        let package_step = match self.delete_package(
            project,
            package,
            &DeletePackageOptions::default(),
            dry_run,
            DevelGuardBypass::Enforce,
        ) {
            Ok(()) => CleanupStep::Deleted,
            Err(err) if err.kind() == ErrorKind::NotFound => CleanupStep::AlreadyGone,
            Err(err) => CleanupStep::Failed {
                reason: err.to_string(),
            },
        };
        let project_step = match &package_step {
            CleanupStep::Deleted | CleanupStep::AlreadyGone => {
                match self.list_packages(project) {
                    Ok(packages) if packages.iter().any(|name| name != package) => {
                        let remaining: Vec<&str> = packages
                            .iter()
                            .map(String::as_str)
                            .filter(|name| *name != package)
                            .collect();
                        CleanupStep::Skipped {
                            reason: format!(
                                "still holds {}: {}",
                                remaining.len(),
                                remaining.join(", ")
                            ),
                        }
                    }
                    Ok(_) => self.delete_branch_project(project, dry_run),
                    // The project itself is gone (the server-side
                    // cleanup removed it): the authenticated delete
                    // decides, so a hidden-but-existing project is
                    // never misread as gone from the public listing.
                    Err(err) if err.kind() == ErrorKind::NotFound => {
                        self.delete_branch_project(project, dry_run)
                    }
                    Err(err) => CleanupStep::Failed {
                        reason: format!("could not list packages of {project}: {err}"),
                    },
                }
            }
            _ => CleanupStep::Skipped {
                reason: "the home package was not deleted".to_string(),
            },
        };
        (package_step, project_step)
    }

    /// The project half of [`ObsClient::delete_branch_home`]: delete
    /// `project` (non-recursive — a non-empty project refuses
    /// client-side), mapping a missing project to `AlreadyGone`.
    fn delete_branch_project(&self, project: &str, dry_run: &DryRun) -> CleanupStep {
        match self.delete_project(project, &DeleteProjectOptions::default(), dry_run) {
            Ok(()) => CleanupStep::Deleted,
            Err(err) if err.kind() == ErrorKind::NotFound => CleanupStep::AlreadyGone,
            Err(err) => CleanupStep::Failed {
                reason: err.to_string(),
            },
        }
    }

    /// Clean up the branch home packages of accepted request `id`:
    /// for each distinct submit source, read the source project's
    /// description marker and, when the marker names this fork's
    /// target, delete the home package and then the test project
    /// when it holds no other package. The accept stands regardless:
    /// a per-source failure is a `Failed` step in the result, never
    /// an error from this call. A source with no marker, an
    /// unparsable marker, or a marker naming another target is
    /// left in place and reported — never deleted blindly. A
    /// project fork (`_project`) has no single home package to
    /// delete and is left in place.
    ///
    /// In dry-run the request is read as it stands (it is not
    /// accepted yet — the accept is only planned), and the deletes
    /// are planned, not performed. Live, only an accepted request
    /// is cleaned up: cleaning up an open request would destroy an
    /// in-flight branch.
    pub fn cleanup_accepted_request(
        &self,
        id: &str,
        dry_run: &DryRun,
    ) -> Result<AcceptCleanup, GeectlError> {
        let request = self.show_request(id)?;
        if dry_run.live() {
            Self::require_accepted(&request, "cleaned up")?;
        }
        let mut seen: Vec<(String, String)> = Vec::new();
        let mut outcomes = Vec::new();
        for action in &request.actions {
            let RequestAction::Submit {
                source_project,
                source_package,
                ..
            } = action
            else {
                continue;
            };
            let source = (source_project.clone(), source_package.clone());
            if seen.contains(&source) {
                continue;
            }
            seen.push(source);
            outcomes.push(self.cleanup_branch_source(source_project, source_package, dry_run));
        }
        Ok(AcceptCleanup {
            id: request.id,
            outcomes,
        })
    }

    /// Clean up one branch home: gate on the project's description
    /// marker, then delete through [`ObsClient::delete_branch_home`].
    /// A missing project reads as already gone — the server-side
    /// cleanup removed it. Shared by the accept path (one call per
    /// submit source of an accepted request) and the Gitea merge
    /// path (one call for the package synced from the merged pull
    /// request's head): both call it only after the change landed
    /// live, or in dry-run planning, so there is no accepted-state
    /// guard here — the caller owns the landed guarantee.
    pub(crate) fn cleanup_branch_source(
        &self,
        project: &str,
        package: &str,
        dry_run: &DryRun,
    ) -> AcceptCleanupOutcome {
        let not_deleted = || CleanupStep::Skipped {
            reason: "the home package was not deleted".to_string(),
        };
        let (package_step, project_step) = match self.project_meta(project) {
            Ok(meta) => match meta.description.as_deref().map(parse_branch_marker) {
                Some(Ok(Some(marker))) => {
                    if marker.target_project != project || marker.target_package != package {
                        (
                            CleanupStep::Skipped {
                                reason: format!(
                                    "test project marker names {}/{} (fork {}), not {}/{}",
                                    marker.target_project,
                                    marker.target_package,
                                    marker.fork(),
                                    project,
                                    package,
                                ),
                            },
                            not_deleted(),
                        )
                    } else if package == "_project" {
                        (
                            CleanupStep::Skipped {
                                reason: PROJECT_FORK_NO_HOME_PACKAGE_REASON.to_string(),
                            },
                            not_deleted(),
                        )
                    } else {
                        self.delete_branch_home(project, package, dry_run)
                    }
                }
                Some(Ok(None)) => (
                    CleanupStep::Skipped {
                        reason: NO_BRANCH_MARKER_REASON.to_string(),
                    },
                    not_deleted(),
                ),
                Some(Err(reason)) => (
                    CleanupStep::Skipped {
                        reason: format!("unparsable geectl branch marker: {reason}"),
                    },
                    not_deleted(),
                ),
                None => (
                    CleanupStep::Skipped {
                        reason: NO_BRANCH_MARKER_REASON.to_string(),
                    },
                    not_deleted(),
                ),
            },
            Err(err) if err.kind() == ErrorKind::NotFound => {
                (CleanupStep::AlreadyGone, CleanupStep::AlreadyGone)
            }
            Err(err) => (
                CleanupStep::Failed {
                    reason: format!("could not read the test project meta: {err}"),
                },
                not_deleted(),
            ),
        };
        AcceptCleanupOutcome {
            source_project: project.to_string(),
            source_package: package.to_string(),
            package: package_step,
            project: project_step,
        }
    }

    /// Forward one package to its link parent: the Gitea-merge
    /// forward — the merged pull request's target package,
    /// resolved from its scmsync record, forwarded like one submit
    /// action of [`ObsClient::forward_request`]. The same gates:
    /// the hop resolves from the package's `<linkinfo>`, or from
    /// the Factory package's recorded devel when there is no link;
    /// a package with no link and no matching Factory devel is
    /// skipped and reported; a broken link, a different recorded
    /// devel, or no recorded devel refuses the forward; a
    /// maintained hop target files a maintenance incident instead.
    /// The description is refused when it breaks the guide's
    /// message lengths, on the incident arm as on the submit arm.
    /// The description is the merged pull request's text, and
    /// `forward_line` is the builder-supplied forwarding line for
    /// it ([`ForwardLine`], `Some` for a forward, `None` for a
    /// plain filing): the function assembles the forwarded
    /// description from the two, so the length exemption covers
    /// only that line, and only when it passes the bounded shape
    /// check — never text embedded in the description. The `.changes`
    /// entry is the caller's, and the filed request carries no
    /// cleanup, like the accept-coupled forward:
    /// accept must not delete the devel package. A single hop
    /// resolves before anything is filed, so a refusal files
    /// nothing. The source-vs-base validator registry rides
    /// `validators`, like [`ObsClient::forward_request`]: the
    /// forwarded filing runs the same check as a direct filing.
    ///
    /// In dry-run the hop is resolved and the plan printed, but
    /// nothing is filed; the filed id reads None.
    #[allow(clippy::too_many_arguments)]
    pub fn forward_package(
        &self,
        project: &str,
        package: &str,
        description: &str,
        forward_line: Option<&ForwardLine>,
        changes_entry: &str,
        allowed_missing_factory_deps: &[String],
        validators: &ValidatorRegistry,
        dry_run: &DryRun,
    ) -> Result<ForwardActionResult, GeectlError> {
        for (label, value) in [("project", project), ("package", package)] {
            if !valid_obs_name(value) {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!("invalid OBS {label} name: {value:?}"),
                ));
            }
        }
        let hop = self.resolve_forward_hop_for_package(project, package)?;
        match hop {
            ForwardHop::Skipped {
                source,
                reason,
                no_recorded_devel,
            } => {
                self.debug
                    .emit(&format!("decision: skipping forward of {source}: {reason}"));
                Ok(ForwardActionResult::Skipped {
                    source,
                    reason,
                    no_recorded_devel,
                })
            }
            ForwardHop::Forward {
                source_project,
                source_package,
                target_project,
                target_package,
                maintenance,
            } => {
                let source = format!("{source_project}/{source_package}");
                let target = format!("{target_project}/{target_package}");
                let filing = SrFiling::new(self, dry_run, validators.clone())
                    .with_allowed_missing_factory_deps(allowed_missing_factory_deps);
                // The forwarded description is assembled here, from
                // the builder-supplied line and the pull request's
                // text, so the length exemption covers only that
                // line, subject to the bounded shape check — the
                // same build-then-validate shape as
                // [`ObsClient::forward_request`]. A plain filing
                // carries no line and is validated as given.
                match maintenance {
                    Some(maintenance_project) => {
                        let forwarded;
                        let text = match forward_line {
                            Some(line) => {
                                forwarded = line.with_body(description);
                                validate_forwarded_description_lengths(
                                    forwarded.as_str(),
                                    "maintenance incident description",
                                )?;
                                forwarded.as_str()
                            }
                            None => {
                                validate_description_lengths(
                                    description,
                                    "maintenance incident description",
                                )?;
                                description
                            }
                        };
                        let incident = MaintenanceIncidentPayload::new(
                            &source_project,
                            &[source_package.as_str()],
                            &maintenance_project,
                            text,
                        )?
                        .with_release_project(&target_project)?;
                        let filed = filing.file_maintenance_incident(&incident)?;
                        Ok(ForwardActionResult::Incident {
                            source,
                            target: maintenance_project,
                            release_project: target_project,
                            new_id: filed.map(|filed| filed.id),
                            // The incident path runs no validator check: an
                            // incident hop carries empty vecs, never a report
                            // from a filing that never ran.
                            validator_findings: Vec::new(),
                            validator_skipped: Vec::new(),
                        })
                    }
                    None => {
                        let forwarded;
                        let payload = match forward_line {
                            Some(line) => {
                                forwarded = line.with_body(description);
                                SrPayload::new_forward(
                                    &source_project,
                                    &source_package,
                                    &target_project,
                                    &target_package,
                                    &forwarded,
                                    changes_entry,
                                    &[],
                                )?
                                .without_cleanup()
                            }
                            None => SrPayload::new(
                                &source_project,
                                &source_package,
                                &target_project,
                                &target_package,
                                description,
                                changes_entry,
                                &[],
                            )?
                            .without_cleanup(),
                        };
                        let filed = filing.file_forward(&payload)?;
                        Ok(ForwardActionResult::Forwarded {
                            source,
                            target,
                            new_id: filed.map(|filed| filed.id),
                            validator_findings: filing.validator_findings(),
                            validator_skipped: filing.validator_skipped(),
                        })
                    }
                }
            }
        }
    }

    /// The error for a forward that filed some actions and then
    /// failed: the shape `file_with_supersede` uses — the error names
    /// what landed, the hop that failed, and the forwardable hops
    /// never attempted, so the caller finishes the forward manually
    /// instead of re-filing blind. `filed` holds only the actions
    /// that filed a request; skips file nothing, so they are not
    /// named — neither as filed nor as not filed.
    fn partial_forward_error(
        id: u64,
        filed: &[ForwardActionResult],
        source: &str,
        target: &str,
        remaining: Vec<String>,
        err: GeectlError,
    ) -> GeectlError {
        let filed: Vec<String> = filed
            .iter()
            .filter_map(|action| match action {
                ForwardActionResult::Forwarded {
                    source,
                    target,
                    new_id,
                    ..
                } => Some(format!(
                    "{source} -> {target} as request {}",
                    new_id.as_deref().unwrap_or("<no id>")
                )),
                ForwardActionResult::Incident {
                    source,
                    target,
                    new_id,
                    ..
                } => Some(format!(
                    "{source} -> incident {target} as request {}",
                    new_id.as_deref().unwrap_or("<no id>")
                )),
                ForwardActionResult::Skipped { .. } => None,
            })
            .collect();
        let mut message = if filed.is_empty() {
            format!("could not file the forward of request {id} for {source} -> {target}: {err}")
        } else {
            format!(
                "forwarded request {id}: {}; could not file the forward for {source} -> {target}: {err}",
                filed.join("; ")
            )
        };
        match remaining.len() {
            0 => {}
            1 => message.push_str(&format!("; the forward for {} was not filed", remaining[0])),
            _ => message.push_str(&format!(
                "; the forwards for {} were not filed",
                remaining.join(", ")
            )),
        }
        err.with_context(message)
    }

    /// Verify a request can be forwarded: resolve each submit
    /// action's hop without filing anything. A preflight that
    /// gates nothing: it reports what the forward would do — a
    /// refusal is an `InvalidInput` error naming the hop — and
    /// changes no state. The accept and merge call sites do not
    /// run it before landing: once a request is accepted it
    /// merges, and a refused forward is reported with the work
    /// left queued in the devel project. No state requirement:
    /// the request need not be accepted yet.
    pub fn verify_forward(&self, id: &str) -> Result<(), GeectlError> {
        let request = self.show_request(id)?;
        self.resolve_forward_hops(&request)?;
        Ok(())
    }

    /// Resolve every submit action's hop for `request`, without
    /// filing. Shared by [`ObsClient::forward_request`] and
    /// [`ObsClient::verify_forward`].
    fn resolve_forward_hops(&self, request: &Request) -> Result<Vec<ForwardHop>, GeectlError> {
        let mut hops = Vec::new();
        for action in request.actions_of(&["submit"]) {
            hops.push(self.resolve_forward_hop(action)?);
        }
        Ok(hops)
    }

    /// Resolve one submit action's hop from the action's target
    /// package: an action naming no target is skipped, the rest is
    /// the package hop below.
    fn resolve_forward_hop(&self, action: &RequestAction) -> Result<ForwardHop, GeectlError> {
        let RequestAction::Submit {
            source_project,
            source_package,
            target_project,
            target_package,
            ..
        } = action
        else {
            // The caller passes submit actions only; anything else
            // is a caller error, never a skip.
            return Err(GeectlError::new(
                ErrorKind::InternalError,
                "forward hop resolution called on a non-submit action",
            ));
        };
        let Some(target_project) = target_project else {
            return Ok(ForwardHop::Skipped {
                source: format!("{source_project}/{source_package}"),
                reason: "the action names no target project".to_string(),
                no_recorded_devel: None,
            });
        };
        let Some(target_package) = target_package else {
            return Ok(ForwardHop::Skipped {
                source: format!("{source_project}/{source_package}"),
                reason: "the action names no target package".to_string(),
                no_recorded_devel: None,
            });
        };
        self.resolve_forward_hop_for_package(target_project, target_package)
    }

    /// Resolve one package's hop: read the package's directory
    /// listing (`GET /source/{project}/{package}?rev=latest`)
    /// and take the link parent from its `<linkinfo>`. A linkinfo
    /// without a package points at the same package name in the
    /// parent project. A package with no link resolves its hop
    /// from the Factory package's recorded devel instead — the
    /// linkinfo path stays first, so a link to a maintained
    /// parent still files a maintenance incident. Then verify
    /// the source is the package's devel project and package as
    /// OBS records them in the link parent's package meta: a
    /// different recorded devel refuses the forward, and none
    /// refuses it too, except for a Factory parent, where the
    /// git index (`pkgs/_meta/devel_packages`) can still verify
    /// it. A link-parent package that does not exist yet refuses
    /// as well — missing metadata cannot establish the required
    /// recorded-devel origin. The parent meta is read
    /// authenticated: the public read answers 404 for a hidden
    /// parent, which would skip this check entirely.
    fn resolve_forward_hop_for_package(
        &self,
        target_project: &str,
        target_package: &str,
    ) -> Result<ForwardHop, GeectlError> {
        let directory_url = build_url(
            &self.base,
            &["source", target_project, target_package],
            &[("rev", "latest")],
        );
        let directory = self.http.get_with(&directory_url, &self.credentials)?;
        let linkinfo = parse_linkinfo(&directory)?;
        let Some(linkinfo) = linkinfo else {
            // No link: resolve the hop from the recorded devel
            // relationship instead. A scmsync-managed package
            // carries no `_link` in its HEAD, so the linkinfo
            // path dead-ends on it; the Factory package's
            // recorded devel names the devel package all the
            // same. The linkinfo path stays first, so a link to
            // a maintained parent still files an incident.
            return self.resolve_forward_hop_from_devel(target_project, target_package);
        };
        if let Some(error) = linkinfo.error {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("the link of {target_project}/{target_package} is broken: {error}"),
            ));
        }
        let Some(parent_project) = linkinfo.project else {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("the link of {target_project}/{target_package} names no parent project"),
            ));
        };
        let parent_package = linkinfo
            .package
            .unwrap_or_else(|| target_package.to_string());
        // The forward files from the devel project only: the source
        // must be the package's devel project and package as OBS
        // records them in the link parent's package meta. A
        // different recorded devel, or none, refuses the forward —
        // both refusals name the change-devel command that records
        // the source as the devel. A link-parent
        // package that does not exist yet refuses too, but names
        // no command: with no meta there is no recorded devel to
        // verify against, so the forward is refused fail-closed
        // instead of proceeding on an unverified origin. The read is
        // authenticated: a hidden parent still answers, so the
        // check runs; only a genuinely absent package answers
        // NotFound.
        match self.package_meta(&parent_project, &parent_package) {
            Err(err) if err.kind() == ErrorKind::NotFound => {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!(
                        "refusing to forward {target_project}/{target_package}: {parent_project}/{parent_package} does not exist yet, so no devel record verifies the forward"
                    ),
                ));
            }
            Err(err) => return Err(err),
            Ok(meta) => match meta.devel {
                Some((recorded_project, recorded_package))
                    if recorded_project == target_project && recorded_package == target_package => {
                }
                Some((recorded_project, recorded_package)) => {
                    return Err(GeectlError::new(
                        ErrorKind::InvalidInput,
                        format!(
                            "refusing to forward {target_project}/{target_package}: {parent_project}/{parent_package} records devel {recorded_project}/{recorded_package}, not {target_project}/{target_package}"
                        ),
                    )
                    .with_remediation(change_devel_remediation(
                        &NoRecordedDevel::new(
                            target_project,
                            target_package,
                            &parent_project,
                            &parent_package,
                        )
                        .with_source_git_backed(
                            self.package_git_backed_or_unknown(target_project, target_package).unwrap_or(None),
                        ),
                        "change the devel project:",
                    )));
                }
                None => {
                    // No devel in the link parent's meta: for a
                    // Factory parent the git index answers instead —
                    // the meta is already known to record none, so
                    // the file is read directly, not the whole
                    // devel-project read. A record there that names
                    // this source verifies the forward; a record
                    // naming another package refuses like a
                    // mismatched meta record, with the git file
                    // named instead of the change-devel command.
                    // No record at all refuses with the hint the
                    // source's git state allows.
                    let verified = if parent_project == FACTORY_PROJECT {
                        match self.devel_packages_lookup(&parent_package)? {
                            Some((recorded_project, recorded_package))
                                if recorded_project == target_project
                                    && recorded_package == target_package =>
                            {
                                true
                            }
                            Some((recorded_project, _)) if recorded_project == target_project => {
                                // The index proves the devel
                                // project only: a renamed
                                // devel package verifies
                                // through the recorded hop
                                // naming this parent package,
                                // and refuses otherwise.
                                let candidates = self.factory_candidates_from_request_history(
                                    target_project,
                                    target_package,
                                )?;
                                if candidates
                                    .verified
                                    .iter()
                                    .any(|name| name == &parent_package)
                                {
                                    true
                                } else {
                                    return Err(GeectlError::new(
                                        ErrorKind::InvalidInput,
                                        format!(
                                            "refusing to forward {target_project}/{target_package}: {parent_project}/{parent_package} records devel project {recorded_project} in pkgs/_meta/devel_packages, not {target_project}/{target_package}"
                                        ),
                                    )
                                    .with_remediation(git_devel_remediation(
                                        &NoRecordedDevel::new(
                                            target_project,
                                            target_package,
                                            &parent_project,
                                            &parent_package,
                                        ),
                                    )));
                                }
                            }
                            Some((recorded_project, recorded_package)) => {
                                return Err(GeectlError::new(
                                    ErrorKind::InvalidInput,
                                    format!(
                                        "refusing to forward {target_project}/{target_package}: {parent_project}/{parent_package} records devel {recorded_project}/{recorded_package} in pkgs/_meta/devel_packages, not {target_project}/{target_package}"
                                    ),
                                )
                                .with_remediation(git_devel_remediation(
                                    &NoRecordedDevel::new(
                                        target_project,
                                        target_package,
                                        &parent_project,
                                        &parent_package,
                                    ),
                                )));
                            }
                            None => false,
                        }
                    } else {
                        false
                    };
                    if !verified {
                        return Err(GeectlError::new(
                            ErrorKind::InvalidInput,
                            format!(
                                "refusing to forward {target_project}/{target_package}: {parent_project}/{parent_package} records no devel project"
                            ),
                        )
                        .with_remediation(change_devel_remediation(
                            &NoRecordedDevel::new(
                                target_project,
                                target_package,
                                &parent_project,
                                &parent_package,
                            )
                            .with_source_git_backed(
                                self.package_git_backed_or_unknown(target_project, target_package).unwrap_or(None),
                            ),
                            "record the devel project first:",
                        )));
                    }
                }
            },
        }
        // The maintenance decision is part of resolution, not
        // filing: a lookup failure before anything is filed keeps
        // the forward atomic.
        let maintenance = self.maintenance_project_for(&parent_project)?;
        Ok(ForwardHop::Forward {
            source_project: target_project.to_string(),
            source_package: target_package.to_string(),
            target_project: parent_project,
            target_package: parent_package,
            maintenance,
        })
    }

    /// Resolve one package's hop from the recorded devel
    /// relationship: read the package's recorded devel in
    /// openSUSE:Factory (the `remote devel-project` read); when
    /// it names this package, Factory is the forward target. Any
    /// other record, or no Factory package under this name,
    /// falls to the reverse lookup
    /// ([`ObsClient::factory_packages_developed_in`]): a renamed
    /// devel package is recorded under its Factory name, so the
    /// by-name read alone misses it and the hop would skip a
    /// package Factory does record as developed here. One
    /// Factory dependent is the forward target; several prove
    /// no single target, so the hop skips naming them. A
    /// git-backed renamed devel package resolves through the
    /// recorded submit hop verified against the current
    /// index line
    /// ([`ObsClient::factory_candidates_from_request_history`]);
    /// a candidate no current record verifies skips naming
    /// it. The hop candidates are consulted also when a
    /// single meta dependent or the exact by-name record
    /// would be chosen, and the verified sets merge:
    /// several verified across both sources skip naming
    /// them, never a silent forward to the meta or exact
    /// package. None skips and reports the by-name record,
    /// as
    /// before. A skip for no recorded devel records the
    /// devel for the intended Factory package — proven
    /// coordinates only, never a guessed
    /// `openSUSE:Factory/<devel-name>`. The maintenance
    /// decision runs the same as on the link path: Factory is
    /// unmaintained, so it reads None.
    fn resolve_forward_hop_from_devel(
        &self,
        target_project: &str,
        target_package: &str,
    ) -> Result<ForwardHop, GeectlError> {
        let source = format!("{target_project}/{target_package}");
        let record = self.devel_project(FACTORY_PROJECT, target_package)?;
        if let Some(record) = &record
            && record.project == target_project
            && record.package == target_package
        {
            // The exact record chooses this package, but a
            // git-backed renamed second package verifying
            // through the recorded hop is several across
            // sources: consult the hop candidates and merge
            // the verified sets before forwarding to the
            // exact package.
            let candidates =
                self.factory_candidates_from_request_history(target_project, target_package)?;
            let merged = candidates.merged_verified(&[target_package.to_string()]);
            if merged.len() > 1 {
                return Ok(ForwardHop::Skipped {
                    source,
                    reason: format!(
                        "several openSUSE:Factory packages record devel {target_project}/{target_package}: {}",
                        merged.join(", ")
                    ),
                    no_recorded_devel: None,
                });
            }
            return Ok(ForwardHop::Forward {
                source_project: target_project.to_string(),
                source_package: target_package.to_string(),
                target_project: FACTORY_PROJECT.to_string(),
                target_package: target_package.to_string(),
                // Factory is unmaintained: the maintenance
                // decision reads None without the
                // credential-requiring search.
                maintenance: None,
            });
        }
        let dependents =
            self.factory_packages_developed_in(target_project, target_package, true)?;
        match dependents.as_slice() {
            [factory_package] => {
                // One meta dependent chooses this package,
                // but a git-backed renamed second package
                // verifying through the recorded hop is
                // several across sources: consult the hop
                // candidates and merge the verified sets
                // before forwarding to the meta package. The
                // same name verifying through both sources
                // is one package, not several.
                let candidates =
                    self.factory_candidates_from_request_history(target_project, target_package)?;
                let merged = candidates.merged_verified(&dependents);
                if merged.len() > 1 {
                    return Ok(ForwardHop::Skipped {
                        source,
                        reason: format!(
                            "several openSUSE:Factory packages record devel {target_project}/{target_package}: {}",
                            merged.join(", ")
                        ),
                        no_recorded_devel: None,
                    });
                }
                Ok(ForwardHop::Forward {
                    source_project: target_project.to_string(),
                    source_package: target_package.to_string(),
                    target_project: FACTORY_PROJECT.to_string(),
                    target_package: factory_package.clone(),
                    maintenance: None,
                })
            }
            [] => {
                // No meta records the pair: a git-backed
                // renamed devel package is invisible to the
                // reverse lookup, so the recorded submit hop
                // decides. One candidate the current record
                // verifies is the forward target. A candidate
                // recording another devel skips naming that
                // proven package, with its coordinates. A
                // candidate no current record verifies skips
                // naming it, with unknown coordinates — never
                // a guessed `openSUSE:Factory/<devel-name>`.
                let candidates =
                    self.factory_candidates_from_request_history(target_project, target_package)?;
                match candidates.verified.as_slice() {
                    [factory_package] => {
                        return Ok(ForwardHop::Forward {
                            source_project: target_project.to_string(),
                            source_package: target_package.to_string(),
                            target_project: FACTORY_PROJECT.to_string(),
                            target_package: factory_package.clone(),
                            maintenance: None,
                        });
                    }
                    [] => {}
                    several => {
                        return Ok(ForwardHop::Skipped {
                            source,
                            reason: format!(
                                "several openSUSE:Factory packages record devel {target_project}/{target_package}: {}",
                                several.join(", ")
                            ),
                            no_recorded_devel: None,
                        });
                    }
                }
                if let Some((candidate, record)) = candidates.first_mismatched() {
                    return Ok(ForwardHop::Skipped {
                        source,
                        reason: format!("{record}, not {target_project}/{target_package}"),
                        no_recorded_devel: Some(
                            NoRecordedDevel::new(
                                target_project,
                                target_package,
                                FACTORY_PROJECT,
                                candidate,
                            )
                            .with_source_git_backed(
                                self.package_git_backed_or_unknown(target_project, target_package)
                                    .unwrap_or(None),
                            ),
                        ),
                    });
                }
                if !candidates.unverified.is_empty() {
                    return Ok(ForwardHop::Skipped {
                        source,
                        reason: format!(
                            "request history names openSUSE:Factory package(s) {} for devel {target_project}/{target_package}, but no current Factory record verifies the pair",
                            candidates.unverified.join(", ")
                        ),
                        no_recorded_devel: Some(
                            NoRecordedDevel::unknown_factory_package(
                                target_project,
                                target_package,
                                candidates.unverified.clone(),
                            )
                            .with_source_git_backed(
                                self.package_git_backed_or_unknown(target_project, target_package)
                                    .unwrap_or(None),
                            ),
                        ),
                    });
                }
                match record {
                    Some(record) => Ok(ForwardHop::Skipped {
                        source,
                        reason: if record.source == DevelSource::DevelPackages {
                            format!(
                                "openSUSE:Factory/{target_package} records devel {}/{} in pkgs/_meta/devel_packages, not {target_project}/{target_package}",
                                record.project, record.package
                            )
                        } else {
                            format!(
                                "openSUSE:Factory/{target_package} records devel {}/{}, not {target_project}/{target_package}",
                                record.project, record.package
                            )
                        },
                        no_recorded_devel: None,
                    }),
                    None => Ok(ForwardHop::Skipped {
                        source,
                        reason: format!(
                            "no openSUSE:Factory package records devel for {target_project}/{target_package}"
                        ),
                        no_recorded_devel: Some(
                            NoRecordedDevel::unknown_factory_package(
                                target_project,
                                target_package,
                                Vec::new(),
                            )
                            .with_source_git_backed(
                                self.package_git_backed_or_unknown(target_project, target_package)
                                    .unwrap_or(None),
                            ),
                        ),
                    }),
                }
            }
            several => Ok(ForwardHop::Skipped {
                source,
                reason: format!(
                    "several openSUSE:Factory packages record devel {target_project}/{target_package}: {}",
                    several.join(", ")
                ),
                no_recorded_devel: None,
            }),
        }
    }

    /// Read one request's history (`GET /request/:id` with
    /// `withhistory=1`, returning only the history entries): the
    /// creation entry first, then each request history element in order
    /// — state changes, review additions, priority changes, supersedes
    /// — with who made it, when, and what it was. An agent reads the
    /// log to audit what happened to a request — who declined it and
    /// why, when it was superseded — without pulling the whole request.
    /// Requires credentials (validated at client construction). The
    /// history the server sends with `withhistory` is the request
    /// history; the reviews' own history is not included, by the
    /// server's own choice.
    pub fn request_log(&self, id: &str) -> Result<Vec<RequestHistory>, GeectlError> {
        Ok(self.fetch_request(id)?.history)
    }

    /// The shared read behind [`ObsClient::show_request`] and
    /// [`ObsClient::request_log`]: fetch the request document with
    /// its history and parse it in full.
    fn fetch_request(&self, id: &str) -> Result<Request, GeectlError> {
        let id = validate_request_id(id)?;
        let url = build_url(
            &self.base,
            &["request", &id.to_string()],
            &[("withhistory", "1")],
        );
        let body = self.http.get_with(&url, &self.credentials)?;
        let request = parse_request(&body).ok_or_else(|| {
            GeectlError::new(
                ErrorKind::ServerError,
                format!("unexpected OBS request response for submit request {id}"),
            )
        })?;
        if request.id != id {
            return Err(GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "OBS request document names request {} where {id} was asked",
                    request.id
                ),
            ));
        }
        Ok(request)
    }

    /// Format a retry budget for a probe line: whole seconds as
    /// `30s`, anything else in milliseconds (`1500ms`).
    /// `Duration::as_secs` truncates, so a 1500 ms budget would
    /// print as `1s`.
    pub(crate) fn format_budget(budget: std::time::Duration) -> String {
        let millis = budget.as_millis();
        if millis.is_multiple_of(1000) {
            format!("{}s", millis / 1000)
        } else {
            format!("{millis}ms")
        }
    }

    /// POST the changestate command at `url` with `comment` as the
    /// body, retrying transient failures while `budget` lasts and
    /// checking the request's state before any re-issue: the
    /// server's API replies before its backend has registered a
    /// just-filed request, so the changestate POST that follows a
    /// filing can fail while the request is about to exist (the
    /// accept POST can return 500 for a request the backend has
    /// not registered yet). Only transient
    /// failures retry — a 5xx, a timeout, a network error, or a
    /// not-found (the just-filed request is not visible yet while
    /// the backend registers it, the same race as the package-create
    /// retry). A deterministic failure fails fast instead of
    /// burning the budget — bad credentials, or a malformed id
    /// refused client-side. A well-formed id that does not exist is
    /// different: it 404s, which is in the retry set, so it takes
    /// up to 60 s to fail, the same tradeoff as `create_package`'s
    /// genuinely-missing project — except a wipe (`deleted`
    /// target), whose missing read-back stops the loop instead of
    /// replaying against a gone request. A failed state read is just
    /// "state unknown" —
    /// the same backend that 500s the POST can 500 the follow-up
    /// GET — and the retry keeps going until the deadline, which
    /// still fails loudly. One pair fails fast instead: when the
    /// POST fails with a network error and the read-back fails with
    /// a network error too, so treat the server as unreachable for
    /// this attempt — waiting would burn the budget to return the
    /// same error. That is not proof the request is not in the
    /// target state: a network error covers the whole request, so a
    /// response lost mid-transfer reads the same as a refused
    /// connection, and the request may already be there. The worst
    /// case is a loud false failure, never a duplicate (this path
    /// never re-issues) and never a false success. Waiting out
    /// the 60 s budget could still succeed if the network recovered;
    /// the fail-fast trades that recovery window for a loud failure
    /// instead. The retry sleeps 500 ms between attempts
    /// (floored by any named `Retry-After` wait), so a request
    /// that never changes state still fails
    /// loudly once the budget runs out instead of hanging.
    ///
    /// The state check is what makes this retry safe where the
    /// HTTP layer's POST policy is not: a POST is never retried
    /// there, because a retried mutation can duplicate — but here
    /// a read-back that succeeds shows whether the request is already
    /// in the target state, so a request the read-back finds there is
    /// never re-issued. When the read-back itself fails, the
    /// outcome is unknown and the retry may re-issue — except when
    /// the POST and the read-back both fail with a network error
    /// (`NetworkError`), which fails fast instead. A timeout on
    /// either leg does not meet that guard; a POST timeout
    /// followed by read-back confirming the target state returns
    /// success without another POST, and an inconclusive
    /// read-back can lead to another POST only if the budget
    /// check passes. The delay (500 ms, floored by any named
    /// `Retry-After` wait) must fit strictly inside the
    /// remaining budget, and the deadline is checked again on wake.
    /// The delay is admitted by the shared [`super::client::admit_retry_delay`]
    /// decision, which reads and sleeps on the client's retry clock
    /// ([`super::client::RetryClock`]): production uses the system clock, and a
    /// test injects a controllable one so the wake check is
    /// deterministic instead of depending on OS sleep overshoot.
    /// In-flight requests and read-back can finish later. Confirmation is
    /// end-state-based, not attribution-based: it proves the request
    /// is in the target state, not that this call's POST put it
    /// there — if another actor moved it first, this call's comment
    /// is never posted, and the request is already where the caller
    /// wanted it. There is a narrow window between the state read
    /// and the re-POST: if another actor moves the request in
    /// between, the re-POST can fail fast (a 403 on an
    /// already-accepted request, for example) even though the request
    /// is in the target state; the window is one sleep wide and the
    /// caller's flow is sequential, so the retry documents it rather
    /// than closing it. A 200 with a non-ok body keeps the
    /// pre-existing fail-fast: the retry covers transport-level
    /// transient failures, and a non-ok body is read as the server
    /// refusing the change. Callers pass the budget;
    /// [`ObsClient::change_state`] passes 60 s.
    fn post_changestate_with_retry(
        &self,
        url: &str,
        comment: &str,
        id: u64,
        state: RequestState,
        budget: std::time::Duration,
    ) -> Result<(), GeectlError> {
        let deadline = self.retry_clock.now() + budget;
        let mut probe = 0;
        // Whether any POST in this loop failed ambiguously (its
        // response may have been lost after applying). Every later
        // error return preserves that uncertainty.
        let mut ambiguous_post = false;
        // Every error leaving the loop carries an earlier ambiguous
        // POST's uncertainty: a later definitive refusal does not
        // prove the lost response never applied.
        let flag_uncertain = |err: GeectlError, ambiguous: bool| {
            if ambiguous {
                err.with_may_have_applied()
            } else {
                err
            }
        };
        loop {
            match self.http.post_text(url, comment, &self.credentials) {
                Ok(body) => {
                    if parse_status_ok(&body) {
                        return Ok(());
                    }
                    return Err(flag_uncertain(
                        GeectlError::new(
                            ErrorKind::ServerError,
                            format!("unexpected OBS changestate response for submit request {id}"),
                        ),
                        ambiguous_post,
                    ));
                }
                // A 429 is the server throttling: never re-issue
                // the POST on the 500 ms retry cadence — that
                // hammers the throttle for the whole budget. One
                // read-back still settles the already-in-target
                // case; otherwise the RateLimited error returns
                // for the caller to schedule around.
                Err(err) if err.kind() == ErrorKind::RateLimited => {
                    match self.show_request(&id.to_string()) {
                        Ok(request) if request.state.name == state => {
                            self.debug.emit(&format!(
                                "decision: request {id} already in target state {}; not re-issuing",
                                state.as_str()
                            ));
                            return Ok(());
                        }
                        // The returned error carries the
                        // longer of the two legs' named waits:
                        // a read-back naming 1 s never shortens
                        // a POST that named 120 s.
                        Err(read_err) => {
                            let signal = err
                                .retry_after_signal()
                                .combine(read_err.retry_after_signal());
                            return Err(flag_uncertain(
                                err.with_retry_after_signal(signal),
                                ambiguous_post,
                            ));
                        }
                        Ok(_) => return Err(flag_uncertain(err, ambiguous_post)),
                    }
                }
                Err(err)
                    if matches!(
                        err.kind(),
                        ErrorKind::ServerError
                            | ErrorKind::Timeout
                            | ErrorKind::NetworkError
                            | ErrorKind::NotFound
                    ) =>
                {
                    if err.kind() != ErrorKind::NotFound {
                        ambiguous_post = true;
                    }
                    // The 500 can come after the request reached
                    // the target state, so check before re-issuing: a
                    // request already in the target state is already
                    // where the caller wanted it, and the retry returns
                    // success without posting again. The check is a decision
                    // point on the debug channel, and the probe that
                    // carries it reports its number against the
                    // retry budget.
                    let (decision, read_back_signal) = match self.show_request(&id.to_string()) {
                        Ok(request) if request.state.name == state => {
                            self.debug.emit(&format!(
                                "decision: request {id} already in target state {}; not re-issuing",
                                state.as_str()
                            ));
                            return Ok(());
                        }
                        Ok(request) => {
                            probe += 1;
                            self.debug.emit(&format!(
                                "retry: change_state request {id} probe {probe}/{}: still {}",
                                Self::format_budget(budget),
                                request.state.name.as_str()
                            ));
                            (
                                format!(
                                    "decision: request {id} still {}, re-issuing {}",
                                    request.state.name.as_str(),
                                    state.as_str()
                                ),
                                crate::error::RetryAfterSignal::Absent,
                            )
                        }
                        Err(read_err) => {
                            // Both legs failed with a network error,
                            // so treat the server as unreachable for
                            // this attempt: return the POST error at
                            // once instead of burning the budget
                            // re-issuing into the void. This is not
                            // proof the request is not in the target
                            // state — a network error covers the whole
                            // request, so a response lost mid-transfer
                            // reads the same as a refused connection.
                            // The worst case is a loud false failure,
                            // never a duplicate (this path never
                            // re-issues) and never a false success.
                            // Any other read failure keeps the retry:
                            // a 500 or a timeout means the backend is
                            // up but struggling (the request may already be
                            // in the target state), and a 404 on a
                            // non-deleted target means the request
                            // is not registered yet (the just-filed race
                            // the budget exists for); a wipe's 404
                            // read-back stops below instead. The narrow pair
                            // matters: a POST that 500s with an
                            // unreachable read-back still retries,
                            // because the request may already be in the
                            // target state while the network broke.
                            // A throttled or credential-failing
                            // read-back is the current state:
                            // re-issuing the POST hammers the
                            // throttle or the identity provider,
                            // so that error returns instead.
                            // A wipe whose read-back is missing
                            // stops here: absence cannot confirm
                            // this POST deleted the request (it may
                            // never have existed), and replaying
                            // changestate=deleted against a gone
                            // request for the whole budget is the
                            // failure this guards. Non-deleted
                            // targets keep the just-filed race
                            // below: their 404 read-back retries.
                            if state == RequestState::Deleted
                                && read_err.kind() == ErrorKind::NotFound
                            {
                                self.debug.emit(&format!(
                                    "decision: request {id} missing on read-back after wipe, not re-issuing deleted"
                                ));
                                let signal = err
                                    .retry_after_signal()
                                    .combine(read_err.retry_after_signal());
                                let err = err.with_retry_after_signal(signal);
                                return Err(flag_uncertain(err, ambiguous_post));
                            }
                            if read_err.kind() == ErrorKind::RateLimited
                                || (read_err.kind() == ErrorKind::AuthFailed
                                    && matches!(read_err.status(), None | Some(401 | 407)))
                            {
                                self.debug.emit(&format!(
                                    "decision: request {id} read-back stopped the retry, not re-issuing {}",
                                    state.as_str()
                                ));
                                let signal = err
                                    .retry_after_signal()
                                    .combine(read_err.retry_after_signal());
                                // Return its kind so callers
                                // stop instead of recording a
                                // per-request refusal.
                                return Err(flag_uncertain(
                                    read_err.with_retry_after_signal(signal),
                                    ambiguous_post,
                                ));
                            }
                            if matches!(err.kind(), ErrorKind::NetworkError)
                                && matches!(read_err.kind(), ErrorKind::NetworkError)
                            {
                                self.debug.emit(&format!(
                                    "decision: request {id} state unknown, treating server as unreachable for this attempt, not re-issuing {}",
                                    state.as_str()
                                ));
                                let signal = err
                                    .retry_after_signal()
                                    .combine(read_err.retry_after_signal());
                                return Err(flag_uncertain(
                                    err.with_retry_after_signal(signal),
                                    ambiguous_post,
                                ));
                            }
                            // The combined signal decides
                            // admission: an unusable header or
                            // a past-cap wait on either leg
                            // returns the POST error (carrying
                            // the combined signal) instead of
                            // re-issuing sooner than asked.
                            let signal = err
                                .retry_after_signal()
                                .combine(read_err.retry_after_signal());
                            if crate::http::cadence_retry_delay(
                                signal,
                                err.kind(),
                                std::time::Duration::from_millis(500),
                            )
                            .is_none()
                            {
                                return Err(flag_uncertain(
                                    err.with_retry_after_signal(signal),
                                    ambiguous_post,
                                ));
                            }
                            probe += 1;
                            self.debug.emit(&format!(
                                "retry: change_state request {id} probe {probe}/{}: state unknown",
                                Self::format_budget(budget)
                            ));
                            (
                                format!(
                                    "decision: request {id} state unknown, re-issuing {}",
                                    state.as_str()
                                ),
                                read_err.retry_after_signal(),
                            )
                        }
                    };
                    // The shared cadence admission: a named
                    // wait floors the cadence; an unusable
                    // header or a past-cap wait returns the
                    // error instead of re-issuing sooner
                    // than the server asked.
                    let Some(delay) = crate::http::cadence_retry_delay(
                        err.retry_after_signal(),
                        err.kind(),
                        std::time::Duration::from_millis(500),
                    ) else {
                        return Err(flag_uncertain(err, ambiguous_post));
                    };
                    let delay = delay.max(read_back_signal.wait().unwrap_or_default());
                    if !crate::obs::client::admit_retry_delay(
                        self.retry_clock.as_ref(),
                        deadline,
                        delay,
                    ) {
                        // The budget cannot fit the delay:
                        // the returned error still carries
                        // the combined signal, so the caller
                        // schedules around the longer leg.
                        let signal = err.retry_after_signal().combine(read_back_signal);
                        return Err(flag_uncertain(
                            err.with_retry_after_signal(signal),
                            ambiguous_post,
                        ));
                    }
                    self.debug.emit(&decision);
                }
                Err(err) => return Err(flag_uncertain(err, ambiguous_post)),
            }
        }
    }

    /// Change submit request `id` to `state` (`POST
    /// /request/:id?cmd=changestate&newstate=<state>`), with `comment`
    /// as the message left with the change. Requires credentials
    /// (validated at client construction). Takes the caller's
    /// [`DryRun`]: in dry-run the change is recorded in the plan and
    /// nothing changes, so a dry-run caller cannot mutate the server by
    /// invoking this directly.
    ///
    /// Semantics, verified against the OBS API server
    /// (`BsRequest#change_state` and
    /// `BsRequestPermissionCheck#cmd_changestate_permissions`) and
    /// the live API — not taken from anywhere else:
    /// - The server does not pre-check here, and neither does the
    ///   library: the server stays the authority on the transition,
    ///   and its 403 is surfaced as-is. A request in `accepted`
    ///   cannot change state at all, and `superseded` or `revoked`
    ///   cannot move to another final state; a `declined` request
    ///   can still be revoked or superseded by its creator.
    /// - Accepting requires write permission on the target, and the
    ///   server can forbid self-accept outright (the
    ///   `OBS:CreatorCannotAcceptOwnRequests` attribute, set on the
    ///   target package or project). An agent accepts its own
    ///   request only when the target allows it; the server's 403
    ///   says so when it does not.
    /// - Accepting a request in `review` state requires `force`
    ///   (`force=1`): without it the server refuses. `force` is only
    ///   honoured for accept; it is ignored for the other
    ///   transitions, so the wrappers for decline and revoke do not
    ///   take one.
    /// - `superseded` is refused here: superseding needs a
    ///   replacement id, and [`ObsClient::supersede_request`] is the
    ///   path that carries it. `deleted` is refused here as well:
    ///   deleting a request is an admin-only server operation, and
    ///   [`ObsClient::wipe_request`] is the guarded path that
    ///   carries it.
    /// - Re-opening a request to `new` or `review` resets its
    ///   non-accepted reviews to `new` and forces the state to
    ///   `review` when reviews are still open; that is the server's
    ///   behaviour, not the library's.
    /// - Success has two paths: a `<status code="ok"/>` POST response,
    ///   or a read-back finding the request already in the target
    ///   state. The read-back path only confirms the current state —
    ///   another actor may have moved the request there, not this
    ///   call's POST — so it proves where the request is, not who
    ///   put it there. Any other POST body is a server error, never
    ///   success.
    /// - The POST retries transient failures for a bounded 60 s:
    ///   the server's API replies before its backend has
    ///   registered a just-filed request, so the changestate POST
    ///   that follows a filing can fail while the request is about
    ///   to exist (the accept POST can return 500 for a request
    ///   the backend has not registered yet). Before any re-issue
    ///   the retry reads the
    ///   request back, so a request the read-back finds already
    ///   in the target state is never posted again; when the read-back fails
    ///   the outcome is unknown and the retry may re-issue —
    ///   except when the POST and the read-back both fail with a
    ///   network error (`NetworkError`), which fails fast instead.
    ///   A timeout on either leg does not meet that guard; a POST
    ///   timeout followed by read-back confirming the target state
    ///   returns success without another POST, and an inconclusive
    ///   read-back can lead to another POST only if the budget
    ///   check passes before and after the retry delay (500 ms,
    ///   floored by any named `Retry-After` wait).
    ///   No retry is admitted at or after the deadline. The budget
    ///   does not interrupt an in-flight POST or its read-back.
    ///   Only transient
    ///   failures retry — anything else fails fast, except a
    ///   well-formed id that does not exist, which 404s and retries
    ///   for up to 60 s (the same tradeoff as a genuinely-missing
    ///   project for `create_package`).
    ///   The wipe path is the exception: a missing read-back after
    ///   a delete POST stops instead of replaying, preserving the
    ///   uncertain outcome (see [`ObsClient::wipe_request`]).
    pub fn change_state(
        &self,
        id: &str,
        state: RequestState,
        comment: &str,
        force: bool,
        dry_run: &DryRun,
    ) -> Result<(), GeectlError> {
        let id = validate_request_id(id)?;
        let state_name = change_state_target_name(state)?;
        // One parenthetical for the set options, like the delete
        // suffixes: each part opening its own "(; ...)" would render
        // a stray semicolon after a closed paren.
        let mut parts: Vec<String> = Vec::new();
        if force {
            parts.push("force".to_string());
        }
        if !comment.is_empty() {
            parts.push(format!("comment {}", truncate_plan_text(comment)));
        }
        let options = if parts.is_empty() {
            String::new()
        } else {
            format!(" ({})", parts.join(", "))
        };
        if !dry_run.allow(&format!(
            "change state of submit request {id} to {state_name}{options} (unverified: dry-run does not read the request back)"
        )) {
            return Ok(());
        }
        let mut query: Vec<(&str, &str)> = vec![("cmd", "changestate"), ("newstate", state_name)];
        if force {
            query.push(("force", "1"));
        }
        let url = build_url(&self.base, &["request", &id.to_string()], &query);
        // The comment travels as the request body, as plain text:
        // the server's `RequestController#request_command` takes
        // `request.raw_post` as the comment (see
        // `supersede_request`), so the body is the comment verbatim
        // and its content type is its actual type (`text/plain`).
        self.post_changestate_with_retry(
            &url,
            comment,
            id,
            state,
            std::time::Duration::from_secs(60),
        )
    }

    /// Accept submit request `id` (`POST
    /// /request/:id?cmd=changestate&newstate=accepted`), with
    /// `comment` as the message left with the accept. An agent
    /// accepts a request it reviewed and agrees with — the change
    /// lands, and the source branch dies on accept when the request
    /// was filed with cleanup (the default). `force` is for
    /// accepting a request that is still in `review` state: the
    /// server refuses that without `force=1`, so passing it is a
    /// deliberate override of the open reviews, not a default. See
    /// [`ObsClient::change_state`] for the semantics.
    pub fn accept_request(
        &self,
        id: &str,
        comment: &str,
        force: bool,
        dry_run: &DryRun,
    ) -> Result<(), GeectlError> {
        self.change_state(id, RequestState::Accepted, comment, force, dry_run)
    }

    /// Decline submit request `id` (`POST
    /// /request/:id?cmd=changestate&newstate=declined`), with
    /// `comment` as the reason. An agent declines a request it
    /// reviewed and disagrees with; the reason is the review, so a
    /// decline without one is possible but the caller should say
    /// why. See [`ObsClient::change_state`] for the semantics.
    pub fn decline_request(
        &self,
        id: &str,
        comment: &str,
        dry_run: &DryRun,
    ) -> Result<(), GeectlError> {
        self.change_state(id, RequestState::Declined, comment, false, dry_run)
    }

    /// Revoke submit request `id` (`POST
    /// /request/:id?cmd=changestate&newstate=revoked`), with
    /// `comment` as the reason. Revoking is how a request is
    /// withdrawn — by its creator, or by anyone the server allows to
    /// withdraw it. See [`ObsClient::change_state`] for the semantics.
    pub fn revoke_request(
        &self,
        id: &str,
        comment: &str,
        dry_run: &DryRun,
    ) -> Result<(), GeectlError> {
        self.change_state(id, RequestState::Revoked, comment, false, dry_run)
    }

    /// Set submit request `id`'s priority (`POST
    /// /request/:id?cmd=setpriority&priority=<priority>`), with
    /// `comment` as the message left with the change. The priority
    /// values are the server's closed set ([`RequestPriority`]).
    /// Requires credentials; dry-run records the plan and posts
    /// nothing. Success is the `<status code="ok"/>` body: any other
    /// body is a server error, never success.
    pub fn set_request_priority(
        &self,
        id: &str,
        priority: RequestPriority,
        comment: &str,
        dry_run: &DryRun,
    ) -> Result<(), GeectlError> {
        let id = validate_request_id(id)?;
        let comment_part = if comment.is_empty() {
            String::new()
        } else {
            format!(" (comment {})", truncate_plan_text(comment))
        };
        if !dry_run.allow(&format!(
            "set the priority of submit request {id} to {}{comment_part}",
            priority.as_str()
        )) {
            return Ok(());
        }
        let url = build_url(
            &self.base,
            &["request", &id.to_string()],
            &[("cmd", "setpriority"), ("priority", priority.as_str())],
        );
        let body = self.http.post_text(&url, comment, &self.credentials)?;
        if parse_status_ok(&body) {
            Ok(())
        } else {
            Err(GeectlError::new(
                ErrorKind::ServerError,
                format!("unexpected OBS setpriority response for submit request {id}"),
            ))
        }
    }

    /// Direct maintenance submit request `id` into incident
    /// `incident` (`POST /request/:id?cmd=setincident&incident=<n>`),
    /// with `comment` as the message left with the change. The
    /// incident is the positive incident number; the server stays
    /// the authority on whether it names an incident the request
    /// may join. Requires credentials; dry-run records the plan
    /// and posts nothing. Success is the `<status code="ok"/>`
    /// body: any other body is a server error, never success.
    pub fn set_request_incident(
        &self,
        id: &str,
        incident: u64,
        comment: &str,
        dry_run: &DryRun,
    ) -> Result<(), GeectlError> {
        let id = validate_request_id(id)?;
        if incident == 0 {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "invalid OBS incident number: 0",
            ));
        }
        let comment_part = if comment.is_empty() {
            String::new()
        } else {
            format!(" (comment {})", truncate_plan_text(comment))
        };
        if !dry_run.allow(&format!(
            "set the incident of submit request {id} to {incident}{comment_part}"
        )) {
            return Ok(());
        }
        let url = build_url(
            &self.base,
            &["request", &id.to_string()],
            &[("cmd", "setincident"), ("incident", &incident.to_string())],
        );
        let body = self.http.post_text(&url, comment, &self.credentials)?;
        if parse_status_ok(&body) {
            Ok(())
        } else {
            Err(GeectlError::new(
                ErrorKind::ServerError,
                format!("unexpected OBS setincident response for submit request {id}"),
            ))
        }
    }

    /// Wipe submit request `id`: change its state to `deleted`
    /// (`POST /request/:id?cmd=changestate&newstate=deleted`), with
    /// `comment` as the message left with the deletion. Deleting a
    /// request is an admin-only server operation and destroys the
    /// request record, so this is the one guarded path to it:
    /// `confirmed` must be true in both modes, or the call refuses
    /// before any plan or POST — naming the deletion is the
    /// confirmation, and revoking is the unguarded way to withdraw
    /// a request. The generic [`ObsClient::change_state`] and
    /// [`ObsClient::try_change_state`] keep refusing `deleted`.
    /// Requires credentials; dry-run records the plan and posts
    /// nothing.
    pub fn wipe_request(
        &self,
        id: &str,
        comment: &str,
        confirmed: bool,
        dry_run: &DryRun,
    ) -> Result<(), GeectlError> {
        let id = validate_request_id(id)?;
        if !confirmed {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!(
                    "wiping submit request {id} deletes it; pass the explicit wipe confirmation, or revoke it instead"
                ),
            ));
        }
        let comment_part = if comment.is_empty() {
            String::new()
        } else {
            format!(" (comment {})", truncate_plan_text(comment))
        };
        if !dry_run.allow(&format!(
            "wipe submit request {id}: change its state to deleted{comment_part} (unverified: dry-run does not read the request back)"
        )) {
            return Ok(());
        }
        let url = build_url(
            &self.base,
            &["request", &id.to_string()],
            &[("cmd", "changestate"), ("newstate", "deleted")],
        );
        self.post_changestate_with_retry(
            &url,
            comment,
            id,
            RequestState::Deleted,
            std::time::Duration::from_secs(60),
        )
    }

    /// Clone submit request `id`'s packages into a new branch
    /// project (`POST /source?cmd=branch&request=<id>`), with
    /// `comment` as the branch message, and return the project the
    /// clones landed in. The server branches every package the
    /// request names into the caller's branch project. Requires
    /// credentials; dry-run records the plan, posts nothing, and
    /// returns `None` — the target project is the server's answer,
    /// known only live. A response without a usable target
    /// project is a server error, never an empty name; when the
    /// clone itself succeeded, that error carries the
    /// creation-proven signal, and an ambiguous POST error names
    /// that the branch project may already exist.
    pub fn clone_request(
        &self,
        id: &str,
        comment: &str,
        dry_run: &DryRun,
    ) -> Result<Option<String>, GeectlError> {
        let id = validate_request_id(id)?;
        let comment_part = if comment.is_empty() {
            String::new()
        } else {
            format!(" (comment {})", truncate_plan_text(comment))
        };
        if !dry_run.allow(&format!(
            "clone the packages of submit request {id} into a branch project{comment_part}"
        )) {
            return Ok(None);
        }
        let url = build_url(
            &self.base,
            &["source"],
            &[("cmd", "branch"), ("request", &id.to_string())],
        );
        let body = match self.http.post_text(&url, comment, &self.credentials) {
            Ok(body) => body,
            Err(err) if err.may_have_applied() => {
                return Err(err.with_context(format!(
                    "cloning submit request {id} may already have created \
                     its branch project"
                )));
            }
            Err(err) => return Err(err),
        };
        let status_ok = parse_status_ok(&body);
        let target = if status_ok {
            status_data(&body, "target_project")
                .or_else(|| status_data(&body, "targetproject"))
                .and_then(clean_result_name)
        } else {
            None
        };
        match target {
            Some(project) => Ok(Some(project)),
            None if status_ok => Err(GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "clone of submit request {id} succeeded, but the response \
                     names no usable target project; the branch project may now exist"
                ),
            )
            .with_creation_proven()),
            None => Err(GeectlError::new(
                ErrorKind::ServerError,
                format!("unexpected OBS clone response for submit request {id}"),
            )),
        }
    }

    /// Whether an accept error stops an approve-new run: an
    /// uncertain outcome (the accept may have landed), a
    /// credential failure (401/407, or no status recorded), a
    /// missing credential, or a server-wide rate limit. A 403
    /// permission denial is per-request — that request is
    /// recorded refused and the rest still run.
    fn approve_new_stops(err: &GeectlError) -> bool {
        if err.may_have_applied() {
            return true;
        }
        match err.kind() {
            ErrorKind::MissingCredentials | ErrorKind::RateLimited => true,
            ErrorKind::AuthFailed => matches!(err.status(), None | Some(401 | 407)),
            _ => false,
        }
    }

    /// Accept every request in `new` state targeting `project`
    /// (and `package`, when given), with `comment` as the message
    /// left with each accept: the bulk approve of a project's new
    /// requests. The matching requests are searched first, in both
    /// modes, so a dry-run lists exactly what a live run would
    /// accept and records one plan line per request. Live, each
    /// accept is attempted in search order; a refused accept is
    /// recorded in its outcome and the rest still run, except an
    /// uncertain outcome, a credential failure, or a rate limit,
    /// which stop the run and return that error — retrying the
    /// remaining accepts against failing credentials only spams
    /// the identity provider, and the limit is server-wide, so
    /// its retry
    /// information must survive. Accepts that already landed
    /// stand and are named on the error. Requires credentials.
    pub fn approve_new_requests(
        &self,
        project: &str,
        package: Option<&str>,
        comment: &str,
        dry_run: &DryRun,
    ) -> Result<Vec<ApproveNewOutcome>, GeectlError> {
        for (label, value) in [("project", Some(project)), ("package", package)] {
            if let Some(value) = value
                && !valid_obs_name(value)
            {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!("invalid OBS {label} name: {value:?}"),
                ));
            }
        }
        let mut search = RequestSearch::new()
            .target_projects(vec![project.to_string()])
            .states(vec![RequestState::New]);
        if let Some(package) = package {
            search = search.target_packages(vec![package.to_string()]);
        }
        let requests = self.search_requests(&search)?;
        let mut outcomes = Vec::new();
        for request in &requests {
            let id = request.id.to_string();
            match self.accept_request(&id, comment, false, dry_run) {
                Ok(()) => outcomes.push(ApproveNewOutcome {
                    id: request.id,
                    accepted: !dry_run.enabled(),
                    error: None,
                    may_have_applied: false,
                }),
                Err(err) if Self::approve_new_stops(&err) => {
                    // Accepts that already landed stand; name
                    // them on the error so the caller can tell
                    // which requests were accepted.
                    let landed: Vec<String> = outcomes
                        .iter()
                        .filter(|outcome| outcome.accepted)
                        .map(|outcome| outcome.id.to_string())
                        .collect();
                    let mut details = Vec::new();
                    if !landed.is_empty() {
                        details.push(format!("already accepted: {}", landed.join(", ")));
                    }
                    if err.may_have_applied() {
                        details.push(format!(
                            "request {} may have been accepted; check it before retrying",
                            request.id
                        ));
                    }
                    if details.is_empty() {
                        return Err(err);
                    }
                    let context = if err.context.is_empty() {
                        format!("approve-new stopped; {}", details.join("; "))
                    } else {
                        format!(
                            "{} (approve-new stopped; {})",
                            err.context,
                            details.join("; ")
                        )
                    };
                    return Err(err.with_context(context));
                }
                Err(err) => outcomes.push(ApproveNewOutcome {
                    id: request.id,
                    accepted: false,
                    may_have_applied: err.may_have_applied(),
                    error: Some(err.to_string()),
                }),
            }
        }
        Ok(outcomes)
    }

    /// Best-effort [`ObsClient::change_state`]: try the state change,
    /// and return whether it happened. A request-side or transport
    /// failure — the request is already closed or does not exist, the
    /// server is unreachable or errored — reports the failure on the
    /// debug channel (gated on `--debug`) and propagates the error, so
    /// the decline reason reaches the payload instead of hiding behind
    /// a bare `false`. An authentication failure does not get
    /// swallowed: it almost always means misconfiguration (wrong or
    /// expired credentials), not a missing request, so it propagates —
    /// a batch with bad credentials fails loudly instead of reporting
    /// all-false. The one exception is a request already in the target
    /// state: the server answers a changestate on such a request with
    /// the same 403 as a genuine auth failure, so the status alone
    /// cannot tell them apart and this reads the request back — already
    /// in the target state reports `false` (the change is a no-op),
    /// while a request in another state, or a read that fails itself
    /// (bad credentials fail the read too), propagates the auth
    /// failure. A caller bug does not get swallowed either: a malformed
    /// id or state, and missing credentials
    /// ([`ErrorKind::MissingCredentials`]), still return an error. In
    /// dry-run no POST happens, so nothing validates the request: this
    /// reads it back first, as [`ObsClient::show_request`] does. A
    /// request that does not exist is `NotFound`; a request already in
    /// the target state is a no-op that reports `false` (and notes the
    /// skip in the plan); only a request in another state has its
    /// change recorded in the plan and reports `true`. The read is
    /// authenticated — a dry run that cannot read the request cannot
    /// say what would happen. What the dry-run does not check is
    /// whether the server accepts the move: a request in `accepted`
    /// cannot change state at all, and accepting a request in `review`
    /// needs `force` — that stays the server's call, as in the live
    /// run.
    pub fn try_change_state(
        &self,
        id: &str,
        state: RequestState,
        comment: &str,
        force: bool,
        dry_run: &DryRun,
    ) -> Result<bool, GeectlError> {
        // The target is validated before anything else — a superseded
        // or deleted target is refused in both modes, so a dry-run
        // never reports a no-op for a transition the live run would
        // refuse outright.
        change_state_target_name(state)?;
        if dry_run.enabled() {
            // No POST happens in a dry-run, so nothing validates the
            // request: read it back first. A request that does not
            // exist is not_found (as `request show` reports it), and a
            // request already in the target state is a no-op that
            // reports false; only a request in another state would
            // change, so only then is the change recorded in the plan.
            // The read is authenticated — a dry run that cannot read
            // the request cannot say what would happen.
            match self.show_request(id) {
                Ok(request) if request.state.name == state => {
                    self.debug.emit(&format!(
                        "decision: submit request {id} already {}; not re-issuing",
                        state.as_str()
                    ));
                    dry_run.note(&format!(
                        "request {id} already {}; nothing to change",
                        state.as_str()
                    ));
                    return Ok(false);
                }
                Ok(_) => {}
                Err(err) => return Err(err),
            }
        }
        match self.change_state(id, state, comment, force, dry_run) {
            Ok(()) => Ok(true),
            Err(err)
                if matches!(
                    err.kind(),
                    ErrorKind::NotFound
                        | ErrorKind::ServerError
                        | ErrorKind::Timeout
                        | ErrorKind::NetworkError
                        | ErrorKind::TlsError
                ) =>
            {
                self.debug.emit(&format!(
                    "decision: could not change state of submit request {id}: {err}"
                ));
                Err(err)
            }
            Err(err) if err.kind() == ErrorKind::AuthFailed => {
                // The server answers a changestate on a request
                // already in the target state with the same 403 as a
                // genuine auth failure, so the status alone cannot
                // tell them apart: read the request back. Already in
                // the target state means the change is a no-op and
                // this reports false; a request in another state, or
                // a read that fails itself (bad credentials fail the
                // read too), means the 403 was real and the auth
                // failure propagates.
                match self.show_request(id) {
                    Ok(request) if request.state.name == state => {
                        self.debug.emit(&format!(
                            "decision: submit request {id} already {}; not re-issuing",
                            state.as_str()
                        ));
                        Ok(false)
                    }
                    _ => Err(err),
                }
            }
            Err(err) => Err(err),
        }
    }

    /// Ask `target` to review submit request `id` (`POST
    /// /request/:id?cmd=addreview`), with `comment` as the reason the
    /// review is asked for. The review moves the request to `review`
    /// state. An agent asks for a review when a request needs eyes it
    /// does not have — a maintainer of the target, a group that owns
    /// the area — and the reason is the ask, so an empty comment is
    /// refused: a review that says nothing about what it wants is not a
    /// review. Requires credentials (validated at client construction).
    /// Takes the caller's [`DryRun`]: in dry-run the review is recorded
    /// in the plan and nothing is asked.
    ///
    /// The target is re-validated up front
    /// ([`ReviewTarget::validate`]): at least one of a user, a
    /// group, and a project must be named, and a package review
    /// needs its project, however the target was built. Success
    /// is the `<status
    /// code="ok"/>` body: any other body is a server error, never
    /// success.
    pub fn add_review(
        &self,
        id: &str,
        target: &ReviewTarget,
        comment: &str,
        dry_run: &DryRun,
    ) -> Result<(), GeectlError> {
        let id = validate_request_id(id)?;
        target.validate()?;
        if !has_visible_content(comment) {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "a review needs a reason; an empty comment asks for a review that says nothing",
            ));
        }
        if !dry_run.allow(&format!(
            "add a review by {} to submit request {id} (comment {})",
            target.describe(),
            truncate_plan_text(comment)
        )) {
            return Ok(());
        }
        let mut query: Vec<(&str, &str)> = vec![("cmd", "addreview")];
        if let Some(by_user) = &target.by_user {
            query.push(("by_user", by_user));
        }
        if let Some(by_group) = &target.by_group {
            query.push(("by_group", by_group));
        }
        if let Some(by_project) = &target.by_project {
            query.push(("by_project", by_project));
        }
        if let Some(by_package) = &target.by_package {
            query.push(("by_package", by_package));
        }
        let url = build_url(&self.base, &["request", &id.to_string()], &query);
        // The reason travels as the request body, as plain text:
        // the server's `RequestController#request_command` takes
        // `request.raw_post` as the comment (see
        // `supersede_request`), so the body is the reason verbatim
        // and its content type is its actual type (`text/plain`).
        let body = self.http.post_text(&url, comment, &self.credentials)?;
        if parse_status_ok(&body) {
            Ok(())
        } else {
            Err(GeectlError::new(
                ErrorKind::ServerError,
                format!("unexpected OBS addreview response for submit request {id}"),
            ))
        }
    }

    /// Change the state of one review on submit request `id` (`POST
    /// /request/:id?cmd=changereviewstate&newstate=<state>` with the
    /// `by_*` target), with `comment` as the message left with the
    /// change. An agent changes a review's state to answer a review it
    /// was asked for — accepting it or declining it — or to reopen it
    /// to `new`. Requires credentials (validated at client
    /// construction). Takes the caller's [`DryRun`]: in dry-run the
    /// change is recorded in the plan and nothing changes, so a dry-run
    /// caller cannot mutate the server by invoking this directly.
    ///
    /// Semantics, verified against the OBS API server
    /// (`BsRequest#change_review_state`,
    /// `RequestController#request_command_changereviewstate`) and the
    /// live API — not taken from anywhere else:
    /// - The server accepts `new`, `accepted`, `declined` and
    ///   `superseded` as the new state. `obsoleted` is refused by
    ///   the server, so it is refused here: a review is obsoleted
    ///   by removing its reviewer, not by changing its state.
    ///   `superseded` is refused here as well: superseding a submit
    ///   request needs a replacement id, and
    ///   [`ObsClient::supersede_request`] is the path that carries
    ///   it.
    /// - The server does not pre-check here, and neither does the
    ///   library: the server stays the authority on the transition.
    ///   A permission refusal is 403; a state-precondition refusal
    ///   is 404 (`request_not_modifiable`). The request must be in
    ///   `review`, or in `new`/`declined` moving the review back to
    ///   `new`; anything else is refused by the server. Moving a
    ///   review back to `new` from `declined` is admin-only: the
    ///   permission check gates other actors to `review`/`new`.
    /// - The comment travels as the request body, as plain text: the
    ///   server sets the review's reason to the comment verbatim,
    ///   empty included — an approval without a message is still an
    ///   approval.
    /// - Re-issuing the identical change — same state, same acting
    ///   user, same reason — is a server no-op success, so a change
    ///   that already landed is never an error.
    /// - Success is the `<status code="ok"/>` body: any other body
    ///   is a server error, never success.
    pub fn change_review_state(
        &self,
        id: &str,
        new_state: ReviewState,
        target: &ReviewTarget,
        comment: &str,
        dry_run: &DryRun,
    ) -> Result<(), GeectlError> {
        let id = validate_request_id(id)?;
        target.validate()?;
        let state_name = match new_state {
            ReviewState::New | ReviewState::Accepted | ReviewState::Declined => new_state.as_str(),
            ReviewState::Superseded => {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    "superseding a submit request needs a replacement id; use supersede_request",
                ));
            }
            ReviewState::Obsoleted => {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    "a review is obsoleted by removing its reviewer, not by changing its state",
                ));
            }
        };
        let comment_part = if comment.is_empty() {
            String::new()
        } else {
            format!(" (comment {})", truncate_plan_text(comment))
        };
        if !dry_run.allow(&format!(
            "change the state of the review by {} on submit request {id} to {state_name}{comment_part}",
            target.describe()
        )) {
            return Ok(());
        }
        let mut query: Vec<(&str, &str)> =
            vec![("cmd", "changereviewstate"), ("newstate", state_name)];
        if let Some(by_user) = &target.by_user {
            query.push(("by_user", by_user));
        }
        if let Some(by_group) = &target.by_group {
            query.push(("by_group", by_group));
        }
        if let Some(by_project) = &target.by_project {
            query.push(("by_project", by_project));
        }
        if let Some(by_package) = &target.by_package {
            query.push(("by_package", by_package));
        }
        let url = build_url(&self.base, &["request", &id.to_string()], &query);
        // The comment travels as the request body, as plain text:
        // the server's `RequestController#request_command` takes
        // `request.raw_post` as the comment (see
        // `supersede_request`), so the body is the comment verbatim
        // and its content type is its actual type (`text/plain`).
        let body = self.http.post_text(&url, comment, &self.credentials)?;
        if parse_status_ok(&body) {
            Ok(())
        } else {
            Err(GeectlError::new(
                ErrorKind::ServerError,
                format!("unexpected OBS changereviewstate response for submit request {id}"),
            ))
        }
    }

    /// List the comments on submit request `id` (`GET
    /// /comments/request/:id`): who said what, when, and which comment
    /// each reply answers. The list covers the comments on the request
    /// and the comments on its actions, in id order. Requires
    /// credentials (validated at client construction). A request with
    /// no comments reads as an empty list, not an error; a document the
    /// parser does not recognise in full, or one naming another
    /// request, is a server error.
    pub fn list_comments(&self, id: &str) -> Result<Vec<RequestComment>, GeectlError> {
        let id = validate_request_id(id)?;
        let url = build_url(&self.base, &["comments", "request", &id.to_string()], &[]);
        let body = self.http.get_with(&url, &self.credentials)?;
        let (document_id, comments) = parse_comments_document(&body).ok_or_else(|| {
            GeectlError::new(
                ErrorKind::ServerError,
                format!("unexpected OBS comments response for submit request {id}"),
            )
        })?;
        if document_id != id {
            return Err(GeectlError::new(
                ErrorKind::ServerError,
                format!("OBS comments document names request {document_id} where {id} was asked"),
            ));
        }
        Ok(comments)
    }

    /// Comment on submit request `id` (`POST /comments/request/:id`),
    /// with `parent_id` naming the comment being replied to, when this
    /// is a reply, or `anchor` selecting the request action the
    /// comment is created on and the diff position it is anchored
    /// to, when it is a new comment on an action or a diff. The two
    /// are refused together: a reply threads onto its parent's
    /// action and anchor, so an anchor beside a parent names two
    /// landings. The anchor parameters (`target_project`,
    /// `target_package`, `action_id`, `diff_file_index`,
    /// `filename`, `diff_line_number`, `source_rev`, `target_rev`)
    /// are the server's diff-comment create parameters
    /// (openSUSE/open-build-service#20687, still open); a server
    /// without them ignores the parameters and creates a plain
    /// request comment. A diff anchor is therefore checked: the
    /// comment list is read before the post (failing closed, so
    /// the new comment can be told from an older duplicate) and
    /// re-read after it, and success requires a new comment
    /// carrying the rendered target, file, and line — a plain
    /// landing is a server error naming that the comment
    /// exists, never an anchored success. The list renders
    /// those three only, so an anchor it cannot fully render
    /// (index-named file, revision pins, action-id selection,
    /// target without its package, or no target) is checked
    /// only in part: see
    /// [`CommentAnchor::diff_anchor_fully_verifiable`], and the
    /// caller reports such a landing unverified. An
    /// action-only anchor (target or action id, no diff
    /// position) cannot be verified at all, because the list
    /// carries no action placement; it posts unverified and
    /// the caller reports the landing so. An agent comments to
    /// discuss a
    /// request — asking a question, leaving a note for the reviewer —
    /// without changing its state. The comment text travels as the
    /// request body, as plain text; an empty comment is refused, since
    /// a comment that says nothing is not a comment. Requires
    /// credentials (validated at client construction). Takes the
    /// caller's [`DryRun`]: in dry-run the comment is recorded in the
    /// plan and nothing is posted. Success is the `<status code="ok"/>`
    /// body: any other body is a server error, never success.
    pub fn add_comment(
        &self,
        id: &str,
        body: &str,
        parent_id: Option<&str>,
        anchor: Option<&CommentAnchor>,
        dry_run: &DryRun,
    ) -> Result<(), GeectlError> {
        let id = validate_request_id(id)?;
        let parent = validate_comment_body_and_parent(body, parent_id)?;
        let anchor = anchor.filter(|anchor| !anchor.is_empty());
        if let Some(anchor) = anchor {
            anchor.validate()?;
            if parent.is_some() {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    "a reply threads onto its parent comment; an anchor beside --parent names two landings",
                ));
            }
        }
        let anchored = match anchor {
            Some(anchor) => format!(" on {}", anchor.describe()),
            None => String::new(),
        };
        if !dry_run.allow(&format!(
            "comment on submit request {id}{anchored} (comment {})",
            truncate_plan_text(body)
        )) {
            return Ok(());
        }
        // A diff anchor is verified by re-read: the baseline is
        // read before the post and fails closed, so the re-read
        // can tell the new comment from an older duplicate with
        // the same text. OBS assigns comment ids in creation
        // order, so a match above every baseline id is the
        // comment this post created.
        let verify_anchor = anchor.filter(|anchor| anchor.diff.is_some());
        let baseline = match verify_anchor {
            Some(_) => Some(
                self.list_comments(&id.to_string())
                    .map_err(|err| {
                        GeectlError::new(
                            err.kind(),
                            format!(
                                "read of the comments on submit request {id} before commenting failed: {err}"
                            ),
                        )
                    })?
                    .iter()
                    .map(|comment| comment.id)
                    .max(),
            ),
            None => None,
        };
        let mut owned_query: Vec<(&str, String)> = Vec::new();
        if let Some(parent) = parent {
            owned_query.push(("parent_id", parent.to_string()));
        }
        if let Some(anchor) = anchor {
            owned_query.extend(anchor.query_pairs());
        }
        let query: Vec<(&str, &str)> = owned_query
            .iter()
            .map(|(name, value)| (*name, value.as_str()))
            .collect();
        let url = build_url(
            &self.base,
            &["comments", "request", &id.to_string()],
            &query,
        );
        let response = self.http.post_text(&url, body, &self.credentials)?;
        if !parse_status_ok(&response) {
            return Err(GeectlError::new(
                ErrorKind::ServerError,
                format!("unexpected OBS comment response for submit request {id}"),
            ));
        }
        let Some(anchor) = verify_anchor else {
            return Ok(());
        };
        let comments = self.list_comments(&id.to_string()).map_err(|err| {
            GeectlError::new(
                err.kind(),
                format!(
                    "the comment on submit request {id} was posted, but the re-read verifying its diff anchor failed: {err}"
                ),
            )
        })?;
        let author = self.credentials().username();
        let verified = comments.iter().rev().any(|comment| {
            comment.body == body
                && author.is_none_or(|author| comment.who == author)
                && baseline
                    .flatten()
                    .is_none_or(|baseline| comment.id > baseline)
                && comment.parent_id.is_none()
                && anchor.diff_anchor_matches(comment.diff.as_ref())
        });
        if verified {
            Ok(())
        } else {
            Err(GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "posted the comment on submit request {id}, but the re-read found no new comment carrying the requested diff anchor ({}): the server may have created a plain request comment, as a server without diff-comment create ignores the anchor parameters; the comment exists, so do not re-post it",
                    anchor.describe()
                ),
            ))
        }
    }

    /// Read the diff of submit request `id` (`POST
    /// /request/:id?cmd=diff`): what the request changes, as a unified
    /// diff — or, with `view_xml`, as the request XML with the diff
    /// injected into it. An agent reads the diff to review a request
    /// before acting on it: accepting or declining without seeing the
    /// change is not a review. Requires credentials (validated at
    /// client construction). The diff is returned as the raw response
    /// body, unparsed: it is caller-consumed text, not a structure the
    /// library acts on.
    ///
    /// The diff is fetched with a POST because that is the only way
    /// the API offers it — but it changes nothing on the server, so
    /// it takes no [`DryRun`]: a dry-run caller reading a diff is
    /// still only reading.
    pub fn request_diff(&self, id: &str, view_xml: bool) -> Result<String, GeectlError> {
        let id = validate_request_id(id)?;
        let mut query: Vec<(&str, &str)> = vec![("cmd", "diff")];
        if view_xml {
            query.push(("view", "xml"));
        }
        let url = build_url(&self.base, &["request", &id.to_string()], &query);
        self.http.post_text(&url, "", &self.credentials)
    }

    /// Judge a search response against the ids the search asked
    /// for: a response carrying a request outside the requested
    /// id set is not the answer to this search, however well
    /// formed, and never reads as a match.
    fn refuse_unrequested_ids(
        search: &RequestSearch,
        requests: &[Request],
    ) -> Result<(), GeectlError> {
        if search.request_ids.is_empty() {
            return Ok(());
        }
        for request in requests {
            if !search.request_ids.contains(&request.id) {
                return Err(GeectlError::new(
                    ErrorKind::ServerError,
                    format!(
                        "OBS request search returned request {} outside the requested ids",
                        request.id
                    ),
                ));
            }
        }
        Ok(())
    }

    /// List the submit requests matching `search` (`GET
    /// /search/request`): the typed list-my-requests operation. An
    /// agent lists requests to triage — its own open requests, the open
    /// requests targeting a package, the requests waiting on a reviewer
    /// — and each result is a whole [`Request`], parsed in full, so the
    /// caller can filter further without another round trip. Requires
    /// credentials (validated at client construction). An unexpected
    /// response is an error, never an empty list. When the server
    /// refuses the search for exceeding its configured result limit,
    /// the search is re-read page by page (`limit` and `offset`), so a
    /// broad search returns every match instead of failing; a
    /// caller-set limit still caps the total read. Without a caller-set
    /// limit the re-read is bounded by [`Self::SEARCH_PAGE_CAP`] pages
    /// and fails naming the match to narrow instead of reading
    /// unboundedly.
    ///
    /// A `who` search over several states is split into one
    /// search per state and merged: the single-query form —
    /// `(state[@who=...] or history[@who=...])` joined against a
    /// multi-state predicate — times out server-side on the
    /// production instance (the default new/review/declined
    /// who-search never completes, while each single-state form
    /// answers), so the split is what makes the default queue
    /// query usable at all. The merge deduplicates by request
    /// id, keeps each state's server order grouped by state,
    /// and applies a caller-set limit to the merged list (and
    /// to each state's read, which bounds it the same way).
    pub fn search_requests(&self, search: &RequestSearch) -> Result<Vec<Request>, GeectlError> {
        if search.limit_value() == Some(0) {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "a request search limit must be at least 1",
            ));
        }
        let states = search.resolved_states();
        if !search.who.is_empty() && states.len() > 1 {
            let mut merged: Vec<Request> = Vec::new();
            let mut seen: HashSet<u64> = HashSet::new();
            for state in states {
                let mut narrowed = search.clone();
                narrowed.states = Some(vec![state]);
                // The caller limit stays on each state's read:
                // the merged list is state-grouped and truncated
                // to the limit, so rows past the limit within
                // one state could never enter it, and dropping
                // the limit would read every state unbounded
                // (up to the page cap) for a bounded ask.
                for request in self.search_requests_single(&narrowed)? {
                    if seen.insert(request.id) {
                        merged.push(request);
                    }
                }
            }
            if let Some(limit) = search.limit_value() {
                merged.truncate(limit);
            }
            return Ok(merged);
        }
        self.search_requests_single(search)
    }

    /// One server search, exactly as `search` spells it: the
    /// single-query read [`ObsClient::search_requests`] splits
    /// a multi-state `who` search into.
    fn search_requests_single(&self, search: &RequestSearch) -> Result<Vec<Request>, GeectlError> {
        let match_expr = search.match_expr()?;
        if let Some(limit) = search.limit_value()
            && limit == 0
        {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "a request search limit must be at least 1",
            ));
        }
        let limit_param = search.limit_value().map(|limit| limit.to_string());
        let mut query: Vec<(&str, &str)> = vec![("match", &match_expr)];
        if search.wants_history() {
            query.push(("withhistory", "1"));
        }
        if search.wants_full_history() {
            query.push(("withfullhistory", "1"));
        }
        if let Some(limit) = &limit_param {
            query.push(("limit", limit));
        }
        let url = build_url(&self.base, &["search", "request"], &query);
        match self.http.get_with(&url, &self.credentials) {
            Ok(body) => {
                let parsed = match search.limit_value() {
                    Some(limit) => parse_request_collection_limited(&body, Some(limit)),
                    None => parse_request_collection(&body),
                };
                let requests = parsed.ok_or_else(|| {
                    GeectlError::new(
                        ErrorKind::ServerError,
                        "unexpected OBS request search response",
                    )
                })?;
                Self::refuse_unrequested_ids(search, &requests)?;
                Ok(requests)
            }
            Err(err) if err.kind() == ErrorKind::ResultLimitExceeded => {
                self.search_requests_paged(search, &match_expr)
            }
            Err(err) => Err(err),
        }
    }

    /// The page size the result-limit fallback reads with: the
    /// server answers a `limit` page even when the unpaged search
    /// exceeds its configured result limit.
    const SEARCH_PAGE_SIZE: usize = 1000;

    /// The page cap on the result-limit fallback when the caller
    /// sets no limit: past this many pages the search fails
    /// naming the match to narrow instead of reading unboundedly.
    /// The default search is 39 pages today, so 100 leaves room
    /// for the match set to grow while bounding the worst case to
    /// 100,000 rows. A caller-set limit is the caller's own bound
    /// and is not capped here.
    const SEARCH_PAGE_CAP: usize = 100;

    /// Re-read a search the server refused for exceeding its
    /// configured result limit, page by page (`limit` and `offset`
    /// — the paging the refusal itself names): the first round trip
    /// already proved the match is too broad to answer whole, so
    /// each page asks for at most [`Self::SEARCH_PAGE_SIZE`] rows,
    /// and at most the rows still missing under a caller-set limit,
    /// so the total never overshoots the cap. The read ends when
    /// the rows reach the match count or the caller-set limit; a
    /// short page before either is a truncated answer and fails,
    /// never a silent completion.
    fn search_requests_paged(
        &self,
        search: &RequestSearch,
        match_expr: &str,
    ) -> Result<Vec<Request>, GeectlError> {
        let cap = search.limit_value().unwrap_or(usize::MAX);
        let page_size = cap.min(Self::SEARCH_PAGE_SIZE);
        let mut requests = Vec::new();
        let mut seen_ids: HashSet<u64> = HashSet::new();
        let mut offset = 0usize;
        let mut pages = 0usize;
        loop {
            if search.limit_value().is_none() && pages >= Self::SEARCH_PAGE_CAP {
                return Err(GeectlError::new(
                    ErrorKind::SearchTooBroad,
                    format!(
                        "the request search for {match_expr} exceeds the bounded read of {} pages of {} rows; narrow the search (a state, a creator, or a limit) and retry",
                        Self::SEARCH_PAGE_CAP,
                        Self::SEARCH_PAGE_SIZE
                    ),
                ));
            }
            // Each page asks for at most the rows still missing
            // under the cap: a full page of `page_size` rows would
            // carry the total past the cap whenever the cap is not
            // a multiple of the page size.
            let limit = page_size.min(cap - requests.len());
            // A page the server refuses for its result limit is a
            // search too broad to answer even a page at a time, not
            // the raw refusal: the paged re-read exists because the
            // unpaged search was already refused, so a refused page
            // names the match to narrow like the page-cap refusal.
            let (page, matches) = match self.search_requests_page(search, match_expr, limit, offset)
            {
                Ok(page) => page,
                Err(err) if err.kind() == ErrorKind::ResultLimitExceeded => {
                    return Err(GeectlError::new(
                        ErrorKind::SearchTooBroad,
                        format!(
                            "the request search for {match_expr} exceeds the server result limit even one page of {limit} rows at a time; narrow the search (a state, a creator, or a limit) and retry",
                        ),
                    ));
                }
                Err(err) => return Err(err),
            };
            pages += 1;
            let page_len = page.len();
            // A request repeated across pages is not a longer
            // result list: the pages overlap, so the read cannot
            // prove it holds every match once.
            for request in &page {
                if !seen_ids.insert(request.id) {
                    return Err(GeectlError::new(
                        ErrorKind::ServerError,
                        format!(
                            "OBS request search returned request {} more than once",
                            request.id
                        ),
                    ));
                }
            }
            requests.extend(page);
            if requests.len() >= matches as usize || requests.len() >= cap {
                break;
            }
            if page_len < limit {
                return Err(GeectlError::new(
                    ErrorKind::ServerError,
                    format!(
                        "the OBS request search ended early: {matches} matches advertised but only {} rows read (offset {offset}, page {page_len} of {limit} rows)",
                        requests.len()
                    ),
                ));
            }
            offset += page_len;
        }
        Ok(requests)
    }

    /// One page of a search (`GET /search/request` with `limit` and
    /// `offset`): the page rows plus the full match count the server
    /// reports, so the caller knows when the list ends. A page body
    /// that does not parse is a server error, never a short page.
    fn search_requests_page(
        &self,
        search: &RequestSearch,
        match_expr: &str,
        limit: usize,
        offset: usize,
    ) -> Result<(Vec<Request>, u32), GeectlError> {
        let limit_param = limit.to_string();
        let offset_param = offset.to_string();
        let mut query: Vec<(&str, &str)> = vec![("match", match_expr)];
        if search.wants_history() {
            query.push(("withhistory", "1"));
        }
        if search.wants_full_history() {
            query.push(("withfullhistory", "1"));
        }
        query.push(("limit", &limit_param));
        query.push(("offset", &offset_param));
        let url = build_url(&self.base, &["search", "request"], &query);
        let body = self.http.get_with(&url, &self.credentials)?;
        let matches = parse_search_matches(&body).ok_or_else(|| {
            GeectlError::new(
                ErrorKind::ServerError,
                "unexpected OBS request search response",
            )
        })?;
        let requests = parse_request_collection_page(&body, limit).ok_or_else(|| {
            GeectlError::new(
                ErrorKind::ServerError,
                "unexpected OBS request search response",
            )
        })?;
        Self::refuse_unrequested_ids(search, &requests)?;
        Ok((requests, matches))
    }

    /// Enumerate a login's incoming-request queue with the OBS
    /// UI's task semantics (`User#tasks`): own declined
    /// requests, plus `new` requests targeting a project or
    /// package the login maintains (directly or through a
    /// group), plus `review` requests with an open review
    /// addressed to the login, one of its groups, a maintained
    /// project, or a maintained package (own creations
    /// excluded). This is the enumeration behind the UI's
    /// open-request count, which no single search filter
    /// reproduces: explicit-reviewer search misses the
    /// implicit maintainer targets, and creator search is the
    /// outgoing queue, not this one.
    ///
    /// The maintained set resolves through the per-login group
    /// list and the maintainer-role project/package searches;
    /// the request searches then run in chunks of maintained
    /// targets, so a login maintaining many projects costs
    /// several bounded searches rather than one match expression
    /// naming them all. Buckets deduplicate by request id and
    /// sort by id, so the record is deterministic. Read-only:
    /// nothing is accepted, declined, or cleared.
    pub fn incoming_requests(&self, login: &str) -> Result<IncomingRequests, GeectlError> {
        const CHUNK: usize = 50;
        fn dedupe_sorted(requests: Vec<Request>) -> Vec<Request> {
            let mut seen: HashSet<u64> = HashSet::new();
            let mut out: Vec<Request> = Vec::new();
            for request in requests {
                if seen.insert(request.id) {
                    out.push(request);
                }
            }
            out.sort_by_key(|request| request.id);
            out
        }

        let groups = self.groups_for_login(login)?;
        let mut maintained_projects: Vec<String> = Vec::new();
        for match_ in self.search_projects_maintained_by_person_or_groups(login, &groups)? {
            if !maintained_projects.contains(&match_.name) {
                maintained_projects.push(match_.name);
            }
        }
        // Packages inside a maintained project are already
        // covered by the project target; the UI's involved
        // packages exclude them for the same reason.
        let mut maintained_packages: Vec<(String, String)> = Vec::new();
        for match_ in self.search_packages_maintained_by_person_or_groups(login, &groups)? {
            let pair = (match_.project, match_.name);
            if !maintained_projects.contains(&pair.0) && !maintained_packages.contains(&pair) {
                maintained_packages.push(pair);
            }
        }

        let declined = dedupe_sorted(
            self.search_requests(
                &RequestSearch::new()
                    .creators(vec![login.to_string()])
                    .states(vec![RequestState::Declined]),
            )?,
        );

        let mut incoming = Vec::new();
        for chunk in maintained_projects.chunks(CHUNK) {
            incoming.extend(
                self.search_requests(
                    &RequestSearch::new()
                        .target_projects(chunk.to_vec())
                        .states(vec![RequestState::New]),
                )?,
            );
        }
        for chunk in maintained_packages.chunks(CHUNK) {
            incoming.extend(
                self.search_requests(
                    &RequestSearch::new()
                        .target_pairs(chunk.to_vec())
                        .states(vec![RequestState::New]),
                )?,
            );
        }
        let incoming = dedupe_sorted(incoming);

        let mut reviews = self.search_requests(
            &RequestSearch::new()
                .reviewers(vec![login.to_string()])
                .reviewer_groups(groups.clone())
                .states(vec![RequestState::Review]),
        )?;
        for chunk in maintained_projects.chunks(CHUNK) {
            reviews.extend(
                self.search_requests(
                    &RequestSearch::new()
                        .reviewer_projects(chunk.to_vec())
                        .states(vec![RequestState::Review]),
                )?,
            );
        }
        for chunk in maintained_packages.chunks(CHUNK) {
            reviews.extend(
                self.search_requests(
                    &RequestSearch::new()
                        .reviewer_pairs(chunk.to_vec())
                        .states(vec![RequestState::Review]),
                )?,
            );
        }
        let reviews = dedupe_sorted(
            reviews
                .into_iter()
                .filter(|request| request.creator != login)
                .collect(),
        );

        Ok(IncomingRequests {
            login: login.to_string(),
            groups,
            maintained_projects,
            maintained_packages,
            declined,
            incoming,
            reviews,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::Credentials;
    use crate::debug::Debug;
    use crate::error::ErrorKind;
    use crate::obs::test_support::{
        ControllableRetryClock, FILING_CHANGES_BASE, FILING_CHANGES_NEW, FILING_CHANGES_NEW_DEP,
        FakeHttp, basic_credentials, history_search_url, payload, search_without_states,
        warnings_search_url, with_allowing_osrt_config, with_filing_spec_versions,
    };

    fn whole_c_request_doc() -> String {
        "<request id=\"42\" creator=\"alice\"><action type=\"submit\"><source project=\"home:alice\" package=\"foo\" rev=\"1\"/><target project=\"devel:example\" package=\"foo\"/><options><sourceupdate>cleanup</sourceupdate></options><acceptinfo rev=\"2\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"/></action><state name=\"new\" who=\"alice\" when=\"2026-12-19T00:00:00\"><comment>hi</comment></state><review state=\"new\" by_user=\"bob\"><comment>please</comment></review><history who=\"alice\" when=\"2026-12-19T00:00:00\"><description>created</description></history><title>Update foo</title><description>Update foo to 2.0</description></request>".to_string()
    }

    /// `count` minimal request rows with distinct ids starting
    /// at `first`: a collection never repeats an id.
    fn request_rows(first: u64, count: u64) -> String {
        (first..first + count)
            .map(|id| {
                format!(
                    "<request creator=\"alice\" id=\"{id}\"><action type=\"submit\"><source project=\"home:alice\" package=\"foo\"/><target project=\"devel:example\" package=\"foo\"/></action><state name=\"new\" who=\"alice\" when=\"2026-12-19T00:00:00\"/></request>"
                )
            })
            .collect()
    }

    #[test]
    fn show_request_refuses_a_document_naming_another_request() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/request/42?withhistory=1",
            &whole_c_request_doc().replace("id=\"42\"", "id=\"43\""),
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client.show_request("42").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(err.to_string().contains("43"), "{err}");
    }

    #[test]
    fn parse_request_refuses_unmodelled_attributes_and_fields() {
        let base = whole_c_request_doc();
        assert!(parse_request(&base).is_some());
        for (label, doc) in [
            ("root attr", base.replace("creator=\"alice\"", "creator=\"alice\" foo=\"x\"")),
            ("root type", base.replace("<request ", "<request type=\"delete\" ")),
            ("action attr", base.replace("<action type=\"submit\"", "<action type=\"submit\" foo=\"x\"")),
            ("submit target repository", base.replace("<target project=\"devel:example\" package=\"foo\"/>", "<target project=\"devel:example\" package=\"foo\" repository=\"standard\"/>")),
            ("source attr", base.replace("<source project=", "<source foo=\"x\" project=")),
            ("source child", base.replace("rev=\"1\"/>", "rev=\"1\"><x/></source>")),
            ("options attr", base.replace("<options>", "<options foo=\"x\">")),
            ("option leaf attr", base.replace("<sourceupdate>", "<sourceupdate foo=\"x\">")),
            ("acceptinfo attr", base.replace("<acceptinfo ", "<acceptinfo foo=\"x\" ")),
            ("state attr", base.replace("<state name=", "<state foo=\"x\" name=")),
            ("state comment attr", base.replace("<comment>hi</comment>", "<comment foo=\"x\">hi</comment>")),
            ("review attr", base.replace("<review state=", "<review foo=\"x\" state=")),
            ("history attr", base.replace("<history who=", "<history foo=\"x\" who=")),
            ("title attr", base.replace("<title>", "<title foo=\"x\">")),
            ("change_devel source rev", "<request id=\"42\" creator=\"alice\"><action type=\"change_devel\"><source project=\"devel:example\" package=\"foo\" rev=\"42\"/><target project=\"devel:other\" package=\"foo\"/></action><state name=\"new\" who=\"alice\" when=\"2026-12-19T00:00:00\"/></request>".to_string()),
            ("change_devel target repository", "<request id=\"42\" creator=\"alice\"><action type=\"change_devel\"><source project=\"devel:example\" package=\"foo\"/><target project=\"devel:other\" package=\"foo\" repository=\"standard\"/></action><state name=\"new\" who=\"alice\" when=\"2026-12-19T00:00:00\"/></request>".to_string()),
            ("add_role person attr", "<request id=\"42\" creator=\"alice\"><action type=\"add_role\"><target project=\"devel:example\" package=\"foo\"/><person name=\"bob\" role=\"maintainer\" foo=\"x\"/></action><state name=\"new\" who=\"alice\" when=\"2026-12-19T00:00:00\"/></request>".to_string()),
            ("set_bugowner person role", "<request id=\"42\" creator=\"alice\"><action type=\"set_bugowner\"><target project=\"devel:example\" package=\"foo\"/><person name=\"bob\" role=\"bugowner\"/></action><state name=\"new\" who=\"alice\" when=\"2026-12-19T00:00:00\"/></request>".to_string()),
            ("legacy submit attr", "<request id=\"42\" creator=\"alice\" type=\"submit\"><submit foo=\"x\"><source project=\"home:alice\" package=\"foo\"/><target project=\"devel:example\" package=\"foo\"/></submit><state name=\"new\" who=\"alice\" when=\"2026-12-19T00:00:00\"/></request>".to_string()),
            ("root type entity", base.replace("<request ", "<request type=\"&bogus;\" ")),
            ("source rev entity", base.replace("rev=\"1\"", "rev=\"&bogus;\"")),
            ("review by_user entity", base.replace("by_user=\"bob\"", "by_user=\"&bogus;\"")),
        ] {
            assert_eq!(parse_request(&doc), None, "{label}: {doc}");
        }
    }

    #[test]
    fn parse_request_unescapes_attributes_and_normalises_empty_optionals() {
        let doc = whole_c_request_doc()
            .replace("creator=\"alice\"", "creator=\"home&#58;alice\"")
            .replace("rev=\"1\"", "rev=\"\"")
            .replace(
                "<target project=\"devel:example\" package=\"foo\"/>",
                "<target project=\"devel:example\" package=\"\"/>",
            )
            .replace("by_user=\"bob\"", "by_user=\"\"");
        let request = parse_request(&doc).unwrap();
        assert_eq!(request.creator, "home:alice");
        assert!(
            request.to_xml().contains("creator=\"home:alice\""),
            "{}",
            request.to_xml()
        );
        match &request.actions[0] {
            RequestAction::Submit {
                source_rev,
                target_package,
                ..
            } => {
                assert_eq!(*source_rev, None);
                assert_eq!(*target_package, None);
            }
            other => panic!("unexpected action {other:?}"),
        }
        assert_eq!(request.reviews[0].by_user, None);
        // An empty superseded_by reads as absent, like the
        // server's 0 spelling and every other empty optional.
        let doc = whole_c_request_doc().replace(
            "<state name=\"new\"",
            "<state superseded_by=\"\" approver=\"\" created=\"\" name=\"new\"",
        );
        let request = parse_request(&doc).unwrap();
        assert_eq!(request.state.superseded_by, None);
        assert_eq!(request.state.approver, None);
        assert_eq!(request.state.created, None);
        // A bare ampersand in an attribute is malformed, never raw.
        let bad = whole_c_request_doc().replace("creator=\"alice\"", "creator=\"alice&ampx\"");
        assert_eq!(parse_request(&bad), None);
    }

    #[test]
    fn review_leaves_revalidate_a_field_built_target() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let empty = ReviewTarget {
            by_user: None,
            by_group: None,
            by_project: None,
            by_package: None,
        };
        assert!(empty.validate().is_err());
        let dry = DryRun::new(true);
        assert!(client.add_review("42", &empty, "please", &dry).is_err());
        assert!(dry.plan().is_empty());
        let package_only = ReviewTarget {
            by_user: None,
            by_group: None,
            by_project: None,
            by_package: Some("foo".to_string()),
        };
        assert!(
            client
                .change_review_state("42", ReviewState::Accepted, &package_only, "ok", &dry)
                .is_err()
        );
        assert!(dry.plan().is_empty());
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn request_search_refuses_request_id_zero() {
        let search = RequestSearch::new().request_ids(vec![0]);
        assert!(search.match_expr().is_err());
    }

    #[test]
    fn parse_comments_refuses_self_parent_and_line_zero_anchor() {
        assert_eq!(
            parse_comments(
                "<comments request=\"42\"><comment id=\"5\" who=\"alice\" when=\"2026-12-19T00:00:00\" parent=\"5\">hi</comment></comments>"
            ),
            None
        );
        let comments = parse_comments("<comments request=\"42\"><comment id=\"5\" who=\"alice\" when=\"2026-12-19T00:00:00\">Inline comment for target: 'devel:example/foo', file: 'foo.spec', and line: 0:\n\nhi</comment></comments>").unwrap();
        assert_eq!(comments[0].diff, None);
        assert!(comments[0].body.contains("line: 0"));
        // Unknown attributes are unmodelled content, refused.
        assert_eq!(
            parse_comments("<comments request=\"42\" foo=\"x\"></comments>"),
            None
        );
        assert_eq!(
            parse_comments(
                "<comments request=\"42\"><comment id=\"5\" who=\"alice\" when=\"2026-12-19T00:00:00\" foo=\"x\">hi</comment></comments>"
            ),
            None
        );
        // A duplicate comment id is malformed.
        assert_eq!(
            parse_comments(
                "<comments request=\"42\"><comment id=\"5\" who=\"alice\" when=\"2026-12-19T00:00:00\">a</comment><comment id=\"5\" who=\"bob\" when=\"2026-12-19T00:00:00\">b</comment></comments>"
            ),
            None
        );
        // A parent naming no comment in the document is
        // malformed, as is a parent cycle.
        for doc in [
            "<comments request=\"42\"><comment id=\"5\" who=\"alice\" when=\"2026-12-19T00:00:00\" parent=\"99\">a</comment></comments>",
            "<comments request=\"42\"><comment id=\"1\" who=\"alice\" when=\"2026-12-19T00:00:00\" parent=\"2\">a</comment><comment id=\"2\" who=\"bob\" when=\"2026-12-19T00:00:00\" parent=\"1\">b</comment></comments>",
        ] {
            assert_eq!(parse_comments(doc), None, "{doc}");
        }
        // An empty parent reads as absent, like every other
        // empty optional.
        let comments = parse_comments(
            "<comments request=\"42\"><comment id=\"5\" who=\"alice\" when=\"2026-12-19T00:00:00\" parent=\"\">a</comment></comments>",
        )
        .unwrap();
        assert_eq!(comments[0].parent_id, None);
        // A document naming no request id is unbound and refused.
        assert_eq!(
            parse_comments_document("<comments request=\"\"></comments>"),
            None
        );
    }

    #[test]
    fn search_requests_refuses_a_response_outside_the_requested_ids() {
        let collection = format!(
            "<collection matches=\"1\">{}</collection>",
            REQUEST1_XML.replace("id=\"42\"", "id=\"43\"")
        );
        let search = RequestSearch::new().request_ids(vec![42]);
        let url = build_url(
            "https://api.opensuse.org",
            &["search", "request"],
            &[("match", &search.match_expr().unwrap())],
        );
        let http = FakeHttp::new().with_get(&url, &collection);
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = obs.search_requests(&search).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(err.to_string().contains("43"), "{err}");
    }

    #[test]
    fn parse_request_collection_refuses_unmodelled_envelope_and_duplicate_ids() {
        for (label, doc) in [
            (
                "root attribute",
                format!("<collection matches=\"1\" foo=\"x\">{REQUEST1_XML}</collection>"),
            ),
            (
                "unknown child",
                format!("<collection matches=\"1\">{REQUEST1_XML}<note/></collection>"),
            ),
            (
                "nested request",
                format!("<collection matches=\"1\"><wrapper>{REQUEST1_XML}</wrapper></collection>"),
            ),
            (
                "stray text",
                format!("<collection matches=\"1\">stray{REQUEST1_XML}</collection>"),
            ),
            (
                "duplicate id",
                format!("<collection matches=\"2\">{REQUEST1_XML}{REQUEST1_XML}</collection>"),
            ),
            (
                "matches spelling",
                format!("<collection matches=\"01\">{REQUEST1_XML}</collection>"),
            ),
        ] {
            assert_eq!(parse_request_collection(&doc), None, "{label}: {doc}");
        }
        assert_eq!(
            parse_request_collection("<collection matches=\"0\"/>"),
            Some(Vec::new())
        );
    }

    #[test]
    fn list_comments_refuses_a_document_without_a_request_id() {
        assert_eq!(parse_comments("<comments></comments>"), None);
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/comments/request/42",
            "<comments></comments>",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = obs.list_comments("42").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn parse_request_refuses_present_but_blank_unmodelled_attributes() {
        let base = whole_c_request_doc();
        for (label, doc) in [
            (
                "submit repository empty",
                base.replace(
                    "<target project=\"devel:example\" package=\"foo\"/>",
                    "<target project=\"devel:example\" package=\"foo\" repository=\"\"/>",
                ),
            ),
            (
                "submit repository blank",
                base.replace(
                    "<target project=\"devel:example\" package=\"foo\"/>",
                    "<target project=\"devel:example\" package=\"foo\" repository=\" \"/>",
                ),
            ),
            (
                "change_devel rev empty",
                "<request id=\"42\" creator=\"alice\"><action type=\"change_devel\"><source project=\"devel:example\" package=\"foo\" rev=\"\"/><target project=\"devel:other\" package=\"foo\"/></action><state name=\"new\" who=\"alice\" when=\"2026-12-19T00:00:00\"/></request>".to_string(),
            ),
            (
                "change_devel rev blank",
                "<request id=\"42\" creator=\"alice\"><action type=\"change_devel\"><source project=\"devel:example\" package=\"foo\" rev=\" \"/><target project=\"devel:other\" package=\"foo\"/></action><state name=\"new\" who=\"alice\" when=\"2026-12-19T00:00:00\"/></request>".to_string(),
            ),
            (
                "add_role repository empty",
                "<request id=\"42\" creator=\"alice\"><action type=\"add_role\"><target project=\"devel:example\" package=\"foo\" repository=\"\"/><person name=\"bob\" role=\"maintainer\"/></action><state name=\"new\" who=\"alice\" when=\"2026-12-19T00:00:00\"/></request>".to_string(),
            ),
            (
                "add_role releaseproject blank",
                "<request id=\"42\" creator=\"alice\"><action type=\"add_role\"><target project=\"devel:example\" package=\"foo\" releaseproject=\" \"/><person name=\"bob\" role=\"maintainer\"/></action><state name=\"new\" who=\"alice\" when=\"2026-12-19T00:00:00\"/></request>".to_string(),
            ),
        ] {
            assert_eq!(parse_request(&doc), None, "{label}: {doc}");
        }
        // On a variant that carries the attribute, a blank value
        // names nothing and reads as absent.
        let delete = parse_request(
            "<request id=\"42\" creator=\"alice\"><action type=\"delete\"><target project=\"devel:example\" package=\"foo\" repository=\" \"/></action><state name=\"new\" who=\"alice\" when=\"2026-12-19T00:00:00\"/></request>",
        )
        .unwrap();
        match &delete.actions[0] {
            RequestAction::Delete {
                target_repository, ..
            } => assert_eq!(*target_repository, None),
            other => panic!("unexpected action {other:?}"),
        }
        let incident = parse_request(
            "<request id=\"42\" creator=\"alice\"><action type=\"maintenance_incident\"><source project=\"home:alice\" package=\"foo\"/><target project=\"openSUSE:Maintenance\" repository=\" \"/></action><state name=\"new\" who=\"alice\" when=\"2026-12-19T00:00:00\"/></request>",
        )
        .unwrap();
        match &incident.actions[0] {
            RequestAction::MaintenanceIncident {
                target_repository,
                target_release_project,
                ..
            } => {
                assert_eq!(*target_repository, None);
                assert_eq!(*target_release_project, None);
            }
            other => panic!("unexpected action {other:?}"),
        }
    }

    #[test]
    fn parse_request_binds_the_root_type_to_the_legacy_submit_shape() {
        let base = whole_c_request_doc();
        // A root type beside the modern action form is neither
        // shape, whatever the action is.
        assert_eq!(
            parse_request(&base.replace("<request ", "<request type=\"submit\" ")),
            None
        );
        assert_eq!(
            parse_request(
                "<request id=\"42\" creator=\"alice\" type=\"submit\"><action type=\"delete\"><target project=\"devel:example\"/></action><state name=\"new\" who=\"alice\" when=\"2026-12-19T00:00:00\"/></request>"
            ),
            None
        );
        // The legacy form needs its root type, and carries one
        // submit element.
        let legacy = "<request creator=\"olduser\" id=\"1234\" type=\"submit\"><submit><source package=\"baz\" project=\"foobar\"/><target package=\"baz\" project=\"foo\"/></submit><state name=\"new\" when=\"2010-12-30T02:11:22\" who=\"olduser\"/></request>";
        assert!(parse_request(legacy).is_some());
        assert_eq!(parse_request(&legacy.replace(" type=\"submit\"", "")), None);
        assert_eq!(
            parse_request(&legacy.replace(
                "</submit>",
                "</submit><submit><source package=\"baz\" project=\"foobar\"/></submit>"
            )),
            None
        );
    }

    #[test]
    fn parse_request_normalises_whitespace_only_optionals() {
        let doc = whole_c_request_doc()
            .replace(
                "<target project=\"devel:example\" package=\"foo\"/>",
                "<target project=\"devel:example\" package=\" \"/>",
            )
            .replace("by_user=\"bob\"", "by_user=\" \"")
            .replace(
                "<state name=\"new\"",
                "<state approver=\" \" created=\" \" name=\"new\"",
            );
        let request = parse_request(&doc).unwrap();
        match &request.actions[0] {
            RequestAction::Submit { target_package, .. } => {
                assert_eq!(*target_package, None);
            }
            other => panic!("unexpected action {other:?}"),
        }
        assert_eq!(request.reviews[0].by_user, None);
        assert_eq!(request.state.approver, None);
        assert_eq!(request.state.created, None);
        // A whitespace-only required name names nothing either.
        assert_eq!(
            parse_request(&whole_c_request_doc().replace("creator=\"alice\"", "creator=\" \"")),
            None
        );
        assert_eq!(
            parse_request(
                &whole_c_request_doc().replace("project=\"home:alice\"", "project=\" \"")
            ),
            None
        );
    }

    #[test]
    fn review_target_refuses_blank_or_malformed_parties() {
        assert!(ReviewTarget::new(Some(" "), None, None, None).is_err());
        assert!(ReviewTarget::new(Some(" alice"), None, None, None).is_err());
        assert!(ReviewTarget::new(None, Some(" "), None, None).is_err());
        assert!(ReviewTarget::new(None, Some("a b"), None, None).is_err());
        let field_built = ReviewTarget {
            by_user: Some(" ".to_string()),
            by_group: None,
            by_project: None,
            by_package: None,
        };
        assert!(field_built.validate().is_err());
        // A server login may carry an internal space; only blank
        // or padded spellings refuse.
        assert!(ReviewTarget::new(Some("a b"), None, None, None).is_ok());
    }

    #[test]
    fn parse_comments_refuses_dangling_and_cyclic_parents() {
        assert_eq!(
            parse_comments(
                "<comments request=\"42\"><comment id=\"5\" who=\"alice\" when=\"2026-12-19T00:00:00\" parent=\"99\">hi</comment></comments>"
            ),
            None
        );
        assert_eq!(
            parse_comments(
                "<comments request=\"42\"><comment id=\"1\" who=\"alice\" when=\"2026-12-19T00:00:00\" parent=\"2\">a</comment><comment id=\"2\" who=\"bob\" when=\"2026-12-19T00:00:00\" parent=\"1\">b</comment></comments>"
            ),
            None
        );
        // A parent named before it appears still threads, as
        // long as it is in the document and acyclic.
        let comments = parse_comments(
            "<comments request=\"42\"><comment id=\"2\" who=\"bob\" when=\"2026-12-19T00:00:00\" parent=\"1\">b</comment><comment id=\"1\" who=\"alice\" when=\"2026-12-19T00:00:00\">a</comment></comments>",
        )
        .unwrap();
        assert_eq!(comments[0].parent_id, Some(1));
    }

    #[test]
    fn to_xml_escapes_tab_and_newline_in_attributes_as_references() {
        let doc =
            whole_c_request_doc().replace("creator=\"alice\"", "creator=\"a&#9;b&#10;c&#13;d\"");
        let request = parse_request(&doc).unwrap();
        assert_eq!(request.creator, "a\tb\nc\rd");
        let xml = request.to_xml();
        assert!(xml.contains("creator=\"a&#9;b&#10;c&#13;d\""), "{xml}");
        assert_eq!(parse_request(&xml), Some(request));
    }

    #[test]
    fn parse_request_judges_id_spellings_and_blank_optionals_consistently() {
        let base = whole_c_request_doc();
        assert_eq!(
            parse_request(&base.replace("id=\"42\"", "id=\"042\"")),
            None
        );
        assert_eq!(
            parse_request(&base.replace("id=\"42\"", "id=\"+42\"")),
            None
        );
        assert_eq!(
            parse_request(&base.replace(
                "<state name=\"new\"",
                "<state superseded_by=\"042\" name=\"new\""
            )),
            None
        );
        // Blank optional values read as absent across the
        // document: state fields and acceptinfo hashes alike.
        let doc = base
            .replace(
                "<state name=\"new\"",
                "<state created=\"\" superseded_by=\"\" approver=\"\" name=\"new\"",
            )
            .replace(
                "<acceptinfo rev=\"2\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"/>",
                "<acceptinfo rev=\"2\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" osrcmd5=\"\" xsrcmd5=\" \"/>",
            );
        let request = parse_request(&doc).unwrap();
        assert_eq!(request.state.created, None);
        assert_eq!(request.state.superseded_by, None);
        assert_eq!(request.state.approver, None);
        match &request.actions[0] {
            RequestAction::Submit { acceptinfo, .. } => {
                let info = acceptinfo.as_ref().unwrap();
                assert_eq!(info.osrcmd5, None);
                assert_eq!(info.xsrcmd5, None);
            }
            other => panic!("unexpected action {other:?}"),
        }
        // Comment ids follow the same spelling rule, and a blank
        // parent names no parent.
        assert_eq!(
            parse_comments(
                "<comments request=\"42\"><comment id=\"05\" who=\"alice\" when=\"2026-12-19T00:00:00\">hi</comment></comments>"
            ),
            None
        );
        let comments = parse_comments(
            "<comments request=\"42\"><comment id=\"5\" who=\"alice\" when=\"2026-12-19T00:00:00\" parent=\"\">hi</comment></comments>",
        )
        .unwrap();
        assert_eq!(comments[0].parent_id, None);
    }

    #[test]
    fn has_open_sr_detects_request() {
        // The search URL is built by the client; can it with the
        // expected response.
        let http_for_url = FakeHttp::new();
        let client = ObsClient::with_credentials(&http_for_url, basic_credentials()).unwrap();
        let url = client.search_url("foo").unwrap();
        let http = FakeHttp::new().with_get(
            &url,
            "<collection matches=\"1\"><request id=\"1398492\" creator=\"scarabeus_iv\"><action type=\"submit\"><source project=\"home:scarabeus_iv\" package=\"foo\" /><target project=\"devel:languages:python\" package=\"foo\" /></action><state name=\"new\" /></request></collection>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(client.has_open_sr("foo").unwrap());
        // The search carried the credentials.
        assert_eq!(http.get_calls().len(), 1);
        assert!(http.get_calls()[0].1);
    }

    #[test]
    fn has_open_sr_ignores_non_submit_requests() {
        // The search match filters by action type server-side and
        // the parser re-checks it client-side, so a delete request
        // targeting the package in the response must not read as an
        // open submit request.
        let http_for_url = FakeHttp::new();
        let client = ObsClient::with_credentials(&http_for_url, basic_credentials()).unwrap();
        let url = client.search_url("foo").unwrap();
        let http = FakeHttp::new().with_get(
            &url,
            "<collection matches=\"1\"><request id=\"1398492\" creator=\"scarabeus_iv\"><action type=\"delete\"><target project=\"devel:languages:python\" package=\"foo\" /></action><state name=\"new\" /></request></collection>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(!client.has_open_sr("foo").unwrap());
    }

    #[test]
    fn has_open_sr_empty_is_false() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let url = client.search_url("foo").unwrap();
        let http = FakeHttp::new().with_get(&url, "<collection matches=\"0\"></collection>");
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(!client.has_open_sr("foo").unwrap());
    }

    #[test]
    fn has_open_sr_unexpected_response_is_error_not_false() {
        // A response with no matches count is a failed lookup: it must
        // never read as "no open SR".
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let url = client.search_url("foo").unwrap();
        let http = FakeHttp::new().with_get(&url, "<collection></collection>");
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client.has_open_sr("foo").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn has_open_sr_without_credentials_fails_closed() {
        // No unauthenticated client exists: the construction
        // itself refuses with MissingCredentials before any
        // backend is contacted.
        let http = FakeHttp::new();
        let err = ObsClient::with_credentials(&http, Credentials::None)
            .err()
            .expect("a credential-less client must refuse");
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        assert!(http.get_calls().is_empty());
        assert!(http.post_calls().is_empty());
        assert!(http.put_calls().is_empty());
        assert!(http.delete_calls().is_empty());
    }

    #[test]
    fn create_request_posts_payload_and_returns_id() {
        let payload = payload();
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/request?cmd=create&addrevision=1",
            "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let (id, _) = client.create_request(&payload).unwrap();
        assert_eq!(id, "1400001");
        let posted = http.post_calls();
        assert_eq!(posted.len(), 1);
        assert_eq!(
            posted[0].0,
            "https://api.opensuse.org/request?cmd=create&addrevision=1"
        );
        // The posted body is the payload's own rendering for the
        // filing user: the typed path is the only path, and no XML
        // is ever handed in.
        assert_eq!(
            posted[0].1,
            payload.to_xml_for_filer(client.credentials().username())
        );
        // The filing POST carried the credentials.
        assert!(posted[0].2);
    }

    #[test]
    fn create_request_posts_explicit_update_from_own_branch_project() {
        // Filing without cleanup from the filer's own branch project
        // for the target must carry the explicit `update`: the
        // server backfills `cleanup` for an omitted value there,
        // which would delete the branch on accept. The test
        // credentials log in as `scarabeus_iv`, the branch owner.
        let payload = SrPayload::new(
            "home:scarabeus_iv:branches:devel:languages:python",
            "foo",
            "devel:languages:python",
            "foo",
            "Update foo to 2.0",
            "-------------------------------------------------------------------\nFri Nov 20 07:00:00 UTC 2026 - Tomáš Chvátal <tomas.chvatal@gmail.com>\n\n- Update to version 2.0.\n",
            &[],
        )
        .unwrap()
        .without_cleanup();
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/request?cmd=create&addrevision=1",
            "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let (id, _) = client.create_request(&payload).unwrap();
        assert_eq!(id, "1400001");
        let posted = http.post_calls();
        assert_eq!(posted.len(), 1);
        assert!(
            posted[0]
                .1
                .contains("<options><sourceupdate>update</sourceupdate></options>"),
            "filing from the own branch project must carry explicit update; body: {}",
            posted[0].1
        );
    }

    fn accepted_request_xml(state: &str) -> String {
        format!(
            "<request id=\"1398492\" creator=\"scarabeus_iv\"><action type=\"submit\"><source project=\"home:scarabeus_iv\" package=\"foo\" /><target project=\"devel:languages:python\" package=\"foo\" /></action><state name=\"{state}\" who=\"alice\" when=\"2026-11-24T00:00:00Z\" /><description>Update foo to 2.0</description></request>"
        )
    }

    const FORWARD_SHOW_URL: &str = "https://api.opensuse.org/request/1398492?withhistory=1";
    const FORWARD_DIR_URL: &str =
        "https://api.opensuse.org/source/devel:languages:python/foo?rev=latest";
    const FORWARD_FACTORY_SEARCH_URL: &str = "https://api.opensuse.org/search/project/id?match=maintenance%2Fmaintains%2F%40project%3D%27openSUSE%3AFactory%27";
    const FORWARD_CREATE_URL: &str = "https://api.opensuse.org/request?cmd=create&addrevision=1";
    const FORWARD_DIR_FACTORY: &str = "<directory><linkinfo project=\"openSUSE:Factory\" package=\"foo\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" /></directory>";
    const FORWARD_DIR_HOME_URL: &str =
        "https://api.opensuse.org/source/home:alice:branches:openSUSE:Factory/foo?rev=latest";
    const FORWARD_FACTORY_META_URL: &str =
        "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta";
    const FORWARD_FACTORY_META: &str = "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:languages:python\" package=\"foo\"/></package>";
    /// The authenticated read behind `devel_project`: the Factory
    /// package's recorded devel, as the no-link hop reads it.
    const FORWARD_FACTORY_PUBLIC_META_URL: &str =
        "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta";
    const FORWARD_FACTORY_PUBLIC_META_NO_DEVEL: &str =
        "<package name=\"foo\" project=\"openSUSE:Factory\"></package>";
    const FORWARD_FACTORY_PUBLIC_META_OTHER_DEVEL: &str = "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:languages:python\" package=\"other\"/></package>";
    const FORWARD_FACTORY_PUBLIC_META_BAR_URL: &str =
        "https://api.opensuse.org/source/openSUSE:Factory/bar/_meta";
    const FORWARD_FACTORY_PUBLIC_META_BAR_NO_DEVEL: &str =
        "<package name=\"bar\" project=\"openSUSE:Factory\"></package>";
    const FORWARD_FACTORY_PUBLIC_META_BAZ_URL: &str =
        "https://api.opensuse.org/source/openSUSE:Factory/baz/_meta";
    const FORWARD_FACTORY_PUBLIC_META_BAZ_NO_DEVEL: &str =
        "<package name=\"baz\" project=\"openSUSE:Factory\"></package>";
    const FORWARD_LEAP_META_URL: &str =
        "https://api.opensuse.org/source/openSUSE:Leap:15.6:Update/foo/_meta";
    const FORWARD_LEAP_META: &str = "<package name=\"foo\" project=\"openSUSE:Leap:15.6:Update\"><devel project=\"devel:languages:python\" package=\"foo\"/></package>";

    /// The open-own-requests search URL for the forward hop from
    /// `source_project`/`source_package` to `target_project`/
    /// `target_package`, computed through the client like the
    /// `has_open_sr` tests do: the test pins the behavior, not a
    /// rebuild of the URL.
    fn own_search_url_for_target(
        source_project: &str,
        source_package: &str,
        target_project: &str,
        target_package: &str,
    ) -> String {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        client
            .search_url_for_target(
                source_project,
                source_package,
                target_project,
                target_package,
            )
            .unwrap()
    }

    /// The duplicate-forward guard search URL for a hop, built
    /// from the same search the guard sends: filing a forward now
    /// checks for an open forward for the hop first, so the
    /// forward tests register the empty answer for it.
    fn guard_search_url_for_target(
        source_project: &str,
        source_package: &str,
        target_project: &str,
        target_package: &str,
    ) -> String {
        let search = RequestSearch::new()
            .source_projects(vec![source_project.to_string()])
            .source_packages(vec![source_package.to_string()])
            .target_projects(vec![target_project.to_string()])
            .target_packages(vec![target_package.to_string()])
            .types(vec!["submit".to_string()])
            .states(vec![RequestState::New, RequestState::Review]);
        build_url(
            "https://api.opensuse.org",
            &["search", "request"],
            &[("match", &search.match_expr().unwrap())],
        )
    }

    /// The post-create sweep search URL for a submit hop, built
    /// from the same action match the sweep sends: after filing,
    /// the sweep re-reads the open submits for the hop, so the
    /// forward tests register the empty answer for it.
    fn sweep_url_for_target(
        source_project: &str,
        source_package: &str,
        target_project: &str,
        target_package: &str,
    ) -> String {
        let match_expr = format!(
            "{} and action/@type='submit' and action[source/@project='{source_project}' and source/@package='{source_package}' and target/@project='{target_project}' and target/@package='{target_package}']",
            RequestState::states_xpath(RequestState::OPEN_STATES)
        );
        build_url(
            "https://api.opensuse.org",
            &["search", "request"],
            &[("match", &match_expr)],
        )
    }

    fn forward_client(http: &FakeHttp) -> ObsClient<'_> {
        ObsClient::with_credentials(http, basic_credentials()).unwrap()
    }

    #[test]
    fn forward_request_files_one_submit_action_to_the_link_parent() {
        let search_url =
            own_search_url_for_target("devel:languages:python", "foo", "openSUSE:Factory", "foo");
        let guard_url =
            guard_search_url_for_target("devel:languages:python", "foo", "openSUSE:Factory", "foo");
        let http = with_filing_spec_versions(
            FakeHttp::new(),
            "devel:languages:python",
            "foo",
            "2.0",
            "openSUSE:Factory",
            "foo",
            "1.0",
        )
        .with_get(FORWARD_SHOW_URL, &accepted_request_xml("accepted"))
        .with_get(FORWARD_DIR_URL, FORWARD_DIR_FACTORY)
        .with_get(FORWARD_FACTORY_META_URL, FORWARD_FACTORY_META)
        .with_get(
            FORWARD_FACTORY_SEARCH_URL,
            "<collection matches=\"0\"></collection>",
        )
        .with_get(&search_url, "<collection matches=\"0\"></collection>")
        .with_get(&guard_url, "<collection matches=\"0\"></collection>")
        .with_post(
            FORWARD_CREATE_URL,
            "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
        );
        let http = with_allowing_osrt_config(http, "openSUSE:Factory");
        let client = forward_client(&http);
        let dry_run = DryRun::new(false);
        let result = client
            .forward_request("1398492", None, &[], &ValidatorRegistry::new(), &dry_run)
            .unwrap();
        assert_eq!(result.id, 1398492);
        assert_eq!(result.actions.len(), 1);
        assert_eq!(
            result.actions[0],
            ForwardActionResult::Forwarded {
                source: "devel:languages:python/foo".to_string(),
                target: "openSUSE:Factory/foo".to_string(),
                new_id: Some("1400001".to_string()),
                validator_findings: Vec::new(),
                validator_skipped: vec![
                "skipped: upstream-releases: no upstream release list supplied".to_string(),
                "skipped: entry-author-matches-submitter: no submitter identity resolved — the entry author was not compared".to_string(),
            ],
            }
        );
        let posted = http.post_calls();
        assert_eq!(posted.len(), 1);
        // The filed request carries the devel package as its source,
        // the link parent as its target, the forwarded description,
        // and no `<options>` element: the source is a devel project,
        // not the filer's branch project for the target, so the
        // server stores no value and keeps the source on accept —
        // and no options element means the filing needs no
        // source-package maintainership.
        assert!(
            posted[0]
                .1
                .contains("<source project=\"devel:languages:python\" package=\"foo\" />")
        );
        assert!(
            posted[0]
                .1
                .contains("<target project=\"openSUSE:Factory\" package=\"foo\" />")
        );
        assert!(posted[0].1.contains(
            "<description>Forwarded request #1398492 from scarabeus_iv\n\nUpdate foo to 2.0</description>"
        ));
        assert!(!posted[0].1.contains("<options>"));
        assert!(!posted[0].1.contains("sourceupdate"));
    }

    #[test]
    fn forward_request_malformed_server_creator_is_server_error() {
        let xml = accepted_request_xml("accepted").replace("scarabeus_iv", "a");
        let http = FakeHttp::new().with_get(FORWARD_SHOW_URL, &xml);
        let client = forward_client(&http);
        let err = client
            .forward_request(
                "1398492",
                None,
                &[],
                &ValidatorRegistry::new(),
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(err.context.contains("creator"), "{}", err.context);
    }

    #[test]
    fn forward_request_carries_the_validator_findings_across_hops() {
        // The forwarded source drops a copyright holder the
        // Factory copy carries: the forward files with the
        // warning, and the report rides the result and the filed
        // hop — the live merge output can show it.
        let search_url =
            own_search_url_for_target("devel:languages:python", "foo", "openSUSE:Factory", "foo");
        let guard_url =
            guard_search_url_for_target("devel:languages:python", "foo", "openSUSE:Factory", "foo");
        let http = with_filing_spec_versions(
        FakeHttp::new(),
        "devel:languages:python",
        "foo",
        "2.0",
        "openSUSE:Factory",
        "foo",
        "1.0",
    )
    .with_get(
        "https://api.opensuse.org/source/devel:languages:python/foo/foo.spec",
        "# Copyright (c) 2024 SUSE LLC\nName: foo\nVersion: 2.0\n%changelog\n",
    )
    .with_get(
        "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
        "# Copyright (c) 2016 Ioda-Net Sàrl … Bruno Friedmann\n# Copyright (c) 2024 SUSE LLC\nName: foo\nVersion: 1.0\n%changelog\n",
    )
    .with_get(FORWARD_SHOW_URL, &accepted_request_xml("accepted"))
    .with_get(FORWARD_DIR_URL, FORWARD_DIR_FACTORY)
    .with_get(FORWARD_FACTORY_META_URL, FORWARD_FACTORY_META)
    .with_get(
        FORWARD_FACTORY_SEARCH_URL,
        "<collection matches=\"0\"></collection>",
    )
    .with_get(&search_url, "<collection matches=\"0\"></collection>")
    .with_get(&guard_url, "<collection matches=\"0\"></collection>")
    .with_post(
        FORWARD_CREATE_URL,
        "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
    );
        let http = with_allowing_osrt_config(http, "openSUSE:Factory");
        let client = forward_client(&http);
        let dry_run = DryRun::new(false);
        let result = client
            .forward_request("1398492", None, &[], &ValidatorRegistry::new(), &dry_run)
            .unwrap();
        assert_eq!(result.validator_findings.len(), 1);
        assert_eq!(
            result.validator_findings[0].rule,
            "copyright-holder-removed"
        );
        // The registry could not run the upstream-release
        // and entry-author rules in this canned setup: the
        // skips ride the result beside the findings. The
        // downgrade comparison ran (a tie) and records no skip.
        assert_eq!(
            result.validator_skipped,
            vec![
                "skipped: upstream-releases: no upstream release list supplied".to_string(),
                "skipped: entry-author-matches-submitter: no submitter identity resolved — the entry author was not compared".to_string(),
            ]
        );
        assert_eq!(result.actions.len(), 1);
        let ForwardActionResult::Forwarded {
            validator_findings,
            validator_skipped,
            ..
        } = &result.actions[0]
        else {
            panic!("the hop must forward, got {:?}", result.actions[0]);
        };
        assert_eq!(validator_findings, &result.validator_findings);
        assert_eq!(validator_skipped, &result.validator_skipped);
    }

    #[test]
    fn forward_request_incident_hop_does_not_repeat_the_previous_hop_findings() {
        // Two hops: the first forwards to Factory and warns that
        // the source drops a copyright holder, the second files a
        // maintenance incident for a maintained parent. The
        // incident path runs no validator check, so the incident
        // hop must carry empty vecs and the result must hold the
        // first hop findings once, not duplicated onto the
        // incident hop.
        let search_url =
            own_search_url_for_target("devel:languages:python", "foo", "openSUSE:Factory", "foo");
        let guard_url =
            guard_search_url_for_target("devel:languages:python", "foo", "openSUSE:Factory", "foo");
        let leap_maintenance_url = "https://api.opensuse.org/search/project/id?match=maintenance%2Fmaintains%2F%40project%3D%27openSUSE%3ALeap%3A15.6%3AUpdate%27";
        let dedup_match = "(state/@name=\u{27}new\u{27} or state/@name=\u{27}review\u{27}) and action/@type=\u{27}maintenance_incident\u{27} and action[source/@package=\u{27}bar\u{27} and target/@project=\u{27}openSUSE:Maintenance:1234\u{27}]";
        let dedup_url = build_url(
            "https://api.opensuse.org",
            &["search", "request"],
            &[("match", dedup_match)],
        );
        let request_xml = "<request id=\"1398492\" creator=\"scarabeus_iv\"><action type=\"submit\"><source project=\"home:scarabeus_iv\" package=\"foo\" /><target project=\"devel:languages:python\" package=\"foo\" /></action><action type=\"submit\"><source project=\"home:scarabeus_iv\" package=\"foo\" /><target project=\"devel:languages:python\" package=\"bar\" /></action><state name=\"accepted\" who=\"alice\" when=\"2026-11-24T00:00:00Z\" /><description>Update foo to 2.0</description></request>";
        let http = with_filing_spec_versions(
            FakeHttp::new(),
            "devel:languages:python",
            "foo",
            "2.0",
            "openSUSE:Factory",
            "foo",
            "1.0",
        )
        .with_get(
            "https://api.opensuse.org/source/devel:languages:python/foo/foo.spec",
            "# Copyright (c) 2024 SUSE LLC\nName: foo\nVersion: 2.0\n%changelog\n",
        )
        .with_get(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
            "# Copyright (c) 2016 Ioda-Net Sàrl … Bruno Friedmann\n# Copyright (c) 2024 SUSE LLC\nName: foo\nVersion: 1.0\n%changelog\n",
        )
        .with_get(FORWARD_SHOW_URL, request_xml)
        .with_get(FORWARD_DIR_URL, FORWARD_DIR_FACTORY)
        .with_get(FORWARD_FACTORY_META_URL, FORWARD_FACTORY_META)
        .with_get(
            FORWARD_FACTORY_SEARCH_URL,
            "<collection matches=\"0\"></collection>",
        )
        .with_get(&search_url, "<collection matches=\"0\"></collection>")
        .with_get(&guard_url, "<collection matches=\"0\"></collection>")
        .with_get(
            "https://api.opensuse.org/source/devel:languages:python/bar?rev=latest",
            "<directory><linkinfo project=\"openSUSE:Leap:15.6:Update\" package=\"bar\" /></directory>",
        )
        .with_get(
            "https://api.opensuse.org/source/openSUSE:Leap:15.6:Update/bar/_meta",
            "<package name=\"bar\" project=\"openSUSE:Leap:15.6:Update\"><devel project=\"devel:languages:python\" package=\"bar\"/></package>",
        )
        .with_get(
            leap_maintenance_url,
            "<collection matches=\"1\"><project name=\"openSUSE:Maintenance:1234\"/></collection>",
        )
        .with_get(&dedup_url, "<collection matches=\"0\"></collection>")
        .with_post_sequence(
            FORWARD_CREATE_URL,
            &[
                "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
                "<request id=\"1400002\" creator=\"scarabeus_iv\"></request>",
            ],
        );
        let http = with_allowing_osrt_config(http, "openSUSE:Factory");
        let client = forward_client(&http);
        let dry_run = DryRun::new(false);
        let result = client
            .forward_request("1398492", None, &[], &ValidatorRegistry::new(), &dry_run)
            .unwrap();
        assert_eq!(result.actions.len(), 2);
        let ForwardActionResult::Forwarded {
            validator_findings,
            validator_skipped,
            new_id,
            ..
        } = &result.actions[0]
        else {
            panic!("the first hop must forward, got {:?}", result.actions[0]);
        };
        assert_eq!(new_id.as_deref(), Some("1400001"));
        assert_eq!(validator_findings.len(), 1);
        assert_eq!(validator_findings[0].rule, "copyright-holder-removed");
        // Upstream-release and entry-author skips only: the
        // downgrade comparison ran against Factory and records
        // no skip.
        assert_eq!(validator_skipped.len(), 2);
        let ForwardActionResult::Incident {
            source,
            target,
            release_project,
            new_id,
            validator_findings,
            validator_skipped,
            ..
        } = &result.actions[1]
        else {
            panic!(
                "the second hop must file an incident, got {:?}",
                result.actions[1]
            );
        };
        assert_eq!(source, "devel:languages:python/bar");
        assert_eq!(target, "openSUSE:Maintenance:1234");
        assert_eq!(release_project, "openSUSE:Leap:15.6:Update");
        assert_eq!(new_id.as_deref(), Some("1400002"));
        assert!(
            validator_findings.is_empty(),
            "the incident hop carries no findings: {validator_findings:?}"
        );
        assert!(
            validator_skipped.is_empty(),
            "the incident hop carries no skips: {validator_skipped:?}"
        );
        assert_eq!(result.validator_findings.len(), 1);
        assert_eq!(
            result.validator_findings[0].rule,
            "copyright-holder-removed"
        );
        assert_eq!(result.validator_skipped.len(), 2);
        assert_eq!(http.post_calls().len(), 2);
    }

    #[test]
    fn forward_request_refuses_a_new_dep_missing_from_factory() {
        // The forwarded source adds `Requires: baz` over the
        // Factory copy, and Factory has no such package: the
        // forward is refused before anything is filed — the same
        // check that gates `request file`, on the forward path.
        let search_url =
            own_search_url_for_target("devel:languages:python", "foo", "openSUSE:Factory", "foo");
        let guard_url =
            guard_search_url_for_target("devel:languages:python", "foo", "openSUSE:Factory", "foo");
        let http = FakeHttp::new()
            .with_project_meta("devel:languages:python")
            .with_project_meta("openSUSE:Factory")
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo",
                "<directory name=\"devel:languages:python/foo\"><entry name=\"foo.spec\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.spec",
                "Name: foo\nVersion: 2.0\nRequires: shared-dep\nRequires: baz\n",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo",
                "<directory name=\"openSUSE:Factory/foo\"><entry name=\"foo.spec\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
                "Name: foo\nVersion: 2.0\nRequires: shared-dep\n",
            )
            .with_get_error(
                "https://api.opensuse.org/source/openSUSE:Factory/baz/_meta",
                ErrorKind::NotFound,
            )
            .with_get(
                "https://api.opensuse.org/search/published/binary/id?match=%40name%3D%27baz%27%20and%20%40project%3D%27openSUSE%3AFactory%27%20and%20%40repository%3D%27standard%27",
                "<collection matches=\"0\"></collection>",
            )
            .with_get(FORWARD_SHOW_URL, &accepted_request_xml("accepted"))
            .with_get(FORWARD_DIR_URL, FORWARD_DIR_FACTORY)
            .with_get(FORWARD_FACTORY_META_URL, FORWARD_FACTORY_META)
            .with_get(
                FORWARD_FACTORY_SEARCH_URL,
                "<collection matches=\"0\"></collection>",
            )
            .with_get(&search_url, "<collection matches=\"0\"></collection>")
            .with_get(&guard_url, "<collection matches=\"0\"></collection>")
            .with_post(
                FORWARD_CREATE_URL,
                "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
            );
        let http = http.with_get(
            &warnings_search_url("devel:languages:python", "foo"),
            "<collection matches=\"0\"></collection>",
        );
        let http = with_allowing_osrt_config(http, "openSUSE:Factory");
        let client = forward_client(&http);
        let dry_run = DryRun::new(false);
        let err = client
            .forward_request("1398492", None, &[], &ValidatorRegistry::new(), &dry_run)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        let text = err.to_string();
        assert!(text.contains("`baz`"), "{text}");
        assert!(text.contains("not in openSUSE:Factory"), "{text}");
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn forward_request_files_when_the_missing_dep_is_allowed() {
        // The same missing dep, named on the forward: the check
        // passes it and the forward files.
        let search_url =
            own_search_url_for_target("devel:languages:python", "foo", "openSUSE:Factory", "foo");
        let guard_url =
            guard_search_url_for_target("devel:languages:python", "foo", "openSUSE:Factory", "foo");
        let sweep_url =
            sweep_url_for_target("devel:languages:python", "foo", "openSUSE:Factory", "foo");
        let http = FakeHttp::new()
            .with_project_meta("devel:languages:python")
            .with_project_meta("openSUSE:Factory")
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo",
                "<directory name=\"devel:languages:python/foo\"><entry name=\"foo.spec\"/><entry name=\"foo.changes\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.spec",
                "Name: foo\nVersion: 2.0\nRequires: shared-dep\nRequires: baz\n%changelog\n",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.changes",
                FILING_CHANGES_NEW_DEP,
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo",
                "<directory name=\"openSUSE:Factory/foo\"><entry name=\"foo.spec\"/><entry name=\"foo.changes\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
                "Name: foo\nVersion: 2.0\nRequires: shared-dep\n%changelog\n",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.changes",
                FILING_CHANGES_BASE,
            )
            .with_get_error(
                "https://api.opensuse.org/source/openSUSE:Factory/baz/_meta",
                ErrorKind::NotFound,
            )
            .with_get(
                "https://api.opensuse.org/search/published/binary/id?match=%40name%3D%27baz%27%20and%20%40project%3D%27openSUSE%3AFactory%27%20and%20%40repository%3D%27standard%27",
                "<collection matches=\"0\"></collection>",
            )
            .with_get(FORWARD_SHOW_URL, &accepted_request_xml("accepted"))
            .with_get(FORWARD_DIR_URL, FORWARD_DIR_FACTORY)
            .with_get(FORWARD_FACTORY_META_URL, FORWARD_FACTORY_META)
            .with_get(
                FORWARD_FACTORY_SEARCH_URL,
                "<collection matches=\"0\"></collection>",
            )
            .with_get(&search_url, "<collection matches=\"0\"></collection>")
            .with_get(&guard_url, "<collection matches=\"0\"></collection>")
            .with_post(
                FORWARD_CREATE_URL,
                "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
            )
            .with_get(&sweep_url, "<collection matches=\"0\"></collection>");
        let http = http.with_get(
            &warnings_search_url("devel:languages:python", "foo"),
            "<collection matches=\"0\"></collection>",
        );
        let http = with_allowing_osrt_config(http, "openSUSE:Factory");
        let client = forward_client(&http);
        let dry_run = DryRun::new(false);
        let result = client
            .forward_request(
                "1398492",
                None,
                &["baz".to_string()],
                &ValidatorRegistry::new(),
                &dry_run,
            )
            .unwrap();
        // The allowed dep costs no Factory read: it is filtered
        // before probing.
        assert!(
            !http
                .get_calls()
                .iter()
                .any(|(url, _)| url.ends_with("openSUSE:Factory/baz/_meta")),
            "{:?}",
            http.get_calls()
        );
        assert_eq!(result.actions.len(), 1);
        assert_eq!(
            result.actions[0],
            ForwardActionResult::Forwarded {
                source: "devel:languages:python/foo".to_string(),
                target: "openSUSE:Factory/foo".to_string(),
                new_id: Some("1400001".to_string()),
                validator_findings: Vec::new(),
                validator_skipped: vec![
                "skipped: entry-author-matches-submitter: no submitter identity resolved — the entry author was not compared".to_string(),
            ],
            }
        );
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn forward_request_dry_run_resolves_the_hop_without_filing() {
        let http = FakeHttp::new()
            .with_project_meta("devel:languages:python")
            .with_project_meta("openSUSE:Factory")
            .with_get(
                &guard_search_url_for_target("devel:languages:python", "foo", "openSUSE:Factory", "foo"),
                "<collection matches=\"0\"></collection>",
            )
            .with_get(FORWARD_SHOW_URL, &accepted_request_xml("accepted"))
            .with_get(FORWARD_DIR_URL, FORWARD_DIR_FACTORY)
            .with_get(FORWARD_FACTORY_META_URL, FORWARD_FACTORY_META)
            .with_get(
                FORWARD_FACTORY_SEARCH_URL,
                "<collection matches=\"0\"></collection>",
            )
            // The dry-run runs the new-dependency check before the
            // plan prints: both specs read (no Requires on either
            // side, so nothing is new) and the check passes.
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo",
                "<directory name=\"devel:languages:python/foo\"><entry name=\"foo.changes\"/><entry name=\"foo.spec\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.spec",
                "Name: foo\nVersion: 2.0\n%changelog\n",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo",
                "<directory name=\"openSUSE:Factory/foo\"><entry name=\"foo.changes\"/><entry name=\"foo.spec\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
                "Name: foo\nVersion: 2.0\n%changelog\n",
            );
        let http = http.with_get(
            &warnings_search_url("devel:languages:python", "foo"),
            "<collection matches=\"0\"></collection>",
        );
        let http = http
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.changes",
                FILING_CHANGES_NEW,
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.changes",
                FILING_CHANGES_BASE,
            );
        let http = with_allowing_osrt_config(http, "openSUSE:Factory");
        let client = forward_client(&http);
        let dry_run = DryRun::new(true);
        let result = client
            .forward_request("1398492", None, &[], &ValidatorRegistry::new(), &dry_run)
            .unwrap();
        assert_eq!(result.actions.len(), 1);
        assert_eq!(
            result.actions[0],
            ForwardActionResult::Forwarded {
                source: "devel:languages:python/foo".to_string(),
                target: "openSUSE:Factory/foo".to_string(),
                new_id: None,
                validator_findings: Vec::new(),
                validator_skipped: vec![
                "skipped: entry-author-matches-submitter: no submitter identity resolved — the entry author was not compared".to_string(),
            ],
            }
        );
        assert!(http.post_calls().is_empty());
        let plan = dry_run.plan();
        assert!(
            plan.iter()
                .any(|line| line.contains("would: file submit request for foo to openSUSE:Factory")),
            "plan: {plan:?}"
        );
        assert!(
            plan.iter()
                .any(|line| line.contains("changes entry: Update foo to 2.0")),
            "plan: {plan:?}"
        );
    }

    #[test]
    fn forward_request_message_override_replaces_the_changes_entry() {
        let http = FakeHttp::new()
            .with_project_meta("devel:languages:python")
            .with_project_meta("openSUSE:Factory")
            .with_get(
                &guard_search_url_for_target("devel:languages:python", "foo", "openSUSE:Factory", "foo"),
                "<collection matches=\"0\"></collection>",
            )
            .with_get(FORWARD_SHOW_URL, &accepted_request_xml("accepted"))
            .with_get(FORWARD_DIR_URL, FORWARD_DIR_FACTORY)
            .with_get(FORWARD_FACTORY_META_URL, FORWARD_FACTORY_META)
            .with_get(
                FORWARD_FACTORY_SEARCH_URL,
                "<collection matches=\"0\"></collection>",
            )
            // The dry-run runs the new-dependency check before the
            // plan prints: both specs read (no Requires on either
            // side, so nothing is new) and the check passes.
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo",
                "<directory name=\"devel:languages:python/foo\"><entry name=\"foo.changes\"/><entry name=\"foo.spec\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.spec",
                "Name: foo\nVersion: 2.0\n%changelog\n",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo",
                "<directory name=\"openSUSE:Factory/foo\"><entry name=\"foo.changes\"/><entry name=\"foo.spec\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
                "Name: foo\nVersion: 2.0\n%changelog\n",
            );
        let http = http.with_get(
            &warnings_search_url("devel:languages:python", "foo"),
            "<collection matches=\"0\"></collection>",
        );
        let http = http
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.changes",
                FILING_CHANGES_NEW,
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.changes",
                FILING_CHANGES_BASE,
            );
        let http = with_allowing_osrt_config(http, "openSUSE:Factory");
        let client = forward_client(&http);
        let dry_run = DryRun::new(true);
        client
            .forward_request(
                "1398492",
                Some(
                    "- Forward to Factory.
",
                ),
                &[],
                &ValidatorRegistry::new(),
                &dry_run,
            )
            .unwrap();
        let plan = dry_run.plan();
        assert!(
            plan.iter()
                .any(|line| line.contains("changes entry: - Forward to Factory.")),
            "plan: {plan:?}"
        );
    }

    #[test]
    fn forward_request_skips_a_package_without_a_link() {
        let http = FakeHttp::new()
            .with_get(FORWARD_SHOW_URL, &accepted_request_xml("accepted"))
            .with_get(
                FORWARD_DIR_URL,
                "<directory><entry name=\"foo.spec\" /></directory>",
            )
            .with_get(
                FORWARD_FACTORY_PUBLIC_META_URL,
                FORWARD_FACTORY_PUBLIC_META_NO_DEVEL,
            )
            .with_get(
                crate::obs::devel_packages::DEVEL_PACKAGES_URL,
                "bar devel:tools\n",
            )
            .with_get(
                &FakeHttp::devel_package_search_url(
                    "https://api.opensuse.org",
                    "devel:languages:python",
                    "foo",
                ),
                "<collection matches=\"0\"></collection>",
            )
            .with_get(
                &history_search_url("devel:languages:python", "foo"),
                "<collection matches=\"0\"></collection>",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/_meta",
                "<package name=\"foo\" project=\"devel:languages:python\"><title>Foo package</title></package>",
            )
            .with_get_error(
                "https://api.opensuse.org/source/devel:languages:python/foo/_scmsync.obsinfo",
                ErrorKind::NotFound,
            );
        let client = forward_client(&http);
        let dry_run = DryRun::new(true);
        let result = client
            .forward_request("1398492", None, &[], &ValidatorRegistry::new(), &dry_run)
            .unwrap();
        assert_eq!(
            result.actions,
            vec![ForwardActionResult::Skipped {
                source: "devel:languages:python/foo".to_string(),
                reason: "no openSUSE:Factory package records devel for devel:languages:python/foo"
                    .to_string(),
                no_recorded_devel: Some(
                    NoRecordedDevel::unknown_factory_package(
                        "devel:languages:python",
                        "foo",
                        Vec::new(),
                    )
                    .with_source_git_backed(Some(false))
                ),
            }]
        );
    }

    #[test]
    fn forward_request_forwards_a_package_without_a_link_when_the_factory_devel_matches() {
        let search_url =
            own_search_url_for_target("devel:languages:python", "foo", "openSUSE:Factory", "foo");
        let guard_url =
            guard_search_url_for_target("devel:languages:python", "foo", "openSUSE:Factory", "foo");
        let http = with_filing_spec_versions(
            FakeHttp::new(),
            "devel:languages:python",
            "foo",
            "2.0",
            "openSUSE:Factory",
            "foo",
            "1.0",
        )
        .with_get(FORWARD_SHOW_URL, &accepted_request_xml("accepted"))
        .with_get(
            FORWARD_DIR_URL,
            "<directory><entry name=\"foo.spec\" /></directory>",
        )
        .with_get(FORWARD_FACTORY_PUBLIC_META_URL, FORWARD_FACTORY_META)
        .with_get(FORWARD_FACTORY_META_URL, FORWARD_FACTORY_META)
        .with_get(
            &history_search_url("devel:languages:python", "foo"),
            "<collection matches=\"0\"></collection>",
        )
        .with_get(
            FORWARD_FACTORY_SEARCH_URL,
            "<collection matches=\"0\"></collection>",
        )
        .with_get(&search_url, "<collection matches=\"0\"></collection>")
        .with_get(&guard_url, "<collection matches=\"0\"></collection>")
        .with_post(
            FORWARD_CREATE_URL,
            "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
        );
        let http = with_allowing_osrt_config(http, "openSUSE:Factory");
        let client = forward_client(&http);
        let dry_run = DryRun::new(false);
        let result = client
            .forward_request("1398492", None, &[], &ValidatorRegistry::new(), &dry_run)
            .unwrap();
        assert_eq!(result.id, 1398492);
        assert_eq!(
            result.actions,
            vec![ForwardActionResult::Forwarded {
                source: "devel:languages:python/foo".to_string(),
                target: "openSUSE:Factory/foo".to_string(),
                new_id: Some("1400001".to_string()),
                validator_findings: Vec::new(),
                validator_skipped: vec![
                "skipped: upstream-releases: no upstream release list supplied".to_string(),
                "skipped: entry-author-matches-submitter: no submitter identity resolved — the entry author was not compared".to_string(),
            ],
            }]
        );
        let posted = http.post_calls();
        assert_eq!(posted.len(), 1);
        assert!(
            posted[0]
                .1
                .contains("<source project=\"devel:languages:python\" package=\"foo\" />")
        );
        assert!(
            posted[0]
                .1
                .contains("<target project=\"openSUSE:Factory\" package=\"foo\" />")
        );
    }

    #[test]
    fn forward_request_dry_run_forwards_a_package_without_a_link_when_the_factory_devel_matches_without_a_maintenance_search()
     {
        // Factory is unmaintained, so the hop reads None and no
        // maintenance search is issued for it. The
        // foreign-forward guard search runs on the dry-run path too
        // and finds nothing open; no maintenance-search or sweep
        // search stub is registered: an unexpected GET fails the
        // test loudly.
        // The dry-run new-dependency check reads both specs; those
        // reads are registered below.
        let http = FakeHttp::new()
            .with_project_meta("devel:languages:python")
            .with_project_meta("openSUSE:Factory")
            .with_get(
                &guard_search_url_for_target("devel:languages:python", "foo", "openSUSE:Factory", "foo"),
                "<collection matches=\"0\"></collection>",
            )
            .with_get(FORWARD_SHOW_URL, &accepted_request_xml("accepted"))
            .with_get(
                FORWARD_DIR_URL,
                "<directory><entry name=\"foo.spec\" /></directory>",
            )
            .with_get(FORWARD_FACTORY_PUBLIC_META_URL, FORWARD_FACTORY_META)
            .with_get(FORWARD_FACTORY_META_URL, FORWARD_FACTORY_META)
            .with_get(
                &history_search_url("devel:languages:python", "foo"),
                "<collection matches=\"0\"></collection>",
            )
            // The dry-run runs the new-dependency check before the
            // plan prints: both specs read (no Requires on either
            // side, so nothing is new) and the check passes.
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo",
                "<directory name=\"devel:languages:python/foo\"><entry name=\"foo.changes\"/><entry name=\"foo.spec\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.spec",
                "Name: foo\nVersion: 2.0\n%changelog\n",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo",
                "<directory name=\"openSUSE:Factory/foo\"><entry name=\"foo.changes\"/><entry name=\"foo.spec\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
                "Name: foo\nVersion: 2.0\n%changelog\n",
            );
        let http = http.with_get(
            &warnings_search_url("devel:languages:python", "foo"),
            "<collection matches=\"0\"></collection>",
        );
        let http = http
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.changes",
                FILING_CHANGES_NEW,
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.changes",
                FILING_CHANGES_BASE,
            );
        let http = with_allowing_osrt_config(http, "openSUSE:Factory");
        let client = forward_client(&http);
        let dry_run = DryRun::new(true);
        let result = client
            .forward_request("1398492", None, &[], &ValidatorRegistry::new(), &dry_run)
            .unwrap();
        assert_eq!(
            result.actions,
            vec![ForwardActionResult::Forwarded {
                source: "devel:languages:python/foo".to_string(),
                target: "openSUSE:Factory/foo".to_string(),
                new_id: None,
                validator_findings: Vec::new(),
                validator_skipped: vec![
                "skipped: entry-author-matches-submitter: no submitter identity resolved — the entry author was not compared".to_string(),
            ],
            }]
        );
        assert!(http.post_calls().is_empty());
        assert!(
            !http
                .get_calls()
                .iter()
                .any(|(url, _)| url.contains("search/project/id")),
            "no maintenance search issued: {:?}",
            http.get_calls()
        );
        let plan = dry_run.plan();
        assert!(
            plan.iter()
                .any(|line| line.contains("would: file submit request for foo to openSUSE:Factory")),
            "plan: {plan:?}"
        );
    }

    #[test]
    fn forward_request_dry_run_forwards_a_package_without_a_link_when_the_git_index_names_the_devel()
     {
        // No link, and the Factory meta records no devel — but the
        // git index maps the package to the source: the forward
        // proceeds, with the same dry-run plan as a meta-recorded
        // devel.
        let http = FakeHttp::new()
            .with_project_meta("devel:languages:python")
            .with_project_meta("openSUSE:Factory")
            .with_get(
                &guard_search_url_for_target("devel:languages:python", "foo", "openSUSE:Factory", "foo"),
                "<collection matches=\"0\"></collection>",
            )
            .with_get(FORWARD_SHOW_URL, &accepted_request_xml("accepted"))
            .with_get(
                FORWARD_DIR_URL,
                "<directory><entry name=\"foo.spec\" /></directory>",
            )
            .with_get(
                FORWARD_FACTORY_PUBLIC_META_URL,
                FORWARD_FACTORY_PUBLIC_META_NO_DEVEL,
            )
            .with_get(
                crate::obs::devel_packages::DEVEL_PACKAGES_URL,
                "foo devel:languages:python\n",
            )
            .with_get(
                FORWARD_FACTORY_META_URL,
                FORWARD_FACTORY_PUBLIC_META_NO_DEVEL,
            )
            .with_get(
                &history_search_url("devel:languages:python", "foo"),
                "<collection matches=\"0\"></collection>",
            )
            // The dry-run runs the new-dependency check before the
            // plan prints: both specs read (no Requires on either
            // side, so nothing is new) and the check passes.
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo",
                "<directory name=\"devel:languages:python/foo\"><entry name=\"foo.changes\"/><entry name=\"foo.spec\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.spec",
                "Name: foo\nVersion: 2.0\n%changelog\n",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo",
                "<directory name=\"openSUSE:Factory/foo\"><entry name=\"foo.changes\"/><entry name=\"foo.spec\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
                "Name: foo\nVersion: 2.0\n%changelog\n",
            );
        let http = http.with_get(
            &warnings_search_url("devel:languages:python", "foo"),
            "<collection matches=\"0\"></collection>",
        );
        let http = http
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.changes",
                FILING_CHANGES_NEW,
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.changes",
                FILING_CHANGES_BASE,
            );
        let http = with_allowing_osrt_config(http, "openSUSE:Factory");
        let client = forward_client(&http);
        let dry_run = DryRun::new(true);
        let result = client
            .forward_request("1398492", None, &[], &ValidatorRegistry::new(), &dry_run)
            .unwrap();
        assert_eq!(
            result.actions,
            vec![ForwardActionResult::Forwarded {
                source: "devel:languages:python/foo".to_string(),
                target: "openSUSE:Factory/foo".to_string(),
                new_id: None,
                validator_findings: Vec::new(),
                validator_skipped: vec![
                "skipped: entry-author-matches-submitter: no submitter identity resolved — the entry author was not compared".to_string(),
            ],
            }]
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn forward_request_dry_run_forwards_a_link_parent_when_the_git_index_names_the_devel() {
        // The link parent is Factory, and its meta records no
        // devel — but the git index maps the package to the source:
        // the forward proceeds.
        let http = FakeHttp::new()
            .with_project_meta("devel:languages:python")
            .with_project_meta("openSUSE:Factory")
            .with_get(
                &guard_search_url_for_target("devel:languages:python", "foo", "openSUSE:Factory", "foo"),
                "<collection matches=\"0\"></collection>",
            )
            .with_get(FORWARD_SHOW_URL, &accepted_request_xml("accepted"))
            .with_get(FORWARD_DIR_URL, FORWARD_DIR_FACTORY)
            .with_get(
                FORWARD_FACTORY_META_URL,
                FORWARD_FACTORY_PUBLIC_META_NO_DEVEL,
            )
            .with_get(
                crate::obs::devel_packages::DEVEL_PACKAGES_URL,
                "foo devel:languages:python\n",
            )
            .with_get(
                FORWARD_FACTORY_SEARCH_URL,
                "<collection matches=\"0\"></collection>",
            )
            // The dry-run runs the new-dependency check before the
            // plan prints: both specs read (no Requires on either
            // side, so nothing is new) and the check passes.
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo",
                "<directory name=\"devel:languages:python/foo\"><entry name=\"foo.changes\"/><entry name=\"foo.spec\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.spec",
                "Name: foo\nVersion: 2.0\n%changelog\n",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo",
                "<directory name=\"openSUSE:Factory/foo\"><entry name=\"foo.changes\"/><entry name=\"foo.spec\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
                "Name: foo\nVersion: 2.0\n%changelog\n",
            );
        let http = http.with_get(
            &warnings_search_url("devel:languages:python", "foo"),
            "<collection matches=\"0\"></collection>",
        );
        let http = http
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.changes",
                FILING_CHANGES_NEW,
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.changes",
                FILING_CHANGES_BASE,
            );
        let http = with_allowing_osrt_config(http, "openSUSE:Factory");
        let client = forward_client(&http);
        let dry_run = DryRun::new(true);
        let result = client
            .forward_request("1398492", None, &[], &ValidatorRegistry::new(), &dry_run)
            .unwrap();
        assert_eq!(
            result.actions,
            vec![ForwardActionResult::Forwarded {
                source: "devel:languages:python/foo".to_string(),
                target: "openSUSE:Factory/foo".to_string(),
                new_id: None,
                validator_findings: Vec::new(),
                validator_skipped: vec![
                "skipped: entry-author-matches-submitter: no submitter identity resolved — the entry author was not compared".to_string(),
            ],
            }]
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn forward_request_skips_a_package_without_a_link_when_the_factory_devel_names_another_package_in_the_git_index()
     {
        // The public meta records no devel, but the git index
        // records another devel for the Factory package: the
        // hop is skipped, and the reason names the index that
        // answered, not the meta.
        let http = FakeHttp::new()
            .with_get(FORWARD_SHOW_URL, &accepted_request_xml("accepted"))
            .with_get(
                FORWARD_DIR_URL,
                "<directory><entry name=\"foo.spec\" /></directory>",
            )
            .with_get(
                FORWARD_FACTORY_PUBLIC_META_URL,
                FORWARD_FACTORY_PUBLIC_META_NO_DEVEL,
            )
            .with_get(
                crate::obs::devel_packages::DEVEL_PACKAGES_URL,
                "foo devel:languages:ruby\n",
            )
            .with_get(
                &FakeHttp::devel_package_search_url(
                    "https://api.opensuse.org",
                    "devel:languages:python",
                    "foo",
                ),
                "<collection matches=\"0\"></collection>",
            )
            .with_get(
                &history_search_url("devel:languages:python", "foo"),
                "<collection matches=\"0\"></collection>",
            );
        let client = forward_client(&http);
        let dry_run = DryRun::new(true);
        let result = client
            .forward_request("1398492", None, &[], &ValidatorRegistry::new(), &dry_run)
            .unwrap();
        assert_eq!(
            result.actions,
            vec![ForwardActionResult::Skipped {
                source: "devel:languages:python/foo".to_string(),
                reason: "openSUSE:Factory/foo records devel devel:languages:ruby/foo in pkgs/_meta/devel_packages, not devel:languages:python/foo"
                    .to_string(),
                no_recorded_devel: None,
            }]
        );
    }

    #[test]
    fn forward_request_skips_a_package_without_a_link_when_the_factory_devel_names_another_package()
    {
        let http = FakeHttp::new()
            .with_get(FORWARD_SHOW_URL, &accepted_request_xml("accepted"))
            .with_get(
                FORWARD_DIR_URL,
                "<directory><entry name=\"foo.spec\" /></directory>",
            )
            .with_get(
                FORWARD_FACTORY_PUBLIC_META_URL,
                FORWARD_FACTORY_PUBLIC_META_OTHER_DEVEL,
            )
            .with_get(
                &FakeHttp::devel_package_search_url(
                    "https://api.opensuse.org",
                    "devel:languages:python",
                    "foo",
                ),
                "<collection matches=\"0\"></collection>",
            )
            .with_get(
                &history_search_url("devel:languages:python", "foo"),
                "<collection matches=\"0\"></collection>",
            )
            .with_get(
                crate::obs::devel_packages::DEVEL_PACKAGES_URL,
                "bar devel:tools\n",
            );
        let client = forward_client(&http);
        let dry_run = DryRun::new(true);
        let result = client
            .forward_request("1398492", None, &[], &ValidatorRegistry::new(), &dry_run)
            .unwrap();
        assert_eq!(
            result.actions,
            vec![ForwardActionResult::Skipped {
                source: "devel:languages:python/foo".to_string(),
                reason: "openSUSE:Factory/foo records devel devel:languages:python/other, not devel:languages:python/foo"
                    .to_string(),
                no_recorded_devel: None,
            }]
        );
    }

    #[test]
    fn forward_request_skips_a_package_without_a_link_when_the_factory_package_does_not_exist_yet()
    {
        let http = FakeHttp::new()
            .with_get(FORWARD_SHOW_URL, &accepted_request_xml("accepted"))
            .with_get(
                FORWARD_DIR_URL,
                "<directory><entry name=\"foo.spec\" /></directory>",
            )
            .with_get_error(FORWARD_FACTORY_PUBLIC_META_URL, ErrorKind::NotFound)
            .with_get(
                &FakeHttp::devel_package_search_url(
                    "https://api.opensuse.org",
                    "devel:languages:python",
                    "foo",
                ),
                "<collection matches=\"0\"></collection>",
            )
            .with_get(
                &history_search_url("devel:languages:python", "foo"),
                "<collection matches=\"0\"></collection>",
            )
            .with_get(
                crate::obs::devel_packages::DEVEL_PACKAGES_URL,
                "bar devel:tools\n",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/_meta",
                "<package name=\"foo\" project=\"devel:languages:python\"><title>Foo package</title></package>",
            )
            .with_get_error(
                "https://api.opensuse.org/source/devel:languages:python/foo/_scmsync.obsinfo",
                ErrorKind::NotFound,
            );
        let client = forward_client(&http);
        let dry_run = DryRun::new(true);
        let result = client
            .forward_request("1398492", None, &[], &ValidatorRegistry::new(), &dry_run)
            .unwrap();
        assert_eq!(
            result.actions,
            vec![ForwardActionResult::Skipped {
                source: "devel:languages:python/foo".to_string(),
                reason: "no openSUSE:Factory package records devel for devel:languages:python/foo"
                    .to_string(),
                no_recorded_devel: Some(
                    NoRecordedDevel::unknown_factory_package(
                        "devel:languages:python",
                        "foo",
                        Vec::new(),
                    )
                    .with_source_git_backed(Some(false))
                ),
            }]
        );
    }

    #[test]
    fn forward_request_refuses_a_broken_link_before_filing() {
        let http = FakeHttp::new()
            .with_get(FORWARD_SHOW_URL, &accepted_request_xml("accepted"))
            .with_get(
                FORWARD_DIR_URL,
                "<directory><linkinfo project=\"openSUSE:Factory\" package=\"foo\" error=\"link target not found\" /></directory>",
            );
        let client = forward_client(&http);
        let dry_run = DryRun::new(false);
        let err = client
            .forward_request("1398492", None, &[], &ValidatorRegistry::new(), &dry_run)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.to_string().contains("is broken"), "error: {err}");
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn forward_request_refuses_a_request_that_is_not_accepted() {
        let http = FakeHttp::new().with_get(FORWARD_SHOW_URL, &accepted_request_xml("new"));
        let client = forward_client(&http);
        let dry_run = DryRun::new(false);
        let err = client
            .forward_request("1398492", None, &[], &ValidatorRegistry::new(), &dry_run)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.to_string().contains("is new"), "error: {err}");
        assert_eq!(http.get_calls().len(), 1);
    }

    #[test]
    fn forward_request_with_no_submit_actions_forwards_nothing() {
        let http = FakeHttp::new().with_get(
            FORWARD_SHOW_URL,
            "<request id=\"1398492\" creator=\"scarabeus_iv\"><action type=\"delete\"><target project=\"devel:languages:python\" package=\"foo\" /></action><state name=\"accepted\" who=\"alice\" when=\"2026-11-24T00:00:00Z\" /><description>Drop foo</description></request>",
        );
        let client = forward_client(&http);
        let dry_run = DryRun::new(false);
        let result = client
            .forward_request("1398492", None, &[], &ValidatorRegistry::new(), &dry_run)
            .unwrap();
        assert_eq!(result.id, 1398492);
        assert!(result.actions.is_empty());
        assert_eq!(http.get_calls().len(), 1);
    }

    #[test]
    fn forward_request_files_an_incident_for_a_maintained_target() {
        let match_expr = "(state/@name='new' or state/@name='review') and action/@type='maintenance_incident' and action[source/@package='foo' and target/@project='openSUSE:Maintenance:1234']";
        let dedup_url = build_url(
            "https://api.opensuse.org",
            &["search", "request"],
            &[("match", match_expr)],
        );
        let http = FakeHttp::new()
            .with_get(FORWARD_SHOW_URL, &accepted_request_xml("accepted"))
            .with_get(
                FORWARD_DIR_URL,
                "<directory><linkinfo project=\"openSUSE:Leap:15.6:Update\" package=\"foo\" /></directory>",
            )
            .with_get(FORWARD_LEAP_META_URL, FORWARD_LEAP_META)
            .with_get(
                "https://api.opensuse.org/search/project/id?match=maintenance%2Fmaintains%2F%40project%3D%27openSUSE%3ALeap%3A15.6%3AUpdate%27",
                "<collection matches=\"1\"><project name=\"openSUSE:Maintenance:1234\"/></collection>",
            )
            .with_get(&dedup_url, "<collection matches=\"0\"></collection>")
            .with_post(
                "https://api.opensuse.org/request?cmd=create&addrevision=1",
                "<request id=\"1400002\" creator=\"scarabeus_iv\"></request>",
            );
        let client = forward_client(&http);
        let dry_run = DryRun::new(false);
        let result = client
            .forward_request("1398492", None, &[], &ValidatorRegistry::new(), &dry_run)
            .unwrap();
        assert_eq!(
            result.actions,
            vec![ForwardActionResult::Incident {
                source: "devel:languages:python/foo".to_string(),
                target: "openSUSE:Maintenance:1234".to_string(),
                release_project: "openSUSE:Leap:15.6:Update".to_string(),
                new_id: Some("1400002".to_string()),
                validator_findings: Vec::new(),
                validator_skipped: Vec::new(),
            }]
        );
        let posted = http.post_calls();
        assert_eq!(posted.len(), 1);
        assert!(
            posted[0]
                .1
                .contains("<action type=\"maintenance_incident\">")
        );
        assert!(posted[0].1.contains(
            "<target project=\"openSUSE:Maintenance:1234\" releaseproject=\"openSUSE:Leap:15.6:Update\" />"
        ));
        assert!(
            posted[0]
                .1
                .contains("<source project=\"devel:languages:python\" package=\"foo\" />")
        );
    }

    #[test]
    fn forward_request_refuses_an_overlong_description_for_a_maintained_target() {
        // The forwarded description is the original headline behind
        // geectl's own forward line: a 200-character headline is over
        // the 160-character cap, so the incident arm refuses before
        // filing anything.
        let headline = "x".repeat(200);
        let request_xml = format!(
            "<request id=\"1398492\" creator=\"scarabeus_iv\"><action type=\"submit\"><source project=\"home:scarabeus_iv\" package=\"foo\" /><target project=\"devel:languages:python\" package=\"foo\" /></action><state name=\"accepted\" who=\"alice\" when=\"2026-11-24T00:00:00Z\" /><description>{headline}</description></request>"
        );
        let match_expr = "(state/@name='new' or state/@name='review') and action/@type='maintenance_incident' and action[source/@package='foo' and target/@project='openSUSE:Maintenance:1234']";
        let dedup_url = build_url(
            "https://api.opensuse.org",
            &["search", "request"],
            &[("match", match_expr)],
        );
        let http = FakeHttp::new()
            .with_get(FORWARD_SHOW_URL, &request_xml)
            .with_get(
                FORWARD_DIR_URL,
                "<directory><linkinfo project=\"openSUSE:Leap:15.6:Update\" package=\"foo\" /></directory>",
            )
            .with_get(FORWARD_LEAP_META_URL, FORWARD_LEAP_META)
            .with_get(
                "https://api.opensuse.org/search/project/id?match=maintenance%2Fmaintains%2F%40project%3D%27openSUSE%3ALeap%3A15.6%3AUpdate%27",
                "<collection matches=\"1\"><project name=\"openSUSE:Maintenance:1234\"/></collection>",
            )
            .with_get(&dedup_url, "<collection matches=\"0\"></collection>")
            .with_post(
                "https://api.opensuse.org/request?cmd=create&addrevision=1",
                "<request id=\"1400002\" creator=\"scarabeus_iv\"></request>",
            );
        let client = forward_client(&http);
        let dry_run = DryRun::new(false);
        let err = client
            .forward_request("1398492", None, &[], &ValidatorRegistry::new(), &dry_run)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.to_string().contains("headline has 200 characters"),
            "error: {err}"
        );
        assert!(
            err.to_string().contains("maintenance incident description"),
            "error names the incident text: {err}"
        );
        assert!(http.post_calls().is_empty());
    }

    fn two_action_request_xml() -> String {
        "<request id=\"1398492\" creator=\"scarabeus_iv\"><action type=\"submit\"><source project=\"home:scarabeus_iv\" package=\"foo\" /><target project=\"devel:languages:python\" package=\"foo\" /></action><action type=\"submit\"><source project=\"home:scarabeus_iv\" package=\"bar\" /><target project=\"devel:languages:python\" package=\"bar\" /></action><state name=\"accepted\" who=\"alice\" when=\"2026-11-24T00:00:00Z\" /><description>Update foo and bar</description></request>"
            .to_string()
    }

    const FORWARD_DIR_BAR_URL: &str =
        "https://api.opensuse.org/source/devel:languages:python/bar?rev=latest";

    #[test]
    fn forward_request_forwards_two_actions_and_skips_the_unlinked_one() {
        let search_url =
            own_search_url_for_target("devel:languages:python", "foo", "openSUSE:Factory", "foo");
        let guard_url =
            guard_search_url_for_target("devel:languages:python", "foo", "openSUSE:Factory", "foo");
        let http = with_filing_spec_versions(
            FakeHttp::new(),
            "devel:languages:python",
            "foo",
            "2.0",
            "openSUSE:Factory",
            "foo",
            "1.0",
        )
        .with_get(FORWARD_SHOW_URL, &two_action_request_xml())
        .with_get(FORWARD_DIR_URL, FORWARD_DIR_FACTORY)
        .with_get(FORWARD_FACTORY_META_URL, FORWARD_FACTORY_META)
        .with_get(
            FORWARD_FACTORY_SEARCH_URL,
            "<collection matches=\"0\"></collection>",
        )
        .with_get(
            FORWARD_DIR_BAR_URL,
            "<directory><entry name=\"bar.spec\" /></directory>",
        )
        .with_get(
            FORWARD_FACTORY_PUBLIC_META_BAR_URL,
            FORWARD_FACTORY_PUBLIC_META_BAR_NO_DEVEL,
        )
        .with_get(
            crate::obs::devel_packages::DEVEL_PACKAGES_URL,
            "bar2 devel:tools\n",
        )
        .with_get(
            &FakeHttp::devel_package_search_url(
                "https://api.opensuse.org",
                "devel:languages:python",
                "bar",
            ),
            "<collection matches=\"0\"></collection>",
        )
        .with_get(
            &history_search_url("devel:languages:python", "bar"),
            "<collection matches=\"0\"></collection>",
        )
        .with_get(
            "https://api.opensuse.org/source/devel:languages:python/bar/_meta",
            "<package name=\"bar\" project=\"devel:languages:python\"><title>Bar package</title></package>",
        )
        .with_get_error(
            "https://api.opensuse.org/source/devel:languages:python/bar/_scmsync.obsinfo",
            ErrorKind::NotFound,
        )
        .with_get(&search_url, "<collection matches=\"0\"></collection>")
        .with_get(&guard_url, "<collection matches=\"0\"></collection>")
        .with_post(
            FORWARD_CREATE_URL,
            "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
        );
        let http = with_allowing_osrt_config(http, "openSUSE:Factory");
        let client = forward_client(&http);
        let dry_run = DryRun::new(false);
        let result = client
            .forward_request("1398492", None, &[], &ValidatorRegistry::new(), &dry_run)
            .unwrap();
        assert_eq!(
            result.actions,
            vec![
                ForwardActionResult::Forwarded {
                    source: "devel:languages:python/foo".to_string(),
                    target: "openSUSE:Factory/foo".to_string(),
                    new_id: Some("1400001".to_string()),
                    validator_findings: Vec::new(),
                    validator_skipped: vec![
                "skipped: upstream-releases: no upstream release list supplied".to_string(),
                "skipped: entry-author-matches-submitter: no submitter identity resolved — the entry author was not compared".to_string(),
            ],
                },
                ForwardActionResult::Skipped {
                    source: "devel:languages:python/bar".to_string(),
                    reason: "no openSUSE:Factory package records devel for devel:languages:python/bar"
                        .to_string(),
                    no_recorded_devel: Some(
                        NoRecordedDevel::unknown_factory_package(
                            "devel:languages:python",
                            "bar",
                            Vec::new(),
                        )
                        .with_source_git_backed(Some(false))
                    ),
                },
            ]
        );
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn forward_request_broken_second_link_files_nothing() {
        let http = FakeHttp::new()
            .with_get(FORWARD_SHOW_URL, &two_action_request_xml())
            .with_get(FORWARD_DIR_URL, FORWARD_DIR_FACTORY)
            .with_get(FORWARD_FACTORY_META_URL, FORWARD_FACTORY_META)
            .with_get(
                FORWARD_FACTORY_SEARCH_URL,
                "<collection matches=\"0\"></collection>",
            )
            .with_get(
                FORWARD_DIR_BAR_URL,
                "<directory><linkinfo project=\"openSUSE:Factory\" package=\"bar\" error=\"link target not found\" /></directory>",
            );
        let client = forward_client(&http);
        let dry_run = DryRun::new(false);
        let err = client
            .forward_request("1398492", None, &[], &ValidatorRegistry::new(), &dry_run)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.to_string().contains("is broken"), "error: {err}");
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn forward_request_linkinfo_without_package_defaults_to_the_target_package() {
        let http = FakeHttp::new()
            .with_project_meta("devel:languages:python")
            .with_project_meta("openSUSE:Factory")
            .with_get(
                &guard_search_url_for_target("devel:languages:python", "foo", "openSUSE:Factory", "foo"),
                "<collection matches=\"0\"></collection>",
            )
            .with_get(FORWARD_SHOW_URL, &accepted_request_xml("accepted"))
            .with_get(
                FORWARD_DIR_URL,
                "<directory><linkinfo project=\"openSUSE:Factory\" /></directory>",
            )
            .with_get(FORWARD_FACTORY_META_URL, FORWARD_FACTORY_META)
            .with_get(
                FORWARD_FACTORY_SEARCH_URL,
                "<collection matches=\"0\"></collection>",
            )
            // The dry-run runs the new-dependency check before the
            // plan prints: both specs read (no Requires on either
            // side, so nothing is new) and the check passes.
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo",
                "<directory name=\"devel:languages:python/foo\"><entry name=\"foo.changes\"/><entry name=\"foo.spec\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.spec",
                "Name: foo\nVersion: 2.0\n%changelog\n",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo",
                "<directory name=\"openSUSE:Factory/foo\"><entry name=\"foo.changes\"/><entry name=\"foo.spec\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
                "Name: foo\nVersion: 2.0\n%changelog\n",
            );
        let http = http.with_get(
            &warnings_search_url("devel:languages:python", "foo"),
            "<collection matches=\"0\"></collection>",
        );
        let http = http
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.changes",
                FILING_CHANGES_NEW,
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.changes",
                FILING_CHANGES_BASE,
            );
        let http = with_allowing_osrt_config(http, "openSUSE:Factory");
        let client = forward_client(&http);
        let dry_run = DryRun::new(true);
        let result = client
            .forward_request("1398492", None, &[], &ValidatorRegistry::new(), &dry_run)
            .unwrap();
        assert_eq!(
            result.actions,
            vec![ForwardActionResult::Forwarded {
                source: "devel:languages:python/foo".to_string(),
                target: "openSUSE:Factory/foo".to_string(),
                new_id: None,
                validator_findings: Vec::new(),
                validator_skipped: vec![
                "skipped: entry-author-matches-submitter: no submitter identity resolved — the entry author was not compared".to_string(),
            ],
            }]
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn forward_request_dry_run_files_an_incident_for_a_maintained_target() {
        // The incident pre-create check runs on the dry-run path
        // too: the search runs first and finds nothing open.
        let incident_search_url = {
            let match_expr = "(state/@name='new' or state/@name='review') and action/@type='maintenance_incident' and action[source/@package='foo' and target/@project='openSUSE:Maintenance:1234']";
            build_url(
                "https://api.opensuse.org",
                &["search", "request"],
                &[("match", match_expr)],
            )
        };
        let http = FakeHttp::new()
            .with_get(
                &incident_search_url,
                "<collection matches=\"0\"></collection>",
            )
            .with_get(FORWARD_SHOW_URL, &accepted_request_xml("accepted"))
            .with_get(
                FORWARD_DIR_URL,
                "<directory><linkinfo project=\"openSUSE:Leap:15.6:Update\" package=\"foo\" /></directory>",
            )
            .with_get(FORWARD_LEAP_META_URL, FORWARD_LEAP_META)
            .with_get(
                "https://api.opensuse.org/search/project/id?match=maintenance%2Fmaintains%2F%40project%3D%27openSUSE%3ALeap%3A15.6%3AUpdate%27",
                "<collection matches=\"1\"><project name=\"openSUSE:Maintenance:1234\"/></collection>",
            );
        let client = forward_client(&http);
        let dry_run = DryRun::new(true);
        let result = client
            .forward_request("1398492", None, &[], &ValidatorRegistry::new(), &dry_run)
            .unwrap();
        assert_eq!(
            result.actions,
            vec![ForwardActionResult::Incident {
                source: "devel:languages:python/foo".to_string(),
                target: "openSUSE:Maintenance:1234".to_string(),
                release_project: "openSUSE:Leap:15.6:Update".to_string(),
                new_id: None,
                validator_findings: Vec::new(),
                validator_skipped: Vec::new(),
            }]
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn forward_request_refuses_a_source_that_is_not_the_devel_project() {
        let http = FakeHttp::new()
            .with_get(FORWARD_SHOW_URL, &accepted_request_xml("accepted"))
            .with_get(FORWARD_DIR_URL, FORWARD_DIR_FACTORY)
            .with_get(
                FORWARD_FACTORY_META_URL,
                "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:languages:ruby\" package=\"foo\"/></package>",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/_meta",
                "<package name=\"foo\" project=\"devel:languages:python\"><title>Foo package</title></package>",
            )
            .with_get_error(
                "https://api.opensuse.org/source/devel:languages:python/foo/_scmsync.obsinfo",
                ErrorKind::NotFound,
            );
        let client = forward_client(&http);
        let dry_run = DryRun::new(false);
        let err = client
            .forward_request("1398492", None, &[], &ValidatorRegistry::new(), &dry_run)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        // The refusal names the change-devel command that records
        // the source as the devel: the command is the error's
        // per-instance remediation, not text buried in the
        // refusal. A different devel already exists, so the
        // lead-in says to change it, not to record one first.
        assert!(
            err.to_string().contains(
                "refusing to forward devel:languages:python/foo: openSUSE:Factory/foo records devel devel:languages:ruby/foo, not devel:languages:python/foo"
            ),
            "error: {err}"
        );
        assert!(
            !err.to_string().contains("remediation:"),
            "the hint leaks into the refusal: {err}"
        );
        assert_eq!(
            err.remediation(),
            "change the devel project: geectl request file-change-devel --source-project 'devel:languages:python' --source-package 'foo' --target-project 'openSUSE:Factory' --target-package 'foo' --description 'Record devel:languages:python as the devel project of openSUSE:Factory/foo' --live"
        );
        assert_eq!(
            err.to_json()["error"]["remediation"],
            "change the devel project: geectl request file-change-devel --source-project 'devel:languages:python' --source-package 'foo' --target-project 'openSUSE:Factory' --target-package 'foo' --description 'Record devel:languages:python as the devel project of openSUSE:Factory/foo' --live"
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn forward_request_refuses_a_recorded_devel_package_that_differs() {
        // The recorded devel project matches, but the package is a
        // rename: the forward would file from foo while Factory
        // records bar as the devel package.
        let http = FakeHttp::new()
            .with_get(FORWARD_SHOW_URL, &accepted_request_xml("accepted"))
            .with_get(FORWARD_DIR_URL, FORWARD_DIR_FACTORY)
            .with_get(
                FORWARD_FACTORY_META_URL,
                "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:languages:python\" package=\"bar\"/></package>",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/_meta",
                "<package name=\"foo\" project=\"devel:languages:python\"><title>Foo package</title></package>",
            )
            .with_get_error(
                "https://api.opensuse.org/source/devel:languages:python/foo/_scmsync.obsinfo",
                ErrorKind::NotFound,
            );
        let client = forward_client(&http);
        let dry_run = DryRun::new(false);
        let err = client
            .forward_request("1398492", None, &[], &ValidatorRegistry::new(), &dry_run)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.to_string().contains("devel:languages:python/bar"),
            "error: {err}"
        );
        assert!(http.post_calls().is_empty());
    }

    fn forward_package_line() -> ForwardLine {
        ForwardLine::for_gitea_pull_request("pool", "systemd", 7, "scarabeus_iv")
    }
    const FORWARD_PACKAGE_BODY: &str = "Update systemd to 257";
    const FORWARD_PACKAGE_CHANGES_ENTRY: &str = "Update systemd to 257";

    #[test]
    fn forward_package_files_a_package_to_the_link_parent() {
        let search_url =
            own_search_url_for_target("devel:languages:python", "foo", "openSUSE:Factory", "foo");
        let guard_url =
            guard_search_url_for_target("devel:languages:python", "foo", "openSUSE:Factory", "foo");
        let http = with_filing_spec_versions(
            FakeHttp::new(),
            "devel:languages:python",
            "foo",
            "2.0",
            "openSUSE:Factory",
            "foo",
            "1.0",
        )
        .with_get(FORWARD_DIR_URL, FORWARD_DIR_FACTORY)
        .with_get(FORWARD_FACTORY_META_URL, FORWARD_FACTORY_META)
        .with_get(
            FORWARD_FACTORY_SEARCH_URL,
            "<collection matches=\"0\"></collection>",
        )
        .with_get(&search_url, "<collection matches=\"0\"></collection>")
        .with_get(&guard_url, "<collection matches=\"0\"></collection>")
        .with_post(
            FORWARD_CREATE_URL,
            "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
        );
        let http = with_allowing_osrt_config(http, "openSUSE:Factory");
        let client = forward_client(&http);
        let dry_run = DryRun::new(false);
        let action = client
            .forward_package(
                "devel:languages:python",
                "foo",
                FORWARD_PACKAGE_BODY,
                Some(&forward_package_line()),
                FORWARD_PACKAGE_CHANGES_ENTRY,
                &[],
                &ValidatorRegistry::new(),
                &dry_run,
            )
            .unwrap();
        assert_eq!(
            action,
            ForwardActionResult::Forwarded {
                source: "devel:languages:python/foo".to_string(),
                target: "openSUSE:Factory/foo".to_string(),
                new_id: Some("1400001".to_string()),
                validator_findings: Vec::new(),
                validator_skipped: vec![
                "skipped: upstream-releases: no upstream release list supplied".to_string(),
                "skipped: entry-author-matches-submitter: no submitter identity resolved — the entry author was not compared".to_string(),
            ],
            }
        );
        let posted = http.post_calls();
        assert_eq!(posted.len(), 1);
        // The filed request carries the devel package as its source,
        // the link parent as its target, the pull request's text,
        // and no `<options>` element: the source is a devel project,
        // not the filer's branch project for the target, so the
        // server stores no value and keeps the source on accept —
        // and no options element means the filing needs no
        // source-package maintainership.
        assert!(
            posted[0]
                .1
                .contains("<source project=\"devel:languages:python\" package=\"foo\" />")
        );
        assert!(
            posted[0]
                .1
                .contains("<target project=\"openSUSE:Factory\" package=\"foo\" />")
        );
        assert!(posted[0].1.contains(
            "<description>Forwarded Gitea pull request pool/systemd#7 from scarabeus_iv\n\nUpdate systemd to 257</description>"
        ));
        assert!(!posted[0].1.contains("<options>"));
        assert!(!posted[0].1.contains("sourceupdate"));
    }

    #[test]
    fn forward_package_dry_run_resolves_the_hop_without_filing() {
        let http = FakeHttp::new()
            .with_project_meta("devel:languages:python")
            .with_project_meta("openSUSE:Factory")
            .with_get(
                &guard_search_url_for_target("devel:languages:python", "foo", "openSUSE:Factory", "foo"),
                "<collection matches=\"0\"></collection>",
            )
            .with_get(FORWARD_DIR_URL, FORWARD_DIR_FACTORY)
            .with_get(FORWARD_FACTORY_META_URL, FORWARD_FACTORY_META)
            .with_get(
                FORWARD_FACTORY_SEARCH_URL,
                "<collection matches=\"0\"></collection>",
            )
            // The dry-run runs the new-dependency check before the
            // plan prints: both specs read (no Requires on either
            // side, so nothing is new) and the check passes.
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo",
                "<directory name=\"devel:languages:python/foo\"><entry name=\"foo.changes\"/><entry name=\"foo.spec\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.spec",
                "Name: foo\nVersion: 2.0\n%changelog\n",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo",
                "<directory name=\"openSUSE:Factory/foo\"><entry name=\"foo.changes\"/><entry name=\"foo.spec\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
                "Name: foo\nVersion: 2.0\n%changelog\n",
            );
        let http = http.with_get(
            &warnings_search_url("devel:languages:python", "foo"),
            "<collection matches=\"0\"></collection>",
        );
        let http = http
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.changes",
                FILING_CHANGES_NEW,
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.changes",
                FILING_CHANGES_BASE,
            );
        let http = with_allowing_osrt_config(http, "openSUSE:Factory");
        let client = forward_client(&http);
        let dry_run = DryRun::new(true);
        let action = client
            .forward_package(
                "devel:languages:python",
                "foo",
                FORWARD_PACKAGE_BODY,
                Some(&forward_package_line()),
                FORWARD_PACKAGE_CHANGES_ENTRY,
                &[],
                &ValidatorRegistry::new(),
                &dry_run,
            )
            .unwrap();
        assert_eq!(
            action,
            ForwardActionResult::Forwarded {
                source: "devel:languages:python/foo".to_string(),
                target: "openSUSE:Factory/foo".to_string(),
                new_id: None,
                validator_findings: Vec::new(),
                validator_skipped: vec![
                "skipped: entry-author-matches-submitter: no submitter identity resolved — the entry author was not compared".to_string(),
            ],
            }
        );
        assert!(http.post_calls().is_empty());
        let plan = dry_run.plan();
        assert!(
            plan.iter()
                .any(|line| line.contains("would: file submit request for foo to openSUSE:Factory")),
            "plan: {plan:?}"
        );
        assert!(
            plan.iter()
                .any(|line| line.contains("changes entry: Update systemd to 257")),
            "plan: {plan:?}"
        );
    }

    #[test]
    fn forward_package_skips_a_package_without_a_link() {
        let http = FakeHttp::new()
            .with_get(
                FORWARD_DIR_URL,
                "<directory><entry name=\"foo.spec\" /></directory>",
            )
            .with_get(
                FORWARD_FACTORY_PUBLIC_META_URL,
                FORWARD_FACTORY_PUBLIC_META_NO_DEVEL,
            )
            .with_get(
                crate::obs::devel_packages::DEVEL_PACKAGES_URL,
                "qux devel:tools\n",
            )
            .with_get(
                &FakeHttp::devel_package_search_url(
                    "https://api.opensuse.org",
                    "devel:languages:python",
                    "foo",
                ),
                "<collection matches=\"0\"></collection>",
            )
            .with_get(
                &history_search_url("devel:languages:python", "foo"),
                "<collection matches=\"0\"></collection>",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/_meta",
                "<package name=\"foo\" project=\"devel:languages:python\"><title>Foo package</title></package>",
            )
            .with_get_error(
                "https://api.opensuse.org/source/devel:languages:python/foo/_scmsync.obsinfo",
                ErrorKind::NotFound,
            );
        let client = forward_client(&http);
        let dry_run = DryRun::new(true);
        let action = client
            .forward_package(
                "devel:languages:python",
                "foo",
                FORWARD_PACKAGE_BODY,
                Some(&forward_package_line()),
                FORWARD_PACKAGE_CHANGES_ENTRY,
                &[],
                &ValidatorRegistry::new(),
                &dry_run,
            )
            .unwrap();
        assert_eq!(
            action,
            ForwardActionResult::Skipped {
                source: "devel:languages:python/foo".to_string(),
                reason: "no openSUSE:Factory package records devel for devel:languages:python/foo"
                    .to_string(),
                no_recorded_devel: Some(
                    NoRecordedDevel::unknown_factory_package(
                        "devel:languages:python",
                        "foo",
                        Vec::new(),
                    )
                    .with_source_git_backed(Some(false))
                ),
            }
        );
    }

    #[test]
    fn forward_package_skips_a_home_branch_package_without_a_link() {
        // A home/branch source is not a devel project: the skip
        // proposes no devel.
        let http = FakeHttp::new()
            .with_get(
                FORWARD_DIR_HOME_URL,
                "<directory><entry name=\"foo.spec\" /></directory>",
            )
            .with_get(
                FORWARD_FACTORY_PUBLIC_META_URL,
                FORWARD_FACTORY_PUBLIC_META_NO_DEVEL,
            )
            .with_get(
                crate::obs::devel_packages::DEVEL_PACKAGES_URL,
                "qux devel:tools\n",
            )
            .with_get(
                &FakeHttp::devel_package_search_url(
                    "https://api.opensuse.org",
                    "home:alice:branches:openSUSE:Factory",
                    "foo",
                ),
                "<collection matches=\"0\"></collection>",
            )
            .with_get(
                &history_search_url("home:alice:branches:openSUSE:Factory", "foo"),
                "<collection matches=\"0\"></collection>",
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice:branches:openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"home:alice:branches:openSUSE:Factory\"><title>Foo package</title></package>",
            )
            .with_get_error(
                "https://api.opensuse.org/source/home:alice:branches:openSUSE:Factory/foo/_scmsync.obsinfo",
                ErrorKind::NotFound,
            );
        let client = forward_client(&http);
        let dry_run = DryRun::new(true);
        let action = client
            .forward_package(
                "home:alice:branches:openSUSE:Factory",
                "foo",
                FORWARD_PACKAGE_BODY,
                Some(&forward_package_line()),
                FORWARD_PACKAGE_CHANGES_ENTRY,
                &[],
                &ValidatorRegistry::new(),
                &dry_run,
            )
            .unwrap();
        assert_eq!(
            action,
            ForwardActionResult::Skipped {
                source: "home:alice:branches:openSUSE:Factory/foo".to_string(),
                reason: "no openSUSE:Factory package records devel for home:alice:branches:openSUSE:Factory/foo"
                    .to_string(),
                no_recorded_devel: Some(NoRecordedDevel::unknown_factory_package(
                    "home:alice:branches:openSUSE:Factory",
                    "foo",
                    Vec::new(),
                ).with_source_git_backed(Some(false))),
            }
        );
    }

    #[test]
    fn forward_package_forwards_a_package_without_a_link_when_the_factory_devel_matches() {
        // No recorded hop names a second, git-backed Factory
        // package beside the exact record.
        let search_url =
            own_search_url_for_target("devel:languages:python", "foo", "openSUSE:Factory", "foo");
        let guard_url =
            guard_search_url_for_target("devel:languages:python", "foo", "openSUSE:Factory", "foo");
        let http = with_filing_spec_versions(
            FakeHttp::new(),
            "devel:languages:python",
            "foo",
            "2.0",
            "openSUSE:Factory",
            "foo",
            "1.0",
        )
        .with_get(
            FORWARD_DIR_URL,
            "<directory><entry name=\"foo.spec\" /></directory>",
        )
        .with_get(FORWARD_FACTORY_PUBLIC_META_URL, FORWARD_FACTORY_META)
        .with_get(FORWARD_FACTORY_META_URL, FORWARD_FACTORY_META)
        .with_get(
            &history_search_url("devel:languages:python", "foo"),
            "<collection matches=\"0\"></collection>",
        )
        .with_get(
            FORWARD_FACTORY_SEARCH_URL,
            "<collection matches=\"0\"></collection>",
        )
        .with_get(&search_url, "<collection matches=\"0\"></collection>")
        .with_get(&guard_url, "<collection matches=\"0\"></collection>")
        .with_post(
            FORWARD_CREATE_URL,
            "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
        );
        let http = with_allowing_osrt_config(http, "openSUSE:Factory");
        let client = forward_client(&http);
        let dry_run = DryRun::new(false);
        let action = client
            .forward_package(
                "devel:languages:python",
                "foo",
                FORWARD_PACKAGE_BODY,
                Some(&forward_package_line()),
                FORWARD_PACKAGE_CHANGES_ENTRY,
                &[],
                &ValidatorRegistry::new(),
                &dry_run,
            )
            .unwrap();
        assert_eq!(
            action,
            ForwardActionResult::Forwarded {
                source: "devel:languages:python/foo".to_string(),
                target: "openSUSE:Factory/foo".to_string(),
                new_id: Some("1400001".to_string()),
                validator_findings: Vec::new(),
                validator_skipped: vec![
                "skipped: upstream-releases: no upstream release list supplied".to_string(),
                "skipped: entry-author-matches-submitter: no submitter identity resolved — the entry author was not compared".to_string(),
            ],
            }
        );
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn forward_package_forwards_a_renamed_devel_package_without_a_link() {
        // Factory `foo` records its devel as the renamed
        // `devel:languages:python/python-foo`, and no Factory
        // package carries the devel name: the hop resolves
        // through the reverse devel lookup and files to
        // `openSUSE:Factory/foo`, not a false Skipped. The
        // recorded hop names the same Factory `foo`: the
        // verified sets merge deduped, not several.
        let search_url = own_search_url_for_target(
            "devel:languages:python",
            "python-foo",
            "openSUSE:Factory",
            "foo",
        );
        let guard_url = guard_search_url_for_target(
            "devel:languages:python",
            "python-foo",
            "openSUSE:Factory",
            "foo",
        );
        let devel_search_url = FakeHttp::devel_package_search_url(
            "https://api.opensuse.org",
            "devel:languages:python",
            "python-foo",
        );
        let factory_meta = "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:languages:python\" package=\"python-foo\"/></package>";
        let http = with_filing_spec_versions(
            FakeHttp::new(),
            "devel:languages:python",
            "python-foo",
            "2.0",
            "openSUSE:Factory",
            "foo",
            "1.0",
        )
        .with_get(
            "https://api.opensuse.org/source/devel:languages:python/python-foo?rev=latest",
            "<directory><entry name=\"python-foo.spec\" /></directory>",
        )
        .with_get_error(
            "https://api.opensuse.org/source/openSUSE:Factory/python-foo/_meta",
            ErrorKind::NotFound,
        )
        .with_get(
            &devel_search_url,
            "<collection matches=\"1\"><package name=\"foo\" project=\"openSUSE:Factory\"/></collection>",
        )
        .with_get(
            crate::obs::devel_packages::DEVEL_PACKAGES_URL,
            "bar devel:tools\n",
        )
        .with_get(
            &history_search_url("devel:languages:python", "python-foo"),
            RECORDED_HOP_TO_FOO,
        )
        .with_get(FORWARD_FACTORY_META_URL, factory_meta)
        .with_get(
            FORWARD_FACTORY_SEARCH_URL,
            "<collection matches=\"0\"></collection>",
        )
        .with_get(&search_url, "<collection matches=\"0\"></collection>")
        .with_get(&guard_url, "<collection matches=\"0\"></collection>")
        .with_post(
            FORWARD_CREATE_URL,
            "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
        );
        let http = with_allowing_osrt_config(http, "openSUSE:Factory");
        let client = forward_client(&http);
        let dry_run = DryRun::new(false);
        let action = client
            .forward_package(
                "devel:languages:python",
                "python-foo",
                FORWARD_PACKAGE_BODY,
                Some(&forward_package_line()),
                FORWARD_PACKAGE_CHANGES_ENTRY,
                &[],
                &ValidatorRegistry::new(),
                &dry_run,
            )
            .unwrap();
        assert_eq!(
            action,
            ForwardActionResult::Forwarded {
                source: "devel:languages:python/python-foo".to_string(),
                target: "openSUSE:Factory/foo".to_string(),
                new_id: Some("1400001".to_string()),
                validator_findings: Vec::new(),
                validator_skipped: vec![
                "skipped: entry-sequence: target has no .changes file named python-foo.changes — the newest-entry-vs-target check did not run".to_string(),
                "skipped: changes-file-format: target has no .changes file named python-foo.changes — the older-entries-unchanged check did not run".to_string(),
                "skipped: spec-change-coverage: no .changes file with a spec in both snapshots — no spec diff to cover".to_string(),
                "skipped: entry-claims-match-diff: no .changes file with a spec in both snapshots — no diff to check claims against".to_string(),
                "skipped: upstream-releases: no .changes file with a readable Version in both snapshots — no range to check".to_string(),
                "skipped: entry-author-matches-submitter: no submitter identity resolved — the entry author was not compared".to_string(),
                "skipped: version-downgrade: no shared spec between the new and base sets — the specs were renamed, so no version comparison ran".to_string(),
            ],
            }
        );
        let posted = http.post_calls();
        assert_eq!(posted.len(), 1);
        assert!(
            posted[0]
                .1
                .contains("<source project=\"devel:languages:python\" package=\"python-foo\" />"),
            "posted: {}",
            posted[0].1
        );
        assert!(
            posted[0]
                .1
                .contains("<target project=\"openSUSE:Factory\" package=\"foo\" />"),
            "posted: {}",
            posted[0].1
        );
    }

    #[test]
    fn forward_package_skips_a_devel_package_several_factory_packages_record() {
        // Two Factory packages record the same renamed devel
        // package: no single forward target is proven, so the
        // hop skips and names both instead of guessing one.
        let devel_search_url = FakeHttp::devel_package_search_url(
            "https://api.opensuse.org",
            "devel:languages:python",
            "python-foo",
        );
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/python-foo?rev=latest",
                "<directory><entry name=\"python-foo.spec\" /></directory>",
            )
            .with_get_error(
                "https://api.opensuse.org/source/openSUSE:Factory/python-foo/_meta",
                ErrorKind::NotFound,
            )
            .with_get(
                &devel_search_url,
                "<collection matches=\"2\"><package name=\"foo\" project=\"openSUSE:Factory\"/><package name=\"bar\" project=\"openSUSE:Factory\"/></collection>",
            )
            .with_get(
                crate::obs::devel_packages::DEVEL_PACKAGES_URL,
                "bar devel:tools\n",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:languages:python\" package=\"python-foo\"/></package>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/bar/_meta",
                "<package name=\"bar\" project=\"openSUSE:Factory\"><devel project=\"devel:languages:python\" package=\"python-foo\"/></package>",
            );
        let client = forward_client(&http);
        let dry_run = DryRun::new(true);
        let action = client
            .forward_package(
                "devel:languages:python",
                "python-foo",
                FORWARD_PACKAGE_BODY,
                Some(&forward_package_line()),
                FORWARD_PACKAGE_CHANGES_ENTRY,
                &[],
                &ValidatorRegistry::new(),
                &dry_run,
            )
            .unwrap();
        assert_eq!(
            action,
            ForwardActionResult::Skipped {
                source: "devel:languages:python/python-foo".to_string(),
                reason: "several openSUSE:Factory packages record devel devel:languages:python/python-foo: bar, foo"
                    .to_string(),
                no_recorded_devel: None,
            }
        );
        assert!(http.post_calls().is_empty());
    }

    /// The recorded hop from the renamed devel package to
    /// Factory `foo`, as the history search answers.
    const RECORDED_HOP_TO_FOO: &str = "<collection matches=\"1\"><request id=\"900\" creator=\"bob\"><action type=\"submit\"><source project=\"devel:languages:python\" package=\"python-foo\"/><target project=\"openSUSE:Factory\" package=\"foo\"/></action><state name=\"accepted\" who=\"bob\" when=\"2026-11-20T10:00:00\"/></request></collection>";

    #[test]
    fn forward_package_forwards_a_git_backed_renamed_devel_package_without_a_link() {
        // Factory `foo` is git-backed: its meta records no
        // devel, the index line names the devel project
        // only, and no Factory package carries the devel
        // name. The recorded hop plus the index line prove
        // the pair, so the hop files to
        // `openSUSE:Factory/foo`, not a false Skipped.
        let search_url = own_search_url_for_target(
            "devel:languages:python",
            "python-foo",
            "openSUSE:Factory",
            "foo",
        );
        let guard_url = guard_search_url_for_target(
            "devel:languages:python",
            "python-foo",
            "openSUSE:Factory",
            "foo",
        );
        let http = with_filing_spec_versions(
            FakeHttp::new(),
            "devel:languages:python",
            "python-foo",
            "2.0",
            "openSUSE:Factory",
            "foo",
            "1.0",
        )
        .with_get(
            "https://api.opensuse.org/source/devel:languages:python/python-foo?rev=latest",
            "<directory><entry name=\"python-foo.spec\" /></directory>",
        )
        .with_get_error(
            "https://api.opensuse.org/source/openSUSE:Factory/python-foo/_meta",
            ErrorKind::NotFound,
        )
        .with_get(
            &FakeHttp::devel_package_search_url(
                "https://api.opensuse.org",
                "devel:languages:python",
                "python-foo",
            ),
            "<collection matches=\"0\"></collection>",
        )
        .with_get(
            &history_search_url("devel:languages:python", "python-foo"),
            RECORDED_HOP_TO_FOO,
        )
        .with_get(
            crate::obs::devel_packages::DEVEL_PACKAGES_URL,
            "foo devel:languages:python\n",
        )
        .with_get(
            FORWARD_FACTORY_META_URL,
            "<package name=\"foo\" project=\"openSUSE:Factory\"></package>",
        )
        .with_get(
            FORWARD_FACTORY_SEARCH_URL,
            "<collection matches=\"0\"></collection>",
        )
        .with_get(&search_url, "<collection matches=\"0\"></collection>")
        .with_get(&guard_url, "<collection matches=\"0\"></collection>")
        .with_post(
            FORWARD_CREATE_URL,
            "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
        );
        let http = with_allowing_osrt_config(http, "openSUSE:Factory");
        let client = forward_client(&http);
        let dry_run = DryRun::new(false);
        let action = client
            .forward_package(
                "devel:languages:python",
                "python-foo",
                FORWARD_PACKAGE_BODY,
                Some(&forward_package_line()),
                FORWARD_PACKAGE_CHANGES_ENTRY,
                &[],
                &ValidatorRegistry::new(),
                &dry_run,
            )
            .unwrap();
        assert!(
            matches!(
                action,
                ForwardActionResult::Forwarded {
                    ref source,
                    ref target,
                    new_id: Some(ref id),
                    ..
                } if source == "devel:languages:python/python-foo"
                    && target == "openSUSE:Factory/foo"
                    && id == "1400001"
            ),
            "action: {action:?}"
        );
        let posted = http.post_calls();
        assert_eq!(posted.len(), 1);
        assert!(
            posted[0]
                .1
                .contains("<target project=\"openSUSE:Factory\" package=\"foo\" />"),
            "posted: {}",
            posted[0].1
        );
    }

    #[test]
    fn forward_package_skips_an_unverified_recorded_hop_candidate() {
        // The recorded hop names Factory `foo`, but no
        // current record verifies the pair: the hop skips
        // naming the candidate, with unknown coordinates —
        // never a guessed `openSUSE:Factory/python-foo`.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/python-foo?rev=latest",
                "<directory><entry name=\"python-foo.spec\" /></directory>",
            )
            .with_get_error(
                "https://api.opensuse.org/source/openSUSE:Factory/python-foo/_meta",
                ErrorKind::NotFound,
            )
            .with_get(
                &FakeHttp::devel_package_search_url(
                    "https://api.opensuse.org",
                    "devel:languages:python",
                    "python-foo",
                ),
                "<collection matches=\"0\"></collection>",
            )
            .with_get(
                &history_search_url("devel:languages:python", "python-foo"),
                RECORDED_HOP_TO_FOO,
            )
            .with_get(
                crate::obs::devel_packages::DEVEL_PACKAGES_URL,
                "bar devel:tools\n",
            )
            .with_get(
                FORWARD_FACTORY_META_URL,
                "<package name=\"foo\" project=\"openSUSE:Factory\"></package>",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/python-foo/_meta",
                "<package name=\"python-foo\" project=\"devel:languages:python\"><title>Foo package</title></package>",
            )
            .with_get_error(
                "https://api.opensuse.org/source/devel:languages:python/python-foo/_scmsync.obsinfo",
                ErrorKind::NotFound,
            );
        let client = forward_client(&http);
        let dry_run = DryRun::new(true);
        let action = client
            .forward_package(
                "devel:languages:python",
                "python-foo",
                FORWARD_PACKAGE_BODY,
                Some(&forward_package_line()),
                FORWARD_PACKAGE_CHANGES_ENTRY,
                &[],
                &ValidatorRegistry::new(),
                &dry_run,
            )
            .unwrap();
        assert_eq!(
            action,
            ForwardActionResult::Skipped {
                source: "devel:languages:python/python-foo".to_string(),
                reason: "request history names openSUSE:Factory package(s) foo for devel devel:languages:python/python-foo, but no current Factory record verifies the pair"
                    .to_string(),
                no_recorded_devel: Some(
                    NoRecordedDevel::unknown_factory_package(
                        "devel:languages:python",
                        "python-foo",
                        vec!["foo".to_string()],
                    )
                    .with_source_git_backed(Some(false))
                ),
            }
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn forward_package_skips_meta_and_git_backed_several() {
        // Factory `bar` records the devel pair in its meta
        // and git-backed Factory `foo` verifies through the
        // recorded hop plus its index line: several verified
        // across both sources, so the hop skips naming both
        // instead of forwarding to the meta package.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/python-foo?rev=latest",
                "<directory><entry name=\"python-foo.spec\" /></directory>",
            )
            .with_get_error(
                "https://api.opensuse.org/source/openSUSE:Factory/python-foo/_meta",
                ErrorKind::NotFound,
            )
            .with_get(
                &FakeHttp::devel_package_search_url(
                    "https://api.opensuse.org",
                    "devel:languages:python",
                    "python-foo",
                ),
                "<collection matches=\"1\"><package name=\"bar\" project=\"openSUSE:Factory\"/></collection>",
            )
            .with_get(
                crate::obs::devel_packages::DEVEL_PACKAGES_URL,
                "foo devel:languages:python\n",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/bar/_meta",
                "<package name=\"bar\" project=\"openSUSE:Factory\"><devel project=\"devel:languages:python\" package=\"python-foo\"/></package>",
            )
            .with_get(
                &history_search_url("devel:languages:python", "python-foo"),
                RECORDED_HOP_TO_FOO,
            )
            .with_get(
                FORWARD_FACTORY_META_URL,
                "<package name=\"foo\" project=\"openSUSE:Factory\"></package>",
            );
        let client = forward_client(&http);
        let dry_run = DryRun::new(true);
        let action = client
            .forward_package(
                "devel:languages:python",
                "python-foo",
                FORWARD_PACKAGE_BODY,
                Some(&forward_package_line()),
                FORWARD_PACKAGE_CHANGES_ENTRY,
                &[],
                &ValidatorRegistry::new(),
                &dry_run,
            )
            .unwrap();
        assert_eq!(
            action,
            ForwardActionResult::Skipped {
                source: "devel:languages:python/python-foo".to_string(),
                reason: "several openSUSE:Factory packages record devel devel:languages:python/python-foo: bar, foo"
                    .to_string(),
                no_recorded_devel: None,
            }
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn forward_package_skips_exact_and_git_backed_several() {
        // Factory `foo` records the same-name devel pair and
        // git-backed Factory `bar` verifies through the
        // recorded hop plus its index line: several verified
        // across both sources, so the hop skips naming both
        // instead of forwarding to the exact package.
        let history = "<collection matches=\"1\"><request id=\"900\" creator=\"bob\"><action type=\"submit\"><source project=\"devel:languages:python\" package=\"foo\"/><target project=\"openSUSE:Factory\" package=\"bar\"/></action><state name=\"accepted\" who=\"bob\" when=\"2026-11-20T10:00:00\"/></request></collection>";
        let http = FakeHttp::new()
            .with_get(
                FORWARD_DIR_URL,
                "<directory><entry name=\"foo.spec\" /></directory>",
            )
            .with_get(FORWARD_FACTORY_META_URL, FORWARD_FACTORY_META)
            .with_get(
                &history_search_url("devel:languages:python", "foo"),
                history,
            )
            .with_get(
                FORWARD_FACTORY_PUBLIC_META_BAR_URL,
                FORWARD_FACTORY_PUBLIC_META_BAR_NO_DEVEL,
            )
            .with_get(
                crate::obs::devel_packages::DEVEL_PACKAGES_URL,
                "bar devel:languages:python\n",
            );
        let client = forward_client(&http);
        let dry_run = DryRun::new(true);
        let action = client
            .forward_package(
                "devel:languages:python",
                "foo",
                FORWARD_PACKAGE_BODY,
                Some(&forward_package_line()),
                FORWARD_PACKAGE_CHANGES_ENTRY,
                &[],
                &ValidatorRegistry::new(),
                &dry_run,
            )
            .unwrap();
        assert_eq!(
            action,
            ForwardActionResult::Skipped {
                source: "devel:languages:python/foo".to_string(),
                reason: "several openSUSE:Factory packages record devel devel:languages:python/foo: bar, foo"
                    .to_string(),
                no_recorded_devel: None,
            }
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn forward_package_refuses_a_broken_link_before_filing() {
        let http = FakeHttp::new().with_get(
            FORWARD_DIR_URL,
            "<directory><linkinfo project=\"openSUSE:Factory\" package=\"foo\" error=\"link target not found\" /></directory>",
        );
        let client = forward_client(&http);
        let dry_run = DryRun::new(false);
        let err = client
            .forward_package(
                "devel:languages:python",
                "foo",
                FORWARD_PACKAGE_BODY,
                Some(&forward_package_line()),
                FORWARD_PACKAGE_CHANGES_ENTRY,
                &[],
                &ValidatorRegistry::new(),
                &dry_run,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.to_string().contains("is broken"), "error: {err}");
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn forward_package_refuses_a_recorded_devel_package_that_differs() {
        let http = FakeHttp::new()
            .with_get(FORWARD_DIR_URL, FORWARD_DIR_FACTORY)
            .with_get(
                FORWARD_FACTORY_META_URL,
                "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:languages:python\" package=\"bar\"/></package>",
            );
        let client = forward_client(&http);
        let dry_run = DryRun::new(false);
        let err = client
            .forward_package(
                "devel:languages:python",
                "foo",
                FORWARD_PACKAGE_BODY,
                Some(&forward_package_line()),
                FORWARD_PACKAGE_CHANGES_ENTRY,
                &[],
                &ValidatorRegistry::new(),
                &dry_run,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.to_string().contains("devel:languages:python/bar"),
            "error: {err}"
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn forward_package_files_an_incident_for_a_maintained_target() {
        let match_expr = "(state/@name='new' or state/@name='review') and action/@type='maintenance_incident' and action[source/@package='foo' and target/@project='openSUSE:Maintenance:1234']";
        let dedup_url = build_url(
            "https://api.opensuse.org",
            &["search", "request"],
            &[("match", match_expr)],
        );
        let http = FakeHttp::new()
            .with_get(
                FORWARD_DIR_URL,
                "<directory><linkinfo project=\"openSUSE:Leap:15.6:Update\" package=\"foo\" /></directory>",
            )
            .with_get(FORWARD_LEAP_META_URL, FORWARD_LEAP_META)
            .with_get(
                "https://api.opensuse.org/search/project/id?match=maintenance%2Fmaintains%2F%40project%3D%27openSUSE%3ALeap%3A15.6%3AUpdate%27",
                "<collection matches=\"1\"><project name=\"openSUSE:Maintenance:1234\"/></collection>",
            )
            .with_get(&dedup_url, "<collection matches=\"0\"></collection>")
            .with_post(
                "https://api.opensuse.org/request?cmd=create&addrevision=1",
                "<request id=\"1400002\" creator=\"scarabeus_iv\"></request>",
            );
        let client = forward_client(&http);
        let dry_run = DryRun::new(false);
        let action = client
            .forward_package(
                "devel:languages:python",
                "foo",
                FORWARD_PACKAGE_BODY,
                Some(&forward_package_line()),
                FORWARD_PACKAGE_CHANGES_ENTRY,
                &[],
                &ValidatorRegistry::new(),
                &dry_run,
            )
            .unwrap();
        assert_eq!(
            action,
            ForwardActionResult::Incident {
                source: "devel:languages:python/foo".to_string(),
                target: "openSUSE:Maintenance:1234".to_string(),
                release_project: "openSUSE:Leap:15.6:Update".to_string(),
                new_id: Some("1400002".to_string()),
                validator_findings: Vec::new(),
                validator_skipped: Vec::new(),
            }
        );
        let posted = http.post_calls();
        assert_eq!(posted.len(), 1);
        assert!(
            posted[0]
                .1
                .contains("<action type=\"maintenance_incident\">")
        );
    }

    #[test]
    fn forward_package_refuses_an_overlong_description_for_a_maintained_target() {
        // The merged pull request's body behind geectl's forward
        // line: a 200-character headline is over the 160-character
        // cap, so the incident arm refuses before filing anything.
        // The assertion pins the post-strip number: with the
        // wrapper stripped the headline is 200 characters, so a
        // missed strip files the incident instead of refusing it.
        let description = "y".repeat(200);
        let match_expr = "(state/@name='new' or state/@name='review') and action/@type='maintenance_incident' and action[source/@package='foo' and target/@project='openSUSE:Maintenance:1234']";
        let dedup_url = build_url(
            "https://api.opensuse.org",
            &["search", "request"],
            &[("match", match_expr)],
        );
        let http = FakeHttp::new()
            .with_get(
                FORWARD_DIR_URL,
                "<directory><linkinfo project=\"openSUSE:Leap:15.6:Update\" package=\"foo\" /></directory>",
            )
            .with_get(FORWARD_LEAP_META_URL, FORWARD_LEAP_META)
            .with_get(
                "https://api.opensuse.org/search/project/id?match=maintenance%2Fmaintains%2F%40project%3D%27openSUSE%3ALeap%3A15.6%3AUpdate%27",
                "<collection matches=\"1\"><project name=\"openSUSE:Maintenance:1234\"/></collection>",
            )
            .with_get(&dedup_url, "<collection matches=\"0\"></collection>")
            .with_post(
                "https://api.opensuse.org/request?cmd=create&addrevision=1",
                "<request id=\"1400002\" creator=\"scarabeus_iv\"></request>",
            );
        let client = forward_client(&http);
        let dry_run = DryRun::new(false);
        let err = client
            .forward_package(
                "devel:languages:python",
                "foo",
                &description,
                Some(&forward_package_line()),
                FORWARD_PACKAGE_CHANGES_ENTRY,
                &[],
                &ValidatorRegistry::new(),
                &dry_run,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.to_string().contains("headline has 200 characters"),
            "error: {err}"
        );
        assert!(
            err.to_string().contains("maintenance incident description"),
            "error names the incident text: {err}"
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn forward_package_does_not_exempt_a_caller_embedded_forward_line() {
        // The incident arm exempts only the line passed as
        // `forward_line`: a description that merely embeds a
        // forward-looking first line, passed with no line, is
        // validated as given — the embedded line stays the
        // headline, and the long body is body text under the total
        // only. Had the embedded line been stripped, the
        // 200-character body would be the headline and refused.
        let description = format!(
            "Forwarded Gitea pull request pool/systemd#7 from scarabeus_iv\n\n{}",
            "y".repeat(200)
        );
        let match_expr = "(state/@name='new' or state/@name='review') and action/@type='maintenance_incident' and action[source/@package='foo' and target/@project='openSUSE:Maintenance:1234']";
        let dedup_url = build_url(
            "https://api.opensuse.org",
            &["search", "request"],
            &[("match", match_expr)],
        );
        let http = FakeHttp::new()
            .with_get(
                FORWARD_DIR_URL,
                "<directory><linkinfo project=\"openSUSE:Leap:15.6:Update\" package=\"foo\" /></directory>",
            )
            .with_get(FORWARD_LEAP_META_URL, FORWARD_LEAP_META)
            .with_get(
                "https://api.opensuse.org/search/project/id?match=maintenance%2Fmaintains%2F%40project%3D%27openSUSE%3ALeap%3A15.6%3AUpdate%27",
                "<collection matches=\"1\"><project name=\"openSUSE:Maintenance:1234\"/></collection>",
            )
            .with_get(&dedup_url, "<collection matches=\"0\"></collection>")
            .with_post(
                "https://api.opensuse.org/request?cmd=create&addrevision=1",
                "<request id=\"1400002\" creator=\"scarabeus_iv\"></request>",
            );
        let client = forward_client(&http);
        let dry_run = DryRun::new(false);
        let filed = client
            .forward_package(
                "devel:languages:python",
                "foo",
                &description,
                None,
                FORWARD_PACKAGE_CHANGES_ENTRY,
                &[],
                &ValidatorRegistry::new(),
                &dry_run,
            )
            .unwrap();
        assert!(matches!(filed, ForwardActionResult::Incident { .. }));
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn forward_package_files_a_forward_line_alone_when_the_body_is_empty() {
        // A merged pull request with no body and no title forwards
        // the line alone: the assembled description is just the
        // line, which the forwarded validator strips, leaving no
        // headline to cap — and the incident files.
        let match_expr = "(state/@name='new' or state/@name='review') and action/@type='maintenance_incident' and action[source/@package='foo' and target/@project='openSUSE:Maintenance:1234']";
        let dedup_url = build_url(
            "https://api.opensuse.org",
            &["search", "request"],
            &[("match", match_expr)],
        );
        let http = FakeHttp::new()
            .with_get(
                FORWARD_DIR_URL,
                "<directory><linkinfo project=\"openSUSE:Leap:15.6:Update\" package=\"foo\" /></directory>",
            )
            .with_get(FORWARD_LEAP_META_URL, FORWARD_LEAP_META)
            .with_get(
                "https://api.opensuse.org/search/project/id?match=maintenance%2Fmaintains%2F%40project%3D%27openSUSE%3ALeap%3A15.6%3AUpdate%27",
                "<collection matches=\"1\"><project name=\"openSUSE:Maintenance:1234\"/></collection>",
            )
            .with_get(&dedup_url, "<collection matches=\"0\"></collection>")
            .with_post(
                "https://api.opensuse.org/request?cmd=create&addrevision=1",
                "<request id=\"1400002\" creator=\"scarabeus_iv\"></request>",
            );
        let client = forward_client(&http);
        let dry_run = DryRun::new(false);
        let filed = client
            .forward_package(
                "devel:languages:python",
                "foo",
                "",
                Some(&forward_package_line()),
                FORWARD_PACKAGE_CHANGES_ENTRY,
                &[],
                &ValidatorRegistry::new(),
                &dry_run,
            )
            .unwrap();
        assert!(matches!(filed, ForwardActionResult::Incident { .. }));
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn forward_package_accepts_a_house_length_gitea_forward_for_a_maintained_target() {
        // The Gitea forwarding line is geectl's own framing, not the
        // headline: a forward of a 120-character body — the guide's
        // house length — stays fileable on the incident arm, and the
        // incident is filed.
        let description = "y".repeat(120);
        let match_expr = "(state/@name='new' or state/@name='review') and action/@type='maintenance_incident' and action[source/@package='foo' and target/@project='openSUSE:Maintenance:1234']";
        let dedup_url = build_url(
            "https://api.opensuse.org",
            &["search", "request"],
            &[("match", match_expr)],
        );
        let http = FakeHttp::new()
            .with_get(
                FORWARD_DIR_URL,
                "<directory><linkinfo project=\"openSUSE:Leap:15.6:Update\" package=\"foo\" /></directory>",
            )
            .with_get(FORWARD_LEAP_META_URL, FORWARD_LEAP_META)
            .with_get(
                "https://api.opensuse.org/search/project/id?match=maintenance%2Fmaintains%2F%40project%3D%27openSUSE%3ALeap%3A15.6%3AUpdate%27",
                "<collection matches=\"1\"><project name=\"openSUSE:Maintenance:1234\"/></collection>",
            )
            .with_get(&dedup_url, "<collection matches=\"0\"></collection>")
            .with_post(
                "https://api.opensuse.org/request?cmd=create&addrevision=1",
                "<request id=\"1400002\" creator=\"scarabeus_iv\"></request>",
            );
        let client = forward_client(&http);
        let dry_run = DryRun::new(false);
        let filed = client
            .forward_package(
                "devel:languages:python",
                "foo",
                &description,
                Some(&forward_package_line()),
                FORWARD_PACKAGE_CHANGES_ENTRY,
                &[],
                &ValidatorRegistry::new(),
                &dry_run,
            )
            .unwrap();
        assert!(matches!(filed, ForwardActionResult::Incident { .. }));
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn verify_forward_resolves_hops_without_filing() {
        // A request that need not be accepted yet: the preflight
        // resolves the hops without filing, and gates nothing.
        let http = FakeHttp::new()
            .with_get(FORWARD_SHOW_URL, &accepted_request_xml("new"))
            .with_get(FORWARD_DIR_URL, FORWARD_DIR_FACTORY)
            .with_get(FORWARD_FACTORY_META_URL, FORWARD_FACTORY_META)
            .with_get(
                FORWARD_FACTORY_SEARCH_URL,
                "<collection matches=\"0\"></collection>",
            );
        let client = forward_client(&http);
        client.verify_forward("1398492").unwrap();
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn verify_forward_refuses_a_recorded_devel_package_that_differs() {
        let http = FakeHttp::new()
            .with_get(FORWARD_SHOW_URL, &accepted_request_xml("new"))
            .with_get(FORWARD_DIR_URL, FORWARD_DIR_FACTORY)
            .with_get(
                FORWARD_FACTORY_META_URL,
                "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:languages:python\" package=\"bar\"/></package>",
            );
        let client = forward_client(&http);
        let err = client.verify_forward("1398492").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.to_string().contains("devel:languages:python/bar"),
            "error: {err}"
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn forward_request_dry_run_refuses_a_source_that_is_not_the_devel_project() {
        let http = FakeHttp::new()
            .with_get(FORWARD_SHOW_URL, &accepted_request_xml("accepted"))
            .with_get(FORWARD_DIR_URL, FORWARD_DIR_FACTORY)
            .with_get(
                FORWARD_FACTORY_META_URL,
                "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:languages:ruby\" package=\"foo\"/></package>",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/_meta",
                "<package name=\"foo\" project=\"devel:languages:python\"><title>Foo package</title></package>",
            )
            .with_get_error(
                "https://api.opensuse.org/source/devel:languages:python/foo/_scmsync.obsinfo",
                ErrorKind::NotFound,
            );
        let client = forward_client(&http);
        let dry_run = DryRun::new(true);
        let err = client
            .forward_request("1398492", None, &[], &ValidatorRegistry::new(), &dry_run)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.to_string().contains("devel:languages:ruby"),
            "error: {err}"
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn forward_request_refuses_a_target_with_no_devel_recorded() {
        let http = FakeHttp::new()
            .with_get(FORWARD_SHOW_URL, &accepted_request_xml("accepted"))
            .with_get(FORWARD_DIR_URL, FORWARD_DIR_FACTORY)
            .with_get(
                FORWARD_FACTORY_META_URL,
                "<package name=\"foo\" project=\"openSUSE:Factory\"></package>",
            )
            .with_get(
                crate::obs::devel_packages::DEVEL_PACKAGES_URL,
                "bar devel:tools\n",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/_meta",
                "<package name=\"foo\" project=\"devel:languages:python\"><title>Foo package</title></package>",
            )
            .with_get_error(
                "https://api.opensuse.org/source/devel:languages:python/foo/_scmsync.obsinfo",
                ErrorKind::NotFound,
            );
        let client = forward_client(&http);
        let dry_run = DryRun::new(false);
        let err = client
            .forward_request("1398492", None, &[], &ValidatorRegistry::new(), &dry_run)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        // The refusal names the change-devel command that records
        // the source as the devel: the command is the error's
        // per-instance remediation, not text buried in the refusal.
        assert!(
            err.to_string().contains(
                "refusing to forward devel:languages:python/foo: openSUSE:Factory/foo records no devel project"
            ),
            "error: {err}"
        );
        assert!(
            !err.to_string().contains("remediation:"),
            "the hint leaks into the refusal: {err}"
        );
        assert_eq!(
            err.remediation(),
            "record the devel project first: geectl request file-change-devel --source-project 'devel:languages:python' --source-package 'foo' --target-project 'openSUSE:Factory' --target-package 'foo' --description 'Record devel:languages:python as the devel project of openSUSE:Factory/foo' --live"
        );
        assert_eq!(
            err.to_json()["error"]["remediation"],
            "record the devel project first: geectl request file-change-devel --source-project 'devel:languages:python' --source-package 'foo' --target-project 'openSUSE:Factory' --target-package 'foo' --description 'Record devel:languages:python as the devel project of openSUSE:Factory/foo' --live"
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn forward_package_refuses_a_link_parent_with_no_devel_recorded_and_names_no_proposed_devel_for_a_home_source()
     {
        // A home/branch source is not a devel project: the
        // link-path refusal names the change-devel command with
        // the placeholder instead of a proposed devel.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice:branches:openSUSE:Factory/foo?rev=latest",
                FORWARD_DIR_FACTORY,
            )
            .with_get(
                FORWARD_FACTORY_META_URL,
                "<package name=\"foo\" project=\"openSUSE:Factory\"></package>",
            )
            .with_get(
                crate::obs::devel_packages::DEVEL_PACKAGES_URL,
                "bar devel:tools\n",
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice:branches:openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"home:alice:branches:openSUSE:Factory\"><title>Foo package</title></package>",
            )
            .with_get_error(
                "https://api.opensuse.org/source/home:alice:branches:openSUSE:Factory/foo/_scmsync.obsinfo",
                ErrorKind::NotFound,
            );
        let client = forward_client(&http);
        let dry_run = DryRun::new(true);
        let err = client
            .forward_package(
                "home:alice:branches:openSUSE:Factory",
                "foo",
                FORWARD_PACKAGE_BODY,
                Some(&forward_package_line()),
                FORWARD_PACKAGE_CHANGES_ENTRY,
                &[],
                &ValidatorRegistry::new(),
                &dry_run,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.to_string().contains(
                "refusing to forward home:alice:branches:openSUSE:Factory/foo: openSUSE:Factory/foo records no devel project"
            ),
            "error: {err}"
        );
        assert!(
            !err.to_string().contains("remediation:"),
            "the hint leaks into the refusal: {err}"
        );
        assert_eq!(
            err.remediation(),
            "record the devel project first: geectl request file-change-devel --source-project '<devel-project>' --source-package 'foo' --target-project 'openSUSE:Factory' --target-package 'foo' --description 'Record the devel project of openSUSE:Factory/foo' --live"
        );
        assert_eq!(
            err.to_json()["error"]["remediation"],
            "record the devel project first: geectl request file-change-devel --source-project '<devel-project>' --source-package 'foo' --target-project 'openSUSE:Factory' --target-package 'foo' --description 'Record the devel project of openSUSE:Factory/foo' --live"
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn forward_request_refuses_a_link_parent_package_that_does_not_exist_yet() {
        // A new package has no link-parent package yet, so there is
        // no recorded devel to verify the source against: missing
        // metadata cannot establish the required recorded-devel
        // origin, so the forward is refused fail-closed instead of
        // proceeding on an unverified origin. The work stays queued
        // in the devel project, for a direct submit.
        let http = FakeHttp::new()
            .with_get(FORWARD_SHOW_URL, &accepted_request_xml("accepted"))
            .with_get(FORWARD_DIR_URL, FORWARD_DIR_FACTORY)
            .with_get_error(FORWARD_FACTORY_META_URL, ErrorKind::NotFound);
        let client = forward_client(&http);
        let dry_run = DryRun::new(true);
        let err = client
            .forward_request("1398492", None, &[], &ValidatorRegistry::new(), &dry_run)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.to_string().contains("does not exist yet"),
            "error: {err}"
        );
        // No recorded devel exists to name a command for: the
        // refusal carries no per-instance remediation, and no
        // change-devel command appears in any rendering of it.
        assert!(err.remediation_opt().is_none(), "error: {err}");
        assert!(
            !err.to_string().contains("file-change-devel"),
            "error: {err}"
        );
        assert!(
            !err.to_json()["error"]["remediation"]
                .as_str()
                .unwrap()
                .contains("file-change-devel"),
            "error: {err}"
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn verify_forward_server_error_propagates_without_filing() {
        // A 5xx from the hop read aborts the check with the
        // server's kind, and files nothing: the check reports the
        // failure, and the accept — which lands on its own, if at
        // all — is a separate step the caller owns.
        let http = FakeHttp::new()
            .with_get(FORWARD_SHOW_URL, &accepted_request_xml("new"))
            .with_get_error(FORWARD_DIR_URL, ErrorKind::ServerError);
        let client = forward_client(&http);
        let err = client.verify_forward("1398492").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn verify_forward_broken_link_is_a_refusal() {
        // The definitive refusals are InvalidInput: a broken link —
        // and the recorded-devel refusals beside it — refuse the
        // forward, and file nothing. The refusal is reported to
        // the caller; nothing is declined on it.
        let http = FakeHttp::new()
            .with_get(FORWARD_SHOW_URL, &accepted_request_xml("new"))
            .with_get(
                FORWARD_DIR_URL,
                "<directory><linkinfo project=\"openSUSE:Factory\" package=\"foo\" error=\"link target not found\" /></directory>",
            );
        let client = forward_client(&http);
        let err = client.verify_forward("1398492").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn forward_request_reads_the_link_parent_meta_authenticated() {
        // A link parent hidden from /public/source still records a
        // devel: the forward reads its meta authenticated, runs the
        // check, and files. The public meta URL is deliberately not
        // stubbed — a read there fails the test.
        let search_url =
            own_search_url_for_target("devel:languages:python", "foo", "openSUSE:Factory", "foo");
        let guard_url =
            guard_search_url_for_target("devel:languages:python", "foo", "openSUSE:Factory", "foo");
        let http = with_filing_spec_versions(
            FakeHttp::new(),
            "devel:languages:python",
            "foo",
            "2.0",
            "openSUSE:Factory",
            "foo",
            "1.0",
        )
        .with_get(FORWARD_SHOW_URL, &accepted_request_xml("accepted"))
        .with_get(FORWARD_DIR_URL, FORWARD_DIR_FACTORY)
        .with_get(FORWARD_FACTORY_META_URL, FORWARD_FACTORY_META)
        .with_get(
            FORWARD_FACTORY_SEARCH_URL,
            "<collection matches=\"0\"></collection>",
        )
        .with_get(&search_url, "<collection matches=\"0\"></collection>")
        .with_get(&guard_url, "<collection matches=\"0\"></collection>")
        .with_post(
            FORWARD_CREATE_URL,
            "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
        );
        let http = with_allowing_osrt_config(http, "openSUSE:Factory");
        let client = forward_client(&http);
        let dry_run = DryRun::new(false);
        let result = client
            .forward_request("1398492", None, &[], &ValidatorRegistry::new(), &dry_run)
            .unwrap();
        assert_eq!(result.actions.len(), 1);
        // The meta read carried the credentials, and no public
        // meta URL was ever requested.
        let calls = http.get_calls();
        assert!(
            calls
                .iter()
                .any(|(url, authed)| url == FORWARD_FACTORY_META_URL && *authed),
            "meta read: {calls:?}"
        );
        assert!(
            !calls.iter().any(|(url, _)| url.contains("/public/source/")),
            "no public read: {calls:?}"
        );
    }

    fn three_action_request_xml() -> String {
        "<request id=\"1398492\" creator=\"scarabeus_iv\"><action type=\"submit\"><source project=\"home:scarabeus_iv\" package=\"foo\" /><target project=\"devel:languages:python\" package=\"foo\" /></action><action type=\"submit\"><source project=\"home:scarabeus_iv\" package=\"bar\" /><target project=\"devel:languages:python\" package=\"bar\" /></action><action type=\"submit\"><source project=\"home:scarabeus_iv\" package=\"baz\" /><target project=\"devel:languages:python\" package=\"baz\" /></action><state name=\"accepted\" who=\"alice\" when=\"2026-11-24T00:00:00Z\" /><description>Update foo, bar and baz</description></request>"
            .to_string()
    }

    #[test]
    fn forward_request_mid_loop_failure_names_what_filed() {
        // Three hops: foo files, bar's incident filing fails, baz is
        // never attempted. The error names the filed forward, the
        // failed hop, and the hop not filed — it does not drop the
        // record of what already landed.
        let dedup_url = build_url(
            "https://api.opensuse.org",
            &["search", "request"],
            &[(
                "match",
                "(state/@name='new' or state/@name='review') and action/@type='maintenance_incident' and action[source/@package='bar' and target/@project='openSUSE:Maintenance:1234']",
            )],
        );
        let search_url =
            own_search_url_for_target("devel:languages:python", "foo", "openSUSE:Factory", "foo");
        let guard_url =
            guard_search_url_for_target("devel:languages:python", "foo", "openSUSE:Factory", "foo");
        let http = with_filing_spec_versions(
            FakeHttp::new(),
            "devel:languages:python",
            "foo",
            "2.0",
            "openSUSE:Factory",
            "foo",
            "1.0",
        )
            .with_get(FORWARD_SHOW_URL, &three_action_request_xml())
            .with_get(FORWARD_DIR_URL, FORWARD_DIR_FACTORY)
            .with_get(FORWARD_FACTORY_META_URL, FORWARD_FACTORY_META)
            .with_get(
                FORWARD_FACTORY_SEARCH_URL,
                "<collection matches=\"0\"></collection>",
            )
            .with_get(&search_url, "<collection matches=\"0\"></collection>")
            .with_get(&guard_url, "<collection matches=\"0\"></collection>")
            .with_post(
                FORWARD_CREATE_URL,
                "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/bar?rev=latest",
                "<directory><linkinfo project=\"openSUSE:Leap:15.6:Update\" package=\"bar\" /></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Leap:15.6:Update/bar/_meta",
                "<package name=\"bar\" project=\"openSUSE:Leap:15.6:Update\"><devel project=\"devel:languages:python\" package=\"bar\"/></package>",
            )
            .with_get(
                "https://api.opensuse.org/search/project/id?match=maintenance%2Fmaintains%2F%40project%3D%27openSUSE%3ALeap%3A15.6%3AUpdate%27",
                "<collection matches=\"1\"><project name=\"openSUSE:Maintenance:1234\"/></collection>",
            )
            .with_get(&dedup_url, "<collection matches=\"0\"></collection>")
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/baz?rev=latest",
                "<directory><linkinfo project=\"openSUSE:Factory\" package=\"baz\" /></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/baz/_meta",
                "<package name=\"baz\" project=\"openSUSE:Factory\"><devel project=\"devel:languages:python\" package=\"baz\"/></package>",
            );
        let http = with_allowing_osrt_config(http, "openSUSE:Factory");
        let client = forward_client(&http);
        let dry_run = DryRun::new(false);
        let err = client
            .forward_request("1398492", None, &[], &ValidatorRegistry::new(), &dry_run)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NetworkError);
        let text = err.to_string();
        assert!(
            text.contains("1400001"),
            "error names the filed forward: {text}"
        );
        assert!(text.contains("bar"), "error names the failed hop: {text}");
        assert!(
            text.contains("baz"),
            "error names the hop never filed: {text}"
        );
        // Two filing POSTs went out: foo's (which filed 1400001)
        // and bar's incident filing (which failed) — and baz never
        // reached filing.
        let posted = http.post_calls();
        assert_eq!(posted.len(), 2);
        assert_eq!(posted[0].0, FORWARD_CREATE_URL);
        assert_eq!(
            posted[1].0,
            "https://api.opensuse.org/request?cmd=create&addrevision=1"
        );
    }

    #[test]
    fn forward_request_partial_error_names_only_forwardable_hops() {
        // The mid-loop shape with a skip after the failure: foo
        // files, bar's incident filing fails, baz has no link and
        // is skipped. The error names the filed forward and the
        // failed hop, but not the skipped hop: a skip was never
        // going to be filed, so it is not "not filed". The create
        // POST is a one-body sequence: the submit and the incident
        // filing POST to the same URL now, so a reusable canned
        // response would file the incident too — foo's POST
        // consumes the one body and bar's fails for lack of one.
        let sweep_url =
            sweep_url_for_target("devel:languages:python", "foo", "openSUSE:Factory", "foo");
        let dedup_url = build_url(
            "https://api.opensuse.org",
            &["search", "request"],
            &[(
                "match",
                "(state/@name='new' or state/@name='review') and action/@type='maintenance_incident' and action[source/@package='bar' and target/@project='openSUSE:Maintenance:1234']",
            )],
        );
        let search_url =
            own_search_url_for_target("devel:languages:python", "foo", "openSUSE:Factory", "foo");
        let guard_url =
            guard_search_url_for_target("devel:languages:python", "foo", "openSUSE:Factory", "foo");
        let http = with_filing_spec_versions(
            FakeHttp::new(),
            "devel:languages:python",
            "foo",
            "2.0",
            "openSUSE:Factory",
            "foo",
            "1.0",
        )
            .with_get(FORWARD_SHOW_URL, &three_action_request_xml())
            .with_get(FORWARD_DIR_URL, FORWARD_DIR_FACTORY)
            .with_get(FORWARD_FACTORY_META_URL, FORWARD_FACTORY_META)
            .with_get(
                FORWARD_FACTORY_SEARCH_URL,
                "<collection matches=\"0\"></collection>",
            )
            .with_get(
                &history_search_url("devel:languages:python", "baz"),
                "<collection matches=\"0\"></collection>",
            )
            .with_get(&search_url, "<collection matches=\"0\"></collection>")
            .with_get(&guard_url, "<collection matches=\"0\"></collection>")
            .with_post_sequence(
                FORWARD_CREATE_URL,
                &["<request id=\"1400001\" creator=\"scarabeus_iv\"></request>"],
            )
            .with_get(&sweep_url, "<collection matches=\"0\"></collection>")
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/bar?rev=latest",
                "<directory><linkinfo project=\"openSUSE:Leap:15.6:Update\" package=\"bar\" /></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Leap:15.6:Update/bar/_meta",
                "<package name=\"bar\" project=\"openSUSE:Leap:15.6:Update\"><devel project=\"devel:languages:python\" package=\"bar\"/></package>",
            )
            .with_get(
                "https://api.opensuse.org/search/project/id?match=maintenance%2Fmaintains%2F%40project%3D%27openSUSE%3ALeap%3A15.6%3AUpdate%27",
                "<collection matches=\"1\"><project name=\"openSUSE:Maintenance:1234\"/></collection>",
            )
            .with_get(&dedup_url, "<collection matches=\"0\"></collection>")
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/baz?rev=latest",
                "<directory></directory>",
            )
            .with_get(
                FORWARD_FACTORY_PUBLIC_META_BAZ_URL,
                FORWARD_FACTORY_PUBLIC_META_BAZ_NO_DEVEL,
            )
            .with_get(
                crate::obs::devel_packages::DEVEL_PACKAGES_URL,
                "qux devel:tools\n",
            )
            .with_get(
                &FakeHttp::devel_package_search_url(
                    "https://api.opensuse.org",
                    "devel:languages:python",
                    "baz",
                ),
                "<collection matches=\"0\"></collection>",
            );
        let http = with_allowing_osrt_config(http, "openSUSE:Factory");
        let client = forward_client(&http);
        let dry_run = DryRun::new(false);
        let err = client
            .forward_request("1398492", None, &[], &ValidatorRegistry::new(), &dry_run)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NetworkError);
        let text = err.to_string();
        assert!(
            text.contains("1400001"),
            "error names the filed forward: {text}"
        );
        assert!(text.contains("bar"), "error names the failed hop: {text}");
        assert!(
            !text.contains("was not filed"),
            "a skipped hop must not read as not filed: {text}"
        );
        assert!(
            !text.contains("baz"),
            "the skipped hop must not be named at all: {text}"
        );
    }

    #[test]
    fn create_request_without_credentials_fails_closed() {
        // No unauthenticated client exists: the construction
        // itself refuses with MissingCredentials before any
        // backend is contacted.
        let http = FakeHttp::new();
        let err = ObsClient::with_credentials(&http, Credentials::None)
            .err()
            .expect("a credential-less client must refuse");
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        assert!(http.get_calls().is_empty());
        assert!(http.post_calls().is_empty());
        assert!(http.put_calls().is_empty());
        assert!(http.delete_calls().is_empty());
    }

    #[test]
    fn create_request_transport_error_fails() {
        // No canned POST response: the transport fails, so filing fails
        // instead of silently reporting success.
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(client.create_request(&payload()).is_err());
    }

    #[test]
    fn to_xml_renders_submit_action() {
        let xml = payload().to_xml();
        assert!(xml.contains("<request>"));
        assert!(xml.contains("<action type=\"submit\">"));
        assert!(xml.contains("<source project=\"home:scarabeus_iv\" package=\"foo\" />"));
        assert!(xml.contains("<target project=\"devel:languages:python\" package=\"foo\" />"));
        assert!(xml.contains("<options><sourceupdate>cleanup</sourceupdate></options>"));
        assert!(xml.contains("<description>Update foo to 2.0</description>"));
        assert!(xml.contains("</request>"));
    }

    #[test]
    fn to_xml_escapes_description() {
        let p = SrPayload::new(
            "home:scarabeus_iv",
            "foo",
            "devel:languages:python",
            "foo",
            "Update foo to 2.0 & fix <bugs>",
            "- Update to version 2.0.\n",
            &[],
        )
        .unwrap();
        let xml = p.to_xml();
        assert!(xml.contains("Update foo to 2.0 &amp; fix &lt;bugs&gt;"));
        assert!(!xml.contains("fix <bugs>"));
        assert!(p.validate_xml().is_ok());
    }

    #[test]
    fn validate_request_id_accepts_and_rejects() {
        assert_eq!(validate_request_id("1398492").unwrap(), 1398492);
        // A leading-zero spelling is the same request, canonicalized.
        assert_eq!(validate_request_id("01398492").unwrap(), 1398492);
        assert!(validate_request_id("").is_err());
        assert!(validate_request_id("abc").is_err());
        assert!(validate_request_id("13984a2").is_err());
        assert!(validate_request_id("0").is_err());
        // Overflow: more digits than a u64 holds.
        assert!(validate_request_id("99999999999999999999999").is_err());
    }

    #[test]
    fn supersede_request_posts_changestate_with_superseded_by() {
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/request/1397357?cmd=changestate&newstate=superseded&superseded_by=1397897",
            "<status code=\"ok\" />",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .supersede_request("1397357", "1397897", &DryRun::new(false))
                .is_ok()
        );
        let posted = http.post_calls();
        assert_eq!(posted.len(), 1);
        assert_eq!(
            posted[0].0,
            "https://api.opensuse.org/request/1397357?cmd=changestate&newstate=superseded&superseded_by=1397897"
        );
        // The comment is the form osc sends and the live API shows.
        assert_eq!(posted[0].1, "superseded by 1397897");
        assert!(posted[0].2);
    }

    #[test]
    fn supersede_request_dry_run_posts_nothing() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry_run = DryRun::new(true);
        assert!(
            client
                .supersede_request("1397357", "1397897", &dry_run)
                .is_ok()
        );
        assert!(http.post_calls().is_empty());
        assert_eq!(
            dry_run.plan(),
            vec!["[dry-run] would: supersede request 1397357 with 1397897"]
        );
        // Invalid ids still refuse in dry-run, before any plan.
        let dry_run = DryRun::new(true);
        assert!(
            client
                .supersede_request("1397357", "1397357", &dry_run)
                .is_err()
        );
        assert!(dry_run.plan().is_empty());
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn supersede_request_rejects_invalid_ids_without_http() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        for (old, new) in [
            ("", "1397897"),
            ("1397357", ""),
            ("abc", "1397897"),
            ("1397357", "def"),
            ("0", "1397897"),
            ("1397357", "1397357"),
        ] {
            assert!(
                client
                    .supersede_request(old, new, &DryRun::new(false))
                    .is_err()
            );
        }
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn supersede_request_without_credentials_fails_closed() {
        // No unauthenticated client exists: the construction
        // itself refuses with MissingCredentials before any
        // backend is contacted.
        let http = FakeHttp::new();
        let err = ObsClient::with_credentials(&http, Credentials::None)
            .err()
            .expect("a credential-less client must refuse");
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        assert!(http.get_calls().is_empty());
        assert!(http.post_calls().is_empty());
        assert!(http.put_calls().is_empty());
        assert!(http.delete_calls().is_empty());
    }

    #[test]
    fn supersede_request_non_ok_body_is_error_not_success() {
        // The server answered 2xx but not ok: a failed supersede must
        // never read as success.
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/request/1397357?cmd=changestate&newstate=superseded&superseded_by=1397897",
            "<status code=\"not_found\"><summary>no such request</summary></status>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .supersede_request("1397357", "1397897", &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn supersede_request_transport_failure_is_error() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .supersede_request("1397357", "1397897", &DryRun::new(false))
                .is_err()
        );
    }

    #[test]
    fn package_requests_search_url_matches_source_or_target() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client
                .package_requests_search_url("home:scarabeus_iv", "foo")
                .unwrap(),
            "https://api.opensuse.org/search/request?match=%28action%2Fsource%2F%40project%3D%27home%3Ascarabeus_iv%27%20and%20action%2Fsource%2F%40package%3D%27foo%27%20or%20action%2Ftarget%2F%40project%3D%27home%3Ascarabeus_iv%27%20and%20action%2Ftarget%2F%40package%3D%27foo%27%29%20and%20%28state%2F%40name%3D%27new%27%20or%20state%2F%40name%3D%27review%27%20or%20state%2F%40name%3D%27declined%27%29"
        );
        // Invalid names are rejected before any request.
        assert!(
            client
                .package_requests_search_url("home:foo", "foo/bar")
                .is_err()
        );
        assert!(client.package_requests_search_url("", "foo").is_err());
    }

    #[test]
    fn open_requests_for_package_returns_ids() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let url = client
            .package_requests_search_url("home:scarabeus_iv", "foo")
            .unwrap();
        let http = FakeHttp::new().with_get(
            &url,
            "<collection matches=\"1\"><request id=\"1398492\" /></collection>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client
                .open_requests_for_package("home:scarabeus_iv", "foo")
                .unwrap(),
            vec!["1398492".to_string()]
        );
        assert_eq!(http.get_calls().len(), 1);
        assert!(http.get_calls()[0].1);
    }

    #[test]
    fn open_requests_for_package_empty_is_empty() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let url = client
            .package_requests_search_url("home:scarabeus_iv", "foo")
            .unwrap();
        let http = FakeHttp::new().with_get(&url, "<collection matches=\"0\"></collection>");
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .open_requests_for_package("home:scarabeus_iv", "foo")
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn open_requests_for_package_unexpected_response_is_error() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let url = client
            .package_requests_search_url("home:scarabeus_iv", "foo")
            .unwrap();
        let http = FakeHttp::new().with_get(&url, "<request id=\"1398492\" />");
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .open_requests_for_package("home:scarabeus_iv", "foo")
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn open_requests_for_package_without_credentials_fails_closed() {
        // No unauthenticated client exists: the construction
        // itself refuses with MissingCredentials before any
        // backend is contacted.
        let http = FakeHttp::new();
        let err = ObsClient::with_credentials(&http, Credentials::None)
            .err()
            .expect("a credential-less client must refuse");
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        assert!(http.get_calls().is_empty());
        assert!(http.post_calls().is_empty());
        assert!(http.put_calls().is_empty());
        assert!(http.delete_calls().is_empty());
    }

    #[test]
    fn open_target_request_ids_with_bearer_token_searches() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let url = client.search_url("foo").unwrap();
        let http = FakeHttp::new().with_get(
            &url,
            "<collection matches=\"2\"><request id=\"1398492\" creator=\"scarabeus_iv\"><action type=\"submit\"><source project=\"home:scarabeus_iv\" package=\"foo\" /><target project=\"devel:languages:python\" package=\"foo\" /></action><state name=\"new\" /></request><request id=\"1398493\" creator=\"someone_else\"><action type=\"submit\"><source project=\"home:scarabeus_iv\" package=\"foo\" /><target project=\"devel:languages:python\" package=\"foo\" /></action><state name=\"new\" /></request></collection>",
        );
        let client = ObsClient::with_credentials(
            &http,
            Credentials::Bearer {
                token: "tok3n".into(),
            },
        )
        .unwrap();
        assert_eq!(
            client.open_target_request_ids("foo").unwrap(),
            vec!["1398492".to_string(), "1398493".to_string()]
        );
    }

    const REQUEST1_XML: &str = r#"<request creator="creator" id="42">
  <action type="submit">
    <source package="bar" project="foo" rev="1" />
    <target package="bar" project="foobar" />
  </action>
  <action type="delete">
    <target project="deleteme" />
  </action>
  <state name="accepted" when="2010-12-27T01:36:29" who="user1" />
  <history when="2010-12-13T13:02:03" who="creator">
    <description>Create Request</description>
    <comment>foobar</comment>
  </history>
  <title>title of the request</title>
  <description>this is a
very long
description</description>
</request>"#;

    const REQUEST_SUPERSEDED_XML: &str = r#"<request creator="creator" id="42">
  <action type="submit">
    <source package="bar" project="foo" rev="1" />
    <target package="bar" project="foobar" />
  </action>
  <action type="delete">
    <target project="deleteme" />
  </action>
  <state name="superseded" when="2010-12-27T01:36:29" who="user1" />
  <history when="2010-12-13T13:02:03" who="creator">
    <description>Create Request</description>
    <comment>foobar</comment>
  </history>
  <title>title of the request</title>
  <description>this is a
very long
description</description>
</request>"#;

    const REQUEST2_XML: &str = r#"<request creator="creator" id="123">
  <action type="submit">
    <source package="abc" project="xyz" />
    <options>
      <sourceupdate>cleanup</sourceupdate>
      <updatelink>1</updatelink>
    </options>
  </action>
  <action type="add_role">
    <target project="home:foo" />
    <person name="bar" role="maintainer" />
    <group name="groupxyz" role="reader" />
  </action>
  <state approver="someone" name="review" when="2010-12-27T01:36:29" who="abc" />
  <review by_group="group1" state="new" when="2010-12-28T00:11:22" who="abc">
    <comment>review start</comment>
  </review>
  <history when="2010-12-11T00:00:00" who="creator">
    <description>Created request</description>
  </history>
</request>"#;

    const LIST_VIEW1_XML: &str = r#"<request creator="Admin" id="62">
  <action type="set_bugowner">
    <target project="foo" />
    <person name="buguser" />
  </action>
  <action type="add_role">
    <target project="foobar" />
    <person name="xyz" role="maintainer" />
    <group name="group1" role="reader" />
  </action>
  <action type="add_role">
    <target project="foo" package="bar" />
    <person name="abc" role="reviewer" />
  </action>
  <action type="change_devel">
    <source project="devprj" package="devpkg" />
    <target project="foo" package="bar" />
  </action>
  <action type="submit">
    <source project="srcprj" package="srcpackage" />
    <target project="tgtprj" package="tgtpackage" />
  </action>
  <action type="submit">
    <source project="foo" package="bar" />
    <target project="baz" />
  </action>
  <action type="delete">
    <target project="deleteme" />
  </action>
  <action type="delete">
    <target project="foo" package="bar" />
  </action>
  <state name="new" when="2010-12-29T14:57:25" who="Admin">
    <comment></comment>
  </state>
</request>"#;

    /// A minimal request carrying one action, for the construction
    /// tests: id 42, creator `creator`, state `new`.
    fn request_with_action(action: RequestAction) -> Request {
        Request {
            id: 42,
            creator: "creator".to_string(),
            title: None,
            description: String::new(),
            actions: vec![action],
            action_diffs: Vec::new(),
            priority: None,
            state: RequestStateInfo {
                name: RequestState::New,
                who: "creator".to_string(),
                when: "2010-12-13T13:02:03".to_string(),
                created: None,
                superseded_by: None,
                approver: None,
                comment: String::new(),
            },
            reviews: Vec::new(),
            history: Vec::new(),
            accept_at: None,
        }
    }

    /// A request document carrying one action fragment, for the
    /// action-parsing tests.
    fn request_document_with_action(action_xml: &str) -> String {
        format!(
            "<request creator=\"creator\" id=\"42\">\n  {action_xml}\n  <state name=\"new\" when=\"2010-12-27T01:36:29\" who=\"creator\" />\n</request>"
        )
    }

    /// A request carrying the given actions in the given state,
    /// for the staleness tests.
    fn staleness_request(state: RequestState, actions: Vec<RequestAction>) -> Request {
        Request {
            id: 42,
            creator: "creator".to_string(),
            title: None,
            description: String::new(),
            actions,
            action_diffs: Vec::new(),
            priority: None,
            state: RequestStateInfo {
                name: state,
                who: "creator".to_string(),
                when: "2010-12-13T13:02:03".to_string(),
                created: None,
                superseded_by: None,
                approver: None,
                comment: String::new(),
            },
            reviews: Vec::new(),
            history: Vec::new(),
            accept_at: None,
        }
    }

    fn submit_action(
        source_project: &str,
        source_package: &str,
        source_rev: Option<&str>,
        target_project: Option<&str>,
        target_package: Option<&str>,
    ) -> RequestAction {
        RequestAction::Submit {
            source_project: source_project.to_string(),
            source_package: source_package.to_string(),
            source_rev: source_rev.map(str::to_string),
            target_project: target_project.map(str::to_string),
            target_package: target_package.map(str::to_string),
            sourceupdate: None,
            updatelink: false,
            makeoriginolder: false,
            acceptinfo: None,
        }
    }

    fn source_target_action(
        kind: &str,
        source_project: &str,
        source_package: Option<&str>,
        source_rev: Option<&str>,
    ) -> RequestAction {
        let source_project = source_project.to_string();
        let source_package = source_package.map(str::to_string);
        let source_rev = source_rev.map(str::to_string);
        let target_project = "openSUSE:Maintenance".to_string();
        let target_package = Some("foo".to_string());
        match kind {
            "maintenance_incident" => RequestAction::MaintenanceIncident {
                source_project,
                source_package,
                source_rev,
                target_project,
                // An incident target names a project (and release
                // project), never a package.
                target_package: None,
                target_repository: None,
                target_release_project: None,
                sourceupdate: None,
                makeoriginolder: false,
                acceptinfo: None,
            },
            "maintenance_release" => RequestAction::MaintenanceRelease {
                source_project,
                source_package,
                source_rev,
                target_project,
                target_package,
                target_repository: None,
                target_release_project: None,
                sourceupdate: None,
                makeoriginolder: false,
                acceptinfo: None,
            },
            "release" => RequestAction::Release {
                source_project,
                source_package,
                source_rev,
                target_project,
                target_package,
                target_repository: None,
                target_release_project: None,
                sourceupdate: None,
                makeoriginolder: false,
                acceptinfo: None,
            },
            _ => unreachable!("unknown source-target action kind"),
        }
    }

    #[test]
    fn staleness_fresh_when_pinned_rev_is_current() {
        // One call when nothing changed: the pinned revision is
        // the source's current revision, so no listing is read.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:alice/foo",
            "<directory name=\"foo\" rev=\"42\" srcmd5=\"ffffffffffffffffffffffffffffffff\" vrev=\"1\"></directory>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let request = staleness_request(
            RequestState::New,
            vec![submit_action(
                "home:alice",
                "foo",
                Some("42"),
                Some("devel:example"),
                Some("foo"),
            )],
        );
        let staleness = client.request_staleness(&request);
        assert_eq!(staleness.verdict, RequestStalenessVerdict::Fresh);
        assert_eq!(staleness.actions.len(), 1);
        assert_eq!(staleness.actions[0].verdict, RequestStalenessVerdict::Fresh);
        assert_eq!(staleness.actions[0].current_rev.as_deref(), Some("42"));
        assert_eq!(http.get_calls().len(), 1);
    }

    #[test]
    fn staleness_fresh_when_pinned_srcmd5_is_current() {
        // A pin that is the current srcmd5 is fresh too, still
        // one call.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:alice/foo",
            "<directory name=\"foo\" rev=\"42\" srcmd5=\"ffffffffffffffffffffffffffffffff\" vrev=\"1\"></directory>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let request = staleness_request(
            RequestState::Review,
            vec![submit_action(
                "home:alice",
                "foo",
                Some("ffffffffffffffffffffffffffffffff"),
                Some("devel:example"),
                Some("foo"),
            )],
        );
        let staleness = client.request_staleness(&request);
        assert_eq!(staleness.verdict, RequestStalenessVerdict::Fresh);
        assert_eq!(http.get_calls().len(), 1);
    }

    #[test]
    fn staleness_stale_when_files_changed() {
        // The pin moved past: the expanded file sets differ, so
        // the action is stale and carries the refile command.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo",
                "<directory name=\"foo\" rev=\"43\" srcmd5=\"cccccccccccccccccccccccccccccccc\" vrev=\"2\"></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo?expand=1",
                "<directory name=\"foo\" rev=\"43\" srcmd5=\"cccccccccccccccccccccccccccccccc\" vrev=\"2\"><entry md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" mtime=\"1\" name=\"foo.spec\" size=\"1\" /><entry md5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" mtime=\"1\" name=\"foo.tar.gz\" size=\"1\" /></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo?expand=1&rev=42",
                "<directory name=\"foo\" rev=\"42\" srcmd5=\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\" vrev=\"1\"><entry md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" mtime=\"1\" name=\"foo.spec\" size=\"1\" /><entry md5=\"cccccccccccccccccccccccccccccccc\" mtime=\"1\" name=\"foo.tar.gz\" size=\"1\" /></directory>",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let request = staleness_request(
            RequestState::New,
            vec![submit_action(
                "home:alice",
                "foo",
                Some("42"),
                Some("devel:example"),
                Some("foo"),
            )],
        );
        let staleness = client.request_staleness(&request);
        assert_eq!(staleness.verdict, RequestStalenessVerdict::Stale);
        assert_eq!(staleness.actions[0].verdict, RequestStalenessVerdict::Stale);
        assert_eq!(
            staleness.actions[0].refile.as_deref(),
            Some(
                "geectl request refile --source-project 'home:alice' --source-package 'foo' --target-project 'devel:example' --target-package 'foo' --description MSG --changes-entry MSG --supersede 42 --without-cleanup --live"
            )
        );
        assert_eq!(http.get_calls().len(), 3);
    }

    #[test]
    fn staleness_fresh_when_files_unchanged_despite_rev_move() {
        // A link pins its expanded srcmd5: this pin is an old one,
        // neither the current revision, the current srcmd5, nor
        // the current expanded md5s, but the expanded file sets
        // match — fresh. `_scmsync.obsinfo` differs between the
        // listings and must not count.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo",
                "<directory name=\"foo\" rev=\"43\" srcmd5=\"cccccccccccccccccccccccccccccccc\" vrev=\"2\"></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo?expand=1",
                "<directory name=\"foo\" rev=\"43\" srcmd5=\"cccccccccccccccccccccccccccccccc\" vrev=\"2\"><entry md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" mtime=\"1\" name=\"foo.spec\" size=\"1\" /><entry md5=\"dddddddddddddddddddddddddddddddd\" mtime=\"1\" name=\"_scmsync.obsinfo\" size=\"1\" /></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo?expand=1&rev=eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
                "<directory name=\"foo\" rev=\"42\" srcmd5=\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\" vrev=\"1\"><entry md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" mtime=\"1\" name=\"foo.spec\" size=\"1\" /><entry md5=\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\" mtime=\"1\" name=\"_scmsync.obsinfo\" size=\"1\" /></directory>",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let request = staleness_request(
            RequestState::New,
            vec![submit_action(
                "home:alice",
                "foo",
                Some("eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"),
                Some("devel:example"),
                Some("foo"),
            )],
        );
        let staleness = client.request_staleness(&request);
        assert_eq!(staleness.verdict, RequestStalenessVerdict::Fresh);
        assert_eq!(http.get_calls().len(), 3);
    }

    #[test]
    fn staleness_unknown_when_expanded_files_lack_md5s() {
        // The same names on both sides with no md5 anywhere is
        // not fresh: the contents may or may not match, so the
        // verdict is unknown rather than fresh.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo",
                "<directory name=\"foo\" rev=\"43\" srcmd5=\"cccccccccccccccccccccccccccccccc\" vrev=\"2\"></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo?expand=1",
                "<directory name=\"foo\" rev=\"43\" srcmd5=\"cccccccccccccccccccccccccccccccc\" vrev=\"2\"><entry mtime=\"1\" name=\"foo.spec\" size=\"1\" /><entry md5=\"dddddddddddddddddddddddddddddddd\" mtime=\"1\" name=\"_scmsync.obsinfo\" size=\"1\" /></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo?expand=1&rev=eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
                "<directory name=\"foo\" rev=\"42\" srcmd5=\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\" vrev=\"1\"><entry mtime=\"1\" name=\"foo.spec\" size=\"1\" /><entry md5=\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\" mtime=\"1\" name=\"_scmsync.obsinfo\" size=\"1\" /></directory>",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let request = staleness_request(
            RequestState::New,
            vec![submit_action(
                "home:alice",
                "foo",
                Some("eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"),
                Some("devel:example"),
                Some("foo"),
            )],
        );
        let staleness = client.request_staleness(&request);
        assert_eq!(staleness.verdict, RequestStalenessVerdict::Unknown);
        assert_eq!(
            staleness.actions[0].reason.as_deref(),
            Some("expanded file list is missing md5s")
        );
        assert_eq!(http.get_calls().len(), 3);
    }

    #[test]
    fn staleness_unknown_when_expanded_md5_missing_on_one_side() {
        // The same name with an md5 on one side and none on the
        // other is not stale either: the contents may be identical,
        // so the verdict is unknown rather than stale.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo",
                "<directory name=\"foo\" rev=\"43\" srcmd5=\"cccccccccccccccccccccccccccccccc\" vrev=\"2\"></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo?expand=1",
                "<directory name=\"foo\" rev=\"43\" srcmd5=\"cccccccccccccccccccccccccccccccc\" vrev=\"2\"><entry md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" mtime=\"1\" name=\"foo.spec\" size=\"1\" /><entry md5=\"dddddddddddddddddddddddddddddddd\" mtime=\"1\" name=\"_scmsync.obsinfo\" size=\"1\" /></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo?expand=1&rev=eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
                "<directory name=\"foo\" rev=\"42\" srcmd5=\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\" vrev=\"1\"><entry mtime=\"1\" name=\"foo.spec\" size=\"1\" /><entry md5=\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\" mtime=\"1\" name=\"_scmsync.obsinfo\" size=\"1\" /></directory>",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let request = staleness_request(
            RequestState::New,
            vec![submit_action(
                "home:alice",
                "foo",
                Some("eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"),
                Some("devel:example"),
                Some("foo"),
            )],
        );
        let staleness = client.request_staleness(&request);
        assert_eq!(staleness.verdict, RequestStalenessVerdict::Unknown);
        assert_eq!(
            staleness.actions[0].reason.as_deref(),
            Some("expanded file list is missing md5s")
        );
        assert_eq!(http.get_calls().len(), 3);
    }

    #[test]
    fn staleness_stale_when_one_file_differs_despite_missing_md5_elsewhere() {
        // A shared name with present md5s that differ is a certain
        // change, even when another file carries no md5: the
        // verdict is stale with its refile, not unknown.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo",
                "<directory name=\"foo\" rev=\"43\" srcmd5=\"cccccccccccccccccccccccccccccccc\" vrev=\"2\"></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo?expand=1",
                "<directory name=\"foo\" rev=\"43\" srcmd5=\"cccccccccccccccccccccccccccccccc\" vrev=\"2\"><entry md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" mtime=\"1\" name=\"foo.spec\" size=\"1\" /><entry mtime=\"1\" name=\"bar.spec\" size=\"1\" /><entry md5=\"dddddddddddddddddddddddddddddddd\" mtime=\"1\" name=\"_scmsync.obsinfo\" size=\"1\" /></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo?expand=1&rev=eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
                "<directory name=\"foo\" rev=\"42\" srcmd5=\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\" vrev=\"1\"><entry md5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" mtime=\"1\" name=\"foo.spec\" size=\"1\" /><entry mtime=\"1\" name=\"bar.spec\" size=\"1\" /><entry md5=\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\" mtime=\"1\" name=\"_scmsync.obsinfo\" size=\"1\" /></directory>",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let request = staleness_request(
            RequestState::New,
            vec![submit_action(
                "home:alice",
                "foo",
                Some("eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"),
                Some("devel:example"),
                Some("foo"),
            )],
        );
        let staleness = client.request_staleness(&request);
        assert_eq!(staleness.verdict, RequestStalenessVerdict::Stale);
        assert!(staleness.actions[0].refile.is_some());
        assert_eq!(http.get_calls().len(), 3);
    }

    #[test]
    fn staleness_unknown_when_expanded_md5_missing_on_head_side() {
        // Mirror of the one-side case: the md5 is missing on the
        // head side and present on the pinned side — still unknown,
        // not stale.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo",
                "<directory name=\"foo\" rev=\"43\" srcmd5=\"cccccccccccccccccccccccccccccccc\" vrev=\"2\"></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo?expand=1",
                "<directory name=\"foo\" rev=\"43\" srcmd5=\"cccccccccccccccccccccccccccccccc\" vrev=\"2\"><entry mtime=\"1\" name=\"foo.spec\" size=\"1\" /><entry md5=\"dddddddddddddddddddddddddddddddd\" mtime=\"1\" name=\"_scmsync.obsinfo\" size=\"1\" /></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo?expand=1&rev=eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
                "<directory name=\"foo\" rev=\"42\" srcmd5=\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\" vrev=\"1\"><entry md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" mtime=\"1\" name=\"foo.spec\" size=\"1\" /><entry md5=\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\" mtime=\"1\" name=\"_scmsync.obsinfo\" size=\"1\" /></directory>",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let request = staleness_request(
            RequestState::New,
            vec![submit_action(
                "home:alice",
                "foo",
                Some("eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"),
                Some("devel:example"),
                Some("foo"),
            )],
        );
        let staleness = client.request_staleness(&request);
        assert_eq!(staleness.verdict, RequestStalenessVerdict::Unknown);
        assert_eq!(
            staleness.actions[0].reason.as_deref(),
            Some("expanded file list is missing md5s")
        );
        assert_eq!(http.get_calls().len(), 3);
    }

    #[test]
    fn staleness_fresh_when_obscpio_differs_between_listings() {
        // `build.specials.obscpio` is the synced tree, not package
        // content: like `_scmsync.obsinfo` its churn must not count,
        // so listings that differ only there are fresh.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo",
                "<directory name=\"foo\" rev=\"43\" srcmd5=\"cccccccccccccccccccccccccccccccc\" vrev=\"2\"></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo?expand=1",
                "<directory name=\"foo\" rev=\"43\" srcmd5=\"cccccccccccccccccccccccccccccccc\" vrev=\"2\"><entry md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" mtime=\"1\" name=\"foo.spec\" size=\"1\" /><entry md5=\"11111111111111111111111111111111\" mtime=\"1\" name=\"build.specials.obscpio\" size=\"1\" /><entry md5=\"dddddddddddddddddddddddddddddddd\" mtime=\"1\" name=\"_scmsync.obsinfo\" size=\"1\" /></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo?expand=1&rev=eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
                "<directory name=\"foo\" rev=\"42\" srcmd5=\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\" vrev=\"1\"><entry md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" mtime=\"1\" name=\"foo.spec\" size=\"1\" /><entry md5=\"22222222222222222222222222222222\" mtime=\"1\" name=\"build.specials.obscpio\" size=\"1\" /><entry md5=\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\" mtime=\"1\" name=\"_scmsync.obsinfo\" size=\"1\" /></directory>",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let request = staleness_request(
            RequestState::New,
            vec![submit_action(
                "home:alice",
                "foo",
                Some("eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"),
                Some("devel:example"),
                Some("foo"),
            )],
        );
        let staleness = client.request_staleness(&request);
        assert_eq!(staleness.verdict, RequestStalenessVerdict::Fresh);
        assert_eq!(http.get_calls().len(), 3);
    }

    #[test]
    fn staleness_fresh_when_obscpio_only_on_one_side() {
        // The internal-file filter applies per side: an obscpio
        // present in only one listing is still bookkeeping, not a
        // file added or removed.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo",
                "<directory name=\"foo\" rev=\"43\" srcmd5=\"cccccccccccccccccccccccccccccccc\" vrev=\"2\"></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo?expand=1",
                "<directory name=\"foo\" rev=\"43\" srcmd5=\"cccccccccccccccccccccccccccccccc\" vrev=\"2\"><entry md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" mtime=\"1\" name=\"foo.spec\" size=\"1\" /><entry md5=\"11111111111111111111111111111111\" mtime=\"1\" name=\"build.specials.obscpio\" size=\"1\" /><entry md5=\"dddddddddddddddddddddddddddddddd\" mtime=\"1\" name=\"_scmsync.obsinfo\" size=\"1\" /></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo?expand=1&rev=eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
                "<directory name=\"foo\" rev=\"42\" srcmd5=\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\" vrev=\"1\"><entry md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" mtime=\"1\" name=\"foo.spec\" size=\"1\" /><entry md5=\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\" mtime=\"1\" name=\"_scmsync.obsinfo\" size=\"1\" /></directory>",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let request = staleness_request(
            RequestState::New,
            vec![submit_action(
                "home:alice",
                "foo",
                Some("eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"),
                Some("devel:example"),
                Some("foo"),
            )],
        );
        let staleness = client.request_staleness(&request);
        assert_eq!(staleness.verdict, RequestStalenessVerdict::Fresh);
        assert_eq!(http.get_calls().len(), 3);
    }

    #[test]
    fn staleness_unknown_when_source_unreadable() {
        // A 404 on the source is unknown with the source named,
        // never fresh. The deciding meta read runs authenticated
        // and fails, so the reason says only that the source is
        // not readable, never that it is gone.
        let http = FakeHttp::new().with_get_error(
            "https://api.opensuse.org/source/home:alice/foo",
            ErrorKind::NotFound,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let request = staleness_request(
            RequestState::New,
            vec![submit_action(
                "home:alice",
                "foo",
                Some("42"),
                Some("devel:example"),
                Some("foo"),
            )],
        );
        let staleness = client.request_staleness(&request);
        assert_eq!(staleness.verdict, RequestStalenessVerdict::Unknown);
        assert_eq!(
            staleness.actions[0].reason.as_deref(),
            Some("source not readable: home:alice/foo")
        );
        assert_eq!(http.get_calls().len(), 2);
    }

    #[test]
    fn staleness_unknown_when_source_hidden_but_existing() {
        // A 404 on the public route is not proof the source is
        // gone: with credentials the authenticated meta answers
        // for a hidden-but-existing source, so the reason says
        // not readable rather than gone.
        let http = FakeHttp::new()
            .with_get_error(
                "https://api.opensuse.org/source/home:alice/foo",
                ErrorKind::NotFound,
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo/_meta",
                "<package name=\"foo\" project=\"home:alice\"></package>",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let request = staleness_request(
            RequestState::New,
            vec![submit_action(
                "home:alice",
                "foo",
                Some("42"),
                Some("devel:example"),
                Some("foo"),
            )],
        );
        let staleness = client.request_staleness(&request);
        assert_eq!(staleness.verdict, RequestStalenessVerdict::Unknown);
        assert_eq!(
            staleness.actions[0].reason.as_deref(),
            Some("source not readable: home:alice/foo")
        );
        assert_eq!(
            http.get_calls(),
            vec![
                (
                    "https://api.opensuse.org/source/home:alice/foo".to_string(),
                    true
                ),
                (
                    "https://api.opensuse.org/source/home:alice/foo/_meta".to_string(),
                    true
                ),
            ]
        );
    }

    #[test]
    fn staleness_unknown_when_source_gone_with_credentials() {
        // With credentials the authenticated meta decides: a 404
        // there means the source is really gone, so the reason
        // keeps the gone wording.
        let http = FakeHttp::new()
            .with_get_error(
                "https://api.opensuse.org/source/home:alice/foo",
                ErrorKind::NotFound,
            )
            .with_get_error(
                "https://api.opensuse.org/source/home:alice/foo/_meta",
                ErrorKind::NotFound,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let request = staleness_request(
            RequestState::New,
            vec![submit_action(
                "home:alice",
                "foo",
                Some("42"),
                Some("devel:example"),
                Some("foo"),
            )],
        );
        let staleness = client.request_staleness(&request);
        assert_eq!(staleness.verdict, RequestStalenessVerdict::Unknown);
        assert_eq!(
            staleness.actions[0].reason.as_deref(),
            Some("source gone: home:alice/foo")
        );
    }

    #[test]
    fn staleness_unknown_when_pinned_lookup_fails() {
        // The current revision moved on, but the pinned revision
        // cannot be read: unknown, not stale.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo",
                "<directory name=\"foo\" rev=\"43\" srcmd5=\"cccccccccccccccccccccccccccccccc\" vrev=\"2\"></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo?expand=1",
                "<directory name=\"foo\" rev=\"43\" srcmd5=\"cccccccccccccccccccccccccccccccc\" vrev=\"2\"><entry md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" mtime=\"1\" name=\"foo.spec\" size=\"1\" /></directory>",
            )
            .with_get_error(
                "https://api.opensuse.org/source/home:alice/foo?expand=1&rev=42",
                ErrorKind::NotFound,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let request = staleness_request(
            RequestState::New,
            vec![submit_action(
                "home:alice",
                "foo",
                Some("42"),
                Some("devel:example"),
                Some("foo"),
            )],
        );
        let staleness = client.request_staleness(&request);
        assert_eq!(staleness.verdict, RequestStalenessVerdict::Unknown);
        assert_eq!(
            staleness.actions[0].reason.as_deref(),
            Some("pinned revision lookup failed")
        );
    }

    #[test]
    fn staleness_unknown_when_pin_is_a_git_sha() {
        // A git SHA is not an OBS revision: the pin cannot be
        // compared, so the verdict is unknown.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:alice/foo",
            "<directory name=\"foo\" rev=\"43\" srcmd5=\"cccccccccccccccccccccccccccccccc\" vrev=\"2\"></directory>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let request = staleness_request(
            RequestState::New,
            vec![submit_action(
                "home:alice",
                "foo",
                Some("0123456789abcdef0123456789abcdef01234567"),
                Some("devel:example"),
                Some("foo"),
            )],
        );
        let staleness = client.request_staleness(&request);
        assert_eq!(staleness.verdict, RequestStalenessVerdict::Unknown);
        assert_eq!(
            staleness.actions[0].reason.as_deref(),
            Some("pinned revision is not an OBS revision")
        );
        assert_eq!(http.get_calls().len(), 1);
    }

    #[test]
    fn staleness_not_checked_for_accepted_request() {
        // A closed request's source has moved on by design: nothing
        // is checked and no read is made.
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let request = staleness_request(
            RequestState::Accepted,
            vec![submit_action(
                "home:alice",
                "foo",
                Some("42"),
                Some("devel:example"),
                Some("foo"),
            )],
        );
        let staleness = client.request_staleness(&request);
        assert_eq!(staleness.verdict, RequestStalenessVerdict::NotChecked);
        assert_eq!(staleness.reason.as_deref(), Some("request is accepted"));
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn staleness_not_checked_without_source_actions() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let request = staleness_request(
            RequestState::New,
            vec![RequestAction::Delete {
                target_project: "deleteme".to_string(),
                target_package: None,
                target_repository: None,
            }],
        );
        let staleness = client.request_staleness(&request);
        assert_eq!(staleness.verdict, RequestStalenessVerdict::NotChecked);
        assert_eq!(
            staleness.reason.as_deref(),
            Some("no submit, maintenance, or release actions")
        );
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn staleness_not_checked_for_change_devel_only_request() {
        // A change_devel action carries a source project and
        // package, but it is not a submit, maintenance, or release
        // action: nothing is checked, and the reason says so
        // instead of claiming no action carries a source.
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let request = staleness_request(
            RequestState::New,
            vec![RequestAction::ChangeDevel {
                source_project: "devel:example".to_string(),
                source_package: "foo".to_string(),
                target_project: "openSUSE:Factory".to_string(),
                target_package: "foo".to_string(),
            }],
        );
        let staleness = client.request_staleness(&request);
        assert_eq!(staleness.verdict, RequestStalenessVerdict::NotChecked);
        assert_eq!(
            staleness.reason.as_deref(),
            Some("no submit, maintenance, or release actions")
        );
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn staleness_stale_maintenance_incident_pin_carries_refile_command() {
        // A maintenance incident pins its source like a submit: a
        // source that moved past the pin is stale, and the stale
        // verdict carries the refile-maintenance-incident command
        // that supersedes this request.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo",
                "<directory name=\"foo\" rev=\"43\" srcmd5=\"cccccccccccccccccccccccccccccccc\" vrev=\"2\"></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo?expand=1",
                "<directory name=\"foo\" rev=\"43\" srcmd5=\"cccccccccccccccccccccccccccccccc\" vrev=\"2\"><entry md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" mtime=\"1\" name=\"foo.spec\" size=\"1\" /></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo?expand=1&rev=42",
                "<directory name=\"foo\" rev=\"42\" srcmd5=\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\" vrev=\"1\"><entry md5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" mtime=\"1\" name=\"foo.spec\" size=\"1\" /></directory>",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let request = staleness_request(
            RequestState::New,
            vec![source_target_action(
                "maintenance_incident",
                "home:alice",
                Some("foo"),
                Some("42"),
            )],
        );
        let staleness = client.request_staleness(&request);
        assert_eq!(staleness.verdict, RequestStalenessVerdict::Stale);
        assert_eq!(staleness.actions.len(), 1);
        assert_eq!(staleness.actions[0].verdict, RequestStalenessVerdict::Stale);
        assert_eq!(staleness.actions[0].pinned_rev.as_deref(), Some("42"));
        assert_eq!(staleness.actions[0].current_rev.as_deref(), Some("43"));
        assert_eq!(
            staleness.actions[0].refile.as_deref(),
            Some(
                "geectl request refile-maintenance-incident --source-project 'home:alice' --source-package 'foo' --target-project 'openSUSE:Maintenance' --description MSG --supersede 42 --live"
            )
        );
        assert_eq!(staleness.actions[0].reason, None);
        assert_eq!(http.get_calls().len(), 3);
    }

    #[test]
    fn staleness_fresh_maintenance_release_pin_is_current() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/openSUSE:Maintenance:1/foo",
            "<directory name=\"foo\" rev=\"42\" srcmd5=\"ffffffffffffffffffffffffffffffff\" vrev=\"1\"></directory>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let request = staleness_request(
            RequestState::Review,
            vec![source_target_action(
                "maintenance_release",
                "openSUSE:Maintenance:1",
                Some("foo"),
                Some("42"),
            )],
        );
        let staleness = client.request_staleness(&request);
        assert_eq!(staleness.verdict, RequestStalenessVerdict::Fresh);
        assert_eq!(staleness.actions[0].verdict, RequestStalenessVerdict::Fresh);
        assert_eq!(http.get_calls().len(), 1);
    }

    #[test]
    fn staleness_fresh_release_pin_matches_current_srcmd5() {
        // The submit equality applies unchanged: a pin naming the
        // current srcmd5 is fresh even when it is not the rev.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/devel:example/foo",
            "<directory name=\"foo\" rev=\"43\" srcmd5=\"cccccccccccccccccccccccccccccccc\" vrev=\"2\"></directory>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let request = staleness_request(
            RequestState::New,
            vec![source_target_action(
                "release",
                "devel:example",
                Some("foo"),
                Some("cccccccccccccccccccccccccccccccc"),
            )],
        );
        let staleness = client.request_staleness(&request);
        assert_eq!(staleness.verdict, RequestStalenessVerdict::Fresh);
        assert_eq!(http.get_calls().len(), 1);
    }

    #[test]
    fn staleness_stale_release_pin_when_files_differ() {
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/devel:example/foo",
                "<directory name=\"foo\" rev=\"43\" srcmd5=\"cccccccccccccccccccccccccccccccc\" vrev=\"2\"></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:example/foo?expand=1",
                "<directory name=\"foo\" rev=\"43\" srcmd5=\"cccccccccccccccccccccccccccccccc\" vrev=\"2\"><entry md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" mtime=\"1\" name=\"foo.spec\" size=\"1\" /></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:example/foo?expand=1&rev=42",
                "<directory name=\"foo\" rev=\"42\" srcmd5=\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\" vrev=\"1\"><entry md5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" mtime=\"1\" name=\"foo.spec\" size=\"1\" /></directory>",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let request = staleness_request(
            RequestState::New,
            vec![source_target_action(
                "release",
                "devel:example",
                Some("foo"),
                Some("42"),
            )],
        );
        let staleness = client.request_staleness(&request);
        assert_eq!(staleness.verdict, RequestStalenessVerdict::Stale);
        assert_eq!(staleness.actions[0].refile, None);
        assert_eq!(
            staleness.actions[0].reason.as_deref(),
            Some(
                "no refile path for a release action: decline it (`geectl request decline`) and file again (`geectl request file-release`)"
            )
        );
    }

    fn stale_source_http(source_project: &str, packages: &[&str]) -> FakeHttp {
        let mut http = FakeHttp::new();
        for package in packages {
            http = http
                .with_get(
                    &format!("https://api.opensuse.org/source/{source_project}/{package}"),
                    "<directory rev=\"43\" srcmd5=\"cccccccccccccccccccccccccccccccc\" vrev=\"2\"></directory>",
                )
                .with_get(
                    &format!(
                        "https://api.opensuse.org/source/{source_project}/{package}?expand=1"
                    ),
                    "<directory rev=\"43\" srcmd5=\"cccccccccccccccccccccccccccccccc\" vrev=\"2\"><entry md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" mtime=\"1\" name=\"foo.spec\" size=\"1\" /></directory>",
                )
                .with_get(
                    &format!(
                        "https://api.opensuse.org/source/{source_project}/{package}?expand=1&rev=42"
                    ),
                    "<directory rev=\"42\" srcmd5=\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\" vrev=\"1\"><entry md5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" mtime=\"1\" name=\"foo.spec\" size=\"1\" /></directory>",
                );
        }
        http
    }

    #[test]
    fn staleness_stale_maintenance_release_names_decline_and_file_again() {
        // A maintenance release has no refile: the server refuses a
        // second open release for the target, so the reason names
        // the decline-and-file-again path instead.
        let http = stale_source_http("openSUSE:Maintenance:1", &["foo"]);
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let request = staleness_request(
            RequestState::New,
            vec![source_target_action(
                "maintenance_release",
                "openSUSE:Maintenance:1",
                Some("foo"),
                Some("42"),
            )],
        );
        let staleness = client.request_staleness(&request);
        assert_eq!(staleness.verdict, RequestStalenessVerdict::Stale);
        assert_eq!(staleness.actions[0].refile, None);
        assert_eq!(
            staleness.actions[0].reason.as_deref(),
            Some(
                "no refile path for a maintenance_release action: decline it (`geectl request decline`) and file again (`geectl request file-maintenance-release`)"
            )
        );
    }

    #[test]
    fn staleness_stale_multi_package_incident_refile_names_every_package() {
        // One incident action per package: the refile command names
        // every package, since the refile validation refuses a
        // payload missing one of the old request's packages.
        let http = stale_source_http("home:alice", &["foo", "bar"]);
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let request = staleness_request(
            RequestState::New,
            vec![
                source_target_action(
                    "maintenance_incident",
                    "home:alice",
                    Some("foo"),
                    Some("42"),
                ),
                source_target_action(
                    "maintenance_incident",
                    "home:alice",
                    Some("bar"),
                    Some("42"),
                ),
            ],
        );
        let staleness = client.request_staleness(&request);
        assert_eq!(staleness.verdict, RequestStalenessVerdict::Stale);
        for action in &staleness.actions {
            assert_eq!(
                action.refile.as_deref(),
                Some(
                    "geectl request refile-maintenance-incident --source-project 'home:alice' --source-package 'foo' --source-package 'bar' --target-project 'openSUSE:Maintenance' --description MSG --supersede 42 --live"
                )
            );
            assert_eq!(action.reason, None);
        }
    }

    #[test]
    fn staleness_stale_incident_with_cleanup_refile_carries_with_cleanup() {
        // A cleanup incident keeps its branch deletion on refile:
        // the command carries --with-cleanup.
        let http = stale_source_http("home:alice", &["foo"]);
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let mut action = source_target_action(
            "maintenance_incident",
            "home:alice",
            Some("foo"),
            Some("42"),
        );
        if let RequestAction::MaintenanceIncident { sourceupdate, .. } = &mut action {
            *sourceupdate = Some(SourceUpdate::Cleanup);
        }
        let request = staleness_request(RequestState::New, vec![action]);
        let staleness = client.request_staleness(&request);
        assert_eq!(
            staleness.actions[0].refile.as_deref(),
            Some(
                "geectl request refile-maintenance-incident --source-project 'home:alice' --source-package 'foo' --target-project 'openSUSE:Maintenance' --description MSG --with-cleanup --supersede 42 --live"
            )
        );
    }

    #[test]
    fn staleness_stale_incident_beside_other_actions_has_no_refile_command() {
        // A refile supersedes the whole request: beside a delete
        // action it would drop that action, so no command is given.
        let http = stale_source_http("home:alice", &["foo"]);
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let request = staleness_request(
            RequestState::New,
            vec![
                source_target_action(
                    "maintenance_incident",
                    "home:alice",
                    Some("foo"),
                    Some("42"),
                ),
                RequestAction::Delete {
                    target_project: "deleteme".to_string(),
                    target_package: None,
                    target_repository: None,
                },
            ],
        );
        let staleness = client.request_staleness(&request);
        assert_eq!(staleness.actions[0].refile, None);
        assert_eq!(
            staleness.actions[0].reason.as_deref(),
            Some(
                "request carries other actions; `geectl request refile-maintenance-incident` supersedes the whole request and would drop them"
            )
        );
    }

    #[test]
    fn staleness_stale_incident_with_release_project_refile_carries_it() {
        // An incident naming its release project explicitly keeps
        // that destination on the suggested refile: the command
        // carries --release-project instead of leaving destination
        // selection to the server on a superseding filing.
        let http = stale_source_http("home:alice", &["foo"]);
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let request = parse_request(
            "<request creator=\"alice\" id=\"42\">\n  <action type=\"maintenance_incident\">\n    <source project=\"home:alice\" package=\"foo\" rev=\"42\" />\n    <target project=\"openSUSE:Maintenance\" releaseproject=\"openSUSE:Backports:SLE-15-SP7:Update\" />\n  </action>\n  <state name=\"new\" who=\"alice\" when=\"2026-12-23T00:00:00\" />\n</request>",
        )
        .expect("incident with a release project parses");
        let staleness = client.request_staleness(&request);
        assert_eq!(staleness.verdict, RequestStalenessVerdict::Stale);
        assert_eq!(
            staleness.actions[0].refile.as_deref(),
            Some(
                "geectl request refile-maintenance-incident --source-project 'home:alice' --source-package 'foo' --target-project 'openSUSE:Maintenance' --release-project 'openSUSE:Backports:SLE-15-SP7:Update' --description MSG --supersede 42 --live"
            )
        );
        assert_eq!(staleness.actions[0].reason, None);
    }

    #[test]
    fn staleness_stale_incident_mixed_release_projects_has_no_refile_command() {
        // One refile filing carries one --release-project choice:
        // incident actions that disagree — one explicit beside one
        // naming none, or two different explicit projects — get no
        // superseding command, since it would change a destination.
        for second in [
            "<target project=\"openSUSE:Maintenance\" />",
            "<target project=\"openSUSE:Maintenance\" releaseproject=\"openSUSE:Leap:15.6:Update\" />",
        ] {
            let http = stale_source_http("home:alice", &["foo", "bar"]);
            let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
            let xml = format!(
                "<request creator=\"alice\" id=\"42\">\n  <action type=\"maintenance_incident\">\n    <source project=\"home:alice\" package=\"foo\" rev=\"42\" />\n    <target project=\"openSUSE:Maintenance\" releaseproject=\"openSUSE:Backports:SLE-15-SP7:Update\" />\n  </action>\n  <action type=\"maintenance_incident\">\n    <source project=\"home:alice\" package=\"bar\" rev=\"42\" />\n    {second}\n  </action>\n  <state name=\"new\" who=\"alice\" when=\"2026-12-23T00:00:00\" />\n</request>"
            );
            let request = parse_request(&xml).expect("mixed incident parses");
            let staleness = client.request_staleness(&request);
            assert_eq!(staleness.verdict, RequestStalenessVerdict::Stale);
            for action in &staleness.actions {
                assert_eq!(action.refile, None);
                assert_eq!(
                    action.reason.as_deref(),
                    Some(
                        "maintenance incident actions name different release projects; one `geectl request refile-maintenance-incident` filing carries one --release-project choice"
                    )
                );
            }
        }
    }

    #[test]
    fn staleness_stale_incident_with_unreproducible_options_has_no_refile_command() {
        // One refile filing expresses only source cleanup
        // (--with-cleanup): an incident carrying sourceupdate
        // update/noupdate or makeoriginolder would lose that
        // option on a superseding refile, so no command is given.
        for (sourceupdate, makeoriginolder) in [
            (Some(SourceUpdate::Update), false),
            (Some(SourceUpdate::NoUpdate), false),
            (None, true),
        ] {
            let http = stale_source_http("home:alice", &["foo"]);
            let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
            let mut action = source_target_action(
                "maintenance_incident",
                "home:alice",
                Some("foo"),
                Some("42"),
            );
            if let RequestAction::MaintenanceIncident {
                sourceupdate: update,
                makeoriginolder: older,
                ..
            } = &mut action
            {
                *update = sourceupdate;
                *older = makeoriginolder;
            }
            let request = staleness_request(RequestState::New, vec![action]);
            let staleness = client.request_staleness(&request);
            assert_eq!(staleness.actions[0].refile, None);
            assert_eq!(
                staleness.actions[0].reason.as_deref(),
                Some(
                    "a maintenance incident action carries options one `geectl request refile-maintenance-incident` filing cannot reproduce: only source cleanup is expressible (--with-cleanup)"
                )
            );
        }
    }

    #[test]
    fn staleness_stale_submit_beside_other_actions_has_no_refile_command() {
        // The submit refile files one pair and supersedes the whole
        // request: beside another action it would drop that action.
        let http = stale_source_http("home:alice", &["foo"]);
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let request = staleness_request(
            RequestState::New,
            vec![
                submit_action(
                    "home:alice",
                    "foo",
                    Some("42"),
                    Some("devel:example"),
                    Some("foo"),
                ),
                RequestAction::Delete {
                    target_project: "deleteme".to_string(),
                    target_package: None,
                    target_repository: None,
                },
            ],
        );
        let staleness = client.request_staleness(&request);
        assert_eq!(staleness.actions[0].refile, None);
        assert_eq!(
            staleness.actions[0].reason.as_deref(),
            Some(
                "request carries other actions; `geectl request refile` supersedes the whole request with one submit pair and would drop them"
            )
        );
    }

    #[test]
    fn staleness_stale_submit_refile_cleanup_follows_options_not_spelling() {
        // Cleanup comes from the action's actual sourceupdate, not
        // the source project spelling: a branch project with
        // explicit update keeps its source (--without-cleanup),
        // and a plain home project with explicit cleanup deletes
        // it (no flag). No sourceupdate keeps the source too.
        for (source_project, sourceupdate, without_cleanup) in [
            (
                "home:alice:branches:devel:foo",
                Some(SourceUpdate::Update),
                true,
            ),
            ("home:alice", Some(SourceUpdate::Cleanup), false),
            ("home:alice:branches:devel:foo", None, true),
            (
                "home:alice:branches:devel:foo",
                Some(SourceUpdate::Cleanup),
                false,
            ),
        ] {
            let http = stale_source_http(source_project, &["foo"]);
            let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
            let mut action = submit_action(
                source_project,
                "foo",
                Some("42"),
                Some("devel:foo"),
                Some("foo"),
            );
            if let RequestAction::Submit {
                sourceupdate: update,
                ..
            } = &mut action
            {
                *update = sourceupdate;
            }
            let request = staleness_request(RequestState::New, vec![action]);
            let staleness = client.request_staleness(&request);
            let refile = staleness.actions[0]
                .refile
                .as_deref()
                .expect("stale submit carries a refile command");
            assert_eq!(
                refile.contains(" --without-cleanup"),
                without_cleanup,
                "{source_project} {sourceupdate:?}: {refile}"
            );
            assert_eq!(staleness.actions[0].reason, None);
        }
    }

    #[test]
    fn staleness_stale_submit_with_unreproducible_options_has_no_refile_command() {
        // One refile filing expresses only cleanup vs update
        // (--without-cleanup): noupdate, updatelink, or
        // makeoriginolder would be lost on a superseding refile,
        // so no command is given.
        for (sourceupdate, updatelink, makeoriginolder) in [
            (Some(SourceUpdate::NoUpdate), false, false),
            (None, true, false),
            (None, false, true),
        ] {
            let http = stale_source_http("home:alice", &["foo"]);
            let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
            let mut action = submit_action(
                "home:alice",
                "foo",
                Some("42"),
                Some("devel:example"),
                Some("foo"),
            );
            if let RequestAction::Submit {
                sourceupdate: update,
                updatelink: link,
                makeoriginolder: older,
                ..
            } = &mut action
            {
                *update = sourceupdate;
                *link = updatelink;
                *older = makeoriginolder;
            }
            let request = staleness_request(RequestState::New, vec![action]);
            let staleness = client.request_staleness(&request);
            assert_eq!(staleness.actions[0].refile, None);
            assert_eq!(
                staleness.actions[0].reason.as_deref(),
                Some(
                    "the submit action carries options one `geectl request refile` filing cannot reproduce: only source cleanup vs update is expressible (--without-cleanup)"
                )
            );
        }
    }

    #[test]
    fn staleness_stale_incident_with_target_package_has_no_refile_command() {
        // The incident refile payload names only a target project
        // (and release project): a package-qualified target would
        // lose its package on a superseding refile, so no command
        // is given.
        let http = stale_source_http("home:alice", &["foo"]);
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let request = parse_request(
            "<request creator=\"alice\" id=\"42\">\n  <action type=\"maintenance_incident\">\n    <source project=\"home:alice\" package=\"foo\" rev=\"42\" />\n    <target project=\"openSUSE:Maintenance\" package=\"foo\" />\n  </action>\n  <state name=\"new\" who=\"alice\" when=\"2026-12-23T00:00:00\" />\n</request>",
        )
        .expect("incident with a target package parses");
        let staleness = client.request_staleness(&request);
        assert_eq!(staleness.verdict, RequestStalenessVerdict::Stale);
        assert_eq!(staleness.actions[0].refile, None);
        assert_eq!(
            staleness.actions[0].reason.as_deref(),
            Some(
                "a maintenance incident action names a target package; `geectl request refile-maintenance-incident` cannot preserve it"
            )
        );
    }

    #[test]
    fn staleness_unknown_maintenance_pin_when_source_unreadable() {
        // A lookup failure on a maintenance pin is unknown, never
        // fresh and never not_checked.
        let http = FakeHttp::new().with_get_error(
            "https://api.opensuse.org/source/home:alice/foo",
            ErrorKind::NotFound,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let request = staleness_request(
            RequestState::New,
            vec![source_target_action(
                "maintenance_incident",
                "home:alice",
                Some("foo"),
                Some("42"),
            )],
        );
        let staleness = client.request_staleness(&request);
        assert_eq!(staleness.verdict, RequestStalenessVerdict::Unknown);
        assert_eq!(
            staleness.actions[0].reason.as_deref(),
            Some("source not readable: home:alice/foo")
        );
    }

    #[test]
    fn staleness_unpinned_maintenance_action_is_fresh_without_reads() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let request = staleness_request(
            RequestState::New,
            vec![source_target_action(
                "maintenance_release",
                "openSUSE:Maintenance:1",
                Some("foo"),
                None,
            )],
        );
        let staleness = client.request_staleness(&request);
        assert_eq!(staleness.verdict, RequestStalenessVerdict::Fresh);
        assert_eq!(staleness.actions[0].pinned_rev, None);
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn staleness_unknown_whole_project_pin_names_no_package() {
        // A pin on an action naming no package cannot be judged
        // against one source: unknown, never fresh, no read.
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let request = staleness_request(
            RequestState::New,
            vec![source_target_action(
                "maintenance_release",
                "openSUSE:Maintenance:1",
                None,
                Some("42"),
            )],
        );
        let staleness = client.request_staleness(&request);
        assert_eq!(staleness.verdict, RequestStalenessVerdict::Unknown);
        assert_eq!(staleness.actions.len(), 1);
        assert_eq!(staleness.actions[0].source_package, None);
        assert_eq!(
            staleness.actions[0].reason.as_deref(),
            Some("pinned revision names no source package")
        );
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn staleness_unpinned_whole_project_action_is_fresh_without_reads() {
        // No pin: the action tracks the project's latest sources,
        // like an unpinned submit tracks its source.
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let request = staleness_request(
            RequestState::New,
            vec![source_target_action("release", "devel:example", None, None)],
        );
        let staleness = client.request_staleness(&request);
        assert_eq!(staleness.verdict, RequestStalenessVerdict::Fresh);
        assert_eq!(staleness.actions.len(), 1);
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn staleness_overall_stale_when_maintenance_action_stale_beside_fresh_submit() {
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo",
                "<directory name=\"foo\" rev=\"42\" srcmd5=\"ffffffffffffffffffffffffffffffff\" vrev=\"1\"></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/bar",
                "<directory name=\"bar\" rev=\"43\" srcmd5=\"cccccccccccccccccccccccccccccccc\" vrev=\"2\"></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/bar?expand=1",
                "<directory name=\"bar\" rev=\"43\" srcmd5=\"cccccccccccccccccccccccccccccccc\" vrev=\"2\"><entry md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" mtime=\"1\" name=\"bar.spec\" size=\"1\" /></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/bar?expand=1&rev=42",
                "<directory name=\"bar\" rev=\"42\" srcmd5=\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\" vrev=\"1\"><entry md5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" mtime=\"1\" name=\"bar.spec\" size=\"1\" /></directory>",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let request = staleness_request(
            RequestState::New,
            vec![
                submit_action(
                    "home:alice",
                    "foo",
                    Some("42"),
                    Some("devel:example"),
                    Some("foo"),
                ),
                source_target_action(
                    "maintenance_incident",
                    "home:alice",
                    Some("bar"),
                    Some("42"),
                ),
            ],
        );
        let staleness = client.request_staleness(&request);
        assert_eq!(staleness.verdict, RequestStalenessVerdict::Stale);
        assert_eq!(staleness.actions.len(), 2);
        assert_eq!(staleness.actions[0].verdict, RequestStalenessVerdict::Fresh);
        assert_eq!(staleness.actions[1].verdict, RequestStalenessVerdict::Stale);
    }

    #[test]
    fn staleness_unpinned_action_is_fresh_without_reads() {
        // No pin: the request tracks the latest source.
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let request = staleness_request(
            RequestState::New,
            vec![submit_action(
                "home:alice",
                "foo",
                None,
                Some("devel:example"),
                Some("foo"),
            )],
        );
        let staleness = client.request_staleness(&request);
        assert_eq!(staleness.verdict, RequestStalenessVerdict::Fresh);
        assert_eq!(staleness.actions[0].pinned_rev, None);
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn staleness_overall_stale_when_one_action_stale() {
        // Two submit actions: one fresh, one stale — the request
        // is stale.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo",
                "<directory name=\"foo\" rev=\"42\" srcmd5=\"ffffffffffffffffffffffffffffffff\" vrev=\"1\"></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/bar",
                "<directory name=\"bar\" rev=\"43\" srcmd5=\"cccccccccccccccccccccccccccccccc\" vrev=\"2\"></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/bar?expand=1",
                "<directory name=\"bar\" rev=\"43\" srcmd5=\"cccccccccccccccccccccccccccccccc\" vrev=\"2\"><entry md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" mtime=\"1\" name=\"bar.spec\" size=\"1\" /></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/bar?expand=1&rev=42",
                "<directory name=\"bar\" rev=\"42\" srcmd5=\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\" vrev=\"1\"><entry md5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" mtime=\"1\" name=\"bar.spec\" size=\"1\" /></directory>",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let request = staleness_request(
            RequestState::Review,
            vec![
                submit_action(
                    "home:alice",
                    "foo",
                    Some("42"),
                    Some("devel:example"),
                    Some("foo"),
                ),
                submit_action(
                    "home:alice",
                    "bar",
                    Some("42"),
                    Some("devel:example"),
                    Some("bar"),
                ),
            ],
        );
        let staleness = client.request_staleness(&request);
        assert_eq!(staleness.verdict, RequestStalenessVerdict::Stale);
        assert_eq!(staleness.actions[0].verdict, RequestStalenessVerdict::Fresh);
        assert_eq!(staleness.actions[1].verdict, RequestStalenessVerdict::Stale);
        assert_eq!(http.get_calls().len(), 4);
    }

    #[test]
    fn staleness_stale_without_refile_for_non_home_source() {
        // A stale source outside home: has no refile path: a refile
        // would also forward other people's commits there.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/devel:tools/foo",
                "<directory name=\"foo\" rev=\"43\" srcmd5=\"cccccccccccccccccccccccccccccccc\" vrev=\"2\"></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:tools/foo?expand=1",
                "<directory name=\"foo\" rev=\"43\" srcmd5=\"cccccccccccccccccccccccccccccccc\" vrev=\"2\"><entry md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" mtime=\"1\" name=\"foo.spec\" size=\"1\" /></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:tools/foo?expand=1&rev=42",
                "<directory name=\"foo\" rev=\"42\" srcmd5=\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\" vrev=\"1\"><entry md5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" mtime=\"1\" name=\"foo.spec\" size=\"1\" /></directory>",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let request = staleness_request(
            RequestState::New,
            vec![submit_action(
                "devel:tools",
                "foo",
                Some("42"),
                Some("devel:example"),
                Some("foo"),
            )],
        );
        let staleness = client.request_staleness(&request);
        assert_eq!(staleness.verdict, RequestStalenessVerdict::Stale);
        assert_eq!(staleness.actions[0].refile, None);
        assert_eq!(
            staleness.actions[0].reason.as_deref(),
            Some(
                "source is not a home: branch; a refile would also forward other people's commits there"
            )
        );
    }

    #[test]
    fn staleness_stale_without_refile_for_factory_target() {
        // A stale source targeting Factory has no refile path:
        // filing there needs the source to be the recorded devel.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo",
                "<directory name=\"foo\" rev=\"43\" srcmd5=\"cccccccccccccccccccccccccccccccc\" vrev=\"2\"></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo?expand=1",
                "<directory name=\"foo\" rev=\"43\" srcmd5=\"cccccccccccccccccccccccccccccccc\" vrev=\"2\"><entry md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" mtime=\"1\" name=\"foo.spec\" size=\"1\" /></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo?expand=1&rev=42",
                "<directory name=\"foo\" rev=\"42\" srcmd5=\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\" vrev=\"1\"><entry md5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" mtime=\"1\" name=\"foo.spec\" size=\"1\" /></directory>",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let request = staleness_request(
            RequestState::New,
            vec![submit_action(
                "home:alice",
                "foo",
                Some("42"),
                Some("openSUSE:Factory"),
                Some("foo"),
            )],
        );
        let staleness = client.request_staleness(&request);
        assert_eq!(staleness.verdict, RequestStalenessVerdict::Stale);
        assert_eq!(staleness.actions[0].refile, None);
        assert_eq!(
            staleness.actions[0].reason.as_deref(),
            Some(
                "the refile has no path: filing to openSUSE:Factory needs the source to be the recorded devel project and package"
            )
        );
    }

    #[test]
    fn staleness_fresh_when_pinned_is_link_expanded_md5() {
        // A link pins its expanded srcmd5: the pin is the current
        // linkinfo xsrcmd5, so the action is fresh in one call.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:alice/foo",
            "<directory name=\"foo\" rev=\"43\" srcmd5=\"cccccccccccccccccccccccccccccccc\" vrev=\"2\"><linkinfo project=\"devel:example\" package=\"foo\" srcmd5=\"dddddddddddddddddddddddddddddddd\" baserev=\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\" xsrcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" /></directory>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let request = staleness_request(
            RequestState::New,
            vec![submit_action(
                "home:alice",
                "foo",
                Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
                Some("devel:example"),
                Some("foo"),
            )],
        );
        let staleness = client.request_staleness(&request);
        assert_eq!(staleness.verdict, RequestStalenessVerdict::Fresh);
        assert_eq!(http.get_calls().len(), 1);
    }

    #[test]
    fn staleness_fresh_when_pinned_is_service_expanded_md5() {
        // A server-side _service pins its result's srcmd5: the pin
        // is the current serviceinfo lsrcmd5, so the action is
        // fresh in one call.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:alice/foo",
            "<directory name=\"foo\" rev=\"43\" srcmd5=\"cccccccccccccccccccccccccccccccc\" vrev=\"2\"><serviceinfo code=\"succeeded\" xsrcmd5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" lsrcmd5=\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\" /></directory>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let request = staleness_request(
            RequestState::New,
            vec![submit_action(
                "home:alice",
                "foo",
                Some("eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"),
                Some("devel:example"),
                Some("foo"),
            )],
        );
        let staleness = client.request_staleness(&request);
        assert_eq!(staleness.verdict, RequestStalenessVerdict::Fresh);
        assert_eq!(http.get_calls().len(), 1);
    }

    #[test]
    fn staleness_unknown_when_source_lookup_fails() {
        // A non-404 failure on the source is unknown, never fresh.
        let http = FakeHttp::new().with_get_error(
            "https://api.opensuse.org/source/home:alice/foo",
            ErrorKind::ServerError,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let request = staleness_request(
            RequestState::New,
            vec![submit_action(
                "home:alice",
                "foo",
                Some("42"),
                Some("devel:example"),
                Some("foo"),
            )],
        );
        let staleness = client.request_staleness(&request);
        assert_eq!(staleness.verdict, RequestStalenessVerdict::Unknown);
        assert_eq!(
            staleness.actions[0].reason.as_deref(),
            Some("source lookup failed")
        );
    }

    #[test]
    fn staleness_unknown_when_head_listing_fails() {
        // The current revision moved on, but the head listing
        // cannot be read: unknown, not stale.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo",
                "<directory name=\"foo\" rev=\"43\" srcmd5=\"cccccccccccccccccccccccccccccccc\" vrev=\"2\"></directory>",
            )
            .with_get_error(
                "https://api.opensuse.org/source/home:alice/foo?expand=1",
                ErrorKind::ServerError,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let request = staleness_request(
            RequestState::New,
            vec![submit_action(
                "home:alice",
                "foo",
                Some("42"),
                Some("devel:example"),
                Some("foo"),
            )],
        );
        let staleness = client.request_staleness(&request);
        assert_eq!(staleness.verdict, RequestStalenessVerdict::Unknown);
        assert_eq!(
            staleness.actions[0].reason.as_deref(),
            Some("source lookup failed")
        );
    }

    #[test]
    fn staleness_unknown_when_head_listing_gone_with_credentials() {
        // The head listing 404s after the initial read succeeded:
        // the source vanished between the reads, so the reason
        // probes the authenticated meta — a 404 there means the
        // source is really gone.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo",
                "<directory name=\"foo\" rev=\"43\" srcmd5=\"cccccccccccccccccccccccccccccccc\" vrev=\"2\"></directory>",
            )
            .with_get_error(
                "https://api.opensuse.org/source/home:alice/foo?expand=1",
                ErrorKind::NotFound,
            )
            .with_get_error(
                "https://api.opensuse.org/source/home:alice/foo/_meta",
                ErrorKind::NotFound,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let request = staleness_request(
            RequestState::New,
            vec![submit_action(
                "home:alice",
                "foo",
                Some("42"),
                Some("devel:example"),
                Some("foo"),
            )],
        );
        let staleness = client.request_staleness(&request);
        assert_eq!(staleness.verdict, RequestStalenessVerdict::Unknown);
        assert_eq!(
            staleness.actions[0].reason.as_deref(),
            Some("source gone: home:alice/foo")
        );
        assert_eq!(
            http.get_calls(),
            vec![
                (
                    "https://api.opensuse.org/source/home:alice/foo".to_string(),
                    true
                ),
                (
                    "https://api.opensuse.org/source/home:alice/foo?expand=1".to_string(),
                    true
                ),
                (
                    "https://api.opensuse.org/source/home:alice/foo/_meta".to_string(),
                    true
                ),
            ]
        );
    }

    #[test]
    fn staleness_unknown_when_head_listing_hidden_with_credentials() {
        // The head listing 404s but the authenticated meta answers:
        // the source exists and is merely hidden from the public
        // route, so the reason says not readable rather than gone.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo",
                "<directory name=\"foo\" rev=\"43\" srcmd5=\"cccccccccccccccccccccccccccccccc\" vrev=\"2\"></directory>",
            )
            .with_get_error(
                "https://api.opensuse.org/source/home:alice/foo?expand=1",
                ErrorKind::NotFound,
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo/_meta",
                "<package name=\"foo\" project=\"home:alice\"></package>",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let request = staleness_request(
            RequestState::New,
            vec![submit_action(
                "home:alice",
                "foo",
                Some("42"),
                Some("devel:example"),
                Some("foo"),
            )],
        );
        let staleness = client.request_staleness(&request);
        assert_eq!(staleness.verdict, RequestStalenessVerdict::Unknown);
        assert_eq!(
            staleness.actions[0].reason.as_deref(),
            Some("source not readable: home:alice/foo")
        );
        assert_eq!(http.get_calls().len(), 3);
    }

    #[test]
    fn staleness_unknown_when_head_listing_gone() {
        // The head listing 404s and the deciding meta read
        // fails: the reason says only that the source is not
        // readable, never that it is gone.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo",
                "<directory name=\"foo\" rev=\"43\" srcmd5=\"cccccccccccccccccccccccccccccccc\" vrev=\"2\"></directory>",
            )
            .with_get_error(
                "https://api.opensuse.org/source/home:alice/foo?expand=1",
                ErrorKind::NotFound,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let request = staleness_request(
            RequestState::New,
            vec![submit_action(
                "home:alice",
                "foo",
                Some("42"),
                Some("devel:example"),
                Some("foo"),
            )],
        );
        let staleness = client.request_staleness(&request);
        assert_eq!(staleness.verdict, RequestStalenessVerdict::Unknown);
        assert_eq!(
            staleness.actions[0].reason.as_deref(),
            Some("source not readable: home:alice/foo")
        );
        assert_eq!(http.get_calls().len(), 3);
    }

    #[test]
    fn staleness_unknown_when_pin_is_garbage() {
        // A pin that is neither a revision number, an md5, nor a
        // SHA is not an OBS revision: unknown, in one call.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:alice/foo",
            "<directory name=\"foo\" rev=\"43\" srcmd5=\"cccccccccccccccccccccccccccccccc\" vrev=\"2\"></directory>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let request = staleness_request(
            RequestState::New,
            vec![submit_action(
                "home:alice",
                "foo",
                Some("abc"),
                Some("devel:example"),
                Some("foo"),
            )],
        );
        let staleness = client.request_staleness(&request);
        assert_eq!(staleness.verdict, RequestStalenessVerdict::Unknown);
        assert_eq!(
            staleness.actions[0].reason.as_deref(),
            Some("pinned revision is not an OBS revision")
        );
        assert_eq!(http.get_calls().len(), 1);
    }

    #[test]
    fn staleness_overall_unknown_when_one_action_unknown() {
        // Two submit actions: one fresh, one unknown — the request
        // is unknown, not fresh and not stale.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo",
                "<directory name=\"foo\" rev=\"42\" srcmd5=\"ffffffffffffffffffffffffffffffff\" vrev=\"1\"></directory>",
            )
            .with_get_error(
                "https://api.opensuse.org/source/home:alice/bar",
                ErrorKind::NotFound,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let request = staleness_request(
            RequestState::Review,
            vec![
                submit_action(
                    "home:alice",
                    "foo",
                    Some("42"),
                    Some("devel:example"),
                    Some("foo"),
                ),
                submit_action(
                    "home:alice",
                    "bar",
                    Some("42"),
                    Some("devel:example"),
                    Some("bar"),
                ),
            ],
        );
        let staleness = client.request_staleness(&request);
        assert_eq!(staleness.verdict, RequestStalenessVerdict::Unknown);
        assert_eq!(staleness.actions[0].verdict, RequestStalenessVerdict::Fresh);
        assert_eq!(
            staleness.actions[1].verdict,
            RequestStalenessVerdict::Unknown
        );
        assert_eq!(http.get_calls().len(), 3);
    }

    #[test]
    fn staleness_overall_stale_when_one_action_stale_and_one_unknown() {
        // Stale beats unknown: one stale action makes the request
        // stale even when another cannot be checked.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo",
                "<directory name=\"foo\" rev=\"43\" srcmd5=\"cccccccccccccccccccccccccccccccc\" vrev=\"2\"></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo?expand=1",
                "<directory name=\"foo\" rev=\"43\" srcmd5=\"cccccccccccccccccccccccccccccccc\" vrev=\"2\"><entry md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" mtime=\"1\" name=\"foo.spec\" size=\"1\" /></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo?expand=1&rev=42",
                "<directory name=\"foo\" rev=\"42\" srcmd5=\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\" vrev=\"1\"><entry md5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" mtime=\"1\" name=\"foo.spec\" size=\"1\" /></directory>",
            )
            .with_get_error(
                "https://api.opensuse.org/source/home:alice/bar",
                ErrorKind::NotFound,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let request = staleness_request(
            RequestState::Review,
            vec![
                submit_action(
                    "home:alice",
                    "foo",
                    Some("42"),
                    Some("devel:example"),
                    Some("foo"),
                ),
                submit_action(
                    "home:alice",
                    "bar",
                    Some("42"),
                    Some("devel:example"),
                    Some("bar"),
                ),
            ],
        );
        let staleness = client.request_staleness(&request);
        assert_eq!(staleness.verdict, RequestStalenessVerdict::Stale);
        assert_eq!(staleness.actions[0].verdict, RequestStalenessVerdict::Stale);
        assert_eq!(
            staleness.actions[1].verdict,
            RequestStalenessVerdict::Unknown
        );
        assert_eq!(http.get_calls().len(), 5);
    }

    #[test]
    fn staleness_not_checked_for_declined_request() {
        // A declined request is closed: nothing is checked and no
        // read is made.
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let request = staleness_request(
            RequestState::Declined,
            vec![submit_action(
                "home:alice",
                "foo",
                Some("42"),
                Some("devel:example"),
                Some("foo"),
            )],
        );
        let staleness = client.request_staleness(&request);
        assert_eq!(staleness.verdict, RequestStalenessVerdict::NotChecked);
        assert_eq!(staleness.reason.as_deref(), Some("request is declined"));
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn staleness_stale_refile_keeps_plain_home_source() {
        // A stale source in a plain home:<user> project is not a
        // branch: the refile keeps it on accept.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo",
                "<directory name=\"foo\" rev=\"43\" srcmd5=\"cccccccccccccccccccccccccccccccc\" vrev=\"2\"></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo?expand=1",
                "<directory name=\"foo\" rev=\"43\" srcmd5=\"cccccccccccccccccccccccccccccccc\" vrev=\"2\"><entry md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" mtime=\"1\" name=\"foo.spec\" size=\"1\" /><entry md5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" mtime=\"1\" name=\"foo.tar.gz\" size=\"1\" /></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo?expand=1&rev=42",
                "<directory name=\"foo\" rev=\"42\" srcmd5=\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\" vrev=\"1\"><entry md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" mtime=\"1\" name=\"foo.spec\" size=\"1\" /><entry md5=\"cccccccccccccccccccccccccccccccc\" mtime=\"1\" name=\"foo.tar.gz\" size=\"1\" /></directory>",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let request = staleness_request(
            RequestState::New,
            vec![submit_action(
                "home:alice",
                "foo",
                Some("42"),
                Some("devel:example"),
                Some("foo"),
            )],
        );
        let staleness = client.request_staleness(&request);
        assert_eq!(staleness.verdict, RequestStalenessVerdict::Stale);
        assert_eq!(
            staleness.actions[0].refile.as_deref(),
            Some(
                "geectl request refile --source-project 'home:alice' --source-package 'foo' --target-project 'devel:example' --target-package 'foo' --description MSG --changes-entry MSG --supersede 42 --without-cleanup --live"
            )
        );
    }

    #[test]
    fn staleness_stale_refile_cleans_up_branch_subproject() {
        // A stale branch-subproject submit carrying explicit
        // cleanup: the refile cleans it up on accept (no
        // --without-cleanup).
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice:branches:foo/foo",
                "<directory name=\"foo\" rev=\"43\" srcmd5=\"cccccccccccccccccccccccccccccccc\" vrev=\"2\"></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice:branches:foo/foo?expand=1",
                "<directory name=\"foo\" rev=\"43\" srcmd5=\"cccccccccccccccccccccccccccccccc\" vrev=\"2\"><entry md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" mtime=\"1\" name=\"foo.spec\" size=\"1\" /><entry md5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" mtime=\"1\" name=\"foo.tar.gz\" size=\"1\" /></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice:branches:foo/foo?expand=1&rev=42",
                "<directory name=\"foo\" rev=\"42\" srcmd5=\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\" vrev=\"1\"><entry md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" mtime=\"1\" name=\"foo.spec\" size=\"1\" /><entry md5=\"cccccccccccccccccccccccccccccccc\" mtime=\"1\" name=\"foo.tar.gz\" size=\"1\" /></directory>",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let mut action = submit_action(
            "home:alice:branches:foo",
            "foo",
            Some("42"),
            Some("devel:example"),
            Some("foo"),
        );
        if let RequestAction::Submit { sourceupdate, .. } = &mut action {
            *sourceupdate = Some(SourceUpdate::Cleanup);
        }
        let request = staleness_request(RequestState::New, vec![action]);
        let staleness = client.request_staleness(&request);
        assert_eq!(staleness.verdict, RequestStalenessVerdict::Stale);
        assert_eq!(
            staleness.actions[0].refile.as_deref(),
            Some(
                "geectl request refile --source-project 'home:alice:branches:foo' --source-package 'foo' --target-project 'devel:example' --target-package 'foo' --description MSG --changes-entry MSG --supersede 42 --live"
            )
        );
    }

    #[test]
    fn staleness_stale_refile_uses_source_package_when_target_package_missing() {
        // A submit action that names no target package submits to
        // the package of the same name: the refile names it.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo",
                "<directory name=\"foo\" rev=\"43\" srcmd5=\"cccccccccccccccccccccccccccccccc\" vrev=\"2\"></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo?expand=1",
                "<directory name=\"foo\" rev=\"43\" srcmd5=\"cccccccccccccccccccccccccccccccc\" vrev=\"2\"><entry md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" mtime=\"1\" name=\"foo.spec\" size=\"1\" /><entry md5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" mtime=\"1\" name=\"foo.tar.gz\" size=\"1\" /></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo?expand=1&rev=42",
                "<directory name=\"foo\" rev=\"42\" srcmd5=\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\" vrev=\"1\"><entry md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" mtime=\"1\" name=\"foo.spec\" size=\"1\" /><entry md5=\"cccccccccccccccccccccccccccccccc\" mtime=\"1\" name=\"foo.tar.gz\" size=\"1\" /></directory>",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let request = staleness_request(
            RequestState::New,
            vec![submit_action(
                "home:alice",
                "foo",
                Some("42"),
                Some("devel:example"),
                None,
            )],
        );
        let staleness = client.request_staleness(&request);
        assert_eq!(staleness.verdict, RequestStalenessVerdict::Stale);
        assert_eq!(
            staleness.actions[0].refile.as_deref(),
            Some(
                "geectl request refile --source-project 'home:alice' --source-package 'foo' --target-project 'devel:example' --target-package 'foo' --description MSG --changes-entry MSG --supersede 42 --without-cleanup --live"
            )
        );
    }

    #[test]
    fn staleness_stale_without_refile_when_target_project_missing() {
        // A submit action that names no target project has no
        // refile path, and the reason names the missing piece.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo",
                "<directory name=\"foo\" rev=\"43\" srcmd5=\"cccccccccccccccccccccccccccccccc\" vrev=\"2\"></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo?expand=1",
                "<directory name=\"foo\" rev=\"43\" srcmd5=\"cccccccccccccccccccccccccccccccc\" vrev=\"2\"><entry md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" mtime=\"1\" name=\"foo.spec\" size=\"1\" /><entry md5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" mtime=\"1\" name=\"foo.tar.gz\" size=\"1\" /></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo?expand=1&rev=42",
                "<directory name=\"foo\" rev=\"42\" srcmd5=\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\" vrev=\"1\"><entry md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" mtime=\"1\" name=\"foo.spec\" size=\"1\" /><entry md5=\"cccccccccccccccccccccccccccccccc\" mtime=\"1\" name=\"foo.tar.gz\" size=\"1\" /></directory>",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let request = staleness_request(
            RequestState::New,
            vec![submit_action(
                "home:alice",
                "foo",
                Some("42"),
                None,
                Some("foo"),
            )],
        );
        let staleness = client.request_staleness(&request);
        assert_eq!(staleness.verdict, RequestStalenessVerdict::Stale);
        assert_eq!(staleness.actions[0].refile, None);
        assert_eq!(
            staleness.actions[0].reason.as_deref(),
            Some("the submit action names no target project")
        );
    }

    #[test]
    fn request_state_names_round_trip() {
        for (name, state) in [
            ("new", RequestState::New),
            ("review", RequestState::Review),
            ("accepted", RequestState::Accepted),
            ("declined", RequestState::Declined),
            ("revoked", RequestState::Revoked),
            ("superseded", RequestState::Superseded),
            ("deleted", RequestState::Deleted),
        ] {
            assert_eq!(state.as_str(), name);
            assert_eq!(RequestState::parse(name), Some(state));
        }
        assert_eq!(RequestState::parse("exploded"), None);
    }

    #[test]
    fn request_state_open_and_final_partition() {
        // The open rule lives on the enum: new and review are open,
        // the four closed states are final, and declined is neither
        // — decided, but still superseded rather than skipped.
        for state in [
            RequestState::New,
            RequestState::Review,
            RequestState::Accepted,
            RequestState::Declined,
            RequestState::Revoked,
            RequestState::Superseded,
            RequestState::Deleted,
        ] {
            assert_eq!(
                state.is_open(),
                matches!(state, RequestState::New | RequestState::Review)
            );
            assert_eq!(
                state.is_final(),
                matches!(
                    state,
                    RequestState::Superseded
                        | RequestState::Accepted
                        | RequestState::Revoked
                        | RequestState::Deleted
                )
            );
        }
        assert_eq!(
            RequestState::OPEN_STATES,
            &[RequestState::New, RequestState::Review]
        );
        assert_eq!(
            RequestState::states_xpath(RequestState::OPEN_STATES),
            "(state/@name='new' or state/@name='review')"
        );
        assert_eq!(
            RequestState::states_xpath(&RequestState::open_or_declined_states()),
            "(state/@name='new' or state/@name='review' or state/@name='declined')"
        );
    }

    #[test]
    fn request_priority_names_round_trip() {
        for (name, priority) in [
            ("low", RequestPriority::Low),
            ("moderate", RequestPriority::Moderate),
            ("important", RequestPriority::Important),
            ("critical", RequestPriority::Critical),
        ] {
            assert_eq!(priority.as_str(), name);
            assert_eq!(RequestPriority::parse(name), Some(priority));
        }
        assert_eq!(RequestPriority::parse("urgent"), None);
    }

    #[test]
    fn request_createsr_serialises_a_submit_action() {
        let action = RequestAction::Submit {
            source_project: "foo".to_string(),
            source_package: "bar".to_string(),
            source_rev: Some("42".to_string()),
            target_project: Some("foobar".to_string()),
            target_package: Some("bar".to_string()),
            sourceupdate: None,
            updatelink: false,
            makeoriginolder: false,
            acceptinfo: None,
        };
        assert_eq!(action.type_name(), "submit");
        let request = request_with_action(action);
        assert_eq!(
            request.to_xml(),
            "<request creator=\"creator\" id=\"42\">\n  <action type=\"submit\">\n    <source project=\"foo\" package=\"bar\" rev=\"42\" />\n    <target project=\"foobar\" package=\"bar\" />\n  </action>\n  <state name=\"new\" who=\"creator\" when=\"2010-12-13T13:02:03\" />\n</request>"
        );
        // The serialised form parses back to the same request.
        assert_eq!(parse_request(&request.to_xml()), Some(request));
    }

    #[test]
    fn request_createsr_with_option_serialises_options() {
        let action = RequestAction::Submit {
            source_project: "foo".to_string(),
            source_package: "bar".to_string(),
            source_rev: None,
            target_project: Some("foobar".to_string()),
            target_package: Some("bar".to_string()),
            sourceupdate: Some(SourceUpdate::Cleanup),
            updatelink: true,
            makeoriginolder: false,
            acceptinfo: None,
        };
        let request = request_with_action(action);
        assert_eq!(
            request.to_xml(),
            "<request creator=\"creator\" id=\"42\">\n  <action type=\"submit\">\n    <source project=\"foo\" package=\"bar\" />\n    <target project=\"foobar\" package=\"bar\" />\n    <options>\n      <sourceupdate>cleanup</sourceupdate>\n      <updatelink>true</updatelink>\n    </options>\n  </action>\n  <state name=\"new\" who=\"creator\" when=\"2010-12-13T13:02:03\" />\n</request>"
        );
        assert_eq!(parse_request(&request.to_xml()), Some(request));
    }

    #[test]
    fn request_createsr_missing_tgt_package_serialises_project_only() {
        let action = RequestAction::Submit {
            source_project: "foo".to_string(),
            source_package: "bar".to_string(),
            source_rev: None,
            target_project: Some("foobar".to_string()),
            target_package: None,
            sourceupdate: None,
            updatelink: false,
            makeoriginolder: false,
            acceptinfo: None,
        };
        let request = request_with_action(action);
        assert!(request.to_xml().contains("<target project=\"foobar\" />"));
        assert_eq!(parse_request(&request.to_xml()), Some(request));
    }

    #[test]
    fn request_create_add_role_person_serialises() {
        let action = RequestAction::AddRole {
            target_project: "foo".to_string(),
            target_package: Some("bar".to_string()),
            person: Some(("user".to_string(), "reader".to_string())),
            group: None,
        };
        let request = request_with_action(action);
        assert_eq!(
            request.to_xml(),
            "<request creator=\"creator\" id=\"42\">\n  <action type=\"add_role\">\n    <target project=\"foo\" package=\"bar\" />\n    <person name=\"user\" role=\"reader\" />\n  </action>\n  <state name=\"new\" who=\"creator\" when=\"2010-12-13T13:02:03\" />\n</request>"
        );
        assert_eq!(parse_request(&request.to_xml()), Some(request));
    }

    #[test]
    fn request_create_add_role_group_serialises() {
        let action = RequestAction::AddRole {
            target_project: "foo".to_string(),
            target_package: Some("bar".to_string()),
            person: None,
            group: Some(("group".to_string(), "reviewer".to_string())),
        };
        let request = request_with_action(action);
        assert!(
            request
                .to_xml()
                .contains("<group name=\"group\" role=\"reviewer\" />")
        );
        assert_eq!(parse_request(&request.to_xml()), Some(request));
    }

    #[test]
    fn request_create_add_role_person_group_serialises_both() {
        let action = RequestAction::AddRole {
            target_project: "foo".to_string(),
            target_package: Some("bar".to_string()),
            person: Some(("user".to_string(), "reader".to_string())),
            group: Some(("group".to_string(), "reviewer".to_string())),
        };
        let request = request_with_action(action);
        let xml = request.to_xml();
        assert!(xml.contains("<person name=\"user\" role=\"reader\" />"));
        assert!(xml.contains("<group name=\"group\" role=\"reviewer\" />"));
        assert_eq!(parse_request(&xml), Some(request));
    }

    #[test]
    fn request_create_set_bugowner_project_serialises() {
        let action = RequestAction::SetBugowner {
            target_project: "foobar".to_string(),
            target_package: None,
            person_name: Some("buguser".to_string()),
            group_name: None,
        };
        let request = request_with_action(action);
        assert_eq!(
            request.to_xml(),
            "<request creator=\"creator\" id=\"42\">\n  <action type=\"set_bugowner\">\n    <target project=\"foobar\" />\n    <person name=\"buguser\" />\n  </action>\n  <state name=\"new\" who=\"creator\" when=\"2010-12-13T13:02:03\" />\n</request>"
        );
        assert_eq!(parse_request(&request.to_xml()), Some(request));
    }

    #[test]
    fn request_create_set_bugowner_package_serialises() {
        let action = RequestAction::SetBugowner {
            target_project: "foobar".to_string(),
            target_package: Some("baz".to_string()),
            person_name: Some("buguser".to_string()),
            group_name: None,
        };
        let request = request_with_action(action);
        assert!(
            request
                .to_xml()
                .contains("<target project=\"foobar\" package=\"baz\" />")
        );
        assert_eq!(parse_request(&request.to_xml()), Some(request));
    }

    #[test]
    fn request_create_delete_project_serialises() {
        let action = RequestAction::Delete {
            target_project: "foo".to_string(),
            target_package: None,
            target_repository: None,
        };
        let request = request_with_action(action);
        assert!(request.to_xml().contains("<target project=\"foo\" />"));
        assert_eq!(parse_request(&request.to_xml()), Some(request));
    }

    #[test]
    fn request_create_delete_package_serialises() {
        let action = RequestAction::Delete {
            target_project: "foo".to_string(),
            target_package: Some("deleteme".to_string()),
            target_repository: None,
        };
        let request = request_with_action(action);
        assert!(
            request
                .to_xml()
                .contains("<target project=\"foo\" package=\"deleteme\" />")
        );
        assert_eq!(parse_request(&request.to_xml()), Some(request));
    }

    #[test]
    fn request_create_change_devel_serialises() {
        let action = RequestAction::ChangeDevel {
            source_project: "foo".to_string(),
            source_package: "bar".to_string(),
            target_project: "devprj".to_string(),
            target_package: "devpkg".to_string(),
        };
        let request = request_with_action(action);
        assert_eq!(
            request.to_xml(),
            "<request creator=\"creator\" id=\"42\">\n  <action type=\"change_devel\">\n    <source project=\"foo\" package=\"bar\" />\n    <target project=\"devprj\" package=\"devpkg\" />\n  </action>\n  <state name=\"new\" who=\"creator\" when=\"2010-12-13T13:02:03\" />\n</request>"
        );
        assert_eq!(parse_request(&request.to_xml()), Some(request));
    }

    #[test]
    fn request_action_from_xml_add_role_parses_and_round_trips() {
        let xml = request_document_with_action(
            "<action type=\"add_role\">\n  <target package=\"bar\" project=\"foo\" />\n  <person name=\"user\" role=\"reader\" />\n  <group name=\"group\" role=\"reviewer\" />\n</action>",
        );
        let request = parse_request(&xml).expect("add_role parses");
        assert_eq!(
            request.actions[0],
            RequestAction::AddRole {
                target_project: "foo".to_string(),
                target_package: Some("bar".to_string()),
                person: Some(("user".to_string(), "reader".to_string())),
                group: Some(("group".to_string(), "reviewer".to_string())),
            }
        );
        assert_eq!(parse_request(&request.to_xml()), Some(request));
    }

    #[test]
    fn request_action_from_xml_submit_with_options_parses_and_round_trips() {
        let xml = request_document_with_action(
            "<action type=\"submit\">\n  <source package=\"bar\" project=\"foo\" />\n  <target package=\"bar\" project=\"foobar\" />\n  <options>\n    <sourceupdate>cleanup</sourceupdate>\n    <updatelink>1</updatelink>\n  </options>\n</action>",
        );
        let request = parse_request(&xml).expect("submit with options parses");
        assert_eq!(
            request.actions[0],
            RequestAction::Submit {
                source_project: "foo".to_string(),
                source_package: "bar".to_string(),
                source_rev: None,
                target_project: Some("foobar".to_string()),
                target_package: Some("bar".to_string()),
                sourceupdate: Some(SourceUpdate::Cleanup),
                updatelink: true,
                makeoriginolder: false,
                acceptinfo: None,
            }
        );
        assert_eq!(parse_request(&request.to_xml()), Some(request));
    }

    #[test]
    fn request_action_from_xml_maintenance_incident_with_options_parses_and_round_trips() {
        // A maintenance incident filed with cleanup carries
        // `<options>` on the action; a search result holding such a
        // request parses with the options in it.
        let xml = request_document_with_action(
            "<action type=\"maintenance_incident\">\n  <source package=\"foo\" project=\"home:alice:branches:openSUSE:Maintenance\" rev=\"abc123\" />\n  <target project=\"openSUSE:Maintenance\" releaseproject=\"openSUSE:Backports:SLE-15-SP7:Update\" />\n  <options>\n    <sourceupdate>cleanup</sourceupdate>\n  </options>\n</action>",
        );
        let request = parse_request(&xml).expect("incident with options parses");
        assert_eq!(
            request.actions[0],
            RequestAction::MaintenanceIncident {
                source_project: "home:alice:branches:openSUSE:Maintenance".to_string(),
                source_package: Some("foo".to_string()),
                source_rev: Some("abc123".to_string()),
                target_project: "openSUSE:Maintenance".to_string(),
                target_package: None,
                target_repository: None,
                target_release_project: Some("openSUSE:Backports:SLE-15-SP7:Update".to_string(),),
                sourceupdate: Some(SourceUpdate::Cleanup),
                makeoriginolder: false,
                acceptinfo: None,
            }
        );
        assert_eq!(parse_request(&request.to_xml()), Some(request));
    }

    #[test]
    fn request_incident_release_project_survives_parse_and_round_trip() {
        // The target's releaseproject is part of the incident's
        // destination: parsing preserves it and serialising writes
        // it back, instead of dropping it on either leg.
        let xml = request_document_with_action(
            "<action type=\"maintenance_incident\">\n  <source package=\"foo\" project=\"home:alice\" rev=\"abc123\" />\n  <target project=\"openSUSE:Maintenance\" releaseproject=\"openSUSE:Backports:SLE-15-SP7:Update\" />\n</action>",
        );
        let request = parse_request(&xml).expect("incident with a release project parses");
        assert!(
            request.to_xml().contains(
                "<target project=\"openSUSE:Maintenance\" releaseproject=\"openSUSE:Backports:SLE-15-SP7:Update\" />"
            ),
            "round trip keeps the release project: {}",
            request.to_xml()
        );
        assert_eq!(parse_request(&request.to_xml()), Some(request));
    }

    #[test]
    fn request_source_target_actions_carry_target_repository_and_release_project() {
        // A filed release names the repository it releases into on
        // the target; the same target attributes on the other
        // source-target actions are part of the destination, so
        // parsing preserves them and serialising writes them back
        // instead of refusing or dropping them.
        for (kind, repository, release_project) in [
            (
                "maintenance_incident",
                Some("standard"),
                Some("openSUSE:Leap:15.6:Update"),
            ),
            (
                "maintenance_release",
                Some("standard"),
                Some("openSUSE:Leap:15.6:Update"),
            ),
            (
                "release",
                Some("standard"),
                Some("openSUSE:Leap:15.6:Update"),
            ),
        ] {
            let xml = request_document_with_action(&format!(
                "<action type=\"{kind}\">\n  <source project=\"home:alice\" package=\"foo\" />\n  <target project=\"openSUSE:Maintenance\" package=\"foo\" repository=\"standard\" releaseproject=\"openSUSE:Leap:15.6:Update\" />\n</action>"
            ));
            let request = parse_request(&xml)
                .unwrap_or_else(|| panic!("{kind} with target repository parses"));
            let (got_repository, got_release_project) = match &request.actions[0] {
                RequestAction::MaintenanceIncident {
                    target_repository,
                    target_release_project,
                    ..
                }
                | RequestAction::MaintenanceRelease {
                    target_repository,
                    target_release_project,
                    ..
                }
                | RequestAction::Release {
                    target_repository,
                    target_release_project,
                    ..
                } => (
                    target_repository.as_deref(),
                    target_release_project.as_deref(),
                ),
                other => panic!("unexpected action: {other:?}"),
            };
            assert_eq!(got_repository, repository, "{kind} repository");
            assert_eq!(
                got_release_project, release_project,
                "{kind} release project"
            );
            assert_eq!(
                parse_request(&request.to_xml()),
                Some(request),
                "{kind} round trip"
            );
        }
    }

    #[test]
    fn request_parse_rejects_release_project_on_other_action_types() {
        // A release project belongs to the source-target actions
        // alone: on any other action it names a destination the
        // model does not carry for that type, so the document is
        // refused instead of dropping the attribute. An empty
        // release project on an incident is malformed too.
        for action in [
            "<action type=\"submit\">\n  <source project=\"home:alice\" package=\"foo\" />\n  <target project=\"devel:example\" package=\"foo\" releaseproject=\"openSUSE:Leap:15.6:Update\" />\n</action>",
            "<action type=\"delete\">\n  <target project=\"devel:example\" package=\"foo\" releaseproject=\"openSUSE:Leap:15.6:Update\" />\n</action>",
            "<action type=\"change_devel\">\n  <source project=\"devel:example\" package=\"foo\" />\n  <target project=\"openSUSE:Factory\" package=\"foo\" releaseproject=\"openSUSE:Leap:15.6:Update\" />\n</action>",
            "<action type=\"maintenance_incident\">\n  <source project=\"home:alice\" package=\"foo\" />\n  <target project=\"openSUSE:Maintenance\" releaseproject=\"\" />\n</action>",
        ] {
            let xml = request_document_with_action(action);
            assert!(parse_request(&xml).is_none(), "must be refused: {action}");
        }
    }

    #[test]
    fn request_action_from_xml_maintenance_incident_without_source_package_parses() {
        // A maintenance incident over a whole project names no
        // source package (request 107538, live): the parser
        // accepts the project-only source, and the round trip
        // keeps it project-only.
        let xml = request_document_with_action(
            "<action type=\"maintenance_incident\">\n  <source project=\"home:adrianSuSE:branches:OBS_Maintained:build\" />\n  <target project=\"openSUSE:Maintenance\" />\n  <options>\n    <sourceupdate>cleanup</sourceupdate>\n  </options>\n</action>",
        );
        let request = parse_request(&xml).expect("a project-only incident parses");
        assert_eq!(
            request.actions[0],
            RequestAction::MaintenanceIncident {
                source_project: "home:adrianSuSE:branches:OBS_Maintained:build".to_string(),
                source_package: None,
                source_rev: None,
                target_project: "openSUSE:Maintenance".to_string(),
                target_package: None,
                target_repository: None,
                target_release_project: None,
                sourceupdate: Some(SourceUpdate::Cleanup),
                makeoriginolder: false,
                acceptinfo: None,
            }
        );
        assert_eq!(parse_request(&request.to_xml()), Some(request));
    }

    #[test]
    fn request_action_from_xml_release_without_source_package_parses() {
        // A release over a whole project names no source package:
        // the parser accepts the project-only source, and the
        // round trip keeps it project-only.
        let xml = request_document_with_action(
            "<action type=\"release\">\n  <source project=\"home:alice\" />\n  <target project=\"openSUSE:Maintenance\" />\n</action>",
        );
        let request = parse_request(&xml).expect("a project-only release parses");
        assert_eq!(
            request.actions[0],
            RequestAction::Release {
                source_project: "home:alice".to_string(),
                source_package: None,
                source_rev: None,
                target_project: "openSUSE:Maintenance".to_string(),
                target_package: None,
                target_release_project: None,
                target_repository: None,
                sourceupdate: None,
                makeoriginolder: false,
                acceptinfo: None,
            }
        );
        assert_eq!(parse_request(&request.to_xml()), Some(request));
    }

    #[test]
    fn request_action_from_xml_maintenance_release_without_source_package_parses() {
        // A maintenance release over a whole project names no
        // source package: the parser accepts the project-only
        // source, and the round trip keeps it project-only.
        let xml = request_document_with_action(
            "<action type=\"maintenance_release\">\n  <source project=\"home:alice\" />\n  <target project=\"openSUSE:Maintenance\" />\n</action>",
        );
        let request = parse_request(&xml).expect("a project-only maintenance release parses");
        assert_eq!(
            request.actions[0],
            RequestAction::MaintenanceRelease {
                source_project: "home:alice".to_string(),
                source_package: None,
                source_rev: None,
                target_project: "openSUSE:Maintenance".to_string(),
                target_package: None,
                target_release_project: None,
                target_repository: None,
                sourceupdate: None,
                makeoriginolder: false,
                acceptinfo: None,
            }
        );
        assert_eq!(parse_request(&request.to_xml()), Some(request));
    }

    #[test]
    fn request_with_superseded_by_zero_parses() {
        // The server writes superseded_by="0" when no request
        // superseded the request (142144, live): the parser reads
        // that as absent instead of refusing the whole request.
        let xml = r#"<request creator="jmcdough" id="142144">
  <action type="maintenance_incident">
    <source project="home:jmcdough:branches:openSUSE:12.1:Update" package="libssh" rev="e11aab1e0b5b71331e16c00cb0c2eb34" />
    <target project="openSUSE:Maintenance" releaseproject="openSUSE:12.1:Update" />
  </action>
  <state name="superseded" who="jmcdough" when="2012-11-21T13:08:22" created="2012-11-20T15:47:10" superseded_by="0" />
</request>"#;
        let request = parse_request(xml).expect("superseded_by 0 parses");
        assert_eq!(request.id, 142144);
        assert_eq!(request.state.name, RequestState::Superseded);
        assert_eq!(request.state.superseded_by, None);
        assert_eq!(
            request.actions[0],
            RequestAction::MaintenanceIncident {
                source_project: "home:jmcdough:branches:openSUSE:12.1:Update".to_string(),
                source_package: Some("libssh".to_string()),
                source_rev: Some("e11aab1e0b5b71331e16c00cb0c2eb34".to_string()),
                target_project: "openSUSE:Maintenance".to_string(),
                target_package: None,
                target_repository: None,
                target_release_project: Some("openSUSE:12.1:Update".to_string()),
                sourceupdate: None,
                makeoriginolder: false,
                acceptinfo: None,
            }
        );
        assert_eq!(parse_request(&request.to_xml()), Some(request));
    }

    #[test]
    fn request_action_from_xml_release_with_makeoriginolder_parses_and_round_trips() {
        let xml = request_document_with_action(
            "<action type=\"release\">\n  <source package=\"foo\" project=\"home:alice\" rev=\"def456\" />\n  <target package=\"foo\" project=\"openSUSE:Maintenance\" />\n  <options>\n    <makeoriginolder>true</makeoriginolder>\n  </options>\n</action>",
        );
        let request = parse_request(&xml).expect("release with options parses");
        assert_eq!(
            request.actions[0],
            RequestAction::Release {
                source_project: "home:alice".to_string(),
                source_package: Some("foo".to_string()),
                source_rev: Some("def456".to_string()),
                target_project: "openSUSE:Maintenance".to_string(),
                target_package: Some("foo".to_string()),
                target_release_project: None,
                target_repository: None,
                sourceupdate: None,
                makeoriginolder: true,
                acceptinfo: None,
            }
        );
        assert_eq!(parse_request(&request.to_xml()), Some(request));
    }

    #[test]
    fn request_action_from_xml_maintenance_incident_with_acceptinfo_parses_and_round_trips() {
        // An accepted incident carries `<acceptinfo>` on the action,
        // like a submit; the parser accepts it on all three variants.
        let xml = request_document_with_action(
            "<action type=\"maintenance_incident\">\n  <source package=\"foo\" project=\"home:alice:branches:openSUSE:Maintenance\" />\n  <target project=\"openSUSE:Maintenance\" />\n  <acceptinfo rev=\"5\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" />\n</action>",
        );
        let request = parse_request(&xml).expect("incident with acceptinfo parses");
        assert_eq!(
            request.actions[0],
            RequestAction::MaintenanceIncident {
                source_project: "home:alice:branches:openSUSE:Maintenance".to_string(),
                source_package: Some("foo".to_string()),
                source_rev: None,
                target_project: "openSUSE:Maintenance".to_string(),
                target_package: None,
                target_repository: None,
                target_release_project: None,
                sourceupdate: None,
                makeoriginolder: false,
                acceptinfo: Some(AcceptInfo {
                    rev: "5".to_string(),
                    srcmd5: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
                    oproject: None,
                    opackage: None,
                    osrcmd5: None,
                    xsrcmd5: None,
                    oxsrcmd5: None,
                }),
            }
        );
        assert_eq!(parse_request(&request.to_xml()), Some(request));
    }

    #[test]
    fn request_action_from_xml_maintenance_release_options_acceptinfo_round_trips() {
        // A maintenance release carrying both `<options>` and
        // `<acceptinfo>` parses with both in it: the release arm
        // wires the options and the acceptinfo like the incident arm.
        let xml = request_document_with_action(
            "<action type=\"maintenance_release\">\n  <source package=\"foo\" project=\"home:alice\" rev=\"789abc\" />\n  <target package=\"foo\" project=\"openSUSE:Maintenance\" />\n  <options>\n    <sourceupdate>cleanup</sourceupdate>\n    <makeoriginolder>true</makeoriginolder>\n  </options>\n  <acceptinfo rev=\"5\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" />\n</action>",
        );
        let request = parse_request(&xml).expect("release with options and acceptinfo parses");
        assert_eq!(
            request.actions[0],
            RequestAction::MaintenanceRelease {
                source_project: "home:alice".to_string(),
                source_package: Some("foo".to_string()),
                source_rev: Some("789abc".to_string()),
                target_project: "openSUSE:Maintenance".to_string(),
                target_package: Some("foo".to_string()),
                target_release_project: None,
                target_repository: None,
                sourceupdate: Some(SourceUpdate::Cleanup),
                makeoriginolder: true,
                acceptinfo: Some(AcceptInfo {
                    rev: "5".to_string(),
                    srcmd5: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
                    oproject: None,
                    opackage: None,
                    osrcmd5: None,
                    xsrcmd5: None,
                    oxsrcmd5: None,
                }),
            }
        );
        assert_eq!(parse_request(&request.to_xml()), Some(request));
    }

    #[test]
    fn request_action_from_xml_submit_with_acceptinfo_parses_and_round_trips() {
        let xml = request_document_with_action(
            "<action type=\"submit\">\n  <source package=\"bar\" project=\"testprj\" />\n  <target package=\"baz\" project=\"foobar\" />\n  <acceptinfo rev=\"5\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" xsrcmd5=\"ffffffffffffffffffffffffffffffff\" />\n</action>",
        );
        let request = parse_request(&xml).expect("submit with acceptinfo parses");
        assert_eq!(
            request.actions[0],
            RequestAction::Submit {
                source_project: "testprj".to_string(),
                source_package: "bar".to_string(),
                source_rev: None,
                target_project: Some("foobar".to_string()),
                target_package: Some("baz".to_string()),
                sourceupdate: None,
                updatelink: false,
                makeoriginolder: false,
                acceptinfo: Some(AcceptInfo {
                    rev: "5".to_string(),
                    srcmd5: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
                    oproject: None,
                    opackage: None,
                    osrcmd5: None,
                    xsrcmd5: Some("ffffffffffffffffffffffffffffffff".to_string()),
                    oxsrcmd5: None,
                }),
            }
        );
        assert_eq!(parse_request(&request.to_xml()), Some(request));
    }

    #[test]
    fn request_parse_rejects_non_hex_acceptinfo_hashes() {
        // The acceptinfo hashes are checksums, not free text: a
        // non-hex value in any of the four positions is a
        // malformed request, never a hash to forward.
        let base = "<action type=\"submit\">\n  <source package=\"bar\" project=\"testprj\" />\n  <target package=\"baz\" project=\"foobar\" />\n  <acceptinfo rev=\"5\"";
        for acceptinfo in [
            " srcmd5=\"aaa\"",
            " srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" osrcmd5=\"aaa\"",
            " srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" xsrcmd5=\"aaa\"",
            " srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" oxsrcmd5=\"aaa\"",
            " srcmd5=\"zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz\"",
        ] {
            let xml = request_document_with_action(&format!("{base}{acceptinfo} />\n</action>"));
            assert!(
                parse_request(&xml).is_none(),
                "{acceptinfo} must be refused"
            );
        }
    }

    #[test]
    fn request_parse_rejects_wrong_length_acceptinfo_hashes() {
        // 31 and 33 hex digits: the length is part of the shape.
        let base = "<action type=\"submit\">\n  <source package=\"bar\" project=\"testprj\" />\n  <target package=\"baz\" project=\"foobar\" />\n  <acceptinfo rev=\"5\"";
        for acceptinfo in [
            " srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"",
            " srcmd5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\"",
            " srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" xsrcmd5=\"ccccccccccccccccccccccccccccccc\"",
        ] {
            let xml = request_document_with_action(&format!("{base}{acceptinfo} />\n</action>"));
            assert!(
                parse_request(&xml).is_none(),
                "{acceptinfo} must be refused"
            );
        }
    }

    #[test]
    fn request_action_from_xml_submit_with_all_acceptinfo_hashes_round_trips() {
        // All four hashes valid 32-hex read, carried verbatim,
        // and re-emitted by the forward round-trip.
        let xml = request_document_with_action(
            "<action type=\"submit\">\n  <source package=\"bar\" project=\"testprj\" />\n  <target package=\"baz\" project=\"foobar\" />\n  <acceptinfo rev=\"5\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" osrcmd5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" xsrcmd5=\"cccccccccccccccccccccccccccccccc\" oxsrcmd5=\"DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD\" />\n</action>",
        );
        let request = parse_request(&xml).expect("submit with all acceptinfo hashes parses");
        assert_eq!(
            request.actions[0],
            RequestAction::Submit {
                source_project: "testprj".to_string(),
                source_package: "bar".to_string(),
                source_rev: None,
                target_project: Some("foobar".to_string()),
                target_package: Some("baz".to_string()),
                sourceupdate: None,
                updatelink: false,
                makeoriginolder: false,
                acceptinfo: Some(AcceptInfo {
                    rev: "5".to_string(),
                    srcmd5: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
                    oproject: None,
                    opackage: None,
                    osrcmd5: Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string()),
                    xsrcmd5: Some("cccccccccccccccccccccccccccccccc".to_string()),
                    oxsrcmd5: Some("DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD".to_string()),
                }),
            }
        );
        assert_eq!(parse_request(&request.to_xml()), Some(request));
    }

    #[test]
    fn request_parse_rejects_unknown_action_type() {
        // An unknown action type at construction is unrepresentable in
        // the typed model, and an unknown action kwarg cannot be
        // passed to a typed constructor at all — so the parse refusal
        // is the adoption of both invalid-argument cases: a document
        // carrying an action the library does not know fails whole.
        let xml = request_document_with_action(
            "<action type=\"foo\"><source package=\"bar\" project=\"foo\" /></action>",
        );
        assert_eq!(parse_request(&xml), None);
    }

    #[test]
    fn request_read_request1_parses_and_round_trips() {
        let request = parse_request(REQUEST1_XML).expect("request 1 parses");
        assert_eq!(request.id, 42);
        assert_eq!(request.creator, "creator");
        assert_eq!(
            request.actions[0],
            RequestAction::Submit {
                source_project: "foo".to_string(),
                source_package: "bar".to_string(),
                source_rev: Some("1".to_string()),
                target_project: Some("foobar".to_string()),
                target_package: Some("bar".to_string()),
                sourceupdate: None,
                updatelink: false,
                makeoriginolder: false,
                acceptinfo: None,
            }
        );
        assert_eq!(
            request.actions[1],
            RequestAction::Delete {
                target_project: "deleteme".to_string(),
                target_package: None,
                target_repository: None,
            }
        );
        assert_eq!(request.state.name, RequestState::Accepted);
        assert_eq!(request.state.when, "2010-12-27T01:36:29");
        assert_eq!(request.state.who, "user1");
        assert_eq!(request.state.approver, None);
        assert_eq!(request.state.comment, "");
        assert_eq!(request.history.len(), 1);
        assert_eq!(request.history[0].when, "2010-12-13T13:02:03");
        assert_eq!(request.history[0].who, "creator");
        assert_eq!(request.history[0].description, "Create Request");
        assert_eq!(request.history[0].comment, "foobar");
        assert_eq!(request.title.as_deref(), Some("title of the request"));
        assert_eq!(request.description, "this is a\nvery long\ndescription");
        assert!(request.reviews.is_empty());
        assert_eq!(parse_request(&request.to_xml()), Some(request));
    }

    #[test]
    fn parse_request_strips_terminal_controls_from_free_text_fields() {
        // Free text from the server is stripped at the parse, so no
        // downstream surface can print it: escape sequences, bells,
        // and bidirectional marks go, while newlines survive. The
        // description is NOT stripped here — it round-trips to the
        // server when a request is forwarded, so it is stripped at
        // the render only.
        let xml = "<request creator=\"creator\" id=\"42\">\n  <action type=\"submit\">\n    <source package=\"bar\" project=\"foo\" rev=\"1\" />\n    <target package=\"bar\" project=\"foobar\" />\n  </action>\n  <state name=\"accepted\" when=\"2010-12-27T01:36:29\" who=\"user1\">\n    <comment>st\u{1b}[2Jate</comment>\n  </state>\n  <review by_group=\"group1\" state=\"new\" when=\"2010-12-28T00:11:22\" who=\"abc\">\n    <comment>re\u{7}view</comment>\n  </review>\n  <history when=\"2010-12-13T13:02:03\" who=\"creator\">\n    <description>hi\u{200e}story</description>\n    <comment>co\u{202e}mment</comment>\n  </history>\n  <title>ti\u{1b}[2Jtle</title>\n  <description>de\u{7}sc\nription</description>\n</request>";
        let request = parse_request(xml).expect("request parses");
        assert_eq!(request.title.as_deref(), Some("title"));
        assert_eq!(request.state.comment, "state");
        assert_eq!(request.reviews[0].comment, "review");
        assert_eq!(request.history[0].description, "history");
        assert_eq!(request.history[0].comment, "comment");
        assert_eq!(request.description, "de\u{7}sc\nription");
    }

    #[test]
    fn request_read_request2_parses_and_round_trips() {
        let request = parse_request(REQUEST2_XML).expect("request 2 parses");
        assert_eq!(request.id, 123);
        assert_eq!(request.creator, "creator");
        // The submit action carries no target element at all.
        assert_eq!(
            request.actions[0],
            RequestAction::Submit {
                source_project: "xyz".to_string(),
                source_package: "abc".to_string(),
                source_rev: None,
                target_project: None,
                target_package: None,
                sourceupdate: Some(SourceUpdate::Cleanup),
                updatelink: true,
                makeoriginolder: false,
                acceptinfo: None,
            }
        );
        assert_eq!(
            request.actions[1],
            RequestAction::AddRole {
                target_project: "home:foo".to_string(),
                target_package: None,
                person: Some(("bar".to_string(), "maintainer".to_string())),
                group: Some(("groupxyz".to_string(), "reader".to_string())),
            }
        );
        assert_eq!(request.state.name, RequestState::Review);
        assert_eq!(request.state.when, "2010-12-27T01:36:29");
        assert_eq!(request.state.approver.as_deref(), Some("someone"));
        assert_eq!(request.state.who, "abc");
        assert_eq!(request.state.comment, "");
        assert_eq!(request.reviews.len(), 1);
        assert_eq!(request.reviews[0].state, ReviewState::New);
        assert_eq!(request.reviews[0].by_group.as_deref(), Some("group1"));
        assert_eq!(
            request.reviews[0].when.as_deref(),
            Some("2010-12-28T00:11:22")
        );
        assert_eq!(request.reviews[0].who.as_deref(), Some("abc"));
        assert_eq!(request.reviews[0].comment, "review start");
        assert_eq!(request.reviews[0].by_user, None);
        assert_eq!(request.history.len(), 1);
        assert_eq!(request.history[0].when, "2010-12-11T00:00:00");
        assert_eq!(request.history[0].who, "creator");
        assert_eq!(request.history[0].comment, "");
        assert_eq!(parse_request(&request.to_xml()), Some(request));
    }

    #[test]
    fn request_review_with_history_parses_and_round_trips() {
        // A review that was acted on carries one `<history>` child
        // per change, each with a description of what happened —
        // never empty, never a placeholder. The parser must read it,
        // not refuse the whole request.
        let xml = "<request creator=\"creator\" id=\"7\">\n  <action type=\"submit\">\n    <source package=\"bar\" project=\"foo\" />\n    <target package=\"bar\" project=\"foobar\" />\n  </action>\n  <state name=\"review\" when=\"2010-12-27T01:36:29\" who=\"abc\" />\n  <review by_user=\"Admin\" state=\"accepted\" when=\"2010-12-28T00:11:22\" who=\"abc\">\n    <comment>looks good</comment>\n    <history when=\"2010-12-28T00:12:00\" who=\"Admin\">\n      <description>Review got accepted</description>\n    </history>\n  </review>\n</request>";
        let request = parse_request(xml).expect("review with history parses");
        assert_eq!(request.reviews.len(), 1);
        assert_eq!(request.reviews[0].state, ReviewState::Accepted);
        assert_eq!(request.reviews[0].history.len(), 1);
        assert_eq!(request.reviews[0].history[0].who, "Admin");
        assert_eq!(
            request.reviews[0].history[0].description,
            "Review got accepted"
        );
        assert_eq!(request.reviews[0].history[0].comment, "");
        assert_eq!(parse_request(&request.to_xml()), Some(request));
    }

    #[test]
    fn request_review_obsoleted_parses() {
        // `obsoleted` is a review-only state, set when the reviewer
        // is removed; it never appears on a request itself.
        let xml = "<request creator=\"creator\" id=\"8\">\n  <action type=\"submit\">\n    <source package=\"bar\" project=\"foo\" />\n    <target package=\"bar\" project=\"foobar\" />\n  </action>\n  <state name=\"new\" when=\"2010-12-27T01:36:29\" who=\"abc\" />\n  <review by_user=\"gone\" state=\"obsoleted\" when=\"2010-12-28T00:11:22\" who=\"abc\">\n    <history when=\"2010-12-28T00:12:00\" who=\"abc\">\n      <description>Review was updated</description>\n    </history>\n  </review>\n</request>";
        let request = parse_request(xml).expect("obsoleted review parses");
        assert_eq!(request.reviews.len(), 1);
        assert_eq!(request.reviews[0].state, ReviewState::Obsoleted);
        assert_eq!(request.reviews[0].history.len(), 1);
        assert_eq!(parse_request(&request.to_xml()), Some(request));
    }

    #[test]
    fn request_read_request3_empty_comment_and_description_drop_on_serialise() {
        let xml = "<request creator=\"xyz\" id=\"2\">\n  <action type=\"set_bugowner\">\n    <target project=\"foo\" />\n    <person name=\"buguser\" />\n  </action>\n  <state name=\"new\" when=\"2010-12-28T12:36:29\" who=\"xyz\">\n    <comment></comment>\n  </state>\n  <description></description>\n</request>";
        let request = parse_request(xml).expect("request 3 parses");
        assert_eq!(request.id, 2);
        assert_eq!(request.creator, "xyz");
        assert_eq!(request.state.name, RequestState::New);
        assert_eq!(request.state.comment, "");
        assert_eq!(request.description, "");
        assert!(request.history.is_empty());
        assert!(request.reviews.is_empty());
        let serialised = request.to_xml();
        assert!(
            !serialised.contains("<comment>"),
            "empty comment drops: {serialised}"
        );
        assert!(
            !serialised.contains("<description>"),
            "empty description drops: {serialised}"
        );
        assert_eq!(parse_request(&serialised), Some(request));
    }

    #[test]
    fn request_legacy_form_parses_and_reserialises_modern() {
        let xml = "<request creator=\"olduser\" id=\"1234\" type=\"submit\">\n  <submit>\n    <source package=\"baz\" project=\"foobar\" />\n    <target package=\"baz\" project=\"foo\" />\n  </submit>\n  <state name=\"new\" when=\"2010-12-30T02:11:22\" who=\"olduser\" />\n</request>";
        let request = parse_request(xml).expect("legacy request parses");
        assert_eq!(request.id, 1234);
        assert_eq!(request.creator, "olduser");
        assert_eq!(
            request.actions[0],
            RequestAction::Submit {
                source_project: "foobar".to_string(),
                source_package: "baz".to_string(),
                source_rev: None,
                target_project: Some("foo".to_string()),
                target_package: Some("baz".to_string()),
                sourceupdate: None,
                updatelink: false,
                makeoriginolder: false,
                acceptinfo: None,
            }
        );
        assert_eq!(request.state.name, RequestState::New);
        assert_eq!(request.state.when, "2010-12-30T02:11:22");
        assert_eq!(request.state.who, "olduser");
        // The modern form: an `<action>` element, and no `type` on
        // the root.
        let serialised = request.to_xml();
        assert!(serialised.contains("<action type=\"submit\">"));
        assert!(serialised.contains("<request creator=\"olduser\" id=\"1234\">"));
        assert!(!serialised.contains("<submit>"));
        assert_eq!(parse_request(&serialised), Some(request));
    }

    #[test]
    fn request_get_actions_filters_by_type() {
        let request = parse_request(LIST_VIEW1_XML).expect("list view parses");
        assert_eq!(request.actions.len(), 8);
        assert_eq!(request.actions_of(&["submit"]).len(), 2);
        for action in request.actions_of(&["submit"]) {
            assert_eq!(action.type_name(), "submit");
        }
        assert_eq!(
            request
                .actions_of(&["submit", "delete", "change_devel"])
                .len(),
            5
        );
        assert_eq!(request.actions_of(&[]).len(), 8);
        assert_eq!(request.actions_of(&["delete"]).len(), 2);
    }

    #[test]
    fn request_parse_rejects_unknown_child_element() {
        let xml = "<request creator=\"creator\" id=\"42\">\n  <action type=\"delete\">\n    <target project=\"foo\" />\n  </action>\n  <state name=\"new\" when=\"2010-12-27T01:36:29\" who=\"creator\" />\n  <surprise>hello</surprise>\n</request>";
        assert_eq!(parse_request(xml), None);
    }

    #[test]
    fn request_parse_requires_a_state() {
        let xml = "<request creator=\"creator\" id=\"42\">\n  <action type=\"delete\">\n    <target project=\"foo\" />\n  </action>\n</request>";
        assert_eq!(parse_request(xml), None);
    }

    #[test]
    fn request_parse_rejects_missing_or_zero_id() {
        let no_id = "<request creator=\"creator\">\n  <action type=\"delete\">\n    <target project=\"foo\" />\n  </action>\n  <state name=\"new\" when=\"2010-12-27T01:36:29\" who=\"creator\" />\n</request>";
        assert_eq!(parse_request(no_id), None);
        let zero_id = no_id.replace("creator=\"creator\"", "creator=\"creator\" id=\"0\"");
        assert_eq!(parse_request(&zero_id), None);
    }

    #[test]
    fn open_action_request_ids_searches_by_source_target_and_type() {
        let match_expr = "(state/@name='new' or state/@name='review') and action/@type='maintenance_incident' and action[source/@project='home:alice:branches:OBS_Maintained:foo' and source/@package='foo' and target/@project='openSUSE:Maintenance']";
        let url = build_url(
            "https://api.opensuse.org",
            &["search", "request"],
            &[("match", match_expr)],
        );
        let http = FakeHttp::new().with_get(
            &url,
            "<collection matches=\"2\"><request id=\"2\" creator=\"alice\"><action type=\"maintenance_incident\"><source project=\"home:alice:branches:OBS_Maintained:foo\" package=\"foo\" /><target project=\"openSUSE:Maintenance\" /></action><state name=\"review\" /></request><request id=\"9\" creator=\"alice\"><action type=\"submit\"><source project=\"home:alice:branches:OBS_Maintained:foo\" package=\"foo\" /><target project=\"openSUSE:Maintenance\" /></action><state name=\"new\" /></request></collection>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        // Only the maintenance_incident request blocks, not the
        // submit one that happens to match the same source/target.
        // The parser re-checks the type even though the search
        // already filtered on it.
        assert_eq!(
            client
                .open_action_request_ids(&ActionTarget {
                    action_type: "maintenance_incident",
                    source_project: Some("home:alice:branches:OBS_Maintained:foo"),
                    source_package: Some("foo"),
                    target_project: "openSUSE:Maintenance",
                    target_package: None,
                    target_repository: None,
                    shape: ActionShape::ReleaseProject(None),
                })
                .unwrap(),
            vec!["2".to_string()]
        );
        assert_eq!(http.get_calls().len(), 1);
        assert!(http.get_calls()[0].1);
    }

    #[test]
    fn open_action_request_ids_without_credentials_fails_loud() {
        // No unauthenticated client exists: the construction
        // itself refuses with MissingCredentials before any
        // backend is contacted.
        let http = FakeHttp::new();
        let err = ObsClient::with_credentials(&http, Credentials::None)
            .err()
            .expect("a credential-less client must refuse");
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        assert!(http.get_calls().is_empty());
        assert!(http.post_calls().is_empty());
        assert!(http.put_calls().is_empty());
        assert!(http.delete_calls().is_empty());
    }

    #[test]
    fn request_parse_rejects_duplicate_state() {
        let xml = "<request creator=\"creator\" id=\"42\">\n  <action type=\"delete\">\n    <target project=\"foo\" />\n  </action>\n  <state name=\"new\" when=\"2010-12-27T01:36:29\" who=\"creator\" />\n  <state name=\"review\" when=\"2010-12-28T01:36:29\" who=\"creator\" />\n</request>";
        assert_eq!(parse_request(xml), None);
    }

    #[test]
    fn request_parse_accepts_priority_and_rejects_an_unknown_one() {
        let xml = "<request creator=\"creator\" id=\"42\">\n  <action type=\"delete\">\n    <target project=\"foo\" />\n  </action>\n  <priority>important</priority>\n  <state name=\"new\" when=\"2010-12-27T01:36:29\" who=\"creator\" />\n</request>";
        let request = parse_request(xml).expect("priority parses");
        assert_eq!(request.priority, Some(RequestPriority::Important));
        assert_eq!(parse_request(&request.to_xml()), Some(request));
        let bad = xml.replace("important", "urgent");
        assert_eq!(parse_request(&bad), None);
    }

    #[test]
    fn request_parse_accepts_accept_at() {
        let xml = "<request creator=\"creator\" id=\"42\">\n  <action type=\"delete\">\n    <target project=\"foo\" />\n  </action>\n  <state name=\"new\" when=\"2010-12-27T01:36:29\" who=\"creator\" />\n  <accept_at>2010-12-30T00:00:00</accept_at>\n</request>";
        let request = parse_request(xml).expect("accept_at parses");
        assert_eq!(request.accept_at.as_deref(), Some("2010-12-30T00:00:00"));
        assert_eq!(parse_request(&request.to_xml()), Some(request));
    }

    #[test]
    fn request_parse_unescapes_entities_in_text() {
        let xml = "<request creator=\"creator\" id=\"42\">\n  <action type=\"delete\">\n    <target project=\"foo\" />\n  </action>\n  <state name=\"new\" when=\"2010-12-27T01:36:29\" who=\"creator\" />\n  <title>fish &amp; chips</title>\n  <description>5 &lt; 6 &amp;&amp; 7 &gt; 6</description>\n</request>";
        let request = parse_request(xml).expect("entities parse");
        assert_eq!(request.title.as_deref(), Some("fish & chips"));
        assert_eq!(request.description, "5 < 6 && 7 > 6");
        // Re-serialising escapes them again, and re-parsing reads
        // the same request back.
        assert_eq!(parse_request(&request.to_xml()), Some(request));
    }

    #[test]
    fn review_target_describe_names_each_part() {
        let target = ReviewTarget::new(Some("Admin"), None, None, None).unwrap();
        assert_eq!(target.describe(), "user Admin");
        let target = ReviewTarget::new(None, Some("reviewers"), None, None).unwrap();
        assert_eq!(target.describe(), "group reviewers");
        let target = ReviewTarget::new(None, None, Some("openSUSE:Factory"), None).unwrap();
        assert_eq!(target.describe(), "project openSUSE:Factory");
        let target = ReviewTarget::new(None, None, Some("openSUSE:Factory"), Some("foo")).unwrap();
        assert_eq!(target.describe(), "project openSUSE:Factory/package foo");
        let target = ReviewTarget::new(
            Some("Admin"),
            Some("reviewers"),
            Some("openSUSE:Factory"),
            None,
        )
        .unwrap();
        assert_eq!(
            target.describe(),
            "user Admin, group reviewers, project openSUSE:Factory"
        );
    }

    #[test]
    fn xpath_noop_renders_a_bare_comparison() {
        let query = XpathQuery::Eq("@name".to_string(), "foo".to_string());
        assert_eq!(query.to_string(), "@name='foo'");
    }

    #[test]
    fn xpath_not_wraps_a_comparison() {
        let query = XpathQuery::Not(Box::new(XpathQuery::Eq(
            "@name".to_string(),
            "foo".to_string(),
        )));
        assert_eq!(query.to_string(), "not(@name='foo')");
    }

    #[test]
    fn xpath_contains_renders_a_contains_call() {
        let query = XpathQuery::Contains("@name".to_string(), "foo".to_string());
        assert_eq!(query.to_string(), "contains(@name, 'foo')");
    }

    #[test]
    fn xpath_and_chains_flat() {
        let query = XpathQuery::and_all(vec![
            XpathQuery::Eq("@name".to_string(), "foo".to_string()),
            XpathQuery::Eq("@name".to_string(), "bar".to_string()),
        ]);
        assert_eq!(query.to_string(), "@name='foo' and @name='bar'");
        let query = XpathQuery::and_all(vec![
            XpathQuery::Eq("@name".to_string(), "foo".to_string()),
            XpathQuery::Eq("@name".to_string(), "bar".to_string()),
            XpathQuery::Eq("@name".to_string(), "baz".to_string()),
        ]);
        assert_eq!(
            query.to_string(),
            "@name='foo' and @name='bar' and @name='baz'"
        );
    }

    #[test]
    fn xpath_or_chains_flat() {
        let query = XpathQuery::or_all(vec![
            XpathQuery::Eq("@name".to_string(), "foo".to_string()),
            XpathQuery::Eq("@name".to_string(), "bar".to_string()),
        ]);
        assert_eq!(query.to_string(), "@name='foo' or @name='bar'");
        let query = XpathQuery::or_all(vec![
            XpathQuery::Eq("@name".to_string(), "foo".to_string()),
            XpathQuery::Eq("@name".to_string(), "bar".to_string()),
            XpathQuery::Eq("@name".to_string(), "baz".to_string()),
        ]);
        assert_eq!(
            query.to_string(),
            "@name='foo' or @name='bar' or @name='baz'"
        );
    }

    #[test]
    fn xpath_and_or_parenthesises_the_and_side() {
        let and = XpathQuery::and_all(vec![
            XpathQuery::Eq("@name".to_string(), "foo".to_string()),
            XpathQuery::Eq("@name".to_string(), "bar".to_string()),
        ]);
        let query = XpathQuery::or_all(vec![
            and,
            XpathQuery::Eq("@name".to_string(), "baz".to_string()),
        ]);
        assert_eq!(
            query.to_string(),
            "(@name='foo' and @name='bar') or @name='baz'"
        );
        let query = XpathQuery::or_all(vec![
            query,
            XpathQuery::Eq("@name".to_string(), "xyz".to_string()),
        ]);
        assert_eq!(
            query.to_string(),
            "(@name='foo' and @name='bar') or @name='baz' or @name='xyz'"
        );
    }

    #[test]
    fn xpath_or_and_parenthesises_the_or_side() {
        let or = XpathQuery::or_all(vec![
            XpathQuery::Eq("@name".to_string(), "foo".to_string()),
            XpathQuery::Eq("@name".to_string(), "bar".to_string()),
        ]);
        let query = XpathQuery::and_all(vec![
            or,
            XpathQuery::Eq("@name".to_string(), "baz".to_string()),
        ]);
        assert_eq!(
            query.to_string(),
            "(@name='foo' or @name='bar') and @name='baz'"
        );
        let query = XpathQuery::and_all(vec![
            query,
            XpathQuery::Eq("@name".to_string(), "xyz".to_string()),
        ]);
        assert_eq!(
            query.to_string(),
            "(@name='foo' or @name='bar') and @name='baz' and @name='xyz'"
        );
    }

    #[test]
    fn xpath_and_or_and_parenthesises_both_and_sides() {
        let left = XpathQuery::and_all(vec![
            XpathQuery::Eq("@name".to_string(), "foo".to_string()),
            XpathQuery::Eq("@name".to_string(), "bar".to_string()),
        ]);
        let right = XpathQuery::and_all(vec![
            XpathQuery::Eq("@name".to_string(), "baz".to_string()),
            XpathQuery::Eq("@name".to_string(), "xyz".to_string()),
        ]);
        let query = XpathQuery::Or(Box::new(left), Box::new(right));
        assert_eq!(
            query.to_string(),
            "(@name='foo' and @name='bar') or (@name='baz' and @name='xyz')"
        );
    }

    #[test]
    fn xpath_or_and_or_parenthesises_both_or_sides() {
        let left = XpathQuery::or_all(vec![
            XpathQuery::Eq("@name".to_string(), "foo".to_string()),
            XpathQuery::Eq("@name".to_string(), "bar".to_string()),
        ]);
        let right = XpathQuery::or_all(vec![
            XpathQuery::Eq("@name".to_string(), "baz".to_string()),
            XpathQuery::Eq("@name".to_string(), "xyz".to_string()),
        ]);
        let query = XpathQuery::And(Box::new(left), Box::new(right));
        assert_eq!(
            query.to_string(),
            "(@name='foo' or @name='bar') and (@name='baz' or @name='xyz')"
        );
    }

    #[test]
    fn xpath_multiple_terms_and_join() {
        let query = XpathQuery::and_all(vec![
            XpathQuery::Eq("@name1".to_string(), "foo".to_string()),
            XpathQuery::Eq("@name2".to_string(), "bar".to_string()),
        ]);
        assert_eq!(query.to_string(), "@name1='foo' and @name2='bar'");
    }

    #[test]
    fn xpath_eq_list_or_joins_values() {
        let query = XpathQuery::eq_list(
            "@name",
            &["foo".to_string(), "bar".to_string(), "baz".to_string()],
        );
        assert_eq!(
            query.to_string(),
            "@name='foo' or @name='bar' or @name='baz'"
        );
    }

    #[test]
    fn xpath_not_eq_list_and_joins_nots() {
        let query = XpathQuery::and_all(
            ["foo", "bar", "baz"]
                .iter()
                .map(|value| {
                    XpathQuery::Not(Box::new(XpathQuery::Eq(
                        "@name".to_string(),
                        (*value).to_string(),
                    )))
                })
                .collect(),
        );
        assert_eq!(
            query.to_string(),
            "not(@name='foo') and not(@name='bar') and not(@name='baz')"
        );
    }

    #[test]
    fn xpath_element_predicate_scopes_its_inner_query() {
        let query = XpathQuery::Pred(
            "state".to_string(),
            Box::new(XpathQuery::Eq("@name".to_string(), "new".to_string())),
        );
        assert_eq!(query.to_string(), "state[@name='new']");
    }

    #[test]
    fn xpath_empty_renders_empty_and_is_skipped_by_and_all() {
        assert_eq!(XpathQuery::Empty.to_string(), "");
        let query = XpathQuery::and_all(vec![
            XpathQuery::Empty,
            XpathQuery::Eq("@name".to_string(), "foo".to_string()),
        ]);
        assert_eq!(query.to_string(), "@name='foo'");
        assert_eq!(XpathQuery::and_all(vec![]), XpathQuery::Empty);
    }

    #[test]
    fn search_default_matches_the_open_states() {
        assert_eq!(
            RequestSearch::new().match_expr().unwrap(),
            "state[@name='new' or @name='review' or @name='declined']"
        );
    }

    #[test]
    fn search_request_ids_or_join() {
        let search = search_without_states().request_ids(vec![1, 2]);
        assert_eq!(search.match_expr().unwrap(), "@id='1' or @id='2'");
    }

    #[test]
    fn search_source_projects_match_source_only() {
        let search =
            search_without_states().source_projects(vec!["foo".to_string(), "bar".to_string()]);
        assert_eq!(
            search.match_expr().unwrap(),
            "source[@project='foo' or @project='bar']"
        );
    }

    #[test]
    fn search_source_packages_use_the_singular_attribute() {
        // The search engine's whitelist has `source/@package` and
        // no plural form; the plural is refused by the server.
        let search =
            search_without_states().source_packages(vec!["foo".to_string(), "bar".to_string()]);
        assert_eq!(
            search.match_expr().unwrap(),
            "source[@package='foo' or @package='bar']"
        );
    }

    #[test]
    fn search_target_projects_match_target_only() {
        let search =
            search_without_states().target_projects(vec!["foo".to_string(), "bar".to_string()]);
        assert_eq!(
            search.match_expr().unwrap(),
            "target[@project='foo' or @project='bar']"
        );
    }

    #[test]
    fn search_target_packages_use_the_singular_attribute() {
        // As for source packages: the whitelist has
        // `target/@package`, singular; the plural is refused.
        let search =
            search_without_states().target_packages(vec!["foo".to_string(), "bar".to_string()]);
        assert_eq!(
            search.match_expr().unwrap(),
            "target[@package='foo' or @package='bar']"
        );
    }

    #[test]
    fn search_creators_or_join() {
        let search = search_without_states().creators(vec!["foo".to_string(), "bar".to_string()]);
        assert_eq!(
            search.match_expr().unwrap(),
            "@creator='foo' or @creator='bar'"
        );
    }

    #[test]
    fn search_who_matches_state_or_history() {
        let search = search_without_states().who(vec!["foo".to_string(), "bar".to_string()]);
        assert_eq!(
            search.match_expr().unwrap(),
            "state[@who='foo' or @who='bar'] or history[@who='foo' or @who='bar']"
        );
    }

    #[test]
    fn search_reviewers_match_open_reviews_by_user() {
        let search = search_without_states().reviewers(vec!["foo".to_string()]);
        assert_eq!(
            search.match_expr().unwrap(),
            "review[@by_user='foo' and @state='new']"
        );
        let search = search_without_states().reviewers(vec!["foo".to_string(), "bar".to_string()]);
        assert_eq!(
            search.match_expr().unwrap(),
            "review[(@by_user='foo' or @by_user='bar') and @state='new']"
        );
    }

    #[test]
    fn search_reviewer_groups_match_open_reviews_by_group() {
        let search =
            search_without_states().reviewer_groups(vec!["factory-maintainers".to_string()]);
        assert_eq!(
            search.match_expr().unwrap(),
            "review[@by_group='factory-maintainers' and @state='new']"
        );
        let search = search_without_states().reviewer_groups(vec![
            "factory-maintainers".to_string(),
            "python-maintainers".to_string(),
        ]);
        assert_eq!(
            search.match_expr().unwrap(),
            "review[(@by_group='factory-maintainers' or @by_group='python-maintainers') and @state='new']"
        );
    }

    #[test]
    fn search_reviewer_projects_and_pairs_match_open_reviews() {
        let search = search_without_states()
            .reviewer_projects(vec!["hardware".to_string()])
            .reviewer_pairs(vec![("devel:tools".to_string(), "geectl".to_string())]);
        assert_eq!(
            search.match_expr().unwrap(),
            "review[(@by_project='hardware' or (@by_project='devel:tools' and @by_package='geectl')) and @state='new']"
        );
    }

    #[test]
    fn search_target_pairs_match_exact_targets_never_cross_product() {
        let search = search_without_states().target_pairs(vec![
            ("openSUSE:Factory".to_string(), "geectl".to_string()),
            ("devel:tools".to_string(), "freshcrab".to_string()),
        ]);
        assert_eq!(
            search.match_expr().unwrap(),
            "target[@project='openSUSE:Factory' and @package='geectl'] or target[@project='devel:tools' and @package='freshcrab']"
        );
    }

    #[test]
    fn search_target_pair_refuses_an_invalid_name() {
        for pair in [
            ("bad project".to_string(), "geectl".to_string()),
            ("openSUSE:Factory".to_string(), "bad/package".to_string()),
            (String::new(), "geectl".to_string()),
        ] {
            let search = search_without_states().target_pairs(vec![pair]);
            assert_eq!(
                search.match_expr().unwrap_err().kind(),
                ErrorKind::InvalidInput
            );
        }
    }

    #[test]
    fn search_reviewers_and_groups_match_open_reviews_by_either() {
        let search = search_without_states()
            .reviewers(vec!["foo".to_string()])
            .reviewer_groups(vec!["factory-maintainers".to_string()]);
        assert_eq!(
            search.match_expr().unwrap(),
            "review[(@by_user='foo' or @by_group='factory-maintainers') and @state='new']"
        );
    }

    #[test]
    fn search_reviewer_group_with_named_states_keeps_them() {
        let search = RequestSearch::new()
            .reviewer_groups(vec!["factory-maintainers".to_string()])
            .states(vec![RequestState::Declined]);
        assert_eq!(
            search.match_expr().unwrap(),
            "review[@by_group='factory-maintainers' and @state='new'] and state[@name='declined']"
        );
    }

    #[test]
    fn search_reviewer_group_with_default_states() {
        // The default narrows like the reviewer filter: declined
        // and accepted requests keep their open reviews.
        let search = RequestSearch::new().reviewer_groups(vec!["factory-maintainers".to_string()]);
        assert_eq!(
            search.match_expr().unwrap(),
            "review[@by_group='factory-maintainers' and @state='new'] and state[@name='new' or @name='review']"
        );
    }

    #[test]
    fn search_accepts_a_quoted_reviewer_group() {
        // A group name carrying a quote renders with concat(),
        // like a reviewer login.
        let search = search_without_states().reviewer_groups(vec!["o'brien".to_string()]);
        assert_eq!(
            search.match_expr().unwrap(),
            "review[@by_group=concat('o', \"'\", 'brien') and @state='new']"
        );
    }

    #[test]
    fn search_reviewer_with_default_states() {
        // The default narrows to the states a request can still be
        // reviewed in: declined and accepted requests keep their
        // open reviews.
        let search = RequestSearch::new().reviewers(vec!["foo".to_string()]);
        assert_eq!(
            search.match_expr().unwrap(),
            "review[@by_user='foo' and @state='new'] and state[@name='new' or @name='review']"
        );
    }

    #[test]
    fn search_reviewer_with_named_states_keeps_them() {
        let search = RequestSearch::new()
            .reviewers(vec!["foo".to_string()])
            .states(vec![RequestState::Declined]);
        assert_eq!(
            search.match_expr().unwrap(),
            "review[@by_user='foo' and @state='new'] and state[@name='declined']"
        );
    }

    #[test]
    fn search_states_match_the_given_states() {
        let search = RequestSearch::new().states(vec![RequestState::New, RequestState::Review]);
        assert_eq!(
            search.match_expr().unwrap(),
            "state[@name='new' or @name='review']"
        );
    }

    #[test]
    fn search_types_match_action_types() {
        let search =
            search_without_states().types(vec!["submit".to_string(), "delete".to_string()]);
        assert_eq!(
            search.match_expr().unwrap(),
            "action[@type='submit' or @type='delete']"
        );
    }

    #[test]
    fn search_exclude_target_projects_and_joins_nots() {
        // `target[not(@project='X')]`: no target of the request is
        // project X. The outer form `not(target[@project='X'])` is
        // refused by the server with 400 (verified live against the
        // production API), so this predicate form is the one emitted.
        let search = search_without_states()
            .exclude_target_projects(vec!["foo".to_string(), "bar".to_string()]);
        assert_eq!(
            search.match_expr().unwrap(),
            "target[not(@project='foo')] and target[not(@project='bar')]"
        );
    }

    #[test]
    fn search_with_no_filter_is_refused() {
        // No clause at all — not even a state — is refused: the
        // server answers an empty `match=` with 400 (`empty_match`).
        let err = search_without_states().match_expr().unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
    }

    #[test]
    fn search_combined_filters_parenthesise_the_or_clause() {
        // An or-clause and-joined onto the states needs parens, or
        // the `and` would bind tighter than the `or` and change the
        // query's meaning.
        let search = RequestSearch::new().projects(vec!["foo".to_string()]);
        assert_eq!(
            search.match_expr().unwrap(),
            "(source[@project='foo'] or target[@project='foo']) and state[@name='new' or @name='review' or @name='declined']"
        );
    }

    #[test]
    fn search_rejects_an_invalid_project_name() {
        let search = search_without_states().projects(vec!["foo' or '1'='1".to_string()]);
        let err = search.match_expr().unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
    }

    #[test]
    fn xpath_string_literal_quotes_with_concat() {
        assert_eq!(xpath_string_literal("alice"), "'alice'");
        assert_eq!(
            xpath_string_literal("o'brien"),
            "concat('o', \"'\", 'brien')"
        );
        assert_eq!(xpath_string_literal("'"), "concat('', \"'\", '')");
        assert_eq!(
            xpath_string_literal("a'b'c"),
            "concat('a', \"'\", 'b', \"'\", 'c')"
        );
        // A double quote needs no concat: it is harmless inside a
        // single-quoted literal.
        assert_eq!(xpath_string_literal("a\"b"), "'a\"b'");
    }

    #[test]
    fn search_accepts_a_quoted_reviewer() {
        // A server-valid login carrying a quote is checked, not
        // refused: the reviewer filter renders the quote with
        // concat(), so the search runs.
        let search = search_without_states().reviewers(vec!["o'brien".to_string()]);
        assert_eq!(
            search.match_expr().unwrap(),
            "review[@by_user=concat('o', \"'\", 'brien') and @state='new']"
        );
    }

    #[test]
    fn search_accepts_a_quoted_creator() {
        // A server-valid login carrying a quote is checked, not
        // refused: the creator filter renders the quote with
        // concat(), so the search runs.
        let search = search_without_states().creators(vec!["o'brien".to_string()]);
        assert_eq!(
            search.match_expr().unwrap(),
            "@creator=concat('o', \"'\", 'brien')"
        );
    }

    #[test]
    fn search_rejects_an_unknown_action_type() {
        let search = search_without_states().types(vec!["explode".to_string()]);
        let err = search.match_expr().unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
    }

    #[test]
    fn show_request_reads_a_request_with_its_history() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/request/42?withhistory=1",
            REQUEST1_XML,
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let request = obs.show_request("42").expect("show reads the request");
        assert_eq!(request.id, 42);
        assert_eq!(request.state.name, RequestState::Accepted);
        assert_eq!(request.actions.len(), 2);
        assert_eq!(request.history.len(), 1);
        assert_eq!(request.history[0].comment, "foobar");
        let calls = http.get_calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(
            calls[0].0,
            "https://api.opensuse.org/request/42?withhistory=1"
        );
        assert!(calls[0].1, "the read is credentialed");
    }

    #[test]
    fn show_request_without_credentials_fails_closed() {
        // No unauthenticated client exists: the construction
        // itself refuses with MissingCredentials before any
        // backend is contacted.
        let http = FakeHttp::new();
        let err = ObsClient::with_credentials(&http, Credentials::None)
            .err()
            .expect("a credential-less client must refuse");
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        assert!(http.get_calls().is_empty());
        assert!(http.post_calls().is_empty());
        assert!(http.put_calls().is_empty());
        assert!(http.delete_calls().is_empty());
    }

    #[test]
    fn show_request_invalid_id_without_http() {
        let http = FakeHttp::new();
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(obs.show_request("0").is_err());
        assert!(obs.show_request("not-an-id").is_err());
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn show_request_malformed_response_is_error() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/request/42?withhistory=1",
            "<request this is not xml",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = obs.show_request("42").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn show_request_not_found_maps_to_not_found() {
        let http = FakeHttp::new().with_get_error(
            "https://api.opensuse.org/request/42?withhistory=1",
            ErrorKind::NotFound,
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = obs.show_request("42").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
    }

    #[test]
    fn request_log_returns_only_the_history() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/request/42?withhistory=1",
            REQUEST1_XML,
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let log = obs.request_log("42").expect("log reads the history");
        assert_eq!(log.len(), 1);
        assert_eq!(log[0].description, "Create Request");
        assert_eq!(log[0].comment, "foobar");
        assert_eq!(log[0].who, "creator");
    }

    #[test]
    fn change_state_accept_posts_changestate_with_the_comment() {
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/request/42?cmd=changestate&newstate=accepted",
            "<status code=\"ok\" />",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        obs.change_state("42", RequestState::Accepted, "looks good", false, &dry)
            .expect("accept posts");
        let calls = http.post_calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(
            calls[0].0,
            "https://api.opensuse.org/request/42?cmd=changestate&newstate=accepted"
        );
        assert_eq!(calls[0].1, "looks good");
        assert!(calls[0].2, "the change is credentialed");
    }

    #[test]
    fn change_state_force_adds_the_force_param() {
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/request/42?cmd=changestate&newstate=accepted&force=1",
            "<status code=\"ok\" />",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        obs.change_state(
            "42",
            RequestState::Accepted,
            "overriding review",
            true,
            &dry,
        )
        .expect("forced accept posts");
        assert_eq!(
            http.post_calls()[0].0,
            "https://api.opensuse.org/request/42?cmd=changestate&newstate=accepted&force=1"
        );
    }

    #[test]
    fn change_state_refuses_superseded_and_deleted() {
        let http = FakeHttp::new();
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let err = obs
            .change_state("42", RequestState::Superseded, "x", false, &dry)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        let err = obs
            .change_state("42", RequestState::Deleted, "x", false, &dry)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn change_state_dry_run_records_the_plan_and_posts_nothing() {
        let http = FakeHttp::new();
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(true);
        obs.change_state("42", RequestState::Accepted, "looks good", false, &dry)
            .expect("dry-run accept records");
        assert!(http.post_calls().is_empty());
        assert_eq!(
            dry.plan(),
            vec!["[dry-run] would: change state of submit request 42 to accepted (comment looks good) (unverified: dry-run does not read the request back)".to_string()]
        );
    }

    #[test]
    fn change_state_dry_run_with_force_names_the_force() {
        let http = FakeHttp::new();
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(true);
        obs.change_state("42", RequestState::Accepted, "", true, &dry)
            .expect("dry-run accept records");
        assert!(http.post_calls().is_empty());
        assert_eq!(
            dry.plan(),
            vec![
                "[dry-run] would: change state of submit request 42 to accepted (force) (unverified: dry-run does not read the request back)"
                    .to_string()
            ]
        );
    }

    #[test]
    fn change_state_dry_run_with_force_and_comment_names_both() {
        let http = FakeHttp::new();
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(true);
        obs.change_state("42", RequestState::Accepted, "ok", true, &dry)
            .expect("dry-run accept records");
        assert!(http.post_calls().is_empty());
        assert_eq!(
            dry.plan(),
            vec![
                "[dry-run] would: change state of submit request 42 to accepted (force, comment ok) (unverified: dry-run does not read the request back)"
                    .to_string()
            ]
        );
    }

    #[test]
    fn change_state_without_credentials_fails_closed() {
        // No unauthenticated client exists: the construction
        // itself refuses with MissingCredentials before any
        // backend is contacted.
        let http = FakeHttp::new();
        let err = ObsClient::with_credentials(&http, Credentials::None)
            .err()
            .expect("a credential-less client must refuse");
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        assert!(http.get_calls().is_empty());
        assert!(http.post_calls().is_empty());
        assert!(http.put_calls().is_empty());
        assert!(http.delete_calls().is_empty());
    }

    #[test]
    fn change_state_unexpected_response_is_error() {
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/request/42?cmd=changestate&newstate=declined",
            "<status code=\"not_found\" />",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let err = obs
            .change_state("42", RequestState::Declined, "no", false, &dry)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn change_state_retries_server_error_then_succeeds() {
        // The server's API replies before its backend has
        // registered a just-filed request, so the changestate POST
        // that follows a filing can 500 while the request is about
        // to exist. The library retries
        // a transient failure; the second POST lands. The state
        // check between attempts reads the request back as still
        // new, so the retry goes ahead.
        let http = FakeHttp::new()
            .with_post_error_sequence(
                "https://api.opensuse.org/request/42?cmd=changestate&newstate=accepted",
                &[ErrorKind::ServerError],
            )
            .with_post(
                "https://api.opensuse.org/request/42?cmd=changestate&newstate=accepted",
                "<status code=\"ok\" />",
            )
            .with_get(
                "https://api.opensuse.org/request/42?withhistory=1",
                &REQUEST1_XML.replace("name=\"accepted\"", "name=\"new\""),
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        obs.change_state("42", RequestState::Accepted, "looks good", false, &dry)
            .expect("accept retries and lands");
        assert_eq!(http.post_calls().len(), 2);
        assert_eq!(http.get_calls().len(), 1);
    }

    #[test]
    fn change_state_rate_limited_returns_without_reissuing() {
        // A 429 is the server throttling: the POST is never
        // re-issued on the retry cadence. One read-back shows
        // the request still pending, so the RateLimited error
        // returns for the caller to schedule around.
        let http = FakeHttp::new()
            .with_post_error_sequence(
                "https://api.opensuse.org/request/42?cmd=changestate&newstate=accepted",
                &[ErrorKind::RateLimited],
            )
            .with_post(
                "https://api.opensuse.org/request/42?cmd=changestate&newstate=accepted",
                "<status code=\"ok\" />",
            )
            .with_get(
                "https://api.opensuse.org/request/42?withhistory=1",
                &REQUEST1_XML.replace("name=\"accepted\"", "name=\"new\""),
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let err = obs
            .change_state("42", RequestState::Accepted, "looks good", false, &dry)
            .expect_err("a throttled changestate returns RateLimited");
        assert_eq!(err.kind(), ErrorKind::RateLimited);
        assert_eq!(http.post_calls().len(), 1);
        assert_eq!(http.get_calls().len(), 1);
    }

    #[test]
    fn change_state_rate_limited_read_back_does_not_reissue() {
        // POST 500, read-back 429: the server is throttling
        // now, so the POST is not re-issued on the retry
        // cadence; the RateLimited error returns.
        let http = FakeHttp::new()
            .with_post_error_sequence(
                "https://api.opensuse.org/request/42?cmd=changestate&newstate=accepted",
                &[ErrorKind::ServerError],
            )
            .with_post(
                "https://api.opensuse.org/request/42?cmd=changestate&newstate=accepted",
                "<status code=\"ok\" />",
            )
            .with_get_error(
                "https://api.opensuse.org/request/42?withhistory=1",
                ErrorKind::RateLimited,
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let err = obs
            .change_state("42", RequestState::Accepted, "looks good", false, &dry)
            .expect_err("a throttled read-back stops the retry");
        assert_eq!(err.kind(), ErrorKind::RateLimited);
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn change_state_retry_after_past_cap_returns_without_reissuing() {
        // A 503 naming a wait past the cap: the error returns
        // instead of re-issuing sooner than the server asked.
        let http = FakeHttp::new()
            .with_post_error_retry_after(
                "https://api.opensuse.org/request/42?cmd=changestate&newstate=accepted",
                ErrorKind::ServerError,
                std::time::Duration::from_secs(3600),
            )
            .with_get(
                "https://api.opensuse.org/request/42?withhistory=1",
                &REQUEST1_XML.replace("name=\"accepted\"", "name=\"new\""),
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let err = obs
            .change_state("42", RequestState::Accepted, "looks good", false, &dry)
            .expect_err("a past-cap wait returns the error");
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn change_state_unusable_retry_after_returns_without_reissuing() {
        // A 503 with an HTTP-date Retry-After: the header is
        // present but unusable, so the no-retry decision
        // rides the error and the outer cadence must not
        // re-POST after 500 ms when the read-back still
        // shows the old state.
        let http = FakeHttp::new()
            .with_post_error_retry_after_signal(
                "https://api.opensuse.org/request/42?cmd=changestate&newstate=accepted",
                ErrorKind::ServerError,
                crate::error::RetryAfterSignal::Unusable,
            )
            .with_post(
                "https://api.opensuse.org/request/42?cmd=changestate&newstate=accepted",
                "<status code=\"ok\" />",
            )
            .with_get(
                "https://api.opensuse.org/request/42?withhistory=1",
                &REQUEST1_XML.replace("name=\"accepted\"", "name=\"new\""),
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let err = obs
            .change_state("42", RequestState::Accepted, "looks good", false, &dry)
            .expect_err("an unusable Retry-After returns the error");
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert_eq!(
            err.retry_after_signal(),
            crate::error::RetryAfterSignal::Unusable
        );
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn change_state_unusable_read_back_retry_after_returns_without_reissuing() {
        // POST 500, read-back 503 with an unusable
        // Retry-After: the combined signal refuses, so the
        // POST is not re-issued on the cadence.
        let http = FakeHttp::new()
            .with_post_error_sequence(
                "https://api.opensuse.org/request/42?cmd=changestate&newstate=accepted",
                &[ErrorKind::ServerError],
            )
            .with_post(
                "https://api.opensuse.org/request/42?cmd=changestate&newstate=accepted",
                "<status code=\"ok\" />",
            )
            .with_get_error_retry_after_signal(
                "https://api.opensuse.org/request/42?withhistory=1",
                ErrorKind::ServerError,
                crate::error::RetryAfterSignal::Unusable,
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let err = obs
            .change_state("42", RequestState::Accepted, "looks good", false, &dry)
            .expect_err("an unusable read-back Retry-After stops the retry");
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn change_state_keeps_the_longer_wait_when_combining_legs() {
        // POST names 120 s, the throttled read-back names
        // 1 s: the returned error keeps 120 s — the shorter
        // leg never shortens the longer wait.
        let http = FakeHttp::new()
            .with_post_error_retry_after(
                "https://api.opensuse.org/request/42?cmd=changestate&newstate=accepted",
                ErrorKind::ServerError,
                std::time::Duration::from_secs(120),
            )
            .with_get_error_retry_after_signal(
                "https://api.opensuse.org/request/42?withhistory=1",
                ErrorKind::RateLimited,
                crate::error::RetryAfterSignal::Wait(std::time::Duration::from_secs(1)),
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let err = obs
            .change_state("42", RequestState::Accepted, "looks good", false, &dry)
            .expect_err("a throttled read-back stops the retry");
        assert_eq!(err.retry_after(), Some(std::time::Duration::from_secs(120)));
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn change_state_budget_refusal_keeps_the_read_back_wait() {
        // POST names no wait, the read-back names 60 s:
        // the delay cannot fit the 60 s budget, and the
        // returned error carries the read-back's wait for
        // the caller to schedule around.
        let http = FakeHttp::new()
            .with_post_error_sequence(
                "https://api.opensuse.org/request/42?cmd=changestate&newstate=accepted",
                &[ErrorKind::ServerError],
            )
            .with_post(
                "https://api.opensuse.org/request/42?cmd=changestate&newstate=accepted",
                "<status code=\"ok\" />",
            )
            .with_get_error_retry_after_signal(
                "https://api.opensuse.org/request/42?withhistory=1",
                ErrorKind::ServerError,
                crate::error::RetryAfterSignal::Wait(std::time::Duration::from_secs(60)),
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let err = obs
            .change_state("42", RequestState::Accepted, "looks good", false, &dry)
            .expect_err("a delay past the budget returns the error");
        assert_eq!(err.retry_after(), Some(std::time::Duration::from_secs(60)));
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn change_state_rate_limited_then_accepted_reads_as_success() {
        // When the read-back shows the request already accepted,
        // a 429 on the POST is a success: the request is already
        // in the target state despite the throttled response.
        let http = FakeHttp::new()
            .with_post_error_sequence(
                "https://api.opensuse.org/request/42?cmd=changestate&newstate=accepted",
                &[ErrorKind::RateLimited],
            )
            .with_post(
                "https://api.opensuse.org/request/42?cmd=changestate&newstate=accepted",
                "<status code=\"ok\" />",
            )
            .with_get(
                "https://api.opensuse.org/request/42?withhistory=1",
                REQUEST1_XML,
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        obs.change_state("42", RequestState::Accepted, "looks good", false, &dry)
            .expect("an already-accepted request reads as success");
        assert_eq!(http.post_calls().len(), 1);
        assert_eq!(http.get_calls().len(), 1);
    }

    #[test]
    fn change_state_does_not_reissue_when_already_accepted() {
        // The 500 can come after the request reached the target
        // state, so the retry reads the request back first: a request
        // already in the target state is already where the caller
        // wanted it, and the POST is never issued again.
        let http = FakeHttp::new()
            .with_post_error_sequence(
                "https://api.opensuse.org/request/42?cmd=changestate&newstate=accepted",
                &[ErrorKind::ServerError],
            )
            .with_post(
                "https://api.opensuse.org/request/42?cmd=changestate&newstate=accepted",
                "<status code=\"ok\" />",
            )
            .with_get(
                "https://api.opensuse.org/request/42?withhistory=1",
                REQUEST1_XML,
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        obs.change_state("42", RequestState::Accepted, "looks good", false, &dry)
            .expect("an already-accepted request reads as success");
        assert_eq!(http.post_calls().len(), 1);
        assert_eq!(http.get_calls().len(), 1);
    }

    #[test]
    fn change_state_post_timeout_with_confirmed_read_back_returns_success() {
        // A POST timeout is a retryable failure, so the retry reads
        // the request back first: a request already in the target
        // state is already where the caller wanted it, and the POST
        // is never issued again — the timeout does not meet the
        // two-NetworkError guard, and the read-back decides.
        let http = FakeHttp::new()
            .with_post_error_sequence(
                "https://api.opensuse.org/request/42?cmd=changestate&newstate=accepted",
                &[ErrorKind::Timeout],
            )
            .with_post(
                "https://api.opensuse.org/request/42?cmd=changestate&newstate=accepted",
                "<status code=\"ok\" />",
            )
            .with_get(
                "https://api.opensuse.org/request/42?withhistory=1",
                REQUEST1_XML,
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        obs.change_state("42", RequestState::Accepted, "looks good", false, &dry)
            .expect("a timed-out POST whose read-back confirms the target state reads as success");
        assert_eq!(http.post_calls().len(), 1);
        assert_eq!(http.get_calls().len(), 1);
    }

    #[test]
    fn change_state_refuses_retry_when_delay_exceeds_remaining_budget() {
        // The read-back still runs, but a 500 ms retry cannot fit in 400 ms.
        let http = FakeHttp::new().with_post_error_sequence(
            "https://api.opensuse.org/request/42?cmd=changestate&newstate=accepted",
            &[ErrorKind::ServerError, ErrorKind::ServerError],
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = obs
            .post_changestate_with_retry(
                "https://api.opensuse.org/request/42?cmd=changestate&newstate=accepted",
                "looks good",
                42,
                RequestState::Accepted,
                std::time::Duration::from_millis(400),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert_eq!(http.post_calls().len(), 1);
        assert_eq!(http.get_calls().len(), 1);
    }

    #[test]
    fn change_state_admitted_delay_waking_past_deadline_returns_original_error_without_reissue() {
        // An admitted 500 ms delay that wakes at or past the deadline
        // must keep the original error, send no second POST, and emit
        // no retry decision. The controllable clock sleeps 500 ms
        // plus a 1 ms overshoot, so the admitted delay wakes exactly
        // at the 501 ms deadline — the shape the real clock reaches
        // only via OS sleep overshoot. No real time passes, so the
        // wake path is pinned by what the clock slept and by the
        // missing decision line, not by elapsed time: a pre-sleep
        // refusal sleeps nothing, and a wake before the deadline
        // emits the decision and re-issues.
        let (debug, lines) = Debug::captured(true, false);
        let http = FakeHttp::new().with_post_error_sequence(
            "https://api.opensuse.org/request/42?cmd=changestate&newstate=accepted",
            &[
                ErrorKind::ServerError,
                ErrorKind::ServerError,
                ErrorKind::ServerError,
            ],
        );
        let clock = std::sync::Arc::new(ControllableRetryClock::new(
            std::time::Duration::from_millis(1),
        ));
        let obs = ObsClient::with_credentials(&http, basic_credentials())
            .unwrap()
            .with_debug(debug)
            .with_retry_clock(clock.clone());
        let err = obs
            .post_changestate_with_retry(
                "https://api.opensuse.org/request/42?cmd=changestate&newstate=accepted",
                "looks good",
                42,
                RequestState::Accepted,
                std::time::Duration::from_millis(501),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert_eq!(http.post_calls().len(), 1);
        assert_eq!(http.get_calls().len(), 1);
        assert_eq!(clock.slept(), std::time::Duration::from_millis(500));
        let got: Vec<String> = lines.lock().unwrap().clone();
        assert_eq!(
            got,
            ["retry: change_state request 42 probe 1/501ms: state unknown".to_string()]
        );
    }

    #[test]
    fn change_state_admitted_delay_waking_before_deadline_reissues_then_refuses() {
        // The same admitted 500 ms delay with a clock that sleeps
        // exactly 500 ms wakes strictly inside the 501 ms budget, so
        // the retry emits the decision and re-issues — and the second
        // failure then refuses, because only 1 ms of budget is left.
        // The pair pins both wake outcomes: past the deadline the
        // original error returns with no second POST, before it the
        // retry re-issues once.
        let (debug, lines) = Debug::captured(true, false);
        let http = FakeHttp::new().with_post_error_sequence(
            "https://api.opensuse.org/request/42?cmd=changestate&newstate=accepted",
            &[
                ErrorKind::ServerError,
                ErrorKind::ServerError,
                ErrorKind::ServerError,
            ],
        );
        let clock = std::sync::Arc::new(ControllableRetryClock::new(std::time::Duration::ZERO));
        let obs = ObsClient::with_credentials(&http, basic_credentials())
            .unwrap()
            .with_debug(debug)
            .with_retry_clock(clock.clone());
        let err = obs
            .post_changestate_with_retry(
                "https://api.opensuse.org/request/42?cmd=changestate&newstate=accepted",
                "looks good",
                42,
                RequestState::Accepted,
                std::time::Duration::from_millis(501),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert_eq!(http.post_calls().len(), 2);
        assert_eq!(http.get_calls().len(), 2);
        assert_eq!(clock.slept(), std::time::Duration::from_millis(500));
        let got: Vec<String> = lines.lock().unwrap().clone();
        assert_eq!(
            got,
            [
                "retry: change_state request 42 probe 1/501ms: state unknown".to_string(),
                "decision: request 42 state unknown, re-issuing accepted".to_string(),
                "retry: change_state request 42 probe 2/501ms: state unknown".to_string(),
            ]
        );
    }

    #[test]
    fn change_state_transport_failure_on_post_and_read_fails_fast() {
        // Both legs fail with a network error, so treat the server as
        // unreachable for this attempt: the retry returns the
        // POST error at once instead of burning the 60 s
        // budget re-issuing into the void.
        // One POST, one GET.
        let http = FakeHttp::new()
            .with_post_error_sequence(
                "https://api.opensuse.org/request/42?cmd=changestate&newstate=accepted",
                &[ErrorKind::NetworkError],
            )
            .with_get_error(
                "https://api.opensuse.org/request/42?withhistory=1",
                ErrorKind::NetworkError,
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = obs
            .post_changestate_with_retry(
                "https://api.opensuse.org/request/42?cmd=changestate&newstate=accepted",
                "looks good",
                42,
                RequestState::Accepted,
                std::time::Duration::from_secs(60),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NetworkError);
        assert_eq!(http.post_calls().len(), 1);
        assert_eq!(http.get_calls().len(), 1);
    }

    #[test]
    fn change_state_server_error_with_unreachable_read_keeps_retrying() {
        // Only a network error on both legs stops recovery immediately.
        let http = FakeHttp::new()
            .with_post_error_sequence(
                "https://api.opensuse.org/request/42?cmd=changestate&newstate=accepted",
                &[ErrorKind::ServerError],
            )
            .with_post(
                "https://api.opensuse.org/request/42?cmd=changestate&newstate=accepted",
                "<status code=\"ok\" />",
            )
            .with_get_error(
                "https://api.opensuse.org/request/42?withhistory=1",
                ErrorKind::NetworkError,
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        obs.change_state(
            "42",
            RequestState::Accepted,
            "looks good",
            false,
            &DryRun::new(false),
        )
        .expect("a server error and unreachable read-back permit a retry");
        assert_eq!(http.post_calls().len(), 2);
        assert_eq!(http.get_calls().len(), 1);
    }

    #[test]
    fn change_state_does_not_retry_deterministic_errors() {
        // Only transient failures retry: bad credentials fail fast
        // on the first attempt instead of burning the budget, and
        // no state read runs.
        let http = FakeHttp::new()
            .with_post_error_sequence(
                "https://api.opensuse.org/request/42?cmd=changestate&newstate=accepted",
                &[ErrorKind::AuthFailed],
            )
            .with_post(
                "https://api.opensuse.org/request/42?cmd=changestate&newstate=accepted",
                "<status code=\"ok\" />",
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let err = obs
            .change_state("42", RequestState::Accepted, "looks good", false, &dry)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AuthFailed);
        assert_eq!(http.post_calls().len(), 1);
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn accept_decline_revoke_post_the_right_newstate() {
        let http = FakeHttp::new()
            .with_post(
                "https://api.opensuse.org/request/42?cmd=changestate&newstate=accepted",
                "<status code=\"ok\" />",
            )
            .with_post(
                "https://api.opensuse.org/request/43?cmd=changestate&newstate=declined",
                "<status code=\"ok\" />",
            )
            .with_post(
                "https://api.opensuse.org/request/44?cmd=changestate&newstate=revoked",
                "<status code=\"ok\" />",
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        obs.accept_request("42", "landing it", false, &dry)
            .expect("accept posts");
        obs.decline_request("43", "not this way", &dry)
            .expect("decline posts");
        obs.revoke_request("44", "withdrawing", &dry)
            .expect("revoke posts");
        let calls = http.post_calls();
        assert_eq!(calls.len(), 3);
        assert_eq!(
            calls[0].0,
            "https://api.opensuse.org/request/42?cmd=changestate&newstate=accepted"
        );
        assert_eq!(
            calls[1].0,
            "https://api.opensuse.org/request/43?cmd=changestate&newstate=declined"
        );
        assert_eq!(
            calls[2].0,
            "https://api.opensuse.org/request/44?cmd=changestate&newstate=revoked"
        );
    }

    #[test]
    fn try_change_state_true_on_success() {
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/request/42?cmd=changestate&newstate=accepted",
            "<status code=\"ok\" />",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        assert!(
            obs.try_change_state("42", RequestState::Accepted, "ok", false, &dry)
                .unwrap()
        );
    }

    #[test]
    fn try_change_state_propagates_a_refused_change() {
        // A transport failure (TLS verification here — a kind the
        // changestate retry does not retry, so the test stays fast)
        // propagates with the error, so the payload distinguishes a
        // refused change from a request already in the target state
        // (which still reports false).
        let http = FakeHttp::new().with_post_error(
            "https://api.opensuse.org/request/42?cmd=changestate&newstate=accepted",
            ErrorKind::TlsError,
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let err = obs
            .try_change_state("42", RequestState::Accepted, "ok", false, &dry)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::TlsError);
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn try_change_state_propagates_an_auth_failure() {
        // An auth failure is misconfiguration, not a refused change:
        // it propagates so a batch with wrong or expired credentials
        // fails loudly instead of reporting all-false.
        let http = FakeHttp::new().with_post_error(
            "https://api.opensuse.org/request/42?cmd=changestate&newstate=accepted",
            ErrorKind::AuthFailed,
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let err = obs
            .try_change_state("42", RequestState::Accepted, "ok", false, &dry)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AuthFailed);
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn try_change_state_false_when_already_in_the_target_state() {
        // The server answers a changestate on a request already in
        // the target state with the same 403 as a genuine auth
        // failure, so the status alone cannot tell them apart: the
        // read-back finds request 42 already accepted and the
        // lenient call reports false instead of failing.
        let http = FakeHttp::new()
            .with_post_error(
                "https://api.opensuse.org/request/42?cmd=changestate&newstate=accepted",
                ErrorKind::AuthFailed,
            )
            .with_get(
                "https://api.opensuse.org/request/42?withhistory=1",
                REQUEST1_XML,
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        assert!(
            !obs.try_change_state("42", RequestState::Accepted, "ok", false, &dry)
                .unwrap()
        );
        assert_eq!(http.post_calls().len(), 1);
        assert_eq!(http.get_calls().len(), 1);
    }

    #[test]
    fn try_change_state_propagates_auth_failure_when_state_differs() {
        // The read-back finds request 123 in review, not accepted,
        // so the 403 was a real refusal and the auth failure
        // propagates.
        let http = FakeHttp::new()
            .with_post_error(
                "https://api.opensuse.org/request/123?cmd=changestate&newstate=accepted",
                ErrorKind::AuthFailed,
            )
            .with_get(
                "https://api.opensuse.org/request/123?withhistory=1",
                REQUEST2_XML,
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let err = obs
            .try_change_state("123", RequestState::Accepted, "ok", false, &dry)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AuthFailed);
        assert_eq!(http.post_calls().len(), 1);
        assert_eq!(http.get_calls().len(), 1);
    }

    #[test]
    fn try_change_state_propagates_auth_failure_when_the_read_fails() {
        // Bad credentials fail the read-back too, so a failed read
        // cannot clear the 403: the auth failure propagates.
        let http = FakeHttp::new()
            .with_post_error(
                "https://api.opensuse.org/request/42?cmd=changestate&newstate=accepted",
                ErrorKind::AuthFailed,
            )
            .with_get_error(
                "https://api.opensuse.org/request/42?withhistory=1",
                ErrorKind::AuthFailed,
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let err = obs
            .try_change_state("42", RequestState::Accepted, "ok", false, &dry)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AuthFailed);
        assert_eq!(http.post_calls().len(), 1);
        assert_eq!(http.get_calls().len(), 1);
    }

    #[test]
    fn try_change_state_propagates_missing_credentials() {
        // No unauthenticated client exists: the construction
        // itself refuses with MissingCredentials before any
        // backend is contacted.
        let http = FakeHttp::new();
        let err = ObsClient::with_credentials(&http, Credentials::None)
            .err()
            .expect("a credential-less client must refuse");
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        assert!(http.get_calls().is_empty());
        assert!(http.post_calls().is_empty());
        assert!(http.put_calls().is_empty());
        assert!(http.delete_calls().is_empty());
    }

    #[test]
    fn try_change_state_propagates_a_caller_bug() {
        let http = FakeHttp::new();
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let err = obs
            .try_change_state("not-an-id", RequestState::Accepted, "ok", false, &dry)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn try_change_state_true_in_dry_run() {
        // The dry-run reads the request back first: request 123 is
        // in review, not accepted, so the change would happen and
        // the plan records it — with no POST.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/request/123?withhistory=1",
            REQUEST2_XML,
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(true);
        assert!(
            obs.try_change_state("123", RequestState::Accepted, "ok", false, &dry)
                .unwrap()
        );
        assert!(http.post_calls().is_empty());
        assert_eq!(http.get_calls().len(), 1);
        assert_eq!(
            dry.plan(),
            vec![
                "[dry-run] would: change state of submit request 123 to accepted (comment ok) (unverified: dry-run does not read the request back)"
                    .to_string()
            ]
        );
    }

    #[test]
    fn try_change_state_dry_run_false_when_already_in_the_target_state() {
        // The dry-run reads the request back first: request 42 is
        // already accepted, so the change is a no-op that reports
        // false — and the plan carries the skip, not the change.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/request/42?withhistory=1",
            REQUEST1_XML,
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(true);
        assert!(
            !obs.try_change_state("42", RequestState::Accepted, "ok", false, &dry)
                .unwrap()
        );
        assert!(http.post_calls().is_empty());
        assert_eq!(http.get_calls().len(), 1);
        assert_eq!(
            dry.plan(),
            vec!["[dry-run] request 42 already accepted; nothing to change".to_string()]
        );
    }

    #[test]
    fn try_change_state_dry_run_not_found_when_request_missing() {
        // A request that does not exist is not_found in a dry-run
        // too: the read fails before anything is planned.
        let http = FakeHttp::new().with_get_error(
            "https://api.opensuse.org/request/999999999?withhistory=1",
            ErrorKind::NotFound,
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(true);
        let err = obs
            .try_change_state("999999999", RequestState::Declined, "ok", false, &dry)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
        assert!(http.post_calls().is_empty());
        assert_eq!(http.get_calls().len(), 1);
        assert!(dry.plan().is_empty());
    }

    #[test]
    fn try_change_state_dry_run_propagates_a_caller_bug() {
        // A malformed id is refused client-side before any request,
        // in a dry-run as in a live run.
        let http = FakeHttp::new();
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(true);
        let err = obs
            .try_change_state("not-an-id", RequestState::Accepted, "ok", false, &dry)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.get_calls().is_empty());
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn try_change_state_dry_run_without_credentials_fails_closed() {
        // No unauthenticated client exists: the construction
        // itself refuses with MissingCredentials before any
        // backend is contacted.
        let http = FakeHttp::new();
        let err = ObsClient::with_credentials(&http, Credentials::None)
            .err()
            .expect("a credential-less client must refuse");
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        assert!(http.get_calls().is_empty());
        assert!(http.post_calls().is_empty());
        assert!(http.put_calls().is_empty());
        assert!(http.delete_calls().is_empty());
    }

    #[test]
    fn try_change_state_dry_run_refuses_superseded_target() {
        // The target is validated before the read: superseding needs
        // a replacement id, so even a request already superseded is
        // refused instead of reporting a no-op — with zero GETs.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/request/42?withhistory=1",
            REQUEST_SUPERSEDED_XML,
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(true);
        let err = obs
            .try_change_state("42", RequestState::Superseded, "ok", false, &dry)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.get_calls().is_empty());
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn try_change_state_dry_run_refuses_deleted_target() {
        let http = FakeHttp::new();
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(true);
        let err = obs
            .try_change_state("42", RequestState::Deleted, "ok", false, &dry)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.get_calls().is_empty());
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn try_change_state_live_refuses_superseded_target() {
        // The hoisted validation refuses in live mode too, before
        // any read or POST.
        let http = FakeHttp::new();
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let err = obs
            .try_change_state("42", RequestState::Superseded, "ok", false, &dry)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.get_calls().is_empty());
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn try_change_state_dry_run_propagates_a_transient_read_failure() {
        // A transient failure of the read fails the preview fast:
        // the dry-run never retries the read, and nothing is planned.
        let http = FakeHttp::new().with_get_error(
            "https://api.opensuse.org/request/42?withhistory=1",
            ErrorKind::ServerError,
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(true);
        let err = obs
            .try_change_state("42", RequestState::Accepted, "ok", false, &dry)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert_eq!(http.get_calls().len(), 1);
        assert!(http.post_calls().is_empty());
        assert!(dry.plan().is_empty());
    }

    #[test]
    fn set_request_priority_posts_setpriority_with_the_comment() {
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/request/42?cmd=setpriority&priority=critical",
            "<status code=\"ok\" />",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        obs.set_request_priority("42", RequestPriority::Critical, "urgent", &dry)
            .expect("priority posts");
        let calls = http.post_calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].1, "urgent");
        assert!(calls[0].2, "the change is credentialed");
    }

    #[test]
    fn set_request_priority_dry_run_records_the_plan_and_posts_nothing() {
        let http = FakeHttp::new();
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(true);
        obs.set_request_priority("42", RequestPriority::Low, "", &dry)
            .expect("dry-run priority records");
        assert!(http.post_calls().is_empty());
        assert_eq!(
            dry.plan(),
            vec!["[dry-run] would: set the priority of submit request 42 to low".to_string()]
        );
    }

    #[test]
    fn set_request_priority_unexpected_response_is_error() {
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/request/42?cmd=setpriority&priority=low",
            "<status code=\"not_found\" />",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let err = obs
            .set_request_priority("42", RequestPriority::Low, "", &dry)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn set_request_incident_posts_setincident_with_the_comment() {
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/request/42?cmd=setincident&incident=7",
            "<status code=\"ok\" />",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        obs.set_request_incident("42", 7, "into incident 7", &dry)
            .expect("incident posts");
        assert_eq!(http.post_calls()[0].1, "into incident 7");
    }

    #[test]
    fn set_request_incident_refuses_zero_and_dry_run_posts_nothing() {
        let http = FakeHttp::new();
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(true);
        let err = obs.set_request_incident("42", 0, "", &dry).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        obs.set_request_incident("42", 7, "", &dry)
            .expect("dry-run incident records");
        assert!(http.post_calls().is_empty());
        assert_eq!(
            dry.plan(),
            vec!["[dry-run] would: set the incident of submit request 42 to 7".to_string()]
        );
    }

    #[test]
    fn wipe_request_without_confirmation_refuses_in_both_modes() {
        for live in [true, false] {
            let http = FakeHttp::new();
            let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
            let dry = DryRun::new(!live);
            let err = obs.wipe_request("42", "", false, &dry).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidInput);
            assert!(err.to_string().contains("explicit wipe confirmation"));
            assert!(http.post_calls().is_empty());
            assert!(dry.plan().is_empty());
        }
    }

    #[test]
    fn wipe_request_confirmed_posts_changestate_deleted() {
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/request/42?cmd=changestate&newstate=deleted",
            "<status code=\"ok\" />",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        obs.wipe_request("42", "spam", true, &dry)
            .expect("wipe posts");
        let calls = http.post_calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].1, "spam");
    }

    #[test]
    fn wipe_lost_response_with_missing_read_back_stops_after_one_post() {
        // The delete POST may have applied before its response was
        // lost; a 404 read-back cannot distinguish "deleted by this
        // POST" from "never existed", so it neither confirms success
        // nor replays the wipe against a gone request. The uncertain
        // outcome is preserved on the returned error.
        let http = FakeHttp::new()
            .with_post_error_sequence(
                "https://api.opensuse.org/request/42?cmd=changestate&newstate=deleted",
                &[ErrorKind::Timeout],
            )
            .with_post(
                "https://api.opensuse.org/request/42?cmd=changestate&newstate=deleted",
                "<status code=\"ok\" />",
            )
            .with_get_error(
                "https://api.opensuse.org/request/42?withhistory=1",
                ErrorKind::NotFound,
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = obs
            .wipe_request("42", "spam", true, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Timeout);
        assert!(err.may_have_applied());
        assert_eq!(http.post_calls().len(), 1);
        assert_eq!(http.get_calls().len(), 1);
    }

    #[test]
    fn wipe_ambiguous_post_uncertainty_survives_later_rate_limit() {
        // Timeout, read-back still new, re-issued POST throttled,
        // read-back now missing: the 429 returns, but the earlier
        // lost response's uncertainty survives on it.
        let new_xml = REQUEST1_XML.replace("name=\"accepted\"", "name=\"new\"");
        let http = FakeHttp::new()
            .with_post_error_sequence(
                "https://api.opensuse.org/request/42?cmd=changestate&newstate=deleted",
                &[ErrorKind::Timeout, ErrorKind::RateLimited],
            )
            .with_get_result_sequence(
                "https://api.opensuse.org/request/42?withhistory=1",
                &[Ok(new_xml.as_str()), Err(ErrorKind::NotFound)],
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = obs
            .wipe_request("42", "spam", true, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::RateLimited);
        assert!(err.may_have_applied());
        assert_eq!(http.post_calls().len(), 2);
    }

    #[test]
    fn change_state_missing_read_back_still_retries_for_newly_filed_request() {
        // Non-deleted targets keep the just-filed race: a 404
        // read-back means not registered yet, so the POST re-issues.
        let http = FakeHttp::new()
            .with_post_error_sequence(
                "https://api.opensuse.org/request/42?cmd=changestate&newstate=accepted",
                &[ErrorKind::ServerError],
            )
            .with_post(
                "https://api.opensuse.org/request/42?cmd=changestate&newstate=accepted",
                "<status code=\"ok\" />",
            )
            .with_get_error(
                "https://api.opensuse.org/request/42?withhistory=1",
                ErrorKind::NotFound,
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        obs.change_state("42", RequestState::Accepted, "", false, &DryRun::new(false))
            .expect("missing read-back retries for a newly filed request");
        assert_eq!(http.post_calls().len(), 2);
        assert_eq!(http.get_calls().len(), 1);
    }

    #[test]
    fn wipe_request_confirmed_dry_run_records_the_plan_and_posts_nothing() {
        let http = FakeHttp::new();
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(true);
        obs.wipe_request("42", "", true, &dry)
            .expect("dry-run wipe records");
        assert!(http.post_calls().is_empty());
        assert_eq!(
            dry.plan(),
            vec![
                "[dry-run] would: wipe submit request 42: change its state to deleted (unverified: dry-run does not read the request back)"
                    .to_string()
            ]
        );
    }

    #[test]
    fn change_state_still_refuses_deleted_without_the_wipe_guard() {
        // The generic paths keep refusing `deleted`: only the
        // confirmed wipe reaches it.
        let http = FakeHttp::new();
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let err = obs
            .change_state("42", RequestState::Deleted, "", false, &dry)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.to_string().contains("wipe_request"));
        let err = obs
            .try_change_state("42", RequestState::Deleted, "", false, &dry)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn clone_request_posts_branch_and_returns_the_target_project() {
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/source?cmd=branch&request=42",
            "<status code=\"ok\"><summary>Ok</summary><data name=\"targetproject\">home:alice:branches:devel:example</data></status>",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let target = obs
            .clone_request("42", "clone it", &dry)
            .expect("clone posts");
        assert_eq!(target.as_deref(), Some("home:alice:branches:devel:example"));
        assert_eq!(http.post_calls()[0].1, "clone it");
    }

    #[test]
    fn clone_request_cleans_the_reported_target_project() {
        // The reported target is trimmed and unescaped like
        // every other status-data result name, never returned
        // padded or entity-raw for a caller to write into.
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/source?cmd=branch&request=42",
            "<status code=\"ok\"><data name=\"targetproject\"> home&#58;alice:branches:devel:example </data></status>",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let target = obs
            .clone_request("42", "", &DryRun::new(false))
            .expect("clone posts");
        assert_eq!(target.as_deref(), Some("home:alice:branches:devel:example"));
    }

    #[test]
    fn clone_request_ambiguous_post_names_may_have_applied() {
        // An ambiguous clone POST may already have created the
        // branch project: the error says so and keeps the
        // may-have-applied signal, so a retry is not blind.
        let http = FakeHttp::new().with_post_error_status_may_have_applied(
            "https://api.opensuse.org/source?cmd=branch&request=42",
            ErrorKind::ServerError,
            500,
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = obs
            .clone_request("42", "", &DryRun::new(false))
            .unwrap_err();
        assert!(err.may_have_applied(), "{err}");
        assert!(err.to_string().contains("may already have"), "{err}");
        assert!(err.to_string().contains("branch project"), "{err}");
    }

    #[test]
    fn clone_request_dry_run_returns_none_and_posts_nothing() {
        let http = FakeHttp::new();
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(true);
        let target = obs.clone_request("42", "", &dry).expect("dry-run clone");
        assert_eq!(target, None);
        assert!(http.post_calls().is_empty());
        assert_eq!(
            dry.plan(),
            vec![
                "[dry-run] would: clone the packages of submit request 42 into a branch project"
                    .to_string()
            ]
        );
    }

    #[test]
    fn clone_request_without_a_target_project_is_error() {
        for body in [
            "<status code=\"ok\" />",
            "<status code=\"not_found\" />",
            "<status code=\"ok\"><data name=\"targetproject\">not a project!</data></status>",
        ] {
            let http = FakeHttp::new().with_post(
                "https://api.opensuse.org/source?cmd=branch&request=42",
                body,
            );
            let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
            let dry = DryRun::new(false);
            let err = obs.clone_request("42", "", &dry).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::ServerError, "body: {body}");
        }
    }

    fn approve_new_search_url(project: &str, package: Option<&str>) -> String {
        let mut search = RequestSearch::new()
            .target_projects(vec![project.to_string()])
            .states(vec![RequestState::New]);
        if let Some(package) = package {
            search = search.target_packages(vec![package.to_string()]);
        }
        build_url(
            "https://api.opensuse.org",
            &["search", "request"],
            &[("match", &search.match_expr().unwrap())],
        )
    }

    const APPROVE_NEW_COLLECTION: &str = "<collection matches=\"2\"><request id=\"41\" creator=\"alice\"><action type=\"submit\"><source project=\"home:alice\" package=\"foo\" /><target project=\"devel:example\" package=\"foo\" /></action><state name=\"new\" who=\"alice\" when=\"2026-12-19T00:00:00\" /></request><request id=\"42\" creator=\"bob\"><action type=\"submit\"><source project=\"home:bob\" package=\"bar\" /><target project=\"devel:example\" package=\"bar\" /></action><state name=\"new\" who=\"alice\" when=\"2026-12-19T00:00:00\" /></request></collection>";

    #[test]
    fn approve_new_requests_accepts_every_new_request() {
        let http = FakeHttp::new()
            .with_get(
                &approve_new_search_url("devel:example", None),
                APPROVE_NEW_COLLECTION,
            )
            .with_post(
                "https://api.opensuse.org/request/41?cmd=changestate&newstate=accepted",
                "<status code=\"ok\" />",
            )
            .with_post(
                "https://api.opensuse.org/request/42?cmd=changestate&newstate=accepted",
                "<status code=\"ok\" />",
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let outcomes = obs
            .approve_new_requests("devel:example", None, "approve all", &dry)
            .expect("approve-new runs");
        assert_eq!(
            outcomes,
            vec![
                ApproveNewOutcome {
                    id: 41,
                    accepted: true,
                    error: None,
                    may_have_applied: false
                },
                ApproveNewOutcome {
                    id: 42,
                    accepted: true,
                    error: None,
                    may_have_applied: false
                },
            ]
        );
        assert_eq!(http.post_calls().len(), 2);
        assert_eq!(http.post_calls()[0].1, "approve all");
    }

    #[test]
    fn approve_new_requests_dry_run_lists_without_accepting() {
        let http = FakeHttp::new().with_get(
            &approve_new_search_url("devel:example", Some("foo")),
            APPROVE_NEW_COLLECTION,
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(true);
        let outcomes = obs
            .approve_new_requests("devel:example", Some("foo"), "", &dry)
            .expect("dry-run approve-new lists");
        assert_eq!(outcomes.len(), 2);
        assert!(outcomes.iter().all(|outcome| !outcome.accepted));
        assert!(outcomes.iter().all(|outcome| outcome.error.is_none()));
        assert!(http.post_calls().is_empty());
        assert_eq!(dry.plan().len(), 2);
    }

    #[test]
    fn approve_new_requests_records_a_refusal_and_continues() {
        let http = FakeHttp::new()
            .with_get(
                &approve_new_search_url("devel:example", None),
                APPROVE_NEW_COLLECTION,
            )
            .with_post(
                "https://api.opensuse.org/request/41?cmd=changestate&newstate=accepted",
                "<status code=\"not_found\" />",
            )
            .with_post(
                "https://api.opensuse.org/request/42?cmd=changestate&newstate=accepted",
                "<status code=\"ok\" />",
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let outcomes = obs
            .approve_new_requests("devel:example", None, "", &dry)
            .expect("approve-new continues past a refusal");
        assert!(!outcomes[0].accepted);
        assert!(outcomes[0].error.is_some());
        assert!(outcomes[1].accepted);
    }

    #[test]
    fn approve_new_requests_stops_on_an_auth_failure() {
        // The second accept must never be attempted against
        // failing credentials.
        let http = FakeHttp::new()
            .with_get(
                &approve_new_search_url("devel:example", None),
                APPROVE_NEW_COLLECTION,
            )
            .with_post_error(
                "https://api.opensuse.org/request/41?cmd=changestate&newstate=accepted",
                ErrorKind::AuthFailed,
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let err = obs
            .approve_new_requests("devel:example", None, "", &dry)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AuthFailed);
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn approve_new_requests_stops_on_a_rate_limit() {
        // The limit is server-wide: the second accept must never
        // be attempted, and the error propagates whole so its
        // retry information survives.
        let http = FakeHttp::new()
            .with_get(
                &approve_new_search_url("devel:example", None),
                APPROVE_NEW_COLLECTION,
            )
            .with_post_error(
                "https://api.opensuse.org/request/41?cmd=changestate&newstate=accepted",
                ErrorKind::RateLimited,
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let err = obs
            .approve_new_requests("devel:example", None, "", &dry)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::RateLimited);
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn approve_new_requests_records_a_403_and_continues() {
        // A 403 is a per-request permission denial, not a
        // credential failure: record it and accept the rest.
        let http = FakeHttp::new()
            .with_get(
                &approve_new_search_url("devel:example", None),
                APPROVE_NEW_COLLECTION,
            )
            .with_post_error_status(
                "https://api.opensuse.org/request/41?cmd=changestate&newstate=accepted",
                ErrorKind::AuthFailed,
                403,
            )
            .with_post(
                "https://api.opensuse.org/request/42?cmd=changestate&newstate=accepted",
                "<status code=\"ok\" />",
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let outcomes = obs
            .approve_new_requests("devel:example", None, "", &dry)
            .expect("approve-new continues past a 403");
        assert!(!outcomes[0].accepted);
        assert!(outcomes[0].error.is_some());
        assert!(outcomes[1].accepted);
    }

    #[test]
    fn approve_new_requests_stops_on_a_read_back_rate_limit() {
        // POST 500, read-back 429: the throttle stops the run;
        // the second accept is never attempted.
        let http = FakeHttp::new()
            .with_get(
                &approve_new_search_url("devel:example", None),
                APPROVE_NEW_COLLECTION,
            )
            .with_post_error(
                "https://api.opensuse.org/request/41?cmd=changestate&newstate=accepted",
                ErrorKind::ServerError,
            )
            .with_get_error(
                "https://api.opensuse.org/request/41?withhistory=1",
                ErrorKind::RateLimited,
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let err = obs
            .approve_new_requests("devel:example", None, "", &dry)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::RateLimited);
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn approve_new_requests_preserves_uncertainty_after_an_accepted_request() {
        // First accept lands. Second POST response is lost and
        // its read-back is rate-limited: the returned error must
        // name the accepted id and retain may-have-applied for
        // the second request.
        let http = FakeHttp::new()
            .with_get(
                &approve_new_search_url("devel:example", None),
                APPROVE_NEW_COLLECTION,
            )
            .with_post(
                "https://api.opensuse.org/request/41?cmd=changestate&newstate=accepted",
                "<status code=\"ok\" />",
            )
            .with_post_error(
                "https://api.opensuse.org/request/42?cmd=changestate&newstate=accepted",
                ErrorKind::Timeout,
            )
            .with_get_error(
                "https://api.opensuse.org/request/42?withhistory=1",
                ErrorKind::RateLimited,
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = obs
            .approve_new_requests("devel:example", None, "", &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::RateLimited);
        assert!(err.may_have_applied(), "uncertainty survives: {err}");
        assert!(err.to_string().contains("already accepted: 41"), "{err}");
        assert!(
            err.to_string()
                .contains("request 42 may have been accepted"),
            "{err}"
        );
        assert_eq!(http.post_calls().len(), 2);
    }

    #[test]
    fn approve_new_requests_stops_on_an_unresolved_timeout() {
        // A timeout whose read-back cannot settle the outcome is
        // not a refusal: stop before attempting later requests
        // and preserve uncertainty on the error.
        let http = FakeHttp::new()
            .with_get(
                &approve_new_search_url("devel:example", None),
                APPROVE_NEW_COLLECTION,
            )
            .with_post_error(
                "https://api.opensuse.org/request/41?cmd=changestate&newstate=accepted",
                ErrorKind::Timeout,
            )
            .with_get_error(
                "https://api.opensuse.org/request/41?withhistory=1",
                ErrorKind::ServerError,
            );
        let clock = std::sync::Arc::new(ControllableRetryClock::new(
            std::time::Duration::from_secs(61),
        ));
        let obs = ObsClient::with_credentials(&http, basic_credentials())
            .unwrap()
            .with_retry_clock(clock);
        let err = obs
            .approve_new_requests("devel:example", None, "", &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Timeout);
        assert!(err.may_have_applied(), "uncertainty survives: {err}");
        assert!(
            err.to_string()
                .contains("request 41 may have been accepted"),
            "{err}"
        );
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn approve_new_requests_refuses_a_bad_project_name() {
        let http = FakeHttp::new();
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let err = obs
            .approve_new_requests("not a project!", None, "", &dry)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.get_calls().is_empty());
    }

    fn checkout_request(actions: Vec<RequestAction>) -> Request {
        Request {
            id: 42,
            creator: "alice".to_string(),
            title: None,
            description: String::new(),
            actions,
            action_diffs: Vec::new(),
            priority: None,
            state: RequestStateInfo {
                name: RequestState::New,
                who: "alice".to_string(),
                when: "2026-12-19T00:00:00".to_string(),
                created: None,
                superseded_by: None,
                approver: None,
                comment: String::new(),
            },
            reviews: Vec::new(),
            history: Vec::new(),
            accept_at: None,
        }
    }

    fn checkout_submit_action(project: &str, package: &str, rev: Option<&str>) -> RequestAction {
        RequestAction::Submit {
            source_project: project.to_string(),
            source_package: package.to_string(),
            source_rev: rev.map(str::to_string),
            target_project: Some("devel:example".to_string()),
            target_package: Some(package.to_string()),
            sourceupdate: None,
            updatelink: false,
            makeoriginolder: false,
            acceptinfo: None,
        }
    }

    #[test]
    fn request_checkout_sources_collects_submit_and_release_sources() {
        let request = checkout_request(vec![
            checkout_submit_action("home:alice", "foo", Some("3")),
            RequestAction::MaintenanceRelease {
                source_project: "home:alice:incident".to_string(),
                source_package: Some("bar".to_string()),
                source_rev: Some("7".to_string()),
                target_project: "devel:example".to_string(),
                target_package: Some("bar".to_string()),
                target_release_project: None,
                target_repository: None,
                sourceupdate: None,
                makeoriginolder: false,
                acceptinfo: None,
            },
            RequestAction::MaintenanceRelease {
                source_project: "home:alice:incident".to_string(),
                source_package: Some("baz".to_string()),
                source_rev: None,
                target_project: "devel:example".to_string(),
                target_package: Some("baz".to_string()),
                target_release_project: None,
                target_repository: None,
                sourceupdate: None,
                makeoriginolder: false,
                acceptinfo: None,
            },
            // The same source at the same revision checks out once.
            checkout_submit_action("home:alice", "foo", Some("3")),
        ]);
        let sources = request_checkout_sources(&request).expect("sources collect");
        assert_eq!(sources.len(), 3);
        assert_eq!(sources[0].source_rev.as_deref(), Some("3"));
        assert_eq!(sources[1].source_package, "bar");
        assert_eq!(sources[1].source_rev.as_deref(), Some("7"));
        assert_eq!(sources[2].source_package, "baz");
        assert_eq!(sources[2].source_rev, None);
    }

    #[test]
    fn request_checkout_sources_refuses_two_revisions_of_one_source() {
        let request = checkout_request(vec![
            checkout_submit_action("home:alice", "foo", Some("3")),
            checkout_submit_action("home:alice", "foo", Some("4")),
        ]);
        let err = request_checkout_sources(&request).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.to_string().contains("two revisions"));
    }

    #[test]
    fn request_checkout_sources_refuses_a_request_without_a_source() {
        let request = checkout_request(vec![RequestAction::Delete {
            target_project: "devel:example".to_string(),
            target_package: Some("foo".to_string()),
            target_repository: None,
        }]);
        let err = request_checkout_sources(&request).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.to_string().contains("nothing to check out"));
    }

    #[test]
    fn add_review_posts_addreview_with_the_reason() {
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/request/42?cmd=addreview&by_user=Admin",
            "<status code=\"ok\" />",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let target = ReviewTarget::new(Some("Admin"), None, None, None).unwrap();
        obs.add_review("42", &target, "please review", &dry)
            .expect("review posts");
        let calls = http.post_calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(
            calls[0].0,
            "https://api.opensuse.org/request/42?cmd=addreview&by_user=Admin"
        );
        assert_eq!(calls[0].1, "please review");
        assert!(calls[0].2, "the review is credentialed");
    }

    #[test]
    fn add_review_by_project_and_package_names_both() {
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/request/42?cmd=addreview&by_project=openSUSE%3AFactory&by_package=foo",
            "<status code=\"ok\" />",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let target = ReviewTarget::new(None, None, Some("openSUSE:Factory"), Some("foo")).unwrap();
        obs.add_review("42", &target, "package review", &dry)
            .expect("project/package review posts");
        assert_eq!(
            http.post_calls()[0].0,
            "https://api.opensuse.org/request/42?cmd=addreview&by_project=openSUSE%3AFactory&by_package=foo"
        );
    }

    #[test]
    fn add_review_refuses_an_empty_reason() {
        // An empty reason, a whitespace-only reason, and a
        // zero-width-only reason are all refused: a reason that says
        // nothing is not a reason.
        for comment in ["", " ", "\u{200b}", "\u{feff}", "\u{200b}\u{feff} "] {
            let http = FakeHttp::new();
            let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
            let dry = DryRun::new(false);
            let target = ReviewTarget::new(Some("Admin"), None, None, None).unwrap();
            let err = obs.add_review("42", &target, comment, &dry).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidInput);
            assert!(http.post_calls().is_empty());
        }
    }

    #[test]
    fn add_review_accepts_a_padded_reason_and_sends_it_verbatim() {
        // A padded legitimate reason is accepted, and it is sent
        // verbatim — the reason travels as the POST body unchanged,
        // so the padding reaches the server as written.
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/request/42?cmd=addreview&by_user=Admin",
            "<status code=\"ok\" />",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let target = ReviewTarget::new(Some("Admin"), None, None, None).unwrap();
        obs.add_review("42", &target, "  looks good  ", &dry)
            .expect("a padded reason posts");
        let calls = http.post_calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].1, "  looks good  ");
    }

    #[test]
    fn review_target_requires_someone_and_a_project_for_a_package() {
        assert!(ReviewTarget::new(None, None, None, None).is_err());
        assert!(ReviewTarget::new(None, None, None, Some("foo")).is_err());
        assert!(ReviewTarget::new(Some(""), None, None, None).is_err());
        assert!(ReviewTarget::new(None, None, Some("not a project!"), None).is_err());
        assert!(ReviewTarget::new(None, None, Some("openSUSE:Factory"), Some("foo")).is_ok());
    }

    #[test]
    fn add_review_dry_run_records_the_plan_and_posts_nothing() {
        let http = FakeHttp::new();
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(true);
        let target = ReviewTarget::new(Some("Admin"), None, None, None).unwrap();
        obs.add_review("42", &target, "please review", &dry)
            .expect("dry-run review records");
        assert!(http.post_calls().is_empty());
        assert_eq!(
            dry.plan(),
            vec!["[dry-run] would: add a review by user Admin to submit request 42 (comment please review)".to_string()]
        );
    }

    #[test]
    fn add_review_without_credentials_fails_closed() {
        // No unauthenticated client exists: the construction
        // itself refuses with MissingCredentials before any
        // backend is contacted.
        let http = FakeHttp::new();
        let err = ObsClient::with_credentials(&http, Credentials::None)
            .err()
            .expect("a credential-less client must refuse");
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        assert!(http.get_calls().is_empty());
        assert!(http.post_calls().is_empty());
        assert!(http.put_calls().is_empty());
        assert!(http.delete_calls().is_empty());
    }

    #[test]
    fn add_review_unexpected_response_is_error() {
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/request/42?cmd=addreview&by_user=Admin",
            "<status code=\"not_found\" />",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let target = ReviewTarget::new(Some("Admin"), None, None, None).unwrap();
        let err = obs
            .add_review("42", &target, "please review", &dry)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn change_review_state_accept_posts_changereviewstate_with_the_comment() {
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/request/42?cmd=changereviewstate&newstate=accepted&by_user=Admin",
            "<status code=\"ok\" />",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let target = ReviewTarget::new(Some("Admin"), None, None, None).unwrap();
        obs.change_review_state(
            "42",
            ReviewState::Accepted,
            &target,
            "accepted by the geectl live test",
            &dry,
        )
        .expect("accept posts");
        let calls = http.post_calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(
            calls[0].0,
            "https://api.opensuse.org/request/42?cmd=changereviewstate&newstate=accepted&by_user=Admin"
        );
        assert_eq!(calls[0].1, "accepted by the geectl live test");
        assert!(calls[0].2, "the change is credentialed");
    }

    #[test]
    fn change_review_state_reopen_posts_newstate_new() {
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/request/42?cmd=changereviewstate&newstate=new&by_user=Admin",
            "<status code=\"ok\" />",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let target = ReviewTarget::new(Some("Admin"), None, None, None).unwrap();
        obs.change_review_state(
            "42",
            ReviewState::New,
            &target,
            "reopening for another look",
            &dry,
        )
        .expect("reopen posts");
        assert_eq!(
            http.post_calls()[0].0,
            "https://api.opensuse.org/request/42?cmd=changereviewstate&newstate=new&by_user=Admin"
        );
    }

    #[test]
    fn change_review_state_by_group_names_the_group() {
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/request/42?cmd=changereviewstate&newstate=declined&by_group=reviewers",
            "<status code=\"ok\" />",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let target = ReviewTarget::new(None, Some("reviewers"), None, None).unwrap();
        obs.change_review_state("42", ReviewState::Declined, &target, "not this way", &dry)
            .expect("decline posts");
        assert_eq!(
            http.post_calls()[0].0,
            "https://api.opensuse.org/request/42?cmd=changereviewstate&newstate=declined&by_group=reviewers"
        );
    }

    #[test]
    fn change_review_state_by_project_and_package_names_both() {
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/request/42?cmd=changereviewstate&newstate=accepted&by_project=openSUSE%3AFactory&by_package=foo",
            "<status code=\"ok\" />",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let target = ReviewTarget::new(None, None, Some("openSUSE:Factory"), Some("foo")).unwrap();
        obs.change_review_state("42", ReviewState::Accepted, &target, "looks good", &dry)
            .expect("project/package change posts");
        assert_eq!(
            http.post_calls()[0].0,
            "https://api.opensuse.org/request/42?cmd=changereviewstate&newstate=accepted&by_project=openSUSE%3AFactory&by_package=foo"
        );
    }

    #[test]
    fn change_review_state_refuses_obsoleted_and_superseded() {
        let http = FakeHttp::new();
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let target = ReviewTarget::new(Some("Admin"), None, None, None).unwrap();
        for state in [ReviewState::Obsoleted, ReviewState::Superseded] {
            let err = obs
                .change_review_state("42", state, &target, "nope", &dry)
                .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidInput);
        }
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn change_review_state_dry_run_records_the_plan_and_posts_nothing() {
        let http = FakeHttp::new();
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(true);
        let target = ReviewTarget::new(Some("Admin"), None, None, None).unwrap();
        obs.change_review_state("42", ReviewState::Accepted, &target, "looks good", &dry)
            .expect("dry-run change records");
        assert!(http.post_calls().is_empty());
        assert_eq!(
            dry.plan(),
            vec!["[dry-run] would: change the state of the review by user Admin on submit request 42 to accepted (comment looks good)".to_string()]
        );
    }

    #[test]
    fn change_review_state_without_credentials_fails_closed() {
        // No unauthenticated client exists: the construction
        // itself refuses with MissingCredentials before any
        // backend is contacted.
        let http = FakeHttp::new();
        let err = ObsClient::with_credentials(&http, Credentials::None)
            .err()
            .expect("a credential-less client must refuse");
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        assert!(http.get_calls().is_empty());
        assert!(http.post_calls().is_empty());
        assert!(http.put_calls().is_empty());
        assert!(http.delete_calls().is_empty());
    }

    #[test]
    fn change_review_state_unexpected_response_is_error() {
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/request/42?cmd=changereviewstate&newstate=accepted&by_user=Admin",
            "<status code=\"not_found\" />",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let target = ReviewTarget::new(Some("Admin"), None, None, None).unwrap();
        let err = obs
            .change_review_state("42", ReviewState::Accepted, &target, "looks good", &dry)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    const COMMENTS_XML: &str = r#"<comments request="42">
  <comment who="user1" when="2010-12-29T10:00:00" id="1">first comment</comment>
  <comment who="user2" when="2010-12-29T11:00:00" id="2" parent="1">a reply</comment>
</comments>"#;

    #[test]
    fn parse_comments_reads_comments_and_replies_in_order() {
        let comments = parse_comments(COMMENTS_XML).expect("comments parse");
        assert_eq!(comments.len(), 2);
        assert_eq!(comments[0].id, 1);
        assert_eq!(comments[0].who, "user1");
        assert_eq!(comments[0].when, "2010-12-29T10:00:00");
        assert_eq!(comments[0].parent_id, None);
        assert_eq!(comments[0].body, "first comment");
        assert_eq!(comments[1].id, 2);
        assert_eq!(comments[1].who, "user2");
        assert_eq!(comments[1].parent_id, Some(1));
        assert_eq!(comments[1].body, "a reply");
    }

    #[test]
    fn parse_comments_splits_the_inline_comment_anchor() {
        let xml = "<comments request=\"42\">\n  <comment who=\"user1\" when=\"2010-12-29T10:00:00\" id=\"1\">Inline comment for target: 'openSUSE:Factory/vim', file: 'src/vim.c', and line: 42:\n\nplease fix this</comment>\n</comments>";
        let comments = parse_comments(xml).expect("comments parse");
        assert_eq!(comments.len(), 1);
        assert_eq!(
            comments[0].diff,
            Some(DiffAnchor {
                target: "openSUSE:Factory/vim".to_string(),
                file: "src/vim.c".to_string(),
                line: 42,
            })
        );
        assert_eq!(comments[0].body, "please fix this");
    }

    #[test]
    fn split_inline_comment_rejects_near_misses() {
        // The shape must be exact: a plain comment, a missing line
        // separator, a non-numeric line, and an empty target or file
        // all read as plain comments with their bodies untouched.
        for body in [
            "first comment",
            "Inline comment for target: 'a/b', file: 'f.c', and line: 42: no blank line",
            "Inline comment for target: 'a/b', file: 'f.c', and line: many:\n\nbody",
            "Inline comment for target: '', file: 'f.c', and line: 42:\n\nbody",
            "Inline comment for target: 'a/b', file: '', and line: 42:\n\nbody",
        ] {
            assert_eq!(split_inline_comment(body).0, None, "body: {body}");
        }
    }

    #[test]
    fn parse_comments_empty_is_empty() {
        assert_eq!(
            parse_comments("<comments request=\"42\"></comments>"),
            Some(Vec::new())
        );
        assert_eq!(
            parse_comments("<comments request=\"42\" />"),
            Some(Vec::new())
        );
    }

    #[test]
    fn parse_comments_rejects_a_malformed_document() {
        assert_eq!(parse_comments("not xml at all"), None);
        // A slash separated from `>` is not self-closing at the root.
        assert_eq!(parse_comments("<comments / >"), None);
        assert_eq!(
            parse_comments("<comments request=\"42\"><note>hi</note></comments>"),
            None
        );
        assert_eq!(
            parse_comments(
                "<comments request=\"42\"><comment who=\"user1\">no id</comment></comments>"
            ),
            None
        );
    }

    #[test]
    fn request_parsers_judge_duplicate_attributes() {
        // Duplicate attributes on the root, an action, its
        // source/target, and a comment refuse, never
        // first-wins.
        let action = "<action type=\"submit\"><source project=\"a\" package=\"foo\"/><target project=\"b\" package=\"foo\"/></action><state name=\"new\"/>";
        assert!(
            parse_request(&format!(
                "<request id=\"1\" id=\"2\" creator=\"alice\">{action}</request>"
            ))
            .is_none()
        );
        assert!(
            parse_request(
                "<request id=\"1\" creator=\"alice\"><action type=\"submit\" type=\"delete\"><source project=\"a\" package=\"foo\"/><target project=\"b\" package=\"foo\"/></action><state name=\"new\"/></request>"
            )
            .is_none()
        );
        assert!(
            parse_request(
                "<request id=\"1\" creator=\"alice\"><action type=\"submit\"><source project=\"a\" project=\"x\" package=\"foo\"/><target project=\"b\" package=\"foo\"/></action><state name=\"new\"/></request>"
            )
            .is_none()
        );
        assert!(
            parse_request(
                "<request id=\"1\" creator=\"alice\"><action type=\"submit\"><source project=\"a\" package=\"foo\"/><target project=\"b\" package=\"foo\" package=\"bar\"/></action><state name=\"new\"/></request>"
            )
            .is_none()
        );
        assert!(parse_comments("<comments request=\"42\" request=\"43\"></comments>").is_none());
        assert!(
            parse_comments(
                "<comments request=\"42\"><comment who=\"user1\" who=\"user2\" when=\"2010-12-29T10:00:00\" id=\"1\">hi</comment></comments>"
            )
            .is_none()
        );
    }

    #[test]
    fn parse_root_strips_only_a_well_formed_xml_prolog() {
        // A well-formed prolog is stripped.
        assert_eq!(
            parse_comments("<?xml version=\"1.0\"?><comments request=\"42\"></comments>"),
            Some(Vec::new())
        );
        // `<?xmlfoo` is not a prolog: the document does not parse.
        assert_eq!(
            parse_comments("<?xmlfoo version=\"1.0\"?><comments request=\"42\"></comments>"),
            None
        );
        // An unterminated prolog is not stripped either.
        assert_eq!(
            parse_comments("<?xml version=\"1.0\"<comments request=\"42\"></comments>"),
            None
        );
    }

    #[test]
    fn list_comments_returns_the_parsed_comments() {
        let http =
            FakeHttp::new().with_get("https://api.opensuse.org/comments/request/42", COMMENTS_XML);
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let comments = obs.list_comments("42").expect("comments list");
        assert_eq!(comments.len(), 2);
        assert_eq!(comments[1].parent_id, Some(1));
        let calls = http.get_calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, "https://api.opensuse.org/comments/request/42");
        assert!(calls[0].1, "the list is credentialed");
    }

    #[test]
    fn list_comments_refuses_a_document_naming_another_request() {
        // A comments document naming a different request is
        // not this request's comments, however well formed.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/comments/request/42",
            "<comments request=\"43\"></comments>",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = obs.list_comments("42").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(err.to_string().contains("43"), "{err}");
        assert!(err.to_string().contains("42"), "{err}");
    }

    #[test]
    fn list_comments_without_credentials_fails_closed() {
        // No unauthenticated client exists: the construction
        // itself refuses with MissingCredentials before any
        // backend is contacted.
        let http = FakeHttp::new();
        let err = ObsClient::with_credentials(&http, Credentials::None)
            .err()
            .expect("a credential-less client must refuse");
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        assert!(http.get_calls().is_empty());
        assert!(http.post_calls().is_empty());
        assert!(http.put_calls().is_empty());
        assert!(http.delete_calls().is_empty());
    }

    #[test]
    fn list_comments_unexpected_response_is_error() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/comments/request/42",
            "not comments at all",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = obs.list_comments("42").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn add_comment_posts_the_comment_as_plain_text() {
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/comments/request/42",
            "<status code=\"ok\" />",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        obs.add_comment("42", "looks good to me", None, None, &dry)
            .expect("comment posts");
        let calls = http.post_calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, "https://api.opensuse.org/comments/request/42");
        assert_eq!(calls[0].1, "looks good to me");
        assert!(calls[0].2, "the comment is credentialed");
    }

    #[test]
    fn add_comment_reply_names_its_parent() {
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/comments/request/42?parent_id=1",
            "<status code=\"ok\" />",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        obs.add_comment("42", "agreed", Some("1"), None, &dry)
            .expect("reply posts");
        assert_eq!(
            http.post_calls()[0].0,
            "https://api.opensuse.org/comments/request/42?parent_id=1"
        );
    }

    #[test]
    fn add_comment_refuses_an_empty_body() {
        let http = FakeHttp::new();
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let err = obs.add_comment("42", "", None, None, &dry).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn add_comment_refuses_a_blank_body() {
        // Whitespace only is no comment either: the validator
        // trims, so a blank body fails before the post.
        let http = FakeHttp::new();
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let err = obs
            .add_comment("42", "  \n\t ", None, None, &dry)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn add_comment_dry_run_records_the_plan_and_posts_nothing() {
        let http = FakeHttp::new();
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(true);
        obs.add_comment("42", "looks good to me", None, None, &dry)
            .expect("dry-run comment records");
        assert!(http.post_calls().is_empty());
        assert_eq!(
            dry.plan(),
            vec![
                "[dry-run] would: comment on submit request 42 (comment looks good to me)"
                    .to_string()
            ]
        );
    }

    #[test]
    fn add_comment_without_credentials_fails_closed() {
        // No unauthenticated client exists: the construction
        // itself refuses with MissingCredentials before any
        // backend is contacted.
        let http = FakeHttp::new();
        let err = ObsClient::with_credentials(&http, Credentials::None)
            .err()
            .expect("a credential-less client must refuse");
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        assert!(http.get_calls().is_empty());
        assert!(http.post_calls().is_empty());
        assert!(http.put_calls().is_empty());
        assert!(http.delete_calls().is_empty());
    }

    #[test]
    fn add_comment_unexpected_response_is_error() {
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/comments/request/42",
            "<status code=\"not_found\" />",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let err = obs
            .add_comment("42", "looks good to me", None, None, &dry)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn add_comment_diff_anchor_posts_the_diff_params() {
        let http = FakeHttp::new()
            .with_post(
                "https://api.opensuse.org/comments/request/42?target_project=openSUSE%3AFactory&target_package=vim&filename=vim.spec&diff_line_number=42&source_rev=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa&target_rev=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                "<status code=\"ok\" />",
            )
            .with_get_sequence(
                "https://api.opensuse.org/comments/request/42",
                &[
                    "<comments request=\"42\"></comments>",
                    "<comments request=\"42\"><comment id=\"9\" who=\"scarabeus_iv\" when=\"2026-11-22T19:53:58Z\">Inline comment for target: 'openSUSE:Factory/vim', file: 'vim.spec', and line: 42:\n\nplease fix</comment></comments>",
                ],
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let diff = DiffPosition::new(
            None,
            Some("vim.spec"),
            Some(42),
            Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
            Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
        )
        .expect("diff position validates")
        .expect("diff position present");
        let anchor = CommentAnchor::new(Some("openSUSE:Factory"), Some("vim"), None, Some(diff))
            .expect("anchor validates");
        obs.add_comment("42", "please fix", None, Some(&anchor), &DryRun::new(false))
            .expect("diff comment posts");
        let calls = http.post_calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].1, "please fix");
    }

    #[test]
    fn add_comment_action_id_and_file_index_post_the_params() {
        let http = FakeHttp::new()
            .with_post(
                "https://api.opensuse.org/comments/request/42?action_id=7&diff_file_index=0&diff_line_number=1",
                "<status code=\"ok\" />",
            )
            .with_get_sequence(
                "https://api.opensuse.org/comments/request/42",
                &[
                    "<comments request=\"42\"></comments>",
                    "<comments request=\"42\"><comment id=\"9\" who=\"scarabeus_iv\" when=\"2026-11-22T19:53:58Z\">Inline comment for target: 'openSUSE:Factory/vim', file: 'vim.spec', and line: 1:\n\nnit</comment></comments>",
                ],
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let diff = DiffPosition::new(Some(0), None, Some(1), None, None)
            .expect("diff position validates")
            .expect("diff position present");
        let anchor =
            CommentAnchor::new(None, None, Some("7"), Some(diff)).expect("anchor validates");
        obs.add_comment("42", "nit", None, Some(&anchor), &DryRun::new(false))
            .expect("diff comment posts");
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn add_comment_target_without_diff_posts_a_plain_action_comment() {
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/comments/request/42?target_project=openSUSE%3AFactory&target_package=vim",
            "<status code=\"ok\" />",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let anchor = CommentAnchor::new(Some("openSUSE:Factory"), Some("vim"), None, None)
            .expect("anchor validates");
        obs.add_comment("42", "note", None, Some(&anchor), &DryRun::new(false))
            .expect("action comment posts");
        assert_eq!(http.post_calls().len(), 1);
        // No diff position: the comment list carries no action
        // placement to verify against, so no re-read runs and
        // the landing is unverified (the CLI reports it so).
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn add_comment_diff_anchor_fails_when_the_server_creates_a_plain_comment() {
        // A server without diff-comment create ignores the
        // anchor parameters and creates a plain comment: the
        // re-read carries no diff anchor, so the post fails
        // instead of reporting an anchored comment.
        let http = FakeHttp::new()
            .with_post(
                "https://api.opensuse.org/comments/request/42?target_project=openSUSE%3AFactory&target_package=vim&filename=vim.spec&diff_line_number=42",
                "<status code=\"ok\" />",
            )
            .with_get_sequence(
                "https://api.opensuse.org/comments/request/42",
                &[
                    "<comments request=\"42\"></comments>",
                    "<comments request=\"42\"><comment id=\"9\" who=\"scarabeus_iv\" when=\"2026-11-22T19:53:58Z\">please fix</comment></comments>",
                ],
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let diff = DiffPosition::new(None, Some("vim.spec"), Some(42), None, None)
            .expect("diff position validates")
            .expect("diff position present");
        let anchor = CommentAnchor::new(Some("openSUSE:Factory"), Some("vim"), None, Some(diff))
            .expect("anchor validates");
        let err = obs
            .add_comment("42", "please fix", None, Some(&anchor), &DryRun::new(false))
            .expect_err("a plain re-read must not pass as a diff comment");
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.to_string().contains("plain request comment"),
            "the error names the plain landing: {err}"
        );
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn add_comment_diff_anchor_baseline_read_failure_fails_before_posting() {
        let http = FakeHttp::new().with_get_error(
            "https://api.opensuse.org/comments/request/42",
            ErrorKind::NetworkError,
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let diff = DiffPosition::new(None, Some("vim.spec"), Some(42), None, None)
            .expect("diff position validates")
            .expect("diff position present");
        let anchor = CommentAnchor::new(Some("openSUSE:Factory"), Some("vim"), None, Some(diff))
            .expect("anchor validates");
        let err = obs
            .add_comment("42", "please fix", None, Some(&anchor), &DryRun::new(false))
            .expect_err("no baseline, no post");
        assert_eq!(err.kind(), ErrorKind::NetworkError);
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn add_comment_refuses_a_parent_with_an_anchor() {
        let http = FakeHttp::new();
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let anchor = CommentAnchor::new(Some("openSUSE:Factory"), Some("vim"), None, None)
            .expect("anchor validates");
        let err = obs
            .add_comment("42", "note", Some("1"), Some(&anchor), &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn add_comment_dry_run_plan_names_the_anchor() {
        let http = FakeHttp::new();
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(true);
        let diff = DiffPosition::new(None, Some("vim.spec"), Some(42), None, None)
            .expect("diff position validates")
            .expect("diff position present");
        let anchor = CommentAnchor::new(Some("openSUSE:Factory"), Some("vim"), None, Some(diff))
            .expect("anchor validates");
        obs.add_comment("42", "please fix", None, Some(&anchor), &dry)
            .expect("dry-run diff comment records");
        assert!(http.post_calls().is_empty());
        assert_eq!(
            dry.plan(),
            vec![
                "[dry-run] would: comment on submit request 42 on openSUSE:Factory/vim vim.spec:42 (comment please fix)"
                    .to_string()
            ]
        );
    }

    #[test]
    fn diff_position_refuses_partial_and_ambiguous_shapes() {
        // A line with no file, a file with no line, both file
        // forms, a zero line, and a revision pin with no diff
        // position are each refused rather than sent half-formed
        // or silently dropped.
        for (index, filename, line, source_rev) in [
            (None, None, Some(1), None),
            (Some(0), None, None, None),
            (None, Some("vim.spec"), None, None),
            (Some(0), Some("vim.spec"), Some(1), None),
            (Some(0), None, Some(0), None),
            (None, None, None, Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")),
            (None, Some(""), Some(1), None),
        ] {
            let err = DiffPosition::new(index, filename, line, source_rev, None)
                .expect_err("partial diff position refuses");
            assert_eq!(err.kind(), ErrorKind::InvalidInput);
        }
        assert_eq!(
            DiffPosition::new(None, None, None, None, None).expect("empty validates"),
            None
        );
    }

    #[test]
    fn comment_anchor_refuses_a_package_without_its_project_and_bad_names() {
        for (project, package, action_id) in [
            (None, Some("vim"), None),
            (Some(""), None, None),
            (Some("openSUSE/Factory"), None, None),
            (Some("openSUSE:Factory"), Some(""), None),
            (None, None, Some("0")),
            (None, None, Some("x")),
        ] {
            let err = CommentAnchor::new(project, package, action_id, None)
                .expect_err("bad anchor refuses");
            assert_eq!(err.kind(), ErrorKind::InvalidInput);
        }
    }

    #[test]
    fn comment_anchor_refuses_target_and_action_id_together() {
        // The action is selected by target or by action id, not
        // both: a contradictory pair has no defined precedence.
        for (project, package) in [
            (Some("openSUSE:Factory"), None),
            (Some("openSUSE:Factory"), Some("vim")),
        ] {
            let err = CommentAnchor::new(project, package, Some("7"), None)
                .expect_err("target beside action id refuses");
            assert_eq!(err.kind(), ErrorKind::InvalidInput);
        }
        let field_built = CommentAnchor {
            target_project: Some("openSUSE:Factory".to_string()),
            target_package: None,
            action_id: Some(7),
            diff: None,
        };
        assert_eq!(
            field_built.validate().unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
    }

    #[test]
    fn comment_anchor_bad_action_id_error_names_the_action_id() {
        let err =
            CommentAnchor::new(None, None, Some("x"), None).expect_err("bad action id refuses");
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.to_string().contains("action id"),
            "the error labels the action id: {err}"
        );
        assert!(
            !err.to_string().contains("request id"),
            "the error does not blame the request id: {err}"
        );
    }

    #[test]
    fn request_diff_plain_posts_diff_and_returns_the_body() {
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/request/42?cmd=diff",
            "diff --git a/foo b/foo\n",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let diff = obs.request_diff("42", false).expect("diff reads");
        assert_eq!(diff, "diff --git a/foo b/foo\n");
        let calls = http.post_calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, "https://api.opensuse.org/request/42?cmd=diff");
        assert_eq!(calls[0].1, "");
        assert!(calls[0].2, "the diff read is credentialed");
    }

    #[test]
    fn request_diff_xml_adds_the_view_param() {
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/request/42?cmd=diff&view=xml",
            "<request id=\"42\"></request>",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let diff = obs.request_diff("42", true).expect("xml diff reads");
        assert_eq!(diff, "<request id=\"42\"></request>");
        assert_eq!(
            http.post_calls()[0].0,
            "https://api.opensuse.org/request/42?cmd=diff&view=xml"
        );
    }

    /// A two-action submit request as the diff read renders it:
    /// each action carries its own sourcediff with its own target
    /// revision.
    const MULTI_ACTION_DIFF_XML: &str = r#"<request creator="alice" id="42">
  <action type="submit">
    <source project="home:alice:branches:devel:example" package="foo" rev="3"/>
    <target project="devel:example" package="foo"/>
    <sourcediff key="aaa">
      <old project="devel:example" package="foo" rev="7" srcmd5="11111111111111111111111111111111"/>
      <new project="home:alice:branches:devel:example" package="foo" rev="3" srcmd5="22222222222222222222222222222222"/>
      <files>
        <file state="changed">
          <old name="foo.spec" md5="33333333333333333333333333333333" size="100"/>
          <new name="foo.spec" md5="44444444444444444444444444444444" size="101"/>
          <diff lines="3">--- foo.spec
+++ foo.spec
@@ -1 +1 @@
-Version: 1
+Version: 2 &lt;beta&gt;
</diff>
        </file>
        <file state="added">
          <new name="foo.changes" md5="55555555555555555555555555555555" size="20"/>
          <diff lines="1">+entry
</diff>
        </file>
      </files>
      <issues>
        <issue state="open" tracker="bnc" name="123" label="bnc#123" url="https://bugzilla.example/123"/>
      </issues>
    </sourcediff>
  </action>
  <action type="submit">
    <source project="home:alice:branches:devel:example" package="bar" rev="1"/>
    <target project="devel:example" package="bar"/>
    <sourcediff key="bbb">
      <old project="devel:example" package="bar" rev="2" srcmd5="66666666666666666666666666666666"/>
      <new project="home:alice:branches:devel:example" package="bar" rev="1" srcmd5="77777777777777777777777777777777"/>
      <files/>
    </sourcediff>
  </action>
  <state name="new" when="2026-12-27T00:00:00" who="alice"/>
</request>"#;

    #[test]
    fn parse_request_reads_per_action_sourcediffs_typed() {
        let request = parse_request(MULTI_ACTION_DIFF_XML).expect("diff document parses");
        assert_eq!(request.actions.len(), 2);
        assert_eq!(request.action_diffs.len(), 2);
        let first = request.action_diffs[0].as_ref().expect("first diff");
        assert_eq!(first.key, "aaa");
        let old = first.old.as_ref().expect("old endpoint");
        assert_eq!(old.project, "devel:example");
        assert_eq!(old.package, "foo");
        assert_eq!(old.rev, "7");
        assert_eq!(old.srcmd5, "11111111111111111111111111111111");
        let new = first.new.as_ref().expect("new endpoint");
        assert_eq!(new.srcmd5, "22222222222222222222222222222222");
        assert_eq!(first.files.len(), 2);
        assert_eq!(first.files[0].state, "changed");
        assert_eq!(
            first.files[0].old.as_ref().map(|side| side.name.as_str()),
            Some("foo.spec")
        );
        assert_eq!(first.files[0].diff_lines, 3);
        assert!(first.files[0].diff_text.contains("+Version: 2 <beta>"));
        assert!(first.files[1].old.is_none());
        assert_eq!(first.issues.len(), 1);
        assert_eq!(first.issues[0].tracker, "bnc");
        let second = request.action_diffs[1].as_ref().expect("second diff");
        assert_eq!(
            second.old.as_ref().map(|old| old.srcmd5.as_str()),
            Some("66666666666666666666666666666666")
        );
        assert!(second.files.is_empty());
        // Structural round-trip: the rendered document reads back
        // as the same request, diffs included.
        let reparsed = parse_request(&request.to_xml()).expect("rendered document parses");
        assert_eq!(reparsed, request);
    }

    #[test]
    fn parse_request_without_sourcediff_reads_diffs_as_not_read() {
        let xml = request_document_with_action(
            r#"<action type="submit"><source project="home:alice" package="foo" rev="1"/><target project="devel:example" package="foo"/></action>"#,
        );
        let request = parse_request(&xml).expect("plain document parses");
        assert!(
            request.action_diffs.is_empty(),
            "no sourcediff anywhere reads as not-read, never as no-change"
        );
    }

    #[test]
    fn parse_request_refuses_malformed_sourcediff() {
        // Missing srcmd5 on the old endpoint: the diff cannot bind
        // a consumer to the exact target revision, so the whole
        // document refuses instead of reading an unpinned side.
        let xml = MULTI_ACTION_DIFF_XML.replace(
            r#" rev="7" srcmd5="11111111111111111111111111111111""#,
            r#" rev="7""#,
        );
        assert!(parse_request(&xml).is_none());
        // A sourcediff on a non-differ action is unmodelled shape.
        let xml = request_document_with_action(
            r#"<action type="add_role"><target project="devel:example" package="foo"/><person name="bob" role="maintainer"/><sourcediff key="x"><files/></sourcediff></action>"#,
        );
        assert!(parse_request(&xml).is_none());
        // An unknown child inside the sourcediff fails closed.
        let xml = MULTI_ACTION_DIFF_XML.replace("<files/>", "<bogus/>");
        assert!(parse_request(&xml).is_none());
        // An empty sourcediff, one with no endpoint, and one
        // with endpoints but no <files> wrapper are no server
        // shape: a present diff with nothing in it must not
        // read as a judged no-change.
        for diff in [
            r#"<sourcediff key="k"></sourcediff>"#,
            r#"<sourcediff key="k"><files/></sourcediff>"#,
            r#"<sourcediff key="k"><issues/></sourcediff>"#,
            r#"<sourcediff key="k"><old project="devel:example" package="foo" rev="7" srcmd5="11111111111111111111111111111111"/></sourcediff>"#,
            // Endpoint and file-side hashes are lowercase md5s
            // (acceptinfo hashes keep their either-case
            // tolerance): a garbage srcmd5 must not be carried
            // as the pinned target revision.
            r#"<sourcediff key="k"><old project="devel:example" package="foo" rev="7" srcmd5="garbage"/><files/></sourcediff>"#,
            r#"<sourcediff key="k"><new project="home:alice" package="foo" rev="3" srcmd5="2222"/><files/></sourcediff>"#,
            r#"<sourcediff key="k"><new project="home:alice" package="foo" rev="3" srcmd5="22222222222222222222222222222222"/><files><file state="changed"><old name="foo.spec" md5="garbage" size="1"/><diff lines="1">+x</diff></file></files></sourcediff>"#,
            // A file entry naming neither side is the same
            // empty shape one level down.
            r#"<sourcediff key="k"><new project="home:alice" package="foo" rev="3" srcmd5="22222222222222222222222222222222"/><files><file state="changed"><diff lines="1">+x</diff></file></files></sourcediff>"#,
        ] {
            let xml = request_document_with_action(&format!(
                r#"<action type="submit"><source project="home:alice" package="foo" rev="3"/><target project="devel:example" package="foo"/>{diff}</action>"#
            ));
            assert!(parse_request(&xml).is_none(), "diff: {diff}");
        }
    }

    #[test]
    fn parse_request_refuses_loose_sourcediff_shapes() {
        // Residual loose shapes: none of these is a server shape,
        // and none may read as a judged diff. Each mutation keeps
        // the rest of the recorded-shape document intact, so the
        // refusal is the mutated shape alone.
        let issue = r#"<issue state="open" tracker="bnc" name="123" label="bnc#123" url="https://bugzilla.example/123"/>"#;
        let mut refused: Vec<String> = Vec::new();
        // An issue entry with any empty or blank attribute, a
        // non-URL url, junk inner text or markup, or an attribute
        // the model does not carry.
        for mutated in [
            issue.replace(r#"state="open""#, r#"state="""#),
            issue.replace(r#"tracker="bnc""#, r#"tracker="""#),
            issue.replace(r#"name="123""#, r#"name="""#),
            issue.replace(r#"label="bnc#123""#, r#"label="""#),
            issue.replace(r#"url="https://bugzilla.example/123""#, r#"url="""#),
            issue.replace(r#"state="open""#, r#"state=" ""#),
            issue.replace(r#"url="https://bugzilla.example/123""#, r#"url="garbage""#),
            issue.replace("/>", ">junk</issue>"),
            issue.replace("/>", "><bogus/></issue>"),
            issue.replace("/>", r#" extra="1"/>"#),
        ] {
            refused.push(MULTI_ACTION_DIFF_XML.replace(issue, &mutated));
        }
        // Uppercase hashes: the pin compare is exact, so an
        // uppercase srcmd5 or file md5 is malformed, not a pin
        // that merely fails to match.
        refused.push(MULTI_ACTION_DIFF_XML.replace(
            "11111111111111111111111111111111",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        ));
        refused.push(MULTI_ACTION_DIFF_XML.replace(
            "33333333333333333333333333333333",
            "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC",
        ));
        // The endpoint rev is a canonical revision number or a
        // lowercase md5: garbage, signed, leading-zero, and zero
        // spellings are not server shapes.
        for rev in ["garbage!!", "+7", "007", "0", "-7", "7 "] {
            refused.push(MULTI_ACTION_DIFF_XML.replace(r#"rev="7""#, &format!(r#"rev="{rev}""#)));
        }
        // File size and diff lines are canonical counts: a sign
        // or a leading zero is not a server rendering.
        for (from, to) in [
            (r#"size="100""#, r#"size="+100""#),
            (r#"size="100""#, r#"size="0100""#),
            (r#"size="100""#, r#"size=" 100""#),
            (r#"lines="3""#, r#"lines="+3""#),
            (r#"lines="3""#, r#"lines="03""#),
        ] {
            refused.push(MULTI_ACTION_DIFF_XML.replace(from, to));
        }
        // An attribute the model does not carry, on any element
        // of the diff, is unmodelled content, not decoration to
        // drop silently.
        for (from, to) in [
            (
                r#"<sourcediff key="aaa">"#,
                r#"<sourcediff key="aaa" extra="1">"#,
            ),
            (
                r#"<old project="devel:example" package="foo" rev="7""#,
                r#"<old project="devel:example" package="foo" rev="7" extra="1""#,
            ),
            ("<files>", r#"<files extra="1">"#),
            ("<issues>", r#"<issues extra="1">"#),
            (
                r#"<file state="changed">"#,
                r#"<file state="changed" extra="1">"#,
            ),
            (
                r#"<old name="foo.spec" md5="33333333333333333333333333333333" size="100"/>"#,
                r#"<old name="foo.spec" md5="33333333333333333333333333333333" size="100" extra="1"/>"#,
            ),
            (r#"<diff lines="3">"#, r#"<diff lines="3" extra="1">"#),
        ] {
            refused.push(MULTI_ACTION_DIFF_XML.replace(from, to));
        }
        // Blank coordinates and names name nothing.
        for diff in [
            r#"<sourcediff key=" "><new project="home:alice" package="foo" rev="3" srcmd5="22222222222222222222222222222222"/><files/></sourcediff>"#,
            r#"<sourcediff key="k"><new project=" " package="foo" rev="3" srcmd5="22222222222222222222222222222222"/><files/></sourcediff>"#,
            r#"<sourcediff key="k"><new project="home:alice" package=" " rev="3" srcmd5="22222222222222222222222222222"/><files/></sourcediff>"#,
            r#"<sourcediff key="k"><new project="home:alice" package="foo" rev="3" srcmd5="22222222222222222222222222222"/><files><file state=" "><new name="foo.spec" md5="44444444444444444444444444444444" size="1"/><diff lines="1">+x</diff></file></files></sourcediff>"#,
            r#"<sourcediff key="k"><new project="home:alice" package="foo" rev="3" srcmd5="22222222222222222222222222222"/><files><file state="added"><new name=" " md5="44444444444444444444444444444444" size="1"/><diff lines="1">+x</diff></file></files></sourcediff>"#,
        ] {
            refused.push(request_document_with_action(&format!(
                r#"<action type="submit"><source project="home:alice" package="foo" rev="3"/><target project="devel:example" package="foo"/>{diff}</action>"#
            )));
        }
        for xml in &refused {
            assert!(parse_request(xml).is_none(), "xml: {xml}");
        }
        // The plausible server shapes still parse: an endpoint
        // rev spelled as the lowercase srcmd5 it diffed, and a
        // zero-size file side with zero diff lines.
        let xml = MULTI_ACTION_DIFF_XML
            .replace(r#"rev="7""#, r#"rev="11111111111111111111111111111111""#);
        assert!(parse_request(&xml).is_some(), "md5 rev parses: {xml}");
        let xml = MULTI_ACTION_DIFF_XML
            .replace(r#"size="100""#, r#"size="0""#)
            .replace(r#"lines="3""#, r#"lines="0""#);
        assert!(parse_request(&xml).is_some(), "zero counts parse: {xml}");
        // A truncated binary diff renders `shown` beside
        // `lines`, as the live server does; a shown count past
        // the line count, or in a non-canonical spelling,
        // refuses.
        let xml = MULTI_ACTION_DIFF_XML.replace(
            r#"<diff lines="1">+entry
</diff>"#,
            r#"<diff lines="1" shown="0"/>"#,
        );
        let request = parse_request(&xml).expect("shown parses");
        let diff = request.action_diffs[0].as_ref().expect("first diff");
        assert_eq!(
            diff.files[0].diff_shown, None,
            "absent shown is fully shown"
        );
        assert_eq!(diff.files[1].diff_shown, Some(0), "shown carried typed");
        // Structural round-trip: the rendered document carries
        // `shown` back and reads as the same request.
        assert!(request.to_xml().contains(r#"shown="0""#));
        assert_eq!(parse_request(&request.to_xml()), Some(request));
        for shown in ["2", "+0", "00", "0&bogus;", "0&1"] {
            let xml = MULTI_ACTION_DIFF_XML.replace(
                r#"<diff lines="1">+entry
</diff>"#,
                &format!(r#"<diff lines="1" shown="{shown}"/>"#),
            );
            assert!(parse_request(&xml).is_none(), "shown={shown}: {xml}");
        }
        // Padded identifier values are not server renderings: a
        // padded key/project/package/state/tracker/name would
        // fail every downstream exact compare, so it refuses
        // here instead of reading as a judged diff. Free-text
        // values (file name, issue label) keep internal spaces.
        for (from, to) in [
            (r#"key="aaa""#, r#"key=" aaa ""#),
            (
                r#"<old project="devel:example""#,
                r#"<old project=" devel:example ""#,
            ),
            (r#"package="foo" rev="7""#, r#"package=" foo " rev="7""#),
            (r#"<file state="changed">"#, r#"<file state=" changed ">"#),
            (r#"state="open""#, r#"state=" open ""#),
            (r#"tracker="bnc""#, r#"tracker=" bnc ""#),
            (r#"name="123""#, r#"name=" 123 ""#),
            // An md5-form rev that is not the endpoint srcmd5
            // names a different revision than the one diffed.
            (r#"rev="7""#, r#"rev="99999999999999999999999999999999""#),
            // Tracker urls with no host, userinfo instead of a
            // host, or control characters name no issue page.
            (
                r#"url="https://bugzilla.example/123""#,
                r#"url="https://@/123""#,
            ),
            (
                r#"url="https://bugzilla.example/123""#,
                r#"url="https:///123""#,
            ),
            (
                r#"url="https://bugzilla.example/123""#,
                "url=\"https://bugzilla.example/\u{1}123\"",
            ),
        ] {
            let xml = MULTI_ACTION_DIFF_XML.replace(from, to);
            assert!(parse_request(&xml).is_none(), "padded/url {to}: {xml}");
        }
        // A bare ampersand or an unknown entity in any
        // sourcediff attribute is malformed XML, not text to
        // carry verbatim; a port past the u16 range, an
        // underscore or double-dot host, and a bracketed
        // non-IPv6 host name no issue page.
        for (from, to) in [
            (r#"key="aaa""#, r#"key="a&bogus;b""#),
            (r#"label="bnc#123""#, r#"label="a &bogus; b""#),
            (
                r#"url="https://bugzilla.example/123""#,
                r#"url="https://bugzilla.example/show?id=1&v=2""#,
            ),
            (
                r#"url="https://bugzilla.example/123""#,
                r#"url="https://bugzilla.example:99999999999999999999/123""#,
            ),
            (
                r#"url="https://bugzilla.example/123""#,
                r#"url="https://bug_zilla.example/123""#,
            ),
            (
                r#"url="https://bugzilla.example/123""#,
                r#"url="https://bugzilla..example/123""#,
            ),
            (
                r#"url="https://bugzilla.example/123""#,
                r#"url="https://[v1.fe]/123""#,
            ),
        ] {
            let xml = MULTI_ACTION_DIFF_XML.replace(from, to);
            assert!(parse_request(&xml).is_none(), "entity/host {to}: {xml}");
        }
        // A bracketed IPv6 host with an in-range port parses.
        let xml = MULTI_ACTION_DIFF_XML.replace(
            r#"url="https://bugzilla.example/123""#,
            r#"url="https://[2001:db8::1]:8443/123""#,
        );
        assert!(parse_request(&xml).is_some(), "ipv6 url: {xml}");
        // Entity references in issue attributes read unescaped
        // once, as XML renders them: a tracker url with a query
        // string and a label with an ampersand carry their real
        // values and round-trip structurally.
        let xml = MULTI_ACTION_DIFF_XML
            .replace(r#"label="bnc#123""#, r#"label="a &amp; b""#)
            .replace(
                r#"url="https://bugzilla.example/123""#,
                r#"url="https://bugzilla.example/show?id=1&amp;v=2""#,
            );
        let request = parse_request(&xml).expect("entity issue parses");
        let issue = &request.action_diffs[0].as_ref().expect("diff").issues[0];
        assert_eq!(issue.label, "a & b");
        assert_eq!(issue.url, "https://bugzilla.example/show?id=1&v=2");
        assert_eq!(parse_request(&request.to_xml()), Some(request));
        // URL schemes are case-insensitive: an uppercase scheme
        // is the same tracker page, carried verbatim.
        let xml = MULTI_ACTION_DIFF_XML.replace(
            r#"url="https://bugzilla.example/123""#,
            r#"url="HTTPS://bugzilla.example/123""#,
        );
        assert!(parse_request(&xml).is_some(), "uppercase scheme: {xml}");
        // A file name with an internal space is a real name.
        let xml = MULTI_ACTION_DIFF_XML.replace("foo.spec", "foo bar.spec");
        assert!(parse_request(&xml).is_some(), "spaced file name: {xml}");
    }

    #[test]
    fn show_request_with_action_diffs_reads_the_diff_document() {
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/request/42?cmd=diff&view=xml",
            MULTI_ACTION_DIFF_XML,
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let request = obs
            .show_request_with_action_diffs("42")
            .expect("diff document reads");
        assert_eq!(request.action_diffs.len(), request.actions.len());
        assert!(request.action_diffs.iter().all(Option::is_some));
        let calls = http.post_calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(
            calls[0].0,
            "https://api.opensuse.org/request/42?cmd=diff&view=xml"
        );
    }

    #[test]
    fn show_request_with_action_diffs_refuses_a_wrong_id_document() {
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/request/42?cmd=diff&view=xml",
            &MULTI_ACTION_DIFF_XML.replace(r#"id="42""#, r#"id="43""#),
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = obs
            .show_request_with_action_diffs("42")
            .expect_err("a document naming another request refuses");
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn request_diff_without_credentials_fails_closed() {
        // No unauthenticated client exists: the construction
        // itself refuses with MissingCredentials before any
        // backend is contacted.
        let http = FakeHttp::new();
        let err = ObsClient::with_credentials(&http, Credentials::None)
            .err()
            .expect("a credential-less client must refuse");
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        assert!(http.get_calls().is_empty());
        assert!(http.post_calls().is_empty());
        assert!(http.put_calls().is_empty());
        assert!(http.delete_calls().is_empty());
    }

    #[test]
    fn search_requests_returns_parsed_requests() {
        let collection =
            format!("<collection matches=\"2\">\n{REQUEST1_XML}\n{REQUEST2_XML}\n</collection>");
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/search/request?match=%28%40id%3D%2742%27%20or%20%40id%3D%27123%27%29%20and%20state%5B%40name%3D%27new%27%20or%20%40name%3D%27review%27%20or%20%40name%3D%27declined%27%5D",
            &collection,
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let search = RequestSearch::new().request_ids(vec![42, 123]);
        let requests = obs.search_requests(&search).expect("search parses");
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[0].id, 42);
        assert_eq!(requests[1].id, 123);
        let calls = http.get_calls();
        assert_eq!(calls.len(), 1);
        assert!(calls[0].1, "the search is credentialed");
    }

    #[test]
    fn search_requests_with_reviewer_searches_open_reviews() {
        let search = RequestSearch::new().reviewers(vec!["alice".to_string()]);
        let url = build_url(
            "https://api.opensuse.org",
            &["search", "request"],
            &[("match", &search.match_expr().unwrap())],
        );
        let http = FakeHttp::new().with_get(&url, "<collection matches=\"0\"></collection>");
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let requests = obs
            .search_requests(&search)
            .expect("reviewer search parses");
        assert!(requests.is_empty());
        assert_eq!(http.get_calls()[0].0, url);
    }

    #[test]
    fn search_requests_who_default_states_split_per_state() {
        // The single-query multi-state who-search times out
        // server-side; the library splits it into one search
        // per state and merges, deduplicating by id.
        fn request_xml(id: u64, state: &str) -> String {
            format!(
                "<collection matches=\"1\"><request creator=\"alice\" id=\"{id}\">\
                 <action type=\"submit\"><source project=\"home:alice\" package=\"foo\"/>\
                 <target project=\"hardware\" package=\"foo\"/></action>\
                 <state name=\"{state}\" when=\"2026-12-26T09:00:00\" who=\"alice\"/>\
                 </request></collection>"
            )
        }
        let mut http = FakeHttp::new();
        for (state, id) in [("new", 1), ("review", 2), ("declined", 1)] {
            let search = RequestSearch::new()
                .who(vec!["alice".to_string()])
                .states(vec![match state {
                    "new" => RequestState::New,
                    "review" => RequestState::Review,
                    _ => RequestState::Declined,
                }]);
            let url = build_url(
                "https://api.opensuse.org",
                &["search", "request"],
                &[("match", &search.match_expr().unwrap())],
            );
            http = http.with_get(&url, &request_xml(id, state));
        }
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let requests = obs
            .search_requests(&RequestSearch::new().who(vec!["alice".to_string()]))
            .expect("split who search parses");
        assert_eq!(
            requests
                .iter()
                .map(|request| request.id)
                .collect::<Vec<_>>(),
            vec![1, 2],
            "merged across states, deduplicated by id"
        );
        assert_eq!(http.get_calls().len(), 3, "one search per default state");
    }

    #[test]
    fn search_requests_who_split_keeps_the_caller_limit_per_state() {
        // The caller limit bounds each state's read as well as
        // the merged list: dropping it per state would read
        // every state unbounded for a bounded ask. The fake
        // URLs carry limit=2, so an unbounded read matches no
        // fixture and fails.
        fn request_xml(id: u64, state: &str) -> String {
            format!(
                "<collection matches=\"1\"><request creator=\"alice\" id=\"{id}\">\
                 <action type=\"submit\"><source project=\"home:alice\" package=\"foo\"/>\
                 <target project=\"hardware\" package=\"foo\"/></action>\
                 <state name=\"{state}\" when=\"2026-12-26T09:00:00\" who=\"alice\"/>\
                 </request></collection>"
            )
        }
        let mut http = FakeHttp::new();
        for (state, id) in [("new", 1), ("review", 2), ("declined", 3)] {
            let search = RequestSearch::new()
                .who(vec!["alice".to_string()])
                .states(vec![match state {
                    "new" => RequestState::New,
                    "review" => RequestState::Review,
                    _ => RequestState::Declined,
                }]);
            let url = build_url(
                "https://api.opensuse.org",
                &["search", "request"],
                &[("match", &search.match_expr().unwrap()), ("limit", "2")],
            );
            http = http.with_get(&url, &request_xml(id, state));
        }
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let requests = obs
            .search_requests(&RequestSearch::new().who(vec!["alice".to_string()]).limit(2))
            .expect("split who search with limit parses");
        assert_eq!(
            requests
                .iter()
                .map(|request| request.id)
                .collect::<Vec<_>>(),
            vec![1, 2],
            "merged list truncated to the caller limit"
        );
        assert_eq!(http.get_calls().len(), 3, "one bounded search per state");
    }

    #[test]
    fn incoming_requests_enumerates_the_ui_task_buckets() {
        fn collection(requests: &[(u64, &str, &str)]) -> String {
            let mut body = format!("<collection matches=\"{}\">", requests.len());
            for (id, creator, state) in requests {
                body.push_str(&format!(
                    "<request creator=\"{creator}\" id=\"{id}\">\
                     <action type=\"submit\"><source project=\"home:{creator}\" package=\"foo\"/>\
                     <target project=\"hardware\" package=\"foo\"/></action>\
                     <state name=\"{state}\" when=\"2026-12-26T09:00:00\" who=\"{creator}\"/>\
                     </request>"
                ));
            }
            body.push_str("</collection>");
            body
        }
        fn search_url(search: &RequestSearch) -> String {
            build_url(
                "https://api.opensuse.org",
                &["search", "request"],
                &[("match", &search.match_expr().unwrap())],
            )
        }
        let maintained_match = "person[@userid='alice' and @role='maintainer'] or group[@groupid='editors' and @role='maintainer']";
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/group?login=alice",
                "<directory count=\"1\"><entry name=\"editors\"/></directory>",
            )
            .with_get(
                &build_url(
                    "https://api.opensuse.org",
                    &["search", "project"],
                    &[("match", maintained_match), ("limit", "1000"), ("offset", "0")],
                ),
                "<collection matches=\"1\"><project name=\"hardware\"><title>Hardware</title></project></collection>",
            )
            .with_get(
                &build_url(
                    "https://api.opensuse.org",
                    &["search", "package"],
                    &[("match", maintained_match), ("limit", "1000"), ("offset", "0")],
                ),
                "<collection matches=\"2\">\
                 <package name=\"geectl\" project=\"devel:tools\"><title>geectl</title></package>\
                 <package name=\"howdy\" project=\"hardware\"><title>howdy</title></package>\
                 </collection>",
            )
            .with_get(
                &search_url(
                    &RequestSearch::new()
                        .creators(vec!["alice".to_string()])
                        .states(vec![RequestState::Declined]),
                ),
                &collection(&[(1, "alice", "declined")]),
            )
            .with_get(
                &search_url(
                    &RequestSearch::new()
                        .target_projects(vec!["hardware".to_string()])
                        .states(vec![RequestState::New]),
                ),
                &collection(&[(2, "bob", "new")]),
            )
            .with_get(
                &search_url(
                    &RequestSearch::new()
                        .target_pairs(vec![("devel:tools".to_string(), "geectl".to_string())])
                        .states(vec![RequestState::New]),
                ),
                &collection(&[(3, "alice", "new")]),
            )
            .with_get(
                &search_url(
                    &RequestSearch::new()
                        .reviewers(vec!["alice".to_string()])
                        .reviewer_groups(vec!["editors".to_string()])
                        .states(vec![RequestState::Review]),
                ),
                &collection(&[(4, "bob", "review"), (5, "alice", "review")]),
            )
            .with_get(
                &search_url(
                    &RequestSearch::new()
                        .reviewer_projects(vec!["hardware".to_string()])
                        .states(vec![RequestState::Review]),
                ),
                &collection(&[(6, "carol", "review")]),
            )
            .with_get(
                &search_url(
                    &RequestSearch::new()
                        .reviewer_pairs(vec![("devel:tools".to_string(), "geectl".to_string())])
                        .states(vec![RequestState::Review]),
                ),
                &collection(&[(4, "bob", "review"), (7, "dave", "review")]),
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let queue = obs.incoming_requests("alice").expect("queue enumerates");
        assert_eq!(queue.groups, vec!["editors".to_string()]);
        assert_eq!(queue.maintained_projects, vec!["hardware".to_string()]);
        assert_eq!(
            queue.maintained_packages,
            vec![("devel:tools".to_string(), "geectl".to_string())],
            "packages inside a maintained project are covered by the project"
        );
        let ids = |requests: &[Request]| {
            requests
                .iter()
                .map(|request| request.id)
                .collect::<Vec<_>>()
        };
        assert_eq!(ids(&queue.declined), vec![1]);
        assert_eq!(
            ids(&queue.incoming),
            vec![2, 3],
            "own creations count as incoming"
        );
        assert_eq!(
            ids(&queue.reviews),
            vec![4, 6, 7],
            "own creations excluded, duplicates merged"
        );
        assert_eq!(queue.total(), 6);
    }

    #[test]
    fn search_requests_with_incident_options_parses() {
        // A reviewer search whose result holds an incident filed
        // with cleanup: the collection parses with the incident's
        // `<options>` in it.
        let collection = "<collection matches=\"1\"><request creator=\"alice\" id=\"42\">\n  <action type=\"maintenance_incident\">\n    <source project=\"home:alice:branches:openSUSE:Maintenance\" package=\"foo\" />\n    <target project=\"openSUSE:Maintenance\" />\n    <options>\n      <sourceupdate>cleanup</sourceupdate>\n    </options>\n  </action>\n  <state name=\"review\" when=\"2010-12-27T01:36:29\" who=\"alice\" />\n  <review state=\"new\" when=\"2010-12-27T01:36:29\" by_user=\"bob\" />\n</request></collection>";
        let search = RequestSearch::new().reviewers(vec!["bob".to_string()]);
        let url = build_url(
            "https://api.opensuse.org",
            &["search", "request"],
            &[("match", &search.match_expr().unwrap())],
        );
        let http = FakeHttp::new().with_get(&url, collection);
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let requests = obs
            .search_requests(&search)
            .expect("incident search parses");
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].id, 42);
        assert_eq!(
            requests[0].actions[0],
            RequestAction::MaintenanceIncident {
                source_project: "home:alice:branches:openSUSE:Maintenance".to_string(),
                source_package: Some("foo".to_string()),
                source_rev: None,
                target_project: "openSUSE:Maintenance".to_string(),
                target_package: None,
                target_repository: None,
                target_release_project: None,
                sourceupdate: Some(SourceUpdate::Cleanup),
                makeoriginolder: false,
                acceptinfo: None,
            }
        );
    }

    #[test]
    fn search_requests_empty_collection_is_empty() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/search/request?match=state%5B%40name%3D%27new%27%20or%20%40name%3D%27review%27%20or%20%40name%3D%27declined%27%5D",
            "<collection matches=\"0\"></collection>",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let requests = obs
            .search_requests(&RequestSearch::new())
            .expect("empty search parses");
        assert!(requests.is_empty());
    }

    #[test]
    fn search_requests_unexpected_response_is_error() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/search/request?match=state%5B%40name%3D%27new%27%20or%20%40name%3D%27review%27%20or%20%40name%3D%27declined%27%5D",
            "not a collection at all",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = obs.search_requests(&RequestSearch::new()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn search_requests_without_credentials_fails_closed() {
        // No unauthenticated client exists: the construction
        // itself refuses with MissingCredentials before any
        // backend is contacted.
        let http = FakeHttp::new();
        let err = ObsClient::with_credentials(&http, Credentials::None)
            .err()
            .expect("a credential-less client must refuse");
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        assert!(http.get_calls().is_empty());
        assert!(http.post_calls().is_empty());
        assert!(http.put_calls().is_empty());
        assert!(http.delete_calls().is_empty());
    }

    #[test]
    fn search_requests_with_history_adds_the_history_param() {
        // The search is the default open-states search with the
        // history flag: an all-empty search is refused (the server
        // answers an empty match with 400), so the flag rides on a
        // real filter.
        let search = RequestSearch::new().with_history(true);
        let url = build_url(
            "https://api.opensuse.org",
            &["search", "request"],
            &[
                ("match", &search.match_expr().unwrap()),
                ("withhistory", "1"),
            ],
        );
        let http = FakeHttp::new().with_get(&url, "<collection matches=\"0\"></collection>");
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let requests = obs.search_requests(&search).expect("history search parses");
        assert!(requests.is_empty());
        assert_eq!(http.get_calls()[0].0, url);
    }

    #[test]
    fn search_requests_with_full_history_adds_the_full_history_param() {
        // As above, with the full-history flag instead.
        let search = RequestSearch::new().with_full_history(true);
        let url = build_url(
            "https://api.opensuse.org",
            &["search", "request"],
            &[
                ("match", &search.match_expr().unwrap()),
                ("withfullhistory", "1"),
            ],
        );
        let http = FakeHttp::new().with_get(&url, "<collection matches=\"0\"></collection>");
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let requests = obs.search_requests(&search).expect("full history parses");
        assert!(requests.is_empty());
        assert_eq!(http.get_calls()[0].0, url);
    }

    #[test]
    fn xpath_ge_renders_a_comparison() {
        assert_eq!(
            XpathQuery::Ge("@when".to_string(), "2026-10-01T00:00:00".to_string()).to_string(),
            "@when>='2026-10-01T00:00:00'"
        );
        assert_eq!(
            XpathQuery::Pred(
                "history".to_string(),
                Box::new(XpathQuery::Ge(
                    "@when".to_string(),
                    "2026-10-01T00:00:00".to_string()
                )),
            )
            .to_string(),
            "history[@when>='2026-10-01T00:00:00']"
        );
    }

    #[test]
    fn parse_since_date_accepts_a_date_and_a_datetime() {
        assert_eq!(
            parse_since_date("2026-10-01").unwrap(),
            "2026-10-01T00:00:00"
        );
        assert_eq!(
            parse_since_date("2026-10-01T14:30:00").unwrap(),
            "2026-10-01T14:30:00"
        );
        assert_eq!(
            parse_since_date("2024-02-29").unwrap(),
            "2024-02-29T00:00:00"
        );
    }

    #[test]
    fn parse_since_date_refuses_bad_dates() {
        for bad in [
            "",
            "garbage",
            "2026-13-01",
            "2026-02-30",
            "2026-02-29",
            "2026-10-01T25:00:00",
            "2026-10-01T10:60:00",
            "2026-10-01T10:00:60",
            "2026-10-01Z",
            "2026-10-01T10:00:00Z",
            "2026-1-1",
            "2026-10-01 10:00:00",
            "0000-01-01",
            "0000-02-29",
        ] {
            let err = parse_since_date(bad).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidInput, "for {bad:?}");
        }
    }

    #[test]
    fn match_expr_since_adds_a_history_or_state_clause() {
        let expr = RequestSearch::new()
            .since("2026-10-01".to_string())
            .match_expr()
            .expect("a valid since builds");
        assert!(
            expr.contains(
                "(history[@when>='2026-10-01T00:00:00'] or state[@when>='2026-10-01T00:00:00'])"
            ),
            "since clause present: {expr}"
        );
        let expr = RequestSearch::new()
            .states(vec![RequestState::Declined])
            .since("2026-10-01T10:00:00".to_string())
            .match_expr()
            .expect("since with a state builds");
        assert_eq!(
            expr,
            "state[@name='declined'] and (history[@when>='2026-10-01T10:00:00'] or state[@when>='2026-10-01T10:00:00'])"
        );
    }

    #[test]
    fn match_expr_since_refuses_an_invalid_date() {
        let err = RequestSearch::new()
            .since("garbage".to_string())
            .match_expr()
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
    }

    #[test]
    fn search_requests_with_limit_adds_the_limit_param() {
        let search = RequestSearch::new().limit(2);
        let url = build_url(
            "https://api.opensuse.org",
            &["search", "request"],
            &[("match", &search.match_expr().unwrap()), ("limit", "2")],
        );
        let collection =
            format!("<collection matches=\"2\">\n{REQUEST1_XML}\n{REQUEST2_XML}\n</collection>");
        let http = FakeHttp::new().with_get(&url, &collection);
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let requests = obs.search_requests(&search).expect("limited search parses");
        assert_eq!(requests.len(), 2);
        assert_eq!(http.get_calls()[0].0, url);
    }

    #[test]
    fn search_requests_pages_past_the_result_limit() {
        // A search too broad for the server's configured result
        // limit is re-read page by page instead of failing: the
        // first round trip is refused, then a full page and a
        // one-row page carry the 1001 matches.
        let match_expr = "state%5B%40name%3D%27declined%27%5D";
        let first = format!("https://api.opensuse.org/search/request?match={match_expr}");
        let page0 = format!(
            "https://api.opensuse.org/search/request?match={match_expr}&limit=1000&offset=0"
        );
        let page1 = format!(
            "https://api.opensuse.org/search/request?match={match_expr}&limit=1000&offset=1000"
        );
        let page0_body = format!(
            "<collection matches=\"1001\">{}</collection>",
            request_rows(1, 1000)
        );
        let page1_body = format!(
            "<collection matches=\"1001\">{}</collection>",
            request_rows(1001, 1)
        );
        let http = FakeHttp::new()
            .with_get_error(&first, ErrorKind::ResultLimitExceeded)
            .with_get(&page0, &page0_body)
            .with_get(&page1, &page1_body);
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let search = RequestSearch::new().states(vec![RequestState::Declined]);
        let requests = obs
            .search_requests(&search)
            .expect("a refused search pages");
        assert_eq!(requests.len(), 1001);
        assert_eq!(
            http.get_calls(),
            vec![(first, true), (page0, true), (page1, true),]
        );
    }

    #[test]
    fn search_requests_pages_stop_at_a_caller_limit() {
        // A caller-set limit caps the paged re-read too: the first
        // round trip carries the limit and is refused anyway, so
        // the fallback reads one page of exactly the limit and
        // stops.
        let match_expr = "state%5B%40name%3D%27declined%27%5D";
        let first = format!("https://api.opensuse.org/search/request?match={match_expr}&limit=2");
        let page0 =
            format!("https://api.opensuse.org/search/request?match={match_expr}&limit=2&offset=0");
        let page0_body =
            format!("<collection matches=\"5\">{REQUEST1_XML}{REQUEST2_XML}</collection>");
        let http = FakeHttp::new()
            .with_get_error(&first, ErrorKind::ResultLimitExceeded)
            .with_get(&page0, &page0_body);
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let search = RequestSearch::new()
            .states(vec![RequestState::Declined])
            .limit(2);
        let requests = obs
            .search_requests(&search)
            .expect("a refused search pages");
        assert_eq!(requests.len(), 2);
        assert_eq!(http.get_calls().len(), 2);
    }

    #[test]
    fn search_requests_pages_stop_at_a_caller_limit_across_pages() {
        // A caller-set limit above one page caps the total across
        // pages too: with a limit of 1500 over 2500 matches, the
        // second page asks for only the 500 rows still missing, not
        // another full 1000-row page.
        let match_expr = "state%5B%40name%3D%27declined%27%5D";
        let first =
            format!("https://api.opensuse.org/search/request?match={match_expr}&limit=1500");
        let page0 = format!(
            "https://api.opensuse.org/search/request?match={match_expr}&limit=1000&offset=0"
        );
        let page1 = format!(
            "https://api.opensuse.org/search/request?match={match_expr}&limit=500&offset=1000"
        );
        // The overshooting second page: requesting it returns
        // 2000 rows instead of failing on a missing stub.
        let page1_overshoot = format!(
            "https://api.opensuse.org/search/request?match={match_expr}&limit=1000&offset=1000"
        );
        let page0_body = format!(
            "<collection matches=\"2500\">{}</collection>",
            request_rows(1, 1000)
        );
        let page1_body = format!(
            "<collection matches=\"2500\">{}</collection>",
            request_rows(1001, 500)
        );
        let page1_overshoot_body = format!(
            "<collection matches=\"2500\">{}</collection>",
            request_rows(1001, 1000)
        );
        let http = FakeHttp::new()
            .with_get_error(&first, ErrorKind::ResultLimitExceeded)
            .with_get(&page0, &page0_body)
            .with_get(&page1, &page1_body)
            .with_get(&page1_overshoot, &page1_overshoot_body);
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let search = RequestSearch::new()
            .states(vec![RequestState::Declined])
            .limit(1500);
        let requests = obs
            .search_requests(&search)
            .expect("a refused search pages");
        assert_eq!(requests.len(), 1500);
        assert_eq!(
            http.get_calls(),
            vec![(first, true), (page0, true), (page1, true),]
        );
    }

    #[test]
    fn search_requests_stops_on_an_exactly_full_multiple() {
        // The loop ends on the match count, not on a short page:
        // with 2000 matches over two full 1000-row pages there is
        // no third request and no hang.
        let match_expr = "state%5B%40name%3D%27declined%27%5D";
        let first = format!("https://api.opensuse.org/search/request?match={match_expr}");
        let page0 = format!(
            "https://api.opensuse.org/search/request?match={match_expr}&limit=1000&offset=0"
        );
        let page1 = format!(
            "https://api.opensuse.org/search/request?match={match_expr}&limit=1000&offset=1000"
        );
        let page0_body = format!(
            "<collection matches=\"2000\">{}</collection>",
            request_rows(1, 1000)
        );
        let page1_body = format!(
            "<collection matches=\"2000\">{}</collection>",
            request_rows(1001, 1000)
        );
        let http = FakeHttp::new()
            .with_get_error(&first, ErrorKind::ResultLimitExceeded)
            .with_get(&page0, &page0_body)
            .with_get(&page1, &page1_body);
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let search = RequestSearch::new().states(vec![RequestState::Declined]);
        let requests = obs
            .search_requests(&search)
            .expect("a search ending on a full page completes");
        assert_eq!(requests.len(), 2000);
        assert_eq!(
            http.get_calls(),
            vec![(first, true), (page0, true), (page1, true),]
        );
    }

    #[test]
    fn search_requests_paged_fails_past_the_page_cap() {
        // Without a caller-set limit the re-read stops at the page
        // cap instead of reading unboundedly: 100 full pages in,
        // the 101st page is never fetched and the search fails
        // naming the match to narrow.
        let match_expr = "state%5B%40name%3D%27declined%27%5D";
        let first = format!("https://api.opensuse.org/search/request?match={match_expr}");
        let mut http = FakeHttp::new().with_get_error(&first, ErrorKind::ResultLimitExceeded);
        let mut pages = vec![(first, true)];
        for page in 0..100 {
            let offset = page * 1000;
            let url = format!(
                "https://api.opensuse.org/search/request?match={match_expr}&limit=1000&offset={offset}"
            );
            let body = format!(
                "<collection matches=\"200000\">{}</collection>",
                request_rows(offset as u64 + 1, 1000)
            );
            http = http.with_get(&url, &body);
            pages.push((url, true));
        }
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let search = RequestSearch::new().states(vec![RequestState::Declined]);
        let err = obs.search_requests(&search).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::SearchTooBroad);
        assert!(
            err.to_string().contains("state[@name='declined']"),
            "the cap error must name the match to narrow: {err}"
        );
        assert_eq!(http.get_calls(), pages);
    }

    #[test]
    fn search_requests_paged_maps_a_refused_page_to_too_broad() {
        // The paged re-read exists because the server refused the
        // unpaged search; when it refuses a page too — a page of
        // 1000 rows still exceeds its configured result limit —
        // the search fails as too broad naming the match to
        // narrow, not as the raw result-limit refusal.
        let match_expr = "state%5B%40name%3D%27declined%27%5D";
        let first = format!("https://api.opensuse.org/search/request?match={match_expr}");
        let page0 = format!(
            "https://api.opensuse.org/search/request?match={match_expr}&limit=1000&offset=0"
        );
        let http = FakeHttp::new()
            .with_get_error(&first, ErrorKind::ResultLimitExceeded)
            .with_get_error(&page0, ErrorKind::ResultLimitExceeded);
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let search = RequestSearch::new().states(vec![RequestState::Declined]);
        let err = obs.search_requests(&search).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::SearchTooBroad);
        assert!(
            err.to_string().contains("state[@name='declined']"),
            "the too-broad error must name the match to narrow: {err}"
        );
        assert_eq!(http.get_calls(), vec![(first, true), (page0, true)]);
    }

    #[test]
    fn search_requests_paged_fails_on_a_short_page() {
        // A short page before the match count is a truncated
        // answer, not a completion: 1000 rows read of 2500
        // advertised, the second page ends early, and no third
        // page is fetched.
        let match_expr = "state%5B%40name%3D%27declined%27%5D";
        let first = format!("https://api.opensuse.org/search/request?match={match_expr}");
        let page0 = format!(
            "https://api.opensuse.org/search/request?match={match_expr}&limit=1000&offset=0"
        );
        let page1 = format!(
            "https://api.opensuse.org/search/request?match={match_expr}&limit=1000&offset=1000"
        );
        let page0_body = format!(
            "<collection matches=\"2500\">{}</collection>",
            request_rows(1, 1000)
        );
        let page1_body = format!(
            "<collection matches=\"2500\">{}</collection>",
            request_rows(1001, 300)
        );
        let http = FakeHttp::new()
            .with_get_error(&first, ErrorKind::ResultLimitExceeded)
            .with_get(&page0, &page0_body)
            .with_get(&page1, &page1_body);
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let search = RequestSearch::new().states(vec![RequestState::Declined]);
        let err = obs.search_requests(&search).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert_eq!(
            http.get_calls(),
            vec![(first, true), (page0, true), (page1, true),]
        );
    }

    #[test]
    fn search_requests_paged_fails_on_an_empty_page() {
        // An empty page advertising matches is a truncated
        // answer, not an empty list.
        let match_expr = "state%5B%40name%3D%27declined%27%5D";
        let first = format!("https://api.opensuse.org/search/request?match={match_expr}");
        let page0 = format!(
            "https://api.opensuse.org/search/request?match={match_expr}&limit=1000&offset=0"
        );
        let page0_body = "<collection matches=\"5\"></collection>";
        let http = FakeHttp::new()
            .with_get_error(&first, ErrorKind::ResultLimitExceeded)
            .with_get(&page0, page0_body);
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let search = RequestSearch::new().states(vec![RequestState::Declined]);
        let err = obs.search_requests(&search).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert_eq!(http.get_calls(), vec![(first, true), (page0, true),]);
    }

    #[test]
    fn search_requests_other_errors_do_not_page() {
        // Only the result-limit refusal pages: any other failure
        // surfaces as-is, with no further round trip.
        let url =
            "https://api.opensuse.org/search/request?match=state%5B%40name%3D%27declined%27%5D";
        let http = FakeHttp::new().with_get_error(url, ErrorKind::ServerError);
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let search = RequestSearch::new().states(vec![RequestState::Declined]);
        let err = obs.search_requests(&search).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert_eq!(http.get_calls().len(), 1);
    }

    #[test]
    fn parse_request_collection_page_accepts_a_short_last_page() {
        // A page may hold fewer rows than the window asks for: the
        // last page ends the list.
        let collection = format!("<collection matches=\"5\">\n{REQUEST1_XML}\n</collection>");
        let requests =
            parse_request_collection_page(&collection, 1000).expect("a short last page parses");
        assert_eq!(requests.len(), 1);
        // An empty page parses as an empty list.
        let empty = "<collection matches=\"5\"></collection>";
        assert_eq!(
            parse_request_collection_page(empty, 1000)
                .expect("an empty page parses")
                .len(),
            0
        );
        // More rows than the window asks for still fails.
        let over = format!(
            "<collection matches=\"3\">\n{REQUEST1_XML}\n{REQUEST2_XML}\n{}\n</collection>",
            request_rows(999, 1)
        );
        assert_eq!(parse_request_collection_page(&over, 2), None);
    }

    #[test]
    fn search_requests_with_limit_zero_is_invalid_input() {
        let http = FakeHttp::new();
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = obs
            .search_requests(&RequestSearch::new().limit(0))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn parse_request_collection_limited_accepts_a_prefix() {
        let collection =
            format!("<collection matches=\"3\">\n{REQUEST1_XML}\n{REQUEST2_XML}\n</collection>");
        let requests =
            parse_request_collection_limited(&collection, Some(2)).expect("a full prefix parses");
        assert_eq!(requests.len(), 2);
        // Fewer matches than the limit: the whole collection parses.
        let collection = format!("<collection matches=\"1\">\n{REQUEST1_XML}\n</collection>");
        let requests = parse_request_collection_limited(&collection, Some(5))
            .expect("a short collection under the limit parses");
        assert_eq!(requests.len(), 1);
    }

    #[test]
    fn parse_request_collection_limited_refuses_a_short_prefix() {
        let collection = format!("<collection matches=\"3\">\n{REQUEST1_XML}\n</collection>");
        assert_eq!(parse_request_collection_limited(&collection, Some(2)), None);
        // The strict form still refuses the same body.
        assert_eq!(parse_request_collection(&collection), None);
    }

    #[test]
    fn parse_request_collection_limited_refuses_over_return_and_zero_limit() {
        // Three rows against a limit of 2: the server returned more
        // than asked for, so the collection is not the limited
        // result.
        let three = format!(
            "<collection matches=\"3\">\n{REQUEST1_XML}\n{REQUEST2_XML}\n{}\n</collection>",
            request_rows(999, 1)
        );
        assert_eq!(parse_request_collection_limited(&three, Some(2)), None);
        // A zero limit parses as nothing, even for an empty collection.
        let empty = "<collection matches=\"0\"></collection>";
        assert_eq!(parse_request_collection_limited(empty, Some(0)), None);
        assert_eq!(parse_request_collection_limited(&three, Some(0)), None);
    }

    #[test]
    fn parse_request_collection_rejects_a_malformed_request() {
        let collection = "<collection matches=\"1\">\n<request creator=\"creator\" id=\"42\">\n  <action type=\"explode\">\n    <target project=\"foo\" />\n  </action>\n  <state name=\"new\" when=\"2010-12-27T01:36:29\" who=\"creator\" />\n</request>\n</collection>";
        assert_eq!(parse_request_collection(collection), None);
    }

    #[test]
    fn parse_request_collection_rejects_a_count_with_no_requests() {
        assert_eq!(
            parse_request_collection("<collection matches=\"2\"></collection>"),
            None
        );
    }

    #[test]
    fn parse_request_collection_rejects_a_short_collection() {
        // Without an explicit limit the server returns every match
        // in one response (over the configured result cap it refuses
        // with 403 rather than truncating), so a collection carrying
        // fewer requests than its `matches` count is a shape change,
        // not a partial result. With a limit the short form is
        // expected; see `parse_request_collection_limited`.
        let collection = format!("<collection matches=\"2\">\n{REQUEST1_XML}\n</collection>");
        assert_eq!(parse_request_collection(&collection), None);
    }

    #[test]
    fn parse_request_collection_ignores_a_comment_hidden_request() {
        // A request inside a comment is not a row, and a
        // collection nested in another document is not a
        // collection: both fail the count, never parse hidden
        // rows.
        let collection = format!("<collection matches=\"1\"><!-- {REQUEST1_XML} --></collection>");
        assert_eq!(parse_request_collection(&collection), None);
        let nested =
            format!("<wrapper><collection matches=\"1\">{REQUEST1_XML}</collection></wrapper>");
        assert_eq!(parse_request_collection(&nested), None);
        // A comment inside a real request row is misc, not an
        // element: the row still parses.
        let commented = format!(
            "<collection matches=\"1\">{}</collection>",
            REQUEST1_XML.replace("<action", "<!-- note --><action")
        );
        assert_eq!(
            parse_request_collection(&commented).map(|rows| rows.len()),
            Some(1)
        );
    }

    #[test]
    fn create_request_with_add_revision_posts_add_revision() {
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/request?cmd=create&addrevision=1",
            "<request id=\"1400001\" creator=\"alice\"></request>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client
                .create_request_with_add_revision("<request></request>", false)
                .unwrap(),
            ("1400001".to_string(), "alice".to_string())
        );
    }

    #[test]
    fn debug_change_state_retry_reports_probe_and_decision() {
        // The changestate POST 500s, the state check reads the
        // request back as still new, and the retry goes ahead: one
        // probe line and one accept-state decision line, in time
        // order.
        let (debug, lines) = Debug::captured(true, false);
        let http = FakeHttp::new()
            .with_post_error_sequence(
                "https://api.opensuse.org/request/1398977?cmd=changestate&newstate=accepted",
                &[ErrorKind::ServerError],
            )
            .with_post(
                "https://api.opensuse.org/request/1398977?cmd=changestate&newstate=accepted",
                "<status code=\"ok\" />",
            )
            .with_get(
                "https://api.opensuse.org/request/1398977?withhistory=1",
                &REQUEST1_XML
                    .replace("name=\"accepted\"", "name=\"new\"")
                    .replace("id=\"42\"", "id=\"1398977\""),
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials())
            .unwrap()
            .with_debug(debug);
        let dry = DryRun::new(false);
        obs.change_state("1398977", RequestState::Accepted, "looks good", false, &dry)
            .expect("accept retries and lands");
        let got: Vec<String> = lines.lock().unwrap().clone();
        assert_eq!(
            got,
            [
                "retry: change_state request 1398977 probe 1/60s: still new".to_string(),
                "decision: request 1398977 still new, re-issuing accepted".to_string(),
            ]
        );
    }

    #[test]
    fn debug_change_state_already_accepted_reports_the_decision() {
        let (debug, lines) = Debug::captured(true, false);
        let http = FakeHttp::new()
            .with_post_error_sequence(
                "https://api.opensuse.org/request/42?cmd=changestate&newstate=accepted",
                &[ErrorKind::ServerError],
            )
            .with_post(
                "https://api.opensuse.org/request/42?cmd=changestate&newstate=accepted",
                "<status code=\"ok\" />",
            )
            .with_get(
                "https://api.opensuse.org/request/42?withhistory=1",
                REQUEST1_XML,
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials())
            .unwrap()
            .with_debug(debug);
        let dry = DryRun::new(false);
        obs.change_state("42", RequestState::Accepted, "looks good", false, &dry)
            .expect("an already-accepted request reads as success");
        let got: Vec<String> = lines.lock().unwrap().clone();
        assert_eq!(
            got,
            ["decision: request 42 already in target state accepted; not re-issuing".to_string()]
        );
    }

    #[test]
    fn debug_change_state_unknown_state_does_not_announce_an_expired_retry() {
        let (debug, lines) = Debug::captured(true, false);
        let http = FakeHttp::new().with_post_error_sequence(
            "https://api.opensuse.org/request/42?cmd=changestate&newstate=accepted",
            &[ErrorKind::ServerError],
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials())
            .unwrap()
            .with_debug(debug);
        let err = obs
            .post_changestate_with_retry(
                "https://api.opensuse.org/request/42?cmd=changestate&newstate=accepted",
                "looks good",
                42,
                RequestState::Accepted,
                std::time::Duration::from_millis(500),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert_eq!(http.post_calls().len(), 1);
        let got: Vec<String> = lines.lock().unwrap().clone();
        assert_eq!(
            got,
            ["retry: change_state request 42 probe 1/500ms: state unknown"]
        );
    }

    #[test]
    fn format_budget_prints_whole_seconds_and_millis() {
        assert_eq!(
            ObsClient::format_budget(std::time::Duration::from_secs(30)),
            "30s"
        );
        assert_eq!(
            ObsClient::format_budget(std::time::Duration::from_secs(60)),
            "60s"
        );
        assert_eq!(
            ObsClient::format_budget(std::time::Duration::from_millis(1500)),
            "1500ms"
        );
        assert_eq!(
            ObsClient::format_budget(std::time::Duration::from_millis(500)),
            "500ms"
        );
        assert_eq!(
            ObsClient::format_budget(std::time::Duration::from_millis(0)),
            "0s"
        );
    }

    const CLEANUP_SHOW_URL: &str = "https://api.opensuse.org/request/1398492?withhistory=1";
    const CLEANUP_PROJECT: &str = "home:scarabeus_iv:branches:games";
    const CLEANUP_PACKAGE: &str = "descent3";
    const CLEANUP_PACKAGE_URL: &str =
        "https://api.opensuse.org/source/home:scarabeus_iv:branches:games/descent3";
    const CLEANUP_PROJECT_URL: &str =
        "https://api.opensuse.org/source/home:scarabeus_iv:branches:games";
    const CLEANUP_LIST_URL: &str =
        "https://api.opensuse.org/source/home:scarabeus_iv:branches:games";
    const CLEANUP_DEVEL_SEARCH_URL: &str = "https://api.opensuse.org/search/package?match=devel%2F%40project%3D%27home%3Ascarabeus_iv%3Abranches%3Agames%27%20and%20devel%2F%40package%3D%27descent3%27";
    const CLEANUP_MARKER: &str = "geectl-branch: fork=fbui/descent3#master source=games/descent3 target=home:scarabeus_iv:branches:games/descent3";

    /// An accepted (or, with `state`, open) submit request from
    /// `source_project`/`source_package` to the `games` project.
    fn cleanup_request_xml(source_project: &str, source_package: &str, state: &str) -> String {
        format!(
            "<request id=\"1398492\" creator=\"scarabeus_iv\"><action type=\"submit\"><source project=\"{source_project}\" package=\"{source_package}\" /><target project=\"games\" package=\"{source_package}\" /></action><state name=\"{state}\" who=\"alice\" when=\"2026-11-24T00:00:00Z\" /><description>Update descent3 to 2.0</description></request>"
        )
    }

    fn cleanup_meta_url(project: &str) -> String {
        format!("https://api.opensuse.org/source/{project}/_meta")
    }

    /// A test-project meta carrying `description` (or none).
    fn cleanup_meta(description: Option<&str>) -> String {
        match description {
            Some(description) => format!(
                "<project name=\"{CLEANUP_PROJECT}\"><title>Branch project for package descent3</title><description>{description}</description></project>"
            ),
            None => format!(
                "<project name=\"{CLEANUP_PROJECT}\"><title>Branch project for package descent3</title></project>"
            ),
        }
    }

    fn cleanup_search_url(project: &str, package: &str) -> String {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        client
            .package_requests_search_url(project, package)
            .unwrap()
    }

    /// The fixture for a marker-bearing source: the accepted request,
    /// the marker description, and an empty open-requests search.
    fn cleanup_http(description: &str, state: &str) -> FakeHttp {
        FakeHttp::new()
            .with_get(
                CLEANUP_SHOW_URL,
                &cleanup_request_xml(CLEANUP_PROJECT, CLEANUP_PACKAGE, state),
            )
            .with_get(
                &cleanup_meta_url(CLEANUP_PROJECT),
                &cleanup_meta(Some(description)),
            )
            .with_get(
                &cleanup_search_url(CLEANUP_PROJECT, CLEANUP_PACKAGE),
                "<collection matches=\"0\"></collection>",
            )
            .with_get(
                CLEANUP_DEVEL_SEARCH_URL,
                "<collection matches=\"0\"></collection>",
            )
            .with_get(
                crate::obs::devel_packages::DEVEL_PACKAGES_URL,
                "zzz-unrelated devel:zzz-unrelated\n",
            )
    }

    fn cleanup_description(marker: &str) -> String {
        format!("Test project for the master branch of games/descent3\n{marker}")
    }

    #[test]
    fn cleanup_accepted_request_deletes_package_then_empty_project() {
        let http = cleanup_http(&cleanup_description(CLEANUP_MARKER), "accepted")
            .with_delete(CLEANUP_PACKAGE_URL, "<status code=\"ok\" />")
            .with_get(CLEANUP_LIST_URL, "<directory></directory>")
            .with_get(CLEANUP_PROJECT_URL, "<directory></directory>")
            .with_delete(CLEANUP_PROJECT_URL, "<status code=\"ok\" />");
        let client = forward_client(&http);
        let result = client
            .cleanup_accepted_request("1398492", &DryRun::new(false))
            .unwrap();
        assert_eq!(result.id, 1398492);
        assert_eq!(result.outcomes.len(), 1);
        assert_eq!(result.outcomes[0].source_project, CLEANUP_PROJECT);
        assert_eq!(result.outcomes[0].source_package, CLEANUP_PACKAGE);
        assert_eq!(result.outcomes[0].package, CleanupStep::Deleted);
        assert_eq!(result.outcomes[0].project, CleanupStep::Deleted);
        let deleted = http.delete_calls();
        assert_eq!(deleted.len(), 2);
        assert_eq!(deleted[0].0, CLEANUP_PACKAGE_URL);
        assert_eq!(deleted[1].0, CLEANUP_PROJECT_URL);
        assert!(deleted[0].1 && deleted[1].1);
    }

    #[test]
    fn cleanup_accepted_request_without_a_marker_deletes_nothing() {
        let http = FakeHttp::new()
            .with_get(
                CLEANUP_SHOW_URL,
                &cleanup_request_xml(CLEANUP_PROJECT, CLEANUP_PACKAGE, "accepted"),
            )
            .with_get(&cleanup_meta_url(CLEANUP_PROJECT), &cleanup_meta(None));
        let client = forward_client(&http);
        let result = client
            .cleanup_accepted_request("1398492", &DryRun::new(false))
            .unwrap();
        assert_eq!(result.outcomes.len(), 1);
        assert!(matches!(
            result.outcomes[0].package,
            CleanupStep::Skipped { .. }
        ));
        assert!(matches!(
            result.outcomes[0].project,
            CleanupStep::Skipped { .. }
        ));
        assert!(http.delete_calls().is_empty());
        assert!(http.get_calls().len() == 2);
    }

    #[test]
    fn cleanup_accepted_request_with_a_mismatched_marker_deletes_nothing() {
        let marker = "geectl-branch: fork=fbui/other#master source=games/other target=home:scarabeus_iv:branches:games/other";
        let http = cleanup_http(&cleanup_description(marker), "accepted");
        let client = forward_client(&http);
        let result = client
            .cleanup_accepted_request("1398492", &DryRun::new(false))
            .unwrap();
        assert_eq!(result.outcomes.len(), 1);
        assert!(matches!(
            result.outcomes[0].package,
            CleanupStep::Skipped { .. }
        ));
        assert!(http.delete_calls().is_empty());
    }

    #[test]
    fn cleanup_accepted_request_with_an_unparsable_marker_deletes_nothing() {
        let http = cleanup_http(&cleanup_description("geectl-branch: junk"), "accepted");
        let client = forward_client(&http);
        let result = client
            .cleanup_accepted_request("1398492", &DryRun::new(false))
            .unwrap();
        assert_eq!(result.outcomes.len(), 1);
        assert!(matches!(
            result.outcomes[0].package,
            CleanupStep::Skipped { .. }
        ));
        assert!(http.delete_calls().is_empty());
    }

    #[test]
    fn cleanup_accepted_request_with_a_non_empty_project_deletes_the_package_only() {
        let http = cleanup_http(&cleanup_description(CLEANUP_MARKER), "accepted")
            .with_delete(CLEANUP_PACKAGE_URL, "<status code=\"ok\" />")
            .with_get(
                CLEANUP_LIST_URL,
                "<directory><entry name=\"other\" /></directory>",
            );
        let client = forward_client(&http);
        let result = client
            .cleanup_accepted_request("1398492", &DryRun::new(false))
            .unwrap();
        assert_eq!(result.outcomes[0].package, CleanupStep::Deleted);
        assert_eq!(
            result.outcomes[0].project,
            CleanupStep::Skipped {
                reason: "still holds 1: other".to_string(),
            }
        );
        let deleted = http.delete_calls();
        assert_eq!(deleted.len(), 1);
        assert_eq!(deleted[0].0, CLEANUP_PACKAGE_URL);
    }

    #[test]
    fn cleanup_accepted_request_dry_run_plans_without_deleting() {
        let http = cleanup_http(&cleanup_description(CLEANUP_MARKER), "new")
            .with_get(CLEANUP_LIST_URL, "<directory></directory>");
        let client = forward_client(&http);
        let dry_run = DryRun::new(true);
        let result = client
            .cleanup_accepted_request("1398492", &dry_run)
            .unwrap();
        assert_eq!(result.outcomes.len(), 1);
        assert_eq!(result.outcomes[0].package, CleanupStep::Deleted);
        assert_eq!(result.outcomes[0].project, CleanupStep::Deleted);
        assert_eq!(
            dry_run.plan(),
            vec![
                "[dry-run] would: delete package home:scarabeus_iv:branches:games/descent3 (unverified: dry-run does not check for open requests or a devel-package use)"
                    .to_string(),
                "[dry-run] would: delete project home:scarabeus_iv:branches:games (unverified: dry-run does not check the project is empty)".to_string(),
            ]
        );
        assert!(http.delete_calls().is_empty());
    }

    #[test]
    fn cleanup_accepted_request_reports_a_delete_failure_with_the_accept_standing() {
        let http = FakeHttp::new()
            .with_get(
                CLEANUP_SHOW_URL,
                &cleanup_request_xml(CLEANUP_PROJECT, CLEANUP_PACKAGE, "accepted"),
            )
            .with_get(
                &cleanup_meta_url(CLEANUP_PROJECT),
                &cleanup_meta(Some(&cleanup_description(CLEANUP_MARKER))),
            )
            .with_get(
                &cleanup_search_url(CLEANUP_PROJECT, CLEANUP_PACKAGE),
                "<collection matches=\"1\"><request id=\"1398500\" /></collection>",
            );
        let client = forward_client(&http);
        let result = client
            .cleanup_accepted_request("1398492", &DryRun::new(false))
            .unwrap();
        assert_eq!(result.outcomes.len(), 1);
        assert!(matches!(
            result.outcomes[0].package,
            CleanupStep::Failed { .. }
        ));
        assert!(matches!(
            result.outcomes[0].project,
            CleanupStep::Skipped { .. }
        ));
        assert!(http.delete_calls().is_empty());
    }

    #[test]
    fn cleanup_accepted_request_reports_a_devel_package_as_failed() {
        // The branch package is the devel package of games/descent3:
        // the delete is refused, so the cleanup reports the package
        // failed and leaves the branch in place instead of breaking
        // the dependent's link.
        let http = FakeHttp::new()
            .with_get(crate::obs::devel_packages::DEVEL_PACKAGES_URL, "zzz-unrelated devel:zzz-unrelated\n")
            .with_get(
                CLEANUP_SHOW_URL,
                &cleanup_request_xml(CLEANUP_PROJECT, CLEANUP_PACKAGE, "accepted"),
            )
            .with_get(
                &cleanup_meta_url(CLEANUP_PROJECT),
                &cleanup_meta(Some(&cleanup_description(CLEANUP_MARKER))),
            )
            .with_get(
                &cleanup_search_url(CLEANUP_PROJECT, CLEANUP_PACKAGE),
                "<collection matches=\"0\"></collection>",
            )
            .with_get(
                CLEANUP_DEVEL_SEARCH_URL,
                "<collection matches=\"1\"><package name=\"descent3\" project=\"games\"><title>descent3</title></package></collection>",
            );
        let client = forward_client(&http);
        let result = client
            .cleanup_accepted_request("1398492", &DryRun::new(false))
            .unwrap();
        assert_eq!(result.outcomes.len(), 1);
        // The reason names the dependent and the way out.
        match &result.outcomes[0].package {
            CleanupStep::Failed { reason } => {
                assert!(reason.contains("games/descent3"));
                assert!(reason.contains("change_devel"));
            }
            other => panic!("expected a failed package step, got {other:?}"),
        }
        assert!(matches!(
            result.outcomes[0].project,
            CleanupStep::Skipped { .. }
        ));
        assert!(http.delete_calls().is_empty());
    }

    #[test]
    fn cleanup_accepted_request_treats_an_already_gone_branch_as_gone() {
        let http = cleanup_http(&cleanup_description(CLEANUP_MARKER), "accepted")
            .with_delete_error(CLEANUP_PACKAGE_URL, ErrorKind::NotFound)
            .with_get(CLEANUP_LIST_URL, "<directory></directory>")
            .with_get(CLEANUP_PROJECT_URL, "<directory></directory>")
            .with_delete_error(CLEANUP_PROJECT_URL, ErrorKind::NotFound);
        let client = forward_client(&http);
        let result = client
            .cleanup_accepted_request("1398492", &DryRun::new(false))
            .unwrap();
        assert_eq!(result.outcomes[0].package, CleanupStep::AlreadyGone);
        assert_eq!(result.outcomes[0].project, CleanupStep::AlreadyGone);
    }

    #[test]
    fn cleanup_accepted_request_leaves_a_project_fork_in_place() {
        let marker = "geectl-branch: fork=fbui/_ObsPrj#master source=network:messaging:xmpp/_project target=home:scarabeus_iv:branches:games/_project";
        let http = FakeHttp::new()
            .with_get(
                CLEANUP_SHOW_URL,
                &cleanup_request_xml(CLEANUP_PROJECT, "_project", "accepted"),
            )
            .with_get(
                &cleanup_meta_url(CLEANUP_PROJECT),
                &cleanup_meta(Some(&cleanup_description(marker))),
            );
        let client = forward_client(&http);
        let result = client
            .cleanup_accepted_request("1398492", &DryRun::new(false))
            .unwrap();
        assert_eq!(result.outcomes.len(), 1);
        assert_eq!(result.outcomes[0].source_package, "_project");
        assert!(matches!(
            result.outcomes[0].package,
            CleanupStep::Skipped { .. }
        ));
        assert!(http.delete_calls().is_empty());
    }

    #[test]
    fn cleanup_accepted_request_refuses_an_open_request_when_live() {
        let http = cleanup_http(&cleanup_description(CLEANUP_MARKER), "new");
        let client = forward_client(&http);
        let err = client
            .cleanup_accepted_request("1398492", &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.delete_calls().is_empty());
    }

    #[test]
    fn debug_try_change_state_reports_a_refused_change() {
        let (debug, lines) = Debug::captured(true, false);
        let http = FakeHttp::new().with_post_error(
            "https://api.opensuse.org/request/42?cmd=changestate&newstate=accepted",
            ErrorKind::TlsError,
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials())
            .unwrap()
            .with_debug(debug);
        let dry = DryRun::new(false);
        let err = obs
            .try_change_state("42", RequestState::Accepted, "ok", false, &dry)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::TlsError);
        let got: Vec<String> = lines.lock().unwrap().clone();
        assert_eq!(
            got,
            ["decision: could not change state of submit request 42: tls_error: TLS verification failed (canned POST error for https://api.opensuse.org/request/42?cmd=changestate&newstate=accepted)"
                .to_string()]
        );
    }
}
