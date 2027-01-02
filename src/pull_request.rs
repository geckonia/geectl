//! Unified pull requests: one interface for an OBS submit request and a
//! Gitea pull request.
//!
//! A pull request is named by a backend-neutral handle
//! ([`PullRequestRef`]) and read as one shape ([`PullRequest`]) on both
//! backends, with a unified status ([`PullRequestStatus`]). This module
//! carries the handle, the shapes, and the status mappings.

use crate::auth::{OBS_BEARER_USERNAME_GUIDANCE, OBS_CREDENTIALS_HINT, SecretValue};
use crate::debug::{
    Debug, flatten_one_line, strip_terminal_controls, strip_terminal_controls_marked,
};
use crate::error::{ErrorKind, GeectlError};
use crate::gitea::{
    GiteaClient, GiteaComment, GiteaIssue, GiteaMergeMethod, GiteaPullRequest, GiteaPullRequestRef,
    GiteaPullRequestState, GiteaReview, GiteaReviewEvent, PrCreateOptions, ScmsyncRef, ScmsyncUrl,
    parse_gitea_repo, parse_scmsync_url, scmsync_ref, scmsync_subdir, validate_gitea_base,
    validate_gitea_name, validate_head_sha, validate_scmsync_base, validated_review_commit_id,
};
use crate::gitea_name::{valid_gitea_name, valid_scmsync_owner_name};
use crate::gitea_tree::GiteaTreeView;
use crate::obs::payload::MAX_GITEA_FORWARD_NAME_CHARS;
use crate::obs::request::{
    AcceptCleanup, AcceptCleanupOutcome, CommentAnchor, ForwardActionResult, ForwardResult,
    Request, RequestAction, RequestActionDiff, RequestSearch, RequestState, ReviewState,
    ReviewTarget, validate_comment_body_and_parent, validate_request_id,
};
use crate::obs::{
    BuildResults, CveId, DryRun, ForwardLine, FreshnessOutcome, InstanceBuildResults,
    MaintenanceIncidentPayload, ObsClient, ResultsQuery, ScmHead, ScmHeadResolver, SrFiling,
    SrPayload, VerdictOutcome, VerdictScope,
};
use crate::obs_name::valid_obs_name;
pub use crate::pull_request_handle::{
    PullRequestEndpoint, PullRequestRef, PullRequestStatus, PullRequestTarget, SubmittedProvenance,
};
use crate::text::has_visible_content;
use crate::validators::{
    CommittedFiles, Finding, ServiceListingKind, ServicePolicy, TargetKind, ValidationCtx,
    ValidatorRegistry, ValidatorReport, partition_findings, target_kind_for,
};
use crate::working_copy::{
    Backend, GitTargetVerification, GiteaAuth, WorkingCopy, current_branch, origin_repo,
    refuse_not_submittable_git, refuse_not_submittable_obs,
};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::str::FromStr;

/// Which backend a pull-request operation runs on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PullRequestBackend {
    /// OBS submit requests.
    Obs,
    /// Gitea pull requests.
    Gitea,
}

impl PullRequestBackend {
    /// The lowercase spelling of this backend, as it appears in
    /// `--backend` filters: the one spelling in
    /// [`crate::backend::Arm`].
    pub fn as_str(&self) -> &'static str {
        crate::backend::Arm::from(*self).as_str()
    }
}

impl FromStr for PullRequestBackend {
    type Err = GeectlError;

    /// Parse the lowercase spelling (`obs`, `gitea`). Anything else
    /// is an invalid input naming the backend.
    fn from_str(input: &str) -> Result<Self, Self::Err> {
        crate::backend::parse_backend(input, "pull-request backend").map(PullRequestBackend::from)
    }
}

impl From<RequestState> for PullRequestStatus {
    fn from(state: RequestState) -> Self {
        match state {
            RequestState::New | RequestState::Review => PullRequestStatus::Open,
            RequestState::Accepted => PullRequestStatus::Merged,
            RequestState::Declined => PullRequestStatus::Declined,
            RequestState::Revoked => PullRequestStatus::Withdrawn,
            RequestState::Superseded => PullRequestStatus::Superseded,
            RequestState::Deleted => PullRequestStatus::Deleted,
        }
    }
}

/// One review on a pull request: the union of the per-review states.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OpinionState {
    /// Asked for; nobody has acted on it yet.
    Asked,
    /// Approved by the reviewer.
    Approved,
    /// Changes requested by the reviewer.
    ChangesRequested,
    /// A comment review, with no approval verdict.
    Commented,
    /// Dismissed by a maintainer.
    Dismissed,
    /// Superseded by a newer review of the same target.
    Superseded,
    /// The reviewer was removed, so the review no longer applies.
    Obsolete,
}

impl OpinionState {
    /// The lowercase spelling of this state, as it appears in JSON.
    pub fn as_str(&self) -> &'static str {
        match self {
            OpinionState::Asked => "asked",
            OpinionState::Approved => "approved",
            OpinionState::ChangesRequested => "changes_requested",
            OpinionState::Commented => "commented",
            OpinionState::Dismissed => "dismissed",
            OpinionState::Superseded => "superseded",
            OpinionState::Obsolete => "obsolete",
        }
    }

    /// The unified state of a Gitea review: `state` is the wire `state`,
    /// `dismissed` the wire `dismissed` flag. A dismissed review reads
    /// as `Dismissed` whatever its state was. A requested review
    /// (`REQUEST_REVIEW`) is an outstanding ask, so it reads as `Asked`.
    /// An unknown wire state is a server error naming the state.
    pub fn from_gitea(state: &str, dismissed: bool) -> Result<Self, GeectlError> {
        if dismissed {
            return Ok(OpinionState::Dismissed);
        }
        match state {
            "PENDING" | "REQUEST_REVIEW" => Ok(OpinionState::Asked),
            "APPROVED" => Ok(OpinionState::Approved),
            "REQUEST_CHANGES" => Ok(OpinionState::ChangesRequested),
            "COMMENT" => Ok(OpinionState::Commented),
            _ => Err(GeectlError::new(
                ErrorKind::ServerError,
                format!("unknown Gitea review state: {state:?}"),
            )),
        }
    }
}

impl From<ReviewState> for OpinionState {
    fn from(state: ReviewState) -> Self {
        match state {
            ReviewState::New => OpinionState::Asked,
            ReviewState::Accepted => OpinionState::Approved,
            ReviewState::Declined => OpinionState::ChangesRequested,
            ReviewState::Superseded => OpinionState::Superseded,
            ReviewState::Obsoleted => OpinionState::Obsolete,
        }
    }
}

/// One review on a pull request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReviewOpinion {
    /// The asked-of target on OBS (user, group, project, or package);
    /// the reviewer login on Gitea, or @<team name> for a team review.
    #[serde(default)]
    pub reviewer: String,
    /// The Gitea team's numeric id, when the review is asked of or
    /// given by a team: the address of the membership read that
    /// proves the acting identity holds the ask. `None` for a user
    /// review, and always `None` on OBS, which names groups, not
    /// numeric teams.
    #[serde(default)]
    pub team_id: Option<i64>,
    /// The OBS group the review is asked of, when it names one:
    /// the identity the group-membership read resolves. `None`
    /// for a user, project, or package review, and always `None`
    /// on Gitea, which names teams by id, not groups.
    #[serde(default)]
    pub group: Option<String>,
    /// The server-side review-event id, when the backend records
    /// one: the Gitea review id. Always `None` on OBS, whose
    /// `<review>` carries no id.
    #[serde(default)]
    pub event_id: Option<i64>,
    /// The head commit the review was recorded against, when
    /// the backend records one: the Gitea review `commit_id`.
    /// A verdict is current only while the pull request head
    /// still carries this commit; `None` — an outstanding ask,
    /// an unpinned review, and always on OBS, whose reviews
    /// are not pinned to a commit (the pinned source revision
    /// lives on the request action) — is never current.
    #[serde(default)]
    pub commit_id: Option<String>,
    /// The review's state.
    pub state: OpinionState,
    /// The review's comment, when it carries one.
    #[serde(default)]
    pub comment: String,
    /// When the review was given, when the backend records it.
    #[serde(default)]
    pub when: Option<String>,
}

/// One comment on a pull request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReviewComment {
    /// The comment id.
    pub id: u64,
    /// The comment author.
    #[serde(default)]
    pub author: String,
    /// When the comment was created.
    #[serde(default)]
    pub created: String,
    /// The comment body.
    #[serde(default)]
    pub body: String,
    /// The parent comment, for OBS threading; `None` on Gitea — issue
    /// comments do not thread.
    #[serde(default)]
    pub parent_id: Option<u64>,
    /// The target the comment discusses, when it is a comment on a
    /// diff. `None` on a plain comment, and on Gitea — issue comments
    /// carry no diff position.
    #[serde(default)]
    pub diff_target: Option<String>,
    /// The file the diff comment is on.
    #[serde(default)]
    pub diff_file: Option<String>,
    /// The line the diff comment is on.
    #[serde(default)]
    pub diff_line: Option<u64>,
}

/// The staging build coordinates for a Gitea pull request: the OBS
/// staging project the staging bot builds the pull request in, and
/// the package it builds there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagingCoordinates {
    /// The OBS staging project
    /// (`home:autogits_obs_staging_bot:<org>:PR:<n>`).
    pub project: String,
    /// The package built in the staging project.
    pub package: String,
}

/// The judged build status of a Gitea pull request's staged
/// build: the staging coordinates with the verdict over the
/// staged package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrBuildStatus {
    /// The staging project and package.
    pub coordinates: StagingCoordinates,
    /// The judged verdict for the staged package.
    pub outcome: VerdictOutcome,
}

/// The staging-project state of a Gitea pull request: the
/// staging coordinates with the staging project's build-results
/// matrix for the staged package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrStaging {
    /// The staging project and package.
    pub coordinates: StagingCoordinates,
    /// The staging project's build-results matrix.
    pub results: BuildResults,
}

/// The verdict of a git-tree validation run: clean, refusing,
/// or not run at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GiteaTreeVerdict {
    /// No error findings: warnings may be present.
    Pass,
    /// At least one error finding.
    Fail,
    /// The check did not run: a linked package, or a package
    /// root with no `.spec` file.
    Skipped,
}

impl GiteaTreeVerdict {
    /// The lowercase spelling, as it appears in JSON and text:
    /// `pass`, `fail`, `skipped`.
    pub fn as_str(self) -> &'static str {
        match self {
            GiteaTreeVerdict::Pass => "pass",
            GiteaTreeVerdict::Fail => "fail",
            GiteaTreeVerdict::Skipped => "skipped",
        }
    }
}

/// The outcome of validating a Gitea pull request's git trees:
/// the registry's findings and skips over the head tree against
/// the base tree, with the coordinates the run was over. The
/// filing check stays authoritative — this is pre-merge signal
/// on the actual delta, and the two can disagree (link
/// expansion, subdir mapping); a disagreement resolves in favour
/// of the filing check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GiteaTreeValidation {
    /// The pull-request handle the run was over.
    pub reference: PullRequestRef,
    /// The head commit SHA.
    pub head_sha: String,
    /// The base commit SHA.
    pub base_sha: String,
    /// The OBS project the pull request forwards to, when one
    /// resolves; `None` when no OBS package syncs, or no OBS
    /// arm is configured.
    pub target_project: Option<String>,
    /// The OBS package the pull request forwards to, when one
    /// resolves; `None` when no OBS package syncs, or no OBS
    /// arm is configured.
    pub target_package: Option<String>,
    /// The verdict of the run.
    pub verdict: GiteaTreeVerdict,
    /// The registry's report over the two trees.
    pub report: ValidatorReport,
}

/// The outcome of a review request: the names actually asked,
/// and the names skipped because they already had a pending
/// review. On Gitea nothing is ever skipped: the POST records
/// the request for any reviewer, and geectl performs no pending
/// check there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReviewRequestOutcome {
    /// The names the run asked.
    pub requested: Vec<String>,
    /// The names the run skipped as already pending.
    pub skipped: Vec<String>,
}

/// The staging bot's login: only a comment by this bot names the
/// staging project — a comment by anyone else carrying the same
/// link must not redirect the read at an arbitrary project.
const STAGING_BOT_LOGIN: &str = "autogits_obs_staging_bot";

/// The badge-link prefix the staging bot posts: the comment body is
/// exactly `![Build results](https://br.opensuse.org/status/<project>/<package>)`,
/// so the link target names the staging project and the package.
const STAGING_BADGE_URL_PREFIX: &str = "https://br.opensuse.org/status/";

/// Parse the staging build coordinates out of one comment body: the
/// staging bot's build-results badge link. `None` when the body
/// carries no such link; an error when the link is there but names
/// no usable project/package — a changed bot format is an error,
/// never a guessed coordinate. The bot's prose outcome comment
/// (`Build successful, for more information go in ...`) is never
/// parsed: it is English prose, and the build state is read typed
/// from OBS.
fn parse_staging_badge_link(body: &str) -> Result<Option<StagingCoordinates>, GeectlError> {
    let Some(start) = body.find(STAGING_BADGE_URL_PREFIX) else {
        return Ok(None);
    };
    let rest = &body[start + STAGING_BADGE_URL_PREFIX.len()..];
    let end = rest
        .find(|c: char| c == ')' || c.is_whitespace())
        .unwrap_or(rest.len());
    let path = &rest[..end];
    let mut segments = path.split('/');
    let invalid = || {
        GeectlError::new(
            ErrorKind::ServerError,
            format!(
                "unexpected staging-bot badge link: {STAGING_BADGE_URL_PREFIX}{path} does not name a staging project and package"
            ),
        )
    };
    let (Some(project), Some(package), None) = (segments.next(), segments.next(), segments.next())
    else {
        return Err(invalid());
    };
    if project.is_empty()
        || package.is_empty()
        || !valid_obs_name(project)
        || !valid_obs_name(package)
    {
        return Err(invalid());
    }
    Ok(Some(StagingCoordinates {
        project: project.to_string(),
        package: package.to_string(),
    }))
}

/// One action of a pull request: what it does, and where its
/// change comes from and goes to. `PullRequest.source`/`target`
/// repeat the first entry's endpoints; `actions` names every
/// action, in order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PullRequestAction {
    /// The action kind, as the backend names it: the OBS
    /// `<action type="…">` spelling (`submit`, `delete`, `add_role`,
    /// `set_bugowner`, `change_devel`, `maintenance_incident`,
    /// `maintenance_release`, `release`); `submit` on Gitea, which
    /// carries one action.
    #[serde(default)]
    pub kind: String,
    /// Where the change comes from; empty on a target-only action.
    #[serde(default)]
    pub source: PullRequestEndpoint,
    /// Where the change goes to.
    #[serde(default)]
    pub target: PullRequestEndpoint,
}

/// One action of a pull request with its typed source diff: the
/// action kind and endpoints (the target endpoint's `commit` is
/// the exact target revision — srcmd5 — the diff was computed
/// against, the source endpoint's the source srcmd5), plus the
/// per-file diff itself. `diff` is `None` only for an action the
/// server renders no sourcediff for (a role or bugowner action);
/// a consumer that acts on the change fails closed on `None`
/// for any action kind it cannot judge without a diff, instead
/// of acting on the first action's view of a multi-action
/// request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PullRequestActionDiff {
    /// The action's index in the request, in server order.
    pub index: usize,
    /// The action kind, as the backend names it (see
    /// [`PullRequestAction::kind`]).
    pub kind: String,
    /// Where the change comes from; `commit` is the source
    /// srcmd5 the diff was computed from, when a diff exists.
    pub source: PullRequestEndpoint,
    /// Where the change goes to; `commit` is the exact target
    /// revision (srcmd5) the diff was computed against, when a
    /// diff exists — the revision a consumer pins before acting.
    pub target: PullRequestEndpoint,
    /// The typed per-action diff, when the server rendered one.
    pub diff: Option<RequestActionDiff>,
}

/// One pull request, read the same way on both backends. Fields a
/// backend does not have are defaulted (empty/false/`None`), so the
/// JSON keys are the same on every read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PullRequest {
    /// The handle.
    pub reference: PullRequestRef,
    /// The title.
    #[serde(default)]
    pub title: String,
    /// The description (OBS) / body (Gitea); empty when none.
    #[serde(default)]
    pub description: String,
    /// The creator (OBS) / author login (Gitea).
    #[serde(default)]
    pub author: String,
    /// The unified state.
    pub status: PullRequestStatus,
    /// The Gitea draft flag; false on OBS.
    #[serde(default)]
    pub draft: bool,
    /// The Gitea merged flag; OBS accepted reads as merged.
    #[serde(default)]
    pub merged: bool,
    /// The Gitea mergeable flag; `None` on OBS.
    #[serde(default)]
    pub mergeable: Option<bool>,
    /// The Gitea merge-base SHA: the common ancestor of the head
    /// and base commits; `None` on OBS, whose requests carry no
    /// merge base.
    #[serde(default)]
    pub merge_base: Option<String>,
    /// Where the change comes from.
    #[serde(default)]
    pub source: PullRequestEndpoint,
    /// Where the change goes to.
    #[serde(default)]
    pub target: PullRequestEndpoint,
    /// How many actions the request carries: 1 on Gitea, the OBS
    /// action count on OBS. `source`/`target` are the first
    /// action's endpoints — a count above 1 says the request
    /// carries more than the endpoints shown; `actions` names
    /// every action, in order.
    #[serde(default)]
    pub action_count: usize,
    /// One entry per action, in order: what each action does, and
    /// where its change comes from and goes to. `source`/`target`
    /// repeat the first entry's endpoints.
    #[serde(default)]
    pub actions: Vec<PullRequestAction>,
    /// One entry per review asked or given, in order.
    #[serde(default)]
    pub reviews: Vec<ReviewOpinion>,
    /// Gitea label names; empty on OBS.
    #[serde(default)]
    pub labels: Vec<String>,
}

impl PullRequest {
    /// Read an OBS submit request as the unified shape. The title
    /// is empty when the request carries none; the endpoints are
    /// the first action's — a request with several actions reads
    /// its first, and `action_count` names how many actions it
    /// carries; `actions` names every action, in order. A review
    /// reads its asked-of target as the reviewer; OBS carries no review-event id, so a review's
    /// `event_id` is always `None` on this arm.
    pub fn from_obs(request: &Request) -> Result<Self, GeectlError> {
        let actions: Vec<PullRequestAction> = request
            .actions
            .iter()
            .map(|action| {
                let (source, target) = endpoints_for_action(action);
                PullRequestAction {
                    kind: action.type_name().to_string(),
                    source,
                    target,
                }
            })
            .collect();
        let (source, target) = actions
            .first()
            .map(|action| (action.source.clone(), action.target.clone()))
            .unwrap_or_default();
        let mut reviews = Vec::new();
        for review in &request.reviews {
            let target = ReviewTarget::new(
                review.by_user.as_deref(),
                review.by_group.as_deref(),
                review.by_project.as_deref(),
                review.by_package.as_deref(),
            )?;
            reviews.push(ReviewOpinion {
                reviewer: target.describe(),
                team_id: None,
                group: review.by_group.clone(),
                event_id: None,
                commit_id: None,
                state: OpinionState::from(review.state),
                comment: review.comment.clone(),
                when: review.when.clone(),
            });
        }
        Ok(PullRequest {
            reference: PullRequestRef::Obs(request.id),
            title: request.title.clone().unwrap_or_default(),
            description: request.description.clone(),
            author: request.creator.clone(),
            status: PullRequestStatus::from(request.state.name),
            draft: false,
            merged: request.state.name == RequestState::Accepted,
            mergeable: None,
            merge_base: None,
            source,
            target,
            action_count: actions.len(),
            actions,
            reviews,
            labels: Vec::new(),
        })
    }

    /// Read a Gitea pull request as the unified shape. The repo
    /// the PR was read from is the caller's `owner`/`repo`: the
    /// head repo is the fork, the base repo the target, and neither
    /// names the repo the PR belongs to.
    pub fn from_gitea(
        owner: &str,
        repo: &str,
        pr: &GiteaPullRequest,
        reviews: &[GiteaReview],
    ) -> Result<Self, GeectlError> {
        let mut opinions = Vec::new();
        for review in reviews {
            opinions.push(opinion_from_gitea_review(review)?);
        }
        let source = gitea_endpoint(&pr.head);
        let target = gitea_endpoint(&pr.base);
        Ok(PullRequest {
            reference: PullRequestRef::Gitea {
                owner: owner.to_string(),
                repo: repo.to_string(),
                number: pr.number,
            },
            // Terminal control characters are stripped from the
            // title, body, and label names: they are author text
            // from the server, and the unified PR reaches the
            // terminal through the show render.
            title: strip_terminal_controls(&pr.title),
            description: strip_terminal_controls(pr.body.as_deref().unwrap_or_default()),
            author: pr.user.login.clone(),
            status: PullRequestStatus::from_gitea(&pr.state, pr.merged)?,
            draft: pr.draft,
            merged: pr.merged,
            mergeable: pr.mergeable,
            merge_base: pr.merge_base.clone().filter(|s| !s.is_empty()),
            source: source.clone(),
            target: target.clone(),
            action_count: 1,
            actions: vec![PullRequestAction {
                kind: "submit".to_string(),
                source,
                target,
            }],
            reviews: opinions,
            labels: pr
                .labels
                .iter()
                .map(|label| strip_terminal_controls(&label.name))
                .collect(),
        })
    }
}

/// One endpoint of an OBS request, from a project and an optional
/// package: `project` alone when no package is named.
fn obs_endpoint(project: &str, package: Option<&str>) -> PullRequestEndpoint {
    PullRequestEndpoint {
        repository: match package {
            Some(package) => format!("{project}/{package}"),
            None => project.to_string(),
        },
        branch: None,
        commit: None,
    }
}

/// The source endpoint of an OBS submit-style action: the project
/// and package it comes from, with the source revision when the
/// action pins one.
fn obs_source_endpoint(
    project: &str,
    package: Option<&str>,
    rev: Option<&str>,
) -> PullRequestEndpoint {
    PullRequestEndpoint {
        repository: match package {
            Some(package) => format!("{project}/{package}"),
            None => project.to_string(),
        },
        branch: None,
        commit: rev.map(str::to_string),
    }
}

/// The source and target endpoints of an OBS request action: the
/// submit-style actions read source and target, the target-only
/// actions (delete, role, bugowner) read an empty source and the
/// named target.
fn endpoints_for_action(action: &RequestAction) -> (PullRequestEndpoint, PullRequestEndpoint) {
    match action {
        RequestAction::Submit {
            source_project,
            source_package,
            source_rev,
            target_project,
            target_package,
            ..
        } => (
            obs_source_endpoint(source_project, Some(source_package), source_rev.as_deref()),
            target_project
                .as_deref()
                .map_or_else(PullRequestEndpoint::default, |project| {
                    obs_endpoint(project, target_package.as_deref())
                }),
        ),
        RequestAction::Delete {
            target_project,
            target_package,
            ..
        }
        | RequestAction::AddRole {
            target_project,
            target_package,
            ..
        }
        | RequestAction::SetBugowner {
            target_project,
            target_package,
            ..
        } => (
            PullRequestEndpoint::default(),
            obs_endpoint(target_project, target_package.as_deref()),
        ),
        RequestAction::ChangeDevel {
            source_project,
            source_package,
            target_project,
            target_package,
        } => (
            obs_source_endpoint(source_project, Some(source_package), None),
            obs_endpoint(target_project, Some(target_package)),
        ),
        RequestAction::MaintenanceIncident {
            source_project,
            source_package,
            source_rev,
            target_project,
            target_package,
            ..
        }
        | RequestAction::MaintenanceRelease {
            source_project,
            source_package,
            source_rev,
            target_project,
            target_package,
            ..
        }
        | RequestAction::Release {
            source_project,
            source_package,
            source_rev,
            target_project,
            target_package,
            ..
        } => (
            obs_source_endpoint(
                source_project,
                source_package.as_deref(),
                source_rev.as_deref(),
            ),
            obs_endpoint(target_project, target_package.as_deref()),
        ),
    }
}

/// The target coordinates of a parsed OBS action, when the action
/// names a package: the project and package as parsed, never
/// reconstructed from the formatted endpoint string. A formatted
/// repository cannot tell a project-only target from a package
/// target when the project name itself carries a `/`: a project-only
/// target on `foo/bar` formats as `foo/bar`, and splitting it back
/// would read the revision of package `bar` in project `foo` for a
/// target that names no package at all.
fn target_coordinates(action: &RequestAction) -> Option<(String, String)> {
    action_coordinates(action).1
}

/// One action's source and target coordinates, each present
/// only when that side names a package.
type ActionCoordinates = (Option<(String, String)>, Option<(String, String)>);

/// The source and target coordinates of a parsed OBS action:
/// the project and package as parsed, under the same
/// never-reconstructed rule as [`target_coordinates`]. A side
/// naming no package (a submit with no target, a delete's
/// empty source, a project-only maintenance side) has no
/// coordinates a diff endpoint could match.
fn action_coordinates(action: &RequestAction) -> ActionCoordinates {
    let coordinates = |(project, package): (Option<&str>, Option<&str>)| {
        let project = project.filter(|project| !project.is_empty())?;
        let package = package.filter(|package| !package.is_empty())?;
        Some((project.to_string(), package.to_string()))
    };
    let source = match action {
        RequestAction::Submit {
            source_project,
            source_package,
            ..
        }
        | RequestAction::ChangeDevel {
            source_project,
            source_package,
            ..
        } => coordinates((Some(source_project), Some(source_package))),
        RequestAction::MaintenanceIncident {
            source_project,
            source_package,
            ..
        }
        | RequestAction::MaintenanceRelease {
            source_project,
            source_package,
            ..
        }
        | RequestAction::Release {
            source_project,
            source_package,
            ..
        } => coordinates((Some(source_project), source_package.as_deref())),
        RequestAction::Delete { .. }
        | RequestAction::AddRole { .. }
        | RequestAction::SetBugowner { .. } => None,
    };
    let target = {
        let (project, package): (Option<&str>, Option<&str>) = match action {
            RequestAction::Submit {
                target_project,
                target_package,
                ..
            } => (target_project.as_deref(), target_package.as_deref()),
            RequestAction::Delete {
                target_project,
                target_package,
                ..
            }
            | RequestAction::AddRole {
                target_project,
                target_package,
                ..
            }
            | RequestAction::SetBugowner {
                target_project,
                target_package,
                ..
            } => (Some(target_project.as_str()), target_package.as_deref()),
            RequestAction::ChangeDevel {
                target_project,
                target_package,
                ..
            } => (Some(target_project.as_str()), Some(target_package.as_str())),
            RequestAction::MaintenanceIncident {
                target_project,
                target_package,
                ..
            }
            | RequestAction::MaintenanceRelease {
                target_project,
                target_package,
                ..
            }
            | RequestAction::Release {
                target_project,
                target_package,
                ..
            } => (Some(target_project.as_str()), target_package.as_deref()),
        };
        coordinates((project, package))
    };
    (source, target)
}

/// Fill the target revision of every OBS action whose target names
/// a package: the target package's current srcmd5 at read time,
/// read off the authenticated source listing (the public listing
/// cannot see a private package). One lookup per distinct target:
/// repeated actions targeting the same package share the one read,
/// so a response never reports different hashes for it. A target
/// without a package, or one whose revision cannot be read
/// (deleted target, failed read), keeps `commit: None` — the read
/// still succeeds, the revision is simply unknown, and the failed
/// lookup goes on the debug channel. The top-level target follows
/// the first action, as `from_obs` sets it. The coordinates come
/// from the parsed actions, never from the formatted endpoint
/// strings, so a project-only target stays unenriched even when its
/// project name carries a `/`.
fn resolve_target_revisions(
    obs: &ObsClient<'_>,
    actions: &[RequestAction],
    pull_request: &mut PullRequest,
    debug: &Debug,
) {
    let mut targets: Vec<(String, String)> = Vec::new();
    for action in actions {
        let Some(target) = target_coordinates(action) else {
            continue;
        };
        if !targets.contains(&target) {
            targets.push(target);
        }
    }
    let mut revisions: Vec<((String, String), String)> = Vec::new();
    for (project, package) in &targets {
        match obs.directory_rev(project, package) {
            Ok((_, _, Some(srcmd5))) => {
                revisions.push(((project.clone(), package.clone()), srcmd5));
            }
            // The names interpolate raw: both lookup routes validate them before any Ok.
            Ok((_, _, None)) => debug.emit(&format!(
                "target revision lookup for {project}/{package} returned no srcmd5; target commit stays unknown"
            )),
            Err(err) => {
                // The diagnostic stays kind-only: the error's
                // Display can carry header-derived context, not
                // only the scrubbed body preview, and the preview
                // already reaches --debug-body through the HTTP
                // body logger.
                //
                // The names come from the action with no validation:
                // a lookup that failed validation still prints them,
                // so flatten them for the single-line slot rather
                // than letting a control character split the line.
                // The lookup already ran on the unflattened names.
                let project = flatten_one_line(project);
                let package = flatten_one_line(package);
                debug.emit(&format!(
                    "target revision lookup for {project}/{package} failed: {}: {}; target commit stays unknown",
                    err.kind().code(),
                    err.kind().message()
                ));
            }
        }
    }
    for (action, parsed) in pull_request.actions.iter_mut().zip(actions) {
        let Some((project, package)) = target_coordinates(parsed) else {
            continue;
        };
        if let Some((_, srcmd5)) = revisions
            .iter()
            .find(|((p, q), _)| p == &project && q == &package)
        {
            action.target.commit = Some(srcmd5.clone());
        }
    }
    if let Some(first) = pull_request.actions.first() {
        pull_request.target = first.target.clone();
    }
}

/// One endpoint of a Gitea pull request: the repo the branch lives
/// in (empty when the fork is deleted), the branch, and the head
/// commit SHA. The commit is `None` when the server reports no
/// revision for the endpoint: an empty endpoint SHA is an
/// unavailable revision — a saved PR head can outlive its
/// branch — so the empty value reads as unavailable and a
/// metadata read still works; only an operation that consumes
/// the SHA refuses it.
fn gitea_endpoint(endpoint: &GiteaPullRequestRef) -> PullRequestEndpoint {
    PullRequestEndpoint {
        repository: endpoint
            .repo
            .as_ref()
            .map(|repo| repo.full_name.clone())
            .unwrap_or_default(),
        branch: Some(endpoint.branch.clone()),
        commit: if endpoint.sha.is_empty() {
            None
        } else {
            Some(endpoint.sha.clone())
        },
    }
}

/// The list shape for pull-request triage: detail is a `show` call
/// away.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PullRequestSummary {
    /// The handle.
    pub reference: PullRequestRef,
    /// The title.
    #[serde(default)]
    pub title: String,
    /// The creator (OBS) / author login (Gitea).
    #[serde(default)]
    pub author: String,
    /// The unified state.
    pub status: PullRequestStatus,
    /// Where the change comes from.
    #[serde(default)]
    pub source: PullRequestEndpoint,
    /// Where the change goes to.
    #[serde(default)]
    pub target: PullRequestEndpoint,
    /// How many actions the request carries: 1 on Gitea, the OBS
    /// action count on OBS. See `PullRequest::action_count`.
    #[serde(default)]
    pub action_count: usize,
}

impl PullRequestSummary {
    /// Read an OBS submit request as the list shape.
    pub fn from_obs(request: &Request) -> Result<Self, GeectlError> {
        let pull_request = PullRequest::from_obs(request)?;
        Ok(PullRequestSummary {
            reference: pull_request.reference,
            title: pull_request.title,
            author: pull_request.author,
            status: pull_request.status,
            source: pull_request.source,
            target: pull_request.target,
            action_count: pull_request.action_count,
        })
    }

    /// Read a Gitea pull request as the list shape.
    pub fn from_gitea(owner: &str, repo: &str, pr: &GiteaPullRequest) -> Result<Self, GeectlError> {
        let pull_request = PullRequest::from_gitea(owner, repo, pr, &[])?;
        Ok(PullRequestSummary {
            reference: pull_request.reference,
            title: pull_request.title,
            author: pull_request.author,
            status: pull_request.status,
            source: pull_request.source,
            target: pull_request.target,
            action_count: pull_request.action_count,
        })
    }

    /// Read a global-search item as the list shape. The search
    /// answer carries no head/base endpoints, so both read empty;
    /// the repo comes from the item's `repository` block. The
    /// search reads a surviving item back for its endpoints, so
    /// this shape is the filter input, never the returned summary.
    pub fn from_gitea_issue(issue: &GiteaIssue) -> Result<Self, GeectlError> {
        let (owner, repo) = issue.repository.full_name.split_once('/').ok_or_else(|| {
            GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "unexpected Gitea issue-search response: repository {:?} is not owner/repo",
                    issue.repository.full_name
                ),
            )
        })?;
        let merged = issue.pull_request.as_ref().is_some_and(|pr| pr.merged);
        Ok(PullRequestSummary {
            reference: PullRequestRef::Gitea {
                owner: owner.to_string(),
                repo: repo.to_string(),
                number: issue.number,
            },
            title: issue.title.clone(),
            author: issue.user.login.clone(),
            status: PullRequestStatus::from_gitea(&issue.state, merged)?,
            source: PullRequestEndpoint::default(),
            target: PullRequestEndpoint::default(),
            action_count: 1,
        })
    }
}

/// Whether an open submission was filed by the caller: the
/// caller's own, someone else's, or unknown when the caller's
/// identity could not be established (token credentials carry no
/// username on OBS; a Gitea client without a token cannot ask who
/// it is).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubmissionOwnership {
    /// Filed by the caller.
    Mine,
    /// Filed by someone else.
    Theirs,
    /// The caller's identity could not be established.
    Unknown,
}

impl SubmissionOwnership {
    /// The payload spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            SubmissionOwnership::Mine => "mine",
            SubmissionOwnership::Theirs => "theirs",
            SubmissionOwnership::Unknown => "unknown",
        }
    }
}

/// Which side of a package an open submission sits on: filed to
/// the package, or filed from it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OpenSubmissionDirection {
    /// The submission targets the package.
    ToPackage,
    /// The submission comes from the package.
    FromPackage,
}

impl OpenSubmissionDirection {
    /// The payload spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            OpenSubmissionDirection::ToPackage => "to_package",
            OpenSubmissionDirection::FromPackage => "from_package",
        }
    }
}

/// One open submission on a package: an OBS submit request or a
/// Gitea pull request, with the handle, title, author, and
/// whether the caller filed it. The payload shape for the
/// open-submission warnings and the `request open-submissions`
/// read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenSubmission {
    /// The handle: `obs:<id>` or `gitea:<owner>/<repo>#<number>`.
    pub reference: PullRequestRef,
    /// The title; empty when the submission carries none.
    #[serde(default)]
    pub title: String,
    /// The creator (OBS) / author login (Gitea).
    #[serde(default)]
    pub author: String,
    /// Whether the caller filed it.
    pub ownership: SubmissionOwnership,
    /// Which side of the package it sits on.
    pub direction: OpenSubmissionDirection,
    /// Where the change comes from.
    #[serde(default)]
    pub source: PullRequestEndpoint,
    /// Where the change goes to.
    #[serde(default)]
    pub target: PullRequestEndpoint,
}

/// One line of free text for text and plan output: control
/// characters stripped (marked) and newlines flattened, so a
/// hostile title or login cannot split a line.
fn one_line(value: &str) -> String {
    strip_terminal_controls_marked(value).replace('\n', " ")
}

impl OpenSubmission {
    /// Read a unified pull request as an open submission on the
    /// package it targets.
    fn from_pull_request(pull_request: PullRequest, ownership: SubmissionOwnership) -> Self {
        OpenSubmission {
            reference: pull_request.reference,
            title: strip_terminal_controls(&pull_request.title),
            author: pull_request.author,
            ownership,
            direction: OpenSubmissionDirection::ToPackage,
            source: pull_request.source,
            target: pull_request.target,
        }
    }

    /// One line naming the submission for text and plan output:
    /// the kind, the handle, the title, the author, and the
    /// ownership — the text renderings carry no separate ownership
    /// column.
    pub fn describe(&self) -> String {
        let kind = match &self.reference {
            PullRequestRef::Obs(_) => "request",
            PullRequestRef::Gitea { .. } => "pull request",
        };
        let author = one_line(&self.author);
        let ownership = self.ownership.as_str();
        if self.title.is_empty() {
            format!("{kind} {} by {author} ({ownership})", self.reference)
        } else {
            format!(
                "{kind} {} (\"{}\") by {author} ({ownership})",
                self.reference,
                one_line(&self.title)
            )
        }
    }
}

/// What is open to and from one package: the OBS submit requests
/// and the Gitea pull requests naming the package, split by
/// direction.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenSubmissions {
    /// Submissions targeting the package.
    #[serde(default)]
    pub to_package: Vec<OpenSubmission>,
    /// Submissions coming from the package.
    #[serde(default)]
    pub from_package: Vec<OpenSubmission>,
}

impl OpenSubmissions {
    /// The submissions as one flat list, targets first: the
    /// filing warnings.
    pub fn warnings(self) -> Vec<OpenSubmission> {
        let mut warnings = self.to_package;
        warnings.extend(self.from_package);
        warnings
    }
}

/// Whether an OBS request creator is the caller: OBS usernames
/// are case-sensitive, so the comparison is exact.
fn obs_ownership(mine: Option<&str>, creator: &str) -> SubmissionOwnership {
    match mine {
        Some(me) if me == creator => SubmissionOwnership::Mine,
        Some(_) => SubmissionOwnership::Theirs,
        None => SubmissionOwnership::Unknown,
    }
}

/// Whether a Gitea pull-request author is the caller: Gitea
/// folds login case, so the comparison folds it too.
fn gitea_ownership(me: Option<&str>, login: &str) -> SubmissionOwnership {
    match me {
        Some(me) if me.eq_ignore_ascii_case(login) => SubmissionOwnership::Mine,
        Some(_) => SubmissionOwnership::Theirs,
        None => SubmissionOwnership::Unknown,
    }
}

/// The open-submissions search for a package: submit actions in
/// the open states naming the package (source or target) in the
/// given project — the search the filing path runs and the tests
/// can, never hardcoded.
pub(crate) fn open_submissions_search(project: &str, package: &str) -> RequestSearch {
    RequestSearch::new()
        .projects(vec![project.to_string()])
        .packages(vec![package.to_string()])
        .types(vec!["submit".to_string()])
        .states(vec![RequestState::New, RequestState::Review])
}

/// The open OBS submit requests naming the package as target or
/// source, split by direction. Each request is classified by the
/// action that names the package — a request targeting the package
/// reads as to it even when another of its actions sources from
/// it, and the endpoints read from that action. The excluded hop
/// drops only the caller's own requests (the filing supersedes
/// those); a foreign request on the hop is warned. Excluded ids
/// never warn: a refile's supersede target. An unreadable search
/// fails the answer, never reads as none.
pub fn open_obs_submissions(
    obs: &ObsClient,
    project: &str,
    package: &str,
    exclude_hop: Option<(&str, &str, &str, &str)>,
    exclude_ids: &[u64],
) -> Result<OpenSubmissions, GeectlError> {
    let search = open_submissions_search(project, package);
    let mine = obs.credentials().username();
    let mut answer = OpenSubmissions::default();
    for request in obs.search_requests(&search)? {
        if exclude_ids.contains(&request.id) {
            continue;
        }
        if let Some((source_project, source_package, target_project, target_package)) = exclude_hop
        {
            let names_hop = request.actions.iter().any(|action| match action {
                RequestAction::Submit {
                    source_project: action_source_project,
                    source_package: action_source_package,
                    target_project: action_target_project,
                    target_package: action_target_package,
                    ..
                } => {
                    action_source_project == source_project
                        && action_source_package == source_package
                        && action_target_project.as_deref() == Some(target_project)
                        && action_target_package.as_deref() == Some(target_package)
                }
                _ => false,
            });
            if names_hop && mine == Some(request.creator.as_str()) {
                continue;
            }
        }
        let mut direction = None;
        let mut endpoints = None;
        for action in &request.actions {
            let RequestAction::Submit {
                source_project,
                source_package,
                target_project,
                target_package,
                ..
            } = action
            else {
                continue;
            };
            if target_project.as_deref() == Some(project)
                && target_package.as_deref() == Some(package)
            {
                direction = Some(OpenSubmissionDirection::ToPackage);
                endpoints = Some(endpoints_for_action(action));
                break;
            }
            if source_project == project && source_package == package {
                direction = Some(OpenSubmissionDirection::FromPackage);
                endpoints = Some(endpoints_for_action(action));
            }
        }
        let Some(direction) = direction else {
            continue;
        };
        let Some((source, target)) = endpoints else {
            continue;
        };
        let submission = OpenSubmission {
            reference: PullRequestRef::Obs(request.id),
            title: strip_terminal_controls(request.title.as_deref().unwrap_or_default()),
            author: request.creator.clone(),
            ownership: obs_ownership(mine, &request.creator),
            direction,
            source,
            target,
        };
        match direction {
            OpenSubmissionDirection::ToPackage => answer.to_package.push(submission),
            OpenSubmissionDirection::FromPackage => answer.from_package.push(submission),
        }
    }
    Ok(answer)
}

/// The repo a package's scmsync names: the package meta's, else
/// the project's; `None` when neither names one. The meta reads
/// are the authenticated ones: the public endpoint answers 404
/// for a hidden package, and trusting that 404 as "no scmsync"
/// would skip the pull requests on its repo. Only a 404 reads
/// as no scmsync — a 410 meta is gone for good, not
/// not-git-backed. Any other meta failure fails the answer.
pub fn package_repo_scmsync(
    obs: &ObsClient,
    project: &str,
    package: &str,
) -> Result<Option<ScmsyncUrl>, GeectlError> {
    let package_scmsync = match obs.package_meta(project, package) {
        Ok(meta) => meta.scmsync,
        Err(err) if err.status() == Some(404) => None,
        Err(err) => return Err(err),
    };
    let scmsync = match package_scmsync {
        Some(url) => Some(url),
        None => match obs.project_meta(project) {
            Ok(meta) => meta.scmsync,
            Err(err) if err.status() == Some(404) => None,
            Err(err) => return Err(err),
        },
    };
    match scmsync.as_deref().map(str::trim) {
        Some(url) if !url.is_empty() => Ok(Some(parse_scmsync_url(url)?)),
        _ => Ok(None),
    }
}

/// The authority (host, plus port when present) of a URL: the
/// part after the scheme and any userinfo, up to the first path
/// segment.
fn url_authority(url: &str) -> &str {
    let rest = url.split_once("://").map(|(_, rest)| rest).unwrap_or(url);
    let host = rest.split('/').next().unwrap_or(rest);
    // The userinfo strip is the shared decode-aware one: an encoded
    // separator strips the same way a literal `@` does, so the
    // mismatch error in `open_gitea_submissions` cannot echo a
    // credentialed base URL.
    crate::url::sanitize_authority_for_error(host)
}

/// The open pull requests on the repo a scmsync names, as open
/// submissions to the package. The scmsync host must be the
/// Gitea client's host, port-insensitive (`:443` on either side
/// matches): a repo on another host fails instead of reading as
/// none. The caller is the token owner when the client can ask
/// who it is; without a token the ownership reads unknown.
pub fn open_gitea_submissions(
    gitea: &GiteaClient,
    scmsync: &ScmsyncUrl,
) -> Result<Vec<OpenSubmission>, GeectlError> {
    let scheme = if gitea.base_url().starts_with("https://") {
        "https"
    } else {
        "http"
    };
    if !scmsync
        .authority
        .eq_ignore_ascii_case(&crate::url::normalize_authority(
            url_authority(gitea.base_url()),
            scheme,
        ))
    {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!(
                "cannot read the open pull requests on {}/{}: the repo lives on {}, not on the configured Gitea instance {}",
                scmsync.owner,
                scmsync.repo,
                scmsync.authority,
                url_authority(gitea.base_url())
            ),
        ));
    }
    let me = gitea.current_user_login().ok();
    let mut submissions = Vec::new();
    for pr in gitea.pr_list(&scmsync.owner, &scmsync.repo, GiteaPullRequestState::Open)? {
        let pull_request = PullRequest::from_gitea(&scmsync.owner, &scmsync.repo, &pr, &[])?;
        submissions.push(OpenSubmission::from_pull_request(
            pull_request,
            gitea_ownership(me.as_deref(), &pr.user.login),
        ));
    }
    Ok(submissions)
}
/// What the OBS filing path needs from a Gitea client: the open
/// pull requests on the repo a scmsync names, as open submissions.
/// Implemented for `GiteaClient` here, so `obs` never names the
/// Gitea client type (#618 pin) — the filing holds a trait object,
/// like `SrFiling`'s `ScmHead`.
pub trait OpenPrReader {
    fn open_submissions_for_scmsync(
        &self,
        scmsync: &ScmsyncUrl,
    ) -> Result<Vec<OpenSubmission>, GeectlError>;
}

impl OpenPrReader for GiteaClient<'_> {
    fn open_submissions_for_scmsync(
        &self,
        scmsync: &ScmsyncUrl,
    ) -> Result<Vec<OpenSubmission>, GeectlError> {
        open_gitea_submissions(self, scmsync)
    }
}

/// Read the open pull requests on the target repo for the base
/// branch before creating one there. An open pull request by the
/// caller for the same base refuses as AlreadyExists — update that
/// one instead —
/// unless `allow_parallel_open` names the second one explicitly.
/// Any other open pull request for the base, and an overridden
/// own one, is returned as a warning naming it. A whoami failure
/// fails closed: a token whose owner cannot be read must not
/// silently disable the refusal.
pub fn check_open_pull_requests(
    gitea: &GiteaClient,
    owner: &str,
    repo: &str,
    base: &str,
    allow_parallel_open: bool,
) -> Result<Vec<OpenSubmission>, GeectlError> {
    let me = Some(gitea.current_user_login()?);
    let mut warnings = Vec::new();
    for pr in gitea.pr_list(owner, repo, GiteaPullRequestState::Open)? {
        if pr.base.branch != base {
            continue;
        }
        let pull_request = PullRequest::from_gitea(owner, repo, &pr, &[])?;
        let ownership = gitea_ownership(me.as_deref(), &pr.user.login);
        if ownership == SubmissionOwnership::Mine && !allow_parallel_open {
            return Err(GeectlError::new(
                ErrorKind::AlreadyExists,
                format!(
                    "cannot open a pull request on {owner}/{repo} for {base}: open pull request {owner}/{repo}#{} (\"{}\") by {} already exists for the same base; update that pull request instead of opening a second one, or pass --allow-parallel-open to open one anyway",
                    pr.number,
                    one_line(&pr.title),
                    one_line(&pr.user.login)
                ),
            ));
        }
        warnings.push(OpenSubmission::from_pull_request(pull_request, ownership));
    }
    Ok(warnings)
}

/// A pull-request search: the filters `pull-request search`
/// carries. The backend scopes the search to one arm; with no
/// backend both arms run, OBS first then Gitea. The states are
/// the unified states; with none given each arm applies its own
/// default (new/review/declined on OBS, open on Gitea). The
/// creator filters by author. The reviewer filters by review
/// requested of that login: on Gitea only the token owner's
/// login (the server filters review requests for the
/// authenticated user only), on OBS an open review addressed to
/// the login. The search answer carries no requested-reviewer
/// info, so the filter is server-side only.
/// The repo scopes the Gitea arm to one repo
/// (`owner`/`repo`); a repo-scoped search needs the Gitea
/// backend — the OBS arm has no repo to scope to. A
/// reviewer-group filter is not a field here: it rides the
/// separate group-aware entry point,
/// [`PullRequestClient::search_with_reviewer_groups`]. The
/// target set scopes either arm to named target repositories:
/// the pairs read as OBS project/package on the OBS arm and
/// Gitea owner/repo on the Gitea arm, and with no backend
/// named they must be valid in both namespaces — an OBS-only
/// name needs the OBS backend named (see `targets`).
#[derive(Debug, Clone, Default)]
pub struct PullRequestSearch {
    /// Only this backend, or both when unset.
    pub backend: Option<PullRequestBackend>,
    /// Only these unified states, or each arm's default when empty.
    pub states: Vec<PullRequestStatus>,
    /// Only pull requests by this author, when set.
    pub creator: Option<String>,
    /// Only pull requests with review requested of this login,
    /// when set. On Gitea only the token owner's login (the
    /// server filters review requests for the authenticated user
    /// only); on OBS an open review addressed to the login.
    pub reviewer: Option<String>,
    /// Only this Gitea repo, when set; needs the Gitea backend.
    pub repo: Option<(String, String)>,
    /// Only pull requests targeting one of these repositories,
    /// as exact `(project, package)` pairs on OBS and
    /// `(owner, repo)` pairs on Gitea; empty is every target.
    /// The scope is pushed to the server on OBS (one target
    /// predicate per pair, never a project/package cross
    /// product); on Gitea each named repo is listed directly,
    /// and with a reviewer filter the set applies before any
    /// read-back of the global search. A caller that already
    /// knows its target set never pays for an unscoped global
    /// search. Refused together with `repo`, which
    /// names the same scope for one Gitea repository. With
    /// the Gitea arm in scope (no backend, or Gitea) every
    /// pair must also be a valid Gitea `owner/repo` name: an
    /// OBS-only name such as `openSUSE:Factory/geectl` needs
    /// the OBS backend named, and is refused before any arm
    /// runs otherwise.
    pub targets: Vec<(String, String)>,
}

impl PullRequestSearch {
    /// Check the filters before any arm runs: a repo-scoped search
    /// needs the Gitea backend — the OBS arm has no repo to scope
    /// to, so without it the repo filter would be silently ignored.
    /// The state filter is not checked here: which states are
    /// producible depends on the arms that actually run, so it is
    /// checked by [`validate_states`](Self::validate_states)
    /// against the runnable arms, inside `search`.
    pub fn validate(&self) -> Result<(), GeectlError> {
        self.validate_with_reviewer_groups(&[])
    }

    /// Check the filters together with a reviewer-group filter,
    /// before any arm runs and before any credential lookup: an
    /// empty group value is refused with the same diagnostic the
    /// OBS request search gives, and a group filter scoped to
    /// the Gitea backend is refused naming the OBS-only
    /// spelling — the Gitea arm has no group filter.
    pub fn validate_with_reviewer_groups(
        &self,
        reviewer_groups: &[String],
    ) -> Result<(), GeectlError> {
        if self.repo.is_some() && !self.targets.is_empty() {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "a search names either one repo or a target set, not both: repo is the single-repository spelling of the target scope",
            ));
        }
        for (first, second) in &self.targets {
            for half in [first, second] {
                if half.is_empty()
                    || half
                        .chars()
                        .any(|c| c == '/' || c.is_whitespace() || c.is_control())
                {
                    return Err(GeectlError::new(
                        ErrorKind::InvalidInput,
                        format!(
                            "a search target names both halves plainly: {first:?}/{second:?} has an empty half or one carrying a slash, whitespace, or a control character"
                        ),
                    ));
                }
            }
        }
        if self.backend != Some(PullRequestBackend::Obs) {
            // The Gitea arm reads the pairs as owner/repo, so a
            // pair that cannot be a Gitea name (an OBS project
            // colon, a package plus) is refused before any arm
            // runs — never after the OBS hits are collected, and
            // never as a silent empty Gitea leg. Scope the
            // search with backend obs for OBS-shaped targets.
            for (owner, repo) in &self.targets {
                validate_gitea_name(owner, "owner").map_err(|_| {
                    GeectlError::new(
                        ErrorKind::InvalidInput,
                        format!(
                            "target {owner:?}/{repo:?} is not a Gitea owner/repo pair: pass --backend obs to search OBS targets only"
                        ),
                    )
                })?;
                validate_gitea_name(repo, "repo").map_err(|_| {
                    GeectlError::new(
                        ErrorKind::InvalidInput,
                        format!(
                            "target {owner:?}/{repo:?} is not a Gitea owner/repo pair: pass --backend obs to search OBS targets only"
                        ),
                    )
                })?;
            }
        }
        if let Some((owner, repo)) = &self.repo {
            // The single-repo spelling of the target scope gets
            // the same name validation: an invalid pair refuses
            // here, never as a silent empty retain on the
            // reviewer path or a late pr_list error without one.
            validate_gitea_name(owner, "owner")?;
            validate_gitea_name(repo, "repo")?;
        }
        if self.repo.is_some() && self.backend != Some(PullRequestBackend::Gitea) {
            return Err(GeectlError::new(
                ErrorKind::UnsupportedFlagForBackend,
                "a repo-scoped search needs backend gitea: the OBS arm has no repo to scope to",
            ));
        }
        for group in reviewer_groups {
            if group.is_empty() {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    "an XPath reviewer group value must not be empty",
                ));
            }
        }
        if !reviewer_groups.is_empty() && self.backend == Some(PullRequestBackend::Gitea) {
            return Err(GeectlError::new(
                ErrorKind::UnsupportedFlagForBackend,
                "a group-reviewer search needs backend obs: the Gitea arm cannot filter by group — Gitea filters review requests for the token owner only; pass --backend obs to search OBS only",
            ));
        }
        Ok(())
    }

    /// Check the state filter against the arms that run: a state
    /// only reads as the states it names when every arm in `arms`
    /// can produce it — a state an in-scope arm cannot produce
    /// would return arm-skewed results instead of the filter. OBS
    /// has no closed state (its declined requests read as
    /// declined), and no Gitea pull request can ever be declined,
    /// withdrawn, superseded, or deleted. Reject the filter and
    /// name the backend to scope to, instead of running it.
    pub fn validate_states(&self, arms: &[PullRequestBackend]) -> Result<(), GeectlError> {
        if self.states.contains(&PullRequestStatus::Closed)
            && arms.contains(&PullRequestBackend::Obs)
        {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "--state closed is never produced by OBS: OBS has no closed state; its declined requests read as declined — scope the search with --backend gitea",
            ));
        }
        for state in [
            PullRequestStatus::Declined,
            PullRequestStatus::Withdrawn,
            PullRequestStatus::Superseded,
            PullRequestStatus::Deleted,
        ] {
            if self.states.contains(&state) && arms.contains(&PullRequestBackend::Gitea) {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!(
                        "--state {} is never produced by Gitea: no Gitea pull request can ever be {} — scope the search with --backend obs",
                        state.as_str(),
                        state.as_str(),
                    ),
                ));
            }
        }
        Ok(())
    }
}

/// The result of a pull-request search: the summaries, plus which
/// arms ran and which were skipped for missing credentials — a
/// partial result names the arm it did not read, so no caller
/// re-derives the skip from the credential state. The global Gitea
/// search also names the items it skipped when their read-back
/// failed as not-found, so a deleted pull request never fails the
/// search silently.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PullRequestSearchResult {
    /// The pull requests found, OBS first then Gitea.
    pub summaries: Vec<PullRequestSummary>,
    /// The arms the search ran on.
    pub searched: Vec<PullRequestBackend>,
    /// The in-scope arms skipped for missing credentials.
    pub skipped: Vec<PullRequestBackend>,
    /// The global-search items skipped on a failed read-back, in
    /// search order, each with the error that skipped it.
    pub skipped_items: Vec<SkippedSearchItem>,
}

/// One item skipped on a failed read-back: the reference the
/// search answer carried, and the error that skipped it. The
/// kind stays structured — the error is never reduced to a bare
/// string — so a caller can tell a deleted item from a failure
/// that should have aborted the search. One shape for the
/// pull-request search and the memberships list, so the two
/// surfaces' JSON cannot drift.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkippedItem<R> {
    /// The skipped reference.
    pub reference: R,
    /// The kind of the error that skipped it.
    pub kind: ErrorKind,
    /// Why the read-back failed.
    pub error: String,
}

/// One global-search item skipped on a failed read-back: the
/// skipped reference is a pull request.
pub type SkippedSearchItem = SkippedItem<PullRequestRef>;

/// What to file: a submit request or a Gitea pull request. The
/// OBS arm carries the whole payload; the Gitea arm carries the
/// repo with the create options — the options alone name no repo.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubmitTarget {
    /// File an OBS submit request from this payload.
    Obs(SrPayload),
    /// Create a Gitea pull request in this repo with these options.
    Gitea {
        /// The repo owner.
        owner: String,
        /// The repo name.
        repo: String,
        /// The pull request to create.
        options: PrCreateOptions,
    },
}

/// What to file as a maintenance update: an OBS maintenance
/// incident or a Gitea pull request against a maintained branch.
/// The OBS arm carries the whole incident payload; the Gitea arm
/// carries the repo with the create options — the options alone
/// name no repo. The caller names the forge explicitly by
/// constructing the target: there is no silent fallback across
/// forges, and a target for a forge whose arm is not configured
/// fails closed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MaintenanceTarget {
    /// File an OBS maintenance incident from this payload.
    Obs(MaintenanceIncidentPayload),
    /// Create a Gitea pull request in this repo with these options.
    Gitea {
        /// The repo owner.
        owner: String,
        /// The repo name.
        repo: String,
        /// The pull request to create.
        options: PrCreateOptions,
    },
}

/// A filed submission: the handle, plus the handles it superseded.
/// The OBS arm files through [`SrFiling::file`] (a submit request)
/// or [`SrFiling::file_maintenance_incident`] (a maintenance
/// incident), so it supersedes only the open requests for the filed
/// payload's identity from the authenticated user when it files,
/// and the caller learns which requests died; the named-plus-
/// package-wide scope belongs to [`SrFiling::refile`], which
/// returns a `FiledRequest`, not a `Submitted`. The Gitea arm
/// creates without superseding, so its list is empty. In dry-run
/// there is no submission at all (`submit` returns `None`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Submitted {
    /// The filed submission, by its backend-neutral handle.
    pub reference: PullRequestRef,
    /// The handles superseded with it, in supersede order.
    pub superseded: Vec<PullRequestRef>,
    /// The other open submissions on the target package the
    /// filing named as warnings. Empty on the Gitea arm, whose
    /// warnings ride the outcome instead, and in dry-run, where
    /// the warnings ride the plan.
    pub warnings: Vec<OpenSubmission>,
    /// The source-vs-base validator findings the filing
    /// recorded: the warnings the submission filed with. Empty
    /// on the Gitea arm, which runs no validators, and in
    /// dry-run, where the findings ride the plan.
    pub validator_findings: Vec<Finding>,
    /// The rules the registry could not run for this filing.
    /// Empty on the Gitea arm, and in dry-run, where the skips
    /// ride the plan.
    pub validator_skipped: Vec<String>,
    /// The submit-time provenance of a filed Gitea pull request:
    /// the source and base it was filed from, and the instance it
    /// was filed on. `None` on an OBS filing — the OBS cleanup
    /// verifies against the live request's submit actions instead —
    /// and when the create answer names no repos.
    pub provenance: Option<SubmittedProvenance>,
    /// The source-freshness check outcome for a live OBS filing:
    /// `Some` when the OBS arm filed, `None` for the Gitea arm,
    /// which has no OBS freshness concept.
    pub freshness: Option<FreshnessOutcome>,
}

/// What to file, in backend-neutral form: every field a filing
/// can carry, each arm taking what it needs and refusing the
/// other's. The OBS arm needs the target project, the
/// description, and the changes entry; the Gitea arm needs the
/// title. The checkout supplies the rest — the source for OBS,
/// the origin and branches for Gitea.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SubmitFiling {
    /// The project the request targets. OBS only.
    pub target_project: Option<String>,
    /// The package in the target project. OBS only; the checkout
    /// package when unset.
    pub target_package: Option<String>,
    /// The request description. OBS only.
    pub description: Option<String>,
    /// The one `.changes` entry for this submission. OBS only.
    pub changes_entry: Option<String>,
    /// A CVE this submission claims to fix. OBS only.
    pub cve: Vec<String>,
    /// Keep the source branch on accept instead of deleting it.
    /// OBS only.
    pub without_cleanup: bool,
    /// Allow these new hard dependencies to be missing from Factory
    /// when filing: repeatable, one dep name per flag
    /// (`--allow-missing-factory-dep` on the CLI). OBS only; a new
    /// hard dep with no same-named Factory package and no published
    /// binary of that name in Factory is otherwise refused at file
    /// time.
    pub allow_missing_factory_deps: Vec<String>,
    /// The checked source revision this filing pins: a revision
    /// number (a plain source only — a link/service source
    /// refuses it) or the expanded source md5. OBS only.
    pub source_rev: Option<String>,
    /// The repo to open the pull request in (`owner/repo`).
    /// Gitea only.
    pub repo: Option<String>,
    /// The branch the change comes from. Gitea only.
    pub head: Option<String>,
    /// The branch the pull request targets. Gitea only.
    pub base: Option<String>,
    /// The pull request title. Gitea only.
    pub title: Option<String>,
    /// The pull request body. Gitea only.
    pub body: Option<String>,
    /// Open the pull request as a draft. Gitea only.
    pub draft: bool,
    /// Open a second pull request for a base branch that already
    /// carries an open one by the caller: without it the Gitea
    /// arm refuses, naming the open pull request. Gitea only.
    pub allow_parallel_open: bool,
    /// The checked head commit this filing pins. Gitea only.
    pub expected_head_sha: Option<String>,
}

impl SubmitFlags for SubmitFiling {
    fn set_flags(&self) -> Vec<&'static str> {
        let mut set = Vec::new();
        if self.repo.is_some() {
            set.push("--repo");
        }
        if self.head.is_some() {
            set.push("--head");
        }
        if self.base.is_some() {
            set.push("--base");
        }
        if self.draft {
            set.push("--draft");
        }
        if self.expected_head_sha.is_some() {
            set.push("--expected-head-sha");
        }
        if self.target_project.is_some() {
            set.push("--target-project");
        }
        if self.target_package.is_some() {
            set.push("--target-package");
        }
        if self.description.is_some() {
            set.push("--description");
        }
        if self.changes_entry.is_some() {
            set.push("--changes-entry");
        }
        if !self.cve.is_empty() {
            set.push("--cve");
        }
        if self.without_cleanup {
            set.push("--without-cleanup");
        }
        if !self.allow_missing_factory_deps.is_empty() {
            set.push("--allow-missing-factory-dep");
        }
        if self.source_rev.is_some() {
            set.push("--source-rev");
        }
        // --title/--body are shared on a checkout filing: they
        // spell the OBS submission text too, so they are never
        // refused here.
        set
    }
}

/// What `submit_from_checkout` filed — or would file in
/// dry-run: the submission (`None` in dry-run) and the target
/// it resolved from the checkout, for the caller to render the
/// plan from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubmitOutcome {
    /// The filed submission, `None` in dry-run.
    pub submitted: Option<Submitted>,
    /// The target the checkout resolved to.
    pub target: SubmitTarget,
    /// The other open submissions the filing named as warnings.
    /// Empty in dry-run, where the warnings ride the plan.
    pub warnings: Vec<OpenSubmission>,
    /// Why the filing's open-submission warnings are partial: one
    /// line per warnings read skipped or failed. Empty when the
    /// read ran whole. The Gitea arm never skips: its check fails
    /// closed instead.
    pub warnings_skipped: Vec<String>,
}

/// The uniform pull-request client: one interface over the OBS and
/// Gitea clients. An arm is `None` when its credentials are not
/// configured: a read on that arm fails closed naming the missing
/// credentials, and a read on the other arm never needs them.
pub struct PullRequestClient<'a> {
    obs: Option<&'a ObsClient<'a>>,
    gitea: Option<&'a GiteaClient<'a>>,
    scm_head_resolver: Option<&'a ScmHeadResolver<'a>>,
    debug: Debug,
    /// A warnings-only reader for the open pull requests on a
    /// target package's repo. It never feeds the freshness check,
    /// which reads through the gitea arm as `ScmHead`.
    open_pr_reader: Option<&'a dyn OpenPrReader>,
    /// The error from building the Gitea client, when the caller
    /// tried and it failed: a read that needs the client fails
    /// naming the build error instead of the generic missing-arm
    /// error — the actionable cause, not a shrug.
    gitea_client_error: Option<GeectlError>,
    /// The source-vs-base validator registry the OBS-arm filings
    /// and the Gitea tree validation run: the client owns it,
    /// and a filing without one refuses instead of silently
    /// skipping every source-vs-base check — the check is
    /// mandatory at filing, so the registry is wired by the CLI
    /// on every filing client, never left to the filing site.
    /// A client built for reads carries none; the tree
    /// validation then runs the default registry, and a wired
    /// registry's recorded overrides judge there too.
    validators: Option<ValidatorRegistry>,
}

impl<'a> PullRequestClient<'a> {
    /// Build the uniform client from the two backend clients.
    /// Either arm may be `None` when its credentials are not
    /// configured; a read on the missing arm fails closed, a read
    /// on the other arm never needs it.
    pub fn new(obs: Option<&'a ObsClient<'a>>, gitea: Option<&'a GiteaClient<'a>>) -> Self {
        PullRequestClient {
            obs,
            gitea,
            scm_head_resolver: None,
            debug: Debug::disabled(),
            open_pr_reader: None,
            gitea_client_error: None,
            validators: None,
        }
    }

    /// Report the channel's decision lines (the filing supersede
    /// decisions) to `debug` instead of dropping them. The sink is
    /// off by default; the caller that owns the debug channel
    /// passes its sink here, like the backend clients' own
    /// `with_debug`.
    pub fn with_debug(mut self, debug: Debug) -> Self {
        self.debug = debug;
        self
    }

    /// Wire the resolver the OBS-arm filing path reads the expected
    /// head through — lazily, only after the source is found
    /// git-backed (meta `<scmsync>` or `_scmsync.obsinfo`
    /// fallback). See [`SrFiling::with_scm_head_resolver`].
    pub fn with_scm_head_resolver(mut self, resolver: Option<&'a ScmHeadResolver<'a>>) -> Self {
        self.scm_head_resolver = resolver;
        self
    }

    /// Wire the warnings-only reader for the OBS-arm filing path:
    /// with one wired, the filing names the open pull requests on
    /// the target package's repo without the reader doubling as
    /// the freshness `ScmHead`; without one the gitea arm reads
    /// them, as before.
    pub fn with_open_pr_reader(mut self, reader: Option<&'a dyn OpenPrReader>) -> Self {
        self.open_pr_reader = reader;
        self
    }

    /// Wire the error from building the Gitea client: when the
    /// client failed to build, a read that needs it fails naming
    /// the build error instead of the generic missing-arm error.
    pub fn with_gitea_client_error(mut self, err: Option<GeectlError>) -> Self {
        self.gitea_client_error = err;
        self
    }

    /// Wire the source-vs-base validator registry the OBS-arm
    /// filings and the Gitea tree validation run: the filing
    /// check is mandatory, so a client that files without one
    /// refuses instead of silently skipping every
    /// source-vs-base check — see
    /// [`SrFiling::check_source_validators`]. The tree
    /// validation ([`Self::validate_gitea`]) runs the wired
    /// registry when one is wired, recorded overrides
    /// included, and the default registry otherwise.
    pub fn with_validators(mut self, validators: ValidatorRegistry) -> Self {
        self.validators = Some(validators);
        self
    }

    /// The validator registry for a filing: a client built for
    /// reads carries none, and a filing from it refuses instead
    /// of skipping the check.
    fn validators_for_filing(&self) -> Result<&ValidatorRegistry, GeectlError> {
        self.validators.as_ref().ok_or_else(|| {
            GeectlError::new(
                ErrorKind::InvalidInput,
                "cannot file a submission without a source-vs-base validator registry: wire one with with_validators",
            )
        })
    }

    /// The OBS backend client, when configured.
    pub fn obs(&self) -> Option<&ObsClient<'a>> {
        self.obs
    }

    /// The Gitea backend client, when configured.
    pub fn gitea(&self) -> Option<&GiteaClient<'a>> {
        self.gitea
    }

    /// The Gitea instance base URL, when the client carries a
    /// Gitea arm: the instance a recorded pull request's
    /// provenance is checked against, so a record filed on
    /// another instance never authorizes a wipe here.
    pub fn gitea_base_url(&self) -> Option<&str> {
        self.gitea.map(|gitea| gitea.base_url())
    }

    /// Read one pull request as the unified shape: the OBS arm
    /// reads the request with its reviews, the Gitea arm reads the
    /// PR and its reviews. A Gitea reviews fetch that fails fails
    /// the read: a returned PR always carries its reviews, so
    /// `reviews: []` means "no reviews" on both arms. The OBS
    /// arm also resolves each action's target revision — the target
    /// package's current srcmd5 at read time — so a consumer pins
    /// the target as of this read instead of re-reading the target later; a
    /// target without a package, or one whose revision cannot be
    /// read, keeps `commit: None`. The target hash is a current,
    /// `show`-only value: the status re-read after an act does not
    /// resolve it, and neither does the list shape.
    pub fn show(&self, reference: &PullRequestRef) -> Result<PullRequest, GeectlError> {
        match reference {
            PullRequestRef::Obs(id) => {
                let obs = self.obs.ok_or_else(missing_obs_arm)?;
                let request = obs.show_request(&id.to_string())?;
                let mut pull_request = PullRequest::from_obs(&request)?;
                resolve_target_revisions(obs, &request.actions, &mut pull_request, &self.debug);
                Ok(pull_request)
            }
            _ => self.show_unenriched(reference),
        }
    }

    /// Read one pull request as the unified shape, without
    /// resolving target revisions: the record `show` enriches, and
    /// the status re-read after an act — which needs the status
    /// only and discards the revisions, so it must not pay for the
    /// target lookups.
    fn show_unenriched(&self, reference: &PullRequestRef) -> Result<PullRequest, GeectlError> {
        match reference {
            PullRequestRef::Obs(id) => {
                let obs = self.obs.ok_or_else(missing_obs_arm)?;
                let request = obs.show_request(&id.to_string())?;
                PullRequest::from_obs(&request)
            }
            PullRequestRef::Gitea {
                owner,
                repo,
                number,
            } => {
                let gitea = self.gitea.ok_or_else(missing_gitea_arm)?;
                let pr = gitea.pr_get(owner, repo, *number)?;
                let reviews = gitea.pr_reviews(owner, repo, *number)?;
                PullRequest::from_gitea(owner, repo, &pr, &reviews)
            }
        }
    }

    /// Read the diff of a pull request: the unified diff on both
    /// arms — `request diff` on OBS, the Gitea `.diff` on a Gitea
    /// pull request. With `xml` the OBS arm renders the request
    /// XML with the diff injected, like `request diff --xml`;
    /// `--xml` on a Gitea ref is refused, since a Gitea pull
    /// request has no request XML. The diff is returned as the raw
    /// response body, unparsed: it is caller-consumed text, not a
    /// structure the library acts on.
    pub fn diff(&self, reference: &PullRequestRef, xml: bool) -> Result<String, GeectlError> {
        match reference {
            PullRequestRef::Obs(id) => {
                let obs = self.obs.ok_or_else(missing_obs_arm)?;
                obs.request_diff(&id.to_string(), xml)
            }
            PullRequestRef::Gitea {
                owner,
                repo,
                number,
            } => {
                if xml {
                    return Err(GeectlError::new(
                        ErrorKind::UnsupportedFlagForBackend,
                        "--xml does not apply to a Gitea pull request: a Gitea pull request has no request XML",
                    ));
                }
                let gitea = self.gitea.ok_or_else(missing_gitea_arm)?;
                gitea.pr_diff(owner, repo, *number)
            }
        }
    }

    /// Read the typed per-action diffs of a pull request, one
    /// entry per action in server order: each action's kind and
    /// endpoints with the exact target revision the diff was
    /// computed against, and the per-file diff. OBS only: a
    /// Gitea pull request is single-action by construction and
    /// its unified diff is [`PullRequestClient::diff`], so a
    /// Gitea ref is refused instead of fabricating per-action
    /// entries. This is the surface that un-gates multi-action
    /// OBS acts for a consumer: every action carries its own
    /// target revision and diff, so the consumer binds the act
    /// to all of them and fails closed on any action whose diff
    /// is `None` or whose endpoints do not match the action it
    /// reviewed.
    pub fn action_diffs(
        &self,
        reference: &PullRequestRef,
    ) -> Result<Vec<PullRequestActionDiff>, GeectlError> {
        match reference {
            PullRequestRef::Obs(id) => {
                let obs = self.obs.ok_or_else(missing_obs_arm)?;
                let request = obs.show_request_with_action_diffs(&id.to_string())?;
                let pull_request = PullRequest::from_obs(&request)?;
                // The diff read aligns by index; a document whose
                // diffs do not align with its actions is refused
                // whole rather than zipped into a partial view.
                if request.action_diffs.len() != request.actions.len() {
                    return Err(GeectlError::new(
                        ErrorKind::ServerError,
                        format!(
                            "OBS diff document for request {id} carries {} action diff(s) for {} action(s)",
                            request.action_diffs.len(),
                            request.actions.len()
                        ),
                    ));
                }
                // A sourcediff naming different endpoints than
                // its action is a document that does not describe
                // this request's change: refuse whole instead of
                // pinning a target revision from another package.
                // The check reads the action's parsed coordinates,
                // never the formatted repository string (a
                // slash-bearing name aliases across the split),
                // and an endpoint beside a side naming no package
                // matches nothing, so it refuses too instead of
                // pinning a commit from an unchecked endpoint.
                for (action, diff) in request.actions.iter().zip(&request.action_diffs) {
                    let Some(diff) = diff else { continue };
                    let (source, target) = action_coordinates(action);
                    for (endpoint, coordinates, side) in [
                        (diff.old.as_ref(), &target, "target"),
                        (diff.new.as_ref(), &source, "source"),
                    ] {
                        if let Some(endpoint) = endpoint
                            && coordinates
                                .as_ref()
                                .map(|(project, package)| (project.as_str(), package.as_str()))
                                != Some((endpoint.project.as_str(), endpoint.package.as_str()))
                        {
                            return Err(GeectlError::new(
                                ErrorKind::ServerError,
                                format!(
                                    "OBS diff document for request {id} diffs {}/{} beside an action whose {side} side does not name that package",
                                    endpoint.project, endpoint.package
                                ),
                            ));
                        }
                    }
                }
                Ok(pull_request
                    .actions
                    .into_iter()
                    .zip(request.action_diffs)
                    .enumerate()
                    .map(|(index, (action, diff))| {
                        let mut source = action.source;
                        let mut target = action.target;
                        if let Some(diff) = &diff {
                            if let Some(new) = &diff.new {
                                source.commit = Some(new.srcmd5.clone());
                            }
                            if let Some(old) = &diff.old {
                                target.commit = Some(old.srcmd5.clone());
                            }
                        }
                        PullRequestActionDiff {
                            index,
                            kind: action.kind,
                            source,
                            target,
                            diff,
                        }
                    })
                    .collect())
            }
            PullRequestRef::Gitea { .. } => Err(GeectlError::new(
                ErrorKind::UnsupportedFlagForBackend,
                "per-action diffs do not apply to a Gitea pull request: it carries one action and its unified diff is the diff read",
            )),
        }
    }

    /// The read-back cap on the global Gitea search: past this
    /// many read-backs the search fails naming the search to
    /// narrow instead of reading every surviving item back one
    /// by one. The verified searches read back a handful of
    /// items, so 1000 leaves wide headroom while bounding the
    /// worst case to 1000 sequential reads.
    const GITEA_SEARCH_READ_BACK_CAP: usize = 1000;

    /// Search pull requests as the list shape. With no backend
    /// both arms run, OBS first then Gitea; a backend scopes the
    /// search to that arm. An arm without credentials is skipped:
    /// the search runs on the configured arm(s), and only a
    /// search with no arm at all fails closed naming the missing
    /// credentials. The state filter is validated against the arms
    /// that run, so an unscoped `--state closed` runs on Gitea
    /// alone when OBS has no credentials, instead of failing
    /// before arm selection — and still refuses when OBS is
    /// runnable, since OBS cannot produce closed. Both arms filter
    /// server-side (the state mapping, the creator, and the
    /// reviewer: `review_requested` on Gitea, token owner only;
    /// an open review addressed to the login on OBS). A
    /// reviewer-scoped search runs the global search even with
    /// a repo given, since the repo-scoped list has no reviewer
    /// filter. An unscoped reviewer naming anyone but the
    /// token owner fails fast, naming the OBS-only spelling,
    /// before either arm runs, when a Gitea client is present.
    /// The Gitea arm filters client-side to the exact
    /// states, creator, and repo as a backstop, since the
    /// repo-scoped list has no author filter, the search
    /// endpoint has no repo scope, and the wire states do not
    /// map one-to-one to the unified states. The global
    /// search reads each surviving pull request back for its
    /// endpoints, since the search answer carries no head/base.
    /// A read-back that fails as not-found skips that item and
    /// reports it in the answer's `skipped_items`; any other
    /// read-back failure aborts the search. Read-backs are
    /// bounded: past [`Self::GITEA_SEARCH_READ_BACK_CAP`] the
    /// search fails naming the search to narrow, and the
    /// search-endpoint read is bounded the same way — past 100
    /// full pages it fails as `SearchTooBroad` instead of reading
    /// unboundedly; a search of exactly 100 full pages is
    /// returned, since the read fetches one more page to prove
    /// it is longer. A repo-scoped
    /// search needs the Gitea backend; without it the search
    /// fails as invalid input instead of returning unscoped OBS
    /// hits. The result names the arms searched and skipped, so
    /// a partial result is never silent about the arm it did
    /// not read.
    /// Answer "what is open to and from this package": the open
    /// OBS submit requests naming the package as target or source,
    /// plus the open pull requests on the repo its scmsync names
    /// (the package meta's, else the project's), each marked as
    /// the caller's or someone else's. A backend that could not be
    /// read fails the answer; it never reads as "none".
    pub fn open_submissions(
        &self,
        project: &str,
        package: &str,
    ) -> Result<OpenSubmissions, GeectlError> {
        if !valid_obs_name(project) {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("invalid OBS project name: {project:?}"),
            ));
        }
        if !valid_obs_name(package) {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("invalid OBS package name: {package:?}"),
            ));
        }
        let obs = self.obs.ok_or_else(missing_obs_arm)?;
        let mut answer = open_obs_submissions(obs, project, package, None, &[])?;
        if let Some(scmsync) = package_repo_scmsync(obs, project, package)? {
            let gitea = match self.gitea {
                Some(gitea) => gitea,
                // The package names a repo, but the client failed
                // to build: the read fails naming the build error,
                // not the generic missing-arm error.
                None => {
                    return Err(match &self.gitea_client_error {
                        Some(err) => err.clone(),
                        None => missing_gitea_arm(),
                    });
                }
            };
            let mut prs = open_gitea_submissions(gitea, &scmsync)?;
            answer.to_package.append(&mut prs);
        }
        Ok(answer)
    }

    pub fn search(
        &self,
        query: &PullRequestSearch,
    ) -> Result<PullRequestSearchResult, GeectlError> {
        self.search_inner(query, &[])
    }

    /// Search with a reviewer-group filter on top of `query`:
    /// only pull requests with an open review addressed to one
    /// of `reviewer_groups`. OBS only: the Gitea arm has no
    /// group filter, so a group filter with backend gitea — or
    /// unscoped with a Gitea client present — is refused naming
    /// the OBS-only spelling, before either backend is
    /// contacted. An empty group list is the plain
    /// [`search`](Self::search).
    pub fn search_with_reviewer_groups(
        &self,
        query: &PullRequestSearch,
        reviewer_groups: &[String],
    ) -> Result<PullRequestSearchResult, GeectlError> {
        self.search_inner(query, reviewer_groups)
    }

    fn search_inner(
        &self,
        query: &PullRequestSearch,
        reviewer_groups: &[String],
    ) -> Result<PullRequestSearchResult, GeectlError> {
        query.validate_with_reviewer_groups(reviewer_groups)?;
        let in_scope: Vec<PullRequestBackend> = match query.backend {
            Some(backend) => vec![backend],
            None => vec![PullRequestBackend::Obs, PullRequestBackend::Gitea],
        };
        let runnable: Vec<PullRequestBackend> = in_scope
            .iter()
            .copied()
            .filter(|backend| match backend {
                PullRequestBackend::Obs => self.obs.is_some(),
                PullRequestBackend::Gitea => self.gitea.is_some(),
            })
            .collect();
        // Validate against the runnable arms when any run, else
        // the in-scope arms: a search with no credentials still
        // refuses an unproducible state as invalid input, before
        // the missing-arm failure.
        let validation_arms = if runnable.is_empty() {
            &in_scope
        } else {
            &runnable
        };
        query.validate_states(validation_arms)?;
        // A group filter with no backend would fail in the Gitea
        // arm after the OBS hits were already collected, and the
        // error would discard them — fail fast instead, naming
        // the OBS-only spelling, before either arm runs. The
        // rejection comes before the reviewer token-owner lookup
        // below: that lookup contacts Gitea, and a network or
        // auth error there must not mask this diagnostic when
        // both reviewer flags are given.
        if query.backend.is_none() && !reviewer_groups.is_empty() && self.gitea.is_some() {
            return Err(GeectlError::new(
                ErrorKind::UnsupportedFlagForBackend,
                "a group-reviewer search is OBS-only: the Gitea arm cannot filter by group; pass --backend obs to search OBS only",
            ));
        }
        // An unscoped reviewer search runs the OBS arm first, so a
        // reviewer naming anyone but the token owner would fail in
        // the Gitea arm after the OBS hits were already collected,
        // and the error would discard them — when a Gitea client is
        // present (without one the owner is unknowable, so the search
        // proceeds to the missing-arm error). Fail fast instead,
        // naming the OBS-only spelling, before either arm runs.
        if query.backend.is_none()
            && let Some(reviewer) = &query.reviewer
            && let Some(gitea) = self.gitea
        {
            let owner = gitea.current_user_login()?;
            if !owner.eq_ignore_ascii_case(reviewer) {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!(
                        "reviewer {reviewer:?} is not the token owner ({owner}): the Gitea arm filters review requests for the authenticated user only; pass --backend obs to search OBS only"
                    ),
                ));
            }
        }
        let mut summaries = Vec::new();
        let mut searched = Vec::new();
        let mut skipped_items = Vec::new();
        let skipped: Vec<PullRequestBackend> = in_scope
            .iter()
            .copied()
            .filter(|backend| !runnable.contains(backend))
            .collect();
        if (query.backend.is_none() || query.backend == Some(PullRequestBackend::Obs))
            && let Some(obs) = self.obs
        {
            searched.push(PullRequestBackend::Obs);
            let mut search = RequestSearch::new();
            if let Some(states) = obs_states_for(&query.states) {
                search = search.states(states);
            }
            if let Some(creator) = &query.creator {
                search = search.creators(vec![creator.clone()]);
            }
            if let Some(reviewer) = &query.reviewer {
                search = search.reviewers(vec![reviewer.clone()]);
            }
            if !reviewer_groups.is_empty() {
                search = search.reviewer_groups(reviewer_groups.to_vec());
            }
            if !query.targets.is_empty() {
                search = search.target_pairs(query.targets.clone());
            }
            for request in &obs.search_requests(&search)? {
                summaries.push(PullRequestSummary::from_obs(request)?);
            }
        }
        if (query.backend.is_none() || query.backend == Some(PullRequestBackend::Gitea))
            && let Some(gitea) = self.gitea
        {
            searched.push(PullRequestBackend::Gitea);
            let wire = gitea_state_for(&query.states);
            // The repo-scoped list has no reviewer filter, so a
            // reviewer-scoped search runs the global search even
            // with a repo or a target set given; the retain below
            // scopes it. Without a reviewer, a target set lists
            // each named repo directly — never the global search
            // the scope exists to avoid.
            let mut items = match (&query.repo, &query.reviewer) {
                (Some((owner, repo)), None) => gitea
                    .pr_list(owner, repo, wire)?
                    .iter()
                    .map(|pr| PullRequestSummary::from_gitea(owner, repo, pr))
                    .collect::<Result<Vec<_>, _>>()?,
                (None, None) if !query.targets.is_empty() => {
                    let mut items = Vec::new();
                    let mut listed: Vec<(String, String)> = Vec::new();
                    for (owner, repo) in &query.targets {
                        if listed.iter().any(|(seen_owner, seen_repo)| {
                            seen_owner.eq_ignore_ascii_case(owner)
                                && seen_repo.eq_ignore_ascii_case(repo)
                        }) {
                            continue;
                        }
                        listed.push((owner.clone(), repo.clone()));
                        for pr in &gitea.pr_list(owner, repo, wire)? {
                            items.push(PullRequestSummary::from_gitea(owner, repo, pr)?);
                        }
                    }
                    items
                }
                _ => {
                    let mut items = Vec::new();
                    let mut read_backs = 0usize;
                    for issue in &gitea.pr_search_scoped(
                        wire,
                        query.creator.as_deref(),
                        query.reviewer.as_deref(),
                    )? {
                        let summary = PullRequestSummary::from_gitea_issue(issue)?;
                        if !matches_query(&summary, query) {
                            continue;
                        }
                        // The search answer carries no head/base
                        // endpoints, so the pull request is read
                        // back to populate its source and target,
                        // like the repo-scoped list answers them.
                        // The filter above runs first, so a dropped
                        // item costs no read.
                        let PullRequestRef::Gitea {
                            owner,
                            repo,
                            number,
                        } = summary.reference
                        else {
                            unreachable!("a Gitea issue-search item always builds a Gitea ref");
                        };
                        if read_backs >= Self::GITEA_SEARCH_READ_BACK_CAP {
                            return Err(GeectlError::new(
                                ErrorKind::SearchTooBroad,
                                format!(
                                    "the global Gitea search read back more than {} pull requests; narrow the search (a creator, a reviewer, a repo, a target set, or a state) and retry",
                                    Self::GITEA_SEARCH_READ_BACK_CAP
                                ),
                            ));
                        }
                        read_backs += 1;
                        let pr = match gitea.pr_get(&owner, &repo, number) {
                            Ok(pr) => pr,
                            Err(err) if err.kind() == ErrorKind::NotFound => {
                                skipped_items.push(SkippedSearchItem {
                                    reference: PullRequestRef::Gitea {
                                        owner,
                                        repo,
                                        number,
                                    },
                                    kind: err.kind(),
                                    error: err.to_string(),
                                });
                                continue;
                            }
                            Err(err) => return Err(err),
                        };
                        items.push(PullRequestSummary::from_gitea(&owner, &repo, &pr)?);
                    }
                    items
                }
            };
            items.retain(|summary| matches_query(summary, query));
            summaries.extend(items);
        }
        if searched.is_empty() {
            // No arm ran: the search had nothing to read from.
            // The first arm in scope names the missing
            // credentials, as a scoped search without its arm
            // does.
            return Err(match query.backend {
                Some(PullRequestBackend::Gitea) => missing_gitea_arm(),
                _ => missing_obs_arm(),
            });
        }
        Ok(PullRequestSearchResult {
            summaries,
            searched,
            skipped,
            skipped_items,
        })
    }

    /// Whether a `--commit` pin is supported for this handle: the
    /// recorded limitation a queue can ask about before approving
    /// with one, instead of hitting the runtime refusal. Gitea
    /// only: a Gitea review is recorded against the head commit
    /// server-side. OBS reviews carry no revision, so a pin on an
    /// OBS ref is refused.
    pub fn commit_pin_supported(reference: &PullRequestRef) -> bool {
        matches!(reference, PullRequestRef::Gitea { .. })
    }

    /// Approve a pull request as the review asked of `target`:
    /// `Some` target acts on that target, `None` acts on the
    /// review asked of the acting user. A `Some` target on a
    /// Gitea ref is refused: a Gitea review is always acted on as
    /// the token owner. With `commit` the approval is pinned to
    /// that head commit (Gitea only): the review is recorded
    /// against it server-side, and is refused when the head has
    /// moved or when the server reports no head revision. The pin
    /// is best-effort: the head is read just before
    /// the review posts, so a push landing between the read and
    /// the post is not caught; on an OBS ref a commit is refused.
    /// Whether a pin is supported for a handle is
    /// [`commit_pin_supported`](Self::commit_pin_supported).
    /// Returns the recorded opinion, or `None` in dry-run.
    pub fn approve(
        &self,
        reference: &PullRequestRef,
        target: Option<&ReviewTarget>,
        message: Option<&str>,
        commit: Option<&str>,
        dry_run: &DryRun,
    ) -> Result<Option<ReviewOpinion>, GeectlError> {
        self.set_review_state(
            reference,
            target,
            ReviewState::Accepted,
            message,
            commit,
            dry_run,
        )
    }

    /// Ask for changes on a pull request, as `approve` but with
    /// the review declined instead of accepted. The `commit` pin
    /// behaves as in `approve`: the review is recorded against
    /// that head commit on a Gitea ref, and is refused when the
    /// head has moved. The pin is best-effort, as in `approve`:
    /// a push landing between the head read and the review post
    /// is not caught.
    pub fn request_changes(
        &self,
        reference: &PullRequestRef,
        target: Option<&ReviewTarget>,
        message: Option<&str>,
        commit: Option<&str>,
        dry_run: &DryRun,
    ) -> Result<Option<ReviewOpinion>, GeectlError> {
        self.set_review_state(
            reference,
            target,
            ReviewState::Declined,
            message,
            commit,
            dry_run,
        )
    }

    /// Whether a re-read comment carries the anchor the post
    /// asked for. A diff anchor matches through
    /// `CommentAnchor::diff_anchor_matches` (and `add_comment`
    /// has already checked it by its own re-read, so a plain
    /// landing fails there first; an anchor the list cannot
    /// fully render matches only on the rendered target, file,
    /// and line). An anchor without a diff position, and no
    /// anchor, match any comment: the list carries no action
    /// placement to check, so an action-only anchor's landing
    /// is unverified and the caller reports it so.
    fn anchor_matches(
        anchor: Option<&CommentAnchor>,
        diff: Option<&crate::obs::request::DiffAnchor>,
    ) -> bool {
        match anchor {
            Some(anchor) if anchor.diff.is_some() => anchor.diff_anchor_matches(diff),
            _ => true,
        }
    }

    /// Comment on a pull request. `parent` threads the reply
    /// under that comment on OBS and is refused on a Gitea ref:
    /// issue comments do not thread. `anchor` selects the OBS
    /// request action the comment is created on and the diff
    /// position it is anchored to, and is refused on a Gitea ref:
    /// issue comments carry no diff position. A diff anchor is
    /// checked by re-read (`ObsClient::add_comment`): a server
    /// without diff-comment create ignores the anchor parameters
    /// and creates a plain request comment, and the post fails
    /// instead of reporting an anchored comment. An anchor the
    /// comment list cannot fully render (index-named file,
    /// revision pins, action-id selection, target without its
    /// package, or no diff position) posts unverified. Returns
    /// the created comment, or `None` in dry-run.
    pub fn comment(
        &self,
        reference: &PullRequestRef,
        body: &str,
        parent: Option<&str>,
        anchor: Option<&CommentAnchor>,
        dry_run: &DryRun,
    ) -> Result<Option<ReviewComment>, GeectlError> {
        match reference {
            PullRequestRef::Obs(id) => {
                let obs = self.obs.ok_or_else(missing_obs_arm)?;
                // The body and parent validate before any read: an
                // empty body or a malformed parent fails without
                // the baseline read, and the parsed parent is what
                // the re-read matches on.
                let parent_id = validate_comment_body_and_parent(body, parent)?;
                if let Some(anchor) = anchor.filter(|anchor| !anchor.is_empty()) {
                    anchor.validate()?;
                    if parent_id.is_some() {
                        return Err(GeectlError::new(
                            ErrorKind::InvalidInput,
                            "a reply threads onto its parent comment; an anchor beside --parent names two landings",
                        ));
                    }
                }
                if dry_run.enabled() {
                    obs.add_comment(&id.to_string(), body, parent, anchor, dry_run)?;
                    return Ok(None);
                }
                // The POST answers only a status, no id: the posted
                // comment is identified by re-reading the list. The
                // list is read once before the post, and the match
                // takes the newest comment with this text whose id
                // is above every id in that baseline — OBS assigns
                // comment ids in creation order, so the match is the
                // comment this post created, not an identical body
                // posted earlier. The baseline read fails closed
                // before the post: without it the re-read cannot
                // tell the new comment from an old duplicate.
                // add_comment required credentials; with a username
                // the acting user is known here, with an API token
                // the match is by body alone. The one case this
                // cannot tell apart is a same-body comment by the
                // same author landing between the two reads; that
                // window is the post itself.
                let baseline = obs.list_comments(&id.to_string()).map_err(|err| {
                    GeectlError::new(
                        err.kind(),
                        format!(
                            "read of the comments on submit request {id} before commenting failed: {err}"
                        ),
                    )
                })?;
                let baseline = baseline.iter().map(|comment| comment.id).max();
                obs.add_comment(&id.to_string(), body, parent, anchor, dry_run)?;
                let author = obs.credentials().username();
                let comments = obs.list_comments(&id.to_string()).map_err(|err| {
                    GeectlError::new(
                        err.kind(),
                        format!(
                            "re-read of the comments on submit request {id} after commenting failed: {err}"
                        ),
                    )
                })?;
                comments
                    .iter()
                    .rev()
                    .find(|comment| {
                        comment.body == body
                            && author.is_none_or(|author| comment.who == author)
                            && baseline.is_none_or(|baseline| comment.id > baseline)
                            && comment.parent_id == parent_id
                            && Self::anchor_matches(anchor, comment.diff.as_ref())
                    })
                    .map(|comment| ReviewComment {
                        id: comment.id,
                        author: comment.who.clone(),
                        created: comment.when.clone(),
                        // Terminal control characters are stripped
                        // from the body: commenter text, rendered
                        // to the terminal.
                        body: strip_terminal_controls(&comment.body),
                        parent_id: comment.parent_id,
                        diff_target: comment.diff.as_ref().map(|diff| diff.target.clone()),
                        diff_file: comment.diff.as_ref().map(|diff| diff.file.clone()),
                        diff_line: comment.diff.as_ref().map(|diff| diff.line),
                    })
                    .ok_or_else(|| {
                        GeectlError::new(
                            ErrorKind::ServerError,
                            match author {
                                Some(author) => format!(
                                    "re-read of the comments on submit request {id} after commenting found no new comment by {author} with the posted text"
                                ),
                                None => format!(
                                    "re-read of the comments on submit request {id} after commenting found no new comment with the posted text"
                                ),
                            },
                        )
                    })
                    .map(Some)
            }
            PullRequestRef::Gitea {
                owner,
                repo,
                number,
            } => {
                if let Some(parent) = parent {
                    return Err(GeectlError::new(
                        ErrorKind::UnsupportedFlagForBackend,
                        format!(
                            "--parent {parent} does not apply to a Gitea pull request: issue comments do not thread"
                        ),
                    ));
                }
                if let Some(anchor) = anchor.filter(|anchor| !anchor.is_empty()) {
                    return Err(GeectlError::new(
                        ErrorKind::UnsupportedFlagForBackend,
                        format!(
                            "a comment anchor ({}) does not apply to a Gitea pull request: issue comments carry no diff position",
                            anchor.describe()
                        ),
                    ));
                }
                let gitea = self.gitea.ok_or_else(missing_gitea_arm)?;
                // An empty body fails like the OBS arm, before the
                // post: a comment with no text says nothing.
                validate_comment_body_and_parent(body, None)?;
                let comment = gitea.pr_comment_add(owner, repo, *number, body, dry_run)?;
                Ok(comment.map(|comment| ReviewComment {
                    id: comment.id,
                    author: comment.user.map(|user| user.login).unwrap_or_default(),
                    created: comment.created_at.unwrap_or_default(),
                    // Terminal control characters are stripped from
                    // the body: commenter text, rendered to the
                    // terminal.
                    body: strip_terminal_controls(&comment.body),
                    parent_id: None,
                    diff_target: None,
                    diff_file: None,
                    diff_line: None,
                }))
            }
        }
    }

    /// Edit a pull request's title and body. The OBS arm has no
    /// equivalent operation, so an OBS ref is refused before any
    /// argument validation. On Gitea the PATCH answers the edited
    /// pull request, so the edited record is returned directly —
    /// but the reviews are read after the PATCH, like `show()`
    /// reads them, so the returned record never claims a
    /// review-less PR. At least one of title and body must be
    /// given; an empty title is refused (an empty body clears the
    /// pull request's body). Returns the edited pull request, or
    /// `None` in dry-run.
    pub fn edit(
        &self,
        reference: &PullRequestRef,
        title: Option<&str>,
        body: Option<&str>,
        dry_run: &DryRun,
    ) -> Result<Option<PullRequest>, GeectlError> {
        match reference {
            PullRequestRef::Obs(id) => Err(GeectlError::new(
                ErrorKind::UnsupportedFlagForBackend,
                format!(
                    "edit changes the title and body of a Gitea pull request; {id} is an OBS submit request"
                ),
            )),
            PullRequestRef::Gitea {
                owner,
                repo,
                number,
            } => {
                if title.is_none() && body.is_none() {
                    return Err(GeectlError::new(
                        ErrorKind::InvalidInput,
                        "edit needs --title or --body: nothing to change",
                    ));
                }
                if let Some(title) = title
                    && title.is_empty()
                {
                    return Err(GeectlError::new(
                        ErrorKind::InvalidInput,
                        "edit needs a non-empty --title",
                    ));
                }
                let gitea = self.gitea.ok_or_else(missing_gitea_arm)?;
                let pr = gitea.pr_edit(owner, repo, *number, title, body, dry_run)?;
                match pr {
                    Some(pr) => {
                        let reviews = gitea.pr_reviews(owner, repo, *number)?;
                        let pull_request = PullRequest::from_gitea(owner, repo, &pr, &reviews)?;
                        Ok(Some(pull_request))
                    }
                    None => Ok(None),
                }
            }
        }
    }

    /// Post the build-link comment on a pull request: one comment
    /// carrying the OBS package page for the test project and
    /// package, plus a one-line per-instance status summary from
    /// the read, so the comment is useful before the reviewer
    /// opens the link. The comment is posted once, on PR opening;
    /// there is no polling, no live update, and no edit. The link
    /// comes from [`crate::obs::package_show_url`], formed by the
    /// caller before the results read: without `--web-base` a
    /// non-production host fails before any network; with it the
    /// link is built under the named base instead. Refuses an OBS
    /// ref: the build
    /// link belongs on the Gitea pull request. Returns the created
    /// comment, or `None` in dry-run.
    pub fn build_comment(
        &self,
        reference: &PullRequestRef,
        project: &str,
        package: &str,
        link: &str,
        outcomes: &[InstanceBuildResults],
        dry_run: &DryRun,
    ) -> Result<Option<ReviewComment>, GeectlError> {
        match reference {
            PullRequestRef::Obs(id) => Err(GeectlError::new(
                ErrorKind::UnsupportedFlagForBackend,
                format!(
                    "build-comment posts the build link on a Gitea pull request; {id} is an OBS submit request"
                ),
            )),
            PullRequestRef::Gitea { .. } => {
                let body = build_comment_body(project, package, link, outcomes);
                self.comment(reference, &body, None, None, dry_run)
            }
        }
    }

    /// List the comments on a pull request, oldest first.
    pub fn comments(&self, reference: &PullRequestRef) -> Result<Vec<ReviewComment>, GeectlError> {
        match reference {
            PullRequestRef::Obs(id) => {
                let obs = self.obs.ok_or_else(missing_obs_arm)?;
                let comments = obs.list_comments(&id.to_string())?;
                Ok(comments
                    .iter()
                    .map(|comment| ReviewComment {
                        id: comment.id,
                        author: comment.who.clone(),
                        created: comment.when.clone(),
                        // Terminal control characters are stripped
                        // from the body: commenter text, rendered
                        // to the terminal.
                        body: strip_terminal_controls(&comment.body),
                        parent_id: comment.parent_id,
                        diff_target: comment.diff.as_ref().map(|diff| diff.target.clone()),
                        diff_file: comment.diff.as_ref().map(|diff| diff.file.clone()),
                        diff_line: comment.diff.as_ref().map(|diff| diff.line),
                    })
                    .collect())
            }
            PullRequestRef::Gitea {
                owner,
                repo,
                number,
            } => {
                let gitea = self.gitea.ok_or_else(missing_gitea_arm)?;
                let comments: Vec<GiteaComment> = gitea.pr_comments(owner, repo, *number)?;
                Ok(comments
                    .iter()
                    .map(|comment| ReviewComment {
                        id: comment.id,
                        author: comment
                            .user
                            .as_ref()
                            .map(|user| user.login.clone())
                            .unwrap_or_default(),
                        created: comment.created_at.clone().unwrap_or_default(),
                        // Terminal control characters are stripped
                        // from the body: commenter text, rendered
                        // to the terminal.
                        body: strip_terminal_controls(&comment.body),
                        parent_id: None,
                        diff_target: None,
                        diff_file: None,
                        diff_line: None,
                    })
                    .collect())
            }
        }
    }

    /// Resolve a Gitea pull request to its staging build coordinates:
    /// the OBS staging project and package the staging bot builds the
    /// pull request in, read from the bot's build-results badge link
    /// on the pull request. An OBS ref is refused: the staging read
    /// is a Gitea pull-request read. No badge link is `NotFound`:
    /// the bot has not staged the pull request — a user-namespace
    /// repo has no staging — never a guessed project. A bot comment
    /// with no badge link is a server error: the bot's format
    /// changed, and the gap belongs to the bots. The latest badge
    /// link wins, so a re-stage supersedes an older one.
    pub fn staging_coordinates(
        &self,
        reference: &PullRequestRef,
    ) -> Result<StagingCoordinates, GeectlError> {
        if let PullRequestRef::Obs(id) = reference {
            return Err(GeectlError::new(
                ErrorKind::UnsupportedFlagForBackend,
                format!(
                    "pr-build-status and pr-staging read a Gitea pull request; {id} is an OBS submit request"
                ),
            ));
        }
        let comments = self.comments(reference)?;
        let mut saw_bot_comment = false;
        let mut latest: Option<(u64, StagingCoordinates)> = None;
        for comment in &comments {
            if comment.author != STAGING_BOT_LOGIN {
                continue;
            }
            saw_bot_comment = true;
            if let Some(coords) = parse_staging_badge_link(&comment.body)?
                && latest.as_ref().is_none_or(|(id, _)| comment.id > *id)
            {
                latest = Some((comment.id, coords));
            }
        }
        match latest {
            Some((_, coords)) => Ok(coords),
            None if saw_bot_comment => Err(GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "the staging bot commented on {reference} but none of its comments carries a build-results badge link ({STAGING_BADGE_URL_PREFIX}<project>/<package>): the bot's format changed"
                ),
            )),
            None => Err(GeectlError::new(
                ErrorKind::NotFound,
                format!(
                    "no staging-bot build comment on {reference}: the staging bot has not staged this pull request"
                ),
            )),
        }
    }

    /// Report the build status of a Gitea pull request's staged
    /// build: the judged verdict for the package the staging bot
    /// builds in the staging project, over `scope`, polling while
    /// the verdict is PENDING until `deadline_secs` passes (zero
    /// judges once). The coordinates come from
    /// [`Self::staging_coordinates`]; an OBS ref is refused there,
    /// and a missing OBS arm fails closed after the coordinates
    /// resolve. The verdict read is the existing
    /// [`ObsClient::build_verdict`]: no new OBS read.
    pub fn build_status(
        &self,
        reference: &PullRequestRef,
        scope: &VerdictScope,
        deadline_secs: u64,
    ) -> Result<PrBuildStatus, GeectlError> {
        let coordinates = self.staging_coordinates(reference)?;
        let obs = self.obs.ok_or_else(missing_obs_arm)?;
        let outcome = obs.build_verdict(
            &coordinates.project,
            &coordinates.package,
            scope,
            deadline_secs,
            false,
        )?;
        Ok(PrBuildStatus {
            coordinates,
            outcome,
        })
    }

    /// Report the staging-project state of a Gitea pull request:
    /// the staging coordinates with the staging project's
    /// build-results matrix for the staged package. The matrix
    /// read is the existing [`ObsClient::results`] with the
    /// per-package query (multibuild + locallink): no new OBS
    /// read.
    pub fn staging(&self, reference: &PullRequestRef) -> Result<PrStaging, GeectlError> {
        let coordinates = self.staging_coordinates(reference)?;
        let obs = self.obs.ok_or_else(missing_obs_arm)?;
        let query = ResultsQuery {
            package: Some(coordinates.package.clone()),
            multibuild: true,
            locallink: true,
            ..Default::default()
        };
        let results = obs.results(&coordinates.project, &query)?;
        Ok(PrStaging {
            coordinates,
            results,
        })
    }

    /// Validate a Gitea pull request's git trees with the
    /// source-vs-base validator registry: the head tree against
    /// the base tree (copyright, changelog, source-files, and
    /// the full-EVR version-downgrade guard against the base
    /// tree, on every target kind); source-urls runs scan-only,
    /// with no downloader on a tree — its downloads report
    /// skipped, never silently passed. An OBS ref is refused.
    /// The OBS arm is optional: with it, the target project
    /// resolves (for the target kind and the scmsync subdir);
    /// without it, or when no OBS package syncs, the run
    /// degrades to precommit semantics — the downgrade guard
    /// still judges head against base tree. An ambiguous
    /// lookup degrades the same way when every match shares one
    /// package path: the target stays unresolved and the run
    /// reports it as a skip, so the target-independent rules
    /// still judge the trees at the shared root. When the
    /// matches disagree on the path, the check skips: no safe
    /// package root exists. A linked package skips the
    /// check, as does a head tree whose spec or changes file is a
    /// symlink — link text is not a spec or changelog — and so
    /// does a head tree with no `.spec` at the package root:
    /// without the OBS arm the package root cannot be located on
    /// a multi-package repo, and with one the resolved root holds
    /// no spec file — either way a verdict over the wrong files
    /// would be worse than no verdict. The filing check stays
    /// authoritative; this run never gates a merge. A registry
    /// wired with [`Self::with_validators`] judges the trees,
    /// so a recorded `--allow-history-rewrite` override skips
    /// the history-preservation finding with its reason here
    /// exactly as at filing; without one the default registry
    /// enforces every rule.
    pub fn validate_gitea(
        &self,
        reference: &PullRequestRef,
    ) -> Result<GiteaTreeValidation, GeectlError> {
        let (owner, repo, number) = match reference {
            PullRequestRef::Obs(id) => {
                return Err(GeectlError::new(
                    ErrorKind::UnsupportedFlagForBackend,
                    format!("validate reads a Gitea pull request; {id} is an OBS submit request"),
                ));
            }
            PullRequestRef::Gitea {
                owner,
                repo,
                number,
            } => (owner, repo, *number),
        };
        let gitea = self.gitea.ok_or_else(missing_gitea_arm)?;
        let pr = gitea.pr_get(owner, repo, number)?;
        let head_repo = pr.head.repo.as_ref().ok_or_else(|| {
            GeectlError::new(
                ErrorKind::ServerError,
                format!("the pull request {reference} names no head repository"),
            )
        })?;
        let (head_owner, head_repo_name) =
            parse_gitea_full_name(&head_repo.full_name, &reference.to_string())?;
        let base_repo = pr.base.repo.as_ref().ok_or_else(|| {
            GeectlError::new(
                ErrorKind::ServerError,
                format!("the pull request {reference} names no base repository"),
            )
        })?;
        let (base_owner, base_repo_name) =
            parse_gitea_full_name(&base_repo.full_name, &reference.to_string())?;
        // The target resolves through the OBS arm when it is
        // configured: the resolved project names the target kind,
        // and its scmsync URL names the package subdir. Without
        // the arm, or when no OBS package syncs, the run degrades
        // to precommit semantics — the target-relative rules stay
        // quiet instead of judging a target they cannot see. An
        // ambiguous lookup degrades the same way, except the
        // package path is preserved when every match shares one:
        // the target stays unresolved and the run reports it as a
        // skip, so the target-independent rules still judge the
        // trees at the shared root. When the matches disagree on
        // the path, the path itself is ambiguous and the check
        // skips: no safe package root exists.
        let mut target_note: Option<String> = None;
        let mut ambiguous_path: Option<String> = None;
        let (target, subdir) = match self.obs {
            Some(obs) => {
                let repo = gitea.repo_get(owner, repo)?;
                let repo_url = repo
                    .clone_url
                    .strip_suffix(".git")
                    .unwrap_or(&repo.clone_url);
                let matched = resolve_forward_candidates(
                    obs,
                    repo_url,
                    &base_owner,
                    &base_repo_name,
                    &pr.base.branch,
                    &repo.default_branch,
                    None,
                )?;
                match matched.as_slice() {
                    [] => (None, None),
                    [(project, package, subdir)] => {
                        (Some((project.clone(), package.clone())), subdir.clone())
                    }
                    _ => {
                        // Every match roots at the same package
                        // path: the target stays unresolved, but
                        // the view still roots at the shared path
                        // — a verdict over the repo root could
                        // describe a different package.
                        // The subdirs ride out of the verified
                        // matches above: no second metadata read
                        // runs for them, so a concurrent mapping
                        // change cannot move the shared path after
                        // the match — and the paths are normalized
                        // at the read, so equivalent spellings
                        // agree here.
                        let subdirs: Vec<Option<String>> = matched
                            .iter()
                            .map(|(_, _, subdir)| subdir.clone())
                            .collect();
                        let shared = subdirs
                            .first()
                            .cloned()
                            .filter(|first| subdirs.iter().all(|dir| dir == first));
                        match shared {
                            Some(subdir) => {
                                target_note = Some(format!(
                                    "skipped: target-relative rules: more than one OBS package is synced from {repo_url}#{}: {}; the target is unresolved, so target-dependent rules stay quiet",
                                    pr.base.branch,
                                    matched
                                        .iter()
                                        .map(|(project, package, _)| {
                                            format!("{project}/{package}")
                                        })
                                        .collect::<Vec<_>>()
                                        .join(", ")
                                ));
                                (None, subdir)
                            }
                            None => {
                                ambiguous_path = Some(format!(
                                    "skipped: git-tree check: more than one OBS package is synced from {repo_url}#{} and they disagree on the package path: {}; the target is unresolved and the package path is ambiguous, so the check skips rather than judging the wrong files",
                                    pr.base.branch,
                                    matched
                                        .iter()
                                        .zip(subdirs.iter())
                                        .map(|((project, package, _), subdir)| match subdir {
                                            Some(dir) =>
                                                format!("{project}/{package} (subdir {dir})"),
                                            None => format!("{project}/{package} (repo root)"),
                                        })
                                        .collect::<Vec<_>>()
                                        .join(", ")
                                ));
                                (None, None)
                            }
                        }
                    }
                }
            }
            None => (None, None),
        };
        let target_project = target.as_ref().map(|(project, _)| project.clone());
        let target_package = target.as_ref().map(|(_, package)| package.clone());
        let head_sha = pr.head.sha.clone();
        let base_sha = pr.base.sha.clone();
        let extra_skips: Vec<String> = target_note.into_iter().collect();
        // A skipped run carries its reason, plus the unresolved
        // target when one is recorded: the note says why no
        // target resolved, so the caller does not read a skip as
        // a missing OBS arm.
        let skipped_run = {
            let extra = extra_skips.clone();
            // The closure is `move`, so it takes what it names:
            // clone the target pair in first, or the final
            // construction below could not use them.
            let target_project = target_project.clone();
            let target_package = target_package.clone();
            move |reasons: Vec<String>| {
                let mut all = extra.clone();
                all.extend(reasons);
                GiteaTreeValidation {
                    reference: reference.clone(),
                    head_sha: head_sha.clone(),
                    base_sha: base_sha.clone(),
                    target_project: target_project.clone(),
                    target_package: target_package.clone(),
                    verdict: GiteaTreeVerdict::Skipped,
                    report: ValidatorReport::new(Vec::new(), all),
                }
            }
        };
        // An ambiguous package path skips before any tree is
        // read: no safe package root exists, so the run reports
        // the ambiguity instead of judging the repo root.
        if let Some(reason) = ambiguous_path {
            return Ok(skipped_run(vec![reason]));
        }
        // The head listing is classified before any blob is read:
        // a linked head skips without paying for (or failing on)
        // the base read.
        // An empty head SHA is an unavailable revision, not a
        // caller error: pr_get accepts it for metadata reads, but
        // the tree read needs a real revision — refuse as a server
        // error naming the missing head revision instead of
        // passing the empty value to the tree reader, which would
        // blame the caller for a revision the server supplied.
        if pr.head.sha.is_empty() {
            return Err(GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "the pull request {reference} reports no head revision: an empty head SHA is an unavailable revision, so the head tree cannot be read"
                ),
            ));
        }
        let mut head_view = GiteaTreeView::build_listing(
            gitea,
            &head_owner,
            &head_repo_name,
            &pr.head.sha,
            subdir.as_deref(),
        )?;
        if head_view.has_link() {
            return Ok(skipped_run(vec![
                "skipped: git-tree check: link expansion needs OBS".to_string(),
            ]));
        }
        // A symlinked spec or changes file is name-only: the
        // check cannot read link text as a spec or changelog,
        // so it skips rather than judging without the content.
        // Both sides share the reason, so a symlinked base spec
        // skips exactly like a symlinked head spec.
        let symlink_reason = |names: &[String]| {
            if names.len() == 1 {
                format!(
                    "skipped: git-tree check: {} is a symlink — link text is not a spec or changelog, so the check cannot read it",
                    names[0]
                )
            } else {
                format!(
                    "skipped: git-tree check: {} are symlinks — link text is not a spec or changelog, so the check cannot read them",
                    names.join(", ")
                )
            }
        };
        if !head_view.symlink_content().is_empty() {
            return Ok(skipped_run(vec![symlink_reason(
                head_view.symlink_content(),
            )]));
        }
        // A head tree with no spec skips before the base tree is
        // read: the base files are data the skip path does not
        // need, like the linked head above.
        if !head_view.has_spec() {
            let reason = if target.is_some() {
                "skipped: git-tree check: no spec file at the package root — the resolved target's package root holds no spec file"
            } else {
                "skipped: git-tree check: no spec file at the package root — the package lives in a subdirectory; configure OBS so the target resolves"
            };
            return Ok(skipped_run(vec![reason.to_string()]));
        }
        // The base listing is classified before either side's
        // blobs are fetched: a head blob error must never mask
        // the skip for a linked or symlinked base, so both
        // listings are read before the first blob.
        // The base check sits after the head skips: a linked,
        // symlinked, or spec-less head still skips when the base
        // revision is unavailable, exactly as it would when the
        // base tree fails to read.
        if pr.base.sha.is_empty() {
            return Err(GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "the pull request {reference} reports no base revision: an empty base SHA is an unavailable revision, so the base tree cannot be read"
                ),
            ));
        }
        let mut base_view = GiteaTreeView::build_listing(
            gitea,
            &base_owner,
            &base_repo_name,
            &pr.base.sha,
            subdir.as_deref(),
        )?;
        if base_view.has_link() {
            return Ok(skipped_run(vec![
                "skipped: git-tree check: link expansion needs OBS".to_string(),
            ]));
        }
        if !base_view.symlink_content().is_empty() {
            return Ok(skipped_run(vec![symlink_reason(
                base_view.symlink_content(),
            )]));
        }
        // Both sides proceed, so fetch the blobs now. The base
        // view is comparison input, not a skip: a base with no
        // spec still fetches its changes blob, so the registry
        // compares against the real changelog instead of an
        // empty one — the no-spec skip is head-only.
        // Only the head carries byte file bytes (byte-judged
        // files and signed payloads): the byte-content check
        // judges the new side, and base bytes nobody judges
        // must not fail the run.
        head_view.fetch_blobs(gitea, &head_owner, &head_repo_name, true)?;
        base_view.fetch_blobs(gitea, &base_owner, &base_repo_name, false)?;
        // The wired registry when the caller recorded one —
        // its overrides judge the tree exactly as they judge a
        // filing — else the default registry, every rule
        // enforced.
        let registry = self.validators.clone().unwrap_or_default();
        let ctx = ValidationCtx {
            target_kind: target.as_ref().map(|(project, _)| target_kind_for(project)),
            // The resolved OBS package is the synced source
            // identity whose tree this is, never a submission
            // target package a rename files to.
            target_package: target.as_ref().map(|(_, package)| package.as_str()),
            downloader: None,
            committed: Some(&head_view.committed as &(dyn CommittedFiles + Send + Sync)),
            // The head view is a git tree: a generated
            // `_service:*` file there is committed output. The
            // submission allowlist judges only a Factory
            // target; an unresolved or devel target judges the
            // stray rule alone.
            service_policy: Some(
                if target.as_ref().map(|(project, _)| target_kind_for(project))
                    == Some(TargetKind::Tumbleweed)
                {
                    ServicePolicy::submission(ServiceListingKind::GitTree)
                } else {
                    ServicePolicy::listing_only(ServiceListingKind::GitTree)
                },
            ),
            ..ValidationCtx::default()
        };
        // A base tree with no files is a first submission: the
        // package is new on the base branch, so there is no base
        // to compare against — the same rule the filing check
        // applies when the target does not exist yet.
        let base = if base_view.package.files().is_empty() {
            None
        } else {
            Some(&base_view.package)
        };
        let findings = registry.run(&head_view.package, base, ctx);
        let mut skipped = extra_skips;
        skipped.extend(registry.skipped(&head_view.package, base, ctx));
        let (errors, _) = partition_findings(findings.clone());
        Ok(GiteaTreeValidation {
            reference: reference.clone(),
            head_sha: pr.head.sha,
            base_sha: pr.base.sha,
            target_project,
            target_package,
            verdict: if errors.is_empty() {
                GiteaTreeVerdict::Pass
            } else {
                GiteaTreeVerdict::Fail
            },
            report: ValidatorReport::new(findings, skipped),
        })
    }

    /// Ask reviewers to review a pull request. `reviewers`
    /// names the reviewers to ask (`@team` for a team). On
    /// Gitea the ask is the `requested_reviewers` POST: the
    /// request is recorded for any reviewer — asking a user
    /// other than the token owner is the normal case, the
    /// token-owner-only rule is the search filter, not this
    /// POST. A comment is refused on a Gitea ref: the POST
    /// carries no comment. On OBS each reviewer is asked with
    /// `add_review` by user, so a `@team` is refused there
    /// (ask a group with `request add-review --group`) and the
    /// comment is the required reason. A repeated name is asked
    /// once, and a reviewer with a pending review is not asked
    /// again — OBS records one review row per add, so either
    /// would leave duplicate pending reviews behind, and a
    /// retry after a half-applied ask would duplicate the
    /// reviewer the failed run already asked. Returns the asked
    /// names and the names skipped as already pending, or
    /// `None` in dry-run.
    pub fn request_review(
        &self,
        reference: &PullRequestRef,
        reviewers: &[String],
        comment: Option<&str>,
        dry_run: &DryRun,
    ) -> Result<Option<ReviewRequestOutcome>, GeectlError> {
        match reference {
            PullRequestRef::Obs(id) => {
                if reviewers.is_empty() {
                    return Err(GeectlError::new(
                        ErrorKind::InvalidInput,
                        format!("no reviewers to ask on submit request {id}"),
                    ));
                }
                let obs = self.obs.ok_or_else(missing_obs_arm)?;
                let reason = comment.unwrap_or_default();
                if !has_visible_content(reason) {
                    return Err(GeectlError::new(
                        ErrorKind::InvalidInput,
                        "a review needs a reason; an empty comment asks for a review that says nothing",
                    ));
                }
                // Dedupe before anything else: OBS records one
                // review row per add, so asking the same user twice
                // in one command leaves two pending reviews behind.
                let mut deduped: Vec<&str> = Vec::with_capacity(reviewers.len());
                for reviewer in reviewers {
                    if !deduped.contains(&reviewer.as_str()) {
                        deduped.push(reviewer.as_str());
                    }
                }
                // Validate every reviewer before the first mutation:
                // a team refused after earlier reviewers were already
                // asked would leave the ask half-applied while the
                // command reports failure.
                let mut targets = Vec::with_capacity(deduped.len());
                for reviewer in &deduped {
                    if let Some(team) = reviewer.strip_prefix('@') {
                        return Err(GeectlError::new(
                            ErrorKind::InvalidInput,
                            format!(
                                "cannot ask team {team} to review submit request {id}: ask a group with `request add-review --group`"
                            ),
                        ));
                    }
                    targets.push(ReviewTarget::new(Some(reviewer), None, None, None)?);
                }
                // Skip reviewers who already have a pending review:
                // a retry after a half-applied ask must not add a
                // second row for the reviewer the failed run already
                // asked. Only pending (`new`) reviews count: a review
                // that was accepted or declined is history, and
                // asking again after it is a fresh ask. This dedupes
                // sequential repeats and retries only: two runs whose
                // read-then-add sequences overlap can still each
                // add a row, because OBS has no conditional add.
                // Live only: a dry run performs no server read.
                let mut to_ask: Vec<(&str, &ReviewTarget)> =
                    deduped.iter().copied().zip(targets.iter()).collect();
                let mut skipped: Vec<String> = Vec::new();
                if !dry_run.enabled() {
                    let current = obs.show_request(&id.to_string())?;
                    let pending: Vec<&str> = current
                        .reviews
                        .iter()
                        .filter(|review| review.state == ReviewState::New)
                        .filter_map(|review| review.by_user.as_deref())
                        .collect();
                    let already: Vec<&str> = to_ask
                        .iter()
                        .map(|(reviewer, _)| *reviewer)
                        .filter(|reviewer| pending.contains(reviewer))
                        .collect();
                    if !already.is_empty() && already.len() == to_ask.len() {
                        let names = already.join(", ");
                        let verb = if already.len() == 1 { "has" } else { "have" };
                        return Err(GeectlError::new(
                            ErrorKind::InvalidInput,
                            format!(
                                "{names} already {verb} a pending review on submit request {id}"
                            ),
                        ));
                    }
                    skipped = already.iter().map(|name| (*name).to_string()).collect();
                    to_ask.retain(|(reviewer, _)| !pending.contains(reviewer));
                }
                let mut requested = Vec::with_capacity(to_ask.len());
                for (reviewer, target) in &to_ask {
                    obs.add_review(&id.to_string(), target, reason, dry_run)?;
                    requested.push((*reviewer).to_string());
                }
                if dry_run.enabled() {
                    return Ok(None);
                }
                Ok(Some(ReviewRequestOutcome { requested, skipped }))
            }
            PullRequestRef::Gitea {
                owner,
                repo,
                number,
            } => {
                if let Some(comment) = comment {
                    return Err(GeectlError::new(
                        ErrorKind::UnsupportedFlagForBackend,
                        format!(
                            "--comment {comment:?} does not apply to a Gitea pull request: the review request carries no comment"
                        ),
                    ));
                }
                let mut users = Vec::new();
                let mut teams = Vec::new();
                for reviewer in reviewers {
                    match reviewer.strip_prefix('@') {
                        Some("") => {
                            return Err(GeectlError::new(
                                ErrorKind::InvalidInput,
                                format!(
                                    "invalid reviewer {reviewer:?}: the team name after '@' must not be empty"
                                ),
                            ));
                        }
                        Some(team) => teams.push(team.to_string()),
                        None => users.push(reviewer.clone()),
                    }
                }
                let gitea = self.gitea.ok_or_else(missing_gitea_arm)?;
                let requested =
                    gitea.pr_review_request(owner, repo, *number, &users, &teams, dry_run)?;
                Ok(requested.map(|requested| ReviewRequestOutcome {
                    requested,
                    skipped: Vec::new(),
                }))
            }
        }
    }

    /// Cancel pending review requests on a pull request.
    /// `reviewers` names the reviewers to cancel (`@team` for a
    /// team); `all` cancels every pending request, minus
    /// `exclude`. `exclude` applies only with `all`, and `all`
    /// with `reviewers` is refused. A named reviewer with no
    /// pending request is an invalid input naming the reviewer:
    /// the server answers 204 even for a reviewer with no pending
    /// request, so the check runs client-side against the pending
    /// set. `--all` with nothing pending cancels nothing and
    /// returns an empty list. On an OBS ref the cancel fails
    /// closed: OBS has no request call that removes a reviewer —
    /// changereviewstate does not accept `obsoleted`, and a review
    /// reaches `obsoleted` only when its reviewer is removed from
    /// the project or package. Returns the cancelled names, or
    /// `None` in dry-run.
    pub fn cancel_review_request(
        &self,
        reference: &PullRequestRef,
        reviewers: &[String],
        all: bool,
        exclude: &[String],
        dry_run: &DryRun,
    ) -> Result<Option<Vec<String>>, GeectlError> {
        match reference {
            PullRequestRef::Obs(id) => Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!(
                    "cannot cancel a review request on submit request {id}: OBS has no request call that removes a reviewer"
                ),
            )),
            PullRequestRef::Gitea {
                owner,
                repo,
                number,
            } => {
                if !exclude.is_empty() && !all {
                    return Err(GeectlError::new(
                        ErrorKind::InvalidInput,
                        "--exclude applies only with --all",
                    ));
                }
                if all && !reviewers.is_empty() {
                    return Err(GeectlError::new(
                        ErrorKind::InvalidInput,
                        "--all and --reviewer cannot be combined",
                    ));
                }
                let gitea = self.gitea.ok_or_else(missing_gitea_arm)?;
                let reviews = gitea.pr_reviews(owner, repo, *number)?;
                let (users, teams) =
                    resolve_cancel(reviewers, all, exclude, &reviews, owner, repo, *number)?;
                if users.is_empty() && teams.is_empty() {
                    return Ok(Some(Vec::new()));
                }
                gitea.pr_review_cancel_request(owner, repo, *number, &users, &teams, dry_run)
            }
        }
    }

    /// Merge a pull request. On OBS this accepts the submit
    /// request; on Gitea it merges the pull request. `comment` is
    /// the message left with the accept on OBS and the merge commit
    /// message on Gitea. `method` selects the Gitea merge style
    /// and is refused on an OBS ref: OBS has no merge style.
    /// `force` accepts past open reviews on OBS and is refused on
    /// a Gitea ref: the merge API takes no force flag. Returns the
    /// act outcome: the unified status after the merge, or the
    /// re-read failure folded in — the merge already landed, so a
    /// failed re-read never fails the merge.
    ///
    /// This is the bare accept/merge: it forwards nothing and
    /// cleans up nothing. [`merge_with_forward`](Self::merge_with_forward)
    /// is the full verb — the forward and the branch-home cleanup
    /// with it.
    pub fn merge(
        &self,
        reference: &PullRequestRef,
        comment: Option<&str>,
        method: Option<GiteaMergeMethod>,
        force: bool,
        dry_run: &DryRun,
    ) -> Result<ActOutcome, GeectlError> {
        match reference {
            PullRequestRef::Obs(id) => {
                if let Some(method) = method {
                    return Err(GeectlError::new(
                        ErrorKind::UnsupportedFlagForBackend,
                        format!(
                            "--method {} does not apply to an OBS submit request: OBS has no merge style",
                            method.as_str()
                        ),
                    ));
                }
                let obs = self.obs.ok_or_else(missing_obs_arm)?;
                obs.accept_request(&id.to_string(), comment.unwrap_or_default(), force, dry_run)?;
                Ok(self.status_after_act(reference, dry_run))
            }
            PullRequestRef::Gitea {
                owner,
                repo,
                number,
            } => {
                if force {
                    return Err(GeectlError::new(
                        ErrorKind::UnsupportedFlagForBackend,
                        "--force does not apply to a Gitea pull request: the merge API takes no force flag",
                    ));
                }
                let gitea = self.gitea.ok_or_else(missing_gitea_arm)?;
                gitea.pr_merge(owner, repo, *number, method, comment, dry_run)?;
                Ok(self.status_after_act(reference, dry_run))
            }
        }
    }

    /// Merge a pull request with the forward and the branch-home
    /// cleanup: the full verb the CLI performs, for library
    /// consumers that must not silently drop either. On OBS the
    /// merge accepts, then cleans up the branch homes it merged
    /// and forwards the accepted request to its link parent; on
    /// Gitea the forward is resolved and validated before the
    /// merge lands (a missing OBS credential, an ambiguous or
    /// unforwardable package, or a refused hop fails with the pull
    /// request still open), then the merge lands, the branch home
    /// is cleaned up, and the merged pull request is forwarded to
    /// its link parent. `options.forward` is the `--no-forward`
    /// switch (Gitea only; the OBS arm refuses it off and always
    /// forwards): with it off there is no preflight and no
    /// forward, and a wired registry carrying a recorded
    /// history-rewrite override refuses before the merge —
    /// nothing would judge the decision the override records.
    /// A forward that
    /// fails after the merge landed is an error naming the landed
    /// merge: the merge stands, nothing is declined, and the
    /// forward stays retryable by a direct submit from the devel
    /// project. A cleanup that cannot run is never an error: it is
    /// reported in the outcome. The validator registry is resolved
    /// before the merge lands on the OBS arm when a live forward
    /// will run after it, so a client without one fails before
    /// anything mutates. In dry-run nothing merges, so
    /// nothing is forwarded either — the outcome records the
    /// forward as planned.
    pub fn merge_with_forward(
        &self,
        reference: &PullRequestRef,
        options: &MergeOptions<'_>,
        dry_run: &DryRun,
    ) -> Result<MergeOutcome, GeectlError> {
        match reference {
            PullRequestRef::Obs(id) => {
                if let Some(method) = options.method {
                    return Err(GeectlError::new(
                        ErrorKind::UnsupportedFlagForBackend,
                        format!(
                            "--method {} does not apply to an OBS submit request: OBS has no merge style",
                            method.as_str()
                        ),
                    ));
                }
                if !options.forward {
                    return Err(GeectlError::new(
                        ErrorKind::UnsupportedFlagForBackend,
                        "--no-forward does not apply to an OBS submit request: the merge always forwards after accepting",
                    ));
                }
                if options.scmsync_base.is_some() {
                    return Err(GeectlError::new(
                        ErrorKind::UnsupportedFlagForBackend,
                        "--scmsync-base does not apply to an OBS submit request: it belongs to a Gitea pull request",
                    ));
                }
                let obs = self.obs.ok_or_else(missing_obs_arm)?;
                // The registry is resolved before the merge lands
                // when a live forward will run after it: a
                // read-only client merge is a mutating POST, and a
                // client without a registry must fail before
                // anything mutates, not after the merge and cleanup
                // already ran. A dry-run merges nothing and
                // forwards nothing, so it needs no registry — the
                // same gate as the Gitea arm below. The CLI always
                // wires a registry, so this changes nothing there;
                // an unwired library client fails closed earlier.
                // The live forward below resolves the registry
                // again; it cannot fail once this check passed.
                if !dry_run.enabled() {
                    self.validators_for_filing()?;
                }
                let outcome =
                    self.merge(reference, options.comment, None, options.force, dry_run)?;
                // The cleanup runs with its own dry-run mode so its
                // plan lines stay with the cleanup outcome, like
                // the accept-time cleanup's — never in the merge's
                // own plan.
                let cleanup_dry_run = DryRun::new(dry_run.enabled()).with_debug(self.debug.clone());
                let cleanup = match obs.cleanup_accepted_request(&id.to_string(), &cleanup_dry_run)
                {
                    Ok(cleanup) => MergeCleanupOutcome::Obs(cleanup),
                    Err(err) => MergeCleanupOutcome::NotRun {
                        error: err.to_string(),
                    },
                };
                let cleanup_plan = cleanup_dry_run.plan();
                // The forward is unconditional on this arm:
                // `forward=false` is refused above, so the only
                // question left is dry-run or live.
                let forward = if dry_run.enabled() {
                    MergeForwardOutcome::Planned {
                        preflight_skipped: false,
                    }
                } else {
                    obs.forward_request(
                        &id.to_string(),
                        options.forward_message,
                        options.allow_missing_factory_deps,
                        self.validators_for_filing()?,
                        dry_run,
                    )
                    .map(MergeForwardOutcome::Obs)
                    .map_err(|err| {
                        let message = format!("merged request {id}, but the forward failed: {err}");
                        err.with_context(message)
                    })?
                };
                Ok(MergeOutcome {
                    status: outcome.status,
                    reread_error: outcome.reread_error,
                    forward,
                    cleanup,
                    cleanup_plan,
                })
            }
            PullRequestRef::Gitea {
                owner,
                repo,
                number,
            } => {
                // The force refusal runs before the preflight, like
                // the CLI's: a refused merge does no forward reads.
                if options.force {
                    return Err(GeectlError::new(
                        ErrorKind::UnsupportedFlagForBackend,
                        "--force does not apply to a Gitea pull request: the merge API takes no force flag",
                    ));
                }
                // A recorded history-rewrite override with no
                // forward refuses before any read: no preflight
                // and no forward judge the tree, so the merge
                // would land on a decision nothing recorded.
                if !options.forward
                    && self
                        .validators
                        .as_ref()
                        .is_some_and(|registry| registry.overrides().history_rewrite_allowed)
                {
                    return Err(GeectlError::new(
                        ErrorKind::UnsupportedFlagForBackend,
                        "--allow-history-rewrite does not apply with --no-forward: a Gitea merge without the forward runs no source-vs-base check — record it on pull-request validate, or merge with the forward where the tree is judged",
                    ));
                }
                // A non-bare base is refused before any forward
                // read: the preflight resolves the package, and a
                // base with a path or userinfo would be
                // string-concatenated into the search term.
                let scmsync_base = options
                    .scmsync_base
                    .map(validate_scmsync_base)
                    .transpose()?;
                // OBS credentials first: without them there is
                // nothing to verify the forward against, and the
                // Gitea reads must not run either — a
                // credential-less dry-run plans the forward
                // unverified. Live, the resolution fails fast on
                // missing credentials, so a live merge never
                // reaches the skip below.
                let mut preflight_skipped = false;
                if options.forward {
                    match self.obs {
                        Some(_obs) => {
                            self.preflight_gitea_forward(
                                owner,
                                repo,
                                *number,
                                options.forward_message,
                                options.allow_missing_factory_deps,
                                scmsync_base.as_deref(),
                            )?;
                        }
                        _ => {
                            if dry_run.enabled() {
                                self.debug.emit("decision: skipping the forward preflight: no OBS credentials in dry-run, so the forward is planned unverified");
                                preflight_skipped = true;
                            } else {
                                return Err(GeectlError::new(
                                    ErrorKind::MissingCredentials,
                                    format!(
                                        "cannot merge a Gitea pull request without OBS credentials {OBS_CREDENTIALS_HINT}: the forward cannot be validated before the merge"
                                    ),
                                ));
                            }
                        }
                    }
                }
                // The registry is resolved before the merge lands
                // when a live forward will run after it: the merge
                // is a mutating POST, and a client without a
                // registry must fail before anything mutates, not
                // after the merge and cleanup already ran. The
                // preflight above resolves it only when a package
                // resolves, so without this an unwired client whose
                // forward would skip - or whose package appears
                // between the preflight and the forward - merges
                // first and fails after. --no-forward files nothing
                // and a dry-run merges nothing, so neither needs
                // the registry up front. The CLI always wires a
                // registry, so this changes nothing there.
                if options.forward && !dry_run.enabled() {
                    self.validators_for_filing()?;
                }
                let outcome =
                    self.merge(reference, options.comment, options.method, false, dry_run)?;
                let cleanup_dry_run = DryRun::new(dry_run.enabled()).with_debug(self.debug.clone());
                let cleanup =
                    self.merge_gitea_cleanup(reference, &cleanup_dry_run, scmsync_base.as_deref());
                let cleanup_plan = cleanup_dry_run.plan();
                let forward = if !options.forward {
                    MergeForwardOutcome::NotRequested
                } else if dry_run.enabled() {
                    MergeForwardOutcome::Planned { preflight_skipped }
                } else {
                    self.forward_gitea(
                        owner,
                        repo,
                        *number,
                        options.forward_message,
                        options.allow_missing_factory_deps,
                        scmsync_base.as_deref(),
                    )
                    .map(MergeForwardOutcome::Gitea)
                    .map_err(|err| {
                        let message = format!("merged {reference}, but the forward failed: {err}");
                        err.with_context(message)
                    })?
                };
                Ok(MergeOutcome {
                    status: outcome.status,
                    reread_error: outcome.reread_error,
                    forward,
                    cleanup,
                    cleanup_plan,
                })
            }
        }
    }

    /// Resolve and validate both arms of the Gitea forward before
    /// the merge lands: the pull request and its repo on Gitea,
    /// then the OBS package synced from the base repo and branch
    /// and its hop to the link parent. The hop is verified by
    /// running the forward itself in dry-run: it resolves and
    /// validates everything the live forward would, and files
    /// nothing. A failure here — a missing credential, an
    /// ambiguous package, a refused hop — aborts before the merge,
    /// with the pull request still open.
    fn preflight_gitea_forward(
        &self,
        owner: &str,
        repo: &str,
        number: u64,
        forward_message: Option<&str>,
        allowed_missing_factory_deps: &[String],
        scmsync_base: Option<&str>,
    ) -> Result<(), GeectlError> {
        let obs = self.obs.ok_or_else(missing_obs_arm)?;
        let inputs = self.gitea_forward_inputs(owner, repo, number, forward_message)?;
        let dry_run = DryRun::new(true).with_debug(self.debug.clone());
        let package = resolve_forward_package(
            obs,
            &inputs.repo_url,
            &inputs.base_owner,
            &inputs.base_repo,
            &inputs.base_branch,
            &inputs.default_branch,
            scmsync_base,
        )?;
        if let Some((project, package)) = package {
            obs.forward_package(
                &project,
                &package,
                &inputs.description,
                Some(&inputs.forward_line),
                &inputs.changes_entry,
                allowed_missing_factory_deps,
                self.validators_for_filing()?,
                &dry_run,
            )?;
        }
        Ok(())
    }

    /// Forward a merged Gitea pull request: resolve the OBS package
    /// synced from the base repo and branch, and forward that
    /// package to its link parent. The pull request and repo come
    /// from [`gitea_forward_inputs`](Self::gitea_forward_inputs),
    /// shared with the preflight, so the forward cannot disagree
    /// with what was validated before the merge.
    fn forward_gitea(
        &self,
        owner: &str,
        repo: &str,
        number: u64,
        forward_message: Option<&str>,
        allowed_missing_factory_deps: &[String],
        scmsync_base: Option<&str>,
    ) -> Result<ForwardActionResult, GeectlError> {
        let obs = self.obs.ok_or_else(missing_obs_arm)?;
        let inputs = self.gitea_forward_inputs(owner, repo, number, forward_message)?;
        let dry_run = DryRun::new(false).with_debug(self.debug.clone());
        let package = resolve_forward_package(
            obs,
            &inputs.repo_url,
            &inputs.base_owner,
            &inputs.base_repo,
            &inputs.base_branch,
            &inputs.default_branch,
            scmsync_base,
        )?;
        match package {
            Some((project, package)) => obs.forward_package(
                &project,
                &package,
                &inputs.description,
                Some(&inputs.forward_line),
                &inputs.changes_entry,
                allowed_missing_factory_deps,
                self.validators_for_filing()?,
                &dry_run,
            ),
            None => Ok(ForwardActionResult::Skipped {
                source: format!(
                    "{}/{}#{}",
                    inputs.base_owner, inputs.base_repo, inputs.base_branch
                ),
                reason: format!(
                    "no OBS package is synced from {}#{}",
                    inputs.repo_url, inputs.base_branch
                ),
                no_recorded_devel: None,
            }),
        }
    }

    /// Run the merge-time branch cleanup for the Gitea arm: resolve
    /// the OBS package synced from the merged pull request's head
    /// (the fork), then clean up that branch home through the
    /// shared per-source helper. The merge stands regardless: a
    /// cleanup that cannot run at all (no OBS credentials, the
    /// fork deleted, the head repo unreadable, an ambiguous sync)
    /// is reported as not run, never an error from this call —
    /// like the OBS arm's cleanup. A pull request whose head syncs
    /// no OBS package (not a geectl branch) has nothing to clean
    /// up: empty outcomes, the payload records the empty result.
    fn merge_gitea_cleanup(
        &self,
        reference: &PullRequestRef,
        dry_run: &DryRun,
        scmsync_base: Option<&str>,
    ) -> MergeCleanupOutcome {
        let not_run = |err: GeectlError| MergeCleanupOutcome::NotRun {
            error: err.to_string(),
        };
        // OBS credentials first: without them there is nothing to
        // resolve against, and the Gitea reads must not run either
        // — a credential-less dry-run plans without a server.
        // Live, the merge already landed, so missing credentials
        // report instead of failing: the merge stands either way.
        let obs = match self.obs {
            Some(obs) => obs,
            None => return not_run(missing_obs_arm()),
        };
        let (owner, repo, number) = match reference {
            PullRequestRef::Gitea {
                owner,
                repo,
                number,
            } => (owner, repo, *number),
            PullRequestRef::Obs(_) => {
                return not_run(GeectlError::new(
                    ErrorKind::InternalError,
                    "merge_gitea_cleanup called on an OBS reference",
                ));
            }
        };
        let head = match self.gitea_merge_head_inputs(owner, repo, number) {
            Ok(Some(head)) => head,
            Ok(None) => {
                self.debug.emit("decision: skipping the merge-time branch cleanup: the merged pull request's head repo is gone, so no branch home can be resolved");
                return MergeCleanupOutcome::Gitea {
                    reference: reference.to_string(),
                    outcomes: Vec::new(),
                };
            }
            Err(err) => return not_run(err),
        };
        let outcome = match resolve_forward_package(
            obs,
            &head.repo_url,
            &head.owner,
            &head.repo,
            &head.branch,
            &head.default_branch,
            scmsync_base,
        ) {
            Ok(Some((project, package))) => {
                Some(obs.cleanup_branch_source(&project, &package, dry_run))
            }
            Ok(None) => {
                self.debug.emit(&format!(
                    "decision: skipping the merge-time branch cleanup: no OBS package is synced from {}#{}",
                    head.repo_url, head.branch
                ));
                None
            }
            Err(err) => return not_run(err),
        };
        MergeCleanupOutcome::Gitea {
            reference: reference.to_string(),
            outcomes: outcome.into_iter().collect(),
        }
    }

    /// The Gitea side of the forward, resolved once and shared by
    /// the preflight and the forward itself, so the two cannot
    /// disagree on what the merge targeted: the merged pull
    /// request's base repo and branch, the repo's clone URL and
    /// default branch, and the forward description and `.changes`
    /// entry carried from the pull request's text — or the `-m` /
    /// `--forward-message` override for the `.changes` entry.
    fn gitea_forward_inputs(
        &self,
        owner: &str,
        repo: &str,
        number: u64,
        forward_message: Option<&str>,
    ) -> Result<GiteaForwardInputs, GeectlError> {
        let gitea = self.gitea.ok_or_else(missing_gitea_arm)?;
        let reference = PullRequestRef::Gitea {
            owner: owner.to_string(),
            repo: repo.to_string(),
            number,
        };
        let pr = gitea.pr_get(owner, repo, number)?;
        let repo = gitea.repo_get(owner, repo)?;
        let base_repo = pr.base.repo.as_ref().ok_or_else(|| {
            GeectlError::new(
                ErrorKind::ServerError,
                format!("the merged pull request {reference} names no base repository"),
            )
        })?;
        let (base_owner, base_repo_name) =
            parse_gitea_full_name(&base_repo.full_name, &reference.to_string())?;
        let base_branch = pr.base.branch.clone();
        let repo_url = repo
            .clone_url
            .strip_suffix(".git")
            .unwrap_or(&repo.clone_url);
        // The forward description carries the pull request's text:
        // the body when it has one, else the title, else nothing —
        // the forward line travels separately, so the forward
        // assembles the filed description from geectl's own line
        // and the pull request's text. An explicit `-m` override
        // replaces the `.changes` entry only: the description still
        // carries the pull request's text.
        for (label, value, valid, rule) in [
            (
                "owner",
                base_owner.as_str(),
                valid_scmsync_owner_name(&base_owner),
                // The owner check is the scmsync owner rule, which
                // permits ':' unlike the strict Gitea name rule —
                // name it, as `forward_prefix_problem` does, so a
                // caller diagnosing an invalid owner knows
                // `devel:foo` is permitted.
                "a valid owner name (ASCII alphanumerics plus -_. and scmsync ':', so devel:foo is permitted",
            ),
            (
                "repo",
                base_repo_name.as_str(),
                valid_gitea_name(&base_repo_name),
                "a valid Gitea name (ASCII alphanumerics plus -_.",
            ),
            (
                "creator",
                pr.user.login.as_str(),
                valid_gitea_name(&pr.user.login),
                "a valid Gitea name (ASCII alphanumerics plus -_.",
            ),
        ] {
            if !valid || value.chars().count() > MAX_GITEA_FORWARD_NAME_CHARS {
                return Err(GeectlError::new(
                    ErrorKind::ServerError,
                    format!(
                        "the server returned merged pull request {reference} with {label} {value:?}, not {rule}, at most {MAX_GITEA_FORWARD_NAME_CHARS} characters) to forward"
                    ),
                ));
            }
        }
        let forward_line = ForwardLine::for_gitea_pull_request(
            &base_owner,
            &base_repo_name,
            number,
            &pr.user.login,
        );
        let body = pr.body.as_deref().unwrap_or("").trim();
        let title = pr.title.trim();
        let description = if !body.is_empty() {
            body.to_string()
        } else if !title.is_empty() {
            title.to_string()
        } else {
            String::new()
        };
        let changes_entry = match forward_message {
            Some(entry) => entry.to_string(),
            None if !body.is_empty() => body.to_string(),
            None if !title.is_empty() => title.to_string(),
            None => forward_line.as_str().to_string(),
        };
        Ok(GiteaForwardInputs {
            base_owner,
            base_repo: base_repo_name,
            base_branch,
            default_branch: repo.default_branch,
            repo_url: repo_url.to_string(),
            forward_line,
            description,
            changes_entry,
        })
    }

    /// The head side of a merged Gitea pull request: the fork repo
    /// and branch, and the repo's clone URL and default branch —
    /// the coordinates the merge-time cleanup resolves the branch
    /// home from, through the same scmsync lookup the forward uses
    /// for the base side. `None` when the fork the branch lived in
    /// is deleted — the pull request keeps its head label, but
    /// there is no repo to resolve a branch home from, so the
    /// cleanup has nothing to clean up.
    fn gitea_merge_head_inputs(
        &self,
        owner: &str,
        repo: &str,
        number: u64,
    ) -> Result<Option<GiteaMergeHeadInputs>, GeectlError> {
        let gitea = self.gitea.ok_or_else(missing_gitea_arm)?;
        let reference = PullRequestRef::Gitea {
            owner: owner.to_string(),
            repo: repo.to_string(),
            number,
        };
        let pr = gitea.pr_get(owner, repo, number)?;
        let head = match pr.head.repo.as_ref() {
            Some(head) => {
                let (head_owner, head_name) =
                    parse_gitea_full_name(&head.full_name, &reference.to_string())?;
                let repo = gitea.repo_get(&head_owner, &head_name)?;
                Some((head_owner, head_name, repo))
            }
            None => None,
        };
        let Some((head_owner, head_name, head_repo)) = head else {
            return Ok(None);
        };
        let repo_url = head_repo
            .clone_url
            .strip_suffix(".git")
            .unwrap_or(&head_repo.clone_url);
        Ok(Some(GiteaMergeHeadInputs {
            owner: head_owner,
            repo: head_name,
            branch: pr.head.branch.clone(),
            default_branch: head_repo.default_branch,
            repo_url: repo_url.to_string(),
        }))
    }

    /// Decline a pull request. On OBS this changes the request
    /// state to declined; on Gitea it closes the pull request —
    /// Gitea has no declined state, so the close is the whole act,
    /// and the outcome is recorded in the posted comment
    /// (`Declined: <reason>`, or `Declined.` when no reason was
    /// given), so it stays recoverable after the fact. Returns the
    /// act outcome: the unified status after the decline, or the
    /// re-read failure folded in — the decline already landed, so
    /// a failed re-read never fails the decline.
    pub fn decline(
        &self,
        reference: &PullRequestRef,
        comment: Option<&str>,
        dry_run: &DryRun,
    ) -> Result<ActOutcome, GeectlError> {
        match reference {
            PullRequestRef::Obs(id) => {
                let obs = self.obs.ok_or_else(missing_obs_arm)?;
                obs.decline_request(&id.to_string(), comment.unwrap_or_default(), dry_run)?;
                Ok(self.status_after_act(reference, dry_run))
            }
            PullRequestRef::Gitea {
                owner,
                repo,
                number,
            } => {
                self.close_gitea(owner, repo, *number, "Declined", comment, dry_run)?;
                Ok(self.status_after_act(reference, dry_run))
            }
        }
    }

    /// Withdraw a pull request. On OBS this revokes the request —
    /// the creator's withdrawal; on Gitea it closes the pull
    /// request, like `decline`: Gitea has no withdrawn state, so
    /// the close is the whole act, and the outcome is recorded in
    /// the posted comment (`Withdrawn: <reason>`, or `Withdrawn.`
    /// when no reason was given), so it stays recoverable after
    /// the fact. Returns the act outcome: the unified status
    /// after the withdrawal, or the re-read failure folded in —
    /// the withdrawal already landed, so a failed re-read never
    /// fails the withdrawal.
    pub fn withdraw(
        &self,
        reference: &PullRequestRef,
        comment: Option<&str>,
        dry_run: &DryRun,
    ) -> Result<ActOutcome, GeectlError> {
        match reference {
            PullRequestRef::Obs(id) => {
                let obs = self.obs.ok_or_else(missing_obs_arm)?;
                obs.revoke_request(&id.to_string(), comment.unwrap_or_default(), dry_run)?;
                Ok(self.status_after_act(reference, dry_run))
            }
            PullRequestRef::Gitea {
                owner,
                repo,
                number,
            } => {
                self.close_gitea(owner, repo, *number, "Withdrawn", comment, dry_run)?;
                Ok(self.status_after_act(reference, dry_run))
            }
        }
    }

    /// Reopen a pull request. On OBS this changes a declined
    /// request back to `new`; on Gitea it reopens the closed pull
    /// request, refusing a merged or already-open one before
    /// any mutation, like `decline` refuses a merged or
    /// already-closed one. The live test pins the creator path:
    /// the creator declines, then reopens. Returns the act
    /// outcome: the
    /// unified status after the reopen, or the re-read failure
    /// folded in — the reopen already landed, so a failed re-read
    /// never fails the reopen.
    pub fn reopen(
        &self,
        reference: &PullRequestRef,
        dry_run: &DryRun,
    ) -> Result<ActOutcome, GeectlError> {
        match reference {
            PullRequestRef::Obs(id) => {
                let obs = self.obs.ok_or_else(missing_obs_arm)?;
                obs.change_state(&id.to_string(), RequestState::New, "", false, dry_run)?;
                Ok(self.status_after_act(reference, dry_run))
            }
            PullRequestRef::Gitea {
                owner,
                repo,
                number,
            } => {
                self.reopen_gitea(owner, repo, *number, dry_run)?;
                Ok(self.status_after_act(reference, dry_run))
            }
        }
    }

    /// File a submission and return the filed handle plus the
    /// handles it superseded. The OBS arm files the payload —
    /// superseding the open submit requests for the payload's hop
    /// from the authenticated user — and the Gitea arm creates the
    /// pull request. `None` in dry-run: nothing was filed. The
    /// warnings ride the second element in either mode: live they
    /// are also on the filed handle, dry-run only the tuple
    /// carries them; the third element carries why the warnings
    /// are partial, one line per warnings read skipped or failed
    /// — empty when the read ran whole. The validator findings
    /// ride the filed handle live, like the warnings; dry-run
    /// they ride the plan. The caller builds the
    /// target from the checkout: the backend kind recorded there
    /// decides the arm.
    #[allow(clippy::type_complexity)]
    pub fn submit(
        &self,
        target: &SubmitTarget,
        allowed_missing_factory_deps: &[String],
        dry_run: &DryRun,
    ) -> Result<(Option<Submitted>, Vec<OpenSubmission>, Vec<String>), GeectlError> {
        match target {
            SubmitTarget::Obs(payload) => {
                let obs = self.obs.ok_or_else(missing_obs_arm)?;
                let filing = SrFiling::new(obs, dry_run, self.validators_for_filing()?.clone())
                    .with_debug(self.debug.clone())
                    .with_scm_head(self.gitea.map(|gitea| gitea as &dyn ScmHead))
                    .with_scm_head_resolver(self.scm_head_resolver)
                    .with_gitea_client(
                        self.open_pr_reader
                            .or_else(|| self.gitea.map(|gitea| gitea as &dyn OpenPrReader)),
                    )
                    .with_gitea_client_error(self.gitea_client_error.clone())
                    .with_allowed_missing_factory_deps(allowed_missing_factory_deps);
                let filed = filing.file(payload)?;
                let warnings = filing.open_submission_warnings();
                let warnings_skipped = filing.open_submission_warnings_skipped();
                let validator_findings = filing.validator_findings();
                let validator_skipped = filing.validator_skipped();
                let Some(filed) = filed else {
                    return Ok((None, warnings, warnings_skipped));
                };
                let id = validate_request_id(&filed.id)?;
                let mut superseded = Vec::new();
                for id in &filed.superseded {
                    superseded.push(PullRequestRef::Obs(validate_request_id(id)?));
                }
                // The warnings are needed twice: on the filed handle
                // for live consumers, and in the outcome for the
                // dry-run plan (where there is no handle).
                Ok((
                    Some(Submitted {
                        reference: PullRequestRef::Obs(id),
                        superseded,
                        provenance: None,
                        freshness: Some(filed.freshness),
                        warnings: warnings.clone(),
                        validator_findings,
                        validator_skipped,
                    }),
                    warnings,
                    warnings_skipped,
                ))
            }
            SubmitTarget::Gitea {
                owner,
                repo,
                options,
            } => {
                let gitea = self.gitea.ok_or_else(missing_gitea_arm)?;
                refuse_factory_base(owner, &options.base)?;
                let created = gitea.pr_create(owner, repo, options, dry_run)?;
                let Some(created) = created else {
                    return Ok((None, Vec::new(), Vec::new()));
                };
                // The create answer pins the filing's provenance:
                // the fork and branch the pull request came from,
                // the repo and branch it targets, and the instance
                // it was filed on. A create answer naming no repos
                // records no provenance, so the cleanup refuses the
                // record instead of trusting it.
                let provenance = match (&created.head.repo, &created.base.repo) {
                    (Some(head_repo), Some(base_repo)) => Some(SubmittedProvenance {
                        source_repo: head_repo.full_name.clone(),
                        source_branch: created.head.branch.clone(),
                        base_repo: base_repo.full_name.clone(),
                        base_branch: created.base.branch.clone(),
                        instance: gitea.base_url().to_string(),
                    }),
                    _ => None,
                };
                Ok((
                    Some(Submitted {
                        reference: PullRequestRef::Gitea {
                            owner: owner.clone(),
                            repo: repo.clone(),
                            number: created.number,
                        },
                        superseded: Vec::new(),
                        provenance,
                        freshness: None,
                        warnings: Vec::new(),
                        validator_findings: Vec::new(),
                        validator_skipped: Vec::new(),
                    }),
                    Vec::new(),
                    Vec::new(),
                ))
            }
        }
    }

    /// File a maintenance update on the named forge: an OBS
    /// maintenance incident from the payload, or a Gitea pull
    /// request in the repo from the create options. One operation
    /// for both forges, mirroring [`Self::submit`]: the caller
    /// names the forge by constructing the target, and the
    /// returned handle records where it landed — an OBS request
    /// id or a `gitea:owner/repo#number` handle. A target for a
    /// forge whose arm is not configured fails closed naming the
    /// missing credentials, and the other arm is never touched.
    /// In dry-run nothing files (`submit_maintenance` returns
    /// `None`). The OBS arm supersedes the caller's own open
    /// incident for the same identity, like
    /// [`SrFiling::file_maintenance_incident`]; the Gitea arm
    /// verifies the base branch exists on the target repo before
    /// creating — a maintenance pull request targets a maintained
    /// branch, so a `--base` the target does not carry is refused
    /// as `InvalidInput` — and creates without superseding, so its
    /// list is empty. There
    /// is no freshness check on either arm: the incident filing
    /// performs none, and a Gitea pull request has no OBS
    /// freshness concept.
    pub fn submit_maintenance(
        &self,
        target: &MaintenanceTarget,
        dry_run: &DryRun,
    ) -> Result<Option<Submitted>, GeectlError> {
        match target {
            MaintenanceTarget::Obs(payload) => {
                let obs = self.obs.ok_or_else(missing_obs_arm)?;
                let filing = SrFiling::new(obs, dry_run, ValidatorRegistry::new())
                    .with_debug(self.debug.clone());
                let filed = filing.file_maintenance_incident(payload)?;
                let Some(filed) = filed else {
                    return Ok(None);
                };
                let id = validate_request_id(&filed.id)?;
                let mut superseded = Vec::new();
                for id in &filed.superseded {
                    superseded.push(PullRequestRef::Obs(validate_request_id(id)?));
                }
                Ok(Some(Submitted {
                    reference: PullRequestRef::Obs(id),
                    superseded,
                    provenance: None,
                    freshness: None,
                    warnings: filing.open_submission_warnings(),
                    // The maintenance filing never runs the
                    // registry, so the handle carries no report.
                    validator_findings: Vec::new(),
                    validator_skipped: Vec::new(),
                }))
            }
            MaintenanceTarget::Gitea {
                owner,
                repo,
                options,
            } => {
                let gitea = self.gitea.ok_or_else(missing_gitea_arm)?;
                refuse_factory_base(owner, &options.base)?;
                // The options validate before the base lookup: a
                // raw pin set by a direct library caller reports
                // InvalidInput here, never masked by a base
                // lookup failure.
                options.validate()?;
                verify_maintenance_base(gitea, owner, repo, &options.base)?;
                let created = gitea.pr_create(owner, repo, options, dry_run)?;
                let Some(created) = created else {
                    return Ok(None);
                };
                // The create answer pins the filing's provenance,
                // exactly as on `submit`: the fork and branch the
                // pull request came from, the repo and branch it
                // targets, and the instance it was filed on.
                let provenance = match (&created.head.repo, &created.base.repo) {
                    (Some(head_repo), Some(base_repo)) => Some(SubmittedProvenance {
                        source_repo: head_repo.full_name.clone(),
                        source_branch: created.head.branch.clone(),
                        base_repo: base_repo.full_name.clone(),
                        base_branch: created.base.branch.clone(),
                        instance: gitea.base_url().to_string(),
                    }),
                    _ => None,
                };
                Ok(Some(Submitted {
                    reference: PullRequestRef::Gitea {
                        owner: owner.clone(),
                        repo: repo.clone(),
                        number: created.number,
                    },
                    superseded: Vec::new(),
                    provenance,
                    freshness: None,
                    warnings: Vec::new(),
                    validator_findings: Vec::new(),
                    validator_skipped: Vec::new(),
                }))
            }
        }
    }

    /// File a submission from the checkout, resolving the arm
    /// from the checkout backend: the OBS arm files a submit
    /// request, the Gitea arm opens a pull request. The caller
    /// passes the filing in backend-neutral form and the token
    /// and SSH key for the Gitea pre-filing fetch (`None` when
    /// the caller resolved none; a live git-backed filing
    /// without either fails closed). The OBS arm's freshness
    /// refusal and the Gitea
    /// arm's target verification run before anything files, as
    /// they do from the CLI. Returns what was filed — or would
    /// be filed in dry-run — and the target it resolved, for the
    /// caller to render the plan from.
    pub fn submit_from_checkout(
        &self,
        wc: &WorkingCopy,
        filing: &SubmitFiling,
        gitea_token: Option<&SecretValue>,
        gitea_ssh_key: Option<&Path>,
        dry_run: &DryRun,
    ) -> Result<SubmitOutcome, GeectlError> {
        match wc.backend {
            Backend::Obs => {
                if filing.allow_parallel_open {
                    return Err(GeectlError::new(
                        ErrorKind::InvalidInput,
                        "--allow-parallel-open is Gitea-only: the OBS arm never refuses on parallel pull requests",
                    ));
                }
                let target = obs_submit_target(wc, filing)?;
                let obs = self.obs.ok_or_else(missing_obs_arm)?;
                refuse_not_submittable_obs(wc, obs)?;
                let (submitted, warnings, warnings_skipped) =
                    self.submit(&target, &filing.allow_missing_factory_deps, dry_run)?;
                Ok(SubmitOutcome {
                    submitted,
                    target,
                    warnings,
                    warnings_skipped,
                })
            }
            Backend::Git => {
                let gitea = self.gitea.ok_or_else(missing_gitea_arm)?;
                let base_url = gitea.base_url();
                validate_gitea_base(base_url)?;
                let parts = git_submit_parts(Some(wc), filing, base_url)?;
                let repo_explicit = parts.repo.is_some();
                let target = resolve_git_submit_target(parts, gitea)?;
                let SubmitTarget::Gitea {
                    owner,
                    repo,
                    options,
                } = &target
                else {
                    return Err(GeectlError::new(
                        ErrorKind::InternalError,
                        "the resolved git submit target is not a Gitea target",
                    ));
                };
                let verification = GitTargetVerification {
                    client: gitea,
                    instance_url: base_url,
                    owner: owner.as_str(),
                    repo: repo.as_str(),
                    base: options.base.as_str(),
                    repo_explicit,
                };
                let auth = match (gitea_token, gitea_ssh_key) {
                    (None, None) => None,
                    (token, key) => Some(GiteaAuth {
                        token,
                        url: base_url,
                        ssh_key: key,
                    }),
                };
                refuse_not_submittable_git(wc, auth.as_ref(), Some(&verification), dry_run)?;
                // The check runs before the create, in dry-run too:
                // a plan never prints "would file" for a filing the
                // live check refuses.
                let open_warnings = check_open_pull_requests(
                    gitea,
                    owner,
                    repo,
                    &options.base,
                    filing.allow_parallel_open,
                )?;
                if dry_run.enabled() {
                    for warning in &open_warnings {
                        dry_run.note(&format!("warning: {}", warning.describe()));
                    }
                }
                let (submitted, _, _) = self.submit(&target, &[], dry_run)?;
                Ok(SubmitOutcome {
                    submitted,
                    target,
                    warnings: open_warnings,
                    warnings_skipped: Vec::new(),
                })
            }
        }
    }

    /// Open a Gitea pull request from the flags alone, with no
    /// working copy: `--repo`, `--head` and `--base` name
    /// everything the filing needs, so tooling that prepares the
    /// pool branch with plain git (sync a branch, push it to the
    /// fork, open the PR) files without a geectl checkout record.
    /// The flags are the source of truth: a bare `--head` is
    /// refused — without a working copy there is no origin to
    /// qualify it with — and the head's fork, the head branch,
    /// and the base are verified against the target before
    /// anything files, like the checkout path verifies its origin
    /// and fork. Live, a
    /// token is required: the create is an authenticated API
    /// call, and there is no origin fetch for an SSH key to
    /// authenticate. In dry-run the plan reads the fork and the
    /// base but files nothing, like the checkout path.
    pub fn submit_git_from_flags(
        &self,
        filing: &SubmitFiling,
        dry_run: &DryRun,
    ) -> Result<SubmitOutcome, GeectlError> {
        let gitea = self.gitea.ok_or_else(missing_gitea_arm)?;
        let base_url = gitea.base_url();
        validate_gitea_base(base_url)?;
        for (flag, value) in [
            ("--repo", &filing.repo),
            ("--head", &filing.head),
            ("--base", &filing.base),
        ] {
            if value.is_none() {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!(
                        "{flag} is required to open a Gitea pull request without a working copy: pass --repo, --head and --base"
                    ),
                ));
            }
        }
        // The flags validate before any backend is contacted: the
        // parts build parses --repo, refuses a bare head and refuses
        // a pool factory base, all pure — so a malformed flag reports
        // InvalidInput before any request. The credential gate sits
        // at client construction, before this function runs.
        let parts = git_submit_parts(None, filing, base_url)?;
        // The parts build already validated the head shape through
        // this same split, so it only re-validates here — the
        // shape refusal for this path lives in git_submit_parts.
        let (head_owner, head_branch) = split_flags_head(&parts.head)
            .map(|(owner, branch)| (owner.to_string(), branch.to_string()))?;
        let target = resolve_git_submit_target(parts, gitea)?;
        let SubmitTarget::Gitea {
            owner,
            repo,
            options,
        } = &target
        else {
            return Err(GeectlError::new(
                ErrorKind::InternalError,
                "the resolved git submit target is not a Gitea target",
            ));
        };
        verify_flags_submit_target(gitea, owner, repo, &head_owner, &head_branch, &options.base)?;
        // The check runs before the create, in dry-run too: a plan
        // never prints "would file" for a filing the live check
        // refuses.
        let open_warnings = check_open_pull_requests(
            gitea,
            owner,
            repo,
            &options.base,
            filing.allow_parallel_open,
        )?;
        if dry_run.enabled() {
            for warning in &open_warnings {
                dry_run.note(&format!("warning: {}", warning.describe()));
            }
        }
        let (submitted, _, _) = self.submit(&target, &[], dry_run)?;
        Ok(SubmitOutcome {
            submitted,
            target,
            warnings: open_warnings,
            warnings_skipped: Vec::new(),
        })
    }

    /// The unified status after an act: the act answers only a
    /// status (OBS) or an empty body (Gitea merge), so the record
    /// is re-read, like `comment` re-reads the posted comment.
    /// A failed re-read is folded into the outcome, never
    /// propagated: the act already landed, so the re-read failure
    /// must not report the act as failed, and on the merge path
    /// it must not abort the forward or the cleanup that follow.
    /// The failure goes on the debug channel too, so a queue
    /// reading the debug log sees it.
    fn status_after_act(&self, reference: &PullRequestRef, dry_run: &DryRun) -> ActOutcome {
        if dry_run.enabled() {
            return ActOutcome {
                status: None,
                reread_error: None,
            };
        }
        match self.show_unenriched(reference) {
            Ok(pr) => ActOutcome {
                status: Some(pr.status),
                reread_error: None,
            },
            Err(err) => {
                self.debug.emit(&format!(
                    "status re-read after act on {reference} failed: {err}"
                ));
                ActOutcome {
                    status: None,
                    reread_error: Some(err.to_string()),
                }
            }
        }
    }

    /// Reopen a Gitea pull request. The state is read first,
    /// like `close_gitea` reads it: a merged or already-open
    /// pull request refuses before any mutation, so no reopen
    /// is reported that did not happen and a merged pull
    /// request is never left to whatever the server does with
    /// `state: open` on a merged issue. A merge landing
    /// between the read and the PATCH is refused by
    /// `edit_issue_state` on the merged flag in its answer.
    /// Dry-run reads nothing: the plan is the reopen,
    /// unverified.
    fn reopen_gitea(
        &self,
        owner: &str,
        repo: &str,
        number: u64,
        dry_run: &DryRun,
    ) -> Result<Option<GiteaIssue>, GeectlError> {
        let gitea = self.gitea.ok_or_else(missing_gitea_arm)?;
        if !dry_run.enabled() {
            let pr = gitea.pr_get(owner, repo, number)?;
            if pr.merged {
                return Err(GeectlError::new(
                    ErrorKind::AlreadyExists,
                    format!(
                        "pull request {owner}/{repo}#{number} is already merged; refusing to reopen it"
                    ),
                )
                .with_remediation(
                    "the pull request is already merged; nothing further to do",
                ));
            }
            if pr.state == "open" {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!(
                        "pull request {owner}/{repo}#{number} is already open; refusing to reopen it"
                    ),
                )
                .with_remediation("the pull request is already open; nothing further to do"));
            }
            if pr.state != "closed" {
                return Err(GeectlError::new(
                    ErrorKind::ServerError,
                    format!(
                        "unexpected Gitea pull-request response for pull request {owner}/{repo}#{number}: the server answered with state {}, not open or closed",
                        pr.state
                    ),
                ));
            }
        }
        gitea.pr_reopen(owner, repo, number, dry_run)
    }

    /// Close a Gitea pull request, recording which close it is
    /// in the posted comment: the close carries no reason of its
    /// own, and Gitea has no declined/withdrawn state, so the
    /// outcome is written in parseable form — `{outcome}:
    /// <reason>`, the outcome alone when no reason was given —
    /// and stays recoverable from the issue comments after the
    /// fact. The state is read first, like `pr_merge` reads it: a
    /// merged or already-closed pull request refuses before any
    /// mutation, so no false outcome comment lands on a merge or
    /// on a pull request that already carries its outcome. The
    /// close runs next and the comment after it: a failed close
    /// posts no comment, so no false outcome ever lands on an
    /// open pull request and a retry posts the comment once. A
    /// comment that fails after the close landed is an error
    /// naming the landed close. Dry-run reads nothing: the plan
    /// is the close and the comment, unverified.
    fn close_gitea(
        &self,
        owner: &str,
        repo: &str,
        number: u64,
        outcome: &str,
        comment: Option<&str>,
        dry_run: &DryRun,
    ) -> Result<Option<GiteaIssue>, GeectlError> {
        let gitea = self.gitea.ok_or_else(missing_gitea_arm)?;
        if !dry_run.enabled() {
            let pr = gitea.pr_get(owner, repo, number)?;
            if pr.merged {
                return Err(GeectlError::new(
                    ErrorKind::AlreadyExists,
                    format!(
                        "pull request {owner}/{repo}#{number} is already merged; refusing to record it as {}",
                        outcome.to_lowercase()
                    ),
                )
                .with_remediation(
                    "the pull request is already merged; nothing further to do",
                ));
            }
            if pr.state == "closed" {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!(
                        "pull request {owner}/{repo}#{number} is already closed without being merged; refusing to record it as {}",
                        outcome.to_lowercase()
                    ),
                )
                .with_remediation("reopen it before closing it again"));
            }
            if pr.state != "open" {
                return Err(GeectlError::new(
                    ErrorKind::ServerError,
                    format!(
                        "unexpected Gitea pull-request response for pull request {owner}/{repo}#{number}: the server answered with state {}, not open or closed",
                        pr.state
                    ),
                ));
            }
        }
        let body = match comment.map(str::trim).filter(|comment| !comment.is_empty()) {
            Some(reason) => format!("{outcome}: {reason}"),
            None => format!("{outcome}."),
        };
        let closed = gitea.pr_close(owner, repo, number, dry_run)?;
        gitea.pr_comment_add(owner, repo, number, &body, dry_run)
            .map_err(|err| {
                GeectlError::new(
                    err.kind(),
                    format!(
                        "closed pull request {owner}/{repo}#{number}, but posting the outcome comment failed: {err}"
                    ),
                )
            })?;
        Ok(closed)
    }

    /// Act on the review asked of `target` with `state`: the OBS
    /// arm changes the review state, the Gitea arm posts the
    /// review event.
    fn set_review_state(
        &self,
        reference: &PullRequestRef,
        target: Option<&ReviewTarget>,
        state: ReviewState,
        message: Option<&str>,
        commit: Option<&str>,
        dry_run: &DryRun,
    ) -> Result<Option<ReviewOpinion>, GeectlError> {
        match reference {
            PullRequestRef::Obs(id) => {
                if let Some(commit) = commit {
                    return Err(GeectlError::new(
                        ErrorKind::UnsupportedFlagForBackend,
                        format!(
                            "--commit {commit} does not apply to a submit request: OBS reviews are not pinned to a commit"
                        ),
                    ));
                }
                let obs = self.obs.ok_or_else(missing_obs_arm)?;
                let target = self.resolve_obs_target(obs, target)?;
                obs.change_review_state(
                    &id.to_string(),
                    state,
                    &target,
                    message.unwrap_or_default(),
                    dry_run,
                )?;
                if dry_run.enabled() {
                    return Ok(None);
                }
                Ok(Some(ReviewOpinion {
                    reviewer: target.describe(),
                    team_id: None,
                    group: target.by_group.clone(),
                    event_id: None,
                    commit_id: None,
                    state: OpinionState::from(state),
                    comment: message.unwrap_or_default().to_string(),
                    when: None,
                }))
            }
            PullRequestRef::Gitea {
                owner,
                repo,
                number,
            } => {
                let gitea = self.gitea.ok_or_else(missing_gitea_arm)?;
                refuse_gitea_target(target)?;
                let event = match state {
                    ReviewState::Accepted => GiteaReviewEvent::Approve,
                    ReviewState::Declined => GiteaReviewEvent::RequestChanges,
                    _ => {
                        return Err(GeectlError::new(
                            ErrorKind::InvalidInput,
                            "a review state change on a pull request is approve or request-changes",
                        ));
                    }
                };
                // Best-effort pin, not a guarantee: the head is read
                // here and the review posts after it, so a push
                // landing between the read and the post is not
                // caught — the server records the commit_id it is
                // given. Re-read the head after approving if the
                // exact commit matters.
                if let Some(commit) = commit {
                    validate_commit_sha(commit)?;
                    let head = gitea.pr_get(owner, repo, *number)?.head.sha;
                    if head.is_empty() {
                        // The pin consumes the head SHA: the server
                        // reports no head revision for this pull
                        // request, so the pin cannot be checked
                        // against a current head — refuse naming
                        // the missing revision, not a mismatch
                        // against an empty head.
                        return Err(GeectlError::new(
                            ErrorKind::ServerError,
                            format!(
                                "refusing to record the review on pull request {owner}/{repo}#{number}: the server reports no head revision for this pull request, so --commit {commit} cannot be checked against the current head"
                            ),
                        ));
                    }
                    if head != commit {
                        return Err(GeectlError::new(
                            ErrorKind::InvalidInput,
                            format!(
                                "refusing to record the review on pull request {owner}/{repo}#{number}: --commit {commit} is not the current head {head} — re-read the diff and approve the new head"
                            ),
                        ));
                    }
                }
                let review =
                    gitea.pr_review(owner, repo, *number, event, message, commit, dry_run)?;
                review
                    .map(|review| opinion_from_gitea_review(&review))
                    .transpose()
            }
        }
    }

    /// The review target for an OBS act: the caller's target when
    /// it names one, else the acting user from the OBS Basic
    /// credentials. No target and no username is a configuration
    /// error naming the missing credentials, not a review acted on
    /// as nobody: an API token carries no username.
    fn resolve_obs_target(
        &self,
        obs: &ObsClient,
        target: Option<&ReviewTarget>,
    ) -> Result<ReviewTarget, GeectlError> {
        if let Some(target) = target {
            return Ok(target.clone());
        }
        match obs.credentials().username() {
            Some(user) => ReviewTarget::new(Some(user), None, None, None),
            None => Err(GeectlError::new(
                ErrorKind::ConfigError,
                format!(
                    "cannot approve or request changes on a submit request without a review target or an OBS username — an API token carries no username (pass a target, or {OBS_BEARER_USERNAME_GUIDANCE})"
                ),
            )),
        }
    }
}

/// The options for the full merge ([`PullRequestClient::merge_with_forward`]):
/// the bare accept/merge plus the forward and the branch-home cleanup.
#[derive(Debug, Clone, Copy)]
pub struct MergeOptions<'a> {
    /// The message left with the accept on OBS and the merge commit
    /// message on Gitea.
    pub comment: Option<&'a str>,
    /// The Gitea merge style; refused on an OBS ref.
    pub method: Option<GiteaMergeMethod>,
    /// Accept past open reviews on OBS; refused on a Gitea ref.
    pub force: bool,
    /// Forward after the merge lands. The OBS arm always forwards;
    /// on Gitea this is the `--no-forward` switch, off when the
    /// caller passes it.
    pub forward: bool,
    /// The `.changes` entry for the forwarded request, overriding
    /// the default; `-m` / `--forward-message` on the CLI.
    pub forward_message: Option<&'a str>,
    /// Dep names the forward may allow to be missing from Factory
    /// (`--allow-missing-factory-dep` on the CLI): the forward
    /// files the same new-dep check as `request file`, so a false
    /// refusal there needs the same override.
    pub allow_missing_factory_deps: &'a [String],
    /// The base URL the OBS backend fetches the scmsync repo from,
    /// for the forward's package lookup (`--scmsync-base` on the
    /// CLI): the package the merge forwards may track the repo
    /// through that base instead of the clone URL's base. Gitea
    /// only; refused on an OBS ref.
    pub scmsync_base: Option<&'a str>,
}

/// The outcome of a pull-request act (merge, decline, withdraw,
/// reopen): the unified status after the act, plus a re-read
/// failure folded in instead of reported as the act failing. The
/// act already landed when the re-read runs, so a failed re-read
/// never fails the act: the caller learns the act landed and the
/// status could not be re-read. `None` status with no error is
/// the dry-run outcome: nothing changed, so there is nothing to
/// re-read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActOutcome {
    /// The unified status after the act, or `None` in dry-run
    /// and when the re-read failed.
    pub status: Option<PullRequestStatus>,
    /// The re-read failure, when the act landed but the status
    /// could not be re-read.
    pub reread_error: Option<String>,
}

/// The outcome of the full merge: the status after the merge, what
/// the forward did, and what the branch-home cleanup did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergeOutcome {
    /// The unified status after the merge, or `None` in dry-run.
    pub status: Option<PullRequestStatus>,
    /// The re-read failure, when the merge landed but the status
    /// could not be re-read: folded in, never the merge failing.
    pub reread_error: Option<String>,
    /// What the forward did.
    pub forward: MergeForwardOutcome,
    /// What the branch-home cleanup did.
    pub cleanup: MergeCleanupOutcome,
    /// The dry-run plan lines the cleanup recorded, in order. The
    /// cleanup runs with its own dry-run mode so its lines stay
    /// with the cleanup payload, like the accept-time cleanup's;
    /// empty live, and empty in dry-run when nothing was planned.
    pub cleanup_plan: Vec<String>,
}

/// What the merge-time forward did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MergeForwardOutcome {
    /// No forward was requested (`--no-forward` on Gitea).
    NotRequested,
    /// The forward was planned but not run (dry-run): nothing was
    /// filed. `preflight_skipped` is set on the Gitea arm when no
    /// OBS credentials were available to verify the forward
    /// against — the forward is planned unverified.
    Planned { preflight_skipped: bool },
    /// The OBS forward result: one outcome per submit action.
    Obs(ForwardResult),
    /// The Gitea forward result: the single forward action.
    Gitea(ForwardActionResult),
}

/// What the merge-time branch-home cleanup did. A cleanup that
/// cannot run at all is reported, never an error: the merge stands
/// regardless.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MergeCleanupOutcome {
    /// The cleanup did not run; the error says why.
    NotRun { error: String },
    /// The OBS cleanup: one outcome per distinct submit source.
    Obs(AcceptCleanup),
    /// The Gitea cleanup: the outcomes for the package synced from
    /// the merged pull request's head — empty when the head syncs
    /// no OBS package.
    Gitea {
        /// The merged pull request, by its handle.
        reference: String,
        /// One outcome for the resolved branch home, when one was.
        outcomes: Vec<AcceptCleanupOutcome>,
    },
}

/// The Gitea side of the forward: the merged pull request's base
/// repo and branch, the repo's clone URL and default branch, and
/// the forward description and `.changes` entry.
struct GiteaForwardInputs {
    base_owner: String,
    base_repo: String,
    base_branch: String,
    default_branch: String,
    repo_url: String,
    forward_line: ForwardLine,
    description: String,
    changes_entry: String,
}

/// The head side of a merged Gitea pull request: the fork repo and
/// branch, and the repo's clone URL and default branch.
struct GiteaMergeHeadInputs {
    owner: String,
    repo: String,
    branch: String,
    default_branch: String,
    repo_url: String,
}

/// The OBS packages synced from a Gitea repo and branch, verified:
/// search OBS packages by the scmsync repo URL, then verify each
/// hit against its own scmsync — the scmsync arm is a
/// case-insensitive `contains` search, so the repo URL can match
/// anywhere inside a longer stored value (a repo name inside
/// another, a URL embedded in a longer one), and only a hit
/// whose parsed scmsync names this repo and branch is the package.
/// A second search by package name discovers Factory packages,
/// whose meta carries no `<scmsync>` for the scmsync search to
/// see; a hit the scmsync search already found is verified once,
/// not twice. The scmsync read falls back to the package's
/// `_scmsync.obsinfo` when the meta carries none, so a Factory
/// package still verifies. The name arm searches by package name
/// alone, so its hits verify by owner/repo only — the same
/// owner/repo on another Gitea host would match and forward to
/// the wrong project, so the host must match the repo URL's host
/// too, case-insensitively: DNS names do not differ by case.
/// `scmsync_base` names a second accepted host: the base the OBS
/// backend fetches the repo from, when the backend reaches Gitea
/// by another name than the clone URL carries — a test instance
/// wires the Gitea container by name while the clone URL names
/// loopback, so a package tracked by the container URL is the
/// same repo on the same instance, not another host. A hit
/// with no branch named tracks the repo's default
/// branch; a hit whose fragment pins a commit still tracks the
/// branch its `trackingbranch` names, or the default branch when
/// no tracking branch is named. Every verified hit is returned,
/// in first-seen order: the caller decides what more than one
/// means, and the forward wrapper refuses to guess. A hit
/// whose scmsync does not parse is skipped, not an error: it
/// cannot be verified as this repo, and the substring match alone
/// does not prove it is. A hit whose `_scmsync.obsinfo` is present
/// but unusable is skipped the same way: it cannot be verified as
/// this repo either, and one malformed record must not abort the
/// forward for the other hits. Any other read error aborts the
/// forward.
/// The verified forward candidates: each package whose
/// scmsync names this repo and branch, with the normalized
/// subdir carried out of the same verified read — the match and
/// its path come from one metadata read, so a concurrent mapping
/// change cannot move the tree after the match.
fn resolve_forward_candidates(
    obs: &ObsClient,
    repo_url: &str,
    owner: &str,
    repo: &str,
    branch: &str,
    default_branch: &str,
    scmsync_base: Option<&str>,
) -> Result<Vec<(String, String, Option<String>)>, GeectlError> {
    // The expected host is parsed before any search: a repo URL
    // that does not parse as owner/repo fails fast, with no
    // wasted reads — and the authority check below then applies
    // to every candidate both arms find.
    let expected_authority = parse_scmsync_url(repo_url)?.authority;
    // The alternate form of the repo URL the OBS backend fetches
    // from: the base plus owner/repo. A non-bare base is refused
    // before any search: it would be string-concatenated into
    // the search term.
    let scmsync_base = scmsync_base.map(validate_scmsync_base).transpose()?;
    let alt_repo_url = scmsync_base
        .as_deref()
        .map(|base| format!("{base}/{owner}/{repo}"));
    let alt_authority = alt_repo_url
        .as_deref()
        .map(|url| parse_scmsync_url(url).map(|parsed| parsed.authority))
        .transpose()?;
    let mut candidates = obs.search_packages_by_scmsync(repo_url)?;
    // The alternate scmsync search finds a package tracked by
    // the backend-fetchable form, which the loopback form
    // cannot see; a hit either search already found is verified
    // once, not twice.
    if let Some(alt) = &alt_repo_url {
        for found in obs.search_packages_by_scmsync(alt)? {
            if !candidates
                .iter()
                .any(|hit| hit.project == found.project && hit.name == found.name)
            {
                candidates.push(found);
            }
        }
    }
    // The name arm discovers Factory packages, whose meta carries
    // no `<scmsync>` for the scmsync search to see; a hit the
    // scmsync search already found is verified once, not twice.
    for found in obs.search_packages_by_name(repo)? {
        if !candidates
            .iter()
            .any(|hit| hit.project == found.project && hit.name == found.name)
        {
            candidates.push(found);
        }
    }
    // The name arm searches by package name alone, so its hits
    // verify by owner/repo only — unlike the scmsync arm, whose
    // search term names the host. The same owner/repo on another
    // Gitea host (or a test instance) would match and forward to
    // the wrong project, so the host must match the PR's repo
    // host too, case-insensitively: DNS names do not differ by
    // case — or the scmsync base's host, which names the same
    // instance by the name the backend fetches it under.
    let mut matched: Vec<(String, String, Option<String>)> = Vec::new();
    for candidate in &candidates {
        let meta = obs.package_meta(&candidate.project, &candidate.name)?;
        let Some(scmsync) =
            obs.package_scmsync_for_forward(meta.scmsync, &candidate.project, &candidate.name)?
        else {
            continue;
        };
        let Ok(parsed) = parse_scmsync_url(&scmsync) else {
            continue;
        };
        // Gitea owner and repo names do not differ by case,
        // like the authority comparison below.
        if !parsed.owner.eq_ignore_ascii_case(owner) || !parsed.repo.eq_ignore_ascii_case(repo) {
            continue;
        }
        let authority_matches = parsed.authority.eq_ignore_ascii_case(&expected_authority)
            || alt_authority
                .as_deref()
                .is_some_and(|alt| parsed.authority.eq_ignore_ascii_case(alt));
        if !authority_matches {
            continue;
        }
        if !scmsync_branch_matches(&parsed, branch, default_branch) {
            continue;
        }
        // The subdir rides out of this verified match: the
        // same read that checked the repository and branch already
        // holds the scmsync URL, so no second metadata read runs
        // for it — a concurrent mapping change cannot select a
        // different tree after the match.
        let found = (
            candidate.project.clone(),
            candidate.name.clone(),
            scmsync_subdir(&scmsync),
        );
        if !matched.iter().any(|(project, package, _)| {
            project == &candidate.project && package == &candidate.name
        }) {
            matched.push(found);
        }
    }
    Ok(matched)
}

/// Resolve the OBS package synced from a Gitea repo and branch:
/// the verified hits of [`resolve_forward_candidates`], exactly
/// one of which is the package. No hit is `None` (nothing to
/// forward); more than one distinct package is an error — the
/// forward must not guess which one the merge targeted.
fn resolve_forward_package(
    obs: &ObsClient,
    repo_url: &str,
    owner: &str,
    repo: &str,
    branch: &str,
    default_branch: &str,
    scmsync_base: Option<&str>,
) -> Result<Option<(String, String)>, GeectlError> {
    let matched = resolve_forward_candidates(
        obs,
        repo_url,
        owner,
        repo,
        branch,
        default_branch,
        scmsync_base,
    )?;
    match matched.len() {
        0 => Ok(None),
        1 => Ok(matched
            .into_iter()
            .next()
            .map(|(project, package, _)| (project, package))),
        _ => Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!(
                "more than one OBS package is synced from {repo_url}#{branch}: {}; refusing to guess which one the merge targeted",
                matched
                    .iter()
                    .map(|(project, package, _)| format!("{project}/{package}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        )),
    }
}

/// Whether a parsed scmsync URL tracks `branch`: the fragment
/// wins — when it names a branch, only that branch matches, and
/// the tracking branch does not. When the fragment pins a commit
/// instead, it names no branch at all: the tracking branch
/// matches when one is named, else the repo's default branch —
/// the sync follows the default branch when no branch is named
/// anywhere, pinned or not. With neither a fragment nor a
/// tracking branch, the package tracks the repo's default branch.
/// The duality is [`ScmsyncRef`]: this match only applies the default-branch fallback.
fn scmsync_branch_matches(parsed: &ScmsyncUrl, branch: &str, default_branch: &str) -> bool {
    match scmsync_ref(parsed) {
        ScmsyncRef::Branch(fragment) => fragment == branch,
        ScmsyncRef::ShaPin { tracking } => tracking.as_deref().unwrap_or(default_branch) == branch,
        ScmsyncRef::Unnamed => branch == default_branch,
    }
}

/// Split a Gitea `full_name` into its owner and repo: exactly one
/// non-empty owner/repo pair. Anything else is malformed server
/// data — a merged pull request always names its base repo this
/// way — so it maps to `ServerError`, never `InvalidInput`: the
/// caller did not supply the name.
fn parse_gitea_full_name(
    full_name: &str,
    reference: &str,
) -> Result<(String, String), GeectlError> {
    let mut parts = full_name.split('/');
    match (parts.next(), parts.next(), parts.next()) {
        (Some(owner), Some(repo), None) if !owner.is_empty() && !repo.is_empty() => {
            Ok((owner.to_string(), repo.to_string()))
        }
        _ => Err(GeectlError::new(
            ErrorKind::ServerError,
            format!(
                "the merged pull request {reference} names a malformed base repository {full_name:?}: expected one owner/repo pair"
            ),
        )),
    }
}

/// A `--commit` pin must be a full commit SHA in lowercase: 40
/// hexadecimal characters on a SHA-1 repo, 64 on a SHA-256 one.
/// Server SHAs are lowercase and the head compare is
/// case-sensitive, so an uppercase value can never match a head;
/// it is refused as malformed instead of reported as a moved head.
fn validate_commit_sha(commit: &str) -> Result<(), GeectlError> {
    let hex = commit
        .chars()
        .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c));
    if hex && (commit.len() == 40 || commit.len() == 64) {
        return Ok(());
    }
    Err(GeectlError::new(
        ErrorKind::InvalidInput,
        format!(
            "--commit {commit} is not a full commit SHA: expected 40 or 64 lowercase hexadecimal characters"
        ),
    ))
}

/// A review target on a Gitea ref is refused: a Gitea review is
/// always acted on as the token owner, so a --user/--group/
/// --project/--package flag names a target the backend cannot
/// act as. The error names the flag.
fn refuse_gitea_target(target: Option<&ReviewTarget>) -> Result<(), GeectlError> {
    let Some(target) = target else {
        return Ok(());
    };
    if let Some(user) = &target.by_user {
        return Err(GeectlError::new(
            ErrorKind::UnsupportedFlagForBackend,
            format!(
                "--user {user} does not apply to a Gitea pull request: a Gitea review is acted on as the token owner"
            ),
        ));
    }
    if let Some(group) = &target.by_group {
        return Err(GeectlError::new(
            ErrorKind::UnsupportedFlagForBackend,
            format!(
                "--group {group} does not apply to a Gitea pull request: a Gitea review is acted on as the token owner"
            ),
        ));
    }
    if let Some(project) = &target.by_project {
        return Err(GeectlError::new(
            ErrorKind::UnsupportedFlagForBackend,
            format!(
                "--project {project} does not apply to a Gitea pull request: a Gitea review is acted on as the token owner"
            ),
        ));
    }
    if let Some(package) = &target.by_package {
        return Err(GeectlError::new(
            ErrorKind::UnsupportedFlagForBackend,
            format!(
                "--package {package} does not apply to a Gitea pull request: a Gitea review is acted on as the token owner"
            ),
        ));
    }
    Ok(())
}

/// One Gitea review as the unified opinion: a user review reads
/// as the reviewer login, a team review as @<team name> carrying
/// the team's numeric id — the address of the membership read
/// that proves the acting identity holds the ask.
fn opinion_from_gitea_review(review: &GiteaReview) -> Result<ReviewOpinion, GeectlError> {
    let reviewer = match (&review.user, &review.team) {
        (Some(user), _) => user.login.clone(),
        (None, Some(team)) => format!("@{}", team.name),
        (None, None) => String::new(),
    };
    Ok(ReviewOpinion {
        reviewer,
        team_id: review.team.as_ref().map(|team| team.id),
        group: None,
        event_id: review.id,
        commit_id: validated_review_commit_id(review.commit_id.as_deref())?,
        state: OpinionState::from_gitea(&review.state, review.dismissed)?,
        // Terminal control characters are stripped from the
        // review comment: reviewer text, rendered to the terminal.
        comment: strip_terminal_controls(review.body.as_deref().unwrap_or_default()),
        when: review.submitted_at.clone(),
    })
}

/// One pending team review request: the team's numeric id and
/// name. The id is the address of the membership read; the name
/// is the wire spelling the cancel call sends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingTeam {
    /// The team's numeric id.
    pub id: i64,
    /// The team's name, as the server spells it.
    pub name: String,
}

/// The pending review requests on a Gitea pull request: the users
/// and teams with a `REQUEST_REVIEW` entry, in server order. A
/// team carries its numeric id as well as its name, so the
/// membership read has an address.
fn pending_review_requests(reviews: &[GiteaReview]) -> (Vec<String>, Vec<PendingTeam>) {
    let mut users = Vec::new();
    let mut teams = Vec::new();
    for review in reviews {
        if review.state != "REQUEST_REVIEW" {
            continue;
        }
        if let Some(user) = &review.user {
            users.push(user.login.clone());
        }
        if let Some(team) = &review.team {
            teams.push(PendingTeam {
                id: team.id,
                name: team.name.clone(),
            });
        }
    }
    (users, teams)
}

/// Dedupe resolved names, preserving server order: a reviewer
/// named twice (`--reviewer bob --reviewer BOB`) resolves to one
/// entry, not two identical names in the DELETE body.
fn dedup_cancel_names(names: Vec<String>) -> Vec<String> {
    let mut seen: Vec<String> = Vec::new();
    names
        .into_iter()
        .filter(|name| {
            if seen.iter().any(|seen| seen.eq_ignore_ascii_case(name)) {
                false
            } else {
                seen.push(name.clone());
                true
            }
        })
        .collect()
}

/// Resolve a cancel against the pending set: `all` takes every
/// pending request minus `exclude`, a named list takes exactly
/// those reviewers. A name with `@` matches a team, a bare name
/// a user; matching ignores case, and the result carries the
/// server's spelling. A named reviewer with no pending request
/// is an invalid input naming the reviewer.
fn resolve_cancel(
    reviewers: &[String],
    all: bool,
    exclude: &[String],
    reviews: &[GiteaReview],
    owner: &str,
    repo: &str,
    number: u64,
) -> Result<(Vec<String>, Vec<String>), GeectlError> {
    let (pending_users, pending_teams) = pending_review_requests(reviews);
    let excluded = |name: &str, is_team: bool| {
        exclude.iter().any(|entry| {
            if is_team {
                entry
                    .strip_prefix('@')
                    .unwrap_or(entry)
                    .eq_ignore_ascii_case(name)
            } else {
                !entry.starts_with('@') && entry.eq_ignore_ascii_case(name)
            }
        })
    };
    if all {
        let users = pending_users
            .into_iter()
            .filter(|user| !excluded(user, false))
            .collect();
        let teams = pending_teams
            .into_iter()
            .filter(|team| !excluded(&team.name, true))
            .map(|team| team.name)
            .collect();
        return Ok((dedup_cancel_names(users), dedup_cancel_names(teams)));
    }
    let mut users = Vec::new();
    let mut teams = Vec::new();
    for reviewer in reviewers {
        match reviewer.strip_prefix('@') {
            Some(team) => match pending_teams
                .iter()
                .find(|pending| pending.name.eq_ignore_ascii_case(team))
            {
                Some(pending) => teams.push(pending.name.clone()),
                None => {
                    return Err(GeectlError::new(
                        ErrorKind::InvalidInput,
                        format!(
                            "{reviewer} has no pending review request on {owner}/{repo}#{number}"
                        ),
                    ));
                }
            },
            None => match pending_users
                .iter()
                .find(|pending| pending.eq_ignore_ascii_case(reviewer))
            {
                Some(pending) => users.push(pending.clone()),
                None => {
                    return Err(GeectlError::new(
                        ErrorKind::InvalidInput,
                        format!(
                            "{reviewer} has no pending review request on {owner}/{repo}#{number}"
                        ),
                    ));
                }
            },
        }
    }
    Ok((dedup_cancel_names(users), dedup_cancel_names(teams)))
}

/// The OBS states a unified-state filter reads as: `Open` reads
/// `new`/`review`, `Merged` reads `accepted`, `Closed` reads
/// `declined` (a closed PR reads as declined on OBS, which has no
/// `closed` state of its own), the rest read as themselves.
/// `None` is the search default — new/review/declined — so an
/// empty filter leaves the search unset. A closed filter never
/// reaches this mapping through search: `PullRequestSearch::validate`
/// rejects it when the OBS arm is in scope, so the search never
/// returns declined items for a closed query.
fn obs_states_for(states: &[PullRequestStatus]) -> Option<Vec<RequestState>> {
    if states.is_empty() {
        return None;
    }
    let mut mapped: Vec<RequestState> = Vec::new();
    for state in states {
        let obs: &[RequestState] = match state {
            PullRequestStatus::Open => &[RequestState::New, RequestState::Review],
            PullRequestStatus::Merged => &[RequestState::Accepted],
            PullRequestStatus::Declined => &[RequestState::Declined],
            PullRequestStatus::Withdrawn => &[RequestState::Revoked],
            PullRequestStatus::Closed => &[RequestState::Declined],
            PullRequestStatus::Superseded => &[RequestState::Superseded],
            PullRequestStatus::Deleted => &[RequestState::Deleted],
        };
        for state in obs {
            if !mapped.contains(state) {
                mapped.push(*state);
            }
        }
    }
    Some(mapped)
}

/// The wire state a unified-state filter queries the Gitea arm
/// with: `Open` alone queries `open`, non-open states alone
/// query `closed`, a mix queries `all` and filters client-side.
/// An empty filter queries `open`, the Gitea arm's default.
fn gitea_state_for(states: &[PullRequestStatus]) -> GiteaPullRequestState {
    if states.is_empty() {
        return GiteaPullRequestState::Open;
    }
    let want_open = states.contains(&PullRequestStatus::Open);
    let want_closed = states.iter().any(|state| *state != PullRequestStatus::Open);
    match (want_open, want_closed) {
        (true, false) => GiteaPullRequestState::Open,
        (false, true) => GiteaPullRequestState::Closed,
        _ => GiteaPullRequestState::All,
    }
}

/// Whether a Gitea summary matches the search's exact states,
/// creator, target set, and repo. The target set compares the
/// reference's owner/repo, never the target endpoint: the
/// pre-read-back issue summary carries no endpoints, so an
/// endpoint compare would drop every item before its read.
/// Gitea folds login/repo case, so the compare folds it too.
/// The OBS arm needs no such filter: it filters server-side.
fn matches_query(summary: &PullRequestSummary, query: &PullRequestSearch) -> bool {
    if !query.states.is_empty() && !query.states.contains(&summary.status) {
        return false;
    }
    if let Some(creator) = &query.creator
        && !summary.author.eq_ignore_ascii_case(creator)
    {
        return false;
    }
    if !query.targets.is_empty() {
        let in_targets = match &summary.reference {
            PullRequestRef::Gitea { owner, repo, .. } => {
                query.targets.iter().any(|(first, second)| {
                    owner.eq_ignore_ascii_case(first) && repo.eq_ignore_ascii_case(second)
                })
            }
            _ => false,
        };
        if !in_targets {
            return false;
        }
    }
    if let Some((owner, repo)) = &query.repo {
        let in_repo = match &summary.reference {
            PullRequestRef::Gitea {
                owner: summary_owner,
                repo: summary_repo,
                ..
            } => {
                summary_owner.eq_ignore_ascii_case(owner) && summary_repo.eq_ignore_ascii_case(repo)
            }
            _ => false,
        };
        if !in_repo {
            return false;
        }
    }
    true
}

/// The build-link comment body: the package page link first,
/// then one line per configured instance carrying that
/// instance's summary for `package` — the
/// repository/architecture cells with a status for the package,
/// `repository/arch: code`, or `no results for <package>` when
/// no cell carries one, or the read failure when the instance
/// could not be read. A cell marked dirty carries ` (dirty)` on
/// its code: its state may already be stale.
pub fn build_comment_body(
    project: &str,
    package: &str,
    link: &str,
    outcomes: &[InstanceBuildResults],
) -> String {
    let mut lines = vec![
        format!("Build results for {project}/{package}: {link}"),
        String::new(),
    ];
    for outcome in outcomes {
        let summary = match &outcome.outcome {
            Ok(results) => {
                let mut cells = Vec::new();
                for cell in &results.results {
                    for status in &cell.statuses {
                        if status.package == package {
                            let dirty = if cell.dirty { " (dirty)" } else { "" };
                            cells.push(format!(
                                "{}/{}: {}{dirty}",
                                cell.repository, cell.arch, status.code
                            ));
                        }
                    }
                }
                if cells.is_empty() {
                    format!("no results for {package}")
                } else {
                    cells.join(", ")
                }
            }
            Err(err) => format!("error: {err}"),
        };
        lines.push(format!(
            "instance: {} ({}): {summary}",
            outcome.alias, outcome.api_url
        ));
    }
    lines.join("\n")
}

// ---------- Filing targets ----------
// The filing-target builders behind `submit_from_checkout`:
// the OBS target and the Gitea target in two phases, from the
// backend-neutral filing and the checkout.

/// The OBS filing target from the filing: the foreign
/// (Gitea) flags are refused, the required flags are named, the
/// CVEs are parsed. The source is the checkout itself.
pub(crate) fn obs_submit_target(
    wc: &WorkingCopy,
    filing: &SubmitFiling,
) -> Result<SubmitTarget, GeectlError> {
    refuse_gitea_flags(filing)?;
    let target_project = filing.target_project.as_deref().ok_or_else(|| {
        GeectlError::new(
            ErrorKind::InvalidInput,
            "--target-project is required to file an OBS submit request",
        )
    })?;
    // The submission text has two spellings: the OBS
    // `--description`, or the shared `--title`/`--body` pair,
    // which composes it (the title as the headline, the body
    // after a blank line). One spelling, not both; a body
    // without a title is not a spelling at all.
    if filing.description.is_some() && (filing.title.is_some() || filing.body.is_some()) {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            "pass --description or --title/--body, not both: they are two spellings of the submission text",
        ));
    }
    let description = match filing.description.as_deref() {
        Some(description) => description.to_string(),
        None => {
            let title = filing.title.as_deref().ok_or_else(|| {
                GeectlError::new(
                    ErrorKind::InvalidInput,
                    "--description or --title is required to file an OBS submit request",
                )
            })?;
            if title.trim().is_empty() {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    "--title must not be blank: a whitespace-only title files a blank headline",
                ));
            }
            match filing.body.as_deref() {
                Some(body) => format!("{title}\n\n{body}"),
                None => title.to_string(),
            }
        }
    };
    let changes_entry = filing.changes_entry.as_deref().ok_or_else(|| {
        GeectlError::new(
            ErrorKind::InvalidInput,
            "--changes-entry is required to file an OBS submit request",
        )
    })?;
    let mut cves = Vec::new();
    for value in &filing.cve {
        cves.push(CveId::parse(value)?);
    }
    let mut payload = SrPayload::new(
        &wc.project,
        &wc.package,
        target_project,
        filing.target_package.as_deref().unwrap_or(&wc.package),
        &description,
        changes_entry,
        &cves,
    )?;
    if filing.without_cleanup {
        payload = payload.without_cleanup();
    }
    if let Some(source_rev) = &filing.source_rev {
        payload = payload.with_source_rev(source_rev)?;
    }
    Ok(SubmitTarget::Obs(payload))
}

/// The submit flag-ownership table, one row per flag:
/// (flag, the backend it belongs to, what applies instead when
/// the flag is refused on the other backend). One table per
/// filing kind, read by [`refuse_other_arm_flags`], so a flag
/// added to one filing and not the other is a visible gap, not
/// a silent acceptance. The checkout filing
/// (`pull-request submit`) and the maintenance filing
/// (`maintenance submit`) spell different flag sets, and
/// `--title`/`--body` are shared on a checkout filing — they
/// spell the OBS submission text too — but Gitea-only on a
/// maintenance filing, so the tables differ there.
const CHECKOUT_FLAG_OWNERSHIP: &[(&str, PullRequestBackend, &str)] = &[
    (
        "--repo",
        PullRequestBackend::Gitea,
        "an OBS submit request targets a project, not a Gitea repo",
    ),
    (
        "--head",
        PullRequestBackend::Gitea,
        "the request files the checkout as it stands",
    ),
    (
        "--base",
        PullRequestBackend::Gitea,
        "the target is --target-project",
    ),
    (
        "--draft",
        PullRequestBackend::Gitea,
        "OBS has no draft requests",
    ),
    (
        "--target-project",
        PullRequestBackend::Obs,
        "the pull request goes to --repo",
    ),
    (
        "--target-package",
        PullRequestBackend::Obs,
        "the pull request files the whole branch",
    ),
    (
        "--description",
        PullRequestBackend::Obs,
        "the pull request takes --title and --body",
    ),
    ("--changes-entry", PullRequestBackend::Obs, "OBS-only"),
    ("--cve", PullRequestBackend::Obs, "OBS-only"),
    ("--without-cleanup", PullRequestBackend::Obs, "OBS-only"),
    (
        "--allow-missing-factory-dep",
        PullRequestBackend::Obs,
        "OBS-only",
    ),
    ("--source-rev", PullRequestBackend::Obs, "OBS-only"),
    (
        "--expected-head-sha",
        PullRequestBackend::Gitea,
        "Gitea-only",
    ),
];

const MAINTENANCE_FLAG_OWNERSHIP: &[(&str, PullRequestBackend, &str)] = &[
    (
        "--repo",
        PullRequestBackend::Gitea,
        "it belongs to a Gitea pull request",
    ),
    (
        "--head",
        PullRequestBackend::Gitea,
        "it belongs to a Gitea pull request",
    ),
    (
        "--base",
        PullRequestBackend::Gitea,
        "it belongs to a Gitea pull request",
    ),
    (
        "--title",
        PullRequestBackend::Gitea,
        "it belongs to a Gitea pull request",
    ),
    (
        "--body",
        PullRequestBackend::Gitea,
        "it belongs to a Gitea pull request",
    ),
    (
        "--draft",
        PullRequestBackend::Gitea,
        "it belongs to a Gitea pull request",
    ),
    (
        "--source-project",
        PullRequestBackend::Obs,
        "it belongs to an OBS maintenance incident",
    ),
    (
        "--source-package",
        PullRequestBackend::Obs,
        "it belongs to an OBS maintenance incident",
    ),
    (
        "--target-project",
        PullRequestBackend::Obs,
        "it belongs to an OBS maintenance incident",
    ),
    (
        "--release-project",
        PullRequestBackend::Obs,
        "it belongs to an OBS maintenance incident",
    ),
    (
        "--description",
        PullRequestBackend::Obs,
        "it belongs to an OBS maintenance incident",
    ),
    (
        "--with-cleanup",
        PullRequestBackend::Obs,
        "it belongs to an OBS maintenance incident",
    ),
    (
        "--source-rev",
        PullRequestBackend::Obs,
        "it belongs to an OBS maintenance incident",
    ),
    (
        "--expected-head-sha",
        PullRequestBackend::Gitea,
        "it belongs to a Gitea pull request",
    ),
];

/// Which filing the flag-ownership table is read for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SubmitKind {
    /// A checkout filing (`pull-request submit`).
    Checkout,
    /// A maintenance filing (`maintenance submit`).
    Maintenance,
}

/// A filing's set submit flags, in the order the refusal names
/// them: the first set flag belonging to the other backend is
/// the one refused. The ownership lives once in the
/// flag-ownership table; each filing lists only which of its
/// flags are set.
pub(crate) trait SubmitFlags {
    fn set_flags(&self) -> Vec<&'static str>;
}

/// Refuse the first set flag that belongs to the other backend,
/// in flag order, as [`ErrorKind::UnsupportedFlagForBackend`]:
/// the flag belongs to the other backend, so the caller drops
/// it or scopes the call to that backend — not a malformed
/// value, which stays [`ErrorKind::InvalidInput`]. One refusal
/// for both filing paths: the table and the message shape live
/// here once.
pub(crate) fn refuse_other_arm_flags(
    kind: SubmitKind,
    set: &[&str],
    backend: PullRequestBackend,
    context: &str,
) -> Result<(), GeectlError> {
    let table = match kind {
        SubmitKind::Checkout => CHECKOUT_FLAG_OWNERSHIP,
        SubmitKind::Maintenance => MAINTENANCE_FLAG_OWNERSHIP,
    };
    for flag in set {
        let Some((_, owner, instead)) = table.iter().find(|(name, _, _)| name == flag) else {
            continue;
        };
        if *owner != backend {
            return Err(GeectlError::new(
                ErrorKind::UnsupportedFlagForBackend,
                format!("{flag} does not apply to {context}: {instead}"),
            ));
        }
    }
    Ok(())
}

/// Refuse the Gitea arm's flags on an OBS-native checkout: each
/// names what applies instead, so the agent sees the OBS spelling.
/// The table and the refusal live once in
/// [`refuse_other_arm_flags`]; this names only the direction.
fn refuse_gitea_flags(filing: &SubmitFiling) -> Result<(), GeectlError> {
    refuse_other_arm_flags(
        SubmitKind::Checkout,
        &filing.set_flags(),
        PullRequestBackend::Obs,
        "an OBS-native checkout",
    )
}

/// The parts of a Gitea filing target the checkout already
/// knows, before any API read: the target repo when the flags name
/// it (else the origin, for the parent resolution), the head, the
/// base when the flags or the checkout name it (else the target's
/// default branch), and the fork remote when the checkout has one.
/// Built after the token resolves, before any API read, so an
/// invalid flag fails as InvalidInput once credentials resolve.
#[derive(Debug)]
pub(crate) struct GitSubmitParts {
    /// The target repo when `--repo` names it; None when it must
    /// default to the origin's parent.
    pub(crate) repo: Option<(String, String)>,
    /// The origin repo, when it was read: always, for the head
    /// qualification in phase two — a bare head names a branch on
    /// the fork, and only the origin says which fork that is,
    /// except when the origin is the target repo itself, where
    /// the `fork` remote says so. None
    /// when `--repo` was explicit and the checkout carries no
    /// readable origin; the target verification re-reads the origin
    /// before anything files, so an unreadable origin is refused
    /// there, not silently filed bare.
    pub(crate) origin: Option<(String, String)>,
    /// The fork repo, when the checkout has a `fork` remote: the
    /// head lives on it when the origin is the target repo itself
    /// — a bare head names a branch on the fork, and only the fork
    /// says which fork that is. None when the checkout carries no
    /// `fork` remote; the target verification re-reads the fork
    /// before anything files, so an unreadable fork is refused
    /// there, not silently filed bare.
    pub(crate) fork: Option<(String, String)>,
    /// The branch the change comes from.
    pub(crate) head: String,
    /// The target branch when the flags or the checkout's scmsync
    /// branch name it; None when it must default to the target
    /// repo's default branch.
    pub(crate) base: Option<String>,
    /// The pull request title.
    pub(crate) title: String,
    /// The pull request body.
    pub(crate) body: Option<String>,
    /// Open the pull request as a draft.
    pub(crate) draft: bool,
    /// The checked head commit this filing pins, when named.
    pub(crate) expected_head_sha: Option<String>,
}

/// The Gitea filing target from the filing, phase one: the
/// foreign (OBS) flags are refused, the required flags are named,
/// and what the checkout already knows is resolved — the repo from
/// `--repo` or the origin remote, the head from `--head` or the
/// current branch, the base from `--base` or the checkout's
/// scmsync branch, and the fork from the checkout's `fork` remote
/// when it has one. The origin is read whether or not `--repo`
/// names the target: the default path resolves the parent from
/// it, and the explicit path qualifies the head with it (phase
/// two). A `factory` base on an explicit `pool` target is
/// refused here; other targets resolve in phase two. A bare `--head`
/// is refused here too when there is no working copy to qualify it
/// from.
pub(crate) fn git_submit_parts(
    wc: Option<&WorkingCopy>,
    filing: &SubmitFiling,
    instance_url: &str,
) -> Result<GitSubmitParts, GeectlError> {
    refuse_obs_flags(filing)?;
    // The pin validates and normalizes in phase one, before any
    // API read: a malformed SHA reports InvalidInput here, never
    // masked by a phase-two repository lookup failure.
    let expected_head_sha = match &filing.expected_head_sha {
        Some(expected) => Some(validate_head_sha(expected)?),
        None => None,
    };
    // The origin is read in both paths: the default path needs it
    // to resolve the parent, and the explicit path needs it to
    // qualify the head (phase two) — a bare head lives on the
    // fork, and only the origin names the fork. With an explicit
    // `--repo` the origin is best-effort: a checkout without a
    // readable origin still reaches the named target, and the
    // target verification re-reads the origin before anything
    // files, so an unreadable origin is refused there. Without a
    // working copy there is no origin to read: the flags name
    // everything, and the flags path verifies the head's fork
    // before anything files.
    let (repo, origin) = match &filing.repo {
        Some(repo) => (
            Some(parse_gitea_repo(repo)?),
            wc.and_then(|wc| origin_repo(wc, instance_url).ok()),
        ),
        None => {
            let wc = wc.ok_or_else(|| {
                GeectlError::new(
                    ErrorKind::InvalidInput,
                    "--repo is required to open a Gitea pull request without a working copy: pass --repo, --head and --base",
                )
            })?;
            let origin = origin_repo(wc, instance_url)?;
            (None, Some(origin))
        }
    };
    // The fork remote is read best-effort, like the origin under
    // an explicit `--repo`: it only matters when the origin is the
    // target repo itself — a pool checkout files its head from the
    // fork — and the target verification re-reads it before
    // anything files, so an unreadable fork is refused there.
    // Without a working copy there is no fork remote to read.
    let fork = wc.and_then(|wc| crate::working_copy::fork_repo(wc, instance_url).ok());
    let head = match &filing.head {
        Some(head) => head.clone(),
        None => match wc {
            Some(wc) => current_branch(wc)?,
            None => {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    "--head is required to open a Gitea pull request without a working copy: pass --repo, --head and --base",
                ));
            }
        },
    };
    // Without a working copy a bare head names nothing: the flags
    // path refuses it here, after the token resolves, so a live
    // filing with a bare head and no token reports the missing
    // token. With a working copy a bare head is the
    // current branch, qualified by the checkout — but an explicit
    // qualified head is checked the same way, so a malformed one
    // reports the shape before any network read instead of failing
    // later in phase two with the generic branch-name error.
    if wc.is_none() || head.contains(':') {
        split_flags_head(&head)?;
    }
    // Without a working copy there is no scmsync branch to
    // default from, and the target-default-branch default in phase
    // two is a network read, not pure validation — so the flags
    // path requires --base up front, like it requires --repo and
    // --head. With a working copy the scmsync branch still
    // defaults it, as before.
    let base = match &filing.base {
        Some(base) => Some(base.clone()),
        None => match wc {
            Some(wc) => wc.scmsync_branch.clone(),
            None => {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    "--base is required to open a Gitea pull request without a working copy: pass --repo, --head and --base",
                ));
            }
        },
    };
    if let (Some((owner, _)), Some(base)) = (&repo, &base) {
        refuse_factory_base(owner, base)?;
    }
    let title = filing.title.as_deref().ok_or_else(|| {
        GeectlError::new(
            ErrorKind::InvalidInput,
            "--title is required to open a Gitea pull request",
        )
    })?;
    // The flags path validates the head label and the base branch
    // here, after the CLI token resolves: `PrCreateOptions::new`
    // runs the same checks in phase two, after the token gate — a
    // malformed head or base with no token configured reports the
    // missing token, by design. With a
    // working copy the head may be bare (qualified in phase two) and
    // the base may come from the checkout, so this runs flags-only.
    // The check is the same one phase two runs, so it refuses
    // nothing phase two would accept — only earlier. The base is
    // Some here by construction (the missing --base refusal above
    // fires first); the if-let keeps it that way without an unwrap.
    if wc.is_none()
        && let Some(base) = &base
    {
        let _ = PrCreateOptions::new(&head, base, title)?;
    }
    Ok(GitSubmitParts {
        repo,
        origin,
        fork,
        head,
        base,
        title: title.to_string(),
        body: filing.body.clone(),
        draft: filing.draft,
        expected_head_sha,
    })
}

/// Refuse a pull request onto a `pool` repo's `factory` branch:
/// the Factory leg is an OBS submit request, never a Gitea PR.
/// Other owners may use `factory` as their devel branch. Owner
/// and branch matches are case-insensitive.
fn refuse_factory_base(owner: &str, base: &str) -> Result<(), GeectlError> {
    if owner.eq_ignore_ascii_case("pool") && base.eq_ignore_ascii_case("factory") {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            "the factory branch does not take pull requests: target the devel branch with --base instead, and file the Factory leg as an OBS submit request (`pull-request submit` or `request file`)",
        ));
    }
    Ok(())
}

/// Qualify a bare head with the fork owner: Gitea resolves a bare
/// head against the base repo, so a bare branch that also exists
/// on the target would file from the target's branch, and one
/// that does not fails head-not-found. A head the caller already
/// qualified (`owner:branch`) passes through untouched.
fn qualify_head(head: &str, owner: &str) -> String {
    if head.contains(':') {
        head.to_string()
    } else {
        format!("{owner}:{head}")
    }
}

/// Split an `owner:branch` head, refusing a bare `--head` with
/// no working copy to resolve it from, and refusing a malformed
/// one: exactly one `:`, non-empty owner and branch. A bare head
/// needs a working copy to qualify the fork owner, so the
/// flags-only path names `owner:branch` up front; a malformed head
/// reports the shape instead of reaching the fork/branch
/// verification, which would 404 on it. The flags path refuses it
/// in `git_submit_parts` too, after the token resolves — a live
/// filing with a bare or malformed head and no token reports the
/// missing token.
pub(crate) fn split_flags_head(head: &str) -> Result<(&str, &str), GeectlError> {
    let (owner, branch) = head.split_once(':').ok_or_else(|| {
        GeectlError::new(
            ErrorKind::InvalidInput,
            "a bare --head needs a working copy to resolve the fork owner: pass --head as owner:branch",
        )
    })?;
    if owner.is_empty() || branch.is_empty() || branch.contains(':') {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!(
                "invalid --head {head:?}: expected owner:branch (exactly one ':', non-empty owner and branch)"
            ),
        ));
    }
    Ok((owner, branch))
}

/// The Gitea filing target from the filing, phase two: the
/// repo defaults to the origin's parent (resolved via `repo_get`
/// on the origin) and the base to the target repo's default branch
/// (via `repo_get`, only when the checkout carries no scmsync
/// branch). The head is qualified with the origin owner
/// (`owner:branch`) whenever the target is not the origin repo;
/// when the origin is the target repo itself, the head qualifies
/// with the checkout's `fork` remote owner instead (bare when
/// there is no fork remote): Gitea resolves a bare head against
/// the base repo, so a bare
/// branch that also exists on the target would file from the
/// target's branch — or fail head-not-found when it does not. A
/// parentless origin is not a fork and names no target; a
/// `factory` base is refused only for a `pool` target.
pub(crate) fn resolve_git_submit_target(
    parts: GitSubmitParts,
    gitea: &GiteaClient,
) -> Result<SubmitTarget, GeectlError> {
    // Destructured up front: the target resolution moves `repo`,
    // `origin` and `base` out of the parts in turn, and the head
    // qualification below still needs the origin and the head.
    let GitSubmitParts {
        repo,
        origin,
        fork,
        head,
        base,
        title,
        body,
        draft,
        expected_head_sha,
    } = parts;
    let (owner, repo) = match repo {
        Some(repo) => repo,
        None => {
            // Unreachable by construction — `git_submit_parts`
            // sets exactly one of `repo`/`origin` — but kept as a
            // defensive error rather than an unwrap: a parts value
            // built any other way must not panic here.
            let (origin_owner, origin_repo) = origin.as_ref().ok_or_else(|| {
                GeectlError::new(
                    ErrorKind::InternalError,
                    "the submit target has no repo and no origin to resolve it from",
                )
            })?;
            let origin = gitea.repo_get(origin_owner, origin_repo)?;
            let parent = origin.parent.as_ref().ok_or_else(|| {
                GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!(
                        "the checkout's origin {origin_owner}/{origin_repo} is not a fork on this instance: pass --repo to name the repo the pull request goes to"
                    ),
                )
            })?;
            (parent.owner.login.clone(), parent.name.clone())
        }
    };
    let base = match base {
        Some(base) => base,
        None => gitea.repo_get(&owner, &repo)?.default_branch,
    };
    refuse_factory_base(&owner, &base)?;
    // The head lives on the fork: qualify it with the origin
    // owner whenever the target is not the origin repo. When the
    // origin is the target repo itself, the head lives on the
    // checkout's `fork` remote instead, so it qualifies with the
    // fork owner; without a fork remote there is no owner to
    // qualify with and the head stays bare. Without a readable
    // origin there is no fork owner to qualify with either. The
    // target verification re-reads the origin and the fork before
    // anything files, so a bare head in those cases never files
    // unqualified.
    let head = match &origin {
        Some((origin_owner, origin_repo))
            if !(origin_owner.eq_ignore_ascii_case(&owner)
                && origin_repo.eq_ignore_ascii_case(&repo)) =>
        {
            qualify_head(&head, origin_owner)
        }
        Some(_) => match &fork {
            Some((fork_owner, _)) => qualify_head(&head, fork_owner),
            None => head,
        },
        None => head,
    };
    let mut options = PrCreateOptions::new(&head, &base, &title)?;
    options.body = body;
    options.draft = draft;
    if let Some(expected) = &expected_head_sha {
        options = options.with_expected_head_sha(expected)?;
    }
    Ok(SubmitTarget::Gitea {
        owner,
        repo,
        options,
    })
}

/// Refuse the OBS arm's flags on a git-backed checkout: each names
/// what applies instead, so the agent sees the Gitea spelling.
fn refuse_obs_flags(filing: &SubmitFiling) -> Result<(), GeectlError> {
    refuse_other_arm_flags(
        SubmitKind::Checkout,
        &filing.set_flags(),
        PullRequestBackend::Gitea,
        "a git-backed checkout",
    )
}

/// The missing-OBS-arm error: the read needs OBS credentials.
fn missing_obs_arm() -> GeectlError {
    GeectlError::new(
        ErrorKind::MissingCredentials,
        format!("cannot read an OBS pull request without OBS credentials {OBS_CREDENTIALS_HINT}"),
    )
}

/// The missing-Gitea-arm error: the read needs a Gitea token.
fn missing_gitea_arm() -> GeectlError {
    GeectlError::new(
        ErrorKind::MissingCredentials,
        "cannot read a Gitea pull request without a Gitea token (GEECTL_GITEA_TOKEN or GEECTL_GITEA_TOKEN_FILE)",
    )
}

/// Verify a flags-only Gitea filing before anything files: the
/// head's fork is a fork of the target, the head branch exists on
/// the fork, and the base exists on the target. The head names the
/// fork (`owner:branch` files from `owner/<repo>`), so the fork
/// check reads the fork the head names instead of the checkout's
/// origin or `fork` remote — a head from a repo that is not a fork
/// of the target, or from the target itself, is refused with the
/// fork-first remedy, like the checkout path refuses a non-fork
/// origin. A fork renamed after forking no longer lives under the
/// derived name, and `owner:branch` carries no repo name — so a 404
/// on the derived name, a redirect from it (Gitea 301s a renamed
/// repo to its new name), or a same-named repo that is not a fork
/// of the target lists the head owner's repos for a fork of the
/// target, and the fork is read under its actual name; only when
/// the owner holds no fork of the target is the filing refused with
/// the fork-first remedy. A head owner equal to the target owner
/// names the target itself and never resolves a same-owner fork. The head check mirrors the checkout path's refusal of
/// an unpushed head: a head branch the fork does not carry is
/// refused naming it, so a typo'd or unpushed head fails before
/// the POST create. The base check mirrors the checkout path's: a
/// base the target does not carry is refused naming it. A 404 is
/// definitive: every client is authenticated, so the read sees
/// private repos too.
fn verify_flags_submit_target(
    gitea: &GiteaClient,
    owner: &str,
    repo: &str,
    head_owner: &str,
    head_branch: &str,
    base: &str,
) -> Result<(), GeectlError> {
    let expected = format!("{owner}/{repo}");
    // The head repo under the derived name — or, when the fork was
    // renamed after forking, under its actual name: owner:branch
    // carries no repo name, so a 404 on the derived name lists the
    // head owner's repos for a fork of the target instead of
    // refusing outright. A redirect means the same thing — Gitea
    // 301s a renamed repo to its new name, and the client refuses
    // redirects as errors — and a same-named repo that is not a
    // fork of the target shadows the renamed fork, so both list
    // too. Only when the owner holds no fork of the target is the
    // filing refused with the fork-first remedy.
    let fork = match gitea.repo_get(head_owner, repo) {
        Ok(fork)
            if fork
                .parent
                .as_ref()
                .is_some_and(|parent| parent.full_name.eq_ignore_ascii_case(&expected)) =>
        {
            fork
        }
        // The derived name exists but is not a fork of the
        // target: it shadows a renamed fork, so resolve by
        // parent like the missing case; only when no fork of the
        // target exists does the parent refusal below name the
        // shadow. When the head owner is the target owner the
        // derived repo is the target itself, refused fork-first
        // below — a same-owner renamed fork never resolves in
        // its place.
        Ok(shadow) if head_owner.eq_ignore_ascii_case(owner) => shadow,
        Ok(shadow) => match gitea.renamed_fork_of(head_owner, &expected)? {
            Some(fork) => fork,
            None => shadow,
        },
        Err(err) if err.kind() == ErrorKind::NotFound || err.kind() == ErrorKind::Redirect => {
            match gitea.renamed_fork_of(head_owner, &expected)? {
                Some(fork) => fork,
                None => {
                    return Err(GeectlError::new(
                        ErrorKind::InvalidInput,
                        format!(
                            "the head repo {head_owner}/{repo} does not exist on this instance: fork {expected} first, then submit from the fork"
                        ),
                    ));
                }
            }
        }
        Err(err) => return Err(err),
    };
    // The fork's actual name: the derived name when the fork kept
    // it, the renamed name when it did not. The branch checks and
    // the error messages below name the fork as it exists, never
    // the derived name.
    let fork_name = fork.name.clone();
    let parent = fork.parent.as_ref().ok_or_else(|| {
        GeectlError::new(
            ErrorKind::InvalidInput,
            format!(
                "the head repo {head_owner}/{fork_name} is not a fork on this instance: it has no parent to file into — push the head to a fork of {expected} first"
            ),
        )
    })?;
    if !parent.full_name.eq_ignore_ascii_case(&expected) {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!(
                "refusing to file into {expected}: it is not the parent of the head repo {head_owner}/{fork_name} — a pull request goes to the parent repo, never the fork"
            ),
        ));
    }
    match gitea.branch_get(head_owner, &fork_name, head_branch) {
        Ok(_) => {}
        Err(err) if err.kind() == ErrorKind::NotFound => {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!(
                    "the head branch {head_branch} does not exist on {head_owner}/{fork_name}: push the head to the fork first"
                ),
            ));
        }
        Err(err) => return Err(err),
    }
    match gitea.branch_get(owner, repo, base) {
        Ok(_) => Ok(()),
        Err(err) if err.kind() == ErrorKind::NotFound => Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!(
                "the base branch {base} does not exist on {expected}: pass --base with a branch that exists on the target"
            ),
        )),
        Err(err) => Err(err),
    }
}

/// Verify the base of a Gitea maintenance submission before
/// filing: the base must be a branch the target repo carries — a
/// maintenance pull request targets a maintained branch, and a
/// bare create to any `--base` would file against a branch that
/// does not exist. A missing base is `InvalidInput`: the remedy
/// is a `--base` the target actually carries. A 404 is definitive:
/// every client is authenticated, so the read sees private repos too.
fn verify_maintenance_base(
    gitea: &GiteaClient,
    owner: &str,
    repo: &str,
    base: &str,
) -> Result<(), GeectlError> {
    match gitea.branch_get(owner, repo, base) {
        Ok(_) => Ok(()),
        Err(err) if err.kind() == ErrorKind::NotFound => Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!(
                "the base branch {base} does not exist on {owner}/{repo}: pass --base with a branch that exists on the target"
            ),
        )),
        Err(err) => Err(err),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::Credentials;
    use crate::http::{HttpClient, Timeout, UreqClient};
    use crate::obs::request::CleanupStep;
    use crate::obs::test_support::{FakeHttp, basic_credentials, with_filing_spec_versions};
    use crate::obs::{BuildResult, BuildResults, PackageBuildStatus};

    fn endpoint(repository: &str) -> PullRequestEndpoint {
        PullRequestEndpoint {
            repository: repository.to_string(),
            branch: None,
            commit: None,
        }
    }

    #[test]
    fn package_repo_scmsync_gone_meta_is_an_error_not_no_scmsync() {
        // A 410 package or project meta is gone for good, not "no
        // scmsync": reading it as not-git-backed would silently
        // skip the pull requests on its repo.
        let http = FakeHttp::new().with_get_error_status(
            "https://api.opensuse.org/source/devel:languages:python/foo/_meta",
            ErrorKind::NotFound,
            410,
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = package_repo_scmsync(&obs, "devel:languages:python", "foo")
            .err()
            .expect("gone meta must error");
        assert_eq!(err.status(), Some(410));

        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/_meta",
                "<package name=\"foo\" project=\"devel:languages:python\"><title>t</title><description>d</description></package>",
            )
            .with_get_error_status(
                "https://api.opensuse.org/source/devel:languages:python/_meta",
                ErrorKind::NotFound,
                410,
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = package_repo_scmsync(&obs, "devel:languages:python", "foo")
            .err()
            .expect("gone meta must error");
        assert_eq!(err.status(), Some(410));
    }

    #[test]
    fn handle_obs_round_trips() {
        let parsed: PullRequestRef = "obs:1398977".parse().unwrap();
        assert_eq!(parsed, PullRequestRef::Obs(1398977));
        assert_eq!(parsed.to_string(), "obs:1398977");
    }

    #[test]
    fn handle_gitea_round_trips() {
        let parsed: PullRequestRef = "gitea:openSUSE/geectl#122".parse().unwrap();
        assert_eq!(
            parsed,
            PullRequestRef::Gitea {
                owner: "openSUSE".to_string(),
                repo: "geectl".to_string(),
                number: 122,
            }
        );
        assert_eq!(parsed.to_string(), "gitea:openSUSE/geectl#122");
    }

    #[test]
    fn handle_obs_id_is_canonical() {
        let parsed: PullRequestRef = "obs:007".parse().unwrap();
        assert_eq!(parsed, PullRequestRef::Obs(7));
        assert_eq!(parsed.to_string(), "obs:7");
    }

    #[test]
    fn handle_rejects_malformed() {
        for input in [
            "",
            "123",
            "obs:",
            "obs:0",
            "obs:-1",
            "obs:12x",
            "obs: 1",
            "OBS:1",
            "gitea:owner/repo",
            "gitea:owner/repo#",
            "gitea:owner/repo#0",
            "gitea:owner/repo#x",
            "gitea:owner#1",
            "gitea:/repo#1",
            "gitea:owner/#1",
            "gitea:a/b/c#1",
            "gitea:owner/repo#1#2",
            "gitea:own er/repo#1",
            "gitea:owner/repo #1",
            "github:owner/repo#1",
        ] {
            assert!(
                input.parse::<PullRequestRef>().is_err(),
                "{input:?} must not parse"
            );
        }
    }

    #[test]
    fn status_maps_every_obs_state() {
        assert_eq!(
            PullRequestStatus::from(RequestState::New),
            PullRequestStatus::Open
        );
        assert_eq!(
            PullRequestStatus::from(RequestState::Review),
            PullRequestStatus::Open
        );
        assert_eq!(
            PullRequestStatus::from(RequestState::Accepted),
            PullRequestStatus::Merged
        );
        assert_eq!(
            PullRequestStatus::from(RequestState::Declined),
            PullRequestStatus::Declined
        );
        assert_eq!(
            PullRequestStatus::from(RequestState::Revoked),
            PullRequestStatus::Withdrawn
        );
        assert_eq!(
            PullRequestStatus::from(RequestState::Superseded),
            PullRequestStatus::Superseded
        );
        assert_eq!(
            PullRequestStatus::from(RequestState::Deleted),
            PullRequestStatus::Deleted
        );
    }

    #[test]
    fn status_maps_gitea_states() {
        assert_eq!(
            PullRequestStatus::from_gitea("open", false).unwrap(),
            PullRequestStatus::Open
        );
        assert_eq!(
            PullRequestStatus::from_gitea("open", true).unwrap(),
            PullRequestStatus::Open
        );
        assert_eq!(
            PullRequestStatus::from_gitea("closed", true).unwrap(),
            PullRequestStatus::Merged
        );
        assert_eq!(
            PullRequestStatus::from_gitea("closed", false).unwrap(),
            PullRequestStatus::Closed
        );
        let err =
            PullRequestStatus::from_gitea("draft", false).expect_err("an unknown wire state fails");
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn status_spellings_match_json() {
        for status in [
            PullRequestStatus::Open,
            PullRequestStatus::Merged,
            PullRequestStatus::Declined,
            PullRequestStatus::Withdrawn,
            PullRequestStatus::Closed,
            PullRequestStatus::Superseded,
            PullRequestStatus::Deleted,
        ] {
            assert_eq!(
                serde_json::to_string(&status).unwrap(),
                format!("\"{}\"", status.as_str()),
                "{status:?} serde spelling must match as_str",
            );
        }
        for state in [
            OpinionState::Asked,
            OpinionState::Approved,
            OpinionState::ChangesRequested,
            OpinionState::Commented,
            OpinionState::Dismissed,
            OpinionState::Superseded,
            OpinionState::Obsolete,
        ] {
            assert_eq!(
                serde_json::to_string(&state).unwrap(),
                format!("\"{}\"", state.as_str()),
                "{state:?} serde spelling must match as_str",
            );
        }
    }

    #[test]
    fn opinion_maps_every_obs_review_state() {
        assert_eq!(OpinionState::from(ReviewState::New), OpinionState::Asked);
        assert_eq!(
            OpinionState::from(ReviewState::Accepted),
            OpinionState::Approved
        );
        assert_eq!(
            OpinionState::from(ReviewState::Declined),
            OpinionState::ChangesRequested
        );
        assert_eq!(
            OpinionState::from(ReviewState::Superseded),
            OpinionState::Superseded
        );
        assert_eq!(
            OpinionState::from(ReviewState::Obsoleted),
            OpinionState::Obsolete
        );
    }

    #[test]
    fn opinion_maps_gitea_states() {
        assert_eq!(
            OpinionState::from_gitea("PENDING", false).unwrap(),
            OpinionState::Asked
        );
        assert_eq!(
            OpinionState::from_gitea("REQUEST_REVIEW", false).unwrap(),
            OpinionState::Asked
        );
        assert_eq!(
            OpinionState::from_gitea("APPROVED", false).unwrap(),
            OpinionState::Approved
        );
        assert_eq!(
            OpinionState::from_gitea("REQUEST_CHANGES", false).unwrap(),
            OpinionState::ChangesRequested
        );
        assert_eq!(
            OpinionState::from_gitea("COMMENT", false).unwrap(),
            OpinionState::Commented
        );
        assert_eq!(
            OpinionState::from_gitea("APPROVED", true).unwrap(),
            OpinionState::Dismissed
        );
        let err =
            OpinionState::from_gitea("UNKNOWN", false).expect_err("an unknown wire state fails");
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn gitea_team_review_carries_the_team_id() {
        let reviews: Vec<GiteaReview> =
            serde_json::from_str(&pending_reviews_json()).expect("fixture reviews parse");
        let team = opinion_from_gitea_review(&reviews[1]).unwrap();
        assert_eq!(team.reviewer, "@probe-team");
        assert_eq!(team.team_id, Some(3));
        assert_eq!(team.event_id, Some(2));
        assert_eq!(team.group, None);
        assert_eq!(team.state, OpinionState::Asked);
        let user = opinion_from_gitea_review(&reviews[0]).unwrap();
        assert_eq!(user.reviewer, "bob");
        assert_eq!(user.team_id, None);
        assert_eq!(user.event_id, Some(1));
        assert_eq!(user.group, None);
    }

    #[test]
    fn gitea_review_commit_id_judges_current_and_stale() {
        // The verdict a consumer judges head-aware: a review
        // recorded at the current head is current, the same
        // review after the head moves is stale, and a review
        // with no recorded commit is never current.
        let head = "e490820bfabf010f5f267335067a52757aca72af";
        let reviews: Vec<GiteaReview> = serde_json::from_str(&format!(
            r#"[{{"id": 1, "user": {{"login": "plusky"}}, "state": "APPROVED", "body": "Looks good.", "commit_id": "{head}", "dismissed": false, "submitted_at": "2026-11-22T19:52:58Z"}}, {{"id": 2, "user": {{"login": "mimi1vx"}}, "state": "COMMENT", "body": "One nit.", "dismissed": false, "submitted_at": "2026-11-22T19:53:10Z"}}]"#
        ))
        .expect("fixture reviews parse");
        assert_eq!(reviews[0].commit_id.as_deref(), Some(head));
        assert_eq!(reviews[1].commit_id, None);
        let opinion = opinion_from_gitea_review(&reviews[0]).unwrap();
        assert_eq!(opinion.commit_id.as_deref(), Some(head));
        // Current: recorded at the head being judged.
        assert_eq!(opinion.commit_id.as_deref(), Some(head));
        // Stale: the head moved past the recorded commit.
        assert_ne!(
            opinion.commit_id.as_deref(),
            Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
        );
        let unpinned = opinion_from_gitea_review(&reviews[1]).unwrap();
        assert_eq!(unpinned.commit_id, None);
    }

    #[test]
    fn gitea_review_commit_id_normalizes_and_refuses_malformed() {
        // An uppercase spelling reads back lowercase, an empty
        // one reads as no recorded commit, and a malformed one
        // is a server error — never silently dropped, which
        // would read as unpinned forever.
        let review = |commit_id: &str| -> GiteaReview {
            serde_json::from_str(&format!(
                r#"{{"id": 1, "user": {{"login": "plusky"}}, "state": "APPROVED", "body": "", "commit_id": "{commit_id}", "dismissed": false}}"#
            ))
            .expect("fixture review parses")
        };
        let upper =
            opinion_from_gitea_review(&review("E490820BFABF010F5F267335067A52757ACA72AF")).unwrap();
        assert_eq!(
            upper.commit_id.as_deref(),
            Some("e490820bfabf010f5f267335067a52757aca72af")
        );
        let empty = opinion_from_gitea_review(&review("")).unwrap();
        assert_eq!(empty.commit_id, None);
        for malformed in [
            "e490820b",
            "not-a-commit",
            "e490820bfabf010f5f267335067a52757aca72ag",
        ] {
            let err = opinion_from_gitea_review(&review(malformed))
                .expect_err("a malformed commit_id must fail");
            assert_eq!(err.kind(), ErrorKind::ServerError, "{malformed}");
        }
    }

    #[test]
    fn obs_reviews_carry_no_event_id() {
        let request = crate::obs::parse_request(REQUEST_XML).expect("fixture request parses");
        let pull_request = PullRequest::from_obs(&request).expect("fixture request maps");
        assert_eq!(pull_request.reviews.len(), 1);
        assert_eq!(pull_request.reviews[0].event_id, None);
        // OBS reviews are not pinned to a commit: the pinned
        // source revision lives on the request action.
        assert_eq!(pull_request.reviews[0].commit_id, None);
    }

    #[test]
    fn pending_review_requests_carry_team_ids() {
        let reviews: Vec<GiteaReview> =
            serde_json::from_str(&pending_reviews_json()).expect("fixture reviews parse");
        let (users, teams) = pending_review_requests(&reviews);
        assert_eq!(users, vec!["bob".to_string()]);
        assert_eq!(
            teams,
            vec![PendingTeam {
                id: 3,
                name: "probe-team".to_string(),
            }]
        );
    }

    #[test]
    fn pull_request_json_carries_the_text_handle_and_all_keys() {
        let pull_request = PullRequest {
            reference: PullRequestRef::Obs(1398977),
            title: "Patterns".to_string(),
            description: String::new(),
            author: "scarabeusiv".to_string(),
            status: PullRequestStatus::Open,
            draft: false,
            merged: false,
            mergeable: None,
            merge_base: None,
            source: endpoint("home:scarabeus_iv:patterns/patterns-base"),
            target: endpoint("openSUSE:Factory/patterns-base"),
            action_count: 1,
            actions: vec![PullRequestAction {
                kind: "submit".to_string(),
                source: endpoint("home:scarabeus_iv:patterns/patterns-base"),
                target: endpoint("openSUSE:Factory/patterns-base"),
            }],
            reviews: vec![ReviewOpinion {
                reviewer: "dimstar".to_string(),
                team_id: None,
                group: None,
                event_id: None,
                commit_id: None,
                state: OpinionState::Approved,
                comment: String::new(),
                when: None,
            }],
            labels: vec![],
        };
        let json = serde_json::to_value(&pull_request).unwrap();
        assert_eq!(json["reference"], "obs:1398977");
        assert_eq!(json["status"], "open");
        assert_eq!(json["title"], "Patterns");
        assert_eq!(json["author"], "scarabeusiv");
        assert_eq!(json["draft"], false);
        assert_eq!(json["merged"], false);
        assert_eq!(json["mergeable"], serde_json::Value::Null);
        assert_eq!(json["merge_base"], serde_json::Value::Null);
        assert_eq!(json["reviews"][0]["state"], "approved");
        assert_eq!(json["reviews"][0]["team_id"], serde_json::Value::Null);
        assert_eq!(json["reviews"][0]["group"], serde_json::Value::Null);
        assert_eq!(json["reviews"][0]["event_id"], serde_json::Value::Null);
        assert_eq!(json["reviews"][0]["commit_id"], serde_json::Value::Null);
        assert_eq!(json["action_count"], 1);
        assert_eq!(json["actions"].as_array().map(Vec::len), Some(1));
        assert_eq!(json["actions"][0]["kind"], "submit");
        assert_eq!(
            json["actions"][0]["source"]["repository"],
            "home:scarabeus_iv:patterns/patterns-base"
        );
        assert_eq!(json["labels"], serde_json::json!([]));
        let round_tripped: PullRequest = serde_json::from_value(json).unwrap();
        assert_eq!(round_tripped, pull_request);
    }

    #[test]
    fn review_opinion_json_without_event_id_reads_as_none() {
        let json = serde_json::json!({
            "reviewer": "dimstar",
            "team_id": null,
            "group": null,
            "state": "approved",
            "comment": "",
            "when": null
        });
        let opinion: ReviewOpinion = serde_json::from_value(json).unwrap();
        assert_eq!(opinion.event_id, None);
        assert_eq!(opinion.commit_id, None);
    }

    #[test]
    fn pull_request_summary_json_round_trips() {
        let summary = PullRequestSummary {
            reference: PullRequestRef::Gitea {
                owner: "openSUSE".to_string(),
                repo: "geectl".to_string(),
                number: 122,
            },
            title: "change_review_state".to_string(),
            author: "scarabeusiv".to_string(),
            status: PullRequestStatus::Open,
            source: endpoint("scarabeusiv/geectl"),
            target: endpoint("openSUSE/geectl"),
            action_count: 1,
        };
        let json = serde_json::to_string(&summary).unwrap();
        assert!(json.contains("\"gitea:openSUSE/geectl#122\""));
        let round_tripped: PullRequestSummary = serde_json::from_str(&json).unwrap();
        assert_eq!(round_tripped, summary);
    }

    #[test]
    fn client_builds_from_both_backend_clients() {
        let http = UreqClient::new(Timeout::default()).unwrap();
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let gitea = GiteaClient::new(
            &http,
            Credentials::Bearer {
                token: "test-token".into(),
            },
        )
        .unwrap();
        let client = PullRequestClient::new(Some(&obs), Some(&gitea));
        assert!(client.obs().is_some());
        assert!(client.gitea().is_some());
        let _neither = PullRequestClient::new(None, None);
    }
    const REQUEST_XML: &str = r#"<request creator="creator" id="123">
  <action type="submit">
    <source package="abc" project="xyz" />
    <options>
      <sourceupdate>cleanup</sourceupdate>
      <updatelink>1</updatelink>
    </options>
    <acceptinfo rev="5" srcmd5="deadbeefdeadbeefdeadbeefdeadbeef" />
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

    const DELETE_REQUEST_XML: &str = r#"<request creator="creator" id="124">
  <action type="delete">
    <target project="home:foo" package="bar" />
  </action>
  <state name="declined" when="2010-12-27T01:36:29" who="abc" />
</request>"#;

    const SLASH_PROJECT_DELETE_REQUEST_XML: &str = r#"<request creator="creator" id="129">
  <action type="delete">
    <target project="foo/bar" />
  </action>
  <state name="review" when="2010-12-27T01:36:29" who="abc" />
</request>"#;

    const SUBMIT_TARGET_REQUEST_XML: &str = r#"<request creator="creator" id="127">
  <action type="submit">
    <source package="abc" project="xyz" rev="3" />
    <target project="home:foo" package="bar" />
  </action>
  <state name="review" when="2010-12-27T01:36:29" who="abc" />
</request>"#;

    const TARGET_DIRECTORY_XML: &str = r#"<directory rev="7" vrev="1" srcmd5="0123456789abcdef0123456789abcdef"><entry name="bar.spec" md5="0123456789abcdef0123456789abcdef" size="10" mtime="123" /></directory>"#;

    const SUBMIT_SAME_TARGET_REQUEST_XML: &str = r#"<request creator="creator" id="128">
  <action type="submit">
    <source package="abc" project="xyz" rev="3" />
    <target project="home:foo" package="bar" />
  </action>
  <action type="submit">
    <source package="def" project="xyz" rev="5" />
    <target project="home:foo" package="bar" />
  </action>
  <state name="review" when="2010-12-27T01:36:29" who="abc" />
</request>"#;

    const INCIDENT_REQUEST_XML: &str = r#"<request creator="adrianSuSE" id="107538">
  <action type="maintenance_incident">
    <source project="home:adrianSuSE:branches:OBS_Maintained:build" rev="abc123" />
    <target project="openSUSE:Maintenance" />
    <options>
      <sourceupdate>cleanup</sourceupdate>
    </options>
  </action>
  <state name="superseded" when="2016-04-15T06:32:27" who="adrianSuSE" />
</request>"#;

    const RELEASE_REQUEST_XML: &str = r#"<request creator="alice" id="107539">
  <action type="release">
    <source project="home:alice" rev="def456" />
    <target project="openSUSE:Maintenance" />
  </action>
  <state name="superseded" when="2016-04-15T06:32:27" who="alice" />
</request>"#;

    const MAINTENANCE_RELEASE_REQUEST_XML: &str = r#"<request creator="alice" id="107540">
  <action type="maintenance_release">
    <source project="home:alice" rev="def456" />
    <target project="openSUSE:Maintenance" />
  </action>
  <state name="superseded" when="2016-04-15T06:32:27" who="alice" />
</request>"#;

    const UNPINNED_RELEASE_REQUEST_XML: &str = r#"<request creator="alice" id="107541">
  <action type="release">
    <source project="home:alice" />
    <target project="openSUSE:Maintenance" />
  </action>
  <state name="superseded" when="2016-04-15T06:32:27" who="alice" />
</request>"#;

    const SET_BUGOWNER_REQUEST_XML: &str = r#"<request creator="creator" id="125">
  <action type="set_bugowner">
    <target project="foobar" />
    <person name="buguser" />
  </action>
  <state name="new" when="2010-12-13T13:02:03" who="creator" />
</request>"#;

    const CHANGE_DEVEL_REQUEST_XML: &str = r#"<request creator="creator" id="126">
  <action type="change_devel">
    <source project="foo" package="bar" />
    <target project="devprj" package="devpkg" />
  </action>
  <state name="new" when="2010-12-13T13:02:03" who="creator" />
</request>"#;

    /// A pull-request JSON body, shaped like Gitea 1.24.7 answers.
    const PR_JSON: &str = r#"{"number": 122, "user": {"login": "scarabeusiv"}, "title": "change_review_state", "body": "A test PR body.", "labels": [{"name": "bug"}], "state": "open", "draft": false, "merged": false, "mergeable": true, "head": {"label": "scarabeusiv:change-review-state", "ref": "change-review-state", "sha": "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa", "repo": {"full_name": "scarabeusiv/geectl"}}, "base": {"label": "main", "ref": "main", "sha": "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa", "repo": {"full_name": "openSUSE/geectl"}}}"#;

    /// Two reviews, shaped like Gitea 1.24.7 answers.
    const REVIEWS_JSON: &str = r#"[{"id": 1, "user": {"login": "plusky"}, "state": "APPROVED", "body": "Looks good.", "dismissed": false, "submitted_at": "2026-11-22T19:52:58Z"}, {"id": 2, "user": {"login": "mimi1vx"}, "state": "COMMENT", "body": "One nit.", "dismissed": false, "submitted_at": "2026-11-22T19:53:10Z"}]"#;

    /// An issue-search item, shaped like Gitea 1.24.7 answers.
    fn issue_json(number: u64, state: &str, merged: bool, author: &str) -> String {
        issue_json_in(number, state, merged, author, "openSUSE/geectl")
    }

    /// An issue-search item in the named repo.
    fn issue_json_in(number: u64, state: &str, merged: bool, author: &str, repo: &str) -> String {
        format!(
            r#"{{"number": {number}, "user": {{"login": "{author}"}}, "title": "change_review_state", "body": "A test PR body.", "labels": [], "state": "{state}", "pull_request": {{"merged": {merged}, "draft": false}}, "repository": {{"full_name": "{repo}"}}}}"#
        )
    }

    fn obs_client<'a>(http: &'a dyn HttpClient) -> ObsClient<'a> {
        ObsClient::with_credentials(http, basic_credentials()).unwrap()
    }

    fn gitea_client<'a>(http: &'a dyn HttpClient) -> GiteaClient<'a> {
        GiteaClient::new(
            http,
            Credentials::Bearer {
                token: "test-token".into(),
            },
        )
        .unwrap()
    }

    #[test]
    fn show_obs_reads_the_request() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/request/123?withhistory=1",
            REQUEST_XML,
        );
        let obs = obs_client(&http);
        let client = PullRequestClient::new(Some(&obs), None);
        let pr = client.show(&PullRequestRef::Obs(123)).unwrap();
        assert_eq!(pr.reference, PullRequestRef::Obs(123));
        assert_eq!(pr.title, "");
        assert_eq!(pr.author, "creator");
        assert_eq!(pr.status, PullRequestStatus::Open);
        assert!(!pr.draft);
        assert!(!pr.merged);
        assert_eq!(pr.mergeable, None);
        // The first action is the submit: source xyz/abc, no
        // revision pinned, no target named.
        assert_eq!(pr.source.repository, "xyz/abc");
        assert_eq!(pr.source.commit, None);
        assert_eq!(pr.target.repository, "");
        assert_eq!(pr.reviews.len(), 1);
        assert_eq!(pr.reviews[0].reviewer, "group group1");
        assert_eq!(pr.reviews[0].group.as_deref(), Some("group1"));
        assert_eq!(pr.reviews[0].team_id, None);
        assert_eq!(pr.reviews[0].state, OpinionState::Asked);
        assert_eq!(pr.reviews[0].comment, "review start");
        assert_eq!(pr.reviews[0].when.as_deref(), Some("2010-12-28T00:11:22"));
        assert!(pr.labels.is_empty());
    }

    #[test]
    fn show_obs_multi_action_reads_every_action() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/request/123?withhistory=1",
            REQUEST_XML,
        );
        let obs = obs_client(&http);
        let client = PullRequestClient::new(Some(&obs), None);
        let pr = client.show(&PullRequestRef::Obs(123)).unwrap();
        assert_eq!(pr.action_count, 2);
        assert_eq!(pr.actions.len(), 2);
        assert_eq!(pr.actions[0].kind, "submit");
        assert_eq!(pr.actions[0].source.repository, "xyz/abc");
        assert_eq!(pr.actions[0].target.repository, "");
        assert_eq!(pr.actions[1].kind, "add_role");
        assert_eq!(pr.actions[1].source.repository, "");
        assert_eq!(pr.actions[1].target.repository, "home:foo");
        // The top-level endpoints still read the first action's.
        assert_eq!(pr.source.repository, "xyz/abc");
        assert_eq!(pr.target.repository, "");
    }

    #[test]
    fn show_obs_delete_reads_the_target() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/request/124?withhistory=1",
            DELETE_REQUEST_XML,
        );
        let obs = obs_client(&http);
        let client = PullRequestClient::new(Some(&obs), None);
        let pr = client.show(&PullRequestRef::Obs(124)).unwrap();
        assert_eq!(pr.status, PullRequestStatus::Declined);
        assert_eq!(pr.action_count, 1);
        assert_eq!(pr.actions.len(), 1);
        assert_eq!(pr.actions[0].kind, "delete");
        assert_eq!(pr.actions[0].source.repository, "");
        assert_eq!(pr.actions[0].target.repository, "home:foo/bar");
        assert_eq!(pr.source.repository, "");
        assert_eq!(pr.target.repository, "home:foo/bar");
    }

    #[test]
    fn show_obs_submit_target_revision_resolves() {
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/request/127?withhistory=1",
                SUBMIT_TARGET_REQUEST_XML,
            )
            .with_get(
                "https://api.opensuse.org/source/home:foo/bar",
                TARGET_DIRECTORY_XML,
            );
        let obs = obs_client(&http);
        let client = PullRequestClient::new(Some(&obs), None);
        let pr = client.show(&PullRequestRef::Obs(127)).unwrap();
        assert_eq!(pr.actions[0].kind, "submit");
        assert_eq!(pr.actions[0].source.repository, "xyz/abc");
        assert_eq!(pr.actions[0].source.commit.as_deref(), Some("3"));
        assert_eq!(pr.actions[0].target.repository, "home:foo/bar");
        assert_eq!(
            pr.actions[0].target.commit.as_deref(),
            Some("0123456789abcdef0123456789abcdef")
        );
        // The top-level target follows the first action.
        assert_eq!(pr.target.repository, "home:foo/bar");
        assert_eq!(
            pr.target.commit.as_deref(),
            Some("0123456789abcdef0123456789abcdef")
        );
        // The lookup goes through the authenticated source route:
        // the test client holds Basic credentials, and the public
        // route cannot see a private package.
        assert_eq!(
            http.get_calls(),
            vec![
                (
                    "https://api.opensuse.org/request/127?withhistory=1".to_string(),
                    true
                ),
                (
                    "https://api.opensuse.org/source/home:foo/bar".to_string(),
                    true
                ),
            ]
        );
    }

    #[test]
    fn show_obs_unreadable_target_revision_stays_none() {
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/request/127?withhistory=1",
                SUBMIT_TARGET_REQUEST_XML,
            )
            .with_get_error(
                "https://api.opensuse.org/source/home:foo/bar",
                ErrorKind::NotFound,
            );
        let obs = obs_client(&http);
        let client = PullRequestClient::new(Some(&obs), None);
        let pr = client.show(&PullRequestRef::Obs(127)).unwrap();
        assert_eq!(pr.actions[0].target.repository, "home:foo/bar");
        assert_eq!(pr.actions[0].target.commit, None);
        assert_eq!(pr.target.commit, None);
    }

    #[test]
    fn show_obs_same_target_revision_read_once() {
        // Repeated actions targeting the same package share one
        // lookup, so the response never reports different hashes
        // for it.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/request/128?withhistory=1",
                SUBMIT_SAME_TARGET_REQUEST_XML,
            )
            .with_get(
                "https://api.opensuse.org/source/home:foo/bar",
                TARGET_DIRECTORY_XML,
            );
        let obs = obs_client(&http);
        let client = PullRequestClient::new(Some(&obs), None);
        let pr = client.show(&PullRequestRef::Obs(128)).unwrap();
        assert_eq!(pr.action_count, 2);
        assert_eq!(
            pr.actions[0].target.commit.as_deref(),
            Some("0123456789abcdef0123456789abcdef")
        );
        assert_eq!(
            pr.actions[1].target.commit.as_deref(),
            Some("0123456789abcdef0123456789abcdef")
        );
        assert_eq!(
            http.get_calls()
                .iter()
                .filter(|(url, _)| url.contains("/source/home:foo/bar"))
                .count(),
            1,
            "one lookup per distinct target: {:?}",
            http.get_calls()
        );
    }

    #[test]
    fn show_obs_unreadable_target_revision_reports_the_lookup_in_debug() {
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/request/127?withhistory=1",
                SUBMIT_TARGET_REQUEST_XML,
            )
            .with_get_error(
                "https://api.opensuse.org/source/home:foo/bar",
                ErrorKind::NotFound,
            );
        let obs = obs_client(&http);
        let (debug, lines) = Debug::captured(true, false);
        let client = PullRequestClient::new(Some(&obs), None).with_debug(debug);
        let pr = client.show(&PullRequestRef::Obs(127)).unwrap();
        assert_eq!(pr.actions[0].target.commit, None);
        let lines = lines.lock().unwrap();
        assert!(
            lines.iter().any(|line| line.contains("home:foo/bar")),
            "the failed lookup names its target in debug output: {lines:?}"
        );
    }

    #[test]
    fn show_obs_project_only_target_issues_no_revision_read() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/request/123?withhistory=1",
            REQUEST_XML,
        );
        let obs = obs_client(&http);
        let client = PullRequestClient::new(Some(&obs), None);
        let pr = client.show(&PullRequestRef::Obs(123)).unwrap();
        assert_eq!(pr.action_count, 2);
        assert!(
            !http
                .get_calls()
                .iter()
                .any(|(url, _)| url.contains("/source/")),
            "a project-only target issues no directory read: {:?}",
            http.get_calls()
        );
    }

    #[test]
    fn show_obs_slash_in_project_only_target_issues_no_revision_read() {
        // A project-only target whose project name carries a `/`
        // formats as `foo/bar`: the resolver must read the
        // coordinates from the parsed action, not split the
        // formatted string back, or it would attach package `bar`'s
        // revision from project `foo` to a target that names no
        // package. The directory listing is stubbed, so a lookup
        // would succeed — the test fails if one is issued at all.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/request/129?withhistory=1",
                SLASH_PROJECT_DELETE_REQUEST_XML,
            )
            .with_get(
                "https://api.opensuse.org/source/foo/bar",
                TARGET_DIRECTORY_XML,
            );
        let obs = obs_client(&http);
        let client = PullRequestClient::new(Some(&obs), None);
        let pr = client.show(&PullRequestRef::Obs(129)).unwrap();
        assert_eq!(pr.actions[0].target.repository, "foo/bar");
        assert_eq!(pr.actions[0].target.commit, None);
        assert_eq!(pr.target.commit, None);
        assert!(
            !http
                .get_calls()
                .iter()
                .any(|(url, _)| url.contains("/source/")),
            "a project-only target issues no directory read: {:?}",
            http.get_calls()
        );
    }

    #[test]
    fn show_obs_reads_each_remaining_single_action_kind() {
        for (id, xml, kind, source, target, pin) in [
            (
                107538,
                INCIDENT_REQUEST_XML,
                "maintenance_incident",
                "home:adrianSuSE:branches:OBS_Maintained:build",
                "openSUSE:Maintenance",
                Some("abc123"),
            ),
            (
                107539,
                RELEASE_REQUEST_XML,
                "release",
                "home:alice",
                "openSUSE:Maintenance",
                Some("def456"),
            ),
            (
                107540,
                MAINTENANCE_RELEASE_REQUEST_XML,
                "maintenance_release",
                "home:alice",
                "openSUSE:Maintenance",
                Some("def456"),
            ),
            (
                107541,
                UNPINNED_RELEASE_REQUEST_XML,
                "release",
                "home:alice",
                "openSUSE:Maintenance",
                None,
            ),
        ] {
            let url = format!("https://api.opensuse.org/request/{id}?withhistory=1");
            let http = FakeHttp::new().with_get(&url, xml);
            let obs = obs_client(&http);
            let client = PullRequestClient::new(Some(&obs), None);
            let pr = client.show(&PullRequestRef::Obs(id)).unwrap();
            assert_eq!(pr.action_count, 1, "request {id} carries one action");
            assert_eq!(pr.actions.len(), 1);
            assert_eq!(pr.actions[0].kind, kind, "request {id} names its kind");
            assert_eq!(pr.actions[0].source.repository, source);
            assert_eq!(
                pr.actions[0].source.commit.as_deref(),
                pin,
                "request {id} source pin reaches the endpoint commit exactly"
            );
            assert_eq!(pr.actions[0].target.repository, target);
        }
    }

    #[test]
    fn show_obs_set_bugowner_reads_the_target() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/request/125?withhistory=1",
            SET_BUGOWNER_REQUEST_XML,
        );
        let obs = obs_client(&http);
        let client = PullRequestClient::new(Some(&obs), None);
        let pr = client.show(&PullRequestRef::Obs(125)).unwrap();
        assert_eq!(pr.action_count, 1);
        assert_eq!(pr.actions.len(), 1);
        assert_eq!(pr.actions[0].kind, "set_bugowner");
        assert_eq!(pr.actions[0].source.repository, "");
        assert_eq!(pr.actions[0].target.repository, "foobar");
    }

    #[test]
    fn show_obs_change_devel_reads_both_endpoints() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/request/126?withhistory=1",
            CHANGE_DEVEL_REQUEST_XML,
        );
        let obs = obs_client(&http);
        let client = PullRequestClient::new(Some(&obs), None);
        let pr = client.show(&PullRequestRef::Obs(126)).unwrap();
        assert_eq!(pr.action_count, 1);
        assert_eq!(pr.actions.len(), 1);
        assert_eq!(pr.actions[0].kind, "change_devel");
        assert_eq!(pr.actions[0].source.repository, "foo/bar");
        assert_eq!(pr.actions[0].target.repository, "devprj/devpkg");
    }

    #[test]
    fn show_gitea_reads_the_pr_and_its_reviews() {
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                PR_JSON,
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/reviews?page=1&limit=50",
                REVIEWS_JSON,
            );
        let gitea = gitea_client(&http);
        let client = PullRequestClient::new(None, Some(&gitea));
        let reference = PullRequestRef::Gitea {
            owner: "openSUSE".to_string(),
            repo: "geectl".to_string(),
            number: 122,
        };
        let pr = client.show(&reference).unwrap();
        assert_eq!(pr.reference, reference);
        assert_eq!(pr.title, "change_review_state");
        assert_eq!(pr.description, "A test PR body.");
        assert_eq!(pr.author, "scarabeusiv");
        assert_eq!(pr.status, PullRequestStatus::Open);
        assert_eq!(pr.mergeable, Some(true));
        assert!(pr.merge_base.is_none());
        assert_eq!(pr.source.repository, "scarabeusiv/geectl");
        assert_eq!(pr.source.branch.as_deref(), Some("change-review-state"));
        assert_eq!(pr.target.repository, "openSUSE/geectl");
        assert_eq!(pr.target.branch.as_deref(), Some("main"));
        assert_eq!(pr.labels, vec!["bug"]);
        assert_eq!(pr.reviews.len(), 2);
        assert_eq!(pr.reviews[0].reviewer, "plusky");
        assert_eq!(pr.reviews[0].state, OpinionState::Approved);
        assert_eq!(pr.reviews[0].comment, "Looks good.");
        assert_eq!(pr.reviews[1].state, OpinionState::Commented);
        assert_eq!(pr.action_count, 1);
        assert_eq!(pr.actions.len(), 1);
        assert_eq!(pr.actions[0].kind, "submit");
        assert_eq!(pr.actions[0].source.repository, "scarabeusiv/geectl");
        assert_eq!(pr.actions[0].target.repository, "openSUSE/geectl");
    }

    #[test]
    fn show_gitea_carries_the_merge_base() {
        // The wire `merge_base` is the merge base of the head and
        // base commits: the old side of a pull-request comparison
        // is addressed at it, never at the base tip, which moves.
        // The fixture mirrors the packaging skill's mock PR, which
        // serves `merge_base` as a top-level SHA.
        let pr_json = PR_JSON.replace(
            "\"mergeable\": true",
            "\"mergeable\": true, \"merge_base\": \"0123456789abcdef0123456789abcdef01234567\"",
        );
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                &pr_json,
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/reviews?page=1&limit=50",
                REVIEWS_JSON,
            );
        let gitea = gitea_client(&http);
        let client = PullRequestClient::new(None, Some(&gitea));
        let reference = PullRequestRef::Gitea {
            owner: "openSUSE".to_string(),
            repo: "geectl".to_string(),
            number: 122,
        };
        let pr = client.show(&reference).unwrap();
        assert_eq!(
            pr.merge_base.as_deref(),
            Some("0123456789abcdef0123456789abcdef01234567")
        );
    }

    #[test]
    fn show_gitea_empty_merge_base_reads_as_none() {
        // An empty wire `merge_base` normalizes to None on ingest:
        // it renders no line and serializes as null, never "".
        let pr_json = PR_JSON.replace(
            "\"mergeable\": true",
            "\"mergeable\": true, \"merge_base\": \"\"",
        );
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                &pr_json,
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/reviews?page=1&limit=50",
                REVIEWS_JSON,
            );
        let gitea = gitea_client(&http);
        let client = PullRequestClient::new(None, Some(&gitea));
        let reference = PullRequestRef::Gitea {
            owner: "openSUSE".to_string(),
            repo: "geectl".to_string(),
            number: 122,
        };
        let pr = client.show(&reference).unwrap();
        assert!(pr.merge_base.is_none());
    }

    #[test]
    fn show_gitea_fails_when_reviews_fail() {
        // The reviews are part of the read, not enrichment: when
        // their fetch fails the whole read fails, so a returned PR
        // never silently carries no reviews.
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                PR_JSON,
            )
            .with_get_error(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/reviews?page=1&limit=50",
                ErrorKind::NetworkError,
            );
        let gitea = gitea_client(&http);
        let client = PullRequestClient::new(None, Some(&gitea));
        let reference = PullRequestRef::Gitea {
            owner: "openSUSE".to_string(),
            repo: "geectl".to_string(),
            number: 122,
        };
        let err = client
            .show(&reference)
            .expect_err("a failed reviews fetch must fail the read");
        assert_eq!(err.kind(), ErrorKind::NetworkError);
        // The PR read ran first: the failure is on the reviews
        // fetch, not on the PR itself.
        assert!(http.get_calls().iter().any(
            |(url, _)| url == "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122"
        ));
    }

    #[test]
    fn show_missing_arm_fails_closed() {
        let http = FakeHttp::new();
        let obs = obs_client(&http);
        let gitea = gitea_client(&http);
        let err = PullRequestClient::new(None, None)
            .show(&PullRequestRef::Obs(1))
            .expect_err("an OBS read without an OBS arm must fail");
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        let reference = PullRequestRef::Gitea {
            owner: "openSUSE".to_string(),
            repo: "geectl".to_string(),
            number: 122,
        };
        let err = PullRequestClient::new(Some(&obs), None)
            .show(&reference)
            .expect_err("a Gitea read without a Gitea arm must fail");
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        let err = PullRequestClient::new(None, Some(&gitea))
            .show(&PullRequestRef::Obs(1))
            .expect_err("an OBS read without an OBS arm must fail");
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
    }

    #[test]
    fn search_obs_defaults_to_the_open_states() {
        let collection = format!("<collection matches=\"1\">\n{REQUEST_XML}\n</collection>");
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/search/request?match=state%5B%40name%3D%27new%27%20or%20%40name%3D%27review%27%20or%20%40name%3D%27declined%27%5D",
            &collection,
        );
        let obs = obs_client(&http);
        let client = PullRequestClient::new(Some(&obs), None);
        let query = PullRequestSearch {
            backend: Some(PullRequestBackend::Obs),
            ..Default::default()
        };
        let summaries = client.search(&query).unwrap().summaries;
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].reference, PullRequestRef::Obs(123));
        assert_eq!(summaries[0].status, PullRequestStatus::Open);
        assert_eq!(summaries[0].source.repository, "xyz/abc");
    }

    #[test]
    fn search_obs_pushes_the_target_scope_to_the_server() {
        let collection = format!("<collection matches=\"1\">\n{REQUEST_XML}\n</collection>");
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/search/request?match=%28target%5B%40project%3D%27openSUSE%3AFactory%27%20and%20%40package%3D%27geectl%27%5D%20or%20target%5B%40project%3D%27devel%3Atools%27%20and%20%40package%3D%27freshcrab%27%5D%29%20and%20state%5B%40name%3D%27new%27%20or%20%40name%3D%27review%27%5D",
            &collection,
        );
        let obs = obs_client(&http);
        let client = PullRequestClient::new(Some(&obs), None);
        let query = PullRequestSearch {
            backend: Some(PullRequestBackend::Obs),
            states: vec![PullRequestStatus::Open],
            targets: vec![
                ("openSUSE:Factory".to_string(), "geectl".to_string()),
                ("devel:tools".to_string(), "freshcrab".to_string()),
            ],
            ..Default::default()
        };
        let summaries = client.search(&query).unwrap().summaries;
        assert_eq!(summaries.len(), 1);
    }

    #[test]
    fn search_refuses_repo_with_targets_and_empty_target_halves() {
        let both = PullRequestSearch {
            backend: Some(PullRequestBackend::Gitea),
            repo: Some(("openSUSE".to_string(), "geectl".to_string())),
            targets: vec![("openSUSE".to_string(), "geectl".to_string())],
            ..Default::default()
        };
        assert_eq!(both.validate().unwrap_err().kind(), ErrorKind::InvalidInput);
        for target in [
            (String::new(), "geectl".to_string()),
            ("openSUSE:Factory".to_string(), String::new()),
        ] {
            let query = PullRequestSearch {
                targets: vec![target],
                ..Default::default()
            };
            assert_eq!(
                query.validate().unwrap_err().kind(),
                ErrorKind::InvalidInput
            );
        }
        // An OBS-shaped target with the Gitea arm in scope is
        // refused before any arm runs, naming the OBS spelling;
        // scoped to OBS it validates.
        for backend in [None, Some(PullRequestBackend::Gitea)] {
            let query = PullRequestSearch {
                backend,
                targets: vec![("openSUSE:Factory".to_string(), "geectl".to_string())],
                ..Default::default()
            };
            let err = query.validate().unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidInput);
            assert!(err.to_string().contains("--backend obs"), "{err}");
        }
        let query = PullRequestSearch {
            backend: Some(PullRequestBackend::Obs),
            targets: vec![("openSUSE:Factory".to_string(), "geectl".to_string())],
            ..Default::default()
        };
        query.validate().unwrap();
        // The repo field is validated the same way.
        let query = PullRequestSearch {
            backend: Some(PullRequestBackend::Gitea),
            repo: Some(("devel:tools".to_string(), "geectl".to_string())),
            ..Default::default()
        };
        assert_eq!(
            query.validate().unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
    }

    #[test]
    fn search_obs_pages_past_the_result_limit() {
        // The default OBS search is too broad for the server's
        // configured result limit, so the arm pages: the first
        // round trip is refused, then one 1000-row page carries
        // the single match.
        let collection = format!("<collection matches=\"1\">\n{REQUEST_XML}\n</collection>");
        let http = FakeHttp::new()
            .with_get_error(
                "https://api.opensuse.org/search/request?match=state%5B%40name%3D%27new%27%20or%20%40name%3D%27review%27%20or%20%40name%3D%27declined%27%5D",
                ErrorKind::ResultLimitExceeded,
            )
            .with_get(
                "https://api.opensuse.org/search/request?match=state%5B%40name%3D%27new%27%20or%20%40name%3D%27review%27%20or%20%40name%3D%27declined%27%5D&limit=1000&offset=0",
                &collection,
            );
        let obs = obs_client(&http);
        let client = PullRequestClient::new(Some(&obs), None);
        let query = PullRequestSearch {
            backend: Some(PullRequestBackend::Obs),
            ..Default::default()
        };
        let summaries = client.search(&query).unwrap().summaries;
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].reference, PullRequestRef::Obs(123));
    }

    #[test]
    fn search_obs_maps_open_to_new_and_review() {
        let collection = format!("<collection matches=\"1\">\n{REQUEST_XML}\n</collection>");
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/search/request?match=state%5B%40name%3D%27new%27%20or%20%40name%3D%27review%27%5D",
            &collection,
        );
        let obs = obs_client(&http);
        let client = PullRequestClient::new(Some(&obs), None);
        let query = PullRequestSearch {
            backend: Some(PullRequestBackend::Obs),
            states: vec![PullRequestStatus::Open],
            ..Default::default()
        };
        let summaries = client.search(&query).unwrap().summaries;
        assert_eq!(summaries.len(), 1);
    }

    #[test]
    fn search_obs_reads_a_project_only_incident() {
        // A superseded maintenance incident over a whole project
        // names no source package (request 107538, live): the
        // search parses it and reports the project as the source.
        let collection =
            format!("<collection matches=\"1\">\n{INCIDENT_REQUEST_XML}\n</collection>");
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/search/request?match=state%5B%40name%3D%27superseded%27%5D",
            &collection,
        );
        let obs = obs_client(&http);
        let client = PullRequestClient::new(Some(&obs), None);
        let query = PullRequestSearch {
            backend: Some(PullRequestBackend::Obs),
            states: vec![PullRequestStatus::Superseded],
            ..Default::default()
        };
        let summaries = client.search(&query).unwrap().summaries;
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].reference, PullRequestRef::Obs(107538));
        assert_eq!(summaries[0].status, PullRequestStatus::Superseded);
        assert_eq!(
            summaries[0].source.repository,
            "home:adrianSuSE:branches:OBS_Maintained:build"
        );
        assert_eq!(summaries[0].target.repository, "openSUSE:Maintenance");
    }

    #[test]
    fn search_obs_reads_a_project_only_release() {
        // A superseded release over a whole project names no
        // source package: the search parses it and reports the
        // project as the source.
        let collection =
            format!("<collection matches=\"1\">\n{RELEASE_REQUEST_XML}\n</collection>");
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/search/request?match=state%5B%40name%3D%27superseded%27%5D",
            &collection,
        );
        let obs = obs_client(&http);
        let client = PullRequestClient::new(Some(&obs), None);
        let query = PullRequestSearch {
            backend: Some(PullRequestBackend::Obs),
            states: vec![PullRequestStatus::Superseded],
            ..Default::default()
        };
        let summaries = client.search(&query).unwrap().summaries;
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].reference, PullRequestRef::Obs(107539));
        assert_eq!(summaries[0].status, PullRequestStatus::Superseded);
        assert_eq!(summaries[0].source.repository, "home:alice");
        assert_eq!(summaries[0].target.repository, "openSUSE:Maintenance");
    }

    #[test]
    fn search_obs_reads_a_project_only_maintenance_release() {
        // A superseded maintenance release over a whole project
        // names no source package: the search parses it and
        // reports the project as the source.
        let collection =
            format!("<collection matches=\"1\">\n{MAINTENANCE_RELEASE_REQUEST_XML}\n</collection>");
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/search/request?match=state%5B%40name%3D%27superseded%27%5D",
            &collection,
        );
        let obs = obs_client(&http);
        let client = PullRequestClient::new(Some(&obs), None);
        let query = PullRequestSearch {
            backend: Some(PullRequestBackend::Obs),
            states: vec![PullRequestStatus::Superseded],
            ..Default::default()
        };
        let summaries = client.search(&query).unwrap().summaries;
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].reference, PullRequestRef::Obs(107540));
        assert_eq!(summaries[0].status, PullRequestStatus::Superseded);
        assert_eq!(summaries[0].source.repository, "home:alice");
        assert_eq!(summaries[0].target.repository, "openSUSE:Maintenance");
    }

    #[test]
    fn search_obs_maps_merged_to_accepted_and_filters_creator() {
        let collection = "<collection matches=\"0\"></collection>".to_string();
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/search/request?match=%40creator%3D%27scarabeusiv%27%20and%20state%5B%40name%3D%27accepted%27%5D",
            &collection,
        );
        let obs = obs_client(&http);
        let client = PullRequestClient::new(Some(&obs), None);
        let query = PullRequestSearch {
            backend: Some(PullRequestBackend::Obs),
            states: vec![PullRequestStatus::Merged],
            creator: Some("scarabeusiv".to_string()),
            ..Default::default()
        };
        let summaries = client.search(&query).unwrap().summaries;
        assert!(summaries.is_empty());
    }

    #[test]
    fn search_closed_is_refused_when_obs_in_scope() {
        // OBS has no closed state: a closed filter with the OBS arm
        // in scope must not read OBS declined requests, which report
        // as `declined` — the filter never round-trips. The search
        // fails as invalid input instead, and names the backend to
        // scope to. No HTTP call runs: the fake has no canned
        // responses, so any arm running would fail with a network
        // error, not the invalid-input error asserted here.
        let http = FakeHttp::new();
        let obs = obs_client(&http);
        let gitea = gitea_client(&http);
        let client = PullRequestClient::new(Some(&obs), Some(&gitea));
        for backend in [None, Some(PullRequestBackend::Obs)] {
            let query = PullRequestSearch {
                backend,
                states: vec![PullRequestStatus::Closed],
                ..Default::default()
            };
            let err = client
                .search(&query)
                .expect_err("a closed search with the OBS arm in scope must fail");
            assert_eq!(err.kind(), ErrorKind::InvalidInput);
            assert!(err.to_string().contains("--state closed"));
        }
        // Scoped to Gitea, the same filter is fine: the Gitea
        // arm can produce closed, so the state check passes
        // against the runnable arm.
        let query = PullRequestSearch {
            backend: Some(PullRequestBackend::Gitea),
            states: vec![PullRequestStatus::Closed],
            ..Default::default()
        };
        assert!(query.validate_states(&[PullRequestBackend::Gitea]).is_ok());
    }

    #[test]
    fn search_gitea_lists_one_repo_when_scoped() {
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls?state=open&page=1&limit=50",
            &format!("[{PR_JSON}]"),
        );
        let gitea = gitea_client(&http);
        let client = PullRequestClient::new(None, Some(&gitea));
        let query = PullRequestSearch {
            backend: Some(PullRequestBackend::Gitea),
            repo: Some(("openSUSE".to_string(), "geectl".to_string())),
            ..Default::default()
        };
        let summaries = client.search(&query).unwrap().summaries;
        assert_eq!(summaries.len(), 1);
        assert_eq!(
            summaries[0].reference,
            PullRequestRef::Gitea {
                owner: "openSUSE".to_string(),
                repo: "geectl".to_string(),
                number: 122,
            }
        );
        assert_eq!(summaries[0].status, PullRequestStatus::Open);
        assert_eq!(summaries[0].source.repository, "scarabeusiv/geectl");
    }

    #[test]
    fn search_gitea_searches_globally_and_filters_states() {
        let merged_123 = PR_JSON
            .replace("\"number\": 122", "\"number\": 123")
            .replace("\"state\": \"open\"", "\"state\": \"closed\"")
            .replace("\"merged\": false", "\"merged\": true");
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/issues/search?type=pulls&state=all&page=1&limit=50",
                &format!(
                    "[{}, {}, {}]",
                    issue_json(122, "open", false, "scarabeusiv"),
                    issue_json(123, "closed", true, "scarabeusiv"),
                    issue_json(124, "closed", false, "scarabeusiv"),
                ),
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                PR_JSON,
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/123",
                &merged_123,
            );
        let gitea = gitea_client(&http);
        let client = PullRequestClient::new(None, Some(&gitea));
        let query = PullRequestSearch {
            backend: Some(PullRequestBackend::Gitea),
            states: vec![PullRequestStatus::Open, PullRequestStatus::Merged],
            ..Default::default()
        };
        let summaries = client.search(&query).unwrap().summaries;
        // Open and merged stay; closed-unmerged is filtered out.
        assert_eq!(summaries.len(), 2);
        assert_eq!(summaries[0].status, PullRequestStatus::Open);
        assert_eq!(summaries[1].status, PullRequestStatus::Merged);
        assert_eq!(
            summaries[1].reference,
            PullRequestRef::Gitea {
                owner: "openSUSE".to_string(),
                repo: "geectl".to_string(),
                number: 123,
            }
        );
        // The surviving items are read back, so both carry the
        // endpoints the repo-scoped list answers; the dropped
        // closed-unmerged item costs no read.
        assert_eq!(summaries[0].source.repository, "scarabeusiv/geectl");
        assert_eq!(
            summaries[0].source.branch.as_deref(),
            Some("change-review-state")
        );
        assert_eq!(summaries[0].target.repository, "openSUSE/geectl");
        assert_eq!(summaries[0].target.branch.as_deref(), Some("main"));
        assert_eq!(summaries[1].source.repository, "scarabeusiv/geectl");
        assert_eq!(summaries[1].target.repository, "openSUSE/geectl");
    }

    #[test]
    fn search_gitea_target_set_lists_each_named_repo() {
        // No reviewer: each named repo is listed directly, a
        // case-variant duplicate lists once, and no global
        // issue search is canned or attempted.
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls?state=open&page=1&limit=50",
            &format!("[{PR_JSON}]"),
        );
        let gitea = gitea_client(&http);
        let client = PullRequestClient::new(None, Some(&gitea));
        let query = PullRequestSearch {
            backend: Some(PullRequestBackend::Gitea),
            states: vec![PullRequestStatus::Open],
            targets: vec![
                ("openSUSE".to_string(), "geectl".to_string()),
                ("opensuse".to_string(), "geectl".to_string()),
            ],
            ..Default::default()
        };
        let summaries = client.search(&query).unwrap().summaries;
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].target.repository, "openSUSE/geectl");
    }

    #[test]
    fn search_gitea_reviewer_target_scope_retains_before_read_back() {
        // With a reviewer the global search runs; the target
        // set compares the reference (the issue summary has no
        // endpoints yet), case-insensitively, before read-back.
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/user",
                "{\"login\": \"scarabeus_iv\"}",
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/issues/search?type=pulls&state=open&review_requested=true&page=1&limit=50",
                &format!("[{}]", issue_json(122, "open", false, "scarabeusiv")),
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                PR_JSON,
            );
        let gitea = gitea_client(&http);
        let client = PullRequestClient::new(None, Some(&gitea));
        let query = PullRequestSearch {
            backend: Some(PullRequestBackend::Gitea),
            states: vec![PullRequestStatus::Open],
            reviewer: Some("scarabeus_iv".to_string()),
            targets: vec![("opensuse".to_string(), "geectl".to_string())],
            ..Default::default()
        };
        let summaries = client.search(&query).unwrap().summaries;
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].target.repository, "openSUSE/geectl");
        // A target set without the repo drops it with no
        // read-back canned.
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/user",
                "{\"login\": \"scarabeus_iv\"}",
            )
            .with_get(
            "https://src.opensuse.org/api/v1/repos/issues/search?type=pulls&state=open&review_requested=true&page=1&limit=50",
            &format!("[{}]", issue_json(122, "open", false, "scarabeusiv")),
        );
        let gitea = gitea_client(&http);
        let client = PullRequestClient::new(None, Some(&gitea));
        let query = PullRequestSearch {
            targets: vec![("openSUSE".to_string(), "freshcrab".to_string())],
            ..query
        };
        assert!(client.search(&query).unwrap().summaries.is_empty());
    }

    #[test]
    fn search_gitea_skips_a_failed_read_back_and_reports_it() {
        // A read-back that fails as not-found skips that item and
        // reports it instead of failing the whole search: the surviving
        // item still carries its endpoints, and the skipped item
        // carries the reference and the error.
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/issues/search?type=pulls&state=all&page=1&limit=50",
                &format!(
                    "[{}, {}]",
                    issue_json(122, "open", false, "scarabeusiv"),
                    issue_json(123, "open", false, "scarabeusiv"),
                ),
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                PR_JSON,
            )
            .with_get_error(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/123",
                ErrorKind::NotFound,
            );
        let gitea = gitea_client(&http);
        let client = PullRequestClient::new(None, Some(&gitea));
        let query = PullRequestSearch {
            backend: Some(PullRequestBackend::Gitea),
            states: vec![PullRequestStatus::Open, PullRequestStatus::Merged],
            ..Default::default()
        };
        let result = client.search(&query).unwrap();
        assert_eq!(result.summaries.len(), 1);
        assert_eq!(
            result.summaries[0].reference,
            PullRequestRef::Gitea {
                owner: "openSUSE".to_string(),
                repo: "geectl".to_string(),
                number: 122,
            }
        );
        assert_eq!(result.skipped_items.len(), 1);
        assert_eq!(
            result.skipped_items[0].reference,
            PullRequestRef::Gitea {
                owner: "openSUSE".to_string(),
                repo: "geectl".to_string(),
                number: 123,
            }
        );
        assert_eq!(result.skipped_items[0].kind, ErrorKind::NotFound);
        assert!(
            !result.skipped_items[0].error.is_empty(),
            "the skipped item must carry the error: {:?}",
            result.skipped_items[0]
        );
    }

    #[test]
    fn search_gitea_keeps_an_unavailable_target_branch_read_back() {
        // A read-back whose target branch does not resolve answers
        // an empty base SHA: the read succeeds with the revision
        // unavailable, so the search keeps the item instead of
        // aborting — only a not-found read-back skips, and only a
        // systemic failure aborts.
        let unavailable_target = PR_JSON.replace(
            "\"base\": {\"label\": \"main\", \"ref\": \"main\", \"sha\": \"e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa\"",
            "\"base\": {\"label\": \"main\", \"ref\": \"main\", \"sha\": \"\"",
        );
        assert_ne!(unavailable_target, PR_JSON);
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/issues/search?type=pulls&state=all&page=1&limit=50",
                &format!("[{}]", issue_json(122, "open", false, "scarabeusiv")),
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                &unavailable_target,
            );
        let gitea = gitea_client(&http);
        let client = PullRequestClient::new(None, Some(&gitea));
        let query = PullRequestSearch {
            backend: Some(PullRequestBackend::Gitea),
            states: vec![PullRequestStatus::Open, PullRequestStatus::Merged],
            ..Default::default()
        };
        let result = client.search(&query).unwrap();
        assert_eq!(result.summaries.len(), 1);
        assert_eq!(result.skipped_items.len(), 0);
        assert_eq!(result.summaries[0].target.repository, "openSUSE/geectl");
        assert_eq!(result.summaries[0].target.branch.as_deref(), Some("main"));
        assert_eq!(result.summaries[0].target.commit, None);
    }

    #[test]
    fn search_gitea_propagates_a_systemic_read_back_failure() {
        // Only a not-found read-back skips: a server failure
        // aborts the search instead of landing in `skipped_items`
        // with exit 0 and partial results.
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/issues/search?type=pulls&state=all&page=1&limit=50",
                &format!(
                    "[{}, {}]",
                    issue_json(122, "open", false, "scarabeusiv"),
                    issue_json(123, "open", false, "scarabeusiv"),
                ),
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                PR_JSON,
            )
            .with_get_error(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/123",
                ErrorKind::ServerError,
            );
        let gitea = gitea_client(&http);
        let client = PullRequestClient::new(None, Some(&gitea));
        let query = PullRequestSearch {
            backend: Some(PullRequestBackend::Gitea),
            states: vec![PullRequestStatus::Open, PullRequestStatus::Merged],
            ..Default::default()
        };
        let err = client.search(&query).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn search_gitea_read_back_stops_past_the_cap() {
        // The global search reads each surviving item back, so
        // the read-backs are bounded: past 1000 the search fails
        // naming the search to narrow, and the 1001st item is
        // never read.
        let mut issues = Vec::new();
        for number in 1..=1001u64 {
            issues.push(issue_json(number, "open", false, "scarabeusiv"));
        }
        let mut http = FakeHttp::new();
        for page in 1..=21u32 {
            let start = ((page - 1) * 50) as usize;
            let end = (start + 50).min(issues.len());
            let url = format!(
                "https://src.opensuse.org/api/v1/repos/issues/search?type=pulls&state=all&page={page}&limit=50"
            );
            http = http.with_get(&url, &format!("[{}]", issues[start..end].join(", ")));
        }
        for number in 1..=1000u64 {
            let url =
                format!("https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/{number}");
            let pr = PR_JSON.replace("\"number\": 122", &format!("\"number\": {number}"));
            http = http.with_get(&url, &pr);
        }
        let gitea = gitea_client(&http);
        let client = PullRequestClient::new(None, Some(&gitea));
        let query = PullRequestSearch {
            backend: Some(PullRequestBackend::Gitea),
            states: vec![PullRequestStatus::Open, PullRequestStatus::Merged],
            ..Default::default()
        };
        let err = client.search(&query).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::SearchTooBroad);
        assert_eq!(
            http.get_calls()
                .iter()
                .filter(|(url, _)| url.contains("/pulls/"))
                .count(),
            1000
        );
    }

    #[test]
    fn search_gitea_stops_past_the_endpoint_page_cap() {
        // The search-endpoint read is bounded like the read-backs:
        // 100 full pages in, the 101st page is fetched to prove
        // the search is longer — one more issue on it fails
        // naming the search to narrow, before any read-back, so
        // the read-back cap never gets a chance to trip.
        let mut issues = Vec::new();
        for number in 1..=5001u64 {
            issues.push(issue_json(number, "open", false, "scarabeusiv"));
        }
        let mut http = FakeHttp::new();
        for page in 1..=101u32 {
            let start = ((page - 1) * 50) as usize;
            let end = (start + 50).min(issues.len());
            let url = format!(
                "https://src.opensuse.org/api/v1/repos/issues/search?type=pulls&state=open&page={page}&limit=50"
            );
            http = http.with_get(&url, &format!("[{}]", issues[start..end].join(", ")));
        }
        let gitea = gitea_client(&http);
        let client = PullRequestClient::new(None, Some(&gitea));
        let query = PullRequestSearch {
            backend: Some(PullRequestBackend::Gitea),
            ..Default::default()
        };
        let err = client.search(&query).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::SearchTooBroad);
        assert!(
            err.to_string()
                .contains("exceeds the bounded read of 100 pages"),
            "the bound error must be the endpoint bound, not the read-back cap; got {err}"
        );
        assert_eq!(http.get_calls().len(), 101);
    }

    #[test]
    fn search_gitea_closed_reads_closed() {
        // The Gitea side of the closed asymmetry: `--state closed`
        // queries the closed wire state and the summaries report
        // as `closed`, unlike the OBS arm, which reports declined.
        let closed_124 = PR_JSON
            .replace("\"number\": 122", "\"number\": 124")
            .replace("\"state\": \"open\"", "\"state\": \"closed\"");
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/issues/search?type=pulls&state=closed&page=1&limit=50",
                &format!("[{}]", issue_json(124, "closed", false, "scarabeusiv")),
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/124",
                &closed_124,
            );
        let gitea = gitea_client(&http);
        let client = PullRequestClient::new(None, Some(&gitea));
        let query = PullRequestSearch {
            backend: Some(PullRequestBackend::Gitea),
            states: vec![PullRequestStatus::Closed],
            ..Default::default()
        };
        let summaries = client.search(&query).unwrap().summaries;
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].status, PullRequestStatus::Closed);
        assert_eq!(summaries[0].source.repository, "scarabeusiv/geectl");
    }

    #[test]
    fn search_gitea_scopes_creator_server_side() {
        // The creator reaches the server as `created_by`: the
        // mock URL pins the parameter, so a search that dropped
        // it would answer nothing. The answer carries another
        // author's pull request too, so the client-side retain
        // is what drops it: an older server silently ignoring
        // `created_by` still answers only the creator.
        let plusky_123 = PR_JSON
            .replace("\"number\": 122", "\"number\": 123")
            .replace("\"login\": \"scarabeusiv\"", "\"login\": \"plusky\"");
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/issues/search?type=pulls&state=open&created_by=plusky&page=1&limit=50",
                &format!(
                    "[{}, {}]",
                    issue_json(123, "open", false, "plusky"),
                    issue_json(124, "open", false, "scarabeusiv"),
                ),
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/123",
                &plusky_123,
            );
        let gitea = gitea_client(&http);
        let client = PullRequestClient::new(None, Some(&gitea));
        let query = PullRequestSearch {
            backend: Some(PullRequestBackend::Gitea),
            creator: Some("plusky".to_string()),
            ..Default::default()
        };
        let summaries = client.search(&query).unwrap().summaries;
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].author, "plusky");
        assert_eq!(
            summaries[0].reference,
            PullRequestRef::Gitea {
                owner: "openSUSE".to_string(),
                repo: "geectl".to_string(),
                number: 123,
            }
        );
    }

    #[test]
    fn search_gitea_repo_scoped_creator_filters_client_side() {
        // The repo-scoped list has no author filter, so the
        // creator is still filtered client-side there: the list
        // answers every pull request of the repo and the retain
        // drops the other authors.
        let other = PR_JSON
            .replace("\"number\": 122", "\"number\": 123")
            .replace("\"login\": \"scarabeusiv\"", "\"login\": \"plusky\"");
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls?state=open&page=1&limit=50",
            &format!("[{PR_JSON}, {other}]"),
        );
        let gitea = gitea_client(&http);
        let client = PullRequestClient::new(None, Some(&gitea));
        let query = PullRequestSearch {
            backend: Some(PullRequestBackend::Gitea),
            repo: Some(("openSUSE".to_string(), "geectl".to_string())),
            creator: Some("plusky".to_string()),
            ..Default::default()
        };
        let summaries = client.search(&query).unwrap().summaries;
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].author, "plusky");
    }

    #[test]
    fn search_runs_obs_first_then_gitea() {
        let collection = format!("<collection matches=\"1\">\n{REQUEST_XML}\n</collection>");
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/search/request?match=state%5B%40name%3D%27new%27%20or%20%40name%3D%27review%27%20or%20%40name%3D%27declined%27%5D",
                &collection,
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/issues/search?type=pulls&state=open&page=1&limit=50",
                &format!("[{}]", issue_json(122, "open", false, "scarabeusiv")),
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                PR_JSON,
            );
        let obs = obs_client(&http);
        let gitea = gitea_client(&http);
        let client = PullRequestClient::new(Some(&obs), Some(&gitea));
        let summaries = client
            .search(&PullRequestSearch::default())
            .unwrap()
            .summaries;
        assert_eq!(summaries.len(), 2);
        assert_eq!(summaries[0].reference, PullRequestRef::Obs(123));
        assert_eq!(
            summaries[1].reference,
            PullRequestRef::Gitea {
                owner: "openSUSE".to_string(),
                repo: "geectl".to_string(),
                number: 122,
            }
        );
    }

    #[test]
    fn search_backend_scopes_to_one_arm() {
        // OBS only, no Gitea arm at all: the search never touches
        // the missing arm.
        let collection = format!("<collection matches=\"1\">\n{REQUEST_XML}\n</collection>");
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/search/request?match=state%5B%40name%3D%27new%27%20or%20%40name%3D%27review%27%20or%20%40name%3D%27declined%27%5D",
            &collection,
        );
        let obs = obs_client(&http);
        let client = PullRequestClient::new(Some(&obs), None);
        let query = PullRequestSearch {
            backend: Some(PullRequestBackend::Obs),
            ..Default::default()
        };
        assert_eq!(client.search(&query).unwrap().summaries.len(), 1);

        // Gitea only, no OBS arm at all.
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/issues/search?type=pulls&state=open&page=1&limit=50",
                &format!("[{}]", issue_json(122, "open", false, "scarabeusiv")),
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                PR_JSON,
            );
        let gitea = gitea_client(&http);
        let client = PullRequestClient::new(None, Some(&gitea));
        let query = PullRequestSearch {
            backend: Some(PullRequestBackend::Gitea),
            ..Default::default()
        };
        assert_eq!(client.search(&query).unwrap().summaries.len(), 1);
    }

    #[test]
    fn search_without_backend_runs_the_configured_arm() {
        // No backend means both arms run — but an arm without
        // credentials is skipped, so the search returns the
        // configured arm's results instead of failing on the
        // missing one. Only a search with no arm at all fails
        // closed.
        let collection = format!("<collection matches=\"1\">\n{REQUEST_XML}\n</collection>");
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/search/request?match=state%5B%40name%3D%27new%27%20or%20%40name%3D%27review%27%20or%20%40name%3D%27declined%27%5D",
                &collection,
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/issues/search?type=pulls&state=open&page=1&limit=50",
                &format!("[{}]", issue_json(122, "open", false, "scarabeusiv")),
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                PR_JSON,
            );
        let obs = obs_client(&http);
        let gitea = gitea_client(&http);
        let query = PullRequestSearch::default();
        // OBS only: the unscoped search runs the OBS arm and
        // names Gitea as skipped in the result.
        let result = PullRequestClient::new(Some(&obs), None)
            .search(&query)
            .unwrap();
        let summaries = result.summaries;
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].reference, PullRequestRef::Obs(123));
        assert_eq!(result.searched, vec![PullRequestBackend::Obs]);
        assert_eq!(result.skipped, vec![PullRequestBackend::Gitea]);
        // Gitea only: the mirror case.
        let result = PullRequestClient::new(None, Some(&gitea))
            .search(&query)
            .unwrap();
        let summaries = result.summaries;
        assert_eq!(summaries.len(), 1);
        assert_eq!(
            summaries[0].reference,
            PullRequestRef::Gitea {
                owner: "openSUSE".to_string(),
                repo: "geectl".to_string(),
                number: 122,
            }
        );
        assert_eq!(result.searched, vec![PullRequestBackend::Gitea]);
        assert_eq!(result.skipped, vec![PullRequestBackend::Obs]);
        // No arms at all: the search fails closed naming the
        // OBS credentials, the first arm in scope.
        let err = PullRequestClient::new(None, None)
            .search(&query)
            .expect_err("a search without arms must fail");
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        assert!(
            err.to_string().contains("OBS credentials"),
            "the missing-arm error must name the credentials; got {err}"
        );
    }

    #[test]
    fn search_repo_scoped_search_needs_the_gitea_backend() {
        // A repo scopes the Gitea arm only: with no backend, or
        // with the OBS backend, the repo filter would be silently
        // ignored on the OBS arm, so the search fails as invalid
        // input instead. No HTTP call runs: the fake has no canned
        // responses, so any arm running would fail with a network
        // error, not the invalid-input error asserted here.
        let http = FakeHttp::new();
        let obs = obs_client(&http);
        let gitea = gitea_client(&http);
        let client = PullRequestClient::new(Some(&obs), Some(&gitea));
        for backend in [None, Some(PullRequestBackend::Obs)] {
            let query = PullRequestSearch {
                backend,
                repo: Some(("openSUSE".to_string(), "geectl".to_string())),
                ..Default::default()
            };
            let err = client
                .search(&query)
                .expect_err("a repo-scoped search without the Gitea backend must fail");
            assert_eq!(err.kind(), ErrorKind::UnsupportedFlagForBackend);
        }
    }

    #[test]
    fn search_gitea_scopes_reviewer_server_side() {
        // The reviewer reaches the server as `review_requested`
        // once the login matches the token owner: the mock URLs
        // pin both the owner read and the parameter, so a search
        // that sent the wrong parameter would answer nothing. The
        // answer carries pull requests whose review was requested
        // of the token owner, whatever their author.
        let plusky_122 = PR_JSON.replace("\"login\": \"scarabeusiv\"", "\"login\": \"plusky\"");
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/user",
                "{\"login\": \"scarabeus_iv\", \"full_name\": \"Tomáš Chvátal\", \"email\": \"tomas.chvatal@gmail.com\"}",
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/issues/search?type=pulls&state=open&review_requested=true&page=1&limit=50",
                &format!("[{}]", issue_json(122, "open", false, "plusky")),
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                &plusky_122,
            );
        let gitea = gitea_client(&http);
        let client = PullRequestClient::new(None, Some(&gitea));
        let query = PullRequestSearch {
            backend: Some(PullRequestBackend::Gitea),
            reviewer: Some("scarabeus_iv".to_string()),
            ..Default::default()
        };
        let summaries = client.search(&query).unwrap().summaries;
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].author, "plusky");
    }

    #[test]
    fn search_gitea_scopes_creator_and_reviewer_server_side() {
        // Creator and reviewer combine: both reach the server
        // (`created_by` and `review_requested`), so the answer
        // carries the creator's pull requests with review
        // requested of the token owner.
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/user",
                "{\"login\": \"scarabeus_iv\", \"full_name\": \"Tomáš Chvátal\", \"email\": \"tomas.chvatal@gmail.com\"}",
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/issues/search?type=pulls&state=open&created_by=plusky&review_requested=true&page=1&limit=50",
                &format!("[{}]", issue_json(123, "open", false, "plusky")),
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/123",
                &PR_JSON
                    .replace("\"number\": 122", "\"number\": 123")
                    .replace("\"login\": \"scarabeusiv\"", "\"login\": \"plusky\""),
            );
        let gitea = gitea_client(&http);
        let client = PullRequestClient::new(None, Some(&gitea));
        let query = PullRequestSearch {
            backend: Some(PullRequestBackend::Gitea),
            creator: Some("plusky".to_string()),
            reviewer: Some("scarabeus_iv".to_string()),
            ..Default::default()
        };
        let summaries = client.search(&query).unwrap().summaries;
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].author, "plusky");
    }

    #[test]
    fn search_reviewer_other_than_token_owner_fails() {
        // The server filters review requests for the
        // authenticated user only, so a reviewer naming anyone
        // else fails as invalid input instead of searching
        // unfiltered: no search call runs, so the fake needs no
        // canned search response.
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/user",
            "{\"login\": \"scarabeus_iv\", \"full_name\": \"Tomáš Chvátal\", \"email\": \"tomas.chvatal@gmail.com\"}",
        );
        let gitea = gitea_client(&http);
        let client = PullRequestClient::new(None, Some(&gitea));
        let query = PullRequestSearch {
            backend: Some(PullRequestBackend::Gitea),
            reviewer: Some("plusky".to_string()),
            ..Default::default()
        };
        let err = client
            .search(&query)
            .expect_err("a reviewer other than the token owner must fail");
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
    }

    #[test]
    fn search_unscoped_reviewer_other_than_token_owner_fails_fast() {
        // An unscoped reviewer naming anyone but the token owner
        // fails before either arm runs: the OBS search never runs
        // (no canned OBS response), so its hits are not collected
        // and then discarded — the error names the OBS-only
        // spelling instead.
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/user",
            "{\"login\": \"scarabeus_iv\", \"full_name\": \"Tomáš Chvátal\", \"email\": \"tomas.chvatal@gmail.com\"}",
        );
        let obs = obs_client(&http);
        let gitea = gitea_client(&http);
        let client = PullRequestClient::new(Some(&obs), Some(&gitea));
        let query = PullRequestSearch {
            reviewer: Some("plusky".to_string()),
            ..Default::default()
        };
        let err = client
            .search(&query)
            .expect_err("an unscoped reviewer other than the token owner must fail fast");
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.to_string().contains("--backend obs"));
    }

    #[test]
    fn search_reviewer_and_repo_scopes_to_both() {
        // A reviewer-scoped repo search runs the global search
        // (the repo-scoped list has no reviewer filter) and the
        // retain scopes it to the repo: the answer carries a
        // pull request from another repo too, and only the
        // scoped repo survives.
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/user",
                "{\"login\": \"scarabeus_iv\", \"full_name\": \"Tomáš Chvátal\", \"email\": \"tomas.chvatal@gmail.com\"}",
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/issues/search?type=pulls&state=open&review_requested=true&page=1&limit=50",
                &format!(
                    "[{}, {}]",
                    issue_json(122, "open", false, "plusky"),
                    issue_json_in(123, "open", false, "plusky", "openSUSE/other"),
                ),
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                &PR_JSON.replace("\"login\": \"scarabeusiv\"", "\"login\": \"plusky\""),
            );
        let gitea = gitea_client(&http);
        let client = PullRequestClient::new(None, Some(&gitea));
        let query = PullRequestSearch {
            backend: Some(PullRequestBackend::Gitea),
            repo: Some(("openSUSE".to_string(), "geectl".to_string())),
            reviewer: Some("scarabeus_iv".to_string()),
            ..Default::default()
        };
        let summaries = client.search(&query).unwrap().summaries;
        assert_eq!(summaries.len(), 1);
        assert_eq!(
            summaries[0].reference,
            PullRequestRef::Gitea {
                owner: "openSUSE".to_string(),
                repo: "geectl".to_string(),
                number: 122,
            }
        );
    }

    #[test]
    fn status_parses_its_spellings() {
        for (spelling, status) in [
            ("open", PullRequestStatus::Open),
            ("merged", PullRequestStatus::Merged),
            ("declined", PullRequestStatus::Declined),
            ("withdrawn", PullRequestStatus::Withdrawn),
            ("closed", PullRequestStatus::Closed),
            ("superseded", PullRequestStatus::Superseded),
            ("deleted", PullRequestStatus::Deleted),
        ] {
            assert_eq!(spelling.parse::<PullRequestStatus>().unwrap(), status);
            assert_eq!(status.as_str(), spelling);
        }
        for invalid in ["", "new", "review", "OPEN", "accepted", "revoked"] {
            assert!(
                invalid.parse::<PullRequestStatus>().is_err(),
                "{invalid:?} must not parse as a pull-request state"
            );
        }
    }

    #[test]
    fn backend_parses_its_spellings() {
        assert_eq!(
            "obs".parse::<PullRequestBackend>().unwrap(),
            PullRequestBackend::Obs
        );
        assert_eq!(
            "gitea".parse::<PullRequestBackend>().unwrap(),
            PullRequestBackend::Gitea
        );
        assert_eq!(PullRequestBackend::Obs.as_str(), "obs");
        assert_eq!(PullRequestBackend::Gitea.as_str(), "gitea");
        for invalid in ["", "github", "OBS", "gitea "] {
            assert!(
                invalid.parse::<PullRequestBackend>().is_err(),
                "{invalid:?} must not parse as a pull-request backend"
            );
        }
    }

    #[test]
    fn state_mapping_covers_every_unified_state() {
        // OBS arm: Open reads new/review, Closed reads declined
        // like Declined, the rest read as themselves; an empty
        // filter leaves the search at its default.
        assert_eq!(obs_states_for(&[]), None);
        assert_eq!(
            obs_states_for(&[PullRequestStatus::Open]),
            Some(vec![RequestState::New, RequestState::Review])
        );
        assert_eq!(
            obs_states_for(&[PullRequestStatus::Declined, PullRequestStatus::Closed]),
            Some(vec![RequestState::Declined])
        );
        assert_eq!(
            obs_states_for(&[PullRequestStatus::Withdrawn]),
            Some(vec![RequestState::Revoked])
        );
        assert_eq!(
            obs_states_for(&[PullRequestStatus::Superseded, PullRequestStatus::Deleted]),
            Some(vec![RequestState::Superseded, RequestState::Deleted])
        );
        // Gitea arm: open alone, closed alone, mixed, default.
        assert_eq!(gitea_state_for(&[]), GiteaPullRequestState::Open);
        assert_eq!(
            gitea_state_for(&[PullRequestStatus::Open]),
            GiteaPullRequestState::Open
        );
        assert_eq!(
            gitea_state_for(&[PullRequestStatus::Merged]),
            GiteaPullRequestState::Closed
        );
        assert_eq!(
            gitea_state_for(&[PullRequestStatus::Open, PullRequestStatus::Closed]),
            GiteaPullRequestState::All
        );
    }

    // --- Review-level act tests ---

    fn act_client<'a>(
        obs: Option<&'a ObsClient<'a>>,
        gitea: Option<&'a GiteaClient<'a>>,
    ) -> PullRequestClient<'a> {
        PullRequestClient::new(obs, gitea)
    }

    fn obs_ref() -> PullRequestRef {
        PullRequestRef::Obs(1398977)
    }

    fn gitea_ref() -> PullRequestRef {
        PullRequestRef::Gitea {
            owner: "openSUSE".to_string(),
            repo: "geectl".to_string(),
            number: 122,
        }
    }

    fn review_json(login: &str, state: &str) -> String {
        format!(
            r#"{{"id": 1, "user": {{"login": "{login}"}}, "state": "{state}", "body": "", "dismissed": false, "submitted_at": "2026-11-22T19:52:58Z"}}"#
        )
    }

    /// A reviews list with a pending user (bob), a pending team
    /// (probe-team), and a decided review (plusky, APPROVED).
    fn pending_reviews_json() -> String {
        pending_reviews_json_keeping(true, true)
    }

    /// The pending-reviews list after a cancel: the kept pending
    /// entries plus the decided review, so the verification
    /// re-read answers the state the cancel left behind.
    fn pending_reviews_json_keeping(user: bool, team: bool) -> String {
        let mut entries = Vec::new();
        if user {
            entries.push(
                r#"{"id": 1, "user": {"login": "bob"}, "state": "REQUEST_REVIEW", "body": "", "dismissed": false}"#,
            );
        }
        if team {
            entries.push(
                r#"{"id": 2, "user": null, "team": {"id": 3, "name": "probe-team", "description": "", "permission": "none", "units": [], "units_map": {}, "includes_all_repositories": false, "can_create_org_repo": false}, "state": "REQUEST_REVIEW", "body": "", "dismissed": false}"#,
            );
        }
        entries.push(
            r#"{"id": 3, "user": {"login": "plusky"}, "state": "APPROVED", "body": "", "dismissed": false}"#,
        );
        format!("[{}]", entries.join(", "))
    }

    fn comments_xml() -> String {
        r#"<comments request="1398977"><comment id="7" who="scarabeus_iv" when="2026-11-22T19:52:58Z">Looks good.</comment></comments>"#
            .to_string()
    }

    #[test]
    fn approve_obs_posts_changereviewstate_as_the_acting_user() {
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/request/1398977?cmd=changereviewstate&newstate=accepted&by_user=scarabeus_iv",
            "<status code=\"ok\" />",
        );
        let obs = obs_client(&http);
        let opinion = act_client(Some(&obs), None)
            .approve(
                &obs_ref(),
                None,
                Some("Looks good."),
                None,
                &DryRun::new(false),
            )
            .unwrap()
            .unwrap();
        assert_eq!(opinion.reviewer, "user scarabeus_iv");
        assert_eq!(opinion.state, OpinionState::Approved);
        assert_eq!(opinion.comment, "Looks good.");
        let calls = http.post_calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].1, "Looks good.");
        assert!(calls[0].2);
    }

    #[test]
    fn approve_obs_as_a_group_carries_the_group() {
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/request/1398977?cmd=changereviewstate&newstate=accepted&by_group=reviewers",
            "<status code=\"ok\" />",
        );
        let obs = obs_client(&http);
        let target = ReviewTarget::new(None, Some("reviewers"), None, None).unwrap();
        let opinion = act_client(Some(&obs), None)
            .approve(
                &obs_ref(),
                Some(&target),
                Some("Looks good."),
                None,
                &DryRun::new(false),
            )
            .unwrap()
            .unwrap();
        assert_eq!(opinion.reviewer, "group reviewers");
        assert_eq!(opinion.group.as_deref(), Some("reviewers"));
        assert_eq!(opinion.team_id, None);
        assert_eq!(opinion.state, OpinionState::Approved);
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn approve_obs_dry_run_posts_nothing() {
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/request/1398977?cmd=changereviewstate&newstate=accepted&by_user=scarabeus_iv",
            "<status code=\"ok\" />",
        );
        let obs = obs_client(&http);
        let dry = DryRun::new(true);
        let opinion = act_client(Some(&obs), None)
            .approve(&obs_ref(), None, Some("Looks good."), None, &dry)
            .unwrap();
        assert!(opinion.is_none());
        assert!(http.post_calls().is_empty());
        assert_eq!(dry.plan().len(), 1);
        assert!(dry.plan()[0].contains("to accepted"));
    }

    #[test]
    fn request_changes_obs_posts_declined() {
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/request/1398977?cmd=changereviewstate&newstate=declined&by_user=scarabeus_iv",
            "<status code=\"ok\" />",
        );
        let obs = obs_client(&http);
        let opinion = act_client(Some(&obs), None)
            .request_changes(
                &obs_ref(),
                None,
                Some("Needs work."),
                None,
                &DryRun::new(false),
            )
            .unwrap()
            .unwrap();
        assert_eq!(opinion.state, OpinionState::ChangesRequested);
        assert_eq!(opinion.comment, "Needs work.");
    }

    #[test]
    fn approve_obs_with_an_explicit_target_uses_it() {
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/request/1398977?cmd=changereviewstate&newstate=accepted&by_user=Admin",
            "<status code=\"ok\" />",
        );
        let obs = obs_client(&http);
        let target = ReviewTarget::new(Some("Admin"), None, None, None).unwrap();
        let opinion = act_client(Some(&obs), None)
            .approve(&obs_ref(), Some(&target), None, None, &DryRun::new(false))
            .unwrap()
            .unwrap();
        assert_eq!(opinion.reviewer, "user Admin");
        assert_eq!(opinion.comment, "");
    }

    #[test]
    fn approve_gitea_posts_the_event() {
        let http = FakeHttp::new().with_post(
            "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/reviews",
            &review_json("plusky", "APPROVED").replace(r#""body": """#, r#""body": "Looks good.""#),
        );
        let gitea = gitea_client(&http);
        let opinion = act_client(None, Some(&gitea))
            .approve(
                &gitea_ref(),
                None,
                Some("Looks good."),
                None,
                &DryRun::new(false),
            )
            .unwrap()
            .unwrap();
        assert_eq!(opinion.reviewer, "plusky");
        assert_eq!(opinion.state, OpinionState::Approved);
        let calls = http.post_calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].1, r#"{"event":"APPROVED","body":"Looks good."}"#);
    }

    #[test]
    fn approve_gitea_pin_refuses_when_the_head_revision_is_unavailable() {
        // The pin consumes the head SHA: when the server reports
        // no head revision, the pin cannot be checked — refuse
        // naming the missing revision, not a mismatch against an
        // empty head, and post nothing.
        let unavailable_head = PR_JSON.replace(
            "\"head\": {\"label\": \"scarabeusiv:change-review-state\", \"ref\": \"change-review-state\", \"sha\": \"e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa\"",
            "\"head\": {\"label\": \"scarabeusiv:change-review-state\", \"ref\": \"change-review-state\", \"sha\": \"\"",
        );
        assert_ne!(unavailable_head, PR_JSON);
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
            &unavailable_head,
        );
        let gitea = gitea_client(&http);
        let err = act_client(None, Some(&gitea))
            .approve(
                &gitea_ref(),
                None,
                Some("Looks good."),
                Some(HEAD_SHA),
                &DryRun::new(false),
            )
            .expect_err("a --commit pin with no head revision to check against must fail");
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(err.to_string().contains("no head revision"));
        assert!(
            !err.to_string().contains("deleted"),
            "the refusal names the missing revision, not a cause: {}",
            err
        );
        assert_eq!(http.post_calls().len(), 0);
    }

    #[test]
    fn approve_gitea_refuses_a_target() {
        let http = FakeHttp::new();
        let gitea = gitea_client(&http);
        let target = ReviewTarget::new(Some("bob"), None, None, None).unwrap();
        let err = act_client(None, Some(&gitea))
            .approve(&gitea_ref(), Some(&target), None, None, &DryRun::new(false))
            .expect_err("a target on a Gitea ref must fail");
        assert_eq!(err.kind(), ErrorKind::UnsupportedFlagForBackend);
        assert!(err.to_string().contains("--user bob"));
        let target = ReviewTarget::new(None, Some("reviewers"), None, None).unwrap();
        let err = act_client(None, Some(&gitea))
            .approve(&gitea_ref(), Some(&target), None, None, &DryRun::new(false))
            .expect_err("a group target on a Gitea ref must fail");
        assert_eq!(err.kind(), ErrorKind::UnsupportedFlagForBackend);
        assert!(err.to_string().contains("--group reviewers"));
        let target = ReviewTarget::new(None, None, Some("openSUSE:Factory"), None).unwrap();
        let err = act_client(None, Some(&gitea))
            .approve(&gitea_ref(), Some(&target), None, None, &DryRun::new(false))
            .expect_err("a project target on a Gitea ref must fail");
        assert_eq!(err.kind(), ErrorKind::UnsupportedFlagForBackend);
        assert!(err.to_string().contains("--project openSUSE:Factory"));
        // `ReviewTarget::new` refuses a package without its project,
        // so a package-only target is built literally: the only way
        // to reach the package branch of the refusal.
        let target = ReviewTarget {
            by_user: None,
            by_group: None,
            by_project: None,
            by_package: Some("vim".to_string()),
        };
        let err = act_client(None, Some(&gitea))
            .approve(&gitea_ref(), Some(&target), None, None, &DryRun::new(false))
            .expect_err("a package target on a Gitea ref must fail");
        assert_eq!(err.kind(), ErrorKind::UnsupportedFlagForBackend);
        assert!(err.to_string().contains("--package vim"));
    }

    const HEAD_SHA: &str = "e490820bfabf010f5f267335067a52757aca72af";
    const OTHER_SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    /// `PR_JSON` with the head commit replaced: the first
    /// `"sha"` in the fixture is the head (the head object
    /// precedes the base), so replacing one occurrence touches
    /// the head only and the base keeps its SHA.
    fn pr_json_with_head(head: &str) -> String {
        PR_JSON.replacen(
            "\"sha\": \"e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa\"",
            &format!("\"sha\": \"{head}\""),
            1,
        )
    }

    #[test]
    fn diff_obs_delegates_to_request_diff() {
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/request/1398977?cmd=diff",
            "diff --git a/foo b/foo\n",
        );
        let obs = obs_client(&http);
        let diff = PullRequestClient::new(Some(&obs), None)
            .diff(&obs_ref(), false)
            .unwrap();
        assert_eq!(diff, "diff --git a/foo b/foo\n");
    }

    #[test]
    fn diff_obs_xml_passes_view_xml() {
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/request/1398977?cmd=diff&view=xml",
            "<request id=\"1398977\"></request>",
        );
        let obs = obs_client(&http);
        let diff = PullRequestClient::new(Some(&obs), None)
            .diff(&obs_ref(), true)
            .unwrap();
        assert_eq!(diff, "<request id=\"1398977\"></request>");
    }

    #[test]
    fn diff_gitea_returns_the_unified_diff() {
        let diff = "diff --git a/foo.txt b/foo.txt\n--- a/foo.txt\n+++ b/foo.txt\n@@ -1 +1 @@\n-old\n+new\n";
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122.diff",
            diff,
        );
        let gitea = gitea_client(&http);
        let got = PullRequestClient::new(None, Some(&gitea))
            .diff(&gitea_ref(), false)
            .unwrap();
        assert_eq!(got, diff);
    }

    #[test]
    fn diff_gitea_with_xml_is_refused() {
        let http = FakeHttp::new();
        let gitea = gitea_client(&http);
        let err = PullRequestClient::new(None, Some(&gitea))
            .diff(&gitea_ref(), true)
            .expect_err("--xml on a Gitea ref must fail");
        assert_eq!(err.kind(), ErrorKind::UnsupportedFlagForBackend);
        assert!(err.to_string().contains("--xml"));
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn action_diffs_obs_carry_per_action_target_revision_and_diff() {
        let xml = r#"<request creator="alice" id="1398977">
  <action type="submit">
    <source project="home:alice" package="foo" rev="3"/>
    <target project="devel:example" package="foo"/>
    <sourcediff key="aaa">
      <old project="devel:example" package="foo" rev="7" srcmd5="11111111111111111111111111111111"/>
      <new project="home:alice" package="foo" rev="3" srcmd5="22222222222222222222222222222222"/>
      <files><file state="changed"><old name="foo.spec" md5="33333333333333333333333333333333" size="1"/><new name="foo.spec" md5="44444444444444444444444444444444" size="2"/><diff lines="1">+x
</diff></file></files>
    </sourcediff>
  </action>
  <action type="add_role">
    <target project="devel:example" package="bar"/>
    <person name="bob" role="maintainer"/>
  </action>
  <state name="new" when="2026-12-27T00:00:00" who="alice"/>
</request>"#;
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/request/1398977?cmd=diff&view=xml",
            xml,
        );
        let obs = obs_client(&http);
        let diffs = PullRequestClient::new(Some(&obs), None)
            .action_diffs(&obs_ref())
            .expect("action diffs read");
        assert_eq!(diffs.len(), 2);
        assert_eq!(diffs[0].index, 0);
        assert_eq!(diffs[0].kind, "submit");
        assert_eq!(
            diffs[0].target.commit.as_deref(),
            Some("11111111111111111111111111111111"),
            "target commit is the exact revision the diff was computed against"
        );
        assert_eq!(
            diffs[0].source.commit.as_deref(),
            Some("22222222222222222222222222222222")
        );
        assert_eq!(diffs[0].diff.as_ref().map(|d| d.files.len()), Some(1));
        assert_eq!(diffs[1].kind, "add_role");
        assert!(
            diffs[1].diff.is_none(),
            "a non-differ action carries no diff"
        );
    }

    #[test]
    fn action_diffs_refuses_an_endpoint_beside_a_packageless_side() {
        // The diff endpoint is cross-checked against the
        // action side's parsed coordinates, never skipped
        // because the side names no package and never compared
        // as a formatted string a slash-bearing name can alias:
        // pinning a commit from an unchecked endpoint would
        // bind the consumer to another package's revision.
        let url = "https://api.opensuse.org/request/1398977?cmd=diff&view=xml";
        for action in [
            // Submit with no target, diffing an old endpoint.
            r#"<action type="submit"><source project="home:alice" package="foo" rev="3"/><sourcediff key="k"><old project="devel:example" package="foo" rev="7" srcmd5="11111111111111111111111111111111"/><new project="home:alice" package="foo" rev="3" srcmd5="22222222222222222222222222222222"/><files/></sourcediff></action>"#,
            // Delete of a project-only target whose name
            // aliases the diff endpoint's project/package.
            r#"<action type="delete"><target project="foo/bar"/><sourcediff key="k"><old project="foo" package="bar" rev="7" srcmd5="11111111111111111111111111111111"/><files/></sourcediff></action>"#,
            // Delete carrying a new endpoint beside its empty
            // source side.
            r#"<action type="delete"><target project="devel:example" package="foo"/><sourcediff key="k"><old project="devel:example" package="foo" rev="7" srcmd5="11111111111111111111111111111111"/><new project="home:alice" package="foo" rev="3" srcmd5="22222222222222222222222222222222"/><files/></sourcediff></action>"#,
            // Slash aliasing on the source side: the formatted
            // repositories match, the coordinates do not.
            r#"<action type="submit"><source project="foo/bar" package="baz" rev="3"/><target project="devel:example" package="foo"/><sourcediff key="k"><old project="devel:example" package="foo" rev="7" srcmd5="11111111111111111111111111111111"/><new project="foo" package="bar/baz" rev="3" srcmd5="22222222222222222222222222222222"/><files/></sourcediff></action>"#,
        ] {
            let xml = format!(
                "<request creator=\"alice\" id=\"1398977\">\n  {action}\n  <state name=\"new\" when=\"2026-12-27T00:00:00\" who=\"alice\"/>\n</request>"
            );
            let http = FakeHttp::new().with_post(url, &xml);
            let obs = obs_client(&http);
            let err = PullRequestClient::new(Some(&obs), None)
                .action_diffs(&obs_ref())
                .expect_err("an unchecked diff endpoint must refuse");
            assert_eq!(err.kind(), ErrorKind::ServerError, "action: {action}");
        }
    }

    #[test]
    fn action_diffs_gitea_is_refused() {
        let http = FakeHttp::new();
        let gitea = gitea_client(&http);
        let err = PullRequestClient::new(None, Some(&gitea))
            .action_diffs(&gitea_ref())
            .expect_err("per-action diffs on a Gitea ref must fail");
        assert_eq!(err.kind(), ErrorKind::UnsupportedFlagForBackend);
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn approve_gitea_with_matching_commit_posts_commit_id() {
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                &pr_json_with_head(HEAD_SHA),
            )
            .with_post(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/reviews",
                &review_json("plusky", "APPROVED").replace(
                    r#""body": """#,
                    &format!(r#""body": "Looks good.", "commit_id": "{HEAD_SHA}""#),
                ),
            );
        let gitea = gitea_client(&http);
        let opinion = act_client(None, Some(&gitea))
            .approve(
                &gitea_ref(),
                None,
                Some("Looks good."),
                Some(HEAD_SHA),
                &DryRun::new(false),
            )
            .unwrap()
            .unwrap();
        assert_eq!(opinion.reviewer, "plusky");
        assert_eq!(opinion.state, OpinionState::Approved);
        let calls = http.post_calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(
            calls[0].1,
            format!(
                "{{\"event\":\"APPROVED\",\"body\":\"Looks good.\",\"commit_id\":\"{HEAD_SHA}\"}}"
            )
        );
    }

    #[test]
    fn approve_gitea_with_stale_commit_is_refused() {
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
            &pr_json_with_head(HEAD_SHA),
        );
        let gitea = gitea_client(&http);
        let err = act_client(None, Some(&gitea))
            .approve(
                &gitea_ref(),
                None,
                Some("Looks good."),
                Some(OTHER_SHA),
                &DryRun::new(false),
            )
            .expect_err("a stale commit must fail");
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.to_string().contains(OTHER_SHA));
        assert!(err.to_string().contains(HEAD_SHA));
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn approve_gitea_with_malformed_commit_is_refused() {
        let http = FakeHttp::new();
        let gitea = gitea_client(&http);
        let err = act_client(None, Some(&gitea))
            .approve(
                &gitea_ref(),
                None,
                None,
                Some("not-a-sha"),
                &DryRun::new(false),
            )
            .expect_err("a malformed commit must fail");
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.to_string().contains("not a full commit SHA"));
        assert!(http.get_calls().is_empty());
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn approve_gitea_with_uppercase_commit_is_refused() {
        let http = FakeHttp::new();
        let gitea = gitea_client(&http);
        let err = act_client(None, Some(&gitea))
            .approve(
                &gitea_ref(),
                None,
                None,
                Some("E490820BFABF010F5F267335067A52757ACA72AF"),
                &DryRun::new(false),
            )
            .expect_err("an uppercase commit must fail");
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.to_string().contains("not a full commit SHA"));
        assert!(err.to_string().contains("lowercase"));
        assert!(http.get_calls().is_empty());
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn approve_obs_with_commit_is_refused() {
        let http = FakeHttp::new();
        let obs = obs_client(&http);
        let err = act_client(Some(&obs), None)
            .approve(&obs_ref(), None, None, Some(HEAD_SHA), &DryRun::new(false))
            .expect_err("a commit on an OBS ref must fail");
        assert_eq!(err.kind(), ErrorKind::UnsupportedFlagForBackend);
        assert!(err.to_string().contains("--commit"));
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn approve_gitea_with_commit_dry_run_reads_the_head_but_posts_nothing() {
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                &pr_json_with_head(HEAD_SHA),
            )
            .with_post(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/reviews",
                &review_json("plusky", "APPROVED"),
            );
        let gitea = gitea_client(&http);
        let dry = DryRun::new(true);
        let opinion = act_client(None, Some(&gitea))
            .approve(
                &gitea_ref(),
                None,
                Some("Looks good."),
                Some(HEAD_SHA),
                &dry,
            )
            .unwrap();
        assert!(opinion.is_none());
        assert!(http.post_calls().is_empty());
        assert_eq!(http.get_calls().len(), 1);
        assert_eq!(dry.plan().len(), 1);
        assert!(dry.plan()[0].contains(HEAD_SHA));
    }

    #[test]
    fn comment_obs_re_reads_the_posted_comment() {
        let http = FakeHttp::new()
            .with_post(
                "https://api.opensuse.org/comments/request/1398977",
                "<status code=\"ok\" />",
            )
            .with_get_sequence(
                "https://api.opensuse.org/comments/request/1398977",
                &["<comments request=\"1398977\"></comments>", &comments_xml()],
            );
        let obs = obs_client(&http);
        let comment = act_client(Some(&obs), None)
            .comment(&obs_ref(), "Looks good.", None, None, &DryRun::new(false))
            .unwrap()
            .unwrap();
        assert_eq!(comment.id, 7);
        assert_eq!(comment.author, "scarabeus_iv");
        assert_eq!(comment.body, "Looks good.");
        assert_eq!(comment.parent_id, None);
    }

    #[test]
    fn comment_obs_re_read_without_a_match_is_a_server_error() {
        let http = FakeHttp::new()
            .with_post(
                "https://api.opensuse.org/comments/request/1398977",
                "<status code=\"ok\" />",
            )
            .with_get_sequence(
                "https://api.opensuse.org/comments/request/1398977",
                &[
                    "<comments request=\"1398977\"></comments>",
                    r#"<comments request="1398977"><comment id="7" who="scarabeus_iv" when="2026-11-22T19:52:58Z">Something else.</comment></comments>"#,
                ],
            );
        let obs = obs_client(&http);
        let err = act_client(Some(&obs), None)
            .comment(&obs_ref(), "Looks good.", None, None, &DryRun::new(false))
            .expect_err("a re-read with no matching comment must fail");
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.to_string()
                .contains("found no new comment by scarabeus_iv with the posted text")
        );
    }

    #[test]
    fn comment_obs_re_read_ignores_a_duplicate_older_than_the_baseline() {
        // The baseline read already carries the older duplicate
        // (id 7); the re-read adds the new comment (id 9). The
        // match takes the new one, not the older duplicate.
        let http = FakeHttp::new()
            .with_post(
                "https://api.opensuse.org/comments/request/1398977",
                "<status code=\"ok\" />",
            )
            .with_get_sequence(
                "https://api.opensuse.org/comments/request/1398977",
                &[
                    r#"<comments request="1398977"><comment id="7" who="scarabeus_iv" when="2026-11-22T19:52:58Z">Looks good.</comment></comments>"#,
                    r#"<comments request="1398977"><comment id="7" who="scarabeus_iv" when="2026-11-22T19:52:58Z">Looks good.</comment><comment id="9" who="scarabeus_iv" when="2026-11-22T19:53:58Z">Looks good.</comment></comments>"#,
                ],
            );
        let obs = obs_client(&http);
        let comment = act_client(Some(&obs), None)
            .comment(&obs_ref(), "Looks good.", None, None, &DryRun::new(false))
            .unwrap()
            .unwrap();
        assert_eq!(comment.id, 9);
        assert_eq!(comment.author, "scarabeus_iv");
        assert_eq!(comment.body, "Looks good.");
    }

    #[test]
    fn comment_obs_re_read_with_bearer_token_matches_by_body() {
        // A token carries no username, so the re-read matches the
        // posted comment by body alone: the newest comment with the
        // posted text wins, whoever wrote it.
        let http = FakeHttp::new()
            .with_post(
                "https://api.opensuse.org/comments/request/1398977",
                "<status code=\"ok\" />",
            )
            .with_get_sequence(
                "https://api.opensuse.org/comments/request/1398977",
                &[
                    "<comments request=\"1398977\"></comments>",
                    r#"<comments request="1398977"><comment id="7" who="someone_else" when="2026-11-22T19:52:58Z">Looks good.</comment></comments>"#,
                ],
            );
        let obs = ObsClient::with_credentials(
            &http,
            Credentials::Bearer {
                token: "tok3n".into(),
            },
        )
        .unwrap();
        let comment = act_client(Some(&obs), None)
            .comment(&obs_ref(), "Looks good.", None, None, &DryRun::new(false))
            .unwrap()
            .unwrap();
        assert_eq!(comment.id, 7);
        assert_eq!(comment.author, "someone_else");
        assert_eq!(comment.body, "Looks good.");
    }

    #[test]
    fn comment_obs_re_read_with_bearer_token_without_a_match_is_a_server_error() {
        let http = FakeHttp::new()
            .with_post(
                "https://api.opensuse.org/comments/request/1398977",
                "<status code=\"ok\" />",
            )
            .with_get_sequence(
                "https://api.opensuse.org/comments/request/1398977",
                &[
                    "<comments request=\"1398977\"></comments>",
                    r#"<comments request="1398977"><comment id="7" who="someone_else" when="2026-11-22T19:52:58Z">Something else.</comment></comments>"#,
                ],
            );
        let obs = ObsClient::with_credentials(
            &http,
            Credentials::Bearer {
                token: "tok3n".into(),
            },
        )
        .unwrap();
        let err = act_client(Some(&obs), None)
            .comment(&obs_ref(), "Looks good.", None, None, &DryRun::new(false))
            .expect_err("a re-read with no matching comment must fail");
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.to_string()
                .contains("found no new comment with the posted text")
        );
    }

    #[test]
    fn comment_obs_re_read_with_only_an_older_match_is_a_server_error() {
        // The only matching comment predates the post: the baseline
        // already carries it (id 9) and the re-read adds nothing new.
        // The old newest-match read would have returned it; the
        // baseline match refuses it.
        let http = FakeHttp::new()
            .with_post(
                "https://api.opensuse.org/comments/request/1398977",
                "<status code=\"ok\" />",
            )
            .with_get_sequence(
                "https://api.opensuse.org/comments/request/1398977",
                &[
                    r#"<comments request="1398977"><comment id="9" who="scarabeus_iv" when="2026-11-22T19:53:58Z">Looks good.</comment></comments>"#,
                    r#"<comments request="1398977"><comment id="9" who="scarabeus_iv" when="2026-11-22T19:53:58Z">Looks good.</comment></comments>"#,
                ],
            );
        let obs = obs_client(&http);
        let err = act_client(Some(&obs), None)
            .comment(&obs_ref(), "Looks good.", None, None, &DryRun::new(false))
            .expect_err("a re-read with only an older match must fail");
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.to_string()
                .contains("found no new comment by scarabeus_iv with the posted text")
        );
    }

    #[test]
    fn comment_obs_baseline_read_failure_fails_before_posting() {
        // The baseline read cannot be parsed, so the post never runs:
        // without the baseline the re-read could not tell the new
        // comment from an old duplicate.
        let http = FakeHttp::new()
            .with_post(
                "https://api.opensuse.org/comments/request/1398977",
                "<status code=\"ok\" />",
            )
            .with_get(
                "https://api.opensuse.org/comments/request/1398977",
                "not xml",
            );
        let obs = obs_client(&http);
        let err = act_client(Some(&obs), None)
            .comment(&obs_ref(), "Looks good.", None, None, &DryRun::new(false))
            .expect_err("a failed baseline read must fail");
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(err.to_string().contains("before commenting failed"));
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn comment_obs_empty_body_fails_before_any_read() {
        // An empty body fails in validation, before the baseline
        // read: no network read runs for a comment that says
        // nothing.
        let http = FakeHttp::new();
        let obs = obs_client(&http);
        let err = act_client(Some(&obs), None)
            .comment(&obs_ref(), "", None, None, &DryRun::new(false))
            .expect_err("an empty comment must fail");
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.get_calls().is_empty());
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn comment_obs_blank_body_fails_before_any_read() {
        // A whitespace-only body fails like an empty one, before
        // the baseline read: no network read runs for a comment
        // that says nothing.
        let http = FakeHttp::new();
        let obs = obs_client(&http);
        let err = act_client(Some(&obs), None)
            .comment(&obs_ref(), "   ", None, None, &DryRun::new(false))
            .expect_err("a blank comment must fail");
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.get_calls().is_empty());
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn comment_obs_bad_parent_fails_before_any_read() {
        // A malformed parent fails in validation, before the
        // baseline read: no network read runs for a reply that
        // names no comment.
        let http = FakeHttp::new();
        let obs = obs_client(&http);
        let err = act_client(Some(&obs), None)
            .comment(
                &obs_ref(),
                "Looks good.",
                Some("not-a-number"),
                None,
                &DryRun::new(false),
            )
            .expect_err("a malformed parent must fail");
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.get_calls().is_empty());
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn comment_obs_re_read_matches_the_parent() {
        // A reply matches only the comment threaded under its
        // parent: the re-read carries the new reply (id 9,
        // parent 1) and the match returns it with its parent.
        let http = FakeHttp::new()
            .with_post(
                "https://api.opensuse.org/comments/request/1398977?parent_id=1",
                "<status code=\"ok\" />",
            )
            .with_get_sequence(
                "https://api.opensuse.org/comments/request/1398977",
                &[
                    "<comments request=\"1398977\"></comments>",
                    r#"<comments request="1398977"><comment id="1" who="someone_else" when="2026-11-22T19:52:58Z">Earlier.</comment><comment id="9" parent="1" who="scarabeus_iv" when="2026-11-22T19:53:58Z">Looks good.</comment></comments>"#,
                ],
            );
        let obs = obs_client(&http);
        let comment = act_client(Some(&obs), None)
            .comment(
                &obs_ref(),
                "Looks good.",
                Some("1"),
                None,
                &DryRun::new(false),
            )
            .unwrap()
            .unwrap();
        assert_eq!(comment.id, 9);
        assert_eq!(comment.parent_id, Some(1));
    }

    #[test]
    fn comment_obs_re_read_ignores_a_same_body_comment_with_another_parent() {
        // A same-body top-level comment is not the reply that was
        // posted under parent 1: the re-read finds no match.
        let http = FakeHttp::new()
            .with_post(
                "https://api.opensuse.org/comments/request/1398977?parent_id=1",
                "<status code=\"ok\" />",
            )
            .with_get_sequence(
                "https://api.opensuse.org/comments/request/1398977",
                &[
                    "<comments request=\"1398977\"></comments>",
                    r#"<comments request="1398977"><comment id="9" who="scarabeus_iv" when="2026-11-22T19:53:58Z">Looks good.</comment></comments>"#,
                ],
            );
        let obs = obs_client(&http);
        let err = act_client(Some(&obs), None)
            .comment(
                &obs_ref(),
                "Looks good.",
                Some("1"),
                None,
                &DryRun::new(false),
            )
            .expect_err("a re-read with no comment under the parent must fail");
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.to_string()
                .contains("found no new comment by scarabeus_iv with the posted text")
        );
    }

    #[test]
    fn comment_obs_baseline_network_failure_keeps_its_kind() {
        // A baseline read that fails on the network keeps its kind
        // for retry classification instead of flattening to a
        // server error, and the post never runs.
        let http = FakeHttp::new()
            .with_post(
                "https://api.opensuse.org/comments/request/1398977",
                "<status code=\"ok\" />",
            )
            .with_get_error(
                "https://api.opensuse.org/comments/request/1398977",
                ErrorKind::NetworkError,
            );
        let obs = obs_client(&http);
        let err = act_client(Some(&obs), None)
            .comment(&obs_ref(), "Looks good.", None, None, &DryRun::new(false))
            .expect_err("a failed baseline read must fail");
        assert_eq!(err.kind(), ErrorKind::NetworkError);
        assert!(err.to_string().contains("before commenting failed"));
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn comment_obs_dry_run_posts_nothing() {
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/comments/request/1398977",
            "<status code=\"ok\" />",
        );
        let obs = obs_client(&http);
        let comment = act_client(Some(&obs), None)
            .comment(&obs_ref(), "Looks good.", None, None, &DryRun::new(true))
            .unwrap();
        assert!(comment.is_none());
        assert!(http.post_calls().is_empty());
        assert!(http.get_calls().is_empty());
    }

    fn diff_anchor() -> CommentAnchor {
        let diff = crate::obs::DiffPosition::new(None, Some("vim.spec"), Some(42), None, None)
            .expect("diff position validates")
            .expect("diff position present");
        CommentAnchor::new(Some("openSUSE:Factory"), Some("vim"), None, Some(diff))
            .expect("anchor validates")
    }

    #[test]
    fn comment_obs_diff_anchor_posts_and_matches_the_anchored_re_read() {
        let http = FakeHttp::new()
            .with_post(
                "https://api.opensuse.org/comments/request/1398977?target_project=openSUSE%3AFactory&target_package=vim&filename=vim.spec&diff_line_number=42",
                "<status code=\"ok\" />",
            )
            .with_get_sequence(
                "https://api.opensuse.org/comments/request/1398977",
                &[
                    "<comments request=\"1398977\"></comments>",
                    "<comments request=\"1398977\"></comments>",
                    r#"<comments request="1398977"><comment id="9" who="scarabeus_iv" when="2026-11-22T19:53:58Z">Inline comment for target: 'openSUSE:Factory/vim', file: 'vim.spec', and line: 42:

please fix</comment></comments>"#,
                    r#"<comments request="1398977"><comment id="9" who="scarabeus_iv" when="2026-11-22T19:53:58Z">Inline comment for target: 'openSUSE:Factory/vim', file: 'vim.spec', and line: 42:

please fix</comment></comments>"#,
                ],
            );
        let obs = obs_client(&http);
        let anchor = diff_anchor();
        let comment = act_client(Some(&obs), None)
            .comment(
                &obs_ref(),
                "please fix",
                None,
                Some(&anchor),
                &DryRun::new(false),
            )
            .unwrap()
            .unwrap();
        assert_eq!(comment.id, 9);
        assert_eq!(comment.diff_target.as_deref(), Some("openSUSE:Factory/vim"));
        assert_eq!(comment.diff_file.as_deref(), Some("vim.spec"));
        assert_eq!(comment.diff_line, Some(42));
    }

    #[test]
    fn comment_obs_diff_anchor_fails_when_the_server_creates_a_plain_comment() {
        // A server without diff-comment create ignores the anchor
        // parameters and creates a plain comment: the re-read
        // carries no diff anchor, so the post fails instead of
        // reporting an anchored comment.
        let http = FakeHttp::new()
            .with_post(
                "https://api.opensuse.org/comments/request/1398977?target_project=openSUSE%3AFactory&target_package=vim&filename=vim.spec&diff_line_number=42",
                "<status code=\"ok\" />",
            )
            .with_get_sequence(
                "https://api.opensuse.org/comments/request/1398977",
                &[
                    "<comments request=\"1398977\"></comments>",
                    "<comments request=\"1398977\"></comments>",
                    r#"<comments request="1398977"><comment id="9" who="scarabeus_iv" when="2026-11-22T19:53:58Z">please fix</comment></comments>"#,
                ],
            );
        let obs = obs_client(&http);
        let anchor = diff_anchor();
        let err = act_client(Some(&obs), None)
            .comment(
                &obs_ref(),
                "please fix",
                None,
                Some(&anchor),
                &DryRun::new(false),
            )
            .expect_err("a plain re-read must not pass as a diff comment");
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn comment_obs_target_only_anchor_posts_unverified() {
        // No diff position: the list carries no action
        // placement, so the re-read matches the plain comment
        // and the landing is unverified (the CLI reports it
        // so); a server without diff-comment create creates
        // exactly this plain comment.
        let http = FakeHttp::new()
            .with_post(
                "https://api.opensuse.org/comments/request/1398977?target_project=openSUSE%3AFactory&target_package=vim",
                "<status code=\"ok\" />",
            )
            .with_get_sequence(
                "https://api.opensuse.org/comments/request/1398977",
                &[
                    "<comments request=\"1398977\"></comments>",
                    r#"<comments request="1398977"><comment id="9" who="scarabeus_iv" when="2026-11-22T19:53:58Z">note</comment></comments>"#,
                ],
            );
        let obs = obs_client(&http);
        let anchor = CommentAnchor::new(Some("openSUSE:Factory"), Some("vim"), None, None)
            .expect("anchor validates");
        let comment = act_client(Some(&obs), None)
            .comment(&obs_ref(), "note", None, Some(&anchor), &DryRun::new(false))
            .unwrap()
            .unwrap();
        assert_eq!(comment.id, 9);
        assert_eq!(comment.diff_target, None);
    }

    #[test]
    fn comment_gitea_refuses_an_anchor() {
        let http = FakeHttp::new();
        let gitea = gitea_client(&http);
        let anchor = diff_anchor();
        let err = act_client(None, Some(&gitea))
            .comment(
                &gitea_ref(),
                "One nit.",
                None,
                Some(&anchor),
                &DryRun::new(false),
            )
            .expect_err("an anchor on a Gitea ref must fail");
        assert_eq!(err.kind(), ErrorKind::UnsupportedFlagForBackend);
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn comment_gitea_posts_to_the_issue_thread() {
        let http = FakeHttp::new().with_post(
            "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/issues/122/comments",
            r#"{"id": 7, "user": {"login": "plusky"}, "body": "One nit.", "created_at": "2026-11-22T19:52:58Z"}"#,
        );
        let gitea = gitea_client(&http);
        let comment = act_client(None, Some(&gitea))
            .comment(&gitea_ref(), "One nit.", None, None, &DryRun::new(false))
            .unwrap()
            .unwrap();
        assert_eq!(comment.id, 7);
        assert_eq!(comment.author, "plusky");
        assert_eq!(comment.parent_id, None);
        assert_eq!(http.post_calls()[0].1, r#"{"body":"One nit."}"#);
    }

    #[test]
    fn comment_gitea_refuses_a_parent() {
        let http = FakeHttp::new();
        let gitea = gitea_client(&http);
        let err = act_client(None, Some(&gitea))
            .comment(
                &gitea_ref(),
                "A reply.",
                Some("7"),
                None,
                &DryRun::new(false),
            )
            .expect_err("a parent on a Gitea ref must fail");
        assert_eq!(err.kind(), ErrorKind::UnsupportedFlagForBackend);
        assert!(err.to_string().contains("--parent 7"));
    }

    #[test]
    fn comment_gitea_empty_body_fails_before_any_post() {
        // An empty body fails in validation, before the post: no
        // network call runs for a comment that says nothing.
        let http = FakeHttp::new();
        let gitea = gitea_client(&http);
        let err = act_client(None, Some(&gitea))
            .comment(&gitea_ref(), "", None, None, &DryRun::new(false))
            .expect_err("an empty comment must fail");
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn comment_gitea_blank_body_fails_before_any_post() {
        // A whitespace-only body fails like an empty one, before
        // the post: no network call runs for a comment that says
        // nothing.
        let http = FakeHttp::new();
        let gitea = gitea_client(&http);
        let err = act_client(None, Some(&gitea))
            .comment(&gitea_ref(), "  \n\t ", None, None, &DryRun::new(false))
            .expect_err("a blank comment must fail");
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn edit_gitea_patches_title_and_body() {
        let http = FakeHttp::new()
            .with_patch(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                &PR_JSON
                    .replace("change_review_state", "New title")
                    .replace("A test PR body.", "New body."),
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/reviews?page=1&limit=50",
                "[]",
            );
        let gitea = gitea_client(&http);
        let pr = act_client(None, Some(&gitea))
            .edit(
                &gitea_ref(),
                Some("New title"),
                Some("New body."),
                &DryRun::new(false),
            )
            .unwrap()
            .unwrap();
        assert_eq!(pr.title, "New title");
        assert_eq!(pr.description, "New body.");
        assert_eq!(pr.author, "scarabeusiv");
        assert!(pr.reviews.is_empty());
        let patches = http.patch_calls();
        assert_eq!(patches.len(), 1);
        assert_eq!(patches[0].1, r#"{"title":"New title","body":"New body."}"#);
    }

    #[test]
    fn edit_gitea_with_empty_body_clears_it() {
        let http = FakeHttp::new()
            .with_patch(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                &PR_JSON.replace("A test PR body.", ""),
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/reviews?page=1&limit=50",
                "[]",
            );
        let gitea = gitea_client(&http);
        let pr = act_client(None, Some(&gitea))
            .edit(&gitea_ref(), None, Some(""), &DryRun::new(false))
            .unwrap()
            .unwrap();
        assert_eq!(pr.title, "change_review_state");
        let patches = http.patch_calls();
        assert_eq!(patches.len(), 1);
        assert_eq!(patches[0].1, r#"{"body":""}"#);
    }

    #[test]
    fn edit_gitea_fails_when_the_reviews_re_read_fails() {
        // The returned PR always carries its reviews: when their
        // fetch fails the edit fails, instead of returning the PR
        // with no reviews and the error recorded.
        let http = FakeHttp::new()
            .with_patch(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                &PR_JSON.replace("change_review_state", "New title"),
            )
            .with_get_error(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/reviews?page=1&limit=50",
                ErrorKind::NetworkError,
            );
        let gitea = gitea_client(&http);
        let err = act_client(None, Some(&gitea))
            .edit(&gitea_ref(), Some("New title"), None, &DryRun::new(false))
            .expect_err("a failed reviews re-read must fail the edit");
        assert_eq!(err.kind(), ErrorKind::NetworkError);
        let patches = http.patch_calls();
        assert_eq!(patches.len(), 1);
        assert_eq!(patches[0].1, r#"{"title":"New title"}"#);
    }

    #[test]
    fn edit_gitea_attaches_the_re_read_reviews() {
        let http = FakeHttp::new()
            .with_patch(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                &PR_JSON.replace("change_review_state", "New title"),
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/reviews?page=1&limit=50",
                REVIEWS_JSON,
            );
        let gitea = gitea_client(&http);
        let pr = act_client(None, Some(&gitea))
            .edit(&gitea_ref(), Some("New title"), None, &DryRun::new(false))
            .unwrap()
            .unwrap();
        assert_eq!(pr.reviews.len(), 2);
        assert_eq!(pr.reviews[0].reviewer, "plusky");
        assert_eq!(pr.reviews[0].state, OpinionState::Approved);
        assert_eq!(pr.reviews[0].comment, "Looks good.");
    }

    #[test]
    fn edit_obs_without_title_or_body_is_refused_as_obs() {
        let http = FakeHttp::new();
        let gitea = gitea_client(&http);
        let err = act_client(None, Some(&gitea))
            .edit(&obs_ref(), None, None, &DryRun::new(false))
            .expect_err("an OBS edit with nothing to change must fail as OBS");
        assert_eq!(err.kind(), ErrorKind::UnsupportedFlagForBackend);
        assert!(err.to_string().contains("is an OBS submit request"));
    }

    #[test]
    fn edit_gitea_dry_run_patches_nothing() {
        let http = FakeHttp::new().with_patch(
            "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
            PR_JSON,
        );
        let gitea = gitea_client(&http);
        let dry = DryRun::new(true);
        let pr = act_client(None, Some(&gitea))
            .edit(&gitea_ref(), Some("New title"), None, &dry)
            .unwrap();
        assert!(pr.is_none());
        assert!(http.patch_calls().is_empty());
    }

    #[test]
    fn edit_obs_is_refused() {
        let http = FakeHttp::new();
        let gitea = gitea_client(&http);
        let err = act_client(None, Some(&gitea))
            .edit(&obs_ref(), Some("New title"), None, &DryRun::new(false))
            .expect_err("an edit of an OBS submit request must fail");
        assert_eq!(err.kind(), ErrorKind::UnsupportedFlagForBackend);
        assert!(err.to_string().contains("is an OBS submit request"));
    }

    #[test]
    fn edit_without_title_or_body_is_refused() {
        let http = FakeHttp::new();
        let gitea = gitea_client(&http);
        let err = act_client(None, Some(&gitea))
            .edit(&gitea_ref(), None, None, &DryRun::new(false))
            .expect_err("an edit with nothing to change must fail");
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.to_string().contains("--title or --body"));
    }

    #[test]
    fn edit_with_an_empty_title_is_refused() {
        let http = FakeHttp::new();
        let gitea = gitea_client(&http);
        let err = act_client(None, Some(&gitea))
            .edit(&gitea_ref(), Some(""), None, &DryRun::new(false))
            .expect_err("an edit with an empty title must fail");
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.to_string().contains("non-empty --title"));
    }

    fn build_outcomes() -> Vec<InstanceBuildResults> {
        vec![
            InstanceBuildResults {
                alias: "default".to_string(),
                api_url: "https://api.opensuse.org".to_string(),
                outcome: Ok(BuildResults {
                    state: Some("aaa".to_string()),
                    results: vec![
                        BuildResult {
                            project: "home:test".to_string(),
                            repository: "standard".to_string(),
                            arch: "x86_64".to_string(),
                            code: "published".to_string(),
                            state: "published".to_string(),
                            dirty: false,
                            details: None,
                            statuses: vec![PackageBuildStatus {
                                package: "foo".to_string(),
                                code: "succeeded".to_string(),
                                details: None,
                            }],
                        },
                        BuildResult {
                            project: "home:test".to_string(),
                            repository: "standard".to_string(),
                            arch: "aarch64".to_string(),
                            code: "published".to_string(),
                            state: "published".to_string(),
                            dirty: false,
                            details: None,
                            statuses: vec![PackageBuildStatus {
                                package: "foo".to_string(),
                                code: "failed".to_string(),
                                details: None,
                            }],
                        },
                    ],
                }),
            },
            InstanceBuildResults {
                alias: "local".to_string(),
                api_url: "http://127.0.0.1:3000".to_string(),
                outcome: Err(GeectlError::new(
                    ErrorKind::ServerError,
                    "the local instance refused the connection".to_string(),
                )),
            },
        ]
    }

    #[test]
    fn build_comment_body_renders_the_link_and_one_line_per_instance() {
        let link = "https://build.opensuse.org/package/show/home:test/foo";
        assert_eq!(
            build_comment_body("home:test", "foo", link, &build_outcomes()),
            "Build results for home:test/foo: https://build.opensuse.org/package/show/home:test/foo\n\ninstance: default (https://api.opensuse.org): standard/x86_64: succeeded, standard/aarch64: failed\ninstance: local (http://127.0.0.1:3000): error: server_error: the server returned an error (the local instance refused the connection)"
        );
    }

    #[test]
    fn build_comment_body_marks_dirty_and_reports_no_results() {
        let link = "https://build.opensuse.org/package/show/home:test/foo";
        let outcomes = vec![InstanceBuildResults {
            alias: "default".to_string(),
            api_url: "https://api.opensuse.org".to_string(),
            outcome: Ok(BuildResults {
                state: None,
                results: vec![
                    BuildResult {
                        project: "home:test".to_string(),
                        repository: "standard".to_string(),
                        arch: "x86_64".to_string(),
                        code: "published".to_string(),
                        state: "published".to_string(),
                        dirty: true,
                        details: None,
                        statuses: vec![PackageBuildStatus {
                            package: "foo".to_string(),
                            code: "succeeded".to_string(),
                            details: None,
                        }],
                    },
                    BuildResult {
                        project: "home:test".to_string(),
                        repository: "standard".to_string(),
                        arch: "ppc64le".to_string(),
                        code: "published".to_string(),
                        state: "published".to_string(),
                        dirty: false,
                        details: None,
                        statuses: vec![PackageBuildStatus {
                            package: "other".to_string(),
                            code: "succeeded".to_string(),
                            details: None,
                        }],
                    },
                ],
            }),
        }];
        assert_eq!(
            build_comment_body("home:test", "foo", link, &outcomes),
            "Build results for home:test/foo: https://build.opensuse.org/package/show/home:test/foo\n\ninstance: default (https://api.opensuse.org): standard/x86_64: succeeded (dirty)"
        );
        assert_eq!(
            build_comment_body("home:test", "bar", link, &outcomes),
            "Build results for home:test/bar: https://build.opensuse.org/package/show/home:test/foo\n\ninstance: default (https://api.opensuse.org): no results for bar"
        );
    }

    #[test]
    fn build_comment_refuses_an_obs_reference() {
        let err = act_client(None, None)
            .build_comment(
                &obs_ref(),
                "home:test",
                "foo",
                "https://build.opensuse.org/package/show/home:test/foo",
                &build_outcomes(),
                &DryRun::new(false),
            )
            .expect_err("an OBS ref takes no build-link comment");
        assert_eq!(err.kind(), ErrorKind::UnsupportedFlagForBackend);
        assert!(err.to_string().contains("OBS submit request"));
    }

    #[test]
    fn build_comment_gitea_posts_once_with_the_rendered_body() {
        let outcomes = build_outcomes();
        let link = "https://build.opensuse.org/package/show/home:test/foo";
        let body = build_comment_body("home:test", "foo", link, &outcomes);
        let http = FakeHttp::new().with_post(
            "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/issues/122/comments",
            &serde_json::json!({
                "id": 7,
                "user": {"login": "plusky"},
                "body": body.clone(),
                "created_at": "2026-11-22T19:52:58Z",
            })
            .to_string(),
        );
        let gitea = gitea_client(&http);
        let comment = act_client(None, Some(&gitea))
            .build_comment(
                &gitea_ref(),
                "home:test",
                "foo",
                link,
                &outcomes,
                &DryRun::new(false),
            )
            .unwrap()
            .unwrap();
        assert_eq!(comment.id, 7);
        assert_eq!(comment.author, "plusky");
        assert_eq!(http.post_calls().len(), 1);
        assert_eq!(
            http.post_calls()[0].1,
            serde_json::to_string(&serde_json::json!({ "body": body })).unwrap()
        );
    }

    #[test]
    fn build_comment_dry_run_posts_nothing() {
        let http = FakeHttp::new();
        let gitea = gitea_client(&http);
        let comment = act_client(None, Some(&gitea))
            .build_comment(
                &gitea_ref(),
                "home:test",
                "foo",
                "https://build.opensuse.org/package/show/home:test/foo",
                &build_outcomes(),
                &DryRun::new(true),
            )
            .unwrap();
        assert!(comment.is_none());
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn comments_obs_lists() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/comments/request/1398977",
            &comments_xml(),
        );
        let obs = obs_client(&http);
        let comments = act_client(Some(&obs), None).comments(&obs_ref()).unwrap();
        assert_eq!(comments.len(), 1);
        assert_eq!(comments[0].id, 7);
        assert_eq!(comments[0].author, "scarabeus_iv");
    }

    #[test]
    fn comments_obs_surfaces_diff_comments() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/comments/request/1398977",
            r#"<comments request="1398977"><comment id="9" who="jengelh" when="2025-09-23T07:58:24Z">Inline comment for target: 'openSUSE:Factory/vim', file: 'src/vim.c', and line: 42:

please fix this</comment></comments>"#,
        );
        let obs = obs_client(&http);
        let comments = act_client(Some(&obs), None).comments(&obs_ref()).unwrap();
        assert_eq!(comments.len(), 1);
        assert_eq!(comments[0].body, "please fix this");
        assert_eq!(
            comments[0].diff_target.as_deref(),
            Some("openSUSE:Factory/vim")
        );
        assert_eq!(comments[0].diff_file.as_deref(), Some("src/vim.c"));
        assert_eq!(comments[0].diff_line, Some(42));
    }

    #[test]
    fn comments_gitea_lists() {
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/issues/122/comments?page=1&limit=50",
            r#"[{"id": 7, "user": {"login": "plusky"}, "body": "One nit.", "created_at": "2026-11-22T19:52:58Z"}]"#,
        );
        let gitea = gitea_client(&http);
        let comments = act_client(None, Some(&gitea))
            .comments(&gitea_ref())
            .unwrap();
        assert_eq!(comments.len(), 1);
        assert_eq!(comments[0].author, "plusky");
        assert_eq!(comments[0].body, "One nit.");
    }

    /// The staging-bot comment bodies below are verbatim server
    /// text: the badge link names the staging project and
    /// package, the prose
    /// outcome names the project only.
    fn staging_comments_json() -> String {
        r#"[{"id": 7, "user": {"login": "plusky"}, "body": "One nit.", "created_at": "2026-12-04T06:00:00Z"}, {"id": 10, "user": {"login": "autogits_obs_staging_bot"}, "body": "![Build results](https://br.opensuse.org/status/home:autogits_obs_staging_bot:perl:PR:1305/perl-Font-TTF)\n", "created_at": "2026-12-04T07:04:32+01:00"}, {"id": 11, "user": {"login": "autogits_obs_staging_bot"}, "body": "Build successful, for more information go in https://build.opensuse.org/project/show/home:autogits_obs_staging_bot:perl:PR:1305.\n", "created_at": "2026-12-04T07:05:00+01:00"}]"#
            .to_string()
    }

    fn staging_comments_http(json: &str) -> FakeHttp {
        FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/issues/122/comments?page=1&limit=50",
            json,
        )
    }

    #[test]
    fn staging_coordinates_resolves_from_the_badge_link() {
        let http = staging_comments_http(&staging_comments_json());
        let gitea = gitea_client(&http);
        let coords = act_client(None, Some(&gitea))
            .staging_coordinates(&gitea_ref())
            .unwrap();
        assert_eq!(coords.project, "home:autogits_obs_staging_bot:perl:PR:1305");
        assert_eq!(coords.package, "perl-Font-TTF");
    }

    /// A pull-request JSON body for the tree-validation tests:
    /// head `aaaa...` on the fork, base `bbbb...` on the base repo.
    const TREE_PR_JSON: &str = r#"{"number": 122, "user": {"login": "scarabeusiv"}, "title": "validate me", "body": "A test PR body.", "labels": [], "state": "open", "draft": false, "merged": false, "mergeable": true, "head": {"label": "scarabeusiv:validate-me", "ref": "validate-me", "sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "repo": {"full_name": "scarabeusiv/geectl"}}, "base": {"label": "main", "ref": "main", "sha": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "repo": {"full_name": "openSUSE/geectl"}}}"#;

    const TREE_HEAD_SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const TREE_BASE_SHA: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    /// A spec carrying a third-party copyright holder.
    const TREE_SPEC_WITH_HOLDER: &str = r#"# Copyright (c) 2024 Jane Packager <jane@example.com>
#
Name:           foo
Version:        2.0
License:        GPL-3.0-only
Source0:        foo-2.0.tar.gz
%changelog
"#;

    /// The same spec with the holder line dropped.
    const TREE_SPEC_PLAIN: &str = r#"Name:           foo
Version:        2.0
License:        GPL-3.0-only
Source0:        foo-2.0.tar.gz
%changelog
"#;

    /// A spec whose tarball comes from a URL.
    const TREE_SPEC_URL: &str = r#"Name:           foo
Version:        2.0
License:        GPL-3.0-only
Source0:        https://example.com/foo-2.0.tar.gz
%changelog
"#;

    /// The plain spec bumped to 2.1: the head side of a
    /// version-bump submission.
    const TREE_SPEC_PLAIN_21: &str = r#"Name:           foo
Version:        2.1
License:        GPL-3.0-only
Source0:        foo-2.1.tar.gz
%changelog
"#;

    /// The URL spec bumped to 2.1.
    const TREE_SPEC_URL_21: &str = r#"Name:           foo
Version:        2.1
License:        GPL-3.0-only
Source0:        https://example.com/foo-2.1.tar.gz
%changelog
"#;

    /// The plain spec downgraded to 1.9: the head side of a
    /// version-downgrade submission.
    const TREE_SPEC_PLAIN_19: &str = r#"Name:           foo
Version:        1.9
License:        GPL-3.0-only
Source0:        foo-1.9.tar.gz
%changelog
"#;

    /// Two `.changes` entries claiming a downgrade to 1.9.
    const TREE_CHANGES_DOWNGRADE: &str = r#"-------------------------------------------------------------------
Sun Nov 23 00:00:00 UTC 2026 - Jane Packager <jane@example.com>

- Update to 1.9
  * No user-visible changes

-------------------------------------------------------------------
Mon Nov 16 00:00:00 UTC 2026 - Jane Packager <jane@example.com>

- Initial package
"#;

    /// The base repo read for the OBS-arm tests: the default
    /// branch is `main`, matching the PR's base ref, and the
    /// clone URL is the scmsync URL the OBS target resolves from.
    const TREE_REPO_JSON: &str = r#"{"owner": {"login": "openSUSE"}, "name": "geectl", "full_name": "openSUSE/geectl", "default_branch": "main", "private": false, "clone_url": "https://src.opensuse.org/openSUSE/geectl.git", "ssh_url": "gitea@src.opensuse.org:openSUSE/geectl.git"}"#;

    /// The three-file package tree on one side with the 1.9
    /// tarball: the head side of a downgrade submission.
    fn package_tree_entries_19() -> [(&'static str, &'static str, &'static str); 3] {
        [
            (
                "foo.spec",
                "blob",
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            ),
            (
                "foo.changes",
                "blob",
                "cccccccccccccccccccccccccccccccccccccccc",
            ),
            (
                "foo-1.9.tar.gz",
                "blob",
                "dddddddddddddddddddddddddddddddddddddddd",
            ),
        ]
    }

    /// The Factory target over `with_obs_target_project`.
    fn with_obs_target(http: FakeHttp, subdir: Option<&str>) -> FakeHttp {
        with_obs_target_project(http, subdir, "openSUSE:Factory")
    }

    /// The repo read plus an ambiguous OBS target resolution:
    /// two packages sync the PR's base repo and branch, so the
    /// run degrades to a target-less run instead of aborting.
    /// Layers onto a `tree_validation_http` client.
    fn with_obs_ambiguous_target(http: FakeHttp) -> FakeHttp {
        with_obs_ambiguous_target_subdirs(http, None, None)
    }

    /// The ambiguous target resolution with each match under its
    /// own scmsync subdir: the shared path is preserved when
    /// both agree, and the check skips when they differ.
    fn with_obs_ambiguous_target_subdirs(
        http: FakeHttp,
        foo_subdir: Option<&str>,
        bar_subdir: Option<&str>,
    ) -> FakeHttp {
        let meta_for = |project: &str, subdir: Option<&str>| {
            let scmsync = match subdir {
                Some(dir) => format!("https://src.opensuse.org/openSUSE/geectl?subdir={dir}#main"),
                None => "https://src.opensuse.org/openSUSE/geectl#main".to_string(),
            };
            format!(
                "<package name=\"geectl\" project=\"{project}\"><title>t</title><description>d</description><scmsync>{scmsync}</scmsync></package>"
            )
        };
        http.with_get(
            "https://src.opensuse.org/api/v1/repos/openSUSE/geectl",
            TREE_REPO_JSON,
        )
        .with_get(
            "https://api.opensuse.org/search/package?match=contains%28scmsync%2C%27https%3A%2F%2Fsrc.opensuse.org%2Fopensuse%2Fgeectl%27%29&limit=1000&offset=0",
            "<collection matches=\"2\"><package name=\"geectl\" project=\"home:foo\"><title>t</title><description>d</description></package><package name=\"geectl\" project=\"home:bar\"><title>t</title><description>d</description></package></collection>",
        )
        .with_get(
            "https://api.opensuse.org/search/package?match=contains%28%40name%2C%27geectl%27%29&limit=1000&offset=0",
            "<collection matches=\"0\"></collection>",
        )
        .with_get(
            "https://api.opensuse.org/source/home:foo/geectl/_meta",
            &meta_for("home:foo", foo_subdir),
        )
        .with_get(
            "https://api.opensuse.org/source/home:bar/geectl/_meta",
            &meta_for("home:bar", bar_subdir),
        )
    }

    /// The repo read plus the OBS target resolution for the
    /// `{project}/foo` package synced from the PR's base repo,
    /// with the scmsync subdir when `subdir` is given. Layers
    /// onto a `tree_validation_http` client.
    fn with_obs_target_project(http: FakeHttp, subdir: Option<&str>, project: &str) -> FakeHttp {
        let scmsync = match subdir {
            Some(dir) => format!("https://src.opensuse.org/openSUSE/geectl?subdir={dir}"),
            None => "https://src.opensuse.org/openSUSE/geectl".to_string(),
        };
        http.with_get(
            "https://src.opensuse.org/api/v1/repos/openSUSE/geectl",
            TREE_REPO_JSON,
        )
        .with_get(
            "https://api.opensuse.org/search/package?match=contains%28scmsync%2C%27https%3A%2F%2Fsrc.opensuse.org%2Fopensuse%2Fgeectl%27%29&limit=1000&offset=0",
            &format!(
                "<collection matches=\"1\"><package name=\"foo\" project=\"{project}\"><title>foo</title></package></collection>"
            ),
        )
        .with_get(
            "https://api.opensuse.org/search/package?match=contains%28%40name%2C%27geectl%27%29&limit=1000&offset=0",
            "<collection matches=\"0\"></collection>",
        )
        .with_get(
            &format!("https://api.opensuse.org/source/{project}/foo/_meta"),
            &format!(
                "<package name=\"foo\" project=\"{project}\"><scmsync>{scmsync}</scmsync></package>"
            ),
        )
    }

    /// One `.changes` entry: the initial package.
    const TREE_CHANGES_ONE: &str = r#"-------------------------------------------------------------------
Mon Nov 16 00:00:00 UTC 2026 - Jane Packager <jane@example.com>

- Initial package
"#;

    /// Two `.changes` entries: an update on top of the initial one.
    const TREE_CHANGES_TWO: &str = r#"-------------------------------------------------------------------
Mon Nov 23 00:00:00 UTC 2026 - Jane Packager <jane@example.com>

- Update to 2.1
  * No user-visible changes

-------------------------------------------------------------------
Mon Nov 16 00:00:00 UTC 2026 - Jane Packager <jane@example.com>

- Initial package
"#;

    /// A tree JSON body over the given entries: `path`, `type`,
    /// `sha` triples, in server order. Every entry reads as a
    /// regular file; the modes variant covers other modes.
    fn tree_json(entries: &[(&str, &str, &str)], truncated: bool) -> String {
        let with_modes: Vec<(&str, &str, &str, &str)> = entries
            .iter()
            .map(|(path, entry_type, sha)| (*path, *entry_type, *sha, "100644"))
            .collect();
        tree_json_modes(&with_modes, truncated)
    }

    /// A tree JSON body over the given entries: `path`, `type`,
    /// `sha`, `mode` quadruples, in server order.
    fn tree_json_modes(entries: &[(&str, &str, &str, &str)], truncated: bool) -> String {
        let mut body =
            String::from("{\"sha\": \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\", \"tree\": [");
        for (index, (path, entry_type, sha, mode)) in entries.iter().enumerate() {
            if index > 0 {
                body.push(',');
            }
            body.push_str(&format!(
                "{{\"path\": \"{path}\", \"mode\": \"{mode}\", \"type\": \"{entry_type}\", \"sha\": \"{sha}\"}}"
            ));
        }
        body.push_str(&format!("], \"truncated\": {truncated}}}"));
        body
    }

    /// A blob JSON body over the given text: the blob SHA, the
    /// base64 content, and the `base64` encoding, like Gitea
    /// answers.
    fn blob_json(sha: &str, content: &str) -> String {
        use base64::Engine as _;
        let encoded = base64::engine::general_purpose::STANDARD.encode(content);
        format!(
            "{{\"sha\": \"{sha}\", \"size\": {}, \"content\": \"{encoded}\", \"encoding\": \"base64\"}}",
            content.len()
        )
    }

    /// A fake HTTP client answering the PR read and the two
    /// non-recursive tree reads, plus the blob reads for the
    /// given (path, blob SHA, content) triples on each side.
    /// The path names the file for the reader; the blob SHA
    /// names the read.
    fn tree_validation_http(
        head_tree: &str,
        head_files: &[(&str, &str, &str)],
        base_tree: &str,
        base_files: &[(&str, &str, &str)],
    ) -> FakeHttp {
        tree_validation_http_with_pr(TREE_PR_JSON, head_tree, head_files, base_tree, base_files)
    }

    /// A pull-request JSON body with the given head and base SHAs:
    /// the `TREE_PR_JSON` shape with the revisions replaced, so a
    /// test can answer an empty (unavailable) revision on either
    /// side. Each revision string occurs once in the const, so the
    /// replacement is exact.
    fn tree_pr_json(head_sha: &str, base_sha: &str) -> String {
        TREE_PR_JSON
            .replace(TREE_HEAD_SHA, head_sha)
            .replace(TREE_BASE_SHA, base_sha)
    }

    /// The same canned validation run, with the pull-request body
    /// parameterized: a test can answer an empty (unavailable)
    /// revision on either side by passing its own PR JSON.
    fn tree_validation_http_with_pr(
        pr_json: &str,
        head_tree: &str,
        head_files: &[(&str, &str, &str)],
        base_tree: &str,
        base_files: &[(&str, &str, &str)],
    ) -> FakeHttp {
        // The blob read verifies the content hash against the
        // tree entry's SHA, so each file's placeholder SHA is
        // rewritten to the content's real blob SHA in its tree
        // and its blob read alike.
        let rewrite = |tree: &str, files: &[(&str, &str, &str)]| {
            let mut tree = tree.to_string();
            let mut blobs = Vec::new();
            for (_path, sha, content) in files {
                let real = crate::gitea::git_blob_sha1(content.as_bytes());
                tree = tree.replace(sha, &real);
                blobs.push((real, content.to_string()));
            }
            (tree, blobs)
        };
        let (head_tree, head_blobs) = rewrite(head_tree, head_files);
        let (base_tree, base_blobs) = rewrite(base_tree, base_files);
        let mut http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
            pr_json,
        );
        http = http.with_get(
            &format!(
                "https://src.opensuse.org/api/v1/repos/scarabeusiv/geectl/git/trees/{TREE_HEAD_SHA}"
            ),
            &head_tree,
        );
        for (sha, content) in &head_blobs {
            http = http.with_get(
                &format!(
                    "https://src.opensuse.org/api/v1/repos/scarabeusiv/geectl/git/blobs/{sha}"
                ),
                &blob_json(sha, content),
            );
        }
        http = http.with_get(
            &format!(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/git/trees/{TREE_BASE_SHA}"
            ),
            &base_tree,
        );
        for (sha, content) in &base_blobs {
            http = http.with_get(
                &format!("https://src.opensuse.org/api/v1/repos/openSUSE/geectl/git/blobs/{sha}"),
                &blob_json(sha, content),
            );
        }
        http
    }

    /// The three-file package tree on one side: the spec, the
    /// changes file, and the tarball by name.
    fn package_tree_entries_21() -> [(&'static str, &'static str, &'static str); 3] {
        [
            (
                "foo.spec",
                "blob",
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            ),
            (
                "foo.changes",
                "blob",
                "cccccccccccccccccccccccccccccccccccccccc",
            ),
            (
                "foo-2.1.tar.gz",
                "blob",
                "dddddddddddddddddddddddddddddddddddddddd",
            ),
        ]
    }

    /// The three-file package tree on one side: the spec, the
    /// changes file, and the tarball by name.
    fn package_tree_entries() -> [(&'static str, &'static str, &'static str); 3] {
        [
            (
                "foo.spec",
                "blob",
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            ),
            (
                "foo.changes",
                "blob",
                "cccccccccccccccccccccccccccccccccccccccc",
            ),
            (
                "foo-2.0.tar.gz",
                "blob",
                "dddddddddddddddddddddddddddddddddddddddd",
            ),
        ]
    }

    /// A package subtree body whose spec and changes entries
    /// carry the real blob SHAs of the given contents: the
    /// subtree read is registered outside
    /// `tree_validation_http`, so its placeholder SHAs are
    /// rewritten here like the helper rewrites its own trees.
    fn package_subtree_json(entries: &[(&str, &str, &str)], spec: &str, changes: &str) -> String {
        tree_json(entries, false)
            .replace(
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                &crate::gitea::git_blob_sha1(spec.as_bytes()),
            )
            .replace(
                "cccccccccccccccccccccccccccccccccccccccc",
                &crate::gitea::git_blob_sha1(changes.as_bytes()),
            )
    }

    #[test]
    fn validate_gitea_warns_on_a_dropped_copyright_holder() {
        let http = tree_validation_http(
            &tree_json(&package_tree_entries_21(), false),
            &[
                (
                    "foo.spec",
                    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                    TREE_SPEC_PLAIN_21,
                ),
                (
                    "foo.changes",
                    "cccccccccccccccccccccccccccccccccccccccc",
                    TREE_CHANGES_TWO,
                ),
            ],
            &tree_json(&package_tree_entries(), false),
            &[
                (
                    "foo.spec",
                    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                    TREE_SPEC_WITH_HOLDER,
                ),
                (
                    "foo.changes",
                    "cccccccccccccccccccccccccccccccccccccccc",
                    TREE_CHANGES_ONE,
                ),
            ],
        );
        let gitea = gitea_client(&http);
        let validation = act_client(None, Some(&gitea))
            .validate_gitea(&gitea_ref())
            .unwrap();
        assert_eq!(validation.verdict, GiteaTreeVerdict::Pass);
        assert_eq!(validation.head_sha, TREE_HEAD_SHA);
        assert_eq!(validation.base_sha, TREE_BASE_SHA);
        assert!(validation.target_project.is_none());
        assert!(validation.target_package.is_none());
        assert!(
            validation
                .report
                .findings
                .iter()
                .any(|finding| finding.rule == "copyright-holder-removed"),
            "the dropped holder is reported: {:?}",
            validation.report.findings
        );
    }

    #[test]
    fn validate_gitea_refuses_an_unresolved_source_entry() {
        let head_entries: [(&str, &str, &str); 2] = [
            (
                "foo.spec",
                "blob",
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            ),
            (
                "foo.changes",
                "blob",
                "cccccccccccccccccccccccccccccccccccccccc",
            ),
        ];
        let http = tree_validation_http(
            &tree_json(&head_entries, false),
            &[
                (
                    "foo.spec",
                    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                    TREE_SPEC_PLAIN,
                ),
                (
                    "foo.changes",
                    "cccccccccccccccccccccccccccccccccccccccc",
                    TREE_CHANGES_ONE,
                ),
            ],
            &tree_json(&package_tree_entries(), false),
            &[
                (
                    "foo.spec",
                    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                    TREE_SPEC_PLAIN,
                ),
                (
                    "foo.changes",
                    "cccccccccccccccccccccccccccccccccccccccc",
                    TREE_CHANGES_ONE,
                ),
            ],
        );
        let gitea = gitea_client(&http);
        let validation = act_client(None, Some(&gitea))
            .validate_gitea(&gitea_ref())
            .unwrap();
        assert_eq!(validation.verdict, GiteaTreeVerdict::Fail);
        assert!(
            validation
                .report
                .findings
                .iter()
                .any(|finding| finding.rule == "source-entry-unresolved"),
            "the missing tarball is reported: {:?}",
            validation.report.findings
        );
    }

    /// A head/base pair whose specs define and apply
    /// `fix.patch`: the head patch body is stubbed, the base
    /// patch body is not — a read of the base bytes would fail
    /// the run, so a verdict pins that only the head view
    /// carries bytes.
    fn tree_validation_patch_http(head_patch: &str) -> FakeHttp {
        let head_spec = "Name:           foo\nVersion:        2.1\nLicense:        GPL-3.0-only\nSource0:        foo-2.1.tar.gz\nPatch0:         fix.patch\n%prep\n%autosetup -p1\n%changelog\n";
        let base_spec = "Name:           foo\nVersion:        2.0\nLicense:        GPL-3.0-only\nSource0:        foo-2.0.tar.gz\nPatch0:         fix.patch\n%prep\n%autosetup -p1\n%changelog\n";
        let head_entries: [(&str, &str, &str); 4] = [
            (
                "foo.spec",
                "blob",
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            ),
            (
                "foo.changes",
                "blob",
                "cccccccccccccccccccccccccccccccccccccccc",
            ),
            (
                "foo-2.1.tar.gz",
                "blob",
                "dddddddddddddddddddddddddddddddddddddddd",
            ),
            (
                "fix.patch",
                "blob",
                "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
            ),
        ];
        let base_entries: [(&str, &str, &str); 4] = [
            (
                "foo.spec",
                "blob",
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            ),
            (
                "foo.changes",
                "blob",
                "cccccccccccccccccccccccccccccccccccccccc",
            ),
            (
                "foo-2.0.tar.gz",
                "blob",
                "dddddddddddddddddddddddddddddddddddddddd",
            ),
            (
                "fix.patch",
                "blob",
                "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
            ),
        ];
        tree_validation_http(
            &tree_json(&head_entries, false),
            &[
                (
                    "foo.spec",
                    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                    head_spec,
                ),
                (
                    "foo.changes",
                    "cccccccccccccccccccccccccccccccccccccccc",
                    TREE_CHANGES_TWO,
                ),
                (
                    "fix.patch",
                    "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
                    head_patch,
                ),
            ],
            &tree_json(&base_entries, false),
            &[
                (
                    "foo.spec",
                    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                    base_spec,
                ),
                (
                    "foo.changes",
                    "cccccccccccccccccccccccccccccccccccccccc",
                    TREE_CHANGES_ONE,
                ),
            ],
        )
    }

    #[test]
    fn validate_gitea_judges_a_valid_head_patch() {
        // The head view carries the patch bytes: a valid diff
        // passes and no byte-content skip is reported.
        let http =
            tree_validation_patch_http("--- a/foo.c\n+++ b/foo.c\n@@ -1 +1 @@\n-old\n+new\n");
        let gitea = gitea_client(&http);
        let validation = act_client(None, Some(&gitea))
            .validate_gitea(&gitea_ref())
            .unwrap();
        assert_eq!(validation.verdict, GiteaTreeVerdict::Pass);
        assert!(
            validation.report.findings.is_empty(),
            "a clean pair has no findings: {:?}",
            validation.report.findings
        );
        assert!(
            !validation
                .report
                .skipped
                .iter()
                .any(|line| line.contains("byte-content")),
            "no byte-content skip: {:?}",
            validation.report.skipped
        );
    }

    #[test]
    fn validate_gitea_fails_an_empty_head_patch() {
        // An empty patch on the head fails the run: the
        // byte-content check judges the pull request view, it
        // does not skip for want of bytes.
        let http = tree_validation_patch_http("");
        let gitea = gitea_client(&http);
        let validation = act_client(None, Some(&gitea))
            .validate_gitea(&gitea_ref())
            .unwrap();
        assert_eq!(validation.verdict, GiteaTreeVerdict::Fail);
        assert!(
            validation
                .report
                .findings
                .iter()
                .any(|finding| finding.rule == "patch-empty"),
            "the empty patch is reported: {:?}",
            validation.report.findings
        );
        assert!(
            !validation
                .report
                .skipped
                .iter()
                .any(|line| line.contains("byte-content")),
            "no byte-content skip: {:?}",
            validation.report.skipped
        );
    }

    #[test]
    fn validate_gitea_passes_a_clean_pair() {
        let http = tree_validation_http(
            &tree_json(&package_tree_entries_21(), false),
            &[
                (
                    "foo.spec",
                    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                    TREE_SPEC_PLAIN_21,
                ),
                (
                    "foo.changes",
                    "cccccccccccccccccccccccccccccccccccccccc",
                    TREE_CHANGES_TWO,
                ),
            ],
            &tree_json(&package_tree_entries(), false),
            &[
                (
                    "foo.spec",
                    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                    TREE_SPEC_PLAIN,
                ),
                (
                    "foo.changes",
                    "cccccccccccccccccccccccccccccccccccccccc",
                    TREE_CHANGES_ONE,
                ),
            ],
        );
        let gitea = gitea_client(&http);
        let validation = act_client(None, Some(&gitea))
            .validate_gitea(&gitea_ref())
            .unwrap();
        assert_eq!(validation.verdict, GiteaTreeVerdict::Pass);
        assert!(
            validation.report.findings.is_empty(),
            "a clean pair has no findings: {:?}",
            validation.report.findings
        );
    }

    #[test]
    fn validate_gitea_history_rewrite_refuses_by_default_and_skips_when_recorded() {
        // The head rewrites the older entry: the default
        // registry refuses it, and a wired registry carrying
        // the recorded override skips the finding with its
        // reason — the same judgement the filing leaves make.
        let rewritten = TREE_CHANGES_TWO.replace("Initial package", "Initial packages");
        let http = || {
            tree_validation_http(
                &tree_json(&package_tree_entries_21(), false),
                &[
                    (
                        "foo.spec",
                        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                        TREE_SPEC_PLAIN_21,
                    ),
                    (
                        "foo.changes",
                        "cccccccccccccccccccccccccccccccccccccccc",
                        rewritten.as_str(),
                    ),
                ],
                &tree_json(&package_tree_entries(), false),
                &[
                    (
                        "foo.spec",
                        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                        TREE_SPEC_PLAIN,
                    ),
                    (
                        "foo.changes",
                        "cccccccccccccccccccccccccccccccccccccccc",
                        TREE_CHANGES_ONE,
                    ),
                ],
            )
        };
        let http_default = http();
        let gitea = gitea_client(&http_default);
        let validation = act_client(None, Some(&gitea))
            .validate_gitea(&gitea_ref())
            .unwrap();
        assert_eq!(validation.verdict, GiteaTreeVerdict::Fail);
        assert!(
            validation
                .report
                .findings
                .iter()
                .any(|finding| finding.rule == "changes-file-format"),
            "default refuses the rewrite: {:?}",
            validation.report.findings
        );
        let http_recorded = http();
        let gitea = gitea_client(&http_recorded);
        let registry =
            ValidatorRegistry::new().with_overrides(crate::validators::ValidationOverrides {
                history_rewrite_allowed: true,
                ..crate::validators::ValidationOverrides::default()
            });
        let validation = act_client(None, Some(&gitea))
            .with_validators(registry)
            .validate_gitea(&gitea_ref())
            .unwrap();
        assert_eq!(validation.verdict, GiteaTreeVerdict::Pass);
        assert!(
            validation
                .report
                .skipped
                .iter()
                .any(|line| line.contains("history rewrite is allowed")),
            "skip carries its reason: {:?}",
            validation.report.skipped
        );
    }

    #[test]
    fn validate_gitea_skips_a_linked_package() {
        let head_entries: [(&str, &str, &str); 1] =
            [("_link", "blob", "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee")];
        let http = tree_validation_http(
            &tree_json(&head_entries, false),
            &[],
            &tree_json(&package_tree_entries(), false),
            &[
                (
                    "foo.spec",
                    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                    TREE_SPEC_PLAIN,
                ),
                (
                    "foo.changes",
                    "cccccccccccccccccccccccccccccccccccccccc",
                    TREE_CHANGES_ONE,
                ),
            ],
        );
        let gitea = gitea_client(&http);
        let validation = act_client(None, Some(&gitea))
            .validate_gitea(&gitea_ref())
            .unwrap();
        assert_eq!(validation.verdict, GiteaTreeVerdict::Skipped);
        assert!(validation.report.findings.is_empty());
        assert_eq!(
            validation.report.skipped,
            vec!["skipped: git-tree check: link expansion needs OBS".to_string()]
        );
    }

    #[test]
    fn validate_gitea_skips_a_linked_package_with_a_failing_spec_blob() {
        // The linked head skips before any blob is read: the spec
        // blob is stubbed to fail, so a fetch of it would fail
        // the run instead of skipping it.
        let head_entries: [(&str, &str, &str); 2] = [
            ("_link", "blob", "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"),
            (
                "foo.spec",
                "blob",
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            ),
        ];
        let http = tree_validation_http(
            &tree_json(&head_entries, false),
            &[],
            &tree_json(&package_tree_entries(), false),
            &[(
                    "foo.spec",
                    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                    TREE_SPEC_PLAIN,
                ),
                (
                    "foo.changes",
                    "cccccccccccccccccccccccccccccccccccccccc",
                    TREE_CHANGES_ONE,
                ),
            ],
        )
        .with_get_error(
            "https://src.opensuse.org/api/v1/repos/scarabeusiv/geectl/git/blobs/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            ErrorKind::ServerError,
        );
        let gitea = gitea_client(&http);
        let validation = act_client(None, Some(&gitea))
            .validate_gitea(&gitea_ref())
            .unwrap();
        assert_eq!(validation.verdict, GiteaTreeVerdict::Skipped);
        assert!(validation.report.findings.is_empty());
        assert_eq!(
            validation.report.skipped,
            vec!["skipped: git-tree check: link expansion needs OBS".to_string()]
        );
    }

    #[test]
    fn validate_gitea_reads_the_base_changes_when_the_base_has_no_spec() {
        // A base tree with a changes file but no spec is
        // comparison input, not a skip: the head adds the spec
        // without a new changelog entry, so the run must refuse
        // with SubmissionCarriesEntry instead of comparing
        // against an empty changelog.
        let base_entries: [(&str, &str, &str); 2] = [
            (
                "foo.changes",
                "blob",
                "cccccccccccccccccccccccccccccccccccccccc",
            ),
            (
                "foo-2.0.tar.gz",
                "blob",
                "dddddddddddddddddddddddddddddddddddddddd",
            ),
        ];
        let http = tree_validation_http(
            &tree_json(&package_tree_entries(), false),
            &[
                (
                    "foo.spec",
                    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                    TREE_SPEC_PLAIN,
                ),
                (
                    "foo.changes",
                    "cccccccccccccccccccccccccccccccccccccccc",
                    TREE_CHANGES_ONE,
                ),
            ],
            &tree_json(&base_entries, false),
            &[(
                "foo.changes",
                "cccccccccccccccccccccccccccccccccccccccc",
                TREE_CHANGES_ONE,
            )],
        );
        let gitea = gitea_client(&http);
        let validation = act_client(None, Some(&gitea))
            .validate_gitea(&gitea_ref())
            .unwrap();
        assert_eq!(validation.verdict, GiteaTreeVerdict::Fail);
        assert!(
            validation
                .report
                .findings
                .iter()
                .any(|finding| finding.rule == "submission-carries-entry"),
            "an unchanged changelog with no new entry is refused: {:?}",
            validation.report.findings
        );
    }

    #[test]
    fn validate_gitea_refuses_a_truncated_tree() {
        let mut http = tree_validation_http(
            &tree_json(&[], true),
            &[],
            &tree_json(&package_tree_entries(), false),
            &[
                (
                    "foo.spec",
                    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                    TREE_SPEC_PLAIN,
                ),
                (
                    "foo.changes",
                    "cccccccccccccccccccccccccccccccccccccccc",
                    TREE_CHANGES_ONE,
                ),
            ],
        );
        // The walk follows pagination: ten truncated pages in a
        // row reach the page bound, and only then is the listing
        // refused as incomplete.
        for page in 2..=10 {
            http = http.with_get(
                &format!(
                    "https://src.opensuse.org/api/v1/repos/scarabeusiv/geectl/git/trees/{TREE_HEAD_SHA}?page={page}"
                ),
                &tree_json(&[], true),
            );
        }
        let gitea = gitea_client(&http);
        let err = act_client(None, Some(&gitea))
            .validate_gitea(&gitea_ref())
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(err.to_string().contains("truncated"), "{err}");
    }

    #[test]
    fn validate_gitea_reports_an_unavailable_head_revision_as_a_server_error() {
        // pr_get accepts an empty head SHA for metadata reads,
        // but the tree read needs a real revision: the run
        // refuses as a server error naming the head endpoint
        // instead of passing the empty value to the tree reader,
        // which would blame the caller for a revision the server
        // supplied.
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
            &tree_pr_json("", TREE_BASE_SHA),
        );
        let gitea = gitea_client(&http);
        let err = act_client(None, Some(&gitea))
            .validate_gitea(&gitea_ref())
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(err.to_string().contains("head revision"), "{err}");
    }

    #[test]
    fn validate_gitea_reports_an_unavailable_base_revision_as_a_server_error() {
        let http = tree_validation_http_with_pr(
            &tree_pr_json(TREE_HEAD_SHA, ""),
            &tree_json(&package_tree_entries_21(), false),
            &[
                (
                    "foo.spec",
                    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                    TREE_SPEC_PLAIN_21,
                ),
                (
                    "foo.changes",
                    "cccccccccccccccccccccccccccccccccccccccc",
                    TREE_CHANGES_TWO,
                ),
            ],
            &tree_json(&package_tree_entries(), false),
            &[],
        );
        let gitea = gitea_client(&http);
        let err = act_client(None, Some(&gitea))
            .validate_gitea(&gitea_ref())
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(err.to_string().contains("base revision"), "{err}");
    }

    #[test]
    fn validate_gitea_still_skips_a_linked_head_when_the_base_revision_is_unavailable() {
        // The base check sits after the head skips: a linked head
        // still skips when the base revision is unavailable,
        // exactly as it would when the base tree fails to read.
        let head_entries: [(&str, &str, &str); 1] =
            [("_link", "blob", "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee")];
        let http = tree_validation_http_with_pr(
            &tree_pr_json(TREE_HEAD_SHA, ""),
            &tree_json(&head_entries, false),
            &[],
            &tree_json(&package_tree_entries(), false),
            &[],
        );
        let gitea = gitea_client(&http);
        let validation = act_client(None, Some(&gitea))
            .validate_gitea(&gitea_ref())
            .unwrap();
        assert_eq!(validation.verdict, GiteaTreeVerdict::Skipped);
        assert!(validation.report.findings.is_empty());
        assert_eq!(
            validation.report.skipped,
            vec!["skipped: git-tree check: link expansion needs OBS".to_string()]
        );
    }

    #[test]
    fn validate_gitea_reports_source_urls_skipped_without_a_committed_md5() {
        let http = tree_validation_http(
            &tree_json(&package_tree_entries_21(), false),
            &[
                (
                    "foo.spec",
                    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                    TREE_SPEC_URL_21,
                ),
                (
                    "foo.changes",
                    "cccccccccccccccccccccccccccccccccccccccc",
                    TREE_CHANGES_TWO,
                ),
            ],
            &tree_json(&package_tree_entries(), false),
            &[
                (
                    "foo.spec",
                    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                    TREE_SPEC_URL,
                ),
                (
                    "foo.changes",
                    "cccccccccccccccccccccccccccccccccccccccc",
                    TREE_CHANGES_ONE,
                ),
            ],
        );
        let gitea = gitea_client(&http);
        let validation = act_client(None, Some(&gitea))
            .validate_gitea(&gitea_ref())
            .unwrap();
        assert_eq!(validation.verdict, GiteaTreeVerdict::Pass);
        assert!(
            validation.report.findings.is_empty(),
            "a URL source with no downloader is no finding: {:?}",
            validation.report.findings
        );
        assert!(
            validation
                .report
                .skipped
                .iter()
                .any(|line| line == "skipped: source-urls: no committed md5: foo-2.1.tar.gz"),
            "the uncheckable download is reported skipped: {:?}",
            validation.report.skipped
        );
    }

    #[test]
    fn validate_gitea_resolves_the_target_through_obs() {
        let http = with_obs_target(
            tree_validation_http(
                &tree_json(&package_tree_entries_21(), false),
                &[
                    (
                        "foo.spec",
                        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                        TREE_SPEC_PLAIN_21,
                    ),
                    (
                        "foo.changes",
                        "cccccccccccccccccccccccccccccccccccccccc",
                        TREE_CHANGES_TWO,
                    ),
                ],
                &tree_json(&package_tree_entries(), false),
                &[
                    (
                        "foo.spec",
                        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                        TREE_SPEC_PLAIN,
                    ),
                    (
                        "foo.changes",
                        "cccccccccccccccccccccccccccccccccccccccc",
                        TREE_CHANGES_ONE,
                    ),
                ],
            ),
            None,
        );
        let obs = obs_client(&http);
        let gitea = gitea_client(&http);
        let validation = act_client(Some(&obs), Some(&gitea))
            .validate_gitea(&gitea_ref())
            .unwrap();
        assert_eq!(validation.verdict, GiteaTreeVerdict::Pass);
        assert_eq!(
            validation.target_project.as_deref(),
            Some("openSUSE:Factory")
        );
        assert_eq!(validation.target_package.as_deref(), Some("foo"));
        // The comparison ran against the base tree: the
        // version-downgrade guard records no skip.
        assert!(
            !validation
                .report
                .skipped
                .iter()
                .any(|line| line.starts_with("skipped: version-downgrade:")),
            "skipped: {:?}",
            validation.report.skipped
        );
    }

    #[test]
    fn validate_gitea_refuses_a_downgrade_on_every_target_kind() {
        // A release target and Factory alike: the head tree
        // downgrades the base tree, and the full-EVR guard
        // refuses it on every target kind.
        for project in ["openSUSE:Leap:16.0", "openSUSE:Factory"] {
            let http = with_obs_target_project(
                tree_validation_http(
                    &tree_json(&package_tree_entries_19(), false),
                    &[
                        (
                            "foo.spec",
                            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                            TREE_SPEC_PLAIN_19,
                        ),
                        (
                            "foo.changes",
                            "cccccccccccccccccccccccccccccccccccccccc",
                            TREE_CHANGES_DOWNGRADE,
                        ),
                    ],
                    &tree_json(&package_tree_entries(), false),
                    &[
                        (
                            "foo.spec",
                            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                            TREE_SPEC_PLAIN,
                        ),
                        (
                            "foo.changes",
                            "cccccccccccccccccccccccccccccccccccccccc",
                            TREE_CHANGES_ONE,
                        ),
                    ],
                ),
                None,
                project,
            );
            let obs = obs_client(&http);
            let gitea = gitea_client(&http);
            let validation = act_client(Some(&obs), Some(&gitea))
                .validate_gitea(&gitea_ref())
                .unwrap();
            assert_eq!(validation.verdict, GiteaTreeVerdict::Fail, "{project}");
            assert!(
                validation
                    .report
                    .findings
                    .iter()
                    .any(|finding| finding.rule == "version-downgrade"),
                "{project}: findings: {:?}",
                validation.report.findings
            );
        }
    }

    #[test]
    fn validate_gitea_roots_at_the_scmsync_subdir() {
        // The walk: each commit tree lists the subdir directory,
        // and the subdir trees list the package files
        // root-relative — the recursive read is gone, so the
        // prefixed paths only name the blob reads now.
        let subdir = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
        let http = with_obs_target(
            tree_validation_http(
                &tree_json(&[("000release-packages", "tree", subdir)], false),
                &[
                    (
                        "000release-packages/foo.spec",
                        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                        TREE_SPEC_PLAIN_21,
                    ),
                    (
                        "000release-packages/foo.changes",
                        "cccccccccccccccccccccccccccccccccccccccc",
                        TREE_CHANGES_TWO,
                    ),
                ],
                &tree_json(&[("000release-packages", "tree", subdir)], false),
                &[
                    (
                        "000release-packages/foo.spec",
                        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                        TREE_SPEC_PLAIN,
                    ),
                    (
                        "000release-packages/foo.changes",
                        "cccccccccccccccccccccccccccccccccccccccc",
                        TREE_CHANGES_ONE,
                    ),
                ],
            ),
            Some("000release-packages"),
        )
        .with_get(
            &format!("https://src.opensuse.org/api/v1/repos/scarabeusiv/geectl/git/trees/{subdir}"),
            &package_subtree_json(
                &package_tree_entries_21(),
                TREE_SPEC_PLAIN_21,
                TREE_CHANGES_TWO,
            ),
        )
        .with_get(
            &format!("https://src.opensuse.org/api/v1/repos/openSUSE/geectl/git/trees/{subdir}"),
            &package_subtree_json(&package_tree_entries(), TREE_SPEC_PLAIN, TREE_CHANGES_ONE),
        );
        let obs = obs_client(&http);
        let gitea = gitea_client(&http);
        let validation = act_client(Some(&obs), Some(&gitea))
            .validate_gitea(&gitea_ref())
            .unwrap();
        assert_eq!(validation.verdict, GiteaTreeVerdict::Pass);
        assert_eq!(
            validation.target_project.as_deref(),
            Some("openSUSE:Factory")
        );
        assert_eq!(validation.target_package.as_deref(), Some("foo"));
    }

    #[test]
    fn validate_gitea_roots_at_the_verified_match_subdir() {
        // The subdir rides out of the verified match: the package
        // metadata read answers `aaa` first and `bbb` second, so
        // a second metadata read would root the view at `bbb` and
        // miss the package — the run roots at `aaa` instead, and
        // the metadata URL is read exactly once.
        let subdir = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
        let meta_url = "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta";
        let meta_for = |dir: &str| {
            format!(
                "<package name=\"foo\" project=\"openSUSE:Factory\"><scmsync>https://src.opensuse.org/openSUSE/geectl?subdir={dir}</scmsync></package>"
            )
        };
        let meta_aaa = meta_for("aaa");
        let meta_bbb = meta_for("bbb");
        let http = with_obs_target(
            tree_validation_http(
                &tree_json(&[("aaa", "tree", subdir)], false),
                &[
                    (
                        "aaa/foo.spec",
                        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                        TREE_SPEC_PLAIN_21,
                    ),
                    (
                        "aaa/foo.changes",
                        "cccccccccccccccccccccccccccccccccccccccc",
                        TREE_CHANGES_TWO,
                    ),
                ],
                &tree_json(&[("aaa", "tree", subdir)], false),
                &[
                    (
                        "aaa/foo.spec",
                        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                        TREE_SPEC_PLAIN,
                    ),
                    (
                        "aaa/foo.changes",
                        "cccccccccccccccccccccccccccccccccccccccc",
                        TREE_CHANGES_ONE,
                    ),
                ],
            ),
            Some("aaa"),
        )
        .with_get_sequence(meta_url, &[meta_aaa.as_str(), meta_bbb.as_str()])
        .with_get(
            &format!("https://src.opensuse.org/api/v1/repos/scarabeusiv/geectl/git/trees/{subdir}"),
            &package_subtree_json(
                &package_tree_entries_21(),
                TREE_SPEC_PLAIN_21,
                TREE_CHANGES_TWO,
            ),
        )
        .with_get(
            &format!("https://src.opensuse.org/api/v1/repos/openSUSE/geectl/git/trees/{subdir}"),
            &package_subtree_json(&package_tree_entries(), TREE_SPEC_PLAIN, TREE_CHANGES_ONE),
        );
        let obs = obs_client(&http);
        let gitea = gitea_client(&http);
        let validation = act_client(Some(&obs), Some(&gitea))
            .validate_gitea(&gitea_ref())
            .unwrap();
        assert_eq!(validation.verdict, GiteaTreeVerdict::Pass);
        assert_eq!(
            validation.target_project.as_deref(),
            Some("openSUSE:Factory")
        );
        assert_eq!(validation.target_package.as_deref(), Some("foo"));
        assert_eq!(
            http.get_calls()
                .iter()
                .filter(|(url, _)| url == meta_url)
                .count(),
            1,
            "metadata reads: {:?}",
            http.get_calls()
        );
    }

    #[test]
    fn validate_gitea_roots_an_ambiguous_target_at_equivalent_paths() {
        // Two OBS packages sync the repo and branch under
        // equivalent spellings of the same subdir — a trailing
        // slash on one, none on the other: the shared path is
        // preserved instead of reading the spellings as a
        // disagreement.
        let subdir = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
        let http = with_obs_ambiguous_target_subdirs(
            tree_validation_http(
                &tree_json(&[("000release-packages", "tree", subdir)], false),
                &[
                    (
                        "000release-packages/foo.spec",
                        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                        TREE_SPEC_PLAIN_21,
                    ),
                    (
                        "000release-packages/foo.changes",
                        "cccccccccccccccccccccccccccccccccccccccc",
                        TREE_CHANGES_TWO,
                    ),
                ],
                &tree_json(&[("000release-packages", "tree", subdir)], false),
                &[
                    (
                        "000release-packages/foo.spec",
                        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                        TREE_SPEC_PLAIN,
                    ),
                    (
                        "000release-packages/foo.changes",
                        "cccccccccccccccccccccccccccccccccccccccc",
                        TREE_CHANGES_ONE,
                    ),
                ],
            ),
            Some("000release-packages/"),
            Some("000release-packages"),
        )
        .with_get(
            &format!("https://src.opensuse.org/api/v1/repos/scarabeusiv/geectl/git/trees/{subdir}"),
            &package_subtree_json(
                &package_tree_entries_21(),
                TREE_SPEC_PLAIN_21,
                TREE_CHANGES_TWO,
            ),
        )
        .with_get(
            &format!("https://src.opensuse.org/api/v1/repos/openSUSE/geectl/git/trees/{subdir}"),
            &package_subtree_json(&package_tree_entries(), TREE_SPEC_PLAIN, TREE_CHANGES_ONE),
        );
        let obs = obs_client(&http);
        let gitea = gitea_client(&http);
        let validation = act_client(Some(&obs), Some(&gitea))
            .validate_gitea(&gitea_ref())
            .unwrap();
        assert_eq!(validation.verdict, GiteaTreeVerdict::Pass);
        assert!(validation.target_project.is_none());
        assert!(validation.target_package.is_none());
        assert!(
            validation.report.skipped.iter().any(|line| line
                == "skipped: target-relative rules: more than one OBS package is synced from https://src.opensuse.org/openSUSE/geectl#main: home:foo/geectl, home:bar/geectl; the target is unresolved, so target-dependent rules stay quiet"),
            "skipped: {:?}",
            validation.report.skipped
        );
    }

    #[test]
    fn validate_gitea_treats_an_empty_base_tree_as_a_first_submission() {
        let http = tree_validation_http(
            &tree_json(&package_tree_entries_21(), false),
            &[
                (
                    "foo.spec",
                    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                    TREE_SPEC_PLAIN_21,
                ),
                (
                    "foo.changes",
                    "cccccccccccccccccccccccccccccccccccccccc",
                    TREE_CHANGES_TWO,
                ),
            ],
            &tree_json(&[], false),
            &[],
        );
        let gitea = gitea_client(&http);
        let validation = act_client(None, Some(&gitea))
            .validate_gitea(&gitea_ref())
            .unwrap();
        assert_eq!(validation.verdict, GiteaTreeVerdict::Pass);
        assert_eq!(validation.base_sha, TREE_BASE_SHA);
    }

    #[test]
    fn validate_gitea_skips_a_package_with_no_spec_at_the_root() {
        let entries = [(
            "README.md",
            "blob",
            "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
        )];
        let http = tree_validation_http(
            &tree_json(&entries, false),
            &[],
            &tree_json(&entries, false),
            &[],
        );
        let gitea = gitea_client(&http);
        let validation = act_client(None, Some(&gitea))
            .validate_gitea(&gitea_ref())
            .unwrap();
        assert_eq!(validation.verdict, GiteaTreeVerdict::Skipped);
        assert!(
            validation.report.skipped.iter().any(|line| line
                == "skipped: git-tree check: no spec file at the package root — the package lives in a subdirectory; configure OBS so the target resolves"),
            "skipped: {:?}",
            validation.report.skipped
        );
    }

    #[test]
    fn validate_gitea_skips_a_head_with_no_spec_without_reading_the_base() {
        // The base tree is never stubbed: a read of it fails the
        // run, so the test passes only when the head no-spec
        // skips before the base read.
        let entries = [(
            "README.md",
            "blob",
            "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
        )];
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                TREE_PR_JSON,
            )
            .with_get(
                &format!(
                    "https://src.opensuse.org/api/v1/repos/scarabeusiv/geectl/git/trees/{TREE_HEAD_SHA}"
                ),
                &tree_json(&entries, false),
            );
        let gitea = gitea_client(&http);
        let validation = act_client(None, Some(&gitea))
            .validate_gitea(&gitea_ref())
            .unwrap();
        assert_eq!(validation.verdict, GiteaTreeVerdict::Skipped);
        assert!(
            validation.report.skipped.iter().any(|line| line
                == "skipped: git-tree check: no spec file at the package root — the package lives in a subdirectory; configure OBS so the target resolves"),
            "skipped: {:?}",
            validation.report.skipped
        );
    }

    #[test]
    fn validate_gitea_skips_a_linked_base_package() {
        let base_entries = [
            (
                "foo.spec",
                "blob",
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            ),
            (
                "foo.changes",
                "blob",
                "cccccccccccccccccccccccccccccccccccccccc",
            ),
            ("_link", "blob", "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"),
        ];
        let http = tree_validation_http(
            &tree_json(&package_tree_entries_21(), false),
            &[
                (
                    "foo.spec",
                    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                    TREE_SPEC_PLAIN_21,
                ),
                (
                    "foo.changes",
                    "cccccccccccccccccccccccccccccccccccccccc",
                    TREE_CHANGES_TWO,
                ),
            ],
            &tree_json(&base_entries, false),
            &[
                (
                    "foo.spec",
                    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                    TREE_SPEC_PLAIN,
                ),
                (
                    "foo.changes",
                    "cccccccccccccccccccccccccccccccccccccccc",
                    TREE_CHANGES_ONE,
                ),
            ],
        );
        let gitea = gitea_client(&http);
        let validation = act_client(None, Some(&gitea))
            .validate_gitea(&gitea_ref())
            .unwrap();
        assert_eq!(validation.verdict, GiteaTreeVerdict::Skipped);
        assert!(
            validation
                .report
                .skipped
                .iter()
                .any(|line| line == "skipped: git-tree check: link expansion needs OBS"),
            "skipped: {:?}",
            validation.report.skipped
        );
    }

    #[test]
    fn validate_gitea_skips_a_linked_base_with_a_failing_head_blob() {
        // The base listing is classified before either side's
        // blobs are fetched: the head spec blob fails, but the
        // run still skips for the linked base instead of
        // erroring on the head blob.
        let base_entries = [
            (
                "foo.spec",
                "blob",
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            ),
            (
                "foo.changes",
                "blob",
                "cccccccccccccccccccccccccccccccccccccccc",
            ),
            ("_link", "blob", "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"),
        ];
        let http = tree_validation_http(
            &tree_json(&package_tree_entries_21(), false),
            &[
                (
                    "foo.spec",
                    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                    TREE_SPEC_PLAIN_21,
                ),
                (
                    "foo.changes",
                    "cccccccccccccccccccccccccccccccccccccccc",
                    TREE_CHANGES_TWO,
                ),
            ],
            &tree_json(&base_entries, false),
            &[
                (
                    "foo.spec",
                    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                    TREE_SPEC_PLAIN,
                ),
                (
                    "foo.changes",
                    "cccccccccccccccccccccccccccccccccccccccc",
                    TREE_CHANGES_ONE,
                ),
            ],
        )
        .with_get_error(
            "https://src.opensuse.org/api/v1/repos/scarabeusiv/geectl/git/blobs/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            ErrorKind::ServerError,
        );
        let gitea = gitea_client(&http);
        let validation = act_client(None, Some(&gitea))
            .validate_gitea(&gitea_ref())
            .unwrap();
        assert_eq!(validation.verdict, GiteaTreeVerdict::Skipped);
        assert!(
            validation
                .report
                .skipped
                .iter()
                .any(|line| line == "skipped: git-tree check: link expansion needs OBS"),
            "skipped: {:?}",
            validation.report.skipped
        );
    }

    #[test]
    fn validate_gitea_skips_a_symlinked_base_with_a_failing_head_blob() {
        // Same ordering rule for a symlinked base: the head spec
        // blob fails, but the run still skips for the symlinked
        // base spec instead of erroring on the head blob.
        let base_entries = [
            (
                "foo.spec",
                "blob",
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                "120000",
            ),
            (
                "foo.changes",
                "blob",
                "cccccccccccccccccccccccccccccccccccccccc",
                "100644",
            ),
            (
                "foo-2.0.tar.gz",
                "blob",
                "dddddddddddddddddddddddddddddddddddddddd",
                "100644",
            ),
        ];
        let http = tree_validation_http(
            &tree_json(&package_tree_entries_21(), false),
            &[
                (
                    "foo.spec",
                    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                    TREE_SPEC_PLAIN_21,
                ),
                (
                    "foo.changes",
                    "cccccccccccccccccccccccccccccccccccccccc",
                    TREE_CHANGES_TWO,
                ),
            ],
            &tree_json_modes(&base_entries, false),
            &[(
                "foo.changes",
                "cccccccccccccccccccccccccccccccccccccccc",
                TREE_CHANGES_ONE,
            )],
        )
        .with_get_error(
            "https://src.opensuse.org/api/v1/repos/scarabeusiv/geectl/git/blobs/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            ErrorKind::ServerError,
        );
        let gitea = gitea_client(&http);
        let validation = act_client(None, Some(&gitea))
            .validate_gitea(&gitea_ref())
            .unwrap();
        assert_eq!(validation.verdict, GiteaTreeVerdict::Skipped);
        assert!(
            validation.report.skipped.iter().any(|line| line
                == "skipped: git-tree check: foo.spec is a symlink — link text is not a spec or changelog, so the check cannot read it"),
            "skipped: {:?}",
            validation.report.skipped
        );
    }

    #[test]
    fn validate_gitea_degrades_on_an_ambiguous_target() {
        // Two OBS packages sync the repo and branch: the target
        // stays unresolved, the run reports it as a skip, and the
        // target-independent rules still judge the trees.
        let http = with_obs_ambiguous_target(tree_validation_http(
            &tree_json(&package_tree_entries_21(), false),
            &[
                (
                    "foo.spec",
                    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                    TREE_SPEC_PLAIN_21,
                ),
                (
                    "foo.changes",
                    "cccccccccccccccccccccccccccccccccccccccc",
                    TREE_CHANGES_TWO,
                ),
            ],
            &tree_json(&package_tree_entries(), false),
            &[
                (
                    "foo.spec",
                    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                    TREE_SPEC_PLAIN,
                ),
                (
                    "foo.changes",
                    "cccccccccccccccccccccccccccccccccccccccc",
                    TREE_CHANGES_ONE,
                ),
            ],
        ));
        let obs = obs_client(&http);
        let gitea = gitea_client(&http);
        let validation = act_client(Some(&obs), Some(&gitea))
            .validate_gitea(&gitea_ref())
            .unwrap();
        assert_eq!(validation.verdict, GiteaTreeVerdict::Pass);
        assert!(validation.target_project.is_none());
        assert!(validation.target_package.is_none());
        assert!(
            validation.report.skipped.iter().any(|line| line
                == "skipped: target-relative rules: more than one OBS package is synced from https://src.opensuse.org/openSUSE/geectl#main: home:foo/geectl, home:bar/geectl; the target is unresolved, so target-dependent rules stay quiet"),
            "skipped: {:?}",
            validation.report.skipped
        );
    }

    #[test]
    fn validate_gitea_roots_an_ambiguous_target_at_the_shared_subdir() {
        // Two OBS packages sync the repo and branch under the
        // same subdir: the target stays unresolved, but the views
        // root at the shared path instead of the repo root — a
        // verdict over the root could describe a different
        // package.
        let subdir = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
        let http = with_obs_ambiguous_target_subdirs(
            tree_validation_http(
                &tree_json(&[("000release-packages", "tree", subdir)], false),
                &[
                    (
                        "000release-packages/foo.spec",
                        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                        TREE_SPEC_PLAIN_21,
                    ),
                    (
                        "000release-packages/foo.changes",
                        "cccccccccccccccccccccccccccccccccccccccc",
                        TREE_CHANGES_TWO,
                    ),
                ],
                &tree_json(&[("000release-packages", "tree", subdir)], false),
                &[
                    (
                        "000release-packages/foo.spec",
                        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                        TREE_SPEC_PLAIN,
                    ),
                    (
                        "000release-packages/foo.changes",
                        "cccccccccccccccccccccccccccccccccccccccc",
                        TREE_CHANGES_ONE,
                    ),
                ],
            ),
            Some("000release-packages"),
            Some("000release-packages"),
        )
        .with_get(
            &format!("https://src.opensuse.org/api/v1/repos/scarabeusiv/geectl/git/trees/{subdir}"),
            &package_subtree_json(
                &package_tree_entries_21(),
                TREE_SPEC_PLAIN_21,
                TREE_CHANGES_TWO,
            ),
        )
        .with_get(
            &format!("https://src.opensuse.org/api/v1/repos/openSUSE/geectl/git/trees/{subdir}"),
            &package_subtree_json(&package_tree_entries(), TREE_SPEC_PLAIN, TREE_CHANGES_ONE),
        );
        let obs = obs_client(&http);
        let gitea = gitea_client(&http);
        let validation = act_client(Some(&obs), Some(&gitea))
            .validate_gitea(&gitea_ref())
            .unwrap();
        assert_eq!(validation.verdict, GiteaTreeVerdict::Pass);
        assert!(validation.target_project.is_none());
        assert!(validation.target_package.is_none());
        assert!(
            validation.report.skipped.iter().any(|line| line
                == "skipped: target-relative rules: more than one OBS package is synced from https://src.opensuse.org/openSUSE/geectl#main: home:foo/geectl, home:bar/geectl; the target is unresolved, so target-dependent rules stay quiet"),
            "skipped: {:?}",
            validation.report.skipped
        );
    }

    #[test]
    fn validate_gitea_skips_an_ambiguous_target_path() {
        // Two OBS packages sync the repo and branch under
        // different subdirs: the path itself is ambiguous, so
        // the check skips before any tree is read — no tree stub
        // exists, so a read of one would fail the run.
        let http = with_obs_ambiguous_target_subdirs(
            FakeHttp::new().with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                TREE_PR_JSON,
            ),
            Some("000release-packages"),
            None,
        );
        let obs = obs_client(&http);
        let gitea = gitea_client(&http);
        let validation = act_client(Some(&obs), Some(&gitea))
            .validate_gitea(&gitea_ref())
            .unwrap();
        assert_eq!(validation.verdict, GiteaTreeVerdict::Skipped);
        assert!(
            validation.report.skipped.iter().any(|line| line
                == "skipped: git-tree check: more than one OBS package is synced from https://src.opensuse.org/openSUSE/geectl#main and they disagree on the package path: home:foo/geectl (subdir 000release-packages), home:bar/geectl (repo root); the target is unresolved and the package path is ambiguous, so the check skips rather than judging the wrong files"),
            "skipped: {:?}",
            validation.report.skipped
        );
    }

    #[test]
    fn validate_gitea_skips_a_symlinked_head_spec() {
        // The symlinked spec has no blob stub: the run must skip
        // without ever reading its content.
        let head_entries = [
            (
                "foo.spec",
                "blob",
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                "120000",
            ),
            (
                "foo.changes",
                "blob",
                "cccccccccccccccccccccccccccccccccccccccc",
                "100644",
            ),
            (
                "foo-2.0.tar.gz",
                "blob",
                "dddddddddddddddddddddddddddddddddddddddd",
                "100644",
            ),
        ];
        let http = tree_validation_http(
            &tree_json_modes(&head_entries, false),
            &[(
                "foo.changes",
                "cccccccccccccccccccccccccccccccccccccccc",
                TREE_CHANGES_ONE,
            )],
            &tree_json(&package_tree_entries(), false),
            &[
                (
                    "foo.spec",
                    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                    TREE_SPEC_PLAIN,
                ),
                (
                    "foo.changes",
                    "cccccccccccccccccccccccccccccccccccccccc",
                    TREE_CHANGES_ONE,
                ),
            ],
        );
        let gitea = gitea_client(&http);
        let validation = act_client(None, Some(&gitea))
            .validate_gitea(&gitea_ref())
            .unwrap();
        assert_eq!(validation.verdict, GiteaTreeVerdict::Skipped);
        assert!(
            validation.report.skipped.iter().any(|line| line
                == "skipped: git-tree check: foo.spec is a symlink — link text is not a spec or changelog, so the check cannot read it"),
            "skipped: {:?}",
            validation.report.skipped
        );
    }

    #[test]
    fn validate_gitea_skips_a_symlinked_base_spec() {
        // The symlinked base spec has no blob stub: the run must
        // skip without ever reading its content, exactly like
        // the head side.
        let base_entries = [
            (
                "foo.spec",
                "blob",
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                "120000",
            ),
            (
                "foo.changes",
                "blob",
                "cccccccccccccccccccccccccccccccccccccccc",
                "100644",
            ),
            (
                "foo-2.0.tar.gz",
                "blob",
                "dddddddddddddddddddddddddddddddddddddddd",
                "100644",
            ),
        ];
        let http = tree_validation_http(
            &tree_json(&package_tree_entries_21(), false),
            &[
                (
                    "foo.spec",
                    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                    TREE_SPEC_PLAIN_21,
                ),
                (
                    "foo.changes",
                    "cccccccccccccccccccccccccccccccccccccccc",
                    TREE_CHANGES_TWO,
                ),
            ],
            &tree_json_modes(&base_entries, false),
            &[(
                "foo.changes",
                "cccccccccccccccccccccccccccccccccccccccc",
                TREE_CHANGES_ONE,
            )],
        );
        let gitea = gitea_client(&http);
        let validation = act_client(None, Some(&gitea))
            .validate_gitea(&gitea_ref())
            .unwrap();
        assert_eq!(validation.verdict, GiteaTreeVerdict::Skipped);
        assert!(
            validation.report.skipped.iter().any(|line| line
                == "skipped: git-tree check: foo.spec is a symlink — link text is not a spec or changelog, so the check cannot read it"),
            "skipped: {:?}",
            validation.report.skipped
        );
    }

    #[test]
    fn validate_gitea_skips_a_linked_head_without_reading_the_base() {
        // The base tree is never stubbed: a read of it fails the
        // run, so the test passes only when the head link skips
        // before the base read.
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                TREE_PR_JSON,
            )
            .with_get(
                &format!(
                    "https://src.opensuse.org/api/v1/repos/scarabeusiv/geectl/git/trees/{TREE_HEAD_SHA}"
                ),
                &tree_json(
                    &[(
                        "_link",
                        "blob",
                        "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
                    )],
                    false,
                ),
            );
        let gitea = gitea_client(&http);
        let validation = act_client(None, Some(&gitea))
            .validate_gitea(&gitea_ref())
            .unwrap();
        assert_eq!(validation.verdict, GiteaTreeVerdict::Skipped);
        assert!(
            validation
                .report
                .skipped
                .iter()
                .any(|line| line == "skipped: git-tree check: link expansion needs OBS"),
            "skipped: {:?}",
            validation.report.skipped
        );
    }

    #[test]
    fn validate_gitea_treats_an_added_subdir_as_a_first_submission() {
        // The base tree names no such directory: the base side is
        // the empty view, so the head validates against no base —
        // a PR that adds the package directory under a scmsync
        // subdir.
        let subdir = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
        let http = with_obs_target(
            tree_validation_http(
                &tree_json(&[("000release-packages", "tree", subdir)], false),
                &[
                    (
                        "000release-packages/foo.spec",
                        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                        TREE_SPEC_PLAIN_21,
                    ),
                    (
                        "000release-packages/foo.changes",
                        "cccccccccccccccccccccccccccccccccccccccc",
                        TREE_CHANGES_TWO,
                    ),
                ],
                &tree_json(&[], false),
                &[],
            ),
            Some("000release-packages"),
        )
        .with_get(
            &format!("https://src.opensuse.org/api/v1/repos/scarabeusiv/geectl/git/trees/{subdir}"),
            &package_subtree_json(
                &package_tree_entries_21(),
                TREE_SPEC_PLAIN_21,
                TREE_CHANGES_TWO,
            ),
        );
        let obs = obs_client(&http);
        let gitea = gitea_client(&http);
        let validation = act_client(Some(&obs), Some(&gitea))
            .validate_gitea(&gitea_ref())
            .unwrap();
        assert_eq!(validation.verdict, GiteaTreeVerdict::Pass);
        assert_eq!(
            validation.target_project.as_deref(),
            Some("openSUSE:Factory")
        );
        assert_eq!(validation.target_package.as_deref(), Some("foo"));
    }

    #[test]
    fn validate_gitea_refuses_an_obs_handle() {
        let http = FakeHttp::new();
        let gitea = gitea_client(&http);
        let err = act_client(None, Some(&gitea))
            .validate_gitea(&obs_ref())
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::UnsupportedFlagForBackend);
    }

    #[test]
    fn staging_coordinates_latest_badge_link_wins() {
        let json = r#"[{"id": 10, "user": {"login": "autogits_obs_staging_bot"}, "body": "![Build results](https://br.opensuse.org/status/home:autogits_obs_staging_bot:perl:PR:1300/perl-Cache-FastMmap)\n", "created_at": "2026-12-04T06:00:00Z"}, {"id": 12, "user": {"login": "autogits_obs_staging_bot"}, "body": "![Build results](https://br.opensuse.org/status/home:autogits_obs_staging_bot:perl:PR:1305/perl-Font-TTF)\n", "created_at": "2026-12-04T07:04:32+01:00"}]"#;
        let http = staging_comments_http(json);
        let gitea = gitea_client(&http);
        let coords = act_client(None, Some(&gitea))
            .staging_coordinates(&gitea_ref())
            .unwrap();
        assert_eq!(coords.project, "home:autogits_obs_staging_bot:perl:PR:1305");
    }

    #[test]
    fn staging_coordinates_ignores_a_badge_link_from_another_author() {
        let json = r#"[{"id": 10, "user": {"login": "plusky"}, "body": "![Build results](https://br.opensuse.org/status/home:evil:PR:1/perl-Font-TTF)\n", "created_at": "2026-12-04T07:04:32+01:00"}]"#;
        let http = staging_comments_http(json);
        let gitea = gitea_client(&http);
        let err = act_client(None, Some(&gitea))
            .staging_coordinates(&gitea_ref())
            .expect_err("a badge link from a user must not resolve staging");
        assert_eq!(err.kind(), ErrorKind::NotFound);
        assert!(err.to_string().contains("has not staged"));
    }

    #[test]
    fn staging_coordinates_bot_prose_without_a_badge_link_is_a_server_error() {
        // The prose outcome alone never resolves: it is English
        // prose, and a bot comment set with no badge link means the
        // bot's format changed.
        let json = r#"[{"id": 11, "user": {"login": "autogits_obs_staging_bot"}, "body": "Build successful, for more information go in https://build.opensuse.org/project/show/home:autogits_obs_staging_bot:perl:PR:1305.\n", "created_at": "2026-12-04T07:05:00+01:00"}]"#;
        let http = staging_comments_http(json);
        let gitea = gitea_client(&http);
        let err = act_client(None, Some(&gitea))
            .staging_coordinates(&gitea_ref())
            .expect_err("prose alone must not resolve staging");
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(err.to_string().contains("format changed"));
    }

    #[test]
    fn staging_coordinates_no_bot_comment_is_not_found() {
        let json = r#"[{"id": 7, "user": {"login": "plusky"}, "body": "One nit.", "created_at": "2026-12-04T06:00:00Z"}]"#;
        let http = staging_comments_http(json);
        let gitea = gitea_client(&http);
        let err = act_client(None, Some(&gitea))
            .staging_coordinates(&gitea_ref())
            .expect_err("no bot comment must not resolve staging");
        assert_eq!(err.kind(), ErrorKind::NotFound);
        assert!(err.to_string().contains("has not staged"));
    }

    #[test]
    fn staging_coordinates_malformed_badge_link_is_a_server_error() {
        let json = r#"[{"id": 10, "user": {"login": "autogits_obs_staging_bot"}, "body": "![Build results](https://br.opensuse.org/status/only-one-segment)\n", "created_at": "2026-12-04T07:04:32+01:00"}]"#;
        let http = staging_comments_http(json);
        let gitea = gitea_client(&http);
        let err = act_client(None, Some(&gitea))
            .staging_coordinates(&gitea_ref())
            .expect_err("a malformed badge link must fail, never guess");
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(err.to_string().contains("does not name a staging project"));
    }

    #[test]
    fn staging_coordinates_obs_ref_is_refused() {
        let http = FakeHttp::new();
        let obs = obs_client(&http);
        let err = act_client(Some(&obs), None)
            .staging_coordinates(&obs_ref())
            .expect_err("an OBS ref must be refused");
        assert_eq!(err.kind(), ErrorKind::UnsupportedFlagForBackend);
        assert!(err.to_string().contains("is an OBS submit request"));
    }

    /// The staged build's results matrix, shaped like the OBS
    /// `_result` answer for the staging project.
    fn staging_results_xml() -> &'static str {
        "<resultlist state=\"abc\"><result project=\"home:autogits_obs_staging_bot:perl:PR:1305\" repository=\"openSUSE_Factory\" arch=\"x86_64\" code=\"published\" state=\"published\"><status package=\"perl-Font-TTF\" code=\"unresolvable\"><details>nothing provides libfoo</details></status></result></resultlist>"
    }

    /// The staged package's source directory, with no link: the
    /// verdict judges the red on its own codes.
    fn staging_sources_xml() -> &'static str {
        "<directory><entry name=\"perl-Font-TTF.spec\"/></directory>"
    }

    #[test]
    fn build_status_reports_the_staged_verdict() {
        let http = staging_comments_http(&staging_comments_json())
            .with_get(
                "https://api.opensuse.org/build/home:autogits_obs_staging_bot:perl:PR:1305/_result?package=perl-Font-TTF&multibuild=1",
                staging_results_xml(),
            )
            .with_get(
                "https://api.opensuse.org/source/home:autogits_obs_staging_bot:perl:PR:1305/perl-Font-TTF",
                staging_sources_xml(),
            )
            .with_get(
                "https://api.opensuse.org/source/home:autogits_obs_staging_bot:perl:PR:1305/perl-Font-TTF/_history?limit=1",
                "<revisionlist><revision rev=\"1\" vrev=\"1\"><srcmd5>0123456789abcdef0123456789abcdef</srcmd5><time>1700000000</time></revision></revisionlist>",
            )
            .with_get(
                "https://api.opensuse.org/build/home:autogits_obs_staging_bot:perl:PR:1305/openSUSE_Factory/x86_64/_jobhistory?package=perl-Font-TTF&limit=1",
                "<jobhistlist><jobhist package=\"perl-Font-TTF\" code=\"unresolvable\" srcmd5=\"0123456789abcdef0123456789abcdef\"/></jobhistlist>",
            );
        let gitea = gitea_client(&http);
        let obs = obs_client(&http);
        let status = act_client(Some(&obs), Some(&gitea))
            .build_status(&gitea_ref(), &VerdictScope::default(), 0)
            .unwrap();
        assert_eq!(
            status.coordinates.project,
            "home:autogits_obs_staging_bot:perl:PR:1305"
        );
        assert_eq!(status.coordinates.package, "perl-Font-TTF");
        assert_eq!(status.outcome.verdict, crate::obs::BuildVerdict::Failed);
        assert_eq!(
            status.outcome.red,
            vec![(
                "unresolvable".to_string(),
                "openSUSE_Factory/x86_64".to_string(),
                "nothing provides libfoo".to_string(),
            )]
        );
        // One Gitea read (the comments) and four OBS reads: the
        // results matrix, the link-origin directory, the source
        // history, and the red cell's job history.
        assert_eq!(http.get_calls().len(), 5);
    }

    #[test]
    fn build_status_obs_ref_is_refused() {
        let http = FakeHttp::new();
        let obs = obs_client(&http);
        let gitea = gitea_client(&http);
        let err = act_client(Some(&obs), Some(&gitea))
            .build_status(&obs_ref(), &VerdictScope::default(), 0)
            .expect_err("an OBS ref must be refused");
        assert_eq!(err.kind(), ErrorKind::UnsupportedFlagForBackend);
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn build_status_without_obs_arm_fails_closed() {
        let http = staging_comments_http(&staging_comments_json());
        let gitea = gitea_client(&http);
        let err = act_client(None, Some(&gitea))
            .build_status(&gitea_ref(), &VerdictScope::default(), 0)
            .expect_err("a missing OBS arm must fail closed");
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        // The coordinates resolve first; only the verdict read is
        // missing its arm.
        assert_eq!(http.get_calls().len(), 1);
    }

    #[test]
    fn staging_reports_the_staging_matrix() {
        let http = staging_comments_http(&staging_comments_json()).with_get(
            "https://api.opensuse.org/build/home:autogits_obs_staging_bot:perl:PR:1305/_result?package=perl-Font-TTF&multibuild=1&locallink=1",
            "<resultlist state=\"abc\"><result project=\"home:autogits_obs_staging_bot:perl:PR:1305\" repository=\"openSUSE_Factory\" arch=\"x86_64\" code=\"published\" state=\"published\"><status package=\"perl-Font-TTF\" code=\"succeeded\"/></result></resultlist>",
        );
        let gitea = gitea_client(&http);
        let obs = obs_client(&http);
        let staging = act_client(Some(&obs), Some(&gitea))
            .staging(&gitea_ref())
            .unwrap();
        assert_eq!(
            staging.coordinates.project,
            "home:autogits_obs_staging_bot:perl:PR:1305"
        );
        assert_eq!(staging.coordinates.package, "perl-Font-TTF");
        assert_eq!(staging.results.state.as_deref(), Some("abc"));
        assert_eq!(staging.results.results.len(), 1);
        assert_eq!(staging.results.results[0].statuses[0].code, "succeeded");
        assert_eq!(http.get_calls().len(), 2);
    }

    #[test]
    fn staging_obs_ref_is_refused() {
        let http = FakeHttp::new();
        let obs = obs_client(&http);
        let gitea = gitea_client(&http);
        let err = act_client(Some(&obs), Some(&gitea))
            .staging(&obs_ref())
            .expect_err("an OBS ref must be refused");
        assert_eq!(err.kind(), ErrorKind::UnsupportedFlagForBackend);
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn staging_without_obs_arm_fails_closed() {
        let http = staging_comments_http(&staging_comments_json());
        let gitea = gitea_client(&http);
        let err = act_client(None, Some(&gitea))
            .staging(&gitea_ref())
            .expect_err("a missing OBS arm must fail closed");
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        assert_eq!(http.get_calls().len(), 1);
    }

    #[test]
    fn request_review_gitea_bare_team_is_refused() {
        let http = FakeHttp::new();
        let gitea = gitea_client(&http);
        let err = act_client(None, Some(&gitea))
            .request_review(&gitea_ref(), &["@".to_string()], None, &DryRun::new(false))
            .expect_err("a bare @ must fail fast, never reach the server");
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.to_string().contains("\"@\""));
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn cancel_obs_fails_closed() {
        let http = FakeHttp::new();
        let obs = obs_client(&http);
        let err = act_client(Some(&obs), None)
            .cancel_review_request(
                &obs_ref(),
                &["bob".to_string()],
                false,
                &[],
                &DryRun::new(false),
            )
            .expect_err("an OBS cancel must fail closed");
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.to_string().contains("no request call"));
    }

    #[test]
    fn cancel_gitea_named_cancels_one() {
        let http = FakeHttp::new()
            .with_get_sequence(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/reviews?page=1&limit=50",
                &[
                    &pending_reviews_json(),
                    &pending_reviews_json_keeping(false, true),
                ],
            )
            .with_delete(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/requested_reviewers",
                "",
            );
        let gitea = gitea_client(&http);
        let cancelled = act_client(None, Some(&gitea))
            .cancel_review_request(
                &gitea_ref(),
                &["BOB".to_string()],
                false,
                &[],
                &DryRun::new(false),
            )
            .unwrap()
            .unwrap();
        assert_eq!(cancelled, vec!["bob"]);
        let calls = http.delete_json_calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].1, r#"{"reviewers":["bob"],"team_reviewers":[]}"#);
    }

    #[test]
    fn cancel_gitea_all_cancels_users_and_teams_minus_excludes() {
        let http = FakeHttp::new()
            .with_get_sequence(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/reviews?page=1&limit=50",
                &[
                    &pending_reviews_json(),
                    &pending_reviews_json_keeping(false, true),
                ],
            )
            .with_delete(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/requested_reviewers",
                "",
            );
        let gitea = gitea_client(&http);
        let cancelled = act_client(None, Some(&gitea))
            .cancel_review_request(
                &gitea_ref(),
                &[],
                true,
                &["@probe-team".to_string()],
                &DryRun::new(false),
            )
            .unwrap()
            .unwrap();
        assert_eq!(cancelled, vec!["bob"]);
        assert_eq!(
            http.delete_json_calls()[0].1,
            r#"{"reviewers":["bob"],"team_reviewers":[]}"#
        );
    }

    #[test]
    fn cancel_gitea_named_without_a_pending_request_errors() {
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/reviews?page=1&limit=50",
            &pending_reviews_json(),
        );
        let gitea = gitea_client(&http);
        let err = act_client(None, Some(&gitea))
            .cancel_review_request(
                &gitea_ref(),
                &["nobody".to_string()],
                false,
                &[],
                &DryRun::new(false),
            )
            .expect_err("a reviewer with no pending request must fail");
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.to_string()
                .contains("nobody has no pending review request")
        );
        assert!(http.delete_json_calls().is_empty());
    }

    #[test]
    fn cancel_gitea_all_with_nothing_pending_is_a_noop() {
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/reviews?page=1&limit=50",
            "[]",
        );
        let gitea = gitea_client(&http);
        let cancelled = act_client(None, Some(&gitea))
            .cancel_review_request(&gitea_ref(), &[], true, &[], &DryRun::new(false))
            .unwrap()
            .unwrap();
        assert!(cancelled.is_empty());
        assert!(http.delete_json_calls().is_empty());
    }

    #[test]
    fn cancel_gitea_dry_run_deletes_nothing() {
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/reviews?page=1&limit=50",
                &pending_reviews_json(),
            )
            .with_delete(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/requested_reviewers",
                "",
            );
        let gitea = gitea_client(&http);
        let cancelled = act_client(None, Some(&gitea))
            .cancel_review_request(
                &gitea_ref(),
                &["bob".to_string()],
                false,
                &[],
                &DryRun::new(true),
            )
            .unwrap();
        assert!(cancelled.is_none());
        assert!(http.delete_json_calls().is_empty());
    }

    #[test]
    fn approve_obs_without_credentials_fails_closed() {
        // No unauthenticated client exists: the construction
        // itself refuses with MissingCredentials before the
        // approve's username check ever runs.
        let http = FakeHttp::new();
        let err = ObsClient::with_credentials(&http, Credentials::None)
            .err()
            .expect("a credential-less client must refuse");
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn approve_obs_with_bearer_token_and_no_target_fails_closed() {
        let http = FakeHttp::new();
        let obs = ObsClient::with_credentials(
            &http,
            Credentials::Bearer {
                token: "tok3n".into(),
            },
        )
        .unwrap();
        let err = act_client(Some(&obs), None)
            .approve(
                &obs_ref(),
                None,
                Some("Looks good."),
                None,
                &DryRun::new(false),
            )
            .expect_err("an approve with a token and no target must fail closed");
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.to_string().contains("OBS username"));
    }

    #[test]
    fn cancel_gitea_named_twice_dedupes() {
        let http = FakeHttp::new()
            .with_get_sequence(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/reviews?page=1&limit=50",
                &[
                    &pending_reviews_json(),
                    &pending_reviews_json_keeping(false, true),
                ],
            )
            .with_delete(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/requested_reviewers",
                "",
            );
        let gitea = gitea_client(&http);
        let cancelled = act_client(None, Some(&gitea))
            .cancel_review_request(
                &gitea_ref(),
                &["BOB".to_string(), "bob".to_string()],
                false,
                &[],
                &DryRun::new(false),
            )
            .unwrap()
            .unwrap();
        assert_eq!(cancelled, vec!["bob"]);
        let calls = http.delete_json_calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].1, r#"{"reviewers":["bob"],"team_reviewers":[]}"#);
    }

    #[test]
    fn cancel_gitea_all_exclude_is_case_insensitive_and_ignores_unknown() {
        let http = FakeHttp::new()
            .with_get_sequence(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/reviews?page=1&limit=50",
                &[
                    &pending_reviews_json(),
                    &pending_reviews_json_keeping(true, false),
                ],
            )
            .with_delete(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/requested_reviewers",
                "",
            );
        let gitea = gitea_client(&http);
        let cancelled = act_client(None, Some(&gitea))
            .cancel_review_request(
                &gitea_ref(),
                &[],
                true,
                &["BoB".to_string(), "unknown".to_string()],
                &DryRun::new(false),
            )
            .unwrap()
            .unwrap();
        assert_eq!(cancelled, vec!["@probe-team"]);
        assert_eq!(
            http.delete_json_calls()[0].1,
            r#"{"reviewers":[],"team_reviewers":["probe-team"]}"#
        );
    }

    #[test]
    fn cancel_gitea_all_exclude_bare_team_name_excludes_the_team() {
        let http = FakeHttp::new()
            .with_get_sequence(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/reviews?page=1&limit=50",
                &[
                    &pending_reviews_json(),
                    &pending_reviews_json_keeping(false, true),
                ],
            )
            .with_delete(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/requested_reviewers",
                "",
            );
        let gitea = gitea_client(&http);
        let cancelled = act_client(None, Some(&gitea))
            .cancel_review_request(
                &gitea_ref(),
                &[],
                true,
                &["probe-team".to_string()],
                &DryRun::new(false),
            )
            .unwrap()
            .unwrap();
        assert_eq!(cancelled, vec!["bob"]);
        assert_eq!(
            http.delete_json_calls()[0].1,
            r#"{"reviewers":["bob"],"team_reviewers":[]}"#
        );
    }

    #[test]
    fn request_review_gitea_asks_users_and_teams() {
        // The team resolves against the org team list; the user is asked as named — the server records the request for any user, collaborator or not.
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/orgs/openSUSE/teams?page=1&limit=50",
                r#"[{"id": 7, "name": "probe-team", "description": "", "organization": {"name": "openSUSE"}, "permission": "read", "units": [], "units_map": {}, "includes_all_repositories": false, "can_create_org_repo": false}]"#,
            )
            .with_post(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/requested_reviewers",
                "[]",
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/reviews?page=1&limit=50",
                &pending_reviews_json(),
            );
        let gitea = gitea_client(&http);
        let outcome = act_client(None, Some(&gitea))
            .request_review(
                &gitea_ref(),
                &["bob".to_string(), "@probe-team".to_string()],
                None,
                &DryRun::new(false),
            )
            .unwrap()
            .unwrap();
        assert_eq!(outcome.requested, vec!["bob", "@probe-team"]);
        assert!(outcome.skipped.is_empty());
        let calls = http.post_calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(
            calls[0].1,
            r#"{"reviewers":["bob"],"team_reviewers":["probe-team"]}"#
        );
    }

    #[test]
    fn request_review_gitea_comment_is_refused() {
        let http = FakeHttp::new();
        let gitea = gitea_client(&http);
        let err = act_client(None, Some(&gitea))
            .request_review(
                &gitea_ref(),
                &["bob".to_string()],
                Some("please review"),
                &DryRun::new(false),
            )
            .expect_err("a comment on a Gitea ask must fail");
        assert_eq!(err.kind(), ErrorKind::UnsupportedFlagForBackend);
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn request_review_gitea_empty_is_refused() {
        let http = FakeHttp::new();
        let gitea = gitea_client(&http);
        let err = act_client(None, Some(&gitea))
            .request_review(&gitea_ref(), &[], None, &DryRun::new(false))
            .expect_err("an empty Gitea ask must fail");
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn request_review_gitea_dry_run_posts_nothing() {
        let http = FakeHttp::new().with_post(
            "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/requested_reviewers",
            "[]",
        );
        let gitea = gitea_client(&http);
        let requested = act_client(None, Some(&gitea))
            .request_review(&gitea_ref(), &["bob".to_string()], None, &DryRun::new(true))
            .unwrap();
        assert!(requested.is_none());
        assert!(http.post_calls().is_empty());
    }

    /// A request XML carrying the given `<review>` elements: the
    /// pending-review read-back for the OBS request-review tests.
    fn request_xml_with_reviews(reviews: &str) -> String {
        format!(
            r#"<request creator="creator" id="1398977">
  <action type="submit">
    <source package="abc" project="xyz" />
  </action>
  <state name="review" when="2010-12-27T01:36:29" who="abc" />
  {reviews}
</request>"#
        )
    }

    /// One user review element in the given state.
    fn user_review(login: &str, state: &str) -> String {
        format!(
            r#"<review by_user="{login}" state="{state}" when="2010-12-28T00:11:22" who="abc"><comment>please review</comment></review>"#
        )
    }

    #[test]
    fn request_review_obs_asks_each_user_with_the_reason() {
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/request/1398977?withhistory=1",
                &request_xml_with_reviews(""),
            )
            .with_post(
                "https://api.opensuse.org/request/1398977?cmd=addreview&by_user=bob",
                r#"<status code="ok" />"#,
            )
            .with_post(
                "https://api.opensuse.org/request/1398977?cmd=addreview&by_user=carol",
                r#"<status code="ok" />"#,
            );
        let obs = obs_client(&http);
        let outcome = act_client(Some(&obs), None)
            .request_review(
                &obs_ref(),
                &["bob".to_string(), "carol".to_string()],
                Some("please review"),
                &DryRun::new(false),
            )
            .unwrap()
            .unwrap();
        assert_eq!(outcome.requested, vec!["bob", "carol"]);
        assert!(outcome.skipped.is_empty());
        let calls = http.post_calls();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].1, "please review");
        assert_eq!(calls[1].1, "please review");
    }

    #[test]
    fn request_review_obs_dedupes_a_repeated_reviewer() {
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/request/1398977?withhistory=1",
                &request_xml_with_reviews(""),
            )
            .with_post(
                "https://api.opensuse.org/request/1398977?cmd=addreview&by_user=bob",
                r#"<status code="ok" />"#,
            );
        let obs = obs_client(&http);
        let outcome = act_client(Some(&obs), None)
            .request_review(
                &obs_ref(),
                &["bob".to_string(), "bob".to_string()],
                Some("please review"),
                &DryRun::new(false),
            )
            .unwrap()
            .unwrap();
        assert_eq!(outcome.requested, vec!["bob"]);
        assert!(outcome.skipped.is_empty());
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn request_review_obs_skips_a_reviewer_with_a_pending_review() {
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/request/1398977?withhistory=1",
                &request_xml_with_reviews(&user_review("bob", "new")),
            )
            .with_post(
                "https://api.opensuse.org/request/1398977?cmd=addreview&by_user=carol",
                r#"<status code="ok" />"#,
            );
        let obs = obs_client(&http);
        let outcome = act_client(Some(&obs), None)
            .request_review(
                &obs_ref(),
                &["bob".to_string(), "carol".to_string()],
                Some("please review"),
                &DryRun::new(false),
            )
            .unwrap()
            .unwrap();
        assert_eq!(outcome.requested, vec!["carol"]);
        assert_eq!(outcome.skipped, vec!["bob"]);
        let calls = http.post_calls();
        assert_eq!(calls.len(), 1);
        assert!(calls[0].0.contains("by_user=carol"));
    }

    #[test]
    fn request_review_obs_all_pending_is_refused() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/request/1398977?withhistory=1",
            &request_xml_with_reviews(&user_review("bob", "new")),
        );
        let obs = obs_client(&http);
        let err = act_client(Some(&obs), None)
            .request_review(
                &obs_ref(),
                &["bob".to_string()],
                Some("please review"),
                &DryRun::new(false),
            )
            .expect_err("an already-pending reviewer must fail");
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.to_string().contains("already has a pending review"));
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn request_review_obs_reask_after_an_accepted_review_is_allowed() {
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/request/1398977?withhistory=1",
                &request_xml_with_reviews(&user_review("bob", "accepted")),
            )
            .with_post(
                "https://api.opensuse.org/request/1398977?cmd=addreview&by_user=bob",
                r#"<status code="ok" />"#,
            );
        let obs = obs_client(&http);
        let outcome = act_client(Some(&obs), None)
            .request_review(
                &obs_ref(),
                &["bob".to_string()],
                Some("please review"),
                &DryRun::new(false),
            )
            .unwrap()
            .unwrap();
        assert_eq!(outcome.requested, vec!["bob"]);
        assert!(outcome.skipped.is_empty());
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn request_review_obs_team_is_refused() {
        let http = FakeHttp::new();
        let obs = obs_client(&http);
        let err = act_client(Some(&obs), None)
            .request_review(
                &obs_ref(),
                &["@probe-team".to_string()],
                Some("please review"),
                &DryRun::new(false),
            )
            .expect_err("a team ask on OBS must fail");
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.to_string().contains("request add-review --group"));
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn request_review_obs_empty_reason_is_refused() {
        // Missing, empty, whitespace-only, and zero-width-only
        // reasons are all refused: a reason that says nothing is
        // not a reason.
        for comment in [
            None,
            Some(""),
            Some(" "),
            Some("\u{200b}"),
            Some("\u{feff}"),
        ] {
            let http = FakeHttp::new();
            let obs = obs_client(&http);
            let err = act_client(Some(&obs), None)
                .request_review(
                    &obs_ref(),
                    &["bob".to_string()],
                    comment,
                    &DryRun::new(false),
                )
                .expect_err("an OBS ask without a reason must fail");
            assert_eq!(err.kind(), ErrorKind::InvalidInput);
            assert!(http.post_calls().is_empty());
        }
    }

    #[test]
    fn request_review_obs_accepts_a_padded_reason_and_sends_it_verbatim() {
        // A padded legitimate reason is accepted through the OBS arm,
        // and it reaches the server verbatim: the OBS arm hands the
        // reason to add_review, which posts it as the body unchanged.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/request/1398977?withhistory=1",
                &request_xml_with_reviews(""),
            )
            .with_post(
                "https://api.opensuse.org/request/1398977?cmd=addreview&by_user=bob",
                r#"<status code="ok" />"#,
            );
        let obs = obs_client(&http);
        let outcome = act_client(Some(&obs), None)
            .request_review(
                &obs_ref(),
                &["bob".to_string()],
                Some("  looks good  "),
                &DryRun::new(false),
            )
            .unwrap()
            .unwrap();
        assert_eq!(outcome.requested, vec!["bob"]);
        let calls = http.post_calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].1, "  looks good  ");
    }

    #[test]
    fn request_review_obs_dry_run_posts_nothing() {
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/request/1398977?cmd=addreview&by_user=bob",
            r#"<status code="ok" />"#,
        );
        let obs = obs_client(&http);
        let requested = act_client(Some(&obs), None)
            .request_review(
                &obs_ref(),
                &["bob".to_string()],
                Some("please review"),
                &DryRun::new(true),
            )
            .unwrap();
        assert!(requested.is_none());
        assert!(http.post_calls().is_empty());
    }

    // --- Pull-request-level act tests ---

    /// REQUEST_XML with the state element's name and the id
    /// replaced: the re-read after a level act answers the
    /// state the act moved the request to, naming the handle.
    fn request_xml_with_state(state: &str) -> String {
        REQUEST_XML
            .replace("name=\"review\"", &format!("name=\"{state}\""))
            .replace("id=\"123\"", "id=\"1398977\"")
    }

    /// PR_JSON with the state and merged flag replaced: the
    /// re-read after a level act answers the state the act moved
    /// the pull request to.
    fn pr_json_with_state(state: &str, merged: bool) -> String {
        PR_JSON
            .replace("\"state\": \"open\"", &format!("\"state\": \"{state}\""))
            .replace("\"merged\": false", &format!("\"merged\": {merged}"))
    }

    #[test]
    fn merge_obs_accepts_and_re_reads_merged() {
        let http = FakeHttp::new()
            .with_post(
                "https://api.opensuse.org/request/1398977?cmd=changestate&newstate=accepted",
                "<status code=\"ok\" />",
            )
            .with_get(
                "https://api.opensuse.org/request/1398977?withhistory=1",
                &request_xml_with_state("accepted"),
            );
        let obs = obs_client(&http);
        let outcome = act_client(Some(&obs), None)
            .merge(
                &obs_ref(),
                Some("Merging."),
                None,
                false,
                &DryRun::new(false),
            )
            .unwrap();
        assert_eq!(outcome.status, Some(PullRequestStatus::Merged));
        assert_eq!(outcome.reread_error, None);
        let calls = http.post_calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].1, "Merging.");
        assert!(calls[0].2);
        assert_eq!(
            http.get_calls()
                .iter()
                .map(|(url, _)| url.as_str())
                .collect::<Vec<_>>(),
            vec!["https://api.opensuse.org/request/1398977?withhistory=1"]
        );
    }

    #[test]
    fn merge_gitea_reread_reviews_failure_is_folded_into_the_outcome() {
        // The merge landed, the pull request re-reads, but the
        // reviews read fails — no canned reviews response: the
        // merge still succeeds, with the re-read failure folded
        // into the outcome instead of reported as the merge
        // failing. A post-merge reviews failure never surfaces
        // as a failed merge.
        let http = FakeHttp::new()
            .with_post(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/merge",
                "",
            )
            .with_get_sequence(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                &[
                    &pr_json_with_state("open", false),
                    &pr_json_with_state("closed", true),
                ],
            );
        let gitea = gitea_client(&http);
        let outcome = act_client(None, Some(&gitea))
            .merge(&gitea_ref(), None, None, false, &DryRun::new(false))
            .unwrap();
        assert!(outcome.status.is_none());
        let err = outcome
            .reread_error
            .expect("the re-read failure is folded in");
        assert!(
            err.contains("pulls/122/reviews"),
            "the folded error must name the failing reviews read; got {err}"
        );
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn merge_obs_with_force_posts_force() {
        let http = FakeHttp::new()
            .with_post(
                "https://api.opensuse.org/request/1398977?cmd=changestate&newstate=accepted&force=1",
                "<status code=\"ok\" />",
            )
            .with_get(
                "https://api.opensuse.org/request/1398977?withhistory=1",
                &request_xml_with_state("accepted"),
            );
        let obs = obs_client(&http);
        let outcome = act_client(Some(&obs), None)
            .merge(&obs_ref(), None, None, true, &DryRun::new(false))
            .unwrap();
        assert_eq!(outcome.status, Some(PullRequestStatus::Merged));
        assert_eq!(outcome.reread_error, None);
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn merge_obs_with_a_method_is_refused() {
        let http = FakeHttp::new();
        let obs = obs_client(&http);
        let err = act_client(Some(&obs), None)
            .merge(
                &obs_ref(),
                None,
                Some(GiteaMergeMethod::Squash),
                false,
                &DryRun::new(false),
            )
            .expect_err("a merge method on an OBS ref must fail");
        assert_eq!(err.kind(), ErrorKind::UnsupportedFlagForBackend);
        assert!(err.to_string().contains("--method squash"));
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn merge_obs_dry_run_posts_nothing() {
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/request/1398977?cmd=changestate&newstate=accepted",
            "<status code=\"ok\" />",
        );
        let obs = obs_client(&http);
        let dry = DryRun::new(true);
        let outcome = act_client(Some(&obs), None)
            .merge(&obs_ref(), Some("Merging."), None, false, &dry)
            .unwrap();
        assert!(outcome.status.is_none());
        assert!(outcome.reread_error.is_none());
        assert!(http.post_calls().is_empty());
        assert_eq!(dry.plan().len(), 1);
        assert!(dry.plan()[0].contains("to accepted"));
    }

    #[test]
    fn merge_gitea_posts_the_method_and_re_reads_merged() {
        let http = FakeHttp::new()
            .with_post(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/merge",
                "",
            )
            .with_get_sequence(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                &[
                    &pr_json_with_state("open", false),
                    &pr_json_with_state("closed", true),
                ],
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/reviews?page=1&limit=50",
                REVIEWS_JSON,
            );
        let gitea = gitea_client(&http);
        let outcome = act_client(None, Some(&gitea))
            .merge(
                &gitea_ref(),
                Some("Merging."),
                Some(GiteaMergeMethod::Squash),
                false,
                &DryRun::new(false),
            )
            .unwrap();
        assert_eq!(outcome.status, Some(PullRequestStatus::Merged));
        assert_eq!(outcome.reread_error, None);
        let calls = http.post_calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(
            calls[0].1,
            r#"{"Do":"squash","MergeMessageField":"Merging.","head_commit_id":"e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa"}"#
        );
        assert!(calls[0].2);
        assert_eq!(
            http.get_calls()
                .iter()
                .map(|(url, _)| url.as_str())
                .collect::<Vec<_>>(),
            vec![
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/reviews?page=1&limit=50",
            ]
        );
    }

    #[test]
    fn merge_gitea_with_force_is_refused() {
        let http = FakeHttp::new();
        let gitea = gitea_client(&http);
        let err = act_client(None, Some(&gitea))
            .merge(&gitea_ref(), None, None, true, &DryRun::new(false))
            .expect_err("force on a Gitea ref must fail");
        assert_eq!(err.kind(), ErrorKind::UnsupportedFlagForBackend);
        assert!(err.to_string().contains("--force"));
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn merge_gitea_dry_run_posts_nothing() {
        let http = FakeHttp::new().with_post(
            "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/merge",
            "",
        );
        let gitea = gitea_client(&http);
        let dry = DryRun::new(true);
        let outcome = act_client(None, Some(&gitea))
            .merge(&gitea_ref(), None, None, false, &dry)
            .unwrap();
        assert!(outcome.status.is_none());
        assert!(outcome.reread_error.is_none());
        assert!(http.post_calls().is_empty());
        assert_eq!(dry.plan().len(), 1);
        assert!(dry.plan()[0].contains("merge pull request openSUSE/geectl#122"));
    }

    #[test]
    fn decline_obs_declines_and_re_reads_declined() {
        let http = FakeHttp::new()
            .with_post(
                "https://api.opensuse.org/request/1398977?cmd=changestate&newstate=declined",
                "<status code=\"ok\" />",
            )
            .with_get(
                "https://api.opensuse.org/request/1398977?withhistory=1",
                &request_xml_with_state("declined"),
            );
        let obs = obs_client(&http);
        let outcome = act_client(Some(&obs), None)
            .decline(&obs_ref(), Some("Not now."), &DryRun::new(false))
            .unwrap();
        assert_eq!(outcome.status, Some(PullRequestStatus::Declined));
        assert_eq!(outcome.reread_error, None);
        assert_eq!(http.post_calls()[0].1, "Not now.");
        assert_eq!(
            http.get_calls()
                .iter()
                .map(|(url, _)| url.as_str())
                .collect::<Vec<_>>(),
            vec!["https://api.opensuse.org/request/1398977?withhistory=1"]
        );
    }

    #[test]
    fn decline_obs_reread_failure_is_folded_into_the_outcome() {
        // The decline landed, but the re-read GET fails: the
        // decline still succeeds, with the re-read failure
        // folded into the outcome instead of reported as the
        // decline failing.
        let http = FakeHttp::new()
            .with_post(
                "https://api.opensuse.org/request/1398977?cmd=changestate&newstate=declined",
                "<status code=\"ok\" />",
            )
            .with_get_error(
                "https://api.opensuse.org/request/1398977?withhistory=1",
                ErrorKind::NetworkError,
            );
        let obs = obs_client(&http);
        let outcome = act_client(Some(&obs), None)
            .decline(&obs_ref(), Some("Not now."), &DryRun::new(false))
            .unwrap();
        assert!(outcome.status.is_none());
        assert!(outcome.reread_error.is_some());
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn decline_obs_reread_issues_no_target_revision_read() {
        // The status re-read after an act runs on the unenriched
        // request read: the declined request targets a package, and
        // the re-read must not pay for the target lookup.
        let http = FakeHttp::new()
            .with_post(
                "https://api.opensuse.org/request/1398977?cmd=changestate&newstate=declined",
                "<status code=\"ok\" />",
            )
            .with_get(
                "https://api.opensuse.org/request/1398977?withhistory=1",
                &SUBMIT_TARGET_REQUEST_XML.replace("id=\"127\"", "id=\"1398977\""),
            );
        let obs = obs_client(&http);
        let outcome = act_client(Some(&obs), None)
            .decline(&obs_ref(), Some("Not now."), &DryRun::new(false))
            .unwrap();
        assert_eq!(outcome.status, Some(PullRequestStatus::Open));
        assert_eq!(outcome.reread_error, None);
        assert_eq!(
            http.get_calls()
                .iter()
                .map(|(url, _)| url.as_str())
                .collect::<Vec<_>>(),
            vec!["https://api.opensuse.org/request/1398977?withhistory=1"]
        );
    }

    #[test]
    fn decline_gitea_closes_then_comments_and_re_reads_closed() {
        let http = FakeHttp::new()
            .with_post(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/issues/122/comments",
                r#"{"id": 7, "user": {"login": "plusky"}, "body": "Declined: Not now.", "created_at": "2026-11-22T19:52:58Z"}"#,
            )
            .with_patch(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/issues/122",
                &issue_json(122, "closed", false, "scarabeusiv"),
            )
            .with_get_sequence(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                &[PR_JSON, &pr_json_with_state("closed", false)],
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/reviews?page=1&limit=50",
                REVIEWS_JSON,
            );
        let gitea = gitea_client(&http);
        let outcome = act_client(None, Some(&gitea))
            .decline(&gitea_ref(), Some("Not now."), &DryRun::new(false))
            .unwrap();
        assert_eq!(outcome.status, Some(PullRequestStatus::Closed));
        assert_eq!(outcome.reread_error, None);
        let posts = http.post_calls();
        assert_eq!(posts.len(), 1);
        assert_eq!(posts[0].1, r#"{"body":"Declined: Not now."}"#);
        let patches = http.patch_calls();
        assert_eq!(patches.len(), 1);
        assert_eq!(patches[0].1, r#"{"state":"closed"}"#);
        assert!(patches[0].2);
        assert_eq!(
            http.mutation_calls(),
            vec![
                (
                    "PATCH".to_string(),
                    "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/issues/122".to_string()
                ),
                (
                    "POST".to_string(),
                    "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/issues/122/comments"
                        .to_string()
                ),
            ]
        );
        assert_eq!(
            http.get_calls()
                .iter()
                .map(|(url, _)| url.as_str())
                .collect::<Vec<_>>(),
            vec![
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/reviews?page=1&limit=50",
            ]
        );
    }

    #[test]
    fn decline_gitea_whitespace_only_comment_posts_the_bare_outcome() {
        // A comment of only whitespace says nothing: the close
        // posts `Declined.` rather than `Declined: ` with
        // trailing spaces.
        let http = FakeHttp::new()
            .with_post(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/issues/122/comments",
                r#"{"id": 7, "user": {"login": "plusky"}, "body": "Declined.", "created_at": "2026-11-22T19:52:58Z"}"#,
            )
            .with_patch(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/issues/122",
                &issue_json(122, "closed", false, "scarabeusiv"),
            )
            .with_get_sequence(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                &[PR_JSON, &pr_json_with_state("closed", false)],
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/reviews?page=1&limit=50",
                REVIEWS_JSON,
            );
        let gitea = gitea_client(&http);
        let outcome = act_client(None, Some(&gitea))
            .decline(&gitea_ref(), Some("   "), &DryRun::new(false))
            .unwrap();
        assert_eq!(outcome.status, Some(PullRequestStatus::Closed));
        let posts = http.post_calls();
        assert_eq!(posts.len(), 1);
        assert_eq!(posts[0].1, r#"{"body":"Declined."}"#);
    }

    #[test]
    fn withdraw_gitea_whitespace_only_comment_posts_the_bare_outcome() {
        // A comment of only whitespace says nothing: the close
        // posts `Withdrawn.` rather than `Withdrawn: ` with
        // trailing spaces — the same trim as the decline path.
        let http = FakeHttp::new()
            .with_post(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/issues/122/comments",
                r#"{"id": 7, "user": {"login": "plusky"}, "body": "Withdrawn.", "created_at": "2026-11-22T19:52:58Z"}"#,
            )
            .with_patch(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/issues/122",
                &issue_json(122, "closed", false, "scarabeusiv"),
            )
            .with_get_sequence(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                &[PR_JSON, &pr_json_with_state("closed", false)],
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/reviews?page=1&limit=50",
                REVIEWS_JSON,
            );
        let gitea = gitea_client(&http);
        let outcome = act_client(None, Some(&gitea))
            .withdraw(&gitea_ref(), Some("   "), &DryRun::new(false))
            .unwrap();
        assert_eq!(outcome.status, Some(PullRequestStatus::Closed));
        let posts = http.post_calls();
        assert_eq!(posts.len(), 1);
        assert_eq!(posts[0].1, r#"{"body":"Withdrawn."}"#);
    }

    #[test]
    fn decline_gitea_close_failure_posts_no_comment() {
        // The close runs first: with no canned PATCH response the
        // close fails, the decline fails, and no outcome comment
        // is posted — a failed close leaves no false outcome on
        // the open pull request, and a retry posts it once.
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                PR_JSON,
            )
            .with_post(
            "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/issues/122/comments",
            r#"{"id": 7, "user": {"login": "plusky"}, "body": "Declined: Not now.", "created_at": "2026-11-22T19:52:58Z"}"#,
        );
        let gitea = gitea_client(&http);
        let err = act_client(None, Some(&gitea))
            .decline(&gitea_ref(), Some("Not now."), &DryRun::new(false))
            .expect_err("a failed close must fail the decline");
        assert!(
            err.to_string().contains("no canned PATCH response"),
            "{err}"
        );
        // No outcome comment is posted: the state pre-read ran,
        // the close PATCH was attempted once and failed, and
        // nothing is re-read after it.
        assert!(http.post_calls().is_empty());
        assert_eq!(http.patch_calls().len(), 1);
        assert_eq!(
            http.patch_calls()[0].0,
            "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/issues/122"
        );
        assert_eq!(http.patch_calls()[0].1, r#"{"state":"closed"}"#);
        assert_eq!(
            http.get_calls()
                .iter()
                .map(|(url, _)| url.as_str())
                .collect::<Vec<_>>(),
            vec!["https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122"]
        );
    }

    #[test]
    fn decline_gitea_without_a_comment_closes_then_posts_the_outcome() {
        let http = FakeHttp::new()
            .with_post(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/issues/122/comments",
                r#"{"id": 7, "user": {"login": "plusky"}, "body": "Declined.", "created_at": "2026-11-22T19:52:58Z"}"#,
            )
            .with_patch(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/issues/122",
                &issue_json(122, "closed", false, "scarabeusiv"),
            )
            .with_get_sequence(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                &[PR_JSON, &pr_json_with_state("closed", false)],
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/reviews?page=1&limit=50",
                REVIEWS_JSON,
            );
        let gitea = gitea_client(&http);
        let outcome = act_client(None, Some(&gitea))
            .decline(&gitea_ref(), None, &DryRun::new(false))
            .unwrap();
        assert_eq!(outcome.status, Some(PullRequestStatus::Closed));
        assert_eq!(outcome.reread_error, None);
        let posts = http.post_calls();
        assert_eq!(posts.len(), 1);
        assert_eq!(posts[0].1, r#"{"body":"Declined."}"#);
        assert_eq!(http.patch_calls().len(), 1);
    }

    #[test]
    fn decline_gitea_dry_run_posts_and_patches_nothing() {
        let http = FakeHttp::new()
            .with_post(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/issues/122/comments",
                r#"{"id": 7, "user": {"login": "plusky"}, "body": "Declined: Not now.", "created_at": "2026-11-22T19:52:58Z"}"#,
            )
            .with_patch(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/issues/122",
                &issue_json(122, "closed", false, "scarabeusiv"),
            );
        let gitea = gitea_client(&http);
        let dry = DryRun::new(true);
        let outcome = act_client(None, Some(&gitea))
            .decline(&gitea_ref(), Some("Not now."), &dry)
            .unwrap();
        assert!(outcome.status.is_none());
        assert!(outcome.reread_error.is_none());
        assert!(http.post_calls().is_empty());
        assert!(http.patch_calls().is_empty());
        assert_eq!(dry.plan().len(), 2);
        assert!(dry.plan()[0].contains("close pull request openSUSE/geectl#122"));
        assert!(dry.plan()[1].contains("comment on pull request openSUSE/geectl#122"));
    }

    #[test]
    fn decline_gitea_merged_pull_request_refuses_before_any_mutation() {
        // A merged pull request is already closed: declining it
        // would post a false `Declined.` outcome on a merge. The
        // state is read first, like `pr_merge` reads it, and the
        // decline refuses before the PATCH and the comment.
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                &pr_json_with_state("closed", true),
            )
            .with_patch(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/issues/122",
                &issue_json(122, "closed", true, "scarabeusiv"),
            )
            .with_post(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/issues/122/comments",
                r#"{"id": 7, "user": {"login": "plusky"}, "body": "Declined.", "created_at": "2026-11-22T19:52:58Z"}"#,
            );
        let gitea = gitea_client(&http);
        let err = act_client(None, Some(&gitea))
            .decline(&gitea_ref(), None, &DryRun::new(false))
            .expect_err("declining a merged pull request must refuse");
        assert_eq!(err.kind(), ErrorKind::AlreadyExists);
        assert!(err.to_string().contains("already merged"), "{err}");
        assert!(http.patch_calls().is_empty());
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn withdraw_gitea_closed_pull_request_refuses_before_any_mutation() {
        // A closed, unmerged pull request already carries its
        // outcome: withdrawing it would post a second, false
        // `Withdrawn.` outcome. The state is read first and the
        // withdrawal refuses before the PATCH and the comment.
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                &pr_json_with_state("closed", false),
            )
            .with_patch(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/issues/122",
                &issue_json(122, "closed", false, "scarabeusiv"),
            )
            .with_post(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/issues/122/comments",
                r#"{"id": 7, "user": {"login": "plusky"}, "body": "Withdrawn.", "created_at": "2026-11-22T19:52:58Z"}"#,
            );
        let gitea = gitea_client(&http);
        let err = act_client(None, Some(&gitea))
            .withdraw(&gitea_ref(), None, &DryRun::new(false))
            .expect_err("withdrawing a closed pull request must refuse");
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.to_string().contains("already closed"), "{err}");
        assert!(http.patch_calls().is_empty());
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn withdraw_obs_revokes_and_re_reads_withdrawn() {
        let http = FakeHttp::new()
            .with_post(
                "https://api.opensuse.org/request/1398977?cmd=changestate&newstate=revoked",
                "<status code=\"ok\" />",
            )
            .with_get(
                "https://api.opensuse.org/request/1398977?withhistory=1",
                &request_xml_with_state("revoked"),
            );
        let obs = obs_client(&http);
        let outcome = act_client(Some(&obs), None)
            .withdraw(&obs_ref(), Some("Withdrawing."), &DryRun::new(false))
            .unwrap();
        assert_eq!(outcome.status, Some(PullRequestStatus::Withdrawn));
        assert_eq!(outcome.reread_error, None);
        assert_eq!(http.post_calls()[0].1, "Withdrawing.");
        assert_eq!(
            http.get_calls()
                .iter()
                .map(|(url, _)| url.as_str())
                .collect::<Vec<_>>(),
            vec!["https://api.opensuse.org/request/1398977?withhistory=1"]
        );
    }

    #[test]
    fn withdraw_gitea_closes_then_posts_the_outcome_and_re_reads_closed() {
        let http = FakeHttp::new()
            .with_post(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/issues/122/comments",
                r#"{"id": 7, "user": {"login": "plusky"}, "body": "Withdrawn.", "created_at": "2026-11-22T19:52:58Z"}"#,
            )
            .with_patch(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/issues/122",
                &issue_json(122, "closed", false, "scarabeusiv"),
            )
            .with_get_sequence(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                &[PR_JSON, &pr_json_with_state("closed", false)],
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/reviews?page=1&limit=50",
                REVIEWS_JSON,
            );
        let gitea = gitea_client(&http);
        let outcome = act_client(None, Some(&gitea))
            .withdraw(&gitea_ref(), None, &DryRun::new(false))
            .unwrap();
        assert_eq!(outcome.status, Some(PullRequestStatus::Closed));
        assert_eq!(outcome.reread_error, None);
        let posts = http.post_calls();
        assert_eq!(posts.len(), 1);
        assert_eq!(posts[0].1, r#"{"body":"Withdrawn."}"#);
        assert_eq!(http.patch_calls().len(), 1);
        assert_eq!(
            http.get_calls()
                .iter()
                .map(|(url, _)| url.as_str())
                .collect::<Vec<_>>(),
            vec![
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/reviews?page=1&limit=50",
            ]
        );
    }

    #[test]
    fn reopen_obs_changes_state_to_new_and_re_reads_open() {
        let http = FakeHttp::new()
            .with_post(
                "https://api.opensuse.org/request/1398977?cmd=changestate&newstate=new",
                "<status code=\"ok\" />",
            )
            .with_get(
                "https://api.opensuse.org/request/1398977?withhistory=1",
                &request_xml_with_state("new"),
            );
        let obs = obs_client(&http);
        let outcome = act_client(Some(&obs), None)
            .reopen(&obs_ref(), &DryRun::new(false))
            .unwrap();
        assert_eq!(outcome.status, Some(PullRequestStatus::Open));
        assert_eq!(outcome.reread_error, None);
        assert_eq!(http.post_calls()[0].1, "");
        assert_eq!(
            http.get_calls()
                .iter()
                .map(|(url, _)| url.as_str())
                .collect::<Vec<_>>(),
            vec!["https://api.opensuse.org/request/1398977?withhistory=1"]
        );
    }

    #[test]
    fn reopen_gitea_patches_open_and_re_reads_open() {
        let http = FakeHttp::new()
            .with_patch(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/issues/122",
                &issue_json(122, "open", false, "scarabeusiv"),
            )
            .with_get_sequence(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                &[&pr_json_with_state("closed", false), PR_JSON],
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/reviews?page=1&limit=50",
                REVIEWS_JSON,
            );
        let gitea = gitea_client(&http);
        let outcome = act_client(None, Some(&gitea))
            .reopen(&gitea_ref(), &DryRun::new(false))
            .unwrap();
        assert_eq!(outcome.status, Some(PullRequestStatus::Open));
        assert_eq!(outcome.reread_error, None);
        let patches = http.patch_calls();
        assert_eq!(patches.len(), 1);
        assert_eq!(patches[0].1, r#"{"state":"open"}"#);
        assert_eq!(
            http.get_calls()
                .iter()
                .map(|(url, _)| url.as_str())
                .collect::<Vec<_>>(),
            vec![
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/reviews?page=1&limit=50",
            ]
        );
    }

    #[test]
    fn reopen_gitea_merged_pull_request_refuses_before_any_mutation() {
        // A merged pull request cannot reopen: the state is
        // read first, like `close_gitea` reads it, and the
        // reopen refuses before the PATCH instead of leaving
        // the outcome to whatever the server does with
        // `state: open` on a merged issue.
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                &pr_json_with_state("closed", true),
            )
            .with_patch(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/issues/122",
                &issue_json(122, "open", true, "scarabeusiv"),
            );
        let gitea = gitea_client(&http);
        let err = act_client(None, Some(&gitea))
            .reopen(&gitea_ref(), &DryRun::new(false))
            .expect_err("reopening a merged pull request must refuse");
        assert_eq!(err.kind(), ErrorKind::AlreadyExists);
        assert!(err.to_string().contains("already merged"), "{err}");
        assert!(http.patch_calls().is_empty());
    }

    #[test]
    fn reopen_gitea_open_pull_request_refuses_before_any_mutation() {
        // An already-open pull request PATCHes `state: open`
        // as a no-op and would report a reopen that did not
        // happen: the state is read first and the reopen
        // refuses before the PATCH.
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                PR_JSON,
            )
            .with_patch(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/issues/122",
                &issue_json(122, "open", false, "scarabeusiv"),
            );
        let gitea = gitea_client(&http);
        let err = act_client(None, Some(&gitea))
            .reopen(&gitea_ref(), &DryRun::new(false))
            .expect_err("reopening an open pull request must refuse");
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.to_string().contains("already open"), "{err}");
        assert!(http.patch_calls().is_empty());
    }

    #[test]
    fn reopen_gitea_dry_run_reads_and_patches_nothing() {
        // Dry-run reads nothing, like `close_gitea`: the plan
        // is the reopen, unverified.
        let http = FakeHttp::new().with_patch(
            "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/issues/122",
            &issue_json(122, "open", false, "scarabeusiv"),
        );
        let gitea = gitea_client(&http);
        let dry = DryRun::new(true);
        let outcome = act_client(None, Some(&gitea))
            .reopen(&gitea_ref(), &dry)
            .unwrap();
        assert!(outcome.status.is_none());
        assert!(outcome.reread_error.is_none());
        assert!(http.get_calls().is_empty());
        assert!(http.patch_calls().is_empty());
        assert_eq!(dry.plan().len(), 1);
        assert!(dry.plan()[0].contains("reopen pull request openSUSE/geectl#122"));
    }

    #[test]
    fn decline_gitea_comment_failure_after_close_names_the_landed_close() {
        // The close runs first and lands, then the outcome
        // comment fails: the decline fails with an error naming
        // the landed close, so the caller knows the pull request
        // is closed and the comment is the only thing missing.
        let http = FakeHttp::new()
            .with_post_error(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/issues/122/comments",
                ErrorKind::ServerError,
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                PR_JSON,
            )
            .with_patch(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/issues/122",
                &issue_json(122, "closed", false, "scarabeusiv"),
            );
        let gitea = gitea_client(&http);
        let err = act_client(None, Some(&gitea))
            .decline(&gitea_ref(), Some("Not now."), &DryRun::new(false))
            .expect_err("a failing outcome comment after the close must fail the decline");
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.to_string().contains(
                "closed pull request openSUSE/geectl#122, but posting the outcome comment failed"
            ),
            "{err}"
        );
        assert_eq!(http.patch_calls().len(), 1);
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn decline_gitea_close_failure_posts_nothing() {
        // The close runs first and fails, so no outcome comment
        // is posted: a failed close leaves no false outcome on
        // the open pull request.
        let http = FakeHttp::new()
            .with_post(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/issues/122/comments",
                r#"{"id": 7, "user": {"login": "plusky"}, "body": "Declined: Not now.", "created_at": "2026-11-22T19:52:58Z"}"#,
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                PR_JSON,
            )
            .with_patch_error(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/issues/122",
                ErrorKind::ServerError,
            );
        let gitea = gitea_client(&http);
        let err = act_client(None, Some(&gitea))
            .decline(&gitea_ref(), Some("Not now."), &DryRun::new(false))
            .expect_err("a failing close must fail the decline");
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(http.post_calls().is_empty());
        assert_eq!(http.patch_calls().len(), 1);
    }

    #[test]
    fn merge_gitea_post_error_propagates() {
        let http = FakeHttp::new()
            .with_post_error(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/merge",
                ErrorKind::ServerError,
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                &pr_json_with_state("open", false),
            );
        let gitea = gitea_client(&http);
        let err = act_client(None, Some(&gitea))
            .merge(&gitea_ref(), None, None, false, &DryRun::new(false))
            .expect_err("a failing merge POST must fail the merge");
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert_eq!(
            http.get_calls()
                .iter()
                .map(|(url, _)| url.as_str())
                .collect::<Vec<_>>(),
            vec!["https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122"],
            "the pre-check read runs before the failing POST"
        );
    }

    fn sr_payload() -> SrPayload {
        SrPayload::new(
            "home:scarabeus_iv",
            "foo",
            "devel:languages:python",
            "foo",
            "Update foo to 2.0",
            "- Update to version 2.0.\n",
            &[],
        )
        .unwrap()
    }

    /// A created pull-request JSON body answering `pr_options`
    /// (`feature` into `main`, title `Add feature`).
    fn created_pr_json(number: u64) -> String {
        let sha = "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa";
        format!(
            r#"{{"number": {number}, "user": {{"login": "scarabeusiv"}}, "title": "Add feature", "body": "", "labels": [], "state": "open", "draft": false, "merged": false, "mergeable": true, "allow_maintainer_edit": false, "head": {{"label": "feature", "ref": "feature", "sha": "{sha}", "repo": {{"full_name": "openSUSE/geectl"}}}}, "base": {{"label": "main", "ref": "main", "sha": "{sha}", "repo": {{"full_name": "openSUSE/geectl"}}}}}}"#
        )
    }

    fn pr_options() -> PrCreateOptions {
        PrCreateOptions::new("feature", "main", "Add feature").unwrap()
    }

    /// The open-submission warnings search URL for a package: the
    /// same search the filing path runs, built from the search like
    /// the payload filing tests build theirs — never hardcoded.
    fn warnings_search_url(project: &str, package: &str) -> String {
        let search = open_submissions_search(project, package);
        crate::url::build_url(
            "https://api.opensuse.org",
            &["search", "request"],
            &[(
                "match",
                &search
                    .match_expr()
                    .expect("the open-submissions search builds a match expression"),
            )],
        )
    }

    /// A package meta document without a scmsync: an OBS-native
    /// package.
    fn package_meta_xml(project: &str, package: &str) -> String {
        format!("<package name=\"{package}\" project=\"{project}\"></package>")
    }

    /// A package meta document with a scmsync naming the repo.
    fn scmsync_package_meta_xml(project: &str, package: &str, scmsync: &str) -> String {
        format!(
            "<package name=\"{package}\" project=\"{project}\"><scmsync>{scmsync}</scmsync></package>"
        )
    }

    /// A project meta document with a scmsync naming the repo.
    fn scmsync_project_meta_xml(project: &str, scmsync: &str) -> String {
        format!("<project name=\"{project}\"><scmsync>{scmsync}</scmsync></project>")
    }

    /// The open pull-request list URL for a repo: the paged list
    /// the pre-create check and the open-submissions read use.
    fn open_prs_url(owner: &str, repo: &str) -> String {
        format!(
            "https://src.opensuse.org/api/v1/repos/{owner}/{repo}/pulls?state=open&page=1&limit=50"
        )
    }

    /// The token-owner read: the login the check and the
    /// open-submissions read judge ownership against.
    fn whoami_json(login: &str) -> String {
        format!("{{\"login\":\"{login}\"}}")
    }

    /// One open pull request on a repo, as the list answers it:
    /// PR_JSON repointed at the repo, with the author and the base
    /// branch named.
    fn open_pr_json(owner: &str, repo: &str, number: u64, login: &str, base: &str) -> String {
        PR_JSON
            .replace("\"number\": 122", &format!("\"number\": {number}"))
            .replace(
                "\"login\": \"scarabeusiv\"",
                &format!("\"login\": \"{login}\""),
            )
            .replace(
                "\"full_name\": \"scarabeusiv/geectl\"",
                &format!("\"full_name\": \"{owner}/{repo}\""),
            )
            .replace(
                "\"full_name\": \"openSUSE/geectl\"",
                &format!("\"full_name\": \"{owner}/{repo}\""),
            )
            .replace(
                "\"label\": \"main\", \"ref\": \"main\"",
                &format!("\"label\": \"{base}\", \"ref\": \"{base}\""),
            )
    }

    #[test]
    fn submit_obs_dry_run_files_nothing() {
        let http = FakeHttp::new().with_get("https://api.opensuse.org/source/openSUSE:Factory/foo/_meta", "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:languages:python\" package=\"foo\"/></package>")
        .with_get(&warnings_search_url("devel:languages:python", "foo"), "<collection matches=\"1\"><request id=\"1398493\" creator=\"someone_else\"><action type=\"submit\"><source project=\"home:other\" package=\"foo\" /><target project=\"devel:languages:python\" package=\"foo\" /></action><state name=\"new\" who=\"alice\" when=\"2026-11-24T00:00:00Z\" /></request></collection>")
        .with_get_error(
            "https://api.opensuse.org/source/home:scarabeus_iv/foo",
            ErrorKind::NotFound,
        );
        let obs = obs_client(&http);
        let dry_run = DryRun::new(true);
        let (submitted, warnings, _) = act_client(Some(&obs), None)
            .with_validators(ValidatorRegistry::new())
            .submit(&SubmitTarget::Obs(sr_payload()), &[], &dry_run)
            .unwrap();
        assert!(submitted.is_none());
        assert_eq!(warnings.len(), 1);
        // The devel-target check read the Factory meta and the
        // filing warnings search read the open requests; nothing
        // was filed: no POST. The validator check reads the source
        // listing between the Factory meta and the warnings search;
        // the package is not canned, so the check records the skip.
        assert_eq!(
            http.get_calls(),
            vec![
                (
                    "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta".to_string(),
                    true
                ),
                (
                    "https://api.opensuse.org/source/home:scarabeus_iv/foo".to_string(),
                    true
                ),
                (warnings_search_url("devel:languages:python", "foo"), true),
            ]
        );
        assert!(http.post_calls().is_empty());
        assert!(
            dry_run
                .plan()
                .iter()
                .any(|line| line.contains("warning: request obs:1398493")),
            "{:?}",
            dry_run.plan()
        );
    }

    #[test]
    fn submit_obs_live_returns_the_handle_and_the_superseded() {
        let http = FakeHttp::new();
        let obs = obs_client(&http);
        let search_url = obs
            .search_url_for_target("home:scarabeus_iv", "foo", "devel:languages:python", "foo")
            .unwrap();
        let http = with_filing_spec_versions(
            FakeHttp::new(),
            "home:scarabeus_iv",
            "foo",
            "2.0",
            "devel:languages:python",
            "foo",
            "1.0",
        )
        .with_get("https://api.opensuse.org/source/openSUSE:Factory/foo/_meta", "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:languages:python\" package=\"foo\"/></package>")
        .with_get(
                &search_url,
                "<collection matches=\"1\"><request id=\"1398492\" creator=\"scarabeus_iv\"><action type=\"submit\"><source project=\"home:scarabeus_iv\" package=\"foo\" /><target project=\"devel:languages:python\" package=\"foo\" /></action><state name=\"new\" /></request></collection>",
            )
        .with_get(&warnings_search_url("devel:languages:python", "foo"), "<collection matches=\"1\"><request id=\"1398493\" creator=\"someone_else\"><action type=\"submit\"><source project=\"home:other\" package=\"foo\" /><target project=\"devel:languages:python\" package=\"foo\" /></action><state name=\"new\" who=\"alice\" when=\"2026-11-24T00:00:00Z\" /></request></collection>")
            .with_post(
                "https://api.opensuse.org/request?cmd=create&addrevision=1",
                "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
            )
            .with_post(
                "https://api.opensuse.org/request/1398492?cmd=changestate&newstate=superseded&superseded_by=1400001",
                "<status code=\"ok\" />",
            );
        let obs = obs_client(&http);
        let registry = ValidatorRegistry::new();
        let (submitted, _, warnings_skipped) = act_client(Some(&obs), None)
            .with_validators(registry)
            .submit(&SubmitTarget::Obs(sr_payload()), &[], &DryRun::new(false))
            .unwrap();
        let submitted = submitted.unwrap();
        assert_eq!(submitted.reference, PullRequestRef::Obs(1400001));
        assert_eq!(submitted.superseded, vec![PullRequestRef::Obs(1398492)]);
        assert_eq!(submitted.warnings.len(), 1);
        assert_eq!(
            submitted.warnings[0].reference,
            PullRequestRef::Obs(1398493)
        );
        assert_eq!(submitted.warnings[0].author, "someone_else");
        assert_eq!(submitted.warnings[0].ownership, SubmissionOwnership::Theirs);
        assert_eq!(
            submitted.warnings[0].direction,
            OpenSubmissionDirection::ToPackage
        );
        // No Gitea client was wired in: the Gitea part of the
        // warnings is unknown, and the outcome says so.
        assert_eq!(warnings_skipped.len(), 1);
        assert_eq!(
            warnings_skipped[0],
            "open-pull-request warnings unavailable: no Gitea client wired in"
        );
    }

    #[test]
    fn submit_obs_live_carries_the_validator_findings_on_the_handle() {
        // The source drops a copyright holder the target carries:
        // the filing proceeds — a warning — and the finding rides
        // the filed handle, so the live submit output can show it.
        let http = FakeHttp::new();
        let obs = obs_client(&http);
        let search_url = obs
            .search_url_for_target("home:scarabeus_iv", "foo", "devel:languages:python", "foo")
            .unwrap();
        let http = with_filing_spec_versions(
        FakeHttp::new(),
        "home:scarabeus_iv",
        "foo",
        "2.0",
        "devel:languages:python",
        "foo",
        "1.0",
    )
    .with_get(
        "https://api.opensuse.org/source/home:scarabeus_iv/foo/foo.spec",
        "# Copyright (c) 2024 SUSE LLC\nName: foo\nVersion: 2.0\n%changelog\n",
    )
    .with_get(
        "https://api.opensuse.org/source/devel:languages:python/foo/foo.spec",
        "# Copyright (c) 2016 Ioda-Net Sàrl … Bruno Friedmann\n# Copyright (c) 2024 SUSE LLC\nName: foo\nVersion: 1.0\n%changelog\n",
    )
    .with_get("https://api.opensuse.org/source/openSUSE:Factory/foo/_meta", "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:languages:python\" package=\"foo\"/></package>")
    .with_get(
            &search_url,
            "<collection matches=\"1\"><request id=\"1398492\" creator=\"scarabeus_iv\"><action type=\"submit\"><source project=\"home:scarabeus_iv\" package=\"foo\" /><target project=\"devel:languages:python\" package=\"foo\" /></action><state name=\"new\" /></request></collection>",
        )
    .with_get(&warnings_search_url("devel:languages:python", "foo"), "<collection matches=\"1\"><request id=\"1398493\" creator=\"someone_else\"><action type=\"submit\"><source project=\"home:other\" package=\"foo\" /><target project=\"devel:languages:python\" package=\"foo\" /></action><state name=\"new\" who=\"alice\" when=\"2026-11-24T00:00:00Z\" /></request></collection>")
        .with_post(
            "https://api.opensuse.org/request?cmd=create&addrevision=1",
            "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
        )
        .with_post(
            "https://api.opensuse.org/request/1398492?cmd=changestate&newstate=superseded&superseded_by=1400001",
            "<status code=\"ok\" />",
        );
        let obs = obs_client(&http);
        let registry = ValidatorRegistry::new();
        let (submitted, _, _) = act_client(Some(&obs), None)
            .with_validators(registry)
            .submit(&SubmitTarget::Obs(sr_payload()), &[], &DryRun::new(false))
            .unwrap();
        let submitted = submitted.unwrap();
        assert_eq!(submitted.reference, PullRequestRef::Obs(1400001));
        assert_eq!(submitted.validator_findings.len(), 1);
        assert_eq!(
            submitted.validator_findings[0].rule,
            "copyright-holder-removed"
        );
        assert_eq!(submitted.validator_findings[0].severity.as_str(), "warning");
        assert!(
            submitted.validator_findings[0].message.contains("Ioda-Net"),
            "finding names the dropped holder: {}",
            submitted.validator_findings[0].message
        );
        // The registry could not run the upstream-release
        // and entry-author rules in this canned setup, and an
        // intermediate hop names no name-target identity: the
        // skips ride the handle beside the findings.
        assert_eq!(
            submitted.validator_skipped,
            vec![
                "skipped: upstream-releases: no upstream release list supplied".to_string(),
                "skipped: entry-author-matches-submitter: no submitter identity resolved — the entry author was not compared".to_string(),
                "skipped: name-target: no filing package names the Name/spec match rule".to_string(),
            ]
        );
    }
    #[test]
    fn submit_gitea_live_returns_the_handle() {
        let http = FakeHttp::new().with_post(
            "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls",
            &created_pr_json(122),
        );
        let gitea = gitea_client(&http);
        let (submitted, _, _) = act_client(None, Some(&gitea))
            .submit(
                &SubmitTarget::Gitea {
                    owner: "openSUSE".to_string(),
                    repo: "geectl".to_string(),
                    options: pr_options(),
                },
                &[],
                &DryRun::new(false),
            )
            .unwrap();
        let submitted = submitted.unwrap();
        assert_eq!(
            submitted.reference,
            PullRequestRef::Gitea {
                owner: "openSUSE".to_string(),
                repo: "geectl".to_string(),
                number: 122,
            }
        );
        assert!(submitted.superseded.is_empty());
        assert_eq!(
            http.post_calls()[0].1,
            r#"{"head":"feature","base":"main","title":"Add feature","draft":false}"#
        );
    }

    #[test]
    fn submit_gitea_dry_run_files_nothing() {
        let http = FakeHttp::new().with_post(
            "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls",
            PR_JSON,
        );
        let gitea = gitea_client(&http);
        let (submitted, warnings, _) = act_client(None, Some(&gitea))
            .submit(
                &SubmitTarget::Gitea {
                    owner: "openSUSE".to_string(),
                    repo: "geectl".to_string(),
                    options: pr_options(),
                },
                &[],
                &DryRun::new(true),
            )
            .unwrap();
        assert!(submitted.is_none());
        assert!(warnings.is_empty());
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn check_open_pull_requests_refuses_the_callers_own_open_pr_for_the_base() {
        let http = FakeHttp::new()
            .with_get(
                &open_prs_url("openSUSE", "geectl"),
                &format!(
                    "[{}]",
                    open_pr_json("openSUSE", "geectl", 45, "scarabeusiv", "main")
                ),
            )
            .with_get(
                "https://src.opensuse.org/api/v1/user",
                &whoami_json("scarabeusiv"),
            );
        let gitea = gitea_client(&http);
        let err = check_open_pull_requests(&gitea, "openSUSE", "geectl", "main", false)
            .expect_err("an open pull request by the caller for the base must refuse");
        assert_eq!(err.kind(), ErrorKind::AlreadyExists);
        assert!(err.to_string().contains("openSUSE/geectl#45"), "{err}");
        assert!(err.to_string().contains("--allow-parallel-open"), "{err}");
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn check_open_pull_requests_names_another_authors_open_pr_as_a_warning() {
        let http = FakeHttp::new()
            .with_get(
                &open_prs_url("openSUSE", "geectl"),
                &format!(
                    "[{}]",
                    open_pr_json("openSUSE", "geectl", 46, "someone_else", "main")
                ),
            )
            .with_get(
                "https://src.opensuse.org/api/v1/user",
                &whoami_json("scarabeusiv"),
            );
        let gitea = gitea_client(&http);
        let warnings =
            check_open_pull_requests(&gitea, "openSUSE", "geectl", "main", false).unwrap();
        assert_eq!(warnings.len(), 1);
        assert_eq!(
            warnings[0].reference,
            PullRequestRef::Gitea {
                owner: "openSUSE".to_string(),
                repo: "geectl".to_string(),
                number: 46,
            }
        );
        assert_eq!(warnings[0].author, "someone_else");
        assert_eq!(warnings[0].ownership, SubmissionOwnership::Theirs);
        assert_eq!(warnings[0].direction, OpenSubmissionDirection::ToPackage);
    }

    #[test]
    fn check_open_pull_requests_ignores_a_pr_for_another_base() {
        let http = FakeHttp::new()
            .with_get(
                &open_prs_url("openSUSE", "geectl"),
                &format!(
                    "[{}]",
                    open_pr_json("openSUSE", "geectl", 45, "scarabeusiv", "other")
                ),
            )
            .with_get(
                "https://src.opensuse.org/api/v1/user",
                &whoami_json("scarabeusiv"),
            );
        let gitea = gitea_client(&http);
        let warnings =
            check_open_pull_requests(&gitea, "openSUSE", "geectl", "main", false).unwrap();
        assert!(warnings.is_empty());
    }

    #[test]
    fn check_open_pull_requests_override_names_the_callers_own_pr_as_a_warning() {
        let http = FakeHttp::new()
            .with_get(
                &open_prs_url("openSUSE", "geectl"),
                &format!(
                    "[{}]",
                    open_pr_json("openSUSE", "geectl", 45, "scarabeusiv", "main")
                ),
            )
            .with_get(
                "https://src.opensuse.org/api/v1/user",
                &whoami_json("scarabeusiv"),
            );
        let gitea = gitea_client(&http);
        let warnings =
            check_open_pull_requests(&gitea, "openSUSE", "geectl", "main", true).unwrap();
        assert_eq!(warnings.len(), 1);
        assert_eq!(warnings[0].ownership, SubmissionOwnership::Mine);
    }

    #[test]
    fn check_open_pull_requests_fails_when_the_whoami_read_fails() {
        // The caller's identity comes from the whoami read: when it
        // fails, the check fails rather than naming every open pull
        // request's ownership unknown.
        let http = FakeHttp::new().with_get(
            &open_prs_url("openSUSE", "geectl"),
            &format!(
                "[{}]",
                open_pr_json("openSUSE", "geectl", 45, "scarabeusiv", "main")
            ),
        );
        let gitea = gitea_client(&http);
        check_open_pull_requests(&gitea, "openSUSE", "geectl", "main", false)
            .expect_err("a failing whoami read must fail the check");
    }

    #[test]
    fn open_submissions_answers_to_and_from_with_ownership() {
        let http = FakeHttp::new()
            .with_get(
                &warnings_search_url("devel:languages:python", "foo"),
                "<collection matches=\"2\"><request id=\"1398493\" creator=\"someone_else\"><action type=\"submit\"><source project=\"home:other\" package=\"foo\" /><target project=\"devel:languages:python\" package=\"foo\" /></action><state name=\"new\" who=\"alice\" when=\"2026-11-24T00:00:00Z\" /></request><request id=\"1398494\" creator=\"scarabeus_iv\"><action type=\"submit\"><source project=\"devel:languages:python\" package=\"foo\" /><target project=\"openSUSE:Factory\" package=\"foo\" /></action><state name=\"review\" who=\"alice\" when=\"2026-11-24T00:00:00Z\" /></request></collection>",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/_meta",
                &package_meta_xml("devel:languages:python", "foo"),
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/_meta",
                "<project name=\"devel:languages:python\"><title>Devel</title></project>",
            );
        let obs = obs_client(&http);
        let submissions = act_client(Some(&obs), None)
            .open_submissions("devel:languages:python", "foo")
            .unwrap();
        assert_eq!(submissions.to_package.len(), 1);
        assert_eq!(
            submissions.to_package[0].reference,
            PullRequestRef::Obs(1398493)
        );
        assert_eq!(
            submissions.to_package[0].ownership,
            SubmissionOwnership::Theirs
        );
        assert_eq!(submissions.from_package.len(), 1);
        assert_eq!(
            submissions.from_package[0].reference,
            PullRequestRef::Obs(1398494)
        );
        assert_eq!(
            submissions.from_package[0].ownership,
            SubmissionOwnership::Mine
        );
        // No scmsync: no Gitea read ran.
        assert!(
            !http
                .get_calls()
                .iter()
                .any(|(url, _)| url.contains("src.opensuse.org")),
            "{:?}",
            http.get_calls()
        );
    }

    #[test]
    fn open_submissions_fails_when_the_obs_search_fails() {
        let http = FakeHttp::new().with_get_error(
            &warnings_search_url("devel:languages:python", "foo"),
            ErrorKind::ServerError,
        );
        let obs = obs_client(&http);
        let err = act_client(Some(&obs), None)
            .open_submissions("devel:languages:python", "foo")
            .expect_err("an unreadable OBS search must fail the answer");
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn open_submissions_names_the_gitea_client_build_error() {
        // The package names a repo, but the Gitea client failed
        // to build: the read fails naming the build error, not
        // the generic missing-arm error.
        let http = FakeHttp::new()
            .with_get(
                &warnings_search_url("devel:languages:python", "foo"),
                "<collection matches=\"0\"></collection>",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/_meta",
                &scmsync_package_meta_xml(
                    "devel:languages:python",
                    "foo",
                    "https://src.opensuse.org/adamm/squid#factory",
                ),
            );
        let obs = obs_client(&http);
        let build_error = GeectlError::new(
            ErrorKind::ConfigError,
            "no Gitea token configured (GEECTL_GITEA_TOKEN or GEECTL_GITEA_TOKEN_FILE)",
        );
        let err = PullRequestClient::new(Some(&obs), None)
            .with_gitea_client_error(Some(build_error))
            .open_submissions("devel:languages:python", "foo")
            .expect_err("a repo-naming package without a Gitea client must fail");
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(
            err.to_string().contains("no Gitea token configured"),
            "{err}"
        );
    }

    #[test]
    fn open_submissions_reads_the_repo_prs_from_the_package_scmsync() {
        let scmsync = "https://src.opensuse.org/adamm/squid#factory";
        let http = FakeHttp::new()
            .with_get(
                &warnings_search_url("server:proxy", "squid"),
                "<collection matches=\"0\"></collection>",
            )
            .with_get(
                "https://api.opensuse.org/source/server:proxy/squid/_meta",
                &scmsync_package_meta_xml("server:proxy", "squid", scmsync),
            )
            .with_get(
                &open_prs_url("adamm", "squid"),
                &format!(
                    "[{}]",
                    open_pr_json("adamm", "squid", 4, "pluskalm", "factory")
                ),
            )
            .with_get(
                "https://src.opensuse.org/api/v1/user",
                &whoami_json("scarabeusiv"),
            );
        let obs = obs_client(&http);
        let gitea = gitea_client(&http);
        let submissions = act_client(Some(&obs), Some(&gitea))
            .open_submissions("server:proxy", "squid")
            .unwrap();
        assert_eq!(submissions.to_package.len(), 1);
        assert_eq!(
            submissions.to_package[0].reference,
            PullRequestRef::Gitea {
                owner: "adamm".to_string(),
                repo: "squid".to_string(),
                number: 4,
            }
        );
        assert_eq!(submissions.to_package[0].author, "pluskalm");
        assert_eq!(
            submissions.to_package[0].ownership,
            SubmissionOwnership::Theirs
        );
        assert!(submissions.from_package.is_empty());
    }

    #[test]
    fn open_submissions_falls_back_to_the_project_scmsync() {
        let scmsync = "https://src.opensuse.org/adamm/squid#factory";
        let http = FakeHttp::new()
            .with_get(
                &warnings_search_url("server:proxy", "squid"),
                "<collection matches=\"0\"></collection>",
            )
            .with_get(
                "https://api.opensuse.org/source/server:proxy/squid/_meta",
                &package_meta_xml("server:proxy", "squid"),
            )
            .with_get(
                "https://api.opensuse.org/source/server:proxy/_meta",
                &scmsync_project_meta_xml("server:proxy", scmsync),
            )
            .with_get(
                &open_prs_url("adamm", "squid"),
                &format!(
                    "[{}]",
                    open_pr_json("adamm", "squid", 4, "pluskalm", "factory")
                ),
            )
            .with_get(
                "https://src.opensuse.org/api/v1/user",
                &whoami_json("scarabeusiv"),
            );
        let obs = obs_client(&http);
        let gitea = gitea_client(&http);
        let submissions = act_client(Some(&obs), Some(&gitea))
            .open_submissions("server:proxy", "squid")
            .unwrap();
        assert_eq!(submissions.to_package.len(), 1);
        assert_eq!(
            submissions.to_package[0].reference,
            PullRequestRef::Gitea {
                owner: "adamm".to_string(),
                repo: "squid".to_string(),
                number: 4,
            }
        );
    }

    #[test]
    fn open_submissions_fails_when_the_gitea_read_fails() {
        let scmsync = "https://src.opensuse.org/adamm/squid#factory";
        let http = FakeHttp::new()
            .with_get(
                &warnings_search_url("server:proxy", "squid"),
                "<collection matches=\"0\"></collection>",
            )
            .with_get(
                "https://api.opensuse.org/source/server:proxy/squid/_meta",
                &scmsync_package_meta_xml("server:proxy", "squid", scmsync),
            )
            .with_get_error(&open_prs_url("adamm", "squid"), ErrorKind::ServerError);
        let obs = obs_client(&http);
        let gitea = gitea_client(&http);
        let err = act_client(Some(&obs), Some(&gitea))
            .open_submissions("server:proxy", "squid")
            .expect_err("an unreadable Gitea repo must fail the answer");
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn open_submissions_fails_when_the_repo_is_on_another_host() {
        let scmsync = "https://codeberg.org/someone/else#main";
        let http = FakeHttp::new()
            .with_get(
                &warnings_search_url("server:proxy", "squid"),
                "<collection matches=\"0\"></collection>",
            )
            .with_get(
                "https://api.opensuse.org/source/server:proxy/squid/_meta",
                &scmsync_package_meta_xml("server:proxy", "squid", scmsync),
            );
        let obs = obs_client(&http);
        let gitea = gitea_client(&http);
        let err = act_client(Some(&obs), Some(&gitea))
            .open_submissions("server:proxy", "squid")
            .expect_err("a repo on another host must fail the answer");
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.to_string().contains("codeberg.org"), "{err}");
    }

    #[test]
    fn open_obs_submissions_excludes_the_filing_hop() {
        let http = FakeHttp::new().with_get(
            &warnings_search_url("devel:languages:python", "foo"),
            "<collection matches=\"2\"><request id=\"1398492\" creator=\"scarabeus_iv\"><action type=\"submit\"><source project=\"home:scarabeus_iv\" package=\"foo\" /><target project=\"devel:languages:python\" package=\"foo\" /></action><state name=\"new\" who=\"alice\" when=\"2026-11-24T00:00:00Z\" /></request><request id=\"1398493\" creator=\"someone_else\"><action type=\"submit\"><source project=\"home:other\" package=\"foo\" /><target project=\"devel:languages:python\" package=\"foo\" /></action><state name=\"new\" who=\"alice\" when=\"2026-11-24T00:00:00Z\" /></request></collection>",
        );
        let obs = obs_client(&http);
        let submissions = open_obs_submissions(
            &obs,
            "devel:languages:python",
            "foo",
            Some(("home:scarabeus_iv", "foo", "devel:languages:python", "foo")),
            &[],
        )
        .unwrap();
        assert_eq!(submissions.to_package.len(), 1);
        assert_eq!(
            submissions.to_package[0].reference,
            PullRequestRef::Obs(1398493)
        );
        assert!(submissions.from_package.is_empty());
    }

    #[test]
    fn open_obs_submissions_warns_about_a_foreign_request_on_the_filing_hop() {
        // The hop exclusion drops only the caller's own requests:
        // a foreign open request on the same hop is warned, not
        // dropped and not superseded.
        let http = FakeHttp::new().with_get(
            &warnings_search_url("devel:languages:python", "foo"),
            r#"<collection matches="2"><request id="1398492" creator="scarabeus_iv"><action type="submit"><source project="home:scarabeus_iv" package="foo" /><target project="devel:languages:python" package="foo" /></action><state name="new" who="alice" when="2026-11-24T00:00:00Z" /></request><request id="1398495" creator="someone_else"><action type="submit"><source project="home:scarabeus_iv" package="foo" /><target project="devel:languages:python" package="foo" /></action><state name="new" who="alice" when="2026-11-24T00:00:00Z" /></request></collection>"#,
        );
        let obs = obs_client(&http);
        let submissions = open_obs_submissions(
            &obs,
            "devel:languages:python",
            "foo",
            Some(("home:scarabeus_iv", "foo", "devel:languages:python", "foo")),
            &[],
        )
        .unwrap();
        assert_eq!(submissions.to_package.len(), 1);
        assert_eq!(
            submissions.to_package[0].reference,
            PullRequestRef::Obs(1398495)
        );
        assert_eq!(
            submissions.to_package[0].ownership,
            SubmissionOwnership::Theirs
        );
        assert!(submissions.from_package.is_empty());
    }

    #[test]
    fn open_obs_submissions_excludes_the_given_ids() {
        // A refile never warns about the request it supersedes,
        // even when that request names a different source.
        let http = FakeHttp::new().with_get(
            &warnings_search_url("devel:languages:python", "foo"),
            r#"<collection matches="2"><request id="1398492" creator="scarabeus_iv"><action type="submit"><source project="home:other" package="foo" /><target project="devel:languages:python" package="foo" /></action><state name="new" who="alice" when="2026-11-24T00:00:00Z" /></request><request id="1398493" creator="someone_else"><action type="submit"><source project="home:other" package="foo" /><target project="devel:languages:python" package="foo" /></action><state name="new" who="alice" when="2026-11-24T00:00:00Z" /></request></collection>"#,
        );
        let obs = obs_client(&http);
        let submissions =
            open_obs_submissions(&obs, "devel:languages:python", "foo", None, &[1398492]).unwrap();
        assert_eq!(submissions.to_package.len(), 1);
        assert_eq!(
            submissions.to_package[0].reference,
            PullRequestRef::Obs(1398493)
        );
        assert!(submissions.from_package.is_empty());
    }

    #[test]
    fn open_obs_submissions_ignores_a_same_named_package_in_another_project() {
        // A request naming foo only in another project is not a
        // submission on this package, even when the server returns
        // it: the classification is per action, not per name.
        let http = FakeHttp::new().with_get(
            &warnings_search_url("devel:languages:python", "foo"),
            r#"<collection matches="2"><request id="1398492" creator="someone_else"><action type="submit"><source project="home:other" package="foo" /><target project="other:project" package="foo" /></action><state name="new" who="alice" when="2026-11-24T00:00:00Z" /></request><request id="1398493" creator="someone_else"><action type="submit"><source project="home:other" package="foo" /><target project="devel:languages:python" package="foo" /></action><state name="new" who="alice" when="2026-11-24T00:00:00Z" /></request></collection>"#,
        );
        let obs = obs_client(&http);
        let submissions =
            open_obs_submissions(&obs, "devel:languages:python", "foo", None, &[]).unwrap();
        assert_eq!(submissions.to_package.len(), 1);
        assert_eq!(
            submissions.to_package[0].reference,
            PullRequestRef::Obs(1398493)
        );
        assert!(submissions.from_package.is_empty());
    }

    #[test]
    fn url_authority_strips_encoded_userinfo() {
        // The authority names the host, never the userinfo — an
        // encoded separator strips the same way a literal one does,
        // so the mismatch error in `open_gitea_submissions` cannot
        // echo a credentialed base URL.
        assert_eq!(
            url_authority("https://user:s3cr3t-token%40src.opensuse.org:443/owner/repo"),
            "src.opensuse.org:443"
        );
        assert_eq!(
            url_authority("https://user@src.opensuse.org/owner/repo"),
            "src.opensuse.org"
        );
        assert_eq!(
            url_authority("https://src.opensuse.org:443/owner/repo"),
            "src.opensuse.org:443"
        );
    }

    #[test]
    fn open_gitea_submissions_matches_a_client_with_a_default_port() {
        // The scmsync host and the client host compare
        // port-insensitively: a client on :443 reads a repo whose
        // scmsync names the bare host.
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org:443/api/v1/repos/adamm/squid/pulls?state=open&page=1&limit=50",
            &format!(
                "[{}]",
                open_pr_json("adamm", "squid", 4, "pluskalm", "factory")
            ),
        );
        let gitea = GiteaClient::with_base(
            &http,
            "https://src.opensuse.org:443",
            Credentials::Bearer {
                token: "test-token".into(),
            },
        )
        .unwrap();
        let scmsync = parse_scmsync_url("https://src.opensuse.org/adamm/squid#factory").unwrap();
        let submissions = open_gitea_submissions(&gitea, &scmsync).unwrap();
        assert_eq!(submissions.len(), 1);
        assert_eq!(submissions[0].ownership, SubmissionOwnership::Unknown);
    }

    #[test]
    fn check_open_pull_requests_fails_closed_when_whoami_fails_with_a_token() {
        // A token whose owner cannot be read must not silently
        // disable the refusal: the check fails instead.
        let http = FakeHttp::new().with_get_error(
            "https://src.opensuse.org/api/v1/user",
            ErrorKind::ServerError,
        );
        let gitea = gitea_client(&http);
        let err = check_open_pull_requests(&gitea, "openSUSE", "geectl", "main", false)
            .expect_err("a whoami failure with a token must fail closed");
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn open_submission_describe_is_one_line() {
        let submission = OpenSubmission {
            reference: PullRequestRef::Obs(1398493),
            title: "a\nb\u{1b}[31m".to_string(),
            author: "x\ny".to_string(),
            ownership: SubmissionOwnership::Theirs,
            direction: OpenSubmissionDirection::ToPackage,
            source: PullRequestEndpoint {
                repository: "home:other/foo".to_string(),
                branch: None,
                commit: None,
            },
            target: PullRequestEndpoint {
                repository: "devel:languages:python/foo".to_string(),
                branch: None,
                commit: None,
            },
        };
        let line = submission.describe();
        assert!(!line.contains('\n'), "{line:?}");
        assert!(!line.contains('\u{1b}'), "{line:?}");
        assert!(line.contains("a b"), "{line}");
        assert!(line.contains("x y"), "{line}");
        assert!(line.contains("(theirs)"), "{line}");
    }

    #[test]
    fn check_open_pull_requests_flattens_a_hostile_title_in_the_refusal() {
        let http = FakeHttp::new()
            .with_get(
                &open_prs_url("openSUSE", "geectl"),
                &format!(
                    "[{}]",
                    open_pr_json("openSUSE", "geectl", 45, "scarabeusiv", "main")
                        .replace("change_review_state", "a\\nb\\u001b[31m")
                ),
            )
            .with_get(
                "https://src.opensuse.org/api/v1/user",
                &whoami_json("scarabeusiv"),
            );
        let gitea = gitea_client(&http);
        let err = check_open_pull_requests(&gitea, "openSUSE", "geectl", "main", false)
            .expect_err("an open pull request by the caller for the base must refuse");
        let text = err.to_string();
        assert!(!text.contains('\n'), "{text:?}");
        assert!(!text.contains('\u{1b}'), "{text:?}");
        assert!(text.contains("a b"), "{text}");
        assert!(text.contains("openSUSE/geectl#45"), "{text}");
    }

    #[test]
    fn submit_from_checkout_obs_refuses_allow_parallel_open() {
        let (_dir, wc) = obs_submit_checkout();
        let http = FakeHttp::new();
        let obs = obs_client(&http);
        let mut filing = obs_submit_filing();
        filing.allow_parallel_open = true;
        let err = act_client(Some(&obs), None)
            .submit_from_checkout(&wc, &filing, None, None, &DryRun::new(true))
            .expect_err("--allow-parallel-open is Gitea-only");
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.to_string().contains("--allow-parallel-open"), "{err}");
    }

    #[test]
    fn submit_obs_dry_run_notes_unavailable_gitea_warnings() {
        // The Gitea part of the warnings is best-effort: a pull
        // request list the client cannot read leaves the warnings
        // empty and the plan names the gap.
        let http = FakeHttp::new()
            .with_get("https://api.opensuse.org/source/openSUSE:Factory/foo/_meta", "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:languages:python\" package=\"foo\"/></package>")
            .with_get(&warnings_search_url("devel:languages:python", "foo"), "<collection matches=\"0\"></collection>")
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/_meta",
                &scmsync_package_meta_xml(
                    "devel:languages:python",
                    "foo",
                    "https://src.opensuse.org/adamm/squid#factory",
                ),
            )
            .with_get_error(&open_prs_url("adamm", "squid"), ErrorKind::ServerError)
            .with_get_error(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo",
                ErrorKind::NotFound,
            );
        let obs = obs_client(&http);
        let gitea = gitea_client(&http);
        let dry_run = DryRun::new(true);
        let (submitted, warnings, _) = act_client(Some(&obs), Some(&gitea))
            .with_validators(ValidatorRegistry::new())
            .submit(&SubmitTarget::Obs(sr_payload()), &[], &dry_run)
            .unwrap();
        assert!(submitted.is_none());
        assert!(warnings.is_empty());
        assert!(
            dry_run
                .plan()
                .iter()
                .any(|line| line.contains("open-pull-request warnings unavailable")),
            "{:?}",
            dry_run.plan()
        );
    }

    #[test]
    fn submit_obs_live_names_unavailable_gitea_warnings() {
        // Live too: a pull-request list the client cannot read
        // leaves the warnings empty, files the request, and the
        // outcome names the gap — `warnings: []` must never read
        // as "checked, none open".
        let http = FakeHttp::new();
        let obs = obs_client(&http);
        let search_url = obs
            .search_url_for_target("home:scarabeus_iv", "foo", "devel:languages:python", "foo")
            .unwrap();
        let http = with_filing_spec_versions(
            FakeHttp::new(),
            "home:scarabeus_iv",
            "foo",
            "2.0",
            "devel:languages:python",
            "foo",
            "1.0",
        )
        .with_get(&search_url, "<collection matches=\"0\"></collection>")
        .with_get(
            "https://api.opensuse.org/source/home:scarabeus_iv/foo/_meta",
            &package_meta_xml("home:scarabeus_iv", "foo"),
        )
        .with_get_error(
            "https://api.opensuse.org/source/home:scarabeus_iv/foo/_scmsync.obsinfo",
            ErrorKind::NotFound,
        )
        .with_get(
            "https://api.opensuse.org/source/devel:languages:python/foo/_meta",
            &scmsync_package_meta_xml(
                "devel:languages:python",
                "foo",
                "https://src.opensuse.org/adamm/squid#factory",
            ),
        )
        .with_get_error(&open_prs_url("adamm", "squid"), ErrorKind::ServerError)
        .with_post(
            "https://api.opensuse.org/request?cmd=create&addrevision=1",
            "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
        );
        let obs = obs_client(&http);
        let gitea = gitea_client(&http);
        let registry = ValidatorRegistry::new();
        let (submitted, warnings, warnings_skipped) = act_client(Some(&obs), Some(&gitea))
            .with_validators(registry)
            .submit(&SubmitTarget::Obs(sr_payload()), &[], &DryRun::new(false))
            .unwrap();
        assert!(submitted.is_some());
        assert!(warnings.is_empty());
        assert_eq!(warnings_skipped.len(), 1);
        assert!(
            warnings_skipped[0].contains("open-pull-request warnings unavailable"),
            "{warnings_skipped:?}"
        );
        assert!(
            warnings_skipped[0].contains("the Gitea read failed"),
            "{warnings_skipped:?}"
        );
    }

    #[test]
    fn submit_obs_live_names_an_unreadable_obs_warnings_search() {
        // A warnings search the filing cannot read leaves the
        // warnings empty, files the request, and the outcome names
        // the gap.
        let http = FakeHttp::new();
        let obs = obs_client(&http);
        let search_url = obs
            .search_url_for_target("home:scarabeus_iv", "foo", "devel:languages:python", "foo")
            .unwrap();
        let http = with_filing_spec_versions(
            FakeHttp::new(),
            "home:scarabeus_iv",
            "foo",
            "2.0",
            "devel:languages:python",
            "foo",
            "1.0",
        )
        .with_get(&search_url, "<collection matches=\"0\"></collection>")
        .with_get(
            "https://api.opensuse.org/source/home:scarabeus_iv/foo/_meta",
            &package_meta_xml("home:scarabeus_iv", "foo"),
        )
        .with_get_error(
            "https://api.opensuse.org/source/home:scarabeus_iv/foo/_scmsync.obsinfo",
            ErrorKind::NotFound,
        )
        .with_get_error(
            &warnings_search_url("devel:languages:python", "foo"),
            ErrorKind::ServerError,
        )
        .with_get(
            "https://api.opensuse.org/source/devel:languages:python/foo/_meta",
            &package_meta_xml("devel:languages:python", "foo"),
        )
        .with_get(
            "https://api.opensuse.org/source/devel:languages:python/_meta",
            "<project name=\"devel:languages:python\"><title>Devel</title></project>",
        )
        .with_post(
            "https://api.opensuse.org/request?cmd=create&addrevision=1",
            "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
        );
        let obs = obs_client(&http);
        let gitea = gitea_client(&http);
        let registry = ValidatorRegistry::new();
        let (submitted, warnings, warnings_skipped) = act_client(Some(&obs), Some(&gitea))
            .with_validators(registry)
            .submit(&SubmitTarget::Obs(sr_payload()), &[], &DryRun::new(false))
            .unwrap();
        assert!(submitted.is_some());
        assert!(warnings.is_empty());
        assert_eq!(warnings_skipped.len(), 1);
        assert!(
            warnings_skipped[0]
                .contains("open-submission warnings unavailable: the OBS search failed"),
            "{warnings_skipped:?}"
        );
    }

    #[test]
    fn submit_without_its_arm_fails_closed() {
        let http = FakeHttp::new();
        let obs = obs_client(&http);
        let err = act_client(Some(&obs), None)
            .submit(
                &SubmitTarget::Gitea {
                    owner: "openSUSE".to_string(),
                    repo: "geectl".to_string(),
                    options: pr_options(),
                },
                &[],
                &DryRun::new(false),
            )
            .expect_err("a Gitea submit without a Gitea arm must fail");
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        let gitea = gitea_client(&http);
        let err = act_client(None, Some(&gitea))
            .submit(&SubmitTarget::Obs(sr_payload()), &[], &DryRun::new(false))
            .expect_err("an OBS submit without an OBS arm must fail");
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
    }

    fn incident_payload() -> MaintenanceIncidentPayload {
        MaintenanceIncidentPayload::new(
            "home:alice:branches:OBS_Maintained:foo",
            &["foo"],
            "openSUSE:Maintenance",
            "Maintenance incident for foo",
        )
        .expect("test incident payload")
    }

    /// The dedup search URL the incident filing reads, built from
    /// the same match expression the client builds.
    fn incident_search_url() -> String {
        let match_expr = "(state/@name='new' or state/@name='review') and action/@type='maintenance_incident' and action[source/@package='foo' and target/@project='openSUSE:Maintenance']";
        crate::url::build_url(
            "https://api.opensuse.org",
            &["search", "request"],
            &[("match", match_expr)],
        )
    }

    #[test]
    fn submit_maintenance_obs_dry_run_files_nothing() {
        // The incident pre-create check runs on the dry-run path
        // too: the search runs first and finds nothing open.
        let http = FakeHttp::new().with_get(
            &incident_search_url(),
            "<collection matches=\"0\"></collection>",
        );
        let obs = obs_client(&http);
        let submitted = act_client(Some(&obs), None)
            .submit_maintenance(
                &MaintenanceTarget::Obs(incident_payload()),
                &DryRun::new(true),
            )
            .unwrap();
        assert!(submitted.is_none());
        assert_eq!(http.get_calls().len(), 1);
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn submit_maintenance_obs_live_returns_the_handle_and_the_superseded() {
        // An open incident from the authenticated user is superseded
        // with the new one, like the OBS incident filing: file
        // first, then supersede.
        let search_url = incident_search_url();
        let http = FakeHttp::new()
            .with_get(
                &search_url,
                "<collection matches=\"1\"><request id=\"1399001\" creator=\"scarabeus_iv\"><action type=\"maintenance_incident\"><source project=\"home:alice:branches:OBS_Maintained:foo\" package=\"foo\" /><target project=\"openSUSE:Maintenance\" /></action><state name=\"new\" /></request></collection>",
            )
            .with_post(
                "https://api.opensuse.org/request?cmd=create&addrevision=1",
                "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
            )
            .with_post(
                "https://api.opensuse.org/request/1399001?cmd=changestate&newstate=superseded&superseded_by=1400001",
                "<status code=\"ok\" />",
            );
        let obs = obs_client(&http);
        let submitted = act_client(Some(&obs), None)
            .submit_maintenance(
                &MaintenanceTarget::Obs(incident_payload()),
                &DryRun::new(false),
            )
            .unwrap()
            .unwrap();
        assert_eq!(submitted.reference, PullRequestRef::Obs(1400001));
        assert_eq!(submitted.superseded, vec![PullRequestRef::Obs(1399001)]);
        assert!(submitted.provenance.is_none());
        assert!(submitted.freshness.is_none());
    }

    #[test]
    fn submit_maintenance_gitea_live_returns_the_handle() {
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/branches/main",
                &branch_json(
                    "main",
                    "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa",
                ),
            )
            .with_post(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls",
                &created_pr_json(122),
            );
        let gitea = gitea_client(&http);
        let submitted = act_client(None, Some(&gitea))
            .submit_maintenance(
                &MaintenanceTarget::Gitea {
                    owner: "openSUSE".to_string(),
                    repo: "geectl".to_string(),
                    options: pr_options(),
                },
                &DryRun::new(false),
            )
            .unwrap()
            .unwrap();
        assert_eq!(
            submitted.reference,
            PullRequestRef::Gitea {
                owner: "openSUSE".to_string(),
                repo: "geectl".to_string(),
                number: 122,
            }
        );
        assert!(submitted.superseded.is_empty());
        assert!(submitted.freshness.is_none());
        assert_eq!(
            submitted.provenance,
            Some(SubmittedProvenance {
                source_repo: "openSUSE/geectl".to_string(),
                source_branch: "feature".to_string(),
                base_repo: "openSUSE/geectl".to_string(),
                base_branch: "main".to_string(),
                instance: "https://src.opensuse.org".to_string(),
            })
        );
        assert_eq!(
            http.post_calls()[0].1,
            r#"{"head":"feature","base":"main","title":"Add feature","draft":false}"#
        );
    }

    #[test]
    fn submit_maintenance_gitea_dry_run_files_nothing() {
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/branches/main",
                &branch_json(
                    "main",
                    "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa",
                ),
            )
            .with_post(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls",
                PR_JSON,
            );
        let gitea = gitea_client(&http);
        let submitted = act_client(None, Some(&gitea))
            .submit_maintenance(
                &MaintenanceTarget::Gitea {
                    owner: "openSUSE".to_string(),
                    repo: "geectl".to_string(),
                    options: pr_options(),
                },
                &DryRun::new(true),
            )
            .unwrap();
        assert!(submitted.is_none());
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn submit_maintenance_gitea_live_refuses_an_unknown_base() {
        // The maintained-branch check: a `--base` the target repo
        // does not carry is refused before anything files.
        let http = FakeHttp::new()
            .with_get_error(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/branches/main",
                ErrorKind::NotFound,
            )
            .with_post(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls",
                PR_JSON,
            );
        let gitea = gitea_client(&http);
        let err = act_client(None, Some(&gitea))
            .submit_maintenance(
                &MaintenanceTarget::Gitea {
                    owner: "openSUSE".to_string(),
                    repo: "geectl".to_string(),
                    options: pr_options(),
                },
                &DryRun::new(false),
            )
            .expect_err("a maintenance submission to an unknown base must fail");
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.to_string()
                .contains("the base branch main does not exist on openSUSE/geectl"),
            "err: {err}"
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn submit_maintenance_gitea_dry_run_refuses_an_unknown_base() {
        // The check runs in dry-run too: a plan naming a base the
        // target does not carry is a plan for a filing that can
        // never land.
        let http = FakeHttp::new().with_get_error(
            "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/branches/main",
            ErrorKind::NotFound,
        );
        let gitea = gitea_client(&http);
        let err = act_client(None, Some(&gitea))
            .submit_maintenance(
                &MaintenanceTarget::Gitea {
                    owner: "openSUSE".to_string(),
                    repo: "geectl".to_string(),
                    options: pr_options(),
                },
                &DryRun::new(true),
            )
            .expect_err("a dry-run maintenance submission to an unknown base must fail");
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.to_string()
                .contains("the base branch main does not exist on openSUSE/geectl"),
            "err: {err}"
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn submit_maintenance_gitea_refuses_a_pool_factory_base() {
        let http = FakeHttp::new();
        let gitea = gitea_client(&http);
        let err = act_client(None, Some(&gitea))
            .submit_maintenance(
                &MaintenanceTarget::Gitea {
                    owner: "pool".to_string(),
                    repo: "foo".to_string(),
                    options: PrCreateOptions::new("someone:branch", "Factory", "Update foo")
                        .unwrap(),
                },
                &DryRun::new(true),
            )
            .expect_err("a maintenance submission to pool/factory must fail");
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.to_string()
                .contains("the factory branch does not take pull requests"),
            "err: {err}"
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn submit_maintenance_gitea_refuses_a_malformed_pin_before_any_read() {
        // A direct library caller can set a raw pin on the public
        // options: it validates before the base-branch lookup, so
        // a malformed SHA reports InvalidInput with no API call,
        // never masked by a base lookup failure.
        let http = FakeHttp::new();
        let gitea = gitea_client(&http);
        let mut options = pr_options();
        options.expected_head_sha = Some("not-a-sha".to_string());
        let err = act_client(None, Some(&gitea))
            .submit_maintenance(
                &MaintenanceTarget::Gitea {
                    owner: "openSUSE".to_string(),
                    repo: "geectl".to_string(),
                    options,
                },
                &DryRun::new(false),
            )
            .expect_err("a malformed pin must report the flag");
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.to_string().contains("expected head SHA"), "{err}");
        assert!(http.get_calls().is_empty(), "{:?}", http.get_calls());
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn submit_git_from_flags_files_from_a_renamed_fork_shadowed_by_a_non_fork() {
        // `scarabeus_iv/geectl` exists but is not a fork of the
        // target; the real fork is the renamed
        // `scarabeus_iv/renamed`. Verification resolves the fork
        // by its parent instead of refusing on the shadow.
        let shadow = flags_fork_json().replace(
            "\"full_name\": \"openSUSE/geectl\"",
            "\"full_name\": \"other/geectl\"",
        );
        assert!(shadow.contains("\"full_name\": \"other/geectl\""));
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/scarabeus_iv/geectl",
                &shadow,
            )
            .with_get(
                "https://src.opensuse.org/api/v1/users/scarabeus_iv/repos?page=1&limit=50",
                &format!("[{}]", flags_renamed_fork_json()),
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/scarabeus_iv/renamed/branches/main",
                &branch_json(
                    "main",
                    "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa",
                ),
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/branches/main",
                &branch_json(
                    "main",
                    "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa",
                ),
            )
            .with_get(&open_prs_url("openSUSE", "geectl"), "[]")
            .with_get(
                "https://src.opensuse.org/api/v1/user",
                &whoami_json("scarabeusiv"),
            );
        let gitea = gitea_client(&http);
        let outcome = act_client(None, Some(&gitea))
            .submit_git_from_flags(&flags_submit_filing(), &DryRun::new(true))
            .unwrap();
        assert_eq!(outcome.submitted, None);
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn submit_git_from_flags_refuses_a_head_from_the_target_itself() {
        // The head owner is the target owner: the derived repo
        // is the target itself, refused fork-first — a same-owner
        // renamed fork of the target never resolves in its place,
        // so no repo list is read.
        let standalone = flags_fork_json()
            .replace(
                "\"owner\": {\"login\": \"scarabeus_iv\"}",
                "\"owner\": {\"login\": \"openSUSE\"}",
            )
            .replace("scarabeus_iv/geectl", "openSUSE/geectl")
            .replace(
                "\"parent\": {\"owner\": {\"login\": \"openSUSE\"}, \"name\": \"geectl\", \"full_name\": \"openSUSE/geectl\"}",
                "\"parent\": null",
            );
        assert!(standalone.contains("\"parent\": null"));
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/repos/openSUSE/geectl",
            &standalone,
        );
        let gitea = gitea_client(&http);
        let mut filing = flags_submit_filing();
        filing.head = Some("openSUSE:main".to_string());
        let err = act_client(None, Some(&gitea))
            .submit_git_from_flags(&filing, &DryRun::new(true))
            .expect_err("a head from the target itself must fail closed");
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.to_string().contains("not a fork"), "{err}");
        assert_eq!(http.get_calls().len(), 1, "{:?}", http.get_calls());
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn submit_maintenance_without_its_arm_fails_closed() {
        let http = FakeHttp::new();
        let obs = obs_client(&http);
        let err = act_client(Some(&obs), None)
            .submit_maintenance(
                &MaintenanceTarget::Gitea {
                    owner: "openSUSE".to_string(),
                    repo: "geectl".to_string(),
                    options: pr_options(),
                },
                &DryRun::new(false),
            )
            .expect_err("a Gitea maintenance submission without a Gitea arm must fail");
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        let gitea = gitea_client(&http);
        let err = act_client(None, Some(&gitea))
            .submit_maintenance(
                &MaintenanceTarget::Obs(incident_payload()),
                &DryRun::new(false),
            )
            .expect_err("an OBS maintenance submission without an OBS arm must fail");
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
    }

    #[test]
    fn scmsync_branch_matches_fragment_pin_and_tracking_branch() {
        // A fragment that pins a commit still tracks the branch the
        // `trackingbranch` names; a fragment naming a branch
        // matches it — and only it; no branch at all tracks the
        // default branch only.
        let pinned = parse_scmsync_url(
            "http://127.0.0.1:9/pool/systemd?trackingbranch=factory#deadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
        )
        .expect("fixture scmsync parses");
        assert!(scmsync_branch_matches(&pinned, "factory", "factory"));
        assert!(!scmsync_branch_matches(&pinned, "main", "factory"));
        // A pin with no tracking branch — the `_scmsync.obsinfo`
        // shape, which carries no tracking-branch field — tracks
        // the repo's default branch, like a URL with no fragment.
        let pinned_bare = parse_scmsync_url(
            "http://127.0.0.1:9/xmpp/libstrophe#345ba614c05cdf125665cd2733c7ba3873b9a9a9d9f46efdad002e3844e3bbf2",
        )
        .expect("fixture scmsync parses");
        assert!(scmsync_branch_matches(&pinned_bare, "main", "main"));
        assert!(!scmsync_branch_matches(&pinned_bare, "factory", "main"));
        // An abbreviated pin tracks the branch the same way: the
        // fragment is a commit, not a branch name.
        let abbreviated =
            parse_scmsync_url("http://127.0.0.1:9/pool/systemd?trackingbranch=factory#e490820")
                .expect("fixture scmsync parses");
        assert!(scmsync_branch_matches(&abbreviated, "factory", "factory"));
        assert!(!scmsync_branch_matches(&abbreviated, "main", "factory"));
        let fragment_names_a_branch =
            parse_scmsync_url("http://127.0.0.1:9/pool/systemd?trackingbranch=factory#main")
                .expect("fixture scmsync parses");
        assert!(scmsync_branch_matches(
            &fragment_names_a_branch,
            "main",
            "factory"
        ));
        // The fragment wins: the tracking branch does not match
        // when the fragment names another branch.
        assert!(!scmsync_branch_matches(
            &fragment_names_a_branch,
            "factory",
            "factory"
        ));
        let branched = parse_scmsync_url("http://127.0.0.1:9/pool/systemd#factory")
            .expect("fixture scmsync parses");
        assert!(scmsync_branch_matches(&branched, "factory", "factory"));
        assert!(!scmsync_branch_matches(&branched, "main", "factory"));
        let bare =
            parse_scmsync_url("http://127.0.0.1:9/pool/systemd").expect("fixture scmsync parses");
        assert!(scmsync_branch_matches(&bare, "factory", "factory"));
        assert!(!scmsync_branch_matches(&bare, "main", "factory"));
    }

    #[test]
    fn resolve_forward_package_discovers_a_factory_package_by_name() {
        // The live libstrophe shape: `openSUSE:Factory/libstrophe`
        // carries no `<scmsync>` in meta, so the scmsync
        // search answers empty — the name arm finds it, and the
        // obsinfo fallback verifies repo and branch. The obsinfo
        // revision pins the synced commit, the live shape, so the
        // test covers the pinned forward path. The branch pair is
        // `factory`/`factory`, so only the pin arm matches: a
        // `revision: main` fixture would name the branch `main`
        // and fail to resolve.
        const SHA: &str = "345ba614c05cdf125665cd2733c7ba3873b9a9a9d9f46efdad002e3844e3bbf2";
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/search/package?match=contains%28scmsync%2C%27https%3A%2F%2Fsrc.opensuse.org%2Fxmpp%2Flibstrophe%27%29&limit=1000&offset=0",
                "<collection matches=\"0\"></collection>",
            )
            .with_get(
                "https://api.opensuse.org/search/package?match=contains%28%40name%2C%27libstrophe%27%29&limit=1000&offset=0",
                "<collection matches=\"1\"><package name=\"libstrophe\" project=\"openSUSE:Factory\"><title>libstrophe</title></package></collection>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/libstrophe/_meta",
                "<package name=\"libstrophe\" project=\"openSUSE:Factory\"></package>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/libstrophe/_scmsync.obsinfo",
                &format!(
                    "mtime: 1774534342\ncommit: {SHA}\nurl: https://src.opensuse.org/xmpp/libstrophe\nrevision: {SHA}\n"
                ),
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            resolve_forward_package(
                &client,
                "https://src.opensuse.org/xmpp/libstrophe",
                "xmpp",
                "libstrophe",
                "factory",
                "factory",
                None,
            )
            .unwrap(),
            Some(("openSUSE:Factory".to_string(), "libstrophe".to_string()))
        );
        // Both searches ran: the scmsync search alone would have
        // resolved nothing.
        assert!(
            http.get_calls()
                .iter()
                .any(|(url, _)| url.contains("match=contains%28scmsync")),
            "scmsync search ran: {:?}",
            http.get_calls()
        );
        assert!(
            http.get_calls()
                .iter()
                .any(|(url, _)| url.contains("match=contains%28%40name")),
            "name search ran: {:?}",
            http.get_calls()
        );
    }

    #[test]
    fn resolve_forward_package_refuses_the_same_repo_on_another_host() {
        // The name arm verifies owner/repo only, so a Factory
        // package synced from the same owner/repo on another
        // Gitea host would match it — the host must match the
        // PR's repo host too, or the forward would land against
        // the wrong project's package.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/search/package?match=contains%28scmsync%2C%27https%3A%2F%2Fsrc.opensuse.org%2Fxmpp%2Flibstrophe%27%29&limit=1000&offset=0",
                "<collection matches=\"0\"></collection>",
            )
            .with_get(
                "https://api.opensuse.org/search/package?match=contains%28%40name%2C%27libstrophe%27%29&limit=1000&offset=0",
                "<collection matches=\"1\"><package name=\"libstrophe\" project=\"openSUSE:Factory\"><title>libstrophe</title></package></collection>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/libstrophe/_meta",
                "<package name=\"libstrophe\" project=\"openSUSE:Factory\"></package>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/libstrophe/_scmsync.obsinfo",
                "mtime: 1774534342\ncommit: 345ba614c05cdf125665cd2733c7ba3873b9a9a9d9f46efdad002e3844e3bbf2\nurl: https://code.opensuse.org/xmpp/libstrophe\nrevision: main\n",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            resolve_forward_package(
                &client,
                "https://src.opensuse.org/xmpp/libstrophe",
                "xmpp",
                "libstrophe",
                "main",
                "main",
                None,
            )
            .unwrap(),
            None
        );
    }

    #[test]
    fn resolve_forward_package_matches_the_same_repo_host_case_insensitively() {
        // DNS names do not differ by case: an obsinfo URL whose
        // host differs only in case still names the PR's repo.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/search/package?match=contains%28scmsync%2C%27https%3A%2F%2Fsrc.opensuse.org%2Fxmpp%2Flibstrophe%27%29&limit=1000&offset=0",
                "<collection matches=\"0\"></collection>",
            )
            .with_get(
                "https://api.opensuse.org/search/package?match=contains%28%40name%2C%27libstrophe%27%29&limit=1000&offset=0",
                "<collection matches=\"1\"><package name=\"libstrophe\" project=\"openSUSE:Factory\"><title>libstrophe</title></package></collection>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/libstrophe/_meta",
                "<package name=\"libstrophe\" project=\"openSUSE:Factory\"></package>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/libstrophe/_scmsync.obsinfo",
                "mtime: 1774534342\ncommit: 345ba614c05cdf125665cd2733c7ba3873b9a9a9d9f46efdad002e3844e3bbf2\nurl: https://SRC.OPENSUSE.ORG/xmpp/libstrophe\nrevision: main\n",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            resolve_forward_package(
                &client,
                "https://src.opensuse.org/xmpp/libstrophe",
                "xmpp",
                "libstrophe",
                "main",
                "main",
                None,
            )
            .unwrap(),
            Some(("openSUSE:Factory".to_string(), "libstrophe".to_string()))
        );
    }

    #[test]
    fn resolve_forward_package_matches_owner_repo_case_insensitively() {
        // Gitea owner and repo names do not differ by case:
        // a package synced from the same repo spelled with
        // different case is the same package, like the host
        // comparison beside it.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/search/package?match=contains%28scmsync%2C%27https%3A%2F%2Fsrc.opensuse.org%2Fxmpp%2Flibstrophe%27%29&limit=1000&offset=0",
                "<collection matches=\"0\"></collection>",
            )
            .with_get(
                "https://api.opensuse.org/search/package?match=contains%28%40name%2C%27libstrophe%27%29&limit=1000&offset=0",
                "<collection matches=\"1\"><package name=\"libstrophe\" project=\"openSUSE:Factory\"><title>libstrophe</title></package></collection>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/libstrophe/_meta",
                "<package name=\"libstrophe\" project=\"openSUSE:Factory\"></package>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/libstrophe/_scmsync.obsinfo",
                "mtime: 1774534342\ncommit: 345ba614c05cdf125665cd2733c7ba3873b9a9a9d9f46efdad002e3844e3bbf2\nurl: https://src.opensuse.org/XMPP/LibStrophe\nrevision: main\n",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            resolve_forward_package(
                &client,
                "https://src.opensuse.org/xmpp/libstrophe",
                "xmpp",
                "libstrophe",
                "main",
                "main",
                None,
            )
            .unwrap(),
            Some(("openSUSE:Factory".to_string(), "libstrophe".to_string()))
        );
    }

    #[test]
    fn resolve_forward_package_discovers_when_both_arms_would_miss_on_case() {
        // The reverse spelling: the canonical repo is
        // `XMPP/LibStrophe`, the package is `libstrophe`,
        // and the stored scmsync spells the owner in lower
        // case. A case-sensitive scmsync arm misses on owner
        // case and a case-sensitive name arm misses on
        // repo-vs-package case, so discovery itself must
        // fold, not only the verification.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/search/package?match=contains%28scmsync%2C%27https%3A%2F%2Fsrc.opensuse.org%2Fxmpp%2Flibstrophe%27%29&limit=1000&offset=0",
                "<collection matches=\"1\"><package name=\"libstrophe\" project=\"network:messaging:xmpp\"><title>libstrophe</title></package></collection>",
            )
            .with_get(
                "https://api.opensuse.org/search/package?match=contains%28%40name%2C%27libstrophe%27%29&limit=1000&offset=0",
                "<collection matches=\"0\"></collection>",
            )
            .with_get(
                "https://api.opensuse.org/source/network:messaging:xmpp/libstrophe/_meta",
                "<package name=\"libstrophe\" project=\"network:messaging:xmpp\"><scmsync>https://src.opensuse.org/xmpp/libstrophe#main</scmsync></package>",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            resolve_forward_package(
                &client,
                "https://src.opensuse.org/XMPP/LibStrophe",
                "XMPP",
                "LibStrophe",
                "main",
                "main",
                None,
            )
            .unwrap(),
            Some((
                "network:messaging:xmpp".to_string(),
                "libstrophe".to_string()
            ))
        );
    }

    #[test]
    fn resolve_forward_package_skips_a_hit_with_an_unusable_obsinfo() {
        // A present-but-unusable obsinfo leaves the hit
        // unverifiable, so the loop skips it and resolves to the
        // healthy hit instead of aborting the forward.
        const SHA: &str = "345ba614c05cdf125665cd2733c7ba3873b9a9a9d9f46efdad002e3844e3bbf2";
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/search/package?match=contains%28scmsync%2C%27https%3A%2F%2Fsrc.opensuse.org%2Fxmpp%2Flibstrophe%27%29&limit=1000&offset=0",
                "<collection matches=\"0\"></collection>",
            )
            .with_get(
                "https://api.opensuse.org/search/package?match=contains%28%40name%2C%27libstrophe%27%29&limit=1000&offset=0",
                "<collection matches=\"2\"><package name=\"libstrophe\" project=\"home:alice\"><title>libstrophe</title></package><package name=\"libstrophe\" project=\"openSUSE:Factory\"><title>libstrophe</title></package></collection>",
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/libstrophe/_meta",
                "<package name=\"libstrophe\" project=\"home:alice\"></package>",
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/libstrophe/_scmsync.obsinfo",
                "mtime: 1774534342\ncommit: 345ba614c05cdf125665cd2733c7ba3873b9a9a9d9f46efdad002e3844e3bbf2\nurl: https://src.opensuse.org/xmpp/libstrophe\n",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/libstrophe/_meta",
                "<package name=\"libstrophe\" project=\"openSUSE:Factory\"></package>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/libstrophe/_scmsync.obsinfo",
                &format!(
                    "mtime: 1774534342\ncommit: {SHA}\nurl: https://src.opensuse.org/xmpp/libstrophe\nrevision: {SHA}\n"
                ),
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            resolve_forward_package(
                &client,
                "https://src.opensuse.org/xmpp/libstrophe",
                "xmpp",
                "libstrophe",
                "main",
                "main",
                None,
            )
            .unwrap(),
            Some(("openSUSE:Factory".to_string(), "libstrophe".to_string()))
        );
    }

    #[test]
    fn resolve_forward_package_skips_the_only_hit_with_an_unusable_obsinfo() {
        // The only hit is unverifiable, so the forward resolves
        // to nothing — it does not abort with a server error.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/search/package?match=contains%28scmsync%2C%27https%3A%2F%2Fsrc.opensuse.org%2Fxmpp%2Flibstrophe%27%29&limit=1000&offset=0",
                "<collection matches=\"0\"></collection>",
            )
            .with_get(
                "https://api.opensuse.org/search/package?match=contains%28%40name%2C%27libstrophe%27%29&limit=1000&offset=0",
                "<collection matches=\"1\"><package name=\"libstrophe\" project=\"home:alice\"><title>libstrophe</title></package></collection>",
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/libstrophe/_meta",
                "<package name=\"libstrophe\" project=\"home:alice\"></package>",
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/libstrophe/_scmsync.obsinfo",
                "mtime: 1774534342\ncommit: 345ba614c05cdf125665cd2733c7ba3873b9a9a9d9f46efdad002e3844e3bbf2\nurl: https://src.opensuse.org/xmpp/libstrophe\n",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            resolve_forward_package(
                &client,
                "https://src.opensuse.org/xmpp/libstrophe",
                "xmpp",
                "libstrophe",
                "main",
                "main",
                None,
            )
            .unwrap(),
            None
        );
    }

    #[test]
    fn resolve_forward_package_deduplicates_a_hit_found_by_both_searches() {
        // A devel package whose meta carries `<scmsync>` is found
        // by both arms: it is verified once and resolves, not
        // refused as ambiguous with itself.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/search/package?match=contains%28scmsync%2C%27https%3A%2F%2Fsrc.opensuse.org%2Fpool%2Fsystemd%27%29&limit=1000&offset=0",
                "<collection matches=\"1\"><package name=\"systemd\" project=\"devel:systemd\"><title>systemd</title></package></collection>",
            )
            .with_get(
                "https://api.opensuse.org/search/package?match=contains%28%40name%2C%27systemd%27%29&limit=1000&offset=0",
                "<collection matches=\"1\"><package name=\"systemd\" project=\"devel:systemd\"><title>systemd</title></package></collection>",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:systemd/systemd/_meta",
                "<package name=\"systemd\" project=\"devel:systemd\"><scmsync>https://src.opensuse.org/pool/systemd#factory</scmsync></package>",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            resolve_forward_package(
                &client,
                "https://src.opensuse.org/pool/systemd",
                "pool",
                "systemd",
                "factory",
                "factory",
                None,
            )
            .unwrap(),
            Some(("devel:systemd".to_string(), "systemd".to_string()))
        );
        // The meta was read once, not once per search arm.
        assert_eq!(
            http.get_calls()
                .iter()
                .filter(|(url, _)| url.ends_with("/_meta"))
                .count(),
            1,
            "meta reads: {:?}",
            http.get_calls()
        );
    }

    #[test]
    fn resolve_forward_package_finds_a_package_tracked_by_the_scmsync_base() {
        // Merge-forward path:
        // the package was created with --scmsync-base, so its meta
        // carries the container URL while the pull request's clone
        // URL names loopback — the loopback scmsync search cannot
        // see it. The alternate scmsync search, by the base form,
        // finds it, and the base host verifies it.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/search/package?match=contains%28scmsync%2C%27http%3A%2F%2F127.0.0.1%3A3001%2Fpool%2Fsystemd%27%29&limit=1000&offset=0",
                "<collection matches=\"0\"></collection>",
            )
            .with_get(
                "https://api.opensuse.org/search/package?match=contains%28scmsync%2C%27http%3A%2F%2Fgeectl-gitea-live%3A3000%2Fpool%2Fsystemd%27%29&limit=1000&offset=0",
                "<collection matches=\"1\"><package name=\"systemd\" project=\"devel:systemd\"><title>systemd</title></package></collection>",
            )
            .with_get(
                "https://api.opensuse.org/search/package?match=contains%28%40name%2C%27systemd%27%29&limit=1000&offset=0",
                "<collection matches=\"1\"><package name=\"systemd\" project=\"devel:systemd\"><title>systemd</title></package></collection>",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:systemd/systemd/_meta",
                "<package name=\"systemd\" project=\"devel:systemd\"><scmsync>http://geectl-gitea-live:3000/pool/systemd#factory</scmsync></package>",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            resolve_forward_package(
                &client,
                "http://127.0.0.1:3001/pool/systemd",
                "pool",
                "systemd",
                "factory",
                "factory",
                Some("http://geectl-gitea-live:3000"),
            )
            .unwrap(),
            Some(("devel:systemd".to_string(), "systemd".to_string()))
        );
        // The alternate scmsync search ran: the loopback form
        // alone would have resolved nothing.
        assert!(
            http.get_calls().iter().any(|(url, _)| url
                .contains("match=contains%28scmsync%2C%27http%3A%2F%2Fgeectl-gitea-live%3A3000")),
            "alternate scmsync search ran: {:?}",
            http.get_calls()
        );
    }

    #[test]
    fn resolve_forward_package_accepts_the_scmsync_base_host_from_the_name_arm() {
        // The Factory shape: the meta carries no `<scmsync>`, so
        // both scmsync searches answer empty — the name arm finds
        // the package, and the obsinfo fallback verifies it
        // against the base host, which names the same instance by
        // the name the backend fetches it under.
        const SHA: &str = "345ba614c05cdf125665cd2733c7ba3873b9a9a9d9f46efdad002e3844e3bbf2";
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/search/package?match=contains%28scmsync%2C%27http%3A%2F%2F127.0.0.1%3A3001%2Fxmpp%2Flibstrophe%27%29&limit=1000&offset=0",
                "<collection matches=\"0\"></collection>",
            )
            .with_get(
                "https://api.opensuse.org/search/package?match=contains%28scmsync%2C%27http%3A%2F%2Fgeectl-gitea-live%3A3000%2Fxmpp%2Flibstrophe%27%29&limit=1000&offset=0",
                "<collection matches=\"0\"></collection>",
            )
            .with_get(
                "https://api.opensuse.org/search/package?match=contains%28%40name%2C%27libstrophe%27%29&limit=1000&offset=0",
                "<collection matches=\"1\"><package name=\"libstrophe\" project=\"openSUSE:Factory\"><title>libstrophe</title></package></collection>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/libstrophe/_meta",
                "<package name=\"libstrophe\" project=\"openSUSE:Factory\"></package>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/libstrophe/_scmsync.obsinfo",
                &format!(
                    "mtime: 1774534342\ncommit: {SHA}\nurl: http://geectl-gitea-live:3000/xmpp/libstrophe\nrevision: main\n"
                ),
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            resolve_forward_package(
                &client,
                "http://127.0.0.1:3001/xmpp/libstrophe",
                "xmpp",
                "libstrophe",
                "main",
                "main",
                Some("http://geectl-gitea-live:3000"),
            )
            .unwrap(),
            Some(("openSUSE:Factory".to_string(), "libstrophe".to_string()))
        );
    }

    #[test]
    fn resolve_forward_package_without_the_base_still_refuses_the_container_host() {
        // The same Factory shape, with no base: the container host
        // is another host, not the repo URL's host, so the name
        // arm's hit is skipped and the forward resolves to
        // nothing — the base is what licenses the second host.
        const SHA: &str = "345ba614c05cdf125665cd2733c7ba3873b9a9a9d9f46efdad002e3844e3bbf2";
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/search/package?match=contains%28scmsync%2C%27http%3A%2F%2F127.0.0.1%3A3001%2Fxmpp%2Flibstrophe%27%29&limit=1000&offset=0",
                "<collection matches=\"0\"></collection>",
            )
            .with_get(
                "https://api.opensuse.org/search/package?match=contains%28%40name%2C%27libstrophe%27%29&limit=1000&offset=0",
                "<collection matches=\"1\"><package name=\"libstrophe\" project=\"openSUSE:Factory\"><title>libstrophe</title></package></collection>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/libstrophe/_meta",
                "<package name=\"libstrophe\" project=\"openSUSE:Factory\"></package>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/libstrophe/_scmsync.obsinfo",
                &format!(
                    "mtime: 1774534342\ncommit: {SHA}\nurl: http://geectl-gitea-live:3000/xmpp/libstrophe\nrevision: main\n"
                ),
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            resolve_forward_package(
                &client,
                "http://127.0.0.1:3001/xmpp/libstrophe",
                "xmpp",
                "libstrophe",
                "main",
                "main",
                None,
            )
            .unwrap(),
            None
        );
    }

    #[test]
    fn resolve_forward_package_refuses_a_non_bare_scmsync_base_before_any_read() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = resolve_forward_package(
            &client,
            "http://127.0.0.1:3001/pool/systemd",
            "pool",
            "systemd",
            "factory",
            "factory",
            Some("http://geectl-gitea-live:3000/extra"),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.to_string().contains("scmsync base URL"),
            "a non-bare base must be refused naming it; error: {err}"
        );
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn parse_gitea_full_name_requires_one_non_empty_pair() {
        assert_eq!(
            parse_gitea_full_name("pool/systemd", "gitea:pool/systemd#7").unwrap(),
            ("pool".to_string(), "systemd".to_string())
        );
        for malformed in [
            "pool",
            "pool/systemd/extra",
            "pool/",
            "/systemd",
            "",
            "pool//systemd",
        ] {
            let err = parse_gitea_full_name(malformed, "gitea:pool/systemd#7").unwrap_err();
            assert_eq!(err.kind(), ErrorKind::ServerError, "{malformed}: {err}");
        }
    }

    /// The request XML with the state and the id replaced: the
    /// re-read after a level act answers the state the act moved
    /// the request to, and the id matches the handle.
    fn request_xml_accepted() -> String {
        REQUEST_XML
            .replace("name=\"review\"", "name=\"accepted\"")
            .replace("id=\"123\"", "id=\"1398977\"")
    }

    /// REQUEST_XML naming the handle's id: a read of the
    /// handle answers its own document.
    fn request_xml_for_handle() -> String {
        REQUEST_XML.replace("id=\"123\"", "id=\"1398977\"")
    }

    /// A project meta with no branch marker: the cleanup skips the
    /// source, planning nothing.
    const PROJECT_META_XML: &str =
        r#"<project name="xyz"><title>t</title><description>plain</description></project>"#;

    /// A repo JSON, shaped like Gitea 1.24.7 answers.
    const REPO_JSON: &str = r#"{"owner": {"login": "openSUSE"}, "name": "geectl", "full_name": "openSUSE/geectl", "parent": null, "default_branch": "main", "private": false, "clone_url": "https://src.opensuse.org/openSUSE/geectl.git", "ssh_url": "gitea@src.opensuse.org:openSUSE/geectl.git", "permissions": {"admin": true, "push": true, "pull": true}}"#;

    fn merge_options() -> MergeOptions<'static> {
        MergeOptions {
            comment: Some("Merging."),
            method: None,
            force: false,
            forward: true,
            forward_message: None,
            allow_missing_factory_deps: &[],
            scmsync_base: None,
        }
    }

    #[test]
    fn merge_with_forward_obs_dry_run_plans_forward_and_cleanup() {
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/request/1398977?withhistory=1",
                &request_xml_for_handle(),
            )
            .with_get(
                "https://api.opensuse.org/source/xyz/_meta",
                PROJECT_META_XML,
            );
        let obs = obs_client(&http);
        let dry = DryRun::new(true);
        let outcome = act_client(Some(&obs), None)
            .with_validators(ValidatorRegistry::new())
            .merge_with_forward(&obs_ref(), &merge_options(), &dry)
            .unwrap();
        assert!(outcome.status.is_none());
        assert_eq!(
            outcome.forward,
            MergeForwardOutcome::Planned {
                preflight_skipped: false
            }
        );
        assert!(outcome.cleanup_plan.is_empty());
        match &outcome.cleanup {
            MergeCleanupOutcome::Obs(cleanup) => {
                assert_eq!(cleanup.id, 1398977);
                assert_eq!(cleanup.outcomes.len(), 1);
                assert_eq!(cleanup.outcomes[0].source_project, "xyz");
                assert_eq!(cleanup.outcomes[0].source_package, "abc");
                assert!(matches!(
                    &cleanup.outcomes[0].package,
                    CleanupStep::Skipped { reason }
                        if reason == crate::obs::request::NO_BRANCH_MARKER_REASON
                ));
            }
            other => panic!("expected the OBS cleanup, got {other:?}"),
        }
        assert!(http.post_calls().is_empty());
        assert_eq!(dry.plan().len(), 1);
        assert!(dry.plan()[0].contains("to accepted"));
    }

    #[test]
    fn merge_with_forward_obs_without_a_registry_fails_before_the_merge() {
        // A client without a validator registry must fail before
        // the merge lands: the merge is a mutating POST, and a
        // failure after it would leave a landed merge behind.
        let http = FakeHttp::new();
        let obs = obs_client(&http);
        let err = act_client(Some(&obs), None)
            .merge_with_forward(&obs_ref(), &merge_options(), &DryRun::new(false))
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("without a source-vs-base validator registry"),
            "unwired client fails on the registry: {err}"
        );
        assert!(http.post_calls().is_empty());
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn merge_with_forward_obs_dry_run_without_a_registry_plans_forward() {
        // A dry-run merges nothing and forwards nothing, so it
        // needs no registry — the same gate as the Gitea arm: an
        // unwired client plans the forward instead of failing on
        // the registry before the merge.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/request/1398977?withhistory=1",
                &request_xml_for_handle(),
            )
            .with_get(
                "https://api.opensuse.org/source/xyz/_meta",
                PROJECT_META_XML,
            );
        let obs = obs_client(&http);
        let dry = DryRun::new(true);
        let outcome = act_client(Some(&obs), None)
            .merge_with_forward(&obs_ref(), &merge_options(), &dry)
            .unwrap();
        assert!(outcome.status.is_none());
        assert_eq!(
            outcome.forward,
            MergeForwardOutcome::Planned {
                preflight_skipped: false
            }
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn merge_with_forward_obs_live_forwards_nothing_and_cleans_up() {
        let http = FakeHttp::new()
            .with_post(
                "https://api.opensuse.org/request/1398977?cmd=changestate&newstate=accepted",
                "<status code=\"ok\" />",
            )
            .with_get(
                "https://api.opensuse.org/request/1398977?withhistory=1",
                &request_xml_accepted(),
            )
            .with_get(
                "https://api.opensuse.org/source/xyz/_meta",
                PROJECT_META_XML,
            );
        let obs = obs_client(&http);
        let outcome = act_client(Some(&obs), None)
            .with_validators(ValidatorRegistry::new())
            .merge_with_forward(&obs_ref(), &merge_options(), &DryRun::new(false))
            .unwrap();
        assert_eq!(outcome.status, Some(PullRequestStatus::Merged));
        assert!(outcome.cleanup_plan.is_empty());
        match &outcome.forward {
            MergeForwardOutcome::Obs(forward) => {
                assert_eq!(forward.id, 1398977);
                assert_eq!(forward.actions.len(), 1);
                assert!(matches!(
                    &forward.actions[0],
                    ForwardActionResult::Skipped {
                        source,
                        reason,
                        no_recorded_devel: None,
                    } if source == "xyz/abc" && reason == "the action names no target project"
                ));
            }
            other => panic!("expected the OBS forward, got {other:?}"),
        }
        match &outcome.cleanup {
            MergeCleanupOutcome::Obs(cleanup) => {
                assert_eq!(cleanup.id, 1398977);
                assert_eq!(cleanup.outcomes.len(), 1);
                assert!(matches!(
                    &cleanup.outcomes[0].package,
                    CleanupStep::Skipped { reason }
                        if reason == crate::obs::request::NO_BRANCH_MARKER_REASON
                ));
            }
            other => panic!("expected the OBS cleanup, got {other:?}"),
        }
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn merge_with_forward_obs_reread_failure_still_forwards_and_cleans_up() {
        // The accept landed, but the status re-read fails: the
        // first GET of the request errors, and the cleanup's later
        // GET answers the canned accepted body. The merge still
        // succeeds — the re-read failure is folded into the
        // outcome, never the merge failing — and the forward and
        // the cleanup still run after it.
        let http = FakeHttp::new()
            .with_post(
                "https://api.opensuse.org/request/1398977?cmd=changestate&newstate=accepted",
                "<status code=\"ok\" />",
            )
            .with_get(
                "https://api.opensuse.org/request/1398977?withhistory=1",
                &request_xml_accepted(),
            )
            .with_get_error_sequence(
                "https://api.opensuse.org/request/1398977?withhistory=1",
                &[ErrorKind::NetworkError],
            )
            .with_get(
                "https://api.opensuse.org/source/xyz/_meta",
                PROJECT_META_XML,
            );
        let obs = obs_client(&http);
        let outcome = act_client(Some(&obs), None)
            .with_validators(ValidatorRegistry::new())
            .merge_with_forward(&obs_ref(), &merge_options(), &DryRun::new(false))
            .unwrap();
        assert!(outcome.status.is_none());
        assert!(outcome.reread_error.is_some());
        assert!(outcome.cleanup_plan.is_empty());
        match &outcome.forward {
            MergeForwardOutcome::Obs(forward) => {
                assert_eq!(forward.id, 1398977);
                assert_eq!(forward.actions.len(), 1);
            }
            other => panic!("expected the OBS forward, got {other:?}"),
        }
        match &outcome.cleanup {
            MergeCleanupOutcome::Obs(cleanup) => {
                assert_eq!(cleanup.id, 1398977);
                assert_eq!(cleanup.outcomes.len(), 1);
            }
            other => panic!("expected the OBS cleanup, got {other:?}"),
        }
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn merge_with_forward_obs_method_is_refused_before_any_call() {
        let http = FakeHttp::new();
        let obs = obs_client(&http);
        let options = MergeOptions {
            method: Some(GiteaMergeMethod::Squash),
            ..merge_options()
        };
        let err = act_client(Some(&obs), None)
            .merge_with_forward(&obs_ref(), &options, &DryRun::new(false))
            .expect_err("a merge method on an OBS ref must fail");
        assert_eq!(err.kind(), ErrorKind::UnsupportedFlagForBackend);
        assert!(err.to_string().contains("--method squash"));
        assert!(http.post_calls().is_empty());
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn merge_with_forward_obs_no_forward_is_refused_before_any_call() {
        let http = FakeHttp::new();
        let obs = obs_client(&http);
        let options = MergeOptions {
            forward: false,
            ..merge_options()
        };
        let err = act_client(Some(&obs), None)
            .merge_with_forward(&obs_ref(), &options, &DryRun::new(false))
            .expect_err("a --no-forward on an OBS ref must fail");
        assert_eq!(err.kind(), ErrorKind::UnsupportedFlagForBackend);
        assert!(err.to_string().contains("--no-forward"));
        assert!(http.post_calls().is_empty());
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn merge_with_forward_obs_scmsync_base_is_refused_before_any_call() {
        let http = FakeHttp::new();
        let obs = obs_client(&http);
        let options = MergeOptions {
            scmsync_base: Some("http://geectl-gitea-live:3000"),
            ..merge_options()
        };
        let err = act_client(Some(&obs), None)
            .merge_with_forward(&obs_ref(), &options, &DryRun::new(false))
            .expect_err("a --scmsync-base on an OBS ref must fail");
        assert_eq!(err.kind(), ErrorKind::UnsupportedFlagForBackend);
        assert!(err.to_string().contains("--scmsync-base"));
        assert!(http.post_calls().is_empty());
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn merge_with_forward_gitea_no_forward_skips_obs() {
        let http = FakeHttp::new()
            .with_post(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/merge",
                "",
            )
            .with_get_sequence(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                &[
                    &pr_json_with_state("open", false),
                    &pr_json_with_state("closed", true),
                ],
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/reviews?page=1&limit=50",
                REVIEWS_JSON,
            );
        let gitea = gitea_client(&http);
        let options = MergeOptions {
            comment: None,
            forward: false,
            ..merge_options()
        };
        let outcome = act_client(None, Some(&gitea))
            .merge_with_forward(&gitea_ref(), &options, &DryRun::new(false))
            .unwrap();
        assert_eq!(outcome.status, Some(PullRequestStatus::Merged));
        assert_eq!(outcome.forward, MergeForwardOutcome::NotRequested);
        assert!(matches!(
            &outcome.cleanup,
            MergeCleanupOutcome::NotRun { error } if error.contains("OBS credentials")
        ));
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn merge_with_forward_gitea_no_forward_refuses_a_history_override() {
        // The override records a decision only a forward
        // judges: with no forward the merge refuses before
        // anything is read or posted, in dry-run too.
        let http = FakeHttp::new();
        let gitea = gitea_client(&http);
        let registry =
            ValidatorRegistry::new().with_overrides(crate::validators::ValidationOverrides {
                history_rewrite_allowed: true,
                ..crate::validators::ValidationOverrides::default()
            });
        let options = MergeOptions {
            comment: None,
            forward: false,
            ..merge_options()
        };
        for dry_run in [DryRun::new(false), DryRun::new(true)] {
            let err = act_client(None, Some(&gitea))
                .with_validators(registry.clone())
                .merge_with_forward(&gitea_ref(), &options, &dry_run)
                .expect_err("a no-forward merge must refuse the override");
            assert_eq!(err.kind(), ErrorKind::UnsupportedFlagForBackend);
            assert!(err.to_string().contains("--allow-history-rewrite"), "{err}");
        }
        assert!(http.post_calls().is_empty());
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn merge_with_forward_gitea_forward_without_obs_fails_before_merge() {
        let http = FakeHttp::new();
        let gitea = gitea_client(&http);
        let err = act_client(None, Some(&gitea))
            .merge_with_forward(&gitea_ref(), &merge_options(), &DryRun::new(false))
            .expect_err("a Gitea merge with a forward and no OBS arm must fail");
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        assert!(
            err.to_string()
                .contains("cannot merge a Gitea pull request without OBS credentials")
        );
        assert!(http.post_calls().is_empty());
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn merge_with_forward_gitea_without_a_registry_fails_before_the_merge() {
        // A live forward runs after the merge, so a client without
        // a validator registry must fail before the merge lands —
        // even when no OBS package resolves and the forward would
        // skip: the preflight resolves the registry only when a
        // package resolves, so without the hoist the merge would
        // land and only the forward would fail. Both search arms
        // answer empty, so the preflight passes without touching
        // the registry and the hoist is what fails.
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                PR_JSON,
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl",
                REPO_JSON,
            )
            .with_get(
                "https://api.opensuse.org/search/package?match=contains%28scmsync%2C%27https%3A%2F%2Fsrc.opensuse.org%2Fopensuse%2Fgeectl%27%29&limit=1000&offset=0",
                "<collection matches=\"0\"></collection>",
            )
            .with_get(
                "https://api.opensuse.org/search/package?match=contains%28%40name%2C%27geectl%27%29&limit=1000&offset=0",
                "<collection matches=\"0\"></collection>",
            );
        let obs = obs_client(&http);
        let gitea = gitea_client(&http);
        let err = act_client(Some(&obs), Some(&gitea))
            .merge_with_forward(&gitea_ref(), &merge_options(), &DryRun::new(false))
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("without a source-vs-base validator registry"),
            "unwired client fails on the registry: {err}"
        );
        assert!(http.post_calls().is_empty());
        assert_eq!(http.get_calls().len(), 4);
    }

    #[test]
    fn merge_with_forward_gitea_dry_run_without_obs_credentials_fails_at_construction() {
        // No unauthenticated client exists: the construction
        // itself refuses with MissingCredentials before the merge
        // can plan unverified.
        let http = FakeHttp::new();
        let err = ObsClient::with_credentials(&http, Credentials::None)
            .err()
            .expect("a credential-less client must refuse");
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        assert!(http.get_calls().is_empty());
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn merge_with_forward_gitea_preflight_refuses_ambiguous_package() {
        // Two OBS packages sync the base repo and branch: the
        // preflight refuses before the merge lands, so the pull
        // request stays open and nothing is posted.
        use crate::url::build_url;
        let match_expr = "contains(scmsync,'https://src.opensuse.org/opensuse/geectl')";
        let search_url = build_url(
            "https://api.opensuse.org",
            &["search", "package"],
            &[("match", match_expr), ("limit", "1000"), ("offset", "0")],
        );
        let search_xml = "<collection matches=\"2\"><package name=\"geectl\" project=\"home:foo\"><title>t</title><description>d</description></package><package name=\"geectl\" project=\"home:bar\"><title>t</title><description>d</description></package></collection>";
        let meta_xml = "<package name=\"geectl\" project=\"home:foo\"><title>t</title><description>d</description><scmsync>https://src.opensuse.org/openSUSE/geectl#main</scmsync></package>";
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                PR_JSON,
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl",
                REPO_JSON,
            )
            .with_get(&search_url, search_xml)
            .with_get(
                "https://api.opensuse.org/search/package?match=contains%28%40name%2C%27geectl%27%29&limit=1000&offset=0",
                search_xml,
            )
            .with_get(
                "https://api.opensuse.org/source/home:foo/geectl/_meta",
                meta_xml,
            )
            .with_get(
                "https://api.opensuse.org/source/home:bar/geectl/_meta",
                meta_xml,
            );
        let obs = obs_client(&http);
        let gitea = gitea_client(&http);
        let err = act_client(Some(&obs), Some(&gitea))
            .merge_with_forward(&gitea_ref(), &merge_options(), &DryRun::new(false))
            .expect_err("an ambiguous forward package must fail the preflight");
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.to_string().contains(
            "more than one OBS package is synced from https://src.opensuse.org/openSUSE/geectl#main"
        ));
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn gitea_forward_malformed_server_creator_is_server_error() {
        let pr_json = PR_JSON.replace("scarabeusiv", &"x".repeat(101));
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                &pr_json,
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl",
                REPO_JSON,
            );
        let gitea = gitea_client(&http);
        let err = act_client(None, Some(&gitea))
            .gitea_forward_inputs("openSUSE", "geectl", 122, None)
            .err()
            .expect("malformed server creator must fail");
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(err.context.contains("creator"), "{}", err.context);
        assert!(
            err.context
                .contains("ASCII alphanumerics plus -_., at most 100 characters"),
            "{}",
            err.context
        );
    }

    #[test]
    fn gitea_forward_malformed_server_owner_names_the_owner_rule() {
        // The owner check is the scmsync owner rule, which permits
        // ':' unlike the strict Gitea name rule: the refusal must
        // say so, so `devel:foo` reads as permitted, not refused.
        let pr_json = PR_JSON.replace(
            "\"full_name\": \"openSUSE/geectl\"",
            "\"full_name\": \"bad@owner/geectl\"",
        );
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                &pr_json,
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl",
                REPO_JSON,
            );
        let gitea = gitea_client(&http);
        let err = act_client(None, Some(&gitea))
            .gitea_forward_inputs("openSUSE", "geectl", 122, None)
            .err()
            .expect("malformed server owner must fail");
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(err.context.contains("owner"), "{}", err.context);
        assert!(err.context.contains("scmsync ':'"), "{}", err.context);
        assert!(err.context.contains("devel:foo"), "{}", err.context);
    }

    #[test]
    fn commit_pin_supported_is_gitea_only() {
        assert!(!PullRequestClient::commit_pin_supported(&obs_ref()));
        assert!(PullRequestClient::commit_pin_supported(&gitea_ref()));
    }

    #[test]
    fn search_states_a_gitea_arm_cannot_produce_are_refused() {
        // No Gitea pull request can ever be declined, withdrawn,
        // superseded, or deleted: a filter naming one with the
        // Gitea arm in scope fails as invalid input instead of
        // silently returning nothing from that arm.
        let http = FakeHttp::new();
        let obs = obs_client(&http);
        let gitea = gitea_client(&http);
        let client = PullRequestClient::new(Some(&obs), Some(&gitea));
        for state in [
            PullRequestStatus::Declined,
            PullRequestStatus::Withdrawn,
            PullRequestStatus::Superseded,
            PullRequestStatus::Deleted,
        ] {
            for backend in [None, Some(PullRequestBackend::Gitea)] {
                let query = PullRequestSearch {
                    backend,
                    states: vec![state],
                    ..Default::default()
                };
                let err = client
                    .search(&query)
                    .expect_err("a state the Gitea arm cannot produce must fail with it in scope");
                assert_eq!(err.kind(), ErrorKind::InvalidInput);
                assert!(err.to_string().contains(state.as_str()));
            }
            // Scoped to OBS, the same state is fine: the OBS arm
            // can produce it, so the state check passes against
            // the runnable arm.
            let query = PullRequestSearch {
                backend: Some(PullRequestBackend::Obs),
                states: vec![state],
                ..Default::default()
            };
            assert!(query.validate_states(&[PullRequestBackend::Obs]).is_ok());
        }
    }

    #[test]
    fn search_states_both_arms_can_produce_are_accepted() {
        for states in [
            vec![],
            vec![PullRequestStatus::Open],
            vec![PullRequestStatus::Merged],
            vec![PullRequestStatus::Open, PullRequestStatus::Merged],
        ] {
            for backend in [
                None,
                Some(PullRequestBackend::Obs),
                Some(PullRequestBackend::Gitea),
            ] {
                let query = PullRequestSearch {
                    backend,
                    states: states.clone(),
                    ..Default::default()
                };
                assert!(query.validate().is_ok());
                assert!(
                    query
                        .validate_states(&[PullRequestBackend::Obs, PullRequestBackend::Gitea])
                        .is_ok()
                );
            }
        }
    }

    #[test]
    fn search_unscoped_state_runs_the_arm_that_can_produce_it() {
        // The state filter is validated against the arms that
        // run, not the arms in scope: an unscoped `--state
        // closed` with only the Gitea arm configured runs the
        // Gitea arm and names OBS as skipped, instead of failing
        // before arm selection — and the mirror case runs OBS
        // alone for a state Gitea cannot produce.
        let closed_122 = PR_JSON.replace("\"state\": \"open\"", "\"state\": \"closed\"");
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/issues/search?type=pulls&state=closed&page=1&limit=50",
                &format!("[{}]", issue_json(122, "closed", false, "scarabeusiv")),
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                &closed_122,
            );
        let gitea = gitea_client(&http);
        let query = PullRequestSearch {
            states: vec![PullRequestStatus::Closed],
            ..Default::default()
        };
        let result = PullRequestClient::new(None, Some(&gitea))
            .search(&query)
            .unwrap();
        assert_eq!(result.summaries.len(), 1);
        assert_eq!(result.summaries[0].status, PullRequestStatus::Closed);
        assert_eq!(result.searched, vec![PullRequestBackend::Gitea]);
        assert_eq!(result.skipped, vec![PullRequestBackend::Obs]);

        let collection = format!("<collection matches=\"1\">\n{REQUEST_XML}\n</collection>");
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/search/request?match=state%5B%40name%3D%27declined%27%5D",
            &collection,
        );
        let obs = obs_client(&http);
        let query = PullRequestSearch {
            states: vec![PullRequestStatus::Declined],
            ..Default::default()
        };
        let result = PullRequestClient::new(Some(&obs), None)
            .search(&query)
            .unwrap();
        assert_eq!(result.summaries.len(), 1);
        assert_eq!(result.searched, vec![PullRequestBackend::Obs]);
        assert_eq!(result.skipped, vec![PullRequestBackend::Gitea]);
    }

    #[test]
    fn search_obs_scopes_reviewer_server_side() {
        // The reviewer reaches the OBS search as an open review
        // addressed to the login; with no explicit states the
        // default narrows to the states a request can still be
        // reviewed in.
        let collection = format!("<collection matches=\"1\">\n{REQUEST_XML}\n</collection>");
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/search/request?match=review%5B%40by_user%3D%27plusky%27%20and%20%40state%3D%27new%27%5D%20and%20state%5B%40name%3D%27new%27%20or%20%40name%3D%27review%27%5D",
            &collection,
        );
        let obs = obs_client(&http);
        let client = PullRequestClient::new(Some(&obs), None);
        let query = PullRequestSearch {
            backend: Some(PullRequestBackend::Obs),
            reviewer: Some("plusky".to_string()),
            ..Default::default()
        };
        let summaries = client.search(&query).unwrap().summaries;
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].reference, PullRequestRef::Obs(123));
    }

    #[test]
    fn pull_request_search_keeps_its_shape_for_exhaustive_callers() {
        // The group filter rides the separate group-aware entry
        // point, so an exhaustive construction naming every
        // field keeps compiling.
        let query = PullRequestSearch {
            backend: None,
            states: Vec::new(),
            creator: None,
            reviewer: None,
            repo: None,
            targets: Vec::new(),
        };
        assert!(query.validate().is_ok());
    }

    #[test]
    fn search_obs_scopes_reviewer_group_server_side() {
        // The group filter reaches the OBS search as an open review
        // addressed to the group; with no explicit states the
        // default narrows to the states a request can still be
        // reviewed in.
        let collection = format!("<collection matches=\"1\">\n{REQUEST_XML}\n</collection>");
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/search/request?match=review%5B%40by_group%3D%27factory-maintainers%27%20and%20%40state%3D%27new%27%5D%20and%20state%5B%40name%3D%27new%27%20or%20%40name%3D%27review%27%5D",
            &collection,
        );
        let obs = obs_client(&http);
        let client = PullRequestClient::new(Some(&obs), None);
        let query = PullRequestSearch {
            backend: Some(PullRequestBackend::Obs),
            ..Default::default()
        };
        let summaries = client
            .search_with_reviewer_groups(&query, &["factory-maintainers".to_string()])
            .unwrap()
            .summaries;
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].reference, PullRequestRef::Obs(123));
    }

    #[test]
    fn search_obs_scopes_reviewer_and_group_server_side() {
        // A user and a group or-join in the one review predicate:
        // either open review matches.
        let collection = format!("<collection matches=\"1\">\n{REQUEST_XML}\n</collection>");
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/search/request?match=review%5B%28%40by_user%3D%27plusky%27%20or%20%40by_group%3D%27factory-maintainers%27%29%20and%20%40state%3D%27new%27%5D%20and%20state%5B%40name%3D%27new%27%20or%20%40name%3D%27review%27%5D",
            &collection,
        );
        let obs = obs_client(&http);
        let client = PullRequestClient::new(Some(&obs), None);
        let query = PullRequestSearch {
            backend: Some(PullRequestBackend::Obs),
            reviewer: Some("plusky".to_string()),
            ..Default::default()
        };
        let summaries = client
            .search_with_reviewer_groups(&query, &["factory-maintainers".to_string()])
            .unwrap()
            .summaries;
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].reference, PullRequestRef::Obs(123));
    }

    #[test]
    fn search_reviewer_group_needs_the_obs_backend() {
        // The Gitea arm has no group filter, so a group filter
        // scoped to it is refused before any arm runs; unscoped
        // and OBS-scoped validate. An empty group value is
        // refused with the OBS request search diagnostic.
        let groups = ["factory-maintainers".to_string()];
        for backend in [None, Some(PullRequestBackend::Obs)] {
            let query = PullRequestSearch {
                backend,
                ..Default::default()
            };
            assert!(query.validate_with_reviewer_groups(&groups).is_ok());
        }
        let query = PullRequestSearch {
            backend: Some(PullRequestBackend::Gitea),
            ..Default::default()
        };
        let err = query
            .validate_with_reviewer_groups(&groups)
            .expect_err("a group filter on the Gitea backend must fail");
        assert_eq!(err.kind(), ErrorKind::UnsupportedFlagForBackend);
        assert!(err.to_string().contains("--backend obs"));
        let err = PullRequestSearch::default()
            .validate_with_reviewer_groups(&[String::new()])
            .expect_err("an empty group value must fail");
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.to_string()
                .contains("an XPath reviewer group value must not be empty")
        );
    }

    #[test]
    fn search_unscoped_reviewer_group_fails_fast() {
        // An unscoped group filter fails before either arm runs:
        // the OBS search never runs (no canned OBS response), so
        // its hits are not collected and then discarded — the
        // error names the OBS-only spelling instead.
        let http = FakeHttp::new();
        let obs = obs_client(&http);
        let gitea = gitea_client(&http);
        let client = PullRequestClient::new(Some(&obs), Some(&gitea));
        let query = PullRequestSearch::default();
        let err = client
            .search_with_reviewer_groups(&query, &["factory-maintainers".to_string()])
            .expect_err("an unscoped group filter must fail fast");
        assert_eq!(err.kind(), ErrorKind::UnsupportedFlagForBackend);
        assert!(err.to_string().contains("--backend obs"));
    }

    #[test]
    fn search_unscoped_reviewer_and_group_rejects_before_backend_lookup() {
        // Both reviewer flags unscoped: the group rejection
        // comes before the Gitea token-owner lookup, so neither
        // backend is contacted (no canned response on either
        // arm) and a lookup error cannot mask the diagnostic.
        let http = FakeHttp::new();
        let obs = obs_client(&http);
        let gitea = gitea_client(&http);
        let client = PullRequestClient::new(Some(&obs), Some(&gitea));
        let query = PullRequestSearch {
            reviewer: Some("plusky".to_string()),
            ..Default::default()
        };
        let err = client
            .search_with_reviewer_groups(&query, &["factory-maintainers".to_string()])
            .expect_err("an unscoped group filter must fail fast");
        assert_eq!(err.kind(), ErrorKind::UnsupportedFlagForBackend);
        assert!(err.to_string().contains("--backend obs"));
    }

    #[test]
    fn search_reviewer_is_accepted_on_both_arms() {
        // The reviewer filter is no longer Gitea-only: OBS
        // supports it server-side (an open review addressed to the
        // login), so it validates unscoped and on either arm.
        for backend in [
            None,
            Some(PullRequestBackend::Obs),
            Some(PullRequestBackend::Gitea),
        ] {
            let query = PullRequestSearch {
                backend,
                reviewer: Some("plusky".to_string()),
                ..Default::default()
            };
            assert!(query.validate().is_ok());
        }
    }

    #[test]
    fn multi_action_obs_request_carries_its_action_count() {
        // The unified endpoints are the first action's only: the
        // count says how many actions the request carries, so a
        // multi-action request no longer reads as a single-action
        // one. REQUEST_XML carries a submit and an add_role.
        let collection = format!("<collection matches=\"1\">\n{REQUEST_XML}\n</collection>");
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/request/123?withhistory=1",
                REQUEST_XML,
            )
            .with_get(
                "https://api.opensuse.org/search/request?match=state%5B%40name%3D%27new%27%20or%20%40name%3D%27review%27%20or%20%40name%3D%27declined%27%5D",
                &collection,
            );
        let obs = obs_client(&http);
        let client = PullRequestClient::new(Some(&obs), None);
        let pr = client.show(&PullRequestRef::Obs(123)).unwrap();
        assert_eq!(pr.action_count, 2);
        assert_eq!(pr.source.repository, "xyz/abc");
        let query = PullRequestSearch {
            backend: Some(PullRequestBackend::Obs),
            ..Default::default()
        };
        let summaries = client.search(&query).unwrap().summaries;
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].action_count, 2);
    }

    #[test]
    fn gitea_pull_request_carries_one_action() {
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                PR_JSON,
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/reviews?page=1&limit=50",
                REVIEWS_JSON,
            );
        let gitea = gitea_client(&http);
        let client = PullRequestClient::new(None, Some(&gitea));
        let pr = client.show(&gitea_ref()).unwrap();
        assert_eq!(pr.action_count, 1);
    }

    #[test]
    fn withdraw_gitea_with_a_comment_posts_the_outcome() {
        // The outcome is recorded in the posted comment in
        // parseable form, so a closed pull request still says
        // whether it was withdrawn.
        let http = FakeHttp::new()
            .with_post(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/issues/122/comments",
                r#"{"id": 7, "user": {"login": "plusky"}, "body": "Withdrawn: Going another way.", "created_at": "2026-11-22T19:52:58Z"}"#,
            )
            .with_patch(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/issues/122",
                &issue_json(122, "closed", false, "scarabeusiv"),
            )
            .with_get_sequence(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                &[PR_JSON, &pr_json_with_state("closed", false)],
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/reviews?page=1&limit=50",
                REVIEWS_JSON,
            );
        let gitea = gitea_client(&http);
        let outcome = act_client(None, Some(&gitea))
            .withdraw(
                &gitea_ref(),
                Some("Going another way."),
                &DryRun::new(false),
            )
            .unwrap();
        assert_eq!(outcome.status, Some(PullRequestStatus::Closed));
        assert_eq!(outcome.reread_error, None);
        let posts = http.post_calls();
        assert_eq!(posts.len(), 1);
        assert_eq!(posts[0].1, r#"{"body":"Withdrawn: Going another way."}"#);
        assert_eq!(http.patch_calls().len(), 1);
    }

    /// An OBS-native checkout for the `submit_from_checkout`
    /// tests: `home:alice/foo` at rev 1, mirroring the CLI
    /// submit fixture. `git` shells out to the `git` binary.
    fn obs_submit_checkout() -> (tempfile::TempDir, WorkingCopy) {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let git = |args: &[&str]| {
            crate::env::command("git")
                .current_dir(root)
                .args([
                    "-c",
                    "commit.gpgsign=false",
                    "-c",
                    "tag.gpgsign=false",
                    "-c",
                    "push.gpgsign=false",
                ])
                .args(args)
                .output()
                .unwrap()
        };
        assert!(git(&["init", "--quiet"]).status.success());
        assert!(
            git(&["config", "--local", "user.name", "geectl"])
                .status
                .success()
        );
        assert!(
            git(&["config", "--local", "user.email", "geectl@localhost"])
                .status
                .success()
        );
        std::fs::write(root.join("foo.spec"), "Name: foo\n").unwrap();
        assert!(git(&["add", "-A"]).status.success());
        assert!(
            git(&[
                "commit",
                "--quiet",
                "--no-verify",
                "-m",
                "geectl base 1 aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            ])
            .status
            .success()
        );
        for (key, value) in [
            ("geectl.apiurl", "https://api.opensuse.org"),
            ("geectl.project", "home:alice"),
            ("geectl.package", "foo"),
            ("geectl.backend", "obs"),
            ("geectl.base-rev", "1"),
            ("geectl.base-srcmd5", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
        ] {
            assert!(git(&["config", "--local", key, value]).status.success());
        }
        let wc = crate::working_copy::open(root).unwrap();
        (dir, wc)
    }

    fn obs_submit_filing_without_description() -> SubmitFiling {
        SubmitFiling {
            target_project: Some("home:devel".to_string()),
            changes_entry: Some("- Update to 1.1.".to_string()),
            ..Default::default()
        }
    }

    #[test]
    fn obs_submit_target_derives_the_description_from_title_and_body() {
        let (_dir, wc) = obs_submit_checkout();
        let mut filing = obs_submit_filing_without_description();
        filing.title = Some("Update foo".to_string());
        filing.body = Some("The body.".to_string());
        let SubmitTarget::Obs(payload) = obs_submit_target(&wc, &filing).unwrap() else {
            panic!("an OBS checkout files an OBS target");
        };
        assert_eq!(payload.description(), "Update foo\n\nThe body.");
        // A title alone is the whole description.
        let mut filing = obs_submit_filing_without_description();
        filing.title = Some("Update foo".to_string());
        let SubmitTarget::Obs(payload) = obs_submit_target(&wc, &filing).unwrap() else {
            panic!("an OBS checkout files an OBS target");
        };
        assert_eq!(payload.description(), "Update foo");
        // Two spellings at once are refused; a body without a
        // title is not a spelling at all.
        let mut filing = obs_submit_filing_without_description();
        filing.description = Some("Update foo".to_string());
        filing.title = Some("Update foo".to_string());
        let err = obs_submit_target(&wc, &filing).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.to_string().contains("not both"));
        let mut filing = obs_submit_filing_without_description();
        filing.body = Some("The body.".to_string());
        let err = obs_submit_target(&wc, &filing).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.to_string().contains("--description or --title"));
        // A whitespace-only title with a body is refused: it would
        // file a blank headline, which the description check alone
        // cannot catch (the body makes the description non-blank).
        let mut filing = obs_submit_filing_without_description();
        filing.title = Some("   ".to_string());
        filing.body = Some("The body.".to_string());
        let err = obs_submit_target(&wc, &filing).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.to_string().contains("--title must not be blank"));
        // The same refusal fires with no body: the check sits
        // before composition, so a title-only whitespace title
        // is refused too, not passed to the payload.
        let mut filing = obs_submit_filing_without_description();
        filing.title = Some("   ".to_string());
        let err = obs_submit_target(&wc, &filing).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.to_string().contains("--title must not be blank"));
    }

    /// A git-backed checkout for the `submit_from_checkout`
    /// tests: `home:alice/foo` tracking the fork
    /// `scarabeus_iv/foo`, on `main`, mirroring the CLI submit
    /// fixture.
    fn git_submit_checkout() -> (tempfile::TempDir, WorkingCopy) {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let git = |args: &[&str]| {
            crate::env::command("git")
                .current_dir(root)
                .args([
                    "-c",
                    "commit.gpgsign=false",
                    "-c",
                    "tag.gpgsign=false",
                    "-c",
                    "push.gpgsign=false",
                ])
                .args(args)
                .output()
                .unwrap()
        };
        assert!(git(&["init", "--quiet", "-b", "main"]).status.success());
        assert!(
            git(&["config", "--local", "user.name", "geectl"])
                .status
                .success()
        );
        assert!(
            git(&["config", "--local", "user.email", "geectl@localhost"])
                .status
                .success()
        );
        std::fs::write(root.join("foo.spec"), "Name: foo\n").unwrap();
        assert!(git(&["add", "-A"]).status.success());
        assert!(
            git(&["commit", "--quiet", "--no-verify", "-m", "initial"])
                .status
                .success()
        );
        let head = String::from_utf8(git(&["rev-parse", "HEAD"]).stdout).unwrap();
        let head = head.trim().to_string();
        assert!(
            git(&[
                "config",
                "--local",
                "remote.origin.url",
                "https://src.opensuse.org/scarabeus_iv/foo",
            ])
            .status
            .success()
        );
        for (key, value) in [
            ("geectl.apiurl", "https://api.opensuse.org"),
            ("geectl.project", "home:alice"),
            ("geectl.package", "foo"),
            ("geectl.backend", "git"),
            ("geectl.base-rev", head.as_str()),
            ("geectl.base-srcmd5", ""),
        ] {
            assert!(git(&["config", "--local", key, value]).status.success());
        }
        let wc = crate::working_copy::open(root).unwrap();
        (dir, wc)
    }

    fn obs_submit_filing() -> SubmitFiling {
        SubmitFiling {
            target_project: Some("home:devel".to_string()),
            description: Some("Update foo".to_string()),
            changes_entry: Some("- Update to 1.1.".to_string()),
            ..Default::default()
        }
    }

    fn gitea_submit_filing() -> SubmitFiling {
        SubmitFiling {
            repo: Some("openSUSE/geectl".to_string()),
            base: Some("main".to_string()),
            title: Some("Update foo".to_string()),
            ..Default::default()
        }
    }

    /// The OBS directory listing at the checkout's base: rev 1,
    /// the base srcmd5.
    const OBS_LISTING_REV1: &str = "<directory name=\"foo\" rev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" vrev=\"1\"><entry md5=\"9444ad22a238286bca9bf649b2aef01d\" mtime=\"1282047302\" name=\"foo.spec\" size=\"10\" /><entry md5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" mtime=\"1282047302\" name=\"foo.changes\" size=\"10\" /></directory>";

    /// The fork the git checkout syncs from, with its parent: the
    /// target the filing resolves and verifies against.
    fn fork_repo_json() -> String {
        r#"{"id": 7, "owner": {"login": "scarabeus_iv"}, "name": "foo", "full_name": "scarabeus_iv/foo", "description": "", "empty": true, "private": false, "fork": true, "parent": {"owner": {"login": "openSUSE"}, "name": "geectl", "full_name": "openSUSE/geectl"}, "html_url": "https://src.opensuse.org/scarabeus_iv/foo", "ssh_url": "gitea@src.opensuse.org:scarabeus_iv/foo.git", "clone_url": "https://src.opensuse.org/scarabeus_iv/foo.git", "default_branch": "main", "created_at": "2026-11-21T00:00:00Z"}"#.to_string()
    }

    /// A branch JSON body, shaped like Gitea 1.24.7 answers.
    fn branch_json(name: &str, sha: &str) -> String {
        format!(
            r#"{{"name": "{name}", "commit": {{"id": "{sha}", "message": "OBS bridge sync"}}, "protected": false}}"#
        )
    }

    #[test]
    fn submit_from_checkout_obs_dry_run_plans_without_filing() {
        let (_dir, wc) = obs_submit_checkout();
        // The filing fixtures can the source spec and changes the
        // validator check reads; the listing override carries the
        // rev and srcmd5 the outdated check compares.
        let http = with_filing_spec_versions(
            FakeHttp::new(),
            "home:alice",
            "foo",
            "2.0",
            "home:devel",
            "foo",
            "1.0",
        )
        .with_get(
            "https://api.opensuse.org/source/home:alice/foo",
            OBS_LISTING_REV1,
        );
        let obs = obs_client(&http);
        let outcome = act_client(Some(&obs), None)
            .with_validators(ValidatorRegistry::new())
            .submit_from_checkout(&wc, &obs_submit_filing(), None, None, &DryRun::new(true))
            .unwrap();
        assert_eq!(outcome.submitted, None);
        let SubmitTarget::Obs(payload) = &outcome.target else {
            panic!("an OBS checkout must resolve an OBS target");
        };
        assert_eq!(payload.source_project(), "home:alice");
        assert_eq!(payload.source_package(), "foo");
        assert_eq!(payload.target_project(), "home:devel");
        assert_eq!(payload.target_package(), "foo");
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn submit_from_checkout_obs_live_files() {
        let (_dir, wc) = obs_submit_checkout();
        // The open-request search URL comes from the client, like
        // the payload filing tests compute it — never hardcoded —
        // and is scoped to the filing's hop.
        let search_url = {
            let probe = FakeHttp::new();
            obs_client(&probe)
                .search_url_for_target("home:alice", "foo", "home:devel", "foo")
                .unwrap()
        };
        let http = with_filing_spec_versions(
            FakeHttp::new(),
            "home:alice",
            "foo",
            "2.0",
            "home:devel",
            "foo",
            "1.0",
        )
        .with_get(
            "https://api.opensuse.org/source/home:devel/_meta",
            "<project name=\"home:devel\"><title>Home devel</title></project>",
        )
        .with_get(
            "https://api.opensuse.org/source/home:alice/foo",
            OBS_LISTING_REV1,
        )
        .with_get(&search_url, "<collection matches=\"0\"></collection>")
        .with_get(
            &warnings_search_url("home:devel", "foo"),
            "<collection matches=\"0\"></collection>",
        )
        .with_post(
            "https://api.opensuse.org/request?cmd=create&addrevision=1",
            "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
        );
        let obs = obs_client(&http);
        let registry = ValidatorRegistry::new();
        let outcome = act_client(Some(&obs), None)
            .with_validators(registry)
            .submit_from_checkout(&wc, &obs_submit_filing(), None, None, &DryRun::new(false))
            .unwrap();
        assert_eq!(
            outcome.submitted,
            Some(Submitted {
                reference: PullRequestRef::Obs(1400001),
                superseded: vec![],
                provenance: None,
                freshness: Some(FreshnessOutcome::SkippedNoClient),
                warnings: vec![],
                validator_findings: Vec::new(),
                validator_skipped: vec![
                "skipped: upstream-releases: no upstream release list supplied".to_string(),
                "skipped: entry-author-matches-submitter: no submitter identity resolved — the entry author was not compared".to_string(),
                "skipped: name-target: no filing package names the Name/spec match rule".to_string(),
            ],
            })
        );
        let SubmitTarget::Obs(payload) = &outcome.target else {
            panic!("an OBS checkout must resolve an OBS target");
        };
        assert_eq!(payload.target_project(), "home:devel");
        // Five reads without the validator check, plus the two
        // directory listings the source-vs-base check reads — the
        // spec reads ride the byte route, not this ledger.
        assert_eq!(http.get_calls().len(), 7);
        assert_eq!(http.post_calls().len(), 1);
        assert!(outcome.warnings.is_empty());
    }

    #[test]
    fn refuse_obs_flags_rejects_allow_missing_factory_dep() {
        let mut filing = gitea_submit_filing();
        filing.allow_missing_factory_deps = vec!["baz".to_string()];
        let err = refuse_obs_flags(&filing).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::UnsupportedFlagForBackend);
        assert!(
            err.to_string().contains("--allow-missing-factory-dep"),
            "{err}"
        );
    }

    #[test]
    fn refuse_other_arm_flags_names_the_first_set_flag() {
        // The refusal names the first set flag in flag order,
        // with the context it does not apply to and what applies
        // instead.
        let err = refuse_other_arm_flags(
            SubmitKind::Checkout,
            &["--head", "--repo"],
            PullRequestBackend::Obs,
            "an OBS-native checkout",
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::UnsupportedFlagForBackend);
        assert!(
            err.to_string()
                .contains("--head does not apply to an OBS-native checkout: the request files the checkout as it stands"),
            "{err}"
        );
        let err = refuse_other_arm_flags(
            SubmitKind::Checkout,
            &["--description", "--target-project"],
            PullRequestBackend::Gitea,
            "a git-backed checkout",
        )
        .unwrap_err();
        assert!(err.to_string().contains(
            "--description does not apply to a git-backed checkout: the pull request takes --title and --body"
        ), "{err}");
    }

    #[test]
    fn pin_flags_belong_to_one_arm_on_a_checkout_filing() {
        // --source-rev pins an OBS filing, --expected-head-sha a
        // Gitea one: each refuses on the other arm. The filing
        // values themselves are exercised, so a `set_flags` that
        // drops either pin fails here. The maintenance filing's
        // pins are exercised the same way in
        // `submit_target_carries_the_checked_revision_pins`.
        let mut filing = gitea_submit_filing();
        filing.source_rev = Some("42".to_string());
        let err = refuse_obs_flags(&filing).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::UnsupportedFlagForBackend);
        assert!(err.to_string().contains("--source-rev"), "{err}");
        let mut filing = obs_submit_filing();
        filing.expected_head_sha = Some("0123456789abcdef0123456789abcdef01234567".to_string());
        let err = refuse_gitea_flags(&filing).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::UnsupportedFlagForBackend);
        assert!(err.to_string().contains("--expected-head-sha"), "{err}");
    }

    #[test]
    fn git_submit_parts_validates_and_normalizes_the_expected_head_sha() {
        // Phase one validates the pin: a malformed SHA reports
        // InvalidInput before phase two's repository lookups can
        // mask it with a remote error, and a valid spelling is
        // stored normalized.
        let mut filing = flags_submit_filing();
        filing.expected_head_sha = Some("not-a-sha".to_string());
        let err = git_submit_parts(None, &filing, "https://src.opensuse.org")
            .expect_err("a malformed --expected-head-sha must report the flag in phase one");
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.to_string().contains("expected head SHA"), "{err}");
        filing.expected_head_sha = Some(" 0123456789ABCDEF0123456789abcdef01234567 ".to_string());
        let parts = git_submit_parts(None, &filing, "https://src.opensuse.org").unwrap();
        assert_eq!(
            parts.expected_head_sha.as_deref(),
            Some("0123456789abcdef0123456789abcdef01234567")
        );
    }

    #[test]
    fn title_is_shared_on_a_checkout_filing_but_gitea_only_on_maintenance() {
        // --title/--body spell the OBS submission text on a
        // checkout filing, so the checkout table never refuses
        // them; on a maintenance filing the OBS incident takes
        // --description, so --title belongs to Gitea there.
        assert!(
            refuse_other_arm_flags(
                SubmitKind::Checkout,
                &["--title", "--body"],
                PullRequestBackend::Obs,
                "an OBS-native checkout",
            )
            .is_ok()
        );
        let err = refuse_other_arm_flags(
            SubmitKind::Maintenance,
            &["--title"],
            PullRequestBackend::Obs,
            "an OBS maintenance submission",
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::UnsupportedFlagForBackend);
        assert!(
            err.to_string().contains(
                "--title does not apply to an OBS maintenance submission: it belongs to a Gitea pull request"
            ),
            "{err}"
        );
    }

    #[test]
    fn submit_from_checkout_obs_missing_dep_allowed_by_flag_files() {
        // The checkout's spec adds a hard dep Factory does not
        // hold; named with the allow flag on the filing, the
        // unified submit files instead of refusing — the flag
        // reaches `SrFiling` on this path too.
        let (_dir, wc) = obs_submit_checkout();
        let search_url = {
            let probe = FakeHttp::new();
            obs_client(&probe)
                .search_url_for_target("home:alice", "foo", "home:devel", "foo")
                .unwrap()
        };
        let http = with_filing_spec_versions(
            FakeHttp::new(),
            "home:alice",
            "foo",
            "2.0",
            "home:devel",
            "foo",
            "1.0",
        )
        .with_get(
            "https://api.opensuse.org/source/home:alice/foo/foo.spec",
            "Name: foo\nVersion: 2.0\nRequires: shared-dep\nRequires: baz\n%changelog\n",
        )
        .with_get_error(
            "https://api.opensuse.org/source/openSUSE:Factory/baz/_meta",
            ErrorKind::NotFound,
        )
        .with_get(
            "https://api.opensuse.org/search/published/binary/id?match=%40name%3D%27baz%27%20and%20%40project%3D%27openSUSE%3AFactory%27%20and%20%40repository%3D%27standard%27",
            "<collection matches=\"0\"></collection>",
        )
        .with_get(
            "https://api.opensuse.org/source/home:alice/foo",
            OBS_LISTING_REV1,
        )
        .with_get(&search_url, "<collection matches=\"0\"></collection>")
        .with_get(
            &warnings_search_url("home:devel", "foo"),
            "<collection matches=\"0\"></collection>",
        )
        .with_post(
            "https://api.opensuse.org/request?cmd=create&addrevision=1",
            "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
        );
        let obs = obs_client(&http);
        let mut filing = obs_submit_filing();
        filing.allow_missing_factory_deps = vec!["baz".to_string()];
        let registry = ValidatorRegistry::new();
        let outcome = act_client(Some(&obs), None)
            .with_validators(registry)
            .submit_from_checkout(&wc, &filing, None, None, &DryRun::new(false))
            .unwrap();
        assert_eq!(
            outcome.submitted,
            Some(Submitted {
                reference: PullRequestRef::Obs(1400001),
                superseded: vec![],
                provenance: None,
                freshness: Some(FreshnessOutcome::SkippedNoClient),
                warnings: vec![],
                validator_findings: Vec::new(),
                validator_skipped: vec![
                "skipped: upstream-releases: no upstream release list supplied".to_string(),
                "skipped: entry-author-matches-submitter: no submitter identity resolved — the entry author was not compared".to_string(),
                "skipped: name-target: no filing package names the Name/spec match rule".to_string(),
            ],
            })
        );
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn submit_from_checkout_gitea_dry_run_plans_without_filing() {
        let (_dir, wc) = git_submit_checkout();
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/scarabeus_iv/foo",
                &fork_repo_json(),
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/branches/main",
                &branch_json(
                    "main",
                    "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa",
                ),
            )
            .with_get(&open_prs_url("openSUSE", "geectl"), "[]")
            .with_get(
                "https://src.opensuse.org/api/v1/user",
                &whoami_json("scarabeusiv"),
            );
        let gitea = gitea_client(&http);
        let outcome = act_client(None, Some(&gitea))
            .submit_from_checkout(
                &wc,
                &gitea_submit_filing(),
                Some(&SecretValue::from("test-token")),
                None,
                &DryRun::new(true),
            )
            .unwrap();
        assert_eq!(outcome.submitted, None);
        let SubmitTarget::Gitea {
            owner,
            repo,
            options,
        } = &outcome.target
        else {
            panic!("a git checkout must resolve a Gitea target");
        };
        assert_eq!(owner, "openSUSE");
        assert_eq!(repo, "geectl");
        assert_eq!(options.head, "scarabeus_iv:main");
        assert_eq!(options.base, "main");
        assert_eq!(options.title, "Update foo");
        assert!(http.post_calls().is_empty());
        assert_eq!(http.get_calls().len(), 4);
    }

    #[test]
    fn submit_from_checkout_gitea_live_without_a_token_fails_closed() {
        let (_dir, wc) = git_submit_checkout();
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/scarabeus_iv/foo",
                &fork_repo_json(),
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/branches/main",
                &branch_json(
                    "main",
                    "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa",
                ),
            );
        let gitea = gitea_client(&http);
        let err = act_client(None, Some(&gitea))
            .submit_from_checkout(&wc, &gitea_submit_filing(), None, None, &DryRun::new(false))
            .expect_err("a live git-backed filing without a token must fail closed");
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        assert!(
            err.to_string()
                .contains("a git-backed submit needs a Gitea token")
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn submit_from_checkout_gitea_live_files() {
        // A live git-backed filing, end to end: the pre-filing
        // fetch goes to a local bare repo through an `insteadOf`
        // rewrite of the fork URL, so no network runs; the create
        // POST is the only mutation, and the filed submission
        // carries the create answer's provenance. The bare repo
        // lives in its own tempdir, outside the checkout, so the
        // checkout stays clean.
        let (_dir, wc) = git_submit_checkout();
        let bare_dir = tempfile::tempdir().unwrap();
        let bare = bare_dir.path().join("bare");
        let git = |args: &[&str]| {
            crate::env::command("git")
                .current_dir(&wc.root)
                .args([
                    "-c",
                    "commit.gpgsign=false",
                    "-c",
                    "tag.gpgsign=false",
                    "-c",
                    "push.gpgsign=false",
                ])
                .args(args)
                .output()
                .unwrap()
        };
        assert!(
            git(&["init", "--bare", "-b", "main", bare.to_str().unwrap()])
                .status
                .success()
        );
        assert!(
            git(&["push", "--quiet", bare.to_str().unwrap(), "main"])
                .status
                .success()
        );
        assert!(
            git(&[
                "config",
                "--local",
                &format!("url.{}.insteadOf", bare.to_str().unwrap()),
                "https://src.opensuse.org/scarabeus_iv/foo",
            ])
            .status
            .success()
        );
        let created = PR_JSON
            .replace("\"number\": 122", "\"number\": 123")
            .replace("change_review_state", "Update foo")
            .replace("\"ref\": \"change-review-state\"", "\"ref\": \"main\"")
            .replace(
                "\"label\": \"scarabeusiv:change-review-state\"",
                "\"label\": \"scarabeus_iv:main\"",
            )
            .replace(
                "\"full_name\": \"scarabeusiv/geectl\"",
                "\"full_name\": \"scarabeus_iv/foo\"",
            );
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/scarabeus_iv/foo",
                &fork_repo_json(),
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/branches/main",
                &branch_json(
                    "main",
                    "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa",
                ),
            )
            .with_post(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls",
                &created,
            )
            .with_get(&open_prs_url("openSUSE", "geectl"), "[]")
            .with_get(
                "https://src.opensuse.org/api/v1/user",
                &whoami_json("scarabeusiv"),
            );
        let gitea = gitea_client(&http);
        let outcome = act_client(None, Some(&gitea))
            .submit_from_checkout(
                &wc,
                &gitea_submit_filing(),
                Some(&SecretValue::from("test-token")),
                None,
                &DryRun::new(false),
            )
            .unwrap();
        assert_eq!(
            outcome.submitted,
            Some(Submitted {
                reference: PullRequestRef::Gitea {
                    owner: "openSUSE".to_string(),
                    repo: "geectl".to_string(),
                    number: 123,
                },
                superseded: vec![],
                provenance: Some(SubmittedProvenance {
                    source_repo: "scarabeus_iv/foo".to_string(),
                    source_branch: "main".to_string(),
                    base_repo: "openSUSE/geectl".to_string(),
                    base_branch: "main".to_string(),
                    instance: "https://src.opensuse.org".to_string(),
                }),
                freshness: None,
                warnings: vec![],
                validator_findings: Vec::new(),
                validator_skipped: Vec::new(),
            })
        );
        let SubmitTarget::Gitea {
            owner,
            repo,
            options,
        } = &outcome.target
        else {
            panic!("a git checkout must resolve a Gitea target");
        };
        assert_eq!(owner, "openSUSE");
        assert_eq!(repo, "geectl");
        assert_eq!(options.head, "scarabeus_iv:main");
        assert_eq!(options.base, "main");
        assert_eq!(options.title, "Update foo");
        assert_eq!(http.get_calls().len(), 4);
        assert!(outcome.warnings.is_empty());
        let posts = http.post_calls();
        assert_eq!(posts.len(), 1);
        assert_eq!(
            posts[0].0,
            "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls"
        );
        assert!(posts[0].1.contains("\"head\":\"scarabeus_iv:main\""));
        assert!(posts[0].1.contains("\"title\":\"Update foo\""));
    }

    /// A flags-only filing: `--repo`, `--head` and `--base` all
    /// given, so no working copy is read.
    fn flags_submit_filing() -> SubmitFiling {
        SubmitFiling {
            repo: Some("openSUSE/geectl".to_string()),
            head: Some("scarabeus_iv:main".to_string()),
            base: Some("main".to_string()),
            title: Some("Update foo".to_string()),
            ..Default::default()
        }
    }

    /// The head's fork: `scarabeus_iv/geectl`, a fork of the
    /// target. A `scarabeus_iv:main` head files from the fork of
    /// the target repo under the head owner — Gitea resolves an
    /// `owner:branch` head against `owner/<target-name>`, so the
    /// fork carries the target's name.
    fn flags_fork_json() -> String {
        let fork = fork_repo_json()
            .replace("\"name\": \"foo\"", "\"name\": \"geectl\"")
            .replace("scarabeus_iv/foo", "scarabeus_iv/geectl");
        assert!(fork.contains("\"full_name\": \"scarabeus_iv/geectl\""));
        fork
    }

    /// The head's fork under a renamed name: `scarabeus_iv/renamed`,
    /// a fork of the target — the derived `scarabeus_iv/geectl`
    /// does not exist, so the flags path must find the fork by its
    /// parent.
    fn flags_renamed_fork_json() -> String {
        let fork = fork_repo_json()
            .replace("\"name\": \"foo\"", "\"name\": \"renamed\"")
            .replace("scarabeus_iv/foo", "scarabeus_iv/renamed");
        assert!(fork.contains("\"full_name\": \"scarabeus_iv/renamed\""));
        assert!(fork.contains("\"full_name\": \"openSUSE/geectl\""));
        fork
    }

    /// The three reads a flags-only filing makes: the head's fork,
    /// the head branch on the fork, and the base branch on the
    /// target.
    fn flags_fork_gets(http: FakeHttp) -> FakeHttp {
        http.with_get(
            "https://src.opensuse.org/api/v1/repos/scarabeus_iv/geectl",
            &flags_fork_json(),
        )
        .with_get(
            "https://src.opensuse.org/api/v1/repos/scarabeus_iv/geectl/branches/main",
            &branch_json(
                "main",
                "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa",
            ),
        )
        .with_get(
            "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/branches/main",
            &branch_json(
                "main",
                "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa",
            ),
        )
    }

    #[test]
    fn submit_git_from_flags_dry_run_plans_without_filing() {
        let http = flags_fork_gets(FakeHttp::new())
            .with_get(&open_prs_url("openSUSE", "geectl"), "[]")
            .with_get(
                "https://src.opensuse.org/api/v1/user",
                &whoami_json("scarabeusiv"),
            );
        let gitea = gitea_client(&http);
        let outcome = act_client(None, Some(&gitea))
            .submit_git_from_flags(&flags_submit_filing(), &DryRun::new(true))
            .unwrap();
        assert_eq!(outcome.submitted, None);
        let SubmitTarget::Gitea {
            owner,
            repo,
            options,
        } = &outcome.target
        else {
            panic!("a flags-only filing must resolve a Gitea target");
        };
        assert_eq!(owner, "openSUSE");
        assert_eq!(repo, "geectl");
        assert_eq!(options.head, "scarabeus_iv:main");
        assert_eq!(options.base, "main");
        assert_eq!(options.title, "Update foo");
        assert!(http.post_calls().is_empty());
        assert_eq!(http.get_calls().len(), 5);
    }

    #[test]
    fn submit_git_from_flags_live_files() {
        let created = PR_JSON
            .replace("\"number\": 122", "\"number\": 123")
            .replace("change_review_state", "Update foo")
            .replace("\"ref\": \"change-review-state\"", "\"ref\": \"main\"")
            .replace(
                "\"label\": \"scarabeusiv:change-review-state\"",
                "\"label\": \"scarabeus_iv:main\"",
            )
            .replace(
                "\"full_name\": \"scarabeusiv/geectl\"",
                "\"full_name\": \"scarabeus_iv/geectl\"",
            );
        let http = flags_fork_gets(FakeHttp::new())
            .with_post(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls",
                &created,
            )
            .with_get(&open_prs_url("openSUSE", "geectl"), "[]")
            .with_get(
                "https://src.opensuse.org/api/v1/user",
                &whoami_json("scarabeusiv"),
            );
        let gitea = gitea_client(&http);
        let outcome = act_client(None, Some(&gitea))
            .submit_git_from_flags(&flags_submit_filing(), &DryRun::new(false))
            .unwrap();
        assert_eq!(
            outcome.submitted,
            Some(Submitted {
                reference: PullRequestRef::Gitea {
                    owner: "openSUSE".to_string(),
                    repo: "geectl".to_string(),
                    number: 123,
                },
                superseded: vec![],
                provenance: Some(SubmittedProvenance {
                    source_repo: "scarabeus_iv/geectl".to_string(),
                    source_branch: "main".to_string(),
                    base_repo: "openSUSE/geectl".to_string(),
                    base_branch: "main".to_string(),
                    instance: "https://src.opensuse.org".to_string(),
                }),
                freshness: None,
                warnings: vec![],
                validator_findings: Vec::new(),
                validator_skipped: Vec::new(),
            })
        );
        let SubmitTarget::Gitea {
            owner,
            repo,
            options,
        } = &outcome.target
        else {
            panic!("a flags-only filing must resolve a Gitea target");
        };
        assert_eq!(owner, "openSUSE");
        assert_eq!(repo, "geectl");
        assert_eq!(options.head, "scarabeus_iv:main");
        assert_eq!(options.base, "main");
        assert_eq!(options.title, "Update foo");
        assert_eq!(http.get_calls().len(), 5);
        assert!(outcome.warnings.is_empty());
        let posts = http.post_calls();
        assert_eq!(posts.len(), 1);
        assert_eq!(
            posts[0].0,
            "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls"
        );
        assert!(posts[0].1.contains("\"head\":\"scarabeus_iv:main\""));
        assert!(posts[0].1.contains("\"title\":\"Update foo\""));
    }

    #[test]
    fn submit_git_from_flags_refuses_a_bare_head() {
        let http = FakeHttp::new();
        let gitea = gitea_client(&http);
        let mut filing = flags_submit_filing();
        filing.head = Some("main".to_string());
        let err = act_client(None, Some(&gitea))
            .submit_git_from_flags(&filing, &DryRun::new(true))
            .expect_err("a bare --head without a working copy must fail closed");
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.to_string().contains("bare --head"));
        assert!(http.get_calls().is_empty());
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn submit_git_from_flags_refuses_a_head_whose_repo_is_not_a_fork() {
        let standalone = flags_fork_json().replace(
            "\"parent\": {\"owner\": {\"login\": \"openSUSE\"}, \"name\": \"geectl\", \"full_name\": \"openSUSE/geectl\"}",
            "\"parent\": null",
        );
        assert!(standalone.contains("\"parent\": null"));
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/scarabeus_iv/geectl",
                &standalone,
            )
            .with_get(
                "https://src.opensuse.org/api/v1/users/scarabeus_iv/repos?page=1&limit=50",
                "[]",
            );
        let gitea = gitea_client(&http);
        let err = act_client(None, Some(&gitea))
            .submit_git_from_flags(&flags_submit_filing(), &DryRun::new(true))
            .expect_err("a head from a repo that is not a fork must fail closed");
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.to_string().contains("not a fork"));
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn submit_git_from_flags_refuses_a_head_whose_repo_is_a_fork_of_another_target() {
        let other_parent = flags_fork_json().replace(
            "\"full_name\": \"openSUSE/geectl\"}",
            "\"full_name\": \"openSUSE/other\"}",
        );
        assert!(other_parent.contains("\"full_name\": \"openSUSE/other\""));
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/scarabeus_iv/geectl",
                &other_parent,
            )
            .with_get(
                "https://src.opensuse.org/api/v1/users/scarabeus_iv/repos?page=1&limit=50",
                "[]",
            );
        let gitea = gitea_client(&http);
        let err = act_client(None, Some(&gitea))
            .submit_git_from_flags(&flags_submit_filing(), &DryRun::new(true))
            .expect_err("a head from a fork of another repo must fail closed");
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.to_string()
                .contains("it is not the parent of the head repo")
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn submit_git_from_flags_refuses_a_missing_base() {
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/scarabeus_iv/geectl",
                &flags_fork_json(),
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/scarabeus_iv/geectl/branches/main",
                &branch_json(
                    "main",
                    "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa",
                ),
            )
            .with_get_error(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/branches/main",
                ErrorKind::NotFound,
            );
        let gitea = gitea_client(&http);
        let err = act_client(None, Some(&gitea))
            .submit_git_from_flags(&flags_submit_filing(), &DryRun::new(true))
            .expect_err("a base the target does not carry must fail closed");
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.to_string()
                .contains("does not exist on openSUSE/geectl")
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn submit_git_from_flags_refuses_a_missing_head_branch() {
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/scarabeus_iv/geectl",
                &flags_fork_json(),
            )
            .with_get_error(
                "https://src.opensuse.org/api/v1/repos/scarabeus_iv/geectl/branches/main",
                ErrorKind::NotFound,
            );
        let gitea = gitea_client(&http);
        let err = act_client(None, Some(&gitea))
            .submit_git_from_flags(&flags_submit_filing(), &DryRun::new(true))
            .expect_err("a head branch the fork does not carry must fail closed");
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.to_string()
                .contains("the head branch main does not exist on scarabeus_iv/geectl")
        );
        assert!(err.to_string().contains("push the head to the fork first"));
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn submit_git_from_flags_refuses_a_head_with_no_fork_of_the_target() {
        // The derived name 404s and the owner's repo list holds no
        // fork of the target under any name: the fork-first remedy
        // stands.
        let http = FakeHttp::new()
            .with_get_error(
                "https://src.opensuse.org/api/v1/repos/scarabeus_iv/geectl",
                ErrorKind::NotFound,
            )
            .with_get(
                "https://src.opensuse.org/api/v1/users/scarabeus_iv/repos?page=1&limit=50",
                "[]",
            );
        let gitea = gitea_client(&http);
        let err = act_client(None, Some(&gitea))
            .submit_git_from_flags(&flags_submit_filing(), &DryRun::new(true))
            .expect_err("a head whose owner holds no fork of the target must fail closed");
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.to_string().contains("does not exist on this instance"));
        assert!(err.to_string().contains("fork openSUSE/geectl first"));
        assert!(http.post_calls().is_empty());
        assert_eq!(http.get_calls().len(), 2);
    }

    #[test]
    fn submit_git_from_flags_refuses_a_head_whose_owner_does_not_exist() {
        // The derived name 404s and the owner's repo list 404s too
        // (a typo'd owner holds no visible repos): the fork-first
        // remedy stands, not the raw list 404.
        let http = FakeHttp::new()
            .with_get_error(
                "https://src.opensuse.org/api/v1/repos/scarabeus_iv/geectl",
                ErrorKind::NotFound,
            )
            .with_get_error(
                "https://src.opensuse.org/api/v1/users/scarabeus_iv/repos?page=1&limit=50",
                ErrorKind::NotFound,
            );
        let gitea = gitea_client(&http);
        let err = act_client(None, Some(&gitea))
            .submit_git_from_flags(&flags_submit_filing(), &DryRun::new(true))
            .expect_err(
                "a head whose owner does not exist must fail closed with the fork-first remedy",
            );
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.to_string().contains("does not exist on this instance"));
        assert!(err.to_string().contains("fork openSUSE/geectl first"));
        assert!(http.post_calls().is_empty());
        assert_eq!(http.get_calls().len(), 2);
    }

    #[test]
    fn submit_git_from_flags_files_from_a_renamed_fork_after_a_redirect() {
        // The derived name 301s — Gitea redirects a renamed repo to
        // its new name — and the list fallback resolves the fork
        // under its renamed name, like the 404 case.
        let http = FakeHttp::new()
            .with_get_error(
                "https://src.opensuse.org/api/v1/repos/scarabeus_iv/geectl",
                ErrorKind::Redirect,
            )
            .with_get(
                "https://src.opensuse.org/api/v1/users/scarabeus_iv/repos?page=1&limit=50",
                &format!("[{}]", flags_renamed_fork_json()),
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/scarabeus_iv/renamed/branches/main",
                &branch_json(
                    "main",
                    "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa",
                ),
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/branches/main",
                &branch_json(
                    "main",
                    "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa",
                ),
            )
            .with_get(&open_prs_url("openSUSE", "geectl"), "[]")
            .with_get(
                "https://src.opensuse.org/api/v1/user",
                &whoami_json("scarabeusiv"),
            );
        let gitea = gitea_client(&http);
        let outcome = act_client(None, Some(&gitea))
            .submit_git_from_flags(&flags_submit_filing(), &DryRun::new(true))
            .unwrap();
        assert_eq!(outcome.submitted, None);
        let SubmitTarget::Gitea {
            owner,
            repo,
            options,
        } = &outcome.target
        else {
            panic!("a flags-only filing from a renamed fork must resolve a Gitea target");
        };
        assert_eq!(owner, "openSUSE");
        assert_eq!(repo, "geectl");
        assert_eq!(options.head, "scarabeus_iv:main");
        assert_eq!(options.base, "main");
        assert!(http.post_calls().is_empty());
        assert_eq!(http.get_calls().len(), 6);
    }

    #[test]
    fn submit_git_from_flags_files_from_a_renamed_fork() {
        // The derived name 404s, but the owner's repo list holds
        // the fork under its renamed name: the filing reads the
        // head branch on the renamed fork and plans as usual.
        let http = FakeHttp::new()
            .with_get_error(
                "https://src.opensuse.org/api/v1/repos/scarabeus_iv/geectl",
                ErrorKind::NotFound,
            )
            .with_get(
                "https://src.opensuse.org/api/v1/users/scarabeus_iv/repos?page=1&limit=50",
                &format!("[{}]", flags_renamed_fork_json()),
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/scarabeus_iv/renamed/branches/main",
                &branch_json(
                    "main",
                    "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa",
                ),
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/branches/main",
                &branch_json(
                    "main",
                    "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa",
                ),
            )
            .with_get(&open_prs_url("openSUSE", "geectl"), "[]")
            .with_get(
                "https://src.opensuse.org/api/v1/user",
                &whoami_json("scarabeusiv"),
            );
        let gitea = gitea_client(&http);
        let outcome = act_client(None, Some(&gitea))
            .submit_git_from_flags(&flags_submit_filing(), &DryRun::new(true))
            .unwrap();
        assert_eq!(outcome.submitted, None);
        let SubmitTarget::Gitea {
            owner,
            repo,
            options,
        } = &outcome.target
        else {
            panic!("a flags-only filing from a renamed fork must resolve a Gitea target");
        };
        assert_eq!(owner, "openSUSE");
        assert_eq!(repo, "geectl");
        assert_eq!(options.head, "scarabeus_iv:main");
        assert_eq!(options.base, "main");
        assert!(http.post_calls().is_empty());
        assert_eq!(http.get_calls().len(), 6);
    }

    #[test]
    fn submit_git_from_flags_live_without_a_token_fails_at_construction() {
        // No client can be built without a token, so a live
        // flags-only filing never reaches the submit: construction
        // refuses before any backend is contacted.
        let http = FakeHttp::new();
        let err = GiteaClient::with_base(&http, "https://src.opensuse.org", Credentials::None)
            .err()
            .expect("a credential-less client must refuse");
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        assert!(http.get_calls().is_empty());
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn submit_git_from_flags_refuses_a_malformed_repo() {
        // The flag validation runs before any backend is contacted:
        // a malformed --repo reports the flag, never a credential error.
        let http = FakeHttp::new();
        let gitea = gitea_client(&http);
        let mut filing = flags_submit_filing();
        filing.repo = Some("not-a-repo".to_string());
        let err = act_client(None, Some(&gitea))
            .submit_git_from_flags(&filing, &DryRun::new(false))
            .expect_err("a malformed --repo must report the flag, not a credential error");
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.to_string().contains("invalid Gitea repository"));
        assert!(http.get_calls().is_empty());
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn submit_git_from_flags_refuses_a_malformed_head() {
        // The head label validates before any backend is contacted:
        // a qualified head with an empty branch reports the flag,
        // never a credential error.
        let http = FakeHttp::new();
        let gitea = gitea_client(&http);
        let mut filing = flags_submit_filing();
        filing.head = Some("scarabeus_iv:".to_string());
        let err = act_client(None, Some(&gitea))
            .submit_git_from_flags(&filing, &DryRun::new(false))
            .expect_err("a malformed --head must report the flag, not a credential error");
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.to_string().contains("expected owner:branch"));
        assert!(http.get_calls().is_empty());
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn submit_git_from_flags_refuses_a_head_with_two_colons() {
        // The head shape is exactly one `:`: a second colon names no
        // branch, so it reports the shape instead of reaching the
        // fork/branch verification, which would 404 on the branch.
        let http = FakeHttp::new();
        let gitea = gitea_client(&http);
        let mut filing = flags_submit_filing();
        filing.head = Some("scarabeus_iv:feature:extra".to_string());
        let err = act_client(None, Some(&gitea))
            .submit_git_from_flags(&filing, &DryRun::new(false))
            .expect_err("a --head with two colons must report the shape, not 404");
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.to_string().contains("expected owner:branch"));
        assert!(http.get_calls().is_empty());
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn submit_git_from_flags_refuses_a_head_with_an_empty_owner() {
        // An empty owner names no fork, so it reports the shape
        // instead of reaching the fork verification, which would 404.
        let http = FakeHttp::new();
        let gitea = gitea_client(&http);
        let mut filing = flags_submit_filing();
        filing.head = Some(":feature".to_string());
        let err = act_client(None, Some(&gitea))
            .submit_git_from_flags(&filing, &DryRun::new(false))
            .expect_err("a --head with an empty owner must report the shape, not 404");
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.to_string().contains("expected owner:branch"));
        assert!(http.get_calls().is_empty());
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn submit_git_from_flags_refuses_a_head_with_only_a_colon() {
        // A lone `:` is both empty sides at once, so it reports the
        // shape like each side does separately.
        let http = FakeHttp::new();
        let gitea = gitea_client(&http);
        let mut filing = flags_submit_filing();
        filing.head = Some(":".to_string());
        let err = act_client(None, Some(&gitea))
            .submit_git_from_flags(&filing, &DryRun::new(false))
            .expect_err("a --head of only a colon must report the shape, not 404");
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.to_string().contains("expected owner:branch"));
        assert!(http.get_calls().is_empty());
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn submit_from_checkout_refuses_a_malformed_qualified_head() {
        // With a working copy a bare head is the current branch, but
        // an explicit qualified head is checked the same way as the
        // flags path: a malformed one reports the shape before any
        // network read, instead of failing later in phase two.
        let (_dir, wc) = git_submit_checkout();
        let http = FakeHttp::new();
        let gitea = gitea_client(&http);
        let mut filing = gitea_submit_filing();
        filing.head = Some("scarabeus_iv:main:extra".to_string());
        let err = act_client(None, Some(&gitea))
            .submit_from_checkout(
                &wc,
                &filing,
                Some(&SecretValue::from("test-token")),
                None,
                &DryRun::new(true),
            )
            .expect_err("a malformed qualified --head with a checkout must report the shape");
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.to_string().contains("expected owner:branch"));
        assert!(http.get_calls().is_empty());
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn submit_git_from_flags_refuses_a_malformed_base() {
        // The base branch name validates before any backend is contacted too.
        let http = FakeHttp::new();
        let gitea = gitea_client(&http);
        let mut filing = flags_submit_filing();
        filing.base = Some("bad branch".to_string());
        let err = act_client(None, Some(&gitea))
            .submit_git_from_flags(&filing, &DryRun::new(false))
            .expect_err("a malformed --base must report the flag, not a credential error");
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.to_string().contains("invalid git branch name"));
        assert!(http.get_calls().is_empty());
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn submit_git_from_flags_refuses_missing_flags() {
        let http = FakeHttp::new();
        let gitea = gitea_client(&http);
        let cases = [
            (
                "--repo",
                SubmitFiling {
                    repo: None,
                    ..flags_submit_filing()
                },
            ),
            (
                "--head",
                SubmitFiling {
                    head: None,
                    ..flags_submit_filing()
                },
            ),
            (
                "--base",
                SubmitFiling {
                    base: None,
                    ..flags_submit_filing()
                },
            ),
        ];
        for (flag, filing) in cases {
            let err = act_client(None, Some(&gitea))
                .submit_git_from_flags(&filing, &DryRun::new(true))
                .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidInput);
            assert!(err.to_string().contains(flag));
            assert!(err.to_string().contains("without a working copy"));
        }
        assert!(http.get_calls().is_empty());
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn target_revision_lookup_flattens_an_invalid_target_name_in_the_diagnostic() {
        // A target name that fails validation still reaches the failed-lookup
        // diagnostic: the names come from the action with no validation, so
        // the line must carry them flattened, never raw — a newline in the
        // project name must not split the debug line.
        let http = FakeHttp::new();
        let obs = obs_client(&http);
        let (debug, lines) = Debug::captured(true, false);
        let mut pull_request = PullRequest {
            reference: PullRequestRef::Obs(127),
            title: String::new(),
            description: String::new(),
            author: String::new(),
            status: PullRequestStatus::Open,
            draft: false,
            merged: false,
            mergeable: None,
            merge_base: None,
            source: endpoint("home:foo/bar"),
            target: endpoint("bad\nproject/pkg"),
            action_count: 1,
            actions: vec![PullRequestAction {
                kind: "submit".to_string(),
                source: endpoint("home:foo/bar"),
                target: endpoint("bad\nproject/pkg"),
            }],
            reviews: vec![],
            labels: vec![],
        };
        let actions = [RequestAction::Submit {
            source_project: "home:foo".to_string(),
            source_package: "bar".to_string(),
            source_rev: None,
            target_project: Some("bad\nproject".to_string()),
            target_package: Some("pkg".to_string()),
            sourceupdate: None,
            updatelink: false,
            makeoriginolder: false,
            acceptinfo: None,
        }];
        resolve_target_revisions(&obs, &actions, &mut pull_request, &debug);
        assert!(pull_request.target.commit.is_none());
        let lines = lines.lock().unwrap();
        assert!(
            lines.iter().any(|line| line.contains("bad project/pkg")),
            "the diagnostic names the flattened target: {lines:?}"
        );
        assert!(
            lines.iter().all(|line| !line.contains("bad\nproject")),
            "no debug line carries the raw invalid name: {lines:?}"
        );
    }
}
