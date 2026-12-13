//! The pull-request handle vocabulary: the backend-neutral handle,
//! the unified status, the endpoint shape, and the filed-provenance
//! record. None of these types depends on the working copy or on the
//! pull-request surface, so `working_copy` reads them from here
//! instead of from `pull_request`.
//!
//! The update-target read shape lives here too: the status and the
//! target endpoint a git update resolves from. The read itself
//! arrives in `working_copy` as a closure from the caller, so the
//! working copy never constructs a pull-request client.
use crate::error::{ErrorKind, GeectlError};
use crate::gitea::validate_gitea_name;
use crate::obs::request::validate_request_id;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;

/// A pull request, named by a backend-neutral handle. The backend kind is
/// the variant; the id is the payload. An OBS request id is globally
/// unique; a Gitea PR number is unique per repo, so the Gitea variant
/// carries the repo with it. The handle carries no host: the configured
/// instance supplies it.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(into = "String", try_from = "String")]
pub enum PullRequestRef {
    /// An OBS submit request, by its number.
    Obs(u64),
    /// A Gitea pull request, by repo and number on the configured instance.
    Gitea {
        /// The repo owner.
        owner: String,
        /// The repo name.
        repo: String,
        /// The pull request number.
        number: u64,
    },
}

impl fmt::Display for PullRequestRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PullRequestRef::Obs(id) => write!(f, "obs:{id}"),
            PullRequestRef::Gitea {
                owner,
                repo,
                number,
            } => write!(f, "gitea:{owner}/{repo}#{number}"),
        }
    }
}

impl From<PullRequestRef> for String {
    fn from(value: PullRequestRef) -> Self {
        value.to_string()
    }
}

impl FromStr for PullRequestRef {
    type Err = GeectlError;

    /// Parse the one text form: `obs:<id>` or
    /// `gitea:<owner>/<repo>#<number>`. Anything else is an invalid
    /// input naming the handle.
    fn from_str(input: &str) -> Result<Self, Self::Err> {
        if let Some(id) = input.strip_prefix("obs:") {
            return Ok(PullRequestRef::Obs(validate_request_id(id)?));
        }
        if let Some(rest) = input.strip_prefix("gitea:") {
            let (repo_part, number) = rest.split_once('#').ok_or_else(|| {
                GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!("invalid pull-request handle: {input:?}"),
                )
            })?;
            let (owner, repo) = repo_part.split_once('/').ok_or_else(|| {
                GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!("invalid pull-request handle: {input:?}"),
                )
            })?;
            validate_gitea_name(owner, "owner")?;
            validate_gitea_name(repo, "repo")?;
            let number = validate_request_id(number).map_err(|_| {
                GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!("invalid Gitea pull-request number: {number:?}"),
                )
            })?;
            return Ok(PullRequestRef::Gitea {
                owner: owner.to_string(),
                repo: repo.to_string(),
                number,
            });
        }
        Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!("invalid pull-request handle: {input:?}"),
        ))
    }
}

impl TryFrom<String> for PullRequestRef {
    type Error = GeectlError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        value.parse()
    }
}

/// The unified state of a pull request: the union of both backends'
/// states. A Gitea close carries no recorded outcome, so it reads as
/// `Closed`, never as `Declined` or `Withdrawn`: the decline and the
/// withdrawal are different operations with different OBS mappings, and
/// the Gitea side records neither.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PullRequestStatus {
    /// Open for review: OBS `new`/`review`, Gitea `open`.
    Open,
    /// Landed: OBS `accepted`, Gitea closed and merged.
    Merged,
    /// Refused: OBS `declined`. Gitea has no PR state for this.
    Declined,
    /// Withdrawn by its creator: OBS `revoked`. Gitea has no PR state
    /// for this.
    Withdrawn,
    /// Closed without merging: Gitea closed, not merged. OBS has
    /// no closed state: its declined requests read as `declined`,
    /// so OBS never returns `closed`.
    Closed,
    /// Replaced by a newer request: OBS `superseded`. Gitea has no
    /// PR state for this.
    Superseded,
    /// Deleted: OBS `deleted`. Gitea has no PR state for this.
    Deleted,
}

impl PullRequestStatus {
    /// The lowercase spelling of this state, as it appears in JSON and
    /// in `--state` filters.
    pub fn as_str(&self) -> &'static str {
        match self {
            PullRequestStatus::Open => "open",
            PullRequestStatus::Merged => "merged",
            PullRequestStatus::Declined => "declined",
            PullRequestStatus::Withdrawn => "withdrawn",
            PullRequestStatus::Closed => "closed",
            PullRequestStatus::Superseded => "superseded",
            PullRequestStatus::Deleted => "deleted",
        }
    }

    /// The unified state of a Gitea pull request: `state` is the wire
    /// `state` (`open`/`closed`), `merged` the wire `merged` flag. An
    /// unknown wire state is a server error naming the state.
    pub fn from_gitea(state: &str, merged: bool) -> Result<Self, GeectlError> {
        match (state, merged) {
            ("open", _) => Ok(PullRequestStatus::Open),
            ("closed", true) => Ok(PullRequestStatus::Merged),
            ("closed", false) => Ok(PullRequestStatus::Closed),
            _ => Err(GeectlError::new(
                ErrorKind::ServerError,
                format!("unknown Gitea pull-request state: {state:?}"),
            )),
        }
    }
}

impl FromStr for PullRequestStatus {
    type Err = GeectlError;

    /// Parse the lowercase spelling (`open`, `merged`, …). Anything
    /// else is an invalid input naming the state.
    fn from_str(input: &str) -> Result<Self, Self::Err> {
        match input {
            "open" => Ok(PullRequestStatus::Open),
            "merged" => Ok(PullRequestStatus::Merged),
            "declined" => Ok(PullRequestStatus::Declined),
            "withdrawn" => Ok(PullRequestStatus::Withdrawn),
            "closed" => Ok(PullRequestStatus::Closed),
            "superseded" => Ok(PullRequestStatus::Superseded),
            "deleted" => Ok(PullRequestStatus::Deleted),
            _ => Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("unknown pull-request state: {input:?}"),
            )),
        }
    }
}

/// One endpoint of a pull request: the repository it comes from or goes
/// to.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PullRequestEndpoint {
    /// `project/package` on OBS, `owner/repo` on Gitea.
    #[serde(default)]
    pub repository: String,
    /// The branch, on Gitea; `None` on OBS.
    #[serde(default)]
    pub branch: Option<String>,
    /// The head/base SHA on Gitea; the OBS source revision when the
    /// action carries one; the OBS target package's current srcmd5
    /// as of the `show` that resolved it — a current, `show`-only
    /// value, not a pinned revision: the list shape and the status
    /// re-read after an act carry no target revision.
    #[serde(default)]
    pub commit: Option<String>,
}

/// The submit-time provenance of a filed Gitea pull request: the
/// coordinates `pull-request cleanup` verifies the recorded pull
/// request against before wiping the checkout's build roots. The
/// source and base come from the create answer, so a checkout
/// re-pointed after filing cannot launder another pull request
/// into the record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubmittedProvenance {
    /// The fork repo the pull request was filed from (`owner/repo`).
    pub source_repo: String,
    /// The branch the pull request was filed from.
    pub source_branch: String,
    /// The repo the pull request targets (`owner/repo`).
    pub base_repo: String,
    /// The branch the pull request targets.
    pub base_branch: String,
    /// The Gitea instance base URL the pull request was filed on.
    pub instance: String,
}

/// The pull-request read a git update resolves from: the unified
/// status and the target endpoint. A closed pull request carries no
/// base to update onto, so the status decides whether the endpoint
/// is read at all.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PullRequestTarget {
    /// The unified status of the pull request.
    pub status: PullRequestStatus,
    /// Where the change goes to: the base repo, branch, and commit.
    pub target: PullRequestEndpoint,
}
