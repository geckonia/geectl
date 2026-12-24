//! The Gitea operations for git-backed packages: repo read, fork,
//! repo delete, repo list, repo create, repo edit, branch read and branch head,
//! maintainership read, and the `branch` composite (Gitea fork +
//! OBS `cmd=fork`) behind the uniform flow.
//!
//! The client is internal plumbing, not the user-facing surface:
//! the uniform flow verbs (`branch`, `submit`, …) are what an agent
//! calls, and the `Gitea*` types never appear in a uniform-flow
//! signature. The module is public so the live harness can exercise
//! the typed operations against a real server; the uniform flow
//! itself dispatches to this client internally on the backend kind
//! recorded at checkout.
//!
//! Wire rules: JSON via `serde` `Deserialize`, unknown fields
//! ignored — the structs tolerate a newer Gitea than the pinned
//! test image (1.24.7, `tests/gitea/provision.sh`) without
//! breaking. Only the fields each operation needs are modelled.
//! The `HttpClient` trait is reused as-is (`get_with`,
//! `post_json_with`, `patch_json_with`, `delete`); the Gitea client
//! adds no transport of its own. Gitea answers fork creation with 202 and the created
//! fork is NOT verified by the response alone — the fork is
//! re-read and its `parent` checked before success is reported.
//!
//! Auth is a Bearer token (the Gitea API takes no other HTTP
//! auth); construction fails closed when no token is configured.
//! The credentials held here are the single source for every call
//! the client makes: `get_with`, `post_json_with`, and `delete` all
//! take them explicitly, so the client never consults the HTTP
//! client's own auth provider. A client built with
//! [`GiteaClient::with_base_resolved`] carries the credentials
//! resolved for its own base URL (see
//! [`crate::auth::resolve_gitea_bearer_for_url`]), so two clients
//! for two instances carry different credentials, and no call can
//! silently authenticate as someone else.

use crate::auth::{
    Credentials, EnvGiteaAuth, FileReader, GITEA_TOKEN_FILE_VAR, GITEA_TOKEN_VAR, SecretValue,
    VarLookup, alias_for_url, dispatch_for_call, gitea_alias_vars, resolve_gitea_bearer_for_url,
    same_api_url,
};
use crate::branch_marker::BranchMarker;
use crate::branch_marker::format_branch_marker;
use crate::branch_marker::parse_branch_marker;
use crate::branch_marker::validate_git_branch_name;
use crate::config::{self, DEFAULT_GITEA_URL};
use crate::debug::{Debug, flatten_one_line, strip_terminal_controls};
use crate::error::ErrorKind;
use crate::error::GeectlError;
use crate::http::HttpClient;
use crate::http::is_loopback_url;
use crate::maintainership::{Maintainership, parse_maintainership};
use crate::obs::BuildResults;
use crate::obs::CleanupStep;
use crate::obs::CreatePackageOptions;
use crate::obs::DeleteProjectOptions;
use crate::obs::DryRun;
use crate::obs::ObsClient;
use crate::obs::Repository;
use crate::obs::ResultsQuery;
use crate::obs::ScmHead;
use crate::obs::maintenance::{GuardRoute, refuse_maintained_product_target};
use crate::obs::request::validate_comment_body;
use crate::obs::{MaintainershipReadError, MaintainershipReader};
use crate::obs_name::valid_obs_name;
use crate::plan::{force_suffix, truncate_plan_text};
use crate::url::UrlBuilder;
use crate::url::build_url;
use crate::url::is_bare_authority;
use crate::url::normalize_authority;
use crate::url::normalize_repo_url;
use crate::url::percent_decode;
use crate::url::validate_bare_base;
use serde::Deserialize;
use serde::Deserializer;
use serde::Serialize;
use std::collections::{BTreeMap, HashMap, HashSet};

/// A Gitea user: the login, full name, and email. The user search
/// (`GET /api/v1/users/search`) answers all three; the fork
/// target-owner resolution reads the login alone from `GET
/// /api/v1/user`. Full name and email are empty when the account
/// sets none — the server always sends the keys.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct GiteaUser {
    /// The login name.
    pub login: String,
    /// The full name, empty when unset.
    #[serde(default)]
    pub full_name: String,
    /// The email address, empty when hidden or unset.
    #[serde(default)]
    pub email: String,
}

/// A Gitea search response: the `ok` flag plus the `data` page.
/// The search endpoints (`/api/v1/repos/search`,
/// `/api/v1/users/search`) wrap the page in this object instead of
/// answering a bare array like the list endpoints.
#[derive(Debug, Deserialize)]
struct SearchResults<T> {
    ok: bool,
    data: Vec<T>,
}

/// A Gitea account (owner): only the login is modelled.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct GiteaOwner {
    /// The login name.
    pub login: String,
}

/// A Gitea organization, as `GET /api/v1/orgs/{org}` answers it:
/// the login and the display name. Only the login is verified —
/// the read exists to prove the org exists, not to carry its
/// profile. A field the operation does not need is not parsed.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct GiteaOrganization {
    /// The org login (`username` on the wire).
    #[serde(rename = "username")]
    pub login: String,
    /// The display name, empty when unset.
    #[serde(default, rename = "full_name")]
    pub full_name: String,
}

/// The parent of a fork: only the identity is modelled — the fork
/// verification compares the parent's full name with the source.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct GiteaParent {
    /// The parent's owner.
    pub owner: GiteaOwner,
    /// The parent's repo name.
    pub name: String,
    /// The parent's `owner/name`.
    pub full_name: String,
}

/// A Gitea repository: only the fields the operations need are modelled — identity, parent, default
/// branch, privacy, description and website (the repo edit reads
/// them back), the clone URLs the fork result returns, and the
/// token owner's permissions (the push check reads them). A
/// field the operation does not need is not parsed.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct GiteaRepository {
    /// The repo's owner.
    pub owner: GiteaOwner,
    /// The repo name.
    pub name: String,
    /// `owner/name`.
    pub full_name: String,
    /// The repo this one was forked from, when it is a fork.
    #[serde(default)]
    pub parent: Option<GiteaParent>,
    /// The repo's default branch.
    pub default_branch: String,
    /// Whether the repo is private.
    pub private: bool,
    /// The repo's short description, when the server sent one.
    #[serde(default)]
    pub description: Option<String>,
    /// The repo's website URL, when the server sent one.
    #[serde(default)]
    pub website: Option<String>,
    /// The HTTPS clone URL.
    pub clone_url: String,
    /// The SSH clone URL.
    pub ssh_url: String,
    /// The token owner's permissions on the repo, when the server
    /// sent them. Absent on reads that do not answer them.
    #[serde(default)]
    pub permissions: Option<GiteaPermissions>,
}

/// The token owner's permissions on a repository, as the repo
/// read answers them: whether the token owner administers the
/// repo, can push to it, and can pull it. The booleans default
/// when the server omits one, so a permissions object that names
/// only push still parses.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct GiteaPermissions {
    /// Whether the token owner administers the repo.
    #[serde(default)]
    pub admin: bool,
    /// Whether the token owner can push to the repo.
    #[serde(default)]
    pub push: bool,
    /// Whether the token owner can pull the repo.
    #[serde(default)]
    pub pull: bool,
}

/// Options for the Gitea-side fork step (`fork_repo`).
#[derive(Debug, Clone, Default)]
pub struct ForkRepoOptions {
    /// Name for the fork; defaults to the source repo name.
    pub new_name: Option<String>,
    /// Organization to fork into; defaults to the token owner's
    /// account.
    pub organization: Option<String>,
}

/// Default first-build wait for the `branch` composite, in seconds:
/// ten minutes covers the sync, the scheduling, and the compile of a
/// typical first build; a slower build reports as still running
/// instead of failing the branch.
const DEFAULT_FIRST_BUILD_DEADLINE_SECS: u64 = 600;

/// Options for the `branch` composite (Gitea fork + OBS `cmd=fork`).
#[derive(Debug, Clone, Default)]
pub struct ForkOptions {
    /// Name for the fork; defaults to the source repo name.
    pub new_repo_name: Option<String>,
    /// Organization to fork into; defaults to the token owner's
    /// account.
    pub organization: Option<String>,
    /// Branch to fork from and name in the fork's scmsync URL (the
    /// explicit `--git-branch`); defaults to the source branch.
    pub fork_branch: Option<String>,
    /// Fork from the named project/package even when it has a devel
    /// project.
    pub no_devel_project: bool,
    /// OBS target project for the fork; defaults to the server
    /// default (`home:<user>:branches:<project>`).
    pub target_project: Option<String>,
    /// OBS target package for the fork; defaults to the package
    /// name.
    pub target_package: Option<String>,
    /// Deadline in seconds for the first-build wait after the fork
    /// and the repository copy: the composite reports the first
    /// build once it settles, or the latest state once the deadline
    /// passes. 0 skips the wait. Defaults to 600 when unset.
    pub first_build_deadline_secs: Option<u64>,
}

/// The result of the `branch` composite: the fork repo, the scmsync
/// URL the OBS side syncs from, the OBS target project/package, and
/// the clone URLs for the agent's own `git clone`. No local clone
/// is made. Plain fields only — no `Gitea*` type leaks into the
/// uniform-flow result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForkResult {
    /// The fork's owner (the token owner, or the organization).
    pub owner: String,
    /// The fork's repo name.
    pub repo: String,
    /// The branch named in the fork's scmsync URL.
    pub branch: String,
    /// The scmsync URL the OBS fork syncs from.
    pub scmsync: String,
    /// The OBS project the fork lives in.
    pub target_project: String,
    /// The OBS package the fork lives in.
    pub target_package: String,
    /// The HTTPS clone URL of the fork.
    pub clone_url: String,
    /// The SSH clone URL of the fork.
    pub ssh_url: String,
    /// The first build of the branched package, as the composite
    /// reports it after the fork and the repository copy.
    pub first_build: FirstBuild,
}

/// The first build of a branched package, as the `branch` composite
/// reports it: the settled matrix, the latest matrix when the
/// deadline passed with the build still running, or the unreadable
/// state when the build could not be read at all. A branch whose
/// source carries no repositories, or a project fork, has no single
/// first build to report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FirstBuild {
    /// The first build settled within the deadline.
    Settled(BuildResults),
    /// The deadline passed with the build still running: the latest
    /// matrix, read once more after the timeout. The branch stands —
    /// a slow build is not a branch failure.
    StillRunning(BuildResults),
    /// The wait was skipped (`--first-build-deadline-secs 0`).
    NotWaited,
    /// The source project carries no repositories: nothing builds.
    NoRepositories,
    /// A project fork has no single first build: its first builds
    /// are per-package — read them with `build results` on the test
    /// project.
    ProjectFork,
    /// The build state could not be read: the wait's own read
    /// failed after the fork and the repository copies landed, so
    /// the branch stands and the unreadable state is reported
    /// alongside it — with the read error — instead of failing the
    /// branch on a read the build itself never produced.
    Unreadable(String),
}

/// Options for the `maintenance_branch` composite (Gitea fork +
/// OBS maintenance branch package via scmsync).
#[derive(Debug, Clone, Default)]
pub struct GiteaMaintenanceBranchOptions {
    /// OBS maintenance branch project for the package; defaults to
    /// the server's maintenance branch project
    /// (`home:<user>:branches:OBS_Maintained:<package>`).
    pub target_project: Option<String>,
    /// The base URL the OBS backend fetches the scmsync repo
    /// from; the fork clone URL's base when unset. Set it when
    /// the backend reaches Gitea by another name than the clone
    /// URL carries (a test instance wires the Gitea container by
    /// name while the clone URL names loopback, which the backend
    /// container cannot fetch).
    pub scmsync_base: Option<String>,
}

/// The result of the `maintenance_branch` composite: the fork, the
/// maintained branch it tracks, the scmsync URL the OBS side syncs
/// from, and the OBS maintenance branch project/package. No local
/// clone is made. Plain fields only — no `Gitea*` type leaks into
/// the uniform-flow result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GiteaMaintenanceBranchResult {
    /// The fork's owner (the token owner).
    pub owner: String,
    /// The fork's repo name (the package name).
    pub repo: String,
    /// The maintained branch the fork tracks (the release's
    /// codestream branch).
    pub branch: String,
    /// The maintained branch's head commit on the pool repo.
    pub head: String,
    /// The scmsync URL the OBS package syncs from.
    pub scmsync: String,
    /// The OBS project the maintenance branch package lives in.
    pub target_project: String,
    /// The OBS package the maintenance branch package lives in.
    pub target_package: String,
}

/// One `home:<user>:branches:*` project in a `cleanup-forks` run:
/// the project and what happened to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CleanupForkEntry {
    /// The home test project.
    pub project: String,
    /// The marker's target package, when the project carries a
    /// parsed marker.
    pub package: Option<String>,
    /// What happened to the project.
    pub outcome: CleanupForkOutcome,
}

/// What `cleanup-forks` did with one home test project. A project
/// is deleted only when its marker names a fork that no longer
/// exists on Gitea; every other shape is listed and left in place.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CleanupForkOutcome {
    /// The fork still exists; kept.
    Live { fork: String },
    /// The fork is gone; the home package and the test project were
    /// cleaned up through the shared branch-home delete.
    Deleted {
        package: CleanupStep,
        project: CleanupStep,
    },
    /// No marker line in the description; never deleted.
    Unmarked,
    /// A marker line is present but unparsable; never deleted.
    Unparsable { reason: String },
    /// The marker names another test project; never deleted.
    Mismatch { reason: String },
    /// The marker names a project fork (`_project`): no single home
    /// package to delete. `fork_obsolete` says whether the fork is
    /// still on Gitea; an obsolete project fork still needs its
    /// packages deleted by hand.
    ProjectFork { fork: String, fork_obsolete: bool },
    /// The fork existence check failed; never deleted.
    ForkCheckFailed { reason: String },
    /// The project meta read failed; never deleted.
    MetaFailed { reason: String },
}

/// The `cleanup-forks` result: the user whose branch projects were
/// listed, and one entry per `home:<user>:branches:*` project.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CleanupForksResult {
    /// The OBS user whose branch projects were listed.
    pub user: String,
    /// One entry per listed project, in project order.
    pub projects: Vec<CleanupForkEntry>,
}

/// The body of `POST /api/v1/repos/{owner}/{repo}/forks`: both
/// fields optional, both omitted when unset (the server defaults
/// the name to the source repo and the target to the token owner).
#[derive(Debug, Serialize)]
struct ForkRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    organization: Option<String>,
}

/// The head commit of a branch: only the id (the sync-verification
/// primitive) and the message are modelled.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct GiteaBranchCommit {
    /// The commit SHA.
    pub id: String,
    /// The commit message.
    #[serde(default)]
    pub message: String,
}

/// A Gitea branch: only the fields the operations need
/// are modelled — the name, the head commit, and whether the
/// branch is protected. A field the operation does not need is
/// not parsed.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct GiteaBranch {
    /// The branch name.
    pub name: String,
    /// The head commit.
    pub commit: GiteaBranchCommit,
    /// Whether the branch is protected. Required, not
    /// defaulted: the server always emits it, and a response
    /// that omits it must fail the parse rather than read the
    /// branch as unprotected.
    pub protected: bool,
}

/// One entry of a git tree: the path, mode, kind, and SHA. Only
/// the fields the tree read needs are modelled — the path, mode,
/// type, and SHA are required; the size is present on blobs and
/// zero on trees, so a server that omits it reads as no size.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct GiteaTreeEntry {
    /// The entry path, relative to the tree root.
    pub path: String,
    /// The entry mode, as the server sends it (`100644`, `040000`).
    pub mode: String,
    /// The entry kind: `blob`, `tree`, or `commit` (a submodule).
    #[serde(rename = "type")]
    pub entry_type: String,
    /// The blob size in bytes, when the server sends one: blobs
    /// carry it, trees carry zero.
    #[serde(default)]
    pub size: Option<u64>,
    /// The entry SHA: the blob SHA, the subtree SHA, or the
    /// submodule commit.
    pub sha: String,
}

/// One git blob: its SHA and its base64 content, as the blob
/// endpoint sends them. Only the fields the read needs are
/// modelled: the SHA the response is verified against, the
/// content, and its encoding — anything else the server sends is
/// ignored, like the tree entries' extra fields.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct GiteaBlob {
    /// The blob SHA.
    pub sha: String,
    /// The blob size in bytes, when the server sends one.
    #[serde(default)]
    pub size: Option<u64>,
    /// The blob content, base64-encoded.
    pub content: String,
    /// The content encoding: `base64`.
    pub encoding: String,
}

/// Why a lenient tree listing stopped short. A `repo_tree_all`
/// result that is truncated records the local cause here, so a
/// failed fetch reads differently from the page cap; `None` means
/// the server cut the listing itself or the listing is complete.
/// The page is the page the read stopped on — the page that
/// failed, hit the bound, or disagreed with the earlier pages —
/// or the last page read for a listing that ends short.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TruncationReason {
    /// A later page failed to fetch, with the original error kind.
    PageFetchFailed { page: u32, kind: ErrorKind },
    /// The listing hit the page bound with entries still unread.
    PageBound { page: u32 },
    /// A later page names a different tree than the first page.
    TreeChanged { page: u32 },
    /// A later page advertises a different total than the first.
    TotalMismatch { page: u32 },
    /// A page repeats an entry path already read.
    RepeatedPath { page: u32 },
    /// A page takes the listing past the advertised total.
    PastTotal { page: u32 },
    /// The listing ends short of the advertised total.
    ShortListing { page: u32 },
}

impl TruncationReason {
    /// Stable reason code for JSON and diagnostics.
    pub fn code(self) -> &'static str {
        match self {
            TruncationReason::PageFetchFailed { .. } => "page_fetch_failed",
            TruncationReason::PageBound { .. } => "page_bound",
            TruncationReason::TreeChanged { .. } => "tree_changed",
            TruncationReason::TotalMismatch { .. } => "total_mismatch",
            TruncationReason::RepeatedPath { .. } => "repeated_path",
            TruncationReason::PastTotal { .. } => "past_total",
            TruncationReason::ShortListing { .. } => "short_listing",
        }
    }

    /// The page the read stopped on.
    pub fn page(self) -> u32 {
        match self {
            TruncationReason::PageFetchFailed { page, .. }
            | TruncationReason::PageBound { page }
            | TruncationReason::TreeChanged { page }
            | TruncationReason::TotalMismatch { page }
            | TruncationReason::RepeatedPath { page }
            | TruncationReason::PastTotal { page }
            | TruncationReason::ShortListing { page } => page,
        }
    }

    /// One line naming why the listing stopped.
    pub fn describe(self) -> String {
        match self {
            TruncationReason::PageFetchFailed { page, kind } => {
                format!("page {page} fetch failed: {}", kind.code())
            }
            TruncationReason::PageBound { page } => {
                format!("page bound reached at page {page}")
            }
            TruncationReason::TreeChanged { page } => {
                format!("page {page} names another tree")
            }
            TruncationReason::TotalMismatch { page } => {
                format!("page {page} advertises a different total")
            }
            TruncationReason::RepeatedPath { page } => {
                format!("page {page} repeats an entry path")
            }
            TruncationReason::PastTotal { page } => {
                format!("page {page} takes the listing past the advertised total")
            }
            TruncationReason::ShortListing { page } => {
                format!("listing ends short of the advertised total after page {page}")
            }
        }
    }
}

/// A git tree: its own SHA and its entries. The SHA is the stable
/// identity of the tree contents: any change anywhere below the
/// tree changes it, so a truncated listing still stamps exactly.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct GiteaTree {
    /// The tree SHA.
    pub sha: String,
    /// The entries, in server order: the top level, or the whole
    /// tree when the read was recursive. A present `null` is an
    /// empty tree — Gitea answers `"tree": null` for an empty
    /// tree — while a missing field still fails the parse, so a
    /// response that omits the listing never reads as complete.
    #[serde(rename = "tree", deserialize_with = "empty_when_null")]
    pub entries: Vec<GiteaTreeEntry>,
    /// Whether the server cut the listing short. The page-one
    /// read returns the server's own flag for the first page;
    /// the lenient paginated read returns the verified entries
    /// so far with this set — at the page bound, when a later
    /// page fails, names another tree, disagrees with the
    /// established advertised total, or repeats a path already
    /// read, or when a listing ends short of the advertised
    /// total — while the strict read errors
    /// instead of returning a partial listing, so a returned
    /// strict tree is complete and this is false. The SHA is
    /// still exact either way.
    /// Required, not defaulted: the server always emits it, and
    /// a response that omits it must fail the parse rather than
    /// read a cut listing as complete.
    pub truncated: bool,
}

/// A lenient tree listing with the local reason it stopped short.
/// [`repo_tree_all_with_reason`] returns this; the plain
/// [`GiteaTree`] stays the public tree shape — pagination metadata
/// never becomes part of it — so existing struct literals and
/// exhaustive destructuring keep compiling. The reason is `None`
/// when the server cut the listing itself or the listing is
/// complete: no local cause was recorded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GiteaTreeWithReason {
    /// The listing itself: the verified entries read so far.
    pub tree: GiteaTree,
    /// Why the listing is truncated, when the lenient paginated
    /// read stopped it locally.
    pub truncated_reason: Option<TruncationReason>,
}

/// One page of a git-tree response: the public tree fields plus
/// the pagination metadata the paged read checks completeness
/// against. Internal, so the metadata never becomes part of the
/// public [`GiteaTree`] shape downstream code constructs and
/// destructures.
#[derive(Debug, Deserialize)]
struct GiteaTreePage {
    sha: String,
    #[serde(rename = "tree", deserialize_with = "empty_when_null")]
    entries: Vec<GiteaTreeEntry>,
    truncated: bool,
    /// The total number of entries in the tree, as the server
    /// advertises it (`total_count`): Gitea sets it before
    /// checking whether the requested page is out of range, so
    /// an out-of-range page still carries the full count. The
    /// paged read checks the entries read so far against it
    /// before calling a listing complete. Defaulted, not
    /// required: a server that omits it leaves the `truncated`
    /// flag as the only completeness signal, as before.
    #[serde(default)]
    total_count: Option<u64>,
}

impl GiteaTreePage {
    /// The public tree this page carries, pagination metadata
    /// dropped.
    fn into_tree(self) -> GiteaTree {
        GiteaTree {
            sha: self.sha,
            entries: self.entries,
            truncated: self.truncated,
        }
    }
}

/// Deserialize a tree listing: a present `null` is an empty
/// tree, a present array is its entries. A missing field never
/// reaches this function — without a `default` serde fails the
/// parse — so a response that omits the listing cannot read as
/// an empty tree.
fn empty_when_null<'de, D>(deserializer: D) -> Result<Vec<GiteaTreeEntry>, D::Error>
where
    D: Deserializer<'de>,
{
    Option::<Vec<GiteaTreeEntry>>::deserialize(deserializer)
        .map(|entries| entries.unwrap_or_default())
}

/// One commit status: the state one CI reported for a commit,
/// the context that reported it, and where to read the run.
/// Only the fields the read needs are modelled — the id, the
/// state, and the context are required; the rest defaults when
/// the server omits it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct GiteaCommitStatus {
    /// The status id.
    pub id: i64,
    /// The state: `pending`, `success`, `error`, `failure`, or `warning`.
    pub state: String,
    /// The URL of the run that reported the status, when the server sent one.
    #[serde(default)]
    pub target_url: String,
    /// The human-readable description, when the server sent one.
    #[serde(default)]
    pub description: String,
    /// The context that reported the status (the CI name).
    pub context: String,
    /// The user that reported the status, when the server sent one.
    #[serde(default)]
    pub creator: Option<GiteaUser>,
    /// When the status was created, when the server sent it.
    #[serde(default)]
    pub created_at: String,
    /// When the status was last updated, when the server sent it.
    #[serde(default)]
    pub updated_at: String,
}

/// A Gitea pull request: only the fields the read operations need
/// are modelled — identity, title and body, state and merge flags,
/// author, labels, and the head/base endpoints. A field the
/// operation does not need is not parsed. Shaped like Gitea 1.24.7
/// answers (`GET /api/v1/repos/{owner}/{repo}/pulls/{n}` and the
/// list endpoint, which answers the same objects).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct GiteaPullRequest {
    /// The pull request number, unique per repo.
    pub number: u64,
    /// The pull request title.
    pub title: String,
    /// The pull request body; `None` when the PR carries none.
    #[serde(default)]
    pub body: Option<String>,
    /// The wire state (`open`/`closed`).
    pub state: String,
    /// Whether the PR is a draft.
    #[serde(default)]
    pub draft: bool,
    /// Whether the PR is merged.
    #[serde(default)]
    pub merged: bool,
    /// Whether the PR is mergeable; `None` when the server has not
    /// computed it.
    #[serde(default)]
    pub mergeable: Option<bool>,
    /// The PR author.
    pub user: GiteaOwner,
    /// The label names on the PR.
    #[serde(default)]
    pub labels: Vec<GiteaLabel>,
    /// Where the change comes from.
    pub head: GiteaPullRequestRef,
    /// Where the change goes to.
    pub base: GiteaPullRequestRef,
    /// The merge-base commit SHA: the common ancestor of the head
    /// and base commits. `None` when the server omits it.
    #[serde(default)]
    pub merge_base: Option<String>,
    /// The web URL of the pull request, empty when omitted.
    #[serde(default)]
    pub html_url: String,
    /// When the pull request was created, empty when omitted.
    #[serde(default)]
    pub created_at: String,
    /// When the pull request was last updated, empty when
    /// omitted.
    #[serde(default)]
    pub updated_at: String,
    /// Whether maintainers of the base branch may push to the
    /// head branch.
    #[serde(default)]
    pub allow_maintainer_edit: bool,
}

/// One endpoint of a Gitea pull request: the repo, branch, and head
/// commit the change comes from or goes to.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct GiteaPullRequestRef {
    /// The branch label (`owner:branch` on a fork, the branch name
    /// otherwise).
    pub label: String,
    /// The branch name.
    #[serde(rename = "ref")]
    pub branch: String,
    /// The head/base commit SHA.
    pub sha: String,
    /// The repo the branch lives in; `None` when the fork the
    /// branch lived in is deleted.
    #[serde(default)]
    pub repo: Option<GiteaPullRequestRepo>,
}

/// The repo of a pull-request endpoint: only its full name is
/// modelled.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct GiteaPullRequestRepo {
    /// `owner/name`.
    pub full_name: String,
}

/// A Gitea label: its id and name.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct GiteaLabel {
    /// The label id, unique per repo; 0 when omitted.
    #[serde(default)]
    pub id: u64,
    /// The label name.
    pub name: String,
}

/// A Gitea issue as the global pull-request search answers it
/// (`GET /api/v1/repos/issues/search?type=pulls`): the issue
/// fields plus the `pull_request` block carrying the merged flag
/// and the `repository` block carrying the repo. The head/base
/// endpoints are not in the search answer, so a search result
/// reads with empty endpoints.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct GiteaIssue {
    /// The issue/PR number, unique per repo.
    pub number: u64,
    /// The issue title.
    pub title: String,
    /// The issue body; `None` when it carries none.
    #[serde(default)]
    pub body: Option<String>,
    /// The wire state (`open`/`closed`).
    pub state: String,
    /// The issue author.
    pub user: GiteaOwner,
    /// The label names on the issue.
    #[serde(default)]
    pub labels: Vec<GiteaLabel>,
    /// The pull-request block; `None` when the item is not a PR.
    #[serde(default)]
    pub pull_request: Option<GiteaIssuePullRequest>,
    /// The repo the issue lives in.
    pub repository: GiteaIssueRepository,
}

/// The `pull_request` block of a search item: only the merged
/// flag is modelled.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct GiteaIssuePullRequest {
    /// Whether the PR is merged.
    #[serde(default)]
    pub merged: bool,
}

/// The `repository` block of a search item: only its full name is
/// modelled.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct GiteaIssueRepository {
    /// `owner/name`.
    pub full_name: String,
}

/// A Gitea pull-request review: only the fields the read
/// operations need are modelled — the id, the reviewer, the
/// state, the body, the commit the review was recorded
/// against, the dismissed flag, and when it was submitted. Shaped
/// like Gitea 1.24.7 answers (`GET
/// /api/v1/repos/{owner}/{repo}/pulls/{n}/reviews`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct GiteaReview {
    /// The server's numeric id for this review, when the wire
    /// carries one: the review-event id a consumer records as
    /// approval evidence. Omitted when the wire carries none.
    #[serde(default)]
    pub id: Option<i64>,
    /// The reviewing user, when the review is asked of or given by
    /// one. A review asked of a team carries no user: the server
    /// sends `user: null` and a `team` object instead.
    #[serde(default)]
    pub user: Option<GiteaOwner>,
    /// The reviewing team, when the review is asked of one. Only
    /// a team review carries it; a user review leaves it unset.
    #[serde(default)]
    pub team: Option<GiteaTeam>,
    /// The wire state (`PENDING`/`REQUEST_REVIEW`/`APPROVED`/
    /// `REQUEST_CHANGES`/`COMMENT`).
    pub state: String,
    /// The review body; `None` when it carries none.
    #[serde(default)]
    pub body: Option<String>,
    /// The head commit the review was recorded against, when
    /// the server records one: a verdict is current only while
    /// the pull request head still carries this commit.
    /// `None` when the wire carries none (an outstanding ask,
    /// or a review recorded without a pin). Reads through
    /// `pr_reviews`/`pr_review` are validated and normalized
    /// to lowercase; a malformed value is a server error,
    /// never silently dropped.
    #[serde(default)]
    pub commit_id: Option<String>,
    /// Whether a maintainer dismissed the review.
    #[serde(default)]
    pub dismissed: bool,
    /// When the review was submitted; `None` when the server does
    /// not record one.
    #[serde(default)]
    pub submitted_at: Option<String>,
}

/// The review event a `pr_review` posts (`APPROVED` /
/// `REQUEST_CHANGES` / `COMMENT` on the wire).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GiteaReviewEvent {
    /// Approve the pull request.
    Approve,
    /// Ask for changes on the pull request.
    RequestChanges,
    /// Comment on the pull request without approving or asking
    /// for changes.
    Comment,
}

impl GiteaReviewEvent {
    /// The server's spelling of this event.
    pub fn as_str(&self) -> &'static str {
        match self {
            GiteaReviewEvent::Approve => "APPROVED",
            GiteaReviewEvent::RequestChanges => "REQUEST_CHANGES",
            GiteaReviewEvent::Comment => "COMMENT",
        }
    }

    /// The dry-run plan verb for this event.
    fn plan_verb(&self) -> &'static str {
        match self {
            GiteaReviewEvent::Approve => "approve",
            GiteaReviewEvent::RequestChanges => "request changes on",
            GiteaReviewEvent::Comment => "comment on the review of",
        }
    }
}

/// The merge style a `pr_merge` sends as `Do` (`merge` / `rebase` /
/// `rebase-merge` / `squash` / `fast-forward-only` on the wire).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GiteaMergeMethod {
    /// Merge commit.
    Merge,
    /// Rebase the head onto the base, no merge commit.
    Rebase,
    /// Rebase the head onto the base, then merge.
    RebaseMerge,
    /// Squash the head into one commit.
    Squash,
    /// Merge only when the head is a fast-forward of the base.
    FastForwardOnly,
}

impl GiteaMergeMethod {
    /// The server's spelling of this method.
    pub fn as_str(&self) -> &'static str {
        match self {
            GiteaMergeMethod::Merge => "merge",
            GiteaMergeMethod::Rebase => "rebase",
            GiteaMergeMethod::RebaseMerge => "rebase-merge",
            GiteaMergeMethod::Squash => "squash",
            GiteaMergeMethod::FastForwardOnly => "fast-forward-only",
        }
    }
}

impl std::str::FromStr for GiteaMergeMethod {
    type Err = GeectlError;

    /// Parse the lowercase spelling (`merge`, `rebase`, …).
    /// Anything else is an invalid input naming the method.
    fn from_str(input: &str) -> Result<Self, Self::Err> {
        match input {
            "merge" => Ok(GiteaMergeMethod::Merge),
            "rebase" => Ok(GiteaMergeMethod::Rebase),
            "rebase-merge" => Ok(GiteaMergeMethod::RebaseMerge),
            "squash" => Ok(GiteaMergeMethod::Squash),
            "fast-forward-only" => Ok(GiteaMergeMethod::FastForwardOnly),
            _ => Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("unknown Gitea merge method: {input:?}"),
            )),
        }
    }
}

/// The body of a review-event POST: the event, plus the comment
/// when one was given, plus the head commit the review is pinned
/// to when one was given. The body and the commit are omitted when
/// empty: the server takes an event without either.
#[derive(Serialize)]
struct ReviewEventRequest {
    event: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    body: Option<String>,
    /// The head commit the review is recorded against: the review
    /// is pinned to this commit server-side.
    #[serde(skip_serializing_if = "Option::is_none")]
    commit_id: Option<String>,
}

/// The body of a review-request cancel DELETE: the users and teams
/// whose pending request is cancelled.
#[derive(Serialize)]
struct CancelReviewersRequest {
    reviewers: Vec<String>,
    team_reviewers: Vec<String>,
}

/// The body of a review-request POST: the users and teams asked
/// to review the pull request.
#[derive(Serialize)]
struct RequestReviewersRequest {
    reviewers: Vec<String>,
    team_reviewers: Vec<String>,
}

/// The body of an issue-comment POST.
#[derive(Serialize)]
struct IssueCommentRequest {
    body: String,
}

/// The body of an issue-labels POST: the label names to add.
/// The server resolves names itself and answers the full label
/// list; unknown names are ignored by the server, so the caller
/// resolves them against the repo labels first.
#[derive(Serialize)]
struct IssueLabelsRequest {
    labels: Vec<String>,
}

/// A repo label as the labels list answers it: the id the remove
/// DELETE addresses and the name the add POST takes. Only the
/// label operations read this shape.
#[derive(Debug, Clone, Deserialize)]
struct RepoLabel {
    /// The label id, unique per repo.
    id: u64,
    /// The label name.
    name: String,
}

/// Bounded retries of a merge POST answering 405 while Gitea
/// recomputes mergeability: attempts after the first, one
/// second apart in production, no delay in tests.
const MERGE_RETRY_ATTEMPTS: u32 = 30;
#[cfg(not(test))]
const MERGE_RETRY_DELAY: std::time::Duration = std::time::Duration::from_secs(1);
#[cfg(test)]
const MERGE_RETRY_DELAY: std::time::Duration = std::time::Duration::ZERO;

/// The body of a merge POST: the merge style, the merge commit
/// message, and the checked head. The style is always sent:
/// Gitea requires `Do` — an empty body answers 422 `[Do]:
/// Required` — so an unset method sends `merge`, the server
/// default style. The message is omitted when unset: the server
/// applies its default message. `head_commit_id` is the head
/// the pre-check read: the server refuses the merge with 409
/// "head out of date" when a push moved the head since, so a
/// merge never lands a head nobody checked.
#[derive(Serialize)]
struct MergePullRequestRequest {
    #[serde(rename = "Do")]
    do_: &'static str,
    #[serde(rename = "MergeMessageField", skip_serializing_if = "Option::is_none")]
    merge_message_field: Option<String>,
    head_commit_id: String,
}

/// The verdict of re-reading a pull request before a merge retry
/// (or after the retry bound ran out): the checked head still
/// stands and the merge may proceed, the checked head merged
/// meanwhile, or the merge is refused naming the current state.
/// A failed re-read is the `Err` arm, distinct from a refusal:
/// the caller returns the merge POST's own error rather than
/// replaying a retry it cannot guard.
enum MergeRecheck {
    Proceed,
    AlreadyMerged,
    Refused(GeectlError),
}

/// The body of an issue PATCH: the state the issue moves to.
#[derive(Serialize)]
struct EditIssueRequest {
    state: &'static str,
}

/// The body of a pull-request PATCH: the title and body the PR
/// moves to. Each field is omitted when unset, so a title-only
/// edit leaves the body alone.
#[derive(Serialize)]
struct EditPullRequestRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    body: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    allow_maintainer_edit: Option<bool>,
}

/// The fields a pull-request edit sets: only the fields that
/// are set change on the server.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PrEditOptions {
    /// The new title.
    pub title: Option<String>,
    /// The new body.
    pub body: Option<String>,
    /// Whether maintainers of the base branch may push to the
    /// head branch. The staging grouping sets it so the
    /// staging bot can push the grouped packages.
    pub allow_maintainer_edit: Option<bool>,
}

/// One comment on a pull request's issue thread: the issue
/// comments are where pull-request comments live, since a review
/// event carries no standalone comment thread of its own.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct GiteaComment {
    /// The comment id.
    pub id: u64,
    /// The comment author; `None` when the server names none.
    #[serde(default)]
    pub user: Option<GiteaOwner>,
    /// The comment body; empty when the server sends none.
    #[serde(default)]
    pub body: String,
    /// When the comment was created; `None` when the server does
    /// not record one.
    #[serde(default)]
    pub created_at: Option<String>,
}

/// The wire state filter for the pull-request list and search
/// endpoints (`open`/`closed`/`all`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GiteaPullRequestState {
    /// Open pull requests.
    Open,
    /// Closed pull requests (merged or closed unmerged).
    Closed,
    /// Every pull request, open or closed.
    All,
}

impl GiteaPullRequestState {
    /// The wire spelling of this state, as it appears in the
    /// `state` query parameter.
    pub fn as_str(&self) -> &'static str {
        match self {
            GiteaPullRequestState::Open => "open",
            GiteaPullRequestState::Closed => "closed",
            GiteaPullRequestState::All => "all",
        }
    }
}

/// A Gitea access level a caller grants: read, write, or admin.
/// The request-side permission — only these three are grantable.
/// The server reports two more (`owner`, `none`) that no grant
/// names, so they live on the response side
/// ([`GiteaAccessMode`]) only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum GiteaAccess {
    Read,
    Write,
    Admin,
}

impl GiteaAccess {
    /// The wire string for this level, for dry-run plans and
    /// error messages.
    fn as_str(self) -> &'static str {
        match self {
            GiteaAccess::Read => "read",
            GiteaAccess::Write => "write",
            GiteaAccess::Admin => "admin",
        }
    }
}

/// The access mode the server reports for a collaborator or a
/// team: the three grantable levels, plus `owner` (the repo or
/// org owner) and `none` (no access), plus any mode a newer
/// server reports, kept verbatim instead of failing the parse.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GiteaAccessMode {
    None,
    Read,
    Write,
    Admin,
    Owner,
    Unknown(String),
}

impl<'de> Deserialize<'de> for GiteaAccessMode {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Ok(match value.as_str() {
            "none" => GiteaAccessMode::None,
            "read" => GiteaAccessMode::Read,
            "write" => GiteaAccessMode::Write,
            "admin" => GiteaAccessMode::Admin,
            "owner" => GiteaAccessMode::Owner,
            other => GiteaAccessMode::Unknown(other.to_string()),
        })
    }
}

impl GiteaAccessMode {
    /// The lowercase spelling (`none`, `read`, …), as the server
    /// reports it; an unknown mode reads back verbatim.
    pub fn as_str(&self) -> &str {
        match self {
            GiteaAccessMode::None => "none",
            GiteaAccessMode::Read => "read",
            GiteaAccessMode::Write => "write",
            GiteaAccessMode::Admin => "admin",
            GiteaAccessMode::Owner => "owner",
            GiteaAccessMode::Unknown(other) => other,
        }
    }

    /// Whether this reported mode grants at least the requested
    /// level: the modes order none < read < write < admin <
    /// owner, and a mode a newer server reports cannot be
    /// ordered, so it grants nothing.
    pub fn grants_at_least(&self, level: GiteaAccess) -> bool {
        let rank = match self {
            GiteaAccessMode::None => 0,
            GiteaAccessMode::Read => 1,
            GiteaAccessMode::Write => 2,
            GiteaAccessMode::Admin => 3,
            GiteaAccessMode::Owner => 4,
            GiteaAccessMode::Unknown(_) => -1,
        };
        let want = match level {
            GiteaAccess::Read => 1,
            GiteaAccess::Write => 2,
            GiteaAccess::Admin => 3,
        };
        rank >= want
    }
}

impl From<GiteaAccess> for GiteaAccessMode {
    fn from(level: GiteaAccess) -> Self {
        match level {
            GiteaAccess::Read => GiteaAccessMode::Read,
            GiteaAccess::Write => GiteaAccessMode::Write,
            GiteaAccess::Admin => GiteaAccessMode::Admin,
        }
    }
}

/// A collaborator's permission on a repository, as the server
/// reports it: the access mode, the role name, and the user.
/// Only the fields the permission read needs are modelled.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct GiteaCollaboratorPermission {
    /// The access mode the user holds on the repository.
    pub permission: GiteaAccessMode,
    /// The role name the server reports for the permission.
    #[serde(default)]
    pub role_name: String,
    /// The user the permission belongs to.
    pub user: GiteaOwner,
}

/// The body of `PUT /api/v1/repos/{owner}/{repo}/collaborators/{user}`:
/// the access level to grant.
#[derive(Debug, Serialize)]
struct AddCollaboratorRequest {
    permission: GiteaAccess,
}

/// A Gitea organization, as a team response names it: only the
/// name is modelled.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct GiteaTeamOrg {
    /// The organization's name.
    pub name: String,
}

/// A Gitea org team: only the fields the team operations need
/// are modelled — identity, permission, units, and flags. A
/// field the operation does not need is not parsed.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct GiteaTeam {
    /// The team's numeric id: the address of every member and
    /// repo operation on the team.
    pub id: i64,
    /// The team's name.
    pub name: String,
    /// The team's description.
    #[serde(default)]
    pub description: String,
    /// The organization the team belongs to, when the server
    /// names it: the team list leaves it null, while create and
    /// get return it.
    #[serde(default)]
    pub organization: Option<GiteaTeamOrg>,
    /// The access level the team grants on its repositories, as
    /// the server reports it. The server reports `none` here for
    /// read and write teams; the grant lives per unit in
    /// `units_map`. Only admin and owner teams report their
    /// level here.
    pub permission: GiteaAccessMode,
    /// The repo units the team can access, when the server
    /// names them.
    #[serde(default)]
    pub units: Vec<String>,
    /// The access level per repo unit, as the server reports it:
    /// the grant a read or write team actually holds, since the
    /// top-level `permission` reports `none` for those teams.
    /// Empty when the server names no per-unit grant.
    #[serde(default)]
    pub units_map: HashMap<String, GiteaAccessMode>,
    /// Whether the team can access every repository of the org.
    #[serde(default)]
    pub includes_all_repositories: bool,
    /// Whether the team can create repositories in the org.
    #[serde(default)]
    pub can_create_org_repo: bool,
}

/// The repo units a team can access, as the server names them:
/// the full set, sent when `team_create` is not told otherwise.
/// A create with no units is refused by the server (500) for a
/// non-admin team — an admin team is created with all units —
/// so an unset units list means all of them, not none.
const GITEA_TEAM_ALL_UNITS: [&str; 10] = [
    "repo.code",
    "repo.issues",
    "repo.ext_issues",
    "repo.pulls",
    "repo.releases",
    "repo.wiki",
    "repo.ext_wiki",
    "repo.projects",
    "repo.packages",
    "repo.actions",
];

/// Options for `team_create`: the name is required; the rest
/// default to a read team over all repo units, no all-repo
/// access, and no repo creation.
#[derive(Debug, Clone, Default)]
pub struct TeamCreateOptions {
    /// A short description; omitted when unset.
    pub description: Option<String>,
    /// The access level the team grants; read when unset.
    pub permission: Option<GiteaAccess>,
    /// The repo units the team can access; all of them when unset — a create with no units is refused by the server for a non-admin team.
    pub units: Option<Vec<String>>,
    /// Whether the team can access every repository of the org.
    pub includes_all_repositories: bool,
    /// Whether the team can create repositories in the org.
    pub can_create_org_repo: bool,
}

/// The body of `POST /api/v1/orgs/{org}/teams`: the name, the
/// permission, the units, the per-unit grant, and the flags
/// always; the description only when set. The permission is
/// always sent: the server defaults an omitted permission to
/// `none`, not read. The units are always sent: the server
/// refuses a create with no units for a non-admin team. The
/// per-unit grant is sent alongside the units: `units` is
/// deprecated in favour of `units_map`.
#[derive(Debug, Serialize)]
struct TeamCreateRequest {
    name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    description: Option<String>,
    permission: GiteaAccess,
    units: Vec<String>,
    units_map: BTreeMap<String, GiteaAccess>,
    includes_all_repositories: bool,
    can_create_org_repo: bool,
}
/// Options for `repo_create`: the repo is public and takes the
/// server's default branch unless told otherwise.
#[derive(Debug, Clone, Default)]
pub struct RepoCreateOptions {
    /// Create a private repository; public by default.
    pub private: bool,
    /// A short description; omitted when unset.
    pub description: Option<String>,
    /// The default branch; the server default when unset.
    pub default_branch: Option<String>,
    /// Create the repository in this organization instead of
    /// under the token owner's account. An org repo has more
    /// than one owner who can unblock it; a repo under one
    /// account has a single owner, so the org form is the valid
    /// one for shared devel git source.
    pub org: Option<String>,
}

/// The body of the repo-create POST (`/api/v1/user/repos`, or
/// `/api/v1/orgs/{org}/repos` when an org is named): the name and the
/// privacy flag always; the description and default branch only
/// when set.
#[derive(Debug, Serialize)]
struct RepoCreateRequest {
    name: String,
    private: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    default_branch: Option<String>,
}

/// Options for `repo_create_from_template`: the repo is public
/// and takes the template's default branch unless told otherwise.
/// There is no `git_content` option and no default branch: the
/// template's files are the point of the call, so they are always
/// included, and the new repo takes the template's default branch.
#[derive(Debug, Clone, Default)]
pub struct RepoCreateFromTemplateOptions {
    /// A short description; omitted when unset.
    pub description: Option<String>,
    /// Create a private repository; public by default.
    pub private: bool,
}

/// The body of the generate POST
/// (`/api/v1/repos/{template_owner}/{template_repo}/generate`):
/// the owner and the name always; the privacy flag and the
/// git-content flag always (`git_content` is always true — the
/// template's files are the point); the description only when
/// set. No default branch: the new repo takes the template's
/// default branch, and the response names it.
#[derive(Debug, Serialize)]
struct GenerateRepoRequest {
    owner: String,
    name: String,
    private: bool,
    git_content: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    description: Option<String>,
}

/// The body of the branch-create POST
/// (`/api/v1/repos/{owner}/{repo}/branches`): the new branch
/// name always; the source branch it is cut from.
#[derive(Debug, Serialize)]
struct CreateBranchRequest {
    new_branch_name: String,
    old_branch_name: String,
}

/// Options for the Gitea-side repo-settings write (`repo_edit`):
/// the fields the unified meta write sets — the description and
/// the website. Only the fields that are set change on the
/// server; the rest of the repo settings are untouched. A rename,
/// a privacy change, and a default-branch change are not meta
/// fields and stay out of this operation by scope: the convergent
/// field set is description + website. Renaming is an identity
/// change.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RepoEditOptions {
    /// A short description; omitted when unset.
    pub description: Option<String>,
    /// A URL with more information about the repository; omitted
    /// when unset.
    pub website: Option<String>,
    /// Clear the description; refused together with `description`.
    /// A clear sends an empty string, which the server clears.
    pub clear_description: bool,
    /// Clear the website; refused together with `website`.
    pub clear_website: bool,
}

impl RepoEditOptions {
    /// True when at least one field is set or cleared: an edit
    /// with nothing to edit is a no-op, refused before any call.
    pub fn has_fields(&self) -> bool {
        self.description.is_some()
            || self.website.is_some()
            || self.clear_description
            || self.clear_website
    }

    /// Validate the options: at least one field set or cleared, no
    /// field empty, and no field both set and cleared. An empty
    /// value is an input error, not a clear — a clear is the flag,
    /// never an empty string smuggled in as a value.
    pub fn validate(&self) -> Result<(), GeectlError> {
        if !self.has_fields() {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "repo edit needs at least one of --description, --url, --clear",
            ));
        }
        if self.description.is_some() && self.clear_description {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "--description and --clear description conflict: pass one, not both",
            ));
        }
        if self.website.is_some() && self.clear_website {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "--url and --clear url conflict: pass one, not both",
            ));
        }
        if self.description.as_deref() == Some("") {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "--description must not be empty: use --clear description to clear it",
            ));
        }
        if self.website.as_deref() == Some("") {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "--url must not be empty: use --clear url to clear it",
            ));
        }
        Ok(())
    }
}

/// The body of `PATCH /api/v1/repos/{owner}/{repo}`: only the
/// fields that are set are sent — the server changes only the
/// fields it receives.
#[derive(Debug, Serialize)]
struct RepoEditRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    website: Option<String>,
}

/// The pull request to create: the head branch label, the base
/// branch, the title, and the optional body and draft flag. The
/// head is a branch name on the same repo, or `owner:branch` on a
/// fork; the base is the branch the pull request targets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrCreateOptions {
    /// The branch the change comes from: a branch name, or
    /// `owner:branch` when the branch lives on a fork.
    pub head: String,
    /// The branch the pull request targets.
    pub base: String,
    /// The pull request title.
    pub title: String,
    /// The pull request body; omitted when unset.
    pub body: Option<String>,
    /// Open the pull request as a draft.
    pub draft: bool,
    /// Label names to attach at creation, resolved against
    /// the repo's labels before the POST: a name the repo
    /// does not carry is refused, never silently dropped.
    pub labels: Vec<String>,
    /// Allow maintainers of the base branch to push to the
    /// head branch.
    pub allow_maintainer_edit: bool,
    /// The checked head commit this filing pins: the pull
    /// request is created only while the head branch still
    /// carries it. `None` opens the pull request on whatever
    /// the head branch carries at filing time. See
    /// [`PrCreateOptions::with_expected_head_sha`].
    pub expected_head_sha: Option<String>,
}

impl PrCreateOptions {
    /// Build and validate the options: the head is a branch name
    /// or an `owner:branch` label, the base is a branch name, and
    /// the title is non-empty.
    pub fn new(head: &str, base: &str, title: &str) -> Result<Self, GeectlError> {
        let options = PrCreateOptions {
            head: head.to_string(),
            base: base.to_string(),
            title: title.to_string(),
            body: None,
            draft: false,
            labels: Vec::new(),
            allow_maintainer_edit: false,
            expected_head_sha: None,
        };
        options.validate()?;
        Ok(options)
    }

    /// The checks `new` runs: the head label and the base branch
    /// name, and a non-empty title.
    pub fn validate(&self) -> Result<(), GeectlError> {
        validate_head_label(&self.head)?;
        validate_git_branch_name(&self.base)?;
        if self.title.trim().is_empty() {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "a pull request needs a non-empty title",
            ));
        }
        for label in &self.labels {
            if label.trim().is_empty() {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    "a pull request label must not be empty",
                ));
            }
        }
        if let Some(expected) = &self.expected_head_sha {
            validate_head_sha(expected)?;
        }
        Ok(())
    }

    /// Pin this filing to the checked head commit: the head
    /// branch must still carry `expected_head_sha` when the pull
    /// request is created, and the created pull request must
    /// name it as its head. A branch that moved past the checked
    /// commit refuses the filing instead of opening a pull
    /// request on a tree nobody checked; a head that moves
    /// between the check and the create closes the pull request
    /// just filed and refuses. A pull request tracks its head
    /// branch, so a push after creation still moves it — the pin
    /// proves the tree at filing time, not forever. Pinning an
    /// already pinned filing replaces the pin.
    pub fn with_expected_head_sha(mut self, expected_head_sha: &str) -> Result<Self, GeectlError> {
        self.expected_head_sha = Some(validate_head_sha(expected_head_sha)?);
        self.validate()?;
        Ok(self)
    }
}

/// Validate a checked head commit SHA and return its normalized
/// (lowercase) spelling: a full SHA-1 or SHA-256 hex digest,
/// never an abbreviation — an abbreviated pin cannot prove the
/// head is the checked commit.
pub(crate) fn validate_head_sha(sha: &str) -> Result<String, GeectlError> {
    let normalized = sha.trim().to_ascii_lowercase();
    if (normalized.len() == 40 || normalized.len() == 64)
        && normalized.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        Ok(normalized)
    } else {
        Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!("an expected head SHA is a full 40- or 64-character hex commit id: {sha:?}"),
        ))
    }
}

/// Validate a review's recorded commit as the server sent it:
/// absent or empty reads as no recorded commit, a full hex
/// commit id reads back normalized to lowercase, and anything
/// else is a server error — a malformed pin dropped silently
/// would read as unpinned, so the verdict could never be
/// judged current or stale.
pub(crate) fn validated_review_commit_id(
    commit_id: Option<&str>,
) -> Result<Option<String>, GeectlError> {
    match commit_id.map(str::trim).filter(|commit| !commit.is_empty()) {
        None => Ok(None),
        Some(commit) => validate_head_sha(commit).map(Some).map_err(|_| {
            GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "unexpected Gitea review commit_id {commit:?}: not a full 40- or 64-character hex commit id"
                ),
            )
        }),
    }
}

/// Validate a pull-request head label: a branch name, or
/// `owner:branch` when the branch lives on a fork. A branch name
/// never contains `:`, so the split is unambiguous.
fn validate_head_label(head: &str) -> Result<(), GeectlError> {
    match head.split_once(':') {
        Some((owner, branch)) => {
            validate_gitea_name(owner, "head owner")?;
            validate_git_branch_name(branch)
        }
        None => validate_git_branch_name(head),
    }
}

/// The body of `POST /api/v1/repos/{owner}/{repo}/pulls`: the head
/// and base branches and the title always; the body only when set,
/// the draft flag always (Gitea defaults it to false).
#[derive(Debug, Serialize)]
struct PrCreateRequest {
    head: String,
    base: String,
    title: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    body: Option<String>,
    draft: bool,
    /// Label ids, resolved from the option names; omitted
    /// when no labels are named.
    #[serde(skip_serializing_if = "Option::is_none")]
    labels: Option<Vec<u64>>,
    /// Sent only when set: the server default is off.
    #[serde(skip_serializing_if = "Option::is_none")]
    allow_maintainer_edit: Option<bool>,
}

/// The page size for Gitea list calls (`limit=50`, like osc's
/// fork list), and the page bound: past it the call fails instead
/// of reading unboundedly or silently truncating.
const LIST_PAGE_SIZE: u32 = 50;
const MAX_LIST_PAGES: u32 = 10;

/// The page bound for git-tree reads (`page` on the trees
/// endpoint): past it the lenient read returns the entries so
/// far with `truncated` set and the strict read errors,
/// instead of reading unboundedly — the callers refuse a
/// truncated listing, so a partial listing never reads as
/// complete. Ten pages at the server default of 1,000 entries
/// a page is 10,000 entries, past any package directory or
/// walk level.
const MAX_TREE_PAGES: u32 = 10;

/// The page bound on the instance-wide pull-request search: past
/// this many full pages the search fails as `SearchTooBroad`
/// instead of reading unboundedly, and a search of exactly this
/// many full pages is returned — the read fetches one more page
/// to prove the search is longer before failing. Mirrors the OBS arm's 100-page
/// bound on its paged re-read; 100 pages of 50 rows is 5,000
/// issues, and the endpoint read is bounded independently of
/// the 1,000 read-back cap.
const GITEA_SEARCH_PAGE_CAP: u32 = 100;

/// A parsed scmsync URL, following the server's
/// `generate_scmsyncinfo` (backend `BSSrcServer/ScmsyncDB.pm`):
/// the repo is scheme + host + path with a trailing `.git`
/// stripped and a `git+` scheme prefix stripped; the branch is the
/// `#fragment`; the `trackingbranch` query value is a separate
/// field, honoured as the branch only when no fragment names one.
pub struct ScmsyncUrl {
    /// The authority (host, plus port when present) of the repo URL.
    pub authority: String,
    /// The repo's owner.
    pub owner: String,
    /// The repo name.
    pub repo: String,
    /// The branch: the `#fragment` when present, else the
    /// `trackingbranch` query value when present, else `None`.
    pub branch: Option<String>,
    /// The `trackingbranch` query value when one is present,
    /// whether or not a fragment names a branch too: the branch
    /// the package tracks, as distinct from the revision the
    /// fragment pins (a fragment may name a commit while the
    /// package tracks a branch).
    pub tracking_branch: Option<String>,
}

/// The Gitea client: the transport client for the git-backed
/// implementation of the uniform flow. Parallel to `ObsClient` —
/// a different base URL, different auth (Bearer vs OBS Basic), and
/// a different wire format (JSON, not XML).
pub struct GiteaClient<'a> {
    http: &'a dyn HttpClient,
    base: String,
    credentials: Credentials,
    debug: Debug,
}

/// Pass `credentials` through, rejecting [`Credentials::None`] for
/// `base` with the error naming what to set — the alias variables
/// when an alias matches (plus the plain variables when the URL is
/// also the configured default), the `[instances]` entry to add
/// when none does — instead of [`GiteaClient::with_base`]'s
/// plain-vars message, which is the wrong guidance for an alias or
/// an unknown instance. `None` passes through unchanged for the
/// default URL with no alias match, where
/// [`GiteaClient::with_base`]'s plain-vars message is the right
/// one. Every production construction site maps through here
/// (directly, or via [`GiteaClient::with_base_resolved`]), so the
/// unauthenticated error is the same everywhere.
pub fn require_credentials_for_url(
    credentials: Credentials,
    base: &str,
    default_url: &str,
    instances: &[(String, String)],
) -> Result<Credentials, GeectlError> {
    if !matches!(credentials, Credentials::None) {
        return Ok(credentials);
    }
    // `with_base` rejects an unauthenticated client, and its
    // error names the plain variables — the wrong guidance when
    // the URL is an alias or an unknown instance, so name what
    // to set here instead. The default URL passes `None`
    // through to `with_base`, whose plain-vars message is the
    // right one there.
    if let Some(alias) = alias_for_url(base, instances)? {
        let (token_var, token_file_var) = gitea_alias_vars(alias);
        // The URL can also be the configured default:
        // then the plain variables would fix it too, so
        // name both sets.
        let default_suffix = if same_api_url(base, default_url)? {
            format!(
                " — or the plain {GITEA_TOKEN_VAR} (or {GITEA_TOKEN_FILE_VAR}), since this URL is also the configured default"
            )
        } else {
            String::new()
        };
        return Err(GeectlError::new(
            ErrorKind::MissingCredentials,
            format!(
                "no credentials configured for {base}; instance alias '{alias}' matches this URL — set {token_var} (or {token_file_var}){default_suffix}"
            ),
        ));
    }
    if !same_api_url(base, default_url)? {
        return Err(GeectlError::new(
            ErrorKind::MissingCredentials,
            format!(
                "no credentials configured for {base}; no instance alias matches it — add an [instances] entry for it in the config file and set GEECTL_GITEA_TOKEN_<ALIAS> (or GEECTL_GITEA_TOKEN_FILE_<ALIAS>) for that alias"
            ),
        ));
    }
    Ok(credentials)
}

impl ScmHead for GiteaClient<'_> {
    /// The commit the OBS side should carry for a scmsync URL: the
    /// expected head the filing-path freshness check compares
    /// against `_scmsync.obsinfo`. A fragment that pins a commit
    /// with a full SHA is the expected head itself — no branch
    /// read, so a branch that moved on does not change the answer.
    /// An abbreviated fragment names no exact commit, so it
    /// resolves through the branch it tracks (`trackingbranch`,
    /// else the repo's default branch), like the fork path.
    /// Otherwise the scmsync branch (fragment, else
    /// `trackingbranch`, else the repo's default branch) is read
    /// through [`GiteaClient::branch_head`]. A URL on another host
    /// than this client refuses with `ConfigError`, like the fork
    /// path (decision 5).
    fn expected_head_for_scmsync(&self, scmsync: &str) -> Result<String, GeectlError> {
        let parsed = parse_scmsync_url(scmsync)?;
        let scheme = if self.base.starts_with("https://") {
            "https"
        } else {
            "http"
        };
        if !parsed
            .authority
            .eq_ignore_ascii_case(&normalize_authority(self.authority(), scheme))
        {
            return Err(GeectlError::new(
                ErrorKind::ConfigError,
                format!(
                    "the scmsync URL {:?} is on another Gitea host; this client is configured for {}",
                    crate::url::sanitize_url_for_error(scmsync),
                    self.base
                ),
            ));
        }
        match parsed.branch {
            // A full SHA is the expected head itself — no branch
            // read, so a branch that moved on does not change the
            // answer. An abbreviated SHA names no exact commit to
            // compare, so it resolves through the branch it tracks,
            // like the fork path: the tracking branch, else the
            // repo's default branch.
            Some(branch) if looks_like_full_commit_sha(&branch) => Ok(branch),
            Some(branch) if looks_like_commit_sha(&branch) => {
                let tracked = match &parsed.tracking_branch {
                    Some(tracked) => tracked.clone(),
                    None => {
                        let default = self.repo_get(&parsed.owner, &parsed.repo)?.default_branch;
                        self.debug.emit(&format!(
                            "decision: the scmsync fragment pins an abbreviated commit with no tracking branch; using the default branch {default}"
                        ));
                        default
                    }
                };
                self.branch_head(&parsed.owner, &parsed.repo, &tracked)
            }
            Some(branch) => self.branch_head(&parsed.owner, &parsed.repo, &branch),
            None => {
                let default = self.repo_get(&parsed.owner, &parsed.repo)?.default_branch;
                self.debug.emit(&format!(
                    "decision: no branch named in the scmsync URL; using the default branch {default}"
                ));
                self.branch_head(&parsed.owner, &parsed.repo, &default)
            }
        }
    }
}

impl MaintainershipReader for GiteaClient<'_> {
    /// The maintainership document for a repo at a ref: the
    /// `_maintainership.json` raw file, parsed. A repo without
    /// the file is `NotFound`, never an empty maintainership —
    /// the caller asked for that repo's maintainers.
    fn maintainership(
        &self,
        owner: &str,
        repo: &str,
        git_ref: Option<&str>,
    ) -> Result<Maintainership, MaintainershipReadError> {
        let body = self
            .raw_file(owner, repo, "_maintainership.json", git_ref)
            .map_err(MaintainershipReadError::Read)?;
        parse_maintainership(&body, owner, repo).map_err(MaintainershipReadError::Parse)
    }

    /// The `workflow.config` body for a repo at a ref: `Ok(None)`
    /// when the repo carries no `workflow.config`.
    fn workflow_config(
        &self,
        owner: &str,
        repo: &str,
        git_ref: Option<&str>,
    ) -> Result<Option<String>, GeectlError> {
        match self.raw_file(owner, repo, "workflow.config", git_ref) {
            Ok(body) => Ok(Some(body)),
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
            Err(err) => Err(err),
        }
    }
}

/// A resolved pool location: the pool repo and the branch a release
/// lives on, with the branch's head commit — the routing answer
/// for a package + a Leap release, so a caller never has to know
/// the pool layout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoolResolution {
    /// The pool org: always `pool`.
    pub owner: String,
    /// The pool repo: the package name.
    pub repo: String,
    /// The branch the release lives on.
    pub branch: String,
    /// The branch's head commit SHA.
    pub head: String,
}

/// The pool branch a release lives on. Leap releases map to their
/// SLFO codestream — Leap 16.0 is built from SLFO 1.2, Leap 16.1
/// from SLFO 1.3 — and a codestream or `factory` name is its own
/// branch. The products org records SLFO 1.2 as the base for Leap
/// 16.0; SLFO 1.3 is the live current codestream, and SLFO:1.3
/// packages track the slfo-1.3 branch, which is the evidence for
/// the 16.1 leg. The mapping is the one part that cannot be
/// derived from the pool org: the pool repos carry `slfo-*`
/// branches, never `leap-16.x`, so a Leap release needs its
/// codestream named. An unknown release is an error naming the
/// accepted forms, not a guess: a release that does not resolve
/// must not silently land on another codestream's branch.
pub(crate) fn pool_branch_for_release(release: &str) -> Result<String, GeectlError> {
    match release {
        "leap-16.0" => Ok("slfo-1.2".to_string()),
        "leap-16.1" => Ok("slfo-1.3".to_string()),
        _ => {
            validate_git_branch_name(release)?;
            // The bare `slfo-` prefix names no codestream: it is an
            // unknown release, not a branch — the branch lookup
            // would fail later with the confusing `no branch slfo-`
            // error instead.
            if release == "factory" || (release.starts_with("slfo-") && release != "slfo-") {
                Ok(release.to_string())
            } else {
                Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!(
                        "unknown release {release:?}: expected a Leap release (leap-16.0, leap-16.1) or a codestream branch (slfo-*, factory)"
                    ),
                ))
            }
        }
    }
}

/// True when `branch` is a release branch: a codestream branch
/// (`slfo-*` with a real suffix, or `factory`). The same notion of
/// "codestream branch" `pool_branch_for_release` accepts as its own
/// branch — a Leap release's codestream (`slfo-1.2` for leap-16.0,
/// `slfo-1.3` for leap-16.1) is one, and so is any future codestream.
/// The bare `slfo-` prefix names no codestream and is not a release
/// branch. A default branch (`main`, `master`) or a feature branch
/// is not a release branch: it is not a product, so it does not
/// block deletion.
pub(crate) fn is_release_branch(branch: &str) -> bool {
    branch == "factory" || (branch.starts_with("slfo-") && branch != "slfo-")
}

/// Whether the pool-repo deletion guard's shipped-history refusal
/// may be overridden: a named value instead of a bare `bool`, so a
/// call site cannot mistake the guard override for another force
/// (confirming the deletion, replacing a link). `Enforce` is the
/// default: the guard refuses a pool-repo delete while the repo
/// still carries release branches. `Bypass` is the deliberate
/// `--i-know-this-destroys-shipped-history` acknowledgment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ShippedHistoryGuardBypass {
    /// Enforce the guard: refuse the delete while the pool repo
    /// still carries release branches.
    #[default]
    Enforce,
    /// Bypass the guard: the operator passed
    /// `--i-know-this-destroys-shipped-history`, acknowledging the
    /// deletion destroys shipped history / the audit trail.
    Bypass,
}

impl ShippedHistoryGuardBypass {
    /// From the `--i-know-this-destroys-shipped-history` flag: set
    /// means bypass, unset means enforce. The single conversion
    /// point from the CLI bool to the named value; library code
    /// never converts a bool itself.
    pub fn from_flag(destroy_shipped_history: bool) -> Self {
        if destroy_shipped_history {
            Self::Bypass
        } else {
            Self::Enforce
        }
    }

    /// True when the guard is bypassed.
    pub fn bypasses(self) -> bool {
        matches!(self, Self::Bypass)
    }
}

/// Refuse deleting a pool repository that still carries release
/// branches: the branches are the products the package is shipped
/// on, so deleting the repo kills every branch of a package that is
/// still shipped — including a dead/EOL product, which is kept for
/// audit/reference. Only the pool org carries release branches, so
/// a non-pool repo passes through. The branches are named sorted.
/// `force` does not bypass it (the caller already confirmed the
/// deletion with `force`); the way out is to retire the release
/// branches first, or pass the deliberate
/// `--i-know-this-destroys-shipped-history` override. A failed
/// branch-list read is an error, never a silent allow — it refuses
/// even with the override present, because the override cannot
/// acknowledge what cannot be read.
pub(crate) fn refuse_delete_of_pool_repo_with_release_branches(
    client: &GiteaClient,
    owner: &str,
    repo: &str,
    bypass: ShippedHistoryGuardBypass,
) -> Result<(), GeectlError> {
    // Gitea resolves the owner case-insensitively (`Pool/systemd`
    // is the pool repo), so the pool check must be too — an
    // exact-case comparison lets `Pool/<package>` skip the guard.
    if !owner.eq_ignore_ascii_case("pool") {
        return Ok(());
    }
    let mut live: Vec<String> = client
        .branch_list(owner, repo)?
        .into_iter()
        .map(|branch| branch.name)
        .filter(|name| is_release_branch(name))
        .collect();
    live.sort();
    live.dedup();
    if live.is_empty() || bypass.bypasses() {
        return Ok(());
    }
    Err(GeectlError::new(
        ErrorKind::InvalidInput,
        format!(
            "refusing to delete {owner}/{repo}: it still carries release branches {}; retire the release branches first, or pass --i-know-this-destroys-shipped-history to acknowledge the deletion destroys shipped history",
            live.join(", ")
        ),
    ))
}

/// The permission-denied error for a write the token owner
/// may not do: the context names what was refused and the
/// facts an agent needs to file the ask (package, org,
/// template, branch, source), and the remediation names how
/// a regular user asks for it. A bare 403 never says either.
/// The 403 is a permission refusal, not a bad token: the
/// pre-check reads already succeeded with the same token, so
/// a bad token would have failed there first — the kind's
/// generic remediation ("check the credentials") would point
/// the wrong way, so this instance carries its own. Only a
/// 403 takes this remediation: a token expiring or being
/// revoked between the read and the POST answers 401, and
/// that keeps the generic remediation — the status rides on
/// the error as a typed datum, so the call sites gate this
/// helper on it. The request goes to the openSUSE
/// admin team (an issue requesting the pool repository or
/// branch) or the Release Team — the process in "Adding a
/// new package to Leap from Factory" in openSUSE:Packaging
/// for Leap. Any other owner names its owner instead: there
/// is no documented request process for those. AuthFailed in
/// both renderings: code `auth_failed`, exit 4, JSON
/// `{"error": {"code", "message", "remediation",
/// "context"}}`, text `error: <context>` plus one
/// `remediation: <...>` line.
/// The pool org: the `pool` organization the pool leaves
/// create in. One spelling, so the permission ask and the
/// pool-create default cannot drift apart.
pub(crate) const POOL_ORG: &str = "pool";

pub(crate) fn write_permission_denied(
    context: &str,
    org: &str,
    what: &str,
    request: &str,
    status: u16,
) -> GeectlError {
    let remediation = if org.eq_ignore_ascii_case(POOL_ORG) {
        format!(
            "ask for the {what} to be created: open an issue with the openSUSE admin team requesting the pool {request}, or ask the Release Team (see 'Adding a new package to Leap from Factory' in openSUSE:Packaging for Leap)"
        )
    } else {
        format!("ask the owner of {org} to create the {what} or grant the permission")
    };
    GeectlError::new(ErrorKind::AuthFailed, context)
        .with_remediation(remediation)
        .with_status(status)
}

impl<'a> GiteaClient<'a> {
    /// Build a client for the configured Gitea instance
    /// (`DEFAULT_GITEA_URL`) with the given Bearer credentials.
    /// Construction fails closed when no token is configured: the
    /// Gitea API takes a Bearer token and no other HTTP auth.
    pub fn new(http: &'a dyn HttpClient, credentials: Credentials) -> Result<Self, GeectlError> {
        Self::with_base(http, DEFAULT_GITEA_URL, credentials)
    }

    /// Build a client for `base` with the given Bearer
    /// credentials. The base is a bare `https://` URL (scheme +
    /// host, no path, query, fragment, or userinfo), or a bare
    /// `http://` URL on a loopback host (a test instance only).
    pub fn with_base(
        http: &'a dyn HttpClient,
        base: &str,
        credentials: Credentials,
    ) -> Result<Self, GeectlError> {
        validate_gitea_base(base)?;
        let credentials = match credentials {
            Credentials::Bearer { .. } => credentials,
            Credentials::None => {
                return Err(GeectlError::new(
                    ErrorKind::MissingCredentials,
                    "no Gitea token configured (GEECTL_GITEA_TOKEN or GEECTL_GITEA_TOKEN_FILE)",
                ));
            }
            Credentials::Basic { .. }
            | Credentials::SshKey { .. }
            | Credentials::Signature { .. } => {
                return Err(GeectlError::new(
                    ErrorKind::MissingCredentials,
                    "Gitea takes a Bearer token (GEECTL_GITEA_TOKEN or GEECTL_GITEA_TOKEN_FILE), not a username/password or SSH key",
                ));
            }
        };
        Ok(Self {
            http,
            base: base.trim_end_matches('/').to_string(),
            credentials,
            debug: Debug::disabled(),
        })
    }

    /// Build a client for `base` with the credentials resolved for
    /// that URL: the matching alias's variables from the config
    /// file's `[instances]` table, the plain variables for the
    /// configured default URL, and a clear error otherwise (see
    /// [`resolve_gitea_bearer_for_url`]). `default_url` is the
    /// effective configured Gitea URL — environment, then config
    /// file, then default — never the bare [`DEFAULT_GITEA_URL`]
    /// constant when a custom URL is configured, or a custom
    /// single URL with a plain token would fail resolution. An
    /// unauthenticated client cannot be built: when nothing is
    /// configured for this URL the error names what to set — the
    /// alias variables when an alias matches (plus the plain
    /// variables when the URL is also the default), the
    /// `[instances]` entry when none does, the plain variables
    /// for the default URL — instead of `with_base`'s plain-vars
    /// message. The base is validated first, exactly as
    /// [`with_base`] validates it, and the fail-closed
    /// construction of [`with_base`] applies unchanged.
    pub fn with_base_resolved(
        http: &'a dyn HttpClient,
        base: &str,
        default_url: &str,
        instances: &[(String, String)],
        vars: VarLookup<'_>,
        read_file: FileReader<'_>,
    ) -> Result<Self, GeectlError> {
        // Validate before resolving: an invalid base gets the
        // base-validation error, not a credential error that
        // misdirects the user to `[instances]` — and no secret
        // file is read for a base the client would reject.
        validate_gitea_base(base)?;
        let credentials = require_credentials_for_url(
            resolve_gitea_bearer_for_url(base, default_url, instances, vars, read_file)?,
            base,
            default_url,
            instances,
        )?;
        Self::with_base(http, base, credentials)
    }

    /// A `GiteaClient` for the configured Gitea instance when a token
    /// is configured, `None` when none is: the best-effort twin of
    /// the `gitea` group's client for callers that can proceed
    /// without one. A missing token is not an error here — the caller
    /// records the gap on the debug channel and carries on (the
    /// filing-path freshness check is off without a client) — but a
    /// misconfigured credential set still fails closed. The caller
    /// resolves the client only when it will be used: the filing path
    /// resolves it after the source is found git-backed, so a
    /// malformed `gitea_url`/instance config never fails an
    /// OBS-native filing that never reaches Gitea; a dry-run plan
    /// reads nothing, so no client is built there either.
    /// The client for a filing-path freshness check: the effective
    /// Gitea URL and the token for `instance` — the flag selects
    /// the account, never the host, so the alias's URL is never
    /// the Gitea base. `None` when no token is configured for the
    /// instance: the freshness check is off without a reader, and
    /// the filing records the skip instead of failing on a
    /// credential the check itself does not need. A set-but-
    /// misconfigured token still fails closed.
    pub fn try_from_config_for(
        http: &'a dyn HttpClient,
        instance: Option<&str>,
        debug: &Debug,
    ) -> Result<Option<Self>, GeectlError> {
        let path = config::config_path()?;
        let file_config = config::load_config_at(&path)?;
        let base = config::gitea_base_url(&file_config)?;
        let credentials = dispatch_for_call(
            instance,
            |alias| EnvGiteaAuth::credentials_for_instance_optional(alias, &file_config.instances),
            || EnvGiteaAuth::credentials_for_url_optional(&base, &base, &file_config.instances),
        )?;
        let Some(credentials) = credentials else {
            debug.emit(
                "decision: no Gitea token configured; the filing-path freshness check is off",
            );
            return Ok(None);
        };
        Self::with_base(http, &base, credentials)
            .map(|client| client.with_debug(debug.clone()))
            .map(Some)
    }

    /// A lazy resolver for the filing-path expected head: calling
    /// it reads the config and resolves the client, so the caller
    /// calls it only after the source is found git-backed (meta
    /// `<scmsync>` or `_scmsync.obsinfo` fallback) — a malformed
    /// `gitea_url`/instance config then fails only a git-backed
    /// filing, never an OBS-native one. `None` when no token is
    /// configured: the freshness check is off without a reader.
    pub fn scm_head_resolver(
        http: &'a dyn HttpClient,
        instance: Option<&'a str>,
        debug: Debug,
    ) -> impl Fn(&str) -> Result<Option<String>, GeectlError> + 'a {
        move |scmsync: &str| {
            let client = Self::try_from_config_for(http, instance, &debug)?;
            match client {
                Some(client) => client.expected_head_for_scmsync(scmsync).map(Some),
                None => Ok(None),
            }
        }
    }

    /// Report the channel's decision lines to `debug` instead of
    /// dropping them. The sink is off by default; the caller that
    /// owns the debug channel passes its sink here.
    pub fn with_debug(mut self, debug: Debug) -> Self {
        self.debug = debug;
        self
    }

    /// The authority (host, plus port when present) of the
    /// configured base, for the single-instance host check.
    pub(crate) fn authority(&self) -> &str {
        self.base
            .strip_prefix("https://")
            .or_else(|| self.base.strip_prefix("http://"))
            .unwrap_or(&self.base)
    }

    /// The configured base URL (scheme + host, no trailing
    /// slash), for building the clone URL of a pull-request head
    /// repo.
    pub fn base_url(&self) -> &str {
        &self.base
    }

    /// The git transport credentials for this client: the
    /// Bearer token scoped to this instance's URL, for the
    /// clone/fetch/push operations the staging leaves run.
    /// No SSH key rides along: those operations
    /// clone over http(s) from this instance, where the token
    /// header is the credential.
    pub(crate) fn git_auth(&self) -> crate::working_copy::GiteaAuth<'_> {
        crate::working_copy::GiteaAuth {
            token: match &self.credentials {
                Credentials::Bearer { token } => Some(token),
                _ => None,
            },
            url: &self.base,
            ssh_key: None,
        }
    }

    /// Read a repository (`GET /api/v1/repos/{owner}/{repo}`).
    /// The read the other operations build on: it resolves the
    /// default branch and verifies a fork's parent by re-reading.
    pub fn repo_get(&self, owner: &str, repo: &str) -> Result<GiteaRepository, GeectlError> {
        validate_scmsync_owner_name(owner)?;
        validate_gitea_name(repo, "repo")?;
        let url = build_url(&self.base, &["api", "v1", "repos", owner, repo], &[]);
        let body = self.http.get_with(&url, &self.credentials)?;
        parse_repository(&body, owner, repo)
    }

    /// Read an organization (`GET /api/v1/orgs/{org}`). A missing
    /// org answers 404, which reads as `NotFound` — the org-exists
    /// check the convert pre-check builds on. The answered login
    /// is verified against the org asked for, like the repo read
    /// verifies its owner. The response carries no caller
    /// permission, so this proves existence only, never the right
    /// to create a repo in the org. Terminal control characters
    /// are stripped from the display name, like `user_get`
    /// strips them from the user fields.
    pub fn org_get(&self, org: &str) -> Result<GiteaOrganization, GeectlError> {
        validate_gitea_name(org, "organization")?;
        let url = build_url(&self.base, &["api", "v1", "orgs", org], &[]);
        let body = self.http.get_with(&url, &self.credentials)?;
        let mut parsed: GiteaOrganization = serde_json::from_str(&body).map_err(|err| {
            GeectlError::new(
                ErrorKind::ServerError,
                format!("unexpected Gitea organization response for {org}: {err}"),
            )
        })?;
        if !parsed.login.eq_ignore_ascii_case(org) {
            return Err(GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "unexpected Gitea organization response for {org}: the server answered for {}",
                    parsed.login
                ),
            ));
        }
        parsed.full_name = strip_terminal_controls(&parsed.full_name);
        Ok(parsed)
    }

    /// List the organizations a user belongs to (`GET
    /// /api/v1/users/{login}/orgs`): the orgs whose teams can
    /// carry the login's repo roles. A login with no account
    /// answers 404, which reads as `NotFound`. The list is
    /// paged like `repo_list` and bounded at 500 entries.
    pub fn orgs_for_user(&self, login: &str) -> Result<Vec<GiteaOrganization>, GeectlError> {
        validate_gitea_name(login, "user")?;
        self.list_paged::<GiteaOrganization>(
            &["api", "v1", "users", login, "orgs"],
            &[],
            &format!("organizations of user {login}"),
            "the list is bounded at 500 entries",
        )
    }

    /// Read one user by login (`GET /api/v1/users/{login}`).
    /// A login with no account answers 404, which reads as
    /// `NotFound` — the maintainer-mapping check the convert
    /// pre-check builds on. The answered login is verified
    /// against the login asked for, and terminal control
    /// characters are stripped from the free-text fields, like
    /// the user search strips them.
    pub fn user_get(&self, login: &str) -> Result<GiteaUser, GeectlError> {
        validate_gitea_name(login, "user")?;
        let url = build_url(&self.base, &["api", "v1", "users", login], &[]);
        let body = self.http.get_with(&url, &self.credentials)?;
        let mut user: GiteaUser = serde_json::from_str(&body).map_err(|err| {
            GeectlError::new(
                ErrorKind::ServerError,
                format!("unexpected Gitea user response for {login}: {err}"),
            )
        })?;
        if !user.login.eq_ignore_ascii_case(login) {
            return Err(GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "unexpected Gitea user response for {login}: the server answered for {}",
                    user.login
                ),
            ));
        }
        user.login = strip_terminal_controls(&user.login);
        user.full_name = strip_terminal_controls(&user.full_name);
        user.email = strip_terminal_controls(&user.email);
        Ok(user)
    }

    /// Read the token owner (`GET /api/v1/user`): the login,
    /// full name, and email the token belongs to. Terminal
    /// control characters are stripped from all three before
    /// any reaches a render: the full name and email are
    /// account-holder free text, and the login is rendered raw
    /// by `whoami`.
    pub fn whoami(&self) -> Result<GiteaUser, GeectlError> {
        let url = build_url(&self.base, &["api", "v1", "user"], &[]);
        let body = self.http.get_with(&url, &self.credentials)?;
        let mut user: GiteaUser = serde_json::from_str(&body).map_err(|err| {
            GeectlError::new(
                ErrorKind::ServerError,
                format!("unexpected Gitea user response: {err}"),
            )
        })?;
        user.login = strip_terminal_controls(&user.login);
        user.full_name = strip_terminal_controls(&user.full_name);
        user.email = strip_terminal_controls(&user.email);
        Ok(user)
    }

    /// Read the token owner's login (`GET /api/v1/user`). The fork
    /// target owner defaults to this login, and the pull-request
    /// search fails fast on a reviewer naming anyone else.
    pub(crate) fn current_user_login(&self) -> Result<String, GeectlError> {
        Ok(self.whoami()?.login)
    }

    /// The API token this client authenticates with, when one is
    /// configured. For a git push only: the token goes into the
    /// push's environment as a scoped header, never into argv, a
    /// log line, or an error message.
    pub(crate) fn bearer_token(&self) -> Option<&SecretValue> {
        match &self.credentials {
            Credentials::Bearer { token } => Some(token),
            _ => None,
        }
    }

    /// Validate a repo-fork request and note its dry-run plan:
    /// client-free: the CLI resolves credentials before calling
    /// it. Returns whether the live fork should run.
    pub(crate) fn fork_repo_plan(
        owner: &str,
        repo: &str,
        options: &ForkRepoOptions,
        dry_run: &DryRun,
    ) -> Result<bool, GeectlError> {
        validate_gitea_name(owner, "owner")?;
        validate_gitea_name(repo, "repo")?;
        if let Some(name) = &options.new_name {
            validate_gitea_name(name, "fork name")?;
        }
        if let Some(organization) = &options.organization {
            validate_gitea_name(organization, "organization")?;
        }
        let target_name = options.new_name.as_deref().unwrap_or(repo);
        // Dry-run plans before any server read; the target owner is
        // named only when the caller gave an organization, else the
        // caller's own account.
        let target_owner = options.organization.as_deref().unwrap_or("your account");
        Ok(dry_run.allow(&format!(
            "fork repository {owner}/{repo} to {target_owner}/{target_name} (unverified: dry-run does not check the target name is free or a fork of the source)"
        )))
    }

    /// Fork a repository (`POST
    /// /api/v1/repos/{owner}/{repo}/forks`): the Gitea-side step of
    /// the `branch` composite. `ForkExists` returns the existing
    /// fork instead of failing — the agent reuses it. A non-fork
    /// repo of the requested name is an error naming the
    /// alternative (new name, or delete and retry). Fork creation
    /// answers 202 and the created fork is NOT verified by the
    /// response alone: the fork is re-read and its `parent`
    /// checked before success is reported, so a fork-of-fork with
    /// a mismatched parent is a `ServerError` naming the re-read.
    /// In dry-run the fork is recorded in the plan and nothing is
    /// forked — the guard runs before any server read, like
    /// `branch_package` — and the result is `None`.
    pub fn fork_repo(
        &self,
        owner: &str,
        repo: &str,
        options: &ForkRepoOptions,
        dry_run: &DryRun,
    ) -> Result<Option<GiteaRepository>, GeectlError> {
        if !Self::fork_repo_plan(owner, repo, options, dry_run)? {
            return Ok(None);
        }
        let target_name = options.new_name.as_deref().unwrap_or(repo);
        let target_owner = match &options.organization {
            Some(organization) => organization.clone(),
            None => self.current_user_login()?,
        };
        // Pre-check: a repo of the target name may already exist.
        // The reuse-or-refuse rule decides: a fork of this source
        // is reused, anything else is `AlreadyExists`.
        match self.repo_get(&target_owner, target_name) {
            Ok(existing) => return self.reuse_or_refuse(&existing, owner, repo),
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }
        let request = ForkRequest {
            name: options.new_name.clone(),
            organization: options.organization.clone(),
        };
        let body = serde_json::to_string(&request).map_err(|err| {
            GeectlError::new(
                ErrorKind::InternalError,
                format!("cannot serialize the Gitea fork request: {err}"),
            )
        })?;
        let url = build_url(
            &self.base,
            &["api", "v1", "repos", owner, repo, "forks"],
            &[],
        );
        match self.http.post_json_with(&url, &body, &self.credentials) {
            Ok(_) => {}
            Err(err) if err.kind() == ErrorKind::AlreadyExists => {
                // A 409 from the fork: a fork landed first (or the
                // target name was taken) between the pre-check and
                // the POST. Only a 409 — AlreadyExists — re-reads
                // the target; any other refusal (a 400, a 422)
                // propagates as-is, so a malformed request is never
                // mistaken for a race. Re-read the target and apply
                // the same reuse-or-refuse rule; when the target
                // still does not exist the fork lives under a
                // different name, so the original refusal stands.
                return match self.repo_get(&target_owner, target_name) {
                    Ok(existing) => self.reuse_or_refuse(&existing, owner, repo),
                    Err(re_err) if re_err.kind() == ErrorKind::NotFound => Err(err),
                    Err(re_err) => Err(re_err),
                };
            }
            Err(err) => return Err(err),
        };
        // The 202 answer is not the verification: re-read the
        // created fork by its known name and check its parent
        // before reporting success. The reported repo is the
        // re-read one — server state after creation, not the 202
        // body, which is never parsed (a malformed 202 must not
        // fail a fork the re-read proves exists).
        let forked = self.verify_fork_parent(&target_owner, target_name, owner, repo)?;
        Ok(Some(forked))
    }

    /// The ForkExists rule: an existing target repo that is a fork
    /// of the source is reused (a decision line records it);
    /// any other repo of the target name is an `AlreadyExists`
    /// naming the alternative.
    fn reuse_or_refuse(
        &self,
        existing: &GiteaRepository,
        source_owner: &str,
        source_repo: &str,
    ) -> Result<Option<GiteaRepository>, GeectlError> {
        let source = format!("{source_owner}/{source_repo}");
        match &existing.parent {
            Some(parent) if parent.full_name.eq_ignore_ascii_case(&source) => {
                self.debug.emit(&format!(
                    "decision: reusing existing fork {} for {source}",
                    existing.full_name
                ));
                Ok(Some(existing.clone()))
            }
            _ => Err(GeectlError::new(
                ErrorKind::AlreadyExists,
                format!(
                    "a repository named {} already exists and is not a fork of {source}; fork to a new name, or delete it and retry",
                    existing.full_name
                ),
            )),
        }
    }

    /// Verify a fork by re-reading it by its known name and return
    /// the re-read repo: the parent must be the source repo. A
    /// fork-of-fork whose parent is not the source, or a fork that
    /// is not yet readable, is a `ServerError` naming the re-read
    /// — the fork was just created, so a re-read failure is the
    /// server's fault, not a missing resource.
    fn verify_fork_parent(
        &self,
        target_owner: &str,
        target_name: &str,
        source_owner: &str,
        source_repo: &str,
    ) -> Result<GiteaRepository, GeectlError> {
        let source = format!("{source_owner}/{source_repo}");
        let target = format!("{target_owner}/{target_name}");
        let re_read = match self.repo_get(target_owner, target_name) {
            Ok(re_read) => re_read,
            Err(err) => {
                return Err(GeectlError::new(
                    ErrorKind::ServerError,
                    format!("re-read of the fork {target} after creation failed: {err}"),
                ));
            }
        };
        match &re_read.parent {
            Some(parent) if parent.full_name.eq_ignore_ascii_case(&source) => Ok(re_read),
            _ => Err(GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "re-read of the fork {} after creation does not name {source} as its parent",
                    re_read.full_name
                ),
            )),
        }
    }

    /// The Gitea instance base URL this client talks to (the
    /// configured URL, or [`DEFAULT_GITEA_URL`]). The CLI uses it to
    /// scope the OBS-side deletion checks to the production
    /// instance: a pool repo on another instance is not a
    /// production package, so the Factory / maintained-instances
    /// reads do not apply to it.
    pub(crate) fn base(&self) -> &str {
        &self.base
    }

    /// Validate a repo-delete request and note its dry-run plan:
    /// client-free: the CLI resolves credentials before calling
    /// it. Returns whether the live delete should run.
    pub(crate) fn repo_delete_plan(
        owner: &str,
        repo: &str,
        force: bool,
        destroy_shipped_history: ShippedHistoryGuardBypass,
        dry_run: &DryRun,
    ) -> Result<bool, GeectlError> {
        validate_gitea_name(owner, "owner")?;
        validate_gitea_name(repo, "repo")?;
        if !dry_run.enabled() && !force {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!(
                    "refusing to delete repository {owner}/{repo} without force: deleting a repository is destructive; pass force to confirm"
                ),
            ));
        }
        // Standalone suffix, like the other plan suffixes: the
        // force suffix already closed its paren, so a leading
        // semicolon would render "(force) (; destroy ...)".
        let destroy = if destroy_shipped_history.bypasses() {
            " (destroy shipped history)"
        } else {
            ""
        };
        Ok(dry_run.allow(&format!(
            "delete repository {owner}/{repo}{}{destroy} (unverified: dry-run does not check the repository exists or is deletable)",
            force_suffix(force)
        )))
    }

    /// Delete a repository (`DELETE /api/v1/repos/{owner}/{repo}`)
    /// and return the deleted name. DryRun-guarded like
    /// `delete_package`: the guard runs before the read, and the
    /// result is `None` in dry-run. The repo is GET-read first to
    /// confirm owner/name — the read is a guard, not just the return
    /// value: `parse_repository` refuses a response naming another
    /// repo, so a delete never runs against the wrong generation.
    /// `force` is the confirmation: without it the delete is
    /// refused client-side (`InvalidInput` naming force) before any
    /// server read, like `delete_package` refusing without force
    /// while open requests exist. A dry-run plan needs no force.
    ///
    /// `destroy_shipped_history` is the pool-repo deletion guard's
    /// override (see [`refuse_delete_of_pool_repo_with_release_branches`]):
    /// `force` alone never bypasses the guard — it is the routine
    /// deletion confirmation — while the override is the deliberate
    /// acknowledgment that the deletion destroys shipped history.
    /// A failed guard read refuses even with the override present.
    pub fn repo_delete(
        &self,
        owner: &str,
        repo: &str,
        force: bool,
        destroy_shipped_history: ShippedHistoryGuardBypass,
        dry_run: &DryRun,
    ) -> Result<Option<String>, GeectlError> {
        if !Self::repo_delete_plan(owner, repo, force, destroy_shipped_history, dry_run)? {
            return Ok(None);
        }
        let existing = self.repo_get(owner, repo)?;
        // The pool-repo deletion guard: a pool repo that still
        // carries release branches is refused, with or without
        // `force` — deleting it kills every branch of a package
        // that is still shipped. The override allows it; a failed
        // branch-list read refuses even with the override.
        refuse_delete_of_pool_repo_with_release_branches(
            self,
            owner,
            repo,
            destroy_shipped_history,
        )?;
        let url = build_url(&self.base, &["api", "v1", "repos", owner, repo], &[]);
        self.http.delete(&url, &self.credentials)?;
        Ok(Some(existing.name))
    }

    /// List repositories: the token owner's own repos when neither
    /// filter is given (`GET /api/v1/user/repos`), one user's repos
    /// (`GET /api/v1/users/{owner}/repos`), one organization's
    /// repos (`GET /api/v1/orgs/{org}/repos`) — or both, the user's
    /// repos first and then the organization's, the `repo list
    /// --user --org` form (osc
    /// `behave/features/git-repo-list.feature`). The agent use case is finding its forks
    /// or an org's repos before acting on one — including finding
    /// the fork of a source under a different name, which the
    /// fork's 409 body does not name. Each list paginates
    /// internally and is bounded (see `list_paged`): past the bound
    /// the call fails naming the list and what the caller can do
    /// about it, never a silent truncation.
    pub fn repo_list(
        &self,
        owner: Option<&str>,
        org: Option<&str>,
    ) -> Result<Vec<GiteaRepository>, GeectlError> {
        if let Some(owner) = owner {
            validate_gitea_name(owner, "owner")?;
        }
        if let Some(org) = org {
            validate_gitea_name(org, "organization")?;
        }
        let mut repos = Vec::new();
        // The bound error's remedy is per form: only the own form
        // can be narrowed (list one user or org instead); a single
        // user, a single org, and a repo's branches have no
        // narrower filter, so their remedy says the list is
        // bounded.
        match (owner, org) {
            (None, None) => repos.extend(self.list_paged::<GiteaRepository>(
                &["api", "v1", "user", "repos"],
                &[],
                "your repositories",
                "list a single user or organization instead",
            )?),
            (Some(owner), None) => repos.extend(self.list_paged::<GiteaRepository>(
                &["api", "v1", "users", owner, "repos"],
                &[],
                &format!("repositories of user {owner}"),
                "the list is bounded at 500 entries",
            )?),
            (None, Some(org)) => repos.extend(self.list_paged::<GiteaRepository>(
                &["api", "v1", "orgs", org, "repos"],
                &[],
                &format!("repositories of organization {org}"),
                "the list is bounded at 500 entries",
            )?),
            (Some(owner), Some(org)) => {
                // The user's repos first, then the org's — osc's
                // `repo list --user --org` order (osc
                // `behave/features/git-repo-list.feature`,
                // "List repos owned by a user and an organization":
                // the user's repo first, then the org's). An org
                // is a user in Gitea, so when `owner` and `org`
                // name the same account the two lists are the same
                // repos — dedupe by full name (case-insensitive,
                // the repo-identity rule) instead of returning
                // every repo twice.
                repos.extend(self.list_paged::<GiteaRepository>(
                    &["api", "v1", "users", owner, "repos"],
                    &[],
                    &format!("repositories of user {owner}"),
                    "the list is bounded at 500 entries",
                )?);
                repos.extend(self.list_paged::<GiteaRepository>(
                    &["api", "v1", "orgs", org, "repos"],
                    &[],
                    &format!("repositories of organization {org}"),
                    "the list is bounded at 500 entries",
                )?);
                // A set, not a linear scan: the two lists hold
                // up to 500 entries each, and the Vec form was
                // O(n^2) on the combined list. `insert` returns
                // false for a duplicate, which is the retain
                // predicate directly; order is unchanged.
                let mut seen: HashSet<String> = HashSet::new();
                repos.retain(|repo| seen.insert(repo.full_name.to_lowercase()));
            }
        }
        Ok(repos)
    }

    /// Validate a repo-create request and note its dry-run plan:
    /// client-free: the CLI resolves credentials before calling
    /// it. Returns whether the live create should run.
    pub(crate) fn repo_create_plan(
        name: &str,
        options: &RepoCreateOptions,
        dry_run: &DryRun,
    ) -> Result<bool, GeectlError> {
        validate_gitea_name(name, "repo")?;
        if let Some(branch) = &options.default_branch {
            validate_git_branch_name(branch)?;
        }
        if let Some(org) = &options.org {
            validate_gitea_name(org, "org")?;
        }
        let private = if options.private { " (private)" } else { "" };
        let target = match &options.org {
            Some(org) => format!("{org}/{name}"),
            None => name.to_string(),
        };
        let description = options
            .description
            .as_ref()
            .map(|description| format!(" (description {})", truncate_plan_text(description)))
            .unwrap_or_default();
        let default_branch = options
            .default_branch
            .as_ref()
            .map(|branch| format!(" (default branch {branch})"))
            .unwrap_or_default();
        Ok(dry_run.allow(&format!(
            "create repository {target}{private}{description}{default_branch} (unverified: dry-run does not check the name is free)"
        )))
    }

    /// Create a repository (`POST /api/v1/user/repos`, or `POST
    /// /api/v1/orgs/{org}/repos` with an org) and return the
    /// created repo. The fixture primitive the live tests use,
    /// and the repo the git-backed new-package flow's sources will
    /// live in. DryRun-guarded like `fork_repo`: the guard runs
    /// before any server read, and the result is `None` in
    /// dry-run. The response is checked against what was asked
    /// for — the name, the privacy flag, and the default branch
    /// when one was named. Without an org the owner is the token
    /// owner, unknown here without a read, so the name (not the
    /// full name) is the identity guard; with an org the owner
    /// is the org, and it is verified too.
    pub fn repo_create(
        &self,
        name: &str,
        options: &RepoCreateOptions,
        dry_run: &DryRun,
    ) -> Result<Option<GiteaRepository>, GeectlError> {
        if !Self::repo_create_plan(name, options, dry_run)? {
            return Ok(None);
        }
        let request = RepoCreateRequest {
            name: name.to_string(),
            private: options.private,
            description: options.description.clone(),
            default_branch: options.default_branch.clone(),
        };
        let body = serde_json::to_string(&request).map_err(|err| {
            GeectlError::new(
                ErrorKind::InternalError,
                format!("cannot serialize the Gitea repo-create request: {err}"),
            )
        })?;
        let url = match &options.org {
            Some(org) => build_url(&self.base, &["api", "v1", "orgs", org, "repos"], &[]),
            None => build_url(&self.base, &["api", "v1", "user", "repos"], &[]),
        };
        let response = self.http.post_json_with(&url, &body, &self.credentials)?;
        let created =
            parse_repository_body(&response, &format!("for the created repository {name}"))?;
        // The same rule as the read path (`parse_repository`):
        // Gitea logins are case-insensitive, so the created name
        // is compared case-insensitively too. A server that
        // answers with the name in another case created the repo
        // that was asked for; a different name is still an error.
        if !created.name.eq_ignore_ascii_case(name) {
            return Err(GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "unexpected Gitea repository response for the created repository {name}: the server answered for {}",
                    created.full_name
                ),
            ));
        }
        // With an org the owner is known upfront, so it is
        // verified too: a server that created the repo under
        // another account did not do what was asked for.
        if let Some(org) = &options.org
            && !created.owner.login.eq_ignore_ascii_case(org)
        {
            return Err(GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "unexpected Gitea repository response for the created repository {name}: the server answered with owner {}, not {org}",
                    created.owner.login
                ),
            ));
        }
        // The create is verified against what was asked for: a
        // server that silently created a public repo, or one with
        // another default branch, must not report success — the
        // options are the caller's instruction, not a hint.
        if let Some(branch) = &options.default_branch
            && created.default_branch != *branch
        {
            return Err(GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "unexpected Gitea repository response for the created repository {name}: the server answered with default branch {}, not {branch}",
                    created.default_branch
                ),
            ));
        }
        if created.private != options.private {
            return Err(GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "unexpected Gitea repository response for the created repository {name}: the server answered with private={}, not {}",
                    created.private, options.private
                ),
            ));
        }
        Ok(Some(created))
    }

    /// Create a repository from a template (`POST
    /// /api/v1/repos/{template_owner}/{template_repo}/generate`)
    /// and return the created repo. The template-based variant of
    /// `repo_create`: the new repo is created under `owner` with
    /// the template's default-branch files — `.gitattributes` /
    /// `.gitignore` for the pool template — because `git_content`
    /// is always true. A template without files still creates an
    /// empty repo, never a repo missing its template files. No
    /// default branch is requested: the new repo takes the
    /// template's default branch, and the response names it — the
    /// caller reads the branch from the created repo instead of
    /// assuming one. DryRun-guarded like `repo_create`: the guard
    /// runs before any server read, and the result is `None` in
    /// dry-run. The response is checked against what was asked
    /// for — the name, the owner, and the privacy flag. A template
    /// that is not a template, or that does not exist, fails on
    /// the generate call itself.
    pub fn repo_create_from_template(
        &self,
        template_owner: &str,
        template_repo: &str,
        owner: &str,
        name: &str,
        options: &RepoCreateFromTemplateOptions,
        dry_run: &DryRun,
    ) -> Result<Option<GiteaRepository>, GeectlError> {
        validate_gitea_name(template_owner, "template owner")?;
        validate_gitea_name(template_repo, "template repo")?;
        validate_gitea_name(owner, "owner")?;
        validate_gitea_name(name, "repo")?;
        let target = format!("{owner}/{name}");
        let private = if options.private { " (private)" } else { "" };
        let description = options
            .description
            .as_ref()
            .map(|description| format!(" (description {})", truncate_plan_text(description)))
            .unwrap_or_default();
        if !dry_run.allow(&format!(
            "create repository {target} from template {template_owner}/{template_repo} (with git content){private}{description} (unverified: dry-run does not check the template exists or the name is free)"
        )) {
            return Ok(None);
        }
        let request = GenerateRepoRequest {
            owner: owner.to_string(),
            name: name.to_string(),
            private: options.private,
            git_content: true,
            description: options.description.clone(),
        };
        let body = serde_json::to_string(&request).map_err(|err| {
            GeectlError::new(
                ErrorKind::InternalError,
                format!("cannot serialize the Gitea repo-generate request: {err}"),
            )
        })?;
        let url = build_url(
            &self.base,
            &[
                "api",
                "v1",
                "repos",
                template_owner,
                template_repo,
                "generate",
            ],
            &[],
        );
        let response = self.http.post_json_with(&url, &body, &self.credentials)?;
        let created =
            parse_repository_body(&response, &format!("for the created repository {name}"))?;
        // The same rule as `repo_create`: Gitea logins are
        // case-insensitive, so the created name and owner are
        // compared case-insensitively too. A server that answers
        // with another name or owner did not do what was asked for.
        if !created.name.eq_ignore_ascii_case(name) {
            return Err(GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "unexpected Gitea repository response for the created repository {name}: the server answered for {}",
                    created.full_name
                ),
            ));
        }
        if !created.owner.login.eq_ignore_ascii_case(owner) {
            return Err(GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "unexpected Gitea repository response for the created repository {name}: the server answered with owner {}, not {owner}",
                    created.owner.login
                ),
            ));
        }
        // The create is verified against what was asked for: a
        // server that silently created a public repo must not
        // report success — the privacy flag is the caller's
        // instruction, not a hint.
        if created.private != options.private {
            return Err(GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "unexpected Gitea repository response for the created repository {name}: the server answered with private={}, not {}",
                    created.private, options.private
                ),
            ));
        }
        // The generate response does not name the default branch:
        // Gitea leaves it empty on the 201, so read the repo back
        // to get the branch the template's files landed on. The
        // generate already created the repo — the 201 was parsed
        // and the name, owner and privacy verified above — so a
        // failed read-back still leaves that repo behind, and the
        // error says so: a probe from the caller cannot prove it
        // when the same read keeps failing. The error carries that
        // as a typed flag, so the caller returns it as-is instead
        // of matching the message.
        let created = if created.default_branch.is_empty() {
            self.repo_get(owner, name).map_err(|err| {
                GeectlError::new(
                    err.kind(),
                    format!(
                        "the generated repository {owner}/{name} could not be read back after creation: {err}; delete the repository and re-run"
                    ),
                )
                .with_creation_proven()
                .with_status_opt(err.status())
.with_retry_after_signal(err.retry_after_signal())
            })?
        } else {
            created
        };
        Ok(Some(created))
    }

    /// Edit a repository's settings (`PATCH
    /// /api/v1/repos/{owner}/{repo}`): the description and the
    /// website. Only the fields that are set are sent, and the
    /// server changes only the fields it receives, so the rest of
    /// the repo settings survive untouched. The edited repo is
    /// read back from the PATCH response and the requested fields
    /// verified against it — like `repo_create` verifies the
    /// requested options — so a server that silently ignored a
    /// field must not report success. In dry-run the edit is
    /// recorded in the plan and nothing is edited — the guard
    /// runs before any server call, like `repo_create`.
    pub fn repo_edit(
        &self,
        owner: &str,
        repo: &str,
        options: &RepoEditOptions,
        dry_run: &DryRun,
    ) -> Result<Option<GiteaRepository>, GeectlError> {
        validate_gitea_name(owner, "owner")?;
        validate_gitea_name(repo, "repo")?;
        options.validate()?;
        if !dry_run.allow(&format!("edit repository {owner}/{repo}")) {
            return Ok(None);
        }
        // A clear sends an empty string: the server clears the
        // field, and the verify below checks the echoed empty value.
        let request = RepoEditRequest {
            description: if options.clear_description {
                Some(String::new())
            } else {
                options.description.clone()
            },
            website: if options.clear_website {
                Some(String::new())
            } else {
                options.website.clone()
            },
        };
        let body = serde_json::to_string(&request).map_err(|err| {
            GeectlError::new(
                ErrorKind::InternalError,
                format!("cannot serialize the Gitea repo-edit request: {err}"),
            )
        })?;
        let url = build_url(&self.base, &["api", "v1", "repos", owner, repo], &[]);
        let response = self.http.patch_json_with(&url, &body, &self.credentials)?;
        let edited = parse_repository(&response, owner, repo)?;
        // The edit is verified against what was asked for: a
        // server that silently kept the old description or
        // website must not report success — the options are the
        // caller's instruction, not a hint.
        if let Some(description) = &options.description
            && edited.description.as_deref() != Some(description.as_str())
        {
            return Err(GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "unexpected Gitea repository response for the edited repository {owner}/{repo}: the server answered with description {:?}, not {description:?}",
                    edited.description
                ),
            ));
        }
        if let Some(website) = &options.website
            && edited.website.as_deref() != Some(website.as_str())
        {
            return Err(GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "unexpected Gitea repository response for the edited repository {owner}/{repo}: the server answered with website {:?}, not {website:?}",
                    edited.website
                ),
            ));
        }
        // A clear is verified like a set: the echoed value must be
        // empty (or absent) — a server that silently kept the old
        // value must not report success.
        if options.clear_description && edited.description.as_deref().is_some_and(|d| !d.is_empty())
        {
            return Err(GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "unexpected Gitea repository response for the edited repository {owner}/{repo}: the server answered with description {:?}, not an empty value — the clear was ignored",
                    edited.description
                ),
            ));
        }
        if options.clear_website && edited.website.as_deref().is_some_and(|w| !w.is_empty()) {
            return Err(GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "unexpected Gitea repository response for the edited repository {owner}/{repo}: the server answered with website {:?}, not an empty value — the clear was ignored",
                    edited.website
                ),
            ));
        }
        Ok(Some(edited))
    }

    /// List a repository's collaborators (`GET
    /// /api/v1/repos/{owner}/{repo}/collaborators`): the users
    /// with access to the repo. Paginates internally and is
    /// bounded like `repo_list`. The entries carry logins only —
    /// the access level of each collaborator comes from
    /// `collaborator_permission`, not from this list.
    pub fn collaborator_list(
        &self,
        owner: &str,
        repo: &str,
    ) -> Result<Vec<GiteaOwner>, GeectlError> {
        validate_gitea_name(owner, "owner")?;
        validate_gitea_name(repo, "repo")?;
        self.list_paged::<GiteaOwner>(
            &["api", "v1", "repos", owner, repo, "collaborators"],
            &[],
            &format!("collaborators of {owner}/{repo}"),
            "the list is bounded at 500 entries",
        )
    }

    /// Read one collaborator's permission (`GET
    /// /api/v1/repos/{owner}/{repo}/collaborators/{user}/permission`):
    /// the access mode the user holds on the repo. This is the
    /// effective access, not membership: a user who is not a
    /// collaborator still reads — `read` on a public repository,
    /// `none` on a private one — so it cannot tell whether the
    /// user is a collaborator at all.
    pub fn collaborator_permission(
        &self,
        owner: &str,
        repo: &str,
        user: &str,
    ) -> Result<GiteaCollaboratorPermission, GeectlError> {
        validate_gitea_name(owner, "owner")?;
        validate_gitea_name(repo, "repo")?;
        validate_gitea_name(user, "collaborator")?;
        let url = build_url(
            &self.base,
            &[
                "api",
                "v1",
                "repos",
                owner,
                repo,
                "collaborators",
                user,
                "permission",
            ],
            &[],
        );
        let body = self.http.get_with(&url, &self.credentials)?;
        parse_collaborator_permission(&body, owner, repo, user)
    }

    /// Whether a user is a collaborator on a repository (`GET
    /// /api/v1/repos/{owner}/{repo}/collaborators/{user}`): 204
    /// when they are, 404 when they are not. The permission read
    /// cannot answer this: it reports the effective access, which
    /// reads even for a non-collaborator.
    pub fn collaborator_is_collaborator(
        &self,
        owner: &str,
        repo: &str,
        user: &str,
    ) -> Result<bool, GeectlError> {
        validate_gitea_name(owner, "owner")?;
        validate_gitea_name(repo, "repo")?;
        validate_gitea_name(user, "collaborator")?;
        let url = build_url(
            &self.base,
            &["api", "v1", "repos", owner, repo, "collaborators", user],
            &[],
        );
        match self.http.get_with(&url, &self.credentials) {
            Ok(_) => Ok(true),
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(false),
            Err(err) => Err(err),
        }
    }

    /// Add a collaborator (`PUT
    /// /api/v1/repos/{owner}/{repo}/collaborators/{user}`) with
    /// the given access level, and return the permission the
    /// server reports afterwards. The PUT answers 204 with no
    /// body, so the grant is verified by re-reading the
    /// permission — like the fork re-reads the fork — and a
    /// server that records less than asked for fails here instead
    /// of reporting success. Access is hierarchical: a user who
    /// already holds more (an org owner reads back `owner`)
    /// satisfies the grant, and the returned permission says so.
    /// DryRun-guarded like `repo_create`: the guard runs before
    /// any server read, and the result is `None` in dry-run.
    /// `force` is the confirmation for an admin grant: without
    /// it an admin grant is refused client-side (`InvalidInput`
    /// naming force) before any server read. A dry-run plan
    /// needs no force.
    pub fn collaborator_add(
        &self,
        owner: &str,
        repo: &str,
        user: &str,
        permission: GiteaAccess,
        force: bool,
        dry_run: &DryRun,
    ) -> Result<Option<GiteaCollaboratorPermission>, GeectlError> {
        validate_gitea_name(owner, "owner")?;
        validate_gitea_name(repo, "repo")?;
        validate_gitea_name(user, "collaborator")?;
        if !dry_run.allow(&format!(
            "add collaborator {user} to {owner}/{repo} with {} access{}",
            permission.as_str(),
            force_suffix(force)
        )) {
            return Ok(None);
        }
        if permission == GiteaAccess::Admin && !force {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!(
                    "refusing to add collaborator {user} to {owner}/{repo} with admin access without force: granting admin access is a privilege grant; pass force to confirm"
                ),
            ));
        }
        let request = AddCollaboratorRequest { permission };
        let body = serde_json::to_string(&request).map_err(|err| {
            GeectlError::new(
                ErrorKind::InternalError,
                format!("cannot serialize the Gitea collaborator-add request: {err}"),
            )
        })?;
        let url = build_url(
            &self.base,
            &["api", "v1", "repos", owner, repo, "collaborators", user],
            &[],
        );
        self.http.put_json_with(&url, &body, &self.credentials)?;
        let granted = self.collaborator_permission(owner, repo, user)?;
        if !granted.permission.grants_at_least(permission) {
            return Err(GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "unexpected Gitea collaborator permission for {user} on {owner}/{repo}: the server granted {:?}, not {} access or more",
                    granted.permission,
                    permission.as_str()
                ),
            ));
        }
        Ok(Some(granted))
    }

    /// Remove a collaborator (`DELETE
    /// /api/v1/repos/{owner}/{repo}/collaborators/{user}`) and
    /// return the removed login. Membership is read first: a
    /// user who is not a collaborator answers 404 there, so the
    /// remove refuses with `NotFound` naming the user before any
    /// delete runs — like `repo_delete` reads the repo first. The
    /// permission read cannot be the pre-check: it reports the
    /// effective access, which reads even for a non-collaborator.
    /// `force` is the confirmation: without it the remove is
    /// refused client-side (`InvalidInput` naming force) before
    /// any server read. A dry-run plan needs no force.
    pub fn collaborator_remove(
        &self,
        owner: &str,
        repo: &str,
        user: &str,
        force: bool,
        dry_run: &DryRun,
    ) -> Result<Option<String>, GeectlError> {
        validate_gitea_name(owner, "owner")?;
        validate_gitea_name(repo, "repo")?;
        validate_gitea_name(user, "collaborator")?;
        if !dry_run.allow(&format!(
            "remove collaborator {user} from {owner}/{repo}{}",
            force_suffix(force)
        )) {
            return Ok(None);
        }
        if !force {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!(
                    "refusing to remove collaborator {user} from {owner}/{repo} without force: removing access is destructive; pass force to confirm"
                ),
            ));
        }
        if !self.collaborator_is_collaborator(owner, repo, user)? {
            return Err(GeectlError::new(
                ErrorKind::NotFound,
                format!("collaborator {user} not found on {owner}/{repo}"),
            ));
        }
        let url = build_url(
            &self.base,
            &["api", "v1", "repos", owner, repo, "collaborators", user],
            &[],
        );
        self.http.delete(&url, &self.credentials)?;
        Ok(Some(user.to_string()))
    }

    /// List an organization's teams (`GET
    /// /api/v1/orgs/{org}/teams`). Paginates internally and is
    /// bounded like `repo_list`.
    pub fn team_list(&self, org: &str) -> Result<Vec<GiteaTeam>, GeectlError> {
        validate_gitea_name(org, "organization")?;
        self.list_paged::<GiteaTeam>(
            &["api", "v1", "orgs", org, "teams"],
            &[],
            &format!("teams of organization {org}"),
            "the list is bounded at 500 entries",
        )
    }

    /// Read one team (`GET /api/v1/teams/{id}`).
    pub fn team_get(&self, id: i64) -> Result<GiteaTeam, GeectlError> {
        validate_team_id(id)?;
        let id_str = id.to_string();
        let url = build_url(&self.base, &["api", "v1", "teams", &id_str], &[]);
        let body = self.http.get_with(&url, &self.credentials)?;
        parse_team(&body, id)
    }

    /// Create an org team (`POST /api/v1/orgs/{org}/teams`) and
    /// return the created team. DryRun-guarded like
    /// `repo_create`: the guard runs before any server read, and
    /// the result is `None` in dry-run. `force` is the
    /// confirmation for a privileged team: without it a create
    /// granting admin permission, access to all repositories,
    /// or repository creation is refused client-side
    /// (`InvalidInput` naming force) before any server read. A
    /// dry-run plan needs no force. The response is checked
    /// against what was asked for — the name, the organization
    /// when the server names it, the permission per unit in
    /// `units_map` (read when none was named), the units, and
    /// both flags: a server that silently created a different
    /// team must not report success.
    pub fn team_create(
        &self,
        org: &str,
        name: &str,
        options: &TeamCreateOptions,
        force: bool,
        dry_run: &DryRun,
    ) -> Result<Option<GiteaTeam>, GeectlError> {
        validate_gitea_name(org, "organization")?;
        validate_gitea_team_name(name)?;
        if let Some(description) = &options.description
            && description.chars().count() > GITEA_TEAM_DESCRIPTION_MAX_LEN
        {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!(
                    "invalid Gitea team description: over {GITEA_TEAM_DESCRIPTION_MAX_LEN} characters"
                ),
            ));
        }
        if let Some(units) = &options.units {
            for unit in units {
                if !GITEA_TEAM_ALL_UNITS.contains(&unit.as_str()) {
                    return Err(GeectlError::new(
                        ErrorKind::InvalidInput,
                        format!("invalid Gitea team unit: {unit:?}"),
                    ));
                }
            }
        }
        let want_permission = options.permission.unwrap_or(GiteaAccess::Read);
        // Name the force-gated grants in the plan: an admin,
        // all-repositories, or repository-creation team plans
        // identically to a default read team otherwise, yet live
        // refuses the privileged form without force.
        let grants = {
            let mut grants = Vec::new();
            if want_permission == GiteaAccess::Admin {
                grants.push("admin permission");
            }
            if options.includes_all_repositories {
                grants.push("access to all repositories");
            }
            if options.can_create_org_repo {
                grants.push("repository creation");
            }
            if grants.is_empty() {
                String::new()
            } else {
                format!(" ({})", grants.join(", "))
            }
        };
        if !dry_run.allow(&format!(
            "create team {name} in organization {org}{grants}{} (unverified: dry-run does not check the name is free)",
            force_suffix(force)
        )) {
            return Ok(None);
        }
        if !force
            && (want_permission == GiteaAccess::Admin
                || options.includes_all_repositories
                || options.can_create_org_repo)
        {
            let grant = if want_permission == GiteaAccess::Admin {
                "admin permission"
            } else if options.includes_all_repositories {
                "access to all repositories"
            } else {
                "repository creation"
            };
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!(
                    "refusing to create team {name} in organization {org} without force: creating a team with {grant} is a privilege grant; pass force to confirm"
                ),
            ));
        }
        // Duplicates are dropped and an empty list means unset:
        // the server dedupes the units it grants, so the request
        // and the verification must agree on the deduped set.
        let want_units: Vec<String> = match &options.units {
            Some(units) if !units.is_empty() => {
                let mut seen = HashSet::new();
                units
                    .iter()
                    .filter(|u| seen.insert(u.as_str()))
                    .cloned()
                    .collect()
            }
            _ => GITEA_TEAM_ALL_UNITS.iter().map(|u| u.to_string()).collect(),
        };
        let request = TeamCreateRequest {
            name: name.to_string(),
            description: options.description.clone(),
            permission: want_permission,
            units: want_units.clone(),
            units_map: want_units
                .iter()
                .map(|u| (u.clone(), want_permission))
                .collect(),
            includes_all_repositories: options.includes_all_repositories,
            can_create_org_repo: options.can_create_org_repo,
        };
        let body = serde_json::to_string(&request).map_err(|err| {
            GeectlError::new(
                ErrorKind::InternalError,
                format!("cannot serialize the Gitea team-create request: {err}"),
            )
        })?;
        let url = build_url(&self.base, &["api", "v1", "orgs", org, "teams"], &[]);
        let response = self.http.post_json_with(&url, &body, &self.credentials)?;
        let created = parse_team_body(&response, &format!("for the created team {name}"))?;
        if created.name != name {
            return Err(GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "unexpected Gitea team response for the created team {name}: the server answered for {}",
                    created.name
                ),
            ));
        }
        // The list endpoint leaves the organization null, so the
        // check runs only when the server names it.
        if let Some(org_name) = &created.organization
            && !org_name.name.eq_ignore_ascii_case(org)
        {
            return Err(GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "unexpected Gitea team response for the created team {name}: the server answered for organization {}",
                    org_name.name
                ),
            ));
        }
        // An admin team is granted all units whatever subset was
        // asked for, so the verification expects the full set
        // for an admin team and the asked set otherwise.
        let verify_units: Vec<String> = if want_permission == GiteaAccess::Admin {
            GITEA_TEAM_ALL_UNITS.iter().map(|u| u.to_string()).collect()
        } else {
            want_units.clone()
        };
        // The server reports `none` as the team permission for
        // read and write teams — the grant lives per unit in
        // `units_map` — so the permission is verified there, not
        // on the top-level field. An admin team reports `admin`
        // on the top level too, and that is checked.
        if want_permission == GiteaAccess::Admin && created.permission != GiteaAccessMode::Admin {
            return Err(GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "unexpected Gitea team response for the created team {name}: the server answered with {:?} permission, not admin",
                    created.permission
                ),
            ));
        }
        let want_mode = GiteaAccessMode::from(want_permission);
        for unit in &verify_units {
            match created.units_map.get(unit) {
                Some(mode) if *mode == want_mode => {}
                _ => {
                    return Err(GeectlError::new(
                        ErrorKind::ServerError,
                        format!(
                            "unexpected Gitea team response for the created team {name}: the server answered with {:?} for unit {unit}, not {want_mode:?}",
                            created.units_map.get(unit)
                        ),
                    ));
                }
            }
        }
        // The server reorders the units list, so the set is
        // compared sorted, not in order.
        let mut got_units = created.units.clone();
        got_units.sort();
        let mut want_units_sorted = verify_units.clone();
        want_units_sorted.sort();
        if got_units != want_units_sorted {
            return Err(GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "unexpected Gitea team response for the created team {name}: the server answered with units {got_units:?}, not {want_units_sorted:?}"
                ),
            ));
        }
        if created.includes_all_repositories != options.includes_all_repositories {
            return Err(GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "unexpected Gitea team response for the created team {name}: the server answered with includes_all_repositories={}, not {}",
                    created.includes_all_repositories, options.includes_all_repositories
                ),
            ));
        }
        if created.can_create_org_repo != options.can_create_org_repo {
            return Err(GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "unexpected Gitea team response for the created team {name}: the server answered with can_create_org_repo={}, not {}",
                    created.can_create_org_repo, options.can_create_org_repo
                ),
            ));
        }
        Ok(Some(created))
    }

    /// Delete an org team (`DELETE /api/v1/teams/{id}`) and
    /// return the deleted team's name. The team is read first:
    /// a team that does not exist answers 404 there, so the
    /// delete refuses with `NotFound` naming the id before any
    /// delete runs — like `repo_delete` reads the repo first.
    /// `force` is the confirmation: without it the delete is
    /// refused client-side (`InvalidInput` naming force) before
    /// any server read. A dry-run plan needs no force.
    pub fn team_delete(
        &self,
        id: i64,
        force: bool,
        dry_run: &DryRun,
    ) -> Result<Option<String>, GeectlError> {
        validate_team_id(id)?;
        if !dry_run.allow(&format!(
            "delete team {id}{} (unverified: dry-run does not check the team exists)",
            force_suffix(force)
        )) {
            return Ok(None);
        }
        if !force {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!(
                    "refusing to delete team {id} without force: deleting a team is destructive; pass force to confirm"
                ),
            ));
        }
        let existing = self.team_get(id)?;
        let id_str = id.to_string();
        let url = build_url(&self.base, &["api", "v1", "teams", &id_str], &[]);
        self.http.delete(&url, &self.credentials)?;
        Ok(Some(existing.name))
    }

    /// List a team's members (`GET /api/v1/teams/{id}/members`).
    /// Paginates internally and is bounded like `repo_list`.
    pub fn team_list_members(&self, id: i64) -> Result<Vec<GiteaOwner>, GeectlError> {
        validate_team_id(id)?;
        let id_str = id.to_string();
        self.list_paged::<GiteaOwner>(
            &["api", "v1", "teams", &id_str, "members"],
            &[],
            &format!("members of team {id}"),
            "the list is bounded at 500 entries",
        )
    }

    /// Read one team member (`GET
    /// /api/v1/teams/{id}/members/{user}`): the member's login.
    /// A user who is not a member answers 404, which reads as
    /// `NotFound` naming the user — the same read the remove
    /// pre-check and the add verification use.
    pub fn team_member_get(&self, id: i64, user: &str) -> Result<GiteaOwner, GeectlError> {
        validate_team_id(id)?;
        validate_gitea_name(user, "member")?;
        let id_str = id.to_string();
        let url = build_url(
            &self.base,
            &["api", "v1", "teams", &id_str, "members", user],
            &[],
        );
        let body = self.http.get_with(&url, &self.credentials)?;
        parse_team_member(&body, id, user)
    }

    /// Add a member to a team (`PUT
    /// /api/v1/teams/{id}/members/{user}`) and return the member
    /// read back. The PUT answers 204 with no body, so the add
    /// is verified by re-reading the member — like the
    /// collaborator add re-reads the permission. A server that
    /// answers the add without recording it fails here instead
    /// of reporting success. DryRun-guarded like `repo_create`:
    /// the guard runs before any server read, and the result is
    /// `None` in dry-run. `force` is the confirmation: without
    /// it the add is refused client-side (`InvalidInput` naming
    /// force) before any server read — the team's level is not
    /// known without a read, so every add confirms. A dry-run
    /// plan needs no force.
    pub fn team_add_member(
        &self,
        id: i64,
        user: &str,
        force: bool,
        dry_run: &DryRun,
    ) -> Result<Option<GiteaOwner>, GeectlError> {
        validate_team_id(id)?;
        validate_gitea_name(user, "member")?;
        if !dry_run.allow(&format!(
            "add member {user} to team {id}{}",
            force_suffix(force)
        )) {
            return Ok(None);
        }
        if !force {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!(
                    "refusing to add member {user} to team {id} without force: adding a member grants the team's access; pass force to confirm"
                ),
            ));
        }
        let id_str = id.to_string();
        let url = build_url(
            &self.base,
            &["api", "v1", "teams", &id_str, "members", user],
            &[],
        );
        self.http.put_json_with(&url, "{}", &self.credentials)?;
        Ok(Some(self.team_member_get(id, user)?))
    }

    /// Remove a member from a team (`DELETE
    /// /api/v1/teams/{id}/members/{user}`) and return the removed
    /// login. The member is read first: a user who is not a
    /// member answers 404 there, so the remove refuses with
    /// `NotFound` naming the user before any delete runs.
    /// `force` is the confirmation: without it the remove is
    /// refused client-side (`InvalidInput` naming force) before
    /// any server read. A dry-run plan needs no force.
    pub fn team_remove_member(
        &self,
        id: i64,
        user: &str,
        force: bool,
        dry_run: &DryRun,
    ) -> Result<Option<String>, GeectlError> {
        validate_team_id(id)?;
        validate_gitea_name(user, "member")?;
        if !dry_run.allow(&format!(
            "remove member {user} from team {id}{}",
            force_suffix(force)
        )) {
            return Ok(None);
        }
        if !force {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!(
                    "refusing to remove member {user} from team {id} without force: removing a member is destructive; pass force to confirm"
                ),
            ));
        }
        let existing = self.team_member_get(id, user)?;
        let id_str = id.to_string();
        let url = build_url(
            &self.base,
            &["api", "v1", "teams", &id_str, "members", user],
            &[],
        );
        self.http.delete(&url, &self.credentials)?;
        Ok(Some(existing.login))
    }

    /// List a team's repositories (`GET /api/v1/teams/{id}/repos`).
    /// Paginates internally and is bounded like `repo_list`.
    pub fn team_list_repos(&self, id: i64) -> Result<Vec<GiteaRepository>, GeectlError> {
        validate_team_id(id)?;
        let id_str = id.to_string();
        self.list_paged::<GiteaRepository>(
            &["api", "v1", "teams", &id_str, "repos"],
            &[],
            &format!("repositories of team {id}"),
            "the list is bounded at 500 entries",
        )
    }

    /// Read one team repository (`GET
    /// /api/v1/teams/{id}/repos/{org}/{repo}`): the repo entry.
    /// A repo the team cannot access answers 404, which reads as
    /// `NotFound` naming the repo — the same read the remove
    /// pre-check and the add verification use.
    pub fn team_repo_get(
        &self,
        id: i64,
        org: &str,
        repo: &str,
    ) -> Result<GiteaRepository, GeectlError> {
        validate_team_id(id)?;
        validate_gitea_name(org, "organization")?;
        validate_gitea_name(repo, "repo")?;
        let id_str = id.to_string();
        let url = build_url(
            &self.base,
            &["api", "v1", "teams", &id_str, "repos", org, repo],
            &[],
        );
        let body = self.http.get_with(&url, &self.credentials)?;
        parse_repository(&body, org, repo)
    }

    /// Add a repository to a team (`PUT
    /// /api/v1/teams/{id}/repos/{org}/{repo}`) and return the repo
    /// entry read back. The PUT answers 204 with no body, so the
    /// add is verified by re-reading the repo entry. DryRun-guarded
    /// like `repo_create`: the guard runs before any server read,
    /// and the result is `None` in dry-run. `force` is the
    /// confirmation: without it the add is refused client-side
    /// (`InvalidInput` naming force) before any server read —
    /// the team's level is not known without a read, so every
    /// add confirms. A dry-run plan needs no force.
    pub fn team_add_repo(
        &self,
        id: i64,
        org: &str,
        repo: &str,
        force: bool,
        dry_run: &DryRun,
    ) -> Result<Option<GiteaRepository>, GeectlError> {
        validate_team_id(id)?;
        validate_gitea_name(org, "organization")?;
        validate_gitea_name(repo, "repo")?;
        if !dry_run.allow(&format!(
            "add repository {org}/{repo} to team {id}{}",
            force_suffix(force)
        )) {
            return Ok(None);
        }
        if !force {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!(
                    "refusing to add repository {org}/{repo} to team {id} without force: adding a repository grants the team's access; pass force to confirm"
                ),
            ));
        }
        let id_str = id.to_string();
        let url = build_url(
            &self.base,
            &["api", "v1", "teams", &id_str, "repos", org, repo],
            &[],
        );
        self.http.put_json_with(&url, "{}", &self.credentials)?;
        Ok(Some(self.team_repo_get(id, org, repo)?))
    }

    /// Remove a repository from a team (`DELETE
    /// /api/v1/teams/{id}/repos/{org}/{repo}`) and return the
    /// removed repo's full name. The repo entry is read first: a
    /// repo the team cannot access answers 404 there, so the
    /// remove refuses with `NotFound` naming the repo before any
    /// delete runs. `force` is the confirmation: without it the
    /// remove is refused client-side (`InvalidInput` naming
    /// force) before any server read. A dry-run plan needs no
    /// force.
    pub fn team_remove_repo(
        &self,
        id: i64,
        org: &str,
        repo: &str,
        force: bool,
        dry_run: &DryRun,
    ) -> Result<Option<String>, GeectlError> {
        validate_team_id(id)?;
        validate_gitea_name(org, "organization")?;
        validate_gitea_name(repo, "repo")?;
        if !dry_run.allow(&format!(
            "remove repository {org}/{repo} from team {id}{}",
            force_suffix(force)
        )) {
            return Ok(None);
        }
        if !force {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!(
                    "refusing to remove repository {org}/{repo} from team {id} without force: removing repo access is destructive; pass force to confirm"
                ),
            ));
        }
        let existing = self.team_repo_get(id, org, repo)?;
        let id_str = id.to_string();
        let url = build_url(
            &self.base,
            &["api", "v1", "teams", &id_str, "repos", org, repo],
            &[],
        );
        self.http.delete(&url, &self.credentials)?;
        Ok(Some(existing.full_name))
    }

    /// List a repository's branches (`GET
    /// /api/v1/repos/{owner}/{repo}/branches`): the names and head
    /// commits of what a fork carries. Paginates internally and is
    /// bounded like `repo_list`.
    pub fn branch_list(&self, owner: &str, repo: &str) -> Result<Vec<GiteaBranch>, GeectlError> {
        validate_gitea_name(owner, "owner")?;
        validate_gitea_name(repo, "repo")?;
        self.list_paged::<GiteaBranch>(
            &["api", "v1", "repos", owner, repo, "branches"],
            &[],
            &format!("branches of {owner}/{repo}"),
            "the list is bounded at 500 entries",
        )
    }

    /// Resolve a package + a Leap release to the pool repo and
    /// branch it lives on: the repo is always `pool/<package>`,
    /// and the branch is the release's codestream branch,
    /// verified to exist on the pool repo — the branch list is
    /// the source of truth, so a release with no branch on this
    /// repo is a `NotFound` error naming the branches the repo
    /// does carry, when it carries any — not a silent wrong
    /// branch. A package with no pool repo at all fails on the
    /// branch-list read, naming the repo.
    pub fn pool_resolve(
        &self,
        package: &str,
        release: &str,
    ) -> Result<PoolResolution, GeectlError> {
        let branch = pool_branch_for_release(release)?;
        let branches = self.branch_list("pool", package)?;
        match branches.iter().find(|b| b.name == branch) {
            Some(found) => Ok(PoolResolution {
                owner: "pool".to_string(),
                repo: package.to_string(),
                branch,
                head: found.commit.id.clone(),
            }),
            None => {
                // No suffix when the repo carries no branches: the
                // list would end in `available branches: ` with
                // nothing after it.
                let message = if branches.is_empty() {
                    format!(
                        "no branch {branch} on pool/{package} for release {release}: the branch list came back empty"
                    )
                } else {
                    format!(
                        "no branch {branch} on pool/{package} for release {release}: available branches: {}",
                        branches
                            .iter()
                            .map(|b| b.name.as_str())
                            .collect::<Vec<_>>()
                            .join(", ")
                    )
                };
                Err(GeectlError::new(ErrorKind::NotFound, message))
            }
        }
    }

    /// Read one branch (`GET
    /// /api/v1/repos/{owner}/{repo}/branches/{branch}`): verify a
    /// branch exists before naming it in a scmsync URL. The branch
    /// is one encoded segment, so a slashed name (`feature/x`)
    /// travels as `feature%2Fx` and the server decodes it.
    pub fn branch_get(
        &self,
        owner: &str,
        repo: &str,
        branch: &str,
    ) -> Result<GiteaBranch, GeectlError> {
        validate_scmsync_owner_name(owner)?;
        validate_gitea_name(repo, "repo")?;
        validate_git_branch_name(branch)?;
        let url = build_url(
            &self.base,
            &["api", "v1", "repos", owner, repo, "branches", branch],
            &[],
        );
        let body = self.http.get_with(&url, &self.credentials)?;
        parse_branch(&body, owner, repo, branch)
    }

    /// The head commit SHA of a branch: the sync-verification
    /// primitive — the SHA the filer compares against the OBS side
    /// (`_scmsync.obsinfo`) before filing from a git-backed
    /// package. A branch read; only the commit id is returned.
    pub fn branch_head(
        &self,
        owner: &str,
        repo: &str,
        branch: &str,
    ) -> Result<String, GeectlError> {
        Ok(self.branch_get(owner, repo, branch)?.commit.id)
    }

    /// Find `head_owner`'s fork of `expected` (`owner/repo`)
    /// under a renamed name: list the owner's repos and take the
    /// one whose parent is the target. None when the owner holds
    /// no fork of the target. The list runs after an
    /// authenticated 404 on the derived name, after a redirect
    /// from it, or when the derived name exists but is not a
    /// fork of the target and shadows the renamed fork: a
    /// renamed repo 301s to its new name, and an anonymous
    /// redirect or shadow reaches the list too — the list
    /// returns only public repos for an anonymous caller, so
    /// nothing private leaks; worst case is no fork found
    /// instead of the token error when the server redirects a
    /// private renamed fork before checking visibility.
    pub(crate) fn renamed_fork_of(
        &self,
        head_owner: &str,
        expected: &str,
    ) -> Result<Option<GiteaRepository>, GeectlError> {
        // A 404 from the list means the owner holds no visible
        // repos — a typo'd owner, or an owner with no repos at
        // all — which is the same as holding no fork of the
        // target: None, so the caller refuses with the fork-first
        // remedy instead of leaking the raw 404. Any other list
        // failure propagates.
        let repos = match self.repo_list(Some(head_owner), None) {
            Ok(repos) => repos,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(err),
        };
        Ok(repos.into_iter().find(|repo| {
            repo.parent
                .as_ref()
                .is_some_and(|parent| parent.full_name.eq_ignore_ascii_case(expected))
        }))
    }

    /// Delete a branch (`DELETE
    /// /api/v1/repos/{owner}/{repo}/branches/{branch}`): the
    /// cleanup for a cut that landed at the wrong head. The
    /// caller re-reads the branch first and calls this only
    /// when the re-read still found it at the created head —
    /// the delete itself never re-reads, and the check holds
    /// at check time only. Crate-private: it exists only
    /// as this cleanup helper, so it takes no `DryRun`; the
    /// caller already passed its dry-run gate. A branch
    /// already gone is already gone, never an error — the
    /// caller wants the branch absent, not a deletion receipt.
    pub(crate) fn branch_delete(
        &self,
        owner: &str,
        repo: &str,
        branch: &str,
    ) -> Result<(), GeectlError> {
        validate_gitea_name(owner, "owner")?;
        validate_gitea_name(repo, "repo")?;
        validate_git_branch_name(branch)?;
        let url = build_url(
            &self.base,
            &["api", "v1", "repos", owner, repo, "branches", branch],
            &[],
        );
        match self.http.delete(&url, &self.credentials) {
            Ok(_) => Ok(()),
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
            Err(err) => Err(err),
        }
    }

    /// Validate a branch-create request and note its dry-run plan:
    /// client-free: the CLI resolves credentials before calling
    /// it. Returns whether the live create should run.
    pub(crate) fn branch_create_plan(
        owner: &str,
        repo: &str,
        branch: &str,
        from: Option<&str>,
        dry_run: &DryRun,
    ) -> Result<bool, GeectlError> {
        validate_gitea_name(owner, "owner")?;
        validate_gitea_name(repo, "repo")?;
        validate_git_branch_name(branch)?;
        if let Some(from) = from {
            if looks_like_full_commit_sha(from) {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!(
                        "cannot cut branch {branch} on {owner}/{repo} from commit {from}: Gitea's branch-create endpoint takes a branch name for the source, not a commit SHA; pass --from <branch> instead"
                    ),
                ));
            }
            validate_git_branch_name(from)?;
        }
        Ok(dry_run.allow(&format!(
            "create branch {branch} on {owner}/{repo} from {}",
            from.unwrap_or("<default branch>")
        )))
    }

    /// Create a branch on a repository (`POST
    /// /api/v1/repos/{owner}/{repo}/branches`): the
    /// release-branch cut — a new branch from a source branch,
    /// the repo's default branch when `--from` is omitted. The
    /// source is verified to exist first: a missing source
    /// branch is `NotFound` naming it. A commit SHA is refused
    /// outright: Gitea resolves `old_branch_name` as a branch
    /// name only, so a SHA answers 404 (proven against Gitea
    /// 1.24.7) — no endpoint on this Gitea cuts a branch from
    /// a bare SHA. A branch of the target name already existing
    /// is a refusal naming it — at the pre-check, and at the
    /// create too: a 409 from the create means a branch of this
    /// name landed between the check and the create, and maps
    /// to the same refusal. The response is verified like
    /// `branch_get`, and the created head must match the source
    /// head: a server that answers for another branch, or cuts
    /// the branch from another ref, did not do what was asked
    /// for. The pin is enforced by that check: the create names
    /// the source branch, and a source that moves between the
    /// read and the POST is caught by the mismatch — the cut
    /// branch is removed only when a re-read still finds it at
    /// the created head, and the call fails. The re-read is a
    /// check, not a guard: a push landing between the re-read
    /// and the delete is still deleted — the check and the
    /// delete are not atomic, and the branch-delete API has no
    /// conditional delete. In dry-run
    /// the create is recorded in the plan and nothing is created
    /// — no server read runs, like `repo_create_from_template`.
    pub fn branch_create(
        &self,
        owner: &str,
        repo: &str,
        branch: &str,
        from: Option<&str>,
        dry_run: &DryRun,
    ) -> Result<Option<GiteaBranch>, GeectlError> {
        if !Self::branch_create_plan(owner, repo, branch, from, dry_run)? {
            return Ok(None);
        }
        // The source must exist before the create: a missing
        // source branch is NotFound naming it, never a 404 from
        // the POST. A commit SHA never reaches here — it is
        // refused above. The source head is resolved with the
        // branch read: the create response must cut the branch
        // at exactly this commit, so a server answering with
        // another head is caught below.
        let (source, source_head) = match from {
            Some(from) => {
                let head = self.branch_get(owner, repo, from)?.commit.id;
                (from.to_string(), head)
            }
            None => {
                let default_branch = self.repo_get(owner, repo)?.default_branch;
                if default_branch.is_empty() {
                    return Err(GeectlError::new(
                        ErrorKind::InvalidInput,
                        format!(
                            "Gitea repository {owner}/{repo} has no default branch; pass --from <branch> to name the source"
                        ),
                    ));
                }
                let head = self.branch_get(owner, repo, &default_branch)?.commit.id;
                (default_branch, head)
            }
        };
        // The target pre-check: a branch of this name already
        // existing is a refusal naming it, not a 409 from the
        // create. Only a NotFound proceeds — any other read
        // failure fails closed.
        match self.branch_get(owner, repo, branch) {
            Ok(_) => {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!(
                        "Gitea branch {branch} already exists on {owner}/{repo}; delete it, or pick another branch name"
                    ),
                ));
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }
        // The create names the source branch: Gitea resolves
        // `old_branch_name` as a branch name only — a full
        // commit SHA answers 404 (proven against Gitea 1.24.7),
        // so the resolved head SHA cannot ride in the request.
        // The pin is enforced below instead: the created head
        // must match the resolved source head, and a mismatch
        // removes the cut branch.
        let request = CreateBranchRequest {
            new_branch_name: branch.to_string(),
            old_branch_name: source.clone(),
        };
        let body = serde_json::to_string(&request).map_err(|err| {
            GeectlError::new(
                ErrorKind::InternalError,
                format!("cannot serialize the Gitea branch-create request: {err}"),
            )
        })?;
        let url = build_url(
            &self.base,
            &["api", "v1", "repos", owner, repo, "branches"],
            &[],
        );
        let response = self
            .http
            .post_json_with(&url, &body, &self.credentials)
            .map_err(|err| {
                // Only a 403 takes the creation ask: a 401 (a
                // token expiring or revoked between the pre-check
                // read and the POST) keeps the kind's generic
                // credentials remediation. The status rides on
                // the error, so this matches on it, never on the
                // context string.
                if err.kind() == ErrorKind::AuthFailed && err.status() == Some(403) {
                    write_permission_denied(
                        &format!(
                            "cannot create branch {branch} on {owner}/{repo} from {source}: the token owner lacks permission to create branches in the {owner} account"
                        ),
                        owner,
                        "branch",
                        "branch",
                        403,
                    )
                } else if err.kind() == ErrorKind::AlreadyExists {
                    // A 409 from the create: a branch of this name
                    // landed between the pre-check and the POST. The
                    // refusal names the branch the same way the
                    // pre-check does — never the bare transport
                    // error, which names only the endpoint.
                    GeectlError::new(
                        ErrorKind::InvalidInput,
                        format!(
                            "Gitea branch {branch} already exists on {owner}/{repo}; delete it, or pick another branch name"
                        ),
                    )
                } else {
                    err
                }
            })?;
        let created = parse_branch(&response, owner, repo, branch)?;
        if !created.commit.id.eq_ignore_ascii_case(&source_head) {
            // The source moved between the read and the POST:
            // the server cut the branch at another head. The
            // cut branch is removed only when a re-read still
            // finds it at the created head — the check holds at
            // check time only: a push landing between the
            // re-read and the delete is still deleted, because
            // the check and the delete are not atomic and the
            // branch-delete API has no conditional delete. A
            // branch that moved is left in place, and a re-read
            // that fails fails closed without deleting — the
            // mismatch is reported with the outcome either way,
            // never swallowed.
            return Err(match self.branch_get(owner, repo, branch) {
                Ok(current) if current.commit.id.eq_ignore_ascii_case(&created.commit.id) => {
                    match self.branch_delete(owner, repo, branch) {
                        Ok(()) => GeectlError::new(
                            ErrorKind::ServerError,
                            format!(
                                "unexpected Gitea branch response for {owner}/{repo}@{branch}: the server cut it at {} instead of {source_head}; the cut branch was removed",
                                created.commit.id
                            ),
                        ),
                        Err(delete_err) => GeectlError::new(
                            ErrorKind::ServerError,
                            format!(
                                "unexpected Gitea branch response for {owner}/{repo}@{branch}: the server cut it at {} instead of {source_head}; removing the cut branch failed: {delete_err}",
                                created.commit.id
                            ),
                        ),
                    }
                }
                Ok(current) => GeectlError::new(
                    ErrorKind::ServerError,
                    format!(
                        "unexpected Gitea branch response for {owner}/{repo}@{branch}: the server cut it at {} instead of {source_head}; the branch has since moved to {} and was left in place",
                        created.commit.id, current.commit.id
                    ),
                ),
                Err(err) if err.kind() == ErrorKind::NotFound => GeectlError::new(
                    ErrorKind::ServerError,
                    format!(
                        "unexpected Gitea branch response for {owner}/{repo}@{branch}: the server cut it at {} instead of {source_head}; the branch is already gone",
                        created.commit.id
                    ),
                ),
                Err(err) => GeectlError::new(
                    ErrorKind::ServerError,
                    format!(
                        "unexpected Gitea branch response for {owner}/{repo}@{branch}: the server cut it at {} instead of {source_head}; re-reading the branch failed: {err}; the branch was left in place",
                        created.commit.id
                    ),
                ),
            });
        }
        Ok(Some(created))
    }

    /// Read the maintainers recorded in a git project's
    /// `_maintainership.json` (`GET
    /// /api/v1/repos/{owner}/{repo}/raw/_maintainership.json`): the
    /// project maintainers and the per-package maintainers, as typed
    /// values — the git-side counterpart of the OBS `maintainers`
    /// read. The file is read from the repo's default branch. A repo
    /// without the file is `NotFound`, never an empty maintainership
    /// — the caller asked for that repo's maintainers.
    pub fn maintainership(&self, owner: &str, repo: &str) -> Result<Maintainership, GeectlError> {
        validate_scmsync_owner_name(owner)?;
        validate_gitea_name(repo, "repo")?;
        let url = build_url(
            &self.base,
            &[
                "api",
                "v1",
                "repos",
                owner,
                repo,
                "raw",
                "_maintainership.json",
            ],
            &[],
        );
        let body = self.http.get_with(&url, &self.credentials)?;
        parse_maintainership(&body, owner, repo)
    }

    /// Read one file from a repository (`GET
    /// /api/v1/repos/{owner}/{repo}/raw/{path}?ref={ref}`): the
    /// file's content verbatim, from the given ref (a branch, a
    /// tag, or a commit) or the default branch when no ref is
    /// given. A missing file (or a missing ref) is `NotFound`,
    /// never an empty string — the caller asked for that file, so
    /// a 404 is the existence answer the scmsync-integration
    /// probe reads. The path is split on `/`: each part travels
    /// as one segment, so a nested path reads as nested segments.
    pub fn raw_file(
        &self,
        owner: &str,
        repo: &str,
        path: &str,
        git_ref: Option<&str>,
    ) -> Result<String, GeectlError> {
        validate_scmsync_owner_name(owner)?;
        validate_gitea_name(repo, "repo")?;
        validate_raw_file_path(path)?;
        if let Some(git_ref) = git_ref {
            validate_git_branch_name(git_ref)?;
        }
        let mut segments: Vec<&str> = vec!["api", "v1", "repos", owner, repo, "raw"];
        segments.extend(path.split('/'));
        let query: Vec<(&str, &str)> = match git_ref {
            Some(git_ref) => vec![("ref", git_ref)],
            None => vec![],
        };
        let url = build_url(&self.base, &segments, &query);
        self.http.get_with(&url, &self.credentials)
    }

    /// Validate the arguments of a tree read: the owner and repo
    /// names and a full commit or tree SHA. A branch name or an
    /// abbreviated SHA is refused client-side — resolve a branch
    /// to a head SHA with `branch_head` first.
    fn validate_tree_args(owner: &str, repo: &str, sha: &str) -> Result<(), GeectlError> {
        validate_scmsync_owner_name(owner)?;
        validate_gitea_name(repo, "repo")?;
        if !looks_like_full_commit_sha(sha) {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!(
                    "invalid Gitea SHA: {sha:?} (expected a 40- or 64-hex-digit commit or tree SHA)"
                ),
            ));
        }
        Ok(())
    }

    /// List a repository tree (`GET
    /// /api/v1/repos/{owner}/{repo}/git/trees/{sha}`): the entries
    /// at a commit or tree SHA, and the tree's own SHA — the stable
    /// identity of the tree contents a caller stamps the tree
    /// with. `recursive` lists the whole tree (`?recursive=1`);
    /// without it only the top level. The SHA is a 40- or
    /// 64-hex-digit commit or tree SHA; a branch name is refused
    /// client-side — resolve it to a head SHA with `branch_head`
    /// first. The read is page one only, exactly as the server
    /// answers it: the entries of the first page and the server's
    /// own `truncated` flag. Later pages are never fetched, so a
    /// later auth, rate-limit, or other failure can never hide as
    /// truncation, and a successful later page can never alter the
    /// returned entries. Callers that want the whole listing use
    /// [`repo_tree_all`], which follows the pages; the validation
    /// path uses [`repo_tree_complete`], which errors instead of
    /// returning a partial listing.
    pub fn repo_tree(
        &self,
        owner: &str,
        repo: &str,
        sha: &str,
        recursive: bool,
    ) -> Result<GiteaTree, GeectlError> {
        Self::validate_tree_args(owner, repo, sha)?;
        Ok(self
            .repo_tree_page(owner, repo, sha, recursive, 1)?
            .into_tree())
    }

    /// List a repository tree, following the pages: like
    /// [`repo_tree`], but every page while the server says
    /// `truncated` joins the listing, so the returned tree is the
    /// whole listing. A later-page failure, a page that names
    /// another tree, a page whose advertised total disagrees
    /// with an earlier page or that repeats a path already read,
    /// the page bound, or a listing that ends short of the
    /// advertised total returns the verified entries so far with
    /// `truncated` set, like a truncated listing — the caller
    /// opts into that leniency knowingly. A first page that
    /// supplies more entries than its advertised total is
    /// malformed and fails in both modes instead: the count
    /// is validated before anything from the page is
    /// retained. Callers that need to know why a truncated
    /// listing stopped use [`repo_tree_all_with_reason`], which
    /// returns the reason alongside the tree; the plain tree
    /// carries no pagination metadata. Callers that must judge
    /// the whole tree use [`repo_tree_complete`] instead, which
    /// errors rather than returning a partial listing.
    pub fn repo_tree_all(
        &self,
        owner: &str,
        repo: &str,
        sha: &str,
        recursive: bool,
    ) -> Result<GiteaTree, GeectlError> {
        Ok(self
            .repo_tree_paged(owner, repo, sha, recursive, false)?
            .tree)
    }

    /// List a repository tree, with the reason a truncated
    /// listing stopped: like [`repo_tree_all`], but the returned
    /// [`GiteaTreeWithReason`] also names why the read stopped —
    /// a failed fetch reads differently from the page cap — while
    /// the tree itself keeps the public shape.
    pub fn repo_tree_all_with_reason(
        &self,
        owner: &str,
        repo: &str,
        sha: &str,
        recursive: bool,
    ) -> Result<GiteaTreeWithReason, GeectlError> {
        self.repo_tree_paged(owner, repo, sha, recursive, false)
    }

    /// List a repository tree, completely: like [`repo_tree`],
    /// but a later-page failure, a page that names another tree,
    /// a first page that supplies more entries than its
    /// advertised total, a page whose advertised total disagrees
    /// with an earlier page or that repeats a path already read,
    /// the page bound, or a listing that ends short of the
    /// advertised total errors instead of returning the entries
    /// so far — the
    /// validation path must never judge a cut tree.
    /// A returned tree is complete and `truncated` is false.
    pub fn repo_tree_complete(
        &self,
        owner: &str,
        repo: &str,
        sha: &str,
        recursive: bool,
    ) -> Result<GiteaTree, GeectlError> {
        Ok(self
            .repo_tree_paged(owner, repo, sha, recursive, true)?
            .tree)
    }

    /// The paged tree read behind [`repo_tree_all`],
    /// [`repo_tree_all_with_reason`] and [`repo_tree_complete`]:
    /// page one, then each following page
    /// while the server says `truncated`. `complete` is the
    /// validation path: a later-page failure, a tree SHA that
    /// changes across pages, a page whose advertised total
    /// disagrees with an earlier page or that repeats a path
    /// already read, the page bound, or a listing that ends
    /// short of the advertised total errors. Without it the
    /// verified entries so far return with `truncated` set. The
    /// advertised total is checked against page one's count up
    /// front — a first page that supplies more entries than it
    /// advertises fails in both modes, because the count is
    /// validated before anything from the page is retained —
    /// and again when the listing ends: Gitea
    /// leaves `truncated` true on the last nonempty page of a
    /// multi-page tree, and an out-of-range page answers empty
    /// with `truncated` false and the full total — so a listing
    /// is complete only when the distinct entries read match the
    /// total, and an empty first page with a total of zero stays
    /// a valid empty tree.
    fn repo_tree_paged(
        &self,
        owner: &str,
        repo: &str,
        sha: &str,
        recursive: bool,
        complete: bool,
    ) -> Result<GiteaTreeWithReason, GeectlError> {
        Self::validate_tree_args(owner, repo, sha)?;
        let mut page: u32 = 1;
        let mut tree = self.repo_tree_page(owner, repo, sha, recursive, page)?;
        let tree_sha = tree.sha.clone();
        let mut entries = std::mem::take(&mut tree.entries);
        let mut truncated = tree.truncated;
        // The advertised total, when the server sends one: the
        // first page that carries a `total_count` sets it, and
        // every later page must agree — a differing total is an
        // inconsistent listing, never an update, or a smaller
        // terminal total could mark a short listing complete.
        // Gitea sets it before checking whether the requested
        // page is out of range, so an out-of-range page still
        // carries the full count; the listing is complete only
        // when the distinct entries read match it.
        let mut advertised_total = tree.total_count;
        // A first page that supplies more entries than its
        // advertised total is malformed: the count is validated
        // before anything from the page is retained, so both
        // modes fail here instead of the lenient read returning
        // the whole invalid page flagged truncated. The check
        // is on the raw count — a page that also repeats a path
        // fails here too, even though a distinct prefix exists
        // before the repeat. A short first page stays lenient — the
        // listing-end check below still returns it flagged
        // truncated — and a page with no total is unchecked,
        // as before.
        if let Some(total) = advertised_total
            && entries.len() as u64 > total
        {
            return Err(GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "unexpected Gitea tree response for {owner}/{repo}@{sha}: page 1 supplies {} entries but advertises {total}",
                    entries.len()
                ),
            ));
        }
        // Paths read so far: a tree lists each path once, so a
        // repeated path — within a page or across pages — is an
        // inconsistent listing, and counting it again could
        // inflate a short listing up to the advertised total.
        let mut seen_paths: HashSet<String> = HashSet::new();
        for (index, entry) in entries.iter().enumerate() {
            if !seen_paths.insert(entry.path.clone()) {
                if complete {
                    return Err(GeectlError::new(
                        ErrorKind::ServerError,
                        format!(
                            "unexpected Gitea tree response for {owner}/{repo}@{sha}: page 1 repeats entry path {:?}",
                            entry.path
                        ),
                    ));
                }
                entries.truncate(index);
                return Ok(GiteaTreeWithReason {
                    tree: GiteaTree {
                        sha: tree_sha,
                        entries,
                        truncated: true,
                    },
                    truncated_reason: Some(TruncationReason::RepeatedPath { page: 1 }),
                });
            }
        }
        while truncated {
            if page >= MAX_TREE_PAGES {
                // Past the bound the strict read errors instead
                // of returning a partial tree — a caller that
                // must judge the whole tree never reads a cut
                // one — while the lenient read returns the
                // entries so far, flagged truncated.
                if complete {
                    return Err(GeectlError::new(
                        ErrorKind::ServerError,
                        format!(
                            "Gitea tree listing for {owner}/{repo}@{sha} exceeds the {MAX_TREE_PAGES}-page bound with the listing still truncated; refusing a partial listing"
                        ),
                    ));
                }
                return Ok(GiteaTreeWithReason {
                    tree: GiteaTree {
                        sha: tree_sha,
                        entries,
                        truncated: true,
                    },
                    truncated_reason: Some(TruncationReason::PageBound { page }),
                });
            }
            page += 1;
            let next = match self.repo_tree_page(owner, repo, sha, recursive, page) {
                Ok(next) => next,
                Err(err) if !complete => {
                    return Ok(GiteaTreeWithReason {
                        tree: GiteaTree {
                            sha: tree_sha,
                            entries,
                            truncated: true,
                        },
                        truncated_reason: Some(TruncationReason::PageFetchFailed {
                            page,
                            kind: err.kind(),
                        }),
                    });
                }
                Err(err) => return Err(err),
            };
            if next.sha != tree_sha {
                // A later page naming another tree is a
                // mismatch, not a longer listing: the strict
                // validation path refuses it, like a
                // later-page failure — but the listing path
                // keeps the verified prefix, flagged
                // truncated, like it does for a later-page
                // failure.
                if complete {
                    return Err(GeectlError::new(
                        ErrorKind::ServerError,
                        format!(
                            "unexpected Gitea tree response for {owner}/{repo}@{sha}: page {page} names tree {}, the first page named {tree_sha}",
                            next.sha
                        ),
                    ));
                }
                return Ok(GiteaTreeWithReason {
                    tree: GiteaTree {
                        sha: tree_sha,
                        entries,
                        truncated: true,
                    },
                    truncated_reason: Some(TruncationReason::TreeChanged { page }),
                });
            }
            // A page that disagrees with the established total,
            // repeats a path, or takes the listing past the
            // total is inconsistent: the strict read refuses it
            // and the lenient read keeps the verified prefix
            // before it, flagged truncated — the page itself
            // never joins the listing.
            if let Some(total) = next.total_count {
                match advertised_total {
                    Some(established) if established != total => {
                        if complete {
                            return Err(GeectlError::new(
                                ErrorKind::ServerError,
                                format!(
                                    "unexpected Gitea tree response for {owner}/{repo}@{sha}: page {page} advertises {total} entries, an earlier page advertised {established}"
                                ),
                            ));
                        }
                        return Ok(GiteaTreeWithReason {
                            tree: GiteaTree {
                                sha: tree_sha,
                                entries,
                                truncated: true,
                            },
                            truncated_reason: Some(TruncationReason::TotalMismatch { page }),
                        });
                    }
                    _ => advertised_total = Some(total),
                }
            }
            let mut page_paths: HashSet<String> = HashSet::new();
            for entry in &next.entries {
                if seen_paths.contains(&entry.path) || !page_paths.insert(entry.path.clone()) {
                    if complete {
                        return Err(GeectlError::new(
                            ErrorKind::ServerError,
                            format!(
                                "unexpected Gitea tree response for {owner}/{repo}@{sha}: page {page} repeats entry path {:?}",
                                entry.path
                            ),
                        ));
                    }
                    return Ok(GiteaTreeWithReason {
                        tree: GiteaTree {
                            sha: tree_sha,
                            entries,
                            truncated: true,
                        },
                        truncated_reason: Some(TruncationReason::RepeatedPath { page }),
                    });
                }
            }
            if let Some(total) = advertised_total
                && entries.len() as u64 + next.entries.len() as u64 > total
            {
                if complete {
                    return Err(GeectlError::new(
                        ErrorKind::ServerError,
                        format!(
                            "unexpected Gitea tree response for {owner}/{repo}@{sha}: page {page} takes the listing past the advertised total of {total} entries"
                        ),
                    ));
                }
                return Ok(GiteaTreeWithReason {
                    tree: GiteaTree {
                        sha: tree_sha,
                        entries,
                        truncated: true,
                    },
                    truncated_reason: Some(TruncationReason::PastTotal { page }),
                });
            }
            seen_paths.extend(page_paths);
            truncated = next.truncated;
            entries.extend(next.entries);
        }
        // The listing ends here — a page arrived with
        // `truncated: false`, or page one already said so — but
        // a same-SHA empty continuation can end it with entries
        // still missing: Gitea leaves `truncated: true` on the
        // last nonempty page of a multi-page tree, and the
        // out-of-range page that follows answers empty with
        // `truncated: false` and the full total. Accept normal
        // exhaustion, where the entries read match the advertised
        // total; a short listing refuses in strict mode and stays
        // flagged truncated in lenient mode. A server that
        // advertises no total leaves the `truncated` flag as the
        // only signal, as before — and an empty first page with a
        // total of zero stays a valid empty tree.
        if let Some(total) = advertised_total
            && entries.len() as u64 != total
        {
            if complete {
                return Err(GeectlError::new(
                    ErrorKind::ServerError,
                    format!(
                        "Gitea tree listing for {owner}/{repo}@{sha} does not match the advertised total: the server advertises {total} entries but {} were read; refusing a partial listing",
                        entries.len()
                    ),
                ));
            }
            return Ok(GiteaTreeWithReason {
                tree: GiteaTree {
                    sha: tree_sha,
                    entries,
                    truncated: true,
                },
                truncated_reason: Some(TruncationReason::ShortListing { page }),
            });
        }
        Ok(GiteaTreeWithReason {
            tree: GiteaTree {
                sha: tree_sha,
                entries,
                truncated: false,
            },
            truncated_reason: None,
        })
    }

    /// One page of a git-tree read: the entries at a commit or
    /// tree SHA for `page` (page 1 is the bare read, no `page`
    /// query — the existing reads and the server default agree
    /// on it). No `per_page` is sent, so the server default
    /// applies to every page alike; an explicit value could
    /// disagree with the default the first page was read with
    /// and shift the windows.
    fn repo_tree_page(
        &self,
        owner: &str,
        repo: &str,
        sha: &str,
        recursive: bool,
        page: u32,
    ) -> Result<GiteaTreePage, GeectlError> {
        let page_str = page.to_string();
        let mut query: Vec<(&str, &str)> = Vec::new();
        if recursive {
            query.push(("recursive", "1"));
        }
        if page > 1 {
            query.push(("page", &page_str));
        }
        let url = build_url(
            &self.base,
            &["api", "v1", "repos", owner, repo, "git", "trees", sha],
            &query,
        );
        let body = self.http.get_with(&url, &self.credentials)?;
        parse_tree(&body, owner, repo, sha)
    }

    /// Read one git blob by its SHA (`GET
    /// /api/v1/repos/{owner}/{repo}/git/blobs/{sha}`): the pinned
    /// blob's bytes, base64-decoded from the response. The SHA is
    /// a 40- or 64-hex-digit blob SHA from a tree listing; a branch
    /// name is refused client-side — the tree pins the blob, so a
    /// ref-resolving read can never substitute another tree's
    /// content for it. The response's own SHA is verified against
    /// the one asked for, like `pr_get`'s number check: a server
    /// that answers for another blob is a server error.
    pub fn repo_blob(&self, owner: &str, repo: &str, sha: &str) -> Result<Vec<u8>, GeectlError> {
        validate_scmsync_owner_name(owner)?;
        validate_gitea_name(repo, "repo")?;
        if !looks_like_full_commit_sha(sha) {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("invalid Gitea blob SHA: {sha:?} (expected a 40- or 64-hex-digit SHA)"),
            ));
        }
        let url = build_url(
            &self.base,
            &["api", "v1", "repos", owner, repo, "git", "blobs", sha],
            &[],
        );
        let body = self.http.get_with(&url, &self.credentials)?;
        parse_blob(&body, owner, repo, sha)
    }

    /// List a commit's statuses (`GET
    /// /api/v1/repos/{owner}/{repo}/commits/{sha}/statuses`): the
    /// CI states reported for that commit, paginated internally
    /// and bounded like `branch_list`. A commit with no statuses
    /// reads as an empty list, never an error — statuses are
    /// additive, so absence is a state, not a missing commit. A
    /// commit that does not exist is `NotFound`.
    pub fn commit_statuses(
        &self,
        owner: &str,
        repo: &str,
        sha: &str,
    ) -> Result<Vec<GiteaCommitStatus>, GeectlError> {
        validate_gitea_name(owner, "owner")?;
        validate_gitea_name(repo, "repo")?;
        if !looks_like_full_commit_sha(sha) {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("invalid Gitea commit SHA: {sha:?} (expected a 40- or 64-hex-digit SHA)"),
            ));
        }
        self.list_paged::<GiteaCommitStatus>(
            &[
                "api", "v1", "repos", owner, repo, "commits", sha, "statuses",
            ],
            &[],
            &format!("commit statuses of {owner}/{repo}@{sha}"),
            "the list is bounded at 500 entries",
        )
    }

    /// Read one pull request (`GET
    /// /api/v1/repos/{owner}/{repo}/pulls/{number}`): the title and
    /// body, state and merge flags, author, labels, and the
    /// head/base endpoints. The number is verified against what
    /// was asked for: a server that answers for another PR is a
    /// server error, like `repo_get`'s full-name check, and so are
    /// malformed head/base revisions: the tree reads take them as
    /// commit SHAs, so a server answering an abbreviated or
    /// non-hex revision is malformed data, never a caller error.
    /// An empty revision is the exception: an empty endpoint SHA
    /// is an unavailable revision. A saved PR head can outlive
    /// its branch, so an endpoint may answer an empty SHA even
    /// when its branch once resolved.
    pub fn pr_get(
        &self,
        owner: &str,
        repo: &str,
        number: u64,
    ) -> Result<GiteaPullRequest, GeectlError> {
        validate_gitea_name(owner, "owner")?;
        validate_gitea_name(repo, "repo")?;
        validate_pr_number(number)?;
        let url = build_url(
            &self.base,
            &[
                "api",
                "v1",
                "repos",
                owner,
                repo,
                "pulls",
                &number.to_string(),
            ],
            &[],
        );
        let body = self.http.get_with(&url, &self.credentials)?;
        parse_pull_request(&body, owner, repo, number)
    }

    /// Read the unified diff of a pull request (`GET
    /// /api/v1/repos/{owner}/{repo}/pulls/{number}.diff`): what
    /// the pull request changes, as a unified diff. An agent reads
    /// the diff to review a pull request before acting on it:
    /// approving without seeing the change is not a review. The
    /// diff is returned as the raw response body, unparsed: it is
    /// caller-consumed text, not a structure the library acts on.
    /// The `.diff` suffix selects the diff format server-side, so
    /// the `application/xml` Accept of a text read does not change
    /// what comes back.
    pub fn pr_diff(&self, owner: &str, repo: &str, number: u64) -> Result<String, GeectlError> {
        validate_gitea_name(owner, "owner")?;
        validate_gitea_name(repo, "repo")?;
        validate_pr_number(number)?;
        let url = build_url(
            &self.base,
            &[
                "api",
                "v1",
                "repos",
                owner,
                repo,
                "pulls",
                &format!("{number}.diff"),
            ],
            &[],
        );
        self.http.get_with(&url, &self.credentials)
    }

    /// List a repository's pull requests (`GET
    /// /api/v1/repos/{owner}/{repo}/pulls?state=…`): the PRs in
    /// the given wire state. Paginates internally and is bounded
    /// like `repo_list`.
    pub fn pr_list(
        &self,
        owner: &str,
        repo: &str,
        state: GiteaPullRequestState,
    ) -> Result<Vec<GiteaPullRequest>, GeectlError> {
        validate_gitea_name(owner, "owner")?;
        validate_gitea_name(repo, "repo")?;
        self.list_paged::<GiteaPullRequest>(
            &["api", "v1", "repos", owner, repo, "pulls"],
            &[("state", state.as_str())],
            &format!("pull requests of {owner}/{repo}"),
            "the list is bounded at 500 entries",
        )
    }

    /// List a repository's pull requests carrying one label
    /// (`GET /api/v1/repos/{owner}/{repo}/pulls?state=…&labels=<id>`):
    /// the label is named by name and resolved against the
    /// repo's labels first; a name the repo does not carry is
    /// an invalid input naming it, never an empty list. The
    /// staging search selects by label this way, so a repo
    /// with more open pull requests than the list bound still
    /// answers for the labelled subset.
    pub fn pr_list_by_label(
        &self,
        owner: &str,
        repo: &str,
        state: GiteaPullRequestState,
        label: &str,
    ) -> Result<Vec<GiteaPullRequest>, GeectlError> {
        validate_gitea_name(owner, "owner")?;
        validate_gitea_name(repo, "repo")?;
        let resolved = self.resolve_label_names(owner, repo, &[label.to_string()])?;
        let label_id = resolved[0].id.to_string();
        self.list_paged::<GiteaPullRequest>(
            &["api", "v1", "repos", owner, repo, "pulls"],
            &[("state", state.as_str()), ("labels", &label_id)],
            &format!("pull requests of {owner}/{repo} with label {label:?}"),
            "the list is bounded at 500 entries",
        )
    }

    /// List a repository's forks (`GET
    /// /api/v1/repos/{owner}/{repo}/forks`), paginated and
    /// bounded like `repo_list`. The staging grouping finds
    /// the caller's fork here; it never creates one.
    pub fn repo_forks(&self, owner: &str, repo: &str) -> Result<Vec<GiteaRepository>, GeectlError> {
        validate_gitea_name(owner, "owner")?;
        validate_gitea_name(repo, "repo")?;
        self.list_paged::<GiteaRepository>(
            &["api", "v1", "repos", owner, repo, "forks"],
            &[],
            &format!("forks of {owner}/{repo}"),
            "the list is bounded at 500 entries",
        )
    }

    /// Search pull requests across the instance (`GET
    /// /api/v1/repos/issues/search?type=pulls&state=…`): the
    /// search answers issues, so the items carry the repo and the
    /// merged flag but no head/base endpoints. A creator scopes
    /// the search server-side (`created_by`); without one the
    /// search answers every pull request and the caller filters.
    /// A reviewer scopes the search server-side too, but only to
    /// the token owner: the server filters review requests for
    /// the authenticated user only (`review_requested`), so a
    /// reviewer naming anyone else fails as invalid input.
    /// Paginates internally, bounded at `GITEA_SEARCH_PAGE_CAP`
    /// full pages: past the bound the search fails as
    /// `SearchTooBroad` naming the search to narrow, like the OBS
    /// arm bounds its paged re-read; a search of exactly the
    /// bound is returned, since the read fetches one more page
    /// to prove it is longer. The
    /// token needs the `read:issue` scope: the server gates the
    /// issues search on it (403 without it).
    /// Search pull requests across the instance, unscoped: the
    /// 0.2.2 shape, kept so library callers keep compiling — it
    /// searches without a creator or reviewer filter.
    pub fn pr_search(&self, state: GiteaPullRequestState) -> Result<Vec<GiteaIssue>, GeectlError> {
        self.pr_search_scoped(state, None, None)
    }

    pub fn pr_search_scoped(
        &self,
        state: GiteaPullRequestState,
        creator: Option<&str>,
        reviewer: Option<&str>,
    ) -> Result<Vec<GiteaIssue>, GeectlError> {
        let mut params: Vec<(&str, &str)> = vec![("type", "pulls"), ("state", state.as_str())];
        if let Some(creator) = creator {
            params.push(("created_by", creator));
        }
        if let Some(reviewer) = reviewer {
            // The server filters review requests for the
            // authenticated user only: a reviewer naming anyone
            // else is refused instead of searching unfiltered.
            let owner = self.current_user_login()?;
            if !owner.eq_ignore_ascii_case(reviewer) {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!(
                        "reviewer {reviewer:?} is not the token owner ({owner}): the server filters review requests for the authenticated user only"
                    ),
                ));
            }
            params.push(("review_requested", "true"));
        }
        self.list_paged_capped::<GiteaIssue>(
            &["api", "v1", "repos", "issues", "search"],
            &params,
            "pull requests on the instance",
            GITEA_SEARCH_PAGE_CAP,
        )
    }

    /// Search users across the instance (`GET
    /// /api/v1/users/search?q=...`): the keyword matches login,
    /// full name, and email. The search answers a wrapped page
    /// (`{"ok": true, "data": [...]}`), paginated internally and
    /// bounded like `repo_list`; past the bound the call fails
    /// naming the list, never a silent truncation — narrow the
    /// query instead. An empty query is an error before any call.
    pub fn user_search(&self, query: &str) -> Result<Vec<GiteaUser>, GeectlError> {
        if query.is_empty() {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "user search query must not be empty",
            ));
        }
        let mut users = self.search_paged::<GiteaUser>(
            &["api", "v1", "users", "search"],
            &[("q", query)],
            &format!("users matching {query:?}"),
            "narrow the search query",
        )?;
        // Terminal control characters are stripped from the full
        // name and email: they are account-holder free text, and
        // both reach the terminal through the person search render.
        for user in &mut users {
            user.full_name = strip_terminal_controls(&user.full_name);
            user.email = strip_terminal_controls(&user.email);
        }
        Ok(users)
    }

    /// Search repositories across the instance (`GET
    /// /api/v1/repos/search?q=...`): the keyword matches the name
    /// and, with `includeDesc`, the description — the same match
    /// surface as the OBS `search_packages` substring match over
    /// name, title, and description (a repo has no separate title).
    /// The search answers a wrapped page (`{"ok": true, "data":
    /// [...]}`) of the same Repository objects the list endpoints
    /// answer, paginated internally and bounded like `repo_list`;
    /// past the bound the call fails naming the list, never a
    /// silent truncation — narrow the query instead. A blank query
    /// is an error before any call; surrounding whitespace is
    /// trimmed.
    /// The blank-query guard for `repo_search`, shared with the
    /// CLI dispatch: a blank query fails before any request.
    pub(crate) fn validate_repo_search_query(query: &str) -> Result<&str, GeectlError> {
        let query = query.trim();
        if query.is_empty() {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "repo search query must not be blank",
            ));
        }
        Ok(query)
    }

    pub fn repo_search(&self, query: &str) -> Result<Vec<GiteaRepository>, GeectlError> {
        let query = Self::validate_repo_search_query(query)?;
        self.search_paged::<GiteaRepository>(
            &["api", "v1", "repos", "search"],
            &[("q", query), ("includeDesc", "true")],
            &format!("repositories matching {query:?}"),
            "narrow the search query",
        )
    }

    /// List the reviews on a pull request (`GET
    /// /api/v1/repos/{owner}/{repo}/pulls/{number}/reviews`): one
    /// entry per review, in order. Paginates internally and is
    /// bounded like `repo_list`.
    pub fn pr_reviews(
        &self,
        owner: &str,
        repo: &str,
        number: u64,
    ) -> Result<Vec<GiteaReview>, GeectlError> {
        validate_gitea_name(owner, "owner")?;
        validate_gitea_name(repo, "repo")?;
        validate_pr_number(number)?;
        let mut reviews = self.list_paged::<GiteaReview>(
            &[
                "api",
                "v1",
                "repos",
                owner,
                repo,
                "pulls",
                &number.to_string(),
                "reviews",
            ],
            &[],
            &format!("reviews of pull request {owner}/{repo}#{number}"),
            "the list is bounded at 500 entries",
        )?;
        for review in &mut reviews {
            review.commit_id = validated_review_commit_id(review.commit_id.as_deref())?;
        }
        Ok(reviews)
    }

    /// Submit a review event on a pull request (`POST
    /// /api/v1/repos/{owner}/{repo}/pulls/{number}/reviews`) and
    /// return the created review. With `commit_id` the review is
    /// recorded against that head commit server-side; without it
    /// the review carries no pin. DryRun-guarded like `fork_repo`:
    /// the guard runs before the POST, and the result is `None`
    /// in dry-run.
    #[allow(clippy::too_many_arguments)]
    pub fn pr_review(
        &self,
        owner: &str,
        repo: &str,
        number: u64,
        event: GiteaReviewEvent,
        body: Option<&str>,
        commit_id: Option<&str>,
        dry_run: &DryRun,
    ) -> Result<Option<GiteaReview>, GeectlError> {
        validate_gitea_name(owner, "owner")?;
        validate_gitea_name(repo, "repo")?;
        validate_pr_number(number)?;
        let mut plan = format!("{} pull request {owner}/{repo}#{number}", event.plan_verb());
        if let Some(commit) = commit_id {
            plan.push_str(&format!(" at {commit}"));
        }
        if !dry_run.allow(&plan) {
            return Ok(None);
        }
        let request = ReviewEventRequest {
            event: event.as_str(),
            body: body.map(str::to_string),
            commit_id: commit_id.map(str::to_string),
        };
        let body = serde_json::to_string(&request).map_err(|err| {
            GeectlError::new(
                ErrorKind::InternalError,
                format!("cannot serialize the Gitea review request: {err}"),
            )
        })?;
        let url = build_url(
            &self.base,
            &[
                "api",
                "v1",
                "repos",
                owner,
                repo,
                "pulls",
                &number.to_string(),
                "reviews",
            ],
            &[],
        );
        let response = self.http.post_json_with(&url, &body, &self.credentials)?;
        let mut review: GiteaReview = serde_json::from_str(&response).map_err(|err| {
            GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "unexpected Gitea review response for pull request {owner}/{repo}#{number}: {err}"
                ),
            )
        })?;
        review.commit_id = validated_review_commit_id(review.commit_id.as_deref())?;
        Ok(Some(review))
    }

    /// List the issue comments on a pull request (`GET
    /// /api/v1/repos/{owner}/{repo}/issues/{number}/comments`).
    /// Issue comments are the pull request's comment thread: a
    /// review event carries no standalone comment of its own.
    pub fn pr_comments(
        &self,
        owner: &str,
        repo: &str,
        number: u64,
    ) -> Result<Vec<GiteaComment>, GeectlError> {
        validate_gitea_name(owner, "owner")?;
        validate_gitea_name(repo, "repo")?;
        validate_pr_number(number)?;
        self.list_paged::<GiteaComment>(
            &[
                "api",
                "v1",
                "repos",
                owner,
                repo,
                "issues",
                &number.to_string(),
                "comments",
            ],
            &[],
            &format!("comments of pull request {owner}/{repo}#{number}"),
            "the list is bounded at 500 entries",
        )
    }

    /// Comment on a pull request (`POST
    /// /api/v1/repos/{owner}/{repo}/issues/{number}/comments`) and
    /// return the created comment. DryRun-guarded like
    /// `fork_repo`: the guard runs before the POST, and the result
    /// is `None` in dry-run. An empty or blank body is refused client-side before the guard: a comment with no text says nothing.
    pub fn pr_comment_add(
        &self,
        owner: &str,
        repo: &str,
        number: u64,
        body: &str,
        dry_run: &DryRun,
    ) -> Result<Option<GiteaComment>, GeectlError> {
        validate_gitea_name(owner, "owner")?;
        validate_gitea_name(repo, "repo")?;
        validate_pr_number(number)?;
        validate_comment_body(body)?;
        if !dry_run.allow(&format!(
            "comment on pull request {owner}/{repo}#{number} (comment {})",
            truncate_plan_text(body)
        )) {
            return Ok(None);
        }
        let request = IssueCommentRequest {
            body: body.to_string(),
        };
        let body = serde_json::to_string(&request).map_err(|err| {
            GeectlError::new(
                ErrorKind::InternalError,
                format!("cannot serialize the Gitea comment request: {err}"),
            )
        })?;
        let url = build_url(
            &self.base,
            &[
                "api",
                "v1",
                "repos",
                owner,
                repo,
                "issues",
                &number.to_string(),
                "comments",
            ],
            &[],
        );
        let response = self.http.post_json_with(&url, &body, &self.credentials)?;
        let comment: GiteaComment = serde_json::from_str(&response).map_err(|err| {
            GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "unexpected Gitea comment response for pull request {owner}/{repo}#{number}: {err}"
                ),
            )
        })?;
        Ok(Some(comment))
    }

    /// Cancel pending review requests on a pull request (`DELETE
    /// /api/v1/repos/{owner}/{repo}/pulls/{number}/
    /// requested_reviewers`) and return the cancelled names: user
    /// logins as themselves, team names with the `@` prefix the
    /// cancel flag accepts. The lists are the resolved pending
    /// set — the caller reads the reviews first and passes only
    /// reviewers with a pending request, since the server answers
    /// 204 even for a reviewer with no pending request. Both
    /// lists empty is refused client-side instead of sending a
    /// DELETE that cancels nothing. DryRun-guarded like
    /// `fork_repo`: the guard runs before the DELETE, and the
    /// result is `None` in dry-run.
    pub fn pr_review_cancel_request(
        &self,
        owner: &str,
        repo: &str,
        number: u64,
        reviewers: &[String],
        team_reviewers: &[String],
        dry_run: &DryRun,
    ) -> Result<Option<Vec<String>>, GeectlError> {
        validate_gitea_name(owner, "owner")?;
        validate_gitea_name(repo, "repo")?;
        validate_pr_number(number)?;
        if reviewers.is_empty() && team_reviewers.is_empty() {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("no reviewers to cancel on pull request {owner}/{repo}#{number}"),
            ));
        }
        let mut cancelled: Vec<String> = reviewers.to_vec();
        cancelled.extend(team_reviewers.iter().map(|team| format!("@{team}")));
        if !dry_run.allow(&format!(
            "cancel the review request of {} on pull request {owner}/{repo}#{number}",
            cancelled.join(", ")
        )) {
            return Ok(None);
        }
        let request = CancelReviewersRequest {
            reviewers: reviewers.to_vec(),
            team_reviewers: team_reviewers.to_vec(),
        };
        let body = serde_json::to_string(&request).map_err(|err| {
            GeectlError::new(
                ErrorKind::InternalError,
                format!("cannot serialize the Gitea cancel-reviewers request: {err}"),
            )
        })?;
        let url = build_url(
            &self.base,
            &[
                "api",
                "v1",
                "repos",
                owner,
                repo,
                "pulls",
                &number.to_string(),
                "requested_reviewers",
            ],
            &[],
        );
        self.http.delete_json_with(&url, &body, &self.credentials)?;
        Ok(Some(cancelled))
    }

    /// Ask users and teams to review a pull request (`POST
    /// /api/v1/repos/{owner}/{repo}/pulls/{number}/
    /// requested_reviewers`) and return the asked names: user
    /// logins as themselves, team names with the `@` prefix the
    /// review flags accept. Both lists empty is refused
    /// client-side instead of sending a POST that asks nobody.
    /// Team reviewers resolve against the organization first, like labels: a team the org does not carry is refused before the POST, since the server would answer 422 on a typo.
    /// DryRun-guarded like `fork_repo`: the guard runs before
    /// the resolve read and the POST, and the result is `None` in dry-run.
    ///
    /// The POST records the request for any reviewer: asking a
    /// user other than the token owner is the normal case — the
    /// live cancel round-trip asks a freshly created user and
    /// reads the pending `REQUEST_REVIEW` entry back. The
    /// token-owner-only rule is the search filter
    /// (`review_requested=true` filters review requests for the
    /// authenticated user only; see `pr_search`), not this POST.
    pub fn pr_review_request(
        &self,
        owner: &str,
        repo: &str,
        number: u64,
        reviewers: &[String],
        team_reviewers: &[String],
        dry_run: &DryRun,
    ) -> Result<Option<Vec<String>>, GeectlError> {
        validate_gitea_name(owner, "owner")?;
        validate_gitea_name(repo, "repo")?;
        validate_pr_number(number)?;
        for reviewer in reviewers {
            validate_gitea_name(reviewer, "reviewer")?;
        }
        for team in team_reviewers {
            validate_gitea_name(team, "team reviewer")?;
        }
        if reviewers.is_empty() && team_reviewers.is_empty() {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("no reviewers to ask on pull request {owner}/{repo}#{number}"),
            ));
        }
        let mut requested: Vec<String> = reviewers.to_vec();
        requested.extend(team_reviewers.iter().map(|team| format!("@{team}")));
        if !dry_run.allow(&format!(
            "ask {} to review pull request {owner}/{repo}#{number}",
            requested.join(", ")
        )) {
            return Ok(None);
        }
        let (reviewers, team_reviewers) =
            self.resolve_reviewer_names(owner, reviewers, team_reviewers)?;
        let mut requested: Vec<String> = reviewers.clone();
        requested.extend(team_reviewers.iter().map(|team| format!("@{team}")));
        let request = RequestReviewersRequest {
            reviewers,
            team_reviewers,
        };
        let body = serde_json::to_string(&request).map_err(|err| {
            GeectlError::new(
                ErrorKind::InternalError,
                format!("cannot serialize the Gitea review-request: {err}"),
            )
        })?;
        let url = build_url(
            &self.base,
            &[
                "api",
                "v1",
                "repos",
                owner,
                repo,
                "pulls",
                &number.to_string(),
                "requested_reviewers",
            ],
            &[],
        );
        self.http.post_json_with(&url, &body, &self.credentials)?;
        Ok(Some(requested))
    }

    /// List a repository's labels (`GET
    /// /api/v1/repos/{owner}/{repo}/labels`): the id and name of
    /// every label on the repo. Paginates internally and is bounded
    /// like `repo_list`. The label operations resolve names through
    /// this read.
    fn repo_labels(&self, owner: &str, repo: &str) -> Result<Vec<RepoLabel>, GeectlError> {
        validate_gitea_name(owner, "owner")?;
        validate_gitea_name(repo, "repo")?;
        self.list_paged::<RepoLabel>(
            &["api", "v1", "repos", owner, repo, "labels"],
            &[],
            &format!("labels of {owner}/{repo}"),
            "the list is bounded at 500 entries",
        )
    }

    /// Resolve label names against the repo's labels: the named
    /// labels, in the order given, duplicates removed. A name the
    /// repo does not carry is an invalid input naming the label and
    /// the repo: the server would silently ignore it on add and
    /// answer 422 on remove, so the failure is raised here instead.
    fn resolve_label_names(
        &self,
        owner: &str,
        repo: &str,
        labels: &[String],
    ) -> Result<Vec<RepoLabel>, GeectlError> {
        let known = self.repo_labels(owner, repo)?;
        let mut resolved = Vec::with_capacity(labels.len());
        for name in labels {
            if resolved.iter().any(|label: &RepoLabel| &label.name == name) {
                continue;
            }
            match known.iter().find(|label| &label.name == name) {
                Some(label) => resolved.push(label.clone()),
                None => {
                    return Err(GeectlError::new(
                        ErrorKind::InvalidInput,
                        format!("unknown Gitea label {name:?} on repository {owner}/{repo}"),
                    ));
                }
            }
        }
        Ok(resolved)
    }

    /// Resolve reviewer names, like [`resolve_label_names`]: users are asked as named (only deduped, never pre-checked) and teams must be teams of the repo's organization.
    fn resolve_reviewer_names(
        &self,
        owner: &str,
        reviewers: &[String],
        team_reviewers: &[String],
    ) -> Result<(Vec<String>, Vec<String>), GeectlError> {
        let mut resolved_reviewers = Vec::with_capacity(reviewers.len());
        for user in reviewers {
            if resolved_reviewers.iter().any(|name| name == user) {
                continue;
            }
            resolved_reviewers.push(user.clone());
        }
        let mut resolved_teams = Vec::with_capacity(team_reviewers.len());
        if !team_reviewers.is_empty() {
            // A user-owned repo has no org team list: the list read 404s, so read it as empty and refuse the first team by name.
            let known = match self.team_list(owner) {
                Ok(known) => known,
                Err(err) if err.kind() == ErrorKind::NotFound => Vec::new(),
                Err(err) => return Err(err),
            };
            for team in team_reviewers {
                if resolved_teams.iter().any(|name| name == team) {
                    continue;
                }
                if !known.iter().any(|known| &known.name == team) {
                    return Err(GeectlError::new(
                        ErrorKind::InvalidInput,
                        format!("unknown Gitea team {team:?} in organization {owner}"),
                    ));
                }
                resolved_teams.push(team.clone());
            }
        }
        Ok((resolved_reviewers, resolved_teams))
    }

    /// Add labels to a pull request (`POST
    /// /api/v1/repos/{owner}/{repo}/issues/{number}/labels`) and
    /// return the labels on the pull request afterwards: the server
    /// answers the full list. The labels are named by name; a name
    /// the repo does not carry is refused before the POST, since the
    /// server would silently ignore it. DryRun-guarded like
    /// `pr_review`: the guard runs before the resolve read, and the
    /// result is `None` in dry-run.
    pub fn pr_labels_add(
        &self,
        owner: &str,
        repo: &str,
        number: u64,
        labels: &[String],
        dry_run: &DryRun,
    ) -> Result<Option<Vec<GiteaLabel>>, GeectlError> {
        validate_gitea_name(owner, "owner")?;
        validate_gitea_name(repo, "repo")?;
        validate_pr_number(number)?;
        if labels.is_empty() {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("no labels to add to pull request {owner}/{repo}#{number}"),
            ));
        }
        if !dry_run.allow(&format!(
            "add labels {} to pull request {owner}/{repo}#{number}",
            labels.join(", ")
        )) {
            return Ok(None);
        }
        let resolved = self.resolve_label_names(owner, repo, labels)?;
        let request = IssueLabelsRequest {
            labels: resolved.iter().map(|label| label.name.clone()).collect(),
        };
        let body = serde_json::to_string(&request).map_err(|err| {
            GeectlError::new(
                ErrorKind::InternalError,
                format!("cannot serialize the Gitea labels request: {err}"),
            )
        })?;
        let url = build_url(
            &self.base,
            &[
                "api",
                "v1",
                "repos",
                owner,
                repo,
                "issues",
                &number.to_string(),
                "labels",
            ],
            &[],
        );
        let response = self.http.post_json_with(&url, &body, &self.credentials)?;
        let labels: Vec<GiteaLabel> = serde_json::from_str(&response).map_err(|err| {
            GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "unexpected Gitea labels response for pull request {owner}/{repo}#{number}: {err}"
                ),
            )
        })?;
        Ok(Some(labels))
    }

    /// Remove labels from a pull request (`DELETE
    /// /api/v1/repos/{owner}/{repo}/issues/{number}/labels/{id}`,
    /// one call per label) and return the requested names. The labels
    /// are named by name and resolved to ids through the repo labels
    /// first: a name the repo does not carry is refused before any
    /// DELETE. A label the repo carries but the pull request does
    /// not is a no-op on the server (204), so no read of the pull
    /// request is needed, and the name is still reported. DryRun-guarded like
    /// `pr_review_cancel_request`: the guard runs before the resolve
    /// read, and the result is `None` in dry-run.
    pub fn pr_labels_remove(
        &self,
        owner: &str,
        repo: &str,
        number: u64,
        labels: &[String],
        dry_run: &DryRun,
    ) -> Result<Option<Vec<String>>, GeectlError> {
        validate_gitea_name(owner, "owner")?;
        validate_gitea_name(repo, "repo")?;
        validate_pr_number(number)?;
        if labels.is_empty() {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("no labels to remove from pull request {owner}/{repo}#{number}"),
            ));
        }
        if !dry_run.allow(&format!(
            "remove labels {} from pull request {owner}/{repo}#{number}",
            labels.join(", ")
        )) {
            return Ok(None);
        }
        let resolved = self.resolve_label_names(owner, repo, labels)?;
        for label in &resolved {
            let url = build_url(
                &self.base,
                &[
                    "api",
                    "v1",
                    "repos",
                    owner,
                    repo,
                    "issues",
                    &number.to_string(),
                    "labels",
                    &label.id.to_string(),
                ],
                &[],
            );
            self.http.delete(&url, &self.credentials)?;
        }
        Ok(Some(
            resolved.iter().map(|label| label.name.clone()).collect(),
        ))
    }

    /// Merge a pull request (`POST
    /// /api/v1/repos/{owner}/{repo}/pulls/{number}/merge`).
    /// `method` selects the merge style; unset sends `merge`, the
    /// server default style — Gitea requires `Do`, an empty body
    /// answers 422. `message` becomes the merge commit message.
    /// The server answers 200 with an empty body on success, so
    /// there is no merged record to return. The mergeability
    /// pre-check reads the PR first: an already-merged PR is
    /// refused as `AlreadyExists`, and a closed-but-unmerged PR,
    /// a draft PR, or one the server reports as not mergeable is
    /// refused as `InvalidInput` with the remedy in the
    /// remediation field — instead of a 405/422 from the POST,
    /// which would map to `InvalidInput` with no remedy at all. A
    /// mergeability the server has not computed (`None`) still
    /// lets the server decide. Every POST pins the head the
    /// pre-check read (`head_commit_id`), and a 405 retry
    /// re-reads the PR first: a head that moved, or a state that
    /// turned closed, draft, or unmergeable, refuses instead of
    /// merging what was never checked; a concurrent merge counts
    /// as success only at the checked head. DryRun-guarded like
    /// `pr_review`:
    /// the guard runs before the POST, and the result is `None`
    /// in dry-run — and no pre-check read runs in dry-run either.
    pub fn pr_merge(
        &self,
        owner: &str,
        repo: &str,
        number: u64,
        method: Option<GiteaMergeMethod>,
        message: Option<&str>,
        dry_run: &DryRun,
    ) -> Result<Option<()>, GeectlError> {
        validate_gitea_name(owner, "owner")?;
        validate_gitea_name(repo, "repo")?;
        validate_pr_number(number)?;
        let plan = match method {
            Some(method) => format!(
                "merge pull request {owner}/{repo}#{number} with {}",
                method.as_str()
            ),
            None => format!("merge pull request {owner}/{repo}#{number}"),
        };
        // The plan guards on non-empty, like the live request: an
        // empty message is filtered from the merge request, so the
        // plan must not name a message the live path would not send.
        let plan = match message.filter(|message| !message.is_empty()) {
            Some(message) => format!("{plan} (message {})", truncate_plan_text(message)),
            None => plan,
        };
        if !dry_run.allow(&plan) {
            return Ok(None);
        }
        // Refuse first: a 405/422 from the POST would map to a remedy-less InvalidInput, so the read names the PR and the remedy.
        // Draft outranks unmergeable (same bare 405 either way); a closed PR is refused even with mergeability uncomputed.
        // An uncomputed mergeability (`None`) on an open PR still lets the server decide.
        let pr = self.pr_get(owner, repo, number)?;
        if pr.merged {
            return Err(GeectlError::new(
                ErrorKind::AlreadyExists,
                format!("pull request {owner}/{repo}#{number} is already merged"),
            )
            .with_remediation("the pull request is already merged; nothing further to do"));
        }
        if pr.state == "closed" {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("pull request {owner}/{repo}#{number} is closed without being merged"),
            )
            .with_remediation("reopen it before merging"));
        }
        if pr.draft {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("pull request {owner}/{repo}#{number} is a draft"),
            )
            .with_remediation("mark the pull request ready for review before merging"));
        }
        if pr.mergeable == Some(false) {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("pull request {owner}/{repo}#{number} is not mergeable"),
            )
            .with_remediation(
                "resolve the conflict or satisfy the required checks and reviews, then retry",
            ));
        }
        // No head revision means no pin: an unguarded POST could
        // merge whatever head stands when it lands, so refuse as
        // a server error naming the missing revision — the same
        // shape as the tree read's empty-head refusal.
        if pr.head.sha.is_empty() {
            return Err(GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "the pull request {owner}/{repo}#{number} reports no head revision: an empty head SHA cannot pin the merge to the checked head"
                ),
            ));
        }
        let checked_head = pr.head.sha.clone();
        let request = MergePullRequestRequest {
            do_: method.map(|method| method.as_str()).unwrap_or("merge"),
            merge_message_field: message
                .filter(|message| !message.is_empty())
                .map(str::to_string),
            head_commit_id: checked_head.clone(),
        };
        let body = serde_json::to_string(&request).map_err(|err| {
            GeectlError::new(
                ErrorKind::InternalError,
                format!("cannot serialize the Gitea merge request: {err}"),
            )
        })?;
        let url = build_url(
            &self.base,
            &[
                "api",
                "v1",
                "repos",
                owner,
                repo,
                "pulls",
                &number.to_string(),
                "merge",
            ],
            &[],
        );
        // Gitea computes mergeability asynchronously: a merge
        // POST before the check settles answers 405 "Please try
        // again later" even when the pre-check read mergeable —
        // the flag is recomputed between the read and the POST.
        // Retry that answer boundedly, re-reading the PR before
        // every replay: the pin binds the POST to the checked
        // head server-side, and the re-read refuses a moved head
        // (or a state that turned) with both heads named instead
        // of replaying blindly — and a re-read that fails returns
        // the 405, since an unguardable retry must not replay.
        // A terminal 405 (the bound ran out) and a 409 (the pin
        // tripped, or the merge conflicted) re-read the same way,
        // so the refusal names the current state and remedy, not
        // the bare status; any other error returns as-is.
        let mut attempt = 0;
        loop {
            match self.http.post_json_with(&url, &body, &self.credentials) {
                Ok(_) => return Ok(Some(())),
                Err(err)
                    if err.status() == Some(405)
                        && attempt < MERGE_RETRY_ATTEMPTS
                        && crate::http::cadence_retry_delay(
                            err.retry_after_signal(),
                            err.kind(),
                            MERGE_RETRY_DELAY,
                        )
                        .is_some() =>
                {
                    attempt += 1;
                    self.debug.emit(&format!(
                        "retry: merge {owner}/{repo}#{number} answered 405 (mergeability not settled), attempt {attempt}/{MERGE_RETRY_ATTEMPTS}"
                    ));
                    // Floored by any named Retry-After wait; an
                    // unusable or past-cap header never reaches
                    // here — the guard refuses the retry and the
                    // terminal arm below returns the 405.
                    let delay = crate::http::cadence_retry_delay(
                        err.retry_after_signal(),
                        err.kind(),
                        MERGE_RETRY_DELAY,
                    )
                    .unwrap_or(MERGE_RETRY_DELAY);
                    std::thread::sleep(delay);
                    match self.merge_recheck(owner, repo, number, &checked_head) {
                        Ok(MergeRecheck::Proceed) => {}
                        Ok(MergeRecheck::AlreadyMerged) => return Ok(Some(())),
                        Ok(MergeRecheck::Refused(refusal)) => return Err(refusal),
                        Err(_) => return Err(err),
                    }
                }
                Err(err) => {
                    if matches!(err.status(), Some(405) | Some(409)) {
                        match self.merge_recheck(owner, repo, number, &checked_head) {
                            Ok(MergeRecheck::AlreadyMerged) => return Ok(Some(())),
                            Ok(MergeRecheck::Refused(refusal)) => {
                                // The 409 keeps its status on the
                                // refusal it explains; the terminal
                                // 405's refusal stands on its own,
                                // as the exhaustion refusal always
                                // has.
                                return Err(if err.status() == Some(409) {
                                    refusal
                                        .with_status_opt(err.status())
                                        .with_retry_after_signal(err.retry_after_signal())
                                } else {
                                    refusal
                                });
                            }
                            Ok(MergeRecheck::Proceed) | Err(_) => {}
                        }
                    }
                    return Err(err);
                }
            }
        }
    }

    /// Re-read a pull request mid-merge and judge it against the
    /// head the pre-check saw. A moved head refuses first,
    /// naming both heads — including a concurrent merge of the
    /// new head, which is not this merge's success. The checked
    /// head merged meanwhile is success; closed, draft, and
    /// unmergeable refuse with the pre-check's remedies. An
    /// uncomputed mergeability (`None`) still proceeds: the
    /// server decides.
    fn merge_recheck(
        &self,
        owner: &str,
        repo: &str,
        number: u64,
        checked_head: &str,
    ) -> Result<MergeRecheck, GeectlError> {
        let pr = self.pr_get(owner, repo, number)?;
        if pr.head.sha != checked_head {
            let current = if pr.head.sha.is_empty() {
                "(no head revision)".to_string()
            } else {
                pr.head.sha.clone()
            };
            return Ok(MergeRecheck::Refused(
                GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!(
                        "pull request {owner}/{repo}#{number} head changed from {checked_head} to {current} while merging; refusing to merge a head that was not checked"
                    ),
                )
                .with_remediation(
                    "re-check the pull request at its new head, then retry the merge",
                ),
            ));
        }
        if pr.merged {
            return Ok(MergeRecheck::AlreadyMerged);
        }
        if pr.state == "closed" {
            return Ok(MergeRecheck::Refused(
                GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!("pull request {owner}/{repo}#{number} is closed without being merged"),
                )
                .with_remediation("reopen it before merging"),
            ));
        }
        if pr.draft {
            return Ok(MergeRecheck::Refused(
                GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!("pull request {owner}/{repo}#{number} is a draft"),
                )
                .with_remediation("mark the pull request ready for review before merging"),
            ));
        }
        if pr.mergeable == Some(false) {
            return Ok(MergeRecheck::Refused(
                GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!("pull request {owner}/{repo}#{number} is not mergeable"),
                )
                .with_remediation(
                    "resolve the conflict or satisfy the required checks and reviews, then retry",
                ),
            ));
        }
        Ok(MergeRecheck::Proceed)
    }

    /// Close a pull request (`PATCH
    /// /api/v1/repos/{owner}/{repo}/issues/{number}` with `{state:
    /// closed}`) and return the edited issue. A closed, unmerged
    /// pull request reads as `closed` on the unified surface:
    /// Gitea has no declined or withdrawn state. DryRun-guarded
    /// like `pr_review`: the guard runs before the PATCH, and the
    /// result is `None` in dry-run.
    pub fn pr_close(
        &self,
        owner: &str,
        repo: &str,
        number: u64,
        dry_run: &DryRun,
    ) -> Result<Option<GiteaIssue>, GeectlError> {
        self.edit_issue_state(owner, repo, number, "closed", "close", dry_run)
    }

    /// Reopen a pull request (`PATCH
    /// /api/v1/repos/{owner}/{repo}/issues/{number}` with `{state:
    /// open}`) and return the edited issue. DryRun-guarded like
    /// `pr_review`: the guard runs before the PATCH, and the result
    /// is `None` in dry-run.
    pub fn pr_reopen(
        &self,
        owner: &str,
        repo: &str,
        number: u64,
        dry_run: &DryRun,
    ) -> Result<Option<GiteaIssue>, GeectlError> {
        self.edit_issue_state(owner, repo, number, "open", "reopen", dry_run)
    }

    /// Edit a pull request (`PATCH
    /// /api/v1/repos/{owner}/{repo}/pulls/{number}` with `{title?,
    /// body?}`) and return the edited PR. DryRun-guarded like
    /// `pr_review`: the guard runs before the PATCH, and the result
    /// is `None` in dry-run.
    pub fn pr_edit(
        &self,
        owner: &str,
        repo: &str,
        number: u64,
        title: Option<&str>,
        body: Option<&str>,
        dry_run: &DryRun,
    ) -> Result<Option<GiteaPullRequest>, GeectlError> {
        let options = PrEditOptions {
            title: title.map(str::to_string),
            body: body.map(str::to_string),
            allow_maintainer_edit: None,
        };
        self.pr_edit_options(owner, repo, number, &options, dry_run)
    }

    /// Edit a pull request with the full field set
    /// ([`PrEditOptions`]): the title, the body, and whether
    /// base-branch maintainers may push to the head branch.
    /// DryRun-guarded like `pr_edit`.
    pub fn pr_edit_options(
        &self,
        owner: &str,
        repo: &str,
        number: u64,
        options: &PrEditOptions,
        dry_run: &DryRun,
    ) -> Result<Option<GiteaPullRequest>, GeectlError> {
        validate_gitea_name(owner, "owner")?;
        validate_gitea_name(repo, "repo")?;
        validate_pr_number(number)?;
        if !dry_run.allow(&format!("edit pull request {owner}/{repo}#{number}")) {
            return Ok(None);
        }
        let request = EditPullRequestRequest {
            title: options.title.clone(),
            body: options.body.clone(),
            allow_maintainer_edit: options.allow_maintainer_edit,
        };
        let body = serde_json::to_string(&request).map_err(|err| {
            GeectlError::new(
                ErrorKind::InternalError,
                format!("cannot serialize the Gitea edit pull request request: {err}"),
            )
        })?;
        let url = build_url(
            &self.base,
            &[
                "api",
                "v1",
                "repos",
                owner,
                repo,
                "pulls",
                &number.to_string(),
            ],
            &[],
        );
        let response = self.http.patch_json_with(&url, &body, &self.credentials)?;
        let pr: GiteaPullRequest = serde_json::from_str(&response).map_err(|err| {
            GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "unexpected Gitea pull request response for pull request {owner}/{repo}#{number}: {err}"
                ),
            )
        })?;
        Ok(Some(pr))
    }

    /// Refuse a pinned filing whose head branch moved past the
    /// checked commit, returning the head repo identity the
    /// check read. A qualified head (`owner:branch`) lives on
    /// that owner's fork of the repo — under the target's name,
    /// or under a renamed name when the fork was renamed after
    /// forking: `owner:branch` carries no repo name, so the
    /// derived name is trusted only when its parent is the
    /// target; a missing, redirected, or same-named non-fork
    /// repo resolves the fork by its parent and reads the
    /// branch there. The caller passes the
    /// returned identity back for the re-check immediately
    /// before the POST, so both checks read the same resolved
    /// fork, never the derived name.
    fn check_expected_head(
        &self,
        owner: &str,
        repo: &str,
        options: &PrCreateOptions,
        expected: &str,
        resolved: Option<(&str, &str)>,
    ) -> Result<(String, String), GeectlError> {
        let (head_owner, head_branch) = match options.head.split_once(':') {
            Some((head_owner, branch)) => (Some(head_owner), branch),
            None => (None, options.head.as_str()),
        };
        let (repo_owner, repo_name, current) = match (resolved, head_owner) {
            (Some((resolved_owner, resolved_repo)), _) => (
                resolved_owner.to_string(),
                resolved_repo.to_string(),
                self.branch_head(resolved_owner, resolved_repo, head_branch)?,
            ),
            (None, Some(head_owner)) if head_owner.eq_ignore_ascii_case(owner) => (
                head_owner.to_string(),
                repo.to_string(),
                self.branch_head(head_owner, repo, head_branch)?,
            ),
            (None, Some(head_owner)) => {
                // The derived name is trusted only when it is a
                // fork of the target: a same-named repo that is
                // not the fork shadows a renamed fork, and the
                // pin must read the fork, never the shadow.
                let expected_parent = format!("{owner}/{repo}");
                let derived_is_fork = match self.repo_get(head_owner, repo) {
                    Ok(derived) => derived.parent.as_ref().is_some_and(|parent| {
                        parent.full_name.eq_ignore_ascii_case(&expected_parent)
                    }),
                    Err(err)
                        if err.kind() == ErrorKind::NotFound
                            || err.kind() == ErrorKind::Redirect =>
                    {
                        false
                    }
                    Err(err) => return Err(err),
                };
                if derived_is_fork {
                    (
                        head_owner.to_string(),
                        repo.to_string(),
                        self.branch_head(head_owner, repo, head_branch)?,
                    )
                } else {
                    match self.renamed_fork_of(head_owner, &expected_parent)? {
                        Some(fork) => {
                            let current = self.branch_head(head_owner, &fork.name, head_branch)?;
                            (head_owner.to_string(), fork.name, current)
                        }
                        None => {
                            return Err(GeectlError::new(
                                ErrorKind::InvalidInput,
                                format!(
                                    "the head repo {head_owner}/{repo} is not a fork of {expected_parent} on this instance: fork {expected_parent} first, then submit from the fork"
                                ),
                            ));
                        }
                    }
                }
            }
            (None, None) => (
                owner.to_string(),
                repo.to_string(),
                self.branch_head(owner, repo, head_branch)?,
            ),
        };
        if current.eq_ignore_ascii_case(expected) {
            Ok((repo_owner, repo_name))
        } else {
            Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!(
                    "refusing to create pull request in {owner}/{repo} from {} pinned at head {expected}: the head branch is now at {current}; check the current head and pin it, or drop the pin",
                    options.head
                ),
            ))
        }
    }

    /// Create a pull request (`POST
    /// /api/v1/repos/{owner}/{repo}/pulls`) and return the created
    /// PR. DryRun-guarded like `pr_review`: the guard runs before
    /// the POST, and the result is `None` in dry-run.
    pub fn pr_create(
        &self,
        owner: &str,
        repo: &str,
        options: &PrCreateOptions,
        dry_run: &DryRun,
    ) -> Result<Option<GiteaPullRequest>, GeectlError> {
        validate_gitea_name(owner, "owner")?;
        validate_gitea_name(repo, "repo")?;
        options.validate()?;
        // The pin, normalized once: the field is public, so a
        // caller-set spelling (uppercase, padded) compares as
        // the commit it names, never as a moved head.
        let expected_head = match &options.expected_head_sha {
            Some(expected) => Some(validate_head_sha(expected)?),
            None => None,
        };
        // A pinned filing refuses a head branch that moved past
        // the checked commit, before the dry-run branch: the
        // plan never prints "would create" for a tree nobody
        // checked.
        let mut resolved_head_repo = None;
        if let Some(expected) = &expected_head {
            resolved_head_repo =
                Some(self.check_expected_head(owner, repo, options, expected, None)?);
        }
        let pin = match &expected_head {
            Some(expected) => format!(" pinned at head {expected}"),
            None => String::new(),
        };
        if !dry_run.allow(&format!(
            "create pull request in {owner}/{repo} from {} to {}{pin}",
            options.head, options.base
        )) {
            return Ok(None);
        }
        let labels = if options.labels.is_empty() {
            None
        } else {
            Some(
                self.resolve_label_names(owner, repo, &options.labels)?
                    .iter()
                    .map(|label| label.id)
                    .collect(),
            )
        };
        let request = PrCreateRequest {
            head: options.head.clone(),
            base: options.base.clone(),
            title: options.title.clone(),
            body: options.body.clone(),
            draft: options.draft,
            labels,
            allow_maintainer_edit: options.allow_maintainer_edit.then_some(true),
        };
        let body = serde_json::to_string(&request).map_err(|err| {
            GeectlError::new(
                ErrorKind::InternalError,
                format!("cannot serialize the Gitea pull-request create request: {err}"),
            )
        })?;
        // The pin is re-checked immediately before the POST,
        // after the label resolution: a head that moved while
        // the guards ran refuses here instead of relying on
        // the post-create close alone.
        if let Some(expected) = &expected_head {
            self.check_expected_head(
                owner,
                repo,
                options,
                expected,
                resolved_head_repo
                    .as_ref()
                    .map(|(head_owner, head_repo)| (head_owner.as_str(), head_repo.as_str())),
            )?;
        }
        let url = build_url(
            &self.base,
            &["api", "v1", "repos", owner, repo, "pulls"],
            &[],
        );
        let response = self.http.post_json_with(&url, &body, &self.credentials)?;
        let parsed: GiteaPullRequest = serde_json::from_str(&response).map_err(|err| {
            GeectlError::new(
                ErrorKind::ServerError,
                format!("unexpected Gitea pull-request response for {owner}/{repo}: {err}"),
            )
        })?;
        // The created pull request must name the checked commit
        // as its head: a push that landed between the head check
        // and the create opened it on an unchecked tree, so it
        // is closed again and the filing refuses. When the close
        // itself fails the pull request stands on the unchecked
        // tree: `FiledUncheckedHead` names it in the filed form a
        // retrying caller must not file past — there is no
        // duplicate and no second filer, the filed pull request
        // itself is the outstanding one.
        if let Some(expected) = &expected_head
            && !parsed.head.sha.eq_ignore_ascii_case(expected)
        {
            let current = if parsed.head.sha.is_empty() {
                "an unnamed head".to_string()
            } else {
                parsed.head.sha.clone()
            };
            return Err(
                match self.pr_close(owner, repo, parsed.number, &DryRun::new(false)) {
                    Ok(_) => GeectlError::new(
                        ErrorKind::InvalidInput,
                        format!(
                            "refusing to create pull request in {owner}/{repo} from {} pinned at head {expected}: the head branch moved to {current} while filing; closed the pull request just filed ({owner}/{repo}#{})",
                            options.head, parsed.number
                        ),
                    ),
                    Err(close_err) => GeectlError::new(
                        ErrorKind::FiledUncheckedHead,
                        format!(
                            "filed pull request {owner}/{repo}#{}: its head is {current}, not the checked {expected}, and closing it failed ({close_err}); the pull request stands on an unchecked tree — close it or check its head",
                            parsed.number
                        ),
                    ),
                },
            );
        }
        Ok(Some(parsed))
    }

    /// PATCH an issue's state and return the edited issue.
    fn edit_issue_state(
        &self,
        owner: &str,
        repo: &str,
        number: u64,
        state: &'static str,
        verb: &'static str,
        dry_run: &DryRun,
    ) -> Result<Option<GiteaIssue>, GeectlError> {
        validate_gitea_name(owner, "owner")?;
        validate_gitea_name(repo, "repo")?;
        validate_pr_number(number)?;
        if !dry_run.allow(&format!("{verb} pull request {owner}/{repo}#{number}")) {
            return Ok(None);
        }
        let request = EditIssueRequest { state };
        let body = serde_json::to_string(&request).map_err(|err| {
            GeectlError::new(
                ErrorKind::InternalError,
                format!("cannot serialize the Gitea edit-issue request: {err}"),
            )
        })?;
        let url = build_url(
            &self.base,
            &[
                "api",
                "v1",
                "repos",
                owner,
                repo,
                "issues",
                &number.to_string(),
            ],
            &[],
        );
        let response = self.http.patch_json_with(&url, &body, &self.credentials)?;
        let issue: GiteaIssue = serde_json::from_str(&response).map_err(|err| {
            GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "unexpected Gitea issue response for pull request {owner}/{repo}#{number}: {err}"
                ),
            )
        })?;
        Ok(Some(issue))
    }

    /// Read every page of a paged endpoint (`page`/`limit` query)
    /// into one typed list, fetching each page through
    /// `fetch_page`. A page shorter than the page size ends the
    /// list; a page of exactly the page size fetches the next one.
    /// Past `MAX_LIST_PAGES` full pages the call reads one more page to prove the list is longer: an
    /// empty page 11 means exactly at the bound and is returned, a non-empty one fails as `SearchTooBroad`
    /// with the per-call-site `remedy` in the remediation field. The kind is the bound, not the input —
    /// the list is just long — so a list with no narrower filter must not promise one.
    /// The remedy is per call site because not every list can be
    /// narrowed: the token owner's own repos can (list one user or
    /// org instead), a single user, a single org, and a repo's
    /// branches cannot — while a search can (narrow the query).
    fn read_paged<T>(
        scope: &str,
        remedy: &str,
        fetch_page: impl Fn(u32) -> Result<Vec<T>, GeectlError>,
    ) -> Result<Vec<T>, GeectlError> {
        let mut items = Vec::new();
        for page in 1..=MAX_LIST_PAGES {
            let page_items = fetch_page(page)?;
            let full = page_items.len() == LIST_PAGE_SIZE as usize;
            items.extend(page_items);
            if !full {
                return Ok(items);
            }
        }
        // One more read proves the bound: an empty page 11 means exactly at it (returned),
        // anything on it means past it (failed).
        let page_items = fetch_page(MAX_LIST_PAGES + 1)?;
        if page_items.is_empty() {
            return Ok(items);
        }
        Err(GeectlError::new(
            ErrorKind::SearchTooBroad,
            format!(
                "the list of {scope} has more than {} entries ({} pages of {LIST_PAGE_SIZE})",
                MAX_LIST_PAGES * LIST_PAGE_SIZE,
                MAX_LIST_PAGES
            ),
        )
        .with_remediation(remedy))
    }

    /// Read every page of a paged endpoint (`page`/`limit` query)
    /// into one typed list, fetching each page through
    /// `fetch_page`, bounded at `max_pages` full pages: a page
    /// shorter than the page size ends the list, and at the bound
    /// one more page is fetched: an empty next page proves the
    /// search is exactly at the bound and is returned, a non-empty
    /// one fails as `SearchTooBroad` naming `scope` and the search
    /// to narrow, instead of reading unboundedly or silently
    /// truncating. The instance-wide pull-request search
    /// uses it — its endpoint read is bounded like the read-back
    /// cap bounds the per-item reads, and like the OBS arm bounds
    /// its paged re-read.
    fn read_paged_capped<T>(
        fetch_page: impl Fn(u32) -> Result<Vec<T>, GeectlError>,
        max_pages: u32,
        scope: &str,
    ) -> Result<Vec<T>, GeectlError> {
        debug_assert!(
            max_pages > 0,
            "read_paged_capped needs a positive page bound"
        );
        let mut items = Vec::new();
        let mut page = 1;
        loop {
            let page_items = fetch_page(page)?;
            let full = page_items.len() == LIST_PAGE_SIZE as usize;
            items.extend(page_items);
            if !full {
                return Ok(items);
            }
            if page >= max_pages {
                // At the bound: one more read decides — an empty
                // next page proves the search is exactly at the
                // bound and is complete, so it is returned;
                // anything on it proves more than the bound, and
                // only then does the search fail. Without this
                // read a search of exactly `max_pages` full pages
                // would fail on an unproven "more than the bound",
                // like `read_paged` proves with its page-11 read.
                let page_items = fetch_page(page + 1)?;
                if page_items.is_empty() {
                    return Ok(items);
                }
                return Err(GeectlError::new(
                    ErrorKind::SearchTooBroad,
                    format!(
                        "the search for {scope} exceeds the bounded read of {max_pages} pages of {LIST_PAGE_SIZE} rows; narrow the search (a creator, a reviewer, or a state) and retry",
                    ),
                ));
            }
            page += 1;
        }
    }

    /// Read every page of a list endpoint (`page`/`limit` query)
    /// into one typed list. Gitea answers a JSON `null` body for
    /// an empty list — verified live on the branches endpoint of
    /// an empty repo (`pool/systemd` before its first commit).
    /// Parse as an optional list so a null page is an empty page,
    /// not a server error. Any other shape still fails with the
    /// same message as before. The wrapped search endpoints use
    /// `search_paged` instead.
    fn list_paged<T>(
        &self,
        segments: &[&str],
        params: &[(&str, &str)],
        scope: &str,
        remedy: &str,
    ) -> Result<Vec<T>, GeectlError>
    where
        T: for<'de> Deserialize<'de>,
    {
        Self::read_paged(scope, remedy, |page| {
            let page_arg = page.to_string();
            let limit_arg = LIST_PAGE_SIZE.to_string();
            let mut query: Vec<(&str, &str)> = params.to_vec();
            query.push(("page", &page_arg));
            query.push(("limit", &limit_arg));
            let url = build_url(&self.base, segments, &query);
            let body = self.http.get_with(&url, &self.credentials)?;
            let page_items: Vec<T> = serde_json::from_str::<Option<Vec<T>>>(&body)
                .map_err(|err| {
                    GeectlError::new(
                        ErrorKind::ServerError,
                        format!("unexpected Gitea {scope} response (page {page}): {err}"),
                    )
                })?
                .unwrap_or_default();
            Ok(page_items)
        })
    }

    /// Read every page of a list endpoint (`page`/`limit` query)
    /// into one typed list, bounded at `max_pages` full pages —
    /// the capped form of the unbounded read. Only the
    /// instance-wide pull-request search uses it; see
    /// `read_paged_capped`.
    fn list_paged_capped<T>(
        &self,
        segments: &[&str],
        params: &[(&str, &str)],
        scope: &str,
        max_pages: u32,
    ) -> Result<Vec<T>, GeectlError>
    where
        T: for<'de> Deserialize<'de>,
    {
        Self::read_paged_capped(
            |page| {
                let page_arg = page.to_string();
                let limit_arg = LIST_PAGE_SIZE.to_string();
                let mut query: Vec<(&str, &str)> = params.to_vec();
                query.push(("page", &page_arg));
                query.push(("limit", &limit_arg));
                let url = build_url(&self.base, segments, &query);
                let body = self.http.get_with(&url, &self.credentials)?;
                let page_items: Vec<T> = serde_json::from_str::<Option<Vec<T>>>(&body)
                    .map_err(|err| {
                        GeectlError::new(
                            ErrorKind::ServerError,
                            format!("unexpected Gitea {scope} response (page {page}): {err}"),
                        )
                    })?
                    .unwrap_or_default();
                Ok(page_items)
            },
            max_pages,
            scope,
        )
    }

    /// Read every page of a search endpoint (`page`/`limit` query)
    /// into one typed list. The search endpoints wrap the page in
    /// `{"ok": true, "data": [...]}`; an `ok: false` page fails
    /// as a server error naming the search, never an empty list.
    /// Any other shape fails like a list page.
    fn search_paged<T>(
        &self,
        segments: &[&str],
        params: &[(&str, &str)],
        scope: &str,
        remedy: &str,
    ) -> Result<Vec<T>, GeectlError>
    where
        T: for<'de> Deserialize<'de>,
    {
        Self::read_paged(scope, remedy, |page| {
            let page_arg = page.to_string();
            let limit_arg = LIST_PAGE_SIZE.to_string();
            let mut query: Vec<(&str, &str)> = params.to_vec();
            query.push(("page", &page_arg));
            query.push(("limit", &limit_arg));
            let url = build_url(&self.base, segments, &query);
            let body = self.http.get_with(&url, &self.credentials)?;
            let results: SearchResults<T> = serde_json::from_str(&body).map_err(|err| {
                GeectlError::new(
                    ErrorKind::ServerError,
                    format!("unexpected Gitea {scope} response (page {page}): {err}"),
                )
            })?;
            if !results.ok {
                return Err(GeectlError::new(
                    ErrorKind::ServerError,
                    format!("Gitea search for {scope} failed"),
                ));
            }
            Ok(results.data)
        })
    }

    /// Give the agent a place to work on a git-backed package (or
    /// project): Gitea fork + OBS `cmd=fork` wired to the fork's
    /// scmsync URL, in one call. The user-facing verb `branch` —
    /// on OBS-native the same verb is `branch_package`; on
    /// git-backed it is this composite. No local clone is made.
    ///
    /// Steps: read the OBS package (or project, for package
    /// `"_project"`) meta and refuse with `InvalidInput` when it
    /// carries no `<scmsync>` — a package with none falls back to
    /// its `_scmsync.obsinfo` (`url` + `revision`), since Factory
    /// packages carry no `<scmsync>` in meta; resolve the devel
    /// project unless
    /// `no_devel_project` — fork from the devel source, never
    /// silently from the named project when a devel exists; parse
    /// the scmsync URL and resolve the branch (the explicit
    /// `fork_branch`, else the source branch — unless it pins a
    /// commit, in which case the tracking branch when one is
    /// named, else the source repo's default branch, matching
    /// forward resolution — else the source repo's default branch
    /// via `repo_get`); Gitea fork (reuse
    /// when it already exists); ensure the target project exists —
    /// the explicit target, or the server default
    /// `home:<user>:branches:<source project>` when the acting
    /// OBS username is known — generating a missing one with
    /// `create_project` and reporting the creation on the debug
    /// channel (a Bearer token carries no username, so the default
    /// cannot be named client-side and the server's branch path
    /// generates it); OBS fork with the full scmsync URL
    /// `{base}/{fork-owner}/{fork-repo}#{branch}`; then copy all of
    /// the source project's repositories into the fork's target
    /// project (the server-resolved name), skipping any the target
    /// already carries — the server adds no repositories on
    /// `cmd=fork`; then wait for the first build of the forked
    /// package in the test project and report it — a package branch
    /// with repositories only: a project fork has no single first
    /// build, a source with no repositories builds nothing, and a
    /// deadline of zero skips the wait; the branch stands when the
    /// deadline passes with the build still running. The fork's
    /// scmsync URL is built from the
    /// configured Gitea base, and a source repo on another host
    /// fails with `ConfigError` naming the configured host (one
    /// instance per client).
    ///
    /// In dry-run the fork is recorded in the plan and nothing is
    /// created — the guard refuses up front, before the plan (see
    /// [`refuse_maintained_product_target`]) — and the result is
    /// `None`. The plan names what is known without a read; the
    /// rest is the server default.
    /// The fork clone URL is server data: require it to name the verified fork, since the scmsync URL is built from it; when built verbatim, also reject `?`/`#` and pin the URL to this client's Gitea host.
    fn validate_fork_clone_url(
        &self,
        fork: &GiteaRepository,
        verbatim: bool,
    ) -> Result<ScmsyncUrl, GeectlError> {
        if verbatim && (fork.clone_url.contains('?') || fork.clone_url.contains('#')) {
            return Err(GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "unexpected Gitea clone URL for the fork repository: {}",
                    crate::url::sanitize_url_for_error(&fork.clone_url)
                ),
            ));
        }
        let parsed = parse_scmsync_url(&fork.clone_url)?;
        // The wire must name the verified fork: a same-host clone URL naming another owner/repo would wire the OBS package to the wrong repo.
        if !parsed.owner.eq_ignore_ascii_case(&fork.owner.login)
            || !parsed.repo.eq_ignore_ascii_case(&fork.name)
        {
            return Err(GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "unexpected Gitea clone URL for the fork repository: it names {}/{} but the fork is {}/{}",
                    parsed.owner, parsed.repo, fork.owner.login, fork.name
                ),
            ));
        }
        if verbatim {
            let scheme = if self.base.starts_with("https://") {
                "https"
            } else {
                "http"
            };
            if !parsed
                .authority
                .eq_ignore_ascii_case(&normalize_authority(self.authority(), scheme))
            {
                return Err(GeectlError::new(
                    ErrorKind::ConfigError,
                    format!(
                        "the Gitea clone URL {} is on another host; this client is configured for {}",
                        crate::url::sanitize_url_for_error(&fork.clone_url),
                        self.base
                    ),
                ));
            }
        }
        Ok(parsed)
    }

    pub fn branch(
        &self,
        obs: &ObsClient,
        project: &str,
        package: &str,
        options: &ForkOptions,
        dry_run: &DryRun,
    ) -> Result<Option<ForkResult>, GeectlError> {
        for (label, value) in [("project", project), ("package", package)] {
            if !valid_obs_name(value) {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!("invalid OBS {label} name: {value:?}"),
                ));
            }
        }
        if let Some(name) = &options.new_repo_name {
            validate_gitea_name(name, "fork name")?;
        }
        if let Some(organization) = &options.organization {
            validate_gitea_name(organization, "organization")?;
        }
        if let Some(branch) = &options.fork_branch {
            validate_git_branch_name(branch)?;
        }
        if let Some(target) = &options.target_project
            && !valid_obs_name(target)
        {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("invalid OBS target project name: {target:?}"),
            ));
        }
        if let Some(target) = &options.target_package
            && !valid_obs_name(target)
        {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("invalid OBS target package name: {target:?}"),
            ));
        }
        // A maintained product is never forked into directly: the
        // composite refuses up front, before the dry-run plan and
        // before the Gitea fork and the target-project creation —
        // a refused fork must litter nothing.
        if let Some(target) = &options.target_project {
            refuse_maintained_product_target(
                obs,
                target,
                "branch create",
                dry_run,
                GuardRoute::GiteaFork,
            )?;
        }
        // The dry-run guard: in dry-run the fork is recorded in the
        // plan and nothing is created — not even the meta read
        // runs. The plan names the target only when the caller gave
        // one; otherwise it says the default target project instead
        // of guessing it, and the fork name likewise.
        let target_project = options
            .target_project
            .as_deref()
            .unwrap_or("the default target project");
        let target_package = options.target_package.as_deref().unwrap_or(package);
        let fork_name = options
            .new_repo_name
            .as_deref()
            .unwrap_or("the source repository name");
        let fork_owner = options.organization.as_deref().unwrap_or("your account");
        if !dry_run.allow(&format!(
            "fork git-backed package {project}/{package} (Gitea fork {fork_owner}/{fork_name} + OBS fork to {target_project}/{target_package})"
        )) {
            return Ok(None);
        }
        // Read the meta of the thing being forked and resolve the
        // source: the package meta, or the project meta for a
        // project fork ("_project"). The reads go through the
        // authenticated twins: the public route omits the
        // `<scmsync>` element, so a git-backed source would read
        // as plain here.
        let (source_project, source_package, scmsync) = if package == "_project" {
            let meta = obs.project_meta(project)?;
            let source_project = match (&meta.devel, options.no_devel_project) {
                (Some(devel_project), false) => {
                    self.debug.emit(&format!(
                        "decision: forking project {project} from devel project {devel_project} instead"
                    ));
                    devel_project.clone()
                }
                _ => project.to_string(),
            };
            let scmsync = if source_project == project {
                meta.scmsync
            } else {
                // The devel project's meta carries its own scmsync.
                obs.project_meta(&source_project)?.scmsync
            };
            let scmsync = scmsync.ok_or_else(|| {
                GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!(
                        "project {source_project} is not managed in Git; forking is possible only with packages managed in Git"
                    ),
                )
            })?;
            (source_project, "_project".to_string(), scmsync)
        } else {
            let meta = obs.package_meta(project, package)?;
            let (source_project, source_package) = match (&meta.devel, options.no_devel_project) {
                (Some((devel_project, devel_package)), false) => {
                    self.debug.emit(&format!(
                            "decision: forking from devel {devel_project}/{devel_package} instead of {project}/{package}"
                        ));
                    (devel_project.clone(), devel_package.clone())
                }
                _ => (project.to_string(), package.to_string()),
            };
            let scmsync = if source_project == project && source_package == package {
                obs.package_scmsync(meta.scmsync, &source_project, &source_package)?
            } else {
                // The devel source's meta carries its own scmsync.
                let devel_meta = obs.package_meta(&source_project, &source_package)?;
                obs.package_scmsync(devel_meta.scmsync, &source_project, &source_package)?
            };
            let scmsync = match scmsync {
                Some(url) => url,
                None => {
                    // The package itself is not git-managed. When
                    // its project is, the actionable alternative
                    // is forking the project.
                    let hint = match obs.project_meta(project) {
                        Ok(project_meta) if project_meta.scmsync.is_some() => format!(
                            "; the project {project} is managed in Git — fork the project (package \"_project\") instead"
                        ),
                        _ => String::new(),
                    };
                    return Err(GeectlError::new(
                        ErrorKind::InvalidInput,
                        format!(
                            "package {project}/{package} is not managed in Git; forking is possible only with packages managed in Git{hint}"
                        ),
                    ));
                }
            };
            (source_project, source_package, scmsync)
        };
        let parsed = parse_scmsync_url(&scmsync)?;
        // Decision 5: one configured Gitea instance per client. A
        // repo URL on another host fails with `ConfigError` naming
        // the configured host. Both sides are normalized the same
        // way, so a base that names the default port explicitly
        // (`https://src.opensuse.org:443`) still matches the bare
        // host in the scmsync URL.
        let scheme = if self.base.starts_with("https://") {
            "https"
        } else {
            "http"
        };
        if !parsed
            .authority
            .eq_ignore_ascii_case(&normalize_authority(self.authority(), scheme))
        {
            return Err(GeectlError::new(
                ErrorKind::ConfigError,
                format!(
                    "the scmsync URL {:?} is on another Gitea host; this client is configured for {}",
                    crate::url::sanitize_url_for_error(&scmsync),
                    self.base
                ),
            ));
        }
        // Resolve the branch: the explicit fork branch, else the
        // source branch — unless it pins a commit, which names no
        // branch to fork: then the tracking branch when one is
        // named, else the source repo's default branch, matching
        // forward resolution — else the source repo's default branch.
        let default_branch = |reason: &str| -> Result<String, GeectlError> {
            let default = self.repo_get(&parsed.owner, &parsed.repo)?.default_branch;
            self.debug.emit(&format!(
                "decision: {reason}; using the default branch {default}"
            ));
            Ok(default)
        };
        let source_branch = match (&options.fork_branch, scmsync_ref(&parsed)) {
            (Some(explicit), _) => explicit.clone(),
            (None, ScmsyncRef::Branch(branch)) => branch,
            (
                None,
                ScmsyncRef::ShaPin {
                    tracking: Some(tracked),
                },
            ) => tracked,
            (None, ScmsyncRef::ShaPin { tracking: None }) => {
                default_branch("the scmsync fragment pins a commit")?
            }
            (None, ScmsyncRef::Unnamed) => default_branch("no branch named in the scmsync URL")?,
        };
        // The resolved branch is validated before it is embedded
        // in the fork's scmsync URL: the explicit fork branch was
        // validated at entry, but the scmsync fragment (or the
        // trackingbranch value) and the repo's default branch come
        // from the server, untrusted here — a fragment carrying
        // `#` would truncate the scmsync URL the OBS side clones.
        validate_git_branch_name(&source_branch)?;
        // The test project, computed before the fork: the explicit target, or the server default when the acting OBS username is known; a computed default that is not a valid OBS name is refused here, naming the override.
        let target_project = match &options.target_project {
            Some(target) => Some(target.clone()),
            None => obs
                .credentials()
                .username()
                .map(|user| default_branch_target_project(user, &source_project, "branch"))
                .transpose()?,
        };
        let fork_options = ForkRepoOptions {
            new_name: options.new_repo_name.clone(),
            organization: options.organization.clone(),
        };
        let fork = match self.fork_repo(&parsed.owner, &parsed.repo, &fork_options, dry_run)? {
            Some(fork) => fork,
            None => {
                return Err(GeectlError::new(
                    ErrorKind::InternalError,
                    "fork_repo returned no fork in live mode",
                ));
            }
        };
        // The OBS fork's scmsync is the full URL: the server stores
        // Built through the one builder (`convert_scmsync_url`), never a raw `format!`: the builder re-parses the URL and validates the branch, and the shared check requires the clone URL to name the verified fork.
        self.validate_fork_clone_url(&fork, false)?;
        let fork_scmsync = convert_scmsync_url(&fork.clone_url, Some(&self.base), &source_branch)?;
        let created_target_project = match &target_project {
            Some(target) => {
                let (title, description) = if source_package == "_project" {
                    (
                        format!("Branch project for project {source_project}"),
                        format!(
                            "Test project for the {source_branch} branch of project {source_project}"
                        ),
                    )
                } else {
                    (
                        format!("Branch project for package {source_package}"),
                        format!(
                            "Test project for the {source_branch} branch of {source_project}/{source_package}"
                        ),
                    )
                };
                // The marker line records this fork in the test
                // project's description, under the human text: the
                // record accept-time cleanup and `cleanup-forks`
                // read back. The target package is the requested
                // one — the explicit target, else the source package
                // name — the same name the fork that follows
                // creates. A project the branch only reuses keeps
                // the marker its creation wrote.
                let marker = format_branch_marker(&BranchMarker {
                    fork_owner: fork.owner.login.clone(),
                    fork_repo: fork.name.clone(),
                    fork_branch: source_branch.clone(),
                    source_project: source_project.clone(),
                    source_package: source_package.clone(),
                    target_project: target.clone(),
                    target_package: options
                        .target_package
                        .clone()
                        .unwrap_or_else(|| source_package.clone()),
                });
                let description = format!("{description}\n{marker}");
                self.ensure_branch_target_project(
                    obs,
                    target,
                    &title,
                    &description,
                    "test project",
                    dry_run,
                    std::time::Duration::from_secs(30),
                )?
            }
            None => false,
        };
        let forked = match obs.fork_package(
            &source_project,
            &source_package,
            &fork_scmsync,
            options.target_project.as_deref(),
            options.target_package.as_deref(),
        ) {
            Ok(forked) => forked,
            Err(fork_err) => {
                // The fork failed after this branch created the
                // target project: delete the orphan it leaves behind.
                if created_target_project && let Some(target) = &target_project {
                    return Err(Self::delete_created_target_project(
                        obs,
                        target,
                        "test project",
                        dry_run,
                        fork_err,
                    ));
                }
                return Err(fork_err);
            }
        };
        // The OBS server adds no repositories on `cmd=fork`, so the
        // composite copies them itself, into the fork's target
        // project — the server-resolved name, which also covers the
        // Bearer case, where the client could not name the target
        // up front: the source project's repositories, repaired
        // where they cannot build and skipping any the target already carries.
        let repositories =
            self.copy_branch_repositories(obs, &source_project, &forked.target_project, dry_run)?;
        // Tracking: the test project follows the git fork — a push
        // to the PR branch syncs in and the OBS build rebuilds
        // automatically — so the branch reports the first build
        // instead of leaving the agent to poll for it. A project
        // fork has no single first build, and a source with no
        // repositories builds nothing.
        let first_build = if source_package == "_project" {
            FirstBuild::ProjectFork
        } else if repositories.is_empty() {
            FirstBuild::NoRepositories
        } else {
            let first_build_deadline = std::time::Duration::from_secs(
                options
                    .first_build_deadline_secs
                    .unwrap_or(DEFAULT_FIRST_BUILD_DEADLINE_SECS),
            );
            // The first-build baseline: a reused test project still
            // shows the previous build settled, so the wait must see
            // the matrix state move past this read before it reports
            // a settled build as the new branch's first build. The
            // read runs here — after the fork and the repository
            // copy, when the wait is certain to run — so a branch
            // with no wait (a zero deadline) makes no build read at
            // all. A read that fails has no baseline, and the wait
            // behaves as before; a failing read surfaces later as
            // an unreadable build state instead of failing the
            // branch here. A failed read is silent: the baseline is
            // best-effort, and the wait's own read failing is what
            // reports the unreadable state.
            let baseline_state = if first_build_deadline.is_zero() {
                None
            } else {
                obs.results(&forked.target_project, &ResultsQuery::default())
                    .ok()
                    .and_then(|results| results.state)
            };
            self.wait_for_first_build(
                obs,
                &forked.target_project,
                &forked.target_package,
                first_build_deadline,
                baseline_state.as_deref(),
                &repositories,
            )?
        };
        Ok(Some(ForkResult {
            owner: fork.owner.login,
            repo: fork.name,
            branch: source_branch,
            scmsync: fork_scmsync,
            target_project: forked.target_project,
            target_package: forked.target_package,
            clone_url: fork.clone_url,
            ssh_url: fork.ssh_url,
            first_build,
        }))
    }

    /// Set up a git-backed maintenance branch for a Leap release:
    /// fork the pool repo and create the OBS maintenance branch
    /// package tracking the fork via scmsync, in one call. The
    /// Gitea arm of `maintenance maintenance-branch` — the OBS arm
    /// branches a maintained package server-side, which OBS refuses
    /// for a scmsync-managed package; this arm forks the git side
    /// instead. No local clone is made, and no maintenance incident
    /// is filed: the branch is the setup the maintenance flow then
    /// works from.
    ///
    /// Steps: resolve the package + release to the pool repo and
    /// its maintained branch (`pool_resolve` — the branch list is
    /// the source of truth, so a release with no branch on this
    /// repo is a `NotFound` naming the branches it does carry);
    /// Gitea fork of the pool repo (reused when it already exists);
    /// ensure the maintenance branch project exists — the explicit
    /// target, or the default
    /// `home:<user>:branches:OBS_Maintained:<package>` when the
    /// acting OBS username is known (a Bearer <redacted> carries no
    /// username, so the default cannot be named client-side and the
    /// call fails naming `--target-project`); create the package
    /// in that project wired to the fork's scmsync URL
    /// `{base}/{fork-owner}/{fork-repo}#{branch}` — or the
    /// `--scmsync-base` base when one is set, so the backend
    /// fetches the fork by the name it reaches. An existing
    /// package in the branch project is refused, never overwritten:
    /// re-running the setup must not destroy the branch's work.
    /// The branch project carries no branch marker: it is a
    /// maintenance branch project, not a `branch create` test
    /// project, so `cleanup-forks` must not treat it as one. No
    /// repositories are copied and no first build is waited for:
    /// the branch project is the maintenance setup, not a test
    /// project — the build runs when the maintenance flow files
    /// from it.
    ///
    /// In dry-run the setup is recorded in the plan and nothing is
    /// created — the guard refuses up front, before the plan (see
    /// [`refuse_maintained_product_target`]) — and the result is
    /// `None`. The plan names what is known without a read; the
    /// rest is the server default.
    pub fn maintenance_branch(
        &self,
        obs: &ObsClient,
        package: &str,
        release: &str,
        options: &GiteaMaintenanceBranchOptions,
        dry_run: &DryRun,
    ) -> Result<Option<GiteaMaintenanceBranchResult>, GeectlError> {
        if !valid_obs_name(package) {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("invalid OBS package name: {package:?}"),
            ));
        }
        // The release is validated before the dry-run guard: an
        // unknown release fails in dry-run too, like the invalid
        // package name above — validation runs before the guard.
        let branch = pool_branch_for_release(release)?;
        // Refused before anything is created: a base with a path or
        // userinfo would be string-concatenated into the scmsync URL.
        let scmsync_base = options
            .scmsync_base
            .as_deref()
            .map(validate_scmsync_base)
            .transpose()?;
        if let Some(target) = &options.target_project
            && !valid_obs_name(target)
        {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("invalid OBS target project name: {target:?}"),
            ));
        }
        // A maintained product is never branched into directly:
        // the composite refuses up front, before the dry-run plan
        // and before the Gitea fork and the target-project
        // creation — a refused branch must litter nothing.
        if let Some(target) = &options.target_project {
            refuse_maintained_product_target(
                obs,
                target,
                "maintenance-branch",
                dry_run,
                GuardRoute::GiteaFork,
            )?;
        }
        // The dry-run guard: in dry-run the setup is recorded in
        // the plan and nothing is created — not even the pool
        // resolution runs. The plan names the target only when the
        // caller gave one; otherwise it says the default
        // maintenance branch project instead of guessing it, and
        // the fork name likewise.
        let target_project = options
            .target_project
            .as_deref()
            .unwrap_or("the default maintenance branch project");
        let proceed = dry_run.allow(&format!(
            "set up git-backed maintenance branch for package {package} ({release}, branch {branch}): Gitea fork pool/{package} + OBS package in {target_project}/{package}"
        ));
        if let Some(base) = &scmsync_base {
            dry_run.note(&format!(
                "would: the OBS backend fetches the scmsync repo from {base}"
            ));
        }
        if !proceed {
            return Ok(None);
        }
        let resolved = self.pool_resolve(package, release)?;
        // The maintenance branch project, computed before the fork: the explicit target, or the default when the acting OBS username is known; a computed default that is not a valid OBS name fails the same way.
        let target_project = match &options.target_project {
            Some(target) => target.clone(),
            None => {
                let user = obs.credentials().username().ok_or_else(|| {
                    GeectlError::new(
                        ErrorKind::ConfigError,
                        "maintenance-branch needs an OBS username to name the default maintenance branch project (GEECTL_OBS_USERNAME, or --target-project): a Bearer <redacted> carries none",
                    )
                })?;
                default_branch_target_project(
                    user,
                    &format!("OBS_Maintained:{package}"),
                    "maintenance branch",
                )?
            }
        };
        // The resolved branch is the release's codestream branch,
        // verified to exist on the pool repo by the resolution —
        // and the fork carries every branch, so the branch exists
        // in the fork too.
        let fork = match self.fork_repo(
            &resolved.owner,
            &resolved.repo,
            &ForkRepoOptions::default(),
            dry_run,
        )? {
            Some(fork) => fork,
            None => {
                return Err(GeectlError::new(
                    ErrorKind::InternalError,
                    "fork_repo returned no fork in live mode",
                ));
            }
        };
        self.validate_fork_clone_url(&fork, scmsync_base.is_none())?;
        // The OBS package's scmsync is the full URL: the server
        // stores it verbatim and the sync backend clones it. The
        // base, when set, replaces the clone URL's base with the
        // one the OBS backend fetches from (see
        // `convert_scmsync_url`).
        let fork_scmsync =
            convert_scmsync_url(&fork.clone_url, scmsync_base.as_deref(), &resolved.branch)?;
        let created_target_project = self.ensure_branch_target_project(
            obs,
            &target_project,
            &format!("Maintenance branch project for package {package}"),
            &format!("Maintenance branch project for {package} ({release})"),
            "maintenance branch project",
            dry_run,
            std::time::Duration::from_secs(30),
        )?;
        match obs.create_package_with_options(
            &target_project,
            package,
            &format!("Maintenance branch for {package}"),
            &format!("Maintenance branch of {package} for {release}"),
            &CreatePackageOptions {
                scmsync: Some(fork_scmsync.clone()),
                force: false,
            },
            dry_run,
        ) {
            Ok(()) => {}
            Err(create_err) => {
                // The package creation failed after this branch
                // created the target project: delete the orphan it
                // leaves behind.
                if created_target_project {
                    return Err(Self::delete_created_target_project(
                        obs,
                        &target_project,
                        "maintenance branch project",
                        dry_run,
                        create_err,
                    ));
                }
                return Err(create_err);
            }
        }
        Ok(Some(GiteaMaintenanceBranchResult {
            owner: fork.owner.login,
            repo: fork.name,
            branch: resolved.branch,
            head: resolved.head,
            scmsync: fork_scmsync,
            target_project,
            target_package: package.to_string(),
        }))
    }

    /// List the obsolete Gitea forks and their OBS home test
    /// projects, and delete them: for every
    /// `home:<user>:branches:*` project, read its description
    /// marker and check the fork it names still exists on Gitea (a
    /// 404 means the fork is gone). A project whose fork is gone is
    /// cleaned up through [`ObsClient::delete_branch_home`] — the
    /// home package, then the test project when it holds no other
    /// package. Every other project is listed and left in place: a
    /// live fork, a project with no marker, an unparsable marker, a
    /// marker naming another target, a project fork, or a fork whose
    /// existence could not be checked. No background scanning: this
    /// runs only when the user or the agent asks for it, and orphans
    /// it cannot reach stay for OBS auto-clean.
    ///
    /// `user` is the OBS user whose branch projects are listed; when
    /// unset it comes from the OBS credentials. A Bearer <redacted>
    /// carries no username, so the caller passes one. In dry-run the
    /// deletes are planned, not performed, but the fork checks still
    /// run — the plan cannot name the obsolete forks without them.
    pub fn cleanup_forks(
        &self,
        obs: &ObsClient,
        user: Option<&str>,
        dry_run: &DryRun,
    ) -> Result<CleanupForksResult, GeectlError> {
        let user = match user {
            Some(user) => {
                if !valid_obs_name(user) {
                    return Err(GeectlError::new(
                        ErrorKind::InvalidInput,
                        format!("invalid OBS username: {user:?}"),
                    ));
                }
                user.to_string()
            }
            None => obs
                .credentials()
                .username()
                .ok_or_else(|| {
                    GeectlError::new(
                        ErrorKind::ConfigError,
                        "cleanup-forks needs an OBS username (GEECTL_OBS_USERNAME, or --user): a Bearer <redacted> carries none",
                    )
                })?
                .to_string(),
        };
        let prefix = format!("home:{user}:branches:");
        let mut projects = Vec::new();
        for project in obs.list_projects()? {
            if !project.starts_with(&prefix) {
                continue;
            }
            projects.push(self.cleanup_fork_entry(obs, &project, dry_run));
        }
        Ok(CleanupForksResult { user, projects })
    }

    /// One `cleanup-forks` entry: read the project's marker, check
    /// the fork it names, and delete only when the fork is gone.
    fn cleanup_fork_entry(
        &self,
        obs: &ObsClient,
        project: &str,
        dry_run: &DryRun,
    ) -> CleanupForkEntry {
        let (package, outcome) = match obs.project_meta(project) {
            Ok(meta) => match meta.description.as_deref().map(parse_branch_marker) {
                Some(Ok(Some(marker))) => {
                    let package = Some(marker.target_package.clone());
                    let outcome = if marker.target_project != project {
                        CleanupForkOutcome::Mismatch {
                            reason: format!(
                                "marker names target {}/{}",
                                marker.target_project, marker.target_package
                            ),
                        }
                    } else {
                        self.cleanup_fork_marker(obs, project, &marker, dry_run)
                    };
                    (package, outcome)
                }
                Some(Ok(None)) => (None, CleanupForkOutcome::Unmarked),
                Some(Err(reason)) => (None, CleanupForkOutcome::Unparsable { reason }),
                None => (None, CleanupForkOutcome::Unmarked),
            },
            Err(err) => (
                None,
                CleanupForkOutcome::MetaFailed {
                    reason: err.to_string(),
                },
            ),
        };
        CleanupForkEntry {
            project: project.to_string(),
            package,
            outcome,
        }
    }

    /// The fork check and delete for a project whose marker parsed
    /// and names this project: a live fork is kept, a gone fork is
    /// cleaned up, a project fork is reported (it has no single home
    /// package to delete). Every client is authenticated, so a 404
    /// counts as gone: the fork does not exist.
    fn cleanup_fork_marker(
        &self,
        obs: &ObsClient,
        project: &str,
        marker: &BranchMarker,
        dry_run: &DryRun,
    ) -> CleanupForkOutcome {
        // A 404 means "gone": every client is authenticated, so
        // the read sees private forks too.
        if marker.target_package == "_project" {
            return match self.repo_get(&marker.fork_owner, &marker.fork_repo) {
                Ok(_) => CleanupForkOutcome::ProjectFork {
                    fork: marker.fork(),
                    fork_obsolete: false,
                },
                Err(err) if err.kind() == ErrorKind::NotFound => CleanupForkOutcome::ProjectFork {
                    fork: marker.fork(),
                    fork_obsolete: true,
                },
                Err(err) => CleanupForkOutcome::ForkCheckFailed {
                    reason: err.to_string(),
                },
            };
        }
        match self.repo_get(&marker.fork_owner, &marker.fork_repo) {
            Ok(_) => CleanupForkOutcome::Live {
                fork: marker.fork(),
            },
            Err(err) if err.kind() == ErrorKind::NotFound => {
                let (package, project_step) =
                    obs.delete_branch_home(project, &marker.target_package, dry_run);
                CleanupForkOutcome::Deleted {
                    package,
                    project: project_step,
                }
            }
            Err(err) => CleanupForkOutcome::ForkCheckFailed {
                reason: err.to_string(),
            },
        }
    }

    /// Ensure the branch target project `target` exists, generating
    /// it with [`ObsClient::create_project`] when it does not:
    /// branching a git-backed package to a test project that does
    /// not exist yet generates the project as part of the branch
    /// operation, through the existing project-creation path the
    /// branch flows use — no git-special leaf, and the git/OBS
    /// distinction stays hidden from the user. The creation is
    /// reported on the debug channel. An existing project is left
    /// alone; any other read error fails loudly, never silently.
    ///
    /// The public existence read 404s for a project that exists but
    /// is hidden (access-disabled), so a 404 there is re-checked
    /// with an authenticated read before anything is created: only
    /// a 404 on both reads means the project is missing, and the
    /// hidden project is reused untouched instead of being wiped by
    /// a bare-meta PUT.
    ///
    /// Two concurrent branches to the same missing target race:
    /// both read 404 before either PUTs, so the second PUT
    /// overwrites the first's title/description and can wipe
    /// repositories the concurrent creation added. The race is
    /// accepted, not guarded — no conditional-create mechanism
    /// exists.
    ///
    /// Returns whether the project was created by this call: the
    /// caller deletes it again when the fork that follows fails,
    /// so a failed branch leaves no orphaned empty project behind.
    ///
    /// A just-created project is not usable at once: the server's
    /// API answers the creation before its backend has registered
    /// the project, so the fork POST that follows would hit the
    /// window and fail on a parent that is about to exist — and a
    /// POST is unretryable. The creation is therefore followed by
    /// a bounded poll of the public project-meta read until the
    /// project is visible, the same registration race
    /// [`ObsClient::create_package`] handles with
    /// `put_with_registration_retry`, before the caller forks into
    /// it. In dry-run nothing is created, so there is nothing to
    /// wait for. The budget bounds the registration wait; a wait
    /// that times out deletes the just-created project again,
    /// through the shared orphan cleanup, instead of orphaning it.
    /// The budget is a parameter so tests can pass a zero budget
    /// for the never-registers case instead of waiting out the
    /// 30 s the branch passes. `kind` names the project being
    /// ensured (`test project`, `maintenance branch project`) for
    /// the creation report and the orphan-delete error, so each
    /// caller names its own project.
    #[allow(clippy::too_many_arguments)]
    fn ensure_branch_target_project(
        &self,
        obs: &ObsClient,
        target: &str,
        title: &str,
        description: &str,
        kind: &str,
        dry_run: &DryRun,
        budget: std::time::Duration,
    ) -> Result<bool, GeectlError> {
        // One authenticated existence read decides: a 404
        // means the project is really missing for this caller.
        match obs.project_meta(target) {
            Ok(_) => Ok(false),
            Err(err) if err.kind() == ErrorKind::NotFound => {
                obs.create_project(target, title, description, dry_run)?;
                if dry_run.live()
                    && let Err(wait_err) = self.wait_for_branch_target_project(obs, target, budget)
                {
                    // The wait timed out after this call
                    // created the project: delete the
                    // orphan it leaves behind.
                    return Err(Self::delete_created_target_project(
                        obs, target, kind, dry_run, wait_err,
                    ));
                }
                self.debug.emit(&format!("created {kind} {target}"));
                Ok(true)
            }
            Err(err) => Err(err),
        }
    }

    /// Delete a just-created branch target project after a later step
    /// failed, and report a delete failure alongside the original error.
    /// Only a project this call created is deleted — a pre-existing
    /// target is left alone — and the delete is non-recursive, so a
    /// partially populated project, or a concurrent branch that added
    /// to it, leaves the project behind rather than deleting another
    /// branch's package. A delete failure is reported alongside the
    /// original error instead of silently swallowing the orphan, and
    /// the combined error keeps the original error's kind and status.
    /// One home for the fork-failure, package-creation-failure, and
    /// wait-timeout orphan cleanups.
    fn delete_created_target_project(
        obs: &ObsClient,
        target: &str,
        kind: &str,
        dry_run: &DryRun,
        err: GeectlError,
    ) -> GeectlError {
        if let Err(delete_err) =
            obs.delete_project(target, &DeleteProjectOptions::default(), dry_run)
        {
            return GeectlError::new(
                err.kind(),
                format!(
                    "{err} (and deleting the just-created {kind} {target} failed: {delete_err})"
                ),
            )
            .with_status_opt(err.status())
            .with_retry_after_signal(err.retry_after_signal());
        }
        err
    }

    /// Poll the authenticated project-meta read until project `target` is
    /// visible, bounded by `budget`: the server's API answers a
    /// creation before its backend registers the project, so a
    /// caller that forks into the project at once can fail on a
    /// parent that is about to exist. Only a not-found retries —
    /// a 410 maps to the same kind — and the retry sleeps 500 ms
    /// between attempts (floored by any named `Retry-After` wait;
    /// an unusable or past-cap header refuses the retry), so a
    /// project that never registers still
    /// fails loudly once the budget runs out instead of hanging.
    /// The budget is a parameter so tests can pass a zero budget
    /// for the never-registers case instead of waiting out the
    /// 30 s the branch passes. The budget governs retry admission,
    /// not cancellation of an in-flight read: a retry is admitted
    /// only when the full delay still fits inside the
    /// budget, and the deadline is re-checked on wake, so no read
    /// starts past the deadline. Either way the original
    /// not-found is returned. The decision is the shared
    /// [`crate::obs::client::admit_retry_delay`], read on the
    /// client's retry clock, so the wake path is deterministic in
    /// tests.
    fn wait_for_branch_target_project(
        &self,
        obs: &ObsClient,
        target: &str,
        budget: std::time::Duration,
    ) -> Result<(), GeectlError> {
        let deadline = obs.retry_clock.now() + budget;
        let delay = std::time::Duration::from_millis(500);
        let mut probe = 0;
        loop {
            match obs.project_meta(target) {
                Ok(_) => return Ok(()),
                Err(err) if err.kind() == ErrorKind::NotFound => {
                    // The shared cadence admission: an
                    // unusable `Retry-After` or a past-cap
                    // wait returns the error instead of
                    // re-issuing sooner than asked.
                    let Some(delay) = crate::http::cadence_retry_delay(
                        err.retry_after_signal(),
                        err.kind(),
                        delay,
                    ) else {
                        return Err(err);
                    };
                    // Retry admission is the shared
                    // [`crate::obs::client::admit_retry_delay`]
                    // decision: only sleep when the full delay still
                    // fits inside the budget, so the next read cannot
                    // start past the deadline, and re-check the
                    // deadline on wake, so a delayed wake cannot
                    // start one past it either. Either refusal
                    // returns the original not-found.
                    if !crate::obs::client::admit_retry_delay(
                        obs.retry_clock.as_ref(),
                        deadline,
                        delay,
                    ) {
                        return Err(err);
                    }
                    probe += 1;
                    self.debug.emit(&format!(
                        "retry: branch target project registration probe {probe}/{}: still not found",
                        ObsClient::format_budget(budget)
                    ));
                }
                Err(err) => return Err(err),
            }
        }
    }

    /// The buildable form of a source repository for the branch
    /// copy: the repository as the test project carries it, or
    /// `None` when it cannot build and is dropped — a path-less
    /// repository gains a path to the same-named repository of
    /// the source project, a path whose target does not resolve
    /// is dropped, and a repository left with no resolving
    /// rebuild source is dropped altogether. The full copy
    /// contract is on `copy_branch_repositories`.
    fn branch_repository_for_copy(
        &self,
        obs: &ObsClient,
        source_project: &str,
        source_repositories: &[Repository],
        repository: &Repository,
        target_project: &str,
        live_paths: &mut HashMap<(String, String), bool>,
    ) -> Result<Option<Repository>, GeectlError> {
        if repository.paths.is_empty() {
            let mut repaired = repository.clone();
            repaired.paths = vec![(source_project.to_string(), repository.name.clone())];
            self.debug.emit(&format!(
                "repaired path-less repository {} in test project {target_project}: added path {source_project}/{}",
                repository.name, repository.name
            ));
            return Ok(Some(repaired));
        }
        let mut live = Vec::new();
        for path in &repository.paths {
            if self.branch_path_target_resolves(
                obs,
                source_project,
                source_repositories,
                path,
                live_paths,
            )? {
                live.push(path.clone());
            } else {
                self.debug.emit(&format!(
                    "dropped unresolvable path {}/{} from repository {} in test project {target_project}",
                    path.0, path.1, repository.name
                ));
            }
        }
        if live.is_empty() {
            // No rebuild source resolves: the repository cannot
            // build. The caller reports the outcome — removed
            // from a reused target, or skipped from the copy
            // alone — because only it knows which applies.
            return Ok(None);
        }
        let mut repaired = repository.clone();
        repaired.paths = live;
        Ok(Some(repaired))
    }

    /// Whether the rebuild source `target` (project, repository)
    /// resolves: the project exists and carries a repository of
    /// that name. A target in the source project resolves against
    /// the source list already read, with no HTTP call; any other
    /// target is read on the authenticated project-meta route —
    /// the public read 404s for a project that exists but is
    /// hidden, and a 404 here means the project really is missing
    /// for this caller. Any other read failure fails loudly
    /// instead of guessing the target dead or alive.
    fn branch_path_target_resolves(
        &self,
        obs: &ObsClient,
        source_project: &str,
        source_repositories: &[Repository],
        target: &(String, String),
        cache: &mut HashMap<(String, String), bool>,
    ) -> Result<bool, GeectlError> {
        if let Some(resolves) = cache.get(target) {
            return Ok(*resolves);
        }
        let resolves = if target.0 == source_project {
            source_repositories
                .iter()
                .any(|repository| repository.name == target.1)
        } else {
            match obs.project_meta(&target.0) {
                Ok(meta) => meta
                    .repositories
                    .iter()
                    .any(|repository| repository.name == target.1),
                Err(err) if err.kind() == ErrorKind::NotFound => false,
                Err(err) => return Err(err),
            }
        };
        cache.insert(target.clone(), resolves);
        Ok(resolves)
    }

    /// Copy the source project's repositories into the branch's
    /// test project: the OBS server adds no repositories on
    /// `cmd=fork`, so the composite copies them itself — all of
    /// them, from the source project the branch forked from (the
    /// PR's target-branch codestream): name, architectures,
    /// rebuild sources, rebuild/block/linkedbuild flags,
    /// downloads, release targets, host system. The copy is
    /// buildable, not verbatim: a repository with no rebuild
    /// source gains a path to the same-named repository of the
    /// source project — a path-less copy builds against nothing
    /// in the test project (it carries only the forked package),
    /// so it never builds, and `add_repository` refuses a
    /// path-less repository outright. That repair also covers a
    /// download-only repository, which has no `<path>` either.
    /// A path that does not resolve — its project is missing or
    /// invisible to this caller, or carries no repository of
    /// that name — is dropped from the copy, and a repository
    /// left with no resolving rebuild source is dropped too: a
    /// repository that cannot build is not copied, and a reused
    /// target that still carries it has it removed. A repository
    /// already in the target is skipped when it matches the
    /// copy's end state, not an error — a reused target project
    /// (or a retried branch) already carries it, and the copy's
    /// end state is the same. A repository already there but
    /// differing from that end state (an older arch set, paths,
    /// or block mode) is replaced — remove, then add. A source
    /// project with no repositories copies nothing and does not
    /// fail. Any other failure fails the branch loudly: a test
    /// project without its repositories never builds, so a
    /// silent skip would leave a branch that looks done and
    /// builds nothing. Each copied, replaced, repaired,
    /// dropped, or skipped dead repository is reported on the
    /// debug channel, and each repository actually removed
    /// from the target — a dead one, or a differing one being
    /// replaced — is also reported as a user-visible notice,
    /// not only on the debug channel.
    ///
    /// The copy decides first, then mutates: every
    /// repository's end state is computed before any target
    /// mutation, so a path resolution never observes the
    /// temporary removal a replacement performs — a later
    /// repository whose rebuild source points at a repository
    /// being replaced still resolves against the target as it
    /// stands before the copy. The target list the apply step
    /// compares against is read lazily, once, only when a skip
    /// is actually in question.
    ///
    /// Reconciliation is source-driven only: a repository the
    /// target carries but the source does not is left alone —
    /// the copy never removes a target-only repository, so one
    /// still builds in the test project after the branch.
    ///
    /// Returns the repositories the test project now carries for
    /// the branch: the copied repositories, whether this call
    /// copied them or they were already there. An empty return
    /// means the source project carries no repositories, or none
    /// of them can build, so the branch has no first build to
    /// wait for.
    fn copy_branch_repositories(
        &self,
        obs: &ObsClient,
        source_project: &str,
        target_project: &str,
        dry_run: &DryRun,
    ) -> Result<Vec<String>, GeectlError> {
        let repositories = obs.list_repositories(source_project)?;
        let mut live_paths = HashMap::new();
        // Decide first: every repository's end state is computed
        // before any target mutation, so no path resolution can
        // observe the temporary removal a replacement performs.
        let mut decisions = Vec::new();
        for repository in &repositories {
            let decision = self.branch_repository_for_copy(
                obs,
                source_project,
                &repositories,
                repository,
                target_project,
                &mut live_paths,
            )?;
            decisions.push((repository.name.clone(), decision));
        }
        let mut names = Vec::new();
        let mut target_repositories = None;
        for (name, decision) in &decisions {
            let Some(repository) = decision else {
                // The repository cannot build: nothing to copy.
                // A reused target may still carry it from an
                // earlier copy — remove it there, so the test
                // project ends at the copy's end state. Otherwise
                // the drop is from the copy alone, and the debug
                // line says skipped, not dropped.
                if target_repositories.is_none() {
                    target_repositories = Some(obs.project_meta(target_project)?.repositories);
                }
                if target_repositories
                    .as_ref()
                    .is_some_and(|existing| existing.iter().any(|existing| existing.name == *name))
                {
                    if obs.remove_repository(target_project, name, dry_run)? {
                        eprintln!(
                            "notice: removed dead repository {name} from test project {target_project}: none of its rebuild sources resolve"
                        );
                    }
                    self.debug.emit(&format!(
                        "dropped dead repository {name} from test project {target_project}: none of its rebuild sources resolve"
                    ));
                } else {
                    self.debug.emit(&format!(
                        "skipped dead repository {name} for test project {target_project}: none of its rebuild sources resolve"
                    ));
                }
                continue;
            };
            match obs.add_repository(target_project, repository, false, dry_run) {
                Ok(_) => {
                    self.debug.emit(&format!(
                        "copied repository {} into test project {target_project}",
                        repository.name
                    ));
                }
                Err(err) if err.kind() == ErrorKind::AlreadyExists => {
                    // Already there — but only the desired end state
                    // when it matches the copy: a reused target
                    // may carry an older arch set, paths, or block
                    // mode, and skipping it would leave the copy
                    // short of buildable. A differing repository is
                    // replaced (remove, then add); an identical one
                    // is skipped. The target list is read lazily,
                    // once, only when a skip is actually in question.
                    if target_repositories.is_none() {
                        // The authenticated meta: the document the
                        // add above edits, so the comparison is
                        // against the repositories the copy actually
                        // sees — not the public list, which may lag
                        // it.
                        target_repositories = Some(obs.project_meta(target_project)?.repositories);
                    }
                    let existing = target_repositories.as_ref().and_then(|existing| {
                        existing
                            .iter()
                            .find(|existing| existing.name == repository.name)
                    });
                    match existing {
                        // Already there as copied: the desired end
                        // state, skipped silently as before.
                        Some(existing) if existing == repository => {}
                        _ => {
                            if obs.remove_repository(target_project, &repository.name, dry_run)? {
                                eprintln!(
                                    "notice: removed differing repository {} from test project {target_project} to replace it with the source definition",
                                    repository.name
                                );
                            }
                            obs.add_repository(target_project, repository, false, dry_run)?;
                            self.debug.emit(&format!(
                                "replaced differing repository {} in test project {target_project}",
                                repository.name
                            ));
                        }
                    }
                }
                Err(err) => return Err(err),
            }
            names.push(repository.name.clone());
        }
        Ok(names)
    }

    /// Wait for the first build of the branched package in its test
    /// project and report it: the build-results matrix, filtered to
    /// the forked package, once it settles — no cell dirty, no cell
    /// or package in a waiting state — or the latest matrix once the
    /// deadline passes. The package filter makes the wait cover the
    /// whole chain: the package appears in the matrix only once the
    /// scmsync sync has landed it and the scheduler has picked it
    /// up, so a never-synced package keeps the wait polling instead
    /// of settling on an empty matrix. A `baseline_state` requires
    /// the matrix state to have moved past the pre-fork read, so a
    /// reused project's previous settled build is not reported as
    /// the new branch's first build; `expected_repositories`
    /// requires a status for the package in every copied
    /// repository, so the wait does not settle before the last
    /// copied repository has scheduled its build. A deadline of
    /// zero skips the wait. The branch stands on a timeout — a slow
    /// build is not a branch failure — so the timeout reads the
    /// current state once more and reports it as still running. A
    /// wait read failing for any other reason is reported as an
    /// unreadable build state alongside the successful branch: the
    /// fork and the copies already landed, so a read the build
    /// itself never produced must not fail the branch.
    fn wait_for_first_build(
        &self,
        obs: &ObsClient,
        target_project: &str,
        target_package: &str,
        deadline: std::time::Duration,
        baseline_state: Option<&str>,
        expected_repositories: &[String],
    ) -> Result<FirstBuild, GeectlError> {
        if deadline.is_zero() {
            return Ok(FirstBuild::NotWaited);
        }
        let query = ResultsQuery {
            package: Some(target_package.to_string()),
            ..ResultsQuery::default()
        };
        match obs.wait_for_results(
            target_project,
            &query,
            deadline,
            baseline_state,
            expected_repositories,
        ) {
            Ok(results) => Ok(FirstBuild::Settled(results)),
            Err(err) if err.kind() == ErrorKind::Timeout => {
                // The branch stands: read the current state once
                // more and report it as still running instead of
                // failing the branch on the timeout. That re-read
                // failing is an unreadable state, not a branch
                // failure — the fork and the copies already landed.
                match obs.results(target_project, &query) {
                    Ok(results) => Ok(FirstBuild::StillRunning(results)),
                    Err(read_err) => Ok(FirstBuild::Unreadable(read_err.to_string())),
                }
            }
            // Any other read failure is an unreadable build state,
            // not a branch failure: the fork and the repository
            // copies already landed, so the branch stands and the
            // failure is reported alongside it.
            Err(err) => Ok(FirstBuild::Unreadable(err.to_string())),
        }
    }
}

/// Validate a Gitea API base URL. It must be a bare `https://` URL
/// (scheme plus authority, no path, query, fragment, or userinfo)
/// with a host (the production instance), or a bare `http://` URL
/// on a loopback host (a test instance only). Anything else is
/// refused at construction, not at the first request. A trailing
/// slash is stripped, not a path.
/// Validate a Gitea base URL: scheme plus authority only, no path,
/// query, fragment, or userinfo. `with_base` runs this before any
/// client exists; callers that resolve credentials first call it
/// first, so a misconfigured base reports itself instead of a
/// misleading token error.
pub fn validate_gitea_base(base: &str) -> Result<(), GeectlError> {
    // A base is scheme plus authority only: anything after the
    // authority would be string-concatenated into every Gitea URL
    // (see `build_url`), so a base such as
    // `https://src.opensuse.org/evil` would rewrite them all.
    let base = base.trim_end_matches('/');
    if let Some(authority) = base.strip_prefix("https://") {
        if !is_bare_authority(authority) {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "Gitea base URL must be a bare https:// URL (scheme + host, no path, query, fragment, or userinfo)",
            ));
        }
        // Reuse the production builder's validation (https + host).
        UrlBuilder::new(base).map(|_| ())
    } else if let Some(authority) = base.strip_prefix("http://") {
        if !is_bare_authority(authority) {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "Gitea base URL must be a bare http:// URL (scheme + host, no path, query, fragment, or userinfo)",
            ));
        }
        if is_loopback_url(base) {
            Ok(())
        } else {
            Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "an http:// Gitea base must be a loopback URL (a test instance only)",
            ))
        }
    } else {
        Err(GeectlError::new(
            ErrorKind::InvalidInput,
            "Gitea base URL must start with https:// (or http:// for a loopback test instance)",
        ))
    }
}

/// Validate a scmsync base URL: scheme plus authority only, no path,
/// query, fragment, or userinfo. Unlike the Gitea client base, an
/// `http://` scmsync base need not be loopback: the base names where
/// the OBS backend fetches the repo from, and in a test topology
/// that is the Gitea container's name on the shared compose network
/// (`http://geectl-gitea-live:3000`), which the backend resolves
/// while the host reaches the same instance on loopback. The base
/// carries no credentials — it is only written into the package
/// meta for the backend to fetch — so no loopback restriction
/// applies. Returns the base with trailing slashes stripped.
pub fn validate_scmsync_base(base: &str) -> Result<String, GeectlError> {
    validate_bare_base(base, "scmsync base URL")
}

/// Build and validate the scmsync URL from a clone URL, an
/// optional base, and a branch: the clone URL plus `#branch` by
/// default, or the base plus `owner/repo#branch` when a base
/// names one. The push still goes to the clone URL; only the
/// wire differs, so a backend that reaches Gitea by another name
/// than the clone URL carries (a test instance: the backend
/// container fetches the Gitea container by name, while the clone
/// URL names loopback) syncs the pushed head. Pure, so it is
/// unit-testable. The branch is validated here, in the one
/// builder: a `#` in it would truncate the fragment the server
/// stores verbatim.
pub(crate) fn convert_scmsync_url(
    clone_url: &str,
    scmsync_base: Option<&str>,
    branch: &str,
) -> Result<String, GeectlError> {
    validate_git_branch_name(branch)?;
    // The userinfo refusal lives ahead of the match, not in one
    // arm: the Some arm rebuilds the wire from the parsed
    // owner/repo, but the push wires the clone URL verbatim into
    // `git remote add origin` either way, so a credential in the
    // clone URL would reach git config with --scmsync-base set.
    // The parse strips userinfo for comparison only. The check
    // is the shared one (`url_text_has_userinfo`): a userinfo URL
    // with no path slash is refused here, and so is a single-slash
    // scheme or an empty authority — a `://` in the query is not
    // the scheme delimiter, so a query-supplied delimiter cannot
    // hide the original userinfo, and a scheme with no `://` at
    // all is not missed by splitting on one (plusky CR on #1255).
    // None of them is left to the parse's shape error.
    if crate::url::url_text_has_userinfo(clone_url) {
        return Err(GeectlError::new(
            ErrorKind::ServerError,
            format!(
                "unexpected Gitea clone URL {}: a userinfo part must not reach the scmsync URL",
                crate::url::sanitize_url_for_error(clone_url)
            ),
        ));
    }
    match scmsync_base {
        Some(base) => {
            let base = validate_scmsync_base(base)?;
            let parsed = parse_scmsync_url(clone_url)?;
            let url = format!("{base}/{}/{}#{branch}", parsed.owner, parsed.repo);
            parse_scmsync_url(&url)?;
            Ok(url)
        }
        None => {
            // The established scmsync form names the repo without
            // the clone URL's `.git` suffix: the strip lives here,
            // in the one builder, so every flow stores the same
            // form instead of each call site stripping (or not).
            let clone_url = clone_url.strip_suffix(".git").unwrap_or(clone_url);
            let url = format!("{clone_url}#{branch}");
            parse_scmsync_url(&url)?;
            Ok(url)
        }
    }
}

/// The computed default branch target project for a user: `home:{user}:branches:{middle}` — one behaviour for both leaves, refusing a computed default that is not a valid OBS name, naming the override.
fn default_branch_target_project(
    user: &str,
    middle: &str,
    what: &str,
) -> Result<String, GeectlError> {
    let target = format!("home:{user}:branches:{middle}");
    if !valid_obs_name(&target) {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!("cannot name the default {what} project {target:?}: pass --target-project"),
        ));
    }
    Ok(target)
}

/// A Gitea owner, repo, organization, or fork name: non-empty,
/// ASCII alphanumerics plus `-_.`, never `.` or `..`. The server
/// validates the rest; this refuses only what is never a name.
/// The scmsync read path has its own owner rule
/// (`valid_scmsync_owner_name`) — an OBS project name carries `:`
/// — so this refuses a colon everywhere else.
fn valid_gitea_name(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

pub(crate) fn validate_gitea_name(name: &str, label: &str) -> Result<(), GeectlError> {
    if !valid_gitea_name(name) {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!("invalid Gitea {label} name: {name:?}"),
        ));
    }
    Ok(())
}

/// A Gitea owner name on the scmsync path: like `valid_gitea_name`,
/// plus `:` — an OBS project name (`devel:foo`) is the Gitea
/// organization of a project-scmsync repo on src.opensuse.org, so
/// the colon is a name here. It is legitimate only in the owner
/// position on the scmsync read path (`repo_get`, `branch_get`,
/// `maintainership`, `raw_file`, `repo_tree`, and the owner segment
/// of `parse_scmsync_url`); Gitea usernames, repo names, and every
/// other call site keep the strict rule, and the server validates
/// the rest.
fn valid_scmsync_owner_name(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':'))
}

fn validate_scmsync_owner_name(name: &str) -> Result<(), GeectlError> {
    if !valid_scmsync_owner_name(name) {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!("invalid Gitea owner name: {name:?}"),
        ));
    }
    Ok(())
}

/// Split an `owner/repo` coordinate into its parts, validating
/// both names. Anything else is an invalid input naming the
/// coordinate.
pub fn parse_gitea_repo(value: &str) -> Result<(String, String), GeectlError> {
    let (owner, repo) = value.split_once('/').ok_or_else(|| {
        GeectlError::new(
            ErrorKind::InvalidInput,
            format!("invalid Gitea repository: {value:?} (expected owner/repo)"),
        )
    })?;
    validate_gitea_name(owner, "owner")?;
    validate_gitea_name(repo, "repo")?;
    Ok((owner.to_string(), repo.to_string()))
}

/// A Gitea pull-request number: positive, like an OBS request id.
fn validate_pr_number(number: u64) -> Result<(), GeectlError> {
    if number == 0 {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            "invalid Gitea pull-request number: 0",
        ));
    }
    Ok(())
}

/// A Gitea team id: a positive integer. Zero and negatives name
/// no team.
fn validate_team_id(id: i64) -> Result<(), GeectlError> {
    if id <= 0 {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!("invalid Gitea team id: {id}"),
        ));
    }
    Ok(())
}

/// The longest Gitea team description, in characters: the
/// create refuses anything longer. The convert pre-check
/// validates the derived description against the same bound.
pub(crate) const GITEA_TEAM_DESCRIPTION_MAX_LEN: usize = 255;

/// A Gitea team name: the server's rule is alphanumerics plus
/// `-_.`, at most 255 characters — spaces are refused with 422,
/// and a longer name too. The server is the authority on the
/// rest.
pub(crate) fn validate_gitea_team_name(name: &str) -> Result<(), GeectlError> {
    let valid = !name.is_empty()
        && name.chars().count() <= 255
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
    if !valid {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!("invalid Gitea team name: {name:?}"),
        ));
    }
    Ok(())
}

/// A raw-file path: slash-separated parts, none empty, no `.`
/// or `..` part, no leading or trailing slash. The path travels
/// as segments, so a part that escapes the repo (`..`) or an
/// empty part must fail here, before any call.
fn validate_raw_file_path(path: &str) -> Result<(), GeectlError> {
    let valid = !path.is_empty()
        && !path.starts_with('/')
        && !path.ends_with('/')
        && !path.contains("//")
        && path.split('/').all(|part| part != "." && part != "..");
    if !valid {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!("invalid Gitea raw-file path: {path:?}"),
        ));
    }
    Ok(())
}

/// Parse a Gitea repository out of a response body. A body that is
/// not a repository is a server error naming the repo, never a
/// silent empty value — the caller asked for this repo. A body
/// that names another repo is a server error too: the callers
/// (fork verification, the delete pre-read) treat the read as the
/// requested repo, so a response for `other/name` must fail here
/// instead of being deleted or verified as `owner/repo`. Gitea
/// logins are case-insensitive, so the comparison canonicalizes
/// case on both sides.
fn parse_repository(body: &str, owner: &str, repo: &str) -> Result<GiteaRepository, GeectlError> {
    let parsed = parse_repository_body(body, &format!("for {owner}/{repo}"))?;
    let expected = format!("{owner}/{repo}");
    if !parsed.full_name.eq_ignore_ascii_case(&expected) {
        return Err(GeectlError::new(
            ErrorKind::ServerError,
            format!(
                "unexpected Gitea repository response for {owner}/{repo}: the server answered for {}",
                parsed.full_name
            ),
        ));
    }
    Ok(parsed)
}

/// Deserialize a Gitea repository out of a response body, naming
/// `context` in the error when the body is not a repository. The
/// identity check lives in `parse_repository` (for reads of a known
/// repo) or in the caller (for creates, where the owner is the
/// token owner and unknown here); this only proves the body is a
/// repository at all.
fn parse_repository_body(body: &str, context: &str) -> Result<GiteaRepository, GeectlError> {
    serde_json::from_str(body).map_err(|err| {
        GeectlError::new(
            ErrorKind::ServerError,
            format!("unexpected Gitea repository response {context}: {err}"),
        )
    })
}

/// Parse a Gitea pull request out of a response body. A body that
/// is not a pull request is a server error naming the PR, never a
/// silent empty value — the caller asked for this PR. A body that
/// names another PR number is a server error too: numbers are
/// unique per repo, so the comparison is exact.
fn parse_pull_request(
    body: &str,
    owner: &str,
    repo: &str,
    number: u64,
) -> Result<GiteaPullRequest, GeectlError> {
    let parsed: GiteaPullRequest = serde_json::from_str(body).map_err(|err| {
        GeectlError::new(
            ErrorKind::ServerError,
            format!("unexpected Gitea pull-request response for {owner}/{repo}#{number}: {err}"),
        )
    })?;
    if parsed.number != number {
        return Err(GeectlError::new(
            ErrorKind::ServerError,
            format!(
                "unexpected Gitea pull-request response for {owner}/{repo}#{number}: the server answered for pull request {}",
                parsed.number
            ),
        ));
    }
    // The head and base revisions are consumed as commit SHAs, by
    // the tree reads and by the unified shape endpoints, so a
    // server answering an abbreviated or non-hex revision is
    // malformed data, never a caller error: the tree reads refuse
    // such a value as InvalidInput, which would blame the caller
    // for a revision the server supplied. An empty revision is
    // not malformed: an empty endpoint SHA is an unavailable
    // revision — a saved PR head can outlive its branch — so
    // the empty value is unavailable, and only a nonempty
    // revision must be a full SHA.
    for (label, revision) in [("head", &parsed.head.sha), ("base", &parsed.base.sha)] {
        if !revision.is_empty() && !looks_like_full_commit_sha(revision) {
            return Err(GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "unexpected Gitea pull-request response for {owner}/{repo}#{number}: the {label} revision {revision:?} is not a full commit SHA (expected a 40- or 64-hex-digit commit SHA)"
                ),
            ));
        }
    }
    Ok(parsed)
}

/// Parse a collaborator permission out of a response body. A body
/// that is not a permission is a server error naming the user and
/// the repo, never a silent empty value — the caller asked for
/// this user's permission. A body that names another user is a
/// server error too: the callers (the add verification, the
/// remove pre-read) treat the read as the requested user, so a
/// response for another user must fail here instead of being
/// verified or deleted as the requested one. Gitea logins are
/// case-insensitive, so the comparison canonicalizes case on
/// both sides.
fn parse_collaborator_permission(
    body: &str,
    owner: &str,
    repo: &str,
    user: &str,
) -> Result<GiteaCollaboratorPermission, GeectlError> {
    let parsed: GiteaCollaboratorPermission =
        serde_json::from_str(body).map_err(|err| {
            GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "unexpected Gitea collaborator permission response for {user} on {owner}/{repo}: {err}"
                ),
            )
        })?;
    if !parsed.user.login.eq_ignore_ascii_case(user) {
        return Err(GeectlError::new(
            ErrorKind::ServerError,
            format!(
                "unexpected Gitea collaborator permission response for {user} on {owner}/{repo}: the server answered for {}",
                parsed.user.login
            ),
        ));
    }
    Ok(parsed)
}

/// Parse a Gitea team out of a response body. A body that is not
/// a team is a server error naming the team id, never a silent
/// empty value — the caller asked for this team. A body that
/// names another id is a server error too: the callers (the
/// create verification, the delete pre-read) treat the read as
/// the requested team, so a response for another team must fail
/// here instead of being verified or deleted as the requested one.
fn parse_team(body: &str, id: i64) -> Result<GiteaTeam, GeectlError> {
    let parsed = parse_team_body(body, &format!("for team {id}"))?;
    if parsed.id != id {
        return Err(GeectlError::new(
            ErrorKind::ServerError,
            format!(
                "unexpected Gitea team response for team {id}: the server answered for team {}",
                parsed.id
            ),
        ));
    }
    Ok(parsed)
}

/// Parse a team body without an id check: the create response
/// names an id the caller does not know yet, so the id is
/// verified by the caller against the created name instead.
fn parse_team_body(body: &str, context: &str) -> Result<GiteaTeam, GeectlError> {
    serde_json::from_str(body).map_err(|err| {
        GeectlError::new(
            ErrorKind::ServerError,
            format!("unexpected Gitea team response {context}: {err}"),
        )
    })
}

/// Parse a team member out of a response body. A body that is not
/// a user is a server error naming the team and the user, never a
/// silent empty value. A body that names another user is a server
/// error too, for the same reason as
/// `parse_collaborator_permission`: the callers treat the read as
/// the requested user.
fn parse_team_member(body: &str, id: i64, user: &str) -> Result<GiteaOwner, GeectlError> {
    let parsed: GiteaOwner = serde_json::from_str(body).map_err(|err| {
        GeectlError::new(
            ErrorKind::ServerError,
            format!("unexpected Gitea team member response for {user} in team {id}: {err}"),
        )
    })?;
    if !parsed.login.eq_ignore_ascii_case(user) {
        return Err(GeectlError::new(
            ErrorKind::ServerError,
            format!(
                "unexpected Gitea team member response for {user} in team {id}: the server answered for {}",
                parsed.login
            ),
        ));
    }
    Ok(parsed)
}

/// Parse a Gitea branch out of a response body. A body that is not
/// a branch is a server error naming the branch, never a silent
/// empty value — the caller asked for this branch. A body that
/// names another branch is a server error too: branch names are
/// case-sensitive, so the comparison is exact.
fn parse_branch(
    body: &str,
    owner: &str,
    repo: &str,
    branch: &str,
) -> Result<GiteaBranch, GeectlError> {
    let parsed: GiteaBranch = serde_json::from_str(body).map_err(|err| {
        GeectlError::new(
            ErrorKind::ServerError,
            format!("unexpected Gitea branch response for {owner}/{repo}@{branch}: {err}"),
        )
    })?;
    if parsed.name != branch {
        return Err(GeectlError::new(
            ErrorKind::ServerError,
            format!(
                "unexpected Gitea branch response for {owner}/{repo}@{branch}: the server answered for {}",
                parsed.name
            ),
        ));
    }
    Ok(parsed)
}

/// Parse a git-trees response into its typed form. The tree SHA
/// the server answers with is a checksum, not free text: a value
/// that is not exactly 40 or 64 hex digits is a malformed
/// response, never a tree. The same holds for every entry SHA:
/// a blob or subtree SHA that is not a full hex SHA is a
/// malformed response, never a listing entry.
/// Parse a blob response: the SHA must match the one asked
/// for, the encoding must be `base64`, and the content must
/// decode. A response for another blob, or in another encoding,
/// is a server error — the caller asked for this blob's bytes.
/// When the server supplies a size, the decoded bytes must
/// match it: a blob above the server's cap answers with omitted
/// content and a nonzero size, which must never read as an
/// empty file.
fn parse_blob(body: &str, owner: &str, repo: &str, sha: &str) -> Result<Vec<u8>, GeectlError> {
    let parsed: GiteaBlob = serde_json::from_str(body).map_err(|err| {
        GeectlError::new(
            ErrorKind::ServerError,
            format!("unexpected Gitea blob response for {owner}/{repo}@{sha}: {err}"),
        )
    })?;
    if parsed.sha != sha {
        return Err(GeectlError::new(
            ErrorKind::ServerError,
            format!(
                "unexpected Gitea blob response for {owner}/{repo}@{sha}: the response names blob {}",
                flatten_one_line(&parsed.sha)
            ),
        ));
    }
    if parsed.encoding != "base64" {
        return Err(GeectlError::new(
            ErrorKind::ServerError,
            format!(
                "unexpected Gitea blob response for {owner}/{repo}@{sha}: encoding is {:?}, expected \"base64\"",
                parsed.encoding
            ),
        ));
    }
    use base64::Engine as _;
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(&parsed.content)
        .map_err(|err| {
            GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "unexpected Gitea blob response for {owner}/{repo}@{sha}: content is not base64: {err}"
                ),
            )
        })?;
    // Gitea omits the content of a blob above its cap while
    // reporting a nonzero size: without the check the read
    // becomes an empty file. When the server supplies a size,
    // the decoded bytes must match it.
    if let Some(size) = parsed.size
        && decoded.len() as u64 != size
    {
        return Err(GeectlError::new(
            ErrorKind::ServerError,
            format!(
                "unexpected Gitea blob response for {owner}/{repo}@{sha}: content decodes to {} bytes, the server reports {size} bytes",
                decoded.len()
            ),
        ));
    }
    Ok(decoded)
}

fn parse_tree(
    body: &str,
    owner: &str,
    repo: &str,
    sha: &str,
) -> Result<GiteaTreePage, GeectlError> {
    let parsed: GiteaTreePage = serde_json::from_str(body).map_err(|err| {
        GeectlError::new(
            ErrorKind::ServerError,
            format!("unexpected Gitea tree response for {owner}/{repo}@{sha}: {err}"),
        )
    })?;
    if !looks_like_full_commit_sha(&parsed.sha) {
        return Err(GeectlError::new(
            ErrorKind::ServerError,
            format!(
                "unexpected Gitea tree response for {owner}/{repo}@{sha}: the tree SHA is not a 40- or 64-hex-digit SHA"
            ),
        ));
    }
    // An entry SHA is a checksum from the server, like the tree
    // SHA: a malformed one is a server response error, never a
    // public-argument error — the listing hands the SHA to the
    // blob and subtree reads, whose client-side validation would
    // otherwise report the server's bad value as the caller's
    // InvalidInput.
    for entry in &parsed.entries {
        if !looks_like_full_commit_sha(&entry.sha) {
            return Err(GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "unexpected Gitea tree response for {owner}/{repo}@{sha}: entry {:?} has a malformed SHA: {}",
                    entry.path,
                    flatten_one_line(&entry.sha)
                ),
            ));
        }
    }
    Ok(parsed)
}

/// The `trackingbranch` query value of a scmsync URL, if any
/// (`.../repo?trackingbranch=main#<sha>`), percent-decoded. The
/// query names the branch a SHA fragment tracks; it is read
/// without requiring the URL to parse as owner/repo, so a
/// single-segment test URL still yields its branch.
pub(crate) fn scmsync_tracking_branch(url: &str) -> Option<String> {
    let before_fragment = url.split_once('#').map(|(before, _)| before).unwrap_or(url);
    let query = before_fragment.split_once('?')?.1;
    query.split('&').find_map(|pair| {
        let (key, value) = pair.split_once('=')?;
        // An empty value names no branch, like the parse: a
        // `trackingbranch=` query must not hand `git clone
        // --branch ""` an empty branch.
        (key == "trackingbranch" && !value.is_empty()).then(|| percent_decode(value))
    })
}

/// The `subdir` query value of a scmsync URL, if any
/// (`.../repo?subdir=000release-packages#<branch>`),
/// percent-decoded and normalized: empty and `.` components drop
/// out, so `foo/`, `./foo`, and `foo` name the same path, and a
/// value with nothing left names the repo root (`None`). The query
/// names the package inside a project-synced repo; it is read
/// without requiring the URL to parse as owner/repo, so a
/// single-segment test URL still yields its subdir.
pub(crate) fn scmsync_subdir(url: &str) -> Option<String> {
    let before_fragment = url.split_once('#').map(|(before, _)| before).unwrap_or(url);
    let query = before_fragment.split_once('?')?.1;
    let raw = query.split('&').find_map(|pair| {
        let (key, value) = pair.split_once('=')?;
        // An empty value names no subdir, like the parse: a
        // `subdir=` query must not root the view at an empty
        // directory.
        (key == "subdir" && !value.is_empty()).then(|| percent_decode(value))
    })?;
    let normalized: Vec<&str> = raw
        .split('/')
        .filter(|component| !component.is_empty() && *component != ".")
        .collect();
    (!normalized.is_empty()).then(|| normalized.join("/"))
}

/// True when `value` is a git commit SHA or an abbreviation of one
/// (7 to 64 hex digits): a scmsync fragment shaped like this pins
/// a commit instead of naming a branch — the `trackingbranch`
/// query names the branch it tracks. Seven is git's default short
/// abbreviation, so a 7-digit fragment is a pin, not a branch;
/// longer values are abbreviations of a 40-hex SHA-1 or a 64-hex
/// SHA-256 SHA. A branch literally named 7 or more hex digits
/// would read as a pin; no such branch exists in practice, and the
/// server's own fixtures pin SHAs. Callers that need a full SHA —
/// the tree and commit reads, and SHA values the server answers
/// with — use [`looks_like_full_commit_sha`] instead.
pub(crate) fn looks_like_commit_sha(value: &str) -> bool {
    (7..=64).contains(&value.len()) && value.chars().all(|c| c.is_ascii_hexdigit())
}

/// True when `value` is a full git commit SHA (40 hex for SHA-1,
/// 64 hex for SHA-256): the gate for values that must name a
/// commit exactly — the SHA argument of the tree and commit reads,
/// and SHA values the server answers with. Only a full SHA proves
/// the value is a commit: an abbreviation could be a branch name,
/// and a server answering an abbreviated SHA is malformed data,
/// never a tree or a base commit.
pub(crate) fn looks_like_full_commit_sha(value: &str) -> bool {
    (value.len() == 40 || value.len() == 64) && value.chars().all(|c| c.is_ascii_hexdigit())
}

/// True when `value` is a full 40-hex SHA-1: the gate for a SHA
/// that must round-trip through `--rev` — the `--rev` parse
/// accepts a 40-hex SHA only, so a 64-hex SHA-256 pin cannot be
/// passed back as `--rev` and the checkout remedy must not
/// suggest it.
pub(crate) fn looks_like_full_sha1(value: &str) -> bool {
    value.len() == 40 && value.chars().all(|c| c.is_ascii_hexdigit())
}

/// Parse a scmsync URL (`url#branch`, `trackingbranch` query
/// honoured) into its parts, mirroring the server's
/// `generate_scmsyncinfo`: the repo is scheme + host + path with a
/// trailing `.git` stripped and a `git+` scheme prefix stripped;
/// the branch is the `#fragment`; the `trackingbranch` query value
/// is honoured as the branch only when no fragment names one.
pub fn parse_scmsync_url(scmsync: &str) -> Result<ScmsyncUrl, GeectlError> {
    let invalid = |reason: &str| {
        GeectlError::new(
            ErrorKind::InvalidInput,
            format!(
                "invalid scmsync URL {}: {reason}",
                crate::url::sanitize_url_for_error(scmsync)
            ),
        )
    };
    let (before_fragment, fragment) = match scmsync.split_once('#') {
        Some((before, fragment)) => (before, Some(fragment)),
        None => (scmsync, None),
    };
    let (repo_url, query) = match before_fragment.split_once('?') {
        Some((before, query)) => (before, Some(query)),
        None => (before_fragment, None),
    };
    // The repo URL normalises the way the scmsync search does —
    // `git+` scheme prefix, userinfo, default ports, a trailing
    // `.git` — so the parse and the search agree on what names a
    // repo. The normaliser's error names the repo part; the
    // scmsync value is named by the caller's error below.
    let repo_url = normalize_repo_url(repo_url)?;
    let (_, rest) = repo_url
        .split_once("://")
        .ok_or_else(|| invalid("no scheme"))?;
    let (authority, path) = rest
        .split_once('/')
        .ok_or_else(|| invalid("no host/path"))?;
    let mut segments = path.split('/').filter(|segment| !segment.is_empty());
    let owner = segments.next().ok_or_else(|| invalid("no owner"))?;
    let repo = segments.next().ok_or_else(|| invalid("no repo"))?;
    if segments.next().is_some() {
        return Err(invalid("the path must name one owner and one repository"));
    }
    if !valid_scmsync_owner_name(owner) {
        return Err(invalid("invalid owner name"));
    }
    if !valid_gitea_name(repo) {
        return Err(invalid("invalid repo name"));
    }
    let tracking_branch = query.and_then(|query| {
        query.split('&').find_map(|pair| {
            let (key, value) = pair.split_once('=')?;
            if key == "trackingbranch" && !value.is_empty() {
                Some(percent_decode(value))
            } else {
                None
            }
        })
    });
    // The fragment names the branch, like trackingbranch — and
    // like it, it is percent-decoded: `#feature%2Fx` is the branch
    // `feature/x`, not the literal `%2F`.
    let branch = fragment
        .filter(|fragment| !fragment.is_empty())
        .map(percent_decode)
        .or(tracking_branch.clone());
    Ok(ScmsyncUrl {
        authority: authority.to_string(),
        owner: owner.to_string(),
        repo: repo.to_string(),
        branch,
        tracking_branch,
    })
}

/// Which branch a parsed scmsync URL tracks: the fragment's branch-or-SHA duality, decided once here instead of by hand at each consumer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScmsyncRef {
    /// The fragment names a branch: follow it.
    Branch(String),
    /// The fragment pins a commit: follow `tracking` when named.
    ShaPin { tracking: Option<String> },
    /// No fragment: the sync follows the tracking branch or the repo's default branch.
    Unnamed,
}

/// Resolve a parsed scmsync URL to the branch it tracks.
pub fn scmsync_ref(parsed: &ScmsyncUrl) -> ScmsyncRef {
    match &parsed.branch {
        Some(fragment) if looks_like_commit_sha(fragment) => ScmsyncRef::ShaPin {
            tracking: parsed.tracking_branch.clone(),
        },
        Some(fragment) => ScmsyncRef::Branch(fragment.clone()),
        None => ScmsyncRef::Unnamed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::Credentials;
    use crate::http::Timeout;
    use crate::http::UreqClient;
    use crate::obs::test_support::ControllableRetryClock;
    use crate::obs::test_support::FakeHttp;
    use crate::obs::test_support::RestoreVar;
    use crate::obs::test_support::basic_credentials;
    use crate::obs::{BuildResult, PackageBuildStatus};

    /// Fixture layout: the real openSUSE Gitea instance and the
    /// real OBS metas that point at it.
    ///
    /// Fetched from https://src.opensuse.org
    /// (code.opensuse.org) and from the OBS API via osc — the
    /// instance `DEFAULT_GITEA_URL` points at — and mirrored here
    /// instead of invented repo/branch names. `FakeHttp` cans the
    /// responses, so no network happens; the addresses are the
    /// real ones.
    /// - Source repos live in the `pool` org, named after the
    ///   package: `pool/systemd` (default branch `factory`;
    ///   branches `factory`, `slfo-main`, `slfo-1.0`, `slfo-1.1`,
    ///   `slfo-1.2`, `slfo-1.3`) and `pool/libstrophe` (default
    ///   `factory`). Clone
    ///   `https://src.opensuse.org/pool/<repo>.git`, SSH
    ///   `gitea@src.opensuse.org:pool/<repo>.git`.
    /// - Forks keep the source name under the forker: user fork
    ///   `fbui/systemd` (parent `pool/systemd`, default
    ///   `factory`), `lbsobolewski/systemd` (parent
    ///   `pool/systemd`, default `slfo-main`), org fork
    ///   `rpm/systemd` (parent `pool/systemd`, default
    ///   `factory`).
    /// - `xmpp/libstrophe` (parent `pool/libstrophe`, default
    ///   `main`) is the repo `network:messaging:xmpp/libstrophe`
    ///   syncs from (its `<scmsync>` pins a commit SHA).
    /// - The `pool` org is a mirror, not a sync source:
    ///   `pool/systemd` is fed by the OBS-to-Git bridge (commits
    ///   authored by "Git OBS Bridge", `OBS-URL:` in the
    ///   message); neither `openSUSE:Factory/systemd` nor
    ///   `Base:System/systemd` carries `<scmsync>`, and the
    ///   devel source's `_scmsync.obsinfo` answers 404, so
    ///   `branch` on systemd correctly refuses. The `leap-16.0`
    ///   branch
    ///   does not exist on `pool/systemd` — it lives on
    ///   `openSUSE/Leap` (branches `leap-16.0`, `leap-16.1`,
    ///   `leap-16.2`, default `leap-16.1`).
    /// - Per-package `<scmsync>` (the shape `branch` reads):
    ///   `games/descent3` carries `jengelh/descent3#master`
    ///   (repo default `master`, the only branch; no `<devel>`),
    ///   and `science/gsl` carries `adamm/gsl.git#factory`
    ///   (`adamm/gsl` branches `factory`, `slfo-1.2`,
    ///   `slfo-main`, default `factory`, itself a fork of
    ///   `pool/gsl`).
    /// - A real devel pair: `openSUSE:Factory/gsl` has no
    ///   `<scmsync>` of its own, only `<devel project="science"
    ///   package="gsl"/>` — the fork resolves to `science/gsl`.
    /// - Project-level `<scmsync>`: `network:messaging:xmpp`
    ///   carries `xmpp/_ObsPrj.git#master` (`xmpp/_ObsPrj`
    ///   default `master`), and `openSUSE:Leap:16.0` carries
    ///   `openSUSE/Leap#leap-16.0`. Packages in those projects
    ///   carry their own `<scmsync>` too (e.g. `xmpp/dino`
    ///   names `trackingbranch=main` with a SHA fragment;
    ///   `Leap:16.0/CoreFreq` names `trackingbranch=Leap-16.0`
    ///   with a SHA fragment; `Leap:16.0/000release-packages`
    ///   syncs via `?subdir=`).
    /// - `openSUSE:Factory/libstrophe` carries neither
    ///   `<scmsync>` nor `<devel>` — its git management lives
    ///   only in `_scmsync.obsinfo` (`url` plus a `revision`
    ///   that is a commit SHA), which `branch` reads as the
    ///   fallback, so `branch` on it forks from the repo's
    ///   default branch — the SHA fragment names no branch
    ///   to fork.
    ///
    /// Constructed cases (no live equivalent found): the renamed
    /// fork `systemd-slfo` (no renamed fork exists on the
    /// instance); the no-devel test, which combines
    /// `Factory/gsl`'s real `<devel>` with `science/gsl`'s real
    /// scmsync value in one synthetic meta — no real package
    /// carries both `<devel>` and `<scmsync>` (0 of the 9,046
    /// packages with `<scmsync>`); and the project-alternative
    /// hint, whose project scmsync is synthetic — every package
    /// checked in a scmsync-managed project (`xmpp`, `Leap:16.0`)
    /// carries its own `<scmsync>`.
    const BASE: &str = "https://src.opensuse.org";

    fn bearer() -> Credentials {
        Credentials::Bearer {
            token: "test-token".into(),
        }
    }

    fn client<'a>(http: &'a dyn HttpClient) -> GiteaClient<'a> {
        GiteaClient::with_base(http, BASE, bearer()).unwrap()
    }

    fn test_vars(pairs: &[(&str, &str)]) -> std::collections::HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    fn test_lookup(
        map: &std::collections::HashMap<String, String>,
    ) -> impl Fn(&str) -> Option<String> + '_ {
        move |name| map.get(name).cloned()
    }

    fn no_secret_files() -> impl Fn(&std::path::Path) -> std::io::Result<String> {
        |_| Err(std::io::Error::new(std::io::ErrorKind::NotFound, "no file"))
    }

    fn obs_client<'a>(http: &'a dyn HttpClient) -> ObsClient<'a> {
        ObsClient::with_credentials(http, basic_credentials()).unwrap()
    }

    /// A repo JSON body, shaped like Gitea 1.24.7 answers, with
    /// unknown fields (`future_field`) at the top level and inside
    /// `owner` / `parent` to prove they are ignored. The default
    /// branch is `factory` — the real default of the `pool/*`
    /// repos this helper is used for; repos whose default is
    /// `master` use `repo_json_branch` instead.
    fn repo_json(owner: &str, name: &str, parent: Option<(&str, &str)>) -> String {
        repo_json_branch(owner, name, parent, "factory", false)
    }

    /// Like `repo_json`, with the default branch given: the
    /// descent3 fork and the `_ObsPrj` fork inherit `master`.
    /// The privacy flag is given too: the create tests answer a
    /// private create with a private repo.
    fn repo_json_branch(
        owner: &str,
        name: &str,
        parent: Option<(&str, &str)>,
        default_branch: &str,
        private: bool,
    ) -> String {
        let parent_json = match parent {
            Some((parent_owner, parent_name)) => format!(
                r#"{{"owner": {{"login": "{parent_owner}", "future_field": 1}}, "name": "{parent_name}", "full_name": "{parent_owner}/{parent_name}", "future_field": true}}"#
            ),
            None => "null".to_string(),
        };
        let is_fork = parent.is_some();
        format!(
            r#"{{"id": 7, "owner": {{"login": "{owner}", "future_field": 1}}, "name": "{name}", "full_name": "{owner}/{name}", "description": "", "empty": true, "private": {private}, "fork": {is_fork}, "parent": {parent_json}, "future_field": "tolerated", "html_url": "{BASE}/{owner}/{name}", "ssh_url": "gitea@src.opensuse.org:{owner}/{name}.git", "clone_url": "{BASE}/{owner}/{name}.git", "default_branch": "{default_branch}", "created_at": "2026-11-21T00:00:00Z"}}"#
        )
    }

    /// A repository-list JSON body out of repo JSON bodies: the
    /// array shape the list endpoints answer.
    fn repo_list_json(repos: &[String]) -> String {
        format!("[{}]", repos.join(","))
    }

    /// Fifty repos under one owner, named `repo-00` … — the full
    /// page the pagination tests fill.
    fn fifty_repos(owner: &str) -> Vec<String> {
        (0..50)
            .map(|n| repo_json(owner, &format!("repo-{n:02}"), None))
            .collect()
    }

    /// A branch JSON body, shaped like Gitea 1.24.7 answers, with
    /// an unknown field (`future_field`) to prove it is ignored.
    /// The commit id is a real-looking SHA; `pool/systemd`'s real
    /// branches are `factory`, `slfo-main`, `slfo-1.0` …
    fn branch_json(name: &str, sha: &str, message: &str, protected: bool) -> String {
        format!(
            r#"{{"name": "{name}", "commit": {{"id": "{sha}", "message": "{message}", "url": "{BASE}/api/v1/repos/pool/systemd/git/commits/{sha}", "future_field": 1}}, "protected": {protected}, "future_field": "tolerated"}}"#
        )
    }

    /// A branch-list JSON body out of branch JSON bodies.
    fn branch_list_json(branches: &[String]) -> String {
        format!("[{}]", branches.join(","))
    }
    /// A pull-request JSON body, shaped like Gitea 1.24.7 answers,
    /// with an unknown field (`future_field`) to prove it is
    /// ignored. The PR is `openSUSE/geectl#122`: the head is the
    /// `change-review-state` branch on the `scarabeusiv/geectl`
    /// fork, the base is `main` on `openSUSE/geectl`.
    fn pr_json(number: u64, state: &str, merged: bool) -> String {
        let sha = "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa";
        pr_json_with_shas(number, state, merged, sha, sha)
    }

    fn pr_json_with_shas(
        number: u64,
        state: &str,
        merged: bool,
        head_sha: &str,
        base_sha: &str,
    ) -> String {
        format!(
            r#"{{"id": 122, "number": {number}, "user": {{"login": "scarabeusiv", "future_field": 1}}, "title": "change_review_state", "body": "A test PR body.", "labels": [{{"id": 1, "name": "bug", "future_field": true}}], "state": "{state}", "draft": false, "merged": {merged}, "mergeable": true, "head": {{"label": "scarabeusiv:change-review-state", "ref": "change-review-state", "sha": "{head_sha}", "repo": {{"full_name": "scarabeusiv/geectl", "future_field": 1}}}}, "base": {{"label": "main", "ref": "main", "sha": "{base_sha}", "repo": {{"full_name": "openSUSE/geectl", "future_field": 1}}}}, "future_field": "tolerated"}}"#
        )
    }

    /// An issue-search JSON item, shaped like Gitea 1.24.7 answers
    /// for `GET /api/v1/repos/issues/search?type=pulls`: the issue
    /// fields plus the `pull_request` block and the `repository`
    /// block.
    fn issue_json(number: u64, state: &str, merged: bool) -> String {
        format!(
            r#"{{"id": 122, "number": {number}, "user": {{"login": "scarabeusiv"}}, "title": "change_review_state", "body": "A test PR body.", "labels": [], "state": "{state}", "pull_request": {{"merged": {merged}, "draft": false}}, "repository": {{"id": 1, "name": "geectl", "owner": "openSUSE", "full_name": "openSUSE/geectl"}}, "future_field": "tolerated"}}"#
        )
    }

    /// Fifty issue-search items, numbered `0` ... `49` — the full
    /// page the pagination tests fill.
    fn fifty_issues() -> Vec<String> {
        (0..50).map(|n| issue_json(n, "open", false)).collect()
    }

    /// A review JSON body, shaped like Gitea 1.24.7 answers.
    fn review_json(login: &str, state: &str, body: &str) -> String {
        format!(
            r#"{{"id": 1, "user": {{"login": "{login}"}}, "state": "{state}", "body": "{body}", "dismissed": false, "submitted_at": "2026-11-22T19:52:58Z", "future_field": "tolerated"}}"#
        )
    }

    /// A package meta with a scmsync URL (and, when `devel` is set,
    /// a devel project/package).
    fn package_meta(
        project: &str,
        package: &str,
        scmsync: Option<&str>,
        devel: Option<&str>,
    ) -> String {
        let scmsync = scmsync
            .map(|url| format!("<scmsync>{url}</scmsync>"))
            .unwrap_or_default();
        let devel = devel
            .map(|devel| format!("<devel project=\"{devel}\" package=\"{package}\"/>"))
            .unwrap_or_default();
        format!(
            "<package name=\"{package}\" project=\"{project}\"><title>t</title>{scmsync}{devel}</package>"
        )
    }

    /// A project meta with a scmsync URL (and, when `devel` is set,
    /// a devel project).
    fn project_meta(project: &str, scmsync: Option<&str>, devel: Option<&str>) -> String {
        let scmsync = scmsync
            .map(|url| format!("<scmsync>{url}</scmsync>"))
            .unwrap_or_default();
        let devel = devel
            .map(|devel| format!("<devel project=\"{devel}\"/>"))
            .unwrap_or_default();
        format!("<project name=\"{project}\">{scmsync}{devel}</project>")
    }

    /// An OBS fork answer in the server's shape (deprecated data
    /// names, as `create_fork` renders them).
    fn fork_status(
        target_project: &str,
        target_package: &str,
        source_project: &str,
        source_package: &str,
    ) -> String {
        format!(
            "<status code=\"ok\"><summary>Ok</summary><data name=\"targetproject\">{target_project}</data><data name=\"targetpackage\">{target_package}</data><data name=\"sourceproject\">{source_project}</data><data name=\"sourcepackage\">{source_package}</data></status>"
        )
    }

    #[test]
    fn gitea_name_validation() {
        for valid in [
            "foo",
            "foo-bar",
            "foo_bar",
            "foo.bar",
            "a1",
            "UPSTREAM-1_x.y",
        ] {
            assert!(valid_gitea_name(valid), "{valid} should be valid");
        }
        for invalid in [
            "", ".", "..", "foo/bar", "foo bar", "foo@bar", "foo:bar", "foo?bar",
        ] {
            assert!(!valid_gitea_name(invalid), "{invalid} should be invalid");
        }
    }

    #[test]
    fn scmsync_owner_name_validation() {
        // An OBS project name is the Gitea organization of a
        // project-scmsync repo, so the colon is a name here — and
        // nowhere else: the strict rule still refuses it.
        for valid in [
            "devel:foo",
            "devel:languages:perl",
            "openSUSE:Factory",
            "pool",
            "foo:bar",
        ] {
            assert!(valid_scmsync_owner_name(valid), "{valid} should be valid");
        }
        assert!(!valid_gitea_name("devel:foo"));
        for invalid in ["", ".", "..", "foo/bar", "foo bar", "foo@bar", "foo?bar"] {
            assert!(
                !valid_scmsync_owner_name(invalid),
                "{invalid} should be invalid"
            );
        }
    }

    #[test]
    fn gitea_base_validation() {
        assert!(validate_gitea_base("https://src.opensuse.org").is_ok());
        assert!(validate_gitea_base("http://127.0.0.1:3001").is_ok());
        assert!(validate_gitea_base("http://localhost:3001").is_ok());
        assert!(validate_gitea_base("https://src.opensuse.org/evil").is_err());
        assert!(validate_gitea_base("http://example.com").is_err());
        assert!(validate_gitea_base("src.opensuse.org").is_err());
        assert!(validate_gitea_base("https://").is_err());
        // A trailing slash is stripped, not a path.
        let http = FakeHttp::new();
        let client = GiteaClient::with_base(&http, "http://127.0.0.1:3001/", bearer()).unwrap();
        assert_eq!(client.base, "http://127.0.0.1:3001");
    }

    #[test]
    fn scmsync_base_validation() {
        // A container name on the shared compose network is a
        // valid scmsync base even though it is not loopback: the
        // backend fetches the repo by that name.
        assert_eq!(
            validate_scmsync_base("http://geectl-gitea-live:3000").unwrap(),
            "http://geectl-gitea-live:3000"
        );
        assert!(validate_scmsync_base("https://src.opensuse.org").is_ok());
        assert!(validate_scmsync_base("http://127.0.0.1:3002").is_ok());
        // A trailing slash is stripped, not a path.
        assert_eq!(
            validate_scmsync_base("http://geectl-gitea-live:3000/").unwrap(),
            "http://geectl-gitea-live:3000"
        );
        assert!(validate_scmsync_base("http://geectl-gitea-live:3000/extra").is_err());
        assert!(validate_scmsync_base("http://user:pass@geectl-gitea-live:3000").is_err());
        assert!(validate_scmsync_base("http://geectl-gitea-live:3000?x=1").is_err());
        assert!(validate_scmsync_base("http://geectl-gitea-live:3000#frag").is_err());
        assert!(validate_scmsync_base("geectl-gitea-live:3000").is_err());
        assert!(validate_scmsync_base("https://").is_err());
    }

    #[test]
    fn construction_fails_closed_without_a_bearer_token() {
        // No `unwrap_err` here: `GiteaClient` carries `&dyn
        // HttpClient`, so it has no `Debug` (like `ObsClient`).
        let http = FakeHttp::new();
        for credentials in [
            Credentials::None,
            basic_credentials(),
            Credentials::SshKey {
                path: std::path::PathBuf::from("/tmp/key"),
            },
        ] {
            match GiteaClient::with_base(&http, BASE, credentials) {
                Ok(_) => panic!("construction without a Bearer token must fail"),
                Err(err) => assert_eq!(err.kind(), ErrorKind::MissingCredentials),
            }
        }
    }

    #[test]
    fn with_base_resolved_uses_the_alias_token_for_its_url() {
        // Two instances, two tokens: each client is built from the
        // credentials resolved for its own base URL, and each sends
        // them (the FakeHttp records an authed call). Which token
        // resolves for which URL is proven at the auth layer; this
        // test proves the constructor wires the resolution through.
        let vars = test_vars(&[
            ("GEECTL_GITEA_TOKEN", "plain-token"),
            ("GEECTL_GITEA_TOKEN_EXAMPLE", "alias-token"),
        ]);
        let instances = vec![(
            "example".to_string(),
            "https://gitea.example.org".to_string(),
        )];
        let http = FakeHttp::new().with_get(
            "https://gitea.example.org/api/v1/repos/pool/systemd",
            &repo_json("pool", "systemd", None),
        );
        let client = GiteaClient::with_base_resolved(
            &http,
            "https://gitea.example.org",
            BASE,
            &instances,
            &test_lookup(&vars),
            &no_secret_files(),
        )
        .unwrap();
        let repo = client.repo_get("pool", "systemd").unwrap();
        assert_eq!(repo.full_name, "pool/systemd");
        // The recorded bearer token proves the alias token went to
        // the alias URL — the `authed` flag alone cannot tell the
        // alias token from the plain one.
        assert_eq!(
            http.get_bearer_tokens(),
            vec![(
                "https://gitea.example.org/api/v1/repos/pool/systemd".to_string(),
                Some("alias-token".to_string())
            )]
        );
        // The default URL takes the plain variables, even with an
        // alias defined for another instance.
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/repos/pool/systemd",
            &repo_json("pool", "systemd", None),
        );
        let client = GiteaClient::with_base_resolved(
            &http,
            BASE,
            BASE,
            &instances,
            &test_lookup(&vars),
            &no_secret_files(),
        )
        .unwrap();
        client.repo_get("pool", "systemd").unwrap();
        assert_eq!(
            http.get_bearer_tokens(),
            vec![(
                "https://src.opensuse.org/api/v1/repos/pool/systemd".to_string(),
                Some("plain-token".to_string())
            )]
        );
    }

    #[test]
    fn with_base_resolved_fails_clear_for_an_unmatched_url() {
        let vars = test_vars(&[("GEECTL_GITEA_TOKEN", "plain-token")]);
        let instances = vec![(
            "example".to_string(),
            "https://gitea.example.org".to_string(),
        )];
        // The default's token is configured, but the URL is another
        // instance with no alias: the error names the [instances]
        // entry, and the token never leaks into it.
        // No `unwrap_err` here: `GiteaClient` carries `&dyn
        // HttpClient`, so it has no `Debug` (like the construction
        // test above).
        let http = FakeHttp::new();
        // The lookup and the file reader are bound first: a
        // temporary closure passed inline would live to the end of
        // the `match` scrutinee, past the `vars` it borrows.
        let lookup = test_lookup(&vars);
        let files = no_secret_files();
        match GiteaClient::with_base_resolved(
            &http,
            "https://other.example.org",
            BASE,
            &instances,
            &lookup,
            &files,
        ) {
            Ok(_) => panic!("construction for an unmatched URL must fail"),
            Err(err) => {
                assert_eq!(err.kind(), ErrorKind::CredentialsNotForwarded);
                assert!(err.context.contains("[instances]"));
                assert!(!err.context.contains("plain-token"));
            }
        }
        // Nothing configured anywhere: construction still fails
        // closed, with no token to send — and the error names the
        // `[instances]` entry, not the plain variables.
        let vars = test_vars(&[]);
        let lookup = test_lookup(&vars);
        match GiteaClient::with_base_resolved(
            &http,
            "https://other.example.org",
            BASE,
            &[],
            &lookup,
            &files,
        ) {
            Ok(_) => panic!("construction without any token must fail"),
            Err(err) => {
                assert_eq!(err.kind(), ErrorKind::MissingCredentials);
                assert!(err.context.contains("[instances]"));
            }
        }
    }

    #[test]
    fn with_base_resolved_validates_the_base_first() {
        // An invalid base gets the base-validation error, not a
        // credential error: resolution must not run first and
        // misdirect the user to `[instances]`.
        let vars = test_vars(&[("GEECTL_GITEA_TOKEN", "plain-token")]);
        let http = FakeHttp::new();
        let lookup = test_lookup(&vars);
        let files = no_secret_files();
        match GiteaClient::with_base_resolved(
            &http,
            "http://example.com",
            BASE,
            &[],
            &lookup,
            &files,
        ) {
            Ok(_) => panic!("construction with a non-loopback http base must fail"),
            Err(err) => {
                assert_eq!(err.kind(), ErrorKind::InvalidInput);
                assert!(err.context.contains("loopback"));
                assert!(!err.context.contains("[instances]"));
            }
        }
    }

    #[test]
    fn with_base_resolved_names_the_alias_vars_when_the_alias_is_unset() {
        // An alias matches the URL but its variables are unset and
        // nothing else is configured: the error names the alias
        // variables, not the plain ones — those belong to the
        // default instance.
        let vars = test_vars(&[]);
        let instances = vec![(
            "example".to_string(),
            "https://gitea.example.org".to_string(),
        )];
        let http = FakeHttp::new();
        let lookup = test_lookup(&vars);
        let files = no_secret_files();
        match GiteaClient::with_base_resolved(
            &http,
            "https://gitea.example.org",
            BASE,
            &instances,
            &lookup,
            &files,
        ) {
            Ok(_) => panic!("construction without any token must fail"),
            Err(err) => {
                assert_eq!(err.kind(), ErrorKind::MissingCredentials);
                assert!(err.context.contains("GEECTL_GITEA_TOKEN_EXAMPLE"));
            }
        }
    }

    #[test]
    fn with_base_resolved_names_the_plain_vars_for_the_default_url() {
        // Nothing configured for the default URL: the error is
        // `with_base`'s plain-vars message — assert it exactly,
        // since the alias and unmatched messages also contain
        // the `GEECTL_GITEA_TOKEN` substring.
        let vars = test_vars(&[]);
        let http = FakeHttp::new();
        let lookup = test_lookup(&vars);
        let files = no_secret_files();
        match GiteaClient::with_base_resolved(&http, BASE, BASE, &[], &lookup, &files) {
            Ok(_) => panic!("construction without any token must fail"),
            Err(err) => {
                assert_eq!(err.kind(), ErrorKind::MissingCredentials);
                assert!(err.context.contains(
                    "no Gitea token configured (GEECTL_GITEA_TOKEN or GEECTL_GITEA_TOKEN_FILE)"
                ));
            }
        }
    }

    #[test]
    fn with_base_resolved_names_both_var_sets_when_the_alias_is_the_default_url() {
        // The URL is both the configured default and an aliased
        // instance, and nothing is set anywhere: either variable
        // set would fix it, so the error names both.
        let vars = test_vars(&[]);
        let instances = vec![("myinstance".to_string(), BASE.to_string())];
        let http = FakeHttp::new();
        let lookup = test_lookup(&vars);
        let files = no_secret_files();
        match GiteaClient::with_base_resolved(&http, BASE, BASE, &instances, &lookup, &files) {
            Ok(_) => panic!("construction without any token must fail"),
            Err(err) => {
                assert_eq!(err.kind(), ErrorKind::MissingCredentials);
                assert!(err.context.contains("GEECTL_GITEA_TOKEN_MYINSTANCE"));
                assert!(
                    err.context
                        .contains("the plain GEECTL_GITEA_TOKEN (or GEECTL_GITEA_TOKEN_FILE)")
                );
            }
        }
    }

    #[test]
    fn require_credentials_for_url_names_what_to_set_for_none() {
        // The production construction sites map `None` through
        // here, so an alias-only setup with its token unset gets
        // the alias variables — never `with_base`'s plain-vars
        // message — and an unmatched URL gets the `[instances]`
        // guidance. The default URL with no alias match passes
        // `None` through to `with_base` unchanged.
        let instances = vec![(
            "example".to_string(),
            "https://gitea.example.org".to_string(),
        )];
        match require_credentials_for_url(
            Credentials::None,
            "https://gitea.example.org",
            BASE,
            &instances,
        ) {
            Ok(_) => panic!("None for an aliased URL must fail"),
            Err(err) => {
                assert_eq!(err.kind(), ErrorKind::MissingCredentials);
                assert!(err.context.contains("GEECTL_GITEA_TOKEN_EXAMPLE"));
                assert!(!err.context.contains(
                    "no Gitea token configured (GEECTL_GITEA_TOKEN or GEECTL_GITEA_TOKEN_FILE)"
                ));
            }
        }
        match require_credentials_for_url(Credentials::None, "https://gitea.example.org", BASE, &[])
        {
            Ok(_) => panic!("None for an unmatched URL must fail"),
            Err(err) => {
                assert_eq!(err.kind(), ErrorKind::MissingCredentials);
                assert!(err.context.contains("[instances]"));
            }
        }
        assert!(matches!(
            require_credentials_for_url(Credentials::None, BASE, BASE, &[]),
            Ok(Credentials::None)
        ));
        assert!(matches!(
            require_credentials_for_url(bearer(), BASE, BASE, &[]),
            Ok(Credentials::Bearer { .. })
        ));
    }

    #[test]
    fn repo_get_parses_a_repo_and_ignores_unknown_fields() {
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/repos/pool/systemd",
            &repo_json("pool", "systemd", None),
        );
        let repo = client(&http).repo_get("pool", "systemd").unwrap();
        assert_eq!(repo.owner.login, "pool");
        assert_eq!(repo.name, "systemd");
        assert_eq!(repo.full_name, "pool/systemd");
        assert_eq!(repo.parent, None);
        assert_eq!(repo.default_branch, "factory");
        assert_eq!(repo.clone_url, "https://src.opensuse.org/pool/systemd.git");
        assert_eq!(repo.ssh_url, "gitea@src.opensuse.org:pool/systemd.git");
        assert_eq!(
            http.get_calls(),
            vec![(
                "https://src.opensuse.org/api/v1/repos/pool/systemd".to_string(),
                true
            )]
        );
    }

    #[test]
    fn repo_get_reads_a_project_scmsync_repo() {
        // The scmsync read path: an OBS project name as the owner
        // reaches the server instead of failing client-side.
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/repos/devel:foo/systemd",
            &repo_json("devel:foo", "systemd", None),
        );
        let repo = client(&http).repo_get("devel:foo", "systemd").unwrap();
        assert_eq!(repo.owner.login, "devel:foo");
        assert_eq!(repo.name, "systemd");
        assert_eq!(repo.full_name, "devel:foo/systemd");
        assert_eq!(
            http.get_calls(),
            vec![(
                "https://src.opensuse.org/api/v1/repos/devel:foo/systemd".to_string(),
                true
            )]
        );
    }

    #[test]
    fn scmsync_reads_refuse_a_colon_repo() {
        // The allowance is owner-only: a colon in the repo position
        // is still refused client-side on every method the fix
        // touched, before any call.
        let sha = "4681fa1363c6d1a2218eab370c698ad4532efb14455e149f48d7882f95dc4c68";
        let http = FakeHttp::new();
        let c = client(&http);
        for (method, result) in [
            ("repo_get", c.repo_get("pool", "devel:foo").map(|_| ())),
            (
                "branch_get",
                c.branch_get("pool", "devel:foo", "factory").map(|_| ()),
            ),
            (
                "maintainership",
                c.maintainership("pool", "devel:foo").map(|_| ()),
            ),
            (
                "raw_file",
                c.raw_file("pool", "devel:foo", ".obs", None).map(|_| ()),
            ),
            (
                "repo_tree",
                c.repo_tree("pool", "devel:foo", sha, false).map(|_| ()),
            ),
        ] {
            let err = result.unwrap_err();
            assert_eq!(
                err.kind(),
                ErrorKind::InvalidInput,
                "{method} must refuse a colon repo"
            );
        }
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn repo_get_parses_a_fork_parent() {
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/repos/fbui/systemd",
            &repo_json("fbui", "systemd", Some(("pool", "systemd"))),
        );
        let repo = client(&http).repo_get("fbui", "systemd").unwrap();
        assert_eq!(
            repo.parent,
            Some(GiteaParent {
                owner: GiteaOwner {
                    login: "pool".to_string()
                },
                name: "systemd".to_string(),
                full_name: "pool/systemd".to_string(),
            })
        );
    }

    #[test]
    fn repo_get_parses_permissions() {
        let body = r#"{"owner": {"login": "pool"}, "name": "systemd", "full_name": "pool/systemd", "parent": null, "default_branch": "factory", "private": false, "clone_url": "x", "ssh_url": "y", "permissions": {"admin": true, "push": true, "pull": true}}"#;
        let http =
            FakeHttp::new().with_get("https://src.opensuse.org/api/v1/repos/pool/systemd", body);
        let repo = client(&http).repo_get("pool", "systemd").unwrap();
        assert_eq!(
            repo.permissions,
            Some(GiteaPermissions {
                admin: true,
                push: true,
                pull: true,
            })
        );
    }

    #[test]
    fn repo_get_without_permissions_parses_as_none() {
        // The fixture answers no permissions object: reads that
        // do not answer permissions still parse.
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/repos/pool/systemd",
            &repo_json("pool", "systemd", None),
        );
        let repo = client(&http).repo_get("pool", "systemd").unwrap();
        assert_eq!(repo.permissions, None);
    }

    #[test]
    fn repo_get_missing_field_is_a_server_error() {
        let body = r#"{"owner": {"login": "pool"}, "name": "systemd", "full_name": "pool/systemd", "parent": null, "clone_url": "x", "ssh_url": "y"}"#;
        let http =
            FakeHttp::new().with_get("https://src.opensuse.org/api/v1/repos/pool/systemd", body);
        let err = client(&http).repo_get("pool", "systemd").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn repo_get_not_found_propagates() {
        let http = FakeHttp::new().with_get_error(
            "https://src.opensuse.org/api/v1/repos/pool/systemd",
            ErrorKind::NotFound,
        );
        let err = client(&http).repo_get("pool", "systemd").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
    }

    #[test]
    fn repo_get_validates_names_before_any_call() {
        let http = FakeHttp::new();
        let err = client(&http).repo_get("up/stream", "foo").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn repo_get_rejects_a_response_for_another_repo() {
        // The read is a guard, not just a parse: a body naming
        // another repo fails here instead of being verified or
        // deleted as the requested one.
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/repos/pool/systemd",
            &repo_json("pool", "libstrophe", None),
        );
        let err = client(&http).repo_get("pool", "systemd").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        // Case alone is not a mismatch: Gitea logins are
        // case-insensitive, so the comparison canonicalizes case.
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/repos/pool/systemd",
            &repo_json("Pool", "systemd", None),
        );
        let repo = client(&http).repo_get("pool", "systemd").unwrap();
        assert_eq!(repo.full_name, "Pool/systemd");
    }

    #[test]
    fn orgs_for_user_lists_the_users_organizations() {
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/users/alice/orgs?page=1&limit=50",
            r#"[{"username": "geckonia", "full_name": "Geckonia"}, {"username": "openSUSE", "full_name": "openSUSE"}]"#,
        );
        let orgs = client(&http).orgs_for_user("alice").unwrap();
        assert_eq!(orgs.len(), 2);
        assert_eq!(orgs[0].login, "geckonia");
        assert_eq!(orgs[1].login, "openSUSE");
        assert_eq!(
            http.get_calls(),
            vec![(
                "https://src.opensuse.org/api/v1/users/alice/orgs?page=1&limit=50".to_string(),
                true
            )]
        );
    }

    #[test]
    fn repo_list_own_uses_user_repos_and_paginates() {
        // Page 1 full (50 repos) fetches page 2; page 2 short (1
        // repo) ends the list. Order is the server's order.
        let page1 = fifty_repos("geectl");
        let page2 = vec![repo_json("geectl", "repo-50", None)];
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/user/repos?page=1&limit=50",
                &repo_list_json(&page1),
            )
            .with_get(
                "https://src.opensuse.org/api/v1/user/repos?page=2&limit=50",
                &repo_list_json(&page2),
            );
        let repos = client(&http).repo_list(None, None).unwrap();
        assert_eq!(repos.len(), 51);
        assert_eq!(repos[0].full_name, "geectl/repo-00");
        assert_eq!(repos[50].full_name, "geectl/repo-50");
        assert_eq!(
            http.get_calls(),
            vec![
                (
                    "https://src.opensuse.org/api/v1/user/repos?page=1&limit=50".to_string(),
                    true
                ),
                (
                    "https://src.opensuse.org/api/v1/user/repos?page=2&limit=50".to_string(),
                    true
                ),
            ]
        );
    }

    #[test]
    fn repo_list_org_and_user_forms_and_both() {
        // The org form: pool's repos, the real mirror org.
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/orgs/pool/repos?page=1&limit=50",
            &repo_list_json(&[repo_json("pool", "systemd", None)]),
        );
        let repos = client(&http).repo_list(None, Some("pool")).unwrap();
        assert_eq!(
            repos
                .iter()
                .map(|r| r.full_name.as_str())
                .collect::<Vec<_>>(),
            vec!["pool/systemd"]
        );
        // The user form.
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/users/fbui/repos?page=1&limit=50",
            &repo_list_json(&[repo_json("fbui", "systemd", Some(("pool", "systemd")))]),
        );
        let repos = client(&http).repo_list(Some("fbui"), None).unwrap();
        assert_eq!(
            repos
                .iter()
                .map(|r| r.full_name.as_str())
                .collect::<Vec<_>>(),
            vec!["fbui/systemd"]
        );
        // Both: the user's repos first, then the org's — osc's
        // `repo list --user --org` order (osc
        // `behave/features/git-repo-list.feature`, "List repos
        // owned by a user and an organization").
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/users/Admin/repos?page=1&limit=50",
                &repo_list_json(&[repo_json(
                    "Admin",
                    "test-GitPkgA",
                    Some(("pool", "test-GitPkgA")),
                )]),
            )
            .with_get(
                "https://src.opensuse.org/api/v1/orgs/pool/repos?page=1&limit=50",
                &repo_list_json(&[
                    repo_json("pool", "new_package", None),
                    repo_json("pool", "test-GitPkgA", None),
                ]),
            );
        let repos = client(&http)
            .repo_list(Some("Admin"), Some("pool"))
            .unwrap();
        assert_eq!(
            repos
                .iter()
                .map(|r| r.full_name.as_str())
                .collect::<Vec<_>>(),
            vec![
                "Admin/test-GitPkgA",
                "pool/new_package",
                "pool/test-GitPkgA"
            ]
        );
    }

    #[test]
    fn repo_list_both_form_dedupes_the_same_account() {
        // An org is a user in Gitea: naming the same account as
        // owner and org lists the same repos twice, so the both
        // form returns each repo once.
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/users/pool/repos?page=1&limit=50",
                &repo_list_json(&[repo_json("pool", "systemd", None)]),
            )
            .with_get(
                "https://src.opensuse.org/api/v1/orgs/pool/repos?page=1&limit=50",
                &repo_list_json(&[repo_json("pool", "systemd", None)]),
            );
        let repos = client(&http).repo_list(Some("pool"), Some("pool")).unwrap();
        assert_eq!(
            repos
                .iter()
                .map(|r| r.full_name.as_str())
                .collect::<Vec<_>>(),
            vec!["pool/systemd"]
        );
    }

    #[test]
    fn repo_list_both_form_dedupes_mixed_case_names() {
        // The repo-identity rule is case-insensitive: the user
        // list naming the account `Pool` and the org list naming
        // it `pool` hold the same repo, so the both form returns
        // it once, keeping the first (user) spelling.
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/users/Pool/repos?page=1&limit=50",
                &repo_list_json(&[repo_json("Pool", "systemd", None)]),
            )
            .with_get(
                "https://src.opensuse.org/api/v1/orgs/pool/repos?page=1&limit=50",
                &repo_list_json(&[repo_json("pool", "systemd", None)]),
            );
        let repos = client(&http).repo_list(Some("Pool"), Some("pool")).unwrap();
        assert_eq!(
            repos
                .iter()
                .map(|r| r.full_name.as_str())
                .collect::<Vec<_>>(),
            vec!["Pool/systemd"]
        );
    }

    #[test]
    fn repo_list_bound_fails_instead_of_truncating() {
        // Ten full pages (500 repos) and page 11 still has one
        // more: the call fails naming the scope, instead
        // of silently returning the first 500.
        let page = repo_list_json(&fifty_repos("pool"));
        let mut http = FakeHttp::new();
        for n in 1..=10 {
            http = http.with_get(
                &format!("https://src.opensuse.org/api/v1/orgs/pool/repos?page={n}&limit=50"),
                &page,
            );
        }
        http = http.with_get(
            "https://src.opensuse.org/api/v1/orgs/pool/repos?page=11&limit=50",
            &repo_list_json(&[repo_json("pool", "repo-500", None)]),
        );
        let err = client(&http).repo_list(None, Some("pool")).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::SearchTooBroad);
        assert!(
            err.to_string().contains("organization pool"),
            "the bound error must name the organization; got {err}"
        );
        assert!(
            !err.to_string().contains("narrow"),
            "the error must not promise a narrower scope that does not exist; got {err}"
        );
        assert_eq!(
            err.remediation(),
            "the list is bounded at 500 entries",
            "the remediation field must carry the bound, not the kind generic; got {err}"
        );
    }

    #[test]
    fn repo_list_own_bound_names_the_narrower_form() {
        // The own form is the one list that CAN be narrowed: the
        // token owner's repos are reachable one account at a time,
        // so the bound error names that remedy instead of claiming
        // the list is merely bounded.
        let page = repo_list_json(&fifty_repos("geectl"));
        let mut http = FakeHttp::new();
        for n in 1..=10 {
            http = http.with_get(
                &format!("https://src.opensuse.org/api/v1/user/repos?page={n}&limit=50"),
                &page,
            );
        }
        http = http.with_get(
            "https://src.opensuse.org/api/v1/user/repos?page=11&limit=50",
            &repo_list_json(&[repo_json("geectl", "repo-500", None)]),
        );
        let err = client(&http).repo_list(None, None).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::SearchTooBroad);
        assert_eq!(
            err.remediation(),
            "list a single user or organization instead",
            "the own-form bound error must name the narrower form; got {err}"
        );
    }

    #[test]
    fn repo_list_exactly_at_the_bound_is_returned() {
        // Ten full pages (500 repos) and page 11 is empty: the
        // list is exactly at the bound, not past it, so it is
        // returned — the page-11 read is what proves it.
        let page = repo_list_json(&fifty_repos("pool"));
        let mut http = FakeHttp::new();
        for n in 1..=10 {
            http = http.with_get(
                &format!("https://src.opensuse.org/api/v1/orgs/pool/repos?page={n}&limit=50"),
                &page,
            );
        }
        http = http.with_get(
            "https://src.opensuse.org/api/v1/orgs/pool/repos?page=11&limit=50",
            "[]",
        );
        let repos = client(&http).repo_list(None, Some("pool")).unwrap();
        assert_eq!(repos.len(), 500);
    }

    #[test]
    fn repo_list_validates_names_before_any_call() {
        let http = FakeHttp::new();
        let err = client(&http)
            .repo_list(Some("up/stream"), None)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        let err = client(&http).repo_list(None, Some("")).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn repo_create_posts_and_parses_the_created_repo() {
        let http = FakeHttp::new().with_post(
            "https://src.opensuse.org/api/v1/user/repos",
            &repo_json("geectl", "new-package", None),
        );
        let options = RepoCreateOptions {
            private: false,
            description: Some("sources for a new package".to_string()),
            default_branch: Some("factory".to_string()),
            org: None,
        };
        let created = client(&http)
            .repo_create("new-package", &options, &DryRun::new(false))
            .unwrap()
            .expect("a non-dry-run create returns the repo");
        assert_eq!(created.full_name, "geectl/new-package");
        assert_eq!(created.default_branch, "factory");
        assert_eq!(
            http.post_calls(),
            vec![(
                "https://src.opensuse.org/api/v1/user/repos".to_string(),
                r#"{"name":"new-package","private":false,"description":"sources for a new package","default_branch":"factory"}"#.to_string(),
                true
            )]
        );
    }

    #[test]
    fn repo_create_posts_the_default_options_body() {
        // Default options: only the name and the privacy flag are
        // sent — `description` and `default_branch` are omitted
        // when unset, never sent as null.
        let http = FakeHttp::new().with_post(
            "https://src.opensuse.org/api/v1/user/repos",
            &repo_json("geectl", "new-package", None),
        );
        let created = client(&http)
            .repo_create(
                "new-package",
                &RepoCreateOptions::default(),
                &DryRun::new(false),
            )
            .unwrap()
            .expect("a non-dry-run create returns the repo");
        assert_eq!(created.full_name, "geectl/new-package");
        assert_eq!(
            http.post_calls(),
            vec![(
                "https://src.opensuse.org/api/v1/user/repos".to_string(),
                r#"{"name":"new-package","private":false}"#.to_string(),
                true
            )]
        );
    }

    #[test]
    fn repo_create_verifies_the_requested_options() {
        // A private create answered with a private repo and the
        // requested default branch succeeds.
        let options = RepoCreateOptions {
            private: true,
            description: None,
            default_branch: Some("factory".to_string()),
            org: None,
        };
        let http = FakeHttp::new().with_post(
            "https://src.opensuse.org/api/v1/user/repos",
            &repo_json_branch("geectl", "new-package", None, "factory", true),
        );
        let created = client(&http)
            .repo_create("new-package", &options, &DryRun::new(false))
            .unwrap()
            .expect("a matching create returns the repo");
        assert!(created.private);
        assert_eq!(created.default_branch, "factory");
        // A public answer to a private create is a server error,
        // not a success.
        let http = FakeHttp::new().with_post(
            "https://src.opensuse.org/api/v1/user/repos",
            &repo_json_branch("geectl", "new-package", None, "factory", false),
        );
        let err = client(&http)
            .repo_create("new-package", &options, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        // And a different default branch than requested.
        let http = FakeHttp::new().with_post(
            "https://src.opensuse.org/api/v1/user/repos",
            &repo_json_branch("geectl", "new-package", None, "main", true),
        );
        let err = client(&http)
            .repo_create("new-package", &options, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn repo_create_dry_run_records_plan_and_creates_nothing() {
        let http = FakeHttp::new();
        let dry_run = DryRun::new(true);
        let result = client(&http)
            .repo_create("new-package", &RepoCreateOptions::default(), &dry_run)
            .unwrap();
        assert_eq!(result, None);
        assert_eq!(
            dry_run.plan(),
            vec!["[dry-run] would: create repository new-package (unverified: dry-run does not check the name is free)".to_string()]
        );
        assert!(http.post_calls().is_empty());
        // A private create names the privacy in the plan.
        let options = RepoCreateOptions {
            private: true,
            ..Default::default()
        };
        let dry_run = DryRun::new(true);
        let result = client(&http)
            .repo_create("new-package", &options, &dry_run)
            .unwrap();
        assert_eq!(result, None);
        assert_eq!(
            dry_run.plan(),
            vec!["[dry-run] would: create repository new-package (private) (unverified: dry-run does not check the name is free)".to_string()]
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn repo_create_dry_run_names_description_and_default_branch() {
        let http = FakeHttp::new();
        let dry_run = DryRun::new(true);
        let options = RepoCreateOptions {
            description: Some("A test package".to_string()),
            default_branch: Some("factory".to_string()),
            ..Default::default()
        };
        let result = client(&http)
            .repo_create("new-package", &options, &dry_run)
            .unwrap();
        assert_eq!(result, None);
        assert_eq!(
            dry_run.plan(),
            vec!["[dry-run] would: create repository new-package (description A test package) (default branch factory) (unverified: dry-run does not check the name is free)"
                .to_string()]
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn repo_create_conflict_is_already_exists() {
        let http = FakeHttp::new().with_post_error(
            "https://src.opensuse.org/api/v1/user/repos",
            ErrorKind::AlreadyExists,
        );
        let err = client(&http)
            .repo_create(
                "systemd",
                &RepoCreateOptions::default(),
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AlreadyExists);
    }

    #[test]
    fn repo_create_response_naming_another_repo_is_a_server_error() {
        let http = FakeHttp::new().with_post(
            "https://src.opensuse.org/api/v1/user/repos",
            &repo_json("geectl", "other-name", None),
        );
        let err = client(&http)
            .repo_create(
                "new-package",
                &RepoCreateOptions::default(),
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn repo_create_accepts_the_name_in_a_different_case() {
        // The server preserves the requested name's case in
        // practice, but the read path compares case-insensitively
        // and the create check must match it: an answer for
        // `New-Package` is the `new-package` that was asked for.
        let http = FakeHttp::new().with_post(
            "https://src.opensuse.org/api/v1/user/repos",
            &repo_json("geectl", "New-Package", None),
        );
        let created = client(&http)
            .repo_create(
                "new-package",
                &RepoCreateOptions::default(),
                &DryRun::new(false),
            )
            .unwrap()
            .expect("a non-dry-run create returns the repo");
        assert_eq!(created.name, "New-Package");
    }

    #[test]
    fn repo_create_validates_names_before_any_call() {
        let http = FakeHttp::new();
        let err = client(&http)
            .repo_create(
                "up/stream",
                &RepoCreateOptions::default(),
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        let options = RepoCreateOptions {
            default_branch: Some("a#b".to_string()),
            ..Default::default()
        };
        let err = client(&http)
            .repo_create("new-package", &options, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn repo_create_in_org_posts_to_the_org_endpoint() {
        // With an org the create goes to the org endpoint, with
        // the same body shape — and the answer is verified
        // against the org as well as the name.
        let http = FakeHttp::new().with_post(
            "https://src.opensuse.org/api/v1/orgs/pool/repos",
            &repo_json("pool", "new-package", None),
        );
        let options = RepoCreateOptions {
            org: Some("pool".to_string()),
            ..Default::default()
        };
        let created = client(&http)
            .repo_create("new-package", &options, &DryRun::new(false))
            .unwrap()
            .expect("a non-dry-run create returns the repo");
        assert_eq!(created.full_name, "pool/new-package");
        assert_eq!(created.owner.login, "pool");
        assert_eq!(
            http.post_calls(),
            vec![(
                "https://src.opensuse.org/api/v1/orgs/pool/repos".to_string(),
                r#"{"name":"new-package","private":false}"#.to_string(),
                true
            )]
        );
    }

    #[test]
    fn repo_create_in_org_response_with_another_owner_is_a_server_error() {
        // The org endpoint answered for a repo under another
        // account: the create did not do what was asked for.
        let http = FakeHttp::new().with_post(
            "https://src.opensuse.org/api/v1/orgs/pool/repos",
            &repo_json("geectl", "new-package", None),
        );
        let options = RepoCreateOptions {
            org: Some("pool".to_string()),
            ..Default::default()
        };
        let err = client(&http)
            .repo_create("new-package", &options, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.to_string().contains("owner geectl, not pool"),
            "the owner mismatch must name both owners; got {err}"
        );
    }

    #[test]
    fn repo_create_in_org_validates_the_org_name_before_any_call() {
        let http = FakeHttp::new();
        let options = RepoCreateOptions {
            org: Some("up/stream".to_string()),
            ..Default::default()
        };
        let err = client(&http)
            .repo_create("new-package", &options, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn repo_create_in_org_dry_run_names_the_org_and_creates_nothing() {
        let http = FakeHttp::new();
        let dry_run = DryRun::new(true);
        let options = RepoCreateOptions {
            org: Some("pool".to_string()),
            ..Default::default()
        };
        let result = client(&http)
            .repo_create("new-package", &options, &dry_run)
            .unwrap();
        assert_eq!(result, None);
        assert_eq!(
            dry_run.plan(),
            vec!["[dry-run] would: create repository pool/new-package (unverified: dry-run does not check the name is free)".to_string()]
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn repo_create_from_template_posts_the_generate_body_and_parses_the_created_repo() {
        let http = FakeHttp::new().with_post(
            "https://src.opensuse.org/api/v1/repos/pool/new_package/generate",
            &repo_json_branch("pool", "new-package", None, "main", false),
        );
        let options = RepoCreateFromTemplateOptions {
            private: false,
            description: Some("sources for a new package".to_string()),
        };
        let created = client(&http)
            .repo_create_from_template(
                "pool",
                "new_package",
                "pool",
                "new-package",
                &options,
                &DryRun::new(false),
            )
            .unwrap()
            .expect("a non-dry-run generate returns the repo");
        assert_eq!(created.full_name, "pool/new-package");
        // The new repo takes the template's default branch: no
        // branch is requested, and the response names it.
        assert_eq!(created.default_branch, "main");
        assert_eq!(
            http.post_calls(),
            vec![(
                "https://src.opensuse.org/api/v1/repos/pool/new_package/generate".to_string(),
                r#"{"owner":"pool","name":"new-package","private":false,"git_content":true,"description":"sources for a new package"}"#.to_string(),
                true
            )]
        );
    }

    #[test]
    fn repo_create_from_template_reads_the_repo_back_when_generate_leaves_the_default_branch_empty()
    {
        // The generate 201 does not name the default branch: Gitea
        // leaves it empty, so the created repo is read back to get
        // the branch the template's files landed on.
        let http = FakeHttp::new()
            .with_post(
                "https://src.opensuse.org/api/v1/repos/pool/new_package/generate",
                &repo_json_branch("pool", "new-package", None, "", false),
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/pool/new-package",
                &repo_json_branch("pool", "new-package", None, "main", false),
            );
        let created = client(&http)
            .repo_create_from_template(
                "pool",
                "new_package",
                "pool",
                "new-package",
                &RepoCreateFromTemplateOptions::default(),
                &DryRun::new(false),
            )
            .unwrap()
            .expect("a non-dry-run generate returns the repo");
        assert_eq!(created.full_name, "pool/new-package");
        assert_eq!(created.default_branch, "main");
        assert_eq!(
            http.get_calls(),
            vec![(
                "https://src.opensuse.org/api/v1/repos/pool/new-package".to_string(),
                true
            )]
        );
    }

    #[test]
    fn repo_create_from_template_read_back_failure_keeps_the_typed_status() {
        // The generate 201 leaves the default branch empty, so the
        // repo is read back — and the read fails with a 403: the
        // wrapped error keeps the typed status instead of dropping
        // it, so a downstream status check sees the 403.
        let http = FakeHttp::new()
            .with_post(
                "https://src.opensuse.org/api/v1/repos/pool/new_package/generate",
                &repo_json_branch("pool", "new-package", None, "", false),
            )
            .with_get_error_status(
                "https://src.opensuse.org/api/v1/repos/pool/new-package",
                ErrorKind::AuthFailed,
                403,
            );
        let err = client(&http)
            .repo_create_from_template(
                "pool",
                "new_package",
                "pool",
                "new-package",
                &RepoCreateFromTemplateOptions::default(),
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AuthFailed);
        assert_eq!(err.status(), Some(403));
        assert!(err.creation_proven());
        assert!(
            err.context
                .contains("could not be read back after creation"),
            "got {}",
            err.context
        );
    }

    #[test]
    fn repo_create_from_template_posts_the_default_options_body() {
        // Default options: only the owner, name, privacy flag and
        // git-content flag are sent — `description` is omitted
        // when unset, never sent as null.
        let http = FakeHttp::new().with_post(
            "https://src.opensuse.org/api/v1/repos/pool/new_package/generate",
            &repo_json_branch("pool", "new-package", None, "main", false),
        );
        let created = client(&http)
            .repo_create_from_template(
                "pool",
                "new_package",
                "pool",
                "new-package",
                &RepoCreateFromTemplateOptions::default(),
                &DryRun::new(false),
            )
            .unwrap()
            .expect("a non-dry-run generate returns the repo");
        assert_eq!(created.full_name, "pool/new-package");
        assert_eq!(
            http.post_calls(),
            vec![(
                "https://src.opensuse.org/api/v1/repos/pool/new_package/generate".to_string(),
                r#"{"owner":"pool","name":"new-package","private":false,"git_content":true}"#
                    .to_string(),
                true
            )]
        );
    }

    #[test]
    fn repo_create_from_template_dry_run_records_plan_and_creates_nothing() {
        let http = FakeHttp::new();
        let dry_run = DryRun::new(true);
        let result = client(&http)
            .repo_create_from_template(
                "pool",
                "new_package",
                "pool",
                "new-package",
                &RepoCreateFromTemplateOptions::default(),
                &dry_run,
            )
            .unwrap();
        assert_eq!(result, None);
        assert_eq!(
            dry_run.plan(),
            vec!["[dry-run] would: create repository pool/new-package from template pool/new_package (with git content) (unverified: dry-run does not check the template exists or the name is free)".to_string()]
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn repo_create_from_template_validates_names_before_any_call() {
        let http = FakeHttp::new();
        let err = client(&http)
            .repo_create_from_template(
                "up/stream",
                "new_package",
                "pool",
                "new-package",
                &RepoCreateFromTemplateOptions::default(),
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        let err = client(&http)
            .repo_create_from_template(
                "pool",
                "new_package",
                "up/stream",
                "new-package",
                &RepoCreateFromTemplateOptions::default(),
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn repo_create_from_template_response_naming_another_repo_is_a_server_error() {
        let http = FakeHttp::new().with_post(
            "https://src.opensuse.org/api/v1/repos/pool/new_package/generate",
            &repo_json_branch("pool", "other-package", None, "main", false),
        );
        let err = client(&http)
            .repo_create_from_template(
                "pool",
                "new_package",
                "pool",
                "new-package",
                &RepoCreateFromTemplateOptions::default(),
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn repo_create_from_template_response_with_another_owner_is_a_server_error() {
        let http = FakeHttp::new().with_post(
            "https://src.opensuse.org/api/v1/repos/pool/new_package/generate",
            &repo_json_branch("geectl", "new-package", None, "main", false),
        );
        let err = client(&http)
            .repo_create_from_template(
                "pool",
                "new_package",
                "pool",
                "new-package",
                &RepoCreateFromTemplateOptions::default(),
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn repo_create_from_template_response_with_another_privacy_is_a_server_error() {
        let http = FakeHttp::new().with_post(
            "https://src.opensuse.org/api/v1/repos/pool/new_package/generate",
            &repo_json_branch("pool", "new-package", None, "main", false),
        );
        let options = RepoCreateFromTemplateOptions {
            private: true,
            ..Default::default()
        };
        let err = client(&http)
            .repo_create_from_template(
                "pool",
                "new_package",
                "pool",
                "new-package",
                &options,
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    /// A repo JSON body with the given description and website,
    /// shaped like Gitea 1.24.7 answers: the edited repo the
    /// PATCH response carries.
    fn repo_json_with_meta(owner: &str, name: &str, description: &str, website: &str) -> String {
        format!(
            r#"{{"id": 7, "owner": {{"login": "{owner}", "future_field": 1}}, "name": "{name}", "full_name": "{owner}/{name}", "description": "{description}", "website": "{website}", "empty": false, "private": false, "fork": false, "parent": null, "future_field": "tolerated", "html_url": "{BASE}/{owner}/{name}", "ssh_url": "gitea@src.opensuse.org:{owner}/{name}.git", "clone_url": "{BASE}/{owner}/{name}.git", "default_branch": "factory", "created_at": "2026-11-21T00:00:00Z"}}"#
        )
    }

    #[test]
    fn repo_edit_patches_only_the_set_fields_and_parses_the_edited_repo() {
        let options = RepoEditOptions {
            description: Some("sources for a package".to_string()),
            website: Some("https://example.com/package".to_string()),
            ..Default::default()
        };
        let http = FakeHttp::new().with_patch(
            "https://src.opensuse.org/api/v1/repos/pool/systemd",
            &repo_json_with_meta(
                "pool",
                "systemd",
                "sources for a package",
                "https://example.com/package",
            ),
        );
        let edited = client(&http)
            .repo_edit("pool", "systemd", &options, &DryRun::new(false))
            .unwrap()
            .expect("a non-dry-run edit returns the repo");
        assert_eq!(edited.full_name, "pool/systemd");
        assert_eq!(edited.description.as_deref(), Some("sources for a package"));
        assert_eq!(
            edited.website.as_deref(),
            Some("https://example.com/package")
        );
        assert_eq!(
            http.patch_calls(),
            vec![(
                "https://src.opensuse.org/api/v1/repos/pool/systemd".to_string(),
                r#"{"description":"sources for a package","website":"https://example.com/package"}"#.to_string(),
                true
            )]
        );
    }

    #[test]
    fn repo_edit_posts_the_single_field_body() {
        // One field set: only it is sent — the other is omitted
        // when unset, never sent as null, so the server leaves it
        // alone.
        let options = RepoEditOptions {
            description: Some("sources for a package".to_string()),
            website: None,
            ..Default::default()
        };
        let http = FakeHttp::new().with_patch(
            "https://src.opensuse.org/api/v1/repos/pool/systemd",
            &repo_json_with_meta("pool", "systemd", "sources for a package", ""),
        );
        let edited = client(&http)
            .repo_edit("pool", "systemd", &options, &DryRun::new(false))
            .unwrap()
            .expect("a non-dry-run edit returns the repo");
        assert_eq!(edited.description.as_deref(), Some("sources for a package"));
        assert_eq!(
            http.patch_calls(),
            vec![(
                "https://src.opensuse.org/api/v1/repos/pool/systemd".to_string(),
                r#"{"description":"sources for a package"}"#.to_string(),
                true
            )]
        );
    }

    #[test]
    fn repo_edit_dry_run_records_plan_and_edits_nothing() {
        let options = RepoEditOptions {
            description: Some("sources for a package".to_string()),
            website: None,
            ..Default::default()
        };
        let http = FakeHttp::new();
        let dry_run = DryRun::new(true);
        let edited = client(&http)
            .repo_edit("pool", "systemd", &options, &dry_run)
            .unwrap();
        assert!(edited.is_none());
        assert!(http.patch_calls().is_empty());
        assert_eq!(
            dry_run.plan(),
            vec!["[dry-run] would: edit repository pool/systemd".to_string()]
        );
    }

    #[test]
    fn repo_edit_verifies_the_requested_fields() {
        // A server that silently kept the old description must not
        // report success.
        let options = RepoEditOptions {
            description: Some("sources for a package".to_string()),
            website: Some("https://example.com/package".to_string()),
            ..Default::default()
        };
        let http = FakeHttp::new().with_patch(
            "https://src.opensuse.org/api/v1/repos/pool/systemd",
            &repo_json_with_meta(
                "pool",
                "systemd",
                "old description",
                "https://example.com/package",
            ),
        );
        let err = client(&http)
            .repo_edit("pool", "systemd", &options, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        // And a kept website.
        let http = FakeHttp::new().with_patch(
            "https://src.opensuse.org/api/v1/repos/pool/systemd",
            &repo_json_with_meta(
                "pool",
                "systemd",
                "sources for a package",
                "https://example.com/old",
            ),
        );
        let err = client(&http)
            .repo_edit("pool", "systemd", &options, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn repo_edit_response_naming_another_repo_is_a_server_error() {
        let options = RepoEditOptions {
            description: Some("sources for a package".to_string()),
            website: None,
            ..Default::default()
        };
        let http = FakeHttp::new().with_patch(
            "https://src.opensuse.org/api/v1/repos/pool/systemd",
            &repo_json_with_meta("pool", "libstrophe", "sources for a package", ""),
        );
        let err = client(&http)
            .repo_edit("pool", "systemd", &options, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn repo_edit_needs_at_least_one_field() {
        let http = FakeHttp::new();
        let err = client(&http)
            .repo_edit(
                "pool",
                "systemd",
                &RepoEditOptions::default(),
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.to_string().contains("--clear"));
        assert!(http.patch_calls().is_empty());
    }

    #[test]
    fn repo_edit_refuses_an_empty_field() {
        let http = FakeHttp::new();
        let options = RepoEditOptions {
            description: Some(String::new()),
            website: None,
            ..Default::default()
        };
        let err = client(&http)
            .repo_edit("pool", "systemd", &options, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        let options = RepoEditOptions {
            description: None,
            website: Some(String::new()),
            ..Default::default()
        };
        let err = client(&http)
            .repo_edit("pool", "systemd", &options, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.patch_calls().is_empty());
    }

    #[test]
    fn repo_edit_clears_a_field_with_an_empty_string() {
        // A clear sends the field as an empty string — never as
        // null, never omitted — and the echoed empty value verifies.
        let options = RepoEditOptions {
            description: None,
            website: None,
            clear_description: true,
            ..Default::default()
        };
        let http = FakeHttp::new().with_patch(
            "https://src.opensuse.org/api/v1/repos/pool/systemd",
            &repo_json_with_meta("pool", "systemd", "", "https://example.com/systemd"),
        );
        let edited = client(&http)
            .repo_edit("pool", "systemd", &options, &DryRun::new(false))
            .unwrap()
            .expect("a non-dry-run edit returns the repo");
        assert_eq!(edited.description.as_deref(), Some(""));
        assert_eq!(
            edited.website.as_deref(),
            Some("https://example.com/systemd")
        );
        assert_eq!(
            http.patch_calls(),
            vec![(
                "https://src.opensuse.org/api/v1/repos/pool/systemd".to_string(),
                r#"{"description":""}"#.to_string(),
                true
            )]
        );
    }

    #[test]
    fn repo_edit_refuses_an_ignored_clear() {
        // A server that silently kept the old description after a
        // clear must not report success — same as a kept set field.
        let options = RepoEditOptions {
            description: None,
            website: None,
            clear_description: true,
            ..Default::default()
        };
        let http = FakeHttp::new().with_patch(
            "https://src.opensuse.org/api/v1/repos/pool/systemd",
            &repo_json_with_meta(
                "pool",
                "systemd",
                "old description",
                "https://example.com/systemd",
            ),
        );
        let err = client(&http)
            .repo_edit("pool", "systemd", &options, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        // And a kept website.
        let options = RepoEditOptions {
            description: None,
            website: None,
            clear_website: true,
            ..Default::default()
        };
        let http = FakeHttp::new().with_patch(
            "https://src.opensuse.org/api/v1/repos/pool/systemd",
            &repo_json_with_meta("pool", "systemd", "", "https://example.com/old"),
        );
        let err = client(&http)
            .repo_edit("pool", "systemd", &options, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn repo_edit_validates_names_before_any_call() {
        let options = RepoEditOptions {
            description: Some("sources for a package".to_string()),
            website: None,
            ..Default::default()
        };
        let http = FakeHttp::new();
        let err = client(&http)
            .repo_edit("po/ol", "systemd", &options, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        let err = client(&http)
            .repo_edit("pool", "sys/temd", &options, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.patch_calls().is_empty());
    }

    #[test]
    fn branch_list_parses_branches_and_paginates() {
        // pool/systemd's real branches: factory, slfo-main,
        // slfo-1.0 … — the first page is short, so the list ends
        // after one page.
        let sha = "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa";
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/repos/pool/systemd/branches?page=1&limit=50",
            &branch_list_json(&[
                branch_json("factory", sha, "OBS bridge sync", false),
                branch_json("slfo-main", sha, "OBS bridge sync", true),
                branch_json("slfo-1.0", sha, "OBS bridge sync", false),
            ]),
        );
        let branches = client(&http).branch_list("pool", "systemd").unwrap();
        assert_eq!(
            branches.iter().map(|b| b.name.as_str()).collect::<Vec<_>>(),
            vec!["factory", "slfo-main", "slfo-1.0"]
        );
        assert_eq!(branches[0].commit.id, sha);
        assert_eq!(branches[0].commit.message, "OBS bridge sync");
        assert!(!branches[0].protected);
        assert!(branches[1].protected);
    }

    #[test]
    fn branch_list_null_page_is_an_empty_list() {
        // Gitea answers a JSON `null` body for an empty list —
        // verified live on the branches endpoint of the empty
        // `pool/systemd` fixture repo. The list is empty, not an
        // error.
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/repos/pool/systemd/branches?page=1&limit=50",
            "null",
        );
        let branches = client(&http).branch_list("pool", "systemd").unwrap();
        assert!(branches.is_empty());
    }

    #[test]
    fn pool_branch_for_release_maps_leap_to_its_codestream() {
        assert_eq!(pool_branch_for_release("leap-16.0").unwrap(), "slfo-1.2");
        assert_eq!(pool_branch_for_release("leap-16.1").unwrap(), "slfo-1.3");
        assert_eq!(pool_branch_for_release("slfo-1.2").unwrap(), "slfo-1.2");
        assert_eq!(pool_branch_for_release("slfo-main").unwrap(), "slfo-main");
        assert_eq!(pool_branch_for_release("factory").unwrap(), "factory");
    }

    #[test]
    fn pool_branch_for_release_rejects_an_unknown_release() {
        assert!(pool_branch_for_release("leap-16.2").is_err());
        assert!(pool_branch_for_release("leap-15.6").is_err());
        assert!(pool_branch_for_release("").is_err());
        assert!(pool_branch_for_release("foo/bar").is_err());
        assert!(pool_branch_for_release("slfo-").is_err());
    }

    #[test]
    fn looks_like_commit_sha_accepts_abbreviated_shas() {
        assert!(looks_like_commit_sha(
            "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa"
        ));
        assert!(looks_like_commit_sha(
            "e490820bfabf010f5f267335067a52757aca72af"
        ));
        assert!(looks_like_commit_sha("e490820"));
        assert!(!looks_like_commit_sha("e49082"));
        assert!(!looks_like_commit_sha("main"));
        assert!(!looks_like_commit_sha("e49082g"));
        assert!(!looks_like_commit_sha(""));
    }

    #[test]
    fn looks_like_full_commit_sha_needs_a_full_sha() {
        assert!(looks_like_full_commit_sha(
            "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa"
        ));
        assert!(looks_like_full_commit_sha(
            "e490820bfabf010f5f267335067a52757aca72af"
        ));
        assert!(!looks_like_full_commit_sha("e490820"));
        assert!(!looks_like_full_commit_sha("main"));
    }

    #[test]
    fn looks_like_full_sha1_needs_a_40_hex_sha() {
        assert!(looks_like_full_sha1(
            "e490820bfabf010f5f267335067a52757aca72af"
        ));
        assert!(!looks_like_full_sha1(
            "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa"
        ));
        assert!(!looks_like_full_sha1("e490820"));
        assert!(!looks_like_full_sha1("main"));
    }

    #[test]
    fn pool_resolve_returns_the_pool_repo_branch_and_head() {
        let sha = "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa";
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/repos/pool/systemd/branches?page=1&limit=50",
            &branch_list_json(&[
                branch_json("factory", sha, "OBS bridge sync", false),
                branch_json("slfo-1.2", sha, "OBS bridge sync", true),
            ]),
        );
        let resolved = client(&http).pool_resolve("systemd", "leap-16.0").unwrap();
        assert_eq!(resolved.owner, "pool");
        assert_eq!(resolved.repo, "systemd");
        assert_eq!(resolved.branch, "slfo-1.2");
        assert_eq!(resolved.head, sha);
    }

    #[test]
    fn pool_resolve_names_the_available_branches_when_the_release_has_none() {
        let sha = "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa";
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/repos/pool/systemd/branches?page=1&limit=50",
            &branch_list_json(&[branch_json("factory", sha, "OBS bridge sync", false)]),
        );
        let err = client(&http)
            .pool_resolve("systemd", "leap-16.0")
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
        let message = err.to_string();
        assert!(
            message.contains("no branch slfo-1.2 on pool/systemd"),
            "message: {message}"
        );
        assert!(message.contains("factory"), "message: {message}");
    }

    #[test]
    fn pool_resolve_missing_repo_is_not_found() {
        let http = FakeHttp::new().with_get_error(
            "https://src.opensuse.org/api/v1/repos/pool/nosuchpackage/branches?page=1&limit=50",
            ErrorKind::NotFound,
        );
        let err = client(&http)
            .pool_resolve("nosuchpackage", "leap-16.0")
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
    }

    #[test]
    fn pool_resolve_empty_branch_list_names_no_branches() {
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/repos/pool/systemd/branches?page=1&limit=50",
            "null",
        );
        let err = client(&http)
            .pool_resolve("systemd", "leap-16.0")
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
        let message = err.to_string();
        assert!(
            message.contains("no branch slfo-1.2 on pool/systemd"),
            "message: {message}"
        );
        assert!(
            !message.contains("available branches"),
            "an empty branch list names no branches: {message}"
        );
        assert!(
            message.contains("the branch list came back empty"),
            "message: {message}"
        );
    }

    /// A git-tree JSON body, shaped like Gitea 1.24.7 answers for
    /// `GET /api/v1/repos/openSUSE/Leap/git/trees/{sha}` — the real
    /// top level of `openSUSE/Leap` at the `leap-16.1` head
    /// `4681fa13…`, fetched live: tree SHA `d0c6c7f9…`, truncated
    /// false. Directories carry `size` 0, as the server sends them.
    fn tree_json(truncated: bool) -> String {
        format!(
            r#"{{"sha": "d0c6c7f90b3073d4768ae8eebb4fb2431e467c4173b0540ff17b29443bede98d", "url": "https://src.opensuse.org/api/v1/repos/openSUSE/Leap/git/trees/d0c6c7f90b3073d4768ae8eebb4fb2431e467c4173b0540ff17b29443bede98d", "tree": [{{"path": ".gitea", "mode": "040000", "type": "tree", "size": 0, "sha": "d9d88efa9ba08b057d39be1afbb3a08e1f0d448fc2ea79c000cd8f1e8a972afd", "url": "https://src.opensuse.org/api/v1/repos/openSUSE/Leap/git/trees/d9d88efa9ba08b057d39be1afbb3a08e1f0d448fc2ea79c000cd8f1e8a972afd"}}, {{"path": ".gitattributes", "mode": "100644", "type": "blob", "size": 869, "sha": "d876a93587c1a9fc506eddd4139b8ed2cf73bd11718aae8a7c67e243144a01b0", "url": "https://src.opensuse.org/api/v1/repos/openSUSE/Leap/git/blobs/d876a93587c1a9fc506eddd4139b8ed2cf73bd11718aae8a7c67e243144a01b0"}}, {{"path": ".gitignore", "mode": "100644", "type": "blob", "size": 33, "sha": "8b731c36e6ed8ff156667c50cd932fbfa144e0ac90f5c0341625787cca0fbf1e", "url": "https://src.opensuse.org/api/v1/repos/openSUSE/Leap/git/blobs/8b731c36e6ed8ff156667c50cd932fbfa144e0ac90f5c0341625787cca0fbf1e"}}], "truncated": {truncated}}}"#
        )
    }

    #[test]
    fn repo_tree_parses_entries() {
        let sha = "4681fa1363c6d1a2218eab370c698ad4532efb14455e149f48d7882f95dc4c68";
        let http = FakeHttp::new().with_get(
            &format!("https://src.opensuse.org/api/v1/repos/openSUSE/Leap/git/trees/{sha}"),
            &tree_json(false),
        );
        let tree = client(&http)
            .repo_tree("openSUSE", "Leap", sha, false)
            .unwrap();
        assert_eq!(
            tree.sha,
            "d0c6c7f90b3073d4768ae8eebb4fb2431e467c4173b0540ff17b29443bede98d"
        );
        assert!(!tree.truncated);
        assert_eq!(tree.entries.len(), 3);
        assert_eq!(tree.entries[0].path, ".gitea");
        assert_eq!(tree.entries[0].entry_type, "tree");
        assert_eq!(tree.entries[0].mode, "040000");
        assert_eq!(tree.entries[0].size, Some(0));
        assert_eq!(
            tree.entries[0].sha,
            "d9d88efa9ba08b057d39be1afbb3a08e1f0d448fc2ea79c000cd8f1e8a972afd"
        );
        assert_eq!(tree.entries[1].path, ".gitattributes");
        assert_eq!(tree.entries[1].entry_type, "blob");
        assert_eq!(tree.entries[1].size, Some(869));
        assert_eq!(tree.entries[2].path, ".gitignore");
        assert_eq!(tree.entries[2].size, Some(33));
    }

    #[test]
    fn repo_tree_reads_a_project_scmsync_repo() {
        let sha = "4681fa1363c6d1a2218eab370c698ad4532efb14455e149f48d7882f95dc4c68";
        let http = FakeHttp::new().with_get(
            &format!("https://src.opensuse.org/api/v1/repos/devel:foo/systemd/git/trees/{sha}"),
            &tree_json(false),
        );
        let tree = client(&http)
            .repo_tree("devel:foo", "systemd", sha, false)
            .unwrap();
        assert_eq!(tree.entries.len(), 3);
        assert_eq!(
            http.get_calls(),
            vec![(
                format!("https://src.opensuse.org/api/v1/repos/devel:foo/systemd/git/trees/{sha}"),
                true
            )]
        );
    }

    #[test]
    fn repo_tree_recursive_passes_recursive_1() {
        let sha = "4681fa1363c6d1a2218eab370c698ad4532efb14455e149f48d7882f95dc4c68";
        let http = FakeHttp::new().with_get(
            &format!(
                "https://src.opensuse.org/api/v1/repos/openSUSE/Leap/git/trees/{sha}?recursive=1"
            ),
            &tree_json(false),
        );
        let tree = client(&http)
            .repo_tree("openSUSE", "Leap", sha, true)
            .unwrap();
        assert_eq!(tree.entries.len(), 3);
    }

    #[test]
    fn repo_tree_refuses_a_branch_name() {
        let http = FakeHttp::new();
        let err = client(&http)
            .repo_tree("openSUSE", "Leap", "leap-16.1", false)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn repo_tree_refuses_an_abbreviated_sha() {
        // The tree read needs a full SHA: an abbreviation is
        // refused client-side, like a branch name.
        let http = FakeHttp::new();
        let err = client(&http)
            .repo_tree("openSUSE", "Leap", "e490820", false)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn repo_tree_rejects_a_garbage_tree_sha() {
        let sha = "4681fa1363c6d1a2218eab370c698ad4532efb14455e149f48d7882f95dc4c68";
        let http = FakeHttp::new().with_get(
            &format!("https://src.opensuse.org/api/v1/repos/openSUSE/Leap/git/trees/{sha}"),
            r#"{"sha": "xyz", "tree": [], "truncated": false}"#,
        );
        let err = client(&http)
            .repo_tree("openSUSE", "Leap", sha, false)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn repo_tree_rejects_a_malformed_blob_entry_sha() {
        // A blob entry whose SHA is not a full hex SHA is a
        // malformed server response, never a public-argument
        // error: the listing hands the SHA to the blob read,
        // whose client-side validation would otherwise report
        // the server's bad value as the caller's InvalidInput.
        let sha = "4681fa1363c6d1a2218eab370c698ad4532efb14455e149f48d7882f95dc4c68";
        let http = FakeHttp::new().with_get(
            &format!("https://src.opensuse.org/api/v1/repos/openSUSE/Leap/git/trees/{sha}"),
            r#"{"sha": "d0c6c7f90b3073d4768ae8eebb4fb2431e467c4173b0540ff17b29443bede98d", "tree": [{"path": "foo.spec", "mode": "100644", "type": "blob", "size": 5, "sha": "xyz"}], "truncated": false}"#,
        );
        let err = client(&http)
            .repo_tree("openSUSE", "Leap", sha, false)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn repo_tree_rejects_a_malformed_subtree_entry_sha() {
        // The same holds for a subtree entry: its SHA walks the
        // subdir down, and a malformed one must read as a server
        // response error before it reaches the subtree read.
        let sha = "4681fa1363c6d1a2218eab370c698ad4532efb14455e149f48d7882f95dc4c68";
        let http = FakeHttp::new().with_get(
            &format!("https://src.opensuse.org/api/v1/repos/openSUSE/Leap/git/trees/{sha}"),
            r#"{"sha": "d0c6c7f90b3073d4768ae8eebb4fb2431e467c4173b0540ff17b29443bede98d", "tree": [{"path": "subdir", "mode": "040000", "type": "tree", "size": 0, "sha": "xyz"}], "truncated": false}"#,
        );
        let err = client(&http)
            .repo_tree("openSUSE", "Leap", sha, false)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn repo_tree_malformed_entry_sha_error_flattens_the_sha() {
        // The malformed SHA carries a line break: the error
        // flattens it instead of handing the terminal a second
        // line.
        let sha = "4681fa1363c6d1a2218eab370c698ad4532efb14455e149f48d7882f95dc4c68";
        let http = FakeHttp::new().with_get(
            &format!("https://src.opensuse.org/api/v1/repos/openSUSE/Leap/git/trees/{sha}"),
            r#"{"sha": "d0c6c7f90b3073d4768ae8eebb4fb2431e467c4173b0540ff17b29443bede98d", "tree": [{"path": "foo.spec", "mode": "100644", "type": "blob", "size": 5, "sha": "bad\nsha"}], "truncated": false}"#,
        );
        let err = client(&http)
            .repo_tree("openSUSE", "Leap", sha, false)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(!err.to_string().contains('\n'), "{err}");
    }

    #[test]
    fn repo_tree_stops_at_page_one() {
        // Page one is truncated, but the paginated read never
        // fetches a later page: the returned tree is page one
        // exactly as the server answered it, so a later auth,
        // rate-limit, or other failure can never hide as
        // truncation, and a successful later page can never alter
        // the returned entries.
        let sha = "4681fa1363c6d1a2218eab370c698ad4532efb14455e149f48d7882f95dc4c68";
        let http = FakeHttp::new()
            .with_get(
                &format!("https://src.opensuse.org/api/v1/repos/openSUSE/Leap/git/trees/{sha}"),
                &tree_json(true),
            )
            .with_get_error(
                &format!(
                    "https://src.opensuse.org/api/v1/repos/openSUSE/Leap/git/trees/{sha}?page=2"
                ),
                ErrorKind::ServerError,
            );
        let tree = client(&http)
            .repo_tree("openSUSE", "Leap", sha, false)
            .unwrap();
        assert!(tree.truncated);
        assert_eq!(tree.entries.len(), 3);
        assert_eq!(tree.entries[0].path, ".gitea");
        assert_eq!(http.get_calls().len(), 1);
    }

    #[test]
    fn repo_tree_all_follows_pagination_while_truncated() {
        // Page one is truncated, so the paginated read follows
        // to page two: the entries join and the returned tree is
        // complete.
        let sha = "4681fa1363c6d1a2218eab370c698ad4532efb14455e149f48d7882f95dc4c68";
        let http = FakeHttp::new()
            .with_get(
                &format!("https://src.opensuse.org/api/v1/repos/openSUSE/Leap/git/trees/{sha}"),
                &tree_json(true),
            )
            .with_get(
                &format!(
                    "https://src.opensuse.org/api/v1/repos/openSUSE/Leap/git/trees/{sha}?page=2"
                ),
                r#"{"sha": "d0c6c7f90b3073d4768ae8eebb4fb2431e467c4173b0540ff17b29443bede98d", "tree": [{"path": "extra", "mode": "100644", "type": "blob", "size": 1, "sha": "e9d88efa9ba08b057d39be1afbb3a08e1f0d448fc2ea79c000cd8f1e8a972afd"}], "truncated": false}"#,
            );
        let listing = client(&http)
            .repo_tree_all_with_reason("openSUSE", "Leap", sha, false)
            .unwrap();
        assert!(!listing.tree.truncated);
        assert_eq!(listing.truncated_reason, None);
        assert_eq!(listing.tree.entries.len(), 4);
        assert_eq!(listing.tree.entries[3].path, "extra");
    }

    #[test]
    fn repo_tree_all_returns_a_truncated_listing_at_the_page_bound() {
        // Ten truncated pages: the paginated read stops at the
        // bound with the entries so far and `truncated` set, and
        // never fetches page eleven.
        let sha = "4681fa1363c6d1a2218eab370c698ad4532efb14455e149f48d7882f95dc4c68";
        let mut http = FakeHttp::new();
        for page in 1..=10u32 {
            let url = if page == 1 {
                format!("https://src.opensuse.org/api/v1/repos/openSUSE/Leap/git/trees/{sha}")
            } else {
                format!(
                    "https://src.opensuse.org/api/v1/repos/openSUSE/Leap/git/trees/{sha}?page={page}"
                )
            };
            let body = format!(
                r#"{{"sha": "d0c6c7f90b3073d4768ae8eebb4fb2431e467c4173b0540ff17b29443bede98d", "tree": [{{"path": "p{page}", "mode": "100644", "type": "blob", "size": 1, "sha": "e9d88efa9ba08b057d39be1afbb3a08e1f0d448fc2ea79c000cd8f1e8a972afd"}}], "truncated": true}}"#
            );
            http = http.with_get(&url, &body);
        }
        let listing = client(&http)
            .repo_tree_all_with_reason("openSUSE", "Leap", sha, false)
            .unwrap();
        assert!(listing.tree.truncated);
        assert_eq!(
            listing.truncated_reason,
            Some(TruncationReason::PageBound { page: 10 })
        );
        assert_eq!(listing.tree.entries.len(), 10);
        assert_eq!(http.get_calls().len(), 10);
    }

    #[test]
    fn repo_tree_complete_errors_at_the_page_bound() {
        // Ten truncated pages: the strict read errors at the
        // bound instead of returning the entries so far — the
        // validation path must never judge a cut tree — and
        // never fetches page eleven.
        let sha = "4681fa1363c6d1a2218eab370c698ad4532efb14455e149f48d7882f95dc4c68";
        let mut http = FakeHttp::new();
        for page in 1..=10u32 {
            let url = if page == 1 {
                format!("https://src.opensuse.org/api/v1/repos/openSUSE/Leap/git/trees/{sha}")
            } else {
                format!(
                    "https://src.opensuse.org/api/v1/repos/openSUSE/Leap/git/trees/{sha}?page={page}"
                )
            };
            let body = format!(
                r#"{{"sha": "d0c6c7f90b3073d4768ae8eebb4fb2431e467c4173b0540ff17b29443bede98d", "tree": [{{"path": "p{page}", "mode": "100644", "type": "blob", "size": 1, "sha": "e9d88efa9ba08b057d39be1afbb3a08e1f0d448fc2ea79c000cd8f1e8a972afd"}}], "truncated": true}}"#
            );
            http = http.with_get(&url, &body);
        }
        let err = client(&http)
            .repo_tree_complete("openSUSE", "Leap", sha, false)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(err.to_string().contains("10-page bound"), "{err}");
        assert_eq!(http.get_calls().len(), 10);
    }

    #[test]
    fn repo_tree_complete_errors_when_a_later_page_fails() {
        // Page one is truncated, but page two fails: the strict
        // read errors instead of returning a partial listing —
        // the validation path must never judge a cut tree.
        let sha = "4681fa1363c6d1a2218eab370c698ad4532efb14455e149f48d7882f95dc4c68";
        let http = FakeHttp::new()
            .with_get(
                &format!("https://src.opensuse.org/api/v1/repos/openSUSE/Leap/git/trees/{sha}"),
                &tree_json(true),
            )
            .with_get_error(
                &format!(
                    "https://src.opensuse.org/api/v1/repos/openSUSE/Leap/git/trees/{sha}?page=2"
                ),
                ErrorKind::ServerError,
            );
        let err = client(&http)
            .repo_tree_complete("openSUSE", "Leap", sha, false)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn repo_tree_all_returns_the_first_page_when_a_later_page_fails() {
        // Page one is truncated, but page two fails: the lenient
        // paginated read keeps the entries so far with
        // `truncated` set.
        let sha = "4681fa1363c6d1a2218eab370c698ad4532efb14455e149f48d7882f95dc4c68";
        let http = FakeHttp::new()
            .with_get(
                &format!("https://src.opensuse.org/api/v1/repos/openSUSE/Leap/git/trees/{sha}"),
                &tree_json(true),
            )
            .with_get_error(
                &format!(
                    "https://src.opensuse.org/api/v1/repos/openSUSE/Leap/git/trees/{sha}?page=2"
                ),
                ErrorKind::ServerError,
            );
        let listing = client(&http)
            .repo_tree_all_with_reason("openSUSE", "Leap", sha, false)
            .unwrap();
        assert!(listing.tree.truncated);
        assert_eq!(
            listing.truncated_reason,
            Some(TruncationReason::PageFetchFailed {
                page: 2,
                kind: ErrorKind::ServerError
            })
        );
        assert_eq!(listing.tree.entries.len(), 3);
        assert_eq!(listing.tree.entries[0].path, ".gitea");
    }

    #[test]
    fn repo_tree_all_carries_the_fetch_error_kind() {
        // Page one is truncated, but page two fails with an auth
        // error: the lenient read keeps the first page, and the
        // returned tree carries the original kind — an auth
        // failure reads as auth, not as a page cap.
        let sha = "4681fa1363c6d1a2218eab370c698ad4532efb14455e149f48d7882f95dc4c68";
        let http = FakeHttp::new()
            .with_get(
                &format!("https://src.opensuse.org/api/v1/repos/openSUSE/Leap/git/trees/{sha}"),
                &tree_json(true),
            )
            .with_get_error(
                &format!(
                    "https://src.opensuse.org/api/v1/repos/openSUSE/Leap/git/trees/{sha}?page=2"
                ),
                ErrorKind::AuthFailed,
            );
        let listing = client(&http)
            .repo_tree_all_with_reason("openSUSE", "Leap", sha, false)
            .unwrap();
        assert!(listing.tree.truncated);
        assert_eq!(listing.tree.entries.len(), 3);
        assert_eq!(
            listing.truncated_reason,
            Some(TruncationReason::PageFetchFailed {
                page: 2,
                kind: ErrorKind::AuthFailed
            })
        );
    }

    #[test]
    fn repo_tree_complete_rejects_a_tree_sha_that_changes_across_pages() {
        // Page two names another tree: a server error, like a
        // blob read that answers for another blob.
        let sha = "4681fa1363c6d1a2218eab370c698ad4532efb14455e149f48d7882f95dc4c68";
        let http = FakeHttp::new()
            .with_get(
                &format!("https://src.opensuse.org/api/v1/repos/openSUSE/Leap/git/trees/{sha}"),
                &tree_json(true),
            )
            .with_get(
                &format!(
                    "https://src.opensuse.org/api/v1/repos/openSUSE/Leap/git/trees/{sha}?page=2"
                ),
                r#"{"sha": "a0c6c7f90b3073d4768ae8eebb4fb2431e467c4173b0540ff17b29443bede98d", "tree": [], "truncated": false}"#,
            );
        let err = client(&http)
            .repo_tree_complete("openSUSE", "Leap", sha, false)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(err.to_string().contains("page 2"), "{err}");
    }

    #[test]
    fn repo_tree_all_returns_the_first_page_when_a_later_page_names_another_tree() {
        // Page two names another tree: the lenient paginated
        // read keeps the verified first page with `truncated`
        // set — while the strict read above refuses the mismatch.
        let sha = "4681fa1363c6d1a2218eab370c698ad4532efb14455e149f48d7882f95dc4c68";
        let http = FakeHttp::new()
            .with_get(
                &format!("https://src.opensuse.org/api/v1/repos/openSUSE/Leap/git/trees/{sha}"),
                &tree_json(true),
            )
            .with_get(
                &format!(
                    "https://src.opensuse.org/api/v1/repos/openSUSE/Leap/git/trees/{sha}?page=2"
                ),
                r#"{"sha": "a0c6c7f90b3073d4768ae8eebb4fb2431e467c4173b0540ff17b29443bede98d", "tree": [], "truncated": false}"#,
            );
        let listing = client(&http)
            .repo_tree_all_with_reason("openSUSE", "Leap", sha, false)
            .unwrap();
        assert!(listing.tree.truncated);
        assert_eq!(
            listing.truncated_reason,
            Some(TruncationReason::TreeChanged { page: 2 })
        );
        assert_eq!(listing.tree.entries.len(), 3);
        assert_eq!(listing.tree.entries[0].path, ".gitea");
    }

    /// A git-tree JSON body with `count` entries and, when
    /// `total` is set, the advertised `total_count`, for the
    /// paged-read tests: the entries are
    /// named `e{start}`, `e{start + 1}`, ... in server order, so
    /// successive pages name distinct paths like a real listing.
    /// The parse only checks each SHA is a full hex SHA, so every
    /// entry carries the same fixed blob SHA.
    fn tree_page_json(start: usize, count: usize, truncated: bool, total: Option<u64>) -> String {
        let mut body = String::from(
            "{\"sha\": \"d0c6c7f90b3073d4768ae8eebb4fb2431e467c4173b0540ff17b29443bede98d\", \"tree\": [",
        );
        for index in start..start + count {
            if index > start {
                body.push(',');
            }
            body.push_str(&format!(
                "{{\"path\": \"e{index}\", \"mode\": \"100644\", \"type\": \"blob\", \"size\": 1, \"sha\": \"e9d88efa9ba08b057d39be1afbb3a08e1f0d448fc2ea79c000cd8f1e8a972afd\"}}"
            ));
        }
        match total {
            Some(total) => body.push_str(&format!(
                "], \"truncated\": {truncated}, \"total_count\": {total}}}"
            )),
            None => body.push_str(&format!("], \"truncated\": {truncated}}}")),
        }
        body
    }

    #[test]
    fn repo_tree_complete_errors_on_a_short_listing_after_an_empty_continuation() {
        // Page one is truncated with three of four entries; page
        // two is the out-of-range continuation — empty, with
        // `truncated: false` and the full total — so one entry is
        // still missing. The strict read errors instead of
        // returning the short prefix as complete.
        let sha = "4681fa1363c6d1a2218eab370c698ad4532efb14455e149f48d7882f95dc4c68";
        let http = FakeHttp::new()
            .with_get(
                &format!("https://src.opensuse.org/api/v1/repos/openSUSE/Leap/git/trees/{sha}"),
                &tree_page_json(0, 3, true, Some(4)),
            )
            .with_get(
                &format!(
                    "https://src.opensuse.org/api/v1/repos/openSUSE/Leap/git/trees/{sha}?page=2"
                ),
                &tree_page_json(0, 0, false, Some(4)),
            );
        let err = client(&http)
            .repo_tree_complete("openSUSE", "Leap", sha, false)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.to_string()
                .contains("advertises 4 entries but 3 were read"),
            "{err}"
        );
        assert_eq!(http.get_calls().len(), 2);
    }

    #[test]
    fn repo_tree_all_returns_a_short_listing_flagged_truncated() {
        // The same short listing, leniently: the entries so far
        // return with `truncated` set, never as a complete listing.
        let sha = "4681fa1363c6d1a2218eab370c698ad4532efb14455e149f48d7882f95dc4c68";
        let http = FakeHttp::new()
            .with_get(
                &format!("https://src.opensuse.org/api/v1/repos/openSUSE/Leap/git/trees/{sha}"),
                &tree_page_json(0, 3, true, Some(4)),
            )
            .with_get(
                &format!(
                    "https://src.opensuse.org/api/v1/repos/openSUSE/Leap/git/trees/{sha}?page=2"
                ),
                &tree_page_json(0, 0, false, Some(4)),
            );
        let listing = client(&http)
            .repo_tree_all_with_reason("openSUSE", "Leap", sha, false)
            .unwrap();
        assert!(listing.tree.truncated);
        assert_eq!(
            listing.truncated_reason,
            Some(TruncationReason::ShortListing { page: 2 })
        );
        assert_eq!(listing.tree.entries.len(), 3);
        assert_eq!(http.get_calls().len(), 2);
    }

    #[test]
    fn repo_tree_complete_accepts_normal_exhaustion() {
        // Gitea leaves `truncated: true` on the last nonempty
        // page of a multi-page tree: page two carries the last
        // entry and still says truncated, and page three is the
        // empty out-of-range continuation. The entries read match
        // the advertised total, so the listing is complete.
        let sha = "4681fa1363c6d1a2218eab370c698ad4532efb14455e149f48d7882f95dc4c68";
        let http = FakeHttp::new()
            .with_get(
                &format!("https://src.opensuse.org/api/v1/repos/openSUSE/Leap/git/trees/{sha}"),
                &tree_page_json(0, 3, true, Some(4)),
            )
            .with_get(
                &format!(
                    "https://src.opensuse.org/api/v1/repos/openSUSE/Leap/git/trees/{sha}?page=2"
                ),
                &tree_page_json(3, 1, true, Some(4)),
            )
            .with_get(
                &format!(
                    "https://src.opensuse.org/api/v1/repos/openSUSE/Leap/git/trees/{sha}?page=3"
                ),
                &tree_page_json(0, 0, false, Some(4)),
            );
        let tree = client(&http)
            .repo_tree_complete("openSUSE", "Leap", sha, false)
            .unwrap();
        assert!(!tree.truncated);
        assert_eq!(tree.entries.len(), 4);
        let paths: Vec<&str> = tree
            .entries
            .iter()
            .map(|entry| entry.path.as_str())
            .collect();
        assert_eq!(paths, ["e0", "e1", "e2", "e3"]);
        assert_eq!(http.get_calls().len(), 3);
    }

    #[test]
    fn repo_tree_complete_accepts_an_empty_first_page() {
        // An empty tree answers empty on page one with
        // `truncated: false` and a total of zero: a valid empty
        // tree, not a short listing.
        let sha = "4681fa1363c6d1a2218eab370c698ad4532efb14455e149f48d7882f95dc4c68";
        let http = FakeHttp::new().with_get(
            &format!("https://src.opensuse.org/api/v1/repos/openSUSE/Leap/git/trees/{sha}"),
            &tree_page_json(0, 0, false, Some(0)),
        );
        let tree = client(&http)
            .repo_tree_complete("openSUSE", "Leap", sha, false)
            .unwrap();
        assert!(!tree.truncated);
        assert!(tree.entries.is_empty());
        assert_eq!(http.get_calls().len(), 1);
    }

    #[test]
    fn repo_tree_complete_errors_on_a_short_first_page() {
        // The total check is not continuation-only: page one
        // already says `truncated: false` while advertising three
        // entries and carrying one, so the strict read refuses it
        // as a partial listing without fetching further.
        let sha = "4681fa1363c6d1a2218eab370c698ad4532efb14455e149f48d7882f95dc4c68";
        let http = FakeHttp::new().with_get(
            &format!("https://src.opensuse.org/api/v1/repos/openSUSE/Leap/git/trees/{sha}"),
            &tree_page_json(0, 1, false, Some(3)),
        );
        let err = client(&http)
            .repo_tree_complete("openSUSE", "Leap", sha, false)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.to_string()
                .contains("advertises 3 entries but 1 were read"),
            "{err}"
        );
        assert_eq!(http.get_calls().len(), 1);
    }

    #[test]
    fn repo_tree_all_returns_a_short_first_page_flagged_truncated() {
        // The same short first page, leniently: the one entry
        // returns with `truncated` set.
        let sha = "4681fa1363c6d1a2218eab370c698ad4532efb14455e149f48d7882f95dc4c68";
        let http = FakeHttp::new().with_get(
            &format!("https://src.opensuse.org/api/v1/repos/openSUSE/Leap/git/trees/{sha}"),
            &tree_page_json(0, 1, false, Some(3)),
        );
        let listing = client(&http)
            .repo_tree_all_with_reason("openSUSE", "Leap", sha, false)
            .unwrap();
        assert!(listing.tree.truncated);
        assert_eq!(
            listing.truncated_reason,
            Some(TruncationReason::ShortListing { page: 1 })
        );
        assert_eq!(listing.tree.entries.len(), 1);
        assert_eq!(http.get_calls().len(), 1);
    }

    #[test]
    fn repo_tree_complete_errors_on_an_overfull_first_page() {
        // Page one advertises two entries and carries three:
        // the page itself is malformed, so the strict read
        // refuses it rather than judging a cut tree.
        let sha = "4681fa1363c6d1a2218eab370c698ad4532efb14455e149f48d7882f95dc4c68";
        let http = FakeHttp::new().with_get(
            &format!("https://src.opensuse.org/api/v1/repos/openSUSE/Leap/git/trees/{sha}"),
            &tree_page_json(0, 3, false, Some(2)),
        );
        let err = client(&http)
            .repo_tree_complete("openSUSE", "Leap", sha, false)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.to_string()
                .contains("page 1 supplies 3 entries but advertises 2"),
            "{err}"
        );
        assert_eq!(http.get_calls().len(), 1);
    }

    #[test]
    fn repo_tree_all_errors_on_an_overfull_first_page() {
        // The same over-full first page, leniently: it still
        // fails — there is no verified prefix to return, so the
        // lenient read must not hand back the whole invalid page
        // flagged truncated.
        let sha = "4681fa1363c6d1a2218eab370c698ad4532efb14455e149f48d7882f95dc4c68";
        let http = FakeHttp::new().with_get(
            &format!("https://src.opensuse.org/api/v1/repos/openSUSE/Leap/git/trees/{sha}"),
            &tree_page_json(0, 3, false, Some(2)),
        );
        let err = client(&http)
            .repo_tree_all("openSUSE", "Leap", sha, false)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.to_string()
                .contains("page 1 supplies 3 entries but advertises 2"),
            "{err}"
        );
        assert_eq!(http.get_calls().len(), 1);
    }

    #[test]
    fn repo_tree_all_errors_on_an_overfull_first_page_without_fetching_further() {
        // The over-full first page also says `truncated`, so a
        // continuation exists — but the count is validated before
        // anything is retained, so no second page is fetched.
        let sha = "4681fa1363c6d1a2218eab370c698ad4532efb14455e149f48d7882f95dc4c68";
        let http = FakeHttp::new().with_get(
            &format!("https://src.opensuse.org/api/v1/repos/openSUSE/Leap/git/trees/{sha}"),
            &tree_page_json(0, 3, true, Some(2)),
        );
        let err = client(&http)
            .repo_tree_all("openSUSE", "Leap", sha, false)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.to_string()
                .contains("page 1 supplies 3 entries but advertises 2"),
            "{err}"
        );
        assert_eq!(http.get_calls().len(), 1);
    }

    #[test]
    fn repo_tree_complete_errors_on_a_smaller_terminal_total() {
        // Page one advertises four entries and carries three;
        // the empty continuation advertises three instead. The
        // smaller terminal total must not mark the short listing
        // complete: the first advertised total stands.
        let sha = "4681fa1363c6d1a2218eab370c698ad4532efb14455e149f48d7882f95dc4c68";
        let http = FakeHttp::new()
            .with_get(
                &format!("https://src.opensuse.org/api/v1/repos/openSUSE/Leap/git/trees/{sha}"),
                &tree_page_json(0, 3, true, Some(4)),
            )
            .with_get(
                &format!(
                    "https://src.opensuse.org/api/v1/repos/openSUSE/Leap/git/trees/{sha}?page=2"
                ),
                &tree_page_json(0, 0, false, Some(3)),
            );
        let err = client(&http)
            .repo_tree_complete("openSUSE", "Leap", sha, false)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.to_string()
                .contains("page 2 advertises 3 entries, an earlier page advertised 4"),
            "{err}"
        );
        assert_eq!(http.get_calls().len(), 2);
    }

    #[test]
    fn repo_tree_all_keeps_the_prefix_on_a_smaller_terminal_total() {
        // The same inconsistent terminal total, leniently: the
        // verified first page returns flagged truncated.
        let sha = "4681fa1363c6d1a2218eab370c698ad4532efb14455e149f48d7882f95dc4c68";
        let http = FakeHttp::new()
            .with_get(
                &format!("https://src.opensuse.org/api/v1/repos/openSUSE/Leap/git/trees/{sha}"),
                &tree_page_json(0, 3, true, Some(4)),
            )
            .with_get(
                &format!(
                    "https://src.opensuse.org/api/v1/repos/openSUSE/Leap/git/trees/{sha}?page=2"
                ),
                &tree_page_json(0, 0, false, Some(3)),
            );
        let listing = client(&http)
            .repo_tree_all_with_reason("openSUSE", "Leap", sha, false)
            .unwrap();
        assert!(listing.tree.truncated);
        assert_eq!(
            listing.truncated_reason,
            Some(TruncationReason::TotalMismatch { page: 2 })
        );
        let paths: Vec<&str> = listing
            .tree
            .entries
            .iter()
            .map(|entry| entry.path.as_str())
            .collect();
        assert_eq!(paths, ["e0", "e1", "e2"]);
        assert_eq!(http.get_calls().len(), 2);
    }

    #[test]
    fn repo_tree_complete_errors_on_an_overlapping_page() {
        // Page two repeats e2: counting it again would reach
        // the advertised total of four with only three distinct
        // paths, so the strict read refuses the overlap.
        let sha = "4681fa1363c6d1a2218eab370c698ad4532efb14455e149f48d7882f95dc4c68";
        let http = FakeHttp::new()
            .with_get(
                &format!("https://src.opensuse.org/api/v1/repos/openSUSE/Leap/git/trees/{sha}"),
                &tree_page_json(0, 3, true, Some(4)),
            )
            .with_get(
                &format!(
                    "https://src.opensuse.org/api/v1/repos/openSUSE/Leap/git/trees/{sha}?page=2"
                ),
                &tree_page_json(2, 1, false, Some(4)),
            );
        let err = client(&http)
            .repo_tree_complete("openSUSE", "Leap", sha, false)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.to_string().contains("page 2 repeats entry path"),
            "{err}"
        );
        assert_eq!(http.get_calls().len(), 2);
    }

    #[test]
    fn repo_tree_all_keeps_the_prefix_on_an_overlapping_page() {
        // The same overlapping page, leniently: the verified
        // first page returns flagged truncated, the repeated
        // entry never joins the listing.
        let sha = "4681fa1363c6d1a2218eab370c698ad4532efb14455e149f48d7882f95dc4c68";
        let http = FakeHttp::new()
            .with_get(
                &format!("https://src.opensuse.org/api/v1/repos/openSUSE/Leap/git/trees/{sha}"),
                &tree_page_json(0, 3, true, Some(4)),
            )
            .with_get(
                &format!(
                    "https://src.opensuse.org/api/v1/repos/openSUSE/Leap/git/trees/{sha}?page=2"
                ),
                &tree_page_json(2, 1, false, Some(4)),
            );
        let listing = client(&http)
            .repo_tree_all_with_reason("openSUSE", "Leap", sha, false)
            .unwrap();
        assert!(listing.tree.truncated);
        assert_eq!(
            listing.truncated_reason,
            Some(TruncationReason::RepeatedPath { page: 2 })
        );
        let paths: Vec<&str> = listing
            .tree
            .entries
            .iter()
            .map(|entry| entry.path.as_str())
            .collect();
        assert_eq!(paths, ["e0", "e1", "e2"]);
        assert_eq!(http.get_calls().len(), 2);
    }

    #[test]
    fn repo_tree_complete_errors_on_a_page_past_the_advertised_total() {
        // Page two carries two fresh entries against a total of
        // four with three already read: the listing cannot hold
        // five distinct entries, so the strict read refuses it.
        let sha = "4681fa1363c6d1a2218eab370c698ad4532efb14455e149f48d7882f95dc4c68";
        let http = FakeHttp::new()
            .with_get(
                &format!("https://src.opensuse.org/api/v1/repos/openSUSE/Leap/git/trees/{sha}"),
                &tree_page_json(0, 3, true, Some(4)),
            )
            .with_get(
                &format!(
                    "https://src.opensuse.org/api/v1/repos/openSUSE/Leap/git/trees/{sha}?page=2"
                ),
                &tree_page_json(3, 2, false, Some(4)),
            );
        let err = client(&http)
            .repo_tree_complete("openSUSE", "Leap", sha, false)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.to_string()
                .contains("page 2 takes the listing past the advertised total of 4 entries"),
            "{err}"
        );
        assert_eq!(http.get_calls().len(), 2);
    }

    #[test]
    fn repo_tree_all_keeps_the_prefix_on_a_page_past_the_advertised_total() {
        // The same overshooting page, leniently: the verified
        // first page returns flagged truncated.
        let sha = "4681fa1363c6d1a2218eab370c698ad4532efb14455e149f48d7882f95dc4c68";
        let http = FakeHttp::new()
            .with_get(
                &format!("https://src.opensuse.org/api/v1/repos/openSUSE/Leap/git/trees/{sha}"),
                &tree_page_json(0, 3, true, Some(4)),
            )
            .with_get(
                &format!(
                    "https://src.opensuse.org/api/v1/repos/openSUSE/Leap/git/trees/{sha}?page=2"
                ),
                &tree_page_json(3, 2, false, Some(4)),
            );
        let listing = client(&http)
            .repo_tree_all_with_reason("openSUSE", "Leap", sha, false)
            .unwrap();
        assert!(listing.tree.truncated);
        assert_eq!(
            listing.truncated_reason,
            Some(TruncationReason::PastTotal { page: 2 })
        );
        assert_eq!(listing.tree.entries.len(), 3);
        assert_eq!(http.get_calls().len(), 2);
    }

    #[test]
    fn repo_tree_complete_errors_on_a_duplicate_path_in_the_first_page() {
        // A tree lists each path once: page one naming e0 twice
        // is inconsistent even when the count matches the total.
        let sha = "4681fa1363c6d1a2218eab370c698ad4532efb14455e149f48d7882f95dc4c68";
        let body = tree_page_json(0, 2, false, Some(2)).replace("\"e1\"", "\"e0\"");
        let http = FakeHttp::new().with_get(
            &format!("https://src.opensuse.org/api/v1/repos/openSUSE/Leap/git/trees/{sha}"),
            &body,
        );
        let err = client(&http)
            .repo_tree_complete("openSUSE", "Leap", sha, false)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.to_string().contains("page 1 repeats entry path"),
            "{err}"
        );
        assert_eq!(http.get_calls().len(), 1);
    }

    #[test]
    fn repo_tree_all_keeps_the_prefix_before_a_duplicate_path() {
        // The same duplicate first page, leniently: the distinct
        // prefix before the repeat returns flagged truncated.
        let sha = "4681fa1363c6d1a2218eab370c698ad4532efb14455e149f48d7882f95dc4c68";
        let body = tree_page_json(0, 2, false, Some(2)).replace("\"e1\"", "\"e0\"");
        let http = FakeHttp::new().with_get(
            &format!("https://src.opensuse.org/api/v1/repos/openSUSE/Leap/git/trees/{sha}"),
            &body,
        );
        let listing = client(&http)
            .repo_tree_all_with_reason("openSUSE", "Leap", sha, false)
            .unwrap();
        assert!(listing.tree.truncated);
        assert_eq!(
            listing.truncated_reason,
            Some(TruncationReason::RepeatedPath { page: 1 })
        );
        assert_eq!(listing.tree.entries.len(), 1);
        assert_eq!(listing.tree.entries[0].path, "e0");
        assert_eq!(http.get_calls().len(), 1);
    }

    #[test]
    fn repo_tree_complete_errors_on_a_duplicate_within_a_later_page() {
        // Page two names e3 twice: the repeat is inside one
        // page, not across pages, and the strict read refuses
        // it the same way.
        let sha = "4681fa1363c6d1a2218eab370c698ad4532efb14455e149f48d7882f95dc4c68";
        let page_two = tree_page_json(3, 2, false, Some(5)).replace("\"e4\"", "\"e3\"");
        let http = FakeHttp::new()
            .with_get(
                &format!("https://src.opensuse.org/api/v1/repos/openSUSE/Leap/git/trees/{sha}"),
                &tree_page_json(0, 3, true, Some(5)),
            )
            .with_get(
                &format!(
                    "https://src.opensuse.org/api/v1/repos/openSUSE/Leap/git/trees/{sha}?page=2"
                ),
                &page_two,
            );
        let err = client(&http)
            .repo_tree_complete("openSUSE", "Leap", sha, false)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.to_string().contains("page 2 repeats entry path"),
            "{err}"
        );
        assert_eq!(http.get_calls().len(), 2);
    }

    #[test]
    fn repo_tree_all_keeps_the_prefix_on_a_duplicate_within_a_later_page() {
        // The same within-page duplicate, leniently: the
        // verified first page returns flagged truncated.
        let sha = "4681fa1363c6d1a2218eab370c698ad4532efb14455e149f48d7882f95dc4c68";
        let page_two = tree_page_json(3, 2, false, Some(5)).replace("\"e4\"", "\"e3\"");
        let http = FakeHttp::new()
            .with_get(
                &format!("https://src.opensuse.org/api/v1/repos/openSUSE/Leap/git/trees/{sha}"),
                &tree_page_json(0, 3, true, Some(5)),
            )
            .with_get(
                &format!(
                    "https://src.opensuse.org/api/v1/repos/openSUSE/Leap/git/trees/{sha}?page=2"
                ),
                &page_two,
            );
        let listing = client(&http)
            .repo_tree_all_with_reason("openSUSE", "Leap", sha, false)
            .unwrap();
        assert!(listing.tree.truncated);
        assert_eq!(
            listing.truncated_reason,
            Some(TruncationReason::RepeatedPath { page: 2 })
        );
        assert_eq!(listing.tree.entries.len(), 3);
        assert_eq!(http.get_calls().len(), 2);
    }

    #[test]
    fn repo_tree_complete_errors_on_a_larger_terminal_total() {
        // A later total that grows is as inconsistent as one
        // that shrinks: the first advertised total stands.
        let sha = "4681fa1363c6d1a2218eab370c698ad4532efb14455e149f48d7882f95dc4c68";
        let http = FakeHttp::new()
            .with_get(
                &format!("https://src.opensuse.org/api/v1/repos/openSUSE/Leap/git/trees/{sha}"),
                &tree_page_json(0, 3, true, Some(4)),
            )
            .with_get(
                &format!(
                    "https://src.opensuse.org/api/v1/repos/openSUSE/Leap/git/trees/{sha}?page=2"
                ),
                &tree_page_json(3, 1, false, Some(5)),
            );
        let err = client(&http)
            .repo_tree_complete("openSUSE", "Leap", sha, false)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.to_string()
                .contains("page 2 advertises 5 entries, an earlier page advertised 4"),
            "{err}"
        );
        assert_eq!(http.get_calls().len(), 2);
    }

    #[test]
    fn repo_tree_complete_accepts_a_total_first_advertised_on_a_later_page() {
        // Page one advertises no total; page two establishes
        // it, and the distinct entries read match it.
        let sha = "4681fa1363c6d1a2218eab370c698ad4532efb14455e149f48d7882f95dc4c68";
        let http = FakeHttp::new()
            .with_get(
                &format!("https://src.opensuse.org/api/v1/repos/openSUSE/Leap/git/trees/{sha}"),
                &tree_page_json(0, 3, true, None),
            )
            .with_get(
                &format!(
                    "https://src.opensuse.org/api/v1/repos/openSUSE/Leap/git/trees/{sha}?page=2"
                ),
                &tree_page_json(3, 1, false, Some(4)),
            );
        let tree = client(&http)
            .repo_tree_complete("openSUSE", "Leap", sha, false)
            .unwrap();
        assert!(!tree.truncated);
        assert_eq!(tree.entries.len(), 4);
        assert_eq!(http.get_calls().len(), 2);
    }

    #[test]
    fn repo_tree_complete_keeps_the_established_total_when_a_later_page_omits_it() {
        // Page two omits the total: the established total from
        // page one still governs the completeness check, and
        // the entries read match it.
        let sha = "4681fa1363c6d1a2218eab370c698ad4532efb14455e149f48d7882f95dc4c68";
        let http = FakeHttp::new()
            .with_get(
                &format!("https://src.opensuse.org/api/v1/repos/openSUSE/Leap/git/trees/{sha}"),
                &tree_page_json(0, 3, true, Some(4)),
            )
            .with_get(
                &format!(
                    "https://src.opensuse.org/api/v1/repos/openSUSE/Leap/git/trees/{sha}?page=2"
                ),
                &tree_page_json(3, 1, false, None),
            );
        let tree = client(&http)
            .repo_tree_complete("openSUSE", "Leap", sha, false)
            .unwrap();
        assert!(!tree.truncated);
        assert_eq!(tree.entries.len(), 4);
        assert_eq!(http.get_calls().len(), 2);
    }

    #[test]
    fn repo_tree_accepts_a_null_tree_as_an_empty_tree() {
        // Gitea answers `"tree": null` for an empty tree: the
        // read yields no entries, not a parse error.
        let sha = "4681fa1363c6d1a2218eab370c698ad4532efb14455e149f48d7882f95dc4c68";
        let http = FakeHttp::new().with_get(
            &format!("https://src.opensuse.org/api/v1/repos/openSUSE/Leap/git/trees/{sha}"),
            r#"{"sha": "d0c6c7f90b3073d4768ae8eebb4fb2431e467c4173b0540ff17b29443bede98d", "tree": null, "truncated": false}"#,
        );
        let tree = client(&http)
            .repo_tree("openSUSE", "Leap", sha, false)
            .unwrap();
        assert!(!tree.truncated);
        assert!(tree.entries.is_empty());
    }

    #[test]
    fn repo_tree_rejects_a_response_without_a_tree_field() {
        // A missing field is not an empty tree: the parse fails
        // rather than reading an omitted listing as complete.
        let sha = "4681fa1363c6d1a2218eab370c698ad4532efb14455e149f48d7882f95dc4c68";
        let http = FakeHttp::new().with_get(
            &format!("https://src.opensuse.org/api/v1/repos/openSUSE/Leap/git/trees/{sha}"),
            r#"{"sha": "d0c6c7f90b3073d4768ae8eebb4fb2431e467c4173b0540ff17b29443bede98d", "truncated": false}"#,
        );
        let err = client(&http)
            .repo_tree("openSUSE", "Leap", sha, false)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn repo_tree_entry_without_size_is_none() {
        let sha = "4681fa1363c6d1a2218eab370c698ad4532efb14455e149f48d7882f95dc4c68";
        let http = FakeHttp::new().with_get(
            &format!("https://src.opensuse.org/api/v1/repos/openSUSE/Leap/git/trees/{sha}"),
            r#"{"sha": "d0c6c7f90b3073d4768ae8eebb4fb2431e467c4173b0540ff17b29443bede98d", "tree": [{"path": "dir", "mode": "040000", "type": "tree", "sha": "d9d88efa9ba08b057d39be1afbb3a08e1f0d448fc2ea79c000cd8f1e8a972afd"}], "truncated": false}"#,
        );
        let tree = client(&http)
            .repo_tree("openSUSE", "Leap", sha, false)
            .unwrap();
        assert_eq!(tree.entries.len(), 1);
        assert_eq!(tree.entries[0].size, None);
    }

    /// A blob JSON body, shaped like Gitea 1.24.7 answers for
    /// `GET /api/v1/repos/{owner}/{repo}/git/blobs/{sha}`.
    fn blob_json(sha: &str, content: &str) -> String {
        use base64::Engine as _;
        let encoded = base64::engine::general_purpose::STANDARD.encode(content);
        format!(
            "{{\"sha\": \"{sha}\", \"size\": {}, \"content\": \"{encoded}\", \"encoding\": \"base64\"}}",
            content.len()
        )
    }

    #[test]
    fn repo_blob_reads_the_pinned_blob_bytes() {
        let sha = "d876a93587c1a9fc506eddd4139b8ed2cf73bd11718aae8a7c67e243144a01b0";
        let http = FakeHttp::new().with_get(
            &format!("https://src.opensuse.org/api/v1/repos/openSUSE/Leap/git/blobs/{sha}"),
            &blob_json(sha, "Name:           foo\n"),
        );
        let bytes = client(&http).repo_blob("openSUSE", "Leap", sha).unwrap();
        assert_eq!(bytes, b"Name:           foo\n");
    }

    #[test]
    fn repo_blob_refuses_a_response_for_another_blob() {
        let sha = "d876a93587c1a9fc506eddd4139b8ed2cf73bd11718aae8a7c67e243144a01b0";
        let other = "e876a93587c1a9fc506eddd4139b8ed2cf73bd11718aae8a7c67e243144a01b0";
        let http = FakeHttp::new().with_get(
            &format!("https://src.opensuse.org/api/v1/repos/openSUSE/Leap/git/blobs/{sha}"),
            &blob_json(other, "Name:           foo\n"),
        );
        let err = client(&http)
            .repo_blob("openSUSE", "Leap", sha)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn repo_blob_mismatch_error_flattens_a_malicious_sha() {
        // The response names a blob whose SHA carries a line
        // break: the error text flattens it instead of handing
        // the terminal a second line.
        let sha = "d876a93587c1a9fc506eddd4139b8ed2cf73bd11718aae8a7c67e243144a01b0";
        let other = "e876a93587c1a9fc506eddd4139b8ed2cf73bd11718aae8a7c67e243144a01b0\\n injected";
        let http = FakeHttp::new().with_get(
            &format!("https://src.opensuse.org/api/v1/repos/openSUSE/Leap/git/blobs/{sha}"),
            &blob_json(other, "Name:           foo\n"),
        );
        let err = client(&http)
            .repo_blob("openSUSE", "Leap", sha)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(!err.to_string().contains('\n'), "{err}");
        assert!(err.to_string().contains("injected"), "{err}");
    }

    #[test]
    fn repo_blob_refuses_a_non_base64_encoding() {
        let sha = "d876a93587c1a9fc506eddd4139b8ed2cf73bd11718aae8a7c67e243144a01b0";
        let http = FakeHttp::new().with_get(
            &format!("https://src.opensuse.org/api/v1/repos/openSUSE/Leap/git/blobs/{sha}"),
            &format!("{{\"sha\": \"{sha}\", \"size\": 5, \"content\": \"aGVsbG8=\", \"encoding\": \"utf-8\"}}"),
        );
        let err = client(&http)
            .repo_blob("openSUSE", "Leap", sha)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn repo_blob_rejects_omitted_content_with_a_nonzero_size() {
        // Gitea omits the content of a blob above its cap while
        // reporting a nonzero size: the read must refuse instead
        // of becoming an empty file.
        let sha = "d876a93587c1a9fc506eddd4139b8ed2cf73bd11718aae8a7c67e243144a01b0";
        let http = FakeHttp::new().with_get(
            &format!("https://src.opensuse.org/api/v1/repos/openSUSE/Leap/git/blobs/{sha}"),
            &format!(
                "{{\"sha\": \"{sha}\", \"size\": 5, \"content\": \"\", \"encoding\": \"base64\"}}"
            ),
        );
        let err = client(&http)
            .repo_blob("openSUSE", "Leap", sha)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(err.to_string().contains("5 bytes"), "{err}");
    }

    #[test]
    fn repo_blob_rejects_content_longer_than_the_advertised_size() {
        let sha = "d876a93587c1a9fc506eddd4139b8ed2cf73bd11718aae8a7c67e243144a01b0";
        let http = FakeHttp::new().with_get(
            &format!("https://src.opensuse.org/api/v1/repos/openSUSE/Leap/git/blobs/{sha}"),
            &format!("{{\"sha\": \"{sha}\", \"size\": 3, \"content\": \"aGVsbG8=\", \"encoding\": \"base64\"}}"),
        );
        let err = client(&http)
            .repo_blob("openSUSE", "Leap", sha)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(err.to_string().contains("3 bytes"), "{err}");
    }

    #[test]
    fn repo_blob_accepts_a_blob_without_an_advertised_size() {
        // No size field: no check runs, the decoded bytes stand.
        let sha = "d876a93587c1a9fc506eddd4139b8ed2cf73bd11718aae8a7c67e243144a01b0";
        let http = FakeHttp::new().with_get(
            &format!("https://src.opensuse.org/api/v1/repos/openSUSE/Leap/git/blobs/{sha}"),
            &format!("{{\"sha\": \"{sha}\", \"content\": \"aGVsbG8=\", \"encoding\": \"base64\"}}"),
        );
        let bytes = client(&http).repo_blob("openSUSE", "Leap", sha).unwrap();
        assert_eq!(bytes, b"hello");
    }

    #[test]
    fn repo_blob_refuses_a_branch_name() {
        let http = FakeHttp::new();
        let err = client(&http)
            .repo_blob("openSUSE", "Leap", "main")
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
    }

    #[test]
    fn pr_get_round_trip() {
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
            &pr_json(122, "open", false),
        );
        let pr = client(&http).pr_get("openSUSE", "geectl", 122).unwrap();
        assert_eq!(pr.number, 122);
        assert_eq!(pr.title, "change_review_state");
        assert_eq!(pr.body.as_deref(), Some("A test PR body."));
        assert_eq!(pr.state, "open");
        assert!(!pr.draft);
        assert!(!pr.merged);
        assert_eq!(pr.mergeable, Some(true));
        assert_eq!(pr.user.login, "scarabeusiv");
        assert_eq!(
            pr.labels
                .iter()
                .map(|l| l.name.as_str())
                .collect::<Vec<_>>(),
            vec!["bug"]
        );
        assert_eq!(pr.head.label, "scarabeusiv:change-review-state");
        assert_eq!(pr.head.branch, "change-review-state");
        assert_eq!(
            pr.head.repo.as_ref().map(|r| r.full_name.as_str()),
            Some("scarabeusiv/geectl")
        );
        assert_eq!(pr.base.branch, "main");
        assert_eq!(
            pr.base.repo.as_ref().map(|r| r.full_name.as_str()),
            Some("openSUSE/geectl")
        );
    }

    #[test]
    fn pr_get_pins_head_and_base_commit_shas() {
        // `test_gitea_api_pr.py::test_object_pull_request` pins the
        // head and base commits; the round-trip test above pins the
        // labels and branches but not the SHAs. Head and base carry
        // distinct SHAs so the test pins which SHA belongs where.
        let head_sha = "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa";
        let base_sha = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
            &pr_json_with_shas(122, "open", false, head_sha, base_sha),
        );
        let pr = client(&http).pr_get("openSUSE", "geectl", 122).unwrap();
        assert_eq!(pr.head.sha, head_sha);
        assert_eq!(pr.base.sha, base_sha);
    }

    #[test]
    fn pr_get_wrong_number_is_a_server_error() {
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
            &pr_json(123, "open", false),
        );
        let err = client(&http)
            .pr_get("openSUSE", "geectl", 122)
            .expect_err("a PR body naming another number must fail");
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn pr_get_malformed_head_revision_is_a_server_error() {
        // The head revision is consumed as a commit SHA by the
        // tree reads, so a server answering an abbreviated SHA is
        // malformed data: a server error, not an InvalidInput
        // blaming the caller for a revision the server supplied.
        let base_sha = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
            &pr_json_with_shas(122, "open", false, "e490820", base_sha),
        );
        let err = client(&http)
            .pr_get("openSUSE", "geectl", 122)
            .expect_err("a PR body with an abbreviated head revision must fail");
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn pr_get_malformed_base_revision_is_a_server_error() {
        // Same split on the base side: a non-hex base revision is
        // server data, never a caller error.
        let head_sha = "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa";
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
            &pr_json_with_shas(122, "open", false, head_sha, "not-a-sha"),
        );
        let err = client(&http)
            .pr_get("openSUSE", "geectl", 122)
            .expect_err("a PR body with a garbage base revision must fail");
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn pr_get_unavailable_target_branch_base_revision_is_unavailable() {
        // A target branch that does not resolve serializes an
        // empty base SHA: the empty revision is an unavailable
        // revision, not malformed data, so the read succeeds and
        // the base SHA reads empty.
        let head_sha = "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa";
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
            &pr_json_with_shas(122, "open", false, head_sha, ""),
        );
        let pr = client(&http).pr_get("openSUSE", "geectl", 122).unwrap();
        assert_eq!(pr.head.sha, head_sha);
        assert_eq!(pr.base.sha, "");
        assert_eq!(pr.base.branch, "main");
        assert_eq!(
            pr.base.repo.as_ref().map(|r| r.full_name.as_str()),
            Some("openSUSE/geectl")
        );
    }

    #[test]
    fn pr_get_missing_fields_are_a_server_error() {
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
            "{}",
        );
        let err = client(&http)
            .pr_get("openSUSE", "geectl", 122)
            .expect_err("a PR body missing required fields must fail");
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn pr_get_tolerates_null_body_mergeable_and_deleted_fork_head() {
        // A PR with no body, mergeability not computed, and the
        // head fork deleted: the body and mergeable read as `None`,
        // the head repo as `None` — not a parse failure.
        let body = r#"{"number": 122, "title": "change_review_state", "body": null, "state": "open", "draft": false, "merged": false, "mergeable": null, "user": {"login": "scarabeusiv"}, "labels": [], "head": {"label": "change-review-state", "ref": "change-review-state", "sha": "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa", "repo": null}, "base": {"label": "main", "ref": "main", "sha": "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa", "repo": {"full_name": "openSUSE/geectl"}}}"#;
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
            body,
        );
        let pr = client(&http).pr_get("openSUSE", "geectl", 122).unwrap();
        assert_eq!(pr.body, None);
        assert_eq!(pr.mergeable, None);
        assert_eq!(pr.head.repo, None);
    }

    #[test]
    fn pr_get_zero_is_an_invalid_input() {
        // The guard runs before any server read: no canned
        // response exists, so a request would fail differently.
        let http = FakeHttp::new();
        let err = client(&http)
            .pr_get("openSUSE", "geectl", 0)
            .expect_err("pull request number 0 must fail");
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
    }

    #[test]
    fn pr_get_missing_pr_is_not_found() {
        // `git-pr.feature`: "Get a pull request that doesn't exist" —
        // a get on a missing PR fails instead of answering an empty
        // PR. The 404 → `NotFound` mapping lives in the transport
        // (pinned in `src/http.rs`); this test pins that `pr_get`
        // surfaces it.
        let http = FakeHttp::new().with_get_error(
            "https://src.opensuse.org/api/v1/repos/does-not/exist/pulls/1",
            ErrorKind::NotFound,
        );
        let err = client(&http)
            .pr_get("does-not", "exist", 1)
            .expect_err("a missing pull request must fail");
        assert_eq!(err.kind(), ErrorKind::NotFound);
    }

    #[test]
    fn pr_list_parses_prs_and_sends_the_state() {
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls?state=open&page=1&limit=50",
            &format!("[{}, {}]", pr_json(122, "open", false), pr_json(123, "open", false)),
        );
        let prs = client(&http)
            .pr_list("openSUSE", "geectl", GiteaPullRequestState::Open)
            .unwrap();
        assert_eq!(
            prs.iter().map(|p| p.number).collect::<Vec<_>>(),
            vec![122, 123]
        );
        assert_eq!(prs[0].title, "change_review_state");
    }

    #[test]
    fn pr_list_null_page_is_an_empty_list() {
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls?state=all&page=1&limit=50",
            "null",
        );
        let prs = client(&http)
            .pr_list("openSUSE", "geectl", GiteaPullRequestState::All)
            .unwrap();
        assert!(prs.is_empty());
    }

    #[test]
    fn pr_search_parses_issue_items() {
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/repos/issues/search?type=pulls&state=open&page=1&limit=50",
            &format!("[{}]", issue_json(122, "open", false)),
        );
        let items = client(&http)
            .pr_search_scoped(GiteaPullRequestState::Open, None, None)
            .unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].number, 122);
        assert_eq!(items[0].title, "change_review_state");
        assert_eq!(items[0].state, "open");
        assert_eq!(items[0].user.login, "scarabeusiv");
        assert_eq!(items[0].repository.full_name, "openSUSE/geectl");
        assert_eq!(
            items[0].pull_request.as_ref().map(|p| p.merged),
            Some(false)
        );
    }

    #[test]
    fn pr_search_without_filters_searches_unscoped() {
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/repos/issues/search?type=pulls&state=open&page=1&limit=50",
            &format!("[{}]", issue_json(122, "open", false)),
        );
        let items = client(&http)
            .pr_search(GiteaPullRequestState::Open)
            .unwrap();
        assert_eq!(items.len(), 1);
    }

    #[test]
    fn pr_search_reviewer_scopes_to_the_token_owner() {
        // The reviewer reaches the server as `review_requested`
        // once the login matches the token owner: the mock URLs
        // pin both the owner read and the parameter, so a search
        // that sent the wrong parameter would answer nothing.
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/user",
                &user_json("scarabeus_iv", "Tomáš Chvátal", "tomas.chvatal@gmail.com"),
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/issues/search?type=pulls&state=open&review_requested=true&page=1&limit=50",
                &format!("[{}]", issue_json(122, "open", false)),
            );
        let items = client(&http)
            .pr_search_scoped(GiteaPullRequestState::Open, None, Some("scarabeus_iv"))
            .unwrap();
        assert_eq!(items.len(), 1);
    }

    #[test]
    fn pr_search_null_page_is_an_empty_list() {
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/repos/issues/search?type=pulls&state=closed&page=1&limit=50",
            "null",
        );
        let items = client(&http)
            .pr_search_scoped(GiteaPullRequestState::Closed, None, None)
            .unwrap();
        assert!(items.is_empty());
    }

    #[test]
    fn pr_search_reads_past_the_500_bound() {
        // Ten full pages (500 issues) and page 11 still has one
        // more: the instance-wide search cannot be narrowed per
        // repo, so it reads past the bound and returns the full
        // list — the same full list the OBS arm returns.
        let page = format!("[{}]", fifty_issues().join(","));
        let mut http = FakeHttp::new();
        for n in 1..=10 {
            http = http.with_get(
                &format!("https://src.opensuse.org/api/v1/repos/issues/search?type=pulls&state=open&page={n}&limit=50"),
                &page,
            );
        }
        http = http.with_get(
            "https://src.opensuse.org/api/v1/repos/issues/search?type=pulls&state=open&page=11&limit=50",
            &format!("[{}]", issue_json(500, "open", false)),
        );
        let items = client(&http)
            .pr_search(GiteaPullRequestState::Open)
            .unwrap();
        assert_eq!(items.len(), 501);
        assert_eq!(items[500].number, 500);
    }

    #[test]
    fn pr_search_exactly_at_the_page_cap_is_returned() {
        // One hundred full pages (5,000 issues) and page 101 is
        // empty: the search is exactly at the bound, not past it,
        // so it is returned — the page-101 read is what proves it,
        // like the page-11 read proves a list is exactly at its
        // bound.
        let page = format!("[{}]", fifty_issues().join(","));
        let mut http = FakeHttp::new();
        for n in 1..=100 {
            http = http.with_get(
                &format!("https://src.opensuse.org/api/v1/repos/issues/search?type=pulls&state=open&page={n}&limit=50"),
                &page,
            );
        }
        http = http.with_get(
            "https://src.opensuse.org/api/v1/repos/issues/search?type=pulls&state=open&page=101&limit=50",
            "[]",
        );
        let items = client(&http)
            .pr_search(GiteaPullRequestState::Open)
            .unwrap();
        assert_eq!(items.len(), 5000);
        assert_eq!(http.get_calls().len(), 101);
    }

    #[test]
    fn pr_search_past_the_page_cap_fails() {
        // One hundred full pages (5,000 issues) and page 101 still
        // has one more: the search fails as `SearchTooBroad`
        // naming the search to narrow, instead of silently
        // returning the first 5,000.
        let page = format!("[{}]", fifty_issues().join(","));
        let mut http = FakeHttp::new();
        for n in 1..=100 {
            http = http.with_get(
                &format!("https://src.opensuse.org/api/v1/repos/issues/search?type=pulls&state=open&page={n}&limit=50"),
                &page,
            );
        }
        http = http.with_get(
            "https://src.opensuse.org/api/v1/repos/issues/search?type=pulls&state=open&page=101&limit=50",
            &format!("[{}]", issue_json(5000, "open", false)),
        );
        let err = client(&http)
            .pr_search(GiteaPullRequestState::Open)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::SearchTooBroad);
        assert!(
            err.to_string()
                .contains("exceeds the bounded read of 100 pages"),
            "the bound error must name the bound; got {err}"
        );
        assert_eq!(http.get_calls().len(), 101);
    }

    #[test]
    fn read_paged_past_the_bound_fails_search_too_broad() {
        // A list past the bound is too broad a read, not a bad input: the caller did not supply a bad value, the list is just long.
        let err = GiteaClient::read_paged("repos", "list one user instead", |_page| {
            Ok(vec![0u8; LIST_PAGE_SIZE as usize])
        })
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::SearchTooBroad);
        assert!(
            err.to_string().contains("more than 500 entries"),
            "the bound error must name the bound; got {err}"
        );
        assert_eq!(
            err.remediation(),
            "list one user instead",
            "the per-site remedy is the remediation field, not the kind generic; got {err}"
        );
    }

    /// A user-search JSON body, shaped like Gitea 1.24.7 answers
    /// for `GET /api/v1/users/search`: the `ok` flag plus the
    /// `data` page of user objects. The unknown field proves it
    /// is ignored.
    fn user_json(login: &str, full_name: &str, email: &str) -> String {
        format!(
            r#"{{"login": "{login}", "full_name": "{full_name}", "email": "{email}", "future_field": "tolerated"}}"#
        )
    }

    fn user_search_json(users: &[String]) -> String {
        format!(r#"{{"ok": true, "data": [{}]}}"#, users.join(","))
    }

    #[test]
    fn whoami_reads_the_token_owner() {
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/user",
            &user_json("scarabeus_iv", "Tomáš Chvátal", "tomas.chvatal@gmail.com"),
        );
        let user = client(&http).whoami().unwrap();
        assert_eq!(user.login, "scarabeus_iv");
        assert_eq!(user.full_name, "Tomáš Chvátal");
        assert_eq!(user.email, "tomas.chvatal@gmail.com");
    }

    #[test]
    fn whoami_strips_terminal_controls_from_free_text() {
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/user",
            "{\"login\": \"scarabeus\\u0001_iv\", \"full_name\": \"Tom\\u0001áš\", \"email\": \"a\\u0007b@example.com\"}",
        );
        let user = client(&http).whoami().unwrap();
        assert_eq!(user.login, "scarabeus_iv");
        assert_eq!(user.full_name, "Tomáš");
        assert_eq!(user.email, "ab@example.com");
    }

    /// Fifty users, named `user-00` … — the full page the
    /// pagination tests fill.
    fn fifty_users() -> Vec<String> {
        (0..50)
            .map(|n| user_json(&format!("user-{n:02}"), "", ""))
            .collect()
    }

    #[test]
    fn user_search_parses_users_and_ignores_unknown_fields() {
        // osc `test_gitea_api_user.py::test_object`: login,
        // full_name, email parse. The composite renderings
        // (`full_name_email`, `login_full_name_email`) are not
        // adopted: geectl renders no such string.
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/users/search?q=alice&page=1&limit=50",
            &user_search_json(&[
                user_json("alice", "Alice", "alice@example.com"),
                user_json("alice2", "", ""),
            ]),
        );
        let users = client(&http).user_search("alice").unwrap();
        assert_eq!(users.len(), 2);
        assert_eq!(users[0].login, "alice");
        assert_eq!(users[0].full_name, "Alice");
        assert_eq!(users[0].email, "alice@example.com");
        assert_eq!(users[1].login, "alice2");
        assert_eq!(users[1].full_name, "");
        assert_eq!(users[1].email, "");
    }

    #[test]
    fn user_search_strips_terminal_controls_from_full_name_and_email() {
        // The fixture carries the controls as JSON escapes (a raw
        // control byte is not valid inside a JSON string); serde
        // decodes them, and the search strips them.
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/users/search?q=alice&page=1&limit=50",
            &user_search_json(&[user_json(
                "alice",
                "Al\\u001b[2Jice",
                "alice\\u0007@example.com",
            )]),
        );
        let users = client(&http).user_search("alice").unwrap();
        assert_eq!(users[0].full_name, "Alice");
        assert_eq!(users[0].email, "alice@example.com");
    }

    #[test]
    fn user_search_empty_data_is_an_empty_list() {
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/users/search?q=nobody&page=1&limit=50",
            r#"{"ok": true, "data": []}"#,
        );
        let users = client(&http).user_search("nobody").unwrap();
        assert!(users.is_empty());
    }

    #[test]
    fn user_search_not_ok_fails() {
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/users/search?q=alice&page=1&limit=50",
            r#"{"ok": false, "data": []}"#,
        );
        let err = client(&http)
            .user_search("alice")
            .expect_err("an ok:false search must fail");
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.to_string().contains("users matching \"alice\""),
            "the search failure must name the search; got {err}"
        );
    }

    #[test]
    fn user_search_unexpected_shape_fails() {
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/users/search?q=alice&page=1&limit=50",
            "[{\"login\": \"alice\"}]",
        );
        let err = client(&http)
            .user_search("alice")
            .expect_err("a bare array is not a search response");
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn user_search_rejects_an_empty_query_without_http() {
        let http = FakeHttp::new();
        assert!(client(&http).user_search("").is_err());
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn user_search_paginates() {
        let page1 = fifty_users();
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/users/search?q=user&page=1&limit=50",
                &user_search_json(&page1),
            )
            .with_get(
                "https://src.opensuse.org/api/v1/users/search?q=user&page=2&limit=50",
                &user_search_json(&[user_json("user-50", "", "")]),
            );
        let users = client(&http).user_search("user").unwrap();
        assert_eq!(users.len(), 51);
        assert_eq!(users[50].login, "user-50");
    }

    #[test]
    fn user_search_bound_fails_instead_of_truncating() {
        // Ten full pages (500 users) and page 11 still has one
        // more: the call fails naming the query and the remedy,
        // instead of silently returning the first 500.
        let page = user_search_json(&fifty_users());
        let mut http = FakeHttp::new();
        for n in 1..=10 {
            http = http.with_get(
                &format!("https://src.opensuse.org/api/v1/users/search?q=user&page={n}&limit=50"),
                &page,
            );
        }
        http = http.with_get(
            "https://src.opensuse.org/api/v1/users/search?q=user&page=11&limit=50",
            &user_search_json(&[user_json("user-500", "", "")]),
        );
        let err = client(&http).user_search("user").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::SearchTooBroad);
        assert!(
            err.to_string().contains("users matching \"user\""),
            "the bound error must name the query; got {err}"
        );
        assert_eq!(
            err.remediation(),
            "narrow the search query",
            "a search can be narrowed, so the error must name the remedy; got {err}"
        );
    }

    #[test]
    fn user_search_exactly_at_the_bound_is_returned() {
        // Ten full pages (500 users) and page 11 is empty: the
        // list is exactly at the bound, not past it, so it is
        // returned — the page-11 read is what proves it.
        let page = user_search_json(&fifty_users());
        let mut http = FakeHttp::new();
        for n in 1..=10 {
            http = http.with_get(
                &format!("https://src.opensuse.org/api/v1/users/search?q=user&page={n}&limit=50"),
                &page,
            );
        }
        http = http.with_get(
            "https://src.opensuse.org/api/v1/users/search?q=user&page=11&limit=50",
            r#"{"ok": true, "data": []}"#,
        );
        let users = client(&http).user_search("user").unwrap();
        assert_eq!(users.len(), 500);
    }

    /// A repo-search JSON body, shaped like Gitea 1.24.7 answers
    /// for `GET /api/v1/repos/search`: the `ok` flag plus the
    /// `data` page of repository objects.
    fn repo_search_json(repos: &[String]) -> String {
        format!(r#"{{"ok": true, "data": [{}]}}"#, repos.join(","))
    }

    #[test]
    fn repo_search_parses_repositories_and_ignores_unknown_fields() {
        // The repo JSON carries the unknown `future_field` the
        // list tests already pin; the search answers the same
        // Repository objects as the list endpoints.
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/repos/search?q=geectl&includeDesc=true&page=1&limit=50",
            &repo_search_json(&[
                repo_json("openSUSE", "geectl", None),
                repo_json("pool", "systemd", None),
            ]),
        );
        let repos = client(&http).repo_search("geectl").unwrap();
        assert_eq!(repos.len(), 2);
        assert_eq!(repos[0].full_name, "openSUSE/geectl");
        assert_eq!(repos[0].default_branch, "factory");
        assert!(!repos[0].private);
        assert_eq!(repos[0].description.as_deref(), Some(""));
        assert_eq!(
            repos[0].clone_url,
            "https://src.opensuse.org/openSUSE/geectl.git"
        );
        assert_eq!(repos[1].full_name, "pool/systemd");
    }

    #[test]
    fn repo_search_empty_data_is_an_empty_list() {
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/repos/search?q=nobody&includeDesc=true&page=1&limit=50",
            r#"{"ok": true, "data": []}"#,
        );
        let repos = client(&http).repo_search("nobody").unwrap();
        assert!(repos.is_empty());
    }

    #[test]
    fn repo_search_not_ok_fails() {
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/repos/search?q=geectl&includeDesc=true&page=1&limit=50",
            r#"{"ok": false, "data": []}"#,
        );
        let err = client(&http)
            .repo_search("geectl")
            .expect_err("an ok:false search must fail");
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.to_string().contains("repositories matching \"geectl\""),
            "the search failure must name the search; got {err}"
        );
    }

    #[test]
    fn repo_search_unexpected_shape_fails() {
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/repos/search?q=geectl&includeDesc=true&page=1&limit=50",
            "[{\"full_name\": \"openSUSE/geectl\"}]",
        );
        let err = client(&http)
            .repo_search("geectl")
            .expect_err("a bare array is not a search response");
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn repo_search_rejects_an_empty_query_without_http() {
        let http = FakeHttp::new();
        assert!(client(&http).repo_search("").is_err());
        assert!(client(&http).repo_search("   ").is_err());
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn repo_search_trims_surrounding_whitespace() {
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/repos/search?q=repo&includeDesc=true&page=1&limit=50",
            &repo_search_json(&[repo_json("openSUSE", "repo", None)]),
        );
        let repos = client(&http).repo_search("  repo  ").unwrap();
        assert_eq!(repos.len(), 1);
        assert_eq!(repos[0].full_name, "openSUSE/repo");
    }

    #[test]
    fn repo_search_paginates() {
        let page1 = fifty_repos("openSUSE");
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/search?q=repo&includeDesc=true&page=1&limit=50",
                &repo_search_json(&page1),
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/search?q=repo&includeDesc=true&page=2&limit=50",
                &repo_search_json(&[repo_json("openSUSE", "repo-50", None)]),
            );
        let repos = client(&http).repo_search("repo").unwrap();
        assert_eq!(repos.len(), 51);
        assert_eq!(repos[50].full_name, "openSUSE/repo-50");
    }

    #[test]
    fn repo_search_bound_fails_instead_of_truncating() {
        // Ten full pages (500 repos) and page 11 still has one
        // more: the call fails naming the query and the remedy,
        // instead of silently returning the first 500.
        let page = repo_search_json(&fifty_repos("openSUSE"));
        let mut http = FakeHttp::new();
        for n in 1..=10 {
            http = http.with_get(
                &format!("https://src.opensuse.org/api/v1/repos/search?q=repo&includeDesc=true&page={n}&limit=50"),
                &page,
            );
        }
        http = http.with_get(
            "https://src.opensuse.org/api/v1/repos/search?q=repo&includeDesc=true&page=11&limit=50",
            &repo_search_json(&[repo_json("openSUSE", "repo-500", None)]),
        );
        let err = client(&http).repo_search("repo").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::SearchTooBroad);
        assert!(
            err.to_string().contains("repositories matching \"repo\""),
            "the bound error must name the query; got {err}"
        );
        assert_eq!(
            err.remediation(),
            "narrow the search query",
            "a search can be narrowed, so the error must name the remedy; got {err}"
        );
    }

    #[test]
    fn pr_reviews_parses_reviews() {
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/reviews?page=1&limit=50",
            &format!(
                "[{}, {}]",
                review_json("plusky", "APPROVED", "Looks good."),
                review_json("mimi1vx", "COMMENT", "One nit.")
            ),
        );
        let reviews = client(&http).pr_reviews("openSUSE", "geectl", 122).unwrap();
        assert_eq!(reviews.len(), 2);
        assert_eq!(reviews[0].user.as_ref().unwrap().login, "plusky");
        assert!(reviews[0].team.is_none());
        assert_eq!(reviews[0].state, "APPROVED");
        assert_eq!(reviews[0].body.as_deref(), Some("Looks good."));
        assert!(!reviews[0].dismissed);
        assert_eq!(
            reviews[0].submitted_at.as_deref(),
            Some("2026-11-22T19:52:58Z")
        );
        assert_eq!(reviews[0].id, Some(1));
        assert_eq!(reviews[1].id, Some(1));
        assert_eq!(reviews[1].state, "COMMENT");
    }

    #[test]
    fn pr_reviews_carries_the_recorded_commit_id() {
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/reviews?page=1&limit=50",
            r#"[{"id": 1, "user": {"login": "plusky"}, "state": "APPROVED", "body": "Looks good.", "commit_id": "E490820BFABF010F5F267335067A52757ACA72AF", "dismissed": false, "submitted_at": "2026-11-22T19:52:58Z"}, {"id": 2, "user": {"login": "mimi1vx"}, "state": "REQUEST_REVIEW", "body": "", "commit_id": "", "dismissed": false, "submitted_at": "2026-11-22T19:53:10Z"}]"#,
        );
        let reviews = client(&http).pr_reviews("openSUSE", "geectl", 122).unwrap();
        assert_eq!(
            reviews[0].commit_id.as_deref(),
            Some("e490820bfabf010f5f267335067a52757aca72af")
        );
        // An empty wire value is no recorded commit, not a pin.
        assert_eq!(reviews[1].commit_id, None);
    }

    #[test]
    fn pr_reviews_malformed_commit_id_is_a_server_error() {
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/reviews?page=1&limit=50",
            r#"[{"id": 1, "user": {"login": "plusky"}, "state": "APPROVED", "body": "", "commit_id": "e490820b", "dismissed": false}]"#,
        );
        let err = client(&http)
            .pr_reviews("openSUSE", "geectl", 122)
            .expect_err("a malformed commit_id must fail, not read as unpinned");
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn pr_reviews_missing_state_is_a_server_error() {
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/reviews?page=1&limit=50",
            r#"[{"user": {"login": "plusky"}, "body": "Looks good."}]"#,
        );
        let err = client(&http)
            .pr_reviews("openSUSE", "geectl", 122)
            .expect_err("a review missing its state must fail");
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn pr_reviews_missing_id_reads_as_none() {
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/reviews?page=1&limit=50",
            r#"[{"user": {"login": "plusky"}, "state": "APPROVED", "body": "Looks good.", "dismissed": false}]"#,
        );
        let reviews = client(&http).pr_reviews("openSUSE", "geectl", 122).unwrap();
        assert_eq!(reviews.len(), 1);
        assert_eq!(reviews[0].id, None);
        assert_eq!(reviews[0].commit_id, None);
    }

    #[test]
    fn pr_reviews_parses_team_review() {
        // A team review carries `user: null` and a team object:
        // the user must parse as None, not fail the whole list.
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/reviews?page=1&limit=50",
            r#"[{"id": 2, "user": null, "team": {"id": 3, "name": "probe-team", "description": "", "permission": "none", "units": [], "units_map": {}, "includes_all_repositories": false, "can_create_org_repo": false}, "state": "REQUEST_REVIEW", "body": "", "dismissed": false, "submitted_at": "2026-11-22T22:05:11Z"}]"#,
        );
        let reviews = client(&http).pr_reviews("openSUSE", "geectl", 122).unwrap();
        assert_eq!(reviews.len(), 1);
        assert!(reviews[0].user.is_none());
        assert_eq!(reviews[0].team.as_ref().unwrap().name, "probe-team");
        assert_eq!(reviews[0].state, "REQUEST_REVIEW");
    }

    #[test]
    fn pr_review_posts_the_event() {
        let http = FakeHttp::new().with_post(
            "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/reviews",
            &review_json("plusky", "APPROVED", "Looks good."),
        );
        let review = client(&http)
            .pr_review(
                "openSUSE",
                "geectl",
                122,
                GiteaReviewEvent::Approve,
                Some("Looks good."),
                None,
                &DryRun::new(false),
            )
            .unwrap()
            .unwrap();
        assert_eq!(review.user.as_ref().unwrap().login, "plusky");
        assert_eq!(review.state, "APPROVED");
        let calls = http.post_calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].1, r#"{"event":"APPROVED","body":"Looks good."}"#);
        assert!(calls[0].2);
    }

    #[test]
    fn pr_review_comment_posts_the_event() {
        let http = FakeHttp::new().with_post(
            "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/reviews",
            &review_json("plusky", "COMMENT", "One nit."),
        );
        let review = client(&http)
            .pr_review(
                "openSUSE",
                "geectl",
                122,
                GiteaReviewEvent::Comment,
                Some("One nit."),
                None,
                &DryRun::new(false),
            )
            .unwrap()
            .unwrap();
        assert_eq!(review.user.as_ref().unwrap().login, "plusky");
        assert_eq!(review.state, "COMMENT");
        let calls = http.post_calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].1, r#"{"event":"COMMENT","body":"One nit."}"#);
        assert!(calls[0].2);
    }

    #[test]
    fn pr_review_without_a_body_omits_it() {
        let http = FakeHttp::new().with_post(
            "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/reviews",
            &review_json("plusky", "APPROVED", ""),
        );
        client(&http)
            .pr_review(
                "openSUSE",
                "geectl",
                122,
                GiteaReviewEvent::Approve,
                None,
                None,
                &DryRun::new(false),
            )
            .unwrap();
        assert_eq!(http.post_calls()[0].1, r#"{"event":"APPROVED"}"#);
    }

    #[test]
    fn pr_review_dry_run_posts_nothing() {
        let http = FakeHttp::new().with_post(
            "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/reviews",
            &review_json("plusky", "APPROVED", "Looks good."),
        );
        let review = client(&http)
            .pr_review(
                "openSUSE",
                "geectl",
                122,
                GiteaReviewEvent::Approve,
                Some("Looks good."),
                None,
                &DryRun::new(true),
            )
            .unwrap();
        assert!(review.is_none());
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn pr_review_with_commit_id_sends_it() {
        let http = FakeHttp::new().with_post(
            "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/reviews",
            r#"{"id": 1, "user": {"login": "plusky"}, "state": "APPROVED", "body": "Looks good.", "commit_id": "e490820bfabf010f5f267335067a52757aca72af", "dismissed": false, "submitted_at": "2026-11-22T19:52:58Z"}"#,
        );
        let review = client(&http)
            .pr_review(
                "openSUSE",
                "geectl",
                122,
                GiteaReviewEvent::Approve,
                Some("Looks good."),
                Some("e490820bfabf010f5f267335067a52757aca72af"),
                &DryRun::new(false),
            )
            .unwrap()
            .unwrap();
        assert_eq!(review.user.as_ref().unwrap().login, "plusky");
        assert_eq!(review.state, "APPROVED");
        // The recorded pin reads back on the created review.
        assert_eq!(
            review.commit_id.as_deref(),
            Some("e490820bfabf010f5f267335067a52757aca72af")
        );
        let calls = http.post_calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(
            calls[0].1,
            r#"{"event":"APPROVED","body":"Looks good.","commit_id":"e490820bfabf010f5f267335067a52757aca72af"}"#
        );
    }

    #[test]
    fn pr_diff_returns_the_unified_diff() {
        let diff = "diff --git a/foo.txt b/foo.txt\n--- a/foo.txt\n+++ b/foo.txt\n@@ -1 +1 @@\n-old\n+new\n";
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122.diff",
            diff,
        );
        let got = client(&http).pr_diff("openSUSE", "geectl", 122).unwrap();
        assert_eq!(got, diff);
    }

    #[test]
    fn pr_diff_missing_pr_is_a_server_error() {
        let http = FakeHttp::new().with_get_error(
            "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122.diff",
            ErrorKind::ServerError,
        );
        let err = client(&http)
            .pr_diff("openSUSE", "geectl", 122)
            .expect_err("a missing PR must fail");
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn pr_create_posts_the_create() {
        let http = FakeHttp::new().with_post(
            "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls",
            &pr_json(123, "open", false),
        );
        let mut options = PrCreateOptions::new("feature", "main", "Add feature").unwrap();
        options.body = Some("The feature body.".to_string());
        let created = client(&http)
            .pr_create("openSUSE", "geectl", &options, &DryRun::new(false))
            .unwrap()
            .unwrap();
        assert_eq!(created.number, 123);
        assert_eq!(created.title, "change_review_state");
        assert_eq!(created.head.branch, "change-review-state");
        assert_eq!(created.base.branch, "main");
        let calls = http.post_calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(
            calls[0].1,
            r#"{"head":"feature","base":"main","title":"Add feature","body":"The feature body.","draft":false}"#
        );
        assert!(calls[0].2);
    }

    #[test]
    fn pr_create_without_body_omits_it() {
        let http = FakeHttp::new().with_post(
            "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls",
            &pr_json(123, "open", false),
        );
        let options = PrCreateOptions::new("feature", "main", "Add feature").unwrap();
        client(&http)
            .pr_create("openSUSE", "geectl", &options, &DryRun::new(false))
            .unwrap();
        assert_eq!(
            http.post_calls()[0].1,
            r#"{"head":"feature","base":"main","title":"Add feature","draft":false}"#
        );
    }

    #[test]
    fn pr_create_draft_sends_draft_true() {
        let http = FakeHttp::new().with_post(
            "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls",
            &pr_json(123, "open", false),
        );
        let mut options =
            PrCreateOptions::new("scarabeusiv:feature", "main", "Add feature").unwrap();
        options.draft = true;
        client(&http)
            .pr_create("openSUSE", "geectl", &options, &DryRun::new(false))
            .unwrap();
        assert_eq!(
            http.post_calls()[0].1,
            r#"{"head":"scarabeusiv:feature","base":"main","title":"Add feature","draft":true}"#
        );
    }

    #[test]
    fn pr_create_dry_run_posts_nothing() {
        let http = FakeHttp::new().with_post(
            "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls",
            &pr_json(123, "open", false),
        );
        let options = PrCreateOptions::new("feature", "main", "Add feature").unwrap();
        let created = client(&http)
            .pr_create("openSUSE", "geectl", &options, &DryRun::new(true))
            .unwrap();
        assert!(created.is_none());
        assert!(http.post_calls().is_empty());
    }

    const CHECKED_HEAD: &str = "0123456789abcdef0123456789abcdef01234567";
    const MOVED_HEAD: &str = "89abcdef0123456789abcdef0123456789abcdef";

    #[test]
    fn pr_create_expected_head_refuses_a_moved_branch_before_post() {
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/branches/feature",
            &branch_json("feature", MOVED_HEAD, "moved", false),
        );
        let options = PrCreateOptions::new("feature", "main", "Add feature")
            .unwrap()
            .with_expected_head_sha(CHECKED_HEAD)
            .unwrap();
        let err = client(&http)
            .pr_create("openSUSE", "geectl", &options, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.context.contains("pinned at head"), "{}", err.context);
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn pr_create_expected_head_files_on_the_checked_commit() {
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/branches/feature",
                &branch_json("feature", CHECKED_HEAD, "checked", false),
            )
            .with_post(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls",
                &pr_json_with_shas(123, "open", false, CHECKED_HEAD, MOVED_HEAD),
            );
        let options = PrCreateOptions::new("feature", "main", "Add feature")
            .unwrap()
            .with_expected_head_sha(CHECKED_HEAD)
            .unwrap();
        let created = client(&http)
            .pr_create("openSUSE", "geectl", &options, &DryRun::new(false))
            .unwrap()
            .unwrap();
        assert_eq!(created.number, 123);
        assert!(http.patch_calls().is_empty());
    }

    #[test]
    fn pr_create_expected_head_closes_a_pr_whose_head_moved_while_filing() {
        // The branch still carries the checked commit at the
        // pre-POST read, but the created pull request names a
        // moved head: it is closed again and the filing refuses.
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/branches/feature",
                &branch_json("feature", CHECKED_HEAD, "checked", false),
            )
            .with_post(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls",
                &pr_json_with_shas(123, "open", false, MOVED_HEAD, MOVED_HEAD),
            )
            .with_patch(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/issues/123",
                &issue_json(123, "closed", false),
            );
        let options = PrCreateOptions::new("feature", "main", "Add feature")
            .unwrap()
            .with_expected_head_sha(CHECKED_HEAD)
            .unwrap();
        let err = client(&http)
            .pr_create("openSUSE", "geectl", &options, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.context.contains("closed the pull request just filed"),
            "{}",
            err.context
        );
        let patches = http.patch_calls();
        assert_eq!(patches.len(), 1);
        assert_eq!(patches[0].1, r#"{"state":"closed"}"#);
    }

    #[test]
    fn pr_create_expected_head_reads_a_qualified_head_on_the_fork() {
        // `scarabeusiv:feature` lives on the fork: the pin reads
        // the fork's branch, never the target repo's.
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/scarabeusiv/geectl",
                &repo_json("scarabeusiv", "geectl", Some(("openSUSE", "geectl"))),
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/scarabeusiv/geectl/branches/feature",
                &branch_json("feature", CHECKED_HEAD, "checked", false),
            )
            .with_post(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls",
                &pr_json_with_shas(123, "open", false, CHECKED_HEAD, MOVED_HEAD),
            );
        let options = PrCreateOptions::new("scarabeusiv:feature", "main", "Add feature")
            .unwrap()
            .with_expected_head_sha(CHECKED_HEAD)
            .unwrap();
        let created = client(&http)
            .pr_create("openSUSE", "geectl", &options, &DryRun::new(false))
            .unwrap()
            .unwrap();
        assert_eq!(created.number, 123);
    }

    #[test]
    fn pr_create_expected_head_dry_run_refuses_a_moved_branch() {
        // The pin check runs before the dry-run branch: the plan
        // never prints "would create" for a moved head, and a
        // checked head plans without posting.
        let moved = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/branches/feature",
            &branch_json("feature", MOVED_HEAD, "moved", false),
        );
        let options = PrCreateOptions::new("feature", "main", "Add feature")
            .unwrap()
            .with_expected_head_sha(CHECKED_HEAD)
            .unwrap();
        let err = client(&moved)
            .pr_create("openSUSE", "geectl", &options, &DryRun::new(true))
            .unwrap_err();
        assert!(err.context.contains("pinned at head"), "{}", err.context);
        let checked = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/branches/feature",
            &branch_json("feature", CHECKED_HEAD, "checked", false),
        );
        let created = client(&checked)
            .pr_create("openSUSE", "geectl", &options, &DryRun::new(true))
            .unwrap();
        assert!(created.is_none());
        assert!(checked.post_calls().is_empty());
    }

    #[test]
    fn pr_create_expected_head_close_failure_names_the_standing_pr() {
        // The head moved while filing and closing the just-filed
        // pull request fails too: the error is the filed form a
        // retrying caller must not file past, naming the pull
        // request that stands.
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/branches/feature",
                &branch_json("feature", CHECKED_HEAD, "checked", false),
            )
            .with_post(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls",
                &pr_json_with_shas(123, "open", false, MOVED_HEAD, MOVED_HEAD),
            )
            .with_patch_error(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/issues/123",
                ErrorKind::ServerError,
            );
        let options = PrCreateOptions::new("feature", "main", "Add feature")
            .unwrap()
            .with_expected_head_sha(CHECKED_HEAD)
            .unwrap();
        let err = client(&http)
            .pr_create("openSUSE", "geectl", &options, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::FiledUncheckedHead);
        assert!(
            err.context.contains("openSUSE/geectl#123"),
            "{}",
            err.context
        );
        assert!(
            err.kind().remediation().contains("do not retry"),
            "{}",
            err.kind().remediation()
        );
    }

    #[test]
    fn pr_create_expected_head_reads_a_renamed_fork() {
        // `alice:topic` targeting `upstream/pkg`, but alice's fork
        // was renamed to `alice/pkg-fork`: the derived
        // `alice/pkg` does not exist, so both pin checks read the
        // renamed fork the parent lookup resolves, never the
        // derived name.
        let http = FakeHttp::new()
            .with_get_error(
                "https://src.opensuse.org/api/v1/repos/alice/pkg",
                ErrorKind::NotFound,
            )
            .with_get(
                "https://src.opensuse.org/api/v1/users/alice/repos?page=1&limit=50",
                &repo_list_json(&[repo_json("alice", "pkg-fork", Some(("upstream", "pkg")))]),
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/alice/pkg-fork/branches/topic",
                &branch_json("topic", CHECKED_HEAD, "checked", false),
            )
            .with_post(
                "https://src.opensuse.org/api/v1/repos/upstream/pkg/pulls",
                &pr_json_with_shas(123, "open", false, CHECKED_HEAD, MOVED_HEAD),
            );
        let options = PrCreateOptions::new("alice:topic", "main", "Add feature")
            .unwrap()
            .with_expected_head_sha(CHECKED_HEAD)
            .unwrap();
        let created = client(&http)
            .pr_create("upstream", "pkg", &options, &DryRun::new(false))
            .unwrap()
            .unwrap();
        assert_eq!(created.number, 123);
        let fork_reads = http
            .get_calls()
            .iter()
            .filter(|url| url.0.contains("/repos/alice/pkg-fork/branches/topic"))
            .count();
        assert_eq!(fork_reads, 2, "both pin checks read the renamed fork");
    }

    #[test]
    fn pr_create_expected_head_refuses_a_moved_renamed_fork() {
        // The derived name redirects (a renamed repo 301s) and
        // the renamed fork's branch moved past the checked
        // commit: the pin refuses on the renamed fork's head and
        // nothing posts.
        let http = FakeHttp::new()
            .with_get_error(
                "https://src.opensuse.org/api/v1/repos/alice/pkg",
                ErrorKind::Redirect,
            )
            .with_get(
                "https://src.opensuse.org/api/v1/users/alice/repos?page=1&limit=50",
                &repo_list_json(&[repo_json("alice", "pkg-fork", Some(("upstream", "pkg")))]),
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/alice/pkg-fork/branches/topic",
                &branch_json("topic", MOVED_HEAD, "moved", false),
            );
        let options = PrCreateOptions::new("alice:topic", "main", "Add feature")
            .unwrap()
            .with_expected_head_sha(CHECKED_HEAD)
            .unwrap();
        let err = client(&http)
            .pr_create("upstream", "pkg", &options, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.context.contains("pinned at head"), "{}", err.context);
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn pr_create_expected_head_reads_a_renamed_fork_shadowed_by_a_non_fork() {
        // `alice/pkg` exists but is not a fork of `upstream/pkg`;
        // the real fork is the renamed `alice/pkg-fork`. The pin
        // checks read the fork, never the shadow repo carrying
        // the derived name.
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/alice/pkg",
                &repo_json("alice", "pkg", None),
            )
            .with_get(
                "https://src.opensuse.org/api/v1/users/alice/repos?page=1&limit=50",
                &repo_list_json(&[repo_json("alice", "pkg-fork", Some(("upstream", "pkg")))]),
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/alice/pkg-fork/branches/topic",
                &branch_json("topic", CHECKED_HEAD, "checked", false),
            )
            .with_post(
                "https://src.opensuse.org/api/v1/repos/upstream/pkg/pulls",
                &pr_json_with_shas(123, "open", false, CHECKED_HEAD, MOVED_HEAD),
            );
        let options = PrCreateOptions::new("alice:topic", "main", "Add feature")
            .unwrap()
            .with_expected_head_sha(CHECKED_HEAD)
            .unwrap();
        let created = client(&http)
            .pr_create("upstream", "pkg", &options, &DryRun::new(false))
            .unwrap()
            .unwrap();
        assert_eq!(created.number, 123);
        assert!(
            http.get_calls()
                .iter()
                .all(|call| !call.0.contains("/repos/alice/pkg/branches/")),
            "the shadow repo's branch is never read: {:?}",
            http.get_calls()
        );
    }

    #[test]
    fn pr_create_expected_head_normalizes_a_caller_set_spelling() {
        // The field is public: an uppercase, padded spelling set
        // directly still names the checked commit.
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/branches/feature",
                &branch_json("feature", CHECKED_HEAD, "checked", false),
            )
            .with_post(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls",
                &pr_json_with_shas(123, "open", false, CHECKED_HEAD, MOVED_HEAD),
            );
        let mut options = PrCreateOptions::new("feature", "main", "Add feature").unwrap();
        options.expected_head_sha = Some(format!(" {} ", CHECKED_HEAD.to_ascii_uppercase()));
        let created = client(&http)
            .pr_create("openSUSE", "geectl", &options, &DryRun::new(false))
            .unwrap()
            .unwrap();
        assert_eq!(created.number, 123);
    }

    #[test]
    fn pr_create_expected_head_refuses_an_abbreviated_sha() {
        assert!(
            PrCreateOptions::new("feature", "main", "Add feature")
                .unwrap()
                .with_expected_head_sha("0123456")
                .is_err()
        );
    }

    #[test]
    fn pr_create_options_rejects_bad_head_base_and_title() {
        for (head, base, title) in [
            ("", "main", "Add feature"),
            ("a b", "main", "Add feature"),
            ("a..b", "main", "Add feature"),
            ("own er:feature", "main", "Add feature"),
            ("feature", "", "Add feature"),
            ("feature", "a b", "Add feature"),
            ("feature", "main", ""),
            ("feature", "main", "   "),
        ] {
            assert!(
                PrCreateOptions::new(head, base, title).is_err(),
                "{head:?} to {base:?} with title {title:?} must not build"
            );
        }
    }

    #[test]
    fn pr_create_with_labels_resolves_ids_and_sends_maintainer_edit() {
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/labels?page=1&limit=50",
                r#"[{"id":11,"name":"staging/In Progress"},{"id":12,"name":"bug"}]"#,
            )
            .with_post(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls",
                &pr_json(123, "open", false),
            );
        let mut options = PrCreateOptions::new("feature", "main", "Add feature").unwrap();
        options.labels = vec!["staging/In Progress".to_string()];
        options.allow_maintainer_edit = true;
        client(&http)
            .pr_create("openSUSE", "geectl", &options, &DryRun::new(false))
            .unwrap()
            .unwrap();
        assert_eq!(
            http.post_calls()[0].1,
            r#"{"head":"feature","base":"main","title":"Add feature","draft":false,"labels":[11],"allow_maintainer_edit":true}"#
        );
    }

    #[test]
    fn pr_create_with_unknown_label_refuses_before_post() {
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/labels?page=1&limit=50",
            r#"[{"id":12,"name":"bug"}]"#,
        );
        let mut options = PrCreateOptions::new("feature", "main", "Add feature").unwrap();
        options.labels = vec!["staging/In Progress".to_string()];
        let err = client(&http)
            .pr_create("openSUSE", "geectl", &options, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn pr_edit_options_sends_only_set_fields() {
        let http = FakeHttp::new().with_patch(
            "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/123",
            &pr_json(123, "open", false),
        );
        let options = PrEditOptions {
            body: Some("PR: pool/vim#3".to_string()),
            allow_maintainer_edit: Some(true),
            ..Default::default()
        };
        client(&http)
            .pr_edit_options("openSUSE", "geectl", 123, &options, &DryRun::new(false))
            .unwrap()
            .unwrap();
        assert_eq!(
            http.patch_calls()[0].1,
            r#"{"body":"PR: pool/vim#3","allow_maintainer_edit":true}"#
        );
        let dry = client(&http)
            .pr_edit_options("openSUSE", "geectl", 123, &options, &DryRun::new(true))
            .unwrap();
        assert!(dry.is_none());
        assert_eq!(http.patch_calls().len(), 1);
    }

    #[test]
    fn pr_list_by_label_filters_server_side() {
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/labels?page=1&limit=50",
                r#"[{"id":11,"name":"staging/Backlog"}]"#,
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/pulls?state=open&labels=11&page=1&limit=50",
                &format!("[{}]", pr_json(7, "open", false)),
            );
        let prs = client(&http)
            .pr_list_by_label(
                "openSUSE",
                "Factory",
                GiteaPullRequestState::Open,
                "staging/Backlog",
            )
            .unwrap();
        assert_eq!(prs.len(), 1);
        assert_eq!(prs[0].number, 7);
    }

    #[test]
    fn repo_forks_lists_forks() {
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/forks?page=1&limit=50",
            r#"[{"id":1,"owner":{"login":"alice"},"name":"Factory","full_name":"alice/Factory","default_branch":"factory","private":false,"clone_url":"https://src.opensuse.org/alice/Factory.git","ssh_url":"git@src.opensuse.org:alice/Factory.git"}]"#,
        );
        let forks = client(&http).repo_forks("openSUSE", "Factory").unwrap();
        assert_eq!(forks.len(), 1);
        assert_eq!(forks[0].full_name, "alice/Factory");
    }

    #[test]
    fn pr_comments_parses_comments() {
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/issues/122/comments?page=1&limit=50",
            r#"[{"id": 7, "user": {"login": "plusky"}, "body": "One nit.", "created_at": "2026-11-22T19:52:58Z"}]"#,
        );
        let comments = client(&http)
            .pr_comments("openSUSE", "geectl", 122)
            .unwrap();
        assert_eq!(comments.len(), 1);
        assert_eq!(comments[0].id, 7);
        assert_eq!(comments[0].user.as_ref().unwrap().login, "plusky");
        assert_eq!(comments[0].body, "One nit.");
    }

    #[test]
    fn pr_comment_add_posts_the_comment() {
        let http = FakeHttp::new().with_post(
            "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/issues/122/comments",
            r#"{"id": 7, "user": {"login": "plusky"}, "body": "One nit.", "created_at": "2026-11-22T19:52:58Z"}"#,
        );
        let comment = client(&http)
            .pr_comment_add("openSUSE", "geectl", 122, "One nit.", &DryRun::new(false))
            .unwrap()
            .unwrap();
        assert_eq!(comment.id, 7);
        assert_eq!(comment.body, "One nit.");
        let calls = http.post_calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].1, r#"{"body":"One nit."}"#);
    }

    #[test]
    fn pr_comment_add_dry_run_posts_nothing() {
        let http = FakeHttp::new().with_post(
            "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/issues/122/comments",
            r#"{"id": 7, "user": {"login": "plusky"}, "body": "One nit.", "created_at": "2026-11-22T19:52:58Z"}"#,
        );
        let comment = client(&http)
            .pr_comment_add("openSUSE", "geectl", 122, "One nit.", &DryRun::new(true))
            .unwrap();
        assert!(comment.is_none());
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn pr_comment_add_refuses_an_empty_body() {
        let http = FakeHttp::new();
        let err = client(&http)
            .pr_comment_add("openSUSE", "geectl", 122, " ", &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.context.contains("says nothing"), "{}", err.context);
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn pr_comment_add_dry_run_refuses_an_empty_body() {
        let http = FakeHttp::new();
        let dry = DryRun::new(true);
        let err = client(&http)
            .pr_comment_add("openSUSE", "geectl", 122, "", &dry)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.context.contains("says nothing"), "{}", err.context);
        assert!(dry.plan().is_empty());
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn pr_review_cancel_request_deletes_with_the_lists() {
        let http = FakeHttp::new().with_delete(
            "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/requested_reviewers",
            "",
        );
        let cancelled = client(&http)
            .pr_review_cancel_request(
                "openSUSE",
                "geectl",
                122,
                &["bob".to_string()],
                &["probe-team".to_string()],
                &DryRun::new(false),
            )
            .unwrap()
            .unwrap();
        assert_eq!(cancelled, vec!["bob", "@probe-team"]);
        let calls = http.delete_json_calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(
            calls[0].1,
            r#"{"reviewers":["bob"],"team_reviewers":["probe-team"]}"#
        );
        assert!(calls[0].2);
    }

    #[test]
    fn pr_review_cancel_request_empty_lists_are_refused() {
        let http = FakeHttp::new();
        let err = client(&http)
            .pr_review_cancel_request("openSUSE", "geectl", 122, &[], &[], &DryRun::new(false))
            .expect_err("an empty cancel must fail before any DELETE");
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.delete_json_calls().is_empty());
    }

    #[test]
    fn pr_review_cancel_request_dry_run_deletes_nothing() {
        let http = FakeHttp::new().with_delete(
            "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/requested_reviewers",
            "",
        );
        let cancelled = client(&http)
            .pr_review_cancel_request(
                "openSUSE",
                "geectl",
                122,
                &["bob".to_string()],
                &[],
                &DryRun::new(true),
            )
            .unwrap();
        assert!(cancelled.is_none());
        assert!(http.delete_json_calls().is_empty());
    }

    #[test]
    fn pr_review_request_posts_with_the_lists() {
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/orgs/openSUSE/teams?page=1&limit=50",
            &team_list_json(&[team_json(
                7,
                "openSUSE",
                "probe-team",
                    "none",
                    "read",
                    &["repo.code"],
                    false,
                    false,
                )]),
            )
            .with_post(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/requested_reviewers",
                "[]",
            );
        let requested = client(&http)
            .pr_review_request(
                "openSUSE",
                "geectl",
                122,
                &["bob".to_string()],
                &["probe-team".to_string()],
                &DryRun::new(false),
            )
            .unwrap()
            .unwrap();
        assert_eq!(requested, vec!["bob", "@probe-team"]);
        let calls = http.post_calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(
            calls[0].1,
            r#"{"reviewers":["bob"],"team_reviewers":["probe-team"]}"#
        );
        assert!(calls[0].2);
    }

    #[test]
    fn pr_review_request_empty_lists_are_refused() {
        let http = FakeHttp::new();
        let err = client(&http)
            .pr_review_request("openSUSE", "geectl", 122, &[], &[], &DryRun::new(false))
            .expect_err("an empty request must fail before any POST");
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn pr_review_request_dry_run_posts_nothing() {
        let http = FakeHttp::new().with_post(
            "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/requested_reviewers",
            "[]",
        );
        let requested = client(&http)
            .pr_review_request(
                "openSUSE",
                "geectl",
                122,
                &["bob".to_string()],
                &[],
                &DryRun::new(true),
            )
            .unwrap();
        assert!(requested.is_none());
        assert!(http.get_calls().is_empty());
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn pr_review_request_asks_a_user_who_is_not_a_collaborator() {
        // The server records the request for any user, collaborator or not: no collaborator read runs, so a 404 there cannot fail it.
        let http = FakeHttp::new().with_post(
            "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/requested_reviewers",
            "[]",
        );
        let requested = client(&http)
            .pr_review_request(
                "openSUSE",
                "geectl",
                122,
                &["bob".to_string()],
                &[],
                &DryRun::new(false),
            )
            .unwrap()
            .unwrap();
        assert_eq!(requested, vec!["bob"]);
        assert!(http.get_calls().is_empty());
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn pr_review_request_unknown_team_is_refused() {
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/orgs/openSUSE/teams?page=1&limit=50",
            &team_list_json(&[team_json(
                7,
                "openSUSE",
                "reviewers",
                "none",
                "read",
                &["repo.code"],
                false,
                false,
            )]),
        );
        let err = client(&http)
            .pr_review_request(
                "openSUSE",
                "geectl",
                122,
                &["bob".to_string()],
                &["probe-team".to_string()],
                &DryRun::new(false),
            )
            .expect_err("an unknown team must fail before any POST");
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.to_string().contains("probe-team"));
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn pr_review_request_team_on_a_user_owned_repo_is_refused() {
        // A user-owned repo has no org team list: the list read 404s, and the team is refused by name instead of the raw NotFound propagating.
        let http = FakeHttp::new().with_get_error(
            "https://src.opensuse.org/api/v1/orgs/openSUSE/teams?page=1&limit=50",
            ErrorKind::NotFound,
        );
        let err = client(&http)
            .pr_review_request(
                "openSUSE",
                "geectl",
                122,
                &["bob".to_string()],
                &["probe-team".to_string()],
                &DryRun::new(false),
            )
            .expect_err("a team on a user-owned repo must fail before any POST");
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.to_string().contains("probe-team"));
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn pr_review_request_dedupes_names() {
        let http = FakeHttp::new().with_post(
            "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/requested_reviewers",
            "[]",
        );
        let requested = client(&http)
            .pr_review_request(
                "openSUSE",
                "geectl",
                122,
                &["bob".to_string(), "bob".to_string()],
                &[],
                &DryRun::new(false),
            )
            .unwrap()
            .unwrap();
        assert_eq!(requested, vec!["bob"]);
        assert!(http.get_calls().is_empty());
        assert_eq!(http.post_calls().len(), 1);
        assert_eq!(
            http.post_calls()[0].1,
            r#"{"reviewers":["bob"],"team_reviewers":[]}"#
        );
    }

    #[test]
    fn pr_review_request_invalid_reviewer_name_is_refused() {
        let http = FakeHttp::new();
        let err = client(&http)
            .pr_review_request(
                "openSUSE",
                "geectl",
                122,
                &["bad name".to_string()],
                &[],
                &DryRun::new(false),
            )
            .expect_err("an invalid reviewer name must fail before any read");
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.to_string().contains("reviewer"));
        assert!(http.get_calls().is_empty());
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn pr_labels_add_posts_names_and_returns_the_list() {
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/labels?page=1&limit=50",
                r#"[{"id":1,"name":"bug"},{"id":2,"name":"wontfix"}]"#,
            )
            .with_post(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/issues/122/labels",
                r#"[{"id":1,"name":"bug"}]"#,
            );
        let added = client(&http)
            .pr_labels_add(
                "openSUSE",
                "geectl",
                122,
                &["bug".to_string()],
                &DryRun::new(false),
            )
            .unwrap()
            .expect("a non-dry-run add returns the labels");
        assert_eq!(
            added,
            vec![GiteaLabel {
                id: 1,
                name: "bug".to_string(),
            }]
        );
        assert_eq!(
            http.get_calls(),
            vec![(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/labels?page=1&limit=50"
                    .to_string(),
                true
            )]
        );
        assert_eq!(
            http.post_calls(),
            vec![(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/issues/122/labels"
                    .to_string(),
                r#"{"labels":["bug"]}"#.to_string(),
                true
            )]
        );
    }

    #[test]
    fn pr_labels_add_dedupes_names() {
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/labels?page=1&limit=50",
                r#"[{"id":1,"name":"bug"}]"#,
            )
            .with_post(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/issues/122/labels",
                r#"[{"id":1,"name":"bug"}]"#,
            );
        let added = client(&http)
            .pr_labels_add(
                "openSUSE",
                "geectl",
                122,
                &["bug".to_string(), "bug".to_string()],
                &DryRun::new(false),
            )
            .unwrap()
            .expect("a non-dry-run add returns the labels");
        assert_eq!(added.len(), 1);
        assert_eq!(http.post_calls().len(), 1);
        assert_eq!(http.post_calls()[0].1, r#"{"labels":["bug"]}"#);
    }

    #[test]
    fn pr_labels_add_unknown_name_is_refused() {
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/labels?page=1&limit=50",
            r#"[{"id":1,"name":"bug"}]"#,
        );
        let err = client(&http)
            .pr_labels_add(
                "openSUSE",
                "geectl",
                122,
                &["no-such-label".to_string()],
                &DryRun::new(false),
            )
            .expect_err("an unknown label name must fail before any POST");
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.to_string().contains("no-such-label"));
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn pr_labels_add_empty_list_is_refused() {
        let http = FakeHttp::new();
        let err = client(&http)
            .pr_labels_add("openSUSE", "geectl", 122, &[], &DryRun::new(false))
            .expect_err("an empty add must fail before any read");
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.get_calls().is_empty());
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn pr_labels_add_dry_run_reads_and_posts_nothing() {
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/labels?page=1&limit=50",
                r#"[{"id":1,"name":"bug"}]"#,
            )
            .with_post(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/issues/122/labels",
                r#"[{"id":1,"name":"bug"}]"#,
            );
        let added = client(&http)
            .pr_labels_add(
                "openSUSE",
                "geectl",
                122,
                &["bug".to_string()],
                &DryRun::new(true),
            )
            .unwrap();
        assert!(added.is_none());
        assert!(http.get_calls().is_empty());
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn pr_labels_add_bad_response_is_a_server_error() {
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/labels?page=1&limit=50",
                r#"[{"id":1,"name":"bug"}]"#,
            )
            .with_post(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/issues/122/labels",
                "not json",
            );
        let err = client(&http)
            .pr_labels_add(
                "openSUSE",
                "geectl",
                122,
                &["bug".to_string()],
                &DryRun::new(false),
            )
            .expect_err("a malformed labels response is a server error");
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn pr_labels_add_zero_number_is_refused() {
        let http = FakeHttp::new();
        let err = client(&http)
            .pr_labels_add(
                "openSUSE",
                "geectl",
                0,
                &["bug".to_string()],
                &DryRun::new(false),
            )
            .expect_err("number 0 names no pull request");
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn pr_labels_remove_deletes_each_id_and_returns_names() {
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/labels?page=1&limit=50",
                r#"[{"id":1,"name":"bug"},{"id":2,"name":"wontfix"}]"#,
            )
            .with_delete(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/issues/122/labels/1",
                "",
            )
            .with_delete(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/issues/122/labels/2",
                "",
            );
        let removed = client(&http)
            .pr_labels_remove(
                "openSUSE",
                "geectl",
                122,
                &["bug".to_string(), "wontfix".to_string()],
                &DryRun::new(false),
            )
            .unwrap()
            .expect("a non-dry-run remove returns the names");
        assert_eq!(removed, vec!["bug".to_string(), "wontfix".to_string()]);
        assert_eq!(
            http.delete_calls(),
            vec![
                (
                    "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/issues/122/labels/1"
                        .to_string(),
                    true
                ),
                (
                    "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/issues/122/labels/2"
                        .to_string(),
                    true
                ),
            ]
        );
    }

    #[test]
    fn pr_labels_remove_unknown_name_is_refused() {
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/labels?page=1&limit=50",
            r#"[{"id":1,"name":"bug"}]"#,
        );
        let err = client(&http)
            .pr_labels_remove(
                "openSUSE",
                "geectl",
                122,
                &["no-such-label".to_string()],
                &DryRun::new(false),
            )
            .expect_err("an unknown label name must fail before any DELETE");
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.delete_calls().is_empty());
    }

    #[test]
    fn pr_labels_remove_empty_list_is_refused() {
        let http = FakeHttp::new();
        let err = client(&http)
            .pr_labels_remove("openSUSE", "geectl", 122, &[], &DryRun::new(false))
            .expect_err("an empty remove must fail before any read");
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.get_calls().is_empty());
        assert!(http.delete_calls().is_empty());
    }

    #[test]
    fn pr_labels_remove_dry_run_deletes_nothing() {
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/labels?page=1&limit=50",
                r#"[{"id":1,"name":"bug"}]"#,
            )
            .with_delete(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/issues/122/labels/1",
                "",
            );
        let removed = client(&http)
            .pr_labels_remove(
                "openSUSE",
                "geectl",
                122,
                &["bug".to_string()],
                &DryRun::new(true),
            )
            .unwrap();
        assert!(removed.is_none());
        assert!(http.get_calls().is_empty());
        assert!(http.delete_calls().is_empty());
    }

    #[test]
    fn pr_labels_remove_zero_number_is_refused() {
        let http = FakeHttp::new();
        let err = client(&http)
            .pr_labels_remove(
                "openSUSE",
                "geectl",
                0,
                &["bug".to_string()],
                &DryRun::new(false),
            )
            .expect_err("number 0 names no pull request");
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.get_calls().is_empty());
        assert!(http.delete_calls().is_empty());
    }

    #[test]
    fn pr_labels_remove_dedupes_names() {
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/labels?page=1&limit=50",
                r#"[{"id":1,"name":"bug"}]"#,
            )
            .with_delete(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/issues/122/labels/1",
                "",
            );
        let removed = client(&http)
            .pr_labels_remove(
                "openSUSE",
                "geectl",
                122,
                &["bug".to_string(), "bug".to_string()],
                &DryRun::new(false),
            )
            .unwrap()
            .expect("a non-dry-run remove returns the names");
        assert_eq!(removed, vec!["bug".to_string()]);
        assert_eq!(http.delete_calls().len(), 1);
    }

    #[test]
    fn merge_method_spellings_round_trip() {
        use std::str::FromStr;
        for (spelling, method) in [
            ("merge", GiteaMergeMethod::Merge),
            ("rebase", GiteaMergeMethod::Rebase),
            ("rebase-merge", GiteaMergeMethod::RebaseMerge),
            ("squash", GiteaMergeMethod::Squash),
            ("fast-forward-only", GiteaMergeMethod::FastForwardOnly),
        ] {
            assert_eq!(GiteaMergeMethod::from_str(spelling).unwrap(), method);
            assert_eq!(method.as_str(), spelling);
        }
        let err =
            GiteaMergeMethod::from_str("cherry-pick").expect_err("an unknown merge method fails");
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.to_string().contains("cherry-pick"));
    }

    #[test]
    fn pr_merge_retries_a_405_while_mergeability_settles() {
        // Gitea recomputes mergeability between the pre-check
        // read and the POST: the first POST answers 405 "Please
        // try again later", the retry lands.
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                &pr_json(122, "open", false),
            )
            .with_post_error_status(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/merge",
                ErrorKind::InvalidInput,
                405,
            )
            .with_post(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/merge",
                "",
            );
        let merged = client(&http)
            .pr_merge("openSUSE", "geectl", 122, None, None, &DryRun::new(false))
            .unwrap();
        assert!(merged.is_some());
        assert_eq!(http.post_calls().len(), 2);
    }

    #[test]
    fn pr_merge_405_with_unusable_retry_after_does_not_repost() {
        // A 405 carrying an unusable Retry-After refuses the
        // cadence retry: re-posting on the 1s cadence would
        // re-ask sooner than the server asked.
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                &pr_json(122, "open", false),
            )
            .with_post_error_status(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/merge",
                ErrorKind::InvalidInput,
                405,
            )
            .with_post_error_retry_after_signal(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/merge",
                ErrorKind::InvalidInput,
                crate::error::RetryAfterSignal::Unusable,
            );
        let err = client(&http)
            .pr_merge("openSUSE", "geectl", 122, None, None, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.status(), Some(405));
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn pr_merge_405_named_retry_after_floors_the_repost() {
        // A 405 naming a wait floors the repost delay: the
        // second POST goes out only after the named wait.
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                &pr_json(122, "open", false),
            )
            .with_post_error_status(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/merge",
                ErrorKind::InvalidInput,
                405,
            )
            .with_post_error_retry_after_sequence(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/merge",
                &[(
                    ErrorKind::InvalidInput,
                    crate::error::RetryAfterSignal::Wait(std::time::Duration::from_secs(1)),
                )],
            )
            .with_post(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/merge",
                "",
            );
        let started = std::time::Instant::now();
        let merged = client(&http)
            .pr_merge("openSUSE", "geectl", 122, None, None, &DryRun::new(false))
            .unwrap();
        assert!(merged.is_some());
        assert_eq!(http.post_calls().len(), 2);
        assert!(
            started.elapsed() >= std::time::Duration::from_secs(1),
            "repost waited the named second: {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn pr_merge_405_exhaustion_is_bounded_and_names_the_state() {
        // A permanent 405 retries the bounded attempts, then
        // re-reads the PR: still open and mergeable, so the
        // original 405 returns — after exactly 31 posts.
        let errors = vec![(ErrorKind::InvalidInput, 405); 40];
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                &pr_json(122, "open", false),
            )
            .with_post_error_status_sequence(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/merge",
                &errors,
            );
        let err = client(&http)
            .pr_merge("openSUSE", "geectl", 122, None, None, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.status(), Some(405));
        assert_eq!(http.post_calls().len(), 31);
    }

    #[test]
    fn pr_merge_405_retry_names_the_current_state() {
        // The PR turns closed, draft, or unmergeable during the
        // retries: the re-check before the first retry names
        // that state and no further POST goes out; a PR merged
        // meanwhile at the checked head reads as success.
        let open = pr_json(122, "open", false);
        let draft = open.replace("\"draft\": false", "\"draft\": true");
        let unmergeable = open.replace("\"mergeable\": true", "\"mergeable\": false");
        for (second, expect_ok, needle) in [
            (
                pr_json(122, "closed", false),
                false,
                "closed without being merged",
            ),
            (draft, false, "is a draft"),
            (unmergeable, false, "is not mergeable"),
            (pr_json(122, "closed", true), true, ""),
        ] {
            let errors = vec![(ErrorKind::InvalidInput, 405); 40];
            let http = FakeHttp::new()
                .with_get_sequence(
                    "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                    &[open.as_str(), second.as_str()],
                )
                .with_post_error_status_sequence(
                    "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/merge",
                    &errors,
                );
            let result =
                client(&http).pr_merge("openSUSE", "geectl", 122, None, None, &DryRun::new(false));
            if expect_ok {
                assert!(result.unwrap().is_some());
            } else {
                let err = result.unwrap_err();
                assert!(err.to_string().contains(needle), "{err}");
            }
            assert_eq!(http.post_calls().len(), 1);
        }
    }

    #[test]
    fn pr_merge_405_retry_refuses_when_the_recheck_read_fails() {
        // The re-check read fails: the retry cannot be guarded,
        // so the original 405 returns instead of a blind replay.
        let checked = pr_json(122, "open", false);
        let http = FakeHttp::new()
            .with_get_sequence(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                &[checked.as_str()],
            )
            .with_post_error_status(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/merge",
                ErrorKind::InvalidInput,
                405,
            )
            .with_post(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/merge",
                "",
            );
        let err = client(&http)
            .pr_merge("openSUSE", "geectl", 122, None, None, &DryRun::new(false))
            .expect_err("an unguardable retry must return the 405");
        assert_eq!(err.status(), Some(405));
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn pr_merge_405_then_a_head_change_refuses_without_reposting() {
        // A push lands during the 405 sleep: the retry must not
        // merge the new head the pre-check never saw. The
        // re-read before the retry refuses, naming both heads,
        // and no second POST goes out.
        let checked = pr_json(122, "open", false);
        let moved = pr_json_with_shas(
            122,
            "open",
            false,
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa",
        );
        let http = FakeHttp::new()
            .with_get_sequence(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                &[checked.as_str(), moved.as_str()],
            )
            .with_post_error_status(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/merge",
                ErrorKind::InvalidInput,
                405,
            )
            .with_post(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/merge",
                "",
            );
        let err = client(&http)
            .pr_merge("openSUSE", "geectl", 122, None, None, &DryRun::new(false))
            .expect_err("a head change during the 405 retry must refuse");
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.to_string().contains("head changed"), "got {err}");
        assert!(
            err.to_string()
                .contains("e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa"),
            "got {err}"
        );
        assert!(
            err.to_string()
                .contains("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
            "got {err}"
        );
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn pr_merge_405_then_merged_at_a_new_head_is_not_success() {
        // Someone pushes B and merges B during the retries: the
        // checked head A never merged, so the concurrent merge
        // is not this call's success.
        let checked = pr_json(122, "open", false);
        let merged_moved = pr_json_with_shas(
            122,
            "closed",
            true,
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa",
        );
        let http = FakeHttp::new()
            .with_get_sequence(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                &[checked.as_str(), merged_moved.as_str()],
            )
            .with_post_error_status(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/merge",
                ErrorKind::InvalidInput,
                405,
            )
            .with_post(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/merge",
                "",
            );
        let err = client(&http)
            .pr_merge("openSUSE", "geectl", 122, None, None, &DryRun::new(false))
            .expect_err("a merge of a different head must not read as success");
        assert!(err.to_string().contains("head changed"), "got {err}");
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn pr_merge_409_head_out_of_date_names_the_change() {
        // The pin trips server-side: a push lands between the
        // pre-check read and the POST, Gitea answers 409 "head
        // out of date", and the refusal names both heads
        // instead of surfacing as a bare conflict.
        let checked = pr_json(122, "open", false);
        let moved = pr_json_with_shas(
            122,
            "open",
            false,
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa",
        );
        let http = FakeHttp::new()
            .with_get_sequence(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                &[checked.as_str(), moved.as_str()],
            )
            .with_post_error_status(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/merge",
                ErrorKind::AlreadyExists,
                409,
            )
            .with_post_error_retry_after_signal(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/merge",
                ErrorKind::AlreadyExists,
                crate::error::RetryAfterSignal::Unusable,
            );
        let err = client(&http)
            .pr_merge("openSUSE", "geectl", 122, None, None, &DryRun::new(false))
            .expect_err("a 409 head mismatch must refuse");
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert_eq!(err.status(), Some(409));
        assert_eq!(
            err.retry_after_signal(),
            crate::error::RetryAfterSignal::Unusable
        );
        assert!(err.to_string().contains("head changed"), "got {err}");
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn pr_merge_refuses_a_pr_with_no_head_revision() {
        // No head SHA means no pin: the merge cannot be bound
        // to the checked head, so it refuses before the POST
        // instead of merging unguarded.
        let body = pr_json_with_shas(
            122,
            "open",
            false,
            "",
            "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa",
        );
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                &body,
            )
            .with_post(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/merge",
                "",
            );
        let err = client(&http)
            .pr_merge("openSUSE", "geectl", 122, None, None, &DryRun::new(false))
            .expect_err("a PR with no head revision must be refused before the POST");
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(err.to_string().contains("no head revision"), "got {err}");
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn pr_merge_does_not_retry_a_non_405_error() {
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                &pr_json(122, "open", false),
            )
            .with_post_error_status(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/merge",
                ErrorKind::InvalidInput,
                422,
            );
        let err = client(&http)
            .pr_merge("openSUSE", "geectl", 122, None, None, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.status(), Some(422));
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn pr_merge_posts_the_method_and_message() {
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                &pr_json(122, "open", false),
            )
            .with_post(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/merge",
                "",
            );
        let merged = client(&http)
            .pr_merge(
                "openSUSE",
                "geectl",
                122,
                Some(GiteaMergeMethod::Squash),
                Some("Merging."),
                &DryRun::new(false),
            )
            .unwrap();
        assert!(merged.is_some());
        let calls = http.post_calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(
            calls[0].1,
            r#"{"Do":"squash","MergeMessageField":"Merging.","head_commit_id":"e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa"}"#
        );
        assert!(calls[0].2);
    }

    #[test]
    fn pr_merge_without_a_method_sends_merge() {
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                &pr_json(122, "open", false),
            )
            .with_post(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/merge",
                "",
            );
        client(&http)
            .pr_merge("openSUSE", "geectl", 122, None, None, &DryRun::new(false))
            .unwrap();
        assert_eq!(
            http.post_calls()[0].1,
            r#"{"Do":"merge","head_commit_id":"e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa"}"#
        );
    }

    #[test]
    fn pr_merge_empty_message_omits_the_field() {
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                &pr_json(122, "open", false),
            )
            .with_post(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/merge",
                "",
            );
        client(&http)
            .pr_merge(
                "openSUSE",
                "geectl",
                122,
                None,
                Some(""),
                &DryRun::new(false),
            )
            .unwrap();
        assert_eq!(
            http.post_calls()[0].1,
            r#"{"Do":"merge","head_commit_id":"e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa"}"#
        );
    }

    #[test]
    fn pr_merge_dry_run_posts_nothing() {
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                &pr_json(122, "open", false),
            )
            .with_post(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/merge",
                "",
            );
        let dry = DryRun::new(true);
        let merged = client(&http)
            .pr_merge(
                "openSUSE",
                "geectl",
                122,
                Some(GiteaMergeMethod::Squash),
                Some("Merging."),
                &dry,
            )
            .unwrap();
        assert!(merged.is_none());
        assert!(http.post_calls().is_empty());
        assert!(http.get_calls().is_empty());
        assert_eq!(dry.plan().len(), 1);
        assert_eq!(
            dry.plan()[0],
            "[dry-run] would: merge pull request openSUSE/geectl#122 with squash (message Merging.)"
        );
    }

    #[test]
    fn pr_merge_dry_run_empty_message_plans_no_message() {
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                &pr_json(122, "open", false),
            )
            .with_post(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/merge",
                "",
            );
        let dry = DryRun::new(true);
        let merged = client(&http)
            .pr_merge("openSUSE", "geectl", 122, None, Some(""), &dry)
            .unwrap();
        assert!(merged.is_none());
        assert!(http.post_calls().is_empty());
        assert!(http.get_calls().is_empty());
        assert_eq!(dry.plan().len(), 1);
        assert_eq!(
            dry.plan()[0],
            "[dry-run] would: merge pull request openSUSE/geectl#122"
        );
    }

    #[test]
    fn pr_merge_refuses_an_unmergeable_pr() {
        // The pre-check reads the PR first: a PR the server reports as not mergeable is refused naming it, and the POST never runs.
        let body = r#"{"number": 122, "title": "change_review_state", "body": null, "state": "open", "draft": false, "merged": false, "mergeable": false, "user": {"login": "scarabeusiv"}, "labels": [], "head": {"label": "change-review-state", "ref": "change-review-state", "sha": "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa", "repo": {"full_name": "scarabeusiv/geectl"}}, "base": {"label": "main", "ref": "main", "sha": "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa", "repo": {"full_name": "openSUSE/geectl"}}}"#;
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                body,
            )
            .with_post(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/merge",
                "",
            );
        let err = client(&http)
            .pr_merge("openSUSE", "geectl", 122, None, None, &DryRun::new(false))
            .expect_err("an unmergeable PR must be refused before the POST");
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.to_string().contains("not mergeable"), "got {err}");
        assert_eq!(
            err.remediation(),
            "resolve the conflict or satisfy the required checks and reviews, then retry",
            "got {err}"
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn pr_merge_refuses_an_already_merged_pr() {
        // An already-merged PR is refused naming it, and the POST never runs.
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                &pr_json(122, "closed", true),
            )
            .with_post(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/merge",
                "",
            );
        let err = client(&http)
            .pr_merge("openSUSE", "geectl", 122, None, None, &DryRun::new(false))
            .expect_err("an already-merged PR must be refused before the POST");
        assert_eq!(err.kind(), ErrorKind::AlreadyExists);
        assert_eq!(err.kind().exit_code(), 10);
        assert!(err.to_string().contains("already merged"), "got {err}");
        assert_eq!(
            err.remediation(),
            "the pull request is already merged; nothing further to do",
            "got {err}"
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn pr_merge_refuses_a_closed_pr() {
        // A closed-but-unmerged PR is refused naming it and the reopen remedy, and the POST never runs: with no mergeability computed it would otherwise fall through to the POST and take the server 405 as a bare InvalidInput.
        let body = r#"{"number": 122, "title": "change_review_state", "body": null, "state": "closed", "draft": false, "merged": false, "mergeable": null, "user": {"login": "scarabeusiv"}, "labels": [], "head": {"label": "change-review-state", "ref": "change-review-state", "sha": "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa", "repo": {"full_name": "scarabeusiv/geectl"}}, "base": {"label": "main", "ref": "main", "sha": "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa", "repo": {"full_name": "openSUSE/geectl"}}}"#;
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                body,
            )
            .with_post(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/merge",
                "",
            );
        let err = client(&http)
            .pr_merge("openSUSE", "geectl", 122, None, None, &DryRun::new(false))
            .expect_err("a closed PR must be refused before the POST");
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.to_string().contains("is closed without being merged"),
            "got {err}"
        );
        assert_eq!(err.remediation(), "reopen it before merging", "got {err}");
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn pr_merge_refuses_a_draft_pr() {
        // A draft PR is refused naming it and the ready remedy, and the POST never runs: Gitea answers a draft merge with a bare 405. The draft arm runs before the mergeable arm: a draft with mergeable false is refused as a draft, not as unmergeable.
        let body = r#"{"number": 122, "title": "change_review_state", "body": null, "state": "open", "draft": true, "merged": false, "mergeable": false, "user": {"login": "scarabeusiv"}, "labels": [], "head": {"label": "change-review-state", "ref": "change-review-state", "sha": "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa", "repo": {"full_name": "scarabeusiv/geectl"}}, "base": {"label": "main", "ref": "main", "sha": "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa", "repo": {"full_name": "openSUSE/geectl"}}}"#;
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                body,
            )
            .with_post(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/merge",
                "",
            );
        let err = client(&http)
            .pr_merge("openSUSE", "geectl", 122, None, None, &DryRun::new(false))
            .expect_err("a draft PR must be refused before the POST");
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.to_string().contains("is a draft"), "got {err}");
        assert!(
            !err.to_string().contains("not mergeable"),
            "the draft arm runs before the mergeable arm; got {err}"
        );
        assert_eq!(
            err.remediation(),
            "mark the pull request ready for review before merging",
            "got {err}"
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn pr_merge_proceeds_when_mergeability_is_uncomputed() {
        // A mergeability the server has not computed (`None`) still lets the server decide: the POST runs.
        let body = r#"{"number": 122, "title": "change_review_state", "body": null, "state": "open", "draft": false, "merged": false, "mergeable": null, "user": {"login": "scarabeusiv"}, "labels": [], "head": {"label": "change-review-state", "ref": "change-review-state", "sha": "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa", "repo": null}, "base": {"label": "main", "ref": "main", "sha": "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa", "repo": {"full_name": "openSUSE/geectl"}}}"#;
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                body,
            )
            .with_post(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/merge",
                "",
            );
        let merged = client(&http)
            .pr_merge("openSUSE", "geectl", 122, None, None, &DryRun::new(false))
            .unwrap();
        assert!(merged.is_some());
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn pr_close_patches_the_state_closed() {
        let http = FakeHttp::new().with_patch(
            "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/issues/122",
            &issue_json(122, "closed", false),
        );
        let issue = client(&http)
            .pr_close("openSUSE", "geectl", 122, &DryRun::new(false))
            .unwrap()
            .unwrap();
        assert_eq!(issue.number, 122);
        assert_eq!(issue.state, "closed");
        let calls = http.patch_calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].1, r#"{"state":"closed"}"#);
        assert!(calls[0].2);
    }

    #[test]
    fn pr_close_dry_run_patches_nothing() {
        let http = FakeHttp::new().with_patch(
            "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/issues/122",
            &issue_json(122, "closed", false),
        );
        let dry = DryRun::new(true);
        let issue = client(&http)
            .pr_close("openSUSE", "geectl", 122, &dry)
            .unwrap();
        assert!(issue.is_none());
        assert!(http.patch_calls().is_empty());
        assert_eq!(dry.plan().len(), 1);
        assert_eq!(
            dry.plan()[0],
            "[dry-run] would: close pull request openSUSE/geectl#122"
        );
    }

    #[test]
    fn pr_reopen_patches_the_state_open() {
        let http = FakeHttp::new().with_patch(
            "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/issues/122",
            &issue_json(122, "open", false),
        );
        let issue = client(&http)
            .pr_reopen("openSUSE", "geectl", 122, &DryRun::new(false))
            .unwrap()
            .unwrap();
        assert_eq!(issue.number, 122);
        assert_eq!(issue.state, "open");
        let calls = http.patch_calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].1, r#"{"state":"open"}"#);
        assert!(calls[0].2);
    }

    #[test]
    fn pr_edit_patches_title_and_body() {
        let http = FakeHttp::new().with_patch(
            "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
            &pr_json(122, "open", false),
        );
        let pr = client(&http)
            .pr_edit(
                "openSUSE",
                "geectl",
                122,
                Some("New title"),
                Some("New body."),
                &DryRun::new(false),
            )
            .unwrap()
            .unwrap();
        assert_eq!(pr.number, 122);
        assert_eq!(pr.title, "change_review_state");
        assert_eq!(pr.body.as_deref(), Some("A test PR body."));
        let calls = http.patch_calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].1, r#"{"title":"New title","body":"New body."}"#);
        assert!(calls[0].2);
    }

    #[test]
    fn pr_edit_patches_title_only_and_omits_the_body() {
        let http = FakeHttp::new().with_patch(
            "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
            &pr_json(122, "open", false),
        );
        let pr = client(&http)
            .pr_edit(
                "openSUSE",
                "geectl",
                122,
                Some("New title"),
                None,
                &DryRun::new(false),
            )
            .unwrap()
            .unwrap();
        assert_eq!(pr.number, 122);
        let calls = http.patch_calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].1, r#"{"title":"New title"}"#);
    }

    #[test]
    fn pr_edit_patches_body_only() {
        let http = FakeHttp::new().with_patch(
            "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
            &pr_json(122, "open", false),
        );
        let pr = client(&http)
            .pr_edit(
                "openSUSE",
                "geectl",
                122,
                None,
                Some("New body."),
                &DryRun::new(false),
            )
            .unwrap()
            .unwrap();
        assert_eq!(pr.number, 122);
        let calls = http.patch_calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].1, r#"{"body":"New body."}"#);
    }

    #[test]
    fn pr_edit_empty_body_is_sent_not_omitted() {
        let http = FakeHttp::new().with_patch(
            "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
            &pr_json(122, "open", false),
        );
        let pr = client(&http)
            .pr_edit(
                "openSUSE",
                "geectl",
                122,
                None,
                Some(""),
                &DryRun::new(false),
            )
            .unwrap()
            .unwrap();
        assert_eq!(pr.number, 122);
        let calls = http.patch_calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].1, r#"{"body":""}"#);
    }

    #[test]
    fn pr_edit_dry_run_patches_nothing() {
        let http = FakeHttp::new().with_patch(
            "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
            &pr_json(122, "open", false),
        );
        let dry = DryRun::new(true);
        let pr = client(&http)
            .pr_edit(
                "openSUSE",
                "geectl",
                122,
                Some("New title"),
                Some("New body."),
                &dry,
            )
            .unwrap();
        assert!(pr.is_none());
        assert!(http.patch_calls().is_empty());
        assert_eq!(dry.plan().len(), 1);
        assert_eq!(
            dry.plan()[0],
            "[dry-run] would: edit pull request openSUSE/geectl#122"
        );
    }

    #[test]
    fn pr_edit_on_a_missing_pr_fails() {
        let http = FakeHttp::new().with_patch_error(
            "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
            ErrorKind::NotFound,
        );
        let err = client(&http)
            .pr_edit(
                "openSUSE",
                "geectl",
                122,
                Some("New title"),
                Some("New body."),
                &DryRun::new(false),
            )
            .expect_err("an edit of a missing PR must fail");
        assert_eq!(err.kind(), ErrorKind::NotFound);
    }

    #[test]
    fn pr_close_on_a_missing_pr_fails() {
        let http = FakeHttp::new().with_patch_error(
            "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/issues/122",
            ErrorKind::NotFound,
        );
        let err = client(&http)
            .pr_close("openSUSE", "geectl", 122, &DryRun::new(false))
            .expect_err("a close of a missing PR must fail");
        assert_eq!(err.kind(), ErrorKind::NotFound);
    }

    #[test]
    fn parse_gitea_repo_splits_and_validates() {
        assert_eq!(
            parse_gitea_repo("pool/systemd").unwrap(),
            ("pool".to_string(), "systemd".to_string())
        );
        for invalid in [
            "pool",
            "pool/",
            "/systemd",
            "a/b/c",
            "pool/systemd ",
            "",
            "pool//systemd",
            "devel:foo/foo",
            "pool/devel:foo",
        ] {
            assert!(
                parse_gitea_repo(invalid).is_err(),
                "{invalid:?} must not parse as a repository"
            );
        }
    }

    #[test]
    fn branch_list_bound_fails_instead_of_truncating() {
        let page = branch_list_json(
            &(0..50)
                .map(|n| {
                    branch_json(
                        &format!("branch-{n:02}"),
                        "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa",
                        "x",
                        false,
                    )
                })
                .collect::<Vec<_>>(),
        );
        let mut http = FakeHttp::new();
        for n in 1..=10 {
            http = http.with_get(
                &format!(
                    "https://src.opensuse.org/api/v1/repos/pool/systemd/branches?page={n}&limit=50"
                ),
                &page,
            );
        }
        http = http.with_get(
            "https://src.opensuse.org/api/v1/repos/pool/systemd/branches?page=11&limit=50",
            &branch_list_json(&[branch_json(
                "branch-500",
                "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa",
                "x",
                false,
            )]),
        );
        let err = client(&http).branch_list("pool", "systemd").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::SearchTooBroad);
        assert!(
            err.to_string().contains("pool/systemd"),
            "the bound error must name the repo; got {err}"
        );
        assert!(
            !err.to_string().contains("narrow"),
            "the error must not promise a narrower scope that does not exist; got {err}"
        );
        assert_eq!(
            err.remediation(),
            "the list is bounded at 500 entries",
            "the remediation field must carry the bound, not the kind generic; got {err}"
        );
    }

    #[test]
    fn branch_list_exactly_at_the_bound_is_returned() {
        // Ten full pages (500 branches) and page 11 is empty: the
        // list is exactly at the bound, so it is returned.
        let page = branch_list_json(
            &(0..50)
                .map(|n| {
                    branch_json(
                        &format!("branch-{n:02}"),
                        "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa",
                        "x",
                        false,
                    )
                })
                .collect::<Vec<_>>(),
        );
        let mut http = FakeHttp::new();
        for n in 1..=10 {
            http = http.with_get(
                &format!(
                    "https://src.opensuse.org/api/v1/repos/pool/systemd/branches?page={n}&limit=50"
                ),
                &page,
            );
        }
        http = http.with_get(
            "https://src.opensuse.org/api/v1/repos/pool/systemd/branches?page=11&limit=50",
            "[]",
        );
        let branches = client(&http).branch_list("pool", "systemd").unwrap();
        assert_eq!(branches.len(), 500);
    }

    #[test]
    fn branch_get_parses_a_branch() {
        let sha = "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa";
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/repos/pool/systemd/branches/factory",
            &branch_json("factory", sha, "OBS bridge sync", false),
        );
        let branch = client(&http)
            .branch_get("pool", "systemd", "factory")
            .unwrap();
        assert_eq!(branch.name, "factory");
        assert_eq!(branch.commit.id, sha);
        assert_eq!(
            http.get_calls(),
            vec![(
                "https://src.opensuse.org/api/v1/repos/pool/systemd/branches/factory".to_string(),
                true
            )]
        );
    }

    #[test]
    fn branch_get_reads_a_project_scmsync_repo() {
        let sha = "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa";
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/repos/devel:foo/systemd/branches/factory",
            &branch_json("factory", sha, "OBS bridge sync", false),
        );
        let branch = client(&http)
            .branch_get("devel:foo", "systemd", "factory")
            .unwrap();
        assert_eq!(branch.name, "factory");
        assert_eq!(branch.commit.id, sha);
        assert_eq!(
            http.get_calls(),
            vec![(
                "https://src.opensuse.org/api/v1/repos/devel:foo/systemd/branches/factory"
                    .to_string(),
                true
            )]
        );
    }

    #[test]
    fn branch_without_protected_fails_to_parse() {
        // `protected` is required: a server that omits it must
        // fail the parse instead of reading the branch as
        // unprotected. Unknown fields stay tolerated. The failure
        // must name the missing field, so a different parse
        // breakage in the fixture cannot pass this test.
        let body = r#"{"name": "factory", "commit": {"id": "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa", "message": "OBS bridge sync"}, "future_field": "tolerated"}"#;
        let err = serde_json::from_str::<GiteaBranch>(body)
            .expect_err("a branch without `protected` must fail to parse");
        assert!(
            err.to_string().contains("protected"),
            "the parse failure must name the missing `protected` field; got {err}"
        );
    }

    #[test]
    fn branch_get_encodes_a_slashed_branch_name() {
        let sha = "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa";
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/repos/pool/systemd/branches/feature%2Fx",
            &branch_json("feature/x", sha, "work in progress", false),
        );
        let branch = client(&http)
            .branch_get("pool", "systemd", "feature/x")
            .unwrap();
        assert_eq!(branch.name, "feature/x");
        assert_eq!(branch.commit.id, sha);
    }

    #[test]
    fn branch_create_from_a_branch_posts_the_source() {
        let sha = "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa";
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/pool/systemd/branches/main",
                &branch_json("main", sha, "OBS bridge sync", false),
            )
            .with_get_error(
                "https://src.opensuse.org/api/v1/repos/pool/systemd/branches/slfo-1.2",
                ErrorKind::NotFound,
            )
            .with_post(
                "https://src.opensuse.org/api/v1/repos/pool/systemd/branches",
                &branch_json("slfo-1.2", sha, "OBS bridge sync", false),
            );
        let created = client(&http)
            .branch_create(
                "pool",
                "systemd",
                "slfo-1.2",
                Some("main"),
                &DryRun::new(false),
            )
            .unwrap()
            .expect("a live create returns the created branch");
        assert_eq!(created.name, "slfo-1.2");
        assert_eq!(created.commit.id, sha);
        assert_eq!(
            http.post_calls(),
            vec![(
                "https://src.opensuse.org/api/v1/repos/pool/systemd/branches".to_string(),
                r#"{"new_branch_name":"slfo-1.2","old_branch_name":"main"}"#.to_string(),
                true
            )]
        );
    }

    #[test]
    fn branch_create_defaults_to_the_default_branch() {
        let sha = "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa";
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/pool/systemd",
                &repo_json_branch("pool", "systemd", None, "main", false),
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/pool/systemd/branches/main",
                &branch_json("main", sha, "OBS bridge sync", false),
            )
            .with_get_error(
                "https://src.opensuse.org/api/v1/repos/pool/systemd/branches/slfo-1.2",
                ErrorKind::NotFound,
            )
            .with_post(
                "https://src.opensuse.org/api/v1/repos/pool/systemd/branches",
                &branch_json("slfo-1.2", sha, "OBS bridge sync", false),
            );
        let created = client(&http)
            .branch_create("pool", "systemd", "slfo-1.2", None, &DryRun::new(false))
            .unwrap()
            .expect("a live create returns the created branch");
        assert_eq!(created.name, "slfo-1.2");
        assert_eq!(
            http.post_calls(),
            vec![(
                "https://src.opensuse.org/api/v1/repos/pool/systemd/branches".to_string(),
                r#"{"new_branch_name":"slfo-1.2","old_branch_name":"main"}"#.to_string(),
                true
            )]
        );
    }

    #[test]
    fn branch_create_without_a_default_branch_names_the_repo_and_needs_from() {
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/repos/pool/systemd",
            &repo_json_branch("pool", "systemd", None, "", false),
        );
        let err = client(&http)
            .branch_create("pool", "systemd", "slfo-1.2", None, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        // Not "invalid git branch name": the repo has no default
        // branch, so the error names the repo and the --from that
        // would name the source instead.
        assert!(err.context.contains("pool/systemd"), "got {}", err.context);
        assert!(err.context.contains("--from"), "got {}", err.context);
        // No branch read and no create: the failure is the missing
        // default branch, found at the repo read.
        assert_eq!(
            http.get_calls(),
            vec![(
                "https://src.opensuse.org/api/v1/repos/pool/systemd".to_string(),
                true
            )]
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn branch_create_from_a_sha_is_refused() {
        let sha = "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa";
        let http = FakeHttp::new();
        let err = client(&http)
            .branch_create(
                "pool",
                "systemd",
                "slfo-1.2",
                Some(sha),
                &DryRun::new(false),
            )
            .unwrap_err();
        // Gitea resolves `old_branch_name` as a branch name
        // only — a SHA answers 404 — so a SHA source is refused
        // client-side with the reason, never posted.
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.context.contains(sha), "got {}", err.context);
        assert!(
            err.context.contains("--from <branch>"),
            "got {}",
            err.context
        );
        assert!(http.get_calls().is_empty());
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn branch_create_refuses_an_existing_branch_without_posting() {
        let sha = "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa";
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/pool/systemd/branches/main",
                &branch_json("main", sha, "OBS bridge sync", false),
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/pool/systemd/branches/slfo-1.2",
                &branch_json("slfo-1.2", sha, "OBS bridge sync", false),
            );
        let err = client(&http)
            .branch_create(
                "pool",
                "systemd",
                "slfo-1.2",
                Some("main"),
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.to_string().contains("already exists"),
            "the refusal must name the existing branch; got {err}"
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn branch_create_racing_create_reports_the_named_refusal() {
        let sha = "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa";
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/pool/systemd/branches/main",
                &branch_json("main", sha, "OBS bridge sync", false),
            )
            .with_get_error(
                "https://src.opensuse.org/api/v1/repos/pool/systemd/branches/slfo-1.2",
                ErrorKind::NotFound,
            )
            .with_post_error(
                "https://src.opensuse.org/api/v1/repos/pool/systemd/branches",
                ErrorKind::AlreadyExists,
            );
        let err = client(&http)
            .branch_create(
                "pool",
                "systemd",
                "slfo-1.2",
                Some("main"),
                &DryRun::new(false),
            )
            .unwrap_err();
        // A branch landing between the pre-check and the POST
        // reports the same named refusal as the pre-check — never
        // the bare transport error, which names only the endpoint.
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.to_string().contains("slfo-1.2"),
            "the refusal must name the raced branch; got {err}"
        );
        assert!(err.to_string().contains("already exists"), "got {err}");
    }

    #[test]
    fn branch_create_wrong_head_response_is_a_server_error() {
        let sha = "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa";
        let other = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/pool/systemd/branches/main",
                &branch_json("main", sha, "OBS bridge sync", false),
            )
            .with_get_error_sequence(
                "https://src.opensuse.org/api/v1/repos/pool/systemd/branches/slfo-1.2",
                &[ErrorKind::NotFound],
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/pool/systemd/branches/slfo-1.2",
                &branch_json("slfo-1.2", other, "OBS bridge sync", false),
            )
            .with_post(
                "https://src.opensuse.org/api/v1/repos/pool/systemd/branches",
                &branch_json("slfo-1.2", other, "OBS bridge sync", false),
            )
            .with_delete(
                "https://src.opensuse.org/api/v1/repos/pool/systemd/branches/slfo-1.2",
                "",
            );
        let err = client(&http)
            .branch_create(
                "pool",
                "systemd",
                "slfo-1.2",
                Some("main"),
                &DryRun::new(false),
            )
            .unwrap_err();
        // The server answered for the right branch but cut it
        // from another ref: the created head must match the
        // source head, or the cut did not do what was asked for.
        // The cut branch is removed, so a retry is not blocked
        // by the already-exists pre-check.
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(err.context.contains(other), "got {}", err.context);
        assert!(err.context.contains(sha), "got {}", err.context);
        assert!(
            err.context.contains("the cut branch was removed"),
            "got {}",
            err.context
        );
        assert_eq!(
            http.delete_calls(),
            vec![(
                "https://src.opensuse.org/api/v1/repos/pool/systemd/branches/slfo-1.2".to_string(),
                true
            )]
        );
    }

    #[test]
    fn branch_create_wrong_head_response_delete_failure_names_both() {
        let sha = "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa";
        let other = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/pool/systemd/branches/main",
                &branch_json("main", sha, "OBS bridge sync", false),
            )
            .with_get_error_sequence(
                "https://src.opensuse.org/api/v1/repos/pool/systemd/branches/slfo-1.2",
                &[ErrorKind::NotFound],
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/pool/systemd/branches/slfo-1.2",
                &branch_json("slfo-1.2", other, "OBS bridge sync", false),
            )
            .with_post(
                "https://src.opensuse.org/api/v1/repos/pool/systemd/branches",
                &branch_json("slfo-1.2", other, "OBS bridge sync", false),
            )
            .with_delete_error(
                "https://src.opensuse.org/api/v1/repos/pool/systemd/branches/slfo-1.2",
                ErrorKind::ServerError,
            );
        let err = client(&http)
            .branch_create(
                "pool",
                "systemd",
                "slfo-1.2",
                Some("main"),
                &DryRun::new(false),
            )
            .unwrap_err();
        // The mismatch is reported, and the failed removal with
        // it — never swallowed.
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(err.context.contains(other), "got {}", err.context);
        assert!(err.context.contains(sha), "got {}", err.context);
        assert!(
            err.context.contains("removing the cut branch failed"),
            "got {}",
            err.context
        );
    }

    #[test]
    fn branch_create_wrong_head_response_moved_branch_is_left_in_place() {
        let sha = "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa";
        let other = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let moved = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/pool/systemd/branches/main",
                &branch_json("main", sha, "OBS bridge sync", false),
            )
            .with_get_error_sequence(
                "https://src.opensuse.org/api/v1/repos/pool/systemd/branches/slfo-1.2",
                &[ErrorKind::NotFound],
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/pool/systemd/branches/slfo-1.2",
                &branch_json("slfo-1.2", moved, "OBS bridge sync", false),
            )
            .with_post(
                "https://src.opensuse.org/api/v1/repos/pool/systemd/branches",
                &branch_json("slfo-1.2", other, "OBS bridge sync", false),
            );
        let err = client(&http)
            .branch_create(
                "pool",
                "systemd",
                "slfo-1.2",
                Some("main"),
                &DryRun::new(false),
            )
            .unwrap_err();
        // The re-read shows the branch moved on from the created
        // head: another actor's work sits there now, so the
        // cleanup must not delete it — the mismatch is reported
        // and the branch is left in place.
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(err.context.contains(other), "got {}", err.context);
        assert!(err.context.contains(sha), "got {}", err.context);
        assert!(err.context.contains(moved), "got {}", err.context);
        assert!(err.context.contains("left in place"), "got {}", err.context);
        assert!(http.delete_calls().is_empty());
    }

    #[test]
    fn branch_create_wrong_head_response_reread_failure_leaves_the_branch() {
        let sha = "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa";
        let other = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/pool/systemd/branches/main",
                &branch_json("main", sha, "OBS bridge sync", false),
            )
            .with_get_error_sequence(
                "https://src.opensuse.org/api/v1/repos/pool/systemd/branches/slfo-1.2",
                &[ErrorKind::NotFound, ErrorKind::ServerError],
            )
            .with_post(
                "https://src.opensuse.org/api/v1/repos/pool/systemd/branches",
                &branch_json("slfo-1.2", other, "OBS bridge sync", false),
            );
        let err = client(&http)
            .branch_create(
                "pool",
                "systemd",
                "slfo-1.2",
                Some("main"),
                &DryRun::new(false),
            )
            .unwrap_err();
        // The re-read fails, so the cleanup cannot verify the
        // branch is still ours: it fails closed without
        // deleting, and the mismatch is reported with the
        // re-read failure.
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(err.context.contains(other), "got {}", err.context);
        assert!(err.context.contains(sha), "got {}", err.context);
        assert!(
            err.context.contains("re-reading the branch failed"),
            "got {}",
            err.context
        );
        assert!(err.context.contains("left in place"), "got {}", err.context);
        assert!(http.delete_calls().is_empty());
    }

    #[test]
    fn branch_create_wrong_head_response_gone_branch_is_not_deleted() {
        let sha = "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa";
        let other = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/pool/systemd/branches/main",
                &branch_json("main", sha, "OBS bridge sync", false),
            )
            .with_get_error_sequence(
                "https://src.opensuse.org/api/v1/repos/pool/systemd/branches/slfo-1.2",
                &[ErrorKind::NotFound, ErrorKind::NotFound],
            )
            .with_post(
                "https://src.opensuse.org/api/v1/repos/pool/systemd/branches",
                &branch_json("slfo-1.2", other, "OBS bridge sync", false),
            );
        let err = client(&http)
            .branch_create(
                "pool",
                "systemd",
                "slfo-1.2",
                Some("main"),
                &DryRun::new(false),
            )
            .unwrap_err();
        // The re-read finds the branch already gone: there is
        // nothing to remove, so the mismatch is reported and no
        // delete runs.
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(err.context.contains(other), "got {}", err.context);
        assert!(err.context.contains(sha), "got {}", err.context);
        assert!(err.context.contains("already gone"), "got {}", err.context);
        assert!(http.delete_calls().is_empty());
    }

    #[test]
    fn branch_delete_sends_the_branch_delete() {
        let http = FakeHttp::new().with_delete(
            "https://src.opensuse.org/api/v1/repos/pool/systemd/branches/slfo-1.2",
            "",
        );
        client(&http)
            .branch_delete("pool", "systemd", "slfo-1.2")
            .unwrap();
        assert_eq!(
            http.delete_calls(),
            vec![(
                "https://src.opensuse.org/api/v1/repos/pool/systemd/branches/slfo-1.2".to_string(),
                true
            )]
        );
    }

    #[test]
    fn branch_delete_missing_branch_is_already_gone() {
        let http = FakeHttp::new().with_delete_error(
            "https://src.opensuse.org/api/v1/repos/pool/systemd/branches/slfo-1.2",
            ErrorKind::NotFound,
        );
        client(&http)
            .branch_delete("pool", "systemd", "slfo-1.2")
            .unwrap();
    }

    #[test]
    fn branch_create_from_an_uppercase_sha_is_refused() {
        let sha = "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa";
        let upper = sha.to_uppercase();
        let http = FakeHttp::new();
        let err = client(&http)
            .branch_create(
                "pool",
                "systemd",
                "slfo-1.2",
                Some(upper.as_str()),
                &DryRun::new(false),
            )
            .unwrap_err();
        // An uppercase SHA is still a SHA: the refusal does not
        // depend on case.
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.context.contains(&upper), "got {}", err.context);
        assert!(http.get_calls().is_empty());
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn branch_create_refuses_a_missing_source_without_posting() {
        let http = FakeHttp::new().with_get_error(
            "https://src.opensuse.org/api/v1/repos/pool/systemd/branches/no-such-branch",
            ErrorKind::NotFound,
        );
        let err = client(&http)
            .branch_create(
                "pool",
                "systemd",
                "slfo-1.2",
                Some("no-such-branch"),
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
        // The target pre-check never runs: the source read fails first.
        assert_eq!(
            http.get_calls(),
            vec![(
                "https://src.opensuse.org/api/v1/repos/pool/systemd/branches/no-such-branch"
                    .to_string(),
                true
            )]
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn branch_create_dry_run_plans_without_a_read() {
        let http = FakeHttp::new();
        let dry_run = DryRun::new(true);
        let created = client(&http)
            .branch_create("pool", "systemd", "slfo-1.2", Some("main"), &dry_run)
            .unwrap();
        assert!(created.is_none());
        assert_eq!(
            dry_run.plan(),
            vec!["[dry-run] would: create branch slfo-1.2 on pool/systemd from main"]
        );
        assert!(http.get_calls().is_empty());
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn branch_create_rejects_an_invalid_branch_name_without_a_read() {
        let http = FakeHttp::new();
        let err = client(&http)
            .branch_create("pool", "systemd", "bad..name", None, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.get_calls().is_empty());
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn branch_create_permission_denied_carries_the_ask_facts() {
        let sha = "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa";
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/pool/systemd/branches/main",
                &branch_json("main", sha, "OBS bridge sync", false),
            )
            .with_get_error(
                "https://src.opensuse.org/api/v1/repos/pool/systemd/branches/slfo-1.2",
                ErrorKind::NotFound,
            )
            .with_post_error_status(
                "https://src.opensuse.org/api/v1/repos/pool/systemd/branches",
                ErrorKind::AuthFailed,
                403,
            );
        let err = client(&http)
            .branch_create(
                "pool",
                "systemd",
                "slfo-1.2",
                Some("main"),
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AuthFailed);
        assert_eq!(err.exit_code(), 4);
        // The rebuilt 403 keeps its typed status: a downstream
        // status check sees the 403, not `None`.
        assert_eq!(err.status(), Some(403));
        // The context carries the facts the ask needs: the branch,
        // the repo, the source, and the missing permission.
        assert!(err.context.contains("slfo-1.2"), "got {}", err.context);
        assert!(err.context.contains("pool/systemd"), "got {}", err.context);
        assert!(err.context.contains("from main"), "got {}", err.context);
        assert!(
            err.context.contains("lacks permission"),
            "got {}",
            err.context
        );
        // The remediation carries the request venue, not the
        // kind's generic "check the credentials".
        let remediation = err.remediation();
        assert!(remediation.contains("admin team"), "got {remediation}");
        assert!(remediation.contains("Release Team"), "got {remediation}");
        assert!(!remediation.contains("credentials"), "got {remediation}");
        // The JSON rendering carries the same three fields an
        // agent reads: code, context, remediation.
        let rendered = err.to_json();
        assert_eq!(rendered["error"]["code"], "auth_failed");
        assert!(
            rendered["error"]["context"]
                .as_str()
                .unwrap()
                .contains("pool/systemd")
        );
        assert!(
            rendered["error"]["remediation"]
                .as_str()
                .unwrap()
                .contains("admin team")
        );
    }

    #[test]
    fn branch_create_permission_denied_401_keeps_the_credentials_remediation() {
        let sha = "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa";
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/pool/systemd/branches/main",
                &branch_json("main", sha, "OBS bridge sync", false),
            )
            .with_get_error(
                "https://src.opensuse.org/api/v1/repos/pool/systemd/branches/slfo-1.2",
                ErrorKind::NotFound,
            )
            .with_post_error_status(
                "https://src.opensuse.org/api/v1/repos/pool/systemd/branches",
                ErrorKind::AuthFailed,
                401,
            );
        let err = client(&http)
            .branch_create(
                "pool",
                "systemd",
                "slfo-1.2",
                Some("main"),
                &DryRun::new(false),
            )
            .unwrap_err();
        // A 401 is a bad token, not a missing permission — a
        // token expiring between the pre-check read and the POST
        // keeps the kind's generic remediation, never the
        // admin-team ask.
        assert_eq!(err.kind(), ErrorKind::AuthFailed);
        assert_eq!(err.exit_code(), 4);
        let remediation = err.remediation();
        assert!(remediation.contains("credentials"), "got {remediation}");
        assert!(!remediation.contains("admin team"), "got {remediation}");
    }

    #[test]
    fn branch_create_permission_denied_on_another_org_names_its_owner() {
        let sha = "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa";
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/other-org/systemd/branches/main",
                &branch_json("main", sha, "OBS bridge sync", false),
            )
            .with_get_error(
                "https://src.opensuse.org/api/v1/repos/other-org/systemd/branches/slfo-1.2",
                ErrorKind::NotFound,
            )
            .with_post_error_status(
                "https://src.opensuse.org/api/v1/repos/other-org/systemd/branches",
                ErrorKind::AuthFailed,
                403,
            );
        let err = client(&http)
            .branch_create(
                "other-org",
                "systemd",
                "slfo-1.2",
                Some("main"),
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AuthFailed);
        let remediation = err.remediation();
        assert!(
            remediation.contains("ask the owner of other-org"),
            "got {remediation}"
        );
        assert!(!remediation.contains("admin team"), "got {remediation}");
    }

    #[test]
    fn branch_get_missing_branch_is_not_found() {
        let http = FakeHttp::new().with_get_error(
            "https://src.opensuse.org/api/v1/repos/pool/systemd/branches/leap-16.0",
            ErrorKind::NotFound,
        );
        // The real layout: pool/systemd has no leap-16.0 branch —
        // it lives on openSUSE/Leap.
        let err = client(&http)
            .branch_get("pool", "systemd", "leap-16.0")
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
    }

    #[test]
    fn branch_get_validates_names_before_any_call() {
        let http = FakeHttp::new();
        let err = client(&http)
            .branch_get("pool", "systemd", "a#b")
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        let err = client(&http)
            .branch_get("up/stream", "systemd", "factory")
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn branch_get_rejects_a_response_for_another_branch() {
        let sha = "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa";
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/repos/pool/systemd/branches/factory",
            &branch_json("slfo-main", sha, "OBS bridge sync", false),
        );
        let err = client(&http)
            .branch_get("pool", "systemd", "factory")
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn branch_head_returns_the_commit_id() {
        let sha = "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa";
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/repos/pool/systemd/branches/factory",
            &branch_json("factory", sha, "OBS bridge sync", false),
        );
        let head = client(&http)
            .branch_head("pool", "systemd", "factory")
            .unwrap();
        assert_eq!(head, sha);
    }

    #[test]
    fn expected_head_for_scmsync_pinned_sha_needs_no_read() {
        // The real value from `network:messaging:xmpp/dino`: the
        // fragment pins a commit while tracking `main`. The pinned
        // SHA is the expected head itself — no branch read, so a
        // branch that moved on does not change the answer.
        let sha = "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa";
        let http = FakeHttp::new();
        let head = client(&http)
            .expected_head_for_scmsync(&format!(
                "https://src.opensuse.org/xmpp/dino?trackingbranch=main#{sha}"
            ))
            .unwrap();
        assert_eq!(head, sha);
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn expected_head_for_scmsync_abbreviated_pin_resolves_the_tracking_branch() {
        // An abbreviated fragment pins no exact commit to compare,
        // so the expected head is the tracked branch's head, like
        // the fork path — never the abbreviation itself, which
        // could never equal the obsinfo's full commit.
        let sha = "abcdef1234567890abcdef1234567890abcdef12";
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/repos/pool/systemd/branches/factory",
            &branch_json("factory", sha, "OBS bridge sync", false),
        );
        let head = client(&http)
            .expected_head_for_scmsync(
                "https://src.opensuse.org/pool/systemd?trackingbranch=factory#e490820",
            )
            .unwrap();
        assert_eq!(head, sha);
    }

    #[test]
    fn expected_head_for_scmsync_branch_reads_branch_head() {
        // The real value from `science/gsl`: `adamm/gsl.git#factory`.
        let sha = "abcdef1234567890abcdef1234567890abcdef12";
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/repos/adamm/gsl/branches/factory",
            &branch_json("factory", sha, "OBS bridge sync", false),
        );
        let head = client(&http)
            .expected_head_for_scmsync("https://src.opensuse.org/adamm/gsl.git#factory")
            .unwrap();
        assert_eq!(head, sha);
    }

    #[test]
    fn expected_head_for_scmsync_trackingbranch_names_the_branch() {
        let sha = "abcdef1234567890abcdef1234567890abcdef12";
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/repos/pool/systemd/branches/factory",
            &branch_json("factory", sha, "OBS bridge sync", false),
        );
        let head = client(&http)
            .expected_head_for_scmsync(
                "https://src.opensuse.org/pool/systemd?trackingbranch=factory",
            )
            .unwrap();
        assert_eq!(head, sha);
    }

    #[test]
    fn expected_head_for_scmsync_no_branch_uses_default_branch() {
        // The real value from `home:adamm/git-quick-stats`: no
        // fragment, so the repo's default branch is resolved first.
        let sha = "abcdef1234567890abcdef1234567890abcdef12";
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/adamm/git-quick-stats",
                &repo_json("adamm", "git-quick-stats", None),
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/adamm/git-quick-stats/branches/factory",
                &branch_json("factory", sha, "OBS bridge sync", false),
            );
        let head = client(&http)
            .expected_head_for_scmsync("https://src.opensuse.org/adamm/git-quick-stats")
            .unwrap();
        assert_eq!(head, sha);
    }

    #[test]
    fn expected_head_for_scmsync_other_host_refuses() {
        // Decision 5: one configured Gitea instance per client. A
        // repo URL on another host fails with `ConfigError` naming
        // the configured host, like the fork path.
        let http = FakeHttp::new();
        let err = client(&http)
            .expected_head_for_scmsync("https://code.opensuse.org/pool/systemd#factory")
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(
            err.context.contains("another Gitea host"),
            "{}",
            err.context
        );
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn expected_head_for_scmsync_other_host_refuses_without_echoing_a_credentialed_url() {
        // OCR on #1255: the foreign-host refusal echoes the stored
        // scmsync verbatim, so a pre-existing credentialed value
        // echoes even though new writes refuse it.
        let http = FakeHttp::new();
        let err = client(&http)
            .expected_head_for_scmsync("https://user:MARKER@code.opensuse.org/pool/systemd#factory")
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        let text = err.to_string();
        assert!(
            text.contains("another Gitea host"),
            "unexpected error: {text}"
        );
        assert!(
            !text.contains("MARKER"),
            "the refusal must not echo the credential; error: {text}"
        );
        assert!(
            text.contains("https://code.opensuse.org/pool/systemd#factory"),
            "the refusal must still name the sanitized repo; error: {text}"
        );
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn scm_head_resolver_malformed_config_fails() {
        // A malformed `gitea_url` fails the resolver: the config
        // read runs on every call, so the failure surfaces here —
        // and only for a filing that reaches the resolver.
        let _env = crate::obs::test_support::pin_effective_env_unset();
        let _url = RestoreVar::set(config::GITEA_URL_VAR, "https://src.opensuse.org?x=1");
        let http = FakeHttp::new();
        let resolver = GiteaClient::scm_head_resolver(&http, None, Debug::disabled());
        let err = resolver("https://src.opensuse.org/adamm/gsl.git#factory").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(
            err.context.contains(config::GITEA_URL_VAR),
            "{}",
            err.context
        );
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn scm_head_resolver_without_token_resolves_to_none() {
        // No Gitea token configured: the resolver resolves to no
        // head, so the freshness check is off — no client is built
        // and no read happens.
        let _env = crate::obs::test_support::pin_effective_env_unset();
        let _token = RestoreVar::remove(GITEA_TOKEN_VAR);
        let _token_file = RestoreVar::remove(GITEA_TOKEN_FILE_VAR);
        let http = FakeHttp::new();
        let resolver = GiteaClient::scm_head_resolver(&http, None, Debug::disabled());
        assert_eq!(
            resolver("https://src.opensuse.org/adamm/gsl.git#factory").unwrap(),
            None
        );
        assert!(http.get_calls().is_empty());
    }

    /// A v1.0 `_maintainership.json`, shaped like the file osc's
    /// `test_maintainership.py::test_from_string_v1` parses.
    const MAINTAINERSHIP_V1: &str = r#"{
        "header": {"document": "obs-maintainers", "version": "1.0"},
        "project": {"users": ["project_owner1", "project_owner2"], "groups": ["project-maintainer-group"]},
        "packages": {
            "package1": {"users": ["alice", "bob"], "groups": ["pkg1-maintainers"]},
            "package2": {"users": ["charlie"], "groups": ["pkg2-maintainers"]}
        }
    }"#;

    #[test]
    fn maintainership_reads_the_raw_file() {
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/repos/pool/systemd/raw/_maintainership.json",
            MAINTAINERSHIP_V1,
        );
        let parsed = client(&http).maintainership("pool", "systemd").unwrap();
        assert_eq!(parsed.version, "1.0");
        assert_eq!(
            parsed.project_maintainers(),
            vec![
                "project_owner1",
                "project_owner2",
                "@project-maintainer-group"
            ]
        );
        assert_eq!(
            parsed.package_maintainers("package1").unwrap(),
            vec!["alice", "bob", "@pkg1-maintainers"]
        );
    }

    #[test]
    fn maintainership_reads_a_project_scmsync_repo() {
        // The freshcrab scmsync leg: a project-scmsync repo's
        // maintainership read must not fail client-side on the
        // colon in the OBS project name.
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/repos/devel:foo/systemd/raw/_maintainership.json",
            MAINTAINERSHIP_V1,
        );
        let parsed = client(&http)
            .maintainership("devel:foo", "systemd")
            .unwrap();
        assert_eq!(parsed.version, "1.0");
        assert_eq!(
            parsed.project_maintainers(),
            vec![
                "project_owner1",
                "project_owner2",
                "@project-maintainer-group"
            ]
        );
    }

    #[test]
    fn maintainership_missing_file_is_not_found() {
        let http = FakeHttp::new().with_get_error(
            "https://src.opensuse.org/api/v1/repos/pool/systemd/raw/_maintainership.json",
            ErrorKind::NotFound,
        );
        let err = client(&http).maintainership("pool", "systemd").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
    }

    #[test]
    fn raw_file_reads_the_file_verbatim() {
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/repos/pool/systemd/raw/.obs",
            "scmsync content\nsecond line\n",
        );
        let content = client(&http)
            .raw_file("pool", "systemd", ".obs", None)
            .unwrap();
        assert_eq!(content, "scmsync content\nsecond line\n");
    }

    #[test]
    fn raw_file_reads_a_project_scmsync_repo() {
        // The freshcrab workflow-reviewers read: same colon owner,
        // same client-side refusal before the fix.
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/repos/devel:foo/systemd/raw/.obs",
            "scmsync content\nsecond line\n",
        );
        let content = client(&http)
            .raw_file("devel:foo", "systemd", ".obs", None)
            .unwrap();
        assert_eq!(content, "scmsync content\nsecond line\n");
    }

    #[test]
    fn raw_file_reads_a_nested_path_from_a_ref() {
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/repos/pool/systemd/raw/sub/dir/_service?ref=factory",
            "service content",
        );
        let content = client(&http)
            .raw_file("pool", "systemd", "sub/dir/_service", Some("factory"))
            .unwrap();
        assert_eq!(content, "service content");
    }

    #[test]
    fn raw_file_missing_file_is_not_found() {
        // The 404 is the existence answer: the scmsync-integration
        // probe reads a missing `.obs` as no integration.
        let http = FakeHttp::new().with_get_error(
            "https://src.opensuse.org/api/v1/repos/pool/systemd/raw/.obs",
            ErrorKind::NotFound,
        );
        let err = client(&http)
            .raw_file("pool", "systemd", ".obs", None)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
    }

    #[test]
    fn raw_file_validates_path_and_ref_before_any_call() {
        let http = FakeHttp::new();
        for path in ["", "/.obs", ".obs/", "a//b", "../.obs", "a/../b", "./.obs"] {
            let err = client(&http)
                .raw_file("pool", "systemd", path, None)
                .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidInput, "path {path:?}");
        }
        for git_ref in ["", "bad ref", "bad#ref"] {
            let err = client(&http)
                .raw_file("pool", "systemd", ".obs", Some(git_ref))
                .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidInput, "ref {git_ref:?}");
        }
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn commit_statuses_lists_statuses() {
        let sha = "0123456789abcdef0123456789abcdef01234567";
        let http = FakeHttp::new().with_get(
            &format!(
                "https://src.opensuse.org/api/v1/repos/pool/systemd/commits/{sha}/statuses?page=1&limit=50"
            ),
            r#"[{"id": 1, "state": "success", "target_url": "https://ci.example.org/1", "description": "Build succeeded", "context": "obs", "creator": {"login": "ci"}, "created_at": "2026-11-25T00:00:00Z", "updated_at": "2026-11-25T00:01:00Z"}, {"id": 2, "state": "pending", "target_url": "", "description": "", "context": "other-ci", "creator": null, "created_at": "", "updated_at": ""}]"#,
        );
        let statuses = client(&http)
            .commit_statuses("pool", "systemd", sha)
            .unwrap();
        assert_eq!(statuses.len(), 2);
        assert_eq!(statuses[0].state, "success");
        assert_eq!(statuses[0].context, "obs");
        assert_eq!(statuses[0].creator.as_ref().unwrap().login, "ci");
        assert_eq!(statuses[1].state, "pending");
        assert_eq!(statuses[1].creator, None);
    }

    #[test]
    fn commit_statuses_empty_is_no_statuses() {
        let sha = "0123456789abcdef0123456789abcdef01234567";
        let http = FakeHttp::new().with_get(
            &format!(
                "https://src.opensuse.org/api/v1/repos/pool/systemd/commits/{sha}/statuses?page=1&limit=50"
            ),
            "[]",
        );
        let statuses = client(&http)
            .commit_statuses("pool", "systemd", sha)
            .unwrap();
        assert!(statuses.is_empty());
    }

    #[test]
    fn commit_statuses_rejects_a_non_sha_without_http() {
        let http = FakeHttp::new();
        for sha in [
            "factory",
            "0123",
            "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
        ] {
            let err = client(&http)
                .commit_statuses("pool", "systemd", sha)
                .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidInput, "sha {sha:?}");
        }
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn commit_statuses_missing_commit_is_not_found() {
        let sha = "0123456789abcdef0123456789abcdef01234567";
        let http = FakeHttp::new().with_get_error(
            &format!(
                "https://src.opensuse.org/api/v1/repos/pool/systemd/commits/{sha}/statuses?page=1&limit=50"
            ),
            ErrorKind::NotFound,
        );
        let err = client(&http)
            .commit_statuses("pool", "systemd", sha)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
    }

    #[test]
    fn maintainership_validates_names_before_any_call() {
        let http = FakeHttp::new();
        let err = client(&http)
            .maintainership("pool", "sys temd")
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        let err = client(&http)
            .maintainership("po/ol", "systemd")
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn maintainership_malformed_content_is_a_server_error() {
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/repos/pool/systemd/raw/_maintainership.json",
            "not json",
        );
        let err = client(&http).maintainership("pool", "systemd").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn repo_delete_dry_run_records_plan_and_deletes_nothing() {
        let http = FakeHttp::new();
        let dry_run = DryRun::new(true);
        // Planning a delete needs no force: the refusal guards the
        // live delete, not the plan.
        let result = client(&http)
            .repo_delete(
                "pool",
                "systemd",
                false,
                ShippedHistoryGuardBypass::Enforce,
                &dry_run,
            )
            .unwrap();
        assert_eq!(result, None);
        assert_eq!(
            dry_run.plan(),
            vec!["[dry-run] would: delete repository pool/systemd (unverified: dry-run does not check the repository exists or is deletable)".to_string()]
        );
        assert!(http.get_calls().is_empty());
        assert!(http.delete_calls().is_empty());
    }

    #[test]
    fn repo_delete_dry_run_names_destroy_suffix_standalone() {
        let http = FakeHttp::new();
        let dry_run = DryRun::new(true);
        let result = client(&http)
            .repo_delete(
                "pool",
                "systemd",
                true,
                ShippedHistoryGuardBypass::Bypass,
                &dry_run,
            )
            .unwrap();
        assert_eq!(result, None);
        assert_eq!(
            dry_run.plan(),
            vec![
                "[dry-run] would: delete repository pool/systemd (force) (destroy shipped history) (unverified: dry-run does not check the repository exists or is deletable)"
                    .to_string()
            ]
        );
        assert!(http.get_calls().is_empty());
        assert!(http.delete_calls().is_empty());
    }

    #[test]
    fn repo_delete_refuses_without_force_and_reads_nothing() {
        // The confirmation is client-side: without force the delete
        // is refused before any server read, so a mistaken call
        // cannot delete the wrong generation — and the refusal
        // proves the pre-read never ran.
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/repos/pool/systemd",
            &repo_json("pool", "systemd", None),
        );
        let err = client(&http)
            .repo_delete(
                "pool",
                "systemd",
                false,
                ShippedHistoryGuardBypass::Enforce,
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.get_calls().is_empty());
        assert!(http.delete_calls().is_empty());
    }

    #[test]
    fn repo_delete_gets_first_then_deletes_and_returns_the_name() {
        let sha = "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa";
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/pool/systemd",
                &repo_json("pool", "systemd", None),
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/pool/systemd/branches?page=1&limit=50",
                &branch_list_json(&[branch_json("main", sha, "init", false)]),
            )
            .with_delete("https://src.opensuse.org/api/v1/repos/pool/systemd", "");
        let result = client(&http)
            .repo_delete(
                "pool",
                "systemd",
                true,
                ShippedHistoryGuardBypass::Enforce,
                &DryRun::new(false),
            )
            .unwrap();
        assert_eq!(result, Some("systemd".to_string()));
        assert_eq!(
            http.get_calls(),
            vec![
                (
                    "https://src.opensuse.org/api/v1/repos/pool/systemd".to_string(),
                    true
                ),
                (
                    "https://src.opensuse.org/api/v1/repos/pool/systemd/branches?page=1&limit=50"
                        .to_string(),
                    true
                ),
            ]
        );
        assert_eq!(
            http.delete_calls(),
            vec![(
                "https://src.opensuse.org/api/v1/repos/pool/systemd".to_string(),
                true
            )]
        );
    }

    #[test]
    fn repo_delete_missing_repo_fails_before_delete() {
        let http = FakeHttp::new().with_get_error(
            "https://src.opensuse.org/api/v1/repos/pool/systemd",
            ErrorKind::NotFound,
        );
        let err = client(&http)
            .repo_delete(
                "pool",
                "systemd",
                true,
                ShippedHistoryGuardBypass::Enforce,
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
        assert!(http.delete_calls().is_empty());
    }

    #[test]
    fn is_release_branch_recognises_codestream_and_factory() {
        assert!(is_release_branch("slfo-1.2"));
        assert!(is_release_branch("slfo-1.3"));
        assert!(is_release_branch("factory"));
        assert!(!is_release_branch("slfo-"));
        assert!(!is_release_branch("main"));
        assert!(!is_release_branch("master"));
        assert!(!is_release_branch("change-review-state"));
        assert!(!is_release_branch("leap-16.0"));
    }

    #[test]
    fn repo_delete_refuses_pool_repo_with_release_branches_even_with_force() {
        let sha = "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa";
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/pool/systemd",
                &repo_json("pool", "systemd", None),
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/pool/systemd/branches?page=1&limit=50",
                &branch_list_json(&[
                    branch_json("slfo-1.2", sha, "sync", false),
                    branch_json("factory", sha, "sync", false),
                ]),
            )
            .with_delete("https://src.opensuse.org/api/v1/repos/pool/systemd", "");
        let err = client(&http)
            .repo_delete(
                "pool",
                "systemd",
                true,
                ShippedHistoryGuardBypass::Enforce,
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        let message = err.to_string();
        assert!(
            message.contains("refusing to delete pool/systemd"),
            "message: {message}"
        );
        assert!(message.contains("slfo-1.2"), "message: {message}");
        assert!(message.contains("factory"), "message: {message}");
        assert!(
            message.contains("--i-know-this-destroys-shipped-history"),
            "message: {message}"
        );
        assert!(http.delete_calls().is_empty());
    }

    #[test]
    fn repo_delete_refuses_pool_repo_with_case_variant_owner() {
        // Gitea resolves the owner case-insensitively, so
        // `Pool/systemd` and `POOL/systemd` are the pool repo and
        // the guard must run for both — an exact-case owner check
        // would skip them.
        let sha = "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa";
        for owner in ["Pool", "POOL"] {
            let repo_url = format!("https://src.opensuse.org/api/v1/repos/{owner}/systemd");
            let branches_url = format!("{repo_url}/branches?page=1&limit=50");
            let http = FakeHttp::new()
                .with_get(&repo_url, &repo_json("pool", "systemd", None))
                .with_get(
                    &branches_url,
                    &branch_list_json(&[branch_json("slfo-1.2", sha, "sync", false)]),
                )
                .with_delete(&repo_url, "");
            let err = client(&http)
                .repo_delete(
                    owner,
                    "systemd",
                    true,
                    ShippedHistoryGuardBypass::Enforce,
                    &DryRun::new(false),
                )
                .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidInput);
            let message = err.to_string();
            assert!(
                message.contains(&format!("refusing to delete {owner}/systemd")),
                "message: {message}"
            );
            assert!(message.contains("slfo-1.2"), "message: {message}");
            assert!(http.delete_calls().is_empty());
        }
    }

    #[test]
    fn repo_delete_override_allows_pool_repo_with_release_branches() {
        let sha = "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa";
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/pool/systemd",
                &repo_json("pool", "systemd", None),
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/pool/systemd/branches?page=1&limit=50",
                &branch_list_json(&[branch_json("slfo-1.2", sha, "sync", false)]),
            )
            .with_delete("https://src.opensuse.org/api/v1/repos/pool/systemd", "");
        let result = client(&http)
            .repo_delete(
                "pool",
                "systemd",
                true,
                ShippedHistoryGuardBypass::Bypass,
                &DryRun::new(false),
            )
            .unwrap();
        assert_eq!(result, Some("systemd".to_string()));
        assert_eq!(http.delete_calls().len(), 1);
    }

    #[test]
    fn repo_delete_passes_pool_repo_without_release_branches() {
        let sha = "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa";
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/pool/systemd",
                &repo_json("pool", "systemd", None),
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/pool/systemd/branches?page=1&limit=50",
                &branch_list_json(&[branch_json("main", sha, "init", false)]),
            )
            .with_delete("https://src.opensuse.org/api/v1/repos/pool/systemd", "");
        let result = client(&http)
            .repo_delete(
                "pool",
                "systemd",
                true,
                ShippedHistoryGuardBypass::Enforce,
                &DryRun::new(false),
            )
            .unwrap();
        assert_eq!(result, Some("systemd".to_string()));
        assert_eq!(http.delete_calls().len(), 1);
    }

    #[test]
    fn repo_delete_branch_list_error_fails_closed_even_with_override() {
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/pool/systemd",
                &repo_json("pool", "systemd", None),
            )
            .with_get_error(
                "https://src.opensuse.org/api/v1/repos/pool/systemd/branches?page=1&limit=50",
                ErrorKind::ServerError,
            )
            .with_delete("https://src.opensuse.org/api/v1/repos/pool/systemd", "");
        let err = client(&http)
            .repo_delete(
                "pool",
                "systemd",
                true,
                ShippedHistoryGuardBypass::Bypass,
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(http.delete_calls().is_empty());
    }

    #[test]
    fn repo_delete_non_pool_repo_with_release_branches_passes() {
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/scarabeusiv/systemd",
                &repo_json("scarabeusiv", "systemd", None),
            )
            .with_delete(
                "https://src.opensuse.org/api/v1/repos/scarabeusiv/systemd",
                "",
            );
        let result = client(&http)
            .repo_delete(
                "scarabeusiv",
                "systemd",
                true,
                ShippedHistoryGuardBypass::Enforce,
                &DryRun::new(false),
            )
            .unwrap();
        assert_eq!(result, Some("systemd".to_string()));
        assert_eq!(http.delete_calls().len(), 1);
        // The guard never lists branches for a non-pool repo.
        assert_eq!(
            http.get_calls(),
            vec![(
                "https://src.opensuse.org/api/v1/repos/scarabeusiv/systemd".to_string(),
                true
            )]
        );
    }

    #[test]
    fn fork_repo_dry_run_records_plan_and_forks_nothing() {
        let http = FakeHttp::new();
        let dry_run = DryRun::new(true);
        let options = ForkRepoOptions {
            new_name: None,
            organization: Some("rpm".to_string()),
        };
        let result = client(&http)
            .fork_repo("pool", "systemd", &options, &dry_run)
            .unwrap();
        assert_eq!(result, None);
        assert_eq!(
            dry_run.plan(),
            vec!["[dry-run] would: fork repository pool/systemd to rpm/systemd (unverified: dry-run does not check the target name is free or a fork of the source)".to_string()]
        );
        assert!(http.get_calls().is_empty());
        assert!(http.post_calls().is_empty());

        let dry_run = DryRun::new(true);
        let result = client(&http)
            .fork_repo("pool", "systemd", &ForkRepoOptions::default(), &dry_run)
            .unwrap();
        assert_eq!(result, None);
        assert_eq!(
            dry_run.plan(),
            vec![
                "[dry-run] would: fork repository pool/systemd to your account/systemd (unverified: dry-run does not check the target name is free or a fork of the source)".to_string()
            ]
        );
    }

    /// The fixture for a fork creation: the pre-check 404s, the
    /// POST answers the fork, the re-read answers the same fork.
    fn fork_fixture(
        http: FakeHttp,
        source_owner: &str,
        source_repo: &str,
        target_url: &str,
        fork_body: &str,
    ) -> FakeHttp {
        http.with_get_error_sequence(target_url, &[ErrorKind::NotFound])
            .with_get(target_url, fork_body)
            .with_post(
                &format!("{BASE}/api/v1/repos/{source_owner}/{source_repo}/forks"),
                fork_body,
            )
    }

    #[test]
    fn fork_repo_creates_and_verifies_by_re_read() {
        let fork_body = repo_json("fbui", "systemd", Some(("pool", "systemd")));
        let http = fork_fixture(
            FakeHttp::new().with_get(
                "https://src.opensuse.org/api/v1/user",
                r#"{"login": "fbui", "future_field": 1}"#,
            ),
            "pool",
            "systemd",
            "https://src.opensuse.org/api/v1/repos/fbui/systemd",
            &fork_body,
        );
        let fork = client(&http)
            .fork_repo(
                "pool",
                "systemd",
                &ForkRepoOptions::default(),
                &DryRun::new(false),
            )
            .unwrap()
            .unwrap();
        assert_eq!(fork.full_name, "fbui/systemd");
        assert_eq!(fork.parent.as_ref().unwrap().full_name, "pool/systemd");
        // The POST body omits the name and organization when unset.
        // The POST is authenticated with the client's Bearer: the
        // third tuple element is the auth flag, and it must be true
        // — a fork POST without it would authenticate as whoever the
        // HTTP client's own provider resolves, not as this client.
        assert_eq!(
            http.post_calls(),
            vec![(
                "https://src.opensuse.org/api/v1/repos/pool/systemd/forks".to_string(),
                "{}".to_string(),
                true
            )]
        );
        // The target owner came from GET /api/v1/user, then the
        // pre-check, then the re-read.
        assert_eq!(
            http.get_calls(),
            vec![
                ("https://src.opensuse.org/api/v1/user".to_string(), true),
                (
                    "https://src.opensuse.org/api/v1/repos/fbui/systemd".to_string(),
                    true
                ),
                (
                    "https://src.opensuse.org/api/v1/repos/fbui/systemd".to_string(),
                    true
                ),
            ]
        );
    }

    #[test]
    fn fork_repo_verify_accepts_a_parent_whose_case_differs() {
        // The re-read reports the parent as Pool/Systemd while the
        // source was requested as pool/systemd: the fork was created
        // fine, so the verification accepts it instead of failing
        // with a ServerError.
        let fork_body = repo_json("fbui", "systemd", Some(("Pool", "Systemd")));
        let http = fork_fixture(
            FakeHttp::new().with_get(
                "https://src.opensuse.org/api/v1/user",
                r#"{"login": "fbui", "future_field": 1}"#,
            ),
            "pool",
            "systemd",
            "https://src.opensuse.org/api/v1/repos/fbui/systemd",
            &fork_body,
        );
        let fork = client(&http)
            .fork_repo(
                "pool",
                "systemd",
                &ForkRepoOptions::default(),
                &DryRun::new(false),
            )
            .unwrap()
            .unwrap();
        assert_eq!(fork.full_name, "fbui/systemd");
        assert_eq!(fork.parent.as_ref().unwrap().full_name, "Pool/Systemd");
    }

    #[test]
    fn fork_repo_fork_of_a_fork_verifies_the_immediate_parent() {
        // `git-repo-fork.feature`: "Fork a git repo from pool and
        // fork someone else's fork of the same repo" — forking a fork
        // succeeds, and the re-read parent is the fork it was made
        // from, not the root repo.
        let fork_body = repo_json(
            "Admin",
            "test-GitPkgA-alice",
            Some(("Alice", "test-GitPkgA-alice")),
        );
        let http = fork_fixture(
            FakeHttp::new().with_get(
                "https://src.opensuse.org/api/v1/user",
                r#"{"login": "Admin", "future_field": 1}"#,
            ),
            "Alice",
            "test-GitPkgA-alice",
            "https://src.opensuse.org/api/v1/repos/Admin/test-GitPkgA-alice",
            &fork_body,
        );
        let fork = client(&http)
            .fork_repo(
                "Alice",
                "test-GitPkgA-alice",
                &ForkRepoOptions::default(),
                &DryRun::new(false),
            )
            .unwrap()
            .unwrap();
        assert_eq!(fork.full_name, "Admin/test-GitPkgA-alice");
        assert_eq!(
            fork.parent.as_ref().unwrap().full_name,
            "Alice/test-GitPkgA-alice"
        );
        // The fork POST targets the fork, not the root repo.
        assert_eq!(
            http.post_calls(),
            vec![(
                "https://src.opensuse.org/api/v1/repos/Alice/test-GitPkgA-alice/forks".to_string(),
                "{}".to_string(),
                true
            )]
        );
    }

    #[test]
    fn fork_repo_sends_name_and_organization_when_given() {
        let fork_body = repo_json("rpm", "systemd-slfo", Some(("pool", "systemd")));
        let http = FakeHttp::new()
            .with_get_error_sequence(
                "https://src.opensuse.org/api/v1/repos/rpm/systemd-slfo",
                &[ErrorKind::NotFound],
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/rpm/systemd-slfo",
                &fork_body,
            )
            .with_post(
                "https://src.opensuse.org/api/v1/repos/pool/systemd/forks",
                &fork_body,
            );
        let options = ForkRepoOptions {
            new_name: Some("systemd-slfo".to_string()),
            organization: Some("rpm".to_string()),
        };
        let fork = client(&http)
            .fork_repo("pool", "systemd", &options, &DryRun::new(false))
            .unwrap()
            .unwrap();
        assert_eq!(fork.full_name, "rpm/systemd-slfo");
        assert_eq!(
            http.post_calls(),
            vec![(
                "https://src.opensuse.org/api/v1/repos/pool/systemd/forks".to_string(),
                r#"{"name":"systemd-slfo","organization":"rpm"}"#.to_string(),
                true
            )]
        );
        // An explicit organization means no /api/v1/user read.
        assert!(
            http.get_calls()
                .iter()
                .all(|(url, _)| !url.ends_with("/api/v1/user"))
        );
    }

    #[test]
    fn fork_repo_reuses_the_existing_fork() {
        let fork_body = repo_json("fbui", "systemd", Some(("pool", "systemd")));
        let (debug, lines) = Debug::captured(true, false);
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/user",
                r#"{"login": "fbui"}"#,
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/fbui/systemd",
                &fork_body,
            );
        let fork = client(&http)
            .with_debug(debug)
            .fork_repo(
                "pool",
                "systemd",
                &ForkRepoOptions::default(),
                &DryRun::new(false),
            )
            .unwrap()
            .unwrap();
        assert_eq!(fork.full_name, "fbui/systemd");
        assert!(http.post_calls().is_empty());
        assert_eq!(
            lines.lock().unwrap().clone(),
            vec!["decision: reusing existing fork fbui/systemd for pool/systemd".to_string()]
        );
    }

    #[test]
    fn fork_repo_reuses_the_existing_fork_when_the_parent_case_differs() {
        // The parent is reported as Pool/Systemd while the source was
        // requested as pool/systemd: repo identity is case-insensitive
        // (like parse_repository), so the fork is reused, not refused.
        let fork_body = repo_json("fbui", "systemd", Some(("Pool", "Systemd")));
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/user",
                r#"{"login": "fbui"}"#,
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/fbui/systemd",
                &fork_body,
            );
        let fork = client(&http)
            .fork_repo(
                "pool",
                "systemd",
                &ForkRepoOptions::default(),
                &DryRun::new(false),
            )
            .unwrap()
            .unwrap();
        assert_eq!(fork.full_name, "fbui/systemd");
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn fork_repo_refuses_a_non_fork_repo_of_the_target_name() {
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/user",
                r#"{"login": "fbui"}"#,
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/fbui/systemd",
                &repo_json("fbui", "systemd", None),
            );
        let err = client(&http)
            .fork_repo(
                "pool",
                "systemd",
                &ForkRepoOptions::default(),
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AlreadyExists);
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn fork_repo_refuses_a_fork_of_another_source() {
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/user",
                r#"{"login": "fbui"}"#,
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/fbui/systemd",
                &repo_json("fbui", "systemd", Some(("pool", "libstrophe"))),
            );
        let err = client(&http)
            .fork_repo(
                "pool",
                "systemd",
                &ForkRepoOptions::default(),
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AlreadyExists);
    }

    #[test]
    fn fork_repo_409_race_re_reads_and_reuses() {
        let fork_body = repo_json("fbui", "systemd", Some(("pool", "systemd")));
        let http = fork_fixture(
            FakeHttp::new()
                .with_get(
                    "https://src.opensuse.org/api/v1/user",
                    r#"{"login": "fbui"}"#,
                )
                .with_post_error(
                    "https://src.opensuse.org/api/v1/repos/pool/systemd/forks",
                    ErrorKind::AlreadyExists,
                ),
            "pool",
            "systemd",
            "https://src.opensuse.org/api/v1/repos/fbui/systemd",
            &fork_body,
        );
        let fork = client(&http)
            .fork_repo(
                "pool",
                "systemd",
                &ForkRepoOptions::default(),
                &DryRun::new(false),
            )
            .unwrap()
            .unwrap();
        assert_eq!(fork.full_name, "fbui/systemd");
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn fork_repo_409_race_with_no_target_re_raises_the_refusal() {
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/user",
                r#"{"login": "fbui"}"#,
            )
            .with_get_error_sequence(
                "https://src.opensuse.org/api/v1/repos/fbui/systemd",
                &[ErrorKind::NotFound, ErrorKind::NotFound],
            )
            .with_post_error(
                "https://src.opensuse.org/api/v1/repos/pool/systemd/forks",
                ErrorKind::AlreadyExists,
            );
        let err = client(&http)
            .fork_repo(
                "pool",
                "systemd",
                &ForkRepoOptions::default(),
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AlreadyExists);
    }

    #[test]
    fn fork_repo_non_409_post_error_propagates_without_a_re_read() {
        // Only a 409 (AlreadyExists) re-reads the target: a 400
        // (InvalidInput) from the fork POST is the caller's fault,
        // not a race, so it propagates as-is and the target is
        // never re-read — the GETs are the user read and the
        // pre-check only.
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/user",
                r#"{"login": "fbui"}"#,
            )
            .with_get_error_sequence(
                "https://src.opensuse.org/api/v1/repos/fbui/systemd",
                &[ErrorKind::NotFound],
            )
            .with_post_error(
                "https://src.opensuse.org/api/v1/repos/pool/systemd/forks",
                ErrorKind::InvalidInput,
            );
        let err = client(&http)
            .fork_repo(
                "pool",
                "systemd",
                &ForkRepoOptions::default(),
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert_eq!(
            http.get_calls(),
            vec![
                ("https://src.opensuse.org/api/v1/user".to_string(), true),
                (
                    "https://src.opensuse.org/api/v1/repos/fbui/systemd".to_string(),
                    true
                ),
            ]
        );
    }

    #[test]
    fn fork_repo_re_read_parent_mismatch_is_a_server_error() {
        let fork_body = repo_json("fbui", "systemd", Some(("pool", "systemd")));
        let mismatched = repo_json("fbui", "systemd", Some(("pool", "libstrophe")));
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/user",
                r#"{"login": "fbui"}"#,
            )
            .with_get_error_sequence(
                "https://src.opensuse.org/api/v1/repos/fbui/systemd",
                &[ErrorKind::NotFound],
            )
            .with_get_sequence(
                "https://src.opensuse.org/api/v1/repos/fbui/systemd",
                &[&mismatched],
            )
            .with_post(
                "https://src.opensuse.org/api/v1/repos/pool/systemd/forks",
                &fork_body,
            );
        let err = client(&http)
            .fork_repo(
                "pool",
                "systemd",
                &ForkRepoOptions::default(),
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn fork_repo_re_read_missing_is_a_server_error() {
        let fork_body = repo_json("fbui", "systemd", Some(("pool", "systemd")));
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/user",
                r#"{"login": "fbui"}"#,
            )
            .with_get_error_sequence(
                "https://src.opensuse.org/api/v1/repos/fbui/systemd",
                &[ErrorKind::NotFound, ErrorKind::NotFound],
            )
            .with_post(
                "https://src.opensuse.org/api/v1/repos/pool/systemd/forks",
                &fork_body,
            );
        let err = client(&http)
            .fork_repo(
                "pool",
                "systemd",
                &ForkRepoOptions::default(),
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn fork_repo_ignores_a_malformed_202_body_when_the_re_read_proves_the_fork() {
        // The 202 answer is never parsed: the re-read by the known
        // target name is the verification, so a body that is not a
        // repository must not fail a fork that exists.
        let fork_body = repo_json("fbui", "systemd", Some(("pool", "systemd")));
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/user",
                r#"{"login": "fbui"}"#,
            )
            .with_get_error_sequence(
                "https://src.opensuse.org/api/v1/repos/fbui/systemd",
                &[ErrorKind::NotFound],
            )
            .with_get_sequence(
                "https://src.opensuse.org/api/v1/repos/fbui/systemd",
                &[&fork_body],
            )
            .with_post(
                "https://src.opensuse.org/api/v1/repos/pool/systemd/forks",
                "this is not a repository",
            );
        let forked = client(&http)
            .fork_repo(
                "pool",
                "systemd",
                &ForkRepoOptions::default(),
                &DryRun::new(false),
            )
            .unwrap()
            .unwrap();
        assert_eq!(forked.full_name, "fbui/systemd");
    }

    #[test]
    fn parse_scmsync_url_cases() {
        // The real scmsync value from `games/descent3`.
        let parsed = parse_scmsync_url("https://src.opensuse.org/jengelh/descent3#master").unwrap();
        assert_eq!(parsed.authority, "src.opensuse.org");
        assert_eq!(parsed.owner, "jengelh");
        assert_eq!(parsed.repo, "descent3");
        assert_eq!(parsed.branch, Some("master".to_string()));
        // A trailing `.git` is stripped, like the server.
        let parsed =
            parse_scmsync_url("https://src.opensuse.org/jengelh/descent3.git#master").unwrap();
        assert_eq!(parsed.repo, "descent3");
        // A `git+` scheme prefix is stripped, like the server.
        let parsed =
            parse_scmsync_url("git+https://src.opensuse.org/jengelh/descent3#master").unwrap();
        assert_eq!(parsed.authority, "src.opensuse.org");
        // Userinfo and the default port name the same instance.
        let parsed =
            parse_scmsync_url("https://src.opensuse.org:443/jengelh/descent3#master").unwrap();
        assert_eq!(parsed.authority, "src.opensuse.org");
        let parsed =
            parse_scmsync_url("https://fbui@src.opensuse.org/jengelh/descent3#master").unwrap();
        assert_eq!(parsed.authority, "src.opensuse.org");
        // A non-default port is kept: it names another instance.
        let parsed =
            parse_scmsync_url("https://src.opensuse.org:8443/jengelh/descent3#master").unwrap();
        assert_eq!(parsed.authority, "src.opensuse.org:8443");
        // The trackingbranch query names the branch when no
        // fragment does.
        let parsed =
            parse_scmsync_url("https://src.opensuse.org/pool/systemd?trackingbranch=factory")
                .unwrap();
        assert_eq!(parsed.branch, Some("factory".to_string()));
        assert_eq!(parsed.tracking_branch, Some("factory".to_string()));
        // The fragment wins over trackingbranch when both name one
        // — the real value from `network:messaging:xmpp/dino`,
        // which pins a commit while tracking `main`.
        let parsed = parse_scmsync_url(
            "https://src.opensuse.org/xmpp/dino?trackingbranch=main#e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa",
        )
        .unwrap();
        assert_eq!(parsed.owner, "xmpp");
        assert_eq!(parsed.repo, "dino");
        assert_eq!(
            parsed.branch,
            Some("e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa".to_string())
        );
        // The fragment pins a commit; the package still tracks
        // `main` — the tracking branch is recorded separately.
        assert_eq!(parsed.tracking_branch, Some("main".to_string()));
        // A `subdir` query names the package inside a
        // project-synced repo — the real value from
        // `openSUSE:Leap:16.0/000release-packages`.
        let parsed = parse_scmsync_url(
            "https://src.opensuse.org/openSUSE/Leap?subdir=000release-packages#leap-16.0",
        )
        .unwrap();
        assert_eq!(parsed.owner, "openSUSE");
        assert_eq!(parsed.repo, "Leap");
        assert_eq!(parsed.branch, Some("leap-16.0".to_string()));
        // No branch named at all — the real value from
        // `home:adamm/git-quick-stats`, whose scmsync carries no
        // fragment.
        let parsed = parse_scmsync_url("https://src.opensuse.org/adamm/git-quick-stats").unwrap();
        assert_eq!(parsed.branch, None);
        assert_eq!(parsed.tracking_branch, None);
        // An empty fragment names no branch.
        let parsed = parse_scmsync_url("https://src.opensuse.org/pool/systemd#").unwrap();
        assert_eq!(parsed.branch, None);
        // An encoded trackingbranch value is decoded.
        let parsed =
            parse_scmsync_url("https://src.opensuse.org/pool/systemd?trackingbranch=feature%2Fx")
                .unwrap();
        assert_eq!(parsed.branch, Some("feature/x".to_string()));
        // An encoded fragment is decoded the same way (a decoding
        // probe — `feature/x` is not a real branch here).
        let parsed =
            parse_scmsync_url("https://src.opensuse.org/pool/systemd#feature%2Fx").unwrap();
        assert_eq!(parsed.branch, Some("feature/x".to_string()));

        // A project-scmsync repo keeps its OBS project name as
        // the owner, colon included: the owner is the project, not
        // the last colon-free segment.
        let parsed = parse_scmsync_url("https://src.opensuse.org/devel:foo/foo").unwrap();
        assert_eq!(parsed.owner, "devel:foo");
        assert_eq!(parsed.repo, "foo");
        let parsed =
            parse_scmsync_url("https://src.opensuse.org/devel:languages:perl/foo.git#main")
                .unwrap();
        assert_eq!(parsed.owner, "devel:languages:perl");
        assert_eq!(parsed.repo, "foo");
        assert_eq!(parsed.branch, Some("main".to_string()));

        for invalid in [
            "https://src.opensuse.org/pool",
            "https://src.opensuse.org/pool/systemd/extra#factory",
            "pool/systemd#factory",
            "ssh://git@src.opensuse.org/pool/systemd#factory",
            "https:///pool/systemd#factory",
            "https://src.opensuse.org/pool/devel:foo",
        ] {
            assert!(
                parse_scmsync_url(invalid).is_err(),
                "{invalid} should be invalid"
            );
        }
    }

    #[test]
    fn scmsync_ref_resolves_the_fragment_duality() {
        // A branch fragment names the branch.
        let parsed = parse_scmsync_url("https://src.opensuse.org/pool/systemd#factory").unwrap();
        assert_eq!(
            scmsync_ref(&parsed),
            ScmsyncRef::Branch("factory".to_string())
        );
        // A SHA pin follows the tracking branch when one is named.
        let sha = "a".repeat(40);
        let parsed = parse_scmsync_url(&format!(
            "https://src.opensuse.org/pool/systemd?trackingbranch=slfo-main#{sha}"
        ))
        .unwrap();
        assert_eq!(
            scmsync_ref(&parsed),
            ScmsyncRef::ShaPin {
                tracking: Some("slfo-main".to_string())
            }
        );
        // A bare SHA pin follows nothing named.
        let parsed =
            parse_scmsync_url(&format!("https://src.opensuse.org/pool/systemd#{sha}")).unwrap();
        assert_eq!(scmsync_ref(&parsed), ScmsyncRef::ShaPin { tracking: None });
        // No fragment names nothing.
        let parsed = parse_scmsync_url("https://src.opensuse.org/pool/systemd").unwrap();
        assert_eq!(scmsync_ref(&parsed), ScmsyncRef::Unnamed);
    }

    #[test]
    fn convert_scmsync_url_refuses_an_invalid_branch() {
        for branch in ["bad branch", "a#b", ""] {
            for base in [None, Some("http://geectl-gitea-live:3000")] {
                let err = convert_scmsync_url("http://127.0.0.1:3002/alice/foo.git", base, branch)
                    .unwrap_err();
                assert_eq!(err.kind(), ErrorKind::InvalidInput);
                assert!(
                    err.to_string().contains("invalid git branch name"),
                    "branch {branch:?} must be refused naming it; error: {err}"
                );
            }
        }
    }

    #[test]
    fn convert_scmsync_url_defaults_to_the_clone_url() {
        // The no-base arm stores the established form: the repo
        // without the clone URL's `.git` suffix, the same form the
        // base arm rebuilds from the parsed owner/repo.
        assert_eq!(
            convert_scmsync_url("http://127.0.0.1:3002/alice/foo.git", None, "main").unwrap(),
            "http://127.0.0.1:3002/alice/foo#main"
        );
        assert_eq!(
            convert_scmsync_url("http://127.0.0.1:3002/alice/foo", None, "main").unwrap(),
            "http://127.0.0.1:3002/alice/foo#main"
        );
    }

    #[test]
    fn convert_scmsync_url_uses_the_base_when_set() {
        // The backend-fetchable base replaces the clone URL's base;
        // the owner, repo and branch come from the clone URL.
        assert_eq!(
            convert_scmsync_url(
                "http://127.0.0.1:3002/alice/foo.git",
                Some("http://geectl-gitea-live:3000"),
                "main"
            )
            .unwrap(),
            "http://geectl-gitea-live:3000/alice/foo#main"
        );
    }

    #[test]
    fn convert_scmsync_url_refuses_a_non_bare_base() {
        for base in [
            "http://geectl-gitea-live:3000/extra",
            "http://user:pass@geectl-gitea-live:3000",
            "http://geectl-gitea-live:3000?x=1",
            "http://geectl-gitea-live:3000#frag",
            "geectl-gitea-live:3000",
        ] {
            let err =
                convert_scmsync_url("http://127.0.0.1:3002/alice/foo.git", Some(base), "main")
                    .unwrap_err();
            assert!(
                err.to_string().contains("scmsync base URL"),
                "a non-bare base must be refused naming it; base: {base}; error: {err}"
            );
        }
    }

    #[test]
    fn convert_scmsync_url_refuses_a_clone_url_with_userinfo() {
        // Both arms refuse: the None arm wires the clone URL
        // verbatim into the OBS meta, and the push wires it
        // verbatim into `git remote add origin` with
        // --scmsync-base set; the parse strips it for comparison
        // only.
        for base in [None, Some("http://geectl-gitea-live:3000")] {
            let err = convert_scmsync_url(
                "http://user:pass@127.0.0.1:3002/alice/foo.git",
                base,
                "main",
            )
            .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::ServerError);
            assert!(
                err.to_string().contains("userinfo"),
                "a userinfo-bearing clone URL must be refused naming it; base: {base:?}; error: {err}"
            );
            // The diagnostic names the sanitized URL, never the
            // password: the refusal fires on the exact path where the
            // userinfo was just detected.
            let text = err.to_string();
            assert!(
                !text.contains("user:pass") && !text.contains("pass@"),
                "a userinfo refusal must never echo the credential; base: {base:?}; error: {text}"
            );
            assert!(
                text.contains("http://127.0.0.1:3002/alice/foo.git"),
                "the refusal names the sanitized URL; base: {base:?}; error: {text}"
            );
        }
        // A userinfo URL with no path slash is refused by this
        // check itself: the authority ends at '?' here too.
        for base in [None, Some("http://geectl-gitea-live:3000")] {
            let err = convert_scmsync_url("http://user:pass@127.0.0.1:3002?x=1", base, "main")
                .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::ServerError);
            assert!(
                err.to_string().contains("userinfo"),
                "a slash-less userinfo URL must be refused naming it; base: {base:?}; error: {err}"
            );
            assert!(
                !err.to_string().contains("user:pass"),
                "a userinfo refusal must never echo the credential; base: {base:?}; error: {err}"
            );
        }
        // An encoded separator counts as userinfo too: the refusal
        // must fire, and the diagnostic must name the sanitized URL.
        for base in [None, Some("http://geectl-gitea-live:3000")] {
            let err = convert_scmsync_url(
                "http://user:MARKER%40127.0.0.1:3002/alice/foo.git",
                base,
                "main",
            )
            .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::ServerError);
            assert!(
                err.to_string().contains("userinfo"),
                "an encoded-userinfo clone URL must be refused naming it; base: {base:?}; error: {err}"
            );
            let text = err.to_string();
            assert!(
                !text.contains("MARKER"),
                "an encoded-userinfo refusal must never echo the credential; base: {base:?}; error: {text}"
            );
            assert!(
                text.contains("http://127.0.0.1:3002/alice/foo.git"),
                "the refusal names the sanitized URL; base: {base:?}; error: {text}"
            );
        }
        // A `://` in the query must not stand in for the scheme:
        // the query supplies the delimiter, so the check looks at
        // the nested host instead of the original userinfo
        // (plusky CR on #1255). The single-slash shape with no
        // query is missed the same way: there is no `://` at all,
        // so the old check never fires — and neither is the empty
        // authority, where the credential sits one slash past.
        for clone in [
            "https:/user:MARKER@example.org/alice/foo.git?next=https://other.example.org",
            "https:/user:MARKER@example.org/alice/foo.git",
            "https:///user:MARKER@example.org/alice/foo.git",
        ] {
            for base in [None, Some("http://geectl-gitea-live:3000")] {
                let err = convert_scmsync_url(clone, base, "main").unwrap_err();
                assert_eq!(err.kind(), ErrorKind::ServerError);
                assert!(
                    err.to_string().contains("userinfo"),
                    "a query-masked userinfo clone URL must be refused naming it; clone: {clone}; base: {base:?}; error: {err}"
                );
                assert!(
                    !err.to_string().contains("MARKER"),
                    "a userinfo refusal must never echo the credential; clone: {clone}; base: {base:?}; error: {err}"
                );
            }
        }
    }

    #[test]
    fn parse_scmsync_url_never_echoes_userinfo_in_errors() {
        // A malformed userinfo URL must fail without leaking the
        // password: the parse errors name the URL.
        for url in [
            "http://user:pass@127.0.0.1:3002/",
            "http://user:pass@127.0.0.1:3002/alice/",
            "http://user:pass@127.0.0.1:3002/alice/foo/bar",
        ] {
            let Err(err) = parse_scmsync_url(url) else {
                panic!("{url} should be invalid");
            };
            let text = err.to_string();
            assert!(
                !text.contains("user:pass") && !text.contains("pass@"),
                "a malformed userinfo URL must never leak its password; url: {url}; error: {text}"
            );
        }
    }

    #[test]
    fn parse_scmsync_url_error_names_the_url_sanitized() {
        // A malformed credential-bearing URL must not leak its
        // userinfo through the parse error: the error names the
        // sanitized URL, never the credential.
        let err = parse_scmsync_url("https://user:pass@example.com/pool/systemd/extra#factory")
            .err()
            .expect("a three-segment path should be invalid");
        let text = err.to_string();
        assert!(
            !text.contains("user:pass") && !text.contains("pass@"),
            "a parse error must never echo a credential; error: {text}"
        );
        assert!(
            text.contains("https://example.com/pool/systemd/extra"),
            "the parse error names the sanitized URL; error: {text}"
        );
    }
    #[test]
    fn scmsync_tracking_branch_reads_the_query() {
        // The query names the branch a SHA fragment tracks, and
        // is read without requiring the URL to parse as
        // owner/repo.
        assert_eq!(
            scmsync_tracking_branch(
                "https://src.opensuse.org/xmpp/dino?trackingbranch=main#e490820b1b842aee3b7b6c4d5e6f7a8b9c0d1e2f3"
            )
            .as_deref(),
            Some("main")
        );
        assert_eq!(
            scmsync_tracking_branch(
                "https://src.opensuse.org/pool/systemd?trackingbranch=feature%2Fx"
            )
            .as_deref(),
            Some("feature/x")
        );
        assert_eq!(
            scmsync_tracking_branch(
                "https://src.opensuse.org/pool/systemd?other=1&trackingbranch=factory#main"
            )
            .as_deref(),
            Some("factory")
        );
        assert_eq!(
            scmsync_tracking_branch("http://127.0.0.1:8080/origin?trackingbranch=main#abc")
                .as_deref(),
            Some("main")
        );
        for without in [
            "https://src.opensuse.org/pool/systemd#main",
            "https://src.opensuse.org/pool/systemd?other=1",
            "https://src.opensuse.org/pool/systemd",
            "https://src.opensuse.org/pool/systemd?trackingbranch=#main",
        ] {
            assert_eq!(scmsync_tracking_branch(without), None, "{without}");
        }
    }

    #[test]
    fn scmsync_subdir_reads_the_query() {
        // The query names the package inside a project-synced
        // repo, and is read without requiring the URL to parse as
        // owner/repo.
        assert_eq!(
            scmsync_subdir(
                "https://src.opensuse.org/openSUSE/Leap?subdir=000release-packages#leap-16.0"
            )
            .as_deref(),
            Some("000release-packages")
        );
        assert_eq!(
            scmsync_subdir("https://src.opensuse.org/pool/systemd?subdir=foo%2Fbar").as_deref(),
            Some("foo/bar")
        );
        assert_eq!(
            scmsync_subdir("https://src.opensuse.org/pool/systemd?other=1&subdir=foo#main")
                .as_deref(),
            Some("foo")
        );
        // Equivalent spellings name the same path: a trailing
        // slash, a leading `./`, and a doubled slash all drop
        // out.
        assert_eq!(
            scmsync_subdir("https://src.opensuse.org/pool/systemd?subdir=foo/#main").as_deref(),
            Some("foo")
        );
        assert_eq!(
            scmsync_subdir("https://src.opensuse.org/pool/systemd?subdir=.%2Ffoo#main").as_deref(),
            Some("foo")
        );
        assert_eq!(
            scmsync_subdir("https://src.opensuse.org/pool/systemd?subdir=foo%2F%2Fbar#main")
                .as_deref(),
            Some("foo/bar")
        );
        for without in [
            "https://src.opensuse.org/pool/systemd#main",
            "https://src.opensuse.org/pool/systemd?other=1",
            "https://src.opensuse.org/pool/systemd",
            "https://src.opensuse.org/pool/systemd?subdir=#main",
            "https://src.opensuse.org/pool/systemd?subdir=./#main",
            "https://src.opensuse.org/pool/systemd?subdir=/#main",
        ] {
            assert_eq!(scmsync_subdir(without), None, "{without}");
        }
    }

    #[test]
    fn branch_dry_run_records_plan_and_touches_nothing() {
        let gitea_http = FakeHttp::new();
        let obs_http = FakeHttp::new();
        let dry_run = DryRun::new(true);
        let result = client(&gitea_http)
            .branch(
                &obs_client(&obs_http),
                "openSUSE:Factory",
                "systemd",
                &ForkOptions::default(),
                &dry_run,
            )
            .unwrap();
        assert_eq!(result, None);
        assert_eq!(
            dry_run.plan(),
            vec!["[dry-run] would: fork git-backed package openSUSE:Factory/systemd (Gitea fork your account/the source repository name + OBS fork to the default target project/systemd)".to_string()]
        );
        assert!(gitea_http.get_calls().is_empty());
        assert!(gitea_http.post_calls().is_empty());
        assert!(obs_http.get_calls().is_empty());
        assert!(obs_http.post_calls().is_empty());
    }

    /// The OBS half of a composite fixture: the package meta GET
    /// and the fork POST with the server's answer.
    fn obs_fork_fixture(
        http: FakeHttp,
        meta_url: &str,
        meta_body: &str,
        fork_url: &str,
        fork_body: &str,
    ) -> FakeHttp {
        http.with_get(meta_url, meta_body)
            .with_post(fork_url, fork_body)
    }

    /// The target-project existence read the branch composite makes
    /// before the OBS fork: the default `home:<user>:branches:…`
    /// project for the OBS Basic user `scarabeus_iv` (the username
    /// `basic_credentials` carries), answered as an existing
    /// project. The composite generates a missing target instead
    /// of failing the fork; the read is what tells the two apart.
    fn branch_target_fixture(http: FakeHttp, source_project: &str) -> FakeHttp {
        let target = format!("home:scarabeus_iv:branches:{source_project}");
        let meta = project_meta(&target, None, None);
        http.with_get(
            &format!("https://api.opensuse.org/source/{target}/_meta"),
            &meta,
        )
    }

    /// The source-project repository read the branch composite makes
    /// after the OBS fork: the authenticated meta of the project the
    /// branch forked from, answered with the given repository XML
    /// (empty when the project carries no repositories) and the
    /// given scmsync URL when the source project is git-backed.
    fn branch_source_repos_fixture(
        http: FakeHttp,
        source_project: &str,
        repos: &str,
        scmsync: Option<&str>,
    ) -> FakeHttp {
        let scmsync = scmsync
            .map(|url| format!("<scmsync>{url}</scmsync>"))
            .unwrap_or_default();
        let meta = format!("<project name=\"{source_project}\">{scmsync}{repos}</project>");
        // The Factory codestream repos the branch tests copy build
        // against `openSUSE:Factory/snapshot` and
        // `openSUSE:Tumbleweed/standard`: the copy resolves each
        // rebuild source live, so the fixture answers both targets
        // as existing. A test that needs one of them gone overrides
        // it with `with_get_error` — canned errors win over canned
        // bodies.
        let http = http.with_get(
            &format!("https://api.opensuse.org/source/{source_project}/_meta"),
            &meta,
        );
        // The Factory/Tumbleweed path targets the copy resolves
        // rebuild sources against. They live on the same
        // authenticated meta URL as the source project's own repos
        // now, so they are only canned when they do not collide
        // with it: when the source project is Factory (or
        // Tumbleweed) its own repos meta is that document, and a
        // second registration would overwrite it.
        let http = if source_project != "openSUSE:Factory" {
            http.with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/_meta",
                "<project name=\"openSUSE:Factory\"><repository name=\"snapshot\"><arch>x86_64</arch></repository></project>",
            )
        } else {
            http
        };
        if source_project != "openSUSE:Tumbleweed" {
            http.with_get(
                "https://api.opensuse.org/source/openSUSE:Tumbleweed/_meta",
                "<project name=\"openSUSE:Tumbleweed\"><repository name=\"standard\"><arch>x86_64</arch></repository></project>",
            )
        } else {
            http
        }
    }

    /// Two repositories of a Factory codestream: the Factory repo
    /// (its build blocks) and a second repo (its build never
    /// blocks). The copy carries both unchanged, block modes
    /// included — in the Factory flow only the Factory build
    /// blocks, and that is decided by the copied repos, not by
    /// the copy rewriting them.
    fn factory_codestream_repos() -> &'static str {
        "<repository name=\"openSUSE_Factory\" rebuild=\"local\" block=\"all\"><arch>x86_64</arch><arch>aarch64</arch><path project=\"openSUSE:Factory\" repository=\"snapshot\"/></repository><repository name=\"openSUSE_Tumbleweed\" block=\"never\"><arch>x86_64</arch><path project=\"openSUSE:Tumbleweed\" repository=\"standard\"/></repository>"
    }

    #[test]
    fn branch_refuses_a_maintained_product_target_without_http() {
        // The composite refuses up front, before the dry-run plan
        // and before the Gitea fork and the target-project
        // creation: no fork is littered, no project is made.
        let gitea_http = FakeHttp::new();
        let obs_http = FakeHttp::new();
        let options = ForkOptions {
            target_project: Some("openSUSE:Leap:15.6:Update".to_string()),
            ..ForkOptions::default()
        };
        let err = client(&gitea_http)
            .branch(
                &obs_client(&obs_http),
                "openSUSE:Factory",
                "systemd",
                &options,
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::MaintainedProductWrite);
        let dry_run = DryRun::new(true);
        let err = client(&gitea_http)
            .branch(
                &obs_client(&obs_http),
                "openSUSE:Factory",
                "systemd",
                &options,
                &dry_run,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::MaintainedProductWrite);
        assert!(gitea_http.get_calls().is_empty());
        assert!(gitea_http.post_calls().is_empty());
        assert!(obs_http.get_calls().is_empty());
        assert!(obs_http.post_calls().is_empty());
        assert!(dry_run.plan().is_empty());
    }

    #[test]
    fn branch_refuses_when_the_guard_lookup_fails_with_a_transport_error() {
        // The composite guards once, with the Gitea-fork route: a transport failure fails
        // closed instead of falling back to the name — the composites write to OBS after
        // the guard, so the fork below must not run. The maintenance search is read
        // exactly once for the whole branch.
        let fork_body = repo_json_branch(
            "fbui",
            "descent3",
            Some(("jengelh", "descent3")),
            "master",
            false,
        );
        let gitea_http = fork_fixture(
            FakeHttp::new().with_get(
                "https://src.opensuse.org/api/v1/user",
                r#"{"login": "fbui"}"#,
            ),
            "jengelh",
            "descent3",
            "https://src.opensuse.org/api/v1/repos/fbui/descent3",
            &fork_body,
        );
        let meta = package_meta(
            "games",
            "descent3",
            Some("https://src.opensuse.org/jengelh/descent3#master"),
            None,
        );
        let target = "devel:languages:python:test";
        let obs_http = branch_source_repos_fixture(
            FakeHttp::new()
                .with_get(
                    "https://api.opensuse.org/source/games/descent3/_meta",
                    &meta,
                )
                .with_get(
                    "https://api.opensuse.org/source/devel:languages:python:test/_meta",
                    &project_meta("devel:languages:python:test", None, None),
                )
                .with_get_error_sequence(
                    "https://api.opensuse.org/source/devel:languages:python:test/_meta",
                    &[ErrorKind::NotFound],
                )
                .with_get_error(
                    "https://api.opensuse.org/source/devel:languages:python:test/_meta",
                    ErrorKind::NotFound,
                )
                .with_put(
                    "https://api.opensuse.org/source/devel:languages:python:test/_meta",
                    "<status code=\"ok\" />",
                )
                .with_post(
                    "https://api.opensuse.org/source/games/descent3?cmd=fork&scmsync=https%3A%2F%2Fsrc.opensuse.org%2Ffbui%2Fdescent3%23master&target_project=devel%3Alanguages%3Apython%3Atest",
                    &fork_status("devel:languages:python:test", "descent3", "games", "descent3"),
                )
                .with_get_error(
                    &FakeHttp::maintenance_search_url("https://api.opensuse.org", target),
                    ErrorKind::NetworkError,
                ),
            "games",
            "",
        None);
        let options = ForkOptions {
            target_project: Some(target.to_string()),
            ..ForkOptions::default()
        };
        let err = client(&gitea_http)
            .branch(
                &obs_client(&obs_http),
                "games",
                "descent3",
                &options,
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NetworkError);
        // Nothing was written: no Gitea fork, no OBS fork POST.
        assert!(gitea_http.post_calls().is_empty());
        assert!(obs_http.post_calls().is_empty());
        let search_url = FakeHttp::maintenance_search_url("https://api.opensuse.org", target);
        assert_eq!(
            obs_http
                .get_calls()
                .iter()
                .filter(|(url, _)| url == &search_url)
                .count(),
            1
        );
    }

    #[test]
    fn branch_refuses_a_fork_clone_url_naming_another_repo() {
        // The fork's clone URL is server data: a URL naming another owner/repo would wire the OBS package to the wrong repo, so the shared check refuses it before the OBS side is touched.
        let fork_body = repo_json_branch(
            "fbui",
            "descent3",
            Some(("jengelh", "descent3")),
            "master",
            false,
        )
        .replace(
            "https://src.opensuse.org/fbui/descent3.git",
            "https://src.opensuse.org/someone-else/descent3.git",
        );
        let gitea_http = fork_fixture(
            FakeHttp::new().with_get(
                "https://src.opensuse.org/api/v1/user",
                r#"{"login": "fbui"}"#,
            ),
            "jengelh",
            "descent3",
            "https://src.opensuse.org/api/v1/repos/fbui/descent3",
            &fork_body,
        );
        let meta = package_meta(
            "games",
            "descent3",
            Some("https://src.opensuse.org/jengelh/descent3#master"),
            None,
        );
        let obs_http = branch_source_repos_fixture(
            obs_fork_fixture(
                branch_target_fixture(FakeHttp::new(), "games"),
                "https://api.opensuse.org/source/games/descent3/_meta",
                &meta,
                "https://api.opensuse.org/source/games/descent3?cmd=fork&scmsync=https%3A%2F%2Fsrc.opensuse.org%2Ffbui%2Fdescent3%23master",
                &fork_status("home:fbui:branches:games", "descent3", "games", "descent3"),
            ),
            "games",
            "",
            None,
        );
        let err = client(&gitea_http)
            .branch(
                &obs_client(&obs_http),
                "games",
                "descent3",
                &ForkOptions::default(),
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.to_string()
                .contains("it names someone-else/descent3 but the fork is fbui/descent3"),
            "{err}"
        );
        // The OBS side was never touched: the refusal precedes it.
        assert!(obs_http.post_calls().is_empty());
    }

    #[test]
    fn branch_forks_a_package() {
        // The real per-package scmsync case: `games/descent3`
        // carries `jengelh/descent3#master` and no `<devel>`.
        let fork_body = repo_json_branch(
            "fbui",
            "descent3",
            Some(("jengelh", "descent3")),
            "master",
            false,
        );
        let gitea_http = fork_fixture(
            FakeHttp::new().with_get(
                "https://src.opensuse.org/api/v1/user",
                r#"{"login": "fbui"}"#,
            ),
            "jengelh",
            "descent3",
            "https://src.opensuse.org/api/v1/repos/fbui/descent3",
            &fork_body,
        );
        let meta = package_meta(
            "games",
            "descent3",
            Some("https://src.opensuse.org/jengelh/descent3#master"),
            None,
        );
        let obs_http = branch_source_repos_fixture(
            obs_fork_fixture(
                branch_target_fixture(FakeHttp::new(), "games"),
                "https://api.opensuse.org/source/games/descent3/_meta",
                &meta,
                "https://api.opensuse.org/source/games/descent3?cmd=fork&scmsync=https%3A%2F%2Fsrc.opensuse.org%2Ffbui%2Fdescent3%23master",
                &fork_status("home:fbui:branches:games", "descent3", "games", "descent3"),
            ),
            "games",
            "",
            None,
        );
        let result = client(&gitea_http)
            .branch(
                &obs_client(&obs_http),
                "games",
                "descent3",
                &ForkOptions::default(),
                &DryRun::new(false),
            )
            .unwrap()
            .unwrap();
        assert_eq!(
            result,
            ForkResult {
                owner: "fbui".to_string(),
                repo: "descent3".to_string(),
                branch: "master".to_string(),
                scmsync: "https://src.opensuse.org/fbui/descent3#master".to_string(),
                target_project: "home:fbui:branches:games".to_string(),
                target_package: "descent3".to_string(),
                clone_url: "https://src.opensuse.org/fbui/descent3.git".to_string(),
                ssh_url: "gitea@src.opensuse.org:fbui/descent3.git".to_string(),
                first_build: FirstBuild::NoRepositories,
            }
        );
        // The OBS fork POST carries the full scmsync URL,
        // percent-encoded as a query value, and no target keys —
        // the server applies its defaults.
        assert_eq!(obs_http.post_calls().len(), 1);
        assert_eq!(
            obs_http.post_calls()[0].0,
            "https://api.opensuse.org/source/games/descent3?cmd=fork&scmsync=https%3A%2F%2Fsrc.opensuse.org%2Ffbui%2Fdescent3%23master"
        );
        assert!(obs_http.post_calls()[0].2);
    }

    /// The Gitea half of a maintenance-branch fixture: the pool
    /// repo's branch list (carrying the release's codestream
    /// branch) and the fork of `pool/foo` to `fbui/foo`.
    fn maintenance_branch_gitea_fixture(http: FakeHttp, sha: &str) -> FakeHttp {
        maintenance_branch_gitea_fixture_with_clone_url(
            http,
            sha,
            "https://src.opensuse.org/fbui/foo.git",
        )
    }

    fn maintenance_branch_gitea_fixture_with_clone_url(
        http: FakeHttp,
        sha: &str,
        clone_url: &str,
    ) -> FakeHttp {
        let fork_body = repo_json_branch("fbui", "foo", Some(("pool", "foo")), "factory", false)
            .replace("https://src.opensuse.org/fbui/foo.git", clone_url);
        fork_fixture(
            http.with_get(
                "https://src.opensuse.org/api/v1/repos/pool/foo/branches?page=1&limit=50",
                &branch_list_json(&[
                    branch_json("factory", sha, "OBS bridge sync", false),
                    branch_json("slfo-1.2", sha, "OBS bridge sync", true),
                ]),
            )
            .with_get(
                "https://src.opensuse.org/api/v1/user",
                r#"{"login": "fbui"}"#,
            ),
            "pool",
            "foo",
            "https://src.opensuse.org/api/v1/repos/fbui/foo",
            &fork_body,
        )
    }

    /// The OBS half of a maintenance-branch fixture with a missing
    /// target project: the project meta 404s on both reads, then
    /// answers once created; the package meta 404s.
    fn maintenance_branch_obs_fixture(http: FakeHttp, target: &str) -> FakeHttp {
        let project = project_meta(target, None, None);
        http.with_get(
            &format!("https://api.opensuse.org/source/{target}/_meta"),
            &project,
        )
        .with_get_error_sequence(
            &format!("https://api.opensuse.org/source/{target}/_meta"),
            &[ErrorKind::NotFound],
        )
        .with_get(
            &format!("https://api.opensuse.org/source/{target}/_meta"),
            &project,
        )
        .with_get_error_sequence(
            &format!("https://api.opensuse.org/source/{target}/_meta"),
            &[ErrorKind::NotFound],
        )
        .with_put(
            &format!("https://api.opensuse.org/source/{target}/_meta"),
            "<status code=\"ok\"/>",
        )
        .with_get_error(
            &format!("https://api.opensuse.org/source/{target}/foo/_meta"),
            ErrorKind::NotFound,
        )
        .with_put(
            &format!("https://api.opensuse.org/source/{target}/foo/_meta"),
            "<status code=\"ok\"/>",
        )
    }

    #[test]
    fn maintenance_branch_dry_run_records_plan_and_touches_nothing() {
        let gitea_http = FakeHttp::new();
        let obs_http = FakeHttp::new();
        let dry_run = DryRun::new(true);
        let result = client(&gitea_http)
            .maintenance_branch(
                &obs_client(&obs_http),
                "foo",
                "leap-16.0",
                &GiteaMaintenanceBranchOptions::default(),
                &dry_run,
            )
            .unwrap();
        assert_eq!(result, None);
        assert_eq!(
            dry_run.plan(),
            vec!["[dry-run] would: set up git-backed maintenance branch for package foo (leap-16.0, branch slfo-1.2): Gitea fork pool/foo + OBS package in the default maintenance branch project/foo"
                .to_string()]
        );
        assert!(gitea_http.get_calls().is_empty());
        assert!(gitea_http.post_calls().is_empty());
        assert!(obs_http.get_calls().is_empty());
        assert!(obs_http.post_calls().is_empty());
        assert!(obs_http.put_calls().is_empty());
    }

    #[test]
    fn maintenance_branch_rejects_invalid_package_release_and_target_without_http() {
        // Validation runs before the DryRun guard: a dry-run with
        // an unknown release fails, like the OBS arm's invalid
        // package name.
        let gitea_http = FakeHttp::new();
        let obs_http = FakeHttp::new();
        let live = DryRun::new(false);
        assert!(
            client(&gitea_http)
                .maintenance_branch(
                    &obs_client(&obs_http),
                    "foo/bar",
                    "leap-16.0",
                    &GiteaMaintenanceBranchOptions::default(),
                    &live,
                )
                .is_err()
        );
        assert!(
            client(&gitea_http)
                .maintenance_branch(
                    &obs_client(&obs_http),
                    "foo",
                    "leap-16.2",
                    &GiteaMaintenanceBranchOptions::default(),
                    &live,
                )
                .is_err()
        );
        let dry_run = DryRun::new(true);
        assert!(
            client(&gitea_http)
                .maintenance_branch(
                    &obs_client(&obs_http),
                    "foo",
                    "leap-16.2",
                    &GiteaMaintenanceBranchOptions::default(),
                    &dry_run,
                )
                .is_err()
        );
        assert!(dry_run.plan().is_empty());
        let options = GiteaMaintenanceBranchOptions {
            target_project: Some("foo/bar".to_string()),
            scmsync_base: None,
        };
        assert!(
            client(&gitea_http)
                .maintenance_branch(&obs_client(&obs_http), "foo", "leap-16.0", &options, &live)
                .is_err()
        );
        assert!(gitea_http.get_calls().is_empty());
        assert!(gitea_http.post_calls().is_empty());
        assert!(obs_http.get_calls().is_empty());
        assert!(obs_http.post_calls().is_empty());
        assert!(obs_http.put_calls().is_empty());
    }

    #[test]
    fn maintenance_branch_refuses_a_maintained_product_target_without_http() {
        // The target override is a write like any other: a
        // maintained product is refused live and dry-run alike,
        // before any request — and before the Gitea fork, so a
        // refused branch litters nothing.
        let gitea_http = FakeHttp::new();
        let obs_http = FakeHttp::new();
        let options = GiteaMaintenanceBranchOptions {
            target_project: Some("openSUSE:Leap:15.6:Update".to_string()),
            scmsync_base: None,
        };
        let err = client(&gitea_http)
            .maintenance_branch(
                &obs_client(&obs_http),
                "foo",
                "leap-16.0",
                &options,
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::MaintainedProductWrite);
        let dry_run = DryRun::new(true);
        let err = client(&gitea_http)
            .maintenance_branch(
                &obs_client(&obs_http),
                "foo",
                "leap-16.0",
                &options,
                &dry_run,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::MaintainedProductWrite);
        assert!(dry_run.plan().is_empty());
        assert!(gitea_http.get_calls().is_empty());
        assert!(gitea_http.post_calls().is_empty());
        assert!(obs_http.get_calls().is_empty());
        assert!(obs_http.post_calls().is_empty());
        assert!(obs_http.put_calls().is_empty());
    }

    #[test]
    fn maintenance_branch_sets_up_the_fork_and_the_branch_package() {
        let sha = "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa";
        let target = "home:scarabeus_iv:branches:OBS_Maintained:foo";
        let gitea_http = maintenance_branch_gitea_fixture(FakeHttp::new(), sha);
        let obs_http = maintenance_branch_obs_fixture(FakeHttp::new(), target);
        let (debug, lines) = Debug::captured(true, false);
        let result = client(&gitea_http)
            .with_debug(debug)
            .maintenance_branch(
                &obs_client(&obs_http),
                "foo",
                "leap-16.0",
                &GiteaMaintenanceBranchOptions::default(),
                &DryRun::new(false),
            )
            .unwrap()
            .unwrap();
        assert_eq!(
            result,
            GiteaMaintenanceBranchResult {
                owner: "fbui".to_string(),
                repo: "foo".to_string(),
                branch: "slfo-1.2".to_string(),
                head: sha.to_string(),
                scmsync: "https://src.opensuse.org/fbui/foo#slfo-1.2".to_string(),
                target_project: target.to_string(),
                target_package: "foo".to_string(),
            }
        );
        // The project PUT carries the maintenance title and
        // description; the package PUT carries the fork's scmsync
        // URL, so the OBS side syncs from the fork.
        assert_eq!(
            obs_http.put_calls(),
            vec![
                (
                    format!("https://api.opensuse.org/source/{target}/_meta"),
                    format!(
                        "<project name=\"{target}\"><title>Maintenance branch project for package foo</title><description>Maintenance branch project for foo (leap-16.0)</description></project>"
                    ),
                    true,
                ),
                (
                    format!("https://api.opensuse.org/source/{target}/foo/_meta"),
                    format!(
                        "<package name=\"foo\" project=\"{target}\"><title>Maintenance branch for foo</title><description>Maintenance branch of foo for leap-16.0</description><scmsync>https://src.opensuse.org/fbui/foo#slfo-1.2</scmsync></package>"
                    ),
                    true,
                ),
            ]
        );
        assert_eq!(
            lines.lock().unwrap().clone(),
            vec![format!("created maintenance branch project {target}")]
        );
    }

    #[test]
    fn maintenance_branch_scmsync_base_wires_the_backend_fetchable_url() {
        // With --scmsync-base the wired URL uses the base the
        // backend fetches from instead of the client base URL.
        let sha = "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa";
        let target = "home:scarabeus_iv:branches:OBS_Maintained:foo";
        let gitea_http = maintenance_branch_gitea_fixture(FakeHttp::new(), sha);
        let obs_http = maintenance_branch_obs_fixture(FakeHttp::new(), target);
        let options = GiteaMaintenanceBranchOptions {
            target_project: None,
            scmsync_base: Some("http://geectl-gitea-live:3000".to_string()),
        };
        let result = client(&gitea_http)
            .maintenance_branch(
                &obs_client(&obs_http),
                "foo",
                "leap-16.0",
                &options,
                &DryRun::new(false),
            )
            .unwrap()
            .unwrap();
        let scmsync = "http://geectl-gitea-live:3000/fbui/foo#slfo-1.2";
        assert_eq!(result.scmsync, scmsync);
        // The package PUT carries the backend-fetchable scmsync.
        let puts = obs_http.put_calls();
        assert_eq!(puts.len(), 2);
        assert!(puts[1].1.contains(&format!("<scmsync>{scmsync}</scmsync>")));
    }

    #[test]
    fn maintenance_branch_refuses_a_fork_clone_url_on_another_host() {
        // The fork clone URL is server data: with no base set the
        // scmsync URL is built from it verbatim, so a URL on
        // another host must be refused before any OBS write — the
        // fork itself may already exist, but the package is never
        // created.
        let sha = "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa";
        let target = "home:scarabeus_iv:branches:OBS_Maintained:foo";
        let gitea_http = maintenance_branch_gitea_fixture_with_clone_url(
            FakeHttp::new(),
            sha,
            "https://other.example/fbui/foo.git",
        );
        let obs_http = maintenance_branch_obs_fixture(FakeHttp::new(), target);
        let options = GiteaMaintenanceBranchOptions {
            target_project: None,
            scmsync_base: None,
        };
        let err = client(&gitea_http)
            .maintenance_branch(
                &obs_client(&obs_http),
                "foo",
                "leap-16.0",
                &options,
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(
            err.to_string().contains("on another host"),
            "an off-host fork clone URL must be refused naming the host; error: {err}"
        );
        assert!(obs_http.get_calls().is_empty());
        assert!(obs_http.post_calls().is_empty());
        assert!(obs_http.put_calls().is_empty());
    }

    #[test]
    fn maintenance_branch_refuses_a_fork_clone_url_carrying_query_or_fragment() {
        // A `?` query could carry a trackingbranch that overrides
        // the branch, and a `#` would truncate the scmsync URL
        // built from the clone URL: both are refused.
        let sha = "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa";
        let target = "home:scarabeus_iv:branches:OBS_Maintained:foo";
        for clone_url in [
            "https://src.opensuse.org/fbui/foo.git?trackingbranch=main",
            "https://src.opensuse.org/fbui/foo.git#main",
        ] {
            let gitea_http =
                maintenance_branch_gitea_fixture_with_clone_url(FakeHttp::new(), sha, clone_url);
            let obs_http = maintenance_branch_obs_fixture(FakeHttp::new(), target);
            let options = GiteaMaintenanceBranchOptions {
                target_project: None,
                scmsync_base: None,
            };
            let err = client(&gitea_http)
                .maintenance_branch(
                    &obs_client(&obs_http),
                    "foo",
                    "leap-16.0",
                    &options,
                    &DryRun::new(false),
                )
                .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::ServerError);
            assert!(
                err.to_string().contains("unexpected Gitea clone URL"),
                "a clone URL carrying ?/# must be refused; url: {clone_url}, error: {err}"
            );
            assert!(obs_http.get_calls().is_empty());
            assert!(obs_http.post_calls().is_empty());
            assert!(obs_http.put_calls().is_empty());
        }
    }

    #[test]
    fn maintenance_branch_refuses_a_userinfo_fork_clone_url_without_echoing_it() {
        // A fork clone URL carrying userinfo must be refused, and
        // the diagnostic must never echo the password — on the ?/#
        // path, the off-host path, and the userinfo path alike.
        let sha = "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa";
        let target = "home:scarabeus_iv:branches:OBS_Maintained:foo";
        for clone_url in [
            "https://user:pass@src.opensuse.org/fbui/foo.git?trackingbranch=main",
            "https://user:pass@other.example/fbui/foo.git",
            "https://user:pass@src.opensuse.org/fbui/foo.git",
        ] {
            let gitea_http =
                maintenance_branch_gitea_fixture_with_clone_url(FakeHttp::new(), sha, clone_url);
            let obs_http = maintenance_branch_obs_fixture(FakeHttp::new(), target);
            let options = GiteaMaintenanceBranchOptions {
                target_project: None,
                scmsync_base: None,
            };
            let err = client(&gitea_http)
                .maintenance_branch(
                    &obs_client(&obs_http),
                    "foo",
                    "leap-16.0",
                    &options,
                    &DryRun::new(false),
                )
                .unwrap_err();
            let text = err.to_string();
            assert!(
                !text.contains("user:pass") && !text.contains("pass@"),
                "a userinfo clone URL must never leak its password; url: {clone_url}; error: {text}"
            );
            assert!(obs_http.get_calls().is_empty());
            assert!(obs_http.post_calls().is_empty());
            assert!(obs_http.put_calls().is_empty());
        }
    }

    #[test]
    fn maintenance_branch_refuses_a_fork_clone_url_naming_another_repo() {
        // The wire must name the verified fork: a same-host clone
        // URL naming another owner/repo would wire the OBS package
        // to the wrong repo while the result names the fork.
        let sha = "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa";
        let target = "home:scarabeus_iv:branches:OBS_Maintained:foo";
        let gitea_http = maintenance_branch_gitea_fixture_with_clone_url(
            FakeHttp::new(),
            sha,
            "https://src.opensuse.org/other/bar.git",
        );
        let obs_http = maintenance_branch_obs_fixture(FakeHttp::new(), target);
        let options = GiteaMaintenanceBranchOptions {
            target_project: None,
            scmsync_base: None,
        };
        let err = client(&gitea_http)
            .maintenance_branch(
                &obs_client(&obs_http),
                "foo",
                "leap-16.0",
                &options,
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        let text = err.to_string();
        assert!(
            text.contains("other/bar") && text.contains("fbui/foo"),
            "a mismatched clone URL must be refused naming both sides; error: {text}"
        );
        assert!(obs_http.get_calls().is_empty());
        assert!(obs_http.post_calls().is_empty());
        assert!(obs_http.put_calls().is_empty());
    }

    #[test]
    fn maintenance_branch_accepts_a_fork_clone_url_matching_the_fork_case_insensitively() {
        // Owner/repo matching is case-insensitive, like
        // `parse_repository`: only a different repo is refused.
        let sha = "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa";
        let target = "home:scarabeus_iv:branches:OBS_Maintained:foo";
        let gitea_http = maintenance_branch_gitea_fixture_with_clone_url(
            FakeHttp::new(),
            sha,
            "https://src.opensuse.org/FBUI/Foo.git",
        );
        let obs_http = maintenance_branch_obs_fixture(FakeHttp::new(), target);
        let result = client(&gitea_http)
            .maintenance_branch(
                &obs_client(&obs_http),
                "foo",
                "leap-16.0",
                &GiteaMaintenanceBranchOptions::default(),
                &DryRun::new(false),
            )
            .unwrap()
            .unwrap();
        assert_eq!(result.owner, "fbui");
        assert_eq!(result.repo, "foo");
        assert_eq!(result.scmsync, "https://src.opensuse.org/FBUI/Foo#slfo-1.2");
    }

    #[test]
    fn maintenance_branch_scmsync_base_refuses_a_non_bare_base_before_any_read() {
        let gitea_http = FakeHttp::new();
        let obs_http = FakeHttp::new();
        let options = GiteaMaintenanceBranchOptions {
            target_project: None,
            scmsync_base: Some("http://geectl-gitea-live:3000/extra".to_string()),
        };
        let err = client(&gitea_http)
            .maintenance_branch(
                &obs_client(&obs_http),
                "foo",
                "leap-16.0",
                &options,
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.to_string().contains("scmsync base URL"),
            "a non-bare base must be refused naming it; error: {err}"
        );
        assert!(gitea_http.get_calls().is_empty());
        assert!(gitea_http.post_calls().is_empty());
        assert!(obs_http.get_calls().is_empty());
        assert!(obs_http.post_calls().is_empty());
        assert!(obs_http.put_calls().is_empty());
    }

    #[test]
    fn maintenance_branch_dry_run_with_scmsync_base_names_the_fetch_base() {
        let gitea_http = FakeHttp::new();
        let obs_http = FakeHttp::new();
        let dry_run = DryRun::new(true);
        let options = GiteaMaintenanceBranchOptions {
            target_project: None,
            scmsync_base: Some("http://geectl-gitea-live:3000".to_string()),
        };
        let result = client(&gitea_http)
            .maintenance_branch(
                &obs_client(&obs_http),
                "foo",
                "leap-16.0",
                &options,
                &dry_run,
            )
            .unwrap();
        assert_eq!(result, None);
        assert_eq!(
            dry_run.plan(),
            vec![
                "[dry-run] would: set up git-backed maintenance branch for package foo (leap-16.0, branch slfo-1.2): Gitea fork pool/foo + OBS package in the default maintenance branch project/foo"
                    .to_string(),
                "[dry-run] would: the OBS backend fetches the scmsync repo from http://geectl-gitea-live:3000"
                    .to_string(),
            ]
        );
        assert!(gitea_http.get_calls().is_empty());
        assert!(gitea_http.post_calls().is_empty());
        assert!(obs_http.get_calls().is_empty());
        assert!(obs_http.post_calls().is_empty());
        assert!(obs_http.put_calls().is_empty());
    }

    #[test]
    fn maintenance_branch_reuses_an_existing_target_project() {
        // The project answers on the authenticated meta read, so no
        // project PUT runs: only the package PUT lands.
        let sha = "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa";
        let target = "home:scarabeus_iv:branches:OBS_Maintained:foo";
        let gitea_http = maintenance_branch_gitea_fixture(FakeHttp::new(), sha);
        let project = project_meta(target, None, None);
        let obs_http = FakeHttp::new()
            .with_get(
                &format!("https://api.opensuse.org/source/{target}/_meta"),
                &project,
            )
            .with_get(
                &format!("https://api.opensuse.org/source/{target}/_meta"),
                &project,
            )
            .with_get_error(
                &format!("https://api.opensuse.org/source/{target}/foo/_meta"),
                ErrorKind::NotFound,
            )
            .with_put(
                &format!("https://api.opensuse.org/source/{target}/foo/_meta"),
                "<status code=\"ok\"/>",
            );
        let result = client(&gitea_http)
            .maintenance_branch(
                &obs_client(&obs_http),
                "foo",
                "leap-16.0",
                &GiteaMaintenanceBranchOptions::default(),
                &DryRun::new(false),
            )
            .unwrap()
            .unwrap();
        assert_eq!(result.target_project, target);
        assert_eq!(obs_http.put_calls().len(), 1);
        assert_eq!(
            obs_http.put_calls()[0].0,
            format!("https://api.opensuse.org/source/{target}/foo/_meta")
        );
    }

    #[test]
    fn maintenance_branch_refuses_an_existing_branch_package() {
        // Re-running the setup must not destroy the branch's work:
        // an existing package in the branch project is refused,
        // and no PUT runs.
        let sha = "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa";
        let target = "home:scarabeus_iv:branches:OBS_Maintained:foo";
        let gitea_http = maintenance_branch_gitea_fixture(FakeHttp::new(), sha);
        let project = project_meta(target, None, None);
        let obs_http = FakeHttp::new()
            .with_get(
                &format!("https://api.opensuse.org/source/{target}/_meta"),
                &project,
            )
            .with_get(
                &format!("https://api.opensuse.org/source/{target}/_meta"),
                &project,
            )
            .with_get(
                &format!("https://api.opensuse.org/source/{target}/foo/_meta"),
                &format!(
                    "<package name=\"foo\" project=\"{target}\"><title>Maintenance branch for foo</title><description>Maintenance branch of foo for leap-16.0</description><scmsync>https://src.opensuse.org/fbui/foo#slfo-1.2</scmsync></package>"
                ),
            );
        let err = client(&gitea_http)
            .maintenance_branch(
                &obs_client(&obs_http),
                "foo",
                "leap-16.0",
                &GiteaMaintenanceBranchOptions::default(),
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.to_string().contains("already exists"), "error: {err}");
        assert!(obs_http.put_calls().is_empty());
    }

    #[test]
    fn maintenance_branch_without_an_obs_username_names_target_project() {
        // A Bearer <redacted> carries no username, so the default
        // maintenance branch project cannot be named client-side:
        // the call fails naming --target-project, after the fork
        // (which a retry reuses) and before any OBS call.
        let sha = "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa";
        let gitea_http = maintenance_branch_gitea_fixture(FakeHttp::new(), sha);
        let obs_http = FakeHttp::new();
        let obs = ObsClient::with_base_and_credentials(
            &obs_http,
            "https://api.opensuse.org",
            crate::auth::Credentials::Bearer {
                token: "test-token".into(),
            },
        )
        .unwrap();
        let err = client(&gitea_http)
            .maintenance_branch(
                &obs,
                "foo",
                "leap-16.0",
                &GiteaMaintenanceBranchOptions::default(),
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.to_string().contains("--target-project"), "error: {err}");
        assert!(obs_http.get_calls().is_empty());
        assert!(obs_http.post_calls().is_empty());
        assert!(obs_http.put_calls().is_empty());
    }

    #[test]
    fn branch_reads_the_source_package_meta_from_the_authenticated_endpoint() {
        // The public route omits `<scmsync>`, so the source read
        // must hit the authenticated endpoint: the fixture registers
        // the source meta only there, and a regression to the public
        // read fails with no canned response.
        let fork_body = repo_json_branch(
            "fbui",
            "descent3",
            Some(("jengelh", "descent3")),
            "master",
            false,
        );
        let gitea_http = fork_fixture(
            FakeHttp::new().with_get(
                "https://src.opensuse.org/api/v1/user",
                r#"{"login": "fbui"}"#,
            ),
            "jengelh",
            "descent3",
            "https://src.opensuse.org/api/v1/repos/fbui/descent3",
            &fork_body,
        );
        let meta = package_meta(
            "games",
            "descent3",
            Some("https://src.opensuse.org/jengelh/descent3#master"),
            None,
        );
        let obs_http = branch_source_repos_fixture(
            obs_fork_fixture(
                branch_target_fixture(FakeHttp::new(), "games"),
                "https://api.opensuse.org/source/games/descent3/_meta",
                &meta,
                "https://api.opensuse.org/source/games/descent3?cmd=fork&scmsync=https%3A%2F%2Fsrc.opensuse.org%2Ffbui%2Fdescent3%23master",
                &fork_status("home:fbui:branches:games", "descent3", "games", "descent3"),
            ),
            "games",
            "",
            None,
        );
        let result = client(&gitea_http)
            .branch(
                &obs_client(&obs_http),
                "games",
                "descent3",
                &ForkOptions::default(),
                &DryRun::new(false),
            )
            .unwrap()
            .unwrap();
        assert_eq!(result.target_project, "home:fbui:branches:games");
        // The source meta came from the authenticated endpoint,
        // with credentials — never from the public route.
        assert!(obs_http.get_calls().contains(&(
            "https://api.opensuse.org/source/games/descent3/_meta".to_string(),
            true
        )));
        assert!(
            !obs_http.get_calls().iter().any(
                |(url, _)| url == "https://api.opensuse.org/public/source/games/descent3/_meta"
            ),
            "the source read must not use the public route: {:?}",
            obs_http.get_calls()
        );
    }

    #[test]
    fn branch_reads_the_source_project_meta_from_the_authenticated_endpoint() {
        // The public route omits `<scmsync>`, so the source read
        // must hit the authenticated endpoint. The public
        // source-project meta the repository copy reads later
        // carries no scmsync, so the pin is order: the
        // authenticated read comes first, with credentials.
        let fork_body = repo_json_branch(
            "fbui",
            "_ObsPrj",
            Some(("xmpp", "_ObsPrj")),
            "master",
            false,
        );
        let gitea_http = fork_fixture(
            FakeHttp::new().with_get(
                "https://src.opensuse.org/api/v1/user",
                r#"{"login": "fbui"}"#,
            ),
            "xmpp",
            "_ObsPrj",
            "https://src.opensuse.org/api/v1/repos/fbui/_ObsPrj",
            &fork_body,
        );
        let meta = project_meta(
            "network:messaging:xmpp",
            Some("https://src.opensuse.org/xmpp/_ObsPrj.git#master"),
            None,
        );
        // A project fork answers only targetproject /
        // sourceproject — no package names.
        let fork_response = "<status code=\"ok\"><summary>Ok</summary><data name=\"targetproject\">home:fbui:branches:network:messaging:xmpp</data><data name=\"sourceproject\">network:messaging:xmpp</data></status>";
        let obs_http = branch_source_repos_fixture(
            obs_fork_fixture(
                branch_target_fixture(FakeHttp::new(), "network:messaging:xmpp"),
                "https://api.opensuse.org/source/network:messaging:xmpp/_meta",
                &meta,
                "https://api.opensuse.org/source/network:messaging:xmpp/_project?cmd=fork&scmsync=https%3A%2F%2Fsrc.opensuse.org%2Ffbui%2F_ObsPrj%23master",
                fork_response,
            ),
            "network:messaging:xmpp",
            "",
            Some("https://src.opensuse.org/xmpp/_ObsPrj.git#master"),
        );
        let result = client(&gitea_http)
            .branch(
                &obs_client(&obs_http),
                "network:messaging:xmpp",
                "_project",
                &ForkOptions::default(),
                &DryRun::new(false),
            )
            .unwrap()
            .unwrap();
        assert_eq!(
            result.target_project,
            "home:fbui:branches:network:messaging:xmpp"
        );
        // The source meta read is a single authenticated read:
        // no public read of the same meta exists.
        let calls = obs_http.get_calls();
        let authenticated = calls
            .iter()
            .position(|(url, _)| {
                url == "https://api.opensuse.org/source/network:messaging:xmpp/_meta"
            })
            .expect("the source meta read hits the authenticated endpoint");
        assert!(
            calls[authenticated].1,
            "the source meta read carries credentials: {:?}",
            calls
        );
        assert!(
            !calls.iter().any(|(url, _)| url
                == "https://api.opensuse.org/public/source/network:messaging:xmpp/_meta"),
            "the source meta read must not use the public route: {:?}",
            calls
        );
    }

    #[test]
    fn branch_reads_the_devel_project_meta_from_the_authenticated_endpoint() {
        // SYNTHETIC: no live project-with-devel pair was
        // verified; the test covers the devel leg, not a live
        // pair. The source project names a devel project and
        // carries no scmsync of its own; the scmsync comes from
        // the devel project's meta, read on the authenticated
        // endpoint — the public route omits `<scmsync>`, so a
        // regression to the public read fails with no canned
        // response.
        let fork_body = repo_json_branch(
            "fbui",
            "_ObsPrj",
            Some(("xmpp", "_ObsPrj")),
            "master",
            false,
        );
        let gitea_http = fork_fixture(
            FakeHttp::new().with_get(
                "https://src.opensuse.org/api/v1/user",
                r#"{"login": "fbui"}"#,
            ),
            "xmpp",
            "_ObsPrj",
            "https://src.opensuse.org/api/v1/repos/fbui/_ObsPrj",
            &fork_body,
        );
        let source_meta = project_meta(
            "network:messaging:xmpp",
            None,
            Some("network:messaging:xmpp:devel"),
        );
        let devel_meta = project_meta(
            "network:messaging:xmpp:devel",
            Some("https://src.opensuse.org/xmpp/_ObsPrj.git#master"),
            None,
        );
        // A project fork answers only targetproject /
        // sourceproject — no package names.
        let fork_response = "<status code=\"ok\"><summary>Ok</summary><data name=\"targetproject\">home:fbui:branches:network:messaging:xmpp:devel</data><data name=\"sourceproject\">network:messaging:xmpp:devel</data></status>";
        let obs_http = branch_source_repos_fixture(
            obs_fork_fixture(
                branch_target_fixture(FakeHttp::new(), "network:messaging:xmpp:devel"),
                "https://api.opensuse.org/source/network:messaging:xmpp:devel/_meta",
                &devel_meta,
                "https://api.opensuse.org/source/network:messaging:xmpp:devel/_project?cmd=fork&scmsync=https%3A%2F%2Fsrc.opensuse.org%2Ffbui%2F_ObsPrj%23master",
                fork_response,
            ),
            "network:messaging:xmpp:devel",
            "",
        Some("https://src.opensuse.org/xmpp/_ObsPrj.git#master"))
        .with_get(
            "https://api.opensuse.org/source/network:messaging:xmpp/_meta",
            &source_meta,
        );
        let result = client(&gitea_http)
            .branch(
                &obs_client(&obs_http),
                "network:messaging:xmpp",
                "_project",
                &ForkOptions::default(),
                &DryRun::new(false),
            )
            .unwrap()
            .unwrap();
        assert_eq!(
            result.target_project,
            "home:fbui:branches:network:messaging:xmpp:devel"
        );
        // The devel meta read is a single authenticated read:
        // no public read of the same meta exists.
        let calls = obs_http.get_calls();
        let authenticated = calls
            .iter()
            .position(|(url, _)| {
                url == "https://api.opensuse.org/source/network:messaging:xmpp:devel/_meta"
            })
            .expect("the devel meta read hits the authenticated endpoint");
        assert!(
            calls[authenticated].1,
            "the devel meta read carries credentials: {:?}",
            calls
        );
        assert!(
            !calls.iter().any(|(url, _)| url
                == "https://api.opensuse.org/public/source/network:messaging:xmpp:devel/_meta"),
            "the devel meta read must not use the public route: {:?}",
            calls
        );
    }

    #[test]
    fn branch_forks_a_package_from_obsinfo_with_a_sha_revision() {
        // The live libstrophe shape: `openSUSE:Factory/libstrophe`
        // carries neither `<scmsync>` nor `<devel>`; its
        // `_scmsync.obsinfo` names the repo with a `revision`
        // that is a commit SHA. The branch reads the obsinfo
        // fallback and forks from the repo's default branch: a
        // SHA fragment names no branch to fork, so the target
        // scmsync must not carry `#SHA` — a checkout of it
        // would sit detached and refuse commit/submit.
        const SHA: &str = "345ba614c05cdf125665cd2733c7ba3873b9a9a9d9f46efdad002e3844e3bbf2";
        let fork_body = repo_json_branch(
            "fbui",
            "libstrophe",
            Some(("xmpp", "libstrophe")),
            "main",
            false,
        );
        let gitea_http = fork_fixture(
            FakeHttp::new()
                .with_get(
                    "https://src.opensuse.org/api/v1/user",
                    r#"{"login": "fbui"}"#,
                )
                .with_get(
                    "https://src.opensuse.org/api/v1/repos/xmpp/libstrophe",
                    &repo_json_branch("xmpp", "libstrophe", None, "main", false),
                ),
            "xmpp",
            "libstrophe",
            "https://src.opensuse.org/api/v1/repos/fbui/libstrophe",
            &fork_body,
        );
        let meta = package_meta("openSUSE:Factory", "libstrophe", None, None);
        let obsinfo = format!(
            "mtime: 1774534342\ncommit: {SHA}\nurl: https://src.opensuse.org/xmpp/libstrophe\nrevision: {SHA}\n"
        );
        let fork_url = "https://api.opensuse.org/source/openSUSE:Factory/libstrophe?cmd=fork&scmsync=https%3A%2F%2Fsrc.opensuse.org%2Ffbui%2Flibstrophe%23main";
        let obs_http = branch_source_repos_fixture(
            obs_fork_fixture(
                branch_target_fixture(FakeHttp::new(), "openSUSE:Factory"),
                "https://api.opensuse.org/source/openSUSE:Factory/libstrophe/_meta",
                &meta,
                fork_url,
                &fork_status(
                    "home:fbui:branches:openSUSE:Factory",
                    "libstrophe",
                    "openSUSE:Factory",
                    "libstrophe",
                ),
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/libstrophe/_scmsync.obsinfo",
                &obsinfo,
            ),
            "openSUSE:Factory",
            "",
            None,
        );
        let result = client(&gitea_http)
            .branch(
                &obs_client(&obs_http),
                "openSUSE:Factory",
                "libstrophe",
                &ForkOptions::default(),
                &DryRun::new(false),
            )
            .unwrap()
            .unwrap();
        assert_eq!(
            result,
            ForkResult {
                owner: "fbui".to_string(),
                repo: "libstrophe".to_string(),
                branch: "main".to_string(),
                scmsync: "https://src.opensuse.org/fbui/libstrophe#main".to_string(),
                target_project: "home:fbui:branches:openSUSE:Factory".to_string(),
                target_package: "libstrophe".to_string(),
                clone_url: "https://src.opensuse.org/fbui/libstrophe.git".to_string(),
                ssh_url: "gitea@src.opensuse.org:fbui/libstrophe.git".to_string(),
                first_build: FirstBuild::NoRepositories,
            }
        );
        // The OBS fork POST carries the full scmsync URL,
        // percent-encoded as a query value, and no target keys —
        // the server applies its defaults.
        assert_eq!(obs_http.post_calls().len(), 1);
        assert_eq!(obs_http.post_calls()[0].0, fork_url);
        assert!(obs_http.post_calls()[0].2);
    }

    #[test]
    fn branch_generates_a_missing_target_project() {
        // Branching to a test project that does not exist yet
        // generates it as part of the branch: the explicit target
        // is read first, the authenticated existence read 404s,
        // and a `create_project` follows for
        // it — titled as a branch project for the package,
        // described as the test project for the git branch it is
        // wired to — before the OBS fork lands in it. The creation
        // is reported on the debug channel.
        let fork_body = repo_json_branch(
            "fbui",
            "descent3",
            Some(("jengelh", "descent3")),
            "master",
            false,
        );
        let gitea_http = fork_fixture(
            FakeHttp::new().with_get(
                "https://src.opensuse.org/api/v1/user",
                r#"{"login": "fbui"}"#,
            ),
            "jengelh",
            "descent3",
            "https://src.opensuse.org/api/v1/repos/fbui/descent3",
            &fork_body,
        );
        let (debug, lines) = Debug::captured(true, false);
        let meta = package_meta(
            "games",
            "descent3",
            Some("https://src.opensuse.org/jengelh/descent3#master"),
            None,
        );
        let obs_http = branch_source_repos_fixture(FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/games/descent3/_meta",
                &meta,
            )
            .with_get(
                "https://api.opensuse.org/source/home:fbui:test:descent3/_meta",
                &project_meta("home:fbui:test:descent3", None, None),
            )
            .with_get_error_sequence(
                "https://api.opensuse.org/source/home:fbui:test:descent3/_meta",
                &[ErrorKind::NotFound],
            )
            .with_put(
                "https://api.opensuse.org/source/home:fbui:test:descent3/_meta",
                "<status code=\"ok\" />",
            )
            .with_post(
                "https://api.opensuse.org/source/games/descent3?cmd=fork&scmsync=https%3A%2F%2Fsrc.opensuse.org%2Ffbui%2Fdescent3%23master&target_project=home%3Afbui%3Atest%3Adescent3",
                &fork_status("home:fbui:test:descent3", "descent3", "games", "descent3"),
            ), "games", "", None);
        let options = ForkOptions {
            target_project: Some("home:fbui:test:descent3".to_string()),
            ..ForkOptions::default()
        };
        let result = client(&gitea_http)
            .with_debug(debug)
            .branch(
                &obs_client(&obs_http),
                "games",
                "descent3",
                &options,
                &DryRun::new(false),
            )
            .unwrap()
            .unwrap();
        assert_eq!(result.target_project, "home:fbui:test:descent3");
        // The creation PUT carries the branch-project title and the
        // git branch the test project is wired to, and it ran
        // before the fork POST.
        assert_eq!(
            obs_http.put_calls(),
            vec![(
                "https://api.opensuse.org/source/home:fbui:test:descent3/_meta".to_string(),
                "<project name=\"home:fbui:test:descent3\"><title>Branch project for package descent3</title><description>Test project for the master branch of games/descent3\ngeectl-branch: fork=fbui/descent3#master source=games/descent3 target=home:fbui:test:descent3/descent3</description></project>".to_string(),
                true,
            )]
        );
        assert_eq!(
            obs_http.mutation_calls(),
            vec![
                (
                    "PUT".to_string(),
                    "https://api.opensuse.org/source/home:fbui:test:descent3/_meta".to_string(),
                ),
                (
                    "POST".to_string(),
                    "https://api.opensuse.org/source/games/descent3?cmd=fork&scmsync=https%3A%2F%2Fsrc.opensuse.org%2Ffbui%2Fdescent3%23master&target_project=home%3Afbui%3Atest%3Adescent3".to_string(),
                ),
            ]
        );
        assert_eq!(
            lines.lock().unwrap().clone(),
            vec!["created test project home:fbui:test:descent3".to_string()]
        );
        // The creation is followed by a registration wait: the
        // public meta is re-read until the just-created project is
        // visible, before the fork POST.
        assert_eq!(
            obs_http
                .get_calls()
                .iter()
                .filter(|(url, _)| url
                    == "https://api.opensuse.org/source/home:fbui:test:descent3/_meta")
                .count(),
            2
        );
    }

    #[test]
    fn branch_copies_the_source_project_repositories_into_the_test_project() {
        // The OBS server adds no repositories on `cmd=fork`, so the
        // composite copies them itself: after the fork lands, every
        // repository of the source project is added to the fork's
        // test project, unchanged — names, architectures, rebuild
        // sources, and the block modes (Factory blocks, the other
        // repo never does). Each copy is reported on the debug
        // channel.
        let fork_body = repo_json_branch(
            "fbui",
            "descent3",
            Some(("jengelh", "descent3")),
            "master",
            false,
        );
        let gitea_http = fork_fixture(
            FakeHttp::new().with_get(
                "https://src.opensuse.org/api/v1/user",
                r#"{"login": "fbui"}"#,
            ),
            "jengelh",
            "descent3",
            "https://src.opensuse.org/api/v1/repos/fbui/descent3",
            &fork_body,
        );
        let (debug, lines) = Debug::captured(true, false);
        let meta = package_meta(
            "games",
            "descent3",
            Some("https://src.opensuse.org/jengelh/descent3#master"),
            None,
        );
        let target = "home:fbui:test:descent3";
        let obs_http = branch_first_build_fixture(
            branch_source_repos_fixture(
                FakeHttp::new()
                    .with_get(
                        "https://api.opensuse.org/source/games/descent3/_meta",
                        &meta,
                    )
                    .with_get(
                        "https://api.opensuse.org/source/home:fbui:test:descent3/_meta",
                        &project_meta(target, None, None),
                    )
                    .with_get(
                        "https://api.opensuse.org/source/home:fbui:test:descent3/_meta",
                        &project_meta(target, None, None),
                    )
                    .with_put(
                        "https://api.opensuse.org/source/home:fbui:test:descent3/_meta",
                        "<status code=\"ok\" />",
                    )
                    .with_post(
                        "https://api.opensuse.org/source/games/descent3?cmd=fork&scmsync=https%3A%2F%2Fsrc.opensuse.org%2Ffbui%2Fdescent3%23master&target_project=home%3Afbui%3Atest%3Adescent3",
                        &fork_status(target, "descent3", "games", "descent3"),
                    ),
                "games",
                factory_codestream_repos(),
            None),
            target,
            "descent3",
            &first_build_settled_body(target),
        );
        let options = ForkOptions {
            target_project: Some(target.to_string()),
            ..ForkOptions::default()
        };
        let result = client(&gitea_http)
            .with_debug(debug)
            .branch(
                &obs_client(&obs_http),
                "games",
                "descent3",
                &options,
                &DryRun::new(false),
            )
            .unwrap()
            .unwrap();
        assert_eq!(result.target_project, target);
        assert_eq!(
            result.first_build,
            FirstBuild::Settled(first_build_settled_results(target))
        );
        // The copies ran after the fork POST, one PUT per
        // repository, each carrying the source repository
        // unchanged — including its block mode.
        assert_eq!(
            obs_http.mutation_calls(),
            vec![
                (
                    "POST".to_string(),
                    "https://api.opensuse.org/source/games/descent3?cmd=fork&scmsync=https%3A%2F%2Fsrc.opensuse.org%2Ffbui%2Fdescent3%23master&target_project=home%3Afbui%3Atest%3Adescent3".to_string(),
                ),
                (
                    "PUT".to_string(),
                    "https://api.opensuse.org/source/home:fbui:test:descent3/_meta".to_string(),
                ),
                (
                    "PUT".to_string(),
                    "https://api.opensuse.org/source/home:fbui:test:descent3/_meta".to_string(),
                ),
            ]
        );
        assert_eq!(
            obs_http.put_calls(),
            vec![
                (
                    "https://api.opensuse.org/source/home:fbui:test:descent3/_meta".to_string(),
                    "<project name=\"home:fbui:test:descent3\"><repository name=\"openSUSE_Factory\" rebuild=\"local\" block=\"all\"><arch>x86_64</arch><arch>aarch64</arch><path project=\"openSUSE:Factory\" repository=\"snapshot\"/></repository></project>".to_string(),
                    true,
                ),
                (
                    "https://api.opensuse.org/source/home:fbui:test:descent3/_meta".to_string(),
                    "<project name=\"home:fbui:test:descent3\"><repository name=\"openSUSE_Tumbleweed\" block=\"never\"><arch>x86_64</arch><path project=\"openSUSE:Tumbleweed\" repository=\"standard\"/></repository></project>".to_string(),
                    true,
                ),
            ]
        );
        assert_eq!(
            lines.lock().unwrap().clone(),
            vec![
                "copied repository openSUSE_Factory into test project home:fbui:test:descent3"
                    .to_string(),
                "copied repository openSUSE_Tumbleweed into test project home:fbui:test:descent3"
                    .to_string(),
            ]
        );
    }

    #[test]
    fn branch_repairs_a_path_less_source_repository_with_a_path_to_the_source_project() {
        // A source repository with no rebuild source — Factory's
        // `standard` — cannot build in the test project: the
        // project carries only the forked package, so the copy
        // has no toolchain to build against, and `add_repository`
        // refuses a path-less repository outright. The copy gains
        // a path to the same-named repository of the source
        // project, where the built binaries live.
        let fork_body = repo_json_branch(
            "fbui",
            "descent3",
            Some(("jengelh", "descent3")),
            "master",
            false,
        );
        let gitea_http = fork_fixture(
            FakeHttp::new().with_get(
                "https://src.opensuse.org/api/v1/user",
                r#"{"login": "fbui"}"#,
            ),
            "jengelh",
            "descent3",
            "https://src.opensuse.org/api/v1/repos/fbui/descent3",
            &fork_body,
        );
        let (debug, lines) = Debug::captured(true, false);
        let meta = package_meta(
            "games",
            "descent3",
            Some("https://src.opensuse.org/jengelh/descent3#master"),
            None,
        );
        let target = "home:fbui:test:descent3";
        let obs_http = branch_first_build_fixture(
            branch_source_repos_fixture(
                FakeHttp::new()
                    .with_get(
                        "https://api.opensuse.org/source/games/descent3/_meta",
                        &meta,
                    )
                    .with_get(
                        "https://api.opensuse.org/source/home:fbui:test:descent3/_meta",
                        &project_meta(target, None, None),
                    )
                    .with_get(
                        "https://api.opensuse.org/source/home:fbui:test:descent3/_meta",
                        &project_meta(target, None, None),
                    )
                    .with_put(
                        "https://api.opensuse.org/source/home:fbui:test:descent3/_meta",
                        "<status code=\"ok\" />",
                    )
                    .with_post(
                        "https://api.opensuse.org/source/games/descent3?cmd=fork&scmsync=https%3A%2F%2Fsrc.opensuse.org%2Ffbui%2Fdescent3%23master&target_project=home%3Afbui%3Atest%3Adescent3",
                        &fork_status(target, "descent3", "games", "descent3"),
                    ),
                "games",
                "<repository name=\"standard\"><arch>x86_64</arch><arch>i586</arch></repository>",
            None),
            target,
            "descent3",
            &first_build_single_repo_body(target, "standard"),
        );
        let options = ForkOptions {
            target_project: Some(target.to_string()),
            ..ForkOptions::default()
        };
        let result = client(&gitea_http)
            .with_debug(debug)
            .branch(
                &obs_client(&obs_http),
                "games",
                "descent3",
                &options,
                &DryRun::new(false),
            )
            .unwrap()
            .unwrap();
        assert_eq!(result.target_project, target);
        assert_eq!(
            result.first_build,
            FirstBuild::Settled(first_build_single_repo_results(target, "standard"))
        );
        assert_eq!(
            obs_http.put_calls(),
            vec![(
                "https://api.opensuse.org/source/home:fbui:test:descent3/_meta".to_string(),
                "<project name=\"home:fbui:test:descent3\"><repository name=\"standard\"><arch>x86_64</arch><arch>i586</arch><path project=\"games\" repository=\"standard\"/></repository></project>".to_string(),
                true,
            )]
        );
        assert_eq!(
            lines.lock().unwrap().clone(),
            vec![
                "repaired path-less repository standard in test project home:fbui:test:descent3: added path games/standard".to_string(),
                "copied repository standard into test project home:fbui:test:descent3".to_string(),
            ]
        );
    }

    #[test]
    fn branch_drops_a_repository_whose_paths_are_all_dead() {
        // A source repository whose rebuild sources are all gone
        // can never build, so the copy drops it instead of
        // carrying a repository that never builds. The other
        // repository copies as before, and the first build waits
        // only for the copied one.
        let fork_body = repo_json_branch(
            "fbui",
            "descent3",
            Some(("jengelh", "descent3")),
            "master",
            false,
        );
        let gitea_http = fork_fixture(
            FakeHttp::new().with_get(
                "https://src.opensuse.org/api/v1/user",
                r#"{"login": "fbui"}"#,
            ),
            "jengelh",
            "descent3",
            "https://src.opensuse.org/api/v1/repos/fbui/descent3",
            &fork_body,
        );
        let (debug, lines) = Debug::captured(true, false);
        let meta = package_meta(
            "games",
            "descent3",
            Some("https://src.opensuse.org/jengelh/descent3#master"),
            None,
        );
        let target = "home:fbui:test:descent3";
        let obs_http = branch_first_build_fixture(
            branch_source_repos_fixture(
                FakeHttp::new()
                    .with_get(
                        "https://api.opensuse.org/source/games/descent3/_meta",
                        &meta,
                    )
                    .with_get(
                        "https://api.opensuse.org/source/home:fbui:test:descent3/_meta",
                        &project_meta(target, None, None),
                    )
                    .with_get(
                        "https://api.opensuse.org/source/home:fbui:test:descent3/_meta",
                        &project_meta(target, None, None),
                    )
                    .with_get_error(
                        "https://api.opensuse.org/source/openSUSE:Factory:NonFree/_meta",
                        ErrorKind::NotFound,
                    )
                    .with_put(
                        "https://api.opensuse.org/source/home:fbui:test:descent3/_meta",
                        "<status code=\"ok\" />",
                    )
                    .with_post(
                        "https://api.opensuse.org/source/games/descent3?cmd=fork&scmsync=https%3A%2F%2Fsrc.opensuse.org%2Ffbui%2Fdescent3%23master&target_project=home%3Afbui%3Atest%3Adescent3",
                        &fork_status(target, "descent3", "games", "descent3"),
                    ),
                "games",
                "<repository name=\"live\"><arch>x86_64</arch><path project=\"openSUSE:Tumbleweed\" repository=\"standard\"/></repository><repository name=\"dead\"><arch>x86_64</arch><path project=\"openSUSE:Factory:NonFree\" repository=\"standard\"/></repository>",
            None),
            target,
            "descent3",
            &first_build_single_repo_body(target, "live"),
        );
        let options = ForkOptions {
            target_project: Some(target.to_string()),
            ..ForkOptions::default()
        };
        let result = client(&gitea_http)
            .with_debug(debug)
            .branch(
                &obs_client(&obs_http),
                "games",
                "descent3",
                &options,
                &DryRun::new(false),
            )
            .unwrap()
            .unwrap();
        assert_eq!(result.target_project, target);
        assert_eq!(
            result.first_build,
            FirstBuild::Settled(first_build_single_repo_results(target, "live"))
        );
        assert_eq!(
            obs_http.put_calls(),
            vec![(
                "https://api.opensuse.org/source/home:fbui:test:descent3/_meta".to_string(),
                "<project name=\"home:fbui:test:descent3\"><repository name=\"live\"><arch>x86_64</arch><path project=\"openSUSE:Tumbleweed\" repository=\"standard\"/></repository></project>".to_string(),
                true,
            )]
        );
        assert_eq!(
            lines.lock().unwrap().clone(),
            vec![
                "dropped unresolvable path openSUSE:Factory:NonFree/standard from repository dead in test project home:fbui:test:descent3".to_string(),
                "copied repository live into test project home:fbui:test:descent3".to_string(),
                "skipped dead repository dead for test project home:fbui:test:descent3: none of its rebuild sources resolve".to_string(),
            ]
        );
    }

    #[test]
    fn branch_drops_a_repository_whose_only_path_names_a_bogus_source_repository() {
        // A path naming the source project itself with a bogus
        // repository name resolves against the source list
        // already read — no HTTP call: the source carries no
        // repository of that name, so the path is dead and the
        // repository is dropped from the copy.
        let fork_body = repo_json_branch(
            "fbui",
            "descent3",
            Some(("jengelh", "descent3")),
            "master",
            false,
        );
        let gitea_http = fork_fixture(
            FakeHttp::new().with_get(
                "https://src.opensuse.org/api/v1/user",
                r#"{"login": "fbui"}"#,
            ),
            "jengelh",
            "descent3",
            "https://src.opensuse.org/api/v1/repos/fbui/descent3",
            &fork_body,
        );
        let (debug, lines) = Debug::captured(true, false);
        let meta = package_meta(
            "games",
            "descent3",
            Some("https://src.opensuse.org/jengelh/descent3#master"),
            None,
        );
        let target = "home:fbui:test:descent3";
        let obs_http = branch_source_repos_fixture(
            FakeHttp::new()
                .with_get(
                    "https://api.opensuse.org/source/games/descent3/_meta",
                    &meta,
                )
                .with_get(
                    "https://api.opensuse.org/source/home:fbui:test:descent3/_meta",
                    &project_meta(target, None, None),
                )
                .with_get(
                    "https://api.opensuse.org/source/home:fbui:test:descent3/_meta",
                    &project_meta(target, None, None),
                )
                .with_put(
                    "https://api.opensuse.org/source/home:fbui:test:descent3/_meta",
                    "<status code=\"ok\" />",
                )
                .with_post(
                    "https://api.opensuse.org/source/games/descent3?cmd=fork&scmsync=https%3A%2F%2Fsrc.opensuse.org%2Ffbui%2Fdescent3%23master&target_project=home%3Afbui%3Atest%3Adescent3",
                    &fork_status(target, "descent3", "games", "descent3"),
                ),
            "games",
            "<repository name=\"standard\"><arch>x86_64</arch><path project=\"games\" repository=\"bogus\"/></repository>",
        None);
        let options = ForkOptions {
            target_project: Some(target.to_string()),
            ..ForkOptions::default()
        };
        let result = client(&gitea_http)
            .with_debug(debug)
            .branch(
                &obs_client(&obs_http),
                "games",
                "descent3",
                &options,
                &DryRun::new(false),
            )
            .unwrap()
            .unwrap();
        assert_eq!(result.target_project, target);
        assert_eq!(result.first_build, FirstBuild::NoRepositories);
        assert_eq!(obs_http.put_calls(), Vec::new());
        assert_eq!(
            lines.lock().unwrap().clone(),
            vec![
                "dropped unresolvable path games/bogus from repository standard in test project home:fbui:test:descent3".to_string(),
                "skipped dead repository standard for test project home:fbui:test:descent3: none of its rebuild sources resolve".to_string(),
            ]
        );
        // The bogus path resolved against the source list the
        // copy already read once: no second read of the source
        // project was made for it.
        assert_eq!(
            obs_http
                .get_calls()
                .iter()
                .filter(|(url, _)| url == "https://api.opensuse.org/source/games/_meta")
                .count(),
            1,
            "one source read was made: {:?}",
            obs_http.get_calls()
        );
        assert!(
            obs_http
                .get_calls()
                .iter()
                .all(|(url, _)| !url.contains("/build/")),
            "no build read was made: {:?}",
            obs_http.get_calls()
        );
    }

    #[test]
    fn branch_prunes_an_unresolvable_path_from_a_repository_with_a_live_one() {
        // A repository with one live rebuild source and one gone
        // keeps the live one: the gone target contributes nothing
        // to a build anywhere, so the copy drops the path, not
        // the repository.
        let fork_body = repo_json_branch(
            "fbui",
            "descent3",
            Some(("jengelh", "descent3")),
            "master",
            false,
        );
        let gitea_http = fork_fixture(
            FakeHttp::new().with_get(
                "https://src.opensuse.org/api/v1/user",
                r#"{"login": "fbui"}"#,
            ),
            "jengelh",
            "descent3",
            "https://src.opensuse.org/api/v1/repos/fbui/descent3",
            &fork_body,
        );
        let (debug, lines) = Debug::captured(true, false);
        let meta = package_meta(
            "games",
            "descent3",
            Some("https://src.opensuse.org/jengelh/descent3#master"),
            None,
        );
        let target = "home:fbui:test:descent3";
        let obs_http = branch_first_build_fixture(
            branch_source_repos_fixture(
                FakeHttp::new()
                    .with_get(
                        "https://api.opensuse.org/source/games/descent3/_meta",
                        &meta,
                    )
                    .with_get(
                        "https://api.opensuse.org/source/home:fbui:test:descent3/_meta",
                        &project_meta(target, None, None),
                    )
                    .with_get(
                        "https://api.opensuse.org/source/home:fbui:test:descent3/_meta",
                        &project_meta(target, None, None),
                    )
                    .with_get_error(
                        "https://api.opensuse.org/source/openSUSE:Factory:NonFree/_meta",
                        ErrorKind::NotFound,
                    )
                    .with_put(
                        "https://api.opensuse.org/source/home:fbui:test:descent3/_meta",
                        "<status code=\"ok\" />",
                    )
                    .with_post(
                        "https://api.opensuse.org/source/games/descent3?cmd=fork&scmsync=https%3A%2F%2Fsrc.opensuse.org%2Ffbui%2Fdescent3%23master&target_project=home%3Afbui%3Atest%3Adescent3",
                        &fork_status(target, "descent3", "games", "descent3"),
                    ),
                "games",
                "<repository name=\"mixed\"><arch>x86_64</arch><path project=\"openSUSE:Tumbleweed\" repository=\"standard\"/><path project=\"openSUSE:Factory:NonFree\" repository=\"standard\"/></repository>",
            None),
            target,
            "descent3",
            &first_build_single_repo_body(target, "mixed"),
        );
        let options = ForkOptions {
            target_project: Some(target.to_string()),
            ..ForkOptions::default()
        };
        let result = client(&gitea_http)
            .with_debug(debug)
            .branch(
                &obs_client(&obs_http),
                "games",
                "descent3",
                &options,
                &DryRun::new(false),
            )
            .unwrap()
            .unwrap();
        assert_eq!(result.target_project, target);
        assert_eq!(
            result.first_build,
            FirstBuild::Settled(first_build_single_repo_results(target, "mixed"))
        );
        assert_eq!(
            obs_http.put_calls(),
            vec![(
                "https://api.opensuse.org/source/home:fbui:test:descent3/_meta".to_string(),
                "<project name=\"home:fbui:test:descent3\"><repository name=\"mixed\"><arch>x86_64</arch><path project=\"openSUSE:Tumbleweed\" repository=\"standard\"/></repository></project>".to_string(),
                true,
            )]
        );
        assert_eq!(
            lines.lock().unwrap().clone(),
            vec![
                "dropped unresolvable path openSUSE:Factory:NonFree/standard from repository mixed in test project home:fbui:test:descent3".to_string(),
                "copied repository mixed into test project home:fbui:test:descent3".to_string(),
            ]
        );
    }

    #[test]
    fn branch_drops_every_repository_when_none_of_their_paths_resolve() {
        // A source project whose only repository is dead copies
        // nothing: the branch still lands the fork, and reports
        // no first build to wait for.
        let fork_body = repo_json_branch(
            "fbui",
            "descent3",
            Some(("jengelh", "descent3")),
            "master",
            false,
        );
        let gitea_http = fork_fixture(
            FakeHttp::new().with_get(
                "https://src.opensuse.org/api/v1/user",
                r#"{"login": "fbui"}"#,
            ),
            "jengelh",
            "descent3",
            "https://src.opensuse.org/api/v1/repos/fbui/descent3",
            &fork_body,
        );
        let (debug, lines) = Debug::captured(true, false);
        let meta = package_meta(
            "games",
            "descent3",
            Some("https://src.opensuse.org/jengelh/descent3#master"),
            None,
        );
        let target = "home:fbui:test:descent3";
        let obs_http = branch_source_repos_fixture(
            FakeHttp::new()
                .with_get(
                    "https://api.opensuse.org/source/games/descent3/_meta",
                    &meta,
                )
                .with_get(
                    "https://api.opensuse.org/source/home:fbui:test:descent3/_meta",
                    &project_meta(target, None, None),
                )
                .with_get(
                    "https://api.opensuse.org/source/home:fbui:test:descent3/_meta",
                    &project_meta(target, None, None),
                )
                .with_get_error(
                    "https://api.opensuse.org/source/openSUSE:Factory:NonFree/_meta",
                    ErrorKind::NotFound,
                )
                .with_post(
                    "https://api.opensuse.org/source/games/descent3?cmd=fork&scmsync=https%3A%2F%2Fsrc.opensuse.org%2Ffbui%2Fdescent3%23master&target_project=home%3Afbui%3Atest%3Adescent3",
                    &fork_status(target, "descent3", "games", "descent3"),
                ),
            "games",
            "<repository name=\"dead\"><arch>x86_64</arch><path project=\"openSUSE:Factory:NonFree\" repository=\"standard\"/></repository>",
        None);
        let options = ForkOptions {
            target_project: Some(target.to_string()),
            ..ForkOptions::default()
        };
        let result = client(&gitea_http)
            .with_debug(debug)
            .branch(
                &obs_client(&obs_http),
                "games",
                "descent3",
                &options,
                &DryRun::new(false),
            )
            .unwrap()
            .unwrap();
        assert_eq!(result.target_project, target);
        assert!(obs_http.put_calls().is_empty());
        assert_eq!(
            lines.lock().unwrap().clone(),
            vec![
                "dropped unresolvable path openSUSE:Factory:NonFree/standard from repository dead in test project home:fbui:test:descent3".to_string(),
                "skipped dead repository dead for test project home:fbui:test:descent3: none of its rebuild sources resolve".to_string(),
            ]
        );
        assert_eq!(result.first_build, FirstBuild::NoRepositories);
        assert!(
            obs_http
                .get_calls()
                .iter()
                .all(|(url, _)| !url.contains("/build/")),
            "no build read was made: {:?}",
            obs_http.get_calls()
        );
    }

    #[test]
    fn branch_removes_a_dead_repository_from_a_reused_test_project() {
        // A reused target still carries a repository the source
        // can no longer build: the copy removes it there, so the
        // test project ends at the copy's end state instead of
        // keeping a repository that never builds.
        let fork_body = repo_json_branch(
            "fbui",
            "descent3",
            Some(("jengelh", "descent3")),
            "master",
            false,
        );
        let gitea_http = fork_fixture(
            FakeHttp::new().with_get(
                "https://src.opensuse.org/api/v1/user",
                r#"{"login": "fbui"}"#,
            ),
            "jengelh",
            "descent3",
            "https://src.opensuse.org/api/v1/repos/fbui/descent3",
            &fork_body,
        );
        let (debug, lines) = Debug::captured(true, false);
        let meta = package_meta(
            "games",
            "descent3",
            Some("https://src.opensuse.org/jengelh/descent3#master"),
            None,
        );
        let target = "home:fbui:test:descent3";
        let dead_repo = "<repository name=\"dead\"><arch>x86_64</arch><path project=\"openSUSE:Factory:NonFree\" repository=\"standard\"/></repository>";
        let target_with_dead = format!("<project name=\"{target}\">{dead_repo}</project>");
        let obs_http = branch_source_repos_fixture(
            FakeHttp::new()
                .with_get(
                    "https://api.opensuse.org/source/games/descent3/_meta",
                    &meta,
                )
                .with_get(
                    "https://api.opensuse.org/source/home:fbui:test:descent3/_meta",
                    &project_meta(target, None, None),
                )
                .with_get(
                    "https://api.opensuse.org/source/home:fbui:test:descent3/_meta",
                    &target_with_dead,
                )
                .with_get_error(
                    "https://api.opensuse.org/source/openSUSE:Factory:NonFree/_meta",
                    ErrorKind::NotFound,
                )
                .with_put(
                    "https://api.opensuse.org/source/home:fbui:test:descent3/_meta",
                    "<status code=\"ok\" />",
                )
                .with_post(
                    "https://api.opensuse.org/source/games/descent3?cmd=fork&scmsync=https%3A%2F%2Fsrc.opensuse.org%2Ffbui%2Fdescent3%23master&target_project=home%3Afbui%3Atest%3Adescent3",
                    &fork_status(target, "descent3", "games", "descent3"),
                ),
            "games",
            dead_repo,
        None);
        let options = ForkOptions {
            target_project: Some(target.to_string()),
            ..ForkOptions::default()
        };
        let result = client(&gitea_http)
            .with_debug(debug)
            .branch(
                &obs_client(&obs_http),
                "games",
                "descent3",
                &options,
                &DryRun::new(false),
            )
            .unwrap()
            .unwrap();
        assert_eq!(result.target_project, target);
        assert_eq!(
            obs_http.put_calls(),
            vec![(
                "https://api.opensuse.org/source/home:fbui:test:descent3/_meta".to_string(),
                "<project name=\"home:fbui:test:descent3\"></project>".to_string(),
                true,
            )]
        );
        assert_eq!(
            lines.lock().unwrap().clone(),
            vec![
                "dropped unresolvable path openSUSE:Factory:NonFree/standard from repository dead in test project home:fbui:test:descent3".to_string(),
                "dropped dead repository dead from test project home:fbui:test:descent3: none of its rebuild sources resolve".to_string(),
            ]
        );
        assert_eq!(result.first_build, FirstBuild::NoRepositories);
        assert!(
            obs_http
                .get_calls()
                .iter()
                .all(|(url, _)| !url.contains("/build/")),
            "no build read was made: {:?}",
            obs_http.get_calls()
        );
    }

    #[test]
    fn branch_repairs_a_download_only_source_repository_with_a_path_to_the_source_project() {
        // A download-only repository has no `<path>` either, so
        // `add_repository` would refuse it outright: the copy
        // gains a path to the same-named repository of the source
        // project, and keeps its download source.
        let fork_body = repo_json_branch(
            "fbui",
            "descent3",
            Some(("jengelh", "descent3")),
            "master",
            false,
        );
        let gitea_http = fork_fixture(
            FakeHttp::new().with_get(
                "https://src.opensuse.org/api/v1/user",
                r#"{"login": "fbui"}"#,
            ),
            "jengelh",
            "descent3",
            "https://src.opensuse.org/api/v1/repos/fbui/descent3",
            &fork_body,
        );
        let (debug, lines) = Debug::captured(true, false);
        let meta = package_meta(
            "games",
            "descent3",
            Some("https://src.opensuse.org/jengelh/descent3#master"),
            None,
        );
        let target = "home:fbui:test:descent3";
        let obs_http = branch_first_build_fixture(
            branch_source_repos_fixture(
                FakeHttp::new()
                    .with_get(
                        "https://api.opensuse.org/source/games/descent3/_meta",
                        &meta,
                    )
                    .with_get(
                        "https://api.opensuse.org/source/home:fbui:test:descent3/_meta",
                        &project_meta(target, None, None),
                    )
                    .with_get(
                        "https://api.opensuse.org/source/home:fbui:test:descent3/_meta",
                        &project_meta(target, None, None),
                    )
                    .with_put(
                        "https://api.opensuse.org/source/home:fbui:test:descent3/_meta",
                        "<status code=\"ok\" />",
                    )
                    .with_post(
                        "https://api.opensuse.org/source/games/descent3?cmd=fork&scmsync=https%3A%2F%2Fsrc.opensuse.org%2Ffbui%2Fdescent3%23master&target_project=home%3Afbui%3Atest%3Adescent3",
                        &fork_status(target, "descent3", "games", "descent3"),
                    ),
                "games",
                "<repository name=\"dod\"><arch>x86_64</arch><download arch=\"x86_64\" url=\"https://example.com/repo\" repotype=\"rpmmd\"/></repository>",
            None),
            target,
            "descent3",
            &first_build_single_repo_body(target, "dod"),
        );
        let options = ForkOptions {
            target_project: Some(target.to_string()),
            ..ForkOptions::default()
        };
        let result = client(&gitea_http)
            .with_debug(debug)
            .branch(
                &obs_client(&obs_http),
                "games",
                "descent3",
                &options,
                &DryRun::new(false),
            )
            .unwrap()
            .unwrap();
        assert_eq!(result.target_project, target);
        assert_eq!(
            result.first_build,
            FirstBuild::Settled(first_build_single_repo_results(target, "dod"))
        );
        assert_eq!(
            obs_http.put_calls(),
            vec![(
                "https://api.opensuse.org/source/home:fbui:test:descent3/_meta".to_string(),
                "<project name=\"home:fbui:test:descent3\"><repository name=\"dod\"><arch>x86_64</arch><path project=\"games\" repository=\"dod\"/><download arch=\"x86_64\" url=\"https://example.com/repo\" repotype=\"rpmmd\"/></repository></project>".to_string(),
                true,
            )]
        );
        assert_eq!(
            lines.lock().unwrap().clone(),
            vec![
                "repaired path-less repository dod in test project home:fbui:test:descent3: added path games/dod".to_string(),
                "copied repository dod into test project home:fbui:test:descent3".to_string(),
            ]
        );
    }

    #[test]
    fn branch_copies_no_repositories_when_the_source_project_has_none() {
        // A source project with no repositories copies nothing and
        // does not fail: the branch still lands the fork.
        let fork_body = repo_json_branch(
            "fbui",
            "descent3",
            Some(("jengelh", "descent3")),
            "master",
            false,
        );
        let gitea_http = fork_fixture(
            FakeHttp::new().with_get(
                "https://src.opensuse.org/api/v1/user",
                r#"{"login": "fbui"}"#,
            ),
            "jengelh",
            "descent3",
            "https://src.opensuse.org/api/v1/repos/fbui/descent3",
            &fork_body,
        );
        let (debug, lines) = Debug::captured(true, false);
        let meta = package_meta(
            "games",
            "descent3",
            Some("https://src.opensuse.org/jengelh/descent3#master"),
            None,
        );
        let target = "home:fbui:test:descent3";
        let obs_http = branch_source_repos_fixture(
            FakeHttp::new()
                .with_get(
                    "https://api.opensuse.org/source/games/descent3/_meta",
                    &meta,
                )
                .with_get(
                    "https://api.opensuse.org/source/home:fbui:test:descent3/_meta",
                    &project_meta(target, None, None),
                )
                .with_post(
                    "https://api.opensuse.org/source/games/descent3?cmd=fork&scmsync=https%3A%2F%2Fsrc.opensuse.org%2Ffbui%2Fdescent3%23master&target_project=home%3Afbui%3Atest%3Adescent3",
                    &fork_status(target, "descent3", "games", "descent3"),
                ),
            "games",
            "",
        None);
        let options = ForkOptions {
            target_project: Some(target.to_string()),
            ..ForkOptions::default()
        };
        let result = client(&gitea_http)
            .with_debug(debug)
            .branch(
                &obs_client(&obs_http),
                "games",
                "descent3",
                &options,
                &DryRun::new(false),
            )
            .unwrap()
            .unwrap();
        assert_eq!(result.target_project, target);
        assert!(obs_http.put_calls().is_empty());
        assert!(lines.lock().unwrap().is_empty());
        assert_eq!(result.first_build, FirstBuild::NoRepositories);
        assert!(
            obs_http
                .get_calls()
                .iter()
                .all(|(url, _)| !url.contains("/build/")),
            "no build read was made: {:?}",
            obs_http.get_calls()
        );
    }

    #[test]
    fn branch_skips_repositories_already_in_the_test_project() {
        // A reused target project already carries one of the source
        // repositories: the copy skips it instead of failing on the
        // duplicate, and adds only the missing one — the end state
        // is the same, so a retried branch converges too.
        let fork_body = repo_json_branch(
            "fbui",
            "descent3",
            Some(("jengelh", "descent3")),
            "master",
            false,
        );
        let gitea_http = fork_fixture(
            FakeHttp::new().with_get(
                "https://src.opensuse.org/api/v1/user",
                r#"{"login": "fbui"}"#,
            ),
            "jengelh",
            "descent3",
            "https://src.opensuse.org/api/v1/repos/fbui/descent3",
            &fork_body,
        );
        let (debug, lines) = Debug::captured(true, false);
        let meta = package_meta(
            "games",
            "descent3",
            Some("https://src.opensuse.org/jengelh/descent3#master"),
            None,
        );
        let target = "home:fbui:test:descent3";
        let factory_repo = "<repository name=\"openSUSE_Factory\" rebuild=\"local\" block=\"all\"><arch>x86_64</arch><arch>aarch64</arch><path project=\"openSUSE:Factory\" repository=\"snapshot\"/></repository>";
        let target_meta = format!("<project name=\"{target}\">{factory_repo}</project>");
        let obs_http = branch_first_build_fixture(
            branch_source_repos_fixture(
                FakeHttp::new()
                    .with_get(
                        "https://api.opensuse.org/source/games/descent3/_meta",
                        &meta,
                    )
                    .with_get(
                        "https://api.opensuse.org/source/home:fbui:test:descent3/_meta",
                        &project_meta(target, None, None),
                    )
                    .with_get(
                        "https://api.opensuse.org/source/home:fbui:test:descent3/_meta",
                        &target_meta,
                    )
                    .with_put(
                        "https://api.opensuse.org/source/home:fbui:test:descent3/_meta",
                        "<status code=\"ok\" />",
                    )
                    .with_post(
                        "https://api.opensuse.org/source/games/descent3?cmd=fork&scmsync=https%3A%2F%2Fsrc.opensuse.org%2Ffbui%2Fdescent3%23master&target_project=home%3Afbui%3Atest%3Adescent3",
                        &fork_status(target, "descent3", "games", "descent3"),
                    ),
                "games",
                factory_codestream_repos(),
            None),
            target,
            "descent3",
            &first_build_settled_body(target),
        );
        let options = ForkOptions {
            target_project: Some(target.to_string()),
            ..ForkOptions::default()
        };
        let result = client(&gitea_http)
            .with_debug(debug)
            .branch(
                &obs_client(&obs_http),
                "games",
                "descent3",
                &options,
                &DryRun::new(false),
            )
            .unwrap()
            .unwrap();
        assert_eq!(result.target_project, target);
        assert_eq!(
            result.first_build,
            FirstBuild::Settled(first_build_settled_results(target))
        );
        assert_eq!(obs_http.put_calls().len(), 1);
        assert_eq!(
            obs_http.put_calls()[0].1,
            format!(
                "<project name=\"{target}\">{factory_repo}<repository name=\"openSUSE_Tumbleweed\" block=\"never\"><arch>x86_64</arch><path project=\"openSUSE:Tumbleweed\" repository=\"standard\"/></repository></project>"
            )
        );
        assert_eq!(
            lines.lock().unwrap().clone(),
            vec![
                "copied repository openSUSE_Tumbleweed into test project home:fbui:test:descent3"
                    .to_string()
            ]
        );
    }

    /// The first-build read the branch composite makes after the
    /// repository copy: the build-results matrix of the fork's test
    /// project, filtered to the forked package, answered with the
    /// given `<resultlist>` body.
    fn branch_first_build_fixture(
        http: FakeHttp,
        target_project: &str,
        package: &str,
        body: &str,
    ) -> FakeHttp {
        http.with_get(
            &format!("https://api.opensuse.org/build/{target_project}/_result?package={package}"),
            body,
        )
    }

    /// A settled first-build matrix for the forked package in the
    /// Factory repository of the test project, and the parsed value
    /// it reads as.
    fn first_build_settled_body_in_state(target_project: &str, state: &str) -> String {
        format!(
            "<resultlist state=\"{state}\"><result project=\"{target_project}\" repository=\"openSUSE_Factory\" arch=\"x86_64\" code=\"published\" state=\"published\"><status package=\"descent3\" code=\"succeeded\" /></result><result project=\"{target_project}\" repository=\"openSUSE_Tumbleweed\" arch=\"x86_64\" code=\"published\" state=\"published\"><status package=\"descent3\" code=\"succeeded\" /></result></resultlist>"
        )
    }

    fn first_build_settled_body(target_project: &str) -> String {
        first_build_settled_body_in_state(target_project, "abc")
    }

    fn first_build_factory_only_body(target_project: &str) -> String {
        format!(
            "<resultlist state=\"abc\"><result project=\"{target_project}\" repository=\"openSUSE_Factory\" arch=\"x86_64\" code=\"published\" state=\"published\"><status package=\"descent3\" code=\"succeeded\" /></result></resultlist>"
        )
    }

    /// A settled first-build matrix for the forked package in one
    /// repository of the test project, and the parsed value it
    /// reads as.
    fn first_build_single_repo_body(target_project: &str, repository: &str) -> String {
        format!(
            "<resultlist state=\"abc\"><result project=\"{target_project}\" repository=\"{repository}\" arch=\"x86_64\" code=\"published\" state=\"published\"><status package=\"descent3\" code=\"succeeded\" /></result></resultlist>"
        )
    }

    fn first_build_single_repo_results(target_project: &str, repository: &str) -> BuildResults {
        BuildResults {
            state: Some("abc".to_string()),
            results: vec![BuildResult {
                project: target_project.to_string(),
                repository: repository.to_string(),
                arch: "x86_64".to_string(),
                code: "published".to_string(),
                state: "published".to_string(),
                dirty: false,
                details: None,
                statuses: vec![PackageBuildStatus {
                    package: "descent3".to_string(),
                    code: "succeeded".to_string(),
                    details: None,
                }],
            }],
        }
    }

    fn first_build_settled_results_in_state(target_project: &str, state: &str) -> BuildResults {
        BuildResults {
            state: Some(state.to_string()),
            results: vec![
                BuildResult {
                    project: target_project.to_string(),
                    repository: "openSUSE_Factory".to_string(),
                    arch: "x86_64".to_string(),
                    code: "published".to_string(),
                    state: "published".to_string(),
                    dirty: false,
                    details: None,
                    statuses: vec![PackageBuildStatus {
                        package: "descent3".to_string(),
                        code: "succeeded".to_string(),
                        details: None,
                    }],
                },
                BuildResult {
                    project: target_project.to_string(),
                    repository: "openSUSE_Tumbleweed".to_string(),
                    arch: "x86_64".to_string(),
                    code: "published".to_string(),
                    state: "published".to_string(),
                    dirty: false,
                    details: None,
                    statuses: vec![PackageBuildStatus {
                        package: "descent3".to_string(),
                        code: "succeeded".to_string(),
                        details: None,
                    }],
                },
            ],
        }
    }

    fn first_build_settled_results(target_project: &str) -> BuildResults {
        first_build_settled_results_in_state(target_project, "abc")
    }

    /// The same matrix with the build still running: a `building`
    /// cell never settles, so the wait runs out the deadline.
    fn first_build_running_body(target_project: &str) -> String {
        format!(
            "<resultlist state=\"abc\"><result project=\"{target_project}\" repository=\"openSUSE_Factory\" arch=\"x86_64\" code=\"building\" state=\"building\"><status package=\"descent3\" code=\"building\" /></result></resultlist>"
        )
    }

    fn first_build_running_results(target_project: &str) -> BuildResults {
        BuildResults {
            state: Some("abc".to_string()),
            results: vec![BuildResult {
                project: target_project.to_string(),
                repository: "openSUSE_Factory".to_string(),
                arch: "x86_64".to_string(),
                code: "building".to_string(),
                state: "building".to_string(),
                dirty: false,
                details: None,
                statuses: vec![PackageBuildStatus {
                    package: "descent3".to_string(),
                    code: "building".to_string(),
                    details: None,
                }],
            }],
        }
    }

    #[test]
    fn branch_reports_the_first_build_once_it_settles() {
        // The composite waits for the first build after the
        // repository copy: the forked package's matrix, filtered to
        // the package, settles — and the result carries it.
        let fork_body = repo_json_branch(
            "fbui",
            "descent3",
            Some(("jengelh", "descent3")),
            "master",
            false,
        );
        let gitea_http = fork_fixture(
            FakeHttp::new().with_get(
                "https://src.opensuse.org/api/v1/user",
                r#"{"login": "fbui"}"#,
            ),
            "jengelh",
            "descent3",
            "https://src.opensuse.org/api/v1/repos/fbui/descent3",
            &fork_body,
        );
        let meta = package_meta(
            "games",
            "descent3",
            Some("https://src.opensuse.org/jengelh/descent3#master"),
            None,
        );
        let target = "home:fbui:test:descent3";
        let obs_http = branch_first_build_fixture(
            branch_source_repos_fixture(
                FakeHttp::new()
                    .with_get(
                        "https://api.opensuse.org/source/games/descent3/_meta",
                        &meta,
                    )
                    .with_get(
                        "https://api.opensuse.org/source/home:fbui:test:descent3/_meta",
                        &project_meta(target, None, None),
                    )
                    .with_get(
                        "https://api.opensuse.org/source/home:fbui:test:descent3/_meta",
                        &project_meta(target, None, None),
                    )
                    .with_put(
                        "https://api.opensuse.org/source/home:fbui:test:descent3/_meta",
                        "<status code=\"ok\" />",
                    )
                    .with_post(
                        "https://api.opensuse.org/source/games/descent3?cmd=fork&scmsync=https%3A%2F%2Fsrc.opensuse.org%2Ffbui%2Fdescent3%23master&target_project=home%3Afbui%3Atest%3Adescent3",
                        &fork_status(target, "descent3", "games", "descent3"),
                    ),
                "games",
                factory_codestream_repos(),
            None),
            target,
            "descent3",
            &first_build_settled_body(target),
        );
        let options = ForkOptions {
            target_project: Some(target.to_string()),
            ..ForkOptions::default()
        };
        let result = client(&gitea_http)
            .branch(
                &obs_client(&obs_http),
                "games",
                "descent3",
                &options,
                &DryRun::new(false),
            )
            .unwrap()
            .unwrap();
        assert_eq!(
            result.first_build,
            FirstBuild::Settled(first_build_settled_results(target))
        );
        // The wait read the matrix once, filtered to the forked
        // package in the fork's test project.
        assert_eq!(
            obs_http
                .get_calls()
                .iter()
                .filter(|(url, _)| url
                    == "https://api.opensuse.org/build/home:fbui:test:descent3/_result?package=descent3")
                .count(),
            1
        );
    }

    #[test]
    fn branch_re_branch_waits_past_the_previous_build() {
        // A second branch reuses a test project whose previous
        // build is still reported settled: the wait must not
        // report that matrix as the new branch's first build —
        // it settles only once the matrix state moves past the
        // baseline read taken before the wait.
        let fork_body = repo_json_branch(
            "fbui",
            "descent3",
            Some(("jengelh", "descent3")),
            "master",
            false,
        );
        let gitea_http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/user",
                r#"{"login": "fbui"}"#,
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/fbui/descent3",
                &fork_body,
            );
        let meta = package_meta(
            "games",
            "descent3",
            Some("https://src.opensuse.org/jengelh/descent3#master"),
            None,
        );
        let target = "home:fbui:test:descent3";
        let factory_repo = "<repository name=\"openSUSE_Factory\" rebuild=\"local\" block=\"all\"><arch>x86_64</arch><arch>aarch64</arch><path project=\"openSUSE:Factory\" repository=\"snapshot\"/></repository>";
        let tumbleweed_repo = "<repository name=\"openSUSE_Tumbleweed\" block=\"never\"><arch>x86_64</arch><path project=\"openSUSE:Tumbleweed\" repository=\"standard\"/></repository>";
        let target_meta =
            format!("<project name=\"{target}\">{factory_repo}{tumbleweed_repo}</project>");
        let old_settled = first_build_settled_body(target);
        let new_settled = first_build_settled_body_in_state(target, "def");
        let obs_http = branch_source_repos_fixture(
            FakeHttp::new()
                .with_get(
                    "https://api.opensuse.org/source/games/descent3/_meta",
                    &meta,
                )
                .with_get(
                    "https://api.opensuse.org/source/home:fbui:test:descent3/_meta",
                    &project_meta(target, None, None),
                )
                .with_get(
                    "https://api.opensuse.org/source/home:fbui:test:descent3/_meta",
                    &target_meta,
                )
                .with_get(
                    "https://api.opensuse.org/build/home:fbui:test:descent3/_result",
                    &old_settled,
                )
                .with_get_sequence(
                    "https://api.opensuse.org/build/home:fbui:test:descent3/_result?package=descent3",
                    &[&old_settled, &new_settled],
                )
                .with_post(
                    "https://api.opensuse.org/source/games/descent3?cmd=fork&scmsync=https%3A%2F%2Fsrc.opensuse.org%2Ffbui%2Fdescent3%23master&target_project=home%3Afbui%3Atest%3Adescent3",
                    &fork_status(target, "descent3", "games", "descent3"),
                ),
            "games",
            factory_codestream_repos(),
        None);
        let options = ForkOptions {
            target_project: Some(target.to_string()),
            ..ForkOptions::default()
        };
        let result = client(&gitea_http)
            .branch(
                &obs_client(&obs_http),
                "games",
                "descent3",
                &options,
                &DryRun::new(false),
            )
            .unwrap()
            .unwrap();
        assert_eq!(
            result.first_build,
            FirstBuild::Settled(first_build_settled_results_in_state(target, "def"))
        );
        // The wait read twice: the first read returned the
        // previous build's settled matrix and did not settle it.
        assert_eq!(
            obs_http
                .get_calls()
                .iter()
                .filter(|(url, _)| url
                    == "https://api.opensuse.org/build/home:fbui:test:descent3/_result?package=descent3")
                .count(),
            2
        );
    }

    #[test]
    fn branch_first_build_waits_for_every_copied_repository() {
        // The repositories are copied one at a time, so the first
        // build matrix may carry the package in one repository
        // before the other has scheduled its build: the wait
        // settles only once every copied repository reports the
        // package.
        let fork_body = repo_json_branch(
            "fbui",
            "descent3",
            Some(("jengelh", "descent3")),
            "master",
            false,
        );
        let gitea_http = fork_fixture(
            FakeHttp::new().with_get(
                "https://src.opensuse.org/api/v1/user",
                r#"{"login": "fbui"}"#,
            ),
            "jengelh",
            "descent3",
            "https://src.opensuse.org/api/v1/repos/fbui/descent3",
            &fork_body,
        );
        let meta = package_meta(
            "games",
            "descent3",
            Some("https://src.opensuse.org/jengelh/descent3#master"),
            None,
        );
        let target = "home:fbui:test:descent3";
        let factory_only = first_build_factory_only_body(target);
        let both = first_build_settled_body(target);
        let obs_http = branch_source_repos_fixture(
            FakeHttp::new()
                .with_get(
                    "https://api.opensuse.org/source/games/descent3/_meta",
                    &meta,
                )
                .with_get(
                    "https://api.opensuse.org/source/home:fbui:test:descent3/_meta",
                    &project_meta(target, None, None),
                )
                .with_get(
                    "https://api.opensuse.org/source/home:fbui:test:descent3/_meta",
                    &project_meta(target, None, None),
                )
                .with_get_sequence(
                    "https://api.opensuse.org/build/home:fbui:test:descent3/_result?package=descent3",
                    &[&factory_only, &both],
                )
                .with_put(
                    "https://api.opensuse.org/source/home:fbui:test:descent3/_meta",
                    "<status code=\"ok\" />",
                )
                .with_post(
                    "https://api.opensuse.org/source/games/descent3?cmd=fork&scmsync=https%3A%2F%2Fsrc.opensuse.org%2Ffbui%2Fdescent3%23master&target_project=home%3Afbui%3Atest%3Adescent3",
                    &fork_status(target, "descent3", "games", "descent3"),
                ),
            "games",
            factory_codestream_repos(),
        None);
        let options = ForkOptions {
            target_project: Some(target.to_string()),
            ..ForkOptions::default()
        };
        let result = client(&gitea_http)
            .branch(
                &obs_client(&obs_http),
                "games",
                "descent3",
                &options,
                &DryRun::new(false),
            )
            .unwrap()
            .unwrap();
        assert_eq!(
            result.first_build,
            FirstBuild::Settled(first_build_settled_results(target))
        );
        // The wait read twice: the first matrix carried the
        // package in Factory only and did not settle it.
        assert_eq!(
            obs_http
                .get_calls()
                .iter()
                .filter(|(url, _)| url
                    == "https://api.opensuse.org/build/home:fbui:test:descent3/_result?package=descent3")
                .count(),
            2
        );
    }

    #[test]
    fn branch_replaces_a_differing_repository_in_the_test_project() {
        // A reused target project already carries a repository
        // with the same name but a different definition: skipping
        // it would leave a copy that differs from the source, so the copy
        // replaces it — remove, then add the source definition —
        // and adds the missing repository.
        let fork_body = repo_json_branch(
            "fbui",
            "descent3",
            Some(("jengelh", "descent3")),
            "master",
            false,
        );
        let gitea_http = fork_fixture(
            FakeHttp::new().with_get(
                "https://src.opensuse.org/api/v1/user",
                r#"{"login": "fbui"}"#,
            ),
            "jengelh",
            "descent3",
            "https://src.opensuse.org/api/v1/repos/fbui/descent3",
            &fork_body,
        );
        let (debug, lines) = Debug::captured(true, false);
        let meta = package_meta(
            "games",
            "descent3",
            Some("https://src.opensuse.org/jengelh/descent3#master"),
            None,
        );
        let target = "home:fbui:test:descent3";
        let factory_repo = "<repository name=\"openSUSE_Factory\" rebuild=\"local\" block=\"all\"><arch>x86_64</arch><arch>aarch64</arch><path project=\"openSUSE:Factory\" repository=\"snapshot\"/></repository>";
        let tumbleweed_repo = "<repository name=\"openSUSE_Tumbleweed\" block=\"never\"><arch>x86_64</arch><path project=\"openSUSE:Tumbleweed\" repository=\"standard\"/></repository>";
        // The target's Factory repository is missing an arch, so
        // it differs from the source definition.
        let old_factory_repo = "<repository name=\"openSUSE_Factory\" rebuild=\"local\" block=\"all\"><arch>x86_64</arch><path project=\"openSUSE:Factory\" repository=\"snapshot\"/></repository>";
        let target_meta_old = format!("<project name=\"{target}\">{old_factory_repo}</project>");
        let target_meta_empty = format!("<project name=\"{target}\"></project>");
        let target_meta_new_factory =
            format!("<project name=\"{target}\">{factory_repo}</project>");
        let obs_http = branch_first_build_fixture(
            branch_source_repos_fixture(
                FakeHttp::new()
                    .with_get(
                        "https://api.opensuse.org/source/games/descent3/_meta",
                        &meta,
                    )
                    .with_get(
                        "https://api.opensuse.org/source/home:fbui:test:descent3/_meta",
                        &project_meta(target, None, None),
                    )
                    // The authenticated meta changes as the copy
                    // edits it: the old definition for the add, the
                    // compare and the remove, then the empty
                    // project for the re-add, then the new Factory
                    // definition for the Tumbleweed add. Each
                    // mutating leaf reads the meta twice — the edit
                    // read and the guard re-read — and the guard
                    // sees the same meta, so no retry fires.
                    .with_get_sequence(
                        "https://api.opensuse.org/source/home:fbui:test:descent3/_meta",
                        &[
                            &target_meta_old,
                            &target_meta_old,
                            &target_meta_old,
                            &target_meta_old,
                            &target_meta_old,
                            &target_meta_empty,
                            &target_meta_empty,
                        ],
                    )
                    .with_get(
                        "https://api.opensuse.org/source/home:fbui:test:descent3/_meta",
                        &target_meta_new_factory,
                    )
                    .with_put(
                        "https://api.opensuse.org/source/home:fbui:test:descent3/_meta",
                        "<status code=\"ok\" />",
                    )
                    .with_post(
                        "https://api.opensuse.org/source/games/descent3?cmd=fork&scmsync=https%3A%2F%2Fsrc.opensuse.org%2Ffbui%2Fdescent3%23master&target_project=home%3Afbui%3Atest%3Adescent3",
                        &fork_status(target, "descent3", "games", "descent3"),
                    ),
                "games",
                factory_codestream_repos(),
            None),
            target,
            "descent3",
            &first_build_settled_body(target),
        );
        let options = ForkOptions {
            target_project: Some(target.to_string()),
            ..ForkOptions::default()
        };
        let result = client(&gitea_http)
            .with_debug(debug)
            .branch(
                &obs_client(&obs_http),
                "games",
                "descent3",
                &options,
                &DryRun::new(false),
            )
            .unwrap()
            .unwrap();
        assert_eq!(result.target_project, target);
        assert_eq!(
            result.first_build,
            FirstBuild::Settled(first_build_settled_results(target))
        );
        // Three meta writes: remove the differing Factory
        // repository, add the source definition, add Tumbleweed.
        assert_eq!(obs_http.put_calls().len(), 3);
        assert_eq!(
            obs_http.put_calls()[2].1,
            format!("<project name=\"{target}\">{factory_repo}{tumbleweed_repo}</project>")
        );
        assert_eq!(
            lines.lock().unwrap().clone(),
            vec![
                "replaced differing repository openSUSE_Factory in test project home:fbui:test:descent3"
                    .to_string(),
                "copied repository openSUSE_Tumbleweed into test project home:fbui:test:descent3"
                    .to_string(),
            ]
        );
    }

    #[test]
    fn branch_resolves_a_path_to_a_replaced_repository_before_any_target_mutation() {
        // A later repository whose rebuild source points at a
        // repository the copy replaces must resolve against the
        // target as it stands before the copy: the replacement
        // briefly removes its repository, and a resolution
        // landing in that window would see it gone and prune a
        // live path. The copy decides every repository's end
        // state before mutating the target, so the path resolves
        // while the repository is still there. The stubbed
        // target reads model the window: the fifth read returns
        // the mid-replacement state, with the Factory repository
        // gone — an interleaved copy resolves Tumbleweed's path
        // against that read and drops it.
        let fork_body = repo_json_branch(
            "fbui",
            "descent3",
            Some(("jengelh", "descent3")),
            "master",
            false,
        );
        let gitea_http = fork_fixture(
            FakeHttp::new().with_get(
                "https://src.opensuse.org/api/v1/user",
                r#"{"login": "fbui"}"#,
            ),
            "jengelh",
            "descent3",
            "https://src.opensuse.org/api/v1/repos/fbui/descent3",
            &fork_body,
        );
        let (debug, lines) = Debug::captured(true, false);
        let meta = package_meta(
            "games",
            "descent3",
            Some("https://src.opensuse.org/jengelh/descent3#master"),
            None,
        );
        let target = "home:fbui:test:descent3";
        let factory_repo = "<repository name=\"openSUSE_Factory\" rebuild=\"local\" block=\"all\"><arch>x86_64</arch><arch>aarch64</arch><path project=\"openSUSE:Factory\" repository=\"snapshot\"/></repository>";
        let tumbleweed_repo = "<repository name=\"openSUSE_Tumbleweed\" block=\"never\"><arch>x86_64</arch><path project=\"home:fbui:test:descent3\" repository=\"openSUSE_Factory\"/></repository>";
        // The target's Factory repository is missing an arch, so
        // it differs from the source definition and is replaced.
        let old_factory_repo = "<repository name=\"openSUSE_Factory\" rebuild=\"local\" block=\"all\"><arch>x86_64</arch><path project=\"openSUSE:Factory\" repository=\"snapshot\"/></repository>";
        let target_meta_old = format!("<project name=\"{target}\">{old_factory_repo}</project>");
        let target_meta_empty = format!("<project name=\"{target}\"></project>");
        let target_meta_new_factory =
            format!("<project name=\"{target}\">{factory_repo}</project>");
        let source_repos = format!("{factory_repo}{tumbleweed_repo}");
        let obs_http = branch_first_build_fixture(
            branch_source_repos_fixture(
                FakeHttp::new()
                    .with_get(
                        "https://api.opensuse.org/source/games/descent3/_meta",
                        &meta,
                    )
                    .with_get(
                        "https://api.opensuse.org/source/home:fbui:test:descent3/_meta",
                        &project_meta(target, None, None),
                    )
                    // The authenticated meta changes as the copy
                    // reads it: the first read resolves
                    // Tumbleweed's path while Factory is still
                    // there, the next three serve the replace
                    // (add, compare, remove), the remove's guard
                    // re-read sees the same old definition, the
                    // sixth is the mid-replacement state for the
                    // re-add, the re-add's guard re-read sees the
                    // same empty project, and later reads fall back
                    // to the new Factory definition for the
                    // Tumbleweed add.
                    .with_get_sequence(
                        "https://api.opensuse.org/source/home:fbui:test:descent3/_meta",
                        &[
                            &target_meta_old,
                            &target_meta_old,
                            &target_meta_old,
                            &target_meta_old,
                            &target_meta_old,
                            &target_meta_old,
                            &target_meta_empty,
                            &target_meta_empty,
                        ],
                    )
                    .with_get(
                        "https://api.opensuse.org/source/home:fbui:test:descent3/_meta",
                        &target_meta_new_factory,
                    )
                    .with_put(
                        "https://api.opensuse.org/source/home:fbui:test:descent3/_meta",
                        "<status code=\"ok\" />",
                    )
                    .with_post(
                        "https://api.opensuse.org/source/games/descent3?cmd=fork&scmsync=https%3A%2F%2Fsrc.opensuse.org%2Ffbui%2Fdescent3%23master&target_project=home%3Afbui%3Atest%3Adescent3",
                        &fork_status(target, "descent3", "games", "descent3"),
                    ),
                "games",
                &source_repos,
            None),
            target,
            "descent3",
            &first_build_settled_body(target),
        );
        let options = ForkOptions {
            target_project: Some(target.to_string()),
            ..ForkOptions::default()
        };
        let result = client(&gitea_http)
            .with_debug(debug)
            .branch(
                &obs_client(&obs_http),
                "games",
                "descent3",
                &options,
                &DryRun::new(false),
            )
            .unwrap()
            .unwrap();
        assert_eq!(result.target_project, target);
        assert_eq!(
            result.first_build,
            FirstBuild::Settled(first_build_settled_results(target))
        );
        // Four mutations after the fork POST: remove the
        // differing Factory repository, add the source
        // definition, add Tumbleweed — whose path still points
        // at the replaced Factory repository.
        assert_eq!(
            obs_http.mutation_calls(),
            vec![
                (
                    "POST".to_string(),
                    "https://api.opensuse.org/source/games/descent3?cmd=fork&scmsync=https%3A%2F%2Fsrc.opensuse.org%2Ffbui%2Fdescent3%23master&target_project=home%3Afbui%3Atest%3Adescent3".to_string(),
                ),
                (
                    "PUT".to_string(),
                    "https://api.opensuse.org/source/home:fbui:test:descent3/_meta".to_string(),
                ),
                (
                    "PUT".to_string(),
                    "https://api.opensuse.org/source/home:fbui:test:descent3/_meta".to_string(),
                ),
                (
                    "PUT".to_string(),
                    "https://api.opensuse.org/source/home:fbui:test:descent3/_meta".to_string(),
                ),
            ]
        );
        assert_eq!(obs_http.put_calls().len(), 3);
        assert_eq!(
            obs_http.put_calls()[2].1,
            format!("<project name=\"{target}\">{factory_repo}{tumbleweed_repo}</project>")
        );
        assert_eq!(
            lines.lock().unwrap().clone(),
            vec![
                "replaced differing repository openSUSE_Factory in test project home:fbui:test:descent3"
                    .to_string(),
                "copied repository openSUSE_Tumbleweed into test project home:fbui:test:descent3"
                    .to_string(),
            ]
        );
    }

    #[test]
    fn branch_reports_an_unreadable_first_build_when_the_build_read_fails() {
        // The fork and the repository copy landed, then the build
        // read failed: the branch still stands, and the result
        // carries the unreadable build state instead of failing
        // the branch on a read that happened after the mutation.
        let fork_body = repo_json_branch(
            "fbui",
            "descent3",
            Some(("jengelh", "descent3")),
            "master",
            false,
        );
        let gitea_http = fork_fixture(
            FakeHttp::new().with_get(
                "https://src.opensuse.org/api/v1/user",
                r#"{"login": "fbui"}"#,
            ),
            "jengelh",
            "descent3",
            "https://src.opensuse.org/api/v1/repos/fbui/descent3",
            &fork_body,
        );
        let meta = package_meta(
            "games",
            "descent3",
            Some("https://src.opensuse.org/jengelh/descent3#master"),
            None,
        );
        let target = "home:fbui:test:descent3";
        let obs_http = branch_source_repos_fixture(
            FakeHttp::new()
                .with_get(
                    "https://api.opensuse.org/source/games/descent3/_meta",
                    &meta,
                )
                .with_get(
                    "https://api.opensuse.org/source/home:fbui:test:descent3/_meta",
                    &project_meta(target, None, None),
                )
                .with_get(
                    "https://api.opensuse.org/source/home:fbui:test:descent3/_meta",
                    &project_meta(target, None, None),
                )
                .with_get_error(
                    "https://api.opensuse.org/build/home:fbui:test:descent3/_result?package=descent3",
                    ErrorKind::ServerError,
                )
                .with_put(
                    "https://api.opensuse.org/source/home:fbui:test:descent3/_meta",
                    "<status code=\"ok\" />",
                )
                .with_post(
                    "https://api.opensuse.org/source/games/descent3?cmd=fork&scmsync=https%3A%2F%2Fsrc.opensuse.org%2Ffbui%2Fdescent3%23master&target_project=home%3Afbui%3Atest%3Adescent3",
                    &fork_status(target, "descent3", "games", "descent3"),
                ),
            "games",
            factory_codestream_repos(),
        None);
        let options = ForkOptions {
            target_project: Some(target.to_string()),
            ..ForkOptions::default()
        };
        let result = client(&gitea_http)
            .branch(
                &obs_client(&obs_http),
                "games",
                "descent3",
                &options,
                &DryRun::new(false),
            )
            .unwrap()
            .unwrap();
        assert_eq!(result.target_project, target);
        let FirstBuild::Unreadable(message) = result.first_build else {
            panic!(
                "expected an unreadable first build, got {:?}",
                result.first_build
            );
        };
        assert!(
            !message.is_empty(),
            "the unreadable state names the read error"
        );
    }

    #[test]
    fn branch_reports_the_first_build_still_running_when_the_deadline_passes() {
        // The build never settles within the deadline: the branch
        // stands, and the result carries the latest matrix as still
        // running instead of failing on the timeout.
        let fork_body = repo_json_branch(
            "fbui",
            "descent3",
            Some(("jengelh", "descent3")),
            "master",
            false,
        );
        let gitea_http = fork_fixture(
            FakeHttp::new().with_get(
                "https://src.opensuse.org/api/v1/user",
                r#"{"login": "fbui"}"#,
            ),
            "jengelh",
            "descent3",
            "https://src.opensuse.org/api/v1/repos/fbui/descent3",
            &fork_body,
        );
        let meta = package_meta(
            "games",
            "descent3",
            Some("https://src.opensuse.org/jengelh/descent3#master"),
            None,
        );
        let target = "home:fbui:test:descent3";
        let obs_http = branch_first_build_fixture(
            branch_source_repos_fixture(
                FakeHttp::new()
                    .with_get(
                        "https://api.opensuse.org/source/games/descent3/_meta",
                        &meta,
                    )
                    .with_get(
                        "https://api.opensuse.org/source/home:fbui:test:descent3/_meta",
                        &project_meta(target, None, None),
                    )
                    .with_get(
                        "https://api.opensuse.org/source/home:fbui:test:descent3/_meta",
                        &project_meta(target, None, None),
                    )
                    .with_put(
                        "https://api.opensuse.org/source/home:fbui:test:descent3/_meta",
                        "<status code=\"ok\" />",
                    )
                    .with_post(
                        "https://api.opensuse.org/source/games/descent3?cmd=fork&scmsync=https%3A%2F%2Fsrc.opensuse.org%2Ffbui%2Fdescent3%23master&target_project=home%3Afbui%3Atest%3Adescent3",
                        &fork_status(target, "descent3", "games", "descent3"),
                    ),
                "games",
                factory_codestream_repos(),
            None),
            target,
            "descent3",
            &first_build_running_body(target),
        );
        let options = ForkOptions {
            target_project: Some(target.to_string()),
            first_build_deadline_secs: Some(1),
            ..ForkOptions::default()
        };
        let result = client(&gitea_http)
            .branch(
                &obs_client(&obs_http),
                "games",
                "descent3",
                &options,
                &DryRun::new(false),
            )
            .unwrap()
            .unwrap();
        assert_eq!(
            result.first_build,
            FirstBuild::StillRunning(first_build_running_results(target))
        );
    }

    #[test]
    fn branch_skips_the_first_build_wait_when_the_deadline_is_zero() {
        // A zero deadline skips the wait entirely: the branch lands
        // without reading the build matrix at all.
        let fork_body = repo_json_branch(
            "fbui",
            "descent3",
            Some(("jengelh", "descent3")),
            "master",
            false,
        );
        let gitea_http = fork_fixture(
            FakeHttp::new().with_get(
                "https://src.opensuse.org/api/v1/user",
                r#"{"login": "fbui"}"#,
            ),
            "jengelh",
            "descent3",
            "https://src.opensuse.org/api/v1/repos/fbui/descent3",
            &fork_body,
        );
        let meta = package_meta(
            "games",
            "descent3",
            Some("https://src.opensuse.org/jengelh/descent3#master"),
            None,
        );
        let target = "home:fbui:test:descent3";
        let obs_http = branch_source_repos_fixture(
            FakeHttp::new()
                .with_get(
                    "https://api.opensuse.org/source/games/descent3/_meta",
                    &meta,
                )
                .with_get(
                    "https://api.opensuse.org/source/home:fbui:test:descent3/_meta",
                    &project_meta(target, None, None),
                )
                .with_get(
                    "https://api.opensuse.org/source/home:fbui:test:descent3/_meta",
                    &project_meta(target, None, None),
                )
                .with_put(
                    "https://api.opensuse.org/source/home:fbui:test:descent3/_meta",
                    "<status code=\"ok\" />",
                )
                .with_post(
                    "https://api.opensuse.org/source/games/descent3?cmd=fork&scmsync=https%3A%2F%2Fsrc.opensuse.org%2Ffbui%2Fdescent3%23master&target_project=home%3Afbui%3Atest%3Adescent3",
                    &fork_status(target, "descent3", "games", "descent3"),
                ),
            "games",
            factory_codestream_repos(),
        None);
        let options = ForkOptions {
            target_project: Some(target.to_string()),
            first_build_deadline_secs: Some(0),
            ..ForkOptions::default()
        };
        let result = client(&gitea_http)
            .branch(
                &obs_client(&obs_http),
                "games",
                "descent3",
                &options,
                &DryRun::new(false),
            )
            .unwrap()
            .unwrap();
        assert_eq!(result.first_build, FirstBuild::NotWaited);
        assert!(
            obs_http
                .get_calls()
                .iter()
                .all(|(url, _)| !url.contains("/build/")),
            "no build read was made: {:?}",
            obs_http.get_calls()
        );
    }

    #[test]
    fn branch_re_branch_reuses_the_existing_target_project_and_reports_the_first_build() {
        // A second branch of the same source reuses everything the
        // first branch created — the fork, the target project, the
        // copied repositories — instead of creating a second test
        // project, and still reports the first build.
        let fork_body = repo_json_branch(
            "fbui",
            "descent3",
            Some(("jengelh", "descent3")),
            "master",
            false,
        );
        let gitea_http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/user",
                r#"{"login": "fbui"}"#,
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/fbui/descent3",
                &fork_body,
            );
        let (debug, lines) = Debug::captured(true, false);
        let meta = package_meta(
            "games",
            "descent3",
            Some("https://src.opensuse.org/jengelh/descent3#master"),
            None,
        );
        let target = "home:fbui:test:descent3";
        let factory_repo = "<repository name=\"openSUSE_Factory\" rebuild=\"local\" block=\"all\"><arch>x86_64</arch><arch>aarch64</arch><path project=\"openSUSE:Factory\" repository=\"snapshot\"/></repository>";
        let tumbleweed_repo = "<repository name=\"openSUSE_Tumbleweed\" block=\"never\"><arch>x86_64</arch><path project=\"openSUSE:Tumbleweed\" repository=\"standard\"/></repository>";
        let target_meta =
            format!("<project name=\"{target}\">{factory_repo}{tumbleweed_repo}</project>");
        let obs_http = branch_first_build_fixture(
            branch_source_repos_fixture(
                FakeHttp::new()
                    .with_get(
                        "https://api.opensuse.org/source/games/descent3/_meta",
                        &meta,
                    )
                    .with_get(
                        "https://api.opensuse.org/source/home:fbui:test:descent3/_meta",
                        &project_meta(target, None, None),
                    )
                    .with_get(
                        "https://api.opensuse.org/source/home:fbui:test:descent3/_meta",
                        &target_meta,
                    )
                    .with_post(
                        "https://api.opensuse.org/source/games/descent3?cmd=fork&scmsync=https%3A%2F%2Fsrc.opensuse.org%2Ffbui%2Fdescent3%23master&target_project=home%3Afbui%3Atest%3Adescent3",
                        &fork_status(target, "descent3", "games", "descent3"),
                    ),
                "games",
                factory_codestream_repos(),
            None),
            target,
            "descent3",
            &first_build_settled_body(target),
        );
        let options = ForkOptions {
            target_project: Some(target.to_string()),
            ..ForkOptions::default()
        };
        let result = client(&gitea_http)
            .with_debug(debug)
            .branch(
                &obs_client(&obs_http),
                "games",
                "descent3",
                &options,
                &DryRun::new(false),
            )
            .unwrap()
            .unwrap();
        assert_eq!(result.target_project, target);
        // Nothing created: no target-project PUT, no repository PUT
        // — the fork, the project, and both repositories were
        // reused, and the fork POST is the only mutation.
        assert!(obs_http.put_calls().is_empty());
        assert_eq!(
            obs_http.mutation_calls(),
            vec![(
                "POST".to_string(),
                "https://api.opensuse.org/source/games/descent3?cmd=fork&scmsync=https%3A%2F%2Fsrc.opensuse.org%2Ffbui%2Fdescent3%23master&target_project=home%3Afbui%3Atest%3Adescent3".to_string(),
            )]
        );
        assert_eq!(
            result.first_build,
            FirstBuild::Settled(first_build_settled_results(target))
        );
        assert_eq!(
            lines.lock().unwrap().clone(),
            vec!["decision: reusing existing fork fbui/descent3 for jengelh/descent3".to_string()]
        );
    }

    #[test]
    fn branch_fails_loudly_when_copying_the_repositories_fails() {
        // The fork landed, then the repository copy failed: the
        // branch fails loudly instead of reporting a branch that
        // builds nothing — and nothing is deleted, the forked
        // package is in the test project, so a retried branch
        // converges on the missing repositories.
        let fork_body = repo_json_branch(
            "fbui",
            "descent3",
            Some(("jengelh", "descent3")),
            "master",
            false,
        );
        let gitea_http = fork_fixture(
            FakeHttp::new().with_get(
                "https://src.opensuse.org/api/v1/user",
                r#"{"login": "fbui"}"#,
            ),
            "jengelh",
            "descent3",
            "https://src.opensuse.org/api/v1/repos/fbui/descent3",
            &fork_body,
        );
        let meta = package_meta(
            "games",
            "descent3",
            Some("https://src.opensuse.org/jengelh/descent3#master"),
            None,
        );
        let target = "home:fbui:test:descent3";
        let factory_repo = "<repository name=\"openSUSE_Factory\" rebuild=\"local\" block=\"all\"><arch>x86_64</arch><arch>aarch64</arch><path project=\"openSUSE:Factory\" repository=\"snapshot\"/></repository>";
        let obs_http = branch_source_repos_fixture(
            FakeHttp::new()
                .with_get(
                    "https://api.opensuse.org/source/games/descent3/_meta",
                    &meta,
                )
                .with_get(
                    "https://api.opensuse.org/source/home:fbui:test:descent3/_meta",
                    &project_meta(target, None, None),
                )
                .with_get(
                    "https://api.opensuse.org/source/home:fbui:test:descent3/_meta",
                    &project_meta(target, None, None),
                )
                .with_put_error_sequence(
                    "https://api.opensuse.org/source/home:fbui:test:descent3/_meta",
                    &[ErrorKind::ServerError],
                )
                .with_post(
                    "https://api.opensuse.org/source/games/descent3?cmd=fork&scmsync=https%3A%2F%2Fsrc.opensuse.org%2Ffbui%2Fdescent3%23master&target_project=home%3Afbui%3Atest%3Adescent3",
                    &fork_status(target, "descent3", "games", "descent3"),
                ),
            "games",
            factory_repo,
        None);
        let options = ForkOptions {
            target_project: Some(target.to_string()),
            ..ForkOptions::default()
        };
        let err = client(&gitea_http)
            .branch(
                &obs_client(&obs_http),
                "games",
                "descent3",
                &options,
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(obs_http.delete_calls().is_empty());
    }

    #[test]
    fn branch_reuses_an_existing_target_project() {
        // The explicit target already exists: the branch reads it,
        // creates nothing, and forks straight into it — no creation
        // PUT, no debug line.
        let fork_body = repo_json_branch(
            "fbui",
            "descent3",
            Some(("jengelh", "descent3")),
            "master",
            false,
        );
        let gitea_http = fork_fixture(
            FakeHttp::new().with_get(
                "https://src.opensuse.org/api/v1/user",
                r#"{"login": "fbui"}"#,
            ),
            "jengelh",
            "descent3",
            "https://src.opensuse.org/api/v1/repos/fbui/descent3",
            &fork_body,
        );
        let (debug, lines) = Debug::captured(true, false);
        let meta = package_meta(
            "games",
            "descent3",
            Some("https://src.opensuse.org/jengelh/descent3#master"),
            None,
        );
        let obs_http = branch_source_repos_fixture(FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/games/descent3/_meta",
                &meta,
            )
            .with_get(
                "https://api.opensuse.org/source/home:fbui:test:descent3/_meta",
                &project_meta("home:fbui:test:descent3", None, None),
            )
            .with_post(
                "https://api.opensuse.org/source/games/descent3?cmd=fork&scmsync=https%3A%2F%2Fsrc.opensuse.org%2Ffbui%2Fdescent3%23master&target_project=home%3Afbui%3Atest%3Adescent3",
                &fork_status("home:fbui:test:descent3", "descent3", "games", "descent3"),
            ), "games", "", None);
        let options = ForkOptions {
            target_project: Some("home:fbui:test:descent3".to_string()),
            ..ForkOptions::default()
        };
        let result = client(&gitea_http)
            .with_debug(debug)
            .branch(
                &obs_client(&obs_http),
                "games",
                "descent3",
                &options,
                &DryRun::new(false),
            )
            .unwrap()
            .unwrap();
        assert_eq!(result.target_project, "home:fbui:test:descent3");
        assert!(obs_http.put_calls().is_empty());
        assert!(lines.lock().unwrap().is_empty());
    }

    #[test]
    fn branch_generates_the_missing_default_target_project() {
        // No explicit target: the default `home:<user>:branches:…`
        // project is generated the same way, named from the OBS
        // Basic username. The Gitea user matches it here, so the
        // generated project is the one the server answers.
        let fork_body = repo_json_branch(
            "scarabeus_iv",
            "descent3",
            Some(("jengelh", "descent3")),
            "master",
            false,
        );
        let gitea_http = fork_fixture(
            FakeHttp::new().with_get(
                "https://src.opensuse.org/api/v1/user",
                r#"{"login": "scarabeus_iv"}"#,
            ),
            "jengelh",
            "descent3",
            "https://src.opensuse.org/api/v1/repos/scarabeus_iv/descent3",
            &fork_body,
        );
        let (debug, lines) = Debug::captured(true, false);
        let meta = package_meta(
            "games",
            "descent3",
            Some("https://src.opensuse.org/jengelh/descent3#master"),
            None,
        );
        let obs_http = branch_source_repos_fixture(FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/games/descent3/_meta",
                &meta,
            )
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv:branches:games/_meta",
                &project_meta("home:scarabeus_iv:branches:games", None, None),
            )
            .with_get_error_sequence(
                "https://api.opensuse.org/source/home:scarabeus_iv:branches:games/_meta",
                &[ErrorKind::NotFound],
            )
            .with_put(
                "https://api.opensuse.org/source/home:scarabeus_iv:branches:games/_meta",
                "<status code=\"ok\" />",
            )
            .with_post(
                "https://api.opensuse.org/source/games/descent3?cmd=fork&scmsync=https%3A%2F%2Fsrc.opensuse.org%2Fscarabeus_iv%2Fdescent3%23master",
                &fork_status(
                    "home:scarabeus_iv:branches:games",
                    "descent3",
                    "games",
                    "descent3",
                ),
            ), "games", "", None);
        let result = client(&gitea_http)
            .with_debug(debug)
            .branch(
                &obs_client(&obs_http),
                "games",
                "descent3",
                &ForkOptions::default(),
                &DryRun::new(false),
            )
            .unwrap()
            .unwrap();
        assert_eq!(result.target_project, "home:scarabeus_iv:branches:games");
        assert_eq!(
            obs_http.put_calls(),
            vec![(
                "https://api.opensuse.org/source/home:scarabeus_iv:branches:games/_meta"
                    .to_string(),
                "<project name=\"home:scarabeus_iv:branches:games\"><title>Branch project for package descent3</title><description>Test project for the master branch of games/descent3\ngeectl-branch: fork=scarabeus_iv/descent3#master source=games/descent3 target=home:scarabeus_iv:branches:games/descent3</description></project>".to_string(),
                true,
            )]
        );
        assert_eq!(
            lines.lock().unwrap().clone(),
            vec!["created test project home:scarabeus_iv:branches:games".to_string()]
        );
    }

    #[test]
    fn branch_without_an_obs_username_leaves_the_default_target_to_the_server() {
        // A Bearer <redacted> carries no username, so the server default
        // cannot be named client-side: no existence read runs, nothing
        // is created, and the fork goes out without a target — the
        // server's branch path generates the project.
        let fork_body = repo_json_branch(
            "fbui",
            "descent3",
            Some(("jengelh", "descent3")),
            "master",
            false,
        );
        let gitea_http = fork_fixture(
            FakeHttp::new().with_get(
                "https://src.opensuse.org/api/v1/user",
                r#"{"login": "fbui"}"#,
            ),
            "jengelh",
            "descent3",
            "https://src.opensuse.org/api/v1/repos/fbui/descent3",
            &fork_body,
        );
        let meta = package_meta(
            "games",
            "descent3",
            Some("https://src.opensuse.org/jengelh/descent3#master"),
            None,
        );
        let obs_http = branch_source_repos_fixture(
            obs_fork_fixture(
                FakeHttp::new(),
                "https://api.opensuse.org/source/games/descent3/_meta",
                &meta,
                "https://api.opensuse.org/source/games/descent3?cmd=fork&scmsync=https%3A%2F%2Fsrc.opensuse.org%2Ffbui%2Fdescent3%23master",
                &fork_status("home:fbui:branches:games", "descent3", "games", "descent3"),
            ),
            "games",
            "",
            None,
        );
        let obs = ObsClient::with_credentials(
            &obs_http,
            Credentials::Bearer {
                token: "test-token".into(),
            },
        )
        .unwrap();
        let result = client(&gitea_http)
            .branch(
                &obs,
                "games",
                "descent3",
                &ForkOptions::default(),
                &DryRun::new(false),
            )
            .unwrap()
            .unwrap();
        assert_eq!(result.target_project, "home:fbui:branches:games");
        // The OBS reads are the package meta and, after the fork,
        // the source project's repository list: no existence read
        // for a target the client cannot name.
        assert_eq!(
            obs_http
                .get_calls()
                .iter()
                .map(|(url, _)| url.as_str())
                .collect::<Vec<_>>(),
            vec![
                "https://api.opensuse.org/source/games/descent3/_meta",
                "https://api.opensuse.org/source/games/_meta",
            ]
        );
        assert!(obs_http.put_calls().is_empty());
    }

    #[test]
    fn branch_fails_loudly_when_the_target_project_read_fails() {
        // A target read that fails for a reason other than "not
        // found" is an error, never a creation and never a fork:
        // the branch refuses instead of guessing the project is
        // missing.
        let fork_body = repo_json_branch(
            "fbui",
            "descent3",
            Some(("jengelh", "descent3")),
            "master",
            false,
        );
        let gitea_http = fork_fixture(
            FakeHttp::new().with_get(
                "https://src.opensuse.org/api/v1/user",
                r#"{"login": "fbui"}"#,
            ),
            "jengelh",
            "descent3",
            "https://src.opensuse.org/api/v1/repos/fbui/descent3",
            &fork_body,
        );
        let meta = package_meta(
            "games",
            "descent3",
            Some("https://src.opensuse.org/jengelh/descent3#master"),
            None,
        );
        let obs_http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/games/descent3/_meta",
                &meta,
            )
            .with_get_error(
                "https://api.opensuse.org/source/home:fbui:test:descent3/_meta",
                ErrorKind::NetworkError,
            );
        let options = ForkOptions {
            target_project: Some("home:fbui:test:descent3".to_string()),
            ..ForkOptions::default()
        };
        let err = client(&gitea_http)
            .branch(
                &obs_client(&obs_http),
                "games",
                "descent3",
                &options,
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NetworkError);
        assert!(obs_http.put_calls().is_empty());
        assert!(obs_http.post_calls().is_empty());
    }

    #[test]
    fn branch_fails_loudly_when_creating_the_target_project_fails() {
        // Both reads 404, so the branch creates the target — and
        // the creation fails: the error propagates, never a fork
        // into a project that was not created.
        let fork_body = repo_json_branch(
            "fbui",
            "descent3",
            Some(("jengelh", "descent3")),
            "master",
            false,
        );
        let gitea_http = fork_fixture(
            FakeHttp::new().with_get(
                "https://src.opensuse.org/api/v1/user",
                r#"{"login": "fbui"}"#,
            ),
            "jengelh",
            "descent3",
            "https://src.opensuse.org/api/v1/repos/fbui/descent3",
            &fork_body,
        );
        let meta = package_meta(
            "games",
            "descent3",
            Some("https://src.opensuse.org/jengelh/descent3#master"),
            None,
        );
        let obs_http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/games/descent3/_meta",
                &meta,
            )
            .with_get_error(
                "https://api.opensuse.org/source/home:fbui:test:descent3/_meta",
                ErrorKind::NotFound,
            )
            .with_get_error(
                "https://api.opensuse.org/source/home:fbui:test:descent3/_meta",
                ErrorKind::NotFound,
            )
            .with_put_error_sequence(
                "https://api.opensuse.org/source/home:fbui:test:descent3/_meta",
                &[ErrorKind::ServerError],
            );
        let options = ForkOptions {
            target_project: Some("home:fbui:test:descent3".to_string()),
            ..ForkOptions::default()
        };
        let err = client(&gitea_http)
            .branch(
                &obs_client(&obs_http),
                "games",
                "descent3",
                &options,
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(obs_http.post_calls().is_empty());
    }

    #[test]
    fn branch_generates_a_missing_target_project_for_a_project_fork() {
        // The project fork (`"_project"`) generates its test project
        // the same way — titled as a branch project for the project,
        // described as the test project for the git branch the
        // project is wired to.
        let fork_body = repo_json_branch(
            "fbui",
            "_ObsPrj",
            Some(("xmpp", "_ObsPrj")),
            "master",
            false,
        );
        let gitea_http = fork_fixture(
            FakeHttp::new().with_get(
                "https://src.opensuse.org/api/v1/user",
                r#"{"login": "fbui"}"#,
            ),
            "xmpp",
            "_ObsPrj",
            "https://src.opensuse.org/api/v1/repos/fbui/_ObsPrj",
            &fork_body,
        );
        let (debug, lines) = Debug::captured(true, false);
        let meta = project_meta(
            "network:messaging:xmpp",
            Some("https://src.opensuse.org/xmpp/_ObsPrj.git#master"),
            None,
        );
        let fork_response = "<status code=\"ok\"><summary>Ok</summary><data name=\"targetproject\">home:fbui:test:xmpp</data><data name=\"sourceproject\">network:messaging:xmpp</data></status>";
        let obs_http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/network:messaging:xmpp/_meta",
                &meta,
            )
            .with_get(
                "https://api.opensuse.org/source/home:fbui:test:xmpp/_meta",
                &project_meta("home:fbui:test:xmpp", None, None),
            )
            .with_get_error_sequence(
                "https://api.opensuse.org/source/home:fbui:test:xmpp/_meta",
                &[ErrorKind::NotFound],
            )
            .with_put(
                "https://api.opensuse.org/source/home:fbui:test:xmpp/_meta",
                "<status code=\"ok\" />",
            )
            .with_post(
                "https://api.opensuse.org/source/network:messaging:xmpp/_project?cmd=fork&scmsync=https%3A%2F%2Fsrc.opensuse.org%2Ffbui%2F_ObsPrj%23master&target_project=home%3Afbui%3Atest%3Axmpp",
                fork_response,
            );
        let options = ForkOptions {
            target_project: Some("home:fbui:test:xmpp".to_string()),
            ..ForkOptions::default()
        };
        let result = client(&gitea_http)
            .with_debug(debug)
            .branch(
                &obs_client(&obs_http),
                "network:messaging:xmpp",
                "_project",
                &options,
                &DryRun::new(false),
            )
            .unwrap()
            .unwrap();
        assert_eq!(result.target_project, "home:fbui:test:xmpp");
        assert_eq!(result.target_package, "_project");
        assert_eq!(
            obs_http.put_calls(),
            vec![(
                "https://api.opensuse.org/source/home:fbui:test:xmpp/_meta".to_string(),
                "<project name=\"home:fbui:test:xmpp\"><title>Branch project for project network:messaging:xmpp</title><description>Test project for the master branch of project network:messaging:xmpp\ngeectl-branch: fork=fbui/_ObsPrj#master source=network:messaging:xmpp/_project target=home:fbui:test:xmpp/_project</description></project>".to_string(),
                true,
            )]
        );
        assert_eq!(
            lines.lock().unwrap().clone(),
            vec!["created test project home:fbui:test:xmpp".to_string()]
        );
    }

    #[test]
    fn branch_waits_for_the_created_target_project_to_register() {
        // The just-created project is not visible at once: the
        // public meta 404s twice after the creation before it
        // answers, and the branch waits it out — a probe line per
        // retry — instead of forking into a parent the backend has
        // not registered yet.
        let fork_body = repo_json_branch(
            "fbui",
            "descent3",
            Some(("jengelh", "descent3")),
            "master",
            false,
        );
        let gitea_http = fork_fixture(
            FakeHttp::new().with_get(
                "https://src.opensuse.org/api/v1/user",
                r#"{"login": "fbui"}"#,
            ),
            "jengelh",
            "descent3",
            "https://src.opensuse.org/api/v1/repos/fbui/descent3",
            &fork_body,
        );
        let (debug, lines) = Debug::captured(true, false);
        let meta = package_meta(
            "games",
            "descent3",
            Some("https://src.opensuse.org/jengelh/descent3#master"),
            None,
        );
        let obs_http = branch_source_repos_fixture(FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/games/descent3/_meta",
                &meta,
            )
            .with_get(
                "https://api.opensuse.org/source/home:fbui:test:descent3/_meta",
                &project_meta("home:fbui:test:descent3", None, None),
            )
            .with_get_error_sequence(
                "https://api.opensuse.org/source/home:fbui:test:descent3/_meta",
                &[
                    ErrorKind::NotFound,
                    ErrorKind::NotFound,
                    ErrorKind::NotFound,
                ],
            )
            .with_put(
                "https://api.opensuse.org/source/home:fbui:test:descent3/_meta",
                "<status code=\"ok\" />",
            )
            .with_post(
                "https://api.opensuse.org/source/games/descent3?cmd=fork&scmsync=https%3A%2F%2Fsrc.opensuse.org%2Ffbui%2Fdescent3%23master&target_project=home%3Afbui%3Atest%3Adescent3",
                &fork_status("home:fbui:test:descent3", "descent3", "games", "descent3"),
            ), "games", "", None);
        let options = ForkOptions {
            target_project: Some("home:fbui:test:descent3".to_string()),
            ..ForkOptions::default()
        };
        let result = client(&gitea_http)
            .with_debug(debug)
            .branch(
                &obs_client(&obs_http),
                "games",
                "descent3",
                &options,
                &DryRun::new(false),
            )
            .unwrap()
            .unwrap();
        assert_eq!(result.target_project, "home:fbui:test:descent3");
        assert_eq!(
            lines.lock().unwrap().clone(),
            vec![
                "retry: branch target project registration probe 1/30s: still not found"
                    .to_string(),
                "retry: branch target project registration probe 2/30s: still not found"
                    .to_string(),
                "created test project home:fbui:test:descent3".to_string(),
            ]
        );
    }

    #[test]
    fn branch_target_project_registration_wait_fails_when_the_project_never_registers() {
        // A project that never becomes visible fails once the
        // budget runs out instead of hanging: a zero budget fails
        // on the first probe, with no sleep.
        let gitea_http = FakeHttp::new();
        let obs_http = FakeHttp::new().with_get_error(
            "https://api.opensuse.org/source/home:fbui:test:descent3/_meta",
            ErrorKind::NotFound,
        );
        let err = client(&gitea_http)
            .wait_for_branch_target_project(
                &obs_client(&obs_http),
                "home:fbui:test:descent3",
                std::time::Duration::from_secs(0),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
    }

    #[test]
    fn branch_target_project_registration_wait_refuses_a_retry_when_the_budget_cannot_fit_the_delay()
     {
        // The same admission rule as the package-create retry: with
        // a 400 ms budget the full 500 ms delay never fits inside
        // it, so no retry is admitted and the helper returns the
        // original not-found after one read instead of sleeping
        // and starting the next read past the deadline.
        let gitea_http = FakeHttp::new();
        let obs_http = FakeHttp::new().with_get_error(
            "https://api.opensuse.org/source/home:fbui:test:descent3/_meta",
            ErrorKind::NotFound,
        );
        let err = client(&gitea_http)
            .wait_for_branch_target_project(
                &obs_client(&obs_http),
                "home:fbui:test:descent3",
                std::time::Duration::from_millis(400),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
        assert_eq!(obs_http.get_calls().len(), 1);
    }

    #[test]
    fn branch_target_project_registration_wait_waking_past_deadline_returns_original_error_without_reissue()
     {
        // An admitted 500 ms delay that wakes at or past the deadline
        // must keep the original not-found, send no second read, and
        // emit no probe line: the probe is emitted only after the
        // wake check passes. The controllable clock sleeps 500 ms
        // plus a 1 ms overshoot, so the admitted delay wakes exactly
        // at the 501 ms deadline — the shape the real clock reaches
        // only via OS sleep overshoot. No real time passes.
        let (debug, lines) = Debug::captured(true, false);
        let gitea_http = FakeHttp::new();
        let obs_http = FakeHttp::new().with_get_error(
            "https://api.opensuse.org/source/home:fbui:test:descent3/_meta",
            ErrorKind::NotFound,
        );
        let clock = std::sync::Arc::new(ControllableRetryClock::new(
            std::time::Duration::from_millis(1),
        ));
        let obs = ObsClient::with_credentials(&obs_http, basic_credentials())
            .unwrap()
            .with_retry_clock(clock.clone());
        let err = client(&gitea_http)
            .with_debug(debug)
            .wait_for_branch_target_project(
                &obs,
                "home:fbui:test:descent3",
                std::time::Duration::from_millis(501),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
        assert_eq!(obs_http.get_calls().len(), 1);
        assert_eq!(clock.slept(), std::time::Duration::from_millis(500));
        assert!(lines.lock().unwrap().is_empty());
    }

    #[test]
    fn branch_target_project_registration_wait_waking_before_deadline_reissues_then_refuses() {
        // The same admitted 500 ms delay with a clock that sleeps
        // exactly 500 ms wakes strictly inside the 501 ms budget, so
        // the retry emits the probe and re-reads — and the second
        // not-found then refuses, because only 1 ms of budget is
        // left. The pair pins both wake outcomes: past the deadline
        // the original error returns with no second read, before it
        // the retry re-reads once.
        let (debug, lines) = Debug::captured(true, false);
        let gitea_http = FakeHttp::new();
        let obs_http = FakeHttp::new().with_get_error(
            "https://api.opensuse.org/source/home:fbui:test:descent3/_meta",
            ErrorKind::NotFound,
        );
        let clock = std::sync::Arc::new(ControllableRetryClock::new(std::time::Duration::ZERO));
        let obs = ObsClient::with_credentials(&obs_http, basic_credentials())
            .unwrap()
            .with_retry_clock(clock.clone());
        let err = client(&gitea_http)
            .with_debug(debug)
            .wait_for_branch_target_project(
                &obs,
                "home:fbui:test:descent3",
                std::time::Duration::from_millis(501),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
        assert_eq!(obs_http.get_calls().len(), 2);
        assert_eq!(clock.slept(), std::time::Duration::from_millis(500));
        let got: Vec<String> = lines.lock().unwrap().clone();
        assert_eq!(
            got,
            [
                "retry: branch target project registration probe 1/501ms: still not found"
                    .to_string()
            ]
        );
    }
    #[test]
    fn branch_target_project_registration_wait_unusable_retry_after_returns_without_reissue() {
        // A 404 whose Retry-After is present but unusable:
        // the wait must not re-read on the 500 ms cadence
        // sooner than the server asked.
        let gitea_http = FakeHttp::new();
        let obs_http = FakeHttp::new().with_get_error_retry_after_signal(
            "https://api.opensuse.org/source/home:fbui:test:descent3/_meta",
            ErrorKind::NotFound,
            crate::error::RetryAfterSignal::Unusable,
        );
        let err = client(&gitea_http)
            .wait_for_branch_target_project(
                &obs_client(&obs_http),
                "home:fbui:test:descent3",
                std::time::Duration::from_secs(30),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
        assert_eq!(obs_http.get_calls().len(), 1);
    }

    #[test]
    fn branch_deletes_the_created_target_project_when_the_wait_times_out() {
        // The wait times out after the branch created the target
        // project: the orphaned empty project is deleted again, so
        // a failed branch leaves nothing behind in the user's
        // home-project namespace.
        let gitea_http = FakeHttp::new();
        let obs_http = FakeHttp::new()
            .with_get_error(
                "https://api.opensuse.org/source/home:fbui:test:descent3/_meta",
                ErrorKind::NotFound,
            )
            .with_get_error(
                "https://api.opensuse.org/source/home:fbui:test:descent3/_meta",
                ErrorKind::NotFound,
            )
            .with_put(
                "https://api.opensuse.org/source/home:fbui:test:descent3/_meta",
                "<status code=\"ok\" />",
            )
            .with_get(
                "https://api.opensuse.org/source/home:fbui:test:descent3",
                "<directory name=\"home:fbui:test:descent3\"/>",
            )
            .with_delete(
                "https://api.opensuse.org/source/home:fbui:test:descent3",
                "<status code=\"ok\"/>",
            );
        let err = client(&gitea_http)
            .ensure_branch_target_project(
                &obs_client(&obs_http),
                "home:fbui:test:descent3",
                "Branch project for package descent3",
                "Test project for the master branch of games/descent3",
                "test project",
                &DryRun::new(false),
                std::time::Duration::from_secs(0),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
        assert_eq!(
            obs_http.delete_calls(),
            vec![(
                "https://api.opensuse.org/source/home:fbui:test:descent3".to_string(),
                true
            )]
        );
    }

    #[test]
    fn branch_reports_the_wait_error_when_deleting_the_orphan_fails() {
        // The wait times out and the orphan delete fails too: the
        // branch error keeps the wait error's kind and names the
        // failed delete alongside it, instead of silently leaving
        // the orphan behind.
        let gitea_http = FakeHttp::new();
        let obs_http = FakeHttp::new()
            .with_get_error(
                "https://api.opensuse.org/source/home:fbui:test:descent3/_meta",
                ErrorKind::NotFound,
            )
            .with_get_error(
                "https://api.opensuse.org/source/home:fbui:test:descent3/_meta",
                ErrorKind::NotFound,
            )
            .with_put(
                "https://api.opensuse.org/source/home:fbui:test:descent3/_meta",
                "<status code=\"ok\" />",
            )
            .with_get(
                "https://api.opensuse.org/source/home:fbui:test:descent3",
                "<directory name=\"home:fbui:test:descent3\"/>",
            )
            .with_delete_error(
                "https://api.opensuse.org/source/home:fbui:test:descent3",
                ErrorKind::ServerError,
            );
        let err = client(&gitea_http)
            .ensure_branch_target_project(
                &obs_client(&obs_http),
                "home:fbui:test:descent3",
                "Branch project for package descent3",
                "Test project for the master branch of games/descent3",
                "test project",
                &DryRun::new(false),
                std::time::Duration::from_secs(0),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
        assert!(
            err.to_string().contains(
                "and deleting the just-created test project home:fbui:test:descent3 failed"
            ),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn branch_deletes_the_created_target_project_when_the_fork_fails() {
        // The fork POST fails after the branch generated the target
        // project: the orphaned empty project is deleted again, so
        // a failed branch leaves nothing behind in the user's
        // home-project namespace.
        let fork_body = repo_json_branch(
            "fbui",
            "descent3",
            Some(("jengelh", "descent3")),
            "master",
            false,
        );
        let gitea_http = fork_fixture(
            FakeHttp::new().with_get(
                "https://src.opensuse.org/api/v1/user",
                r#"{"login": "fbui"}"#,
            ),
            "jengelh",
            "descent3",
            "https://src.opensuse.org/api/v1/repos/fbui/descent3",
            &fork_body,
        );
        let (debug, lines) = Debug::captured(true, false);
        let meta = package_meta(
            "games",
            "descent3",
            Some("https://src.opensuse.org/jengelh/descent3#master"),
            None,
        );
        let obs_http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/games/descent3/_meta",
                &meta,
            )
            .with_get(
                "https://api.opensuse.org/source/home:fbui:test:descent3/_meta",
                &project_meta("home:fbui:test:descent3", None, None),
            )
            .with_get_error_sequence(
                "https://api.opensuse.org/source/home:fbui:test:descent3/_meta",
                &[ErrorKind::NotFound],
            )
            .with_put(
                "https://api.opensuse.org/source/home:fbui:test:descent3/_meta",
                "<status code=\"ok\" />",
            )
            .with_post_error(
                "https://api.opensuse.org/source/games/descent3?cmd=fork&scmsync=https%3A%2F%2Fsrc.opensuse.org%2Ffbui%2Fdescent3%23master&target_project=home%3Afbui%3Atest%3Adescent3",
                ErrorKind::ServerError,
            )
            .with_get(
                "https://api.opensuse.org/source/home:fbui:test:descent3",
                "<directory name=\"home:fbui:test:descent3\"/>",
            )
            .with_delete(
                "https://api.opensuse.org/source/home:fbui:test:descent3",
                "<status code=\"ok\"/>",
            );
        let options = ForkOptions {
            target_project: Some("home:fbui:test:descent3".to_string()),
            ..ForkOptions::default()
        };
        let err = client(&gitea_http)
            .with_debug(debug)
            .branch(
                &obs_client(&obs_http),
                "games",
                "descent3",
                &options,
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        // The failed fork's orphan is deleted: the empty-project
        // check read the directory, then the DELETE landed.
        assert_eq!(
            obs_http.delete_calls(),
            vec![(
                "https://api.opensuse.org/source/home:fbui:test:descent3".to_string(),
                true
            )]
        );
        assert_eq!(
            lines.lock().unwrap().clone(),
            vec!["created test project home:fbui:test:descent3".to_string()]
        );
    }

    #[test]
    fn branch_reports_the_fork_error_when_deleting_the_orphan_fails() {
        // The fork POST fails and the orphan delete fails too: the
        // branch error keeps the fork error's kind and names the
        // failed delete alongside it, instead of silently leaving
        // the orphan behind.
        let fork_body = repo_json_branch(
            "fbui",
            "descent3",
            Some(("jengelh", "descent3")),
            "master",
            false,
        );
        let gitea_http = fork_fixture(
            FakeHttp::new().with_get(
                "https://src.opensuse.org/api/v1/user",
                r#"{"login": "fbui"}"#,
            ),
            "jengelh",
            "descent3",
            "https://src.opensuse.org/api/v1/repos/fbui/descent3",
            &fork_body,
        );
        let meta = package_meta(
            "games",
            "descent3",
            Some("https://src.opensuse.org/jengelh/descent3#master"),
            None,
        );
        let obs_http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/games/descent3/_meta",
                &meta,
            )
            .with_get(
                "https://api.opensuse.org/source/home:fbui:test:descent3/_meta",
                &project_meta("home:fbui:test:descent3", None, None),
            )
            .with_get_error_sequence(
                "https://api.opensuse.org/source/home:fbui:test:descent3/_meta",
                &[ErrorKind::NotFound],
            )
            .with_put(
                "https://api.opensuse.org/source/home:fbui:test:descent3/_meta",
                "<status code=\"ok\" />",
            )
            .with_post_error(
                "https://api.opensuse.org/source/games/descent3?cmd=fork&scmsync=https%3A%2F%2Fsrc.opensuse.org%2Ffbui%2Fdescent3%23master&target_project=home%3Afbui%3Atest%3Adescent3",
                ErrorKind::ServerError,
            )
            .with_get(
                "https://api.opensuse.org/source/home:fbui:test:descent3",
                "<directory name=\"home:fbui:test:descent3\"/>",
            );
        let options = ForkOptions {
            target_project: Some("home:fbui:test:descent3".to_string()),
            ..ForkOptions::default()
        };
        let err = client(&gitea_http)
            .branch(
                &obs_client(&obs_http),
                "games",
                "descent3",
                &options,
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.to_string().contains(
                "and deleting the just-created test project home:fbui:test:descent3 failed"
            ),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn branch_leaves_a_pre_existing_target_project_when_the_fork_fails() {
        // The fork POST fails but the target project pre-existed:
        // it is not this branch's to delete, so no DELETE runs.
        let fork_body = repo_json_branch(
            "fbui",
            "descent3",
            Some(("jengelh", "descent3")),
            "master",
            false,
        );
        let gitea_http = fork_fixture(
            FakeHttp::new().with_get(
                "https://src.opensuse.org/api/v1/user",
                r#"{"login": "fbui"}"#,
            ),
            "jengelh",
            "descent3",
            "https://src.opensuse.org/api/v1/repos/fbui/descent3",
            &fork_body,
        );
        let meta = package_meta(
            "games",
            "descent3",
            Some("https://src.opensuse.org/jengelh/descent3#master"),
            None,
        );
        let obs_http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/games/descent3/_meta",
                &meta,
            )
            .with_get(
                "https://api.opensuse.org/source/home:fbui:test:descent3/_meta",
                &project_meta("home:fbui:test:descent3", None, None),
            )
            .with_post_error(
                "https://api.opensuse.org/source/games/descent3?cmd=fork&scmsync=https%3A%2F%2Fsrc.opensuse.org%2Ffbui%2Fdescent3%23master&target_project=home%3Afbui%3Atest%3Adescent3",
                ErrorKind::ServerError,
            );
        let options = ForkOptions {
            target_project: Some("home:fbui:test:descent3".to_string()),
            ..ForkOptions::default()
        };
        let err = client(&gitea_http)
            .branch(
                &obs_client(&obs_http),
                "games",
                "descent3",
                &options,
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(obs_http.put_calls().is_empty());
        assert!(obs_http.delete_calls().is_empty());
    }
    #[test]
    fn branch_refuses_an_invalid_scmsync_branch_before_any_fork() {
        // The scmsync fragment names the branch, and it comes from
        // the server, untrusted here: a fragment carrying `#` would
        // truncate the fork's scmsync URL, so the resolved branch
        // is validated before anything is forked — no Gitea call,
        // no OBS fork.
        let gitea_http = FakeHttp::new();
        let meta = package_meta(
            "games",
            "descent3",
            Some("https://src.opensuse.org/jengelh/descent3#bad#branch"),
            None,
        );
        let obs_http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/games/descent3/_meta",
            &meta,
        );
        let err = client(&gitea_http)
            .branch(
                &obs_client(&obs_http),
                "games",
                "descent3",
                &ForkOptions::default(),
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(gitea_http.get_calls().is_empty());
        assert!(gitea_http.post_calls().is_empty());
        assert!(obs_http.post_calls().is_empty());
    }

    #[test]
    fn branch_resolves_the_devel_source() {
        // The real devel pair: `openSUSE:Factory/gsl` has no
        // scmsync of its own, only a devel to `science/gsl`,
        // whose scmsync is `adamm/gsl.git#factory`.
        let fork_body = repo_json("fbui", "gsl", Some(("adamm", "gsl")));
        let gitea_http = fork_fixture(
            FakeHttp::new().with_get(
                "https://src.opensuse.org/api/v1/user",
                r#"{"login": "fbui"}"#,
            ),
            "adamm",
            "gsl",
            "https://src.opensuse.org/api/v1/repos/fbui/gsl",
            &fork_body,
        );
        let (debug, lines) = Debug::captured(true, false);
        let named_meta = package_meta("openSUSE:Factory", "gsl", None, Some("science"));
        let devel_meta = package_meta(
            "science",
            "gsl",
            Some("https://src.opensuse.org/adamm/gsl.git#factory"),
            None,
        );
        let obs_http = branch_source_repos_fixture(branch_target_fixture(FakeHttp::new(), "science")
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/gsl/_meta",
                &named_meta,
            )
            .with_get(
                "https://api.opensuse.org/source/science/gsl/_meta",
                &devel_meta,
            )
            .with_post(
                "https://api.opensuse.org/source/science/gsl?cmd=fork&scmsync=https%3A%2F%2Fsrc.opensuse.org%2Ffbui%2Fgsl%23factory",
                &fork_status("home:fbui:branches:science", "gsl", "science", "gsl"),
            ), "science", "", None);
        let result = client(&gitea_http)
            .with_debug(debug)
            .branch(
                &obs_client(&obs_http),
                "openSUSE:Factory",
                "gsl",
                &ForkOptions::default(),
                &DryRun::new(false),
            )
            .unwrap()
            .unwrap();
        assert_eq!(result.owner, "fbui");
        assert_eq!(result.repo, "gsl");
        assert_eq!(result.branch, "factory");
        assert_eq!(
            result.scmsync,
            "https://src.opensuse.org/fbui/gsl#factory".to_string()
        );
        assert_eq!(result.target_project, "home:fbui:branches:science");
        assert_eq!(
            lines.lock().unwrap().clone(),
            vec![
                "decision: forking from devel science/gsl instead of openSUSE:Factory/gsl"
                    .to_string()
            ]
        );
    }

    #[test]
    fn branch_with_no_devel_project_forks_the_named_package() {
        // SYNTHETIC: the named meta combines `Factory/gsl`'s real
        // `<devel>` with `science/gsl`'s real scmsync value — no
        // real package carries both (see the layout note). The
        // test covers the flag, not a live package.
        let fork_body = repo_json("fbui", "gsl", Some(("adamm", "gsl")));
        let gitea_http = fork_fixture(
            FakeHttp::new().with_get(
                "https://src.opensuse.org/api/v1/user",
                r#"{"login": "fbui"}"#,
            ),
            "adamm",
            "gsl",
            "https://src.opensuse.org/api/v1/repos/fbui/gsl",
            &fork_body,
        );
        let named_meta = package_meta(
            "openSUSE:Factory",
            "gsl",
            Some("https://src.opensuse.org/adamm/gsl.git#factory"),
            Some("science"),
        );
        let obs_http = branch_source_repos_fixture(
            obs_fork_fixture(
                branch_target_fixture(FakeHttp::new(), "openSUSE:Factory"),
                "https://api.opensuse.org/source/openSUSE:Factory/gsl/_meta",
                &named_meta,
                "https://api.opensuse.org/source/openSUSE:Factory/gsl?cmd=fork&scmsync=https%3A%2F%2Fsrc.opensuse.org%2Ffbui%2Fgsl%23factory",
                &fork_status(
                    "home:fbui:branches:openSUSE:Factory",
                    "gsl",
                    "openSUSE:Factory",
                    "gsl",
                ),
            ),
            "openSUSE:Factory",
            "",
            None,
        );
        let options = ForkOptions {
            no_devel_project: true,
            ..ForkOptions::default()
        };
        let result = client(&gitea_http)
            .branch(
                &obs_client(&obs_http),
                "openSUSE:Factory",
                "gsl",
                &options,
                &DryRun::new(false),
            )
            .unwrap()
            .unwrap();
        assert_eq!(result.target_project, "home:fbui:branches:openSUSE:Factory");
        // The devel package's meta was never read: the named meta,
        // then the target-project existence read, then — after the
        // fork — the source project's repository list.
        assert_eq!(
            obs_http
                .get_calls()
                .iter()
                .map(|(url, _)| url.as_str())
                .collect::<Vec<_>>(),
            vec![
                "https://api.opensuse.org/source/openSUSE:Factory/gsl/_meta",
                "https://api.opensuse.org/source/home:scarabeus_iv:branches:openSUSE:Factory/_meta",
                "https://api.opensuse.org/source/openSUSE:Factory/_meta",
            ]
        );
    }

    #[test]
    fn branch_refuses_a_package_without_scmsync() {
        // The real `Factory/systemd` meta carries a `<devel>` to
        // `Base:System/systemd`, which carries no `<scmsync>`
        // either — the refusal runs through the devel leg. The
        // error names the named package, not the devel source
        // (the project-fork path is the inconsistent one: it
        // names the devel-resolved source).
        let gitea_http = FakeHttp::new();
        let obs_http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/systemd/_meta",
                &package_meta("openSUSE:Factory", "systemd", None, Some("Base:System")),
            )
            .with_get(
                "https://api.opensuse.org/source/Base:System/systemd/_meta",
                &package_meta("Base:System", "systemd", None, None),
            )
            .with_get_error(
                "https://api.opensuse.org/source/Base:System/systemd/_scmsync.obsinfo",
                ErrorKind::NotFound,
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/_meta",
                &project_meta("openSUSE:Factory", None, None),
            );
        let err = client(&gitea_http)
            .branch(
                &obs_client(&obs_http),
                "openSUSE:Factory",
                "systemd",
                &ForkOptions::default(),
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(gitea_http.post_calls().is_empty());
        assert!(obs_http.post_calls().is_empty());
        // The devel leg ran: named meta, devel meta, the obsinfo
        // fallback read for the devel source, then the project
        // meta for the hint.
        assert_eq!(
            obs_http
                .whole_file_get_calls()
                .iter()
                .map(|(url, _)| url.as_str())
                .collect::<Vec<_>>(),
            vec![
                "https://api.opensuse.org/source/openSUSE:Factory/systemd/_meta",
                "https://api.opensuse.org/source/Base:System/systemd/_meta",
                "https://api.opensuse.org/source/Base:System/systemd/_scmsync.obsinfo",
                "https://api.opensuse.org/source/openSUSE:Factory/_meta",
            ]
        );
    }

    #[test]
    fn branch_accepts_an_explicit_default_port_in_the_base() {
        // A base that names the default port explicitly
        // (`https://src.opensuse.org:443`) names the same instance
        // as the bare host, so a same-host scmsync URL is accepted
        // — the fork's scmsync keeps the base verbatim. The Gitea
        // cans use the `:443` base too: the client calls it.
        let base = "https://src.opensuse.org:443";
        let fork_body = repo_json_branch(
            "fbui",
            "descent3",
            Some(("jengelh", "descent3")),
            "master",
            false,
        );
        let gitea_http = FakeHttp::new()
            .with_get(&format!("{base}/api/v1/user"), r#"{"login": "fbui"}"#)
            .with_get_error_sequence(
                &format!("{base}/api/v1/repos/fbui/descent3"),
                &[ErrorKind::NotFound],
            )
            .with_get(&format!("{base}/api/v1/repos/fbui/descent3"), &fork_body)
            .with_post(
                &format!("{base}/api/v1/repos/jengelh/descent3/forks"),
                &fork_body,
            );
        let meta = package_meta(
            "games",
            "descent3",
            Some("https://src.opensuse.org/jengelh/descent3#master"),
            None,
        );
        let obs_http = branch_source_repos_fixture(
            obs_fork_fixture(
                branch_target_fixture(FakeHttp::new(), "games"),
                "https://api.opensuse.org/source/games/descent3/_meta",
                &meta,
                "https://api.opensuse.org/source/games/descent3?cmd=fork&scmsync=https%3A%2F%2Fsrc.opensuse.org%3A443%2Ffbui%2Fdescent3%23master",
                &fork_status("home:fbui:branches:games", "descent3", "games", "descent3"),
            ),
            "games",
            "",
            None,
        );
        let client =
            GiteaClient::with_base(&gitea_http, "https://src.opensuse.org:443", bearer()).unwrap();
        let result = client
            .branch(
                &obs_client(&obs_http),
                "games",
                "descent3",
                &ForkOptions::default(),
                &DryRun::new(false),
            )
            .unwrap()
            .unwrap();
        assert_eq!(result.branch, "master");
        assert_eq!(result.target_project, "home:fbui:branches:games");
        assert_eq!(
            result.scmsync,
            "https://src.opensuse.org:443/fbui/descent3#master".to_string()
        );
    }

    #[test]
    fn branch_names_the_project_alternative_when_the_project_is_git_managed() {
        // SYNTHETIC combination: the package half is real
        // (`Factory/systemd` carries no `<scmsync>`) and the
        // project scmsync value is real (the
        // `network:messaging:xmpp` project carries
        // `xmpp/_ObsPrj.git#master`), but no live pair was found
        // where the package lacks `<scmsync>` while its project
        // carries one (see the layout note). The test covers the
        // hint branch, not a live pair.
        let gitea_http = FakeHttp::new();
        let obs_http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/systemd/_meta",
                &package_meta("openSUSE:Factory", "systemd", None, None),
            )
            .with_get_error(
                "https://api.opensuse.org/source/openSUSE:Factory/systemd/_scmsync.obsinfo",
                ErrorKind::NotFound,
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/_meta",
                &project_meta(
                    "openSUSE:Factory",
                    Some("https://src.opensuse.org/xmpp/_ObsPrj.git#master"),
                    None,
                ),
            );
        let err = client(&gitea_http)
            .branch(
                &obs_client(&obs_http),
                "openSUSE:Factory",
                "systemd",
                &ForkOptions::default(),
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(format!("{err}").contains("fork the project"));
    }

    #[test]
    fn branch_refuses_a_repo_on_another_host() {
        let gitea_http = FakeHttp::new();
        let obs_http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/openSUSE:Factory/systemd/_meta",
            &package_meta(
                "openSUSE:Factory",
                "systemd",
                Some("https://codeberg.org/other/foo#main"),
                None,
            ),
        );
        let err = client(&gitea_http)
            .branch(
                &obs_client(&obs_http),
                "openSUSE:Factory",
                "systemd",
                &ForkOptions::default(),
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(format!("{err}").contains("https://src.opensuse.org"));
    }

    #[test]
    fn branch_refuses_a_repo_on_another_host_without_echoing_a_credentialed_scmsync() {
        // OCR on #1255: the fork-path foreign-host refusal echoes
        // the stored scmsync verbatim — the same stored-URL echo
        // as the convert refusals, from the meta read.
        let gitea_http = FakeHttp::new();
        let obs_http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/openSUSE:Factory/systemd/_meta",
            &package_meta(
                "openSUSE:Factory",
                "systemd",
                Some("https://user:MARKER@codeberg.org/other/foo#main"),
                None,
            ),
        );
        let err = client(&gitea_http)
            .branch(
                &obs_client(&obs_http),
                "openSUSE:Factory",
                "systemd",
                &ForkOptions::default(),
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        let text = err.to_string();
        assert!(
            text.contains("another Gitea host"),
            "unexpected error: {text}"
        );
        assert!(
            !text.contains("MARKER"),
            "the refusal must not echo the credential; error: {text}"
        );
        assert!(
            text.contains("https://codeberg.org/other/foo#main"),
            "the refusal must still name the sanitized repo; error: {text}"
        );
    }

    #[test]
    fn branch_resolves_the_default_branch_when_none_is_named() {
        // The real fragment-less scmsync: `home:adamm/git-quick-stats`
        // carries `adamm/git-quick-stats` with no `#fragment`, and
        // the repo's default branch is `main`.
        let fork_body = repo_json_branch(
            "fbui",
            "git-quick-stats",
            Some(("adamm", "git-quick-stats")),
            "main",
            false,
        );
        let gitea_http = fork_fixture(
            FakeHttp::new()
                .with_get(
                    "https://src.opensuse.org/api/v1/user",
                    r#"{"login": "fbui"}"#,
                )
                .with_get(
                    "https://src.opensuse.org/api/v1/repos/adamm/git-quick-stats",
                    &repo_json_branch("adamm", "git-quick-stats", None, "main", false),
                ),
            "adamm",
            "git-quick-stats",
            "https://src.opensuse.org/api/v1/repos/fbui/git-quick-stats",
            &fork_body,
        );
        let (debug, lines) = Debug::captured(true, false);
        let meta = package_meta(
            "home:adamm",
            "git-quick-stats",
            Some("https://src.opensuse.org/adamm/git-quick-stats"),
            None,
        );
        let obs_http = branch_source_repos_fixture(
            obs_fork_fixture(
                branch_target_fixture(FakeHttp::new(), "home:adamm"),
                "https://api.opensuse.org/source/home:adamm/git-quick-stats/_meta",
                &meta,
                "https://api.opensuse.org/source/home:adamm/git-quick-stats?cmd=fork&scmsync=https%3A%2F%2Fsrc.opensuse.org%2Ffbui%2Fgit-quick-stats%23main",
                &fork_status(
                    "home:fbui:branches:home:adamm",
                    "git-quick-stats",
                    "home:adamm",
                    "git-quick-stats",
                ),
            ),
            "home:adamm",
            "",
            None,
        );
        let result = client(&gitea_http)
            .with_debug(debug)
            .branch(
                &obs_client(&obs_http),
                "home:adamm",
                "git-quick-stats",
                &ForkOptions::default(),
                &DryRun::new(false),
            )
            .unwrap()
            .unwrap();
        assert_eq!(result.branch, "main");
        assert_eq!(
            lines.lock().unwrap().clone(),
            vec![
                "decision: no branch named in the scmsync URL; using the default branch main"
                    .to_string()
            ]
        );
    }

    #[test]
    fn branch_honours_an_explicit_fork_branch() {
        // The explicit branch `slfo-main` is a real branch of
        // `adamm/gsl` (whose scmsync names `factory`); the fork
        // overrides it.
        let fork_body = repo_json("fbui", "gsl", Some(("adamm", "gsl")));
        let gitea_http = fork_fixture(
            FakeHttp::new().with_get(
                "https://src.opensuse.org/api/v1/user",
                r#"{"login": "fbui"}"#,
            ),
            "adamm",
            "gsl",
            "https://src.opensuse.org/api/v1/repos/fbui/gsl",
            &fork_body,
        );
        let meta = package_meta(
            "science",
            "gsl",
            Some("https://src.opensuse.org/adamm/gsl.git#factory"),
            None,
        );
        let obs_http = branch_source_repos_fixture(
            obs_fork_fixture(
                branch_target_fixture(FakeHttp::new(), "science"),
                "https://api.opensuse.org/source/science/gsl/_meta",
                &meta,
                "https://api.opensuse.org/source/science/gsl?cmd=fork&scmsync=https%3A%2F%2Fsrc.opensuse.org%2Ffbui%2Fgsl%23slfo-main",
                &fork_status("home:fbui:branches:science", "gsl", "science", "gsl"),
            ),
            "science",
            "",
            None,
        );
        let options = ForkOptions {
            fork_branch: Some("slfo-main".to_string()),
            ..ForkOptions::default()
        };
        let result = client(&gitea_http)
            .branch(
                &obs_client(&obs_http),
                "science",
                "gsl",
                &options,
                &DryRun::new(false),
            )
            .unwrap()
            .unwrap();
        assert_eq!(result.branch, "slfo-main");
        assert_eq!(
            result.scmsync,
            "https://src.opensuse.org/fbui/gsl#slfo-main".to_string()
        );
    }

    #[test]
    fn default_branch_target_project_names_the_default() {
        assert_eq!(
            default_branch_target_project("fbui", "science", "branch").unwrap(),
            "home:fbui:branches:science"
        );
        assert_eq!(
            default_branch_target_project("fbui", "OBS_Maintained:gsl", "maintenance branch")
                .unwrap(),
            "home:fbui:branches:OBS_Maintained:gsl"
        );
    }

    #[test]
    fn default_branch_target_project_refuses_an_invalid_default() {
        let err = default_branch_target_project("bad user", "science", "branch").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.to_string()
                .contains("cannot name the default branch project"),
            "{err}"
        );
        assert!(err.to_string().contains("pass --target-project"), "{err}");
    }

    #[test]
    fn branch_refuses_a_fork_clone_url_with_userinfo() {
        // The fork's clone URL carries a credential: the one builder refuses it instead of wiring it into the scmsync URL.
        let fork_body = repo_json("fbui", "gsl", Some(("adamm", "gsl"))).replace(
            "https://src.opensuse.org/fbui/gsl.git",
            "https://user:pass@src.opensuse.org/fbui/gsl.git",
        );
        let gitea_http = fork_fixture(
            FakeHttp::new().with_get(
                "https://src.opensuse.org/api/v1/user",
                r#"{"login": "fbui"}"#,
            ),
            "adamm",
            "gsl",
            "https://src.opensuse.org/api/v1/repos/fbui/gsl",
            &fork_body,
        );
        let meta = package_meta(
            "science",
            "gsl",
            Some("https://src.opensuse.org/adamm/gsl.git#factory"),
            None,
        );
        let obs_http =
            FakeHttp::new().with_get("https://api.opensuse.org/source/science/gsl/_meta", &meta);
        let options = ForkOptions {
            fork_branch: Some("slfo-main".to_string()),
            ..ForkOptions::default()
        };
        let err = client(&gitea_http)
            .branch(
                &obs_client(&obs_http),
                "science",
                "gsl",
                &options,
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(err.to_string().contains("userinfo"), "{err}");
        assert!(!err.to_string().contains("user:pass"), "{err}");
    }

    #[test]
    fn branch_refuses_an_invalid_computed_target_project() {
        // The OBS username cannot name a project: the computed default is refused naming the override, not left to the server.
        let fork_body = repo_json("fbui", "gsl", Some(("adamm", "gsl")));
        let gitea_http = fork_fixture(
            FakeHttp::new().with_get(
                "https://src.opensuse.org/api/v1/user",
                r#"{"login": "fbui"}"#,
            ),
            "adamm",
            "gsl",
            "https://src.opensuse.org/api/v1/repos/fbui/gsl",
            &fork_body,
        );
        let meta = package_meta(
            "science",
            "gsl",
            Some("https://src.opensuse.org/adamm/gsl.git#factory"),
            None,
        );
        let obs_http =
            FakeHttp::new().with_get("https://api.opensuse.org/source/science/gsl/_meta", &meta);
        let obs = ObsClient::with_credentials(
            &obs_http,
            crate::auth::Credentials::Basic {
                username: "bad user".to_string(),
                password: "secret".into(),
            },
        )
        .unwrap();
        let options = ForkOptions {
            fork_branch: Some("slfo-main".to_string()),
            ..ForkOptions::default()
        };
        let err = client(&gitea_http)
            .branch(&obs, "science", "gsl", &options, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.to_string()
                .contains("cannot name the default branch project"),
            "{err}"
        );
        assert!(err.to_string().contains("pass --target-project"), "{err}");
        // No fork was created: the refusal runs before the fork.
        assert!(gitea_http.post_calls().is_empty());
    }

    #[test]
    fn maintenance_branch_refuses_an_invalid_computed_target_project() {
        // The OBS username cannot name a project: the computed default is refused naming the override — before the fork, so no fork is created.
        let sha = "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa";
        let gitea_http = maintenance_branch_gitea_fixture_with_clone_url(
            FakeHttp::new(),
            sha,
            "https://src.opensuse.org/fbui/foo.git",
        );
        let obs_http = FakeHttp::new();
        let obs = ObsClient::with_credentials(
            &obs_http,
            crate::auth::Credentials::Basic {
                username: "bad user".to_string(),
                password: "secret".into(),
            },
        )
        .unwrap();
        let options = GiteaMaintenanceBranchOptions {
            target_project: None,
            scmsync_base: None,
        };
        let err = client(&gitea_http)
            .maintenance_branch(&obs, "foo", "leap-16.0", &options, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.to_string()
                .contains("cannot name the default maintenance branch project"),
            "{err}"
        );
        assert!(err.to_string().contains("pass --target-project"), "{err}");
        // No fork was created: the refusal runs before the fork.
        assert!(gitea_http.post_calls().is_empty());
        assert!(obs_http.get_calls().is_empty());
    }

    #[test]
    fn branch_forks_a_project() {
        // The real project-level scmsync: the
        // `network:messaging:xmpp` project carries
        // `xmpp/_ObsPrj.git#master`.
        let fork_body = repo_json_branch(
            "fbui",
            "_ObsPrj",
            Some(("xmpp", "_ObsPrj")),
            "master",
            false,
        );
        let gitea_http = fork_fixture(
            FakeHttp::new().with_get(
                "https://src.opensuse.org/api/v1/user",
                r#"{"login": "fbui"}"#,
            ),
            "xmpp",
            "_ObsPrj",
            "https://src.opensuse.org/api/v1/repos/fbui/_ObsPrj",
            &fork_body,
        );
        let meta = project_meta(
            "network:messaging:xmpp",
            Some("https://src.opensuse.org/xmpp/_ObsPrj.git#master"),
            None,
        );
        // A project fork answers only targetproject /
        // sourceproject — no package names.
        let fork_response = "<status code=\"ok\"><summary>Ok</summary><data name=\"targetproject\">home:fbui:branches:network:messaging:xmpp</data><data name=\"sourceproject\">network:messaging:xmpp</data></status>";
        let obs_http = branch_source_repos_fixture(
            obs_fork_fixture(
                branch_target_fixture(FakeHttp::new(), "network:messaging:xmpp"),
                "https://api.opensuse.org/source/network:messaging:xmpp/_meta",
                &meta,
                "https://api.opensuse.org/source/network:messaging:xmpp/_project?cmd=fork&scmsync=https%3A%2F%2Fsrc.opensuse.org%2Ffbui%2F_ObsPrj%23master",
                fork_response,
            ),
            "network:messaging:xmpp",
            "",
            Some("https://src.opensuse.org/xmpp/_ObsPrj.git#master"),
        );
        let result = client(&gitea_http)
            .branch(
                &obs_client(&obs_http),
                "network:messaging:xmpp",
                "_project",
                &ForkOptions::default(),
                &DryRun::new(false),
            )
            .unwrap()
            .unwrap();
        assert_eq!(
            result.target_project,
            "home:fbui:branches:network:messaging:xmpp"
        );
        assert_eq!(result.target_package, "_project");
        assert_eq!(result.first_build, FirstBuild::ProjectFork);
        assert!(
            obs_http
                .get_calls()
                .iter()
                .all(|(url, _)| !url.contains("/build/")),
            "no build read was made: {:?}",
            obs_http.get_calls()
        );
    }

    /// A one-shot loopback HTTP server: serves `body` once with
    /// `status`, then exits. The fixture transport for the debug
    /// test below (a Gitea call emits the same attempt lines as an
    /// OBS call).
    fn serve_once(body: &'static str, status: u16) -> (u16, std::thread::JoinHandle<()>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = crate::env::spawn_thread(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                use std::io::Write;
                let _ = read_request(&mut stream);
                let response = format!(
                    "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes());
                let _ = stream.flush();
                let _ = stream.shutdown(std::net::Shutdown::Write);
            }
        });
        (port, handle)
    }

    /// Read one request (headers + body) from a loopback connection:
    /// the body length comes from Content-Length (a request without one
    /// has no body). A single read can return only the headers when the
    /// body arrives in a later segment, and answering before the body is
    /// read resets the client's write on Windows, which the client reads
    /// as a transport failure.
    fn read_request(stream: &mut std::net::TcpStream) -> Vec<u8> {
        use std::io::Read;
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    buf.extend_from_slice(&chunk[..n]);
                    if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let header_end = end + 4;
                        let header_text = String::from_utf8_lossy(&buf[..end]);
                        let content_length: usize = header_text
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                if k.trim().eq_ignore_ascii_case("content-length") {
                                    v.trim().parse().ok()
                                } else {
                                    None
                                }
                            })
                            .unwrap_or(0);
                        if buf.len() >= header_end + content_length {
                            break;
                        }
                    }
                }
                Err(_) => break,
            }
        }
        buf
    }

    #[test]
    fn debug_on_records_attempt_lines_for_a_gitea_call() {
        let body = repo_json("pool", "systemd", None);
        // The body must outlive the server thread: leak it — the
        // test process exits right after.
        let body: &'static str = Box::leak(body.into_boxed_str());
        let (port, handle) = serve_once(body, 200);
        let (debug, lines) = Debug::captured(true, false);
        let transport = UreqClient::new(Timeout::default())
            .unwrap()
            .with_debug(debug.clone());
        let client =
            GiteaClient::with_base(&transport, &format!("http://127.0.0.1:{port}"), bearer())
                .unwrap()
                .with_debug(debug);
        let repo = client.repo_get("pool", "systemd").unwrap();
        handle.join().expect("server thread");
        assert_eq!(repo.name, "systemd");
        assert!(
            lines
                .lock()
                .unwrap()
                .iter()
                .any(|line| line.contains("http: GET /api/v1/repos/pool/systemd -> 200")),
            "attempt lines: {:?}",
            lines.lock().unwrap().clone()
        );
    }

    /// A collaborator-permission JSON body, shaped like Gitea
    /// 1.24.7 answers: the mode, the role name, and the user,
    /// with an unknown field to prove it is ignored.
    fn collaborator_permission_json(user: &str, permission: &str) -> String {
        let role = match permission {
            "read" => "Read",
            "write" => "Write",
            "admin" => "Admin",
            "owner" => "Owner",
            _ => "Read",
        };
        format!(
            r#"{{"permission": "{permission}", "role_name": "{role}", "user": {{"login": "{user}", "future_field": 1}}, "future_field": "tolerated"}}"#
        )
    }

    /// A collaborator-list JSON body out of login names.
    fn collaborator_list_json(users: &[&str]) -> String {
        let entries: Vec<String> = users
            .iter()
            .map(|user| format!(r#"{{"login": "{user}", "future_field": 1}}"#))
            .collect();
        format!("[{}]", entries.join(","))
    }

    #[test]
    fn collaborator_list_returns_the_collaborators() {
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/repos/pool/systemd/collaborators?page=1&limit=50",
            &collaborator_list_json(&["fbui", "lbsobolewski"]),
        );
        let users = client(&http).collaborator_list("pool", "systemd").unwrap();
        assert_eq!(
            users.iter().map(|u| u.login.as_str()).collect::<Vec<_>>(),
            vec!["fbui", "lbsobolewski"]
        );
    }

    #[test]
    fn collaborator_list_empty_list_is_empty() {
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/repos/pool/systemd/collaborators?page=1&limit=50",
            "null",
        );
        let users = client(&http).collaborator_list("pool", "systemd").unwrap();
        assert!(users.is_empty());
    }

    #[test]
    fn collaborator_permission_parses_the_mode() {
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/repos/pool/systemd/collaborators/fbui/permission",
            &collaborator_permission_json("fbui", "write"),
        );
        let permission = client(&http)
            .collaborator_permission("pool", "systemd", "fbui")
            .unwrap();
        assert_eq!(permission.permission, GiteaAccessMode::Write);
        assert_eq!(permission.user.login, "fbui");
    }

    #[test]
    fn collaborator_permission_for_another_user_is_a_server_error() {
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/repos/pool/systemd/collaborators/fbui/permission",
            &collaborator_permission_json("lbsobolewski", "write"),
        );
        let err = client(&http)
            .collaborator_permission("pool", "systemd", "fbui")
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn collaborator_is_collaborator_reports_membership() {
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/repos/pool/systemd/collaborators/fbui",
            "",
        );
        assert!(
            client(&http)
                .collaborator_is_collaborator("pool", "systemd", "fbui")
                .unwrap()
        );
        let http = FakeHttp::new().with_get_error(
            "https://src.opensuse.org/api/v1/repos/pool/systemd/collaborators/fbui",
            ErrorKind::NotFound,
        );
        assert!(
            !client(&http)
                .collaborator_is_collaborator("pool", "systemd", "fbui")
                .unwrap()
        );
    }

    #[test]
    fn collaborator_add_puts_the_permission_and_verifies_it() {
        let http = FakeHttp::new()
            .with_put(
                "https://src.opensuse.org/api/v1/repos/pool/systemd/collaborators/fbui",
                "",
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/pool/systemd/collaborators/fbui/permission",
                &collaborator_permission_json("fbui", "write"),
            );
        let granted = client(&http)
            .collaborator_add(
                "pool",
                "systemd",
                "fbui",
                GiteaAccess::Write,
                false,
                &DryRun::new(false),
            )
            .unwrap()
            .expect("a non-dry-run add returns the permission");
        assert_eq!(granted.permission, GiteaAccessMode::Write);
        assert_eq!(
            http.put_calls(),
            vec![(
                "https://src.opensuse.org/api/v1/repos/pool/systemd/collaborators/fbui".to_string(),
                r#"{"permission":"write"}"#.to_string(),
                true
            )]
        );
    }

    #[test]
    fn collaborator_add_more_access_than_asked_satisfies_the_grant() {
        // An org owner reads back `owner` for any grant: the
        // grant holds, and the returned permission says so.
        let http = FakeHttp::new()
            .with_put(
                "https://src.opensuse.org/api/v1/repos/pool/systemd/collaborators/fbui",
                "",
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/pool/systemd/collaborators/fbui/permission",
                &collaborator_permission_json("fbui", "owner"),
            );
        let granted = client(&http)
            .collaborator_add(
                "pool",
                "systemd",
                "fbui",
                GiteaAccess::Write,
                false,
                &DryRun::new(false),
            )
            .unwrap()
            .expect("a non-dry-run add returns the permission");
        assert_eq!(granted.permission, GiteaAccessMode::Owner);
    }

    #[test]
    fn collaborator_add_less_than_asked_is_a_server_error() {
        let http = FakeHttp::new()
            .with_put(
                "https://src.opensuse.org/api/v1/repos/pool/systemd/collaborators/fbui",
                "",
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/pool/systemd/collaborators/fbui/permission",
                &collaborator_permission_json("fbui", "read"),
            );
        let err = client(&http)
            .collaborator_add(
                "pool",
                "systemd",
                "fbui",
                GiteaAccess::Write,
                false,
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn collaborator_add_dry_run_plans_and_puts_nothing() {
        let http = FakeHttp::new();
        let planned = client(&http)
            .collaborator_add(
                "pool",
                "systemd",
                "fbui",
                GiteaAccess::Write,
                false,
                &DryRun::new(true),
            )
            .unwrap();
        assert!(planned.is_none());
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn collaborator_add_admin_refuses_without_force() {
        let http = FakeHttp::new();
        let err = client(&http)
            .collaborator_add(
                "pool",
                "systemd",
                "fbui",
                GiteaAccess::Admin,
                false,
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.put_calls().is_empty());
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn collaborator_add_admin_with_force_puts_the_permission() {
        let http = FakeHttp::new()
            .with_put(
                "https://src.opensuse.org/api/v1/repos/pool/systemd/collaborators/fbui",
                "",
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/pool/systemd/collaborators/fbui/permission",
                &collaborator_permission_json("fbui", "admin"),
            );
        let granted = client(&http)
            .collaborator_add(
                "pool",
                "systemd",
                "fbui",
                GiteaAccess::Admin,
                true,
                &DryRun::new(false),
            )
            .unwrap()
            .expect("a non-dry-run admin add returns the permission");
        assert_eq!(granted.permission, GiteaAccessMode::Admin);
    }

    #[test]
    fn collaborator_add_admin_dry_run_plans_and_puts_nothing() {
        let http = FakeHttp::new();
        let planned = client(&http)
            .collaborator_add(
                "pool",
                "systemd",
                "fbui",
                GiteaAccess::Admin,
                false,
                &DryRun::new(true),
            )
            .unwrap();
        assert!(planned.is_none());
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn collaborator_add_refuses_an_invalid_user_name() {
        let http = FakeHttp::new();
        let err = client(&http)
            .collaborator_add(
                "pool",
                "systemd",
                "has space",
                GiteaAccess::Write,
                false,
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.put_calls().is_empty());
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn collaborator_remove_dry_run_plans_and_deletes_nothing() {
        let http = FakeHttp::new();
        let dry_run = DryRun::new(true);
        // Planning a remove needs no force: the refusal guards the
        // live remove, not the plan.
        let result = client(&http)
            .collaborator_remove("pool", "systemd", "fbui", false, &dry_run)
            .unwrap();
        assert_eq!(result, None);
        assert_eq!(
            dry_run.plan(),
            vec!["[dry-run] would: remove collaborator fbui from pool/systemd".to_string()]
        );
        assert!(http.get_calls().is_empty());
        assert!(http.delete_calls().is_empty());
    }

    #[test]
    fn collaborator_remove_refuses_an_invalid_repo_name() {
        let http = FakeHttp::new();
        let err = client(&http)
            .collaborator_remove("pool", "has space", "fbui", true, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.get_calls().is_empty());
        assert!(http.delete_calls().is_empty());
    }

    #[test]
    fn collaborator_remove_reads_then_deletes() {
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/pool/systemd/collaborators/fbui",
                "",
            )
            .with_delete(
                "https://src.opensuse.org/api/v1/repos/pool/systemd/collaborators/fbui",
                "",
            );
        let removed = client(&http)
            .collaborator_remove("pool", "systemd", "fbui", true, &DryRun::new(false))
            .unwrap()
            .expect("a non-dry-run remove returns the login");
        assert_eq!(removed, "fbui");
        assert_eq!(
            http.delete_calls(),
            vec![(
                "https://src.opensuse.org/api/v1/repos/pool/systemd/collaborators/fbui".to_string(),
                true
            )]
        );
    }

    #[test]
    fn collaborator_remove_refuses_without_force() {
        let http = FakeHttp::new();
        let err = client(&http)
            .collaborator_remove("pool", "systemd", "fbui", false, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.delete_calls().is_empty());
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn collaborator_remove_missing_collaborator_is_not_found() {
        let http = FakeHttp::new().with_get_error(
            "https://src.opensuse.org/api/v1/repos/pool/systemd/collaborators/fbui",
            ErrorKind::NotFound,
        );
        let err = client(&http)
            .collaborator_remove("pool", "systemd", "fbui", true, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
        assert!(http.delete_calls().is_empty());
    }

    /// A team JSON body, shaped like Gitea 1.24.7 answers, with
    /// an unknown field to prove it is ignored. The top-level
    /// permission and the per-unit permission are separate on
    /// purpose: the server reports `none` on top for read and
    /// write teams, and the grant lives in `units_map`.
    #[allow(clippy::too_many_arguments)]
    fn team_json(
        id: i64,
        org: &str,
        name: &str,
        permission: &str,
        unit_permission: &str,
        units: &[&str],
        includes_all_repositories: bool,
        can_create_org_repo: bool,
    ) -> String {
        let units_json: Vec<String> = units.iter().map(|u| format!("\"{u}\"")).collect();
        let units_map_json: Vec<String> = units
            .iter()
            .map(|u| format!("\"{u}\": \"{unit_permission}\""))
            .collect();
        format!(
            r#"{{"id": {id}, "name": "{name}", "description": "", "organization": {{"name": "{org}"}}, "permission": "{permission}", "units": [{}], "units_map": {{{}}}, "includes_all_repositories": {includes_all_repositories}, "can_create_org_repo": {can_create_org_repo}, "future_field": "tolerated"}}"#,
            units_json.join(","),
            units_map_json.join(",")
        )
    }

    /// A team-list JSON body out of team JSON bodies.
    fn team_list_json(teams: &[String]) -> String {
        format!("[{}]", teams.join(","))
    }

    #[test]
    fn team_list_returns_the_teams() {
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/orgs/pool/teams?page=1&limit=50",
            &team_list_json(&[
                team_json(7, "pool", "reviewers", "none", "read", &["repo.code"], false, false),
                team_json(8, "pool", "owners", "admin", "admin", &["repo.code"], true, true),
                // The list leaves the organization null: it still parses.
                r#"{"id": 9, "name": "watchers", "description": "", "organization": null, "permission": "none", "units": ["repo.code"], "units_map": {"repo.code": "read"}, "includes_all_repositories": false, "can_create_org_repo": false, "future_field": "tolerated"}"#.to_string(),
            ]),
        );
        let teams = client(&http).team_list("pool").unwrap();
        assert_eq!(
            teams.iter().map(|t| t.name.as_str()).collect::<Vec<_>>(),
            vec!["reviewers", "owners", "watchers"]
        );
        assert_eq!(teams[1].permission, GiteaAccessMode::Admin);
        assert!(teams[1].includes_all_repositories);
        assert!(teams[2].organization.is_none());
    }

    #[test]
    fn team_list_empty_list_is_empty() {
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/orgs/pool/teams?page=1&limit=50",
            "null",
        );
        let teams = client(&http).team_list("pool").unwrap();
        assert!(teams.is_empty());
    }

    fn org_json(login: &str, full_name: &str) -> String {
        format!(
            r#"{{"id": 4, "name": "{login}", "full_name": "{full_name}", "username": "{login}", "future_field": "tolerated"}}"#
        )
    }

    #[test]
    fn org_get_parses_the_org() {
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/orgs/pool",
            &org_json("pool", "Pool Org"),
        );
        let org = client(&http).org_get("pool").unwrap();
        assert_eq!(org.login, "pool");
        assert_eq!(org.full_name, "Pool Org");
    }

    #[test]
    fn org_get_missing_is_not_found() {
        let http = FakeHttp::new().with_get_error(
            "https://src.opensuse.org/api/v1/orgs/nosuchorg",
            ErrorKind::NotFound,
        );
        let err = client(&http).org_get("nosuchorg").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
    }

    #[test]
    fn org_get_wrong_login_is_a_server_error() {
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/orgs/pool",
            &org_json("other", "Other Org"),
        );
        let err = client(&http).org_get("pool").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(err.to_string().contains("other"), "unexpected error: {err}");
    }

    #[test]
    fn org_get_refuses_an_invalid_org_name() {
        let http = FakeHttp::new();
        let err = client(&http).org_get("has space").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn user_get_parses_the_user() {
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/users/alice",
            &user_json("alice", "Alice", "alice@example.com"),
        );
        let user = client(&http).user_get("alice").unwrap();
        assert_eq!(user.login, "alice");
        assert_eq!(user.full_name, "Alice");
    }

    #[test]
    fn user_get_missing_is_not_found() {
        let http = FakeHttp::new().with_get_error(
            "https://src.opensuse.org/api/v1/users/nosuchuser",
            ErrorKind::NotFound,
        );
        let err = client(&http).user_get("nosuchuser").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
    }

    #[test]
    fn user_get_wrong_login_is_a_server_error() {
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/users/alice",
            &user_json("mallory", "Mallory", "mallory@example.com"),
        );
        let err = client(&http).user_get("alice").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.to_string().contains("mallory"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn user_get_refuses_an_invalid_login() {
        let http = FakeHttp::new();
        let err = client(&http).user_get("has space").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn team_list_refuses_an_invalid_org_name() {
        let http = FakeHttp::new();
        let err = client(&http).team_list("has space").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn team_get_parses_the_team() {
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/teams/7",
            &team_json(
                7,
                "pool",
                "reviewers",
                "none",
                "read",
                &["repo.code"],
                false,
                false,
            ),
        );
        let team = client(&http).team_get(7).unwrap();
        assert_eq!(team.name, "reviewers");
        assert_eq!(
            team.organization
                .as_ref()
                .expect("a team names its organization")
                .name,
            "pool"
        );
        assert_eq!(team.permission, GiteaAccessMode::None);
        assert_eq!(
            team.units_map.get("repo.code"),
            Some(&GiteaAccessMode::Read)
        );
    }

    #[test]
    fn team_get_wrong_id_is_a_server_error() {
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/teams/7",
            &team_json(
                8,
                "pool",
                "owners",
                "admin",
                "admin",
                &["repo.code"],
                true,
                true,
            ),
        );
        let err = client(&http).team_get(7).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn team_get_refuses_an_invalid_id() {
        let http = FakeHttp::new();
        let err = client(&http).team_get(0).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn team_create_posts_and_verifies_the_created_team() {
        let http = FakeHttp::new().with_post(
            "https://src.opensuse.org/api/v1/orgs/pool/teams",
            &team_json(
                7,
                "pool",
                "reviewers",
                "none",
                "read",
                &GITEA_TEAM_ALL_UNITS,
                false,
                false,
            ),
        );
        let created = client(&http)
            .team_create(
                "pool",
                "reviewers",
                &TeamCreateOptions::default(),
                false,
                &DryRun::new(false),
            )
            .unwrap()
            .expect("a non-dry-run create returns the team");
        assert_eq!(created.id, 7);
        // A read team reports `none` on top; the grant is per unit.
        assert_eq!(created.permission, GiteaAccessMode::None);
        assert_eq!(created.units_map.len(), GITEA_TEAM_ALL_UNITS.len());
        assert!(
            created
                .units_map
                .values()
                .all(|m| *m == GiteaAccessMode::Read)
        );
        assert_eq!(
            http.post_calls(),
            vec![(
                "https://src.opensuse.org/api/v1/orgs/pool/teams".to_string(),
                r#"{"name":"reviewers","permission":"read","units":["repo.code","repo.issues","repo.ext_issues","repo.pulls","repo.releases","repo.wiki","repo.ext_wiki","repo.projects","repo.packages","repo.actions"],"units_map":{"repo.actions":"read","repo.code":"read","repo.ext_issues":"read","repo.ext_wiki":"read","repo.issues":"read","repo.packages":"read","repo.projects":"read","repo.pulls":"read","repo.releases":"read","repo.wiki":"read"},"includes_all_repositories":false,"can_create_org_repo":false}"#.to_string(),
                true
            )]
        );
    }

    #[test]
    fn team_create_with_options_posts_the_full_body() {
        let options = TeamCreateOptions {
            description: Some("reviews submissions".to_string()),
            permission: Some(GiteaAccess::Write),
            units: Some(vec!["repo.code".to_string(), "repo.issues".to_string()]),
            includes_all_repositories: true,
            can_create_org_repo: false,
        };
        let http = FakeHttp::new().with_post(
            "https://src.opensuse.org/api/v1/orgs/pool/teams",
            &team_json(
                7,
                "pool",
                "reviewers",
                "none",
                "write",
                &["repo.code", "repo.issues"],
                true,
                false,
            ),
        );
        let created = client(&http)
            .team_create("pool", "reviewers", &options, true, &DryRun::new(false))
            .unwrap()
            .expect("a non-dry-run create returns the team");
        assert_eq!(created.permission, GiteaAccessMode::None);
        assert_eq!(created.units, vec!["repo.code", "repo.issues"]);
        assert_eq!(
            created.units_map.get("repo.code"),
            Some(&GiteaAccessMode::Write)
        );
        assert_eq!(
            created.units_map.get("repo.issues"),
            Some(&GiteaAccessMode::Write)
        );
        assert_eq!(
            http.post_calls(),
            vec![(
                "https://src.opensuse.org/api/v1/orgs/pool/teams".to_string(),
                r#"{"name":"reviewers","description":"reviews submissions","permission":"write","units":["repo.code","repo.issues"],"units_map":{"repo.code":"write","repo.issues":"write"},"includes_all_repositories":true,"can_create_org_repo":false}"#.to_string(),
                true
            )]
        );
    }

    #[test]
    fn team_create_wrong_permission_is_a_server_error() {
        let options = TeamCreateOptions {
            permission: Some(GiteaAccess::Write),
            ..Default::default()
        };
        let http = FakeHttp::new().with_post(
            "https://src.opensuse.org/api/v1/orgs/pool/teams",
            &team_json(
                7,
                "pool",
                "reviewers",
                "none",
                "read",
                &GITEA_TEAM_ALL_UNITS,
                false,
                false,
            ),
        );
        let err = client(&http)
            .team_create("pool", "reviewers", &options, false, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn team_create_dry_run_plans_and_posts_nothing() {
        let http = FakeHttp::new();
        let planned = client(&http)
            .team_create(
                "pool",
                "reviewers",
                &TeamCreateOptions::default(),
                false,
                &DryRun::new(true),
            )
            .unwrap();
        assert!(planned.is_none());
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn team_create_dry_run_names_force_gated_grants() {
        let http = FakeHttp::new();
        let dry = DryRun::new(true);
        client(&http)
            .team_create(
                "pool",
                "admins",
                &TeamCreateOptions {
                    permission: Some(GiteaAccess::Admin),
                    includes_all_repositories: true,
                    can_create_org_repo: true,
                    ..Default::default()
                },
                false,
                &dry,
            )
            .unwrap();
        assert_eq!(dry.plan().len(), 1);
        assert_eq!(
            dry.plan()[0],
            "[dry-run] would: create team admins in organization pool (admin permission, access to all repositories, repository creation) (unverified: dry-run does not check the name is free)"
        );
        assert!(http.post_calls().is_empty());
        // A default read team plans with no grants suffix.
        let dry = DryRun::new(true);
        client(&http)
            .team_create(
                "pool",
                "reviewers",
                &TeamCreateOptions::default(),
                false,
                &dry,
            )
            .unwrap();
        assert_eq!(
            dry.plan()[0],
            "[dry-run] would: create team reviewers in organization pool (unverified: dry-run does not check the name is free)"
        );
    }

    #[test]
    fn team_create_duplicate_units_are_deduped() {
        let options = TeamCreateOptions {
            units: Some(vec![
                "repo.code".to_string(),
                "repo.code".to_string(),
                "repo.issues".to_string(),
            ]),
            ..Default::default()
        };
        let http = FakeHttp::new().with_post(
            "https://src.opensuse.org/api/v1/orgs/pool/teams",
            &team_json(
                7,
                "pool",
                "reviewers",
                "none",
                "read",
                &["repo.code", "repo.issues"],
                false,
                false,
            ),
        );
        let created = client(&http)
            .team_create("pool", "reviewers", &options, false, &DryRun::new(false))
            .unwrap()
            .expect("a non-dry-run create returns the team");
        assert_eq!(created.units, vec!["repo.code", "repo.issues"]);
        assert_eq!(
            http.post_calls(),
            vec![(
                "https://src.opensuse.org/api/v1/orgs/pool/teams".to_string(),
                r#"{"name":"reviewers","permission":"read","units":["repo.code","repo.issues"],"units_map":{"repo.code":"read","repo.issues":"read"},"includes_all_repositories":false,"can_create_org_repo":false}"#.to_string(),
                true
            )]
        );
    }

    #[test]
    fn team_create_empty_units_mean_all_units() {
        let options = TeamCreateOptions {
            units: Some(vec![]),
            ..Default::default()
        };
        let http = FakeHttp::new().with_post(
            "https://src.opensuse.org/api/v1/orgs/pool/teams",
            &team_json(
                7,
                "pool",
                "reviewers",
                "none",
                "read",
                &GITEA_TEAM_ALL_UNITS,
                false,
                false,
            ),
        );
        let created = client(&http)
            .team_create("pool", "reviewers", &options, false, &DryRun::new(false))
            .unwrap()
            .expect("a non-dry-run create returns the team");
        assert_eq!(created.units.len(), GITEA_TEAM_ALL_UNITS.len());
        assert_eq!(
            http.post_calls(),
            vec![(
                "https://src.opensuse.org/api/v1/orgs/pool/teams".to_string(),
                r#"{"name":"reviewers","permission":"read","units":["repo.code","repo.issues","repo.ext_issues","repo.pulls","repo.releases","repo.wiki","repo.ext_wiki","repo.projects","repo.packages","repo.actions"],"units_map":{"repo.actions":"read","repo.code":"read","repo.ext_issues":"read","repo.ext_wiki":"read","repo.issues":"read","repo.packages":"read","repo.projects":"read","repo.pulls":"read","repo.releases":"read","repo.wiki":"read"},"includes_all_repositories":false,"can_create_org_repo":false}"#.to_string(),
                true
            )]
        );
    }

    #[test]
    fn team_create_admin_team_is_granted_all_units() {
        let options = TeamCreateOptions {
            permission: Some(GiteaAccess::Admin),
            units: Some(vec!["repo.code".to_string(), "repo.issues".to_string()]),
            ..Default::default()
        };
        let http = FakeHttp::new().with_post(
            "https://src.opensuse.org/api/v1/orgs/pool/teams",
            &team_json(
                7,
                "pool",
                "reviewers",
                "admin",
                "admin",
                &GITEA_TEAM_ALL_UNITS,
                false,
                false,
            ),
        );
        let created = client(&http)
            .team_create("pool", "reviewers", &options, true, &DryRun::new(false))
            .unwrap()
            .expect("a non-dry-run create returns the team");
        assert_eq!(created.permission, GiteaAccessMode::Admin);
        assert_eq!(created.units.len(), GITEA_TEAM_ALL_UNITS.len());
    }

    #[test]
    fn team_create_refuses_a_spaced_name() {
        let http = FakeHttp::new();
        let err = client(&http)
            .team_create(
                "pool",
                "has space",
                &TeamCreateOptions::default(),
                false,
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn team_create_refuses_a_name_over_255_chars() {
        let http = FakeHttp::new();
        let err = client(&http)
            .team_create(
                "pool",
                &"n".repeat(256),
                &TeamCreateOptions::default(),
                false,
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn team_create_refuses_a_description_over_255_chars() {
        let options = TeamCreateOptions {
            description: Some("d".repeat(256)),
            ..Default::default()
        };
        let http = FakeHttp::new();
        let err = client(&http)
            .team_create("pool", "reviewers", &options, false, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn team_create_refuses_an_unknown_unit() {
        let options = TeamCreateOptions {
            units: Some(vec!["repo.code".to_string(), "repo.nope".to_string()]),
            ..Default::default()
        };
        let http = FakeHttp::new();
        let err = client(&http)
            .team_create("pool", "reviewers", &options, false, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn team_create_admin_refuses_without_force() {
        let options = TeamCreateOptions {
            permission: Some(GiteaAccess::Admin),
            ..Default::default()
        };
        let http = FakeHttp::new();
        let err = client(&http)
            .team_create("pool", "reviewers", &options, false, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn team_create_all_repositories_refuses_without_force() {
        let options = TeamCreateOptions {
            includes_all_repositories: true,
            ..Default::default()
        };
        let http = FakeHttp::new();
        let err = client(&http)
            .team_create("pool", "reviewers", &options, false, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn team_create_can_create_repo_refuses_without_force() {
        let options = TeamCreateOptions {
            can_create_org_repo: true,
            ..Default::default()
        };
        let http = FakeHttp::new();
        let err = client(&http)
            .team_create("pool", "reviewers", &options, false, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn team_create_admin_dry_run_plans_and_posts_nothing() {
        let options = TeamCreateOptions {
            permission: Some(GiteaAccess::Admin),
            ..Default::default()
        };
        let http = FakeHttp::new();
        let planned = client(&http)
            .team_create("pool", "reviewers", &options, false, &DryRun::new(true))
            .unwrap();
        assert!(planned.is_none());
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn team_delete_reads_then_deletes() {
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/teams/7",
                &team_json(
                    7,
                    "pool",
                    "reviewers",
                    "none",
                    "read",
                    &["repo.code"],
                    false,
                    false,
                ),
            )
            .with_delete("https://src.opensuse.org/api/v1/teams/7", "");
        let deleted = client(&http)
            .team_delete(7, true, &DryRun::new(false))
            .unwrap()
            .expect("a non-dry-run delete returns the name");
        assert_eq!(deleted, "reviewers");
        assert_eq!(
            http.delete_calls(),
            vec![("https://src.opensuse.org/api/v1/teams/7".to_string(), true)]
        );
    }

    #[test]
    fn team_delete_refuses_without_force() {
        let http = FakeHttp::new();
        let err = client(&http)
            .team_delete(7, false, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.delete_calls().is_empty());
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn team_delete_missing_team_is_not_found() {
        let http = FakeHttp::new().with_get_error(
            "https://src.opensuse.org/api/v1/teams/7",
            ErrorKind::NotFound,
        );
        let err = client(&http)
            .team_delete(7, true, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
        assert!(http.delete_calls().is_empty());
    }

    #[test]
    fn team_delete_dry_run_plans_and_deletes_nothing() {
        let http = FakeHttp::new();
        let dry_run = DryRun::new(true);
        // Planning a delete needs no force: the refusal guards the
        // live delete, not the plan.
        let result = client(&http).team_delete(7, false, &dry_run).unwrap();
        assert_eq!(result, None);
        assert_eq!(
            dry_run.plan(),
            vec!["[dry-run] would: delete team 7 (unverified: dry-run does not check the team exists)".to_string()]
        );
        assert!(http.get_calls().is_empty());
        assert!(http.delete_calls().is_empty());
    }

    #[test]
    fn team_delete_refuses_an_invalid_id() {
        let http = FakeHttp::new();
        let err = client(&http)
            .team_delete(-1, true, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.get_calls().is_empty());
        assert!(http.delete_calls().is_empty());
    }

    #[test]
    fn team_list_members_returns_the_members() {
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/teams/7/members?page=1&limit=50",
            &collaborator_list_json(&["fbui", "lbsobolewski"]),
        );
        let members = client(&http).team_list_members(7).unwrap();
        assert_eq!(
            members.iter().map(|u| u.login.as_str()).collect::<Vec<_>>(),
            vec!["fbui", "lbsobolewski"]
        );
    }

    #[test]
    fn team_list_members_empty_list_is_empty() {
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/teams/7/members?page=1&limit=50",
            "null",
        );
        let members = client(&http).team_list_members(7).unwrap();
        assert!(members.is_empty());
    }

    #[test]
    fn team_member_get_parses_the_member() {
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/teams/7/members/fbui",
            r#"{"login": "fbui", "future_field": 1}"#,
        );
        let member = client(&http).team_member_get(7, "fbui").unwrap();
        assert_eq!(member.login, "fbui");
    }

    #[test]
    fn team_member_get_for_another_user_is_a_server_error() {
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/teams/7/members/fbui",
            r#"{"login": "lbsobolewski", "future_field": 1}"#,
        );
        let err = client(&http).team_member_get(7, "fbui").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn team_add_member_puts_and_verifies() {
        let http = FakeHttp::new()
            .with_put("https://src.opensuse.org/api/v1/teams/7/members/fbui", "")
            .with_get(
                "https://src.opensuse.org/api/v1/teams/7/members/fbui",
                r#"{"login": "fbui", "future_field": 1}"#,
            );
        let member = client(&http)
            .team_add_member(7, "fbui", true, &DryRun::new(false))
            .unwrap()
            .expect("a non-dry-run add returns the member");
        assert_eq!(member.login, "fbui");
        assert_eq!(
            http.put_calls(),
            vec![(
                "https://src.opensuse.org/api/v1/teams/7/members/fbui".to_string(),
                "{}".to_string(),
                true
            )]
        );
    }

    #[test]
    fn team_add_member_unrecorded_is_a_server_error() {
        let http = FakeHttp::new()
            .with_put("https://src.opensuse.org/api/v1/teams/7/members/fbui", "")
            .with_get(
                "https://src.opensuse.org/api/v1/teams/7/members/fbui",
                r#"{"login": "lbsobolewski", "future_field": 1}"#,
            );
        let err = client(&http)
            .team_add_member(7, "fbui", true, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn team_add_member_dry_run_plans_and_puts_nothing() {
        let http = FakeHttp::new();
        let planned = client(&http)
            .team_add_member(7, "fbui", false, &DryRun::new(true))
            .unwrap();
        assert!(planned.is_none());
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn team_add_member_refuses_without_force() {
        let http = FakeHttp::new();
        let err = client(&http)
            .team_add_member(7, "fbui", false, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.put_calls().is_empty());
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn team_add_member_refuses_an_invalid_id() {
        let http = FakeHttp::new();
        let err = client(&http)
            .team_add_member(0, "fbui", true, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.put_calls().is_empty());
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn team_remove_member_reads_then_deletes() {
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/teams/7/members/fbui",
                r#"{"login": "fbui", "future_field": 1}"#,
            )
            .with_delete("https://src.opensuse.org/api/v1/teams/7/members/fbui", "");
        let removed = client(&http)
            .team_remove_member(7, "fbui", true, &DryRun::new(false))
            .unwrap()
            .expect("a non-dry-run remove returns the login");
        assert_eq!(removed, "fbui");
        assert_eq!(
            http.delete_calls(),
            vec![(
                "https://src.opensuse.org/api/v1/teams/7/members/fbui".to_string(),
                true
            )]
        );
    }

    #[test]
    fn team_remove_member_refuses_without_force() {
        let http = FakeHttp::new();
        let err = client(&http)
            .team_remove_member(7, "fbui", false, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.delete_calls().is_empty());
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn team_remove_member_missing_member_is_not_found() {
        let http = FakeHttp::new().with_get_error(
            "https://src.opensuse.org/api/v1/teams/7/members/fbui",
            ErrorKind::NotFound,
        );
        let err = client(&http)
            .team_remove_member(7, "fbui", true, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
        assert!(http.delete_calls().is_empty());
    }

    #[test]
    fn team_remove_member_dry_run_plans_and_deletes_nothing() {
        let http = FakeHttp::new();
        let dry_run = DryRun::new(true);
        // Planning a remove needs no force: the refusal guards the
        // live remove, not the plan.
        let result = client(&http)
            .team_remove_member(7, "fbui", false, &dry_run)
            .unwrap();
        assert_eq!(result, None);
        assert_eq!(
            dry_run.plan(),
            vec!["[dry-run] would: remove member fbui from team 7".to_string()]
        );
        assert!(http.get_calls().is_empty());
        assert!(http.delete_calls().is_empty());
    }

    #[test]
    fn team_list_repos_returns_the_repos() {
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/teams/7/repos?page=1&limit=50",
            &repo_list_json(&[
                repo_json("pool", "systemd", None),
                repo_json("pool", "libstrophe", None),
            ]),
        );
        let repos = client(&http).team_list_repos(7).unwrap();
        assert_eq!(
            repos
                .iter()
                .map(|r| r.full_name.as_str())
                .collect::<Vec<_>>(),
            vec!["pool/systemd", "pool/libstrophe"]
        );
    }

    #[test]
    fn team_list_repos_empty_list_is_empty() {
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/teams/7/repos?page=1&limit=50",
            "null",
        );
        let repos = client(&http).team_list_repos(7).unwrap();
        assert!(repos.is_empty());
    }

    #[test]
    fn team_repo_get_parses_the_repo() {
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/teams/7/repos/pool/systemd",
            &repo_json("pool", "systemd", None),
        );
        let repo = client(&http).team_repo_get(7, "pool", "systemd").unwrap();
        assert_eq!(repo.full_name, "pool/systemd");
    }

    #[test]
    fn team_repo_get_for_another_repo_is_a_server_error() {
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/teams/7/repos/pool/systemd",
            &repo_json("pool", "libstrophe", None),
        );
        let err = client(&http)
            .team_repo_get(7, "pool", "systemd")
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn team_add_repo_puts_and_verifies() {
        let http = FakeHttp::new()
            .with_put(
                "https://src.opensuse.org/api/v1/teams/7/repos/pool/systemd",
                "",
            )
            .with_get(
                "https://src.opensuse.org/api/v1/teams/7/repos/pool/systemd",
                &repo_json("pool", "systemd", None),
            );
        let repo = client(&http)
            .team_add_repo(7, "pool", "systemd", true, &DryRun::new(false))
            .unwrap()
            .expect("a non-dry-run add returns the repo");
        assert_eq!(repo.full_name, "pool/systemd");
        assert_eq!(
            http.put_calls(),
            vec![(
                "https://src.opensuse.org/api/v1/teams/7/repos/pool/systemd".to_string(),
                "{}".to_string(),
                true
            )]
        );
    }

    #[test]
    fn team_add_repo_unrecorded_is_a_server_error() {
        let http = FakeHttp::new()
            .with_put(
                "https://src.opensuse.org/api/v1/teams/7/repos/pool/systemd",
                "",
            )
            .with_get(
                "https://src.opensuse.org/api/v1/teams/7/repos/pool/systemd",
                &repo_json("pool", "libstrophe", None),
            );
        let err = client(&http)
            .team_add_repo(7, "pool", "systemd", true, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn team_add_repo_dry_run_plans_and_puts_nothing() {
        let http = FakeHttp::new();
        let planned = client(&http)
            .team_add_repo(7, "pool", "systemd", false, &DryRun::new(true))
            .unwrap();
        assert!(planned.is_none());
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn team_add_repo_refuses_without_force() {
        let http = FakeHttp::new();
        let err = client(&http)
            .team_add_repo(7, "pool", "systemd", false, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.put_calls().is_empty());
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn team_add_repo_refuses_an_invalid_repo_name() {
        let http = FakeHttp::new();
        let err = client(&http)
            .team_add_repo(7, "pool", "has space", true, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.put_calls().is_empty());
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn team_remove_repo_reads_then_deletes() {
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/teams/7/repos/pool/systemd",
                &repo_json("pool", "systemd", None),
            )
            .with_delete(
                "https://src.opensuse.org/api/v1/teams/7/repos/pool/systemd",
                "",
            );
        let removed = client(&http)
            .team_remove_repo(7, "pool", "systemd", true, &DryRun::new(false))
            .unwrap()
            .expect("a non-dry-run remove returns the full name");
        assert_eq!(removed, "pool/systemd");
        assert_eq!(
            http.delete_calls(),
            vec![(
                "https://src.opensuse.org/api/v1/teams/7/repos/pool/systemd".to_string(),
                true
            )]
        );
    }

    #[test]
    fn team_remove_repo_refuses_without_force() {
        let http = FakeHttp::new();
        let err = client(&http)
            .team_remove_repo(7, "pool", "systemd", false, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.delete_calls().is_empty());
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn team_remove_repo_dry_run_plans_and_deletes_nothing() {
        let http = FakeHttp::new();
        let dry_run = DryRun::new(true);
        // Planning a remove needs no force: the refusal guards the
        // live remove, not the plan.
        let result = client(&http)
            .team_remove_repo(7, "pool", "systemd", false, &dry_run)
            .unwrap();
        assert_eq!(result, None);
        assert_eq!(
            dry_run.plan(),
            vec!["[dry-run] would: remove repository pool/systemd from team 7".to_string()]
        );
        assert!(http.get_calls().is_empty());
        assert!(http.delete_calls().is_empty());
    }

    const CLEANUP_LIST_URL: &str = "https://api.opensuse.org/source";
    const CLEANUP_GAMES_PROJECT: &str = "home:scarabeus_iv:branches:games";
    const CLEANUP_GAMES_MARKER: &str = "geectl-branch: fork=fbui/descent3#master source=games/descent3 target=home:scarabeus_iv:branches:games/descent3";
    const CLEANUP_SCIENCE_PROJECT: &str = "home:scarabeus_iv:branches:science";
    const CLEANUP_SCIENCE_MARKER: &str = "geectl-branch: fork=adamm/gsl#factory source=science/gsl target=home:scarabeus_iv:branches:science/gsl";

    /// A branch test-project meta carrying `description`.
    fn branch_project_meta(project: &str, description: &str) -> String {
        format!(
            "<project name=\"{project}\"><title>Branch project</title><description>{description}</description></project>"
        )
    }

    fn cleanup_fork_description(marker: &str) -> String {
        format!("Test project\n{marker}")
    }

    fn cleanup_fork_meta_url(project: &str) -> String {
        format!("https://api.opensuse.org/source/{project}/_meta")
    }

    fn cleanup_fork_search_url(project: &str, package: &str) -> String {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        client
            .package_requests_search_url(project, package)
            .unwrap()
    }

    /// The project listing for the cleanup-forks tests: two branch
    /// projects plus a home project and a distro project, which the
    /// prefix filter drops.
    fn cleanup_list_body() -> String {
        "<directory><entry name=\"home:scarabeus_iv:branches:games\"/><entry name=\"home:scarabeus_iv:branches:science\"/><entry name=\"home:scarabeus_iv\"/><entry name=\"openSUSE:Factory\"/></directory>"
            .to_string()
    }

    /// The OBS half of an obsolete-fork delete: the open-requests
    /// search, the package DELETE, the empty listing, and the
    /// project DELETE.
    fn cleanup_delete_fixture(http: FakeHttp) -> FakeHttp {
        http.with_get(
            &cleanup_fork_search_url(CLEANUP_GAMES_PROJECT, "descent3"),
            "<collection matches=\"0\"></collection>",
        )
        .with_get(
            "https://api.opensuse.org/search/package?match=devel%2F%40project%3D%27home%3Ascarabeus_iv%3Abranches%3Agames%27%20and%20devel%2F%40package%3D%27descent3%27",
            "<collection matches=\"0\"></collection>",
        )
        .with_get(
            crate::obs::devel_packages::DEVEL_PACKAGES_URL, "zzz-unrelated devel:zzz-unrelated\n",
        )
        .with_delete(
            "https://api.opensuse.org/source/home:scarabeus_iv:branches:games/descent3",
            "<status code=\"ok\" />",
        )
        .with_get(
            "https://api.opensuse.org/source/home:scarabeus_iv:branches:games",
            "<directory></directory>",
        )
        .with_get(
            "https://api.opensuse.org/source/home:scarabeus_iv:branches:games",
            "<directory></directory>",
        )
        .with_delete(
            "https://api.opensuse.org/source/home:scarabeus_iv:branches:games",
            "<status code=\"ok\" />",
        )
    }

    #[test]
    fn cleanup_forks_deletes_obsolete_forks_and_keeps_live_ones() {
        let gitea_http = FakeHttp::new()
            .with_get_error(
                "https://src.opensuse.org/api/v1/repos/fbui/descent3",
                ErrorKind::NotFound,
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/adamm/gsl",
                &repo_json_branch("adamm", "gsl", Some(("pool", "gsl")), "factory", false),
            );
        let obs_http = cleanup_delete_fixture(
            FakeHttp::new()
                .with_get(CLEANUP_LIST_URL, &cleanup_list_body())
                .with_get(
                    &cleanup_fork_meta_url(CLEANUP_GAMES_PROJECT),
                    &branch_project_meta(
                        CLEANUP_GAMES_PROJECT,
                        &cleanup_fork_description(CLEANUP_GAMES_MARKER),
                    ),
                )
                .with_get(
                    &cleanup_fork_meta_url(CLEANUP_SCIENCE_PROJECT),
                    &branch_project_meta(
                        CLEANUP_SCIENCE_PROJECT,
                        &cleanup_fork_description(CLEANUP_SCIENCE_MARKER),
                    ),
                ),
        );
        let result = client(&gitea_http)
            .cleanup_forks(&obs_client(&obs_http), None, &DryRun::new(false))
            .unwrap();
        assert_eq!(result.user, "scarabeus_iv");
        assert_eq!(result.projects.len(), 2);
        assert_eq!(result.projects[0].project, CLEANUP_GAMES_PROJECT);
        assert_eq!(result.projects[0].package.as_deref(), Some("descent3"));
        assert_eq!(
            result.projects[0].outcome,
            CleanupForkOutcome::Deleted {
                package: CleanupStep::Deleted,
                project: CleanupStep::Deleted,
            }
        );
        assert_eq!(result.projects[1].project, CLEANUP_SCIENCE_PROJECT);
        assert_eq!(
            result.projects[1].outcome,
            CleanupForkOutcome::Live {
                fork: "adamm/gsl#factory".to_string(),
            }
        );
        let deleted = obs_http.delete_calls();
        assert_eq!(deleted.len(), 2);
        assert_eq!(
            deleted[0].0,
            "https://api.opensuse.org/source/home:scarabeus_iv:branches:games/descent3"
        );
        assert_eq!(
            deleted[1].0,
            "https://api.opensuse.org/source/home:scarabeus_iv:branches:games"
        );
    }

    #[test]
    fn cleanup_forks_reports_unmarked_and_unparsable_without_deleting() {
        let gitea_http = FakeHttp::new();
        let obs_http = FakeHttp::new()
            .with_get(CLEANUP_LIST_URL, &cleanup_list_body())
            .with_get(
                &cleanup_fork_meta_url(CLEANUP_GAMES_PROJECT),
                "<project name=\"{project}\"><title>Branch project</title></project>",
            )
            .with_get(
                &cleanup_fork_meta_url(CLEANUP_SCIENCE_PROJECT),
                &branch_project_meta(
                    CLEANUP_SCIENCE_PROJECT,
                    &cleanup_fork_description("geectl-branch: junk"),
                ),
            );
        let result = client(&gitea_http)
            .cleanup_forks(&obs_client(&obs_http), None, &DryRun::new(false))
            .unwrap();
        assert_eq!(result.projects.len(), 2);
        assert_eq!(result.projects[0].outcome, CleanupForkOutcome::Unmarked);
        assert!(matches!(
            result.projects[1].outcome,
            CleanupForkOutcome::Unparsable { .. }
        ));
        assert!(obs_http.delete_calls().is_empty());
        assert!(gitea_http.get_calls().is_empty());
    }

    #[test]
    fn cleanup_forks_dry_run_plans_without_deleting() {
        let gitea_http = FakeHttp::new().with_get_error(
            "https://src.opensuse.org/api/v1/repos/fbui/descent3",
            ErrorKind::NotFound,
        );
        let obs_http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source",
                "<directory><entry name=\"home:scarabeus_iv:branches:games\"/></directory>",
            )
            .with_get(
                &cleanup_fork_meta_url(CLEANUP_GAMES_PROJECT),
                &branch_project_meta(
                    CLEANUP_GAMES_PROJECT,
                    &cleanup_fork_description(CLEANUP_GAMES_MARKER),
                ),
            )
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv:branches:games",
                "<directory></directory>",
            );
        let dry_run = DryRun::new(true);
        let result = client(&gitea_http)
            .cleanup_forks(&obs_client(&obs_http), None, &dry_run)
            .unwrap();
        assert_eq!(result.projects.len(), 1);
        assert_eq!(
            result.projects[0].outcome,
            CleanupForkOutcome::Deleted {
                package: CleanupStep::Deleted,
                project: CleanupStep::Deleted,
            }
        );
        assert_eq!(
            dry_run.plan(),
            vec![
                "[dry-run] would: delete package home:scarabeus_iv:branches:games/descent3 (unverified: dry-run does not check for open requests or a devel-package use)"
                    .to_string(),
                "[dry-run] would: delete project home:scarabeus_iv:branches:games (unverified: dry-run does not check the project is empty)".to_string(),
            ]
        );
        assert!(obs_http.delete_calls().is_empty());
    }

    #[test]
    fn cleanup_forks_reports_a_project_fork_without_deleting() {
        let marker = "geectl-branch: fork=fbui/_ObsPrj#master source=network:messaging:xmpp/_project target=home:scarabeus_iv:branches:games/_project";
        let gitea_http = FakeHttp::new().with_get_error(
            "https://src.opensuse.org/api/v1/repos/fbui/_ObsPrj",
            ErrorKind::NotFound,
        );
        let obs_http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source",
                "<directory><entry name=\"home:scarabeus_iv:branches:games\"/></directory>",
            )
            .with_get(
                &cleanup_fork_meta_url(CLEANUP_GAMES_PROJECT),
                &branch_project_meta(CLEANUP_GAMES_PROJECT, &cleanup_fork_description(marker)),
            );
        let result = client(&gitea_http)
            .cleanup_forks(&obs_client(&obs_http), None, &DryRun::new(false))
            .unwrap();
        assert_eq!(result.projects.len(), 1);
        assert_eq!(
            result.projects[0].outcome,
            CleanupForkOutcome::ProjectFork {
                fork: "fbui/_ObsPrj#master".to_string(),
                fork_obsolete: true,
            }
        );
        assert!(obs_http.delete_calls().is_empty());
    }

    #[test]
    fn cleanup_forks_needs_a_username_without_one() {
        let http = FakeHttp::new();
        let obs = ObsClient::with_credentials(&http, bearer()).unwrap();
        let err = client(&FakeHttp::new())
            .cleanup_forks(&obs, None, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
    }

    #[test]
    fn cleanup_forks_with_an_explicit_user_lists_that_users_projects() {
        let gitea_http = FakeHttp::new().with_get_error(
            "https://src.opensuse.org/api/v1/repos/fbui/descent3",
            ErrorKind::NotFound,
        );
        let obs_http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source",
                "<directory><entry name=\"home:fbui:branches:games\"/><entry name=\"home:scarabeus_iv:branches:games\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/home:fbui:branches:games/_meta",
                &branch_project_meta(
                    "home:fbui:branches:games",
                    &cleanup_fork_description(
                        "geectl-branch: fork=fbui/descent3#master source=games/descent3 target=home:fbui:branches:games/descent3",
                    ),
                ),
            )
            .with_get(
                &cleanup_fork_search_url("home:fbui:branches:games", "descent3"),
                "<collection matches=\"0\"></collection>",
            )
            .with_get(
                "https://api.opensuse.org/search/package?match=devel%2F%40project%3D%27home%3Afbui%3Abranches%3Agames%27%20and%20devel%2F%40package%3D%27descent3%27",
                "<collection matches=\"0\"></collection>",
            )
            .with_get(
                crate::obs::devel_packages::DEVEL_PACKAGES_URL, "zzz-unrelated devel:zzz-unrelated\n",
            )
            .with_delete(
                "https://api.opensuse.org/source/home:fbui:branches:games/descent3",
                "<status code=\"ok\" />",
            )
            .with_get(
                "https://api.opensuse.org/source/home:fbui:branches:games",
                "<directory></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/home:fbui:branches:games",
                "<directory></directory>",
            )
            .with_delete(
                "https://api.opensuse.org/source/home:fbui:branches:games",
                "<status code=\"ok\" />",
            );
        let result = client(&gitea_http)
            .cleanup_forks(&obs_client(&obs_http), Some("fbui"), &DryRun::new(false))
            .unwrap();
        assert_eq!(result.user, "fbui");
        assert_eq!(result.projects.len(), 1);
        assert_eq!(result.projects[0].project, "home:fbui:branches:games");
        assert_eq!(
            result.projects[0].outcome,
            CleanupForkOutcome::Deleted {
                package: CleanupStep::Deleted,
                project: CleanupStep::Deleted,
            }
        );
    }

    #[test]
    fn team_remove_repo_missing_repo_is_not_found() {
        let http = FakeHttp::new().with_get_error(
            "https://src.opensuse.org/api/v1/teams/7/repos/pool/systemd",
            ErrorKind::NotFound,
        );
        let err = client(&http)
            .team_remove_repo(7, "pool", "systemd", true, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
        assert!(http.delete_calls().is_empty());
    }
}
