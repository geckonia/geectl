//! `pull-request` — the unified pull-request command group: read OBS
//! submit requests and Gitea pull requests as one surface.
//!
//! Thin over `PullRequestClient` like the OBS groups are over
//! `ObsClient`: the flags mirror the library parameters, the JSON
//! payload carries the typed values, and the text renderer prints
//! the same values in a human-readable form.
//!
//! Reads are always live; the act leaves (`approve`,
//! `request-changes`, `comment`, `edit`, `request-review`,
//! `cancel-review-request`, `merge`, `decline`, `withdraw`,
//! `reopen`, `submit`, `cleanup`) are
//! dry-run by default and mutate only with the global `--live`.
//! `submit` files from the working copy in the current directory:
//! an OBS submit request from an OBS-native checkout, a Gitea pull
//! request from a git-backed one — the checkout's backend decides,
//! no flag does.
//! A read or a live act on an arm needs that arm's
//! credentials — OBS credentials for `obs:` handles, the
//! Gitea Bearer token for `gitea:` handles — and fails closed
//! naming them when they are missing. `search` with no `--backend`
//! runs both arms, OBS first then Gitea, so it needs both sets of
//! credentials; scope with `--backend` when only one is configured. `--repo` needs
//! `--backend gitea`.
//!
//! Credentials resolve once per call: a half-configured,
//! conflicting, or malformed set fails fast with a configuration
//! error before any work, and a dry-run act resolves its arm's
//! credentials like a live act and fails closed without them; only
//! the documented optional arms (search arms, merge forward
//! preflight) degrade, naming the gap in the plan.
//!
//! Coordinate header (design rule 1): every text rendering opens
//! with one header line echoing the query coordinates — the
//! reference for `show`, the filters for `search`. Tables stay as
//! designed.
//!
//! Documented omissions (not gaps): `show` text carries no title
//! or description when the PR has none (empty reads as absent),
//! and no source or target line when the endpoint is empty (a
//! delete request has no source); the JSON payload remains the
//! complete record in every case. The search table carries no
//! title (long free text) and no review detail — those are a
//! `show` call away.

use crate::auth::{Credentials, EnvGiteaAuth, SecretValue, dispatch_for_call};
use crate::cli_request::{
    CommentAnchorArgs, comment_anchor_json, comment_anchor_unverified_note,
    comment_anchor_verified_json,
};
use crate::config;
use crate::debug::{
    Debug, flatten_one_line, strip_terminal_controls, strip_terminal_controls_marked,
};
use crate::error::{ErrorKind, GeectlError};
use crate::gitea::{
    GiteaClient, GiteaMergeMethod, parse_gitea_repo, parse_scmsync_url, validate_gitea_base,
};
use crate::http::{Timeout, UreqClient};
use crate::local_build::LocalBuild;
use crate::obs::{
    AcceptCleanupOutcome, CommentAnchor, DryRun, FreshnessOutcome, ObsClient, RequestAction,
    RequestState, ReviewTarget, VerdictScope,
};
use crate::output::CommandOutput;
use crate::plan::add_plan;
use crate::pull_request::{
    ActOutcome, GiteaTreeValidation, GiteaTreeVerdict, MergeCleanupOutcome, MergeForwardOutcome,
    MergeOptions, MergeOutcome, OpenPrReader, OpenSubmission, PrBuildStatus, PrStaging,
    PullRequest, PullRequestBackend, PullRequestClient, PullRequestEndpoint, PullRequestRef,
    PullRequestSearch, PullRequestStatus, PullRequestSummary, ReviewComment, ReviewOpinion,
    ReviewRequestOutcome, SkippedSearchItem, SubmitFiling, SubmitTarget, Submitted,
};
use crate::table::render_table;
use crate::validators::{Severity, ValidationOverrides, ValidatorRegistry};
use crate::working_copy::{self, Backend};
use clap::{Args, Subcommand};
use serde::Serialize;
use serde_json::{Value, json};

/// The `pull-request` subcommands. Names are the library operation
/// names in kebab-case, grouped under the top-level noun.
#[derive(Debug, Subcommand)]
pub enum PullRequestCommand {
    /// Show one pull request: `obs:<id>` or
    /// `gitea:<owner>/<repo>#<number>`.
    Show {
        /// The pull-request handle: `obs:<id>` or
        /// `gitea:<owner>/<repo>#<number>`.
        reference: String,
    },
    /// Show the diff of a pull request: the unified diff, like
    /// `request diff`. `--xml` is the OBS-only escape hatch: the
    /// OBS arm renders the request XML with the diff injected,
    /// and `--xml` is refused on a Gitea pull request, which has
    /// no request XML. A read, always live.
    Diff {
        /// The pull-request handle: `obs:<id>` or
        /// `gitea:<owner>/<repo>#<number>`.
        reference: String,
        /// Render the OBS request XML with the diff injected,
        /// instead of the bare diff — the OBS-only escape hatch.
        /// Refused on a Gitea ref.
        #[arg(long)]
        xml: bool,
    },
    /// Search pull requests: OBS submit requests and Gitea pull
    /// requests as one list, OBS first then Gitea. With no
    /// `--backend` both arms run; `--backend` scopes to one.
    Search(SearchArgs),
    /// Approve a pull request as the review asked of the target:
    /// with no target flag, as the review asked of the acting
    /// user (OBS) or the token owner (Gitea). Dry-run by default;
    /// mutates only with `--live`.
    Approve(ReviewActArgs),
    /// Ask for changes on a pull request, as `approve` but with
    /// the review declined instead of accepted. Dry-run by
    /// default; mutates only with `--live`.
    RequestChanges(ReviewActArgs),
    /// Comment on a pull request. Dry-run by default; mutates
    /// only with `--live`.
    Comment(CommentArgs),
    /// Edit a pull request's title and body. Dry-run by default;
    /// mutates only with `--live`. Gitea only: an OBS submit
    /// request has no title or body to edit.
    Edit(EditArgs),
    /// List the comments on a pull request, oldest first. A read,
    /// always live.
    Comments {
        /// The pull-request handle: `obs:<id>` or
        /// `gitea:<owner>/<repo>#<number>`.
        reference: String,
    },
    /// Report the build status of a Gitea pull request's staged
    /// build: the judged verdict for the package the staging bot
    /// builds in the staging project. A read, always live. An OBS
    /// handle is refused: the staging read is a Gitea pull-request
    /// read.
    PrBuildStatus(PrBuildStatusArgs),
    /// Report the staging-project state of a Gitea pull request:
    /// the staging project and package the staging bot builds the
    /// pull request in, with the project's build-results matrix. A
    /// read, always live. An OBS handle is refused: the staging
    /// read is a Gitea pull-request read.
    PrStaging {
        /// The pull-request handle: `gitea:<owner>/<repo>#<number>`.
        reference: String,
    },
    /// Validate a Gitea pull request's git trees with the
    /// source-vs-base validator registry: the head tree against
    /// the base tree. Copyright, changelog, source-files,
    /// patches-applied, spec-shape, forbidden-files-paths, and
    /// name-target run fully; byte-content, baselibs,
    /// stale-changes, rust-service, and service-mode (modes
    /// against the submission allowlist for a Factory target,
    /// generated `_service:*` files stray in a git tree) judge
    /// the head bytes the tree view carries;
    /// version-downgrade judges the full EVR against the base
    /// tree on every target kind;
    /// source-urls runs scan-only, with no downloader on a tree
    /// (the `http:` URL warning still fires). A read, always
    /// live. An OBS handle is refused: the
    /// tree check is a Gitea pull-request read. The filing check
    /// stays authoritative — this run never gates a merge. A
    /// failing run still emits the JSON report and exits 24.
    Validate {
        /// The pull-request handle: `gitea:<owner>/<repo>#<number>`.
        reference: String,
    },
    /// Ask reviewers to review a pull request. Dry-run by
    /// default; mutates only with `--live`. On OBS the review
    /// is asked of each reviewer by user, with `--comment` as
    /// the required reason; a missing or empty reason is
    /// refused before any mutation. A repeated name is asked
    /// once, and a reviewer who already has a pending review
    /// is skipped — named in the text and in the payload's
    /// `skipped` list (`null` in dry-run, which performs no
    /// read); when every named reviewer already has a pending
    /// review the ask is refused. A re-ask after an accepted
    /// or declined review is a fresh ask. On Gitea the ask is
    /// the `requested_reviewers` POST, which carries no
    /// comment.
    RequestReview(RequestReviewArgs),
    /// Cancel pending review requests on a pull request. Dry-run
    /// by default; mutates only with `--live`. On OBS the cancel
    /// fails closed.
    CancelReviewRequest(CancelArgs),
    /// Merge a pull request. On OBS this accepts the submit
    /// request and forwards it to its link parent; a refused
    /// forward is reported and the accepted request stands. On
    /// Gitea the forward is resolved and validated before the
    /// merge lands, and the merged pull request is forwarded to
    /// its link parent too, unless `--no-forward` is given. The
    /// forwarded request's `.changes` entry is the original
    /// description on the OBS arm and the pull request's text on
    /// the Gitea arm, overridable with `-m` / `--forward-message`.
    /// Dry-run by default; mutates only with `--live`.
    Merge(MergeArgs),
    /// Decline a pull request. On OBS this changes the request
    /// state to declined; on Gitea it closes the pull request.
    /// Dry-run by default; mutates only with `--live`.
    Decline(LevelCommentArgs),
    /// Withdraw a pull request. On OBS this revokes the request;
    /// on Gitea it closes the pull request. Dry-run by default;
    /// mutates only with `--live`.
    Withdraw(LevelCommentArgs),
    /// Reopen a pull request. On OBS this changes a declined
    /// request back to `new`; on Gitea it reopens the closed pull
    /// request. Dry-run by default; mutates only with `--live`.
    Reopen {
        /// The pull-request handle: `obs:<id>` or
        /// `gitea:<owner>/<repo>#<number>`.
        reference: String,
    },
    /// File a submission from the working copy in the current
    /// directory: an OBS submit request from an OBS-native
    /// checkout, a Gitea pull request from a git-backed one. The
    /// checkout's backend decides; the other arm's flags are
    /// refused, except the submission text: `--title`/`--body`
    /// work on both arms, and on OBS they compose `--description`
    /// (the title as the headline, the body after a blank line).
    /// Dry-run by default; mutates only with `--live`.
    Submit(SubmitArgs),
    /// Clean the local build roots for the submit request or pull
    /// request filed from the working copy in the current
    /// directory, when that request is accepted (OBS) or merged
    /// (Gitea). The reference was recorded by `submit` in the
    /// checkout; the leaf reads the state once and wipes the
    /// roots only on `accepted`/`merged`. A request in any other
    /// state, and a checkout with nothing recorded, delete
    /// nothing. A dry run plans from the local record alone, with
    /// no server read. Dry-run by default; mutates only with `--live`.
    Cleanup,
}

/// Arguments for `pull-request submit`: the OBS arm's flags and
/// the Gitea arm's flags in one set, each arm taking its own —
/// except the submission text, which is one pair on both arms:
/// `--title`/`--body` is the pull request title and body on
/// Gitea, and on OBS it composes `--description` (the title as
/// the headline, the body after a blank line). The required flags
/// are enforced per arm, after the checkout's backend is known:
/// `--target-project` and `--changes-entry` on OBS, plus
/// `--description` or `--title`/`--body`; `--base` and `--title`
/// on Gitea. When `--repo`, `--head` and `--base` are all given,
/// the Gitea filing needs no checkout at all and works from any
/// directory.
#[derive(Debug, Args)]
pub struct SubmitArgs {
    /// The project the request targets: the devel project, or
    /// openSUSE:Factory when the source is the recorded devel
    /// project and package. OBS only; required there.
    #[arg(long)]
    target_project: Option<String>,
    /// The package in the target project. OBS only; the checkout
    /// package when unset.
    #[arg(long)]
    target_package: Option<String>,
    /// The request description: one headline of at most 160
    /// characters, then `- ` lines of at most 100 characters
    /// for staging, needs, and rebuilds; 1000 characters in all.
    /// OBS only; required there unless `--title` is given (the two
    /// are spellings of the same text — pass one, not both). Values
    /// starting with `-` are taken literally: a description may open
    /// with a `- ` bullet.
    #[arg(long, allow_hyphen_values = true)]
    description: Option<String>,
    /// The one `.changes` entry for this submission. It must name
    /// every CVE passed with `--cve`. OBS only; required there.
    /// Values starting with `-` are taken literally: a `.changes`
    /// entry starts with `- `.
    #[arg(long, allow_hyphen_values = true)]
    changes_entry: Option<String>,
    /// A CVE this submission claims to fix. Repeatable; each one
    /// must be named in `--changes-entry`. OBS only.
    #[arg(long)]
    cve: Vec<String>,
    /// Keep the source branch on accept instead of deleting it.
    /// Cleanup is the default for a home source; a non-home source
    /// is refused without this flag. OBS only.
    #[arg(long)]
    without_cleanup: bool,
    /// Allow this new hard dependency to be missing from Factory
    /// when filing: repeatable, one dep name per flag. A new hard
    /// dep with no same-named Factory package and no published
    /// binary of that name in Factory is otherwise refused at
    /// file time. OBS only.
    #[arg(long)]
    allow_missing_factory_dep: Vec<String>,
    /// Pin the filing to this checked source revision: a
    /// revision number or the expanded source md5 (`srcmd5`) of
    /// the tree that was checked. The filed request submits
    /// exactly that tree, and the filing refuses when the source
    /// has moved past it. A revision number pins a plain source
    /// only: a link/service source refuses it, so pin its
    /// expanded source md5. OBS only.
    #[arg(long)]
    source_rev: Option<String>,
    /// The repo to open the pull request in (`owner/repo`).
    /// Gitea only; the parent of the checkout's origin remote
    /// (the fork's parent, never the fork) when unset. When the
    /// checkout's origin is the target repo itself, the head comes
    /// from the checkout's `fork` remote, which must name a fork
    /// of the target.
    #[arg(long)]
    repo: Option<String>,
    /// The branch the change comes from. Gitea only; the
    /// checkout's current branch when unset. With --repo and --base
    /// given and no working copy, the head must be qualified as
    /// owner:branch — a bare head is refused.
    #[arg(long)]
    head: Option<String>,
    /// The branch the pull request targets. Gitea only; the
    /// branch the checkout tracks (its scmsync branch) when unset,
    /// else the target repo's default branch. On a `pool` repo,
    /// the `factory` branch does not take pull requests.
    #[arg(long)]
    base: Option<String>,
    /// The submission title. On Gitea the pull request title,
    /// required there; on OBS the headline of the request
    /// description, in place of `--description`: at most 160
    /// characters. Values starting with `-` are taken
    /// literally.
    #[arg(long, allow_hyphen_values = true)]
    title: Option<String>,
    /// The submission body. On Gitea the pull request body; on
    /// OBS the text after the headline in the request
    /// description, in place of `--description` together with
    /// `--title`: the headline at most 160 characters, `- ` lines
    /// of at most 100 characters, 1000 characters in all. Values
    /// starting with `-` are taken literally: the body may open
    /// with a `- ` bullet.
    #[arg(long, allow_hyphen_values = true)]
    body: Option<String>,
    /// Open the pull request as a draft. Gitea only.
    #[arg(long)]
    draft: bool,
    /// Open a second pull request for a base branch that already
    /// carries an open one by the caller: without it the Gitea
    /// arm refuses, naming the open pull request. Gitea only.
    #[arg(long)]
    allow_parallel_open: bool,
    /// Pin the filing to this checked head commit: the pull
    /// request is created only while the head branch still
    /// carries it, and a head that moves while filing closes
    /// the pull request just filed. Gitea only.
    #[arg(long)]
    expected_head_sha: Option<String>,
}

/// Arguments shared by `pull-request approve` and `pull-request
/// request-changes`.
#[derive(Debug, Args)]
pub struct ReviewActArgs {
    /// The pull-request handle: `obs:<id>` or
    /// `gitea:<owner>/<repo>#<number>`.
    reference: String,
    /// The message left with the review. Values starting with `-`
    /// are taken literally: a message may open with a `- ` bullet.
    #[arg(
        long = "comment",
        alias = "message",
        value_name = "COMMENT",
        allow_hyphen_values = true
    )]
    message: Option<String>,
    /// Pin the review to this head commit (Gitea only): the
    /// review is recorded against it server-side, and is refused
    /// when the head has moved. Best-effort: the head is read
    /// just before the review posts, so a push landing between
    /// the read and the post is not caught. Refused on an OBS ref.
    #[arg(long)]
    commit: Option<String>,
    /// Act on the review asked of this user (OBS only).
    #[arg(long)]
    user: Option<String>,
    /// Act on the review asked of this group (OBS only).
    #[arg(long)]
    group: Option<String>,
    /// Act on the review asked of this project (OBS only).
    #[arg(long)]
    project: Option<String>,
    /// Act on the review asked of this package (OBS only; needs
    /// its project).
    #[arg(long)]
    package: Option<String>,
}

/// Arguments for `pull-request comment`.
#[derive(Debug, Args)]
pub struct CommentArgs {
    /// The pull-request handle: `obs:<id>` or
    /// `gitea:<owner>/<repo>#<number>`.
    reference: String,
    /// The comment text. Values starting with `-` are taken
    /// literally: the body may open with a `- ` bullet.
    #[arg(
        long = "comment",
        alias = "body",
        value_name = "COMMENT",
        allow_hyphen_values = true
    )]
    body: String,
    /// The comment being replied to, when this is a reply (OBS
    /// only; refused on a Gitea ref).
    #[arg(long)]
    parent: Option<String>,
    /// The action and diff anchor for a new comment (OBS only;
    /// refused on a Gitea ref).
    #[command(flatten)]
    anchor: CommentAnchorArgs,
}

/// Arguments for `pull-request edit`.
#[derive(Debug, Args)]
pub struct EditArgs {
    /// The pull-request handle: `gitea:<owner>/<repo>#<number>`.
    /// An OBS handle is refused: an OBS submit request has no
    /// title or body to edit.
    reference: String,
    /// The new title. Values starting with `-` are taken
    /// literally. At least one of `--title` and `--body` is
    /// required.
    #[arg(long, allow_hyphen_values = true)]
    title: Option<String>,
    /// The new body. Values starting with `-` are taken
    /// literally: the body may open with a `- ` bullet. An empty
    /// body clears the pull request's body. At least one of
    /// `--title` and `--body` is required.
    #[arg(long, allow_hyphen_values = true)]
    body: Option<String>,
}

/// Arguments for `pull-request pr-build-status`.
#[derive(Debug, Args)]
pub struct PrBuildStatusArgs {
    /// The pull-request handle: `gitea:<owner>/<repo>#<number>`.
    /// An OBS handle is refused: the staging read is a Gitea
    /// pull-request read.
    reference: String,
    /// Deadline in seconds (at most 604800): the wait fails with
    /// a timeout past it while the verdict is PENDING. Zero
    /// judges once and returns the outcome even when it is
    /// PENDING.
    #[arg(long, default_value_t = 0)]
    deadline_secs: u64,
}

/// Arguments for `pull-request request-review`.
#[derive(Debug, Args)]
pub struct RequestReviewArgs {
    /// The pull-request handle: `obs:<id>` or
    /// `gitea:<owner>/<repo>#<number>`.
    reference: String,
    /// The reviewers to ask, repeatable; `@team` names a team
    /// (Gitea only).
    #[arg(long)]
    reviewer: Vec<String>,
    /// The reason the review is asked for (OBS only; the
    /// Gitea ask carries no comment). Required on OBS: a
    /// missing or empty reason is refused. Values starting
    /// with `-` are taken literally: a reason may open with
    /// a `- ` bullet.
    #[arg(long, allow_hyphen_values = true)]
    comment: Option<String>,
}

/// Arguments for `pull-request cancel-review-request`.
#[derive(Debug, Args)]
pub struct CancelArgs {
    /// The pull-request handle: `obs:<id>` or
    /// `gitea:<owner>/<repo>#<number>`.
    reference: String,
    /// The reviewers to cancel, repeatable; `@team` names a team.
    #[arg(long)]
    reviewer: Vec<String>,
    /// Cancel every pending review request.
    #[arg(long)]
    all: bool,
    /// With `--all`, leave these reviewers out; `@team` names a
    /// team.
    #[arg(long)]
    exclude: Vec<String>,
}

/// Arguments for `pull-request merge`.
#[derive(Debug, Args)]
pub struct MergeArgs {
    /// The pull-request handle: `obs:<id>` or
    /// `gitea:<owner>/<repo>#<number>`.
    reference: String,
    /// The message left with the merge. Values starting with `-`
    /// are taken literally: a message may open with a `- ` bullet.
    #[arg(
        long = "comment",
        alias = "message",
        value_name = "COMMENT",
        allow_hyphen_values = true
    )]
    message: Option<String>,
    /// The changes entry for the forwarded request, overriding
    /// the original description on the OBS arm and the pull
    /// request's text on the Gitea arm. Values starting with
    /// `-` are taken literally: an entry may open with a `- `
    /// bullet.
    #[arg(short = 'm', long = "forward-message", allow_hyphen_values = true)]
    forward_message: Option<String>,
    /// Allow this new hard dependency to be missing from Factory
    /// on the forward: repeatable, one dep name per flag. The
    /// forward files the same new-dep check as `request file`, so
    /// a false refusal there needs the same override.
    #[arg(long)]
    allow_missing_factory_dep: Vec<String>,
    /// The Gitea merge style (Gitea only; refused on an OBS ref).
    #[arg(long, value_parser = ["merge", "rebase", "rebase-merge", "squash", "fast-forward-only"])]
    method: Option<String>,
    /// Accept past open reviews (OBS only; refused on a Gitea ref).
    #[arg(long)]
    force: bool,
    /// Do not forward the pull request after merging it: by
    /// default a merged Gitea pull request is forwarded to its
    /// link parent. (Gitea only; refused on an OBS ref.)
    #[arg(long)]
    no_forward: bool,
    /// The base URL the OBS backend fetches the scmsync repo
    /// from; the clone URL's base when unset. Set it when the
    /// backend reaches Gitea by another name than the clone
    /// URL carries: a test instance wires the Gitea container
    /// by name (`http://geectl-gitea-live:3000`) while the
    /// clone URL names loopback, which the backend container
    /// cannot fetch. The forward's package lookup searches the
    /// base form too, and accepts a package tracked by it.
    /// Gitea only; refused on an OBS ref.
    #[arg(long)]
    scmsync_base: Option<String>,
}

/// Arguments shared by `pull-request decline` and `pull-request
/// withdraw`.
#[derive(Debug, Args)]
pub struct LevelCommentArgs {
    /// The pull-request handle: `obs:<id>` or
    /// `gitea:<owner>/<repo>#<number>`.
    reference: String,
    /// The reason for the decline or withdrawal. Values starting
    /// with `-` are taken literally: a message may open with a
    /// `- ` bullet.
    #[arg(
        long = "comment",
        alias = "message",
        value_name = "COMMENT",
        allow_hyphen_values = true
    )]
    message: Option<String>,
}

/// Arguments for `pull-request search`.
#[derive(Debug, Args)]
pub struct SearchArgs {
    /// Only this backend (`obs` or `gitea`). With no backend both
    /// arms run, OBS first then Gitea.
    #[arg(long, value_parser = ["obs", "gitea"])]
    backend: Option<String>,
    /// Only pull requests in these unified states. With none given
    /// each arm applies its own default (new/review/declined on
    /// OBS, open on Gitea). A state an arm in scope cannot produce
    /// is refused: `closed` is never produced by OBS, and no Gitea
    /// pull request can ever be `declined`, `withdrawn`,
    /// `superseded`, or `deleted` — scope the search with
    /// `--backend` to use those.
    #[arg(long, value_parser = [
        "open", "merged", "declined", "withdrawn", "closed", "superseded", "deleted",
    ])]
    state: Vec<String>,
    /// Only pull requests by this author.
    #[arg(long)]
    creator: Option<String>,
    /// Only pull requests with review requested of this login.
    /// On Gitea, only the token owner's login: the server filters
    /// review requests for the authenticated user only. On OBS, an
    /// open review addressed to the login.
    #[arg(long)]
    reviewer: Option<String>,
    /// Only pull requests with an open review addressed to one of
    /// these groups. OBS only: the Gitea arm cannot filter by
    /// group, so with `--backend gitea` — or with no backend and
    /// a Gitea client present — the search is refused; pass
    /// `--backend obs` to search OBS only.
    #[arg(long)]
    reviewer_group: Vec<String>,
    /// Only pull requests in this Gitea repo (`owner/repo`).
    /// Requires `--backend gitea`.
    #[arg(long)]
    repo: Option<String>,
    /// Only pull requests targeting this repository
    /// (`project/package` on OBS, `owner/repo` on Gitea);
    /// repeat for a target set. Without `--backend` the pairs
    /// must be valid in both namespaces: an OBS-only name is
    /// refused before either search runs, so name it scoped,
    /// as in `--backend obs --target openSUSE:Factory/geectl`.
    /// The scope is pushed to the server (with `--reviewer`
    /// on Gitea it filters the global search before
    /// read-back), so a known target set never pays for an
    /// unscoped global search. Refused together with
    /// `--repo`.
    #[arg(long)]
    target: Vec<String>,
}

/// Run a pull-request leaf with its process exit code: the
/// validate arm exits 24 on a failing verdict, every other leaf
/// exits 0. A search with `--reviewer-group` filters on the flag
/// on the search itself (OBS only).
pub fn run_pull_request(
    command: PullRequestCommand,
    debug: &Debug,
    live: bool,
    instance: Option<&str>,
    allow_history_rewrite: bool,
) -> Result<CommandOutput, GeectlError> {
    // The exit code is the validate outcome's; every other leaf
    // exits 0. The validate arm assigns it from inside its
    // client closure (see `validate_exit_code`).
    let mut exit_code = 0u8;
    let output = match command {
        PullRequestCommand::Show { reference } => {
            // Credentials resolve first: with neither arm
            // configured the call fails closed before the handle
            // parses, and an invalid handle fails as InvalidInput
            // only once credentials resolve; the arm's client
            // resolves before the read runs.
            crate::cli_arms::require_any_pull_request_arm(debug, instance)?;
            let reference: PullRequestRef = reference.parse()?;
            match &reference {
                PullRequestRef::Obs(_) => crate::cli_arms::with_obs(debug, instance, |obs| {
                    // The target-revision diagnostics live on the
                    // uniform client's debug sink, so the show path
                    // wires the CLI sink through — a client built
                    // with the default disabled sink swallows them.
                    show_with(
                        &PullRequestClient::new(Some(obs), None).with_debug(debug.clone()),
                        &reference,
                    )
                }),
                PullRequestRef::Gitea { .. } => {
                    crate::cli_arms::with_gitea(debug, instance, |gitea| {
                        show_with(&PullRequestClient::new(None, Some(gitea)), &reference)
                    })
                }
            }
        }
        PullRequestCommand::Diff { reference, xml } => {
            // Credentials resolve first: with neither arm
            // configured the call fails closed before the handle
            // parses, and an invalid handle fails as InvalidInput
            // only once credentials resolve; the arm's client
            // resolves before the --xml refusal or the read runs.
            crate::cli_arms::require_any_pull_request_arm(debug, instance)?;
            let reference: PullRequestRef = reference.parse()?;
            match &reference {
                PullRequestRef::Obs(_) => crate::cli_arms::with_obs(debug, instance, |obs| {
                    diff_with(&PullRequestClient::new(Some(obs), None), &reference, xml)
                }),
                PullRequestRef::Gitea { .. } => {
                    crate::cli_arms::with_gitea(debug, instance, |gitea| {
                        if xml {
                            return Err(GeectlError::new(
                                ErrorKind::UnsupportedFlagForBackend,
                                "--xml does not apply to a Gitea pull request: a Gitea pull request has no request XML",
                            ));
                        }
                        diff_with(&PullRequestClient::new(None, Some(gitea)), &reference, xml)
                    })
                }
            }
        }
        PullRequestCommand::Approve(args) => review_act_with(
            args,
            debug,
            live,
            instance,
            "approve",
            "approved",
            |client, reference, target, message, commit, dry_run| {
                client.approve(reference, target, message, commit, dry_run)
            },
        ),
        PullRequestCommand::RequestChanges(args) => review_act_with(
            args,
            debug,
            live,
            instance,
            "request changes on",
            "requested changes on",
            |client, reference, target, message, commit, dry_run| {
                client.request_changes(reference, target, message, commit, dry_run)
            },
        ),
        PullRequestCommand::Comment(args) => {
            crate::cli_arms::require_any_pull_request_arm(debug, instance)?;
            let reference: PullRequestRef = args.reference.parse()?;
            let dry_run = DryRun::new(!live).with_debug(debug.clone());
            match &reference {
                PullRequestRef::Obs(_) => crate::cli_arms::with_obs(debug, instance, |obs| {
                    // Auth precedes validation: the anchor
                    // validates after the client resolves.
                    let anchor = args.anchor.anchor()?;
                    let client = PullRequestClient::new(Some(obs), None);
                    let comment = client.comment(
                        &reference,
                        &args.body,
                        args.parent.as_deref(),
                        anchor.as_ref(),
                        &dry_run,
                    )?;
                    Ok(CommandOutput::new(
                        comment_payload(&reference, &comment, anchor.as_ref(), &dry_run)?,
                        comment_text(&reference, &comment, &args.body, anchor.as_ref(), &dry_run),
                    ))
                }),
                PullRequestRef::Gitea { .. } => {
                    crate::cli_arms::with_gitea(debug, instance, |gitea| {
                        let anchor = args.anchor.anchor()?;
                        let client = PullRequestClient::new(None, Some(gitea));
                        let comment = client.comment(
                            &reference,
                            &args.body,
                            args.parent.as_deref(),
                            anchor.as_ref(),
                            &dry_run,
                        )?;
                        Ok(CommandOutput::new(
                            comment_payload(&reference, &comment, anchor.as_ref(), &dry_run)?,
                            comment_text(
                                &reference,
                                &comment,
                                &args.body,
                                anchor.as_ref(),
                                &dry_run,
                            ),
                        ))
                    })
                }
            }
        }
        PullRequestCommand::Edit(args) => {
            // The handle parses after the Gitea client resolves;
            // the OBS ref is refused inside the closure — the
            // library refuses again, as enforcement.
            let dry_run = DryRun::new(!live).with_debug(debug.clone());
            crate::cli_arms::with_gitea(debug, instance, |gitea| {
                let reference: PullRequestRef = args.reference.parse()?;
                if let PullRequestRef::Obs(id) = &reference {
                    return Err(GeectlError::new(
                        ErrorKind::UnsupportedFlagForBackend,
                        format!(
                            "edit changes the title and body of a Gitea pull request; {id} is an OBS submit request"
                        ),
                    ));
                }
                let client = PullRequestClient::new(None, Some(gitea));
                let pr = client.edit(
                    &reference,
                    args.title.as_deref(),
                    args.body.as_deref(),
                    &dry_run,
                )?;
                Ok(CommandOutput::new(
                    edit_payload(&reference, &pr, &dry_run)?,
                    edit_text(&reference, &args.title, &args.body, &dry_run),
                ))
            })
        }
        PullRequestCommand::Comments { reference } => {
            crate::cli_arms::require_any_pull_request_arm(debug, instance)?;
            let reference: PullRequestRef = reference.parse()?;
            match &reference {
                PullRequestRef::Obs(_) => crate::cli_arms::with_obs(debug, instance, |obs| {
                    let client = PullRequestClient::new(Some(obs), None);
                    let comments = client.comments(&reference)?;
                    Ok(CommandOutput::new(
                        comments_payload(&reference, &comments)?,
                        comments_text(&reference, &comments),
                    ))
                }),
                PullRequestRef::Gitea { .. } => {
                    crate::cli_arms::with_gitea(debug, instance, |gitea| {
                        let client = PullRequestClient::new(None, Some(gitea));
                        let comments = client.comments(&reference)?;
                        Ok(CommandOutput::new(
                            comments_payload(&reference, &comments)?,
                            comments_text(&reference, &comments),
                        ))
                    })
                }
            }
        }
        PullRequestCommand::PrBuildStatus(args) => with_both(debug, instance, |obs, gitea| {
            crate::cli::validate_timeout_secs("--deadline-secs", args.deadline_secs, true)?;
            let reference: PullRequestRef = args.reference.parse()?;
            refuse_obs_ref(&reference, "pr-build-status")?;
            let client = PullRequestClient::new(Some(obs), Some(gitea));
            let status =
                client.build_status(&reference, &VerdictScope::default(), args.deadline_secs)?;
            Ok(CommandOutput::new(
                build_status_payload(&reference, &status)?,
                build_status_text(&reference, &status),
            ))
        }),
        PullRequestCommand::PrStaging { reference } => with_both(debug, instance, |obs, gitea| {
            let reference: PullRequestRef = reference.parse()?;
            refuse_obs_ref(&reference, "pr-staging")?;
            let client = PullRequestClient::new(Some(obs), Some(gitea));
            let staging = client.staging(&reference)?;
            Ok(CommandOutput::new(
                staging_payload(&reference, &staging)?,
                staging_text(&reference, &staging)?,
            ))
        }),
        PullRequestCommand::Validate { reference } => {
            with_gitea_try_obs(debug, instance, |obs, gitea| {
                let reference: PullRequestRef = reference.parse()?;
                refuse_obs_ref(&reference, "validate")?;
                // The tree check judges the head against the
                // base, so it carries the same recorded
                // override the filing leaves do.
                let client = PullRequestClient::new(obs, Some(gitea))
                    .with_validators(history_validators(allow_history_rewrite));
                let validation = client.validate_gitea(&reference)?;
                exit_code = validate_exit_code(validation.verdict);
                Ok(CommandOutput::new(
                    validate_payload(&reference, &validation)?,
                    validate_text(&reference, &validation)?,
                ))
            })
        }
        PullRequestCommand::RequestReview(args) => {
            crate::cli_arms::require_any_pull_request_arm(debug, instance)?;
            let reference: PullRequestRef = args.reference.parse()?;
            let dry_run = DryRun::new(!live).with_debug(debug.clone());
            match &reference {
                PullRequestRef::Obs(_) => crate::cli_arms::with_obs(debug, instance, |obs| {
                    let client = PullRequestClient::new(Some(obs), None);
                    let outcome = client.request_review(
                        &reference,
                        &args.reviewer,
                        args.comment.as_deref(),
                        &dry_run,
                    )?;
                    Ok(CommandOutput::new(
                        request_review_payload(&reference, &outcome, &dry_run)?,
                        request_review_text(&reference, &args.reviewer, &outcome, &dry_run),
                    ))
                }),
                PullRequestRef::Gitea { .. } => {
                    crate::cli_arms::with_gitea(debug, instance, |gitea| {
                        let client = PullRequestClient::new(None, Some(gitea));
                        let outcome = client.request_review(
                            &reference,
                            &args.reviewer,
                            args.comment.as_deref(),
                            &dry_run,
                        )?;
                        Ok(CommandOutput::new(
                            request_review_payload(&reference, &outcome, &dry_run)?,
                            request_review_text(&reference, &args.reviewer, &outcome, &dry_run),
                        ))
                    })
                }
            }
        }
        PullRequestCommand::CancelReviewRequest(args) => {
            crate::cli_arms::require_any_pull_request_arm(debug, instance)?;
            let reference: PullRequestRef = args.reference.parse()?;
            let dry_run = DryRun::new(!live).with_debug(debug.clone());
            match &reference {
                PullRequestRef::Obs(_) => crate::cli_arms::with_obs(debug, instance, |obs| {
                    let client = PullRequestClient::new(Some(obs), None);
                    let cancelled = client.cancel_review_request(
                        &reference,
                        &args.reviewer,
                        args.all,
                        &args.exclude,
                        &dry_run,
                    )?;
                    Ok(CommandOutput::new(
                        cancel_payload(&reference, &cancelled, &dry_run)?,
                        cancel_text(&reference, &args.reviewer, args.all, &cancelled, &dry_run),
                    ))
                }),
                PullRequestRef::Gitea { .. } => {
                    crate::cli_arms::with_gitea(debug, instance, |gitea| {
                        let client = PullRequestClient::new(None, Some(gitea));
                        let cancelled = client.cancel_review_request(
                            &reference,
                            &args.reviewer,
                            args.all,
                            &args.exclude,
                            &dry_run,
                        )?;
                        Ok(CommandOutput::new(
                            cancel_payload(&reference, &cancelled, &dry_run)?,
                            cancel_text(&reference, &args.reviewer, args.all, &cancelled, &dry_run),
                        ))
                    })
                }
            }
        }
        PullRequestCommand::Merge(args) => {
            let message = args.message.as_deref();
            let forward_message = args.forward_message.as_deref();
            // Credentials resolve first: the any-arm check fails
            // closed before the handle parses. Each merge leaf
            // resolves its clients first, then refuses its
            // backend-only options — the library refuses again, as
            // enforcement.
            crate::cli_arms::require_any_pull_request_arm(debug, instance)?;
            let reference: PullRequestRef = args.reference.parse()?;
            // The OBS arm merges with the accept-coupled forward:
            // the merge accepts and forwards after accepting, and
            // a refused forward is reported with the accepted
            // request standing. The Gitea arm validates the
            // forward before merging, then forwards the merged
            // pull request to its link parent, unless
            // `--no-forward` is given.
            match &reference {
                PullRequestRef::Obs(id) => merge_obs(
                    debug,
                    *id,
                    message,
                    args.method.as_deref(),
                    args.force,
                    args.no_forward,
                    args.scmsync_base.as_deref(),
                    forward_message,
                    &args.allow_missing_factory_dep,
                    allow_history_rewrite,
                    live,
                    instance,
                ),
                PullRequestRef::Gitea { .. } => merge_gitea(
                    debug,
                    &args.reference,
                    message,
                    args.method.as_deref(),
                    args.force,
                    args.no_forward,
                    args.scmsync_base.as_deref(),
                    forward_message,
                    &args.allow_missing_factory_dep,
                    allow_history_rewrite,
                    live,
                    instance,
                ),
            }
        }
        PullRequestCommand::Decline(args) => {
            let message = args.message.as_deref();
            level_act_with(
                args.reference,
                debug,
                live,
                instance,
                "decline",
                "declined",
                message,
                |client, reference, dry_run| client.decline(reference, message, dry_run),
            )
        }
        PullRequestCommand::Withdraw(args) => {
            let message = args.message.as_deref();
            level_act_with(
                args.reference,
                debug,
                live,
                instance,
                "withdraw",
                "withdrew",
                message,
                |client, reference, dry_run| client.withdraw(reference, message, dry_run),
            )
        }
        PullRequestCommand::Reopen { reference } => level_act_with(
            reference,
            debug,
            live,
            instance,
            "reopen",
            "reopened",
            None,
            |client, reference, dry_run| client.reopen(reference, dry_run),
        ),
        PullRequestCommand::Submit(args) => {
            submit(args, debug, live, instance, allow_history_rewrite)
        }
        PullRequestCommand::Cleanup => cleanup(debug, live, instance),
        PullRequestCommand::Search(args) => {
            // The backend parses to route to the arm; the rest of
            // the query validates after the arm's client resolves
            // for a scoped search. The unscoped search builds the
            // query after the arms are tried: each arm is optional
            // there, and with neither arm the library fails closed.
            let backend = match &args.backend {
                Some(backend) => Some(backend.parse::<PullRequestBackend>()?),
                None => None,
            };
            let reviewer_groups = &args.reviewer_group;
            match backend {
                Some(PullRequestBackend::Obs) => {
                    crate::cli_arms::with_obs(debug, instance, |obs| {
                        let (query, coordinates) = search_query(&args)?;
                        search_with(
                            &PullRequestClient::new(Some(obs), None),
                            &query,
                            reviewer_groups,
                            &coordinates,
                        )
                    })
                }
                Some(PullRequestBackend::Gitea) => {
                    crate::cli_arms::with_gitea(debug, instance, |gitea| {
                        let (query, coordinates) = search_query(&args)?;
                        search_with(
                            &PullRequestClient::new(None, Some(gitea)),
                            &query,
                            reviewer_groups,
                            &coordinates,
                        )
                    })
                }
                None => {
                    // Each arm builds lazily: an arm without
                    // credentials is skipped and the search runs
                    // on the other arm, instead of failing the
                    // whole search on the missing one. With
                    // neither arm the library fails closed naming
                    // the missing credentials. The skipped arms
                    // come back in the search result, so the
                    // payload names the arm it did not read.
                    let obs_http = UreqClient::new(Timeout::default())?.with_debug(debug.clone());
                    let gitea_http = UreqClient::new(Timeout::default())?.with_debug(debug.clone());
                    let obs = crate::cli_arms::try_obs_client(&obs_http, debug, instance)?;
                    let gitea = crate::cli_arms::try_gitea_client(&gitea_http, debug, instance)?;
                    // The gate fails when neither arm has
                    // credentials: the search cannot run at all,
                    // so it fails closed before the query
                    // validates — as a scoped search without its
                    // arm does.
                    if obs.is_none() && gitea.is_none() {
                        return Err(GeectlError::new(
                            ErrorKind::MissingCredentials,
                            format!(
                                "cannot read an OBS pull request without OBS credentials {}",
                                crate::auth::OBS_CREDENTIALS_HINT
                            ),
                        ));
                    }
                    // The query builds after the arms are tried:
                    // a bad flag fails as InvalidInput once the
                    // arms resolve, and as MissingCredentials
                    // when neither arm has credentials.
                    let (query, coordinates) = search_query(&args)?;
                    search_with(
                        &PullRequestClient::new(obs.as_ref(), gitea.as_ref()),
                        &query,
                        reviewer_groups,
                        &coordinates,
                    )
                }
            }
        }
    }?;
    Ok(output.with_exit_code(exit_code))
}

/// The search query from the flags: the backend, states,
/// creator, reviewer and repo parse, and the reviewer groups
/// validate. A scoped search calls this after its arm's client
/// resolves; the unscoped search calls it after the arms are
/// tried.
fn search_query(args: &SearchArgs) -> Result<(PullRequestSearch, String), GeectlError> {
    let backend = match &args.backend {
        Some(backend) => Some(backend.parse::<PullRequestBackend>()?),
        None => None,
    };
    let mut states = Vec::new();
    for state in &args.state {
        states.push(state.parse::<PullRequestStatus>()?);
    }
    let repo = match &args.repo {
        Some(repo) => Some(parse_gitea_repo(repo)?),
        None => None,
    };
    let mut targets = Vec::new();
    for target in &args.target {
        targets.push(parse_search_target(
            target,
            "project/package (OBS) or owner/repo (Gitea)",
        )?);
    }
    let query = PullRequestSearch {
        backend,
        states,
        creator: args.creator.clone(),
        reviewer: args.reviewer.clone(),
        repo,
        targets,
    };
    let reviewer_groups = &args.reviewer_group;
    query.validate_with_reviewer_groups(reviewer_groups)?;
    let coordinates = search_args_coordinates(args, reviewer_groups);
    Ok((query, coordinates))
}

/// One `--target` value as its exact pair: `project/package`
/// on OBS, `owner/repo` on Gitea. Exactly one slash, both
/// halves non-empty; the OBS arm validates the names again as
/// OBS names before they reach the server. `expected` is the
/// caller's spelling of the pair for the diagnostic — the
/// unified search names both namespaces, the OBS request
/// search only its own.
pub(crate) fn parse_search_target(
    target: &str,
    expected: &str,
) -> Result<(String, String), GeectlError> {
    let invalid = || {
        GeectlError::new(
            ErrorKind::InvalidInput,
            format!("invalid --target {target:?}: expected {expected}"),
        )
    };
    let (first, second) = target.split_once('/').ok_or_else(invalid)?;
    if first.is_empty() || second.is_empty() || second.contains('/') {
        return Err(invalid());
    }
    Ok((first.to_string(), second.to_string()))
}

/// Refuse an OBS handle for a Gitea-only staging read after
/// the clients resolve — the library refuses again, as
/// enforcement.
fn refuse_obs_ref(reference: &PullRequestRef, verb: &str) -> Result<(), GeectlError> {
    if let PullRequestRef::Obs(id) = reference {
        return Err(GeectlError::new(
            ErrorKind::UnsupportedFlagForBackend,
            format!("{verb} reads a Gitea pull request; {id} is an OBS submit request"),
        ));
    }
    Ok(())
}

/// Run `f` with both arms' clients: the staging reads resolve
/// the coordinates on the Gitea arm and read the build on the
/// OBS arm. Both arms need credentials — reads are always live.
fn with_both<T>(
    debug: &Debug,
    instance: Option<&str>,
    f: impl FnOnce(&ObsClient, &GiteaClient) -> Result<T, GeectlError>,
) -> Result<T, GeectlError> {
    let http = UreqClient::new(Timeout::default())?.with_debug(debug.clone());
    let obs = crate::cli_arms::obs_client_from(&http, debug, instance)?;
    let gitea = crate::cli_gitea::gitea_client(&http, debug, instance)?;
    f(&obs, &gitea)
}

/// Run `f` with the Gitea arm and the OBS arm when it is
/// configured: the tree validation resolves its target on the OBS
/// arm when one is there, and degrades to precommit semantics
/// without it — so the OBS arm is optional here, unlike the
/// staging reads, which fail closed without it. A flagged alias
/// with no OBS credentials degrades the same way: missing OBS
/// credentials are the absent optional arm, not an
/// unauthenticated client — malformed credentials still fail.
fn with_gitea_try_obs<T>(
    debug: &Debug,
    instance: Option<&str>,
    f: impl FnOnce(Option<&ObsClient>, &GiteaClient) -> Result<T, GeectlError>,
) -> Result<T, GeectlError> {
    let http = UreqClient::new(Timeout::default())?.with_debug(debug.clone());
    let gitea = crate::cli_gitea::gitea_client(&http, debug, instance)?;
    let obs = crate::cli_arms::try_obs_client_optional(&http, debug, instance)?;
    f(obs.as_ref(), &gitea)
}

/// File a submission from the working copy in the current
/// directory. The checkout opens first (a local read, no
/// credentials), and the filing goes through the library's
/// `submit_from_checkout`, which resolves the arm from the
/// checkout backend. The clients resolve before any flag
/// validation — the target is built once here after the gate;
/// the library rebuilds it when it files.
/// `--instance` selects the account on both arms: the OBS instance
/// on the OBS arm, the Gitea token on the Gitea arm; the Gitea host
/// stays the configured one.
fn submit(
    args: SubmitArgs,
    debug: &Debug,
    live: bool,
    instance: Option<&str>,
    allow_history_rewrite: bool,
) -> Result<CommandOutput, GeectlError> {
    let dry_run = DryRun::new(!live).with_debug(debug.clone());
    let filing = submit_filing(&args);
    // With --repo, --head and --base all given, the flags name
    // everything the Gitea filing needs, so submit files from
    // the flags alone and never opens a working copy: a plain
    // git clone files a pull request. With any of them missing,
    // the checkout supplies the rest, and a directory without a
    // geectl checkout record is refused as before.
    if submit_has_complete_git_flags(&filing) {
        return submit_git_from_flags(&filing, debug, instance, &dry_run, allow_history_rewrite);
    }
    let wc = if live {
        working_copy::open(&current_dir()?)
    } else {
        working_copy::open_read(&current_dir()?)
    }?;
    match wc.backend {
        Backend::Obs => {
            crate::cli_arms::with_obs(debug, instance, |obs| {
                // The flags are validated after the client
                // resolves, so an invalid flag fails as InvalidInput
                // once credentials resolve and without a network
                // read. The target is rebuilt inside
                // `submit_from_checkout`; this call only validates.
                let _ = crate::pull_request::obs_submit_target(&wc, &filing)?;
                // The freshness check's expected head resolves
                // lazily, live-only, after the source is found
                // git-backed (meta `<scmsync>` or
                // `_scmsync.obsinfo` fallback): a dry-run plan
                // reads nothing, so no resolver is wired there;
                // live, the filing path resolves the head through
                // the resolver, so a malformed `gitea_url` /
                // instance config never fails an OBS-native filing
                // that never reaches Gitea.
                let gitea_http = UreqClient::new(Timeout::default())?.with_debug(debug.clone());
                let resolve_scm_head =
                    GiteaClient::scm_head_resolver(&gitea_http, instance, debug.clone());
                // The filing path verifies the devel record for every
                // target — Factory or devel — against the Factory package
                // meta, so a dry-run plan needs credentials like a live
                // filing does: the plan never builds without them.
                // The OBS arm's warnings read the target package's pull
                // requests too, so it runs with a Gitea client when one
                // builds (token, else no client). A client that
                // does not build leaves the Gitea part off rather than
                // failing an OBS-native filing — the build error rides
                // the client, so the skipped part names the cause in
                // the JSON and the text, and in dry-run on the plan.
                let (gitea, gitea_error) =
                    match crate::cli_gitea::gitea_client(&gitea_http, debug, instance) {
                        Ok(client) => (Some(client), None),
                        Err(err) => {
                            debug.emit(&format!(
                                "decision: no Gitea client for the open-submission warnings: {err}"
                            ));
                            (None, Some(err))
                        }
                    };
                // The source-vs-base validator registry: the
                // built-ins run on every OBS-arm filing, live and
                // dry-run alike, carrying the recorded
                // `--allow-history-rewrite` override.
                let validators = history_validators(allow_history_rewrite);
                let client = PullRequestClient::new(Some(obs), None)
                    .with_debug(debug.clone())
                    .with_open_pr_reader(gitea.as_ref().map(|g| g as &dyn OpenPrReader))
                    .with_gitea_client_error(gitea_error)
                    .with_scm_head_resolver(if live { Some(&resolve_scm_head) } else { None })
                    .with_validators(validators);
                let outcome = client.submit_from_checkout(&wc, &filing, None, None, &dry_run)?;
                record_submitted_request(&wc.root, &outcome.submitted);
                Ok(CommandOutput::new(
                    submit_payload(
                        &outcome.submitted,
                        &outcome.warnings,
                        &outcome.warnings_skipped,
                        &dry_run,
                    )?,
                    submit_text(
                        &outcome.target,
                        &outcome.submitted,
                        &outcome.warnings,
                        &outcome.warnings_skipped,
                        &dry_run,
                    ),
                ))
            })
        }
        Backend::Git => {
            let (base, instances) = gitea_instance()?;
            // The token is resolved once, alias-aware, and shared
            // by the API client and the pre-filing fetch, so the
            // two can never disagree (a plain-vars client against
            // an alias-vars fetch, or the reverse). The fetch runs
            // only live; in dry-run the token serves the client
            // alone. A missing token fails closed before any
            // backend is contacted, in dry-run as in live runs; a
            // half-configured or malformed token fails here, in
            // dry-run too. The base and the flags validate after
            // it: auth precedes validation, in both modes.
            let token = gitea_token_for(&base, &instances, instance)?;
            refuse_history_rewrite_on_gitea_submit(allow_history_rewrite)?;
            let http = UreqClient::new(Timeout::default())?.with_debug(debug.clone());
            let gitea = GiteaClient::with_base(
                &http,
                &base,
                Credentials::Bearer {
                    token: token.clone(),
                },
            )?
            .with_debug(debug.clone());
            // The base validates after the token: a configured
            // base with a path is the base's own error. The flags
            // validate after it too, as on the OBS arm: the target
            // build's first phase validates the flags and the
            // origin host against the base. The parts are rebuilt
            // inside `submit_from_checkout`; this call only
            // validates.
            validate_gitea_base(&base)?;
            let _ = crate::pull_request::git_submit_parts(Some(&wc), &filing, &base)?;
            // The SSH key rides along when one is configured, so
            // a submit from an SSH-origin checkout authenticates
            // with it; a misconfigured key fails closed here, like
            // the token does. Live only: the fetch runs live, so a
            // dry-run plan must not fail on a key it never uses.
            let ssh_key = if live {
                crate::cli_working_copy::gitea_ssh_key_path(instance, &instances)?
            } else {
                None
            };
            let client = PullRequestClient::new(None, Some(&gitea)).with_debug(debug.clone());
            let outcome = client.submit_from_checkout(
                &wc,
                &filing,
                Some(&token),
                ssh_key.as_deref(),
                &dry_run,
            )?;
            record_submitted_pull_request(&wc.root, &outcome.submitted);
            Ok(CommandOutput::new(
                submit_payload(
                    &outcome.submitted,
                    &outcome.warnings,
                    &outcome.warnings_skipped,
                    &dry_run,
                )?,
                submit_text(
                    &outcome.target,
                    &outcome.submitted,
                    &outcome.warnings,
                    &outcome.warnings_skipped,
                    &dry_run,
                ),
            ))
        }
    }
}

/// Whether the filing names the whole Gitea target: `--repo`,
/// `--head` and `--base` all given. Only then does submit file
/// from the flags alone, with no working copy.
fn submit_has_complete_git_flags(filing: &SubmitFiling) -> bool {
    filing.repo.is_some() && filing.head.is_some() && filing.base.is_some()
}

/// Open a Gitea pull request from the flags alone, with no
/// working copy: the `--repo`/`--head`/`--base` filing, planned
/// or filed like the checkout path's Git arm but without the
/// checkout — no origin fetch, no SSH key (nothing fetches),
/// and no submitted-PR record (there is no checkout record to
/// write it to). The token resolves before the flags validate,
/// as on the checkout path.
fn submit_git_from_flags(
    filing: &SubmitFiling,
    debug: &Debug,
    instance: Option<&str>,
    dry_run: &DryRun,
    allow_history_rewrite: bool,
) -> Result<CommandOutput, GeectlError> {
    let (base, instances) = gitea_instance()?;
    // The token resolves before any flag validation: auth
    // precedes validation, in both modes. The token serves the
    // client alone: there is no fetch, so no SSH key rides
    // along. A missing token fails closed before any backend is
    // contacted, in dry-run as in live runs; a half-configured
    // or malformed token fails here, in dry-run too.
    let token = gitea_token_for(&base, &instances, instance)?;
    refuse_history_rewrite_on_gitea_submit(allow_history_rewrite)?;
    let http = UreqClient::new(Timeout::default())?.with_debug(debug.clone());
    let gitea = GiteaClient::with_base(
        &http,
        &base,
        Credentials::Bearer {
            token: token.clone(),
        },
    )?
    .with_debug(debug.clone());
    // The base and the flags validate after the token: a
    // configured base with a path is the base's own error, and
    // the target build's first phase validates the flags and
    // the origin host against the base. The parts are rebuilt
    // inside `submit_git_from_flags`; this call only validates
    // — including the bare-head refusal, so a live filing with
    // a bare head and a token reports the bare head.
    validate_gitea_base(&base)?;
    let _ = crate::pull_request::git_submit_parts(None, filing, &base)?;
    let client = PullRequestClient::new(None, Some(&gitea)).with_debug(debug.clone());
    let outcome = client.submit_git_from_flags(filing, dry_run)?;
    Ok(CommandOutput::new(
        submit_payload(
            &outcome.submitted,
            &outcome.warnings,
            &outcome.warnings_skipped,
            dry_run,
        )?,
        submit_text(
            &outcome.target,
            &outcome.submitted,
            &outcome.warnings,
            &outcome.warnings_skipped,
            dry_run,
        ),
    ))
}

/// The validator registry a pull-request leaf judges a
/// submission with: the built-ins carrying the recorded
/// `--allow-history-rewrite` override, the same one mechanism
/// the filing leaves record — submit's OBS arm, both merge
/// forwards, and the tree validate all build it here.
fn history_validators(allow_history_rewrite: bool) -> ValidatorRegistry {
    ValidatorRegistry::new().with_overrides(ValidationOverrides {
        history_rewrite_allowed: allow_history_rewrite,
        ..ValidationOverrides::default()
    })
}

/// Refuse `--allow-history-rewrite` on a Gitea submit: filing
/// a pull request runs no source-vs-base check, so the flag
/// would record a decision nothing judges. The OBS arm
/// records it at filing; on Gitea the leaves that judge the
/// tree are `pull-request validate` and the merge forward.
/// Refuse `--allow-history-rewrite` with `--no-forward` on a
/// Gitea merge: with no forward there is no preflight and no
/// source-vs-base check, so the flag would record a decision
/// nothing judges while the merge lands. Record it on
/// `pull-request validate`, or merge with the forward.
fn refuse_history_rewrite_without_forward(
    no_forward: bool,
    allow_history_rewrite: bool,
) -> Result<(), GeectlError> {
    if no_forward && allow_history_rewrite {
        return Err(GeectlError::new(
            ErrorKind::UnsupportedFlagForBackend,
            "--allow-history-rewrite does not apply with --no-forward: a Gitea merge without the forward runs no source-vs-base check — record it on pull-request validate, or merge with the forward where the tree is judged",
        ));
    }
    Ok(())
}

fn refuse_history_rewrite_on_gitea_submit(allow_history_rewrite: bool) -> Result<(), GeectlError> {
    if allow_history_rewrite {
        return Err(GeectlError::new(
            ErrorKind::UnsupportedFlagForBackend,
            "--allow-history-rewrite does not apply to a Gitea submit: filing a pull request runs no source-vs-base check — record it on pull-request validate or merge, where the tree is judged",
        ));
    }
    Ok(())
}

/// The submit flags as the backend-neutral filing the library
/// files from the checkout: the same fields, without the CLI
/// parsing around them.
fn submit_filing(args: &SubmitArgs) -> SubmitFiling {
    SubmitFiling {
        target_project: args.target_project.clone(),
        target_package: args.target_package.clone(),
        description: args.description.clone(),
        changes_entry: args.changes_entry.clone(),
        cve: args.cve.clone(),
        without_cleanup: args.without_cleanup,
        allow_missing_factory_deps: args.allow_missing_factory_dep.clone(),
        source_rev: args.source_rev.clone(),
        repo: args.repo.clone(),
        head: args.head.clone(),
        base: args.base.clone(),
        title: args.title.clone(),
        body: args.body.clone(),
        draft: args.draft,
        allow_parallel_open: args.allow_parallel_open,
        expected_head_sha: args.expected_head_sha.clone(),
    }
}

/// The current directory: the checkout root for `submit`, like
/// the working-copy leaves.
fn current_dir() -> Result<std::path::PathBuf, GeectlError> {
    std::env::current_dir().map_err(|e| {
        GeectlError::new(
            ErrorKind::InternalError,
            format!("failed to read the current directory: {e}"),
        )
    })
}

/// The configured Gitea instance URL and the config file's
/// `[instances]` table, for the alias-aware token resolution.
/// Config only — no credentials are read here. The token
/// resolution that follows reads the flagged alias's variables;
/// the target build (flag validation, origin-host check) runs
/// after it. The base is the effective Gitea URL, not
/// the flagged alias's URL: the submit arm is dual-backend like
/// the working-copy leaves — the alias URL names the OBS host,
/// while the checkout's origin lives on the Gitea host — so the
/// alias URL as the base would fail the origin-host check and
/// withhold the token and key from the real origin. The flag still
/// selects the alias's token variables (see `gitea_token_for`).
fn gitea_instance() -> Result<(String, Vec<(String, String)>), GeectlError> {
    let path = config::config_path()?;
    let file_config = config::load_config_at(&path)?;
    let base = config::gitea_base_url(&file_config)?;
    Ok((base, file_config.instances))
}

/// The Gitea token for `base`: with `--instance`, strictly the
/// flagged alias's variables (see `resolve_gitea_for_instance`) —
/// the flag selects the account the filing authenticates as; the
/// host stays `base`. Without it, alias-aware by URL: the matching
/// alias's variables from `[instances]` when one matches, else the
/// plain variables (see `resolve_gitea_bearer_for_url`). The one
/// resolution the submit arm shares between its API client and its
/// pre-filing fetch.
/// The Gitea token for the submit: resolved once, alias-aware,
/// for the API client and the pre-filing fetch. A missing token
/// fails closed before any backend is contacted, in dry-run as in
/// live runs; a half-configured or malformed token fails here, in
/// dry-run too.
fn gitea_token_for(
    base: &str,
    instances: &[(String, String)],
    instance: Option<&str>,
) -> Result<SecretValue, GeectlError> {
    // The alias is validated before the strict resolution below:
    // an unknown alias must fail as unknown-instance even when
    // nothing is configured — otherwise the refusal would match
    // first and hide the typoed alias.
    if let Some(alias) = instance {
        let _ = crate::auth::url_for_alias(instances, alias)?;
    }
    let credentials = dispatch_for_call(
        instance,
        |alias| EnvGiteaAuth::credentials_for_instance(alias, instances),
        || EnvGiteaAuth::credentials_for_url(base, base, instances),
    )?;
    match credentials {
        Credentials::Bearer { token } => Ok(token),
        _ => Err(GeectlError::new(
            ErrorKind::MissingCredentials,
            "no Gitea token configured (GEECTL_GITEA_TOKEN or GEECTL_GITEA_TOKEN_FILE)",
        )),
    }
}

/// The review target for an act: `None` when no target flag
/// was given (the review asked of the acting user), else the
/// target the flags name. Built after the arm's client resolves,
/// so an invalid flag fails as InvalidInput once credentials
/// resolve.
fn review_target(
    user: Option<&str>,
    group: Option<&str>,
    project: Option<&str>,
    package: Option<&str>,
) -> Result<Option<ReviewTarget>, GeectlError> {
    match (user, group, project, package) {
        (None, None, None, None) => Ok(None),
        _ => Ok(Some(ReviewTarget::new(user, group, project, package)?)),
    }
}

/// One review act (`approve` / `request-changes`) through the
/// uniform client: the any-arm check fails closed before the handle
/// parses; the target and the --commit refusal validate after the
/// arm's client resolves.
#[allow(clippy::too_many_arguments)]
fn review_act_with(
    args: ReviewActArgs,
    debug: &Debug,
    live: bool,
    instance: Option<&str>,
    present: &str,
    past: &str,
    act: impl FnOnce(
        &PullRequestClient,
        &PullRequestRef,
        Option<&ReviewTarget>,
        Option<&str>,
        Option<&str>,
        &DryRun,
    ) -> Result<Option<ReviewOpinion>, GeectlError>,
) -> Result<CommandOutput, GeectlError> {
    // Credentials resolve first: the any-arm check fails closed
    // before the handle parses. The --commit refusal and the review
    // target validate after the arm's client resolves — the library
    // refuses again, as enforcement.
    crate::cli_arms::require_any_pull_request_arm(debug, instance)?;
    let reference: PullRequestRef = args.reference.parse()?;
    let dry_run = DryRun::new(!live).with_debug(debug.clone());
    match &reference {
        PullRequestRef::Obs(_) => crate::cli_arms::with_obs(debug, instance, |obs| {
            // A `--commit` pin is Gitea-only (see
            // `PullRequestClient::commit_pin_supported`): refuse it
            // on an OBS ref after the client resolves, like the
            // merge leaf refuses its backend-only options.
            if let Some(commit) = args.commit.as_deref()
                && !PullRequestClient::commit_pin_supported(&reference)
            {
                return Err(GeectlError::new(
                    ErrorKind::UnsupportedFlagForBackend,
                    format!(
                        "--commit {commit} does not apply to a submit request: OBS reviews are not pinned to a commit"
                    ),
                ));
            }
            let target = review_target(
                args.user.as_deref(),
                args.group.as_deref(),
                args.project.as_deref(),
                args.package.as_deref(),
            )?;
            let client = PullRequestClient::new(Some(obs), None);
            let opinion = act(
                &client,
                &reference,
                target.as_ref(),
                args.message.as_deref(),
                args.commit.as_deref(),
                &dry_run,
            )?;
            Ok(CommandOutput::new(
                review_act_payload(&reference, &opinion, args.commit.as_deref(), &dry_run)?,
                review_act_text(
                    present,
                    past,
                    &reference,
                    &opinion,
                    args.message.as_deref(),
                    args.commit.as_deref(),
                    &dry_run,
                ),
            ))
        }),
        PullRequestRef::Gitea { .. } => crate::cli_arms::with_gitea(debug, instance, |gitea| {
            if let Some(commit) = args.commit.as_deref()
                && !PullRequestClient::commit_pin_supported(&reference)
            {
                return Err(GeectlError::new(
                    ErrorKind::UnsupportedFlagForBackend,
                    format!(
                        "--commit {commit} does not apply to a submit request: OBS reviews are not pinned to a commit"
                    ),
                ));
            }
            let target = review_target(
                args.user.as_deref(),
                args.group.as_deref(),
                args.project.as_deref(),
                args.package.as_deref(),
            )?;
            let client = PullRequestClient::new(None, Some(gitea));
            let opinion = act(
                &client,
                &reference,
                target.as_ref(),
                args.message.as_deref(),
                args.commit.as_deref(),
                &dry_run,
            )?;
            Ok(CommandOutput::new(
                review_act_payload(&reference, &opinion, args.commit.as_deref(), &dry_run)?,
                review_act_text(
                    present,
                    past,
                    &reference,
                    &opinion,
                    args.message.as_deref(),
                    args.commit.as_deref(),
                    &dry_run,
                ),
            ))
        }),
    }
}

/// The payload for a review act: the reference, the recorded
/// opinion (`null` in dry-run), and `dry_run`, plus the plan in
/// dry-run, like the request group's act payloads.
fn review_act_payload(
    reference: &PullRequestRef,
    opinion: &Option<ReviewOpinion>,
    commit: Option<&str>,
    dry_run: &DryRun,
) -> Result<Value, GeectlError> {
    let mut payload = json!({
        "reference": reference.to_string(),
        "review": match opinion {
            Some(opinion) => payload_json(opinion)?,
            None => Value::Null,
        },
        "commit": commit,
        "dry_run": dry_run.enabled(),
    });
    add_plan(&mut payload, dry_run);
    Ok(payload)
}

/// The text for a review act: the reference first (the coordinate
/// echo), then the recorded reviewer in live mode, the message
/// when one was given.
fn review_act_text(
    present: &str,
    past: &str,
    reference: &PullRequestRef,
    opinion: &Option<ReviewOpinion>,
    message: Option<&str>,
    commit: Option<&str>,
    dry_run: &DryRun,
) -> String {
    let mut text = match (dry_run.enabled(), opinion) {
        (true, _) => format!("dry-run: would {present} {reference}"),
        (false, Some(opinion)) => format!("{past} {reference} as {}", opinion.reviewer),
        (false, None) => format!("{past} {reference}"),
    };
    if let Some(message) = message
        && !message.is_empty()
    {
        text.push_str(&format!(" — {message}"));
    }
    if let Some(commit) = commit {
        text.push_str(&format!(" at {commit}"));
    }
    text
}

/// Merge an OBS submit request: accept it, then forward it to
/// its link parent. The merge stands on its own: once it lands,
/// the request is accepted, and a forward that is refused — or
/// fails any other way — is reported with the work left queued
/// in the devel project. Nothing is declined on a refusal. When
/// no submit action has a link parent, no forward happens. The
/// forwarded `.changes` entry is the original request's
/// description, as with `request accept`, overridable with
/// `-m` / `--forward-message`. The merge, forward, and cleanup all
/// run in the library ([`PullRequestClient::merge_with_forward`]);
/// this leaf renders the outcome.
#[allow(clippy::too_many_arguments)]
fn merge_obs(
    debug: &Debug,
    id: u64,
    message: Option<&str>,
    method: Option<&str>,
    force: bool,
    no_forward: bool,
    scmsync_base: Option<&str>,
    forward_message: Option<&str>,
    allow_missing_factory_dep: &[String],
    allow_history_rewrite: bool,
    live: bool,
    instance: Option<&str>,
) -> Result<CommandOutput, GeectlError> {
    let dry_run = DryRun::new(!live).with_debug(debug.clone());
    let reference = PullRequestRef::Obs(id);
    crate::cli_arms::with_obs(debug, instance, |obs| {
        // Backend-only options refuse after the client resolves:
        // --method, --no-forward and --scmsync-base belong to a
        // Gitea pull request — the library refuses again, as
        // enforcement.
        if let Some(method) = method {
            return Err(GeectlError::new(
                ErrorKind::UnsupportedFlagForBackend,
                format!(
                    "--method {method} does not apply to an OBS submit request: OBS has no merge style"
                ),
            ));
        }
        if no_forward {
            return Err(GeectlError::new(
                ErrorKind::UnsupportedFlagForBackend,
                "--no-forward does not apply to an OBS submit request: the merge always forwards after accepting",
            ));
        }
        if scmsync_base.is_some() {
            return Err(GeectlError::new(
                ErrorKind::UnsupportedFlagForBackend,
                "--scmsync-base does not apply to an OBS submit request: it belongs to a Gitea pull request",
            ));
        }
        // The source-vs-base validator registry: the built-ins run
        // on the accept-coupled forward, live and dry-run alike,
        // carrying the recorded `--allow-history-rewrite`
        // override the forward re-judges with.
        let validators = history_validators(allow_history_rewrite);
        let client = PullRequestClient::new(Some(obs), None)
            .with_debug(debug.clone())
            .with_validators(validators);
        let outcome = client.merge_with_forward(
            &reference,
            &MergeOptions {
                comment: message,
                method: None,
                force,
                forward: true,
                forward_message,
                allow_missing_factory_deps: allow_missing_factory_dep,
                scmsync_base: None,
            },
            &dry_run,
        )?;
        // The merge renderers take the act outcome from the
        // merge outcome: the status, plus a re-read failure
        // folded in, so a landed merge never reads as failed.
        let act = ActOutcome {
            status: outcome.status,
            reread_error: outcome.reread_error.clone(),
        };
        let mut payload = level_act_payload(&reference, &act, &dry_run)?;
        let mut text = level_act_text("merge", "merged", &reference, &act, message, &dry_run);
        let CommandOutput {
            payload: cleanup_payload,
            text: cleanup_text,
            ..
        } = merge_cleanup_render(&reference, &outcome, &dry_run);
        if let Value::Object(map) = &mut payload {
            map.insert("cleanup".to_string(), cleanup_payload);
        }
        if !cleanup_text.is_empty() {
            text.push_str(&format!("; {cleanup_text}"));
        }
        if !live {
            let mut forward_note = match forward_message {
                Some(entry) => format!(" with changes entry: {entry}"),
                None => String::new(),
            };
            if allow_history_rewrite {
                forward_note.push_str(" with --allow-history-rewrite recorded for the forward");
            }
            if let Value::Object(map) = &mut payload
                && let Some(Value::Array(plan)) = map.get_mut("plan")
            {
                plan.push(Value::String(format!(
                    "[dry-run] would: forward request {id} after merge{forward_note}"
                )));
            }
            text.push_str(&format!("; would forward after merge{forward_note}"));
            return Ok(CommandOutput::new(payload, text));
        }
        // Live: the merge landed and the forward ran with it.
        let MergeForwardOutcome::Obs(forward) = &outcome.forward else {
            return Err(GeectlError::new(
                ErrorKind::InternalError,
                format!(
                    "merge_with_forward on {reference} returned no OBS forward outcome: {:?}",
                    outcome.forward
                ),
            ));
        };
        if let Value::Object(map) = &mut payload {
            map.insert(
                "forward".to_string(),
                crate::cli_request::forward_json(forward, &dry_run),
            );
        }
        text.push_str(&format!(
            "; {}",
            crate::cli_request::forward_text(forward, &dry_run)
        ));
        Ok(CommandOutput::new(payload, text))
    })
}

/// Merge a Gitea pull request and forward it to its link parent,
/// unless `--no-forward` is given. Both arms are resolved and
/// validated before the merge lands (see
/// [`PullRequestClient::merge_with_forward`]); a forward refusal
/// after the merge reports the refusal and changes nothing — the
/// merge already landed. After the merge lands, the branch home
/// the pull request came from is cleaned up like the OBS arm's.
/// A cleanup that cannot run is reported, never an error. In
/// dry-run nothing merges, so nothing is forwarded either — the
/// plan notes the forward that would follow the merge.
#[allow(clippy::too_many_arguments)]
fn merge_gitea(
    debug: &Debug,
    reference: &str,
    message: Option<&str>,
    method: Option<&str>,
    force: bool,
    no_forward: bool,
    scmsync_base: Option<&str>,
    forward_message: Option<&str>,
    allow_missing_factory_dep: &[String],
    allow_history_rewrite: bool,
    live: bool,
    instance: Option<&str>,
) -> Result<CommandOutput, GeectlError> {
    let dry_run = DryRun::new(!live).with_debug(debug.clone());
    let reference: PullRequestRef = reference.parse()?;
    // The merge's own arm is Gitea; the OBS client only verifies
    // the forward, so it is optional — with no OBS credentials the
    // library skips the forward preflight in dry-run and fails
    // closed live. A credential resolution error still fails the
    // merge before anything runs.
    let http = UreqClient::new(Timeout::default())?.with_debug(debug.clone());
    let obs = crate::cli_arms::try_obs_client(&http, debug, instance)?;
    crate::cli_arms::with_gitea(debug, instance, |gitea| {
        // --force refuses after the client resolves: the merge
        // API takes no force flag — the library refuses again,
        // as enforcement. The --method parses here too, so a bad
        // method fails as InvalidInput once credentials resolve.
        if force {
            return Err(GeectlError::new(
                ErrorKind::UnsupportedFlagForBackend,
                "--force does not apply to a Gitea pull request: the merge API takes no force flag",
            ));
        }
        refuse_history_rewrite_without_forward(no_forward, allow_history_rewrite)?;
        let method = match method {
            Some(method) => Some(method.parse::<GiteaMergeMethod>()?),
            None => None,
        };
        // The source-vs-base validator registry: the built-ins run
        // on the merge's forward, live and dry-run alike,
        // carrying the recorded `--allow-history-rewrite`
        // override the forward re-judges with.
        let validators = history_validators(allow_history_rewrite);
        let client = PullRequestClient::new(obs.as_ref(), Some(gitea))
            .with_debug(debug.clone())
            .with_validators(validators);
        let outcome = client.merge_with_forward(
            &reference,
            &MergeOptions {
                comment: message,
                method,
                force: false,
                forward: !no_forward,
                forward_message,
                allow_missing_factory_deps: allow_missing_factory_dep,
                scmsync_base,
            },
            &dry_run,
        )?;
        // The merge renderers take the act outcome from the
        // merge outcome: the status, plus a re-read failure
        // folded in, so a landed merge never reads as failed.
        let act = ActOutcome {
            status: outcome.status,
            reread_error: outcome.reread_error.clone(),
        };
        let mut payload = level_act_payload(&reference, &act, &dry_run)?;
        let mut text = level_act_text("merge", "merged", &reference, &act, message, &dry_run);
        let CommandOutput {
            payload: cleanup_payload,
            text: cleanup_text,
            ..
        } = merge_cleanup_render(&reference, &outcome, &dry_run);
        if let Value::Object(map) = &mut payload {
            map.insert("cleanup".to_string(), cleanup_payload);
        }
        if !cleanup_text.is_empty() {
            text.push_str(&format!("; {cleanup_text}"));
        }
        if no_forward {
            return Ok(CommandOutput::new(payload, text));
        }
        if !live {
            let mut forward_note = match forward_message {
                Some(entry) => format!(" with changes entry: {entry}"),
                None => String::new(),
            };
            if allow_history_rewrite {
                forward_note.push_str(" with --allow-history-rewrite recorded for the forward");
            }
            if let Value::Object(map) = &mut payload
                && let Some(Value::Array(plan)) = map.get_mut("plan")
            {
                plan.push(Value::String(format!(
                    "[dry-run] would: forward {reference} after merge{forward_note}"
                )));
                if matches!(
                    outcome.forward,
                    MergeForwardOutcome::Planned {
                        preflight_skipped: true
                    }
                ) {
                    plan.push(Value::String(
                                "[dry-run] note: forward preflight skipped: no OBS credentials, so the forward was not verified".to_string(),
                            ));
                }
            }
            text.push_str(&format!("; would forward after merge{forward_note}"));
            return Ok(CommandOutput::new(payload, text));
        }
        // Live: the merge landed and the forward ran with it.
        let MergeForwardOutcome::Gitea(action) = &outcome.forward else {
            return Err(GeectlError::new(
                ErrorKind::InternalError,
                format!(
                    "merge_with_forward on {reference} returned no Gitea forward outcome: {:?}",
                    outcome.forward
                ),
            ));
        };
        if let Value::Object(map) = &mut payload {
            map.insert(
                "forward".to_string(),
                json!({
                    "actions": [crate::cli_request::forward_action_json(action, &dry_run)],
                    "dry_run": false,
                }),
            );
        }
        text.push_str(&format!(
            "; {}",
            crate::cli_request::forward_action_text(action, &dry_run)
        ));
        Ok(CommandOutput::new(payload, text))
    })
}

/// Render the merge-time cleanup outcome as payload and text, on
/// either arm: the OBS arm renders through the accept-time
/// cleanup's shape, the Gitea arm through its own, and a cleanup
/// that did not run at all renders the error payload with the
/// one-line text — like the two arms' accept-time cleanups did
/// before the library owned the merge.
fn merge_cleanup_render(
    reference: &PullRequestRef,
    outcome: &MergeOutcome,
    dry_run: &DryRun,
) -> CommandOutput {
    match &outcome.cleanup {
        MergeCleanupOutcome::NotRun { error } => {
            let id = match reference {
                PullRequestRef::Obs(id) => crate::cli_request::request_id_json(&id.to_string()),
                PullRequestRef::Gitea { .. } => Value::String(reference.to_string()),
            };
            CommandOutput::new(
                json!({
                    "id": id,
                    "dry_run": dry_run.enabled(),
                    "outcomes": [],
                    "error": error,
                }),
                "branch cleanup not run".to_string(),
            )
        }
        MergeCleanupOutcome::Obs(cleanup) => CommandOutput::new(
            crate::cli_request::accept_cleanup_json(cleanup, dry_run, &outcome.cleanup_plan),
            crate::cli_request::accept_cleanup_text(cleanup, dry_run),
        ),
        MergeCleanupOutcome::Gitea {
            reference,
            outcomes,
        } => CommandOutput::new(
            merge_gitea_cleanup_json(reference, outcomes, dry_run, &outcome.cleanup_plan),
            merge_gitea_cleanup_text(outcomes, dry_run),
        ),
    }
}

/// The Gitea-arm merge-time cleanup as JSON: the pull-request
/// reference, one outcome for the resolved branch home, and the
/// dry-run plan when dry-running. Mirrors the OBS arm's
/// `accept_cleanup` payload, with the reference in place of the
/// request id.
fn merge_gitea_cleanup_json(
    reference: &str,
    outcomes: &[AcceptCleanupOutcome],
    dry_run: &DryRun,
    plan: &[String],
) -> Value {
    let mut payload = json!({
        "id": reference,
        "dry_run": dry_run.enabled(),
        "outcomes": outcomes
            .iter()
            .map(|outcome| json!({
                "source": format!("{}/{}", outcome.source_project, outcome.source_package),
                "package": crate::cli_request::cleanup_step_json(&outcome.package),
                "project": crate::cli_request::cleanup_step_json(&outcome.project),
            }))
            .collect::<Vec<_>>(),
    });
    crate::plan::add_plan_lines(&mut payload, dry_run, plan);
    payload
}

/// The Gitea-arm merge-time cleanup as text: silent when the
/// outcome was a plain no-marker skip — most merges are not branch
/// merges — and when nothing was resolved at all. The payload
/// records every outcome either way.
fn merge_gitea_cleanup_text(outcomes: &[AcceptCleanupOutcome], dry_run: &DryRun) -> String {
    let reportable: Vec<_> = outcomes
        .iter()
        .filter(|outcome| outcome.package.report_in_text())
        .collect();
    if reportable.is_empty() {
        return String::new();
    }
    let mut text = if dry_run.enabled() {
        "dry-run: branch cleanup:".to_string()
    } else {
        "branch cleanup:".to_string()
    };
    for outcome in reportable {
        text.push('\n');
        text.push_str(&crate::cli_request::branch_cleanup_line(
            &outcome.source_project,
            &outcome.source_package,
            &outcome.package,
            &outcome.project,
            dry_run,
        ));
    }
    text
}

/// One pull-request-level act (`merge` / `decline` / `withdraw` /
/// `reopen`) through the uniform client: the handle parses after the
/// any-arm credential resolution, like `show`.
#[allow(clippy::too_many_arguments)]
fn level_act_with(
    reference: String,
    debug: &Debug,
    live: bool,
    instance: Option<&str>,
    present: &str,
    past: &str,
    message: Option<&str>,
    act: impl FnOnce(&PullRequestClient, &PullRequestRef, &DryRun) -> Result<ActOutcome, GeectlError>,
) -> Result<CommandOutput, GeectlError> {
    crate::cli_arms::require_any_pull_request_arm(debug, instance)?;
    let reference: PullRequestRef = reference.parse()?;
    let dry_run = DryRun::new(!live).with_debug(debug.clone());
    match &reference {
        PullRequestRef::Obs(_) => crate::cli_arms::with_obs(debug, instance, |obs| {
            let client = PullRequestClient::new(Some(obs), None);
            let outcome = act(&client, &reference, &dry_run)?;
            Ok(CommandOutput::new(
                level_act_payload(&reference, &outcome, &dry_run)?,
                level_act_text(present, past, &reference, &outcome, message, &dry_run),
            ))
        }),
        PullRequestRef::Gitea { .. } => crate::cli_arms::with_gitea(debug, instance, |gitea| {
            let client = PullRequestClient::new(None, Some(gitea));
            let outcome = act(&client, &reference, &dry_run)?;
            Ok(CommandOutput::new(
                level_act_payload(&reference, &outcome, &dry_run)?,
                level_act_text(present, past, &reference, &outcome, message, &dry_run),
            ))
        }),
    }
}

/// The payload for a pull-request-level act: the reference, the
/// unified status after the act (`null` in dry-run and when the
/// re-read failed), the re-read failure when the act landed but
/// the status could not be re-read (`null` otherwise), and
/// `dry_run`, plus the plan in dry-run, like the request group's
/// act payloads.
fn level_act_payload(
    reference: &PullRequestRef,
    outcome: &ActOutcome,
    dry_run: &DryRun,
) -> Result<Value, GeectlError> {
    let mut payload = json!({
        "reference": reference.to_string(),
        "status": match outcome.status {
            Some(status) => Value::String(status.as_str().to_string()),
            None => Value::Null,
        },
        "reread_error": match &outcome.reread_error {
            Some(err) => Value::String(err.clone()),
            None => Value::Null,
        },
        "dry_run": dry_run.enabled(),
    });
    add_plan(&mut payload, dry_run);
    Ok(payload)
}

/// The text for a pull-request-level act: the reference first
/// (the coordinate echo), then the status after the act in live
/// mode, the message when one was given — and when the act
/// landed but the status could not be re-read, the note saying
/// so, so the act never reads as failed.
fn level_act_text(
    present: &str,
    past: &str,
    reference: &PullRequestRef,
    outcome: &ActOutcome,
    message: Option<&str>,
    dry_run: &DryRun,
) -> String {
    let mut text = match (dry_run.enabled(), outcome.status, &outcome.reread_error) {
        (true, _, _) => format!("dry-run: would {present} {reference}"),
        (false, Some(status), _) => format!("{past} {reference} (now {})", status.as_str()),
        (false, None, Some(err)) => {
            format!("{past} {reference}, but the status could not be re-read: {err}")
        }
        (false, None, None) => format!("{past} {reference}"),
    };
    if let Some(message) = message
        && !message.is_empty()
    {
        text.push_str(&format!(" — {message}"));
    }
    text
}

/// The payload for a comment: the reference, the created comment
/// (`null` in dry-run), the anchor it was created with, whether
/// its landing was verified by the re-read, and `dry_run`, plus
/// the plan in dry-run.
fn comment_payload(
    reference: &PullRequestRef,
    comment: &Option<ReviewComment>,
    anchor: Option<&CommentAnchor>,
    dry_run: &DryRun,
) -> Result<Value, GeectlError> {
    let mut payload = json!({
        "reference": reference.to_string(),
        "comment": match comment {
            Some(comment) => payload_json(comment)?,
            None => Value::Null,
        },
        "anchor": comment_anchor_json(anchor),
        "anchor_verified": comment_anchor_verified_json(anchor, dry_run),
        "dry_run": dry_run.enabled(),
    });
    add_plan(&mut payload, dry_run);
    Ok(payload)
}

/// The text for a comment: the reference first, the anchor when
/// the comment carries one (with the unverified note for a live
/// anchor the comment list cannot fully render), then the
/// created comment's id and body in live mode.
fn comment_text(
    reference: &PullRequestRef,
    comment: &Option<ReviewComment>,
    body: &str,
    anchor: Option<&CommentAnchor>,
    dry_run: &DryRun,
) -> String {
    let anchored = match anchor {
        Some(anchor) => format!(" on {}", anchor.describe()),
        None => String::new(),
    };
    let unverified = comment_anchor_unverified_note(anchor, dry_run);
    if dry_run.enabled() {
        format!("dry-run: would comment on {reference}{anchored}: {body}")
    } else {
        match comment {
            Some(comment) => format!(
                "commented on {reference}{anchored}{unverified} (comment {} by {}): {}",
                comment.id, comment.author, comment.body
            ),
            None => format!("commented on {reference}{anchored}{unverified}: {body}"),
        }
    }
}

/// The payload for an edit: the reference, the edited pull
/// request (`null` in dry-run), and `dry_run`, plus the plan in
/// dry-run.
fn edit_payload(
    reference: &PullRequestRef,
    pr: &Option<PullRequest>,
    dry_run: &DryRun,
) -> Result<Value, GeectlError> {
    let mut payload = json!({
        "reference": reference.to_string(),
        "pull_request": match pr {
            Some(pr) => payload_json(pr)?,
            None => Value::Null,
        },
        "dry_run": dry_run.enabled(),
    });
    add_plan(&mut payload, dry_run);
    Ok(payload)
}

/// The text for an edit: the reference first, then the
/// requested title and body — the edit's own fields, not the
/// resulting record, so a title-only edit does not echo the
/// unchanged body.
fn edit_text(
    reference: &PullRequestRef,
    title: &Option<String>,
    body: &Option<String>,
    dry_run: &DryRun,
) -> String {
    let mut text = if dry_run.enabled() {
        format!("dry-run: would edit {reference}")
    } else {
        format!("edited {reference}")
    };
    if let Some(title) = title {
        text.push_str(&format!(" — title: {title}"));
    }
    if let Some(body) = body {
        text.push_str(&format!(" — body: {body}"));
    }
    text
}

/// Record a filed submit request or pull request in the checkout
/// at `root`, for `pull-request cleanup` to watch: an OBS id, or a
/// Gitea handle for `update` (the OBS record stands alongside it).
/// A dry run that filed nothing records nothing. A record that
/// fails to write is a warning, not a failed filing: the request
/// was filed, only the bookkeeping failed — the record write
/// itself clears the stale record under the same lock when it
/// fails, so a partially written record never authorizes a wipe
/// after the wrong request was accepted; when the clear fails
/// too, the warning names the stale record. The recovery
/// never runs here: clearing after the write returned would race
/// a submit that landed meanwhile.
/// The warning for a submitted-record write that failed after the
/// filing landed: the filing stands, only the bookkeeping failed.
/// When the recovery clear also failed, the warning names the
/// stale record the checkout may still carry, so the caller treats
/// the recorded submission as unsafe; when recovery cleared it,
/// the warning says only that the record is missing.
fn submitted_record_warning(filed: &str, err: &GeectlError) -> String {
    if err.stale_submitted_record() {
        format!(
            "warning: filed {filed} but could not record it in the checkout: {err}; the stale record could not be cleared, so the checkout may still carry the previous submission; do not clean up against the recorded submission until it is re-recorded or cleared"
        )
    } else {
        format!("warning: filed {filed} but could not record it in the checkout: {err}")
    }
}

fn record_submitted_request(root: &std::path::Path, submitted: &Option<Submitted>) {
    let Some(inner) = submitted else {
        return;
    };
    match &inner.reference {
        PullRequestRef::Obs(id) => {
            if let Err(err) = working_copy::record_submitted_request(root, *id) {
                eprintln!(
                    "{}",
                    submitted_record_warning(&inner.reference.to_string(), &err)
                );
            }
        }
        PullRequestRef::Gitea { .. } => record_submitted_pull_request(root, submitted),
    }
}

/// Record a filed Gitea pull request in the checkout at `root`,
/// for `pull-request cleanup` to watch. Only the Gitea arm files
/// a pull request: an OBS submit request, or a dry run that filed
/// nothing, records nothing. A record that fails to write is a
/// warning, not a failed filing: the pull request was filed, only
/// the bookkeeping failed — the record write itself clears the
/// stale record under the same lock when it fails, so a
/// partially written record never authorizes a wipe after the
/// wrong pull request merged; when the clear fails too, the
/// warning names the stale record. The recovery never runs here:
/// clearing after the write returned would race a submit that
/// landed meanwhile.
fn record_submitted_pull_request(root: &std::path::Path, submitted: &Option<Submitted>) {
    let Some(Submitted {
        reference,
        provenance,
        ..
    }) = submitted
    else {
        return;
    };
    if !matches!(reference, PullRequestRef::Gitea { .. }) {
        return;
    }
    if let Err(err) =
        working_copy::record_submitted_pull_request(root, reference, provenance.as_ref())
    {
        eprintln!("{}", submitted_record_warning(&reference.to_string(), &err));
    }
}

/// One build root's cleanup outcome: wiped live, planned in
/// dry-run, pending while the request is not accepted, or refused
/// with the reason. The metrics exist only when a wipe — live or
/// planned — measured the root: a pending root carries none, so
/// it never renders synthetic zeros.
struct CleanupRootOutcome {
    root: std::path::PathBuf,
    entries: Option<usize>,
    bytes: Option<u64>,
    status: &'static str,
    refused: Option<String>,
}

/// Clean the local build roots for the submit request or pull
/// request recorded in the working copy in the current directory,
/// when that request is accepted (OBS) or merged (Gitea). The
/// checkout opens first (a local read, no credentials); the state
/// is read once, live only — a dry run plans from the local record
/// alone, with no server read.
fn cleanup(
    debug: &Debug,
    live: bool,
    instance: Option<&str>,
) -> Result<CommandOutput, GeectlError> {
    let dry_run = DryRun::new(!live).with_debug(debug.clone());
    let wc = if live {
        working_copy::open(&current_dir()?)
    } else {
        working_copy::open_read(&current_dir()?)
    }?;
    if let Some(id) = working_copy::submitted_request(&wc.root)? {
        // The dry-run plan reads the local record and the local
        // build roots only, with no server read — but the plan
        // still resolves the client first: auth precedes the plan,
        // in both modes.
        return crate::cli_arms::with_obs(debug, instance, |obs| {
            let path = config::config_path()?;
            let file_config = config::load_config_at(&path)?;
            let effective = config::effective_config(&file_config)?;
            cleanup_with(Some(obs), &effective.config, &wc, id, &dry_run)
        });
    }
    // The record is read once, as one pair, under the commit
    // lock: the handle and the provenance the wipe verifies
    // against are the decided record, never two reads that a
    // submit landing between them could pair across.
    let Some(record) = working_copy::submitted_pull_request_snapshot(&wc.root)? else {
        return cleanup_result(&wc.project, &wc.package, None, None, &[], false, &dry_run);
    };
    match &record.reference {
        PullRequestRef::Obs(id) => crate::cli_arms::with_obs(debug, instance, |obs| {
            let path = config::config_path()?;
            let file_config = config::load_config_at(&path)?;
            let effective = config::effective_config(&file_config)?;
            cleanup_with(Some(obs), &effective.config, &wc, *id, &dry_run)
        }),
        PullRequestRef::Gitea { .. } => crate::cli_arms::with_gitea(debug, instance, |gitea| {
            let path = config::config_path()?;
            let file_config = config::load_config_at(&path)?;
            let effective = config::effective_config(&file_config)?;
            // The wipe is local: the local-build vertical
            // runs without an OBS client, so no OBS client is
            // built here at all.
            let client = PullRequestClient::new(None, Some(gitea));
            cleanup_with_gitea(None, &client, &effective.config, &wc, &record, &dry_run)
        }),
    }
}

/// The cleanup body over an already-built client: the state gate
/// and the wipe. Separated from `cleanup` so tests can drive it
/// with a canned request read.
/// The OBS client is `Some` on the CLI path: the gate resolves it
/// before the plan runs, even though the plan reads the local
/// record and the local build roots only, with no server read.
/// `None` is the test seam for a caller that plans from local
/// state only.
fn cleanup_with(
    obs: Option<&ObsClient>,
    effective_config: &config::Config,
    wc: &working_copy::WorkingCopy,
    id: u64,
    dry_run: &DryRun,
) -> Result<CommandOutput, GeectlError> {
    let vertical = LocalBuild::from_config(obs, effective_config)?;
    let roots = vertical.roots_for_package(&wc.project, &wc.package)?;
    if dry_run.enabled() {
        // The plan from the local record alone: the state is
        // unknown until the live check, so the roots plan as
        // pending wipes, and nothing is read from the server.
        let mut planned = Vec::new();
        for root in &roots {
            let outcome = vertical.wipe_named_root(root, true)?;
            planned.push(CleanupRootOutcome {
                root: root.clone(),
                entries: Some(outcome.entries),
                bytes: Some(outcome.bytes),
                status: "planned",
                refused: None,
            });
        }
        return cleanup_result(
            &wc.project,
            &wc.package,
            Some(PullRequestRef::Obs(id)),
            None,
            &planned,
            false,
            dry_run,
        );
    }
    // Past the dry-run return the client is present: the
    // caller passes None only for a dry-run plan.
    let Some(obs) = obs else {
        return Err(GeectlError::new(
            ErrorKind::InternalError,
            "live cleanup needs the OBS client",
        ));
    };
    let request = obs.show_request(&id.to_string())?;
    // The recorded request must be the one filed from this
    // checkout: a stale or hand-edited record pointing at a
    // foreign accepted request would otherwise wipe this
    // checkout build roots. The request submit action names
    // its source; refuse when no submit action names this
    // checkout project and package.
    let filed_here = request.actions_of(&["submit"]).iter().any(|action| {
        matches!(action, RequestAction::Submit { source_project, source_package, .. }
            if source_project == &wc.project && source_package == &wc.package)
    });
    if !filed_here {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!(
                "recorded request obs:{id} was not filed from {}/{}; refusing to wipe its build roots",
                wc.project, wc.package
            ),
        ));
    }
    let state = request.state.name;
    if state != RequestState::Accepted {
        // Pending: the roots are listed with no metrics — the
        // wipe has not run, so there is nothing to measure yet.
        let mut pending = Vec::new();
        for root in &roots {
            pending.push(CleanupRootOutcome {
                root: root.clone(),
                entries: None,
                bytes: None,
                status: "pending",
                refused: None,
            });
        }
        return cleanup_result(
            &wc.project,
            &wc.package,
            Some(PullRequestRef::Obs(id)),
            Some(state.as_str()),
            &pending,
            false,
            dry_run,
        );
    }
    // Accepted: wipe live, collecting refusals instead of stopping
    // at the first one. The record is cleared only when every
    // matching root is gone, so a partial cleanup retries on the
    // next run. The eviction pressure rules do not apply here: the
    // acceptance is the explicit done-signal, and a root rebuilt
    // after the filing still belongs to the same package — only
    // derived build cache goes away, never the working copy. What
    // does apply is the wipe's own safety: the marker must name
    // this project and package, and a locked root is refused,
    // never deleted around.
    //
    // The record is revalidated under the writer lock before the
    // first destructive action, and the lock is held through the
    // wipe and the clear: the server show takes time, and a submit
    // landing between it and the wipe would otherwise lose its
    // roots to this cleanup while its record survived — a
    // replacement keeps both its roots and its metadata. The
    // record write takes the same lock, so a submit cannot land
    // between the revalidation and the clear.
    let _lock = working_copy::acquire_commit_lock(&wc.root, "cleanup")?;
    if working_copy::submitted_request(&wc.root)? != Some(id) {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!(
                "recorded request obs:{id} changed during cleanup; refusing to wipe its build roots"
            ),
        ));
    }
    let mut outcomes = Vec::new();
    let mut refused = false;
    for root in &roots {
        match vertical.wipe_named_root(root, false) {
            Ok(outcome) => outcomes.push(CleanupRootOutcome {
                root: root.clone(),
                entries: Some(outcome.entries),
                bytes: Some(outcome.bytes),
                status: "wiped",
                refused: None,
            }),
            Err(err) => {
                refused = true;
                outcomes.push(CleanupRootOutcome {
                    root: root.clone(),
                    entries: None,
                    bytes: None,
                    status: "refused",
                    refused: Some(err.to_string()),
                });
            }
        }
    }
    let mut record_cleared = false;
    if !refused {
        // The record is still the decided one: the lock was held
        // from the revalidation through the wipe, and the record
        // write takes the same lock, so no submit could have
        // re-pointed it meanwhile. The clear runs under the held
        // lock, never through the lock-taking helper — taking the
        // lock twice on one checkout deadlocks.
        working_copy::clear_submitted_request_locked(&wc.root).map_err(|err| {
            GeectlError::new(
                err.kind(),
                format!(
                    "cleaned the build roots for obs:{id} but could not clear the recorded request: {err}"
                ),
            )
        })?;
        record_cleared = true;
    }
    cleanup_result(
        &wc.project,
        &wc.package,
        Some(PullRequestRef::Obs(id)),
        Some(state.as_str()),
        &outcomes,
        record_cleared,
        dry_run,
    )
}

/// The cleanup body for a recorded Gitea pull request, over an
/// already-built client: the state gate and the wipe. The pull
/// request must be merged: a closed-but-unmerged pull request
/// keeps its roots like a request still in review, and the record
/// stays. Separated from `cleanup` so tests can drive it with a
/// canned pull-request read.
/// The Gitea cleanup over the record `cleanup` decided on:
/// the handle and the provenance filed beside it, read once
/// before the wipe. The provenance is never re-read from the
/// checkout: the server show and the wipe take time, and a
/// submit landing between them must not pair the decided handle
/// with a newer filing's provenance.
fn cleanup_with_gitea(
    obs: Option<&ObsClient>,
    client: &PullRequestClient,
    effective_config: &config::Config,
    wc: &working_copy::WorkingCopy,
    record: &working_copy::SubmittedRecord,
    dry_run: &DryRun,
) -> Result<CommandOutput, GeectlError> {
    let reference = &record.reference;
    let vertical = LocalBuild::from_config(obs, effective_config)?;
    let roots = vertical.roots_for_package(&wc.project, &wc.package)?;
    if dry_run.enabled() {
        // The plan from the local record alone: the state is
        // unknown until the live check, so the roots plan as
        // pending wipes, and nothing is read from the server.
        let mut planned = Vec::new();
        for root in &roots {
            let outcome = vertical.wipe_named_root(root, true)?;
            planned.push(CleanupRootOutcome {
                root: root.clone(),
                entries: Some(outcome.entries),
                bytes: Some(outcome.bytes),
                status: "planned",
                refused: None,
            });
        }
        return cleanup_result(
            &wc.project,
            &wc.package,
            Some(reference.clone()),
            None,
            &planned,
            false,
            dry_run,
        );
    }
    // The recorded pull request must be the one filed from this
    // checkout, pinned at submit time: the decided record's
    // provenance — the source repo and branch, the base repo and
    // branch, and the instance — must match the live pull request.
    // A handle without provenance is unverifiable and refuses, and
    // the instance must be the client's own: a record filed on
    // another Gitea host never authorizes a wipe here. Both are
    // local checks, so they run before the server read: an
    // unverifiable record fails without the show GETs.
    let Some(provenance) = &record.provenance else {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!(
                "recorded pull request {reference} carries no submit-time provenance; refusing to wipe its build roots"
            ),
        ));
    };
    if client.gitea_base_url() != Some(provenance.instance.as_str()) {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!(
                "recorded pull request {reference} was filed on another Gitea instance ({}); refusing to wipe its build roots",
                provenance.instance
            ),
        ));
    }
    let pr = client.show(reference)?;
    // A deleted fork leaves the head repo empty on the server, so
    // it refuses too — the record alone does not authorize a wipe.
    if pr.source.repository.is_empty() {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!(
                "recorded pull request {reference} has no source repo on the server (its fork is gone); refusing to wipe its build roots"
            ),
        ));
    }
    // Gitea owner/repo names are case-insensitive; branches are not.
    if !pr
        .source
        .repository
        .eq_ignore_ascii_case(&provenance.source_repo)
        || pr.source.branch.as_deref() != Some(provenance.source_branch.as_str())
        || !pr
            .target
            .repository
            .eq_ignore_ascii_case(&provenance.base_repo)
        || pr.target.branch.as_deref() != Some(provenance.base_branch.as_str())
    {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!(
                "recorded pull request {reference} was not filed from {}/{}; refusing to wipe its build roots",
                wc.project, wc.package
            ),
        ));
    }
    // The scmsync repo is a second guard on top of the
    // provenance pin: the pull request head names the repo it
    // was filed from — the fork — while the target names the
    // parent it goes to, so the target never names this
    // checkout in the fork-to-parent flow: refuse when the head
    // is not the repo this checkout syncs from.
    if let Some(scmsync) = &wc.scmsync_url {
        let parsed = parse_scmsync_url(scmsync)?;
        let scmsync_repo = format!("{}/{}", parsed.owner, parsed.repo);
        if !pr.source.repository.eq_ignore_ascii_case(&scmsync_repo) {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!(
                    "recorded pull request {reference} was not filed from {}/{}; refusing to wipe its build roots",
                    wc.project, wc.package
                ),
            ));
        }
    }
    let status = pr.status;
    if status != PullRequestStatus::Merged {
        // Pending: the roots are listed with no metrics — the
        // wipe has not run, so there is nothing to measure yet.
        let mut pending = Vec::new();
        for root in &roots {
            pending.push(CleanupRootOutcome {
                root: root.clone(),
                entries: None,
                bytes: None,
                status: "pending",
                refused: None,
            });
        }
        return cleanup_result(
            &wc.project,
            &wc.package,
            Some(reference.clone()),
            Some(status.as_str()),
            &pending,
            false,
            dry_run,
        );
    }
    // Merged: wipe live, collecting refusals instead of stopping
    // at the first one. The record is cleared only when every
    // matching root is gone, so a partial cleanup retries on the
    // next run.
    //
    // The record is revalidated under the writer lock before the
    // first destructive action, and the lock is held through the
    // wipe and the clear: the server show takes time, and a submit
    // landing between it and the wipe would otherwise lose its
    // roots to this cleanup while its record survived — a
    // replacement keeps both its roots and its metadata. The
    // compare is on the (handle, provenance) pair the cleanup
    // decided on, and the record write takes the same lock, so a
    // submit cannot land between the revalidation and the clear.
    let _lock = working_copy::acquire_commit_lock(&wc.root, "cleanup")?;
    let decided = working_copy::SubmittedRecord {
        reference: reference.clone(),
        provenance: record.provenance.clone(),
    };
    if working_copy::submitted_pull_request_snapshot_locked(&wc.root)? != Some(decided) {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!(
                "recorded pull request {reference} changed during cleanup; refusing to wipe its build roots"
            ),
        ));
    }
    let mut outcomes = Vec::new();
    let mut refused = false;
    for root in &roots {
        match vertical.wipe_named_root(root, false) {
            Ok(outcome) => outcomes.push(CleanupRootOutcome {
                root: root.clone(),
                entries: Some(outcome.entries),
                bytes: Some(outcome.bytes),
                status: "wiped",
                refused: None,
            }),
            Err(err) => {
                refused = true;
                outcomes.push(CleanupRootOutcome {
                    root: root.clone(),
                    entries: None,
                    bytes: None,
                    status: "refused",
                    refused: Some(err.to_string()),
                });
            }
        }
    }
    let mut record_cleared = false;
    if !refused {
        // The record is still the decided one: the lock was held
        // from the revalidation through the wipe, and the record
        // write takes the same lock, so no submit could have
        // re-pointed it meanwhile. The clear runs under the held
        // lock, never through the lock-taking helper — taking the
        // lock twice on one checkout deadlocks.
        working_copy::clear_submitted_pull_request_locked(&wc.root).map_err(|err| {
            GeectlError::new(
                err.kind(),
                format!(
                    "cleaned the build roots for {reference} but could not clear the recorded pull request: {err}"
                ),
            )
        })?;
        record_cleared = true;
    }
    cleanup_result(
        &wc.project,
        &wc.package,
        Some(reference.clone()),
        Some(status.as_str()),
        &outcomes,
        record_cleared,
        dry_run,
    )
}

/// The `cleanup` result as JSON: the checkout, the recorded
/// request and its state (`null` in dry-run, where the state is
/// not read), one entry per matching root, and whether the record
/// was cleared.
fn cleanup_result(
    project: &str,
    package: &str,
    recorded: Option<PullRequestRef>,
    state: Option<&str>,
    roots: &[CleanupRootOutcome],
    record_cleared: bool,
    dry_run: &DryRun,
) -> Result<CommandOutput, GeectlError> {
    let mut payload = json!({
        "project": project,
        "package": package,
        "recorded": match &recorded {
            Some(reference) => payload_json(reference)?,
            None => Value::Null,
        },
        "state": state,
        "roots": roots
            .iter()
            .map(|outcome| json!({
                "root": outcome.root,
                "entries": outcome.entries,
                "bytes": outcome.bytes,
                "status": outcome.status,
                "refused": outcome.refused,
            }))
            .collect::<Vec<_>>(),
        "record_cleared": record_cleared,
        "dry_run": dry_run.enabled(),
    });
    add_plan(&mut payload, dry_run);
    let mut text = match &recorded {
        Some(reference) => format!("project: {project} package: {package} request: {reference}"),
        None => format!("project: {project} package: {package} request: none recorded"),
    };
    if let Some(state) = state {
        text.push_str(&format!(" state: {state}"));
    }
    for outcome in roots {
        text.push('\n');
        match outcome.status {
            "wiped" => text.push_str(&format!(
                "wiped {} {}",
                outcome.root.display(),
                metrics_text(outcome),
            )),
            "planned" => text.push_str(&format!(
                "would wipe {} {}",
                outcome.root.display(),
                metrics_text(outcome),
            )),
            "pending" => text.push_str(&format!(
                "pending {} {}",
                outcome.root.display(),
                metrics_text(outcome),
            )),
            _ => text.push_str(&format!(
                "refused {}: {}",
                outcome.root.display(),
                outcome.refused.as_deref().unwrap_or("refused")
            )),
        }
    }
    if dry_run.enabled()
        && let Some(reference) = recorded
    {
        // The verb matches the arm: OBS requests are
        // accepted, Gitea pull requests are merged.
        let verb = match reference {
            PullRequestRef::Obs(_) => "accepted",
            PullRequestRef::Gitea { .. } => "merged",
        };
        text.push_str(&format!(
            "\nrequest state not read in dry-run; the roots wipe only if {reference} is {verb}"
        ));
    }
    Ok(CommandOutput::new(payload, text))
}

/// One cleanup root's metrics as text: the measured entries and
/// bytes, or "—" when the wipe has not run and there is nothing
/// to measure — a pending or refused root never renders
/// synthetic zeros.
fn metrics_text(outcome: &CleanupRootOutcome) -> String {
    match (outcome.entries, outcome.bytes) {
        (Some(entries), Some(bytes)) => format!("({entries} entries, {bytes} bytes)"),
        _ => "(—)".to_string(),
    }
}

/// The payload for a submit: the filed handle (`null` in
/// dry-run), the superseded handles (`null` in dry-run), the
/// open-submission warnings in either mode, why the warnings are
/// partial when a read was skipped or failed, the validator
/// findings and the rules the registry could not run — from the
/// filed handle live, empty in dry-run, where they ride the
/// plan — and `dry_run`, plus the plan in dry-run.
fn submit_payload(
    submitted: &Option<Submitted>,
    warnings: &[OpenSubmission],
    warnings_skipped: &[String],
    dry_run: &DryRun,
) -> Result<Value, GeectlError> {
    let mut warning_items = Vec::new();
    for warning in warnings {
        warning_items.push(payload_json(warning)?);
    }
    let mut payload = json!({
        "reference": match submitted {
            Some(submitted) => payload_json(&submitted.reference)?,
            None => Value::Null,
        },
        "superseded": match submitted {
            Some(submitted) => {
                let mut items = Vec::new();
                for reference in &submitted.superseded {
                    items.push(payload_json(reference)?);
                }
                Value::Array(items)
            }
            None => Value::Null,
        },
        "warnings": Value::Array(warning_items),
        "warnings_skipped": warnings_skipped,
        "validator_findings": match submitted {
            Some(submitted) => Value::Array(
                submitted
                    .validator_findings
                    .iter()
                    .map(crate::cli_request::validator_finding_json)
                    .collect(),
            ),
            None => Value::Array(Vec::new()),
        },
        "validator_skipped": match submitted {
            Some(submitted) => {
                crate::cli_request::validator_skipped_json(&submitted.validator_skipped)
            }
            None => Value::Array(Vec::new()),
        },
        "dry_run": dry_run.enabled(),
        "freshness": match submitted {
            Some(submitted) => match submitted.freshness {
                Some(freshness) => Value::String(freshness.as_str().to_string()),
                None => Value::Null,
            },
            None => Value::Null,
        },
    });
    add_plan(&mut payload, dry_run);
    Ok(payload)
}

/// The text for a submit: in dry-run, what would be filed and
/// where — the checkout against its target; live, the filed
/// handle and what it superseded.
fn submit_text(
    target: &SubmitTarget,
    submitted: &Option<Submitted>,
    warnings: &[OpenSubmission],
    warnings_skipped: &[String],
    dry_run: &DryRun,
) -> String {
    if dry_run.enabled() {
        match target {
            SubmitTarget::Obs(payload) => {
                let pin = match payload.source_rev() {
                    Some(source_rev) => format!(" rev {source_rev}"),
                    None => String::new(),
                };
                format!(
                    "dry-run: would file a submit request for {}/{}{pin} to {}",
                    payload.source_project(),
                    payload.source_package(),
                    payload.target_project()
                )
            }
            SubmitTarget::Gitea {
                owner,
                repo,
                options,
            } => {
                let pin = match &options.expected_head_sha {
                    Some(expected) => format!(" pinned at head {expected}"),
                    None => String::new(),
                };
                format!(
                    "dry-run: would open a pull request for {owner}/{repo} from {} to {}{pin}",
                    options.head, options.base
                )
            }
        }
    } else {
        match submitted {
            Some(submitted) => {
                let mut text = format!("filed {}", submitted.reference);
                if !submitted.superseded.is_empty() {
                    let names: Vec<String> = submitted
                        .superseded
                        .iter()
                        .map(ToString::to_string)
                        .collect();
                    text.push_str(&format!(" (supersedes {})", names.join(", ")));
                }
                match submitted.freshness {
                    Some(FreshnessOutcome::SkippedNoToken) => {
                        text.push_str(" (freshness check skipped: no Gitea token configured)")
                    }
                    Some(FreshnessOutcome::SkippedNoClient) => {
                        text.push_str(" (freshness check skipped: no Gitea client configured)")
                    }
                    _ => {}
                }
                for warning in warnings {
                    text.push_str(&format!("\nwarning: {}", warning.describe()));
                }
                for skipped in warnings_skipped {
                    text.push_str(&format!("\nwarning: {skipped}"));
                }
                for finding in &submitted.validator_findings {
                    text.push_str(&format!("\n{}", flatten_one_line(&finding.render())));
                }
                for skipped in &submitted.validator_skipped {
                    text.push_str(&format!("\n{}", flatten_one_line(skipped)));
                }
                text
            }
            // Unreachable: the library returns `Some` live, `None`
            // only in dry-run — but the type allows it, so name it
            // rather than panic.
            None => "filed the submission".to_string(),
        }
    }
}

/// The payload for a comment list: the reference, the comments,
/// and the count.
fn comments_payload(
    reference: &PullRequestRef,
    comments: &[ReviewComment],
) -> Result<Value, GeectlError> {
    let mut items = Vec::new();
    for comment in comments {
        items.push(payload_json(comment)?);
    }
    Ok(json!({
        "reference": reference.to_string(),
        "comments": items,
        "count": comments.len(),
    }))
}

/// The text for a comment list: one header line echoing the
/// reference and the count, then one line per comment — id,
/// author, time when recorded, the diff position when it is a
/// comment on a diff, body, and the parent when it is a reply —
/// or `no comments` under the header when empty.
fn comments_text(reference: &PullRequestRef, comments: &[ReviewComment]) -> String {
    let header = format!(
        "comments for {reference} ({} comment{})",
        comments.len(),
        if comments.len() == 1 { "" } else { "s" }
    );
    if comments.is_empty() {
        return format!("{header}\nno comments");
    }
    let mut lines = vec![header];
    for comment in comments {
        let mut line = format!("comment {} by {}", comment.id, comment.author);
        if !comment.created.is_empty() {
            line.push_str(&format!(" at {}", comment.created));
        }
        if let (Some(target), Some(file), Some(line_number)) =
            (&comment.diff_target, &comment.diff_file, comment.diff_line)
        {
            line.push_str(&format!(
                " on {} {}:{}",
                strip_terminal_controls_marked(target),
                strip_terminal_controls_marked(file),
                line_number
            ));
        }
        line.push_str(&format!(
            ": {}",
            strip_terminal_controls_marked(&comment.body)
        ));
        if let Some(parent) = comment.parent_id {
            line.push_str(&format!(" (reply to {parent})"));
        }
        lines.push(line);
    }
    lines.join("\n")
}

/// The payload for a cancel: the reference, the cancelled names
/// (`null` in dry-run), and `dry_run`, plus the plan in dry-run.
fn cancel_payload(
    reference: &PullRequestRef,
    cancelled: &Option<Vec<String>>,
    dry_run: &DryRun,
) -> Result<Value, GeectlError> {
    let mut payload = json!({
        "reference": reference.to_string(),
        "cancelled": match cancelled {
            Some(cancelled) => Value::Array(
                cancelled.iter().map(|name| Value::String(name.clone())).collect(),
            ),
            None => Value::Null,
        },
        "dry_run": dry_run.enabled(),
    });
    add_plan(&mut payload, dry_run);
    Ok(payload)
}

/// The text for a cancel: the reference first, then the cancelled
/// names in live mode, or the requested names in dry-run.
fn cancel_text(
    reference: &PullRequestRef,
    reviewers: &[String],
    all: bool,
    cancelled: &Option<Vec<String>>,
    dry_run: &DryRun,
) -> String {
    if dry_run.enabled() {
        if matches!(cancelled, Some(cancelled) if cancelled.is_empty()) {
            format!("no pending review requests to cancel on {reference}")
        } else if all {
            format!("dry-run: would cancel all pending review requests on {reference}")
        } else {
            format!(
                "dry-run: would cancel the review request of {} on {reference}",
                reviewers.join(", ")
            )
        }
    } else {
        match cancelled {
            Some(cancelled) if cancelled.is_empty() => {
                format!("no pending review requests to cancel on {reference}")
            }
            Some(cancelled) => format!(
                "cancelled review requests on {reference}: {}",
                cancelled.join(", ")
            ),
            None => format!("cancelled review requests on {reference}"),
        }
    }
}

/// The payload for a build status: the reference, the staging
/// project and package, and the judged verdict — the verdict
/// payload's fields, as `build verdict` carries them.
fn build_status_payload(
    reference: &PullRequestRef,
    status: &PrBuildStatus,
) -> Result<Value, GeectlError> {
    let mut payload = crate::cli_build::verdict_payload(
        &status.coordinates.project,
        &status.coordinates.package,
        &status.outcome,
    );
    if let Value::Object(map) = &mut payload {
        map.insert(
            "reference".to_string(),
            Value::String(reference.to_string()),
        );
    }
    Ok(payload)
}

/// The text for a build status: one header line echoing the
/// reference and the staging coordinates, then the verdict line.
fn build_status_text(reference: &PullRequestRef, status: &PrBuildStatus) -> String {
    format!(
        "build status for {reference} (staging {}/{}):\n{}",
        status.coordinates.project,
        status.coordinates.package,
        crate::cli_build::render_verdict_text(&status.outcome),
    )
}

/// The payload for a staging read: the reference, the staging
/// project and package, and the project's build-results matrix.
fn staging_payload(reference: &PullRequestRef, staging: &PrStaging) -> Result<Value, GeectlError> {
    Ok(json!({
        "reference": reference.to_string(),
        "project": staging.coordinates.project,
        "package": staging.coordinates.package,
        "results": crate::cli_build::results_payload(&staging.results),
    }))
}

/// The text for a staging read: one header line echoing the
/// reference and the staging coordinates, then the results table.
fn staging_text(reference: &PullRequestRef, staging: &PrStaging) -> Result<String, GeectlError> {
    Ok(format!(
        "staging project for {reference}: {}/{}\n{}",
        staging.coordinates.project,
        staging.coordinates.package,
        crate::cli_build::render_results_text(&staging.results)?,
    ))
}

/// The payload for a tree validation: the reference, the head and
/// base SHAs, the resolved OBS target when one resolves, the
/// verdict, and the findings and skips.
fn validate_payload(
    reference: &PullRequestRef,
    validation: &GiteaTreeValidation,
) -> Result<Value, GeectlError> {
    Ok(json!({
        "reference": reference.to_string(),
        "head_sha": validation.head_sha,
        "base_sha": validation.base_sha,
        "target_project": validation.target_project,
        "target_package": validation.target_package,
        "verdict": validation.verdict.as_str(),
        "findings": validation
            .report
            .findings
            .iter()
            .map(|finding| json!({
                "severity": finding.severity.as_str(),
                "rule": finding.rule,
                "message": finding.message,
            }))
            .collect::<Vec<_>>(),
        "skipped": validation.report.skipped,
    }))
}

/// The exit code for a tree validation: 24 on a failing
/// verdict, 0 otherwise. The report is the record and the exit
/// code is the signal, so a failing run still emits its JSON
/// payload.
fn validate_exit_code(verdict: GiteaTreeVerdict) -> u8 {
    if verdict == GiteaTreeVerdict::Fail {
        ErrorKind::ValidationFailed.exit_code() as u8
    } else {
        0
    }
}

/// The text for a tree validation: one header line echoing the
/// reference and the two SHAs, then the findings and the skips,
/// then the verdict line. A failing run still renders the
/// report — the exit code, not an error, carries the failure —
/// so the JSON report survives for scripting. Finding, skip,
/// and header lines are sanitized: the payload keeps the raw
/// values, the text never hands the terminal raw control
/// characters.
fn validate_text(
    reference: &PullRequestRef,
    validation: &GiteaTreeValidation,
) -> Result<String, GeectlError> {
    let mut text = format!(
        "validation for {} (head {}, base {})",
        flatten_one_line(&reference.to_string()),
        flatten_one_line(&validation.head_sha),
        flatten_one_line(&validation.base_sha)
    );
    if let (Some(project), Some(package)) = (&validation.target_project, &validation.target_package)
    {
        text.push_str(&format!(
            " (target {}/{})",
            flatten_one_line(project),
            flatten_one_line(package)
        ));
    }
    let finding_lines: Vec<String> = validation
        .report
        .findings
        .iter()
        .map(|finding| flatten_one_line(&finding.render()))
        .collect();
    let skip_lines: Vec<String> = validation
        .report
        .skipped
        .iter()
        .map(|line| flatten_one_line(line))
        .collect();
    match validation.verdict {
        GiteaTreeVerdict::Pass => {
            for line in finding_lines.iter().chain(skip_lines.iter()) {
                text.push_str(&format!("\n{line}"));
            }
            text.push_str("\nOK: clean");
            Ok(text)
        }
        GiteaTreeVerdict::Skipped => {
            for line in finding_lines.iter().chain(skip_lines.iter()) {
                text.push_str(&format!("\n{line}"));
            }
            text.push_str("\nOK: skipped");
            Ok(text)
        }
        GiteaTreeVerdict::Fail => {
            let errors = validation
                .report
                .findings
                .iter()
                .filter(|finding| finding.severity == Severity::Error)
                .count();
            let mut message = format!(
                "{text}\n{} finding(s):\n{}",
                finding_lines.len(),
                finding_lines.join("\n")
            );
            for line in &skip_lines {
                message.push_str(&format!("\n{line}"));
            }
            message.push_str(&format!("\nFAIL: {errors} error finding(s)"));
            Ok(message)
        }
    }
}

/// The payload for a review request: the reference, the asked
/// names (`null` in dry-run), the names skipped as already
/// pending (`null` in dry-run: no read runs, so the pending
/// set is unknown, not empty), and `dry_run`, plus the plan
/// in dry-run.
fn request_review_payload(
    reference: &PullRequestRef,
    outcome: &Option<ReviewRequestOutcome>,
    dry_run: &DryRun,
) -> Result<Value, GeectlError> {
    let mut payload = json!({
        "reference": reference.to_string(),
        "requested": match outcome {
            Some(outcome) => Value::Array(
                outcome
                    .requested
                    .iter()
                    .map(|name| Value::String(name.clone()))
                    .collect(),
            ),
            None => Value::Null,
        },
        "skipped": match outcome {
            Some(outcome) => Value::Array(
                outcome
                    .skipped
                    .iter()
                    .map(|name| Value::String(name.clone()))
                    .collect(),
            ),
            None => Value::Null,
        },
        "dry_run": dry_run.enabled(),
    });
    add_plan(&mut payload, dry_run);
    Ok(payload)
}

/// Dedupe the `--reviewer` names, keeping the first occurrence:
/// the dry-run text must agree with the live ask, which asks a
/// repeated name once on OBS. Gitea keeps the raw list: its POST
/// carries every name as given.
fn dedupe_reviewers(reviewers: &[String]) -> Vec<&str> {
    let mut kept = Vec::new();
    for reviewer in reviewers {
        if !kept.contains(&reviewer.as_str()) {
            kept.push(reviewer.as_str());
        }
    }
    kept
}

/// The text for a review request: the reference first, then the
/// asked names in live mode, or the requested names in dry-run.
/// A partial skip names the skipped reviewers: the asked line
/// alone would hide that the ask narrowed.
fn request_review_text(
    reference: &PullRequestRef,
    reviewers: &[String],
    outcome: &Option<ReviewRequestOutcome>,
    dry_run: &DryRun,
) -> String {
    if dry_run.enabled() {
        let names = match reference {
            PullRequestRef::Obs(_) => dedupe_reviewers(reviewers).join(", "),
            PullRequestRef::Gitea { .. } => reviewers.join(", "),
        };
        format!("dry-run: would ask {names} to review {reference}")
    } else {
        match outcome {
            Some(outcome) => {
                let mut text = format!(
                    "asked {} to review {reference}",
                    outcome.requested.join(", ")
                );
                if !outcome.skipped.is_empty() {
                    let names = outcome.skipped.join(", ");
                    let verb = if outcome.skipped.len() == 1 {
                        "has"
                    } else {
                        "have"
                    };
                    text.push_str(&format!("; {names} already {verb} a pending review"));
                }
                text
            }
            None => format!("asked reviewers to review {reference}"),
        }
    }
}

/// Show one pull request through the uniform client: the JSON
/// payload is the unified shape, the text its human rendering.
/// Read the diff of a pull request: a content command like
/// `request diff` — the payload carries the reference, the diff
/// and the xml flag, and the text rendering is the diff verbatim.
/// The one exception is an empty diff, which renders an explicit
/// line naming the pull request instead of empty stdout.
fn diff_with(
    client: &PullRequestClient,
    reference: &PullRequestRef,
    xml: bool,
) -> Result<CommandOutput, GeectlError> {
    let diff = client.diff(reference, xml)?;
    let payload = json!({
        "reference": reference.to_string(),
        "diff": diff,
        "xml": xml,
    });
    Ok(CommandOutput::new(
        payload,
        render_diff_text(reference, &diff),
    ))
}

fn render_diff_text(reference: &PullRequestRef, diff: &str) -> String {
    if diff.is_empty() {
        format!("no diff for pull request {reference}")
    } else {
        diff.to_string()
    }
}

fn show_with(
    client: &PullRequestClient,
    reference: &PullRequestRef,
) -> Result<CommandOutput, GeectlError> {
    let pr = client.show(reference)?;
    Ok(CommandOutput::new(
        payload_json(&pr)?,
        render_pull_request_text(&pr),
    ))
}

/// Search pull requests through the uniform client: the JSON
/// payload is the list shape with a count plus the skipped
/// read-backs, the text the header plus the table. Skipped
/// read-backs are diagnostics, so they go to stderr, never to
/// the text payload on stdout.
fn search_with(
    client: &PullRequestClient,
    query: &PullRequestSearch,
    reviewer_groups: &[String],
    coordinates: &str,
) -> Result<CommandOutput, GeectlError> {
    let result = client.search_with_reviewer_groups(query, reviewer_groups)?;
    let summaries = result.summaries;
    let skipped = result.skipped;
    let skipped_items = result.skipped_items;
    let mut items = Vec::new();
    for summary in &summaries {
        items.push(payload_json(summary)?);
    }
    let payload = json!({
        "pull_requests": items,
        "count": summaries.len(),
        "skipped": skipped
            .iter()
            .map(|backend| json!({
                "backend": backend.as_str(),
                "reason": crate::cli_arms::skipped_arm_reason(*backend),
            }))
            .collect::<Vec<_>>(),
        "skipped_items": skipped_items,
    });
    for line in skipped_lines(&skipped_items) {
        eprintln!("{line}");
    }
    Ok(CommandOutput::new(
        payload,
        render_search_text(coordinates, &summaries, &skipped)?,
    ))
}

/// One stderr line per skipped read-back: the reference and the
/// error that skipped it.
fn skipped_lines(skipped: &[SkippedSearchItem]) -> Vec<String> {
    skipped
        .iter()
        .map(|item| format!("skipped: {}: {}", item.reference, item.error))
        .collect()
}

/// Serialize a pull-request shape to its JSON payload value.
pub(crate) fn payload_json<T: Serialize>(value: &T) -> Result<Value, GeectlError> {
    serde_json::to_value(value).map_err(|err| {
        GeectlError::new(
            ErrorKind::InternalError,
            format!("cannot serialize the pull-request payload: {err}"),
        )
    })
}

// ---------- Text renderers ----------

/// The `show` text: the reference first (the coordinate echo),
/// then the fields in order — title and description only when
/// present, the merge flags and the merge-base only when set,
/// when non-empty, one line per review, the labels last.
fn render_pull_request_text(pr: &PullRequest) -> String {
    let mut lines = vec![format!("reference: {}", pr.reference)];
    if !pr.title.is_empty() {
        lines.push(format!(
            "title: {}",
            strip_terminal_controls_marked(&pr.title)
        ));
    }
    lines.push(format!("author: {}", pr.author));
    lines.push(format!("state: {}", pr.status.as_str()));
    if !pr.description.is_empty() {
        lines.push(format!(
            "description: {}",
            strip_terminal_controls_marked(&pr.description)
        ));
    }
    if pr.draft {
        lines.push("draft: true".to_string());
    }
    if pr.merged {
        lines.push("merged: true".to_string());
    }
    if let Some(mergeable) = pr.mergeable {
        lines.push(format!("mergeable: {mergeable}"));
    }
    if let Some(merge_base) = &pr.merge_base {
        lines.push(format!(
            "merge-base: {}",
            strip_terminal_controls(merge_base)
        ));
    }
    if let Some(text) = endpoint_text(&pr.source) {
        lines.push(format!("source: {text}"));
    }
    if let Some(text) = endpoint_text(&pr.target) {
        lines.push(format!("target: {text}"));
    }
    if pr.action_count > 1 {
        lines.push(format!("actions: {}", pr.action_count));
        for (index, action) in pr.actions.iter().enumerate() {
            let source = endpoint_text(&action.source);
            let target = endpoint_text(&action.target);
            let line = match (source, target) {
                (Some(source), Some(target)) => {
                    format!("action {}: {} {source} -> {target}", index + 1, action.kind)
                }
                (Some(source), None) => {
                    format!("action {}: {} {source}", index + 1, action.kind)
                }
                (None, Some(target)) => {
                    format!("action {}: {} -> {target}", index + 1, action.kind)
                }
                (None, None) => format!("action {}: {}", index + 1, action.kind),
            };
            lines.push(line);
        }
    }
    for (index, review) in pr.reviews.iter().enumerate() {
        lines.push(format!(
            "review {}: {} {}",
            index + 1,
            review.reviewer,
            review.state.as_str()
        ));
        if !review.comment.is_empty() {
            lines.push(format!(
                "review {} comment: {}",
                index + 1,
                strip_terminal_controls_marked(&review.comment)
            ));
        }
        if let Some(commit_id) = &review.commit_id {
            lines.push(format!(
                "review {} commit: {}",
                index + 1,
                strip_terminal_controls(commit_id)
            ));
        }
        if let Some(when) = &review.when {
            lines.push(format!("review {} at: {}", index + 1, when));
        }
    }
    if !pr.labels.is_empty() {
        lines.push(format!(
            "labels: {}",
            pr.labels
                .iter()
                .map(|label| strip_terminal_controls_marked(label))
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    lines.join("\n")
}

/// One endpoint as text: the repository, the branch in
/// parentheses when present, the commit SHA when present. `None`
/// when the endpoint is entirely empty — a delete request has no
/// source, and the line is omitted rather than rendered blank.
fn endpoint_text(endpoint: &PullRequestEndpoint) -> Option<String> {
    if endpoint.repository.is_empty() && endpoint.branch.is_none() && endpoint.commit.is_none() {
        return None;
    }
    let mut parts = Vec::new();
    if !endpoint.repository.is_empty() {
        parts.push(endpoint.repository.clone());
    }
    if let Some(branch) = &endpoint.branch {
        parts.push(format!("({branch})"));
    }
    if let Some(commit) = &endpoint.commit {
        parts.push(commit.clone());
    }
    Some(parts.join(" "))
}

/// The coordinate echo for one `pull-request search` invocation:
/// every given filter, repeated flags comma-joined.
fn search_args_coordinates(args: &SearchArgs, reviewer_groups: &[String]) -> String {
    let backend_values: Vec<String> = args.backend.clone().into_iter().collect();
    let creator_values: Vec<String> = args.creator.clone().into_iter().collect();
    let reviewer_values: Vec<String> = args.reviewer.clone().into_iter().collect();
    let repo_values: Vec<String> = args.repo.clone().into_iter().collect();
    search_coordinates(&[
        ("backend", &backend_values),
        ("state", &args.state),
        ("creator", &creator_values),
        ("reviewer", &reviewer_values),
        ("reviewer-group", reviewer_groups),
        ("repo", &repo_values),
        ("target", &args.target),
    ])
}

/// The coordinate filters as one echo string: ` backend=obs
/// state=open creator=scarabeusiv`, or empty when no filter was
/// given. Only the given filters are echoed.
fn search_coordinates(filters: &[(&str, &[String])]) -> String {
    let coordinates: Vec<String> = filters
        .iter()
        .filter(|(_, values)| !values.is_empty())
        .map(|(key, values)| format!("{key}={}", values.join(",")))
        .collect();
    if coordinates.is_empty() {
        String::new()
    } else {
        format!(" {}", coordinates.join(" "))
    }
}

/// One header line echoing the search coordinates and the result
/// count: `search backend=obs state=open (2 pull requests)`, or
/// `search (0 pull requests)` when no filter was given.
fn search_header(coordinates: &str, count: usize) -> String {
    format!(
        "search{coordinates} ({} pull request{})",
        count,
        if count == 1 { "" } else { "s" }
    )
}

/// The search text: one header line echoing the coordinates, then
/// the table (reference, state, author, source, target — plus an
/// ACTIONS column only when some row carries more than one action)
/// — or `no pull requests` under the header when nothing matched —
/// then a note per arm the search skipped for missing credentials.
fn render_search_text(
    coordinates: &str,
    summaries: &[PullRequestSummary],
    skipped: &[PullRequestBackend],
) -> Result<String, GeectlError> {
    let header = search_header(coordinates, summaries.len());
    let mut text = if summaries.is_empty() {
        format!("{header}\nno pull requests")
    } else {
        // The ACTIONS column exists only when some row carries
        // more than one action: a column of empty cells says
        // nothing and changes the table shape for pre-existing
        // consumers of single-action output.
        let multi_action = summaries.iter().any(|summary| summary.action_count > 1);
        let rows: Vec<Vec<String>> = summaries
            .iter()
            .map(|summary| {
                let mut row = vec![
                    summary.reference.to_string(),
                    summary.status.as_str().to_string(),
                    summary.author.clone(),
                    endpoint_cell(&summary.source),
                    endpoint_cell(&summary.target),
                ];
                if multi_action {
                    row.push(summary.action_count.to_string());
                }
                row
            })
            .collect();
        let mut headers = vec!["REFERENCE", "STATE", "AUTHOR", "SOURCE", "TARGET"];
        if multi_action {
            headers.push("ACTIONS");
        }
        format!("{header}\n{}", render_table(&headers, &rows)?)
    };
    for backend in skipped {
        text.push_str(&format!(
            "\nnote: skipped the {} arm: {}",
            backend.as_str(),
            crate::cli_arms::skipped_arm_reason(*backend)
        ));
    }
    Ok(text)
}

/// One endpoint as a table cell: the repository, the branch in
/// parentheses when present. The commit SHA stays JSON-only (and
/// in the `show` text): a 40-hex SHA in a table cell would widen
/// every row.
fn endpoint_cell(endpoint: &PullRequestEndpoint) -> String {
    if endpoint.repository.is_empty() {
        return match &endpoint.branch {
            // A deleted fork: the repo is gone, but the branch the
            // PR came from is still known — name it, so the cell
            // is not blank while the JSON carries the branch.
            Some(branch) => format!("({branch})"),
            None => String::new(),
        };
    }
    match &endpoint.branch {
        Some(branch) => format!("{} ({branch})", endpoint.repository),
        None => endpoint.repository.clone(),
    }
}

// ---------- Tests ----------
// Fixture pull requests come from the library's `from_obs` on
// server-shaped XML and `from_gitea` on server-shaped JSON, so the
// converters and renderers are tested against the same documents
// the client reads.

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gitea::{GiteaPullRequest, GiteaReview, PrCreateOptions};
    use crate::http::HttpClient;
    use crate::local_build::RootMarker;
    use crate::obs::test_support::{
        FakeHttp, RestoreVar, TestTempDir, basic_credentials, run_test_in_subprocess,
    };
    use crate::obs::{
        BuildResult, BuildResults, BuildVerdict, FreshnessOutcome, PackageBuildStatus, SrPayload,
        VerdictOutcome, parse_request,
    };
    use crate::pull_request::{
        PullRequestAction, ReviewRequestOutcome, StagingCoordinates, SubmittedProvenance,
        git_submit_parts, resolve_git_submit_target,
    };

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

    /// A pull-request JSON body, shaped like Gitea 1.24.7 answers.
    const PR_JSON: &str = r#"{"number": 122, "user": {"login": "scarabeusiv"}, "title": "change_review_state", "body": "A test PR body.", "labels": [{"name": "bug"}], "state": "open", "draft": false, "merged": false, "mergeable": true, "head": {"label": "scarabeusiv:change-review-state", "ref": "change-review-state", "sha": "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa", "repo": {"full_name": "scarabeusiv/geectl"}}, "base": {"label": "main", "ref": "main", "sha": "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa", "repo": {"full_name": "openSUSE/geectl"}}}"#;

    /// Two reviews, shaped like Gitea 1.24.7 answers.
    const REVIEWS_JSON: &str = r#"[{"id": 1, "user": {"login": "plusky"}, "state": "APPROVED", "body": "Looks good.", "commit_id": "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa", "dismissed": false, "submitted_at": "2026-11-22T19:52:58Z"}, {"id": 2, "user": {"login": "mimi1vx"}, "state": "COMMENT", "body": "One nit.", "dismissed": false, "submitted_at": "2026-11-22T19:53:10Z"}]"#;

    fn fixture_obs_pull_request() -> PullRequest {
        let request = parse_request(REQUEST_XML).expect("fixture request parses");
        PullRequest::from_obs(&request).expect("fixture request maps")
    }

    fn fixture_gitea_pull_request() -> PullRequest {
        let pr: GiteaPullRequest = serde_json::from_str(PR_JSON).expect("fixture PR parses");
        let reviews: Vec<GiteaReview> =
            serde_json::from_str(REVIEWS_JSON).expect("fixture reviews parse");
        PullRequest::from_gitea("openSUSE", "geectl", &pr, &reviews).expect("fixture PR maps")
    }

    #[test]
    fn gitea_fixture_reviews_carry_their_event_ids() {
        let pr = fixture_gitea_pull_request();
        assert_eq!(pr.reviews.len(), 2);
        assert_eq!(pr.reviews[0].event_id, Some(1));
        assert_eq!(pr.reviews[1].event_id, Some(2));
        // The approval is recorded at the fixture head: current
        // while the head stands, stale once it moves.
        assert_eq!(
            pr.reviews[0].commit_id.as_deref(),
            pr.source.commit.as_deref()
        );
        assert_eq!(pr.reviews[1].commit_id, None);
        let text = render_pull_request_text(&pr);
        assert!(
            text.contains(
                "review 1 commit: e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa"
            ),
            "the recorded commit renders in text; got:\n{text}"
        );
    }

    #[test]
    fn request_review_text_dry_run_dedupes_repeated_obs_reviewers() {
        let reference = PullRequestRef::Obs(1398977);
        let reviewers = vec!["bob".to_string(), "bob".to_string()];
        let text = request_review_text(&reference, &reviewers, &None, &DryRun::new(true));
        assert_eq!(text, "dry-run: would ask bob to review obs:1398977");
    }

    #[test]
    fn request_review_text_dry_run_keeps_gitea_reviewers_verbatim() {
        let reference = PullRequestRef::Gitea {
            owner: "openSUSE".to_string(),
            repo: "geectl".to_string(),
            number: 122,
        };
        let reviewers = vec!["bob".to_string(), "bob".to_string()];
        let text = request_review_text(&reference, &reviewers, &None, &DryRun::new(true));
        assert_eq!(
            text,
            "dry-run: would ask bob, bob to review gitea:openSUSE/geectl#122"
        );
    }

    #[test]
    fn request_review_text_live_names_the_skipped_reviewers() {
        let reference = PullRequestRef::Obs(1398977);
        let outcome = Some(ReviewRequestOutcome {
            requested: vec!["carol".to_string()],
            skipped: vec!["bob".to_string()],
        });
        let text = request_review_text(&reference, &[], &outcome, &DryRun::new(false));
        assert_eq!(
            text,
            "asked carol to review obs:1398977; bob already has a pending review"
        );
    }

    #[test]
    fn request_review_payload_carries_the_skipped_names() {
        let reference = PullRequestRef::Obs(1398977);
        let outcome = Some(ReviewRequestOutcome {
            requested: vec!["carol".to_string()],
            skipped: vec!["bob".to_string()],
        });
        let payload = request_review_payload(&reference, &outcome, &DryRun::new(false)).unwrap();
        assert_eq!(payload["requested"], json!(["carol"]));
        assert_eq!(payload["skipped"], json!(["bob"]));
        assert_eq!(payload["dry_run"], false);
    }

    #[test]
    fn request_review_payload_dry_run_reports_unknown_skips_as_null() {
        let reference = PullRequestRef::Obs(1398977);
        let payload = request_review_payload(&reference, &None, &DryRun::new(true)).unwrap();
        assert!(payload["requested"].is_null());
        assert!(payload["skipped"].is_null());
        assert_eq!(payload["dry_run"], true);
    }

    #[test]
    fn dedupe_reviewers_keeps_the_first_occurrence() {
        assert_eq!(
            dedupe_reviewers(&["bob".to_string(), "alice".to_string(), "bob".to_string()]),
            vec!["bob", "alice"]
        );
    }

    #[test]
    fn pull_request_json_and_text_agree() {
        let pr = fixture_gitea_pull_request();
        let payload = payload_json(&pr).unwrap();
        assert_eq!(payload["reference"], "gitea:openSUSE/geectl#122");
        assert_eq!(payload["title"], "change_review_state");
        assert_eq!(payload["description"], "A test PR body.");
        assert_eq!(payload["author"], "scarabeusiv");
        assert_eq!(payload["status"], "open");
        assert_eq!(payload["draft"], false);
        assert_eq!(payload["merged"], false);
        assert_eq!(payload["mergeable"], true);
        assert_eq!(payload["merge_base"], serde_json::Value::Null);
        assert_eq!(payload["source"]["repository"], "scarabeusiv/geectl");
        assert_eq!(payload["source"]["branch"], "change-review-state");
        assert_eq!(payload["target"]["repository"], "openSUSE/geectl");
        assert_eq!(payload["target"]["branch"], "main");
        assert_eq!(payload["reviews"][0]["reviewer"], "plusky");
        assert_eq!(payload["reviews"][0]["state"], "approved");
        assert_eq!(payload["reviews"][0]["comment"], "Looks good.");
        assert_eq!(payload["reviews"][0]["event_id"], 1);
        assert_eq!(payload["reviews"][1]["event_id"], 2);
        assert_eq!(
            payload["reviews"][0]["commit_id"],
            "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa"
        );
        assert_eq!(payload["reviews"][1]["commit_id"], serde_json::Value::Null);
        assert_eq!(payload["labels"][0], "bug");

        // Every id, name and revision in the JSON appears in the text.
        let text = render_pull_request_text(&pr);
        for expected in [
            "gitea:openSUSE/geectl#122",
            "change_review_state",
            "A test PR body.",
            "scarabeusiv",
            "open",
            "scarabeusiv/geectl",
            "change-review-state",
            "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa",
            "openSUSE/geectl",
            "main",
            "plusky",
            "approved",
            "Looks good.",
            "mimi1vx",
            "commented",
            "One nit.",
            "bug",
        ] {
            assert!(
                text.contains(expected),
                "text missing {expected:?}:\n{text}"
            );
        }
    }

    #[test]
    fn gitea_mapping_strips_terminal_controls_from_free_text_fields() {
        // The Gitea arm maps server text into the unified PR: title,
        // body, review comments, and label names are stripped at the
        // mapping, so no downstream surface can print them.
        let mut pr: GiteaPullRequest = serde_json::from_str(PR_JSON).expect("fixture PR parses");
        pr.title = "ti\u{1b}[2Jtle".to_string();
        pr.body = Some("bo\u{7}dy\nline".to_string());
        pr.labels[0].name = "la\u{202e}bel".to_string();
        let mut reviews: Vec<GiteaReview> =
            serde_json::from_str(REVIEWS_JSON).expect("fixture reviews parse");
        reviews[0].body = Some("re\u{1b}]8;;http://x\u{7}view".to_string());
        let pr =
            PullRequest::from_gitea("openSUSE", "geectl", &pr, &reviews).expect("fixture PR maps");
        assert_eq!(pr.title, "title");
        assert_eq!(pr.description, "body\nline");
        assert_eq!(pr.labels, vec!["label".to_string()]);
        assert_eq!(pr.reviews[0].comment, "review");
    }

    #[test]
    fn pull_request_text_marks_stripped_terminal_controls_in_free_text_fields() {
        // Free text from the server reaches the terminal through the
        // PR render: escape sequences, carriage returns, bells, and
        // bidirectional marks are stripped, leaving a marker where
        // characters were removed, while newlines survive.
        let mut pr = fixture_gitea_pull_request();
        pr.title = "ti\u{1b}[2Jtle".to_string();
        pr.description = "de\u{7}sc\nription".to_string();
        pr.reviews[0].comment = "re\u{202e}view".to_string();
        pr.labels = vec!["la\rbel".to_string()];
        let text = render_pull_request_text(&pr);
        assert!(!text.contains('\u{1b}'), "text: {text}");
        assert!(!text.contains('\u{7}'), "text: {text}");
        assert!(!text.contains('\r'), "text: {text}");
        assert!(!text.contains('\u{202e}'), "text: {text}");
        assert!(text.contains("title: ti…tle"), "text: {text}");
        assert!(text.contains("description: de…sc\nription"), "text: {text}");
        assert!(text.contains("review 1 comment: re…view"), "text: {text}");
        assert!(text.contains("labels: la…bel"), "text: {text}");
    }

    #[test]
    fn obs_show_text_skips_the_absent_title_and_empty_target() {
        let pr = fixture_obs_pull_request();
        assert_eq!(pr.title, "");
        assert_eq!(pr.target.repository, "");
        let text = render_pull_request_text(&pr);
        assert!(
            !text.contains("title:"),
            "empty title must not render:\n{text}"
        );
        assert!(
            !text.contains("target:"),
            "empty target must not render:\n{text}"
        );
        for expected in [
            "obs:123",
            "creator",
            "open",
            "xyz/abc",
            "group group1",
            "review start",
        ] {
            assert!(
                text.contains(expected),
                "text missing {expected:?}:\n{text}"
            );
        }
    }

    #[test]
    fn show_text_names_the_merge_base() {
        let mut pr = fixture_gitea_pull_request();
        pr.merge_base = Some("0123456789abcdef0123456789abcdef01234567".to_string());
        let text = render_pull_request_text(&pr);
        assert!(
            text.contains("merge-base: 0123456789abcdef0123456789abcdef01234567"),
            "the text must name the merge base:\n{text}"
        );
    }

    #[test]
    fn show_text_strips_terminal_controls_from_the_merge_base() {
        // The merge base is server text like the title: control
        // characters must not reach the terminal through show text.
        let mut pr = fixture_gitea_pull_request();
        pr.merge_base = Some("0123456789abcdef\u{1b}[31m01234567".to_string());
        let text = render_pull_request_text(&pr);
        assert!(
            text.contains("merge-base: 0123456789abcdef01234567"),
            "the text must name the stripped merge base:\n{text}"
        );
        assert!(
            !text.contains('\u{1b}'),
            "no escape must survive the render:\n{text}"
        );
    }

    #[test]
    fn search_text_renders_a_table_and_names_the_empty_case() {
        let gitea_pr: GiteaPullRequest = serde_json::from_str(PR_JSON).expect("fixture PR parses");
        let summary = PullRequestSummary::from_gitea("openSUSE", "geectl", &gitea_pr)
            .expect("fixture PR maps");
        let text = render_search_text("", &[summary], &[]).expect("table renders");
        let mut lines = text.lines();
        let header = lines.next().expect("a header line");
        assert_eq!(header, "search (1 pull request)");
        let columns = lines.next().expect("a column header line");
        assert!(columns.contains("REFERENCE"));
        assert!(columns.contains("STATE"));
        assert!(columns.contains("AUTHOR"));
        assert!(columns.contains("SOURCE"));
        assert!(columns.contains("TARGET"));
        assert!(
            !columns.contains("ACTIONS"),
            "a single-action table carries no ACTIONS column:\n{text}"
        );
        let row = lines.next().expect("a row line");
        assert!(row.contains("gitea:openSUSE/geectl#122"));
        assert!(row.contains("open"));
        assert!(row.contains("scarabeusiv"));
        assert!(row.contains("scarabeusiv/geectl (change-review-state)"));
        assert!(row.contains("openSUSE/geectl (main)"));
        assert_eq!(
            render_search_text(" backend=gitea", &[], &[]).expect("empty table renders"),
            "search backend=gitea (0 pull requests)\nno pull requests"
        );
    }

    #[test]
    fn search_text_shows_the_actions_column_only_for_multi_action_rows() {
        let request = parse_request(REQUEST_XML).expect("fixture request parses");
        let summary = PullRequestSummary::from_obs(&request).expect("fixture request maps");
        assert_eq!(summary.action_count, 2);
        let text = render_search_text("", &[summary], &[]).expect("table renders");
        let mut lines = text.lines();
        let columns = lines.nth(1).expect("a column header line");
        assert!(columns.contains("ACTIONS"), "columns: {columns}");
        let row = lines.next().expect("a row line");
        assert!(row.trim_end().ends_with('2'), "row: {row}");
    }

    #[test]
    fn search_text_omits_skipped_items() {
        let gitea_pr: GiteaPullRequest = serde_json::from_str(PR_JSON).expect("fixture PR parses");
        let summary = PullRequestSummary::from_gitea("openSUSE", "geectl", &gitea_pr)
            .expect("fixture PR maps");
        let text = render_search_text("", &[summary], &[]).expect("table renders");
        assert!(
            !text.contains("skipped:"),
            "skipped read-backs are stderr diagnostics, never stdout text:\n{text}"
        );
        let text = render_search_text("", &[], &[]).expect("empty table renders");
        assert!(
            !text.contains("skipped:"),
            "an empty search still carries no skip lines:\n{text}"
        );
    }

    #[test]
    fn skipped_lines_name_each_skip() {
        let skipped = vec![SkippedSearchItem {
            reference: PullRequestRef::Gitea {
                owner: "openSUSE".to_string(),
                repo: "geectl".to_string(),
                number: 123,
            },
            kind: ErrorKind::NotFound,
            error: "not_found: the requested resource does not exist".to_string(),
        }];
        assert_eq!(
            skipped_lines(&skipped),
            vec![
                "skipped: gitea:openSUSE/geectl#123: not_found: the requested resource does not exist"
            ]
        );
        assert!(skipped_lines(&[]).is_empty());
    }

    #[test]
    fn search_payload_carries_skipped_items() {
        let issues = format!(
            "[{}, {}]",
            r#"{"number": 122, "user": {"login": "scarabeusiv"}, "title": "change_review_state", "body": "A test PR body.", "labels": [], "state": "open", "pull_request": {"merged": false, "draft": false}, "repository": {"full_name": "openSUSE/geectl"}}"#,
            r#"{"number": 123, "user": {"login": "scarabeusiv"}, "title": "change_review_state", "body": "A test PR body.", "labels": [], "state": "open", "pull_request": {"merged": false, "draft": false}, "repository": {"full_name": "openSUSE/geectl"}}"#,
        );
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/issues/search?type=pulls&state=open&page=1&limit=50",
                &issues,
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                PR_JSON,
            )
            .with_get_error(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/123",
                ErrorKind::NotFound,
            );
        let gitea = GiteaClient::with_base(
            &http,
            "https://src.opensuse.org",
            Credentials::Bearer {
                token: "test-token".into(),
            },
        )
        .unwrap();
        let client = PullRequestClient::new(None, Some(&gitea));
        let query = PullRequestSearch {
            backend: Some(PullRequestBackend::Gitea),
            ..Default::default()
        };
        let CommandOutput { payload, text, .. } =
            search_with(&client, &query, &[], " backend=gitea").unwrap();
        assert_eq!(payload["count"], 1);
        assert_eq!(payload["pull_requests"].as_array().unwrap().len(), 1);
        assert_eq!(payload["skipped_items"].as_array().unwrap().len(), 1);
        assert_eq!(
            payload["skipped_items"][0]["reference"],
            "gitea:openSUSE/geectl#123"
        );
        assert_eq!(payload["skipped_items"][0]["kind"], "not_found");
        assert!(
            !payload["skipped_items"][0]["error"]
                .as_str()
                .unwrap()
                .is_empty(),
            "the skipped item must carry the error: {}",
            payload["skipped_items"][0]
        );
        assert!(
            !text.contains("skipped:"),
            "skipped read-backs are stderr diagnostics, never stdout text:\n{text}"
        );
    }

    #[test]
    fn deleted_fork_source_renders_its_branch_in_both_formats() {
        let mut pr = fixture_gitea_pull_request();
        pr.source.repository = String::new();
        let text = render_pull_request_text(&pr);
        assert!(
            text.contains("source: (change-review-state)"),
            "a deleted-fork source must name its branch without a blank repository:\n{text}"
        );
        let gitea_pr: GiteaPullRequest = serde_json::from_str(PR_JSON).expect("fixture PR parses");
        let mut summary = PullRequestSummary::from_gitea("openSUSE", "geectl", &gitea_pr)
            .expect("fixture PR maps");
        summary.source.repository = String::new();
        let table = render_search_text("", &[summary], &[]).expect("table renders");
        assert!(
            table.contains("(change-review-state)"),
            "the search table must name the deleted-fork branch:\n{table}"
        );
    }

    #[test]
    fn show_text_names_a_multi_action_request() {
        let pr = fixture_obs_pull_request();
        assert_eq!(pr.action_count, 2);
        let text = render_pull_request_text(&pr);
        assert!(
            text.contains("actions: 2"),
            "the text must name the action count:\n{text}"
        );
        assert!(
            text.contains("action 1: submit xyz/abc"),
            "the text must name the first action:\n{text}"
        );
        assert!(
            text.contains("action 2: add_role -> home:foo"),
            "the text must name the second action:\n{text}"
        );
        let single = fixture_gitea_pull_request();
        assert_eq!(single.action_count, 1);
        assert!(
            !render_pull_request_text(&single).contains("actions:"),
            "a single-action PR names no count"
        );
        // The both-present and neither arms: a submit naming source
        // and target, and a delete naming neither.
        let mut both = fixture_obs_pull_request();
        both.actions = vec![
            PullRequestAction {
                kind: "submit".to_string(),
                source: PullRequestEndpoint {
                    repository: "src/proj".to_string(),
                    branch: None,
                    commit: None,
                },
                target: PullRequestEndpoint {
                    repository: "tgt/proj".to_string(),
                    branch: None,
                    commit: None,
                },
            },
            PullRequestAction {
                kind: "delete".to_string(),
                source: PullRequestEndpoint::default(),
                target: PullRequestEndpoint::default(),
            },
        ];
        both.action_count = 2;
        let text = render_pull_request_text(&both);
        assert!(
            text.contains("action 1: submit src/proj -> tgt/proj"),
            "the text must name an action with both endpoints:\n{text}"
        );
        assert!(
            text.contains("action 2: delete"),
            "the text must name an action with neither endpoint:\n{text}"
        );
    }

    #[test]
    fn search_table_names_a_multi_action_request() {
        let request = parse_request(REQUEST_XML).expect("fixture request parses");
        let summary = PullRequestSummary::from_obs(&request).expect("fixture request maps");
        assert_eq!(summary.action_count, 2);
        let table = render_search_text("", &[summary], &[]).expect("table renders");
        let row = table.lines().nth(2).expect("a row line");
        assert_eq!(row.split_whitespace().last(), Some("2"));
    }

    #[test]
    fn search_coordinates_echo_only_the_given_filters() {
        assert_eq!(search_coordinates(&[]), "");
        assert_eq!(
            search_coordinates(&[
                ("backend", &["gitea".to_string()]),
                ("state", &["open".to_string(), "merged".to_string()]),
                ("creator", &[]),
                ("reviewer", &["scarabeus_iv".to_string()]),
            ]),
            " backend=gitea state=open,merged reviewer=scarabeus_iv"
        );
        assert_eq!(search_header("", 0), "search (0 pull requests)");
        assert_eq!(
            search_header(" backend=gitea state=open", 2),
            "search backend=gitea state=open (2 pull requests)"
        );
    }

    #[test]
    fn search_repeated_reviewer_group_flags_parse_and_echo_in_text() {
        use clap::FromArgMatches;
        let command = PullRequestCommand::augment_subcommands(clap::Command::new("pull-request"));
        let matches = command
            .try_get_matches_from([
                "pull-request",
                "search",
                "--backend",
                "obs",
                "--reviewer",
                "plusky",
                "--reviewer-group",
                "factory-maintainers",
                "--reviewer-group",
                "python-maintainers",
            ])
            .unwrap();
        let PullRequestCommand::Search(args) =
            PullRequestCommand::from_arg_matches(&matches).unwrap()
        else {
            panic!("search parses as the search command");
        };
        assert_eq!(
            args.reviewer_group,
            vec![
                "factory-maintainers".to_string(),
                "python-maintainers".to_string()
            ]
        );
        let coordinates = search_args_coordinates(&args, &args.reviewer_group);
        assert_eq!(
            coordinates,
            " backend=obs reviewer=plusky reviewer-group=factory-maintainers,python-maintainers"
        );
        let text = render_search_text(&coordinates, &[], &[]).unwrap();
        assert_eq!(
            text,
            "search backend=obs reviewer=plusky \
             reviewer-group=factory-maintainers,python-maintainers (0 pull requests)\n\
             no pull requests"
        );
    }

    #[test]
    fn top_level_parser_keeps_repeated_reviewer_groups() {
        // The same repeated groups, through the actual top-level
        // parser: the flag lives on the search leaf, so both
        // values reach the leaf args.
        use clap::Parser;
        let cli = crate::cli::Cli::try_parse_from([
            "geectl",
            "pull-request",
            "search",
            "--reviewer-group",
            "factory-maintainers",
            "--reviewer-group",
            "python-maintainers",
        ])
        .expect("repeated groups parse through the top-level parser");
        match cli.command {
            Some(crate::cli::Command::PullRequest { command }) => match command {
                PullRequestCommand::Search(args) => {
                    assert_eq!(
                        args.reviewer_group,
                        vec![
                            "factory-maintainers".to_string(),
                            "python-maintainers".to_string()
                        ]
                    );
                }
                other => panic!("unexpected command: {other:?}"),
            },
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn parse_search_target_takes_exactly_one_slash() {
        let expected = "project/package (OBS) or owner/repo (Gitea)";
        assert_eq!(
            parse_search_target("openSUSE:Factory/geectl", expected).unwrap(),
            ("openSUSE:Factory".to_string(), "geectl".to_string())
        );
        for bad in ["geectl", "/geectl", "openSUSE:Factory/", "a/b/c", ""] {
            let err = parse_search_target(bad, expected).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidInput, "{bad:?}");
            assert!(
                err.to_string()
                    .contains(&format!("invalid --target {bad:?}: expected {expected}")),
                "unified diagnostic for {bad:?}: {err}"
            );
        }
    }

    #[test]
    fn search_empty_reviewer_group_fails_before_credential_lookup() {
        // Auth precedes the query build for a scoped backend, so
        // with no credentials the gate fails closed (51). The
        // InvalidInput half is pinned at the CLI by
        // `pull_request_search_empty_reviewer_group_fails_with_credentials`.
        let _env = crate::obs::test_support::pin_effective_env_unset();
        let args = SearchArgs {
            backend: Some("obs".to_string()),
            state: Vec::new(),
            creator: None,
            reviewer: None,
            reviewer_group: vec![String::new()],
            repo: None,
            target: Vec::new(),
        };
        let err = run_pull_request(
            PullRequestCommand::Search(args),
            &Debug::disabled(),
            true,
            None,
            false,
        )
        .expect_err("an empty reviewer group must fail in the preflight");
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
    }

    fn fixture_opinion() -> ReviewOpinion {
        ReviewOpinion {
            reviewer: "plusky".to_string(),
            team_id: None,
            group: None,
            event_id: None,
            commit_id: None,
            state: crate::pull_request::OpinionState::Approved,
            comment: "Looks good.".to_string(),
            when: Some("2026-11-22T19:52:58Z".to_string()),
        }
    }

    fn fixture_comment() -> ReviewComment {
        ReviewComment {
            id: 7,
            author: "plusky".to_string(),
            created: "2026-11-22T19:52:58Z".to_string(),
            body: "One nit.".to_string(),
            parent_id: None,
            diff_target: None,
            diff_file: None,
            diff_line: None,
        }
    }

    fn gitea_reference() -> PullRequestRef {
        PullRequestRef::Gitea {
            owner: "openSUSE".to_string(),
            repo: "geectl".to_string(),
            number: 122,
        }
    }

    #[test]
    fn approve_json_and_text_agree() {
        let reference = gitea_reference();
        let opinion = Some(fixture_opinion());
        let dry_run = DryRun::new(false);
        let payload = review_act_payload(&reference, &opinion, None, &dry_run).unwrap();
        assert_eq!(payload["reference"], "gitea:openSUSE/geectl#122");
        assert_eq!(payload["review"]["reviewer"], "plusky");
        assert_eq!(payload["review"]["state"], "approved");
        assert_eq!(payload["review"]["comment"], "Looks good.");
        assert_eq!(payload["review"]["when"], "2026-11-22T19:52:58Z");
        assert_eq!(payload["dry_run"], false);
        assert_eq!(payload["commit"], serde_json::Value::Null);
        assert!(payload.get("plan").is_none());

        let text = review_act_text(
            "approve",
            "approved",
            &reference,
            &opinion,
            Some("Looks good."),
            None,
            &dry_run,
        );
        for expected in [
            "gitea:openSUSE/geectl#122",
            "approved",
            "plusky",
            "Looks good.",
        ] {
            assert!(
                text.contains(expected),
                "text missing {expected:?}:\n{text}"
            );
        }
    }

    #[test]
    fn review_act_dry_run_reports_no_opinion_and_carries_the_plan() {
        let reference = gitea_reference();
        let dry_run = DryRun::new(true);
        dry_run.allow("approve pull request openSUSE/geectl#122");
        let payload = review_act_payload(&reference, &None, None, &dry_run).unwrap();
        assert_eq!(payload["review"], serde_json::Value::Null);
        assert_eq!(payload["dry_run"], true);
        assert_eq!(
            payload["plan"][0],
            "[dry-run] would: approve pull request openSUSE/geectl#122"
        );

        let text = review_act_text(
            "approve",
            "approved",
            &reference,
            &None,
            Some("Looks good."),
            None,
            &dry_run,
        );
        assert_eq!(
            text,
            "dry-run: would approve gitea:openSUSE/geectl#122 — Looks good."
        );
    }

    #[test]
    fn comment_json_and_text_agree() {
        let reference = gitea_reference();
        let comment = Some(fixture_comment());
        let dry_run = DryRun::new(false);
        let payload = comment_payload(&reference, &comment, None, &dry_run).unwrap();
        assert_eq!(payload["reference"], "gitea:openSUSE/geectl#122");
        assert_eq!(payload["comment"]["id"], 7);
        assert_eq!(payload["comment"]["author"], "plusky");
        assert_eq!(payload["comment"]["body"], "One nit.");
        assert_eq!(payload["dry_run"], false);

        let text = comment_text(&reference, &comment, "One nit.", None, &dry_run);
        for expected in [
            "gitea:openSUSE/geectl#122",
            "comment 7",
            "plusky",
            "One nit.",
        ] {
            assert!(
                text.contains(expected),
                "text missing {expected:?}:\n{text}"
            );
        }

        let dry_run = DryRun::new(true);
        let text = comment_text(&reference, &None, "One nit.", None, &dry_run);
        assert_eq!(
            text,
            "dry-run: would comment on gitea:openSUSE/geectl#122: One nit."
        );
    }

    #[test]
    fn comment_anchor_verified_and_unverified_reporting() {
        // A live action-only anchor reports unverified in text
        // and payload; a live diff anchor reports verified with
        // no note; dry-run verifies nothing.
        let reference = PullRequestRef::Obs(42);
        let comment = Some(fixture_comment());
        let live = DryRun::new(false);
        let action_only = CommentAnchor::new(Some("openSUSE:Factory"), Some("vim"), None, None)
            .expect("anchor validates");
        let payload = comment_payload(&reference, &comment, Some(&action_only), &live).unwrap();
        assert_eq!(payload["anchor_verified"], false);
        let text = comment_text(&reference, &comment, "note", Some(&action_only), &live);
        assert!(text.contains("anchor unverified"), "text: {text}");

        let diff = crate::obs::DiffPosition::new(None, Some("vim.spec"), Some(42), None, None)
            .expect("diff position validates")
            .expect("diff position present");
        let diff_anchor =
            CommentAnchor::new(Some("openSUSE:Factory"), Some("vim"), None, Some(diff))
                .expect("anchor validates");
        let payload = comment_payload(&reference, &comment, Some(&diff_anchor), &live).unwrap();
        assert_eq!(payload["anchor_verified"], true);
        let text = comment_text(&reference, &comment, "note", Some(&diff_anchor), &live);
        assert!(!text.contains("unverified"), "text: {text}");

        // A diff anchor the list cannot fully render reports
        // unverified: index-named file, revision pin, action-id
        // selection, and no target selection alike.
        for partial in [
            CommentAnchor::new(
                Some("openSUSE:Factory"),
                Some("vim"),
                None,
                crate::obs::DiffPosition::new(Some(0), None, Some(42), None, None)
                    .expect("diff position validates"),
            )
            .expect("anchor validates"),
            CommentAnchor::new(
                Some("openSUSE:Factory"),
                Some("vim"),
                None,
                crate::obs::DiffPosition::new(None, Some("vim.spec"), Some(42), Some("1"), None)
                    .expect("diff position validates"),
            )
            .expect("anchor validates"),
            CommentAnchor::new(
                None,
                None,
                Some("7"),
                crate::obs::DiffPosition::new(None, Some("vim.spec"), Some(42), None, None)
                    .expect("diff position validates"),
            )
            .expect("anchor validates"),
            CommentAnchor::new(
                None,
                None,
                None,
                crate::obs::DiffPosition::new(None, Some("vim.spec"), Some(42), None, None)
                    .expect("diff position validates"),
            )
            .expect("anchor validates"),
        ] {
            let payload = comment_payload(&reference, &comment, Some(&partial), &live).unwrap();
            assert_eq!(payload["anchor_verified"], false, "{partial:?}");
            let text = comment_text(&reference, &comment, "note", Some(&partial), &live);
            assert!(text.contains("anchor unverified"), "text: {text}");
        }

        let dry = DryRun::new(true);
        let payload = comment_payload(&reference, &None, Some(&diff_anchor), &dry).unwrap();
        assert_eq!(payload["anchor_verified"], false);
        let payload = comment_payload(&reference, &comment, None, &live).unwrap();
        assert_eq!(payload["anchor_verified"], serde_json::Value::Null);
    }

    #[test]
    fn comments_json_and_text_agree() {
        let reference = gitea_reference();
        let mut reply = fixture_comment();
        reply.id = 8;
        reply.parent_id = Some(7);
        reply.body = "Fixed.".to_string();
        let comments = vec![fixture_comment(), reply];
        let payload = comments_payload(&reference, &comments).unwrap();
        assert_eq!(payload["reference"], "gitea:openSUSE/geectl#122");
        assert_eq!(payload["count"], 2);
        assert_eq!(payload["comments"][1]["parent_id"], 8 - 1);

        let text = comments_text(&reference, &comments);
        for expected in [
            "comments for gitea:openSUSE/geectl#122 (2 comments)",
            "comment 7 by plusky at 2026-11-22T19:52:58Z: One nit.",
            "comment 8 by plusky at 2026-11-22T19:52:58Z: Fixed. (reply to 7)",
        ] {
            assert!(
                text.contains(expected),
                "text missing {expected:?}:\n{text}"
            );
        }
        assert_eq!(
            comments_text(&reference, &[]),
            "comments for gitea:openSUSE/geectl#122 (0 comments)\nno comments"
        );
    }

    #[test]
    fn comments_text_marks_stripped_terminal_controls_in_bodies() {
        // Comment bodies are free text from another user: escape
        // sequences, bells, and bidirectional marks are stripped at
        // the render, leaving a marker where characters were
        // removed.
        let reference = gitea_reference();
        let mut comment = fixture_comment();
        comment.body = "fi\u{1b}[2Jx\u{7}ed\nline\u{202e}two".to_string();
        let text = comments_text(&reference, &[comment]);
        assert!(!text.contains('\u{1b}'), "text: {text}");
        assert!(!text.contains('\u{7}'), "text: {text}");
        assert!(!text.contains('\u{202e}'), "text: {text}");
        assert!(
            text.contains("comment 7 by plusky at 2026-11-22T19:52:58Z: fi…x…ed\nline…two"),
            "text: {text}"
        );
    }

    #[test]
    fn comments_text_and_json_name_the_diff_anchor() {
        let reference = gitea_reference();
        let mut comment = fixture_comment();
        comment.diff_target = Some("openSUSE:Factory/vim".to_string());
        comment.diff_file = Some("src/vim.c".to_string());
        comment.diff_line = Some(42);
        comment.body = "please fix this".to_string();
        let payload = comments_payload(&reference, &[comment.clone()]).unwrap();
        assert_eq!(
            payload["comments"][0]["diff_target"],
            "openSUSE:Factory/vim"
        );
        assert_eq!(payload["comments"][0]["diff_file"], "src/vim.c");
        assert_eq!(payload["comments"][0]["diff_line"], 42);
        let text = comments_text(&reference, &[comment]);
        assert!(
            text.contains("comment 7 by plusky at 2026-11-22T19:52:58Z on openSUSE:Factory/vim src/vim.c:42: please fix this"),
            "text: {text}"
        );
        // The anchor's target/file are attacker-influenced package
        // names: control and bidi bytes in them are stripped from
        // the text render, while the JSON payload keeps the raw values.
        let mut nasty = fixture_comment();
        nasty.body = "please fix this".to_string();
        nasty.diff_target = Some("open\u{1b}[2JSUSE:Factory/vim".to_string());
        nasty.diff_file = Some("src/vim\u{202e}.c".to_string());
        nasty.diff_line = Some(42);
        let payload = comments_payload(&reference, &[nasty.clone()]).unwrap();
        assert_eq!(
            payload["comments"][0]["diff_target"],
            "open\u{1b}[2JSUSE:Factory/vim"
        );
        assert_eq!(payload["comments"][0]["diff_file"], "src/vim\u{202e}.c");
        let text = comments_text(&reference, &[nasty]);
        assert!(!text.contains('\u{1b}'), "text: {text}");
        assert!(!text.contains('\u{202e}'), "text: {text}");
        assert!(
            text.contains("comment 7 by plusky at 2026-11-22T19:52:58Z on open\u{2026}SUSE:Factory/vim src/vim\u{2026}.c:42: please fix this"),
            "text: {text}"
        );
    }

    fn fixture_staging_coordinates() -> StagingCoordinates {
        StagingCoordinates {
            project: "home:autogits_obs_staging_bot:perl:PR:1305".to_string(),
            package: "perl-Font-TTF".to_string(),
        }
    }

    fn fixture_failed_outcome() -> VerdictOutcome {
        VerdictOutcome {
            verdict: BuildVerdict::Failed,
            line: "FAILED \u{2014} home:autogits_obs_staging_bot:perl:PR:1305/perl-Font-TTF: unresolvable: openSUSE_Factory/x86_64".to_string(),
            green: vec![],
            red: vec![(
                "unresolvable".to_string(),
                "openSUSE_Factory/x86_64".to_string(),
                "nothing provides libfoo".to_string(),
            )],
            pending: vec![],
            pre_existing: vec![],
            not_judged: vec![],
            reference: None,
        }
    }

    fn fixture_staging_results() -> BuildResults {
        BuildResults {
            state: Some("abc".to_string()),
            results: vec![BuildResult {
                project: "home:autogits_obs_staging_bot:perl:PR:1305".to_string(),
                repository: "openSUSE_Factory".to_string(),
                arch: "x86_64".to_string(),
                code: "published".to_string(),
                state: "published".to_string(),
                dirty: false,
                details: None,
                statuses: vec![PackageBuildStatus {
                    package: "perl-Font-TTF".to_string(),
                    code: "succeeded".to_string(),
                    details: None,
                }],
            }],
        }
    }

    #[test]
    fn build_status_payload_carries_the_reference_and_verdict() {
        let reference = gitea_reference();
        let status = PrBuildStatus {
            coordinates: fixture_staging_coordinates(),
            outcome: fixture_failed_outcome(),
        };
        let payload = build_status_payload(&reference, &status).unwrap();
        assert_eq!(payload["reference"], "gitea:openSUSE/geectl#122");
        assert_eq!(
            payload["project"],
            "home:autogits_obs_staging_bot:perl:PR:1305"
        );
        assert_eq!(payload["package"], "perl-Font-TTF");
        assert_eq!(payload["verdict"], "FAILED");
        assert_eq!(payload["red"][0]["code"], "unresolvable");
        assert_eq!(payload["red"][0]["label"], "openSUSE_Factory/x86_64");
        assert_eq!(payload["red"][0]["detail"], "nothing provides libfoo");
    }

    #[test]
    fn build_status_text_opens_with_the_reference_and_verdict() {
        let reference = gitea_reference();
        let status = PrBuildStatus {
            coordinates: fixture_staging_coordinates(),
            outcome: fixture_failed_outcome(),
        };
        let text = build_status_text(&reference, &status);
        assert!(
            text.starts_with(
                "build status for gitea:openSUSE/geectl#122 (staging home:autogits_obs_staging_bot:perl:PR:1305/perl-Font-TTF):\nVERDICT: FAILED"
            ),
            "text: {text}"
        );
    }

    #[test]
    fn validate_payload_and_text_carry_the_verdict() {
        let reference = gitea_reference();
        let validation = GiteaTreeValidation {
            reference: reference.clone(),
            head_sha: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
            base_sha: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string(),
            target_project: Some("openSUSE:Factory".to_string()),
            target_package: Some("foo".to_string()),
            verdict: GiteaTreeVerdict::Pass,
            report: crate::validators::ValidatorReport::new(
                vec![crate::validators::Finding::warning(
                    "copyright-holder-removed",
                    "foo.spec: base copyright holder \"# Copyright (c) 2024 Jane\" has no line in the new spec".to_string(),
                )],
                vec!["skipped: version-downgrade: no base to compare against".to_string()],
            ),
        };
        let payload = validate_payload(&reference, &validation).unwrap();
        assert_eq!(payload["reference"], "gitea:openSUSE/geectl#122");
        assert_eq!(
            payload["head_sha"],
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        );
        assert_eq!(
            payload["base_sha"],
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
        );
        assert_eq!(payload["target_project"], "openSUSE:Factory");
        assert_eq!(payload["target_package"], "foo");
        assert_eq!(payload["verdict"], "pass");
        assert_eq!(payload["findings"][0]["severity"], "warning");
        assert_eq!(payload["findings"][0]["rule"], "copyright-holder-removed");
        assert_eq!(
            payload["skipped"][0],
            "skipped: version-downgrade: no base to compare against"
        );
        let text = validate_text(&reference, &validation).unwrap();
        assert!(
            text.starts_with("validation for gitea:openSUSE/geectl#122 (head aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa, base bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb) (target openSUSE:Factory/foo)"),
            "text: {text}"
        );
        assert!(
            text.contains("warning: copyright-holder-removed: foo.spec: base copyright holder"),
            "text: {text}"
        );
        assert!(text.ends_with("OK: clean"), "text: {text}");
    }

    #[test]
    fn validate_text_reports_error_findings_with_a_fail_line() {
        // A failing run still renders the report: the exit code
        // carries the failure, and the finding's escape sequence
        // is stripped from the text while the payload keeps it.
        let reference = gitea_reference();
        let validation = GiteaTreeValidation {
            reference: reference.clone(),
            head_sha: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
            base_sha: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string(),
            target_project: None,
            target_package: None,
            verdict: GiteaTreeVerdict::Fail,
            report: crate::validators::ValidatorReport::new(
                vec![crate::validators::Finding::error(
                    "source-entry-unresolved",
                    "foo.spec: Source: foo-2.0.tar.gz\u{1b}[31m resolves to no file in the package"
                        .to_string(),
                )],
                vec![],
            ),
        };
        let text = validate_text(&reference, &validation).unwrap();
        assert!(text.contains("1 finding(s)"), "text: {text}");
        assert!(text.contains("FAIL: 1 error finding(s)"), "text: {text}");
        assert!(
            text.contains("error: source-entry-unresolved:"),
            "text: {text}"
        );
        assert!(!text.contains('\u{1b}'), "text: {text}");
        assert!(text.contains('\u{2026}'), "text: {text}");
        assert_eq!(validate_exit_code(validation.verdict), 24);
        assert_eq!(validate_exit_code(GiteaTreeVerdict::Pass), 0);
        assert_eq!(validate_exit_code(GiteaTreeVerdict::Skipped), 0);
        // The payload keeps the raw message: the text strips it.
        let payload = validate_payload(&reference, &validation).unwrap();
        assert!(
            payload["findings"][0]["message"]
                .as_str()
                .unwrap()
                .contains('\u{1b}'),
            "payload: {payload}"
        );
    }

    #[test]
    fn validate_text_flattens_line_breaks_from_repository_data() {
        // Repository data can carry line breaks: a finding
        // message and the header SHAs flatten to one line in
        // the text, so a hostile value cannot forge extra
        // lines — while the payload keeps the raw values.
        let reference = gitea_reference();
        let validation = GiteaTreeValidation {
            reference: reference.clone(),
            head_sha: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\nfake: line".to_string(),
            base_sha: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string(),
            target_project: None,
            target_package: None,
            verdict: GiteaTreeVerdict::Fail,
            report: crate::validators::ValidatorReport::new(
                vec![crate::validators::Finding::error(
                    "source-entry-unresolved",
                    "foo.spec: Source: foo-2.0.tar.gz\nresolves to no file in the package"
                        .to_string(),
                )],
                vec![],
            ),
        };
        let text = validate_text(&reference, &validation).unwrap();
        assert!(
            text.starts_with("validation for gitea:openSUSE/geectl#122 (head aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa fake: line, base bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb)"),
            "text: {text}"
        );
        assert!(
            text.contains("foo.spec: Source: foo-2.0.tar.gz resolves to no file in the package"),
            "text: {text}"
        );
        // The payload keeps the raw values: the text flattens them.
        let payload = validate_payload(&reference, &validation).unwrap();
        assert!(
            payload["head_sha"].as_str().unwrap().contains('\n'),
            "payload: {payload}"
        );
        assert!(
            payload["findings"][0]["message"]
                .as_str()
                .unwrap()
                .contains('\n'),
            "payload: {payload}"
        );
    }

    #[test]
    fn staging_payload_carries_the_reference_and_matrix() {
        let reference = gitea_reference();
        let staging = PrStaging {
            coordinates: fixture_staging_coordinates(),
            results: fixture_staging_results(),
        };
        let payload = staging_payload(&reference, &staging).unwrap();
        assert_eq!(payload["reference"], "gitea:openSUSE/geectl#122");
        assert_eq!(
            payload["project"],
            "home:autogits_obs_staging_bot:perl:PR:1305"
        );
        assert_eq!(payload["package"], "perl-Font-TTF");
        assert_eq!(payload["results"]["state"], "abc");
        assert_eq!(
            payload["results"]["results"][0]["statuses"][0]["code"],
            "succeeded"
        );
    }

    #[test]
    fn staging_text_opens_with_the_reference_and_table() {
        let reference = gitea_reference();
        let staging = PrStaging {
            coordinates: fixture_staging_coordinates(),
            results: fixture_staging_results(),
        };
        let text = staging_text(&reference, &staging).expect("table renders");
        assert!(
            text.starts_with(
                "staging project for gitea:openSUSE/geectl#122: home:autogits_obs_staging_bot:perl:PR:1305/perl-Font-TTF\n"
            ),
            "text: {text}"
        );
        assert!(text.contains("perl-Font-TTF"), "text: {text}");
        assert!(text.contains("succeeded"), "text: {text}");
    }

    #[test]
    fn cancel_json_and_text_agree() {
        let reference = gitea_reference();
        let cancelled = Some(vec!["bob".to_string(), "@probe-team".to_string()]);
        let dry_run = DryRun::new(false);
        let payload = cancel_payload(&reference, &cancelled, &dry_run).unwrap();
        assert_eq!(payload["reference"], "gitea:openSUSE/geectl#122");
        assert_eq!(payload["cancelled"][0], "bob");
        assert_eq!(payload["cancelled"][1], "@probe-team");
        assert_eq!(payload["dry_run"], false);

        let text = cancel_text(&reference, &[], false, &cancelled, &dry_run);
        assert_eq!(
            text,
            "cancelled review requests on gitea:openSUSE/geectl#122: bob, @probe-team"
        );
        let text = cancel_text(&reference, &[], false, &Some(Vec::new()), &dry_run);
        assert_eq!(
            text,
            "no pending review requests to cancel on gitea:openSUSE/geectl#122"
        );

        let dry_run = DryRun::new(true);
        let text = cancel_text(&reference, &["bob".to_string()], false, &None, &dry_run);
        assert_eq!(
            text,
            "dry-run: would cancel the review request of bob on gitea:openSUSE/geectl#122"
        );
        let text = cancel_text(&reference, &[], true, &None, &dry_run);
        assert_eq!(
            text,
            "dry-run: would cancel all pending review requests on gitea:openSUSE/geectl#122"
        );
        let text = cancel_text(&reference, &[], true, &Some(Vec::new()), &dry_run);
        assert_eq!(
            text,
            "no pending review requests to cancel on gitea:openSUSE/geectl#122"
        );
    }

    #[test]
    fn level_act_json_and_text_agree() {
        let reference = gitea_reference();
        let outcome = ActOutcome {
            status: Some(PullRequestStatus::Merged),
            reread_error: None,
        };
        let dry_run = DryRun::new(false);
        let payload = level_act_payload(&reference, &outcome, &dry_run).unwrap();
        assert_eq!(payload["reference"], "gitea:openSUSE/geectl#122");
        assert_eq!(payload["status"], "merged");
        assert_eq!(payload["reread_error"], serde_json::Value::Null);
        assert_eq!(payload["dry_run"], false);
        assert!(payload.get("plan").is_none());

        let text = level_act_text(
            "merge",
            "merged",
            &reference,
            &outcome,
            Some("Merging."),
            &dry_run,
        );
        assert_eq!(
            text,
            "merged gitea:openSUSE/geectl#122 (now merged) — Merging."
        );
    }

    #[test]
    fn level_act_reread_failure_reports_the_landed_act() {
        // The act landed but the status could not be re-read:
        // the payload carries the failure, and the text says the
        // act landed — it never reads as failed.
        let reference = gitea_reference();
        let outcome = ActOutcome {
            status: None,
            reread_error: Some("NetworkError: no canned GET response".to_string()),
        };
        let dry_run = DryRun::new(false);
        let payload = level_act_payload(&reference, &outcome, &dry_run).unwrap();
        assert_eq!(payload["status"], serde_json::Value::Null);
        assert_eq!(
            payload["reread_error"],
            "NetworkError: no canned GET response"
        );

        let text = level_act_text(
            "decline",
            "declined",
            &reference,
            &outcome,
            Some("Not now."),
            &dry_run,
        );
        assert_eq!(
            text,
            "declined gitea:openSUSE/geectl#122, but the status could not be re-read: NetworkError: no canned GET response — Not now."
        );
    }

    #[test]
    fn level_act_dry_run_reports_no_status_and_carries_the_plan() {
        let reference = gitea_reference();
        let dry_run = DryRun::new(true);
        dry_run.allow("merge pull request openSUSE/geectl#122");
        let outcome = ActOutcome {
            status: None,
            reread_error: None,
        };
        let payload = level_act_payload(&reference, &outcome, &dry_run).unwrap();
        assert_eq!(payload["status"], serde_json::Value::Null);
        assert_eq!(payload["reread_error"], serde_json::Value::Null);
        assert_eq!(payload["dry_run"], true);
        assert_eq!(
            payload["plan"][0],
            "[dry-run] would: merge pull request openSUSE/geectl#122"
        );

        let text = level_act_text(
            "decline",
            "declined",
            &reference,
            &outcome,
            Some("Not now."),
            &dry_run,
        );
        assert_eq!(
            text,
            "dry-run: would decline gitea:openSUSE/geectl#122 — Not now."
        );
        let text = level_act_text("reopen", "reopened", &reference, &outcome, None, &dry_run);
        assert_eq!(text, "dry-run: would reopen gitea:openSUSE/geectl#122");
    }

    fn obs_submit_target_fixture() -> SubmitTarget {
        SubmitTarget::Obs(
            SrPayload::new(
                "home:alice",
                "foo",
                "home:devel",
                "foo",
                "Update foo",
                "- Update to 1.1.",
                &[],
            )
            .unwrap(),
        )
    }

    fn gitea_submit_target_fixture() -> SubmitTarget {
        SubmitTarget::Gitea {
            owner: "owner".to_string(),
            repo: "repo".to_string(),
            options: PrCreateOptions::new("feature", "main", "Update foo").unwrap(),
        }
    }

    fn obs_submitted_fixture() -> Submitted {
        Submitted {
            reference: PullRequestRef::Obs(123),
            superseded: vec![PullRequestRef::Obs(122)],
            provenance: None,
            freshness: Some(FreshnessOutcome::Checked),
            warnings: vec![],
            validator_findings: Vec::new(),
            validator_skipped: Vec::new(),
        }
    }

    fn gitea_submitted_fixture() -> Submitted {
        Submitted {
            reference: PullRequestRef::Gitea {
                owner: "owner".to_string(),
                repo: "repo".to_string(),
                number: 7,
            },
            superseded: vec![],
            provenance: Some(SubmittedProvenance {
                source_repo: "scarabeus_iv/foo".to_string(),
                source_branch: "feature".to_string(),
                base_repo: "owner/repo".to_string(),
                base_branch: "main".to_string(),
                instance: "https://src.opensuse.org".to_string(),
            }),
            freshness: None,
            warnings: vec![],
            validator_findings: Vec::new(),
            validator_skipped: Vec::new(),
        }
    }

    #[test]
    fn submit_json_and_text_agree() {
        let target = obs_submit_target_fixture();
        let submitted = Some(obs_submitted_fixture());
        let dry_run = DryRun::new(false);
        let payload = submit_payload(&submitted, &[], &[], &dry_run).unwrap();
        assert_eq!(payload["reference"], "obs:123");
        assert_eq!(payload["superseded"][0], "obs:122");
        assert_eq!(payload["dry_run"], false);
        assert_eq!(payload["freshness"], "checked");
        assert!(payload.get("plan").is_none());
        let text = submit_text(&target, &submitted, &[], &[], &dry_run);
        assert_eq!(text, "filed obs:123 (supersedes obs:122)");

        let dry_run = DryRun::new(true);
        dry_run.allow("file a submit request for home:alice/foo to home:devel");
        let payload = submit_payload(&None, &[], &[], &dry_run).unwrap();
        assert_eq!(payload["reference"], serde_json::Value::Null);
        assert_eq!(payload["superseded"], serde_json::Value::Null);
        assert_eq!(payload["dry_run"], true);
        assert_eq!(
            payload["plan"][0],
            "[dry-run] would: file a submit request for home:alice/foo to home:devel"
        );
        let text = submit_text(&target, &None, &[], &[], &dry_run);
        assert_eq!(
            text,
            "dry-run: would file a submit request for home:alice/foo to home:devel"
        );
    }
    #[test]
    fn submit_payload_and_text_carry_the_validator_findings() {
        let mut submitted = obs_submitted_fixture();
        submitted.validator_findings = vec![crate::validators::Finding::warning(
            "copyright-holder-removed",
            "dropped copyright holder Ioda-Net Sàrl … Bruno Friedmann from foo.spec".to_string(),
        )];
        submitted.validator_skipped = vec![
            "skipped: entry-author-matches-submitter: no submitter identity resolved".to_string(),
        ];
        let submitted = Some(submitted);
        let dry_run = DryRun::new(false);
        let payload = submit_payload(&submitted, &[], &[], &dry_run).unwrap();
        assert_eq!(
            payload["validator_findings"][0]["rule"],
            "copyright-holder-removed"
        );
        assert!(
            payload["validator_skipped"][0]
                .as_str()
                .unwrap()
                .contains("entry-author-matches-submitter"),
            "{payload}"
        );
        let target = obs_submit_target_fixture();
        let text = submit_text(&target, &submitted, &[], &[], &dry_run);
        assert!(
            text.contains("warning: copyright-holder-removed: dropped copyright holder"),
            "live text carries the finding: {text}"
        );
        assert!(
            text.contains("skipped: entry-author-matches-submitter:"),
            "live text carries the skipped rule: {text}"
        );
    }

    #[test]
    fn submit_payload_strips_and_text_flattens_a_hostile_skipped_string() {
        // A hostile finding and a hostile skip ride the submitted
        // handle: the JSON strips them silently and the text
        // flattens each to one line.
        let mut submitted = obs_submitted_fixture();
        submitted.validator_findings = vec![crate::validators::Finding::error(
            "source-entry-unresolved",
            "foo.spec: Source: a\tb\nc\u{1b}[31md\u{2028}e".to_string(),
        )];
        submitted.validator_skipped =
            vec!["skipped: changelog: file foo\u{202e}\u{200b}bar.changes\ninjected".to_string()];
        let submitted = Some(submitted);
        let dry_run = DryRun::new(false);
        let payload = submit_payload(&submitted, &[], &[], &dry_run).unwrap();
        let skipped = payload["validator_skipped"][0].as_str().unwrap();
        assert!(!skipped.contains("\u{202e}"), "bidi survives into JSON");
        assert!(
            !skipped.contains("\u{200b}"),
            "zero-width survives into JSON"
        );
        assert!(skipped.contains("foobar.changes"), "readable tail survives");
        let message = payload["validator_findings"][0]["message"]
            .as_str()
            .unwrap();
        assert!(!message.contains("\u{1b}"), "escape survives into JSON");
        assert!(message.contains("foo.spec"), "readable head survives");
        let target = obs_submit_target_fixture();
        let text = submit_text(&target, &submitted, &[], &[], &dry_run);
        assert!(
            text.contains("error: source-entry-unresolved: foo.spec: Source: a b c\u{2026}d e"),
            "live text carries the flattened finding"
        );
        assert!(
            text.contains("skipped: changelog: file foo\u{2026}bar.changes injected"),
            "live text carries the flattened skip"
        );
    }

    fn open_submission_warning_fixture() -> OpenSubmission {
        OpenSubmission {
            reference: PullRequestRef::Obs(1398493),
            title: "Update foo".to_string(),
            author: "someone_else".to_string(),
            ownership: crate::pull_request::SubmissionOwnership::Theirs,
            direction: crate::pull_request::OpenSubmissionDirection::ToPackage,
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
        }
    }

    #[test]
    fn submit_payload_and_text_carry_open_submission_warnings() {
        let target = obs_submit_target_fixture();
        let submitted = Some(obs_submitted_fixture());
        let warnings = vec![open_submission_warning_fixture()];
        let dry_run = DryRun::new(false);
        let payload = submit_payload(&submitted, &warnings, &[], &dry_run).unwrap();
        assert_eq!(payload["warnings"][0]["reference"], "obs:1398493");
        assert_eq!(payload["warnings"][0]["title"], "Update foo");
        assert_eq!(payload["warnings"][0]["author"], "someone_else");
        assert_eq!(payload["warnings"][0]["ownership"], "theirs");
        assert_eq!(payload["warnings"][0]["direction"], "to_package");
        assert_eq!(
            payload["warnings"][0]["source"]["repository"],
            "home:other/foo"
        );
        let text = submit_text(&target, &submitted, &warnings, &[], &dry_run);
        assert_eq!(
            text,
            "filed obs:123 (supersedes obs:122)\nwarning: request obs:1398493 (\"Update foo\") by someone_else (theirs)"
        );
        // A warnings read the filing could not complete is named
        // too, in the payload and the text — never silent.
        let skipped = vec![
            "open-pull-request warnings unavailable: the Gitea read failed: server error"
                .to_string(),
        ];
        let payload = submit_payload(&submitted, &warnings, &skipped, &dry_run).unwrap();
        assert_eq!(payload["warnings_skipped"][0], skipped[0]);
        assert_eq!(payload["warnings"][0]["reference"], "obs:1398493");
        let text = submit_text(&target, &submitted, &warnings, &skipped, &dry_run);
        assert_eq!(
            text,
            "filed obs:123 (supersedes obs:122)\nwarning: request obs:1398493 (\"Update foo\") by someone_else (theirs)\nwarning: open-pull-request warnings unavailable: the Gitea read failed: server error"
        );
        // Dry-run: the warnings ride the payload too — the plan
        // carries them as well.
        let dry_run = DryRun::new(true);
        let payload = submit_payload(&None, &warnings, &[], &dry_run).unwrap();
        assert_eq!(payload["warnings"][0]["reference"], "obs:1398493");
        assert_eq!(payload["warnings"][0]["ownership"], "theirs");
    }

    #[test]
    fn submit_text_names_a_skipped_freshness_check() {
        // A live OBS filing whose git-backed source could not
        // be freshness-checked says so in the text as well as
        // the payload.
        let target = obs_submit_target_fixture();
        let submitted = Some(Submitted {
            reference: PullRequestRef::Obs(123),
            superseded: vec![PullRequestRef::Obs(122)],
            provenance: None,
            freshness: Some(FreshnessOutcome::SkippedNoToken),
            warnings: vec![],
            validator_findings: Vec::new(),
            validator_skipped: Vec::new(),
        });
        let dry_run = DryRun::new(false);
        let payload = submit_payload(&submitted, &[], &[], &dry_run).unwrap();
        assert_eq!(payload["freshness"], "skipped_no_token");
        let text = submit_text(&target, &submitted, &[], &[], &dry_run);
        assert_eq!(
            text,
            "filed obs:123 (supersedes obs:122) (freshness check skipped: no Gitea token configured)"
        );
    }

    #[test]
    fn record_submitted_request_records_obs_and_gitea() {
        let (_dir, wc) = git_parts_checkout(None);
        record_submitted_request(&wc.root, &Some(obs_submitted_fixture()));
        assert_eq!(
            working_copy::submitted_request(&wc.root).unwrap(),
            Some(123)
        );
        // A Gitea pull request records its handle for `update`:
        // the OBS record stands alongside it.
        record_submitted_request(&wc.root, &Some(gitea_submitted_fixture()));
        assert_eq!(
            working_copy::submitted_request(&wc.root).unwrap(),
            Some(123)
        );
        assert_eq!(
            working_copy::submitted_pull_request(&wc.root).unwrap(),
            Some(gitea_submitted_fixture().reference)
        );
        // A dry run that filed nothing records nothing.
        record_submitted_request(&wc.root, &None);
        assert_eq!(
            working_copy::submitted_request(&wc.root).unwrap(),
            Some(123)
        );
        assert_eq!(
            working_copy::submitted_pull_request(&wc.root).unwrap(),
            Some(gitea_submitted_fixture().reference)
        );
    }

    #[test]
    fn record_submitted_pull_request_records_gitea_and_ignores_obs() {
        let (_dir, wc) = git_parts_checkout(None);
        record_submitted_pull_request(&wc.root, &Some(gitea_submitted_fixture()));
        let reference = PullRequestRef::Gitea {
            owner: "owner".to_string(),
            repo: "repo".to_string(),
            number: 7,
        };
        assert_eq!(
            working_copy::submitted_pull_request(&wc.root).unwrap(),
            Some(reference.clone())
        );
        // The submit-time provenance lands beside the handle.
        assert_eq!(
            working_copy::submitted_pull_request_provenance(&wc.root).unwrap(),
            gitea_submitted_fixture().provenance
        );
        // An OBS submit request is not a pull request: the
        // earlier record stands.
        record_submitted_pull_request(&wc.root, &Some(obs_submitted_fixture()));
        assert_eq!(
            working_copy::submitted_pull_request(&wc.root).unwrap(),
            Some(reference.clone())
        );
        // A dry run that filed nothing records nothing.
        record_submitted_pull_request(&wc.root, &None);
        assert_eq!(
            working_copy::submitted_pull_request(&wc.root).unwrap(),
            Some(reference)
        );
    }

    #[test]
    fn submitted_record_warning_names_the_stale_record_when_recovery_fails() {
        // The CLI warning for a write whose recovery
        // clear also failed names the stale record, so it reads
        // differently from the warning for a write whose recovery
        // cleared it.
        let err = GeectlError::new(ErrorKind::WorkingCopyInconsistent, "write failed")
            .with_stale_submitted_record();
        let warning = submitted_record_warning("obs:1398493", &err);
        assert!(
            warning.contains("filed obs:1398493 but could not record it"),
            "warning: {warning}"
        );
        assert!(
            warning.contains("the stale record could not be cleared"),
            "warning: {warning}"
        );
        assert!(
            warning.contains("may still carry the previous submission"),
            "warning: {warning}"
        );
    }

    #[test]
    fn submitted_record_warning_says_only_the_record_is_missing_when_recovery_clears() {
        let err = GeectlError::new(ErrorKind::WorkingCopyInconsistent, "write failed");
        let warning = submitted_record_warning("gitea:alice/foo#7", &err);
        assert!(
            warning.contains("filed gitea:alice/foo#7 but could not record it"),
            "warning: {warning}"
        );
        assert!(!warning.contains("stale record"), "warning: {warning}");
        assert!(!warning.contains("may still carry"), "warning: {warning}");
    }

    #[test]
    fn cleanup_result_json_and_text_agree() {
        let dry_run = DryRun::new(false);
        let CommandOutput { payload, text, .. } =
            cleanup_result("home:alice", "foo", None, None, &[], false, &dry_run).unwrap();
        assert_eq!(payload["recorded"], serde_json::Value::Null);
        assert_eq!(payload["state"], serde_json::Value::Null);
        assert_eq!(payload["roots"], serde_json::json!([]));
        assert_eq!(
            text,
            "project: home:alice package: foo request: none recorded"
        );

        let pending = CleanupRootOutcome {
            root: std::path::PathBuf::from("/cache/build-roots/home%3Aalice/foo/standard-x86_64"),
            entries: None,
            bytes: None,
            status: "pending",
            refused: None,
        };
        let CommandOutput { payload, text, .. } = cleanup_result(
            "home:alice",
            "foo",
            Some(PullRequestRef::Obs(1398492)),
            Some("review"),
            std::slice::from_ref(&pending),
            false,
            &dry_run,
        )
        .unwrap();
        assert_eq!(payload["recorded"], "obs:1398492");
        assert_eq!(payload["state"], "review");
        assert_eq!(payload["roots"][0]["status"], "pending");
        assert_eq!(payload["record_cleared"], false);
        assert_eq!(payload["roots"][0]["entries"], Value::Null);
        assert_eq!(payload["roots"][0]["bytes"], Value::Null);
        assert_eq!(
            text,
            "project: home:alice package: foo request: obs:1398492 state: review\npending /cache/build-roots/home%3Aalice/foo/standard-x86_64 (\u{2014})"
        );

        let wiped = CleanupRootOutcome {
            root: std::path::PathBuf::from("/cache/build-roots/home%3Aalice/foo/standard-x86_64"),
            entries: Some(3),
            bytes: Some(99),
            status: "wiped",
            refused: None,
        };
        let CommandOutput { payload, text, .. } = cleanup_result(
            "home:alice",
            "foo",
            Some(PullRequestRef::Obs(1398492)),
            Some("accepted"),
            std::slice::from_ref(&wiped),
            true,
            &dry_run,
        )
        .unwrap();
        assert_eq!(payload["roots"][0]["status"], "wiped");
        assert_eq!(payload["record_cleared"], true);
        assert_eq!(
            text,
            "project: home:alice package: foo request: obs:1398492 state: accepted\nwiped /cache/build-roots/home%3Aalice/foo/standard-x86_64 (3 entries, 99 bytes)"
        );
    }

    /// A build root for the cleanup tests:
    /// `cache/build-roots/home%3Aalice/foo/standard-<arch>` with a
    /// marker naming the `git_parts_checkout` package. The marker
    /// file name mirrors `local_build::ROOT_MARKER`.
    fn cleanup_root(cache: &std::path::Path) -> std::path::PathBuf {
        let root = cache
            .join("build-roots")
            .join("home%3Aalice")
            .join("foo")
            .join(format!("standard-{}", std::env::consts::ARCH));
        std::fs::create_dir_all(&root).unwrap();
        let marker = RootMarker {
            project: "home:alice".to_string(),
            package: "foo".to_string(),
            repo: "standard".to_string(),
            arch: std::env::consts::ARCH.to_string(),
            flavor: None,
            image_digest: None,
            engine_version: None,
            created_unix: 0,
            last_build_unix: 0,
            last_success_digest: None,
            verified_rpmlist_digest: None,
            invocation: false,
        };
        std::fs::write(
            root.join(".geectl-build-root"),
            serde_json::to_string(&marker).unwrap(),
        )
        .unwrap();
        std::fs::write(root.join("stale-output"), b"stale").unwrap();
        root
    }

    /// A submit-request read for the cleanup tests, in the given
    /// state, from the given source project and package.
    fn cleanup_request_xml_for(state: &str, source_project: &str, source_package: &str) -> String {
        format!(
            "<request id=\"1398492\" creator=\"scarabeus_iv\"><action type=\"submit\"><source project=\"{source_project}\" package=\"{source_package}\" /><target project=\"home:devel\" package=\"foo\" /></action><state name=\"{state}\" who=\"alice\" when=\"2026-11-24T00:00:00Z\" /><description>Update foo</description></request>"
        )
    }

    /// A submit-request read for the cleanup tests, in the given
    /// state, filed from this checkout (home:alice/foo).
    fn cleanup_request_xml(state: &str) -> String {
        cleanup_request_xml_for(state, "home:alice", "foo")
    }

    #[test]
    fn cleanup_with_wipes_roots_and_clears_the_record_on_accept() {
        let (_dir, wc) = git_parts_checkout(None);
        working_copy::record_submitted_request(&wc.root, 1398492).unwrap();
        let cache = tempfile::tempdir().unwrap();
        let root = cleanup_root(cache.path());
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/request/1398492?withhistory=1",
            &cleanup_request_xml("accepted"),
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let cfg = config::Config {
            build_cache_dir: Some(cache.path().to_string_lossy().to_string()),
            ..Default::default()
        };
        let dry_run = DryRun::new(false);
        let CommandOutput { payload, text, .. } =
            cleanup_with(Some(&client), &cfg, &wc, 1398492, &dry_run).unwrap();
        assert_eq!(payload["state"], "accepted");
        assert_eq!(payload["recorded"], "obs:1398492");
        assert_eq!(payload["roots"][0]["status"], "wiped");
        assert_eq!(payload["record_cleared"], true);
        assert!(text.contains("wiped"));
        assert!(!root.join("stale-output").exists());
        assert_eq!(working_copy::submitted_request(&wc.root).unwrap(), None);
    }

    #[test]
    fn cleanup_with_refuses_the_wipe_when_the_record_repointed() {
        let (_dir, wc) = git_parts_checkout(None);
        // The record moved on after the read that decided this
        // cleanup: the wipe is for 1398492, the record now names
        // 1398493. The cleanup revalidates under the writer lock
        // before the first destructive action, so the replacement
        // keeps both its roots and its metadata.
        working_copy::record_submitted_request(&wc.root, 1398493).unwrap();
        let cache = tempfile::tempdir().unwrap();
        let root = cleanup_root(cache.path());
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/request/1398492?withhistory=1",
            &cleanup_request_xml("accepted"),
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let cfg = config::Config {
            build_cache_dir: Some(cache.path().to_string_lossy().to_string()),
            ..Default::default()
        };
        let dry_run = DryRun::new(false);
        let err = cleanup_with(Some(&client), &cfg, &wc, 1398492, &dry_run).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.to_string().contains("changed during cleanup"),
            "refusal names the moved record: {err}"
        );
        assert!(root.join("stale-output").exists());
        assert_eq!(
            working_copy::submitted_request(&wc.root).unwrap(),
            Some(1398493)
        );
    }

    #[test]
    fn cleanup_with_keeps_roots_and_the_record_while_in_review() {
        let (_dir, wc) = git_parts_checkout(None);
        working_copy::record_submitted_request(&wc.root, 1398492).unwrap();
        let cache = tempfile::tempdir().unwrap();
        let root = cleanup_root(cache.path());
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/request/1398492?withhistory=1",
            &cleanup_request_xml("review"),
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let cfg = config::Config {
            build_cache_dir: Some(cache.path().to_string_lossy().to_string()),
            ..Default::default()
        };
        let dry_run = DryRun::new(false);
        let CommandOutput { payload, text, .. } =
            cleanup_with(Some(&client), &cfg, &wc, 1398492, &dry_run).unwrap();
        assert_eq!(payload["state"], "review");
        assert_eq!(payload["roots"][0]["status"], "pending");
        assert_eq!(payload["record_cleared"], false);
        assert!(text.contains("pending"));
        assert!(root.join("stale-output").exists());
        assert_eq!(
            working_copy::submitted_request(&wc.root).unwrap(),
            Some(1398492)
        );
    }

    #[test]
    fn cleanup_with_refuses_a_foreign_accepted_request() {
        let (_dir, wc) = git_parts_checkout(None);
        working_copy::record_submitted_request(&wc.root, 1398492).unwrap();
        let cache = tempfile::tempdir().unwrap();
        let root = cleanup_root(cache.path());
        // Accepted, but filed from another checkout: the wipe
        // must not happen and the record must stay.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/request/1398492?withhistory=1",
            &cleanup_request_xml_for("accepted", "home:bob", "bar"),
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let cfg = config::Config {
            build_cache_dir: Some(cache.path().to_string_lossy().to_string()),
            ..Default::default()
        };
        let dry_run = DryRun::new(false);
        let err = cleanup_with(Some(&client), &cfg, &wc, 1398492, &dry_run).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.to_string().contains("not filed from home:alice/foo"));
        assert!(root.join("stale-output").exists());
        assert_eq!(
            working_copy::submitted_request(&wc.root).unwrap(),
            Some(1398492)
        );
    }

    #[test]
    fn cleanup_with_plans_from_the_local_record_in_dry_run() {
        let (_dir, wc) = git_parts_checkout(None);
        working_copy::record_submitted_request(&wc.root, 1398492).unwrap();
        let cache = tempfile::tempdir().unwrap();
        let root = cleanup_root(cache.path());
        // No canned reads: a dry run must not touch the server.
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let cfg = config::Config {
            build_cache_dir: Some(cache.path().to_string_lossy().to_string()),
            ..Default::default()
        };
        let dry_run = DryRun::new(true);
        let CommandOutput { payload, text, .. } =
            cleanup_with(Some(&client), &cfg, &wc, 1398492, &dry_run).unwrap();
        assert_eq!(payload["state"], serde_json::Value::Null);
        assert_eq!(payload["roots"][0]["status"], "planned");
        assert_eq!(payload["dry_run"], true);
        assert!(text.contains("would wipe"));
        assert!(text.contains("request state not read in dry-run"));
        assert!(text.contains("obs:1398492 is accepted"));
        assert!(root.join("stale-output").exists());
        assert_eq!(
            working_copy::submitted_request(&wc.root).unwrap(),
            Some(1398492)
        );
    }

    /// The Gitea pull request the cleanup tests read: number 122
    /// in `openSUSE/geectl`, filed from the fork
    /// `scarabeus_iv/foo` the fixture checkout syncs from — the
    /// shape the submit path files: the head is the fork, the
    /// base the parent — in the given state.
    fn cleanup_pr_json(state: &str, merged: bool) -> String {
        PR_JSON
            .replace("\"state\": \"open\"", &format!("\"state\": \"{state}\""))
            .replace("\"merged\": false", &format!("\"merged\": {merged}"))
            .replace("scarabeusiv/geectl", "scarabeus_iv/foo")
    }

    /// The submit-time provenance matching `cleanup_pr_json`:
    /// the fork and branch the pull request was filed from, the
    /// repo and branch it targets, and the instance it was filed
    /// on.
    fn cleanup_provenance() -> SubmittedProvenance {
        SubmittedProvenance {
            source_repo: "scarabeus_iv/foo".to_string(),
            source_branch: "change-review-state".to_string(),
            base_repo: "openSUSE/geectl".to_string(),
            base_branch: "main".to_string(),
            instance: "https://src.opensuse.org".to_string(),
        }
    }

    /// The record a cleanup test decided on, read back from
    /// the checkout: every test below records the decided pair
    /// before calling `cleanup_with_gitea`, except the
    /// re-pointed-record test, which builds its decided record
    /// by hand because the record on disk moved on.
    fn decided_cleanup_record(wc: &working_copy::WorkingCopy) -> working_copy::SubmittedRecord {
        working_copy::submitted_pull_request_snapshot(&wc.root)
            .unwrap()
            .unwrap()
    }

    /// The same pull request with the fork deleted after the
    /// merge: the head repo is gone, so the head endpoint carries
    /// no repository and the guard falls back to the record.
    fn cleanup_pr_json_deleted_fork() -> String {
        cleanup_pr_json("closed", true).replace(
            "\"repo\": {\"full_name\": \"scarabeus_iv/foo\"}",
            "\"repo\": null",
        )
    }

    /// A fixture checkout whose scmsync URL names the given repo.
    fn gitea_parts_checkout(url: &str) -> (tempfile::TempDir, working_copy::WorkingCopy) {
        let (dir, _wc) = git_parts_checkout(None);
        let root = dir.path();
        assert!(
            crate::env::command("git")
                .current_dir(root)
                .args(["config", "--local", "geectl.scmsync-url", url])
                .output()
                .unwrap()
                .status
                .success()
        );
        let wc = working_copy::open(root).unwrap();
        (dir, wc)
    }

    /// The recorded reference names the repo the pull request
    /// was filed into — the parent — as `submit` records it, not
    /// the fork it was filed from.
    fn cleanup_gitea_reference() -> PullRequestRef {
        PullRequestRef::Gitea {
            owner: "openSUSE".to_string(),
            repo: "geectl".to_string(),
            number: 122,
        }
    }

    #[test]
    fn cleanup_with_gitea_wipes_roots_and_clears_the_record_on_merge() {
        let (_dir, wc) = gitea_parts_checkout("https://src.opensuse.org/scarabeus_iv/foo");
        let reference = cleanup_gitea_reference();
        working_copy::record_submitted_pull_request(
            &wc.root,
            &reference,
            Some(&cleanup_provenance()),
        )
        .unwrap();
        let cache = tempfile::tempdir().unwrap();
        let root = cleanup_root(cache.path());
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                &cleanup_pr_json("closed", true),
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/reviews?page=1&limit=50",
                REVIEWS_JSON,
            );
        let gitea = GiteaClient::new(
            &http,
            Credentials::Bearer {
                token: "test-token".into(),
            },
        )
        .unwrap();
        let client = PullRequestClient::new(None, Some(&gitea));
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let cfg = config::Config {
            build_cache_dir: Some(cache.path().to_string_lossy().to_string()),
            ..Default::default()
        };
        let dry_run = DryRun::new(false);
        let CommandOutput { payload, text, .. } = cleanup_with_gitea(
            Some(&obs),
            &client,
            &cfg,
            &wc,
            &decided_cleanup_record(&wc),
            &dry_run,
        )
        .unwrap();
        assert_eq!(payload["state"], "merged");
        assert_eq!(payload["recorded"], "gitea:openSUSE/geectl#122");
        assert_eq!(payload["roots"][0]["status"], "wiped");
        assert_eq!(payload["record_cleared"], true);
        assert!(text.contains("wiped"));
        assert!(!root.join("stale-output").exists());
        assert_eq!(
            working_copy::submitted_pull_request(&wc.root).unwrap(),
            None
        );
    }

    #[test]
    fn cleanup_with_gitea_refuses_the_wipe_when_the_record_repointed() {
        let (_dir, wc) = gitea_parts_checkout("https://src.opensuse.org/scarabeus_iv/foo");
        let reference = cleanup_gitea_reference();
        // The cleanup was decided on #122 with #122's
        // provenance; the record on disk now names #123 with
        // the same provenance (provenance carries no pull
        // request number). The cleanup revalidates under the
        // writer lock before the first destructive action, so
        // the replacement keeps both its roots and its metadata.
        let repointed = PullRequestRef::Gitea {
            owner: "openSUSE".to_string(),
            repo: "geectl".to_string(),
            number: 123,
        };
        working_copy::record_submitted_pull_request(
            &wc.root,
            &repointed,
            Some(&cleanup_provenance()),
        )
        .unwrap();
        let cache = tempfile::tempdir().unwrap();
        let root = cleanup_root(cache.path());
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                &cleanup_pr_json("closed", true),
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/reviews?page=1&limit=50",
                REVIEWS_JSON,
            );
        let gitea = GiteaClient::new(
            &http,
            Credentials::Bearer {
                token: "test-token".into(),
            },
        )
        .unwrap();
        let client = PullRequestClient::new(None, Some(&gitea));
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let cfg = config::Config {
            build_cache_dir: Some(cache.path().to_string_lossy().to_string()),
            ..Default::default()
        };
        let dry_run = DryRun::new(false);
        let err = cleanup_with_gitea(
            Some(&obs),
            &client,
            &cfg,
            &wc,
            &working_copy::SubmittedRecord {
                reference: reference.clone(),
                provenance: Some(cleanup_provenance()),
            },
            &dry_run,
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.to_string().contains("changed during cleanup"),
            "refusal names the moved record: {err}"
        );
        assert!(root.join("stale-output").exists());
        assert_eq!(
            working_copy::submitted_pull_request(&wc.root).unwrap(),
            Some(repointed)
        );
    }

    #[test]
    fn cleanup_with_gitea_refuses_the_wipe_when_the_provenance_repointed() {
        // The cleanup was decided on #122 with #122's provenance;
        // the record on disk now names the same #122 with a
        // different provenance — a re-submit after the decision.
        // The cleanup revalidates under the writer lock before
        // the first destructive action, so the replacement keeps
        // both its roots and its metadata: the compare is on the
        // pair, not the handle alone.
        let (_dir, wc) = gitea_parts_checkout("https://src.opensuse.org/scarabeus_iv/foo");
        let reference = cleanup_gitea_reference();
        let decided = cleanup_provenance();
        let repointed = SubmittedProvenance {
            source_branch: "other-work".to_string(),
            ..cleanup_provenance()
        };
        working_copy::record_submitted_pull_request(&wc.root, &reference, Some(&repointed))
            .unwrap();
        let cache = tempfile::tempdir().unwrap();
        let root = cleanup_root(cache.path());
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                &cleanup_pr_json("closed", true),
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/reviews?page=1&limit=50",
                REVIEWS_JSON,
            );
        let gitea = GiteaClient::new(
            &http,
            Credentials::Bearer {
                token: "test-token".into(),
            },
        )
        .unwrap();
        let client = PullRequestClient::new(None, Some(&gitea));
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let cfg = config::Config {
            build_cache_dir: Some(cache.path().to_string_lossy().to_string()),
            ..Default::default()
        };
        let dry_run = DryRun::new(false);
        let err = cleanup_with_gitea(
            Some(&obs),
            &client,
            &cfg,
            &wc,
            &working_copy::SubmittedRecord {
                reference: reference.clone(),
                provenance: Some(decided),
            },
            &dry_run,
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.to_string().contains("changed during cleanup"),
            "refusal names the moved record: {err}"
        );
        assert!(root.join("stale-output").exists());
        assert_eq!(
            working_copy::submitted_pull_request_snapshot(&wc.root).unwrap(),
            Some(working_copy::SubmittedRecord {
                reference,
                provenance: Some(repointed),
            })
        );
    }

    #[test]
    #[cfg(unix)]
    fn cleanup_with_gitea_refuses_before_the_wipe_when_the_lock_fails() {
        // The commit lock cannot be taken: the revalidation runs
        // under the writer lock before the first destructive
        // action, so the lock failure refuses before any wipe —
        // the roots and the record both stay. The lock fails
        // because the commit lock path is a symlink, which the
        // lock refuses.
        let (_dir, wc) = gitea_parts_checkout("https://src.opensuse.org/scarabeus_iv/foo");
        let reference = cleanup_gitea_reference();
        working_copy::record_submitted_pull_request(
            &wc.root,
            &reference,
            Some(&cleanup_provenance()),
        )
        .unwrap();
        let decided = decided_cleanup_record(&wc);
        let cache = tempfile::tempdir().unwrap();
        let root = cleanup_root(cache.path());
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                &cleanup_pr_json("closed", true),
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/reviews?page=1&limit=50",
                REVIEWS_JSON,
            );
        let gitea = GiteaClient::new(
            &http,
            Credentials::Bearer {
                token: "test-token".into(),
            },
        )
        .unwrap();
        let client = PullRequestClient::new(None, Some(&gitea));
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let cfg = config::Config {
            build_cache_dir: Some(cache.path().to_string_lossy().to_string()),
            ..Default::default()
        };
        // The commit lock lives in the common git directory.
        let common = crate::env::command("git")
            .current_dir(&wc.root)
            .args(["rev-parse", "--git-common-dir"])
            .output()
            .unwrap();
        assert!(common.status.success());
        let common = String::from_utf8_lossy(&common.stdout).trim().to_string();
        let common = if std::path::Path::new(&common).is_absolute() {
            std::path::PathBuf::from(common)
        } else {
            wc.root.join(common)
        };
        let lock_path = common.join("geectl-commit.lock");
        // The record write left a lock file behind: replace it
        // with the symlink the lock refuses.
        let _ = std::fs::remove_file(&lock_path);
        std::os::unix::fs::symlink("/nonexistent", &lock_path).unwrap();
        let dry_run = DryRun::new(false);
        let err =
            cleanup_with_gitea(Some(&obs), &client, &cfg, &wc, &decided, &dry_run).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::WorkingCopyInconsistent);
        assert!(
            err.to_string().contains("is not a regular file"),
            "refusal names the lock problem: {err}"
        );
        // Nothing was wiped before the refusal: the lock is taken
        // before the first destructive action.
        assert!(root.join("stale-output").exists());
        assert_eq!(
            working_copy::submitted_pull_request(&wc.root).unwrap(),
            Some(reference)
        );
    }

    #[test]
    fn cleanup_with_gitea_matches_provenance_repos_case_insensitively() {
        // Gitea owner/repo names are case-insensitive: a record
        // filed with different casing than the live pull request
        // — and a scmsync URL in yet other casing — still pins
        // the same repos, so the wipe proceeds.
        let (_dir, wc) = gitea_parts_checkout("https://src.opensuse.org/SCARABEUS_IV/Foo");
        let reference = cleanup_gitea_reference();
        let provenance = SubmittedProvenance {
            source_repo: "SCARABEUS_IV/Foo".to_string(),
            base_repo: "OPENSUSE/Geectl".to_string(),
            ..cleanup_provenance()
        };
        working_copy::record_submitted_pull_request(&wc.root, &reference, Some(&provenance))
            .unwrap();
        let cache = tempfile::tempdir().unwrap();
        let root = cleanup_root(cache.path());
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                &cleanup_pr_json("closed", true),
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/reviews?page=1&limit=50",
                REVIEWS_JSON,
            );
        let gitea = GiteaClient::new(
            &http,
            Credentials::Bearer {
                token: "test-token".into(),
            },
        )
        .unwrap();
        let client = PullRequestClient::new(None, Some(&gitea));
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let cfg = config::Config {
            build_cache_dir: Some(cache.path().to_string_lossy().to_string()),
            ..Default::default()
        };
        let dry_run = DryRun::new(false);
        let CommandOutput { payload, .. } = cleanup_with_gitea(
            Some(&obs),
            &client,
            &cfg,
            &wc,
            &decided_cleanup_record(&wc),
            &dry_run,
        )
        .unwrap();
        assert_eq!(payload["roots"][0]["status"], "wiped");
        assert!(!root.join("stale-output").exists());
    }

    #[test]
    fn cleanup_with_gitea_wipes_without_a_scmsync_url() {
        let (_dir, wc) = git_parts_checkout(None);
        let reference = cleanup_gitea_reference();
        working_copy::record_submitted_pull_request(
            &wc.root,
            &reference,
            Some(&cleanup_provenance()),
        )
        .unwrap();
        let cache = tempfile::tempdir().unwrap();
        let root = cleanup_root(cache.path());
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                &cleanup_pr_json("closed", true),
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/reviews?page=1&limit=50",
                REVIEWS_JSON,
            );
        let gitea = GiteaClient::new(
            &http,
            Credentials::Bearer {
                token: "test-token".into(),
            },
        )
        .unwrap();
        let client = PullRequestClient::new(None, Some(&gitea));
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let cfg = config::Config {
            build_cache_dir: Some(cache.path().to_string_lossy().to_string()),
            ..Default::default()
        };
        let dry_run = DryRun::new(false);
        let CommandOutput { payload, .. } = cleanup_with_gitea(
            Some(&obs),
            &client,
            &cfg,
            &wc,
            &decided_cleanup_record(&wc),
            &dry_run,
        )
        .unwrap();
        assert_eq!(payload["roots"][0]["status"], "wiped");
        assert_eq!(payload["record_cleared"], true);
        assert!(!root.join("stale-output").exists());
    }

    #[test]
    fn cleanup_with_gitea_keeps_roots_and_the_record_while_open() {
        let (_dir, wc) = gitea_parts_checkout("https://src.opensuse.org/scarabeus_iv/foo");
        let reference = cleanup_gitea_reference();
        working_copy::record_submitted_pull_request(
            &wc.root,
            &reference,
            Some(&cleanup_provenance()),
        )
        .unwrap();
        let cache = tempfile::tempdir().unwrap();
        let root = cleanup_root(cache.path());
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                &cleanup_pr_json("open", false),
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/reviews?page=1&limit=50",
                REVIEWS_JSON,
            );
        let gitea = GiteaClient::new(
            &http,
            Credentials::Bearer {
                token: "test-token".into(),
            },
        )
        .unwrap();
        let client = PullRequestClient::new(None, Some(&gitea));
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let cfg = config::Config {
            build_cache_dir: Some(cache.path().to_string_lossy().to_string()),
            ..Default::default()
        };
        let dry_run = DryRun::new(false);
        let CommandOutput { payload, text, .. } = cleanup_with_gitea(
            Some(&obs),
            &client,
            &cfg,
            &wc,
            &decided_cleanup_record(&wc),
            &dry_run,
        )
        .unwrap();
        assert_eq!(payload["state"], "open");
        assert_eq!(payload["roots"][0]["status"], "pending");
        assert_eq!(payload["record_cleared"], false);
        assert!(text.contains("pending"));
        assert!(root.join("stale-output").exists());
        assert_eq!(
            working_copy::submitted_pull_request(&wc.root).unwrap(),
            Some(reference)
        );
    }

    /// Find the `git` binary on PATH, before any shim is installed:
    /// `command -v` is a shell builtin, so scan PATH directly. The
    /// first `git` (or `git.exe`) found wins.
    #[cfg(unix)]
    fn find_real_git() -> std::path::PathBuf {
        let path = crate::env::var_os("PATH").unwrap_or_default();
        for dir in std::env::split_paths(&path) {
            for name in ["git", "git.exe"] {
                let candidate = dir.join(name);
                if candidate.is_file() {
                    return candidate;
                }
            }
        }
        panic!("git must be on PATH");
    }

    /// Install a logging `git` shim on PATH: every invocation appends
    /// its argv to `log` and then delegates to the real git. The real
    /// git reaches the shim through the `REAL_GIT` environment
    /// variable (quoted in the shim, never interpolated into it), and
    /// the log through `GIT_CALL_LOG`. The variables are pinned on
    /// this thread and ride into the git children; the returned
    /// guards keep them pinned. Unix-only: a shell script is not an
    /// executable the Windows runner resolves — the git lookup
    /// finds `git.exe` on PATH and bypasses a `git.bat` shim, so
    /// the counter would see zero calls.
    #[cfg(unix)]
    fn install_git_call_shim(
        shim_dir: &std::path::Path,
        log: &std::path::Path,
    ) -> (RestoreVar, RestoreVar, RestoreVar) {
        let real_git = find_real_git();
        let log_var = RestoreVar::set_os("GIT_CALL_LOG", log.as_os_str().to_os_string());
        let real_git_var = RestoreVar::set_os("REAL_GIT", real_git.as_os_str().to_os_string());
        use std::os::unix::fs::PermissionsExt as _;
        let shim = shim_dir.join("git");
        std::fs::write(
            &shim,
            "#!/bin/sh\necho \"$@\" >> \"$GIT_CALL_LOG\"\nexec \"$REAL_GIT\" \"$@\"\n",
        )
        .unwrap();
        std::fs::set_permissions(&shim, std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut paths: Vec<std::path::PathBuf> =
            std::env::split_paths(&crate::env::var_os("PATH").unwrap_or_default()).collect();
        paths.insert(0, shim_dir.to_path_buf());
        let path_var = RestoreVar::set_os("PATH", std::env::join_paths(paths).unwrap());
        (log_var, real_git_var, path_var)
    }

    #[test]
    fn cleanup_with_gitea_refuses_a_handle_without_provenance_under_git_trace() {
        run_test_in_subprocess(
            "cli_pull_request::tests::cleanup_with_gitea_refuses_a_handle_without_provenance_under_git_trace_subprocess_helper",
            &[("GIT_TRACE", "1"), ("GEectl_GUARD_SUBPROCESS", "1")],
        );
    }

    /// Helper run only as a subprocess by
    /// `cleanup_with_gitea_refuses_a_handle_without_provenance_under_git_trace`:
    /// GIT_TRACE is process state, and setting it in-process would
    /// change what other tests in the shared process read from a
    /// missing-key `--get`. Run directly it does nothing.
    #[test]
    fn cleanup_with_gitea_refuses_a_handle_without_provenance_under_git_trace_subprocess_helper() {
        if crate::env::var("GEectl_GUARD_SUBPROCESS").as_deref() != Ok("1") {
            return;
        }
        let (_dir, wc) = git_parts_checkout(None);
        let reference = cleanup_gitea_reference();
        let root = wc.root.clone();
        // A raw `git` runner for the setup and the direct
        // `--get` / `--get-regexp` contrast below: the fixture
        // is written with plain config sets, and the library
        // readers below must tolerate the trace output a
        // missing-key read carries.
        let git = |args: &[&str]| {
            crate::env::command("git")
                .current_dir(&root)
                .env("GIT_TRACE", "1")
                .args(args)
                .output()
                .unwrap()
        };
        for (key, value) in [
            ("geectl.submitted-pull-request", "gitea:openSUSE/geectl#122"),
            (
                "geectl.submitted-pull-request-source",
                "scarabeus_iv/foo@change-review-state",
            ),
            ("geectl.submitted-pull-request-base", "openSUSE/geectl@main"),
            (
                "geectl.submitted-pull-request-instance",
                "https://src.opensuse.org",
            ),
        ] {
            assert!(
                git(&["config", "--local", key, value]).status.success(),
                "setting {key} must succeed"
            );
        }
        // The three provenance keys are read in one invocation. On
        // unix a logging `git` shim on PATH counts the calls the
        // library makes; on Windows there is no executable shim
        // the git lookup resolves `git.exe`, bypassing a
        // `git.bat`, so the count is unix-only and the
        // provenance, trace and cleanup checks stay portable.
        #[cfg(unix)]
        let (_shim_dir, log, _shim_vars) = {
            let shim_dir = tempfile::tempdir().unwrap();
            let log = shim_dir.path().join("git-calls.log");
            std::fs::write(&log, "").unwrap();
            let vars = install_git_call_shim(shim_dir.path(), &log);
            (shim_dir, log, vars)
        };
        let provenance = working_copy::submitted_pull_request_provenance(&root)
            .unwrap()
            .unwrap();
        assert_eq!(provenance.source_repo, "scarabeus_iv/foo");
        assert_eq!(provenance.source_branch, "change-review-state");
        assert_eq!(provenance.base_repo, "openSUSE/geectl");
        assert_eq!(provenance.base_branch, "main");
        assert_eq!(provenance.instance, "https://src.opensuse.org");
        #[cfg(unix)]
        {
            let calls = std::fs::read_to_string(&log).unwrap();
            let calls: Vec<&str> = calls.lines().collect();
            assert_eq!(
                calls.len(),
                1,
                "one total git invocation, not a batched read plus others: {calls:?}"
            );
            assert!(
                calls[0].contains("config --local --null --get-regexp"),
                "the single call is the batched read: {calls:?}"
            );
            assert!(
                calls[0].contains(r"^geectl\.[^.]+$"),
                "the single call reads the geectl.* keys: {calls:?}"
            );
        }
        // With the provenance keys unset, a standalone `--get`
        // for a missing key exits 1 with trace stderr — but
        // `--get-regexp` succeeds while another `geectl.*` key
        // is present, so the batched read yields `None`, never
        // a Git error. The handle itself still reads: the key
        // is present, so its `--get` succeeds under trace.
        for key in [
            "geectl.submitted-pull-request-source",
            "geectl.submitted-pull-request-base",
            "geectl.submitted-pull-request-instance",
        ] {
            assert!(
                git(&["config", "--local", "--unset", key]).status.success(),
                "unsetting {key} must succeed"
            );
        }
        let get = git(&[
            "config",
            "--local",
            "--get",
            "geectl.submitted-pull-request-source",
        ]);
        assert!(!get.status.success(), "--get of a missing key exits 1");
        assert!(
            !String::from_utf8_lossy(&get.stderr).trim().is_empty(),
            "--get of a missing key writes trace stderr under GIT_TRACE=1"
        );
        let regexp = git(&[
            "config",
            "--local",
            "--null",
            "--get-regexp",
            r"^geectl\.[^.]+$",
        ]);
        assert!(regexp.status.success(), "--get-regexp succeeds");
        assert_eq!(
            working_copy::submitted_pull_request(&root).unwrap(),
            Some(reference.clone())
        );
        assert_eq!(
            working_copy::submitted_pull_request_provenance(&root).unwrap(),
            None
        );
        // The cleanup still refuses before the Gitea read: no
        // canned GETs, so any server read would be a transport
        // error — the refusal must name the missing provenance,
        // and no GET may have been attempted.
        let http = FakeHttp::new();
        let gitea = GiteaClient::new(
            &http,
            Credentials::Bearer {
                token: "test-token".into(),
            },
        )
        .unwrap();
        let client = PullRequestClient::new(None, Some(&gitea));
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let cache = tempfile::tempdir().unwrap();
        let cfg = config::Config {
            build_cache_dir: Some(cache.path().to_string_lossy().to_string()),
            ..Default::default()
        };
        let err = cleanup_with_gitea(
            Some(&obs),
            &client,
            &cfg,
            &wc,
            &working_copy::SubmittedRecord {
                reference: reference.clone(),
                provenance: None,
            },
            &DryRun::new(false),
        )
        .unwrap_err();
        assert!(
            err.context.contains("carries no submit-time provenance"),
            "refusal names the missing provenance: {}",
            err.context
        );
        assert!(
            http.get_calls().is_empty(),
            "no Gitea read before the refusal"
        );
    }

    #[test]
    fn cleanup_with_gitea_refuses_a_foreign_merged_pull_request() {
        let (_dir, wc) = gitea_parts_checkout("https://src.opensuse.org/someone/else");
        let reference = cleanup_gitea_reference();
        working_copy::record_submitted_pull_request(
            &wc.root,
            &reference,
            Some(&cleanup_provenance()),
        )
        .unwrap();
        let cache = tempfile::tempdir().unwrap();
        let root = cleanup_root(cache.path());
        // Merged, but filed from another checkout: the wipe must
        // not happen and the record must stay.
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                &cleanup_pr_json("closed", true),
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/reviews?page=1&limit=50",
                REVIEWS_JSON,
            );
        let gitea = GiteaClient::new(
            &http,
            Credentials::Bearer {
                token: "test-token".into(),
            },
        )
        .unwrap();
        let client = PullRequestClient::new(None, Some(&gitea));
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let cfg = config::Config {
            build_cache_dir: Some(cache.path().to_string_lossy().to_string()),
            ..Default::default()
        };
        let dry_run = DryRun::new(false);
        let err = cleanup_with_gitea(
            Some(&obs),
            &client,
            &cfg,
            &wc,
            &decided_cleanup_record(&wc),
            &dry_run,
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.to_string().contains("not filed from home:alice/foo"));
        assert!(root.join("stale-output").exists());
        assert_eq!(
            working_copy::submitted_pull_request(&wc.root).unwrap(),
            Some(reference)
        );
    }

    #[test]
    fn cleanup_with_gitea_refuses_when_the_live_head_differs_from_the_record() {
        let (_dir, wc) = gitea_parts_checkout("https://src.opensuse.org/scarabeus_iv/foo");
        let reference = cleanup_gitea_reference();
        // The live pull request's head branch is
        // "change-review-state"; the record claims another.
        let provenance = SubmittedProvenance {
            source_branch: "other-branch".to_string(),
            ..cleanup_provenance()
        };
        working_copy::record_submitted_pull_request(&wc.root, &reference, Some(&provenance))
            .unwrap();
        let cache = tempfile::tempdir().unwrap();
        let root = cleanup_root(cache.path());
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                &cleanup_pr_json("closed", true),
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/reviews?page=1&limit=50",
                REVIEWS_JSON,
            );
        let gitea = GiteaClient::new(
            &http,
            Credentials::Bearer {
                token: "test-token".into(),
            },
        )
        .unwrap();
        let client = PullRequestClient::new(None, Some(&gitea));
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let cfg = config::Config {
            build_cache_dir: Some(cache.path().to_string_lossy().to_string()),
            ..Default::default()
        };
        let dry_run = DryRun::new(false);
        let err = cleanup_with_gitea(
            Some(&obs),
            &client,
            &cfg,
            &wc,
            &decided_cleanup_record(&wc),
            &dry_run,
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.to_string().contains("not filed from home:alice/foo"));
        assert!(root.join("stale-output").exists());
        assert_eq!(
            working_copy::submitted_pull_request(&wc.root).unwrap(),
            Some(reference)
        );
    }

    #[test]
    fn cleanup_with_gitea_refuses_a_handle_without_provenance() {
        let (_dir, wc) = gitea_parts_checkout("https://src.opensuse.org/scarabeus_iv/foo");
        let reference = cleanup_gitea_reference();
        // A handle recorded without provenance is unverifiable:
        // it never authorizes a wipe.
        working_copy::record_submitted_pull_request(&wc.root, &reference, None).unwrap();
        let cache = tempfile::tempdir().unwrap();
        let root = cleanup_root(cache.path());
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                &cleanup_pr_json("closed", true),
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/reviews?page=1&limit=50",
                REVIEWS_JSON,
            );
        let gitea = GiteaClient::new(
            &http,
            Credentials::Bearer {
                token: "test-token".into(),
            },
        )
        .unwrap();
        let client = PullRequestClient::new(None, Some(&gitea));
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let cfg = config::Config {
            build_cache_dir: Some(cache.path().to_string_lossy().to_string()),
            ..Default::default()
        };
        let dry_run = DryRun::new(false);
        let err = cleanup_with_gitea(
            Some(&obs),
            &client,
            &cfg,
            &wc,
            &decided_cleanup_record(&wc),
            &dry_run,
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.to_string()
                .contains("carries no submit-time provenance")
        );
        assert!(root.join("stale-output").exists());
        assert_eq!(
            working_copy::submitted_pull_request(&wc.root).unwrap(),
            Some(reference)
        );
    }

    #[test]
    fn cleanup_with_gitea_refuses_without_provenance_before_any_server_read() {
        // The local provenance check runs before the show: a
        // handle without provenance fails with no server read at
        // all, so there is no show route to answer.
        let (_dir, wc) = gitea_parts_checkout("https://src.opensuse.org/scarabeus_iv/foo");
        let reference = cleanup_gitea_reference();
        working_copy::record_submitted_pull_request(&wc.root, &reference, None).unwrap();
        let cache = tempfile::tempdir().unwrap();
        let root = cleanup_root(cache.path());
        let http = FakeHttp::new();
        let gitea = GiteaClient::new(
            &http,
            Credentials::Bearer {
                token: "test-token".into(),
            },
        )
        .unwrap();
        let client = PullRequestClient::new(None, Some(&gitea));
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let cfg = config::Config {
            build_cache_dir: Some(cache.path().to_string_lossy().to_string()),
            ..Default::default()
        };
        let dry_run = DryRun::new(false);
        let err = cleanup_with_gitea(
            Some(&obs),
            &client,
            &cfg,
            &wc,
            &decided_cleanup_record(&wc),
            &dry_run,
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.to_string()
                .contains("carries no submit-time provenance")
        );
        assert!(http.get_calls().is_empty());
        assert!(root.join("stale-output").exists());
    }

    #[test]
    fn cleanup_with_gitea_refuses_a_record_filed_on_another_instance() {
        let (_dir, wc) = gitea_parts_checkout("https://src.opensuse.org/scarabeus_iv/foo");
        let reference = cleanup_gitea_reference();
        let provenance = SubmittedProvenance {
            instance: "https://other.example".to_string(),
            ..cleanup_provenance()
        };
        working_copy::record_submitted_pull_request(&wc.root, &reference, Some(&provenance))
            .unwrap();
        let cache = tempfile::tempdir().unwrap();
        let root = cleanup_root(cache.path());
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                &cleanup_pr_json("closed", true),
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/reviews?page=1&limit=50",
                REVIEWS_JSON,
            );
        let gitea = GiteaClient::new(
            &http,
            Credentials::Bearer {
                token: "test-token".into(),
            },
        )
        .unwrap();
        let client = PullRequestClient::new(None, Some(&gitea));
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let cfg = config::Config {
            build_cache_dir: Some(cache.path().to_string_lossy().to_string()),
            ..Default::default()
        };
        let dry_run = DryRun::new(false);
        let err = cleanup_with_gitea(
            Some(&obs),
            &client,
            &cfg,
            &wc,
            &decided_cleanup_record(&wc),
            &dry_run,
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.to_string().contains("filed on another Gitea instance"));
        assert!(root.join("stale-output").exists());
        assert_eq!(
            working_copy::submitted_pull_request(&wc.root).unwrap(),
            Some(reference)
        );
    }

    #[test]
    fn cleanup_with_gitea_refuses_when_the_fork_is_deleted_after_merge() {
        let (_dir, wc) = gitea_parts_checkout("https://src.opensuse.org/scarabeus_iv/foo");
        let reference = cleanup_gitea_reference();
        working_copy::record_submitted_pull_request(
            &wc.root,
            &reference,
            Some(&cleanup_provenance()),
        )
        .unwrap();
        let cache = tempfile::tempdir().unwrap();
        let root = cleanup_root(cache.path());
        // Merged, but the fork is gone: the head repo reads as
        // null, so the live pull request carries no source repo
        // for the provenance pin to check — unverifiable, and the
        // cleanup refuses instead of wiping on the record alone.
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                &cleanup_pr_json_deleted_fork(),
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122/reviews?page=1&limit=50",
                REVIEWS_JSON,
            );
        let gitea = GiteaClient::new(
            &http,
            Credentials::Bearer {
                token: "test-token".into(),
            },
        )
        .unwrap();
        let client = PullRequestClient::new(None, Some(&gitea));
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let cfg = config::Config {
            build_cache_dir: Some(cache.path().to_string_lossy().to_string()),
            ..Default::default()
        };
        let dry_run = DryRun::new(false);
        let err = cleanup_with_gitea(
            Some(&obs),
            &client,
            &cfg,
            &wc,
            &decided_cleanup_record(&wc),
            &dry_run,
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.to_string().contains("no source repo on the server"));
        assert!(root.join("stale-output").exists());
        assert_eq!(
            working_copy::submitted_pull_request(&wc.root).unwrap(),
            Some(reference)
        );
    }

    #[test]
    fn cleanup_with_gitea_plans_from_the_local_record_in_dry_run() {
        let (_dir, wc) = gitea_parts_checkout("https://src.opensuse.org/scarabeus_iv/foo");
        let reference = cleanup_gitea_reference();
        working_copy::record_submitted_pull_request(
            &wc.root,
            &reference,
            Some(&cleanup_provenance()),
        )
        .unwrap();
        let cache = tempfile::tempdir().unwrap();
        let root = cleanup_root(cache.path());
        // No canned reads: a dry run must not touch the server.
        let http = FakeHttp::new();
        let gitea = GiteaClient::new(
            &http,
            Credentials::Bearer {
                token: "test-token".into(),
            },
        )
        .unwrap();
        let client = PullRequestClient::new(None, Some(&gitea));
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let cfg = config::Config {
            build_cache_dir: Some(cache.path().to_string_lossy().to_string()),
            ..Default::default()
        };
        let dry_run = DryRun::new(true);
        let CommandOutput { payload, text, .. } = cleanup_with_gitea(
            Some(&obs),
            &client,
            &cfg,
            &wc,
            &decided_cleanup_record(&wc),
            &dry_run,
        )
        .unwrap();
        assert_eq!(payload["state"], serde_json::Value::Null);
        assert_eq!(payload["roots"][0]["status"], "planned");
        assert_eq!(payload["dry_run"], true);
        assert!(text.contains("would wipe"));
        assert!(text.contains("request state not read in dry-run"));
        assert!(text.contains("gitea:openSUSE/geectl#122 is merged"));
        assert!(root.join("stale-output").exists());
        assert_eq!(
            working_copy::submitted_pull_request(&wc.root).unwrap(),
            Some(reference)
        );
    }

    #[test]
    fn submit_gitea_json_and_text_agree() {
        let target = gitea_submit_target_fixture();
        let submitted = Some(gitea_submitted_fixture());
        let dry_run = DryRun::new(false);
        let payload = submit_payload(&submitted, &[], &[], &dry_run).unwrap();
        assert_eq!(payload["reference"], "gitea:owner/repo#7");
        assert_eq!(payload["superseded"], serde_json::json!([]));
        assert_eq!(payload["dry_run"], false);
        assert_eq!(payload["freshness"], serde_json::Value::Null);
        let text = submit_text(&target, &submitted, &[], &[], &dry_run);
        assert_eq!(text, "filed gitea:owner/repo#7");

        let dry_run = DryRun::new(true);
        let text = submit_text(&target, &None, &[], &[], &dry_run);
        assert_eq!(
            text,
            "dry-run: would open a pull request for owner/repo from feature to main"
        );
    }

    /// Gitea submit flags with the required title set and nothing
    /// else: the target and base must default.
    fn gitea_submit_args() -> SubmitArgs {
        SubmitArgs {
            target_project: None,
            target_package: None,
            description: None,
            changes_entry: None,
            cve: Vec::new(),
            without_cleanup: false,
            repo: None,
            head: None,
            base: None,
            title: Some("Update foo".to_string()),
            body: None,
            draft: false,
            allow_parallel_open: false,
            allow_missing_factory_dep: Vec::new(),
            source_rev: None,
            expected_head_sha: None,
        }
    }

    /// A git-backed checkout for the submit-parts tests: a repo
    /// with an origin on the default instance and the record
    /// written by hand, like the `origin_repo` tests in the
    /// working-copy layer. The origin need not be reachable —
    /// phase one reads only local state.
    fn git_parts_checkout(
        scmsync_branch: Option<&str>,
    ) -> (tempfile::TempDir, working_copy::WorkingCopy) {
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
        for (key, value) in [
            (
                "remote.origin.url",
                "https://src.opensuse.org/scarabeus_iv/foo",
            ),
            ("geectl.apiurl", "https://api.opensuse.org"),
            ("geectl.project", "home:alice"),
            ("geectl.package", "foo"),
            ("geectl.backend", "git"),
            ("geectl.base-rev", head.as_str()),
            ("geectl.base-srcmd5", ""),
        ] {
            assert!(git(&["config", "--local", key, value]).status.success());
        }
        if let Some(branch) = scmsync_branch {
            assert!(
                git(&["config", "--local", "geectl.scmsync-branch", branch])
                    .status
                    .success()
            );
        }
        let wc = working_copy::open(root).unwrap();
        (dir, wc)
    }

    #[test]
    fn git_submit_parts_defaults_base_from_the_scmsync_branch() {
        let (_dir, wc) = git_parts_checkout(Some("devel"));
        let args = gitea_submit_args();
        let parts =
            git_submit_parts(Some(&wc), &submit_filing(&args), "https://src.opensuse.org").unwrap();
        assert_eq!(parts.repo, None);
        assert_eq!(
            parts.origin,
            Some(("scarabeus_iv".to_string(), "foo".to_string()))
        );
        assert_eq!(parts.head, "main");
        assert_eq!(parts.base.as_deref(), Some("devel"));
        assert_eq!(parts.title, "Update foo");
    }

    #[test]
    fn git_submit_parts_explicit_repo_and_base_pass_through() {
        let (_dir, wc) = git_parts_checkout(Some("devel"));
        let mut args = gitea_submit_args();
        args.repo = Some("pool/foo".to_string());
        args.base = Some("main".to_string());
        let parts =
            git_submit_parts(Some(&wc), &submit_filing(&args), "https://src.opensuse.org").unwrap();
        assert_eq!(parts.repo, Some(("pool".to_string(), "foo".to_string())));
        // Phase one reads the origin even with an explicit `--repo`:
        // phase two qualifies the head with it.
        assert_eq!(
            parts.origin,
            Some(("scarabeus_iv".to_string(), "foo".to_string()))
        );
        assert_eq!(parts.head, "main");
        assert_eq!(parts.base.as_deref(), Some("main"));
    }

    #[test]
    fn git_submit_parts_without_a_working_copy_builds_from_flags() {
        let mut args = gitea_submit_args();
        args.repo = Some("openSUSE/geectl".to_string());
        args.head = Some("scarabeus_iv:main".to_string());
        args.base = Some("main".to_string());
        let parts =
            git_submit_parts(None, &submit_filing(&args), "https://src.opensuse.org").unwrap();
        assert_eq!(
            parts.repo,
            Some(("openSUSE".to_string(), "geectl".to_string()))
        );
        assert!(parts.origin.is_none());
        assert!(parts.fork.is_none());
        assert_eq!(parts.head, "scarabeus_iv:main");
        assert_eq!(parts.base.as_deref(), Some("main"));
    }

    #[test]
    fn git_submit_parts_without_a_working_copy_refuses_a_missing_head() {
        let mut args = gitea_submit_args();
        args.repo = Some("openSUSE/geectl".to_string());
        args.base = Some("main".to_string());
        let err =
            git_submit_parts(None, &submit_filing(&args), "https://src.opensuse.org").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.to_string().contains("--head is required"));
    }

    #[test]
    fn git_submit_parts_without_a_working_copy_refuses_a_bare_head() {
        let mut args = gitea_submit_args();
        args.repo = Some("openSUSE/geectl".to_string());
        args.head = Some("main".to_string());
        args.base = Some("main".to_string());
        let err =
            git_submit_parts(None, &submit_filing(&args), "https://src.opensuse.org").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.to_string().contains("bare --head"));
    }

    #[test]
    fn git_submit_parts_without_a_working_copy_refuses_a_missing_base() {
        let mut args = gitea_submit_args();
        args.repo = Some("openSUSE/geectl".to_string());
        args.head = Some("scarabeus_iv:main".to_string());
        let err =
            git_submit_parts(None, &submit_filing(&args), "https://src.opensuse.org").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.to_string().contains("--base is required"));
    }

    #[test]
    fn git_submit_parts_without_a_working_copy_allows_a_factory_base_outside_pool() {
        let mut args = gitea_submit_args();
        args.repo = Some("tree-sitter/tree-sitter-javascript".to_string());
        args.head = Some("pluskalm:factory".to_string());
        args.base = Some("factory".to_string());
        let parts =
            git_submit_parts(None, &submit_filing(&args), "https://src.opensuse.org").unwrap();
        assert_eq!(parts.base.as_deref(), Some("factory"));
    }

    #[test]
    fn git_submit_parts_without_a_working_copy_refuses_a_pool_factory_base() {
        let mut args = gitea_submit_args();
        args.repo = Some("pool/foo".to_string());
        args.head = Some("scarabeus_iv:main".to_string());
        args.base = Some("factory".to_string());
        let err =
            git_submit_parts(None, &submit_filing(&args), "https://src.opensuse.org").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.to_string()
                .contains("the factory branch does not take pull requests")
        );
    }

    #[test]
    fn git_submit_parts_without_a_working_copy_refuses_an_obs_flag() {
        let mut args = gitea_submit_args();
        args.repo = Some("openSUSE/geectl".to_string());
        args.head = Some("scarabeus_iv:main".to_string());
        args.base = Some("main".to_string());
        args.target_project = Some("openSUSE:Factory".to_string());
        let err =
            git_submit_parts(None, &submit_filing(&args), "https://src.opensuse.org").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::UnsupportedFlagForBackend);
        assert!(err.to_string().contains("--target-project"));
    }

    #[test]
    fn submit_has_complete_git_flags_needs_all_three() {
        let mut args = gitea_submit_args();
        assert!(!submit_has_complete_git_flags(&submit_filing(&args)));
        args.repo = Some("pool/foo".to_string());
        assert!(!submit_has_complete_git_flags(&submit_filing(&args)));
        args.head = Some("someone:branch".to_string());
        assert!(!submit_has_complete_git_flags(&submit_filing(&args)));
        args.base = Some("leap-16.0".to_string());
        assert!(submit_has_complete_git_flags(&submit_filing(&args)));
    }

    #[test]
    fn git_submit_parts_defers_an_explicit_factory_base_until_the_target_resolves() {
        let (_dir, wc) = git_parts_checkout(None);
        let mut args = gitea_submit_args();
        args.base = Some("factory".to_string());
        let parts =
            git_submit_parts(Some(&wc), &submit_filing(&args), "https://src.opensuse.org").unwrap();
        assert_eq!(parts.base.as_deref(), Some("factory"));
    }

    #[test]
    fn git_submit_parts_refuses_a_pool_factory_base_case_insensitively() {
        let (_dir, wc) = git_parts_checkout(None);
        let mut args = gitea_submit_args();
        args.repo = Some("Pool/foo".to_string());
        args.base = Some("Factory".to_string());
        let err = git_submit_parts(Some(&wc), &submit_filing(&args), "https://src.opensuse.org")
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.to_string()
                .contains("the factory branch does not take pull requests"),
            "err: {err}"
        );
    }

    #[test]
    fn git_submit_parts_defers_a_factory_scmsync_branch_until_the_target_resolves() {
        let (_dir, wc) = git_parts_checkout(Some("factory"));
        let args = gitea_submit_args();
        let parts =
            git_submit_parts(Some(&wc), &submit_filing(&args), "https://src.opensuse.org").unwrap();
        assert_eq!(parts.base.as_deref(), Some("factory"));
    }

    #[test]
    fn git_submit_parts_requires_a_title() {
        let (_dir, wc) = git_parts_checkout(None);
        let mut args = gitea_submit_args();
        args.title = None;
        let err = git_submit_parts(Some(&wc), &submit_filing(&args), "https://src.opensuse.org")
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.to_string().contains("--title is required"),
            "err: {err}"
        );
    }

    #[test]
    fn git_submit_parts_without_a_base_leaves_it_for_phase_two() {
        let (_dir, wc) = git_parts_checkout(None);
        let args = gitea_submit_args();
        let parts =
            git_submit_parts(Some(&wc), &submit_filing(&args), "https://src.opensuse.org").unwrap();
        assert_eq!(parts.base, None);
    }

    /// Set one local git config key in a parts checkout.
    fn git_parts_config(dir: &tempfile::TempDir, key: &str, value: &str) {
        assert!(
            crate::env::command("git")
                .current_dir(dir.path())
                .args(["config", "--local", key, value])
                .output()
                .unwrap()
                .status
                .success()
        );
    }

    #[test]
    fn git_submit_parts_reads_the_fork_remote() {
        let (dir, wc) = git_parts_checkout(None);
        git_parts_config(
            &dir,
            "remote.fork.url",
            "https://src.opensuse.org/scarabeus_iv/foo",
        );
        let args = gitea_submit_args();
        let parts =
            git_submit_parts(Some(&wc), &submit_filing(&args), "https://src.opensuse.org").unwrap();
        assert_eq!(
            parts.fork,
            Some(("scarabeus_iv".to_string(), "foo".to_string()))
        );
    }

    /// A read-only HTTP fake for the phase-two resolve tests:
    /// canned GET bodies by URL, every mutation refused — resolve
    /// only reads. The lib's `FakeHttp` cannot serve here: it is
    /// `pub(crate)` to the library, and the CLI is the binary.
    struct ResolveHttp {
        gets: std::collections::HashMap<String, String>,
    }

    impl ResolveHttp {
        fn with_get(url: &str, body: &str) -> Self {
            ResolveHttp {
                gets: std::collections::HashMap::from([(url.to_string(), body.to_string())]),
            }
        }

        fn and_get(mut self, url: &str, body: &str) -> Self {
            self.gets.insert(url.to_string(), body.to_string());
            self
        }
    }

    /// Refuse a mutation the read-only resolve fake never serves.
    fn refused(op: &str) -> GeectlError {
        GeectlError::new(
            ErrorKind::InternalError,
            format!("test fake does not implement {op}"),
        )
    }

    impl HttpClient for ResolveHttp {
        fn get(&self, url: &str) -> Result<String, GeectlError> {
            self.get_with(url, &Credentials::None)
        }

        fn get_with(&self, url: &str, _credentials: &Credentials) -> Result<String, GeectlError> {
            self.gets.get(url).cloned().ok_or_else(|| {
                GeectlError::new(ErrorKind::InternalError, format!("no canned GET for {url}"))
            })
        }

        fn post(
            &self,
            _url: &str,
            _body: &str,
            _credentials: &Credentials,
        ) -> Result<String, GeectlError> {
            Err(refused("post"))
        }

        fn post_json(&self, _url: &str, _body: &str) -> Result<String, GeectlError> {
            Err(refused("post_json"))
        }

        fn post_json_with(
            &self,
            _url: &str,
            _body: &str,
            _credentials: &Credentials,
        ) -> Result<String, GeectlError> {
            Err(refused("post_json_with"))
        }

        fn put_json_with(
            &self,
            _url: &str,
            _body: &str,
            _credentials: &Credentials,
        ) -> Result<String, GeectlError> {
            Err(refused("put_json_with"))
        }

        fn patch_json_with(
            &self,
            _url: &str,
            _body: &str,
            _credentials: &Credentials,
        ) -> Result<String, GeectlError> {
            Err(refused("patch_json_with"))
        }

        fn post_text(
            &self,
            _url: &str,
            _body: &str,
            _credentials: &Credentials,
        ) -> Result<String, GeectlError> {
            Err(refused("post_text"))
        }

        fn put(
            &self,
            _url: &str,
            _body: &str,
            _credentials: &Credentials,
        ) -> Result<String, GeectlError> {
            Err(refused("put"))
        }

        fn put_file(
            &self,
            _url: &str,
            _body: &str,
            _credentials: &Credentials,
        ) -> Result<String, GeectlError> {
            Err(refused("put_file"))
        }

        fn delete(&self, _url: &str, _credentials: &Credentials) -> Result<String, GeectlError> {
            Err(refused("delete"))
        }

        fn delete_json_with(
            &self,
            _url: &str,
            _body: &str,
            _credentials: &Credentials,
        ) -> Result<String, GeectlError> {
            Err(refused("delete_json_with"))
        }
    }

    /// A repo JSON body, shaped like Gitea answers, with the given
    /// default branch and parent: the `submit_repo_json` shape from
    /// the working-copy tests, which the binary crate cannot import.
    fn resolve_repo_json(
        owner: &str,
        name: &str,
        default_branch: &str,
        parent: Option<(&str, &str)>,
    ) -> String {
        let parent_json = match parent {
            Some((parent_owner, parent_name)) => format!(
                r#"{{"owner": {{"login": "{parent_owner}"}}, "name": "{parent_name}", "full_name": "{parent_owner}/{parent_name}"}}"#
            ),
            None => "null".to_string(),
        };
        format!(
            r#"{{"owner": {{"login": "{owner}"}}, "name": "{name}", "full_name": "{owner}/{name}", "parent": {parent_json}, "default_branch": "{default_branch}", "private": false, "clone_url": "https://src.opensuse.org/{owner}/{name}.git", "ssh_url": "gitea@src.opensuse.org:{owner}/{name}.git"}}"#
        )
    }

    fn resolve_gitea_client(http: &ResolveHttp) -> GiteaClient<'_> {
        GiteaClient::with_base(
            http,
            "https://src.opensuse.org",
            Credentials::Bearer {
                token: "token".into(),
            },
        )
        .unwrap()
    }

    #[test]
    fn resolve_git_submit_target_explicit_repo_defaults_base_from_the_target() {
        let (_dir, wc) = git_parts_checkout(None);
        let mut args = gitea_submit_args();
        args.repo = Some("pool/repo".to_string());
        let parts =
            git_submit_parts(Some(&wc), &submit_filing(&args), "https://src.opensuse.org").unwrap();
        let http = ResolveHttp::with_get(
            "https://src.opensuse.org/api/v1/repos/pool/repo",
            &resolve_repo_json("pool", "repo", "devel", None),
        );
        let gitea = resolve_gitea_client(&http);
        let target = resolve_git_submit_target(parts, &gitea).unwrap();
        match target {
            SubmitTarget::Gitea {
                owner,
                repo,
                options,
            } => {
                assert_eq!(owner, "pool");
                assert_eq!(repo, "repo");
                // The target is not the origin repo, so the head is
                // qualified with the fork owner.
                assert_eq!(options.head, "scarabeus_iv:main");
                assert_eq!(options.base, "devel");
            }
            SubmitTarget::Obs(_) => panic!("expected a Gitea target"),
        }
    }

    #[test]
    fn resolve_git_submit_target_refuses_an_explicit_target_whose_default_is_factory() {
        let (_dir, wc) = git_parts_checkout(None);
        let mut args = gitea_submit_args();
        args.repo = Some("pool/repo".to_string());
        let parts =
            git_submit_parts(Some(&wc), &submit_filing(&args), "https://src.opensuse.org").unwrap();
        let http = ResolveHttp::with_get(
            "https://src.opensuse.org/api/v1/repos/pool/repo",
            &resolve_repo_json("pool", "repo", "Factory", None),
        );
        let gitea = resolve_gitea_client(&http);
        let err = resolve_git_submit_target(parts, &gitea).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.to_string()
                .contains("the factory branch does not take pull requests"),
            "err: {err}"
        );
    }

    #[test]
    fn resolve_git_submit_target_refuses_a_defaulted_target_whose_default_is_factory() {
        let (_dir, wc) = git_parts_checkout(None);
        let args = gitea_submit_args();
        let parts =
            git_submit_parts(Some(&wc), &submit_filing(&args), "https://src.opensuse.org").unwrap();
        let http = ResolveHttp::with_get(
            "https://src.opensuse.org/api/v1/repos/scarabeus_iv/foo",
            &resolve_repo_json("scarabeus_iv", "foo", "main", Some(("pool", "foo"))),
        )
        .and_get(
            "https://src.opensuse.org/api/v1/repos/pool/foo",
            &resolve_repo_json("pool", "foo", "factory", None),
        );
        let gitea = resolve_gitea_client(&http);
        let err = resolve_git_submit_target(parts, &gitea).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.to_string()
                .contains("the factory branch does not take pull requests"),
            "err: {err}"
        );
    }

    #[test]
    fn resolve_git_submit_target_allows_a_non_pool_default_factory_branch() {
        let (_dir, wc) = git_parts_checkout(None);
        let mut args = gitea_submit_args();
        args.repo = Some("tree-sitter/tree-sitter-javascript".to_string());
        let parts =
            git_submit_parts(Some(&wc), &submit_filing(&args), "https://src.opensuse.org").unwrap();
        let http = ResolveHttp::with_get(
            "https://src.opensuse.org/api/v1/repos/tree-sitter/tree-sitter-javascript",
            &resolve_repo_json("tree-sitter", "tree-sitter-javascript", "factory", None),
        );
        let gitea = resolve_gitea_client(&http);
        let target = resolve_git_submit_target(parts, &gitea).unwrap();
        match target {
            SubmitTarget::Gitea { owner, options, .. } => {
                assert_eq!(owner, "tree-sitter");
                assert_eq!(options.base, "factory");
            }
            SubmitTarget::Obs(_) => panic!("expected a Gitea target"),
        }
    }

    #[test]
    fn resolve_git_submit_target_refuses_an_explicit_factory_base_on_a_pool_parent() {
        let (_dir, wc) = git_parts_checkout(None);
        let mut args = gitea_submit_args();
        args.base = Some("factory".to_string());
        let parts =
            git_submit_parts(Some(&wc), &submit_filing(&args), "https://src.opensuse.org").unwrap();
        let http = ResolveHttp::with_get(
            "https://src.opensuse.org/api/v1/repos/scarabeus_iv/foo",
            &resolve_repo_json("scarabeus_iv", "foo", "main", Some(("pool", "foo"))),
        );
        let gitea = resolve_gitea_client(&http);
        let err = resolve_git_submit_target(parts, &gitea).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.to_string()
                .contains("the factory branch does not take pull requests"),
            "err: {err}"
        );
    }

    #[test]
    fn resolve_git_submit_target_allows_an_explicit_factory_base_on_a_non_pool_parent() {
        let (_dir, wc) = git_parts_checkout(None);
        let mut args = gitea_submit_args();
        args.base = Some("factory".to_string());
        let parts =
            git_submit_parts(Some(&wc), &submit_filing(&args), "https://src.opensuse.org").unwrap();
        let http = ResolveHttp::with_get(
            "https://src.opensuse.org/api/v1/repos/scarabeus_iv/foo",
            &resolve_repo_json(
                "scarabeus_iv",
                "foo",
                "main",
                Some(("tree-sitter", "tree-sitter-javascript")),
            ),
        );
        let gitea = resolve_gitea_client(&http);
        let target = resolve_git_submit_target(parts, &gitea).unwrap();
        match target {
            SubmitTarget::Gitea { owner, options, .. } => {
                assert_eq!(owner, "tree-sitter");
                assert_eq!(options.base, "factory");
            }
            SubmitTarget::Obs(_) => panic!("expected a Gitea target"),
        }
    }

    #[test]
    fn resolve_git_submit_target_defaults_to_the_parent_and_qualifies_the_head() {
        let (_dir, wc) = git_parts_checkout(None);
        let args = gitea_submit_args();
        let parts =
            git_submit_parts(Some(&wc), &submit_filing(&args), "https://src.opensuse.org").unwrap();
        let http = ResolveHttp::with_get(
            "https://src.opensuse.org/api/v1/repos/scarabeus_iv/foo",
            &resolve_repo_json("scarabeus_iv", "foo", "main", Some(("pool", "foo"))),
        )
        .and_get(
            "https://src.opensuse.org/api/v1/repos/pool/foo",
            &resolve_repo_json("pool", "foo", "devel", None),
        );
        let gitea = resolve_gitea_client(&http);
        let target = resolve_git_submit_target(parts, &gitea).unwrap();
        match target {
            SubmitTarget::Gitea {
                owner,
                repo,
                options,
            } => {
                assert_eq!(owner, "pool");
                assert_eq!(repo, "foo");
                assert_eq!(options.head, "scarabeus_iv:main");
                assert_eq!(options.base, "devel");
            }
            SubmitTarget::Obs(_) => panic!("expected a Gitea target"),
        }
    }

    #[test]
    fn resolve_git_submit_target_into_the_origin_keeps_a_bare_head() {
        let (_dir, wc) = git_parts_checkout(None);
        let mut args = gitea_submit_args();
        args.repo = Some("scarabeus_iv/foo".to_string());
        let parts =
            git_submit_parts(Some(&wc), &submit_filing(&args), "https://src.opensuse.org").unwrap();
        let http = ResolveHttp::with_get(
            "https://src.opensuse.org/api/v1/repos/scarabeus_iv/foo",
            &resolve_repo_json("scarabeus_iv", "foo", "devel", Some(("pool", "foo"))),
        );
        let gitea = resolve_gitea_client(&http);
        let target = resolve_git_submit_target(parts, &gitea).unwrap();
        match target {
            SubmitTarget::Gitea {
                owner,
                repo,
                options,
            } => {
                assert_eq!(owner, "scarabeus_iv");
                assert_eq!(repo, "foo");
                assert_eq!(options.head, "main");
                assert_eq!(options.base, "devel");
            }
            SubmitTarget::Obs(_) => panic!("expected a Gitea target"),
        }
    }

    #[test]
    fn resolve_git_submit_target_from_the_pool_qualifies_the_head_with_the_fork_owner() {
        // The checkout files from the target repo itself: origin
        // is pool/foo, and the head lives on the fork remote.
        let (dir, wc) = git_parts_checkout(None);
        git_parts_config(
            &dir,
            "remote.origin.url",
            "https://src.opensuse.org/pool/foo",
        );
        git_parts_config(
            &dir,
            "remote.fork.url",
            "https://src.opensuse.org/scarabeus_iv/foo",
        );
        let mut args = gitea_submit_args();
        args.repo = Some("pool/foo".to_string());
        let parts =
            git_submit_parts(Some(&wc), &submit_filing(&args), "https://src.opensuse.org").unwrap();
        let http = ResolveHttp::with_get(
            "https://src.opensuse.org/api/v1/repos/pool/foo",
            &resolve_repo_json("pool", "foo", "devel", None),
        );
        let gitea = resolve_gitea_client(&http);
        let target = resolve_git_submit_target(parts, &gitea).unwrap();
        match target {
            SubmitTarget::Gitea {
                owner,
                repo,
                options,
            } => {
                assert_eq!(owner, "pool");
                assert_eq!(repo, "foo");
                assert_eq!(options.head, "scarabeus_iv:main");
                assert_eq!(options.base, "devel");
            }
            SubmitTarget::Obs(_) => panic!("expected a Gitea target"),
        }
    }

    #[test]
    fn resolve_git_submit_target_from_the_pool_without_a_fork_keeps_a_bare_head() {
        // Resolve alone leaves the head bare — it does not refuse;
        // the refusal happens in verification
        // (`refuse_not_submittable_git_refuses_a_pool_checkout_without_a_fork_remote`).
        // This test pins that split, not the fix.
        let (dir, wc) = git_parts_checkout(None);
        git_parts_config(
            &dir,
            "remote.origin.url",
            "https://src.opensuse.org/pool/foo",
        );
        let mut args = gitea_submit_args();
        args.repo = Some("pool/foo".to_string());
        let parts =
            git_submit_parts(Some(&wc), &submit_filing(&args), "https://src.opensuse.org").unwrap();
        let http = ResolveHttp::with_get(
            "https://src.opensuse.org/api/v1/repos/pool/foo",
            &resolve_repo_json("pool", "foo", "devel", None),
        );
        let gitea = resolve_gitea_client(&http);
        let target = resolve_git_submit_target(parts, &gitea).unwrap();
        match target {
            SubmitTarget::Gitea { options, .. } => {
                assert_eq!(options.head, "main");
            }
            SubmitTarget::Obs(_) => panic!("expected a Gitea target"),
        }
    }

    #[test]
    fn resolve_git_submit_target_keeps_an_already_qualified_head() {
        let (_dir, wc) = git_parts_checkout(None);
        let mut args = gitea_submit_args();
        args.repo = Some("pool/repo".to_string());
        args.head = Some("other:feature".to_string());
        let parts =
            git_submit_parts(Some(&wc), &submit_filing(&args), "https://src.opensuse.org").unwrap();
        let http = ResolveHttp::with_get(
            "https://src.opensuse.org/api/v1/repos/pool/repo",
            &resolve_repo_json("pool", "repo", "devel", None),
        );
        let gitea = resolve_gitea_client(&http);
        let target = resolve_git_submit_target(parts, &gitea).unwrap();
        match target {
            SubmitTarget::Gitea { options, .. } => {
                assert_eq!(options.head, "other:feature");
            }
            SubmitTarget::Obs(_) => panic!("expected a Gitea target"),
        }
    }

    #[test]
    fn old_comment_spellings_still_parse() {
        use clap::FromArgMatches;
        let command = PullRequestCommand::augment_subcommands(clap::Command::new("pull-request"));
        let matches = command
            .clone()
            .try_get_matches_from(["pull-request", "merge", "obs:1", "--message", "done"])
            .unwrap();
        assert!(matches!(
            PullRequestCommand::from_arg_matches(&matches).unwrap(),
            PullRequestCommand::Merge(MergeArgs {
                message: Some(_),
                ..
            })
        ));
        let matches = command
            .clone()
            .try_get_matches_from([
                "pull-request",
                "approve",
                "obs:1",
                "--message",
                "looks good",
            ])
            .unwrap();
        assert!(matches!(
            PullRequestCommand::from_arg_matches(&matches).unwrap(),
            PullRequestCommand::Approve(ReviewActArgs {
                message: Some(_),
                ..
            })
        ));
        let matches = command
            .clone()
            .try_get_matches_from(["pull-request", "decline", "obs:1", "--message", "not yet"])
            .unwrap();
        assert!(matches!(
            PullRequestCommand::from_arg_matches(&matches).unwrap(),
            PullRequestCommand::Decline(LevelCommentArgs {
                message: Some(_),
                ..
            })
        ));
        let matches = command
            .try_get_matches_from(["pull-request", "comment", "obs:1", "--body", "noted"])
            .unwrap();
        assert!(matches!(
            PullRequestCommand::from_arg_matches(&matches).unwrap(),
            PullRequestCommand::Comment(CommentArgs { body, .. }) if body == "noted"
        ));
    }

    #[test]
    fn merge_and_submit_accept_allow_missing_factory_dep() {
        use clap::FromArgMatches;
        let command = PullRequestCommand::augment_subcommands(clap::Command::new("pull-request"));
        let matches = command
            .clone()
            .try_get_matches_from([
                "pull-request",
                "merge",
                "obs:1",
                "--allow-missing-factory-dep",
                "baz",
            ])
            .unwrap();
        assert!(matches!(
            PullRequestCommand::from_arg_matches(&matches).unwrap(),
            PullRequestCommand::Merge(MergeArgs {
                allow_missing_factory_dep,
                ..
            }) if allow_missing_factory_dep == vec!["baz".to_string()]
        ));
        let matches = command
            .clone()
            .try_get_matches_from([
                "pull-request",
                "submit",
                "--allow-missing-factory-dep",
                "baz",
            ])
            .unwrap();
        assert!(matches!(
            PullRequestCommand::from_arg_matches(&matches).unwrap(),
            PullRequestCommand::Submit(SubmitArgs {
                allow_missing_factory_dep,
                ..
            }) if allow_missing_factory_dep == vec!["baz".to_string()]
        ));
    }

    #[test]
    fn history_validators_carry_the_recorded_override() {
        // Submit's OBS arm, both merge forwards, and the tree
        // validate build their registry here.
        assert!(history_validators(true).overrides().history_rewrite_allowed);
        assert!(
            !history_validators(false)
                .overrides()
                .history_rewrite_allowed
        );
    }

    #[test]
    fn history_rewrite_flag_refuses_on_a_gitea_submit() {
        // A Gitea submit judges no tree, so the recorded
        // override refuses there instead of passing silently;
        // without the flag the arm proceeds.
        assert!(refuse_history_rewrite_on_gitea_submit(false).is_ok());
        let err = refuse_history_rewrite_on_gitea_submit(true).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::UnsupportedFlagForBackend);
        assert!(
            err.context.contains("--allow-history-rewrite"),
            "{}",
            err.context
        );
    }

    #[test]
    fn history_rewrite_flag_refuses_on_a_no_forward_merge() {
        // A --no-forward Gitea merge judges no tree, so the
        // recorded override refuses there; each flag alone
        // proceeds.
        assert!(refuse_history_rewrite_without_forward(false, true).is_ok());
        assert!(refuse_history_rewrite_without_forward(true, false).is_ok());
        let err = refuse_history_rewrite_without_forward(true, true).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::UnsupportedFlagForBackend);
        assert!(
            err.context.contains("--allow-history-rewrite") && err.context.contains("--no-forward"),
            "{}",
            err.context
        );
    }

    #[test]
    fn merge_scmsync_base_parses() {
        use clap::FromArgMatches;
        let command = PullRequestCommand::augment_subcommands(clap::Command::new("pull-request"));
        let matches = command
            .clone()
            .try_get_matches_from([
                "pull-request",
                "merge",
                "gitea:pool/systemd#12",
                "--scmsync-base",
                "http://geectl-gitea-live:3000",
            ])
            .unwrap();
        assert!(matches!(
            PullRequestCommand::from_arg_matches(&matches).unwrap(),
            PullRequestCommand::Merge(MergeArgs {
                scmsync_base,
                ..
            }) if scmsync_base == Some("http://geectl-gitea-live:3000".to_string())
        ));
    }

    /// The show read the loopback server answers: a submit whose
    /// target is `home:foo/bar`.
    const SHOW_TARGET_REQUEST_XML: &str = r#"<request creator="creator" id="127">
  <action type="submit">
    <source package="abc" project="xyz" rev="3" />
    <target project="home:foo" package="bar" />
  </action>
  <state name="review" when="2010-12-27T01:36:29" who="abc" />
</request>"#;

    /// The malformed target listing the loopback server answers
    /// with: no `<directory>` element, so the parse fails; the
    /// body does not parse, so no preview carries it.
    const MALFORMED_TARGET_BODY: &str = "not-a-directory-marker-7f3a9";

    /// The exact kind-only diagnostic line the failed target lookup
    /// emits for `home:foo/bar`: the error kind code and its
    /// message, never the response body.
    const FAILED_LOOKUP_DIAGNOSTIC: &str = "target revision lookup for home:foo/bar failed: server_error: the server returned an error; target commit stays unknown";

    /// The exact transport body-preview line the failed listing
    /// read emits under --debug-body: the body does not parse,
    /// so the preview suppresses it whole.
    const FAILED_LOOKUP_BODY_PREVIEW: &str =
        "http: GET /source/home:foo/bar response body (28 bytes): <body suppressed, 28 bytes>";

    /// Bind the loopback server answering the show read and one
    /// malformed target listing. Returns the port and the listener;
    /// the accept loop is not started here. The test starts it
    /// after acquiring the environment locks (see
    /// `serve_show_with_malformed_target`), so the deadline cannot
    /// run out while the test waits on unrelated lock contention.
    fn bind_show_with_malformed_target() -> (u16, std::net::TcpListener) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind loopback server");
        listener.set_nonblocking(true).expect("nonblocking");
        let port = listener.local_addr().expect("local addr").port();
        (port, listener)
    }

    /// Serve the show read and one malformed target listing on a
    /// listener bound by `bind_show_with_malformed_target`, then
    /// exit. Routes by request path; anything else gets a 404.
    /// Returns the server thread. The accept loop is nonblocking
    /// with a deadline, so a test that never connects does not
    /// hang the suite. Call this after the environment locks are
    /// held: the deadline starts with the thread, and lock
    /// contention before that must not consume it.
    fn serve_show_with_malformed_target(
        listener: std::net::TcpListener,
    ) -> std::thread::JoinHandle<()> {
        crate::env::spawn_thread(move || {
            use std::io::{Read, Write};
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            let mut served = 0;
            loop {
                if served >= 2 || std::time::Instant::now() > deadline {
                    return;
                }
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
                        let mut buf = Vec::new();
                        let mut chunk = [0u8; 1024];
                        loop {
                            match stream.read(&mut chunk) {
                                Ok(0) => break,
                                Ok(n) => {
                                    buf.extend_from_slice(&chunk[..n]);
                                    if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() > 8192
                                    {
                                        break;
                                    }
                                }
                                Err(_) => break,
                            }
                        }
                        let text = String::from_utf8_lossy(&buf);
                        let path = text.split_whitespace().nth(1).unwrap_or("");
                        let (status, body) = if path.starts_with("/request/127") {
                            ("200 OK", SHOW_TARGET_REQUEST_XML)
                        } else if path.starts_with("/source/home:foo/bar")
                            || path.starts_with("/public/source/home:foo/bar")
                        {
                            ("200 OK", MALFORMED_TARGET_BODY)
                        } else {
                            ("404 Not Found", "")
                        };
                        served += 1;
                        let mut response = format!(
                            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nContent-Type: application/octet-stream\r\nConnection: close\r\n\r\n",
                            body.len()
                        )
                        .into_bytes();
                        response.extend_from_slice(body.as_bytes());
                        let _ = stream.write_all(&response);
                        let _ = stream.flush();
                        let _ = stream.shutdown(std::net::Shutdown::Write);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        if std::time::Instant::now() > deadline {
                            return;
                        }
                        std::thread::sleep(std::time::Duration::from_millis(10));
                    }
                    Err(_) => return,
                }
            }
        })
    }

    /// Point the CLI at a loopback OBS base with a clean home and
    /// a dummy credential pair, so the command path runs against
    /// the test server instead of production OBS. The pair is
    /// dummy because `show_request` refuses without credentials;
    /// the loopback server ignores the Authorization header. The
    /// guards live as long as the caller keeps the returned values.
    /// The guards keeping the loopback OBS setup alive for a
    /// test: the temp home and the pinned environment variables.
    /// Held, never read.
    struct LoopbackObsGuard {
        _dir: TestTempDir,
        _home_var: RestoreVar,
        _xdg_var: RestoreVar,
        _url_var: RestoreVar,
        _user_var: RestoreVar,
        _pass_var: RestoreVar,
        _clear: Vec<RestoreVar>,
        _env: Vec<RestoreVar>,
    }

    fn guard_loopback_obs(port: u16) -> LoopbackObsGuard {
        let dir = TestTempDir::new("show-debug");
        dir.keep();
        let home = dir.0.join("home");
        let xdg = dir.0.join("xdg");
        std::fs::create_dir_all(xdg.join("geectl")).unwrap();
        std::fs::create_dir_all(&home).unwrap();
        std::fs::write(
            xdg.join("geectl").join("config.toml"),
            "[instances]\nexample = \"https://api.example.org\"\n",
        )
        .unwrap();
        let env = crate::obs::test_support::pin_effective_env_unset();
        let home_var = RestoreVar::set("HOME", home.to_str().unwrap());
        let xdg_var = RestoreVar::set("XDG_CONFIG_HOME", xdg.to_str().unwrap());
        let url_var = RestoreVar::set("GEECTL_OBS_URL", &format!("http://127.0.0.1:{port}"));
        let user_var = RestoreVar::set("GEECTL_OBS_USERNAME", "alice");
        let pass_var = RestoreVar::set("GEECTL_OBS_PASSWORD", "secret");
        let clear = vec![
            RestoreVar::remove("GEECTL_OBS_PASSWORD_FILE"),
            RestoreVar::remove("GEECTL_OBS_APIKEY"),
            RestoreVar::remove("GEECTL_OBS_APIKEY_FILE"),
            RestoreVar::remove("GEECTL_OBS_USERNAME_EXAMPLE"),
            RestoreVar::remove("GEECTL_OBS_PASSWORD_EXAMPLE"),
            RestoreVar::remove("GEECTL_OBS_PASSWORD_FILE_EXAMPLE"),
            RestoreVar::remove("GEECTL_OBS_APIKEY_EXAMPLE"),
            RestoreVar::remove("GEECTL_OBS_APIKEY_FILE_EXAMPLE"),
            RestoreVar::remove("GEECTL_OBS_SSH_KEY"),
            RestoreVar::remove("GEECTL_OBS_SSH_KEY_EXAMPLE"),
        ];
        LoopbackObsGuard {
            _dir: dir,
            _home_var: home_var,
            _xdg_var: xdg_var,
            _url_var: url_var,
            _user_var: user_var,
            _pass_var: pass_var,
            _clear: clear,
            _env: env,
        }
    }

    #[test]
    fn show_obs_command_path_reports_a_failed_target_lookup_in_debug_without_the_body_preview() {
        // The CLI show arm wires the CLI debug sink into the
        // uniform client, so a failed target lookup reaches CLI
        // users — as the error kind only under plain --debug,
        // never the response-body preview the malformed error
        // carries.
        let (port, listener) = bind_show_with_malformed_target();
        let _guard = guard_loopback_obs(port);
        let server = serve_show_with_malformed_target(listener);
        let (debug, lines) = Debug::captured(true, false);
        let output = run_pull_request(
            PullRequestCommand::Show {
                reference: "obs:127".to_string(),
            },
            &debug,
            true,
            None,
            false,
        )
        .unwrap();
        assert!(output.payload["target"]["commit"].is_null());
        let lines = lines.lock().unwrap();
        assert!(
            lines.iter().any(|line| line == FAILED_LOOKUP_DIAGNOSTIC),
            "the failed lookup reports its full kind-only line in debug output: {lines:?}"
        );
        assert!(
            !lines
                .iter()
                .any(|line| line.contains(MALFORMED_TARGET_BODY)),
            "plain --debug must not carry the response-body preview: {lines:?}"
        );
        server.join().unwrap();
    }

    #[test]
    fn show_obs_command_path_reports_the_body_preview_with_debug_body() {
        // --debug-body is the opt-in for bodies: the failed lookup
        // still reports kind-only, and the body preview arrives on
        // its own transport line.
        let (port, listener) = bind_show_with_malformed_target();
        let _guard = guard_loopback_obs(port);
        let server = serve_show_with_malformed_target(listener);
        let (debug, lines) = Debug::captured(true, true);
        let _output = run_pull_request(
            PullRequestCommand::Show {
                reference: "obs:127".to_string(),
            },
            &debug,
            true,
            None,
            false,
        )
        .unwrap();
        let lines = lines.lock().unwrap();
        let diagnostic = lines
            .iter()
            .position(|line| line == FAILED_LOOKUP_DIAGNOSTIC);
        assert!(
            diagnostic.is_some(),
            "with --debug-body the failed lookup reports its full kind-only line in debug output: {lines:?}"
        );
        let preview = lines
            .iter()
            .position(|line| line == FAILED_LOOKUP_BODY_PREVIEW);
        assert!(
            preview.is_some(),
            "with --debug-body the failed listing read carries its body preview on its own transport line: {lines:?}"
        );
        let marker_lines: Vec<&str> = lines
            .iter()
            .filter(|line| line.contains(MALFORMED_TARGET_BODY))
            .map(String::as_str)
            .collect();
        assert!(
            marker_lines.is_empty(),
            "no captured line contains the unparsable body marker: {lines:?}"
        );
        assert_ne!(
            diagnostic, preview,
            "the diagnostic and the body preview are separate lines: {lines:?}"
        );
        assert!(
            !lines[diagnostic.unwrap()].contains(MALFORMED_TARGET_BODY),
            "the diagnostic stays kind-only: the body preview rides its own line, never the diagnostic: {lines:?}"
        );
        server.join().unwrap();
    }
}
