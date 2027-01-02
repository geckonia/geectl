//! `request` command group: read and act on OBS submit requests, and
//! file new ones. Thin over the library (`ObsClient` request
//! operations, `SrFiling`); every leaf returns a `CommandOutput`
//! (payload, text, and the exit code the outcome asks for), so
//! JSON and `--format text` agree on every
//! id, name and state. No XML in any user-facing surface — typed
//! values only.
//!
//! The command surface covers the full request inventory, but not
//! its inconsistencies: every request operation lives under the
//! `request` noun, one flag name per concept everywhere (`--comment`
//! for state-change and review messages, `--description` for a
//! filing's description), and subcommand names are the library
//! operation names in kebab-case. Deliberate deviations from the
//! inventory are tracked as swap rows in the rollout's swaps table.
//!
//! Mutations are dry-run by default, like the library: the global
//! `--live` performs them. A dry-run mutation prints its plan on stderr (the
//! library's `[dry-run]` narration) and returns a payload with
//! `dry_run: true`, the recorded `plan`, and no id. In a dry run
//! `try-change-state` reports `changed` as the would-change answer:
//! true only when the request exists and is in another state — a
//! request already in the target state reports `false`, and a
//! request that does not exist is `not_found`.
//!
//! Credentials resolve once per call (see
//! `auth::dispatch_for_call`), strictly: a missing credential fails
//! closed with `MissingCredentials` (exit 51) before any work, in
//! dry-run as in live, while a half-configured, conflicting, or
//! malformed set fails fast with a `ConfigError` in both modes.
//! The operations that need credentials fail closed without them.
//! With `--instance`, the flagged instance's credentials are strict.
//!
//! Text output echoes the query coordinates in one header line per
//! command: the request id for the single-request reads and the
//! one-line actions (`show` opens with `id:`, `log` and
//! `list-comments` with `id:` in the non-empty case — the id is
//! echoed in the `no …` line when empty), and the filters actually
//! given plus the result count for `search`. `diff` is a content
//! command and is exempt from the header (design rule 1, rule 4):
//! its text is the diff verbatim, and the coordinates live in the
//! JSON payload. An empty diff — a request with no submit action,
//! for which the server returns an empty body — renders
//! `no diff for request <id>` instead of empty output (design
//! rule 5). Tables stay narrow by design — the search table shows
//! id, state, creator and actions only, and the actions column is a
//! compact summary (`submit foo`): target names and `source_rev` are
//! omitted there, and stay in the JSON payload and in
//! `request show <id>`. In `show`, the accepted revision renders but
//! the acceptinfo hashes and origin project/package do not — they stay
//! in the JSON payload. `show` also reports the request's staleness:
//! whether each judged action's pinned source still matches
//! its source's current files, with the refile command
//! (`geectl request refile ...` or
//! `geectl request refile-maintenance-incident ...`) when a source
//! moved on and one command reproduces the whole request. The
//! staleness `current_srcmd5` stays in the JSON payload, like the
//! acceptinfo hashes. `--with-history` enriches the JSON payload
//! only; the table never renders history. Action texts are one-line
//! summaries naming the id and the outcome; the full result is the
//! JSON payload. The `file` / `refile` filing texts carry the CVE
//! ids (identifiers) but not the description or the `.changes` entry
//! (long free text); the other filing texts carry no CVE ids.
//! These omissions are decided, not gaps: do not expand the tables
//! to echo the full payload.

use crate::auth::{OBS_USERNAME_VAR, obs_alias_vars, snapshot_env};
use crate::cli_gitea::gitea_client;
use crate::cli_pull_request::parse_search_target;
use crate::debug::{
    Debug, flatten_one_line, strip_terminal_controls, strip_terminal_controls_marked,
};
use crate::error::{ErrorKind, GeectlError};
use crate::gitea::GiteaClient;
use crate::http::{HttpClient, Timeout, UreqClient};
use crate::obs::forward_check::{clean_text, valid_ymd_date, ymd_days_ago};
use crate::obs::payload::change_devel_remediation;
use crate::obs::request::validate_request_id;
use crate::obs::{
    AcceptCleanup, AcceptInfo, AddRolePayload, ChangeDevelPayload, CleanupStep, CommentAnchor,
    CreateRequestAction, CreateRequestOutcome, CreateRequestPayload, CveId, DeletePayload,
    DeleteTarget, DiffFile, DiffPosition, DryRun, FACTORY_PROJECT, FiledMaintenanceIncident,
    FiledRequest, ForwardActionResult, ForwardCheckResult, ForwardCheckVerdict, ForwardResult,
    FreshnessOutcome, IncomingRequests, MaintainershipReader, MaintenanceIncidentPayload,
    MaintenanceReleasePayload, NoRecordedDevel, ObsClient, ReleasePayload, Request, RequestAction,
    RequestComment, RequestHistory, RequestPriority, RequestReview, RequestSearch,
    RequestStaleness, RequestStalenessVerdict, RequestState, RequestStateInfo, ReviewState,
    ReviewTarget, RevisionSpec, SetBugownerPayload, SourceLinkStatus, SrFiling, SrPayload,
};
use crate::obs_name::{is_plausible_devel_target, valid_obs_name};
use crate::output::CommandOutput;
use crate::plan::{add_plan, add_plan_lines};
use crate::pull_request::{
    OpenPrReader, OpenSubmission, OpenSubmissions, PullRequestClient, PullRequestEndpoint,
};
use crate::table::render_table;
use crate::validators::{Finding, ValidationOverrides, ValidatorRegistry};
use clap::{Args, Subcommand};
use serde_json::{Value, json};
use std::sync::{
    Arc, OnceLock,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant};

/// The anchor flags for a new request comment, shared by
/// `request add-comment` and `pull-request comment`: the request
/// action the comment is created on, selected by target or by
/// action id (never both), and the diff position it is anchored
/// to. Flag names mirror the server's create parameters. A
/// server without diff-comment create
/// (openSUSE/open-build-service#20687, still open) ignores the
/// anchor parameters and creates a plain request comment: a
/// diff anchor is checked by re-read and fails then when no
/// new comment carries the rendered target, file, and line,
/// while an anchor the list cannot fully render (index-named
/// file, revision pins, action-id selection, target without
/// its package, or no diff position) reports unverified.
#[derive(Debug, Clone, Default, Args)]
pub(crate) struct CommentAnchorArgs {
    /// The target project of the request action the comment is
    /// created on. With `--target-package` it selects the action
    /// when the request has more than one. Refused beside
    /// `--action-id`: the action is selected by target or by id,
    /// not both. The anchor flags need a server with
    /// diff-comment create; a server without it ignores them and
    /// creates a plain request comment. A diff anchor is then
    /// caught by the verification re-read and fails when no
    /// new comment carries the rendered target, file, and
    /// line; an anchor the list cannot fully render (an
    /// index-named file, revision pins, an action-id
    /// selection, a target without its package, or no diff
    /// position) reports unverified.
    #[arg(long)]
    pub(crate) target_project: Option<String>,
    /// The target package of the request action the comment is
    /// created on (needs its `--target-project`).
    #[arg(long)]
    pub(crate) target_package: Option<String>,
    /// The id of the request action the comment is created on,
    /// selecting it directly. Refused beside `--target-project`.
    #[arg(long)]
    pub(crate) action_id: Option<String>,
    /// The index of the file in the request diff the comment is
    /// on. Needs `--diff-line-number`; `--filename` names the
    /// file instead.
    #[arg(long)]
    pub(crate) diff_file_index: Option<u64>,
    /// The name of the file in the request diff the comment is
    /// on, resolved to its index by the server. Needs
    /// `--diff-line-number`.
    #[arg(long)]
    pub(crate) filename: Option<String>,
    /// The line in the diff file the comment is on, counting
    /// from 1. Needs `--diff-file-index` or `--filename`.
    #[arg(long)]
    pub(crate) diff_line_number: Option<u64>,
    /// The source revision the diff comment is made against.
    /// Without it the server takes the revision from the request
    /// action.
    #[arg(long)]
    pub(crate) source_rev: Option<String>,
    /// The target revision the diff comment is made against.
    /// Without it the server takes the revision from the request
    /// action.
    #[arg(long)]
    pub(crate) target_rev: Option<String>,
}

impl CommentAnchorArgs {
    /// The validated anchor the flags name, or `None` when no
    /// anchor flag is given.
    pub(crate) fn anchor(&self) -> Result<Option<CommentAnchor>, GeectlError> {
        let diff = DiffPosition::new(
            self.diff_file_index,
            self.filename.as_deref(),
            self.diff_line_number,
            self.source_rev.as_deref(),
            self.target_rev.as_deref(),
        )?;
        let anchor = CommentAnchor::new(
            self.target_project.as_deref(),
            self.target_package.as_deref(),
            self.action_id.as_deref(),
            diff,
        )?;
        Ok((!anchor.is_empty()).then_some(anchor))
    }
}

/// The anchor as payload JSON, keyed by the server's create
/// parameter names; `null` when the comment carries no anchor.
pub(crate) fn comment_anchor_json(anchor: Option<&CommentAnchor>) -> Value {
    match anchor {
        None => Value::Null,
        Some(anchor) => {
            let (diff_file_index, filename, diff_line_number, source_rev, target_rev) =
                match &anchor.diff {
                    None => (None, None, None, None, None),
                    Some(diff) => {
                        let (index, filename) = match &diff.file {
                            DiffFile::Index(index) => (Some(*index), None),
                            DiffFile::Name(filename) => (None, Some(filename.clone())),
                        };
                        (
                            index,
                            filename,
                            Some(diff.line),
                            diff.source_rev.clone(),
                            diff.target_rev.clone(),
                        )
                    }
                };
            json!({
                "target_project": anchor.target_project,
                "target_package": anchor.target_package,
                "action_id": anchor.action_id,
                "diff_file_index": diff_file_index,
                "filename": filename,
                "diff_line_number": diff_line_number,
                "source_rev": source_rev,
                "target_rev": target_rev,
            })
        }
    }
}

/// Whether the anchor's landing was fully verified by the
/// re-read: `true` only for a live anchor the comment list
/// renders in full (named file, no revision pins, target
/// project and package named; the post fails when the re-read
/// carries no such anchor), `false` for an anchor checked
/// only in part, an action-only anchor, and in dry-run,
/// `null` when there is no anchor.
pub(crate) fn comment_anchor_verified_json(
    anchor: Option<&CommentAnchor>,
    dry_run: &DryRun,
) -> Value {
    match anchor {
        None => Value::Null,
        Some(anchor) => {
            json!(!dry_run.enabled() && anchor.diff_anchor_fully_verifiable())
        }
    }
}

/// The unverified-landing note for a live anchor the comment
/// list cannot fully render: an action-only anchor carries no
/// checkable placement, and a diff anchor with an index-named
/// file, revision pins, an action-id selection, or a target
/// without its package is checked only on the rendered
/// target, file, and line. A server without diff-comment
/// create creates a plain request comment, so the success
/// text must not claim the whole anchor landed. Empty for a
/// fully verifiable diff anchor, no anchor, and dry-run.
pub(crate) fn comment_anchor_unverified_note(
    anchor: Option<&CommentAnchor>,
    dry_run: &DryRun,
) -> &'static str {
    match anchor {
        Some(anchor) if !dry_run.enabled() && anchor.diff.is_none() => {
            " (anchor unverified: the comment list carries no action placement, and a server without diff-comment create creates a plain request comment)"
        }
        Some(anchor) if !dry_run.enabled() && !anchor.diff_anchor_fully_verifiable() => {
            " (anchor unverified: the comment list renders target, file, and line only, so the rest of the anchor was not verified)"
        }
        _ => "",
    }
}

/// The `request` subcommands: one leaf per library operation, named
/// after the operation in kebab-case.
#[derive(Debug, Subcommand)]
pub enum RequestCommand {
    /// Show one submit request: source/target/message, reviews, history.
    Show {
        /// The request id.
        id: String,
    },
    /// Show one submit request's history: creation, then each state change.
    Log {
        /// The request id.
        id: String,
    },
    /// List the submit requests matching the filters: a typed search.
    Search {
        /// Only requests with these ids.
        #[arg(long = "request-id")]
        request_ids: Vec<u64>,
        /// Only requests with an action from or to these projects.
        #[arg(long)]
        project: Vec<String>,
        /// Only requests with an action from or to these packages.
        #[arg(long)]
        package: Vec<String>,
        /// Only requests with an action from these source projects.
        #[arg(long)]
        source_project: Vec<String>,
        /// Only requests with an action from these source packages.
        #[arg(long)]
        source_package: Vec<String>,
        /// Only requests with an action to these target projects.
        #[arg(long)]
        target_project: Vec<String>,
        /// Only requests with an action to these target packages.
        #[arg(long)]
        target_package: Vec<String>,
        /// Only requests targeting exactly this
        /// `project/package` pair; repeat for a target set.
        /// Pairs never cross-admit, unlike `--target-project`
        /// with `--target-package`.
        #[arg(long)]
        target: Vec<String>,
        /// Only requests filed by these users.
        #[arg(long)]
        creator: Vec<String>,
        /// Only requests involving these users.
        #[arg(long)]
        who: Vec<String>,
        /// Only requests with an open review addressed to these users.
        /// With no `--state`, only new and review requests are listed.
        #[arg(long)]
        reviewer: Vec<String>,
        /// Only requests in these states. When none are given, only
        /// new, review and declined requests are listed; `--reviewer`
        /// or `--reviewer-group` narrows this to new and review.
        #[arg(long, value_parser = [
            "new", "review", "accepted", "declined", "revoked", "superseded", "deleted",
        ])]
        state: Vec<String>,
        /// Only requests with an action of these types.
        #[arg(long = "type")]
        types: Vec<String>,
        /// Exclude requests with an action targeting these projects.
        #[arg(long)]
        exclude_target_project: Vec<String>,
        /// Include the history of each request.
        #[arg(long)]
        with_history: bool,
        /// Include the full history of each request.
        #[arg(long)]
        with_full_history: bool,
        /// Only requests with a history entry at or after this
        /// date, or a last update at or after it, as `YYYY-MM-DD`
        /// or `YYYY-MM-DDTHH:MM:SS`.
        #[arg(long)]
        since: Option<String>,
        /// Ask the server for at most this many matches.
        #[arg(long)]
        limit: Option<usize>,
    },
    /// List a login's incoming-request queue with the OBS UI's
    /// task semantics: own declined requests, `new` requests
    /// targeting a maintained project/package (directly or
    /// through a group), and `review` requests with an open
    /// review addressed to the login, its groups, or its
    /// maintained projects/packages. The total is the UI's
    /// open-request count. Read-only.
    Incoming {
        /// The login whose queue to enumerate. Defaults to the
        /// authenticated user.
        #[arg(long)]
        user: Option<String>,
    },
    /// Deprecated: use `request search`. List submit requests: the
    /// same search, with the states still awaiting action (new,
    /// review) as the default — `search` defaults to
    /// new/review/declined. A thin wrapper over the search
    /// operation: the flags select the same server-side search.
    List {
        /// Requests touching this project.
        #[arg(long)]
        project: Vec<String>,
        /// Requests touching this package; requires `--project`.
        #[arg(long)]
        package: Vec<String>,
        /// Requests in this state; when empty, new and review.
        #[arg(long)]
        state: Vec<String>,
        /// Only requests with a history entry at or after this
        /// date, or a last update at or after it, as `YYYY-MM-DD`
        /// or `YYYY-MM-DDTHH:MM:SS`.
        #[arg(long)]
        since: Option<String>,
        /// Ask the server for at most this many matches.
        #[arg(long)]
        limit: Option<usize>,
    },
    /// Check whether a devel package's current sources are already
    /// on their way to openSUSE:Factory, and who may forward them:
    /// one verdict per package, from the open forwards, the Factory
    /// copy and the maintainer roles. A forward is filed only on
    /// DUE, or on MINE-DECLINED once the decline is fixed.
    ///
    /// With `--deadline-secs N` the run stops starting new lookups
    /// after N seconds, and a run still going past the deadline
    /// reports cut off even when every package was looked up: the
    /// payload carries `complete: false` with `cut_off: "deadline"`.
    /// The packages not looked up report UNKNOWN with their names
    /// in `not_looked_up` — except a cut-off during setup with an
    /// empty todo, or during the last lookup, which leaves the
    /// list empty, so `complete` is the authority. The payload
    /// carries `cut_off` naming why the run stopped (`"deadline"`
    /// or `"interrupted"`, `null` when complete).
    /// A SIGTERM cuts the run off the same way; a second SIGTERM
    /// kills the run at once, even mid-lookup. The exit code is 0
    /// when every package was looked up, nothing needs action,
    /// and the run was not cut off; 48 when any result is UNKNOWN
    /// or the run was cut off, else 49 when something needs action
    /// (DUE, MINE-DECLINED, a stale forward, FOREIGN-DECLINED).
    ForwardCheck {
        /// The devel project and package: `<project> <package>` or
        /// `project/package` words. Exactly one pair, or `--batch`,
        /// or `--mine`.
        packages: Vec<String>,
        /// Check every package your accepted requests landed in
        /// since `--since` (default 14 days ago). An action
        /// without a target package counts under its source
        /// package.
        #[arg(long)]
        mine: bool,
        /// One `<project> <package>` (or `project/package`) per
        /// line.
        #[arg(long)]
        batch: Option<String>,
        /// Only with `--mine`: the cut-off date, `YYYY-MM-DD`.
        #[arg(long)]
        since: Option<String>,
        /// The OBS account the verdicts are judged for. Defaults
        /// to the authenticated username.
        #[arg(long)]
        user: Option<String>,
        /// Deadline in seconds (at most 604800): start no new
        /// lookups after it, and report the packages not looked
        /// up as UNKNOWN. A run
        /// still going past the deadline reports cut off even when
        /// every package was looked up. Without it the run has no
        /// time limit.
        #[arg(long)]
        deadline_secs: Option<u64>,
    },
    /// Answer what is open to and from this package: the open
    /// OBS submit requests naming the package as target or
    /// source, plus the open pull requests on the repo its
    /// scmsync names (the package meta's, else the project's),
    /// each marked as the caller's or someone else's. A backend
    /// that could not be read fails the answer; it never reads
    /// as "none".
    OpenSubmissions {
        /// The project the package lives in.
        #[arg(long)]
        project: String,
        /// The package.
        #[arg(long)]
        package: String,
    },
    /// Show the diff of a submit request: the unified diff, or the
    /// request XML with the diff injected with `--xml` — the
    /// OBS-only escape hatch.
    Diff {
        /// The request id.
        id: String,
        /// Render the request XML with the diff injected, instead of
        /// the unified diff — the OBS-only escape hatch.
        #[arg(long)]
        xml: bool,
    },
    /// List the comments on a submit request, in id order.
    ListComments {
        /// The request id.
        id: String,
    },
    /// Accept a submit request, with a comment as the message left
    /// with the accept. An accepted request is forwarded to its
    /// link parent unless `--no-forward` is given; a refused
    /// forward is reported and the accepted request stands, with
    /// the work staying queued in the devel project. The forwarded
    /// request's `.changes` entry is the original description,
    /// overridable with `-m` / `--forward-message`. Dry-run by
    /// default; mutates only with `--live`.
    Accept {
        /// The request id.
        id: String,
        /// The message left with the accept. Values starting with `-` are taken literally: a comment may open with a `- ` bullet.
        #[arg(long, default_value = "", allow_hyphen_values = true)]
        comment: String,
        /// Accept a request still in `review` state, overriding its
        /// open reviews.
        #[arg(long)]
        force: bool,
        /// The changes entry for the forwarded request, overriding
        /// the original description. Values starting with `-` are
        /// taken literally: an entry may open with a `- ` bullet.
        #[arg(short = 'm', long = "forward-message", allow_hyphen_values = true)]
        forward_message: Option<String>,
        /// Do not forward the request after accepting it: by
        /// default an accepted request is forwarded to its link
        /// parent.
        #[arg(long)]
        no_forward: bool,
        /// Allow this new hard dependency to be missing from Factory
        /// on the forward: repeatable, one dep name per flag. The
        /// forward files the same new-dep check as `request file`,
        /// so a false refusal there needs the same override.
        #[arg(long)]
        allow_missing_factory_dep: Vec<String>,
    },
    /// Decline a submit request, with a comment as the reason.
    Decline {
        /// The request id.
        id: String,
        /// The reason for the decline. Values starting with `-` are taken literally: a comment may open with a `- ` bullet.
        #[arg(long, default_value = "", allow_hyphen_values = true)]
        comment: String,
    },
    /// Revoke (withdraw) a submit request, with a comment as the reason.
    Revoke {
        /// The request id.
        id: String,
        /// The reason for the revocation. Values starting with `-` are taken literally: a comment may open with a `- ` bullet.
        #[arg(long, default_value = "", allow_hyphen_values = true)]
        comment: String,
    },
    /// Change a submit request's state to one of
    /// new/review/accepted/declined/revoked.
    ChangeState {
        /// The request id.
        id: String,
        /// The state to change to.
        #[arg(value_parser = ["new", "review", "accepted", "declined", "revoked"])]
        state: String,
        /// The message left with the change. Values starting with `-` are taken literally: a comment may open with a `- ` bullet.
        #[arg(long, default_value = "", allow_hyphen_values = true)]
        comment: String,
        /// Force the change, overriding open reviews. Only honoured when changing to accepted.
        #[arg(long)]
        force: bool,
    },
    /// Best-effort state change: try it, and report whether it happened.
    TryChangeState {
        /// The request id.
        id: String,
        /// The state to change to.
        #[arg(value_parser = ["new", "review", "accepted", "declined", "revoked"])]
        state: String,
        /// The message left with the change. Values starting with `-` are taken literally: a comment may open with a `- ` bullet.
        #[arg(long, default_value = "", allow_hyphen_values = true)]
        comment: String,
        /// Force the change, overriding open reviews. Only honoured when changing to accepted.
        #[arg(long)]
        force: bool,
    },
    /// Ask a user, group, project, or package to review a submit request.
    AddReview {
        /// The request id.
        id: String,
        /// The user the review is asked of.
        #[arg(long)]
        user: Option<String>,
        /// The group the review is asked of.
        #[arg(long)]
        group: Option<String>,
        /// The project the review is asked of.
        #[arg(long)]
        project: Option<String>,
        /// The package the review is asked of (needs its project).
        #[arg(long)]
        package: Option<String>,
        /// The reason the review is asked for. Values starting with `-` are taken literally: a comment may open with a `- ` bullet.
        #[arg(long, allow_hyphen_values = true)]
        comment: String,
    },
    /// Change the state of one review on a submit request: accept it, decline it, or reopen it to new.
    ChangeReviewState {
        /// The request id.
        id: String,
        /// The state to change the review to.
        #[arg(value_parser = ["new", "accepted", "declined"])]
        state: String,
        /// The user the review was asked of.
        #[arg(long)]
        user: Option<String>,
        /// The group the review was asked of.
        #[arg(long)]
        group: Option<String>,
        /// The project the review was asked of.
        #[arg(long)]
        project: Option<String>,
        /// The package the review was asked of (needs its project).
        #[arg(long)]
        package: Option<String>,
        /// The message left with the change. Values starting with `-` are taken literally: a comment may open with a `- ` bullet.
        #[arg(long, default_value = "", allow_hyphen_values = true)]
        comment: String,
    },
    /// Comment on a submit request, optionally as a reply to
    /// another comment, or anchored to a request action and a
    /// diff position with the anchor flags.
    AddComment {
        /// The request id.
        id: String,
        /// The comment text. Values starting with `-` are taken literally: the body may open with a `- ` bullet.
        #[arg(
            long = "comment",
            alias = "body",
            value_name = "COMMENT",
            allow_hyphen_values = true
        )]
        body: String,
        /// The comment being replied to, when this is a reply.
        /// Refused beside the anchor flags: a reply threads onto
        /// its parent's action and anchor.
        #[arg(long)]
        parent: Option<String>,
        /// The action and diff anchor for a new comment.
        #[command(flatten)]
        anchor: CommentAnchorArgs,
    },
    /// File a submit request: source package to a devel project, superseding the open submit requests for its hop — the same source and target — from the same user. Repeat `--also-submit-json` to file several submit actions as ONE multi-action request under the one `--description`, so lockstep packages land in one staging project instead of splitting across separate requests; every pair runs the same checks a single submit runs, and an omitted target resolves like the primary pair's.
    File {
        #[command(flatten)]
        file: FileArgs,
        /// Hidden: which explicit-target form the
        /// no-recorded-devel refusal names. The osc shim's bare
        /// `sr` passes `osc-sr` so the refusal names
        /// `sr DESTPRJ [DESTPKG]`; the default names
        /// `--target-project`.
        #[arg(long, hide = true, value_parser = ["geectl", "osc-sr"], default_value = "geectl")]
        explicit_target_form: String,
    },
    /// File a submit request and supersede an old one with it, plus
    /// every other open submit request for the same hop from the same
    /// user: the new request is filed first, and only then is each
    /// open one superseded pointing at it.
    Refile {
        #[command(flatten)]
        file: FileArgs,
        /// The open request this filing supersedes.
        #[arg(long)]
        supersede: String,
    },
    /// Supersede one request with another existing one. A mutation:
    /// dry-run is the default (only the plan is printed); `--live`
    /// performs it.
    Supersede {
        /// The open request being superseded.
        old_id: String,
        /// The existing request superseding it.
        new_id: String,
    },
    /// Set a submit request's priority to critical, important,
    /// moderate, or low, with a comment as the message left with
    /// the change. A mutation: dry-run is the default (only the
    /// plan is printed); `--live` performs it.
    Prioritize {
        /// The request id.
        id: String,
        /// The priority to set.
        #[arg(value_parser = ["critical", "important", "moderate", "low"])]
        priority: String,
        /// The message left with the change. Values starting with `-` are taken literally: a comment may open with a `- ` bullet.
        #[arg(long, default_value = "", allow_hyphen_values = true)]
        comment: String,
    },
    /// Wipe a submit request: change its state to deleted. A
    /// mutation: dry-run is the default (only the plan is
    /// printed); `--live` performs it. Deleting a request is
    /// destructive and admin-only on the server, so
    /// `--confirm-wipe` is required in both modes: naming the
    /// deletion is the confirmation. Revoke is the unguarded way
    /// to withdraw a request.
    Wipe {
        /// The request id.
        id: String,
        /// Confirm the deletion: required, in dry-run as in live.
        #[arg(long)]
        confirm_wipe: bool,
        /// The message left with the deletion. Values starting with `-` are taken literally: a comment may open with a `- ` bullet.
        #[arg(long, default_value = "", allow_hyphen_values = true)]
        comment: String,
    },
    /// Direct a maintenance submit request into a specific
    /// incident, with a comment as the message left with the
    /// change. A mutation: dry-run is the default (only the plan
    /// is printed); `--live` performs it.
    SetIncident {
        /// The request id.
        id: String,
        /// The incident number to direct the request into.
        incident: u64,
        /// The message left with the change. Values starting with `-` are taken literally: a comment may open with a `- ` bullet.
        #[arg(long, default_value = "", allow_hyphen_values = true)]
        comment: String,
    },
    /// Clone a submit request's packages into a branch project,
    /// with a comment as the branch message. A mutation: dry-run
    /// is the default (only the plan is printed); `--live`
    /// performs it and reports the project the clones landed in.
    Clone {
        /// The request id.
        id: String,
        /// The branch message. Values starting with `-` are taken literally: a comment may open with a `- ` bullet.
        #[arg(long, default_value = "", allow_hyphen_values = true)]
        comment: String,
    },
    /// Check out a submit request's source packages into
    /// `<source-project>/<source-package>/` under the current
    /// directory, at the revision each action pins. A mutation:
    /// dry-run is the default (only the plan is printed);
    /// `--live` writes the checkouts.
    Checkout {
        /// The request id.
        id: String,
    },
    /// Accept every request in `new` state targeting a project
    /// (and a package, with `--package`), with a comment as the
    /// message left with each accept. A mutation: dry-run is the
    /// default and lists the requests a live run would accept;
    /// `--live` accepts them. A refused accept is reported in
    /// the result and the rest still run; an uncertain outcome,
    /// a credential failure, or a rate limit stops the run.
    ApproveNew {
        /// The project the new requests target.
        project: String,
        /// Only requests targeting this package in the project.
        #[arg(long)]
        package: Option<String>,
        /// The message left with each accept. Values starting with `-` are taken literally: a comment may open with a `- ` bullet.
        #[arg(long, default_value = "", allow_hyphen_values = true)]
        comment: String,
    },
    /// File an add-role request: grant a person or a group a role on
    /// a project or a package.
    FileAddRole {
        /// The project the role is granted on.
        #[arg(long)]
        target_project: String,
        /// The package the role is granted on; omit for a
        /// project-level grant.
        #[arg(long)]
        target_package: Option<String>,
        /// The person granted the role.
        #[arg(long, requires = "person_role")]
        person: Option<String>,
        /// The role granted to the person.
        #[arg(long, requires = "person")]
        person_role: Option<String>,
        /// The group granted the role.
        #[arg(long, requires = "group_role")]
        group: Option<String>,
        /// The role granted to the group.
        #[arg(long, requires = "group")]
        group_role: Option<String>,
        /// The request description. Values starting with `-` are
        /// taken literally: a description may open with a `- ` bullet.
        #[arg(long, allow_hyphen_values = true)]
        description: String,
    },
    /// File a change-devel request: change a package's devel project.
    FileChangeDevel {
        /// The project holding the new devel package.
        #[arg(long)]
        source_project: String,
        /// The new devel package.
        #[arg(long)]
        source_package: String,
        /// The project holding the package whose devel changes.
        #[arg(long)]
        target_project: String,
        /// The package whose devel changes.
        #[arg(long)]
        target_package: String,
        /// The request description. Values starting with `-` are
        /// taken literally: a description may open with a `- ` bullet.
        #[arg(long, allow_hyphen_values = true)]
        description: String,
    },
    /// File a delete request: delete a package, a repository, or a
    /// whole project. A package that is the devel package of another
    /// package is refused: move the devel link first with change_devel.
    FileDelete {
        /// The project the deletion targets.
        #[arg(long)]
        target_project: String,
        /// The package to delete. Omit both this and `--repository`
        /// to delete the whole project (with `--whole-project`).
        #[arg(long, conflicts_with = "repository")]
        package: Option<String>,
        /// The repository to delete. Omit both this and `--package`
        /// to delete the whole project (with `--whole-project`).
        #[arg(long)]
        repository: Option<String>,
        /// Delete the whole project: required when neither
        /// `--package` nor `--repository` is given. A whole-project
        /// deletion is destructive, so omitting the target is not
        /// enough — the flag is the explicit confirmation.
        #[arg(long, conflicts_with_all = ["package", "repository"])]
        whole_project: bool,
        /// The request description. Values starting with `-` are
        /// taken literally: a description may open with a `- ` bullet.
        #[arg(long, allow_hyphen_values = true)]
        description: String,
        /// Auto-accept the request this many hours after filing
        /// (the server accepts it on its own once the time passes),
        /// as `osc deletereq --accept-in-hours` does. The timestamp
        /// is computed at filing time; 0 means accept immediately.
        #[arg(long)]
        accept_in_hours: Option<u64>,
    },
    /// File a set-bugowner request: set a person or a group as
    /// bugowner of a project or a package.
    FileSetBugowner {
        /// The project the bugowner is set on.
        #[arg(long)]
        target_project: String,
        /// The package the bugowner is set on; omit for a
        /// project-level setting.
        #[arg(long)]
        target_package: Option<String>,
        /// The person set as bugowner.
        #[arg(long)]
        person: Option<String>,
        /// The group set as bugowner.
        #[arg(long)]
        group: Option<String>,
        /// The request description. Values starting with `-` are
        /// taken literally: a description may open with a `- ` bullet.
        #[arg(long, allow_hyphen_values = true)]
        description: String,
    },
    /// File one multi-action request: several actions filed
    /// together under one description, accepted or declined as a
    /// whole. Each `--action-json` is one typed action object:
    /// `{"type":"submit","source_project":…,"source_package":…,
    /// "target_project":…,"target_package":…,"changes_entry":…}`
    /// (optional `cves`, `without_cleanup`, `source_rev`),
    /// `{"type":"delete","target_project":…,"package":…}` (or
    /// `repository`, or `"whole_project":true`),
    /// `{"type":"add_role","target_project":…,"person":
    /// {"name":…,"role":…}}` (optional `target_package`, `group`),
    /// `{"type":"set_bugowner","target_project":…,
    /// "person_name":…}` (optional `target_package`,
    /// `group_name`), or `{"type":"change_devel",
    /// "source_project":…,"source_package":…,"target_project":…,
    /// "target_package":…}`. At least two actions are required;
    /// one action files through its dedicated leaf. Every action
    /// runs the same guards its single-action filing runs.
    /// Maintenance-incident, maintenance-release, and release
    /// actions keep their dedicated leaves, which already file
    /// multi-action requests.
    FileMultiAction {
        /// The request's one description: with a submit action,
        /// one headline of at most 160 characters, then `- ` lines
        /// of at most 100 characters; 1000 characters in all.
        /// Values starting with `-` are taken literally: a
        /// description may open with a `- ` bullet.
        #[arg(long, allow_hyphen_values = true)]
        description: String,
        /// One action as a JSON object; repeatable, at least two.
        /// See the leaf help for the per-type fields.
        #[arg(long = "action-json", required = true)]
        action_json: Vec<String>,
        /// Auto-accept the request this many hours after filing.
        /// Only when every action is a delete, as `file-delete` does.
        #[arg(long)]
        accept_in_hours: Option<u64>,
        /// Allow this new hard dependency to be missing from
        /// Factory on a submit action: repeatable, as `file` does.
        #[arg(long)]
        allow_missing_factory_dep: Vec<String>,
        /// Bypass source-vs-base validator refusals on submit
        /// actions, as `file --force` does.
        #[arg(long)]
        force: bool,
        /// Newest N `.changes` entries to lint on submit actions,
        /// and the number of new entries each submit may carry vs
        /// its target, as `file --entries` does.
        #[arg(long, default_value = "1")]
        entries: std::num::NonZeroUsize,
    },
    /// File a maintenance incident request: ask the maintenance team
    /// to start a maintenance incident from a maintenance update.
    FileMaintenanceIncident {
        #[command(flatten)]
        incident: MaintenanceIncidentArgs,
    },
    /// File a maintenance incident request and supersede an old one
    /// with it: the new request is filed first, and only then is the
    /// old one superseded pointing at it.
    RefileMaintenanceIncident {
        #[command(flatten)]
        incident: MaintenanceIncidentArgs,
        /// The open request this filing supersedes.
        #[arg(long)]
        supersede: String,
    },
    /// File a maintenance release request: ask the maintenance team
    /// to release an accepted maintenance incident into its update
    /// project.
    FileMaintenanceRelease {
        #[command(flatten)]
        release: MaintenanceReleaseArgs,
    },
    /// File a release request: release a normal project (or
    /// packages in it) through its manual release targets, without
    /// rebuilding. The server resolves the release target from the
    /// source project's release targets.
    FileRelease {
        #[command(flatten)]
        release: ReleaseArgs,
    },
}

/// The flags shared by `request file` and `request refile`: the
/// submit-request payload, mirroring `SrPayload::new`.
#[derive(Debug, Clone, Args)]
pub struct FileArgs {
    /// The project the change comes from (the branch).
    #[arg(long)]
    source_project: String,
    /// The package in the source project.
    #[arg(long)]
    source_package: String,
    /// The project the request targets: the devel project, or
    /// openSUSE:Factory when the source is the recorded devel
    /// project and package. Omit it to resolve the recorded devel
    /// project and package of the source in openSUSE:Factory.
    #[arg(long)]
    target_project: Option<String>,
    /// The package in the target project. Omit it to default to
    /// the source package, like osc.
    #[arg(long)]
    target_package: Option<String>,
    /// The request description: one headline of at most 160
    /// characters, then `- ` lines of at most 100 characters
    /// for staging, needs, and rebuilds; 1000 characters in all.
    /// Values starting with `-` are taken literally: a description
    /// may open with a `- ` bullet.
    #[arg(long, allow_hyphen_values = true)]
    description: String,
    /// The one `.changes` entry for this submission. It must name
    /// every CVE passed with `--cve`. Values starting with `-` are
    /// taken literally: a `.changes` entry starts with `- `.
    #[arg(long, allow_hyphen_values = true)]
    changes_entry: String,
    /// A CVE this submission claims to fix. Repeatable; each one
    /// must be named in `--changes-entry`.
    #[arg(long)]
    cve: Vec<String>,
    /// Keep the source branch on accept instead of deleting it.
    /// Cleanup is the default for a home source; a non-home source
    /// is refused without this flag, since cleanup applies to home
    /// projects only.
    #[arg(long)]
    without_cleanup: bool,
    /// Pin the filing to this checked source revision: a revision
    /// number or the expanded source md5 (`srcmd5`) of the tree
    /// that was checked. The filed request submits exactly that
    /// tree, and the filing refuses when the source has moved
    /// past it. A revision number pins a plain source only: a
    /// link/service source refuses it, so pin its expanded
    /// source md5. Omit it to submit whatever is current at filing
    /// time. With `--also-submit-json` every pair pins or none
    /// does: name `source_rev` in each pair object too.
    #[arg(long)]
    source_rev: Option<String>,
    /// Allow this new hard dependency to be missing from Factory
    /// when filing: repeatable, one dep name per flag. A new hard
    /// dep with no same-named Factory package and no published
    /// binary of that name in Factory — a virtual provide, or a
    /// dep that lands with the submission — is otherwise refused
    /// at file time. On `file` with `--also-submit-json` the allowance is
    /// filing-wide: it covers every pair, including a dep that
    /// lands with a co-filed pair.
    #[arg(long)]
    allow_missing_factory_dep: Vec<String>,
    /// One more submit pair filed in the SAME request as the
    /// primary pair, as a JSON object:
    /// `{"source_project":…,"source_package":…,"changes_entry":…}`
    /// (optional `target_project`, `target_package`, `cves`,
    /// `without_cleanup`, `source_rev`). Repeatable. With at least one, `file`
    /// files one multi-action request with a submit action per
    /// pair under the one `--description` — lockstep packages
    /// stage together instead of splitting across requests. An
    /// omitted `target_project` resolves the recorded devel
    /// project and package like the primary pair's (the recorded
    /// package stands on a rename), and an omitted
    /// `target_package` with an explicit `target_project`
    /// defaults to the source package. Every
    /// pair runs the same per-action checks a single submit
    /// runs; a refusal on any pair refuses the whole filing.
    /// `refile` refuses this flag: it supersedes one named
    /// request with one pair.
    #[arg(long = "also-submit-json")]
    also_submit_json: Vec<String>,
    /// Bypass source-vs-base validator refusals: findings are
    /// reported as warnings and the filing proceeds. Other
    /// filing guards still apply.
    #[arg(long)]
    force: bool,
    /// Newest N `.changes` entries to lint, and the number of
    /// new entries the submission may carry vs the target
    /// (default 1: one entry per SR).
    #[arg(long, default_value = "1")]
    entries: std::num::NonZeroUsize,
}

/// The flags shared by `request file-maintenance-incident` and
/// `request refile-maintenance-incident`: the maintenance incident
/// payload, mirroring `MaintenanceIncidentPayload::new`. Unlike a
/// submit request, the branch survives the incident by default;
/// `--with-cleanup` opts into deleting it on accept.
#[derive(Debug, Args)]
pub struct MaintenanceIncidentArgs {
    /// The project the maintenance update comes from.
    #[arg(long)]
    source_project: String,
    /// A package in the source project. Repeatable: one action per
    /// package; at least one is required.
    #[arg(long)]
    source_package: Vec<String>,
    /// The maintenance project the incident goes to.
    #[arg(long)]
    target_project: String,
    /// The release project the update releases into. When omitted,
    /// the server resolves it from the maintenance project.
    #[arg(long)]
    release_project: Option<String>,
    /// The request description. Values starting with `-` are
    /// taken literally: a description may open with a `- ` bullet.
    #[arg(long, allow_hyphen_values = true)]
    description: String,
    /// Delete the source branch when the incident is accepted. By
    /// default the branch survives the incident.
    #[arg(long)]
    with_cleanup: bool,
    /// Pin the filing to the checked source revision of one
    /// source package, as `package=revision`: the revision is a
    /// revision number or the expanded source md5 (`srcmd5`) of
    /// the tree that was checked. Repeatable; every source
    /// package pins or none does. The filed request submits
    /// exactly the checked trees, and the filing refuses when a
    /// source has moved past its pin. A revision number pins a
    /// plain source only: a link/service source refuses it, so
    /// pin its expanded source md5.
    #[arg(long)]
    source_rev: Vec<String>,
}

/// The flags for `request file-maintenance-release`: the maintenance
/// release payload, mirroring `MaintenanceReleasePayload::new`. Unlike
/// an incident, the target package is always named: the server refuses
/// a release without one, so each target defaults to its source
/// package with the incident suffix stripped. There is no refile:
/// the server refuses a release while an open one targets the same
/// target package — or, for a non-patchinfo source, the same package
/// prefix (the target minus a trailing numeric incident suffix, plus
/// `.<anything>`) — so a duplicate filing is
/// declined first (`request decline`) and filed again.
#[derive(Debug, Args)]
pub struct MaintenanceReleaseArgs {
    /// The incident project the release comes from.
    #[arg(long)]
    source_project: String,
    /// A package in the incident project. Repeatable: one action per
    /// package; at least one is required.
    #[arg(long)]
    source_package: Vec<String>,
    /// The release (update) project the release goes to.
    #[arg(long)]
    target_project: String,
    /// The package in the release project, one per `--source-package`,
    /// in order. Omit it to derive each target from its source
    /// package by stripping the incident suffix.
    #[arg(long)]
    target_package: Vec<String>,
    /// The request description. Values starting with `-` are
    /// taken literally: a description may open with a `- ` bullet.
    #[arg(long, allow_hyphen_values = true)]
    description: String,
    /// Pin the filing to the checked source revision of one
    /// source package, as `package=revision`: the revision is a
    /// revision number or the expanded source md5 (`srcmd5`) of
    /// the tree that was checked. Repeatable; every source
    /// package pins or none does. The filed request submits
    /// exactly the checked trees, and the filing refuses when a
    /// source has moved past its pin. A revision number pins a
    /// plain source only: a link/service source refuses it, so
    /// pin its expanded source md5.
    #[arg(long)]
    source_rev: Vec<String>,
}

/// The flags for `request file-release`: the release payload,
/// mirroring [`ReleasePayload::new`]. Unlike a maintenance release,
/// the target is resolved by the server from the source project's
/// release targets, so there is no `--target-project`: the source
/// names the project (and packages) to release, and the server
/// releases each into its configured target.
#[derive(Debug, Args)]
pub struct ReleaseArgs {
    /// The project the release comes from.
    #[arg(long)]
    source_project: String,
    /// A package in the source project. Repeatable: one action per
    /// package; omit it to release the whole project, which the
    /// server expands into one action per package.
    #[arg(long)]
    source_package: Vec<String>,
    /// The request description. Values starting with `-` are
    /// taken literally: a description may open with a `- ` bullet.
    #[arg(long, allow_hyphen_values = true)]
    description: String,
    /// Pin the filing to the checked source revision of one
    /// source package, as `package=revision`: the revision is a
    /// revision number or the expanded source md5 (`srcmd5`) of
    /// the tree that was checked. Repeatable; every source
    /// package pins or none does. The filed request submits
    /// exactly the checked trees, and the filing refuses when a
    /// source has moved past its pin. A revision number pins a
    /// plain source only: a link/service source refuses it, so
    /// pin its expanded source md5.
    #[arg(long)]
    source_rev: Vec<String>,
}

/// Run one `request` subcommand with a reviewer-group filter
/// (empty for no filter; only `search` reads it, OBS only),
/// returning the command output: the JSON payload, a human
/// rendering of the same data, and the exit code the outcome
/// asks for (0 except `forward-check`, whose outcome codes are
/// `forward_check_exit_code`).
pub fn run_request(
    command: RequestCommand,
    debug: &Debug,
    live: bool,
    instance: Option<&str>,
    reviewer_group: Vec<String>,
    allow_history_rewrite: bool,
) -> Result<CommandOutput, GeectlError> {
    // The exit code is the forward-check outcome's; every other
    // leaf exits 0. The forward-check arm assigns it from inside
    // its client closure (see `forward_check_exit_code`).
    let mut exit_code = 0u8;
    let output = match command {
        RequestCommand::Show { id } => with_client(debug, instance, |client| {
            let request = client.show_request(&id)?;
            let staleness = client.request_staleness(&request);
            let mut payload = request_json(&request);
            payload["staleness"] = staleness_json(&staleness);
            let text = format!(
                "{}\n{}",
                render_request_text(&request),
                render_staleness_text(&staleness)
            );
            Ok(CommandOutput::new(payload, text))
        }),
        RequestCommand::Log { id } => with_client(debug, instance, |client| {
            let history = client.request_log(&id)?;
            let payload = json!({
                "id": request_id_json(&id),
                "history": history.iter().map(history_json).collect::<Vec<_>>(),
            });
            Ok(CommandOutput::new(
                payload,
                render_history_text(&id, &history),
            ))
        }),
        RequestCommand::Search {
            request_ids,
            project,
            package,
            source_project,
            source_package,
            target_project,
            target_package,
            target,
            creator,
            who,
            reviewer,
            state,
            types,
            exclude_target_project,
            with_history,
            with_full_history,
            since,
            limit,
        } => {
            // The coordinates are read before `build_search` moves
            // the filter values. The search builds and validates
            // after the client resolves: auth precedes validation,
            // so an invalid filter fails as InvalidInput once
            // credentials resolve and as MissingCredentials
            // without them.
            let ids: Vec<String> = request_ids.iter().map(u64::to_string).collect();
            let since_values: Vec<String> = since.iter().cloned().collect();
            let limit_values: Vec<String> = limit.iter().map(usize::to_string).collect();
            let coordinates = search_coordinates(&[
                ("request-id", &ids),
                ("project", &project),
                ("package", &package),
                ("source-project", &source_project),
                ("source-package", &source_package),
                ("target-project", &target_project),
                ("target-package", &target_package),
                ("target", &target),
                ("creator", &creator),
                ("who", &who),
                ("reviewer", &reviewer),
                ("reviewer-group", &reviewer_group),
                ("state", &state),
                ("type", &types),
                ("exclude-target-project", &exclude_target_project),
                ("since", &since_values),
                ("limit", &limit_values),
            ]);
            with_client(debug, instance, |client| {
                let search = build_search(
                    request_ids,
                    project,
                    package,
                    source_project,
                    source_package,
                    target_project,
                    target_package,
                    target,
                    creator,
                    who,
                    reviewer,
                    reviewer_group,
                    state,
                    types,
                    exclude_target_project,
                    with_history,
                    with_full_history,
                    since,
                    limit,
                )?;
                search.match_expr()?;
                let requests = client.search_requests(&search)?;
                let payload = json!({
                    "requests": requests.iter().map(request_json).collect::<Vec<_>>(),
                    "count": requests.len(),
                });
                Ok(CommandOutput::new(
                    payload,
                    render_search_text(&coordinates, &requests)?,
                ))
            })
        }
        RequestCommand::Incoming { user } => with_client(debug, instance, |client| {
            let login = match user {
                Some(user) => user,
                None => client
                    .credentials()
                    .username()
                    .map(str::to_string)
                    .ok_or_else(|| {
                        GeectlError::new(
                            ErrorKind::MissingCredentials,
                            "request incoming needs a login: pass --user, or authenticate with a username",
                        )
                    })?,
            };
            let queue = client.incoming_requests(&login)?;
            let payload = json!({
                "login": queue.login,
                "groups": queue.groups,
                "maintained_projects": queue.maintained_projects,
                "maintained_packages": queue.maintained_packages.iter()
                    .map(|(project, package)| json!({"project": project, "package": package}))
                    .collect::<Vec<_>>(),
                "total": queue.total(),
                "declined": queue.declined.iter().map(request_json).collect::<Vec<_>>(),
                "incoming": queue.incoming.iter().map(request_json).collect::<Vec<_>>(),
                "reviews": queue.reviews.iter().map(request_json).collect::<Vec<_>>(),
                "counts": {
                    "declined": queue.declined.len(),
                    "incoming": queue.incoming.len(),
                    "reviews": queue.reviews.len(),
                },
            });
            Ok(CommandOutput::new(payload, render_incoming_text(&queue)?))
        }),
        RequestCommand::List {
            project,
            package,
            state,
            since,
            limit,
        } => {
            // `--package` names a package inside a project, so it
            // is refused without `--project` — after the client
            // resolves, like the search arm.
            let since_values: Vec<String> = since.iter().cloned().collect();
            let limit_values: Vec<String> = limit.iter().map(usize::to_string).collect();
            let coordinates = search_coordinates(&[
                ("project", &project),
                ("package", &package),
                ("state", &state),
                ("since", &since_values),
                ("limit", &limit_values),
            ]);
            let result = with_client(debug, instance, |client| {
                // Auth precedes validation: the scope, the search
                // build and the match expression validate after the
                // client resolves.
                validate_list_scope(&project, &package)?;
                let search = build_search(
                    vec![],
                    project,
                    package,
                    vec![],
                    vec![],
                    vec![],
                    vec![],
                    Vec::new(),
                    vec![],
                    vec![],
                    vec![],
                    vec![],
                    list_default_states(state),
                    vec![],
                    vec![],
                    false,
                    false,
                    since,
                    limit,
                )?;
                search.match_expr()?;
                let requests = client.search_requests(&search)?;
                let payload = json!({
                    "requests": requests.iter().map(request_json).collect::<Vec<_>>(),
                    "count": requests.len(),
                });
                Ok(CommandOutput::new(
                    payload,
                    render_list_text(&coordinates, &requests)?,
                ))
            })?;
            // Deprecated: `request search` is the same search with
            // the wider default (new/review/declined). The warning
            // goes to stderr on a successful run only: a failing
            // run's stderr is the JSON error alone, and a warning
            // line ahead of it would break that.
            eprintln!(
                "warning: `request list` is deprecated; use `request search` instead (search defaults to the new/review/declined states; list defaults to new/review)"
            );
            Ok(result)
        }
        RequestCommand::ForwardCheck {
            packages,
            mine,
            batch,
            since,
            user,
            deadline_secs,
        } => {
            // The SIGTERM flag is cleared and armed here, before
            // any lookup, so a run cut off either way reports
            // the packages it never reached as UNKNOWN instead
            // of printing nothing. The deadline clock does NOT
            // start here: it starts after setup, just before
            // the lookups, so the --mine listing and the Gitea
            // discovery cannot consume the budget.
            let deadline = deadline_secs.map(Duration::from_secs);
            arm_forward_check_interrupt(debug);
            let gitea_http = UreqClient::new(Timeout::default())?.with_debug(debug.clone());
            with_client(debug, instance, |client| {
                if let Some(deadline_secs) = deadline_secs {
                    crate::cli::validate_timeout_secs("--deadline-secs", deadline_secs, true)?;
                }
                // Auth precedes validation: exactly one source,
                // the --since shape, the batch/argument pairs and
                // the names all validate after the client resolves,
                // so a bad name fails as InvalidInput once
                // credentials resolve and as MissingCredentials
                // without them. The --mine names come from the
                // server and validate in the second call below.
                if [mine, !packages.is_empty(), batch.is_some()]
                    .iter()
                    .filter(|selected| **selected)
                    .count()
                    != 1
                {
                    return Err(GeectlError::new(
                        ErrorKind::InvalidInput,
                        "give <devel-project> <package>, --batch FILE, or --mine",
                    ));
                }
                if let Some(since) = &since {
                    if !mine {
                        return Err(GeectlError::new(
                            ErrorKind::InvalidInput,
                            "--since YYYY-MM-DD goes with --mine",
                        ));
                    }
                    if !valid_ymd_date(since) {
                        return Err(GeectlError::new(
                            ErrorKind::InvalidInput,
                            format!("--since takes YYYY-MM-DD: {since:?}"),
                        ));
                    }
                }
                let wanted: Vec<(String, String)> = match &batch {
                    Some(path) => read_forward_check_batch(path)?,
                    None if !packages.is_empty() => {
                        parse_forward_check_pairs(&packages, "arguments")?
                    }
                    None => Vec::new(),
                };
                validate_forward_check_todo(&wanted)?;
                let user = resolve_forward_check_user(user.as_deref(), instance, client)?;
                let mut todo: Vec<(String, String)> = if mine {
                    let since = since.clone().unwrap_or_else(|| ymd_days_ago(14));
                    client.forward_check_mine(&user, &since)?
                } else {
                    wanted
                };
                todo.sort();
                todo.dedup();
                // A bad name fails here, before any lookup runs,
                // so one bad name cannot discard the results
                // already collected.
                validate_forward_check_todo(&todo)?;
                // The Gitea client serves the git-backed role read
                // only: it is built when a target project is kept
                // in git, and never otherwise, so a run over
                // OBS-kept projects needs no token.
                let gitea = forward_check_gitea(&gitea_http, debug, instance, client, &todo)?;
                // The deadline clock starts here, after setup:
                // the listing and the discovery above are
                // blocking network reads, and the deadline
                // covers the lookups only.
                let started = Instant::now();
                let run = forward_check_lookups(
                    &todo,
                    deadline,
                    started,
                    forward_check_interrupted_flag(),
                    |project, package| {
                        forward_check_lookup_result(
                            client.forward_check(
                                project,
                                package,
                                &user,
                                gitea
                                    .as_ref()
                                    .map(|gitea| gitea as &dyn MaintainershipReader),
                                forward_check_interrupted_flag(),
                            ),
                            project,
                            package,
                        )
                    },
                )?;
                let complete = run.cut_off.is_none();
                let text = render_forward_check_text(&run);
                let payload = forward_check_payload(&run);
                exit_code = forward_check_exit_code(&run.results, complete);
                Ok(CommandOutput::new(payload, text))
            })
        }
        RequestCommand::OpenSubmissions { project, package } => {
            with_client(debug, instance, |obs| {
                let gitea_http = UreqClient::new(Timeout::default())?.with_debug(debug.clone());
                // The Gitea client serves the pull-request part of
                // the answer only (token).
                // It builds after the OBS client: a client that
                // does not build leaves the read without one —
                // the answer then fails naming the build error
                // when the package names a repo, and answers from
                // OBS alone when it names none.
                let (gitea, gitea_error) = match gitea_client(&gitea_http, debug, instance) {
                    Ok(client) => (Some(client), None),
                    Err(err) => {
                        debug.emit(&format!(
                            "decision: no Gitea client for the open-submissions read: {err}"
                        ));
                        (None, Some(err))
                    }
                };
                let client = PullRequestClient::new(Some(obs), gitea.as_ref())
                    .with_debug(debug.clone())
                    .with_gitea_client_error(gitea_error);
                let submissions = client.open_submissions(&project, &package)?;
                Ok(CommandOutput::new(
                    open_submissions_payload(&project, &package, &submissions),
                    open_submissions_text(&project, &package, &submissions),
                ))
            })
        }
        RequestCommand::Diff { id, xml } => with_client(debug, instance, |client| {
            let diff = client.request_diff(&id, xml)?;
            // A content command: the payload is the diff, and the
            // text rendering is the diff verbatim. Content commands
            // are exempt from the coordinate header (design rule 1):
            // the coordinates live in the JSON payload. The one
            // exception is an empty diff, which renders an explicit
            // line naming the request (design rule 5) instead of
            // empty stdout.
            let payload = json!({ "id": request_id_json(&id), "diff": diff, "xml": xml });
            Ok(CommandOutput::new(payload, render_diff_text(&id, &diff)))
        }),
        RequestCommand::ListComments { id } => with_client(debug, instance, |client| {
            let comments = client.list_comments(&id)?;
            let payload = json!({
                "id": request_id_json(&id),
                "comments": comments.iter().map(comment_json).collect::<Vec<_>>(),
            });
            Ok(CommandOutput::new(
                payload,
                render_comments_text(&id, &comments),
            ))
        }),
        RequestCommand::Accept {
            id,
            comment,
            force,
            no_forward,
            forward_message,
            allow_missing_factory_dep,
        } => accept(
            debug,
            &id,
            &comment,
            force,
            no_forward,
            forward_message.as_deref(),
            &allow_missing_factory_dep,
            allow_history_rewrite,
            live,
            instance,
        ),
        RequestCommand::Decline { id, comment } => act(
            debug,
            &id,
            RequestState::Declined,
            &comment,
            false,
            live,
            instance,
            "declined",
        ),
        RequestCommand::Revoke { id, comment } => act(
            debug,
            &id,
            RequestState::Revoked,
            &comment,
            false,
            live,
            instance,
            "revoked",
        ),
        RequestCommand::ChangeState {
            id,
            state,
            comment,
            force,
        } => {
            let state = parse_state(&state)?;
            let verb = state.as_str();
            act(debug, &id, state, &comment, force, live, instance, verb)
        }
        RequestCommand::TryChangeState {
            id,
            state,
            comment,
            force,
        } => {
            let state = parse_state(&state)?;
            let dry_run = DryRun::new(!live).with_debug(debug.clone());
            with_client(debug, instance, |client| {
                let changed = client.try_change_state(&id, state, &comment, force, &dry_run)?;
                // `changed` is the library's would-change answer: in
                // a dry run it is true only when the request exists
                // and is in another state, so read it together with
                // `dry_run`, never as "the state changed".
                let mut payload = json!({
                    "id": request_id_json(&id),
                    "target_state": state.as_str(),
                    "comment": comment,
                    "changed": changed,
                    "dry_run": dry_run.enabled(),
                });
                add_plan(&mut payload, &dry_run);
                let mut text = match (dry_run.enabled(), changed) {
                    (true, true) => format!(
                        "dry-run: would try to change request {id} to {}",
                        state.as_str()
                    ),
                    (true, false) => format!(
                        "dry-run: request {id} already {}; nothing to change",
                        state.as_str()
                    ),
                    (false, true) => {
                        format!("changed request {id} to {}", state.as_str())
                    }
                    (false, false) => {
                        format!("request {id} not changed to {}", state.as_str())
                    }
                };
                if !comment.is_empty() {
                    text.push_str(&format!(" — {comment}"));
                }
                Ok(CommandOutput::new(payload, text))
            })
        }
        RequestCommand::AddReview {
            id,
            user,
            group,
            project,
            package,
            comment,
        } => {
            let dry_run = DryRun::new(!live).with_debug(debug.clone());
            with_client(debug, instance, |client| {
                // Auth precedes validation: the review target
                // validates after the client resolves.
                let target = ReviewTarget::new(
                    user.as_deref(),
                    group.as_deref(),
                    project.as_deref(),
                    package.as_deref(),
                )?;
                client.add_review(&id, &target, &comment, &dry_run)?;
                let mut payload = json!({
                    "id": request_id_json(&id),
                    "review": {
                        "by_user": target.by_user,
                        "by_group": target.by_group,
                        "by_project": target.by_project,
                        "by_package": target.by_package,
                    },
                    "comment": comment,
                    "dry_run": dry_run.enabled(),
                });
                add_plan(&mut payload, &dry_run);
                let mut text = if dry_run.enabled() {
                    format!(
                        "dry-run: would ask {} to review request {id}",
                        target.describe()
                    )
                } else {
                    format!("asked {} to review request {id}", target.describe())
                };
                if !comment.is_empty() {
                    text.push_str(&format!(" — {comment}"));
                }
                Ok(CommandOutput::new(payload, text))
            })
        }
        RequestCommand::ChangeReviewState {
            id,
            state,
            user,
            group,
            project,
            package,
            comment,
        } => {
            // Clap's value_parser admits only new, accepted, declined,
            // and all three parse, so this cannot fail from the CLI.
            let parsed = ReviewState::parse(&state);
            debug_assert!(
                parsed.is_some(),
                "clap value_parser admits only new, accepted, declined"
            );
            let state = parsed.ok_or_else(|| {
                GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!("invalid review state: {state:?}"),
                )
            })?;
            let dry_run = DryRun::new(!live).with_debug(debug.clone());
            with_client(debug, instance, |client| {
                // Auth precedes validation: the review target
                // validates after the client resolves.
                let target = ReviewTarget::new(
                    user.as_deref(),
                    group.as_deref(),
                    project.as_deref(),
                    package.as_deref(),
                )?;
                client.change_review_state(&id, state, &target, &comment, &dry_run)?;
                let mut payload = json!({
                    "id": request_id_json(&id),
                    "target_state": state.as_str(),
                    "review": {
                        "by_user": target.by_user,
                        "by_group": target.by_group,
                        "by_project": target.by_project,
                        "by_package": target.by_package,
                    },
                    "comment": comment,
                    "dry_run": dry_run.enabled(),
                });
                add_plan(&mut payload, &dry_run);
                let mut text = if dry_run.enabled() {
                    format!(
                        "dry-run: would change the review by {} on request {id} to {}",
                        target.describe(),
                        state.as_str()
                    )
                } else {
                    format!(
                        "changed the review by {} on request {id} to {}",
                        target.describe(),
                        state.as_str()
                    )
                };
                if !comment.is_empty() {
                    text.push_str(&format!(" — {comment}"));
                }
                Ok(CommandOutput::new(payload, text))
            })
        }
        RequestCommand::AddComment {
            id,
            body,
            parent,
            anchor: anchor_args,
        } => {
            let dry_run = DryRun::new(!live).with_debug(debug.clone());
            with_client(debug, instance, |client| {
                // Auth precedes validation: the anchor validates
                // after the client resolves.
                let anchor = anchor_args.anchor()?;
                client.add_comment(&id, &body, parent.as_deref(), anchor.as_ref(), &dry_run)?;
                let mut payload = json!({
                    "id": request_id_json(&id),
                    "body": body,
                    "anchor": comment_anchor_json(anchor.as_ref()),
                    "anchor_verified": comment_anchor_verified_json(anchor.as_ref(), &dry_run),
                    "dry_run": dry_run.enabled(),
                });
                add_plan(&mut payload, &dry_run);
                let anchored = match &anchor {
                    Some(anchor) => format!(" on {}", anchor.describe()),
                    None => String::new(),
                };
                let unverified = comment_anchor_unverified_note(anchor.as_ref(), &dry_run);
                let text = if dry_run.enabled() {
                    format!("dry-run: would comment on request {id}{anchored}: {body}")
                } else {
                    format!("commented on request {id}{anchored}{unverified}: {body}")
                };
                Ok(CommandOutput::new(payload, text))
            })
        }
        RequestCommand::File {
            file,
            explicit_target_form,
        } => file_request(
            debug,
            live,
            instance,
            &file,
            None,
            &explicit_target_form,
            allow_history_rewrite,
        ),
        RequestCommand::Refile { file, supersede } => file_request(
            debug,
            live,
            instance,
            &file,
            Some(&supersede),
            "geectl",
            allow_history_rewrite,
        ),
        RequestCommand::FileSetBugowner {
            target_project,
            target_package,
            person,
            group,
            description,
        } => {
            let target = match &target_package {
                Some(package) => format!("{target_project}/{package}"),
                None => target_project.clone(),
            };
            let mut grantees = Vec::new();
            if let Some(name) = &person {
                grantees.push(format!("person {name}"));
            }
            if let Some(name) = &group {
                grantees.push(format!("group {name}"));
            }
            let grantees = grantees.join(" and ");
            let dry_run = DryRun::new(!live).with_debug(debug.clone());
            with_client(debug, instance, |client| {
                // Auth precedes validation: the payload builds
                // after the client resolves.
                let payload = SetBugownerPayload::new(
                    &target_project,
                    target_package.as_deref(),
                    person.as_deref(),
                    group.as_deref(),
                    &description,
                )?;
                let filing = SrFiling::new(client, &dry_run, ValidatorRegistry::new())
                    .with_debug(debug.clone());
                let id = filing.file_set_bugowner(&payload)?;
                let filed = filed_payload(&id, &dry_run, |id| {
                    json!({
                        "id": id.map(request_id_json).unwrap_or(Value::Null),
                        "target_project": target_project,
                        "target_package": target_package,
                        "person_name": person,
                        "group_name": group,
                        "description": description,
                    })
                });
                let text = file_set_bugowner_text(id.as_deref(), &target, &grantees);
                Ok(CommandOutput::new(filed, text))
            })
        }
        RequestCommand::FileMultiAction {
            description,
            action_json,
            accept_in_hours,
            allow_missing_factory_dep,
            force,
            entries,
        } => file_multi_action(
            debug,
            live,
            instance,
            &description,
            &action_json,
            accept_in_hours,
            &allow_missing_factory_dep,
            force,
            entries.get(),
            allow_history_rewrite,
        ),
        RequestCommand::FileMaintenanceIncident { incident } => {
            file_maintenance_incident(debug, live, instance, &incident, None)
        }
        RequestCommand::RefileMaintenanceIncident {
            incident,
            supersede,
        } => file_maintenance_incident(debug, live, instance, &incident, Some(&supersede)),
        RequestCommand::FileMaintenanceRelease { release } => {
            file_maintenance_release(debug, live, instance, &release)
        }
        RequestCommand::FileRelease { release } => file_release(debug, live, instance, &release),
        RequestCommand::Supersede { old_id, new_id } => {
            let dry_run = DryRun::new(!live).with_debug(debug.clone());
            with_client(debug, instance, |client| {
                client.supersede_request(&old_id, &new_id, &dry_run)?;
                let mut payload = json!({
                    "old_id": request_id_json(&old_id),
                    "new_id": request_id_json(&new_id),
                    "dry_run": dry_run.enabled(),
                });
                add_plan(&mut payload, &dry_run);
                let text = if dry_run.enabled() {
                    format!("dry-run: would supersede request {old_id} with {new_id}")
                } else {
                    format!("superseded request {old_id} with {new_id}")
                };
                Ok(CommandOutput::new(payload, text))
            })
        }
        RequestCommand::Prioritize {
            id,
            priority,
            comment,
        } => {
            // Clap's value_parser admits only the four priorities,
            // and all four parse, so this cannot fail from the CLI.
            let priority = RequestPriority::parse(&priority).ok_or_else(|| {
                GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!("invalid request priority: {priority:?}"),
                )
            })?;
            let dry_run = DryRun::new(!live).with_debug(debug.clone());
            with_client(debug, instance, |client| {
                client.set_request_priority(&id, priority, &comment, &dry_run)?;
                let mut payload = json!({
                    "id": request_id_json(&id),
                    "priority": priority.as_str(),
                    "comment": comment,
                    "dry_run": dry_run.enabled(),
                });
                add_plan(&mut payload, &dry_run);
                let mut text = if dry_run.enabled() {
                    format!(
                        "dry-run: would set the priority of request {id} to {}",
                        priority.as_str()
                    )
                } else {
                    format!("set the priority of request {id} to {}", priority.as_str())
                };
                if !comment.is_empty() {
                    text.push_str(&format!(" — {comment}"));
                }
                Ok(CommandOutput::new(payload, text))
            })
        }
        RequestCommand::Wipe {
            id,
            confirm_wipe,
            comment,
        } => {
            let dry_run = DryRun::new(!live).with_debug(debug.clone());
            with_client(debug, instance, |client| {
                client.wipe_request(&id, &comment, confirm_wipe, &dry_run)?;
                let mut payload = json!({
                    "id": request_id_json(&id),
                    "state": "deleted",
                    "comment": comment,
                    "dry_run": dry_run.enabled(),
                });
                add_plan(&mut payload, &dry_run);
                let mut text = if dry_run.enabled() {
                    format!("dry-run: would wipe request {id} (state deleted)")
                } else {
                    format!("wiped request {id} (state deleted)")
                };
                if !comment.is_empty() {
                    text.push_str(&format!(" — {comment}"));
                }
                Ok(CommandOutput::new(payload, text))
            })
        }
        RequestCommand::SetIncident {
            id,
            incident,
            comment,
        } => {
            let dry_run = DryRun::new(!live).with_debug(debug.clone());
            with_client(debug, instance, |client| {
                client.set_request_incident(&id, incident, &comment, &dry_run)?;
                let mut payload = json!({
                    "id": request_id_json(&id),
                    "incident": incident,
                    "comment": comment,
                    "dry_run": dry_run.enabled(),
                });
                add_plan(&mut payload, &dry_run);
                let mut text = if dry_run.enabled() {
                    format!("dry-run: would set the incident of request {id} to {incident}")
                } else {
                    format!("set the incident of request {id} to {incident}")
                };
                if !comment.is_empty() {
                    text.push_str(&format!(" — {comment}"));
                }
                Ok(CommandOutput::new(payload, text))
            })
        }
        RequestCommand::Clone { id, comment } => {
            let dry_run = DryRun::new(!live).with_debug(debug.clone());
            with_client(debug, instance, |client| {
                let target = client.clone_request(&id, &comment, &dry_run)?;
                let mut payload = json!({
                    "id": request_id_json(&id),
                    "target_project": target,
                    "comment": comment,
                    "dry_run": dry_run.enabled(),
                });
                add_plan(&mut payload, &dry_run);
                let text = match (&target, dry_run.enabled()) {
                    (Some(project), _) => {
                        format!("cloned request {id} into project {project}")
                    }
                    (None, _) => {
                        format!("dry-run: would clone request {id} into a branch project")
                    }
                };
                Ok(CommandOutput::new(payload, text))
            })
        }
        RequestCommand::Checkout { id } => {
            crate::cli_working_copy::checkout_request(&id, debug, live, instance)
        }
        RequestCommand::ApproveNew {
            project,
            package,
            comment,
        } => {
            let dry_run = DryRun::new(!live).with_debug(debug.clone());
            with_client(debug, instance, |client| {
                let outcomes = client.approve_new_requests(
                    &project,
                    package.as_deref(),
                    &comment,
                    &dry_run,
                )?;
                let accepted = outcomes.iter().filter(|outcome| outcome.accepted).count();
                let uncertain = outcomes
                    .iter()
                    .filter(|outcome| outcome.may_have_applied)
                    .count();
                let failed = outcomes
                    .iter()
                    .filter(|outcome| outcome.error.is_some() && !outcome.may_have_applied)
                    .count();
                let mut payload = json!({
                    "project": project,
                    "package": package,
                    "comment": comment,
                    "requests": outcomes.iter().map(|outcome| json!({
                        "id": outcome.id,
                        "accepted": outcome.accepted,
                        "may_have_applied": outcome.may_have_applied,
                        "error": outcome.error,
                    })).collect::<Vec<_>>(),
                    "dry_run": dry_run.enabled(),
                });
                add_plan(&mut payload, &dry_run);
                let scope = match &package {
                    Some(package) => format!("{project}/{package}"),
                    None => project.clone(),
                };
                let mut text = if dry_run.enabled() {
                    format!(
                        "dry-run: would accept {} new request(s) targeting {scope}",
                        outcomes.len()
                    )
                } else {
                    format!(
                        "accepted {accepted} of {} new request(s) targeting {scope}",
                        outcomes.len()
                    )
                };
                if failed > 0 {
                    text.push_str(&format!(" ({failed} refused)"));
                }
                if uncertain > 0 {
                    text.push_str(&format!(" ({uncertain} uncertain)"));
                }
                for outcome in &outcomes {
                    match &outcome.error {
                        Some(error) if outcome.may_have_applied => text.push_str(&format!(
                            "\n{}: uncertain: may have been accepted; check it before retrying: {error}",
                            outcome.id
                        )),
                        Some(error) => {
                            text.push_str(&format!("\n{}: refused: {error}", outcome.id))
                        }
                        None if dry_run.enabled() => {
                            text.push_str(&format!("\n{}: would accept", outcome.id))
                        }
                        None => text.push_str(&format!("\n{}: accepted", outcome.id)),
                    }
                }
                Ok(CommandOutput::new(payload, text))
            })
        }
        RequestCommand::FileChangeDevel {
            source_project,
            source_package,
            target_project,
            target_package,
            description,
        } => {
            let dry_run = DryRun::new(!live).with_debug(debug.clone());
            with_client(debug, instance, |client| {
                // Auth precedes validation: the payload builds
                // after the client resolves.
                let payload = ChangeDevelPayload::new(
                    &source_project,
                    &source_package,
                    &target_project,
                    &target_package,
                    &description,
                )?;
                let filing = SrFiling::new(client, &dry_run, ValidatorRegistry::new())
                    .with_debug(debug.clone());
                let id = filing.file_change_devel(&payload)?;
                let filed = filed_payload(&id, &dry_run, |id| {
                    json!({
                        "id": id.map(request_id_json).unwrap_or(Value::Null),
                        "source_project": source_project,
                        "source_package": source_package,
                        "target_project": target_project,
                        "target_package": target_package,
                        "description": description,
                    })
                });
                let text = file_change_devel_text(
                    id.as_deref(),
                    &source_project,
                    &source_package,
                    &target_project,
                    &target_package,
                );
                Ok(CommandOutput::new(filed, text))
            })
        }
        RequestCommand::FileAddRole {
            target_project,
            target_package,
            person,
            person_role,
            group,
            group_role,
            description,
        } => {
            let target = match &target_package {
                Some(package) => format!("{target_project}/{package}"),
                None => target_project.clone(),
            };
            let mut grantees = Vec::new();
            if let (Some(name), Some(role)) = (&person, &person_role) {
                grantees.push(format!("person {name} as {role}"));
            }
            if let (Some(name), Some(role)) = (&group, &group_role) {
                grantees.push(format!("group {name} as {role}"));
            }
            let grantees = grantees.join(" and ");
            let dry_run = DryRun::new(!live).with_debug(debug.clone());
            with_client(debug, instance, |client| {
                // Auth precedes validation: the payload builds
                // after the client resolves.
                let payload = AddRolePayload::new(
                    &target_project,
                    target_package.as_deref(),
                    person.as_deref().zip(person_role.as_deref()),
                    group.as_deref().zip(group_role.as_deref()),
                    &description,
                )?;
                let filing = SrFiling::new(client, &dry_run, ValidatorRegistry::new())
                    .with_debug(debug.clone());
                let id = filing.file_add_role(&payload)?;
                let filed = filed_payload(&id, &dry_run, |id| {
                    json!({
                        "id": id.map(request_id_json).unwrap_or(Value::Null),
                        "target_project": target_project,
                        "target_package": target_package,
                        "person": person
                            .as_ref()
                            .zip(person_role.as_ref())
                            .map(|(name, role)| json!({"name": name, "role": role}))
                            .unwrap_or(Value::Null),
                        "group": group
                            .as_ref()
                            .zip(group_role.as_ref())
                            .map(|(name, role)| json!({"name": name, "role": role}))
                            .unwrap_or(Value::Null),
                        "description": description,
                    })
                });
                let text = file_add_role_text(id.as_deref(), &target, &grantees);
                Ok(CommandOutput::new(filed, text))
            })
        }
        RequestCommand::FileDelete {
            target_project,
            package,
            repository,
            whole_project,
            description,
            accept_in_hours,
        } => {
            let dry_run = DryRun::new(!live).with_debug(debug.clone());
            with_client(debug, instance, |client| {
                // Auth precedes validation: the delete target and
                // payload validate after the client resolves.
                let target = match (package, repository) {
                    (Some(package), None) => DeleteTarget::Package(package),
                    (None, Some(repository)) => DeleteTarget::Repository(repository),
                    (None, None) if whole_project => DeleteTarget::WholeProject,
                    (None, None) => {
                        return Err(GeectlError::new(
                            ErrorKind::InvalidInput,
                            "deleting a whole project needs --whole-project: pass it to confirm, or --package / --repository to delete part of the project",
                        ));
                    }
                    // clap's `conflicts_with` refuses both flags together,
                    // so this arm is unreachable; it stays so a future
                    // flag change fails loudly instead of silently
                    // deleting the whole project.
                    (Some(_), Some(_)) => {
                        return Err(GeectlError::new(
                            ErrorKind::InvalidInput,
                            "pass exactly one of --package and --repository, or --whole-project to delete the whole project",
                        ));
                    }
                };
                let target_text = match &target {
                    DeleteTarget::Package(package) => format!("{target_project}/{package}"),
                    DeleteTarget::Repository(repository) => {
                        format!("{target_project} (repository {repository})")
                    }
                    DeleteTarget::WholeProject => target_project.clone(),
                };
                let mut payload = DeletePayload::new(&target_project, target, &description)?;
                if let Some(hours) = accept_in_hours {
                    payload = payload.with_accept_at_in_hours(hours)?;
                }
                let filing = SrFiling::new(client, &dry_run, ValidatorRegistry::new())
                    .with_debug(debug.clone());
                let id = filing.file_delete_request(&payload)?;
                let filed = filed_payload(&id, &dry_run, |id| {
                    json!({
                        "id": id.map(request_id_json).unwrap_or(Value::Null),
                        "target": target_text,
                        "description": description,
                        "accept_in_hours": accept_in_hours,
                    })
                });
                let text = file_delete_text(id.as_deref(), &target_text, accept_in_hours);
                Ok(CommandOutput::new(filed, text))
            })
        }
    }?;
    Ok(output.with_exit_code(exit_code))
}

/// The filing text for `file-change-devel`: the filed (or
/// would-file) request id and the source and target coordinates.
/// The description is long free text and stays JSON-only.
fn file_change_devel_text(
    id: Option<&str>,
    source_project: &str,
    source_package: &str,
    target_project: &str,
    target_package: &str,
) -> String {
    match id {
        Some(id) => format!(
            "filed change-devel request {id} for {source_project}/{source_package} to {target_project}/{target_package}"
        ),
        None => format!(
            "dry-run: would file change-devel request for {source_project}/{source_package} to {target_project}/{target_package}"
        ),
    }
}

/// The filing text for `file-add-role`: the filed (or would-file)
/// request id, the grantees, and the target. The description is long
/// free text and stays JSON-only.
fn file_add_role_text(id: Option<&str>, target: &str, grantees: &str) -> String {
    match id {
        Some(id) => format!("filed add-role request {id} for {grantees} on {target}"),
        None => format!("dry-run: would file add-role request for {grantees} on {target}"),
    }
}

/// The filing text for `file-delete`: the filed (or would-file)
/// request id, the deletion target, and the auto-accept delay when
/// one was given. The description is long free text and stays
/// JSON-only.
fn file_delete_text(id: Option<&str>, target: &str, accept_in_hours: Option<u64>) -> String {
    let accept_text = match accept_in_hours {
        Some(hours) => format!(" (auto-accept in {hours}h)"),
        None => String::new(),
    };
    match id {
        Some(id) => format!("filed delete request {id} for {target}{accept_text}"),
        None => format!("dry-run: would file delete request for {target}{accept_text}"),
    }
}

/// The filing text for `file-set-bugowner`: the filed (or
/// would-file) request id, the grantees, and the target. The
/// description is long free text and stays JSON-only.
fn file_set_bugowner_text(id: Option<&str>, target: &str, grantees: &str) -> String {
    match id {
        Some(id) => format!("filed set-bugowner request {id} for {grantees} on {target}"),
        None => {
            format!("dry-run: would file set-bugowner request for {grantees} on {target}")
        }
    }
}

/// Parse a state name. The domain is restricted by clap's
/// `value_parser` at each call site — five changeable states for
/// `change-state` / `try-change-state`, all seven for `search` —
/// so a failure here is a caller bug, not user input.
fn parse_state(value: &str) -> Result<RequestState, GeectlError> {
    RequestState::parse(value).ok_or_else(|| {
        GeectlError::new(
            ErrorKind::InvalidInput,
            format!("invalid request state: {value:?}"),
        )
    })
}

/// The states `request list` searches when none were named: the
/// states still awaiting action, new and review.
fn list_default_states(state: Vec<String>) -> Vec<String> {
    if state.is_empty() {
        vec!["new".to_string(), "review".to_string()]
    } else {
        state
    }
}

/// `--package` names a package inside a project, so `request list`
/// refuses it without `--project`.
fn validate_list_scope(project: &[String], package: &[String]) -> Result<(), GeectlError> {
    if !package.is_empty() && project.is_empty() {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            "request list --package requires --project",
        ));
    }
    Ok(())
}

/// Build the `RequestSearch` from the `search` flags. The flags
/// mirror the builder methods one to one; an unknown `--state`
/// value is refused here rather than silently matching nothing.
/// When no `--state` is given, the builder's own default applies
/// (new/review/declined): passing
/// an empty state list would instead mean "no state filter at
/// all", so the states are only set when the caller named some.
#[allow(clippy::too_many_arguments)]
fn build_search(
    request_ids: Vec<u64>,
    project: Vec<String>,
    package: Vec<String>,
    source_project: Vec<String>,
    source_package: Vec<String>,
    target_project: Vec<String>,
    target_package: Vec<String>,
    target: Vec<String>,
    creator: Vec<String>,
    who: Vec<String>,
    reviewer: Vec<String>,
    reviewer_group: Vec<String>,
    state: Vec<String>,
    types: Vec<String>,
    exclude_target_project: Vec<String>,
    with_history: bool,
    with_full_history: bool,
    since: Option<String>,
    limit: Option<usize>,
) -> Result<RequestSearch, GeectlError> {
    if let Some(limit) = limit
        && limit == 0
    {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            "a request search limit must be at least 1",
        ));
    }
    let mut states = Vec::new();
    for value in &state {
        states.push(parse_state(value)?);
    }
    let mut target_pairs = Vec::new();
    for value in &target {
        target_pairs.push(parse_search_target(value, "project/package")?);
    }
    let mut search = RequestSearch::new()
        .request_ids(request_ids)
        .projects(project)
        .packages(package)
        .source_projects(source_project)
        .source_packages(source_package)
        .target_projects(target_project)
        .target_packages(target_package)
        .target_pairs(target_pairs)
        .creators(creator)
        .who(who)
        .reviewers(reviewer)
        .reviewer_groups(reviewer_group)
        .types(types)
        .exclude_target_projects(exclude_target_project)
        .with_history(with_history)
        .with_full_history(with_full_history);
    if !states.is_empty() {
        search = search.states(states);
    }
    if let Some(since) = since {
        search = search.since(since);
    }
    if let Some(limit) = limit {
        search = search.limit(limit);
    }
    Ok(search)
}

/// File a submit request, or refile one when `supersede` names the
/// old request: build the payload from the flags, then file it.
/// Cleanup is the default on the payload for a home source; a
/// non-home source is refused without `--without-cleanup`, which
/// selects update instead.
fn file_request(
    debug: &Debug,
    live: bool,
    instance: Option<&str>,
    file: &FileArgs,
    supersede: Option<&str>,
    explicit_target_form: &str,
    allow_history_rewrite: bool,
) -> Result<CommandOutput, GeectlError> {
    let dry_run = DryRun::new(!live).with_debug(debug.clone());
    with_client(
        debug,
        // The filing path verifies the devel record for every
        // target — Factory or devel — against the Factory package
        // meta, so a dry-run plan needs credentials like a live
        // filing does. The client resolves before any local
        // validation: auth precedes validation, in both modes.
        instance,
        |client| {
            let mut cves = Vec::new();
            for value in &file.cve {
                cves.push(CveId::parse(value)?);
            }
            // Validate the local fields after the client resolves:
            // an invalid payload fails as InvalidInput once
            // credentials resolve. The target is not resolved yet,
            // so the explicit target names stand in — the resolved
            // target is validated again at construction below and
            // on the filing path. The refile id is a local field
            // too: a malformed --supersede fails here as well.
            // The cleanup-scope refusal is not a local field: it
            // stays on the filing path, so a Factory filing
            // verifies the recorded devel first and a dry run
            // with no credentials for the flagged alias fails
            // closed naming the alias variables.
            let local = SrPayload::new(
                &file.source_project,
                &file.source_package,
                file.target_project
                    .as_deref()
                    .unwrap_or(&file.source_project),
                file.target_package
                    .as_deref()
                    .unwrap_or(&file.source_package),
                &file.description,
                &file.changes_entry,
                &cves,
            )?;
            if let Some(source_rev) = &file.source_rev {
                let _ = local.with_source_rev(source_rev)?;
            }
            if let Some(old_id) = supersede {
                validate_request_id(old_id)?;
            }
            // The extra pairs parse and validate locally too,
            // before any target resolves over the network: a
            // malformed pair refuses the whole filing up front.
            // A refile supersedes one named request with one
            // pair, so it refuses the extra pairs outright
            // instead of silently dropping the supersede.
            if supersede.is_some() && !file.also_submit_json.is_empty() {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    "refile files one submit pair: --also-submit-json files several pairs as one request with `request file`, which supersedes the open requests for every pair's hop",
                ));
            }
            let mut also_submits = Vec::new();
            for (index, text) in file.also_submit_json.iter().enumerate() {
                also_submits.push(parse_also_submit(index + 1, text, &file.description)?);
            }
            // The freshness check's expected head resolves lazily,
            // live-only, after the source is found git-backed (meta
            // `<scmsync>` or `_scmsync.obsinfo` fallback): a dry-run
            // plan reads nothing, so no resolver is wired there;
            // live, the filing path resolves the head through the
            // resolver, so a malformed `gitea_url` / instance
            // config never fails an OBS-native filing that never
            // reaches Gitea.
            let gitea_http = UreqClient::new(Timeout::default())?.with_debug(debug.clone());
            // The filing's warnings read the target package's pull
            // requests too, so it runs with a Gitea client when one
            // builds (token). A client that
            // does not build leaves the Gitea part off rather than
            // failing an OBS-native filing — the build error rides
            // the filing, so the skipped part names the cause in
            // the JSON and the text, and in dry-run on the plan.
            let (gitea, gitea_error) = match gitea_client(&gitea_http, debug, instance) {
                Ok(client) => (Some(client), None),
                Err(err) => {
                    debug.emit(&format!(
                        "decision: no Gitea client for the open-submission warnings: {err}"
                    ));
                    (None, Some(err))
                }
            };
            let resolve_scm_head =
                GiteaClient::scm_head_resolver(&gitea_http, instance, debug.clone());
            // The target resolves here, on the client: an omitted
            // target project reads the recorded devel, and an omitted
            // target package defaults to the source package. The
            // resolved copy renders into the payload, the JSON, and
            // the text alike.
            let (target_project, target_package) = resolve_submit_target(
                client,
                &file.source_project,
                &file.source_package,
                file.target_project.as_deref(),
                file.target_package.as_deref(),
                explicit_target_form,
            )?;
            let mut resolved = file.clone();
            resolved.target_project = Some(target_project);
            resolved.target_package = Some(target_package);
            let file = &resolved;
            let mut payload = SrPayload::new(
                &file.source_project,
                &file.source_package,
                file.target_project
                    .as_deref()
                    .expect("target resolved above"),
                file.target_package
                    .as_deref()
                    .expect("target resolved above"),
                &file.description,
                &file.changes_entry,
                &cves,
            )?;
            if file.without_cleanup {
                payload = payload.without_cleanup();
            }
            if let Some(source_rev) = &file.source_rev {
                payload = payload.with_source_rev(source_rev)?;
            }
            // The source-vs-base validator registry: the built-ins
            // run on every filing, live and dry-run alike.
            let validators =
                filing_validators(file.force, file.entries.get(), allow_history_rewrite);
            let filing = SrFiling::new(client, &dry_run, validators)
                .with_debug(debug.clone())
                .with_scm_head_resolver(if live { Some(&resolve_scm_head) } else { None })
                .with_gitea_client(gitea.as_ref().map(|gitea| gitea as &dyn OpenPrReader))
                .with_gitea_client_error(gitea_error)
                .with_allowed_missing_factory_deps(&file.allow_missing_factory_dep);
            if !also_submits.is_empty() {
                // Several pairs, one request: the primary pair
                // plus every `--also-submit-json` pair file as
                // submit actions of one multi-action request
                // under the one description, so staging keeps
                // lockstep packages together. Each extra pair's
                // target resolves like the primary's, and the
                // filing runs the same per-action guards a
                // single submit runs; a refusal on any pair
                // refuses the whole filing.
                let mut actions = vec![CreateRequestAction::submit(payload)];
                for also in &also_submits {
                    let (target_project, target_package) = resolve_submit_target(
                        client,
                        &also.source_project,
                        &also.source_package,
                        also.target_project.as_deref(),
                        also.target_package.as_deref(),
                        "also-submit",
                    )?;
                    let mut also_payload = SrPayload::new(
                        &also.source_project,
                        &also.source_package,
                        &target_project,
                        &target_package,
                        &file.description,
                        &also.changes_entry,
                        &also.cves,
                    )?;
                    if also.without_cleanup {
                        also_payload = also_payload.without_cleanup();
                    }
                    if let Some(source_rev) = &also.source_rev {
                        also_payload = also_payload.with_source_rev(source_rev)?;
                    }
                    actions.push(CreateRequestAction::submit(also_payload));
                }
                let multi = CreateRequestPayload::new(&file.description, actions)?;
                let outcome = filing.file_create_request(&multi)?;
                return Ok(create_request_output(
                    &dry_run, &multi, &outcome, None, live,
                ));
            }
            let filed_request = match supersede {
                Some(old_id) => filing.refile(&payload, old_id)?,
                None => filing.file(&payload)?,
            };
            // The filed JSON and the text both carry the parsed CVE ids:
            // the raw `--cve` strings stay only in the CLI args. Both
            // also carry the superseded ids: a filing that supersedes
            // other requests says so, instead of reporting only the new
            // id.
            let id = filed_request.as_ref().map(|filed| filed.id.clone());
            // The warnings, from the filing in either mode: live
            // the filing result carries them too, dry-run only
            // this record has them.
            let warnings = filing.open_submission_warnings();
            // Why the warnings are partial, one line per warnings
            // read skipped or failed: live the JSON and the text
            // name it, dry-run the plan already does.
            let warnings_skipped = filing.open_submission_warnings_skipped();
            // The source-vs-base validator findings, from the filing
            // in either mode: live they ride the filing, dry-run
            // only this record has them.
            let findings = filing.validator_findings();
            // The rules the registry could not run, from the filing
            // in either mode — a clean pass never hides them.
            let skipped = filing.validator_skipped();
            // The source link status, from the filing in either
            // mode: live it rides the filed line, dry-run the plan
            // already carries it.
            let link_status = filing.source_link_status();
            // The no-recorded-devel outcome, from the filing in either
            // mode: live it rides `FiledRequest`, dry-run the filing
            // object records it, since the dry-run path returns none.
            let no_recorded_devel = filing.no_recorded_devel();
            let remediation = no_recorded_devel
                .as_ref()
                .map(|data| no_devel_remediation_line(data, live));
            // The JSON field carries the value without the `remediation: `
            // prefix; the text line keeps it.
            let json_remediation = if live {
                no_recorded_devel
                    .as_ref()
                    .map(|data| no_devel_remediation_value(data, live))
            } else {
                None
            };
            let mut filed = filed_payload(&id, &dry_run, |id| {
                file_request_json(
                    id,
                    filed_request.as_ref(),
                    file,
                    &cves,
                    json_remediation.as_deref(),
                    &warnings,
                    &warnings_skipped,
                    &findings,
                    &skipped,
                    link_status.as_ref(),
                )
            });
            let text = append_no_devel_remediation(
                file_request_text(
                    id.as_deref(),
                    supersede,
                    filed_request
                        .as_ref()
                        .map(|filed| filed.superseded.as_slice()),
                    file,
                    &cves,
                    filed_request.as_ref().map(|filed| filed.freshness),
                    &warnings,
                    &warnings_skipped,
                    &findings,
                    &skipped,
                    link_status.as_ref(),
                ),
                remediation.as_deref(),
            );
            // In dry-run the dedicated field stays null — nothing was
            // filed — and the remedy rides the plan instead.
            if !live
                && let Some(line) = &remediation
                && let Value::Object(map) = &mut filed
                && let Some(Value::Array(plan)) = map.get_mut("plan")
            {
                plan.push(Value::String(format!("[dry-run] {line}")));
            }
            Ok(CommandOutput::new(filed, text))
        },
    )
}

/// The explicit-target form the no-recorded-devel refusal names,
/// per caller surface: the geectl flag, the osc shim's
/// positional form for a bare `sr`, or the `--also-submit-json`
/// object fields. When the target package must be named too —
/// a devel source whose Factory package can carry another
/// name — every form names the package as required, never as
/// a default the devel name fills.
fn explicit_target_hint(form: &str, package_required: bool) -> &'static str {
    match (form, package_required) {
        ("osc-sr", true) => "pass the target explicitly (`sr DESTPRJ DESTPKG`)",
        ("osc-sr", false) => "pass the target explicitly (`sr DESTPRJ [DESTPKG]`)",
        ("also-submit", true) => {
            "name target_project and target_package in its --also-submit-json object"
        }
        ("also-submit", false) => "name target_project in its --also-submit-json object",
        (_, true) => "pass --target-project and --target-package explicitly",
        (_, false) => "pass --target-project explicitly",
    }
}

/// Resolve one submit pair's target for `file`: explicit values win; an
/// omitted target package defaults to the recorded package, else
/// the source package, like osc; an omitted target project
/// resolves from the recorded devel
/// project and package of the source in openSUSE:Factory (the
/// `remote devel-project` read the forward flow uses) — the devel
/// project itself, or Factory when the source IS the recorded
/// devel. The record is read for the target package — the explicit
/// one when given, else the source package — so a rename keeps its
/// Factory name. A renamed devel package resolves through
/// the reverse lookup in
/// [`ObsClient::default_submit_target`]. No recorded devel
/// refuses: the target cannot be guessed, and a devel source
/// with no explicit target package is never steered to a new
/// Factory package under the devel name — the refusal names
/// the explicit target package and recording the devel for
/// the intended Factory package instead.
fn resolve_submit_target(
    client: &ObsClient,
    source_project: &str,
    source_package: &str,
    target_project: Option<&str>,
    target_package: Option<&str>,
    explicit_target_form: &str,
) -> Result<(String, String), GeectlError> {
    if let Some(target_project) = target_project {
        let target_package = target_package
            .map(str::to_string)
            .unwrap_or_else(|| source_package.to_string());
        return Ok((target_project.to_string(), target_package));
    }
    // The Factory package the devel record is read for: the explicit
    // target package names it, else the source package — the target
    // package defaults to the source package, like osc, but a rename
    // keeps its Factory name, so the record must be read for the name
    // the target carries. The refusal names that lookup key, not the
    // source name: on a rename the two differ, and the change-devel
    // command must target the Factory package actually looked up.
    let factory_package = target_package.unwrap_or(source_package);
    // The explicit target package threads through as an
    // `Option`: naming it — even equal to the source name —
    // makes it the Factory lookup key and skips the reverse
    // lookup, and the several-dependents refusal names the
    // caller form's explicit target with the package
    // required, like the no-record refusal below.
    let Some((project, package)) = client.default_submit_target(
        source_project,
        source_package,
        target_package,
        explicit_target_hint(explicit_target_form, true),
    )?
    else {
        // A devel source with no explicit target package: the
        // Factory package can carry another name, and no
        // record resolved it. Naming only the target project
        // would default the package to the devel name and
        // file a new Factory package under it, so the refusal
        // requires the package explicitly and records the
        // devel for the intended Factory package, never for a
        // guessed `openSUSE:Factory/<devel-name>`.
        if target_package.is_none() && is_plausible_devel_target(source_project) {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!(
                    "no recorded devel project for {source_project}/{source_package} in openSUSE:Factory; {}",
                    explicit_target_hint(explicit_target_form, true)
                ),
            )
            .with_remediation(format!(
                "name the intended openSUSE:Factory package explicitly, or record {source_project}/{source_package} as its devel project first"
            )));
        }
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!(
                "no recorded devel project for openSUSE:Factory/{factory_package} for {}/{}; {}",
                source_project,
                source_package,
                explicit_target_hint(explicit_target_form, false)
            ),
        )
        .with_remediation(change_devel_remediation(
            &NoRecordedDevel::new(
                source_project,
                source_package,
                FACTORY_PROJECT,
                factory_package,
            ),
            "record the devel project:",
        )));
    };
    // An explicit --target-package overrides the recorded devel
    // package; otherwise the recorded pair stands.
    let package = target_package.map(str::to_string).unwrap_or(package);
    Ok((project, package))
}

/// The filed JSON for `file` / `refile`: the filed (or would-file)
/// request id, the ids it superseded, the source and target
/// coordinates, the parsed CVE ids, and the cleanup choice. The CVEs
/// are the parsed ids, never the raw `--cve` strings. The superseded
/// ids are null in dry-run — the open requests are unknown there —
/// and an array in live mode, empty when nothing was open. The
/// change-devel remediation is the rendered command in live mode
/// and null in dry-run, where the remedy rides the plan instead.
#[allow(clippy::too_many_arguments)]
fn file_request_json(
    id: Option<&str>,
    filed: Option<&FiledRequest>,
    file: &FileArgs,
    cves: &[CveId],
    remediation: Option<&str>,
    warnings: &[OpenSubmission],
    warnings_skipped: &[String],
    findings: &[Finding],
    skipped: &[String],
    link_status: Option<&SourceLinkStatus>,
) -> Value {
    let cve_strings: Vec<&str> = cves.iter().map(CveId::as_str).collect();
    let superseded = filed.map_or(Value::Null, |filed| {
        Value::Array(
            filed
                .superseded
                .iter()
                .map(|id| request_id_json(id))
                .collect(),
        )
    });
    json!({
        "id": id.map(request_id_json).unwrap_or(Value::Null),
        "superseded": superseded,
        "freshness": filed.map_or(Value::Null, |filed| {
            Value::String(filed.freshness.as_str().to_string())
        }),
        "source_project": file.source_project,
        "source_package": file.source_package,
        "target_project": file.target_project,
        "target_package": file.target_package,
        "description": file.description,
        "changes_entry": file.changes_entry,
        "cve": cve_strings,
        "without_cleanup": file.without_cleanup,
        "source_rev": normalized_source_rev(file.source_rev.as_deref()),
        "no_recorded_devel_remediation": remediation,
        "warnings": Value::Array(
            warnings
                .iter()
                .map(open_submission_json)
                .collect(),
        ),
        "warnings_skipped": warnings_skipped,
        "validator_findings": Value::Array(
            findings.iter().map(validator_finding_json).collect(),
        ),
        "validator_skipped": validator_skipped_json(skipped),
        "link_status": source_link_status_json(link_status),
    })
}

/// The JSON for the source link status: the machine-readable
/// status, the link target when the source links elsewhere, and
/// the expansion error when the link is broken. Null when the
/// check never read the source listing. Every server-controlled
/// value is stripped of terminal controls before it lands in
/// the output — silently, like every other JSON path: the
/// marked strip would leave its marker in the machine-readable
/// project, package and error values.
fn source_link_status_json(status: Option<&SourceLinkStatus>) -> Value {
    match status {
        Some(SourceLinkStatus::LinksToTarget) => json!({"status": "links_to_target"}),
        Some(SourceLinkStatus::LinksElsewhere { project, package }) => json!({
            "status": "links_elsewhere",
            "project": strip_terminal_controls(project),
            "package": strip_terminal_controls(package),
        }),
        Some(SourceLinkStatus::LinkBroken { error: Some(error) }) => json!({
            "status": "link_broken",
            "error": strip_terminal_controls(error),
        }),
        Some(SourceLinkStatus::LinkBroken { error: None }) => json!({"status": "link_broken"}),
        Some(SourceLinkStatus::NoLink) => json!({"status": "no_link"}),
        None => Value::Null,
    }
}

/// The JSON for one source-vs-base validator finding: its
/// severity, the rule that fired, and the message. The message
/// is server-controlled bytes — a spec comment — so it is
/// stripped of terminal controls, silently like the adjacent
/// link values: bidi and zero-width characters must not survive
/// serde into machine-readable output.
pub(crate) fn validator_finding_json(finding: &Finding) -> Value {
    json!({
        "severity": finding.severity.as_str(),
        "rule": finding.rule,
        "message": strip_terminal_controls(&finding.message),
    })
}

/// The JSON for the rules the registry could not run: the skip
/// strings, stripped of terminal controls like the finding
/// messages beside them. The strings interpolate server-served
/// values (a .changes file name, a spec Version), so bidi and
/// zero-width characters must not survive serde into
/// machine-readable output.
pub(crate) fn validator_skipped_json(skipped: &[String]) -> Value {
    Value::Array(
        skipped
            .iter()
            .map(|skipped| Value::String(strip_terminal_controls(skipped)))
            .collect(),
    )
}

/// The JSON for one open submission: the handle, title, author,
/// ownership, direction, and endpoints.
fn open_submission_json(submission: &OpenSubmission) -> Value {
    json!({
        "reference": submission.reference.to_string(),
        "title": submission.title,
        "author": submission.author,
        "ownership": submission.ownership.as_str(),
        "direction": submission.direction.as_str(),
        "source": endpoint_json(&submission.source),
        "target": endpoint_json(&submission.target),
    })
}

/// The JSON for one pull-request endpoint: the repository, the
/// branch when the backend names one, and the commit when it
/// names one.
fn endpoint_json(endpoint: &PullRequestEndpoint) -> Value {
    json!({
        "repository": endpoint.repository,
        "branch": endpoint.branch,
        "commit": endpoint.commit,
    })
}

/// The payload for `request open-submissions`: the package, the
/// submissions to it and from it, and the count.
fn open_submissions_payload(project: &str, package: &str, submissions: &OpenSubmissions) -> Value {
    json!({
        "project": project,
        "package": package,
        "to_package": submissions
            .to_package
            .iter()
            .map(open_submission_json)
            .collect::<Vec<_>>(),
        "from_package": submissions
            .from_package
            .iter()
            .map(open_submission_json)
            .collect::<Vec<_>>(),
        "count": submissions.to_package.len() + submissions.from_package.len(),
    })
}

/// The text for `request open-submissions`: one line per open
/// submission, naming its direction, kind, handle, title, author,
/// and ownership — or `none` when nothing is open.
fn open_submissions_text(project: &str, package: &str, submissions: &OpenSubmissions) -> String {
    let mut lines = vec![format!("open submissions for {project}/{package}")];
    if submissions.to_package.is_empty() && submissions.from_package.is_empty() {
        lines.push("none".to_string());
    } else {
        for submission in &submissions.to_package {
            lines.push(format!("to {project}/{package}: {}", submission.describe()));
        }
        for submission in &submissions.from_package {
            lines.push(format!(
                "from {project}/{package}: {}",
                submission.describe()
            ));
        }
    }
    lines.join("\n")
}

/// The remediation value for a no-recorded-devel outcome: the
/// lead-in that fits the mode plus the exact command, without the
/// `remediation: ` prefix. The JSON field carries this value; the
/// text line adds the prefix.
fn no_devel_remediation_value(data: &NoRecordedDevel, live: bool) -> String {
    let lead = if live {
        "record the devel project:"
    } else {
        "record the devel project first:"
    };
    change_devel_remediation(data, lead)
}

/// The remediation line for a no-recorded-devel outcome: the
/// exact command with a lead-in that fits the mode. After a live
/// filing the devel is recorded next; in dry-run it is recorded
/// before the filing.
fn no_devel_remediation_line(data: &NoRecordedDevel, live: bool) -> String {
    format!("remediation: {}", no_devel_remediation_value(data, live))
}

/// Append the no-recorded-devel remediation to a filing text,
/// when the Factory target recorded no devel project. The
/// remediation is its own line; without one the text is unchanged.
fn append_no_devel_remediation(text: String, remediation: Option<&str>) -> String {
    match remediation {
        Some(remediation) => format!("{text}\n{remediation}"),
        None => text,
    }
}

/// The filing text for `file` / `refile`: the filed (or
/// would-file) request id, the source and target coordinates, the
/// CVE ids when any were claimed, and the superseded ids when any
/// were superseded. The CVEs belong to the new request, so they ride
/// the coordinates, before the superseded ids. CVE ids are
/// identifiers (design rule 1), so they ride the text; the
/// description and the `.changes` entry are long free text and stay
/// JSON-only.
#[allow(clippy::too_many_arguments)]
fn file_request_text(
    id: Option<&str>,
    supersede: Option<&str>,
    superseded: Option<&[String]>,
    file: &FileArgs,
    cves: &[CveId],
    freshness: Option<FreshnessOutcome>,
    warnings: &[OpenSubmission],
    warnings_skipped: &[String],
    findings: &[Finding],
    skipped: &[String],
    link_status: Option<&SourceLinkStatus>,
) -> String {
    let cves = if cves.is_empty() {
        String::new()
    } else {
        format!(
            " ({})",
            cves.iter()
                .map(CveId::as_str)
                .collect::<Vec<_>>()
                .join(", ")
        )
    };
    // The targets are resolved by `file_request` before rendering,
    // so they are always present here.
    let pin = match normalized_source_rev(file.source_rev.as_deref()) {
        Some(source_rev) => format!(" rev {source_rev}"),
        None => String::new(),
    };
    let coords = format!(
        "{}/{}{pin} to {}/{}",
        file.source_project,
        file.source_package,
        file.target_project
            .as_deref()
            .expect("file_request resolves the target before rendering"),
        file.target_package
            .as_deref()
            .expect("file_request resolves the target before rendering")
    );
    let superseded = match superseded {
        Some(ids) if !ids.is_empty() => format!(", superseded {}", ids.join(", ")),
        _ => String::new(),
    };
    // A live filing whose git-backed source could not be
    // freshness-checked says so, as in `submit_text`: the JSON
    // carries the outcome, and the text must not hide it.
    let freshness = match freshness {
        Some(FreshnessOutcome::SkippedNoToken) => {
            " (freshness check skipped: no Gitea token configured)"
        }
        Some(FreshnessOutcome::SkippedNoClient) => {
            " (freshness check skipped: no Gitea client configured)"
        }
        _ => "",
    };
    let mut text = match (id, supersede) {
        (Some(id), Some(_old_id)) => {
            format!("filed request {id} for {coords}{cves}{superseded}{freshness}")
        }
        (Some(id), None) => {
            format!("filed request {id} for {coords}{cves}{superseded}{freshness}")
        }
        (None, Some(old_id)) => {
            format!("dry-run: would file request for {coords}{cves} and supersede {old_id}")
        }
        (None, None) => format!("dry-run: would file request for {coords}{cves}"),
    };
    // Live only: in dry-run the link status rides the plan, so
    // the text stays the would-file line. The suffix names a
    // source that links elsewhere or whose link is broken; a
    // source that links to the target needs no note. Every
    // server-controlled value is stripped of terminal controls
    // before it lands in the output.
    if id.is_some() {
        let link_suffix = match link_status {
            Some(SourceLinkStatus::LinksElsewhere { project, package }) => format!(
                " (source links to {}/{}, not the target)",
                flatten_one_line(project),
                flatten_one_line(package)
            ),
            Some(SourceLinkStatus::LinkBroken { error: Some(error) }) => {
                format!(" (source _link is broken: {})", flatten_one_line(error))
            }
            Some(SourceLinkStatus::LinkBroken { error: None }) => {
                " (source carries a _link the server cannot resolve)".to_string()
            }
            Some(SourceLinkStatus::NoLink) => " (source has no _link)".to_string(),
            Some(SourceLinkStatus::LinksToTarget) | None => String::new(),
        };
        text.push_str(&link_suffix);
    }
    // Live only: in dry-run the warnings ride the plan, on stderr
    // and in the payload, so the text stays the would-file line.
    if id.is_some() {
        for warning in warnings {
            text.push_str(&format!("\nwarning: {}", warning.describe()));
        }
        for skipped in warnings_skipped {
            text.push_str(&format!("\nwarning: {skipped}"));
        }
        for finding in findings {
            text.push_str(&format!("\n{}", flatten_one_line(&finding.render())));
        }
        for skipped in skipped {
            text.push_str(&format!("\n{}", flatten_one_line(skipped)));
        }
    }
    text
}

/// The filing validator registry: one construction site for
/// file/refile and file-multi-action, so the recorded
/// overrides and entries cannot be wired on one path and
/// dropped on the other.
fn filing_validators(
    force: bool,
    entries: usize,
    allow_history_rewrite: bool,
) -> ValidatorRegistry {
    ValidatorRegistry::new()
        .with_overrides(ValidationOverrides {
            force,
            history_rewrite_allowed: allow_history_rewrite,
            ..ValidationOverrides::default()
        })
        .with_entries(entries)
}

/// File one multi-action request: parse each `--action-json`
/// object into its typed action payload (every action built with
/// the one description), then file them together. The filing
/// wires the same Gitea client, freshness resolver, validator
/// registry, and missing-dep allowances as `file`, so a submit
/// action is guarded exactly as a single-action submit is.
#[allow(clippy::too_many_arguments)]
fn file_multi_action(
    debug: &Debug,
    live: bool,
    instance: Option<&str>,
    description: &str,
    action_json: &[String],
    accept_in_hours: Option<u64>,
    allow_missing_factory_dep: &[String],
    force: bool,
    entries: usize,
    allow_history_rewrite: bool,
) -> Result<CommandOutput, GeectlError> {
    let dry_run = DryRun::new(!live).with_debug(debug.clone());
    with_client(debug, instance, |client| {
        // Auth precedes validation: the actions parse after the
        // client resolves, like every other filing leaf.
        let mut actions = Vec::new();
        for (index, text) in action_json.iter().enumerate() {
            actions.push(parse_create_request_action(index + 1, text, description)?);
        }
        let mut payload = CreateRequestPayload::new(description, actions)?;
        refuse_history_rewrite_without_submit(payload.has_submit(), allow_history_rewrite)?;
        if let Some(hours) = accept_in_hours {
            payload = payload.with_accept_at_in_hours(hours)?;
        }
        let gitea_http = UreqClient::new(Timeout::default())?.with_debug(debug.clone());
        let (gitea, gitea_error) = match gitea_client(&gitea_http, debug, instance) {
            Ok(client) => (Some(client), None),
            Err(err) => {
                debug.emit(&format!(
                    "decision: no Gitea client for the open-submission warnings: {err}"
                ));
                (None, Some(err))
            }
        };
        let resolve_scm_head = GiteaClient::scm_head_resolver(&gitea_http, instance, debug.clone());
        let filing = SrFiling::new(
            client,
            &dry_run,
            filing_validators(force, entries, allow_history_rewrite),
        )
        .with_debug(debug.clone())
        .with_scm_head_resolver(if live { Some(&resolve_scm_head) } else { None })
        .with_gitea_client(gitea.as_ref().map(|gitea| gitea as &dyn OpenPrReader))
        .with_gitea_client_error(gitea_error)
        .with_allowed_missing_factory_deps(allow_missing_factory_dep);
        let outcome = filing.file_create_request(&payload)?;
        Ok(create_request_output(
            &dry_run,
            &payload,
            &outcome,
            accept_in_hours,
            live,
        ))
    })
}

/// The (JSON, text) pair for a filed multi-action request,
/// shared by `file-multi-action` and a multi-pair `file`: the
/// filed payload with its plan in dry-run, the action lines,
/// and the no-recorded-devel remediations — in the text in
/// either mode, and in dry-run also on the plan, where the
/// dedicated JSON field stays empty, like `file`.
fn create_request_output(
    dry_run: &DryRun,
    payload: &CreateRequestPayload,
    outcome: &CreateRequestOutcome,
    accept_in_hours: Option<u64>,
    live: bool,
) -> CommandOutput {
    let remediations: Vec<String> = outcome
        .no_recorded_devel
        .iter()
        .map(|data| no_devel_remediation_line(data, live))
        .collect();
    let json_remediations: Vec<String> = if live {
        outcome
            .no_recorded_devel
            .iter()
            .map(|data| no_devel_remediation_value(data, live))
            .collect()
    } else {
        Vec::new()
    };
    let mut filed = filed_payload(&outcome.id, dry_run, |id| {
        file_multi_action_json(id, payload, outcome, accept_in_hours, &json_remediations)
    });
    let mut text = file_multi_action_text(payload, outcome, accept_in_hours);
    for line in &remediations {
        text.push_str(&format!("\n{line}"));
    }
    if !live
        && let Value::Object(map) = &mut filed
        && let Some(Value::Array(plan)) = map.get_mut("plan")
    {
        for line in &remediations {
            plan.push(Value::String(format!("[dry-run] {line}")));
        }
    }
    CommandOutput::new(filed, text)
}

/// The filed JSON for `file-multi-action`: the filed (or
/// would-file) request id, the superseded ids (null in dry-run),
/// the one description, every action typed as `request show`
/// renders it plus its filing fields, the per-submit freshness
/// outcomes, and the aggregated warnings and validator outcomes.
fn file_multi_action_json(
    id: Option<&str>,
    payload: &CreateRequestPayload,
    outcome: &CreateRequestOutcome,
    accept_in_hours: Option<u64>,
    remediations: &[String],
) -> Value {
    let superseded = if outcome.id.is_some() {
        Value::Array(
            outcome
                .superseded
                .iter()
                .map(|id| request_id_json(id))
                .collect(),
        )
    } else {
        Value::Null
    };
    json!({
        "id": id.map(request_id_json).unwrap_or(Value::Null),
        "superseded": superseded,
        "description": payload.description(),
        "actions": payload.actions().iter().map(create_request_action_json).collect::<Vec<_>>(),
        "accept_in_hours": accept_in_hours,
        "freshness": outcome.freshness.iter().map(|freshness| freshness.as_str()).collect::<Vec<_>>(),
        "no_recorded_devel_remediations": remediations,
        "warnings": Value::Array(
            outcome.warnings.iter().map(open_submission_json).collect(),
        ),
        "warnings_skipped": outcome.warnings_skipped,
        "validator_findings": Value::Array(
            outcome.validator_findings.iter().map(validator_finding_json).collect(),
        ),
        "validator_skipped": validator_skipped_json(&outcome.validator_skipped),
        "link_statuses": outcome.link_statuses.iter().map(|status| source_link_status_json(status.as_ref())).collect::<Vec<_>>(),
    })
}

/// One multi-action action as JSON: the `request show` action
/// fields, plus the filing fields a submit carries (its
/// `.changes` entry, CVEs, cleanup choice, and pinned source
/// revision).
fn create_request_action_json(action: &CreateRequestAction) -> Value {
    match action {
        CreateRequestAction::Submit { payload } => json!({
            "type": "submit",
            "source_project": payload.source_project(),
            "source_package": payload.source_package(),
            "source_rev": payload.source_rev(),
            "target_project": payload.target_project(),
            "target_package": payload.target_package(),
            "changes_entry": payload.changes_entry(),
            "cve": payload.cves().iter().map(CveId::as_str).collect::<Vec<_>>(),
            "sourceupdate": payload.source_update().as_str(),
        }),
        CreateRequestAction::Delete(payload) => {
            let (package, repository) = match payload.target() {
                DeleteTarget::Package(package) => (Some(package.as_str()), None),
                DeleteTarget::Repository(repository) => (None, Some(repository.as_str())),
                DeleteTarget::WholeProject => (None, None),
            };
            json!({
                "type": "delete",
                "target_project": payload.target_project(),
                "target_package": package,
                "target_repository": repository,
            })
        }
        CreateRequestAction::AddRole(payload) => json!({
            "type": "add_role",
            "target_project": payload.target_project(),
            "target_package": payload.target_package(),
            "person": payload.person().map(|(name, role)| json!({ "name": name, "role": role })),
            "group": payload.group().map(|(name, role)| json!({ "name": name, "role": role })),
        }),
        CreateRequestAction::SetBugowner(payload) => json!({
            "type": "set_bugowner",
            "target_project": payload.target_project(),
            "target_package": payload.target_package(),
            "person_name": payload.person_name(),
            "group_name": payload.group_name(),
        }),
        CreateRequestAction::ChangeDevel(payload) => json!({
            "type": "change_devel",
            "source_project": payload.source_project(),
            "source_package": payload.source_package(),
            "target_project": payload.target_project(),
            "target_package": payload.target_package(),
        }),
    }
}

/// The filing text for `file-multi-action`: the filed (or
/// would-file) request id and action count, one line per action,
/// the superseded ids when any, and — live only, like `file` —
/// the warnings and validator outcomes. The description and the
/// `.changes` entries are long free text and stay JSON-only.
fn file_multi_action_text(
    payload: &CreateRequestPayload,
    outcome: &CreateRequestOutcome,
    accept_in_hours: Option<u64>,
) -> String {
    let count = payload.actions().len();
    let superseded = if outcome.superseded.is_empty() {
        String::new()
    } else {
        format!(", superseded {}", outcome.superseded.join(", "))
    };
    let accept = match accept_in_hours {
        Some(hours) => format!(" (auto-accept in {hours}h)"),
        None => String::new(),
    };
    let freshness = if outcome
        .freshness
        .contains(&FreshnessOutcome::SkippedNoToken)
    {
        " (freshness check skipped: no Gitea token configured)"
    } else if outcome
        .freshness
        .contains(&FreshnessOutcome::SkippedNoClient)
    {
        " (freshness check skipped: no Gitea client configured)"
    } else {
        ""
    };
    let mut text = match &outcome.id {
        Some(id) => format!(
            "filed multi-action request {id} with {count} actions{superseded}{accept}{freshness}"
        ),
        None => format!("dry-run: would file multi-action request with {count} actions{accept}"),
    };
    for (index, action) in payload.actions().iter().enumerate() {
        text.push_str(&format!("\naction {}: {}", index + 1, action.describe()));
    }
    if outcome.id.is_some() {
        for warning in &outcome.warnings {
            text.push_str(&format!("\nwarning: {}", warning.describe()));
        }
        for skipped in &outcome.warnings_skipped {
            text.push_str(&format!("\nwarning: {skipped}"));
        }
        for finding in &outcome.validator_findings {
            text.push_str(&format!("\n{}", flatten_one_line(&finding.render())));
        }
        for skipped in &outcome.validator_skipped {
            text.push_str(&format!("\n{}", flatten_one_line(skipped)));
        }
    }
    text
}

/// One extra submit pair for `request file
/// --also-submit-json`, parsed but not yet target-resolved: an
/// omitted target project resolves like the primary pair's, so
/// resolution waits for the client.
#[derive(Debug)]
struct AlsoSubmit {
    source_project: String,
    source_package: String,
    target_project: Option<String>,
    target_package: Option<String>,
    changes_entry: String,
    cves: Vec<CveId>,
    without_cleanup: bool,
    source_rev: Option<String>,
}

/// Parse one `--also-submit-json` object into its submit pair.
/// Unknown fields, missing fields, and wrongly typed fields are
/// refused naming the pair number and the field, like
/// `--action-json`: a misspelled field must never file a
/// different pair than the caller named. The pair carries no
/// description of its own — the request's one `--description`
/// covers every pair. The optional `source_rev` pins the pair's
/// checked source revision, like the primary pair's
/// `--source-rev`.
fn parse_also_submit(
    index: usize,
    text: &str,
    description: &str,
) -> Result<AlsoSubmit, GeectlError> {
    let label = format!("also-submit {index}");
    let invalid =
        |message: String| GeectlError::new(ErrorKind::InvalidInput, format!("{label}: {message}"));
    let value: Value = serde_json::from_str(text)
        .map_err(|err| invalid(format!("--also-submit-json is not a JSON object: {err}")))?;
    let Value::Object(object) = value else {
        return Err(invalid(
            "--also-submit-json is not a JSON object".to_string(),
        ));
    };
    for key in object.keys() {
        if ![
            "source_project",
            "source_package",
            "target_project",
            "target_package",
            "changes_entry",
            "cves",
            "without_cleanup",
            "source_rev",
        ]
        .contains(&key.as_str())
        {
            return Err(invalid(format!("unknown field {key:?}")));
        }
    }
    let mut cves = Vec::new();
    for value in action_json_opt_string_array(&object, &label, "cves")? {
        cves.push(CveId::parse(&value).map_err(|err| invalid(err.context))?);
    }
    let also = AlsoSubmit {
        source_project: action_json_string(&object, &label, "source_project")?,
        source_package: action_json_string(&object, &label, "source_package")?,
        target_project: action_json_opt_string(&object, &label, "target_project")?,
        target_package: action_json_opt_string(&object, &label, "target_package")?,
        changes_entry: action_json_string(&object, &label, "changes_entry")?,
        cves,
        without_cleanup: action_json_opt_bool(&object, &label, "without_cleanup")?,
        source_rev: action_json_opt_string(&object, &label, "source_rev")?,
    };
    // Validate the pair's own fields now, with the source
    // standing in for an unresolved target like the primary
    // pair: the resolved target is validated again at
    // construction on the filing path.
    let local = SrPayload::new(
        &also.source_project,
        &also.source_package,
        also.target_project
            .as_deref()
            .unwrap_or(&also.source_project),
        also.target_package
            .as_deref()
            .unwrap_or(&also.source_package),
        description,
        &also.changes_entry,
        &also.cves,
    )
    .map_err(|err| invalid(err.context))?;
    if let Some(source_rev) = &also.source_rev {
        let _ = local
            .with_source_rev(source_rev)
            .map_err(|err| invalid(err.context))?;
    }
    Ok(also)
}

/// Parse one `--action-json` object into its typed action, built
/// with the request's one `description`. Unknown types, unknown
/// fields, missing fields, and wrongly typed fields are refused
/// naming the action number and the field: a misspelled field
/// must never file a different action than the caller named.
fn parse_create_request_action(
    index: usize,
    text: &str,
    description: &str,
) -> Result<CreateRequestAction, GeectlError> {
    let label = format!("action {index}");
    let invalid =
        |message: String| GeectlError::new(ErrorKind::InvalidInput, format!("{label}: {message}"));
    let value: Value = serde_json::from_str(text)
        .map_err(|err| invalid(format!("--action-json is not a JSON object: {err}")))?;
    let Value::Object(object) = value else {
        return Err(invalid("--action-json is not a JSON object".to_string()));
    };
    let action_type = action_json_string(&object, &label, "type")?;
    let check_keys = |allowed: &[&str]| -> Result<(), GeectlError> {
        for key in object.keys() {
            if !allowed.contains(&key.as_str()) {
                return Err(invalid(format!(
                    "unknown field {key:?} for a {action_type} action"
                )));
            }
        }
        Ok(())
    };
    match action_type.as_str() {
        "submit" => {
            check_keys(&[
                "type",
                "source_project",
                "source_package",
                "target_project",
                "target_package",
                "changes_entry",
                "cves",
                "without_cleanup",
                "source_rev",
            ])?;
            let source_package = action_json_string(&object, &label, "source_package")?;
            let target_package = action_json_opt_string(&object, &label, "target_package")?
                .unwrap_or_else(|| source_package.clone());
            let mut cves = Vec::new();
            for value in action_json_opt_string_array(&object, &label, "cves")? {
                cves.push(CveId::parse(&value).map_err(|err| invalid(err.context))?);
            }
            let mut payload = SrPayload::new(
                &action_json_string(&object, &label, "source_project")?,
                &source_package,
                &action_json_string(&object, &label, "target_project")?,
                &target_package,
                description,
                &action_json_string(&object, &label, "changes_entry")?,
                &cves,
            )
            .map_err(|err| invalid(err.context))?;
            if action_json_opt_bool(&object, &label, "without_cleanup")? {
                payload = payload.without_cleanup();
            }
            if let Some(source_rev) = action_json_opt_string(&object, &label, "source_rev")? {
                payload = payload
                    .with_source_rev(&source_rev)
                    .map_err(|err| invalid(err.context))?;
            }
            Ok(CreateRequestAction::submit(payload))
        }
        "delete" => {
            check_keys(&[
                "type",
                "target_project",
                "package",
                "repository",
                "whole_project",
            ])?;
            let package = action_json_opt_string(&object, &label, "package")?;
            let repository = action_json_opt_string(&object, &label, "repository")?;
            let whole_project = action_json_opt_bool(&object, &label, "whole_project")?;
            let target = match (package, repository, whole_project) {
                (Some(package), None, false) => DeleteTarget::Package(package),
                (None, Some(repository), false) => DeleteTarget::Repository(repository),
                (None, None, true) => DeleteTarget::WholeProject,
                _ => {
                    return Err(invalid(
                        "a delete action names exactly one of \"package\", \"repository\", or \"whole_project\": true"
                            .to_string(),
                    ));
                }
            };
            Ok(CreateRequestAction::Delete(
                DeletePayload::new(
                    &action_json_string(&object, &label, "target_project")?,
                    target,
                    description,
                )
                .map_err(|err| invalid(err.context))?,
            ))
        }
        "add_role" => {
            check_keys(&[
                "type",
                "target_project",
                "target_package",
                "person",
                "group",
            ])?;
            let person = action_json_opt_grantee(&object, &label, "person")?;
            let group = action_json_opt_grantee(&object, &label, "group")?;
            Ok(CreateRequestAction::AddRole(
                AddRolePayload::new(
                    &action_json_string(&object, &label, "target_project")?,
                    action_json_opt_string(&object, &label, "target_package")?.as_deref(),
                    person
                        .as_ref()
                        .map(|(name, role)| (name.as_str(), role.as_str())),
                    group
                        .as_ref()
                        .map(|(name, role)| (name.as_str(), role.as_str())),
                    description,
                )
                .map_err(|err| invalid(err.context))?,
            ))
        }
        "set_bugowner" => {
            check_keys(&[
                "type",
                "target_project",
                "target_package",
                "person_name",
                "group_name",
            ])?;
            Ok(CreateRequestAction::SetBugowner(
                SetBugownerPayload::new(
                    &action_json_string(&object, &label, "target_project")?,
                    action_json_opt_string(&object, &label, "target_package")?.as_deref(),
                    action_json_opt_string(&object, &label, "person_name")?.as_deref(),
                    action_json_opt_string(&object, &label, "group_name")?.as_deref(),
                    description,
                )
                .map_err(|err| invalid(err.context))?,
            ))
        }
        "change_devel" => {
            check_keys(&[
                "type",
                "source_project",
                "source_package",
                "target_project",
                "target_package",
            ])?;
            Ok(CreateRequestAction::ChangeDevel(
                ChangeDevelPayload::new(
                    &action_json_string(&object, &label, "source_project")?,
                    &action_json_string(&object, &label, "source_package")?,
                    &action_json_string(&object, &label, "target_project")?,
                    &action_json_string(&object, &label, "target_package")?,
                    description,
                )
                .map_err(|err| invalid(err.context))?,
            ))
        }
        other => Err(invalid(format!(
            "unknown action type {other:?}: submit, delete, add_role, set_bugowner, and change_devel file together; maintenance-incident, maintenance-release, and release keep their dedicated leaves"
        ))),
    }
}

/// A required string field of an action JSON object, named by `label` in refusals.
fn action_json_string(
    object: &serde_json::Map<String, Value>,
    label: &str,
    field: &str,
) -> Result<String, GeectlError> {
    match object.get(field) {
        Some(Value::String(value)) => Ok(value.clone()),
        Some(_) => Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!("{label}: field {field:?} must be a string"),
        )),
        None => Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!("{label}: missing field {field:?}"),
        )),
    }
}

/// An optional string field of an `--action-json` object; an
/// explicit `null` reads as absent.
fn action_json_opt_string(
    object: &serde_json::Map<String, Value>,
    label: &str,
    field: &str,
) -> Result<Option<String>, GeectlError> {
    match object.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) => Ok(Some(value.clone())),
        Some(_) => Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!("{label}: field {field:?} must be a string"),
        )),
    }
}

/// An optional boolean field of an `--action-json` object,
/// defaulting to false.
fn action_json_opt_bool(
    object: &serde_json::Map<String, Value>,
    label: &str,
    field: &str,
) -> Result<bool, GeectlError> {
    match object.get(field) {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(value)) => Ok(*value),
        Some(_) => Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!("{label}: field {field:?} must be a boolean"),
        )),
    }
}

/// An optional string-array field of an `--action-json` object,
/// defaulting to empty.
fn action_json_opt_string_array(
    object: &serde_json::Map<String, Value>,
    label: &str,
    field: &str,
) -> Result<Vec<String>, GeectlError> {
    match object.get(field) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(values)) => values
            .iter()
            .map(|value| match value {
                Value::String(value) => Ok(value.clone()),
                _ => Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!("{label}: field {field:?} must be an array of strings"),
                )),
            })
            .collect(),
        Some(_) => Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!("{label}: field {field:?} must be an array of strings"),
        )),
    }
}

/// An optional `{"name": …, "role": …}` grantee field of an
/// `--action-json` add-role action.
fn action_json_opt_grantee(
    object: &serde_json::Map<String, Value>,
    label: &str,
    field: &str,
) -> Result<Option<(String, String)>, GeectlError> {
    match object.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Object(grantee)) => {
            for key in grantee.keys() {
                if key != "name" && key != "role" {
                    return Err(GeectlError::new(
                        ErrorKind::InvalidInput,
                        format!("{label}: unknown field {key:?} in {field:?}"),
                    ));
                }
            }
            Ok(Some((
                action_json_string(grantee, label, "name")?,
                action_json_string(grantee, label, "role")?,
            )))
        }
        Some(_) => Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!("{label}: field {field:?} must be an object with \"name\" and \"role\""),
        )),
    }
}

/// A `--source-rev` value as the payload normalizes it (a
/// revision number without its `+`/leading zeros, an md5
/// lowercased), for rendering: the JSON and the text name the
/// pin that filed, never the raw flag spelling. A value that
/// does not parse renders as named — the filing itself refuses
/// it before any rendering of a filed request.
fn normalized_source_rev(source_rev: Option<&str>) -> Option<String> {
    source_rev.map(|rev| {
        RevisionSpec::parse(rev).map_or_else(|_| rev.to_string(), |spec| spec.to_string())
    })
}

/// The pinned checked revisions as a text suffix
/// (` (pinned revs: foo=42, bar=7)`); empty when unpinned.
pub(crate) fn source_revs_text_suffix(source_revs: &[(String, String)]) -> String {
    if source_revs.is_empty() {
        String::new()
    } else {
        let pins = source_revs
            .iter()
            .map(|(package, rev)| format!("{package}={rev}"))
            .collect::<Vec<_>>()
            .join(", ");
        format!(" (pinned revs: {pins})")
    }
}

/// Parse `--source-rev package=revision` flags into pin pairs.
/// A flag without `=` refuses naming the flag: a bare revision
/// cannot say which package it pins.
pub(crate) fn parse_source_revs(flags: &[String]) -> Result<Vec<(&str, &str)>, GeectlError> {
    flags
        .iter()
        .map(|flag| {
            flag.split_once('=')
                .filter(|(package, rev)| !package.is_empty() && !rev.is_empty())
                .ok_or_else(|| {
                    GeectlError::new(
                        ErrorKind::InvalidInput,
                        format!(
                            "--source-rev takes package=revision, one per source package: {flag:?}"
                        ),
                    )
                })
        })
        .collect()
}

/// The pinned checked revisions as a JSON object, package to
/// revision; empty when unpinned.
fn source_revs_json(source_revs: &[(String, String)]) -> Value {
    Value::Object(
        source_revs
            .iter()
            .map(|(package, rev)| (package.clone(), Value::String(rev.clone())))
            .collect(),
    )
}

/// File a maintenance incident request, or refile one when
/// `supersede` names the old request: build the payload from the
/// flags, then file it. The branch survives the incident by
/// default; `--with-cleanup` opts into deleting it on accept.
fn file_maintenance_incident(
    debug: &Debug,
    live: bool,
    instance: Option<&str>,
    incident: &MaintenanceIncidentArgs,
    supersede: Option<&str>,
) -> Result<CommandOutput, GeectlError> {
    let source_packages: Vec<&str> = incident.source_package.iter().map(String::as_str).collect();
    let dry_run = DryRun::new(!live).with_debug(debug.clone());
    with_client(debug, instance, |client| {
        // Auth precedes validation: the payload builds and the
        // refile id validates after the client resolves.
        let mut payload = MaintenanceIncidentPayload::new(
            &incident.source_project,
            &source_packages,
            &incident.target_project,
            &incident.description,
        )?;
        if let Some(release_project) = &incident.release_project {
            payload = payload.with_release_project(release_project)?;
        }
        if incident.with_cleanup {
            payload = payload.with_cleanup()?;
        }
        if !incident.source_rev.is_empty() {
            payload = payload.with_source_revs(&parse_source_revs(&incident.source_rev)?)?;
        }
        if let Some(old_id) = supersede {
            validate_request_id(old_id)?;
        }
        let filing =
            SrFiling::new(client, &dry_run, ValidatorRegistry::new()).with_debug(debug.clone());
        let filed_incident = match supersede {
            Some(old_id) => filing.refile_maintenance_incident(&payload, old_id)?,
            None => filing.file_maintenance_incident(&payload)?,
        };
        let id = filed_incident.as_ref().map(|filed| filed.id.clone());
        let filed = filed_payload(&id, &dry_run, |id| {
            file_maintenance_incident_json(
                id,
                filed_incident.as_ref(),
                incident,
                payload.source_revs(),
            )
        });
        let text = file_maintenance_incident_text(
            id.as_deref(),
            supersede,
            filed_incident
                .as_ref()
                .map(|filed| filed.superseded.as_slice()),
            incident,
            payload.source_revs(),
        );
        Ok(CommandOutput::new(filed, text))
    })
}

/// The filed JSON for `file-maintenance-incident` /
/// `refile-maintenance-incident`: the filed (or would-file) request
/// id, the ids it superseded, and the filing coordinates. The
/// superseded ids are null in dry-run — the open requests are unknown
/// there — and an array of JSON numbers in live mode, like the submit
/// filing's, empty when nothing was open.
fn file_maintenance_incident_json(
    id: Option<&str>,
    filed_incident: Option<&FiledMaintenanceIncident>,
    incident: &MaintenanceIncidentArgs,
    source_revs: &[(String, String)],
) -> Value {
    json!({
        "id": id.map(request_id_json).unwrap_or(Value::Null),
        "superseded": filed_incident.as_ref().map_or(Value::Null, |filed| {
            Value::Array(
                filed
                    .superseded
                    .iter()
                    .map(|id| request_id_json(id))
                    .collect(),
            )
        }),
        "source_project": incident.source_project,
        "source_packages": incident.source_package,
        "target_project": incident.target_project,
        "release_project": incident.release_project,
        "description": incident.description,
        "with_cleanup": incident.with_cleanup,
        "source_revs": source_revs_json(source_revs),
    })
}

/// The filing text for `file-maintenance-incident` /
/// `refile-maintenance-incident`: the filed (or would-file) request
/// id, every source package, the source and target projects, the
/// release project when given, and the superseded ids — the
/// auto-superseded ones plus the old id when refiling. The
/// description is long free text and stays JSON-only.
fn file_maintenance_incident_text(
    id: Option<&str>,
    supersede: Option<&str>,
    superseded: Option<&[String]>,
    incident: &MaintenanceIncidentArgs,
    source_revs: &[(String, String)],
) -> String {
    let packages = incident.source_package.join(", ");
    let release = match &incident.release_project {
        Some(release) => format!(", releasing into {release}"),
        None => String::new(),
    };
    let pins = source_revs_text_suffix(source_revs);
    let coords = format!(
        "{packages} from {} to {}{release}{pins}",
        incident.source_project, incident.target_project
    );
    let superseded = match superseded {
        Some(ids) if !ids.is_empty() => format!(", superseded {}", ids.join(", ")),
        _ => String::new(),
    };
    match (id, supersede) {
        (Some(id), _) => {
            format!("filed maintenance incident request {id} for {coords}{superseded}")
        }
        (None, Some(old_id)) => format!(
            "dry-run: would file maintenance incident request for {coords} and supersede {old_id}"
        ),
        (None, None) => {
            format!("dry-run: would file maintenance incident request for {coords}")
        }
    }
}

/// File a maintenance release request: build the payload from
/// the flags, then file it. The target package defaults per source
/// package to the incident suffix stripped; `--target-package`
/// names it explicitly instead.
fn file_maintenance_release(
    debug: &Debug,
    live: bool,
    instance: Option<&str>,
    release: &MaintenanceReleaseArgs,
) -> Result<CommandOutput, GeectlError> {
    let source_packages: Vec<&str> = release.source_package.iter().map(String::as_str).collect();
    let target_packages: Vec<&str> = release.target_package.iter().map(String::as_str).collect();
    let dry_run = DryRun::new(!live).with_debug(debug.clone());
    with_client(debug, instance, |client| {
        // Auth precedes validation: the payload builds after the
        // client resolves.
        let mut payload = MaintenanceReleasePayload::new(
            &release.source_project,
            &source_packages,
            &release.target_project,
            &target_packages,
            &release.description,
        )?;
        if !release.source_rev.is_empty() {
            payload = payload.with_source_revs(&parse_source_revs(&release.source_rev)?)?;
        }
        let filing =
            SrFiling::new(client, &dry_run, ValidatorRegistry::new()).with_debug(debug.clone());
        let id = filing.file_maintenance_release(&payload)?;
        let filed = filed_payload(&id, &dry_run, |id| {
            file_maintenance_release_json(id, &payload)
        });
        let text = file_maintenance_release_text(id.as_deref(), &payload);
        Ok(CommandOutput::new(filed, text))
    })
}

/// The filed JSON for `file-maintenance-release`: the filed (or
/// would-file) request id and the filing coordinates, with the
/// effective target packages — the derived ones when the flags name
/// none.
fn file_maintenance_release_json(id: Option<&str>, payload: &MaintenanceReleasePayload) -> Value {
    json!({
        "id": id.map(request_id_json).unwrap_or(Value::Null),
        "source_project": payload.source_project(),
        "source_packages": payload.source_packages(),
        "target_project": payload.target_project(),
        "target_packages": payload.target_packages(),
        "description": payload.description(),
        "source_revs": source_revs_json(payload.source_revs()),
    })
}

/// The filing text for `file-maintenance-release`: the filed (or
/// would-file) request id, every source package with its target
/// package, and the source and target projects. The description is
/// long free text and stays JSON-only.
fn file_maintenance_release_text(id: Option<&str>, payload: &MaintenanceReleasePayload) -> String {
    let packages = payload
        .source_packages()
        .iter()
        .zip(payload.target_packages().iter())
        .map(|(source, target)| format!("{source} as {target}"))
        .collect::<Vec<_>>()
        .join(", ");
    let pins = source_revs_text_suffix(payload.source_revs());
    let coords = format!(
        "{packages} from {} to {}{pins}",
        payload.source_project(),
        payload.target_project()
    );
    match id {
        Some(id) => format!("filed maintenance release request {id} for {coords}"),
        None => format!("dry-run: would file maintenance release request for {coords}"),
    }
}

fn file_release(
    debug: &Debug,
    live: bool,
    instance: Option<&str>,
    release: &ReleaseArgs,
) -> Result<CommandOutput, GeectlError> {
    let source_packages: Vec<&str> = release.source_package.iter().map(String::as_str).collect();
    let dry_run = DryRun::new(!live).with_debug(debug.clone());
    with_client(debug, instance, |client| {
        // Auth precedes validation: the payload builds after the
        // client resolves.
        let mut payload = ReleasePayload::new(
            &release.source_project,
            &source_packages,
            &release.description,
        )?;
        if !release.source_rev.is_empty() {
            payload = payload.with_source_revs(&parse_source_revs(&release.source_rev)?)?;
        }
        let filing =
            SrFiling::new(client, &dry_run, ValidatorRegistry::new()).with_debug(debug.clone());
        let id = filing.file_release(&payload)?;
        let filed = filed_payload(&id, &dry_run, |id| file_release_json(id, &payload));
        let text = file_release_text(id.as_deref(), &payload);
        Ok(CommandOutput::new(filed, text))
    })
}

/// The filed JSON for `file-release`: the filed (or would-file)
/// request id and the filing coordinates. There is no target: the
/// server resolves it from the source project's release targets.
fn file_release_json(id: Option<&str>, payload: &ReleasePayload) -> Value {
    json!({
        "id": id.map(request_id_json).unwrap_or(Value::Null),
        "source_project": payload.source_project(),
        "source_packages": payload.source_packages(),
        "description": payload.description(),
        "source_revs": source_revs_json(payload.source_revs()),
    })
}

/// The filing text for `file-release`: the filed (or would-file)
/// request id, every source package, and the source project. The
/// description is long free text and stays JSON-only.
fn file_release_text(id: Option<&str>, payload: &ReleasePayload) -> String {
    let pins = source_revs_text_suffix(payload.source_revs());
    let coords = if payload.source_packages().is_empty() {
        payload.source_project().to_string()
    } else {
        format!(
            "{} from {}{pins}",
            payload.source_packages().join(", "),
            payload.source_project()
        )
    };
    match id {
        Some(id) => format!("filed release request {id} for {coords}"),
        None => format!("dry-run: would file release request for {coords}"),
    }
}

/// The payload for a filing result: the new id in live mode, `null`
/// in dry-run, plus `dry_run` and the fields the caller passed, so
/// the payload is complete in both modes.
fn filed_payload(
    id: &Option<String>,
    dry_run: &DryRun,
    with_id: impl FnOnce(Option<&str>) -> Value,
) -> Value {
    let mut payload = with_id(id.as_deref());
    if let Value::Object(map) = &mut payload {
        map.insert("dry_run".to_string(), Value::Bool(dry_run.enabled()));
    }
    add_plan(&mut payload, dry_run);
    payload
}

/// One state-change act (`accept`, `decline`, `revoke`,
/// `change-state`): change the state, or record the plan in dry-run.
#[allow(clippy::too_many_arguments)]
fn act(
    debug: &Debug,
    id: &str,
    state: RequestState,
    comment: &str,
    force: bool,
    live: bool,
    instance: Option<&str>,
    verb: &str,
) -> Result<CommandOutput, GeectlError> {
    let dry_run = DryRun::new(!live).with_debug(debug.clone());
    with_client(debug, instance, |client| {
        client.change_state(id, state, comment, force, &dry_run)?;
        let mut payload = json!({
            "id": request_id_json(id),
            "state": state.as_str(),
            "comment": comment,
            "dry_run": dry_run.enabled(),
        });
        add_plan(&mut payload, &dry_run);
        let mut text = if dry_run.enabled() {
            format!("dry-run: would change request {id} to {verb}")
        } else {
            format!("changed request {id} to {verb}")
        };
        if !comment.is_empty() {
            text.push_str(&format!(" — {comment}"));
        }
        Ok(CommandOutput::new(payload, text))
    })
}

/// Accept a submit request, and forward it to its link parent
/// afterwards unless `--no-forward` is given. The accept stands
/// on its own: once it lands, the request merges, and a forward
/// that is refused — or fails any other way — is reported with
/// the work left queued in the devel project. Nothing is declined
/// on a refusal: declining the new forward request cannot change
/// the accepted original. The forwarded request's `.changes`
/// entry is the original description, overridable with
/// `-m` / `--forward-message`. In dry-run nothing is accepted, so
/// nothing is forwarded either — the plan notes the forward that
/// would follow the accept.
#[allow(clippy::too_many_arguments)]
fn accept(
    debug: &Debug,
    id: &str,
    comment: &str,
    force: bool,
    no_forward: bool,
    forward_message: Option<&str>,
    allow_missing_factory_dep: &[String],
    allow_history_rewrite: bool,
    live: bool,
    instance: Option<&str>,
) -> Result<CommandOutput, GeectlError> {
    // Refuse before the accept lands: with no forward nothing
    // judges the recorded override.
    refuse_history_rewrite_without_forward(no_forward, allow_history_rewrite)?;
    let CommandOutput {
        mut payload,
        mut text,
        ..
    } = act(
        debug,
        id,
        RequestState::Accepted,
        comment,
        force,
        live,
        instance,
        "accepted",
    )?;
    // The accept landed (or, in dry-run, is planned): clean up the
    // branch home packages it merged, through the shared helper.
    // A cleanup that cannot run is reported, never an error here.
    let CommandOutput {
        payload: cleanup_payload,
        text: cleanup_text,
        ..
    } = accept_cleanup(debug, id, live, instance);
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
                "[dry-run] would: forward request {id} after accept{forward_note}"
            )));
        }
        text.push_str(&format!("; would forward after accept{forward_note}"));
        return Ok(CommandOutput::new(payload, text));
    }
    // Live: the accept landed; forward the now-accepted request.
    let CommandOutput {
        payload: forward_payload,
        text: forward_text,
        ..
    } = forward(
        debug,
        id,
        forward_message,
        allow_missing_factory_dep,
        allow_history_rewrite,
        live,
        instance,
    )
    .map_err(|err| {
        let message = format!("accepted request {id}, but the forward failed: {err}");
        err.with_context(message)
    })?;
    if let Value::Object(map) = &mut payload {
        map.insert("forward".to_string(), forward_payload);
    }
    text.push_str(&format!("; {forward_text}"));
    Ok(CommandOutput::new(payload, text))
}

/// Run the accept-time branch cleanup for request `id` and render
/// it as payload and text. The accept stands regardless: a cleanup
/// that cannot run at all (the request cannot be read — e.g. a
/// transport failure) is reported as a payload with an `error`
/// and a one-line text, never an error from this call.
pub(crate) fn accept_cleanup(
    debug: &Debug,
    id: &str,
    live: bool,
    instance: Option<&str>,
) -> CommandOutput {
    let dry_run = DryRun::new(!live).with_debug(debug.clone());
    match with_client(debug, instance, |client| {
        client.cleanup_accepted_request(id, &dry_run)
    }) {
        Ok(cleanup) => CommandOutput::new(
            accept_cleanup_json(&cleanup, &dry_run, &dry_run.plan()),
            accept_cleanup_text(&cleanup, &dry_run),
        ),
        Err(err) => CommandOutput::new(
            json!({
                "id": request_id_json(id),
                "dry_run": dry_run.enabled(),
                "outcomes": [],
                "error": err.to_string(),
            }),
            "branch cleanup not run".to_string(),
        ),
    }
}

/// The accept-time cleanup as JSON: the request id, one outcome per
/// submit source, and the dry-run plan when dry-running.
pub(crate) fn accept_cleanup_json(
    cleanup: &AcceptCleanup,
    dry_run: &DryRun,
    plan: &[String],
) -> Value {
    let mut payload = json!({
        "id": cleanup.id,
        "dry_run": dry_run.enabled(),
        "outcomes": cleanup
            .outcomes
            .iter()
            .map(|outcome| json!({
                "source": format!("{}/{}", outcome.source_project, outcome.source_package),
                "package": cleanup_step_json(&outcome.package),
                "project": cleanup_step_json(&outcome.project),
            }))
            .collect::<Vec<_>>(),
    });
    add_plan_lines(&mut payload, dry_run, plan);
    payload
}

/// One cleanup step as JSON: the outcome and the reason when the
/// step was skipped or failed.
pub(crate) fn cleanup_step_json(step: &CleanupStep) -> Value {
    match step {
        CleanupStep::Deleted => json!({"outcome": "deleted", "reason": Value::Null}),
        CleanupStep::AlreadyGone => json!({"outcome": "already_gone", "reason": Value::Null}),
        CleanupStep::Skipped { reason } => json!({"outcome": "skipped", "reason": reason}),
        CleanupStep::Failed { reason } => json!({"outcome": "failed", "reason": reason}),
    }
}

/// The accept-time cleanup as text: one header line, then one line
/// per submit source with something to report. Silent when every
/// source was a plain no-marker skip — most accepts are not branch
/// accepts — and when the request had no submit actions at all. The
/// payload records every outcome either way.
pub(crate) fn accept_cleanup_text(cleanup: &AcceptCleanup, dry_run: &DryRun) -> String {
    let reportable: Vec<_> = cleanup
        .outcomes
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
        text.push_str(&branch_cleanup_line(
            &outcome.source_project,
            &outcome.source_package,
            &outcome.package,
            &outcome.project,
            dry_run,
        ));
    }
    text
}

/// One branch-cleanup outcome as a text line: what happened to the
/// home package and its test project. Shared by the accept-time
/// cleanup and `gitea cleanup-forks`: the same outcome renders the
/// same line in both.
pub(crate) fn branch_cleanup_line(
    project: &str,
    package: &str,
    package_step: &CleanupStep,
    project_step: &CleanupStep,
    dry_run: &DryRun,
) -> String {
    let delete = if dry_run.enabled() {
        "would delete"
    } else {
        "deleted"
    };
    match (package_step, project_step) {
        (CleanupStep::Deleted, CleanupStep::Deleted) => {
            format!("{delete} home package {project}/{package} and test project {project}")
        }
        (CleanupStep::Deleted, CleanupStep::AlreadyGone) => {
            format!(
                "{delete} home package {project}/{package}; test project {project} was already gone"
            )
        }
        (CleanupStep::Deleted, CleanupStep::Skipped { reason }) => {
            format!(
                "{delete} home package {project}/{package}; test project {project} left in place: {reason}"
            )
        }
        (CleanupStep::Deleted, CleanupStep::Failed { reason }) => {
            format!(
                "{delete} home package {project}/{package}; could not delete test project {project}: {reason}"
            )
        }
        (CleanupStep::AlreadyGone, CleanupStep::Deleted) => {
            format!(
                "home package {project}/{package} was already gone; {delete} test project {project}"
            )
        }
        (CleanupStep::AlreadyGone, CleanupStep::AlreadyGone) => {
            format!("home package {project}/{package} and test project {project} were already gone")
        }
        (CleanupStep::AlreadyGone, CleanupStep::Skipped { reason }) => {
            format!(
                "home package {project}/{package} was already gone; test project {project} left in place: {reason}"
            )
        }
        (CleanupStep::AlreadyGone, CleanupStep::Failed { reason }) => {
            format!(
                "home package {project}/{package} was already gone; could not delete test project {project}: {reason}"
            )
        }
        (CleanupStep::Skipped { reason }, _) => {
            format!("kept home package {project}/{package}: {reason}")
        }
        (CleanupStep::Failed { reason }, _) => {
            format!("could not delete home package {project}/{package}: {reason}")
        }
    }
}

/// Refuse `--allow-history-rewrite` with `--no-forward` on
/// `request accept`: with no forward there is no
/// source-vs-base check, so the flag would record a decision
/// nothing judges while the accept lands.
fn refuse_history_rewrite_without_forward(
    no_forward: bool,
    allow_history_rewrite: bool,
) -> Result<(), GeectlError> {
    if no_forward && allow_history_rewrite {
        return Err(GeectlError::new(
            ErrorKind::UnsupportedFlagForBackend,
            "--allow-history-rewrite does not apply with --no-forward: an accept without the forward runs no source-vs-base check — record it where the tree is judged, on the filing leaf or an accept with the forward",
        ));
    }
    Ok(())
}

/// Refuse `--allow-history-rewrite` on a multi-action filing
/// with no submit action: no source-vs-base check runs, so
/// the flag would record a decision nothing judges.
fn refuse_history_rewrite_without_submit(
    has_submit: bool,
    allow_history_rewrite: bool,
) -> Result<(), GeectlError> {
    if !has_submit && allow_history_rewrite {
        return Err(GeectlError::new(
            ErrorKind::UnsupportedFlagForBackend,
            "--allow-history-rewrite does not apply to a multi-action filing with no submit action: nothing judges the tree — record it on a submit filing",
        ));
    }
    Ok(())
}

/// The forward validator registry: the accept-coupled forward
/// re-judges the submission against its link parent with the
/// same recorded `--allow-history-rewrite` override the filing
/// leaf carries, so a rewrite allowed into devel does not
/// refuse again at the forward to Factory.
fn forward_validators(allow_history_rewrite: bool) -> ValidatorRegistry {
    ValidatorRegistry::new().with_overrides(ValidationOverrides {
        history_rewrite_allowed: allow_history_rewrite,
        ..ValidationOverrides::default()
    })
}

/// Forward an accepted submit request: resolve each submit action's
/// hop and file the forwards, or record the plan in dry-run. The
/// accept-coupled forward, shared by `request accept` and
/// `pull-request merge` (OBS arm): there is no standalone forward
/// leaf — the retry path after an accept with `--no-forward` is a
/// direct submit from the devel project to Factory.
pub(crate) fn forward(
    debug: &Debug,
    id: &str,
    message: Option<&str>,
    allow_missing_factory_dep: &[String],
    allow_history_rewrite: bool,
    live: bool,
    instance: Option<&str>,
) -> Result<CommandOutput, GeectlError> {
    let dry_run = DryRun::new(!live).with_debug(debug.clone());
    with_client(debug, instance, |client| {
        // The source-vs-base validator registry: the built-ins run
        // on every forward, live and dry-run alike — a forward
        // without one refuses live. The forward re-judges the
        // submission against its link parent, so it carries the
        // same recorded override the filing leaf did.
        let validators = forward_validators(allow_history_rewrite);
        let result = client.forward_request(
            id,
            message,
            allow_missing_factory_dep,
            &validators,
            &dry_run,
        )?;
        Ok(CommandOutput::new(
            forward_json(&result, &dry_run),
            forward_text(&result, &dry_run),
        ))
    })
}

/// The forward result as JSON: the original id, one outcome per
/// submit action, the validator findings across the filed hops,
/// the rules the registry could not run, and the dry-run plan
/// when dry-running.
pub(crate) fn forward_json(result: &ForwardResult, dry_run: &DryRun) -> Value {
    let mut payload = json!({
        "id": result.id,
        "actions": result
            .actions
            .iter()
            .map(|action| forward_action_json(action, dry_run))
            .collect::<Vec<_>>(),
        "validator_findings": Value::Array(
            result
                .validator_findings
                .iter()
                .map(validator_finding_json)
                .collect(),
        ),
        "validator_skipped": validator_skipped_json(&result.validator_skipped),
        "dry_run": dry_run.enabled(),
    });
    add_plan(&mut payload, dry_run);
    payload
}

/// One forward outcome as JSON: the forwarded package, the hop
/// target — the maintenance project for an incident, with the
/// maintained hop target as `release_project` — the outcome, the
/// new request id when one was filed, and the skip reason when the
/// action was not forwarded. A skip for a Factory target that
/// records no devel project also carries the change-devel
/// remediation as its own field, never embedded in the reason.
pub(crate) fn forward_action_json(action: &ForwardActionResult, dry_run: &DryRun) -> Value {
    match action {
        ForwardActionResult::Forwarded {
            source,
            target,
            new_id,
            validator_findings,
            validator_skipped,
        } => json!({
            "source": source,
            "target": target,
            "outcome": "forwarded",
            "new_id": new_id.as_ref().map(|id| request_id_json(id)).unwrap_or(Value::Null),
            "reason": Value::Null,
            "validator_findings": Value::Array(
                validator_findings.iter().map(validator_finding_json).collect(),
            ),
            "validator_skipped": validator_skipped_json(validator_skipped),
        }),
        ForwardActionResult::Incident {
            source,
            target,
            release_project,
            new_id,
            validator_findings,
            validator_skipped,
        } => json!({
            "source": source,
            "target": target,
            "release_project": release_project,
            "outcome": "incident",
            "new_id": new_id.as_ref().map(|id| request_id_json(id)).unwrap_or(Value::Null),
            "reason": Value::Null,
            "validator_findings": Value::Array(
                validator_findings.iter().map(validator_finding_json).collect(),
            ),
            "validator_skipped": validator_skipped_json(validator_skipped),
        }),
        ForwardActionResult::Skipped {
            source,
            reason,
            no_recorded_devel,
        } => json!({
            "source": source,
            "target": Value::Null,
            "outcome": "skipped",
            "new_id": Value::Null,
            "reason": reason,
            "no_recorded_devel_remediation": no_recorded_devel
                .as_ref()
                .map(|data| no_devel_remediation_value(data, !dry_run.enabled())),
        }),
    }
}

/// The forward result as text: one header line naming the
/// request and whether anything was forwarded, then one line per
/// action. The full result is the JSON payload.
pub(crate) fn forward_text(result: &ForwardResult, dry_run: &DryRun) -> String {
    let filed = result.actions.iter().any(|action| {
        matches!(
            action,
            ForwardActionResult::Forwarded { .. } | ForwardActionResult::Incident { .. }
        )
    });
    let mut text = if result.actions.is_empty() {
        if dry_run.enabled() {
            format!(
                "dry-run: request {} has no submit actions to forward",
                result.id
            )
        } else {
            format!("request {} has no submit actions to forward", result.id)
        }
    } else if filed {
        if dry_run.enabled() {
            format!("dry-run: would forward request {}", result.id)
        } else {
            format!("forwarded request {}", result.id)
        }
    } else if dry_run.enabled() {
        format!("dry-run: request {} has no forwardable actions", result.id)
    } else {
        format!("request {}: nothing forwarded", result.id)
    };
    if result.actions.is_empty() {
        return text;
    }
    for action in &result.actions {
        text.push('\n');
        text.push_str(&forward_action_text(action, dry_run));
        // Live only: in dry-run the findings ride the plan, so
        // the text stays the would-forward lines — the same
        // shape as `file_request_text`.
        if !dry_run.enabled()
            && let ForwardActionResult::Forwarded {
                validator_findings,
                validator_skipped,
                ..
            }
            | ForwardActionResult::Incident {
                validator_findings,
                validator_skipped,
                ..
            } = action
        {
            for finding in validator_findings {
                text.push_str(&format!("\n{}", flatten_one_line(&finding.render())));
            }
            for skipped in validator_skipped {
                text.push_str(&format!("\n{}", flatten_one_line(skipped)));
            }
        }
    }
    text
}

/// One forward outcome as a text line: the hop and the new request
/// id, or the skip with its reason.
pub(crate) fn forward_action_text(action: &ForwardActionResult, dry_run: &DryRun) -> String {
    match action {
        ForwardActionResult::Forwarded {
            source,
            target,
            new_id,
            ..
        } => {
            if dry_run.enabled() {
                format!("would forward {source} to {target}")
            } else {
                format!(
                    "forwarded {source} to {target} as request {}",
                    new_id.as_deref().unwrap_or("?")
                )
            }
        }
        ForwardActionResult::Incident {
            source,
            target,
            release_project,
            new_id,
            ..
        } => {
            if dry_run.enabled() {
                format!(
                    "would file a maintenance incident for {source} to {target} (release project {release_project})"
                )
            } else {
                format!(
                    "filed maintenance incident {} for {source} to {target} (release project {release_project})",
                    new_id.as_deref().unwrap_or("?")
                )
            }
        }
        ForwardActionResult::Skipped {
            source,
            reason,
            no_recorded_devel,
        } => match no_recorded_devel {
            Some(data) => format!(
                "skipped {source}: {reason}\n{}",
                no_devel_remediation_line(data, !dry_run.enabled())
            ),
            None => format!("skipped {source}: {reason}"),
        },
    }
}

/// Run `f` with the OBS client for the configured instance:
/// the shared strict runner ([`crate::cli_arms::with_obs`]) —
/// credentials resolve once per call, a half-configured set
/// fails fast with `ConfigError`, and a call without
/// credentials fails closed with `MissingCredentials` before
/// any backend is contacted.
pub(crate) fn with_client<T>(
    debug: &Debug,
    instance: Option<&str>,
    f: impl FnOnce(&ObsClient) -> Result<T, GeectlError>,
) -> Result<T, GeectlError> {
    crate::cli_arms::with_obs(debug, instance, f)
}

// ---------- JSON converters ----------
// The payloads name the same fields as the library types, with
// `null` for absent optionals, so a consumer can read them without
// knowing the server's XML shape.

/// The request id as a JSON number: the server's ids are numeric,
/// and `show`/`search` already emit numbers, so every arm agrees.
/// Falls back to the string if the id is not numeric — unreachable
/// for a server-validated id, but the payload stays total without
/// an unwrap.
pub(crate) fn request_id_json(id: &str) -> Value {
    match id.parse::<u64>() {
        Ok(number) => json!(number),
        Err(_) => json!(id),
    }
}

fn request_json(request: &Request) -> Value {
    json!({
        "id": request.id,
        "creator": request.creator,
        "title": request.title,
        "description": request.description,
        "actions": request.actions.iter().map(action_json).collect::<Vec<_>>(),
        "priority": request.priority.map(|priority| priority.as_str()),
        "state": state_json(&request.state),
        "reviews": request.reviews.iter().map(review_json).collect::<Vec<_>>(),
        "history": request.history.iter().map(history_json).collect::<Vec<_>>(),
        "accept_at": request.accept_at,
    })
}

fn action_json(action: &RequestAction) -> Value {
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
        } => json!({
            "type": "submit",
            "source_project": source_project,
            "source_package": source_package,
            "source_rev": source_rev,
            "target_project": target_project,
            "target_package": target_package,
            "sourceupdate": sourceupdate.map(|update| update.as_str()),
            "updatelink": updatelink,
            "makeoriginolder": makeoriginolder,
            "acceptinfo": acceptinfo.as_ref().map(accept_info_json),
        }),
        RequestAction::Delete {
            target_project,
            target_package,
            target_repository,
        } => json!({
            "type": "delete",
            "target_project": target_project,
            "target_package": target_package,
            "target_repository": target_repository,
        }),
        RequestAction::AddRole {
            target_project,
            target_package,
            person,
            group,
        } => json!({
            "type": "add_role",
            "target_project": target_project,
            "target_package": target_package,
            "person": person.as_ref().map(|(name, role)| json!({ "name": name, "role": role })),
            "group": group.as_ref().map(|(name, role)| json!({ "name": name, "role": role })),
        }),
        RequestAction::SetBugowner {
            target_project,
            target_package,
            person_name,
            group_name,
        } => json!({
            "type": "set_bugowner",
            "target_project": target_project,
            "target_package": target_package,
            "person_name": person_name,
            "group_name": group_name,
        }),
        RequestAction::ChangeDevel {
            source_project,
            source_package,
            target_project,
            target_package,
        } => json!({
            "type": "change_devel",
            "source_project": source_project,
            "source_package": source_package,
            "target_project": target_project,
            "target_package": target_package,
        }),
        RequestAction::MaintenanceIncident {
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
        } => json!({
            "type": "maintenance_incident",
            "source_project": source_project,
            "source_package": source_package,
            "source_rev": source_rev,
            "target_project": target_project,
            "target_package": target_package,
            "target_repository": target_repository,
            "target_release_project": target_release_project,
            "sourceupdate": sourceupdate.map(|update| update.as_str()),
            "makeoriginolder": makeoriginolder,
            "acceptinfo": acceptinfo.as_ref().map(accept_info_json),
        }),
        RequestAction::MaintenanceRelease {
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
        } => json!({
            "type": "maintenance_release",
            "source_project": source_project,
            "source_package": source_package,
            "source_rev": source_rev,
            "target_project": target_project,
            "target_package": target_package,
            "target_repository": target_repository,
            "target_release_project": target_release_project,
            "sourceupdate": sourceupdate.map(|update| update.as_str()),
            "makeoriginolder": makeoriginolder,
            "acceptinfo": acceptinfo.as_ref().map(accept_info_json),
        }),
        RequestAction::Release {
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
        } => json!({
            "type": "release",
            "source_project": source_project,
            "source_package": source_package,
            "source_rev": source_rev,
            "target_project": target_project,
            "target_package": target_package,
            "target_repository": target_repository,
            "target_release_project": target_release_project,
            "sourceupdate": sourceupdate.map(|update| update.as_str()),
            "makeoriginolder": makeoriginolder,
            "acceptinfo": acceptinfo.as_ref().map(accept_info_json),
        }),
    }
}

fn accept_info_json(info: &AcceptInfo) -> Value {
    json!({
        "rev": info.rev,
        "srcmd5": info.srcmd5,
        "oproject": info.oproject,
        "opackage": info.opackage,
        "osrcmd5": info.osrcmd5,
        "xsrcmd5": info.xsrcmd5,
        "oxsrcmd5": info.oxsrcmd5,
    })
}

fn state_json(state: &RequestStateInfo) -> Value {
    json!({
        "name": state.name.as_str(),
        "who": state.who,
        "when": state.when,
        "created": state.created,
        "superseded_by": state.superseded_by,
        "approver": state.approver,
        "comment": state.comment,
    })
}

fn review_json(review: &RequestReview) -> Value {
    json!({
        "state": review.state.as_str(),
        "when": review.when,
        "who": review.who,
        "by_user": review.by_user,
        "by_group": review.by_group,
        "by_project": review.by_project,
        "by_package": review.by_package,
        "comment": review.comment,
        "history": review.history.iter().map(history_json).collect::<Vec<_>>(),
    })
}

fn history_json(entry: &RequestHistory) -> Value {
    json!({
        "who": entry.who,
        "when": entry.when,
        "description": entry.description,
        "comment": entry.comment,
    })
}

fn comment_json(comment: &RequestComment) -> Value {
    json!({
        "id": comment.id,
        "who": comment.who,
        "when": comment.when,
        "parent_id": comment.parent_id,
        "body": comment.body,
        "diff_target": comment.diff.as_ref().map(|diff| &diff.target),
        "diff_file": comment.diff.as_ref().map(|diff| &diff.file),
        "diff_line": comment.diff.as_ref().map(|diff| diff.line),
    })
}

/// The staleness object of `request show`: the overall verdict plus
/// one entry per submit, maintenance, or release action.
fn staleness_json(staleness: &RequestStaleness) -> Value {
    json!({
        "verdict": staleness.verdict.as_str(),
        "reason": staleness.reason,
        "actions": staleness
            .actions
            .iter()
            .map(|action| json!({
                "source_project": action.source_project,
                "source_package": action.source_package,
                "pinned_rev": action.pinned_rev,
                "current_rev": action.current_rev,
                "current_srcmd5": action.current_srcmd5,
                "verdict": action.verdict.as_str(),
                "reason": action.reason,
                "refile": action.refile,
            }))
            .collect::<Vec<_>>(),
    })
}

// ---------- Text renderers ----------
// One line per value, `key: value`; lists are tables with a header
// and space-aligned columns, never truncated; empty results print an
// explicit line. Every id, name and revision in the JSON payload
// appears in the text rendering of `show`, `log` and `list-comments` —
// except the acceptinfo hashes (`srcmd5`, `osrcmd5`, `xsrcmd5`,
// `oxsrcmd5`) and origin (`oproject`, `opackage`) in `show`, which
// stay in the JSON payload (see the module docs), and the staleness
// `current_srcmd5`, which stays there with them;
// `diff` is a content command (verbatim text, coordinates in JSON);
// an empty diff prints `no diff for request <id>` instead of empty
// stdout (design rule 5) — a request with no submit action has no
// diff, and the server returns an empty body for it (verified live
// against api.opensuse.org, request 43359: `add_role` +
// `set_bugowner` only). The search table and the one-line action
// texts carry the documented omissions (see the module docs and
// design rule 1).

/// The diff text: the diff verbatim, except an empty diff, which
/// renders an explicit line naming the request.
fn render_diff_text(id: &str, diff: &str) -> String {
    if diff.is_empty() {
        format!("no diff for request {id}")
    } else {
        diff.to_string()
    }
}

fn render_request_text(request: &Request) -> String {
    let mut lines = vec![
        format!("id: {}", request.id),
        format!("state: {}", request.state.name.as_str()),
        format!("state by: {}", request.state.who),
        format!("state at: {}", request.state.when),
    ];
    if let Some(created) = &request.state.created {
        lines.push(format!("created: {created}"));
    }
    lines.push(format!("creator: {}", request.creator));
    if let Some(title) = &request.title {
        lines.push(format!("title: {}", strip_terminal_controls_marked(title)));
    }
    if !request.description.is_empty() {
        lines.push(format!(
            "description: {}",
            strip_terminal_controls_marked(&request.description)
        ));
    }
    if let Some(priority) = request.priority {
        lines.push(format!("priority: {}", priority.as_str()));
    }
    if let Some(accept_at) = &request.accept_at {
        lines.push(format!("accept at: {accept_at}"));
    }
    if let Some(superseded_by) = request.state.superseded_by {
        lines.push(format!("superseded by: {superseded_by}"));
    }
    if let Some(approver) = &request.state.approver {
        lines.push(format!("approver: {approver}"));
    }
    if !request.state.comment.is_empty() {
        lines.push(format!(
            "state comment: {}",
            strip_terminal_controls_marked(&request.state.comment)
        ));
    }
    for (index, action) in request.actions.iter().enumerate() {
        lines.push(format!("action {}: {}", index + 1, action_text(action)));
    }
    for (index, review) in request.reviews.iter().enumerate() {
        lines.push(review_text(index + 1, review));
        for (history_index, entry) in review.history.iter().enumerate() {
            lines.push(format!(
                "review {} history {}: {}",
                index + 1,
                history_index + 1,
                history_text(entry)
            ));
        }
    }
    for (index, entry) in request.history.iter().enumerate() {
        lines.push(format!("history {}: {}", index + 1, history_text(entry)));
    }
    lines.join("\n")
}

/// The staleness lines of `request show`: the overall verdict, then
/// one line per submit, maintenance, or release action — the pinned and
/// current revisions, and the refile command when a source moved
/// on and one command reproduces the whole request.
fn render_staleness_text(staleness: &RequestStaleness) -> String {
    let mut lines = vec![match staleness.verdict {
        RequestStalenessVerdict::NotChecked => match &staleness.reason {
            Some(reason) => format!("staleness: not checked ({reason})"),
            None => "staleness: not checked".to_string(),
        },
        verdict => format!("staleness: {}", verdict.as_str()),
    }];
    for action in &staleness.actions {
        let coords = match &action.source_package {
            Some(package) => format!("{}/{}", action.source_project, package),
            None => action.source_project.clone(),
        };
        let mut line = match action.verdict {
            RequestStalenessVerdict::Unknown => {
                let reason = action.reason.as_deref().unwrap_or("lookup failed");
                match (&action.pinned_rev, &action.current_rev) {
                    (Some(pinned), Some(current)) => format!(
                        "staleness {coords}: unknown (pinned rev {pinned}, current rev {current}; {reason})"
                    ),
                    (Some(pinned), None) => {
                        format!("staleness {coords}: unknown (pinned rev {pinned}; {reason})")
                    }
                    (None, _) => format!("staleness {coords}: unknown ({reason})"),
                }
            }
            _ => {
                let Some(pinned) = &action.pinned_rev else {
                    lines.push(format!("staleness {coords}: fresh (no pinned revision)"));
                    continue;
                };
                let current = action.current_rev.as_deref().unwrap_or("?");
                let mut detail = format!("pinned rev {pinned}, current rev {current}");
                if let Some(reason) = &action.reason {
                    detail.push_str(&format!("; {reason}"));
                }
                format!("staleness {coords}: {} ({detail})", action.verdict.as_str())
            }
        };
        if let Some(refile) = &action.refile {
            line.push_str(&format!(": {refile}"));
        }
        lines.push(line);
    }
    lines.join("\n")
}

/// The full action line for `request show`: type, source, target,
/// and the options that change what accept does.
fn action_text(action: &RequestAction) -> String {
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
            let mut line = format!("submit {source_project}/{source_package}");
            // The revision qualifies the source: `submit SRC rev N ->
            // TARGET`, as the design doc's worked example pins it.
            if let Some(rev) = source_rev {
                line.push_str(&format!(" rev {rev}"));
            }
            line.push_str(&format!(
                " -> {}",
                target_text(target_project.as_deref(), target_package.as_deref())
            ));
            if let Some(update) = sourceupdate {
                line.push_str(&format!(" ({})", update.as_str()));
            }
            if *updatelink {
                line.push_str(" (updatelink)");
            }
            if *makeoriginolder {
                line.push_str(" (makeoriginolder)");
            }
            if let Some(info) = acceptinfo {
                line.push_str(&format!(" (accepted rev {})", info.rev));
            }
            line
        }
        RequestAction::Delete {
            target_project,
            target_package,
            target_repository,
        } => {
            let mut line = format!(
                "delete {}",
                target_text(Some(target_project), target_package.as_deref())
            );
            if let Some(repository) = target_repository {
                line.push_str(&format!(" (repository {repository})"));
            }
            line
        }
        RequestAction::AddRole {
            target_project,
            target_package,
            person,
            group,
        } => {
            let mut who = Vec::new();
            if let Some((name, role)) = person {
                who.push(format!("user {name} as {role}"));
            }
            if let Some((name, role)) = group {
                who.push(format!("group {name} as {role}"));
            }
            format!(
                "add_role {} on {}",
                who.join(", "),
                target_text(Some(target_project), target_package.as_deref())
            )
        }
        RequestAction::SetBugowner {
            target_project,
            target_package,
            person_name,
            group_name,
        } => {
            let mut who = Vec::new();
            if let Some(name) = person_name {
                who.push(format!("user {name}"));
            }
            if let Some(name) = group_name {
                who.push(format!("group {name}"));
            }
            format!(
                "set_bugowner {} on {}",
                who.join(", "),
                target_text(Some(target_project), target_package.as_deref())
            )
        }
        RequestAction::ChangeDevel {
            source_project,
            source_package,
            target_project,
            target_package,
        } => format!(
            "change_devel {source_project}/{source_package} -> {target_project}/{target_package}"
        ),
        RequestAction::MaintenanceIncident {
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
        } => {
            let mut line = format!(
                "maintenance_incident {} -> {}",
                target_text(Some(source_project), source_package.as_deref()),
                target_text(Some(target_project), target_package.as_deref())
            );
            if let Some(repository) = target_repository {
                line.push_str(&format!(" (repository {repository})"));
            }
            if let Some(release_project) = target_release_project {
                line.push_str(&format!(" (release project {release_project})"));
            }
            if let Some(rev) = source_rev {
                line.push_str(&format!(" (source rev {rev})"));
            }
            if let Some(update) = sourceupdate {
                line.push_str(&format!(" ({})", update.as_str()));
            }
            if *makeoriginolder {
                line.push_str(" (makeoriginolder)");
            }
            if let Some(info) = acceptinfo {
                line.push_str(&format!(" (accepted rev {})", info.rev));
            }
            line
        }
        RequestAction::MaintenanceRelease {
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
        } => {
            let mut line = format!(
                "maintenance_release {} -> {}",
                target_text(Some(source_project), source_package.as_deref()),
                target_text(Some(target_project), target_package.as_deref())
            );
            if let Some(repository) = target_repository {
                line.push_str(&format!(" (repository {repository})"));
            }
            if let Some(release_project) = target_release_project {
                line.push_str(&format!(" (release project {release_project})"));
            }
            if let Some(rev) = source_rev {
                line.push_str(&format!(" (source rev {rev})"));
            }
            if let Some(update) = sourceupdate {
                line.push_str(&format!(" ({})", update.as_str()));
            }
            if *makeoriginolder {
                line.push_str(" (makeoriginolder)");
            }
            if let Some(info) = acceptinfo {
                line.push_str(&format!(" (accepted rev {})", info.rev));
            }
            line
        }
        RequestAction::Release {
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
        } => {
            let mut line = format!(
                "release {} -> {}",
                target_text(Some(source_project), source_package.as_deref()),
                target_text(Some(target_project), target_package.as_deref())
            );
            if let Some(repository) = target_repository {
                line.push_str(&format!(" (repository {repository})"));
            }
            if let Some(release_project) = target_release_project {
                line.push_str(&format!(" (release project {release_project})"));
            }
            if let Some(rev) = source_rev {
                line.push_str(&format!(" (source rev {rev})"));
            }
            if let Some(update) = sourceupdate {
                line.push_str(&format!(" ({})", update.as_str()));
            }
            if *makeoriginolder {
                line.push_str(" (makeoriginolder)");
            }
            if let Some(info) = acceptinfo {
                line.push_str(&format!(" (accepted rev {})", info.rev));
            }
            line
        }
    }
}

/// A `project/package` target, or the project alone, or `(no target)`
/// when a submit names neither.
fn target_text(project: Option<&str>, package: Option<&str>) -> String {
    match (project, package) {
        (Some(project), Some(package)) => format!("{project}/{package}"),
        (Some(project), None) => project.to_string(),
        (None, Some(package)) => package.to_string(),
        (None, None) => "(no target)".to_string(),
    }
}

/// The compact action summary for the `search` table: type plus the
/// package it acts on. Deliberately narrow: target names and
/// `source_rev` are omitted here (see the module docs),
/// and stay in the JSON payload and in `request show`. A party-less
/// `add_role` / `set_bugowner` (degenerate server data) renders
/// `(unknown party)`, never a bare sentinel.
fn action_summary(action: &RequestAction) -> String {
    match action {
        RequestAction::Submit { source_package, .. } => format!("submit {source_package}"),
        RequestAction::Delete {
            target_package,
            target_project,
            ..
        } => format!(
            "delete {}",
            target_package.as_deref().unwrap_or(target_project)
        ),
        RequestAction::AddRole { person, group, .. } => format!(
            "add_role {}",
            person
                .as_ref()
                .map(|(name, _)| name.as_str())
                .or_else(|| group.as_ref().map(|(name, _)| name.as_str()))
                .unwrap_or("(unknown party)")
        ),
        RequestAction::SetBugowner {
            person_name,
            group_name,
            ..
        } => format!(
            "set_bugowner {}",
            person_name
                .as_deref()
                .or(group_name.as_deref())
                .unwrap_or("(unknown party)")
        ),
        RequestAction::ChangeDevel { source_package, .. } => {
            format!("change_devel {source_package}")
        }
        RequestAction::MaintenanceIncident {
            source_project,
            source_package,
            ..
        } => {
            format!(
                "maintenance_incident {}",
                source_package.as_deref().unwrap_or(source_project)
            )
        }
        RequestAction::MaintenanceRelease {
            source_project,
            source_package,
            ..
        } => {
            format!(
                "maintenance_release {}",
                source_package.as_deref().unwrap_or(source_project)
            )
        }
        RequestAction::Release {
            source_project,
            source_package,
            ..
        } => {
            format!(
                "release {}",
                source_package.as_deref().unwrap_or(source_project)
            )
        }
    }
}

fn review_text(index: usize, review: &RequestReview) -> String {
    let target = review_target_text(review);
    let mut line = if target.is_empty() {
        format!("review {index}: state {}", review.state.as_str())
    } else {
        format!(
            "review {index}: by {target} state {}",
            review.state.as_str()
        )
    };
    match (&review.who, &review.when) {
        (Some(who), Some(when)) => line.push_str(&format!(", by {who} at {when}")),
        (Some(who), None) => line.push_str(&format!(", by {who}")),
        (None, Some(when)) => line.push_str(&format!(", at {when}")),
        (None, None) => {}
    }
    if !review.comment.is_empty() {
        line.push_str(&format!(
            " — {}",
            strip_terminal_controls_marked(&review.comment)
        ));
    }
    line
}

fn review_target_text(review: &RequestReview) -> String {
    let mut parts = Vec::new();
    if let Some(by_user) = &review.by_user {
        parts.push(format!("user:{by_user}"));
    }
    if let Some(by_group) = &review.by_group {
        parts.push(format!("group:{by_group}"));
    }
    if let Some(by_project) = &review.by_project {
        parts.push(format!("project:{by_project}"));
    }
    if let Some(by_package) = &review.by_package {
        parts.push(format!("package:{by_package}"));
    }
    parts.join(", ")
}

fn history_text(entry: &RequestHistory) -> String {
    let mut line = format!("{} {}", entry.who, entry.when);
    if !entry.description.is_empty() {
        line.push_str(&format!(
            " {}",
            strip_terminal_controls_marked(&entry.description)
        ));
    }
    if !entry.comment.is_empty() {
        line.push_str(&format!(
            " — {}",
            strip_terminal_controls_marked(&entry.comment)
        ));
    }
    line
}

fn render_history_text(id: &str, history: &[RequestHistory]) -> String {
    if history.is_empty() {
        return format!("no history for request {id}");
    }
    let mut lines = vec![format!("id: {id}")];
    lines.extend(
        history
            .iter()
            .enumerate()
            .map(|(index, entry)| format!("history {}: {}", index + 1, history_text(entry))),
    );
    lines.join("\n")
}

/// Render stored Markdown as plaintext for text output.
///
/// The typed model keeps the raw Markdown and JSON output carries it
/// verbatim; only the human-readable text rendering converts. Inline
/// formatting is stripped, link text is kept and the URL dropped,
/// headings and list items keep their text. A literal `<foo>` in the
/// body passes through unchanged: it is user-typed text, not markup.
///
/// Block spacing: a paragraph ends with one newline, so
/// multi-paragraph bodies render as separated lines with no blank
/// line between them; a loose list renders its items
/// blank-separated. Lists are flattened: nested items lose their
/// indentation and a nested ordered list restarts its numbering;
/// the blank line between a tight nested list and a following
/// paragraph in the same item is not preserved.
fn markdown_to_plaintext(markdown: &str) -> String {
    use pulldown_cmark::{Event, Parser, Tag, TagEnd};
    let mut out = String::new();
    let mut lists: Vec<Option<u64>> = Vec::new();
    // Looseness per list level: true when the list's parent item
    // ended a paragraph before the list started. The enclosing
    // item's end keeps its newline in that case, preserving the
    // outer list's blank line.
    let mut list_loose: Vec<bool> = Vec::new();
    // True when the previous event closed a (nested) list. Both
    // flags are cleared by any event other than an item or list end,
    // so they cannot leak into a later list.
    let mut just_closed_list = false;
    let mut closed_loose = false;
    // True while an item's first block is still to come: a block tag
    // there shares the marker line ("- head") instead of starting a
    // line of its own.
    let mut at_item_start = false;
    for event in Parser::new(markdown) {
        match &event {
            Event::End(TagEnd::Item) | Event::End(TagEnd::List(_)) => {}
            _ => {
                just_closed_list = false;
                closed_loose = false;
            }
        }
        match &event {
            Event::Start(Tag::Item) => at_item_start = true,
            Event::Start(Tag::Heading { .. })
            | Event::Start(Tag::CodeBlock(_))
            | Event::Start(Tag::BlockQuote(_))
            | Event::Start(Tag::HtmlBlock)
            | Event::Rule => {}
            _ => at_item_start = false,
        }
        match event {
            Event::Text(text) | Event::Code(text) => out.push_str(&text),
            Event::Html(html) | Event::InlineHtml(html) => out.push_str(&html),
            Event::Start(Tag::Paragraph)
            | Event::Start(Tag::Link { .. })
            | Event::Start(Tag::Image { .. })
            | Event::Start(Tag::Emphasis)
            | Event::Start(Tag::Strong) => {}
            Event::Start(Tag::Heading { .. })
            | Event::Start(Tag::CodeBlock(_))
            | Event::Start(Tag::BlockQuote(_))
            | Event::Start(Tag::HtmlBlock) => {
                // Block tags start on their own line; at an item's
                // start the block shares the marker line ("- head").
                if !at_item_start && !out.is_empty() && !out.ends_with('\n') {
                    out.push('\n');
                }
            }
            Event::Start(
                Tag::FootnoteDefinition(_)
                | Tag::DefinitionList
                | Tag::DefinitionListTitle
                | Tag::DefinitionListDefinition
                | Tag::Table(_)
                | Tag::TableHead
                | Tag::TableRow
                | Tag::TableCell
                | Tag::Strikethrough
                | Tag::Superscript
                | Tag::Subscript
                | Tag::MetadataBlock(_),
            ) => {}
            Event::End(TagEnd::Paragraph) => {
                out.push('\n');
            }
            Event::End(TagEnd::Heading(_)) => {
                // A heading with no text emits no Text event; the
                // line is already ended, so pushing another newline
                // here would double-count it into a blank line.
                if !out.ends_with('\n') {
                    out.push('\n');
                }
            }
            Event::End(TagEnd::CodeBlock) => {
                // Code block text already ends with a newline;
                // pushing another would double-count it into a
                // blank line.
                if !out.ends_with('\n') {
                    out.push('\n');
                }
            }
            Event::End(TagEnd::Link)
            | Event::End(TagEnd::Image)
            | Event::End(TagEnd::Emphasis)
            | Event::End(TagEnd::Strong) => {}
            Event::End(
                TagEnd::BlockQuote(_)
                | TagEnd::HtmlBlock
                | TagEnd::FootnoteDefinition
                | TagEnd::DefinitionList
                | TagEnd::DefinitionListTitle
                | TagEnd::DefinitionListDefinition
                | TagEnd::Table
                | TagEnd::TableHead
                | TagEnd::TableRow
                | TagEnd::TableCell
                | TagEnd::Strikethrough
                | TagEnd::Superscript
                | TagEnd::Subscript
                | TagEnd::MetadataBlock(_),
            ) => {}
            Event::Start(Tag::List(start)) => {
                // A list nested inside an item starts on its own
                // line: the parent item's text ends with no newline
                // of its own in a tight list, and with one in a
                // loose list — a blank line needs one more either way.
                let loose = !lists.is_empty() && out.ends_with('\n');
                if !lists.is_empty() {
                    out.push('\n');
                }
                lists.push(start);
                list_loose.push(loose);
            }
            Event::End(TagEnd::List(_)) => {
                lists.pop();
                closed_loose = list_loose.pop().unwrap_or(false);
                just_closed_list = true;
            }
            Event::Start(Tag::Item) => {
                let marker = match lists.last_mut() {
                    Some(Some(number)) => {
                        let marker = format!("{number}. ");
                        *number += 1;
                        marker
                    }
                    _ => "- ".to_string(),
                };
                out.push_str(&marker);
            }
            Event::End(TagEnd::Item) => {
                // After a nested list, the enclosing item adds a
                // newline only when the parent was loose and no
                // blank line is already there: in a tight list the
                // nested item's end already separated the lines.
                if !just_closed_list || (closed_loose && !out.ends_with("\n\n")) {
                    out.push('\n');
                }
                just_closed_list = false;
                closed_loose = false;
            }
            Event::SoftBreak => out.push(' '),
            Event::HardBreak => out.push('\n'),
            Event::Rule => {
                if !at_item_start && !out.is_empty() && !out.ends_with('\n') {
                    out.push('\n');
                }
                out.push_str("---\n");
            }
            // The parser runs with default options, so these
            // extension events never fire; they are matched
            // explicitly so a future option change is a deliberate
            // decision here, not a silent catch-all fallthrough —
            // revisit these arms if any option is enabled.
            Event::TaskListMarker(checked) => {
                out.push_str(if checked { "[x] " } else { "[ ] " });
            }
            Event::FootnoteReference(label) => {
                out.push_str(&format!("[^{label}]"));
            }
            Event::InlineMath(text) | Event::DisplayMath(text) => out.push_str(&text),
        }
    }
    // One line per line, no trailing whitespace, no leading or
    // trailing blank lines: a single-paragraph body renders as one
    // line, multi-paragraph bodies as separated lines.
    let text = out
        .lines()
        .map(str::trim_end)
        .collect::<Vec<_>>()
        .join("\n")
        .trim()
        .to_string();
    // Terminal control characters are stripped from the converted
    // text: comment bodies are free text from another user, and the
    // Markdown parser passes escape sequences through as text.
    strip_terminal_controls_marked(&text)
}

fn render_comments_text(id: &str, comments: &[RequestComment]) -> String {
    if comments.is_empty() {
        return format!("no comments on request {id}");
    }
    let mut lines = vec![format!("id: {id}")];
    lines.extend(comments.iter().map(|comment| {
        let mut line = format!(
            "comment {} by {} at {}",
            comment.id, comment.who, comment.when,
        );
        if let Some(diff) = &comment.diff {
            line.push_str(&format!(
                " on {} {}:{}",
                flatten_one_line(&diff.target),
                flatten_one_line(&diff.file),
                diff.line
            ));
        }
        line.push_str(&format!(": {}", markdown_to_plaintext(&comment.body)));
        if let Some(parent) = comment.parent_id {
            line.push_str(&format!(" (reply to {parent})"));
        }
        line
    }));
    lines.join("\n")
}

/// The search coordinates as one fragment: the filters actually
/// given, as `key=value` pairs joined by spaces, with a leading
/// space — or empty when no filter was given. One argument (a slice
/// of key/value pairs) so the twelve filters do not become twelve
/// parameters. `with_history` and `with_full_history` are output
/// shape, not coordinates, so they are not echoed.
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
/// count: `search project=home:foo state=new (2 requests)`, or
/// `search (0 requests)` when no filter was given.
fn search_header(coordinates: &str, count: usize) -> String {
    format!(
        "search{coordinates} ({} request{})",
        count,
        if count == 1 { "" } else { "s" }
    )
}

/// The search text: one header line echoing the coordinates, then
/// the narrow table (id, state, creator, actions) — or `no requests`
/// under the header when nothing matched. The table never renders
/// history, even with `--with-history`: that flag enriches the JSON
/// payload only.
fn render_search_text(coordinates: &str, requests: &[Request]) -> Result<String, GeectlError> {
    render_request_list(&search_header(coordinates, requests.len()), requests)
}

/// The incoming-queue text: the login and total header (the
/// UI's open-request count), then one narrow table per bucket
/// under its own count header, so the total is auditable
/// bucket by bucket.
fn render_incoming_text(queue: &IncomingRequests) -> Result<String, GeectlError> {
    let mut sections = vec![format!(
        "incoming login={} total={} (declined={} incoming={} reviews={})",
        queue.login,
        queue.total(),
        queue.declined.len(),
        queue.incoming.len(),
        queue.reviews.len()
    )];
    for (label, requests) in [
        ("declined", &queue.declined),
        ("incoming", &queue.incoming),
        ("reviews", &queue.reviews),
    ] {
        sections.push(render_request_list(
            &format!(
                "{label} ({} request{})",
                requests.len(),
                if requests.len() == 1 { "" } else { "s" }
            ),
            requests,
        )?);
    }
    Ok(sections.join("\n"))
}

/// The list text: the same narrow table as the search text, under a
/// `list` header echoing the coordinates. The list leaf is a thin
/// wrapper over the search operation, so the table is shared, not
/// re-implemented.
fn render_list_text(coordinates: &str, requests: &[Request]) -> Result<String, GeectlError> {
    render_request_list(
        &format!(
            "list{coordinates} ({} request{})",
            requests.len(),
            if requests.len() == 1 { "" } else { "s" }
        ),
        requests,
    )
}

/// A header line plus the narrow request table (id, state, creator,
/// actions) — or `no requests` under the header when nothing matched.
fn render_request_list(header: &str, requests: &[Request]) -> Result<String, GeectlError> {
    if requests.is_empty() {
        return Ok(format!("{header}\nno requests"));
    }
    let rows: Vec<Vec<String>> = requests
        .iter()
        .map(|request| {
            vec![
                request.id.to_string(),
                request.state.name.as_str().to_string(),
                request.creator.clone(),
                request
                    .actions
                    .iter()
                    .map(action_summary)
                    .collect::<Vec<_>>()
                    .join(", "),
            ]
        })
        .collect();
    Ok(format!(
        "{header}\n{}",
        render_table(&["ID", "STATE", "CREATOR", "ACTIONS"], &rows)?
    ))
}

/// The SIGTERM cut-off flag for a forward-check run, shared with
/// the signal handler: `signal-hook` owns an `Arc` of it, so it
/// lives behind a `OnceLock` rather than as a plain `static`.
/// The handler sets it, the lookup loop reads it before every
/// new lookup. A run that never arms it never reads it.
static FORWARD_CHECK_INTERRUPTED: OnceLock<Arc<AtomicBool>> = OnceLock::new();

/// Whether the SIGTERM handler pair is installed: the shutdown
/// and the flag setter register exactly once — see
/// `arm_forward_check_interrupt`.
static FORWARD_CHECK_INTERRUPT_ARMED: AtomicBool = AtomicBool::new(false);

/// Exit code when a second SIGTERM kills a forward-check run
/// mid-lookup: the shell convention for death by SIGTERM, 128 + 15.
const FORWARD_CHECK_SECOND_SIGTERM_EXIT: i32 = 143;

/// The SIGTERM cut-off flag, created on first use.
fn forward_check_interrupted_flag() -> &'static Arc<AtomicBool> {
    FORWARD_CHECK_INTERRUPTED.get_or_init(|| Arc::new(AtomicBool::new(false)))
}

/// Clear and arm the SIGTERM cut-off for a forward-check run: a
/// SIGTERM during the run stops new lookups, and the run reports
/// the unreached packages as UNKNOWN with the partial payload. A
/// second SIGTERM kills the run at once, even in the middle of a
/// lookup: the conditional shutdown is registered before the flag
/// setter, so the first signal only arms it — the flag is still
/// false when it runs — and the second finds the flag set and
/// exits with 143. The pair is installed once per process:
/// registering it twice would run the second shutdown after the
/// first setter, so a first signal would kill the run.
/// Registration failure degrades to the deadline only: the run
/// still cuts off on time, just not on the signal.
fn arm_forward_check_interrupt(debug: &Debug) {
    forward_check_interrupted_flag().store(false, Ordering::Relaxed);
    if FORWARD_CHECK_INTERRUPT_ARMED.swap(true, Ordering::SeqCst) {
        return;
    }
    if let Err(err) = signal_hook::flag::register_conditional_shutdown(
        signal_hook::consts::SIGTERM,
        FORWARD_CHECK_SECOND_SIGTERM_EXIT,
        Arc::clone(forward_check_interrupted_flag()),
    ) {
        debug.emit(&format!("forward-check: SIGTERM shutdown not armed: {err}"));
    }
    if let Err(err) = signal_hook::flag::register(
        signal_hook::consts::SIGTERM,
        Arc::clone(forward_check_interrupted_flag()),
    ) {
        debug.emit(&format!("forward-check: SIGTERM handler not armed: {err}"));
    }
}

/// How a forward-check run was cut off: the deadline passed, or
/// SIGTERM arrived. A cut-off run can still have looked up every
/// package — a signal during the last lookup, or a deadline
/// passing during it, cuts it off after the last result, with
/// nothing left unlooked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ForwardCheckCutOff {
    /// The deadline passed before the package was looked up.
    Deadline,
    /// SIGTERM arrived before the package was looked up.
    Signalled,
}

impl ForwardCheckCutOff {
    /// The UNKNOWN detail for a package this cut-off never reached.
    fn not_looked_up_reason(self) -> &'static str {
        match self {
            ForwardCheckCutOff::Deadline => "not looked up (deadline)",
            ForwardCheckCutOff::Signalled => "not looked up (interrupted)",
        }
    }

    /// The text marker for the cut-off: the reason the run stopped.
    fn marker(self) -> &'static str {
        match self {
            ForwardCheckCutOff::Deadline => "deadline",
            ForwardCheckCutOff::Signalled => "interrupted (SIGTERM)",
        }
    }

    /// The JSON `cut_off` value for this cut-off: the machine-readable
    /// reason the run stopped, mirroring the text marker.
    fn json_value(self) -> &'static str {
        match self {
            ForwardCheckCutOff::Deadline => "deadline",
            ForwardCheckCutOff::Signalled => "interrupted",
        }
    }
}

/// The outcome of a forward-check lookup run: one result per
/// package, the packages never looked up, and how the run was
/// cut off, if it was. The `cut_off` field marks the run cut off
/// either way: the packages never reached report UNKNOWN, and
/// their `project/package` names come back in `not_looked_up`
/// (empty when the cut-off hit during setup with an empty todo
/// or during the last lookup).
#[derive(Debug, Clone, PartialEq, Eq)]
struct ForwardCheckRun {
    /// One result per package, in `todo` order.
    results: Vec<ForwardCheckResult>,
    /// The `project/package` names never looked up.
    not_looked_up: Vec<String>,
    /// How the run was cut off, if it was.
    cut_off: Option<ForwardCheckCutOff>,
}

/// Validate the forward-check todo up front: every project and
/// package name must be a valid OBS name, before any lookup
/// runs. A bad name is the caller's fault, and failing here —
/// instead of mid-batch inside the lookup — keeps one bad name
/// from discarding the results already collected.
fn validate_forward_check_todo(todo: &[(String, String)]) -> Result<(), GeectlError> {
    for (project, package) in todo {
        for (label, value) in [("project", project), ("package", package)] {
            if !valid_obs_name(value) {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!("invalid OBS {label} name: {value:?}"),
                ));
            }
        }
    }
    Ok(())
}

/// The cut-off in force now, if any: the deadline passed, or
/// SIGTERM arrived. The deadline wins when both hit at once.
/// One helper for all three check sites — before a lookup,
/// after it, and after the loop — so a cut-off the loop top
/// would miss is never silently complete.
fn forward_check_cut_off(
    deadline: Option<Duration>,
    started: Instant,
    interrupted: &AtomicBool,
) -> Option<ForwardCheckCutOff> {
    if let Some(deadline) = deadline
        && started.elapsed() >= deadline
    {
        return Some(ForwardCheckCutOff::Deadline);
    }
    if interrupted.load(Ordering::Relaxed) {
        return Some(ForwardCheckCutOff::Signalled);
    }
    None
}

/// Run the forward-check lookups over `todo` in order, stopping
/// before any new lookup once the deadline has passed or SIGTERM
/// was received. A lookup error that is the caller's fault
/// (InvalidInput, ConfigError) aborts the run, like the
/// single-package path; any other lookup failure is that
/// package's UNKNOWN row. The deadline is checked before and
/// after every lookup, so a slow lookup cannot start past it —
/// and one that runs past it still marks the run cut off
/// instead of reading complete. The flag is checked once more
/// after the loop, so a signal during setup still cuts off an
/// empty todo instead of reading complete.
fn forward_check_lookups(
    todo: &[(String, String)],
    deadline: Option<Duration>,
    started: Instant,
    interrupted: &AtomicBool,
    mut lookup: impl FnMut(&str, &str) -> Result<ForwardCheckResult, GeectlError>,
) -> Result<ForwardCheckRun, GeectlError> {
    let mut results = Vec::new();
    let mut not_looked_up = Vec::new();
    let mut cut_off = None;
    for (project, package) in todo {
        if cut_off.is_none() {
            cut_off = forward_check_cut_off(deadline, started, interrupted);
        }
        if let Some(reason) = cut_off {
            results.push(ForwardCheckResult::unknown(
                project,
                package,
                reason.not_looked_up_reason(),
            ));
            not_looked_up.push(format!("{project}/{package}"));
            continue;
        }
        results.push(lookup(project, package)?);
        // A SIGTERM during this lookup, or the deadline passing
        // during it, cuts the run off here, not at the next loop
        // top: the remaining packages report UNKNOWN, and a
        // signal or deadline during the last lookup still marks
        // the run cut off instead of reading complete.
        if cut_off.is_none() {
            cut_off = forward_check_cut_off(deadline, started, interrupted);
        }
    }
    // A SIGTERM during setup, or after the last lookup's
    // post-lookup check, still cuts the run off: with an empty
    // todo the loop body never runs, so without this the flag
    // would be silently ignored and the run would read complete.
    // The deadline gets the same after-loop check, for a lookup
    // that runs past it after its own post-lookup check.
    if cut_off.is_none() {
        cut_off = forward_check_cut_off(deadline, started, interrupted);
    }
    Ok(ForwardCheckRun {
        results,
        not_looked_up,
        cut_off,
    })
}

/// Map one forward-check lookup outcome: a caller fault
/// (InvalidInput, ConfigError, MissingCredentials,
/// CredentialsNotForwarded) aborts the run, like the
/// single-package path; any other lookup failure is that
/// package's UNKNOWN row, so one unreadable package never
/// fails the batch. The names are validated up front
/// (`validate_forward_check_todo`), so the abort here is only
/// for faults the upfront check cannot see.
fn forward_check_lookup_result(
    outcome: Result<ForwardCheckResult, GeectlError>,
    project: &str,
    package: &str,
) -> Result<ForwardCheckResult, GeectlError> {
    match outcome {
        Ok(result) => Ok(result),
        Err(err)
            if err.kind() == ErrorKind::InvalidInput
                || err.kind() == ErrorKind::ConfigError
                || err.kind() == ErrorKind::MissingCredentials
                || err.kind() == ErrorKind::CredentialsNotForwarded =>
        {
            Err(err)
        }
        Err(err) => Ok(ForwardCheckResult::unknown(
            project,
            package,
            &forward_check_unknown_detail(&err),
        )),
    }
}

/// The process exit code for a forward-check run: 48 when any
/// result is UNKNOWN or the run was cut off, 49 when the run is
/// complete but something needs action, 0 otherwise. The codes
/// sit above the error store's low range (1–47) and below its
/// high range (50+): they are outcome codes, not error codes —
/// an UNKNOWN verdict is a result, not a failure. UNKNOWN wins
/// over action-needed: a cut-off run must not read as a complete
/// action list.
fn forward_check_exit_code(results: &[ForwardCheckResult], complete: bool) -> u8 {
    if !complete
        || results
            .iter()
            .any(|result| result.verdict == ForwardCheckVerdict::Unknown)
    {
        return 48;
    }
    if results.iter().any(forward_check_needs_action) {
        return 49;
    }
    0
}

/// Whether one result needs action from the caller: a forward to
/// file (DUE), a declined forward of theirs to fix (MINE-DECLINED),
/// a forward that no longer carries the current sources (a stale
/// forward, `current: false`), or an older declined forward of
/// someone else's (FOREIGN-DECLINED, always `current: false`):
/// the current sources were never declined, so the caller checks
/// the old decline's reason before filing.
fn forward_check_needs_action(result: &ForwardCheckResult) -> bool {
    matches!(
        result.verdict,
        ForwardCheckVerdict::Due | ForwardCheckVerdict::MineDeclined
    ) || result.current == Some(false)
}

/// The detail of an UNKNOWN row: the error's context when it
/// carries one — the actionable part — else the whole error.
/// The kind prefix and generic message would eat the 160-char
/// width before the actionable tail.
fn forward_check_unknown_detail(err: &GeectlError) -> String {
    let detail = if err.context.is_empty() {
        err.to_string()
    } else {
        err.context.clone()
    };
    clean_text(&detail, Some(160))
}

/// One forward-check result as JSON: the verdict, the detail
/// line, and the request the verdict names, with `null` for the
/// absent optionals.
fn forward_check_json(result: &ForwardCheckResult) -> Value {
    json!({
        "project": result.project,
        "package": result.package,
        "verdict": result.verdict.as_str(),
        "detail": result.detail,
        "request_id": result.request_id,
        "request_creator": result.request_creator,
        "request_state": result.request_state,
        "current": result.current,
    })
}

/// The top-level JSON payload for a forward-check run: one result
/// per package, the count, whether the run looked up every package,
/// the packages never looked up, and how the run was cut off, if it
/// was — `null` when complete. The `cut_off` reason is what lets a
/// machine consumer tell a deadline cut-off from an interrupted one
/// when `not_looked_up` is empty (a cut-off during setup, or during
/// the last lookup, leaves the list empty).
fn forward_check_payload(run: &ForwardCheckRun) -> Value {
    json!({
        "results": run.results.iter().map(forward_check_json).collect::<Vec<_>>(),
        "count": run.results.len(),
        "complete": run.cut_off.is_none(),
        "not_looked_up": run.not_looked_up,
        "cut_off": run.cut_off.map(ForwardCheckCutOff::json_value),
    })
}

/// One `{prj}/{pkg}  {VERDICT} {detail}` line per package, then
/// the `# N package(s): ...` count — the script's lines, so a run
/// cut off before the count never reads as "nothing due". A
/// cut-off run adds an `# INCOMPLETE: ...` line naming why it
/// stopped and what it skipped — the packages never reached, or
/// that the cut-off arrived during the last lookup or during
/// setup when there was nothing to look up — so the text cannot
/// be mistaken for a complete run either.
fn render_forward_check_text(run: &ForwardCheckRun) -> String {
    let results = &run.results;
    let mut lines: Vec<String> = results
        .iter()
        .map(|result| {
            format!(
                "{}/{}  {} {}",
                result.project, result.package, result.verdict, result.detail
            )
            .trim_end()
            .to_string()
        })
        .collect();
    let mut counts: std::collections::BTreeMap<&str, usize> = std::collections::BTreeMap::new();
    for result in results {
        *counts.entry(result.verdict.as_str()).or_default() += 1;
    }
    let summary = if counts.is_empty() {
        "none".to_string()
    } else {
        counts
            .iter()
            .map(|(verdict, count)| format!("{count} {verdict}"))
            .collect::<Vec<_>>()
            .join(", ")
    };
    lines.push(format!("# {} package(s): {summary}", results.len()));
    if let Some(cut_off) = run.cut_off {
        // The line names what the cut-off skipped: the packages
        // never reached, or — when every package has a row —
        // that the cut-off arrived during the last lookup, or
        // during setup when there was nothing to look up.
        let line = if !run.not_looked_up.is_empty() {
            format!(
                "# INCOMPLETE: stopped ({}) before every package was looked up",
                cut_off.marker()
            )
        } else if !results.is_empty() {
            // The deadline is never checked inside a lookup, so a
            // deadline cut-off here usually means the last lookup
            // ran to completion and was looked up. But a SIGTERM
            // during that same lookup cuts it off mid-decision —
            // its row is UNKNOWN with "lookup cut off" — and the
            // deadline wins the marker when both hit at once; a
            // failed lookup leaves an UNKNOWN row the same way.
            // So the deadline arm claims "looked up" only when
            // the last row carries a real verdict. The signal arm
            // always says "attempted": the lookup may have been
            // cut off mid-decision.
            let last_looked_up = results
                .last()
                .is_some_and(|result| result.verdict != ForwardCheckVerdict::Unknown);
            match cut_off {
                ForwardCheckCutOff::Deadline if last_looked_up => format!(
                    "# INCOMPLETE: stopped ({}) after the last package was looked up",
                    cut_off.marker()
                ),
                _ => format!(
                    "# INCOMPLETE: stopped ({}) after the last package was attempted",
                    cut_off.marker()
                ),
            }
        } else {
            format!("# INCOMPLETE: stopped ({}) during setup", cut_off.marker())
        };
        lines.push(line);
    }
    lines.join("\n")
}

/// [(project, package)]: one `<project> <package>` pair, or any
/// number of `prj/pkg` words — the script's `pairs`.
fn parse_forward_check_pairs(
    words: &[String],
    where_: &str,
) -> Result<Vec<(String, String)>, GeectlError> {
    let invalid = |word: &str| {
        GeectlError::new(
            ErrorKind::InvalidInput,
            format!(
                "{where_}: not <project>/<package>: {word:?} (one bare <project> <package> pair, or prj/pkg words, or --batch FILE)"
            ),
        )
    };
    if words.len() == 2 && !words.iter().any(|word| word.contains('/')) {
        return Ok(vec![(words[0].clone(), words[1].clone())]);
    }
    let mut out = Vec::new();
    for word in words {
        let (project, package) = match word.split_once('/') {
            Some((project, package))
                if !project.is_empty() && !package.is_empty() && !package.contains('/') =>
            {
                (project, package)
            }
            _ => return Err(invalid(word)),
        };
        out.push((project.to_string(), package.to_string()));
    }
    Ok(out)
}

/// The (project, package) lines of a --batch file: tab or space
/// separated, or prj/pkg; blank lines and # comments skipped.
fn read_forward_check_batch(path: &str) -> Result<Vec<(String, String)>, GeectlError> {
    let text = std::fs::read_to_string(path).map_err(|err| {
        GeectlError::new(ErrorKind::InvalidInput, format!("--batch {path}: {err}"))
    })?;
    let mut out = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let words: Vec<&str> = line.split_whitespace().collect();
        if words.is_empty() || words[0].starts_with('#') {
            continue;
        }
        if words.len() > 2 || (words.len() == 2 && words.concat().contains('/')) {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("--batch {path}:{}: more than one package", index + 1),
            ));
        }
        out.extend(parse_forward_check_pairs(
            &words
                .iter()
                .map(|word| word.to_string())
                .collect::<Vec<_>>(),
            &format!("--batch {path}:{}", index + 1),
        )?);
    }
    if out.is_empty() {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!("--batch {path}: no packages"),
        ));
    }
    Ok(out)
}

/// The account the verdicts are judged for: the `--user` flag,
/// else the authenticated username, else the username variable
/// for the instance in play — `GEECTL_OBS_USERNAME` on the
/// default instance, `GEECTL_OBS_USERNAME_<ALIAS>` under
/// `--instance` (the token-auth account, which carries no
/// username). The variable is read through the environment
/// snapshot, so a value supplied via `.env` counts like one
/// from the process environment. Under `--instance` the plain
/// variable is never borrowed for another instance: it names
/// the default instance's account, so with no alias username
/// set the run refuses to guess. Without `--instance` the
/// plain variable names the account even when the Bearer
/// token came from an alias scope; the two scopes are not
/// checked against each other. Without any of them the run
/// cannot judge whose forwards are whose, and that is a
/// configuration error, like any other read without
/// credentials — not an input error.
fn resolve_forward_check_user(
    flag: Option<&str>,
    instance: Option<&str>,
    client: &ObsClient,
) -> Result<String, GeectlError> {
    if let Some(user) = flag.filter(|user| !user.is_empty()) {
        return Ok(user.to_string());
    }
    if let Some(user) = client.credentials().username() {
        return Ok(user.to_string());
    }
    let username_var = match instance {
        Some(alias) => obs_alias_vars(alias).0,
        None => OBS_USERNAME_VAR.to_string(),
    };
    let env = snapshot_env(&[username_var.as_str()])?;
    if let Some(user) = env.get(&username_var).filter(|user| !user.is_empty()) {
        return Ok(user.clone());
    }
    // The set-advice fits only the plain branch: under
    // --instance no alias username variable can fix the run —
    // set alongside the alias token it is a credential
    // conflict, set alone a half-configured credential — so
    // there only --user is named.
    let message = match instance {
        Some(alias) => {
            format!("cannot determine account under --instance {alias}; pass --user")
        }
        None => format!("cannot determine account (set {username_var}); pass --user"),
    };
    Err(GeectlError::new(ErrorKind::ConfigError, message))
}

/// A Gitea client for the forward-check run, when one is needed:
/// when a target project's meta names a git source. The project
/// metas are read once per distinct project; a project whose meta
/// cannot be read is treated as OBS-kept — its own check reports
/// the failure as UNKNOWN.
fn forward_check_gitea<'a>(
    http: &'a dyn HttpClient,
    debug: &Debug,
    instance: Option<&str>,
    client: &ObsClient,
    todo: &[(String, String)],
) -> Result<Option<GiteaClient<'a>>, GeectlError> {
    let mut projects: Vec<&str> = todo.iter().map(|(project, _)| project.as_str()).collect();
    projects.sort_unstable();
    projects.dedup();
    let needs_gitea = projects.iter().any(|project| {
        client
            .project_meta(project)
            .map(|meta| meta.scmsync.is_some())
            .unwrap_or(false)
    });
    if !needs_gitea {
        return Ok(None);
    }
    Ok(Some(gitea_client(http, debug, instance)?))
}

// ---------- Tests ----------
// Fixture requests come from the library's public `parse_request`
// on server-shaped XML, so the converters and renderers are tested
// against the same documents the client reads.

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::Credentials;
    use crate::obs::payload::change_devel_command;
    use crate::obs::request::{SubmitOptions, refile_command, refile_maintenance_incident_command};
    use crate::obs::test_support::{FakeHttp, RestoreVar, basic_credentials, history_search_url};
    use crate::obs::{ActionStaleness, FreshnessOutcome, parse_comments, parse_request};
    use clap::Parser;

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

    const COMMENTS_XML: &str = r#"<comments request="42">
  <comment who="user1" when="2010-12-29T10:00:00" id="1">first comment</comment>
  <comment who="user2" when="2010-12-29T11:00:00" id="2" parent="1">a reply</comment>
</comments>"#;

    #[derive(Debug, Parser)]
    struct TestCli {
        #[command(subcommand)]
        command: RequestCommand,
    }

    fn fixture_request() -> Request {
        parse_request(REQUEST_XML).expect("fixture request parses")
    }

    #[test]
    fn request_json_and_text_agree() {
        let request = fixture_request();
        let payload = request_json(&request);
        assert_eq!(payload["id"], 123);
        assert_eq!(payload["creator"], "creator");
        assert_eq!(payload["state"]["name"], "review");
        assert_eq!(payload["state"]["approver"], "someone");
        assert_eq!(payload["actions"][0]["type"], "submit");
        assert_eq!(payload["actions"][0]["sourceupdate"], "cleanup");
        assert_eq!(payload["actions"][0]["updatelink"], true);
        assert_eq!(payload["actions"][1]["person"]["name"], "bar");
        assert_eq!(payload["actions"][1]["person"]["role"], "maintainer");
        assert_eq!(payload["reviews"][0]["by_group"], "group1");
        assert_eq!(payload["reviews"][0]["comment"], "review start");

        // Every id, name and revision in the JSON appears in the text.
        let text = render_request_text(&request);
        for expected in [
            "123",
            "creator",
            "review",
            "someone",
            "xyz/abc",
            "cleanup",
            "updatelink",
            "bar",
            "maintainer",
            "groupxyz",
            "reader",
            "home:foo",
            "group:group1",
            "review start",
            "2010-12-27T01:36:29",
            "2010-12-28T00:11:22",
            "Created request",
            "accepted rev 5",
        ] {
            assert!(
                text.contains(expected),
                "text missing {expected:?}:\n{text}"
            );
        }
    }

    #[test]
    fn staleness_json_and_text_agree_for_stale_request() {
        // The show payload carries the verdict, the pinned and
        // current revisions, and the refile command; the text
        // carries the same values.
        // The refile command comes from the real generator, so
        // the golden can never drift from what `request show`
        // emits for these inputs (no sourceupdate keeps the
        // source: --without-cleanup).
        let refile = refile_command(
            42,
            "home:alice",
            "foo",
            Some("devel:example"),
            Some("foo"),
            SubmitOptions {
                sourceupdate: None,
                updatelink: false,
                makeoriginolder: false,
            },
        )
        .expect("fixture has a refile path");
        let staleness = RequestStaleness {
            verdict: RequestStalenessVerdict::Stale,
            actions: vec![ActionStaleness {
                source_project: "home:alice".to_string(),
                source_package: Some("foo".to_string()),
                pinned_rev: Some("42".to_string()),
                current_rev: Some("43".to_string()),
                current_srcmd5: Some("cccccccccccccccccccccccccccccccc".to_string()),
                verdict: RequestStalenessVerdict::Stale,
                reason: None,
                refile: Some(refile.clone()),
            }],
            reason: None,
        };
        let payload = staleness_json(&staleness);
        assert_eq!(payload["verdict"], "stale");
        assert_eq!(payload["actions"][0]["pinned_rev"], "42");
        assert_eq!(payload["actions"][0]["current_rev"], "43");
        assert_eq!(
            payload["actions"][0]["current_srcmd5"],
            "cccccccccccccccccccccccccccccccc"
        );
        assert_eq!(payload["actions"][0]["verdict"], "stale");
        assert_eq!(payload["actions"][0]["refile"], refile.as_str());
        let text = render_staleness_text(&staleness);
        for expected in [
            "staleness: stale",
            "staleness home:alice/foo: stale (pinned rev 42, current rev 43)",
            refile.as_str(),
        ] {
            assert!(
                text.contains(expected),
                "text missing {expected:?}:\n{text}"
            );
        }
    }

    #[test]
    fn staleness_json_refile_is_null_without_refile_command() {
        // A fresh action carries no refile command: the payload
        // still names the key, with null, rather than dropping
        // it — a consumer reading the key never sees it missing.
        let staleness = RequestStaleness {
            verdict: RequestStalenessVerdict::Fresh,
            actions: vec![ActionStaleness {
                source_project: "home:alice".to_string(),
                source_package: Some("foo".to_string()),
                pinned_rev: Some("42".to_string()),
                current_rev: Some("42".to_string()),
                current_srcmd5: Some("ffffffffffffffffffffffffffffffff".to_string()),
                verdict: RequestStalenessVerdict::Fresh,
                reason: None,
                refile: None,
            }],
            reason: None,
        };
        let payload = staleness_json(&staleness);
        assert!(payload["actions"][0]["refile"].is_null());
    }

    #[test]
    fn staleness_text_for_fresh_and_not_checked() {
        let fresh = RequestStaleness {
            verdict: RequestStalenessVerdict::Fresh,
            actions: vec![ActionStaleness {
                source_project: "home:alice".to_string(),
                source_package: Some("foo".to_string()),
                pinned_rev: Some("42".to_string()),
                current_rev: Some("42".to_string()),
                current_srcmd5: Some("ffffffffffffffffffffffffffffffff".to_string()),
                verdict: RequestStalenessVerdict::Fresh,
                reason: None,
                refile: None,
            }],
            reason: None,
        };
        assert_eq!(
            render_staleness_text(&fresh),
            "staleness: fresh\nstaleness home:alice/foo: fresh (pinned rev 42, current rev 42)"
        );
        let not_checked = RequestStaleness {
            verdict: RequestStalenessVerdict::NotChecked,
            actions: Vec::new(),
            reason: Some("request is accepted".to_string()),
        };
        assert_eq!(
            render_staleness_text(&not_checked),
            "staleness: not checked (request is accepted)"
        );
    }

    #[test]
    fn staleness_text_for_unknown_action_carries_pinned_and_current_rev() {
        // An unknown action still names the pinned and current
        // revisions, like the stale and fresh lines do; when the
        // current revision was never read, only the pinned one.
        let staleness = RequestStaleness {
            verdict: RequestStalenessVerdict::Unknown,
            actions: vec![ActionStaleness {
                source_project: "home:alice".to_string(),
                source_package: Some("foo".to_string()),
                pinned_rev: Some("42".to_string()),
                current_rev: Some("43".to_string()),
                current_srcmd5: Some("cccccccccccccccccccccccccccccccc".to_string()),
                verdict: RequestStalenessVerdict::Unknown,
                reason: Some("source lookup failed".to_string()),
                refile: None,
            }],
            reason: None,
        };
        assert_eq!(
            render_staleness_text(&staleness),
            "staleness: unknown\nstaleness home:alice/foo: unknown (pinned rev 42, current rev 43; source lookup failed)"
        );
        let gone = RequestStaleness {
            verdict: RequestStalenessVerdict::Unknown,
            actions: vec![ActionStaleness {
                source_project: "home:alice".to_string(),
                source_package: Some("foo".to_string()),
                pinned_rev: Some("42".to_string()),
                current_rev: None,
                current_srcmd5: None,
                verdict: RequestStalenessVerdict::Unknown,
                reason: Some("source gone: home:alice/foo".to_string()),
                refile: None,
            }],
            reason: None,
        };
        assert_eq!(
            render_staleness_text(&gone),
            "staleness: unknown\nstaleness home:alice/foo: unknown (pinned rev 42; source gone: home:alice/foo)"
        );
    }

    #[test]
    fn staleness_whole_project_pin_renders_project_without_package() {
        // A whole-project maintenance pin names no package: the
        // JSON package is null and the text line names the project
        // alone, never a fabricated package.
        let staleness = RequestStaleness {
            verdict: RequestStalenessVerdict::Unknown,
            actions: vec![ActionStaleness {
                source_project: "openSUSE:Maintenance:1".to_string(),
                source_package: None,
                pinned_rev: Some("42".to_string()),
                current_rev: None,
                current_srcmd5: None,
                verdict: RequestStalenessVerdict::Unknown,
                reason: Some("pinned revision names no source package".to_string()),
                refile: None,
            }],
            reason: None,
        };
        let payload = staleness_json(&staleness);
        assert_eq!(payload["actions"][0]["source_package"], Value::Null);
        assert_eq!(
            render_staleness_text(&staleness),
            "staleness: unknown\nstaleness openSUSE:Maintenance:1: unknown (pinned rev 42; pinned revision names no source package)"
        );
    }

    #[test]
    fn staleness_text_for_stale_action_with_reason_is_one_parenthetical() {
        // The no-refile reason joins the revisions in the one
        // parenthetical, not a second one after it.
        let staleness = RequestStaleness {
            verdict: RequestStalenessVerdict::Stale,
            actions: vec![ActionStaleness {
                source_project: "home:alice".to_string(),
                source_package: Some("foo".to_string()),
                pinned_rev: Some("42".to_string()),
                current_rev: Some("43".to_string()),
                current_srcmd5: Some("cccccccccccccccccccccccccccccccc".to_string()),
                verdict: RequestStalenessVerdict::Stale,
                reason: Some(
                    "source is not a home: branch; a refile would also forward other people's commits there"
                        .to_string(),
                ),
                refile: None,
            }],
            reason: None,
        };
        assert_eq!(
            render_staleness_text(&staleness),
            "staleness: stale\nstaleness home:alice/foo: stale (pinned rev 42, current rev 43; source is not a home: branch; a refile would also forward other people's commits there)"
        );
    }

    #[test]
    fn project_only_maintenance_incident_renders_null_source_package() {
        // A maintenance incident over a whole project names no
        // source package (request 107538, live): the JSON carries
        // a null source_package, and the text shows the project
        // alone, so both formats agree on the missing package.
        let xml = r#"<request creator="creator" id="107538">
  <action type="maintenance_incident">
    <source project="home:adrianSuSE:branches:OBS_Maintained:build" rev="abc123" />
    <target project="openSUSE:Maintenance" />
    <options>
      <sourceupdate>cleanup</sourceupdate>
    </options>
  </action>
  <state name="new" when="2010-12-27T01:36:29" who="creator" />
</request>"#;
        let request = parse_request(xml).expect("project-only incident parses");
        let payload = request_json(&request);
        assert_eq!(payload["actions"][0]["type"], "maintenance_incident");
        assert_eq!(payload["actions"][0]["source_rev"], "abc123");
        assert!(
            payload["actions"][0]["source_package"].is_null(),
            "source_package must be null for a project-only source: {}",
            payload["actions"][0]
        );
        let text = render_request_text(&request);
        assert!(
            text.contains("action 1: maintenance_incident home:adrianSuSE:branches:OBS_Maintained:build -> openSUSE:Maintenance (source rev abc123) (cleanup)"),
            "text must show the project alone: {text}"
        );
    }

    #[test]
    fn maintenance_incident_release_project_renders_in_json_and_text() {
        // The incident's explicit release project is part of its
        // destination: the JSON carries it and the text names it,
        // so neither format drops where the update releases into.
        let xml = "<request creator=\"alice\" id=\"107539\">\n  <action type=\"maintenance_incident\">\n    <source project=\"home:alice\" package=\"foo\" rev=\"abc123\" />\n    <target project=\"openSUSE:Maintenance\" releaseproject=\"openSUSE:Backports:SLE-15-SP7:Update\" />\n  </action>\n  <state name=\"new\" when=\"2010-12-27T01:36:29\" who=\"alice\" />\n</request>";
        let request = parse_request(xml).expect("incident with a release project parses");
        let payload = request_json(&request);
        assert_eq!(
            payload["actions"][0]["target_release_project"],
            "openSUSE:Backports:SLE-15-SP7:Update"
        );
        let text = render_request_text(&request);
        assert!(
            text.contains("action 1: maintenance_incident home:alice/foo -> openSUSE:Maintenance (release project openSUSE:Backports:SLE-15-SP7:Update) (source rev abc123)"),
            "text must name the release project: {text}"
        );
    }

    #[test]
    fn maintenance_release_and_release_render_pinned_source_rev() {
        for (kind, rev) in [("maintenance_release", "def456"), ("release", "def456")] {
            let xml = format!(
                "<request creator=\"alice\" id=\"107540\">\n  <action type=\"{kind}\">\n    <source project=\"home:alice\" package=\"foo\" rev=\"{rev}\" />\n    <target project=\"openSUSE:Maintenance\" package=\"foo\" />\n  </action>\n  <state name=\"new\" when=\"2010-12-27T01:36:29\" who=\"alice\" />\n</request>"
            );
            let request = parse_request(&xml).expect("pinned release parses");
            let payload = request_json(&request);
            assert_eq!(payload["actions"][0]["type"], kind);
            assert_eq!(payload["actions"][0]["source_rev"], rev);
            let text = render_request_text(&request);
            assert!(
                text.contains(&format!(
                    "action 1: {kind} home:alice/foo -> openSUSE:Maintenance/foo (source rev {rev})"
                )),
                "text must show exact pin for {kind}: {text}"
            );
        }
        // Unpinned sibling: null in JSON, no pin suffix in text.
        let xml = "<request creator=\"alice\" id=\"107541\">\n  <action type=\"release\">\n    <source project=\"home:alice\" package=\"foo\" />\n    <target project=\"openSUSE:Maintenance\" package=\"foo\" />\n  </action>\n  <state name=\"new\" when=\"2010-12-27T01:36:29\" who=\"alice\" />\n</request>";
        let request = parse_request(xml).expect("unpinned release parses");
        let payload = request_json(&request);
        assert!(payload["actions"][0]["source_rev"].is_null());
        assert!(!render_request_text(&request).contains("source rev"));
    }

    #[test]
    fn request_text_marks_stripped_terminal_controls_in_free_text_fields() {
        // Free text from the server reaches the terminal through the
        // request render: escape sequences, carriage returns, bells,
        // and bidirectional marks are stripped, leaving a marker
        // where characters were removed, while newlines survive.
        // The description is stripped here at the render — it
        // round-trips to the server on forward, so the parse keeps
        // it verbatim.
        let mut request = fixture_request();
        request.title = Some("ti\u{1b}[2Jtle".to_string());
        request.description = "de\u{7}sc\nription".to_string();
        request.state.comment = "st\u{202e}ate".to_string();
        request.reviews[0].comment = "re\u{1b}]8;;http://x\u{7}view".to_string();
        request.history[0].description = "hi\u{200e}story".to_string();
        request.history[0].comment = "co\rmment".to_string();
        let text = render_request_text(&request);
        assert!(!text.contains('\u{1b}'), "text: {text}");
        assert!(!text.contains('\u{7}'), "text: {text}");
        assert!(!text.contains('\r'), "text: {text}");
        assert!(!text.contains('\u{202e}'), "text: {text}");
        assert!(text.contains("title: ti…tle"), "text: {text}");
        assert!(text.contains("description: de…sc\nription"), "text: {text}");
        assert!(text.contains("state comment: st…ate"), "text: {text}");
        assert!(text.contains(" — re…view"), "text: {text}");
        assert!(
            text.contains("history 1: creator 2010-12-11T00:00:00 hi…story — co…mment"),
            "text: {text}"
        );
    }

    #[test]
    fn search_text_renders_a_table_and_names_the_empty_case() {
        let request = fixture_request();
        let text = render_search_text("", &[request]).expect("table renders");
        let mut lines = text.lines();
        let header = lines.next().expect("a header line");
        assert_eq!(header, "search (1 request)");
        let columns = lines.next().expect("a column header line");
        assert!(columns.contains("ID"));
        assert!(columns.contains("STATE"));
        assert!(columns.contains("CREATOR"));
        assert!(columns.contains("ACTIONS"));
        let row = lines.next().expect("a row line");
        assert!(row.contains("123"));
        assert!(row.contains("review"));
        assert!(row.contains("creator"));
        assert!(row.contains("submit abc"));
        assert!(row.contains("add_role bar"));
        assert_eq!(
            render_search_text(" project=home:foo", &[]).expect("table renders"),
            "search project=home:foo (0 requests)\nno requests"
        );
    }

    #[test]
    fn render_table_measures_widths_in_characters() {
        // Widths are characters, not bytes: a two-byte `é` is one
        // column wide, so the second column still aligns.
        let text = render_table(
            &["ID", "STATE"],
            &[
                vec!["é".to_string(), "x".to_string()],
                vec!["yy".to_string(), "z".to_string()],
            ],
        )
        .expect("table renders");
        assert_eq!(text, "ID STATE\né  x\nyy z");
    }

    #[test]
    fn render_table_flattens_a_cell_to_one_line() {
        // A cell carrying a newline, a tab, and U+2028 renders
        // as one line: the row layout holds, and the width
        // measures the flattened cell.
        let text = render_table(
            &["ID", "STATE"],
            &[vec!["a\u{2028}b\nc\td".to_string(), "x".to_string()]],
        )
        .expect("table renders");
        assert_eq!(text, "ID      STATE\na b c d x");
    }

    #[test]
    fn party_less_role_actions_name_the_unknown_party() {
        assert_eq!(
            action_summary(&RequestAction::AddRole {
                target_project: "home:foo".to_string(),
                target_package: None,
                person: None,
                group: None,
            }),
            "add_role (unknown party)"
        );
        assert_eq!(
            action_summary(&RequestAction::SetBugowner {
                target_project: "home:foo".to_string(),
                target_package: None,
                person_name: None,
                group_name: None,
            }),
            "set_bugowner (unknown party)"
        );
    }

    #[test]
    fn search_coordinates_echo_only_the_given_filters() {
        assert_eq!(search_coordinates(&[]), "");
        assert_eq!(
            search_coordinates(&[
                ("request-id", &["42".to_string()]),
                ("project", &["home:foo".to_string(), "home:bar".to_string()],),
                ("state", &["new".to_string()]),
            ]),
            " request-id=42 project=home:foo,home:bar state=new"
        );
        assert_eq!(search_header("", 0), "search (0 requests)");
        assert_eq!(
            search_header(" project=home:foo state=new", 2),
            "search project=home:foo state=new (2 requests)"
        );
    }

    #[test]
    fn comments_text_threads_replies_and_names_the_empty_case() {
        let comments = parse_comments(COMMENTS_XML).expect("comments parse");
        let text = render_comments_text("42", &comments);
        assert!(text.contains("id: 42"));
        assert!(text.contains("first comment"));
        assert!(text.contains("a reply"));
        assert!(text.contains("(reply to 1)"));
        assert_eq!(render_comments_text("42", &[]), "no comments on request 42");
    }

    #[test]
    fn comments_text_flattens_a_diff_anchor_to_one_line() {
        // A diff anchor carrying U+2028 stays on the comment's
        // line: the anchor renders through the same one-line
        // flattening as the table cells.
        use crate::obs::request::{DiffAnchor, RequestComment};
        let comments = [RequestComment {
            id: 1,
            who: "alice".to_string(),
            when: "2026-12-12".to_string(),
            parent_id: None,
            body: "see this".to_string(),
            diff: Some(DiffAnchor {
                target: "home:alice\u{2028}foo".to_string(),
                file: "foo.spec".to_string(),
                line: 3,
            }),
        }];
        let text = render_comments_text("42", &comments);
        assert_eq!(
            text,
            "id: 42\ncomment 1 by alice at 2026-12-12 on home:alice foo foo.spec:3: see this"
        );
    }

    #[test]
    fn comments_text_and_json_name_the_diff_anchor() {
        let xml = "<comments request=\"42\">\n  <comment who=\"user1\" when=\"2010-12-29T10:00:00\" id=\"1\">Inline comment for target: 'openSUSE:Factory/vim', file: 'src/vim.c', and line: 42:\n\nplease fix this</comment>\n</comments>";
        let comments = parse_comments(xml).expect("comments parse");
        let text = render_comments_text("42", &comments);
        assert!(
            text.contains("comment 1 by user1 at 2010-12-29T10:00:00 on openSUSE:Factory/vim src/vim.c:42: please fix this"),
            "text: {text}"
        );
        let payload = comment_json(&comments[0]);
        assert_eq!(payload["diff_target"], "openSUSE:Factory/vim");
        assert_eq!(payload["diff_file"], "src/vim.c");
        assert_eq!(payload["diff_line"], 42);
        assert_eq!(payload["body"], "please fix this");
        // The anchor's target/file are attacker-influenced package
        // names: control and bidi bytes in them are stripped from
        // the text render, while the JSON payload keeps the raw values.
        let xml = "<comments request=\"42\">\n  <comment who=\"user1\" when=\"2010-12-29T10:00:00\" id=\"2\">Inline comment for target: 'open\u{1b}[2JSUSE:Factory/vim', file: 'src/vim\u{202e}.c', and line: 7:\n\nplease fix this</comment>\n</comments>";
        let comments = parse_comments(xml).expect("comments parse");
        let text = render_comments_text("42", &comments);
        assert!(!text.contains('\u{1b}'), "text: {text}");
        assert!(!text.contains('\u{202e}'), "text: {text}");
        assert!(
            text.contains("comment 2 by user1 at 2010-12-29T10:00:00 on open\u{2026}SUSE:Factory/vim src/vim\u{2026}.c:7: please fix this"),
            "text: {text}"
        );
        let payload = comment_json(&comments[0]);
        assert_eq!(payload["diff_target"], "open\u{1b}[2JSUSE:Factory/vim");
        assert_eq!(payload["diff_file"], "src/vim\u{202e}.c");
        assert_eq!(payload["diff_line"], 7);
    }

    const COMMENTS_MARKDOWN_XML: &str = r#"<comments request="42">
  <comment who="user1" when="2010-12-29T10:00:00" id="1">**bold** and [link](https://example.com)</comment>
  <comment who="user2" when="2010-12-29T11:00:00" id="2">see req#123 and @user</comment>
  <comment who="user3" when="2010-12-29T12:00:00" id="3">Please fix &lt;foo&gt; and see **note**</comment>
</comments>"#;

    #[test]
    fn comments_text_renders_markdown_as_plaintext() {
        let comments = parse_comments(COMMENTS_MARKDOWN_XML).expect("comments parse");
        let text = render_comments_text("42", &comments);
        assert!(text.contains("comment 1 by user1 at 2010-12-29T10:00:00: bold and link"));
        assert!(text.contains("comment 2 by user2 at 2010-12-29T11:00:00: see req#123 and @user"));
        assert!(
            text.contains(
                "comment 3 by user3 at 2010-12-29T12:00:00: Please fix <foo> and see note"
            )
        );
        assert!(!text.contains("**"));
        assert!(!text.contains("https://example.com"));
    }

    #[test]
    fn comments_text_marks_stripped_terminal_controls_in_bodies() {
        // Comment bodies are free text from another user, and the
        // Markdown parser passes escape sequences through as text:
        // the converted plaintext is stripped at the render,
        // leaving a marker where characters were removed, while
        // the JSON payload keeps the raw Markdown.
        let xml = "<comments request=\"42\">\n  <comment who=\"user1\" when=\"2010-12-29T10:00:00\" id=\"1\">fix\u{1b}[2Jit\u{7}now\nline\u{202e}two</comment>\n</comments>";
        let comments = parse_comments(xml).expect("comments parse");
        let text = render_comments_text("42", &comments);
        assert!(!text.contains('\u{1b}'), "text: {text}");
        assert!(!text.contains('\u{7}'), "text: {text}");
        assert!(!text.contains('\u{202e}'), "text: {text}");
        assert!(
            text.contains("comment 1 by user1 at 2010-12-29T10:00:00: fix…it…now line…two"),
            "text: {text}"
        );
    }

    #[test]
    fn comment_json_keeps_the_raw_markdown() {
        let comments = parse_comments(COMMENTS_MARKDOWN_XML).expect("comments parse");
        let payload = comment_json(&comments[0]);
        assert_eq!(payload["body"], "**bold** and [link](https://example.com)");
    }

    #[test]
    fn markdown_to_plaintext_keeps_plain_text_and_lists() {
        assert_eq!(markdown_to_plaintext("plain text"), "plain text");
        assert_eq!(
            markdown_to_plaintext("# Title\n\n- one\n- two"),
            "Title\n- one\n- two"
        );
        assert_eq!(
            markdown_to_plaintext("1. first\n2. second"),
            "1. first\n2. second"
        );
        assert_eq!(
            markdown_to_plaintext("- a\n  - b\n  - c\n- d"),
            "- a\n- b\n- c\n- d"
        );
        assert_eq!(
            markdown_to_plaintext("1. a\n   1. b\n   2. c\n2. d"),
            "1. a\n1. b\n2. c\n2. d"
        );
        assert_eq!(
            markdown_to_plaintext("- a\n\n  - b\n\n- d"),
            "- a\n\n- b\n\n- d"
        );
        assert_eq!(
            markdown_to_plaintext("1. a\n\n   1. b\n   2. c\n\n2. d"),
            "1. a\n\n1. b\n2. c\n\n2. d"
        );
        assert_eq!(
            markdown_to_plaintext("- a\n\n  - b\n\n    - c\n\n  - d\n\n- e"),
            "- a\n\n- b\n\n- c\n\n- d\n\n- e"
        );
        assert_eq!(
            markdown_to_plaintext("- a\n  - b\n    - c\n  - d\n- e"),
            "- a\n- b\n- c\n- d\n- e"
        );
        assert_eq!(
            markdown_to_plaintext("`code` and *italic*"),
            "code and italic"
        );
        assert_eq!(markdown_to_plaintext(""), "");
    }

    #[test]
    fn markdown_to_plaintext_keeps_block_tags_on_their_own_line() {
        assert_eq!(
            markdown_to_plaintext("- a\n  ```\n  code\n  ```\n- b"),
            "- a\ncode\n\n- b"
        );
        assert_eq!(markdown_to_plaintext("```\ncode\n```\npara"), "code\npara");
        assert_eq!(
            markdown_to_plaintext("- a\n  # head\n- b"),
            "- a\nhead\n\n- b"
        );
        assert_eq!(markdown_to_plaintext("- a\n  ***\n- b"), "- a\n---\n\n- b");
        assert_eq!(
            markdown_to_plaintext("- a\n  > quote\n- b"),
            "- a\nquote\n\n- b"
        );
        assert_eq!(
            markdown_to_plaintext("- a\n  <div>\n  foo\n  </div>\n- b"),
            "- a\n<div>\nfoo\n</div>\n\n- b"
        );
        // A block as an item's first content shares the marker line.
        assert_eq!(
            markdown_to_plaintext("- # head\n  - b\n- d"),
            "- head\n\n- b\n\n- d"
        );
        // An empty heading adds no line of its own: the guarded
        // Start already ended the line.
        assert_eq!(markdown_to_plaintext("- a\n  #\n- b"), "- a\n\n- b");
        assert_eq!(
            markdown_to_plaintext("- a\n  #\n  - b\n- d"),
            "- a\n\n- b\n\n- d"
        );
        assert_eq!(
            markdown_to_plaintext("- a\n  # ![](x.png)\n- b"),
            "- a\n\n- b"
        );
        assert_eq!(markdown_to_plaintext("- a\n\n  #\n\n- b"), "- a\n\n- b");
    }

    #[test]
    fn markdown_to_plaintext_pins_spacing_and_literal_passthrough() {
        // Multi-paragraph bodies render as separated lines with no
        // blank line between them; a loose list keeps its blank line.
        assert_eq!(markdown_to_plaintext("para1\n\npara2"), "para1\npara2");
        assert_eq!(markdown_to_plaintext("- one\n\n- two"), "- one\n\n- two");
        // A fenced block renders its code; the info string is dropped.
        assert_eq!(
            markdown_to_plaintext("```rust\nfn main() {}\n```"),
            "fn main() {}"
        );
        // Default parser options: strikethrough, tables and math are
        // not extensions here, so they pass through literally.
        assert_eq!(markdown_to_plaintext("~~struck~~"), "~~struck~~");
        assert_eq!(
            markdown_to_plaintext("| a | b |\n|---|---|\n| c | d |"),
            "| a | b | |---|---| | c | d |"
        );
        assert_eq!(markdown_to_plaintext("$x^2$"), "$x^2$");
        // An autolink keeps its address as the link text; an image
        // keeps its alt text (an empty alt leaves the two spaces
        // around it, which is the current behaviour).
        assert_eq!(
            markdown_to_plaintext("see <https://example.com>"),
            "see https://example.com"
        );
        assert_eq!(
            markdown_to_plaintext("see ![alt](https://example.com/x.png) now"),
            "see alt now"
        );
        assert_eq!(
            markdown_to_plaintext("see ![](https://example.com/x.png) now"),
            "see  now"
        );
        // A blockquote renders as its text; raw HTML passes through
        // unchanged, like `<foo>`.
        assert_eq!(markdown_to_plaintext("> quote\n> more"), "quote more");
        assert_eq!(markdown_to_plaintext("<!-- secret -->"), "<!-- secret -->");
        // A footnote definition is consumed by the parser without
        // the footnotes extension; the reference keeps its number.
        assert_eq!(markdown_to_plaintext("text[^1]\n\n[^1]: note"), "text^1");
        // Known flattening loss, pre-existing: the blank line
        // between a tight nested list and a following paragraph in
        // the same item is not preserved.
        assert_eq!(
            markdown_to_plaintext("- a\n  - b\n\n  after\n- d"),
            "- a\n\n- b\nafter\n\n- d"
        );
    }

    #[test]
    fn history_text_names_the_empty_case() {
        let request = fixture_request();
        let text = render_history_text(&request.id.to_string(), &request.history);
        assert!(text.contains("id: 123"));
        assert!(text.contains("Created request"));
        assert_eq!(render_history_text("42", &[]), "no history for request 42");
    }

    #[test]
    fn diff_text_is_verbatim_but_names_the_empty_case() {
        assert_eq!(
            render_diff_text("42", "--- a/foo\n+++ b/foo\n"),
            "--- a/foo\n+++ b/foo\n"
        );
        assert_eq!(render_diff_text("42", ""), "no diff for request 42");
    }

    #[test]
    fn clap_parses_the_search_flags() {
        // `--reviewer-group` is parsed apart from the public
        // `Search` variant, by the shared command tree, so the
        // variant keeps its exact shape while repeated groups
        // still parse on the search leaf, through the top-level
        // parser — never a global the deeper match could shadow.
        let (cli, flags) = crate::cli::try_parse_cli([
            "geectl",
            "request",
            "search",
            "--state",
            "new",
            "--state",
            "review",
            "--creator",
            "alice",
            "--reviewer-group",
            "factory-maintainers",
            "--reviewer-group",
            "python-maintainers",
            "--with-history",
        ])
        .expect("search parses");
        assert_eq!(
            flags.reviewer_group,
            vec!["factory-maintainers", "python-maintainers"]
        );
        match cli.command {
            Some(crate::cli::Command::Request { command }) => match *command {
                RequestCommand::Search {
                    state,
                    creator,
                    with_history,
                    ..
                } => {
                    assert_eq!(state, vec!["new", "review"]);
                    assert_eq!(creator, vec!["alice"]);
                    assert!(with_history);
                }
                other => panic!("unexpected command: {other:?}"),
            },
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn clap_add_comment_accepts_the_old_body_spelling() {
        let cli =
            TestCli::try_parse_from(["geectl", "add-comment", "42", "--body", "noted"]).unwrap();
        assert!(matches!(
            cli.command,
            RequestCommand::AddComment { body, .. } if body == "noted"
        ));
    }

    #[test]
    fn clap_add_comment_anchor_flags_validate() {
        let cli = TestCli::try_parse_from([
            "geectl",
            "add-comment",
            "42",
            "--body",
            "noted",
            "--target-project",
            "openSUSE:Factory",
            "--target-package",
            "vim",
            "--filename",
            "vim.spec",
            "--diff-line-number",
            "42",
        ])
        .unwrap();
        let RequestCommand::AddComment { anchor, .. } = cli.command else {
            panic!("add-comment parses");
        };
        let anchor = anchor.anchor().unwrap().expect("anchor present");
        assert_eq!(anchor.describe(), "openSUSE:Factory/vim vim.spec:42");
        assert_eq!(
            comment_anchor_json(Some(&anchor))["diff_line_number"],
            json!(42)
        );
    }

    #[test]
    fn clap_parses_the_filing_flags() {
        let cli = TestCli::try_parse_from([
            "geectl",
            "file",
            "--source-project",
            "home:scarabeus_iv:branches:devel:languages:python",
            "--source-package",
            "foo",
            "--target-project",
            "devel:languages:python",
            "--target-package",
            "foo",
            "--description",
            "Submit foo",
            "--changes-entry",
            "- Fix CVE-2026-12345.",
            "--cve",
            "CVE-2026-12345",
            "--cve",
            "CVE-2026-12346",
        ])
        .expect("file parses");
        match cli.command {
            RequestCommand::File { file, .. } => {
                assert_eq!(file.cve, vec!["CVE-2026-12345", "CVE-2026-12346"]);
                assert!(!file.without_cleanup);
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn clap_parses_file_without_a_target() {
        // A bare file names only the source: the target resolves
        // from the recorded devel, and the target package defaults
        // to the source package.
        let cli = TestCli::try_parse_from([
            "geectl",
            "file",
            "--source-project",
            "home:alice:branches:devel:languages:python",
            "--source-package",
            "foo",
            "--description",
            "Submit foo",
            "--changes-entry",
            "- Fix a bug.",
        ])
        .expect("bare file parses");
        match cli.command {
            RequestCommand::File {
                file,
                explicit_target_form,
            } => {
                assert_eq!(file.target_project, None);
                assert_eq!(file.target_package, None);
                assert_eq!(explicit_target_form, "geectl");
            }
            other => panic!("unexpected command: {other:?}"),
        }
        // The osc shim's bare `sr` names its surface with the
        // hidden form flag.
        let cli = TestCli::try_parse_from([
            "geectl",
            "file",
            "--source-project",
            "home:alice:branches:foo",
            "--source-package",
            "foo",
            "--explicit-target-form",
            "osc-sr",
            "--description",
            "Submit foo",
            "--changes-entry",
            "- Fix a bug.",
        ])
        .expect("file with the shim form flag parses");
        match cli.command {
            RequestCommand::File {
                explicit_target_form,
                ..
            } => assert_eq!(explicit_target_form, "osc-sr"),
            other => panic!("unexpected command: {other:?}"),
        }
        // An explicit --target-package alone parses too: it pairs
        // with the resolved target project.
        let cli = TestCli::try_parse_from([
            "geectl",
            "file",
            "--source-project",
            "home:alice:branches:devel:languages:python",
            "--source-package",
            "foo",
            "--target-package",
            "python-foo",
            "--description",
            "Submit foo",
            "--changes-entry",
            "- Fix a bug.",
        ])
        .expect("file with only a target package parses");
        match cli.command {
            RequestCommand::File { file, .. } => {
                assert_eq!(file.target_project, None);
                assert_eq!(file.target_package.as_deref(), Some("python-foo"));
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn clap_parses_the_maintenance_incident_flags() {
        let cli = TestCli::try_parse_from([
            "geectl",
            "file-maintenance-incident",
            "--source-project",
            "home:scarabeus_iv:branches:openSUSE:Maintenance",
            "--source-package",
            "foo",
            "--source-package",
            "bar",
            "--target-project",
            "openSUSE:Maintenance",
            "--release-project",
            "openSUSE:Leap:15.6:Update",
            "--description",
            "Fix foo and bar",
            "--with-cleanup",
        ])
        .expect("file-maintenance-incident parses");
        match cli.command {
            RequestCommand::FileMaintenanceIncident { incident } => {
                assert_eq!(incident.source_package, vec!["foo", "bar"]);
                assert_eq!(
                    incident.release_project.as_deref(),
                    Some("openSUSE:Leap:15.6:Update")
                );
                assert!(incident.with_cleanup);
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn clap_parses_the_maintenance_release_flags() {
        let cli = TestCli::try_parse_from([
            "geectl",
            "file-maintenance-release",
            "--source-project",
            "openSUSE:Maintenance:1234",
            "--source-package",
            "foo.openSUSE_Leap_15.6_Update",
            "--target-project",
            "openSUSE:Leap:15.6:Update",
            "--description",
            "Release foo",
        ])
        .expect("file-maintenance-release parses");
        match cli.command {
            RequestCommand::FileMaintenanceRelease { release } => {
                assert_eq!(
                    release.source_package,
                    vec!["foo.openSUSE_Leap_15.6_Update"]
                );
                assert!(release.target_package.is_empty());
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn clap_parses_the_release_flags() {
        let cli = TestCli::try_parse_from([
            "geectl",
            "file-release",
            "--source-project",
            "home:alice",
            "--source-package",
            "foo",
            "--source-package",
            "bar",
            "--description",
            "Release foo and bar",
        ])
        .expect("file-release parses");
        match cli.command {
            RequestCommand::FileRelease { release } => {
                assert_eq!(release.source_project, "home:alice");
                assert_eq!(release.source_package, vec!["foo", "bar"]);
                assert_eq!(release.description, "Release foo and bar");
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn clap_parses_file_release_without_packages() {
        // No --source-package releases the whole project: the flag
        // is repeatable, not required.
        let cli = TestCli::try_parse_from([
            "geectl",
            "file-release",
            "--source-project",
            "home:alice",
            "--description",
            "Release everything",
        ])
        .expect("file-release without packages parses");
        match cli.command {
            RequestCommand::FileRelease { release } => {
                assert!(release.source_package.is_empty());
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn clap_refuses_the_old_per_command_live_flag() {
        // The leaf defines no `--live` (it is a global on the
        // top-level `Cli`).
        let err = TestCli::try_parse_from(["geectl", "accept", "42", "--live"])
            .expect_err("per-command --live must not parse");
        assert!(err.to_string().contains("unexpected argument"));
    }

    #[test]
    fn clap_accepts_a_changes_entry_starting_with_a_bullet() {
        let cli = TestCli::try_parse_from([
            "geectl",
            "file",
            "--source-project",
            "a",
            "--source-package",
            "b",
            "--target-project",
            "c",
            "--target-package",
            "d",
            "--description",
            "Submit b",
            "--changes-entry",
            "- Fix CVE-2026-12345.",
            "--cve",
            "CVE-2026-12345",
        ])
        .expect("a bullet changes entry parses");
        match cli.command {
            RequestCommand::File { file, .. } => {
                assert_eq!(file.changes_entry, "- Fix CVE-2026-12345.");
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn clap_refuses_conflicting_delete_targets() {
        let err = TestCli::try_parse_from([
            "geectl",
            "file-delete",
            "--target-project",
            "foo",
            "--package",
            "bar",
            "--repository",
            "baz",
        ])
        .expect_err("package and repository conflict");
        assert!(err.to_string().contains("cannot be used with"));
    }

    #[test]
    fn clap_parses_the_add_role_flags() {
        let cli = TestCli::try_parse_from([
            "geectl",
            "file-add-role",
            "--target-project",
            "foo",
            "--target-package",
            "bar",
            "--person",
            "alice",
            "--person-role",
            "maintainer",
            "--group",
            "factory-maintainers",
            "--group-role",
            "maintainer",
            "--description",
            "Grant roles on bar",
        ])
        .expect("file-add-role parses");
        match cli.command {
            RequestCommand::FileAddRole {
                target_project,
                target_package,
                person,
                person_role,
                group,
                group_role,
                description,
            } => {
                assert_eq!(target_project, "foo");
                assert_eq!(target_package.as_deref(), Some("bar"));
                assert_eq!(person.as_deref(), Some("alice"));
                assert_eq!(person_role.as_deref(), Some("maintainer"));
                assert_eq!(group.as_deref(), Some("factory-maintainers"));
                assert_eq!(group_role.as_deref(), Some("maintainer"));
                assert_eq!(description, "Grant roles on bar");
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn clap_refuses_a_person_without_a_role() {
        let err = TestCli::try_parse_from([
            "geectl",
            "file-add-role",
            "--target-project",
            "foo",
            "--person",
            "alice",
            "--description",
            "Grant a role",
        ])
        .expect_err("a person without a role must not parse");
        assert!(err.to_string().contains("required"));
    }

    #[test]
    fn clap_refuses_a_role_without_a_group() {
        let err = TestCli::try_parse_from([
            "geectl",
            "file-add-role",
            "--target-project",
            "foo",
            "--group-role",
            "maintainer",
            "--description",
            "Grant a role",
        ])
        .expect_err("a role without a group must not parse");
        assert!(err.to_string().contains("required"));
    }

    #[test]
    fn clap_refuses_a_final_state_for_change_state() {
        let err = TestCli::try_parse_from(["geectl", "change-state", "42", "superseded"])
            .expect_err("superseded is not a changeable state");
        assert!(err.to_string().contains("invalid value"));
    }

    #[test]
    fn clap_parses_the_osc_request_leaves() {
        let cli = TestCli::try_parse_from(["geectl", "prioritize", "42", "critical"])
            .expect("prioritize parses");
        assert!(matches!(
            cli.command,
            RequestCommand::Prioritize { ref id, ref priority, .. }
                if id == "42" && priority == "critical"
        ));
        let err = TestCli::try_parse_from(["geectl", "prioritize", "42", "urgent"])
            .expect_err("an unknown priority must not parse");
        assert!(err.to_string().contains("invalid value"));

        let cli = TestCli::try_parse_from(["geectl", "wipe", "42", "--confirm-wipe"])
            .expect("wipe parses");
        assert!(matches!(
            cli.command,
            RequestCommand::Wipe {
                confirm_wipe: true,
                ..
            }
        ));
        // Without the flag the leaf still parses: the guard is the
        // library refusal, so the error names the confirmation
        // instead of a clap usage line.
        let cli = TestCli::try_parse_from(["geectl", "wipe", "42"]).expect("wipe parses");
        assert!(matches!(
            cli.command,
            RequestCommand::Wipe {
                confirm_wipe: false,
                ..
            }
        ));

        let cli = TestCli::try_parse_from(["geectl", "set-incident", "42", "7"])
            .expect("set-incident parses");
        assert!(matches!(
            cli.command,
            RequestCommand::SetIncident { incident: 7, .. }
        ));

        let cli = TestCli::try_parse_from(["geectl", "clone", "42"]).expect("clone parses");
        assert!(matches!(cli.command, RequestCommand::Clone { .. }));

        let cli = TestCli::try_parse_from(["geectl", "checkout", "42"]).expect("checkout parses");
        assert!(matches!(cli.command, RequestCommand::Checkout { .. }));

        let cli =
            TestCli::try_parse_from(["geectl", "approve-new", "devel:example", "--package", "foo"])
                .expect("approve-new parses");
        assert!(matches!(
            cli.command,
            RequestCommand::ApproveNew { ref project, package: Some(ref package), .. }
                if project == "devel:example" && package == "foo"
        ));
    }

    #[test]
    fn clap_refuses_final_states_for_change_review_state() {
        for state in ["superseded", "obsoleted"] {
            let err = TestCli::try_parse_from([
                "geectl",
                "change-review-state",
                "42",
                state,
                "--user",
                "Admin",
            ])
            .expect_err("a final state is not a review state change");
            assert!(err.to_string().contains("invalid value"));
        }
    }

    #[test]
    fn state_parsing_accepts_valid_states_and_rejects_garbage() {
        for value in [
            "new",
            "review",
            "accepted",
            "declined",
            "revoked",
            "superseded",
            "deleted",
        ] {
            assert!(parse_state(value).is_ok(), "{value} parses");
        }
        assert!(parse_state("bogus").is_err());
        assert!(parse_state("").is_err());
    }

    #[test]
    fn build_search_keeps_the_default_states_and_honours_named_ones() {
        let search = build_search(
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            false,
            false,
            None,
            None,
        )
        .expect("an empty search builds");
        let expr = search.match_expr().expect("a match builds");
        for state in ["new", "review", "declined"] {
            assert!(expr.contains(state), "default match names {state}: {expr}");
        }
        let search = build_search(
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            vec!["accepted".to_string()],
            Vec::new(),
            Vec::new(),
            false,
            false,
            None,
            None,
        )
        .expect("a state search builds");
        let expr = search.match_expr().expect("a match builds");
        assert!(
            expr.contains("accepted"),
            "named match names accepted: {expr}"
        );
        assert!(
            !expr.contains("declined"),
            "named match drops the default: {expr}"
        );
    }

    #[test]
    fn build_search_passes_reviewer_through() {
        let search = build_search(
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            vec!["alice".to_string()],
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            false,
            false,
            None,
            None,
        )
        .expect("a reviewer search builds");
        assert_eq!(
            search.match_expr().expect("a match builds"),
            "review[@by_user='alice' and @state='new'] and state[@name='new' or @name='review']"
        );
    }

    #[test]
    fn build_search_passes_reviewer_group_through() {
        let search = build_search(
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            vec!["factory-maintainers".to_string()],
            Vec::new(),
            Vec::new(),
            Vec::new(),
            false,
            false,
            None,
            None,
        )
        .expect("a reviewer-group search builds");
        assert_eq!(
            search.match_expr().expect("a match builds"),
            "review[@by_group='factory-maintainers' and @state='new'] and state[@name='new' or @name='review']"
        );
    }

    #[test]
    fn build_search_wires_target_pairs_and_rejects_malformed_targets() {
        let build = |target: Vec<String>| {
            build_search(
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
                target,
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
                false,
                false,
                None,
                None,
            )
        };
        // A named pair reaches `target_pairs`: the match names
        // the exact project/package predicate, never the
        // separate target-project/target-package lists.
        let search = build(vec![
            "openSUSE:Factory/geectl".to_string(),
            "devel:tools/freshcrab".to_string(),
        ])
        .expect("a target search builds");
        let expr = search.match_expr().expect("a match builds");
        assert!(
            expr.contains(
                "(target[@project='openSUSE:Factory' and @package='geectl'] \
                 or target[@project='devel:tools' and @package='freshcrab'])"
            ),
            "exact target pairs in match: {expr}"
        );
        for malformed in ["a/b/c", "/b", "a/", "ab"] {
            let err =
                build(vec![malformed.to_string()]).expect_err("a malformed --target is refused");
            assert_eq!(err.kind(), ErrorKind::InvalidInput);
            assert!(
                err.to_string().contains(&format!(
                    "invalid --target {malformed:?}: expected project/package"
                )),
                "OBS diagnostic for {malformed:?}: {err}"
            );
        }
    }

    #[test]
    fn build_search_passes_reviewer_and_group_through() {
        let search = build_search(
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            vec!["alice".to_string()],
            vec!["factory-maintainers".to_string()],
            Vec::new(),
            Vec::new(),
            Vec::new(),
            false,
            false,
            None,
            None,
        )
        .expect("a reviewer-and-group search builds");
        assert_eq!(
            search.match_expr().expect("a match builds"),
            "review[(@by_user='alice' or @by_group='factory-maintainers') and @state='new'] and state[@name='new' or @name='review']"
        );
    }

    #[test]
    fn clap_accepts_a_comment_starting_with_a_bullet() {
        let cli = TestCli::try_parse_from(["geectl", "accept", "42", "--comment", "- looks good"])
            .expect("a bullet comment parses");
        match cli.command {
            RequestCommand::Accept { comment, .. } => {
                assert_eq!(comment, "- looks good");
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn clap_accepts_a_forward_message_starting_with_a_bullet() {
        let cli = TestCli::try_parse_from(["geectl", "accept", "42", "-m", "- custom entry"])
            .expect("a bullet forward message parses");
        match cli.command {
            RequestCommand::Accept {
                forward_message, ..
            } => {
                assert_eq!(forward_message.as_deref(), Some("- custom entry"));
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn filing_validators_forward_force_and_entries() {
        let registry = filing_validators(true, 2, true);
        assert!(registry.force());
        assert!(registry.overrides().history_rewrite_allowed);
        assert_eq!(registry.entries(), Some(2));
        let registry = filing_validators(false, 1, false);
        assert!(!registry.force());
        assert!(!registry.overrides().history_rewrite_allowed);
        assert_eq!(registry.entries(), Some(1));
    }

    #[test]
    fn forward_validators_carry_the_recorded_override() {
        assert!(forward_validators(true).overrides().history_rewrite_allowed);
        assert!(
            !forward_validators(false)
                .overrides()
                .history_rewrite_allowed
        );
    }

    #[test]
    fn history_rewrite_flag_refuses_without_a_forward_or_submit() {
        // The combinations that judge no tree refuse the
        // recorded override; each flag alone proceeds.
        assert!(refuse_history_rewrite_without_forward(false, true).is_ok());
        assert!(refuse_history_rewrite_without_forward(true, false).is_ok());
        let err = refuse_history_rewrite_without_forward(true, true).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::UnsupportedFlagForBackend);
        assert!(err.context.contains("--no-forward"), "{}", err.context);
        assert!(refuse_history_rewrite_without_submit(true, true).is_ok());
        assert!(refuse_history_rewrite_without_submit(false, false).is_ok());
        let err = refuse_history_rewrite_without_submit(false, true).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::UnsupportedFlagForBackend);
        assert!(err.context.contains("no submit action"), "{}", err.context);
    }

    #[test]
    fn clap_accepts_file_force_and_entries() {
        let cli = TestCli::try_parse_from([
            "geectl",
            "file",
            "--source-project",
            "hardware",
            "--source-package",
            "foo",
            "--target-project",
            "openSUSE:Factory",
            "--description",
            "Update foo",
            "--changes-entry",
            "- Update foo",
            "--without-cleanup",
            "--force",
            "--entries",
            "2",
        ])
        .expect("force and entries parse");
        match cli.command {
            RequestCommand::File { file, .. } => {
                assert!(file.force);
                assert_eq!(file.entries.get(), 2);
            }
            other => panic!("unexpected command: {other:?}"),
        }
        assert!(
            TestCli::try_parse_from([
                "geectl",
                "file",
                "--source-project",
                "hardware",
                "--source-package",
                "foo",
                "--description",
                "Update foo",
                "--changes-entry",
                "- Update foo",
                "--entries",
                "0",
            ])
            .is_err(),
            "zero entries refuses"
        );
    }

    #[test]
    fn clap_accepts_refile_and_multi_action_force_and_entries() {
        let cli = TestCli::try_parse_from([
            "geectl",
            "refile",
            "--source-project",
            "hardware",
            "--source-package",
            "foo",
            "--description",
            "Update foo",
            "--changes-entry",
            "- Update foo",
            "--supersede",
            "42",
            "--force",
            "--entries",
            "3",
        ])
        .expect("refile force and entries parse");
        match cli.command {
            RequestCommand::Refile { file, .. } => {
                assert!(file.force);
                assert_eq!(file.entries.get(), 3);
            }
            other => panic!("unexpected command: {other:?}"),
        }
        let cli = TestCli::try_parse_from([
            "geectl",
            "file-multi-action",
            "--description",
            "Update foo",
            "--action-json",
            "{}",
            "--action-json",
            "{}",
            "--force",
            "--entries",
            "2",
        ])
        .expect("multi-action force and entries parse");
        match cli.command {
            RequestCommand::FileMultiAction { force, entries, .. } => {
                assert!(force);
                assert_eq!(entries.get(), 2);
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn clap_accepts_allow_missing_factory_dep() {
        let cli = TestCli::try_parse_from([
            "geectl",
            "accept",
            "42",
            "--allow-missing-factory-dep",
            "baz",
            "--allow-missing-factory-dep",
            "qux",
        ])
        .expect("allow flags parse");
        match cli.command {
            RequestCommand::Accept {
                allow_missing_factory_dep,
                ..
            } => {
                assert_eq!(allow_missing_factory_dep, ["baz", "qux"]);
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn clap_accept_without_a_forward_message_leaves_it_empty() {
        let cli = TestCli::try_parse_from(["geectl", "accept", "42"])
            .expect("an accept without -m parses");
        match cli.command {
            RequestCommand::Accept {
                forward_message, ..
            } => {
                assert_eq!(forward_message, None);
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn review_text_keeps_a_lone_who_or_when_and_names_no_reviewer() {
        use crate::obs::ReviewState;
        let who_only = RequestReview {
            state: ReviewState::New,
            when: None,
            who: Some("alice".to_string()),
            by_user: None,
            by_group: None,
            by_project: None,
            by_package: None,
            comment: String::new(),
            history: Vec::new(),
        };
        let text = review_text(1, &who_only);
        assert!(text.contains("state new"), "{text}");
        assert!(text.contains("by alice"), "{text}");
        assert!(!text.contains("by  state"), "{text}");
        let when_only = RequestReview {
            state: ReviewState::New,
            when: Some("2010-12-28T00:11:22".to_string()),
            who: None,
            by_user: None,
            by_group: None,
            by_project: None,
            by_package: None,
            comment: String::new(),
            history: Vec::new(),
        };
        let text = review_text(2, &when_only);
        assert!(text.contains("at 2010-12-28T00:11:22"), "{text}");
        assert!(!text.contains("by  state"), "{text}");
    }

    #[test]
    fn show_text_renders_the_accepted_revision_but_not_the_hashes() {
        let request = fixture_request();
        let text = render_request_text(&request);
        assert!(text.contains("accepted rev 5"));
        // The acceptinfo hashes stay in the JSON payload
        // (see the module docs); only the revision renders.
        assert!(!text.contains("deadbeef"));
    }

    #[test]
    fn filed_payload_carries_dry_run_and_plan() {
        let dry_run = DryRun::new(true);
        dry_run.allow("change request 123 state to accepted");
        let payload = filed_payload(
            &None,
            &dry_run,
            |id| json!({ "id": id.map(request_id_json).unwrap_or(Value::Null) }),
        );
        assert_eq!(payload["dry_run"], true);
        assert_eq!(payload["id"], Value::Null);
        let plan = payload["plan"].as_array().expect("plan is present");
        assert_eq!(plan.len(), 1);
    }

    #[test]
    fn parse_create_request_action_reads_each_typed_action() {
        let description = "Update foo and bar";
        let submit = parse_create_request_action(
            1,
            r#"{"type":"submit","source_project":"home:alice","source_package":"foo","target_project":"devel:tools","changes_entry":"- Update.\n","source_rev":"42"}"#,
            description,
        )
        .unwrap();
        assert_eq!(submit.type_name(), "submit");
        assert_eq!(
            submit.describe(),
            "submit home:alice/foo rev 42 -> devel:tools/foo"
        );
        let delete = parse_create_request_action(
            2,
            r#"{"type":"delete","target_project":"devel:tools","package":"old"}"#,
            description,
        )
        .unwrap();
        assert_eq!(delete.describe(), "delete devel:tools/old");
        let add_role = parse_create_request_action(
            3,
            r#"{"type":"add_role","target_project":"devel:tools","person":{"name":"alice","role":"maintainer"}}"#,
            description,
        )
        .unwrap();
        assert_eq!(
            add_role.describe(),
            "add_role person alice as maintainer on devel:tools"
        );
    }

    #[test]
    fn parse_create_request_action_refuses_unknown_fields_and_types() {
        let description = "Update foo";
        for text in [
            // A misspelled field must not file a different action.
            r#"{"type":"submit","source_project":"home:alice","source_package":"foo","target_project":"devel:tools","changes_entry":"- Update.\n","destination_package":"foo"}"#,
            // Maintenance actions keep their dedicated leaves.
            r#"{"type":"maintenance_incident","source_project":"home:alice","source_package":"foo","target_project":"openSUSE:Maintenance"}"#,
            // A delete naming two shapes at once.
            r#"{"type":"delete","target_project":"devel:tools","package":"old","whole_project":true}"#,
            // Not an object at all.
            r#"["submit"]"#,
        ] {
            let err = parse_create_request_action(2, text, description).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidInput, "{text}");
            assert!(err.context.contains("action 2"), "{}", err.context);
        }
    }

    #[test]
    fn parse_also_submit_reads_a_pair_with_an_omitted_target() {
        let also = parse_also_submit(
            1,
            r#"{"source_project":"devel:tools","source_package":"opencode","changes_entry":"- Update to 2.6.4.\n","without_cleanup":true}"#,
            "Update opentui and opencode",
        )
        .unwrap();
        assert_eq!(also.source_project, "devel:tools");
        assert_eq!(also.source_package, "opencode");
        assert_eq!(also.target_project, None);
        assert_eq!(also.target_package, None);
        assert!(also.without_cleanup);
        let also = parse_also_submit(
            2,
            r#"{"source_project":"home:alice","source_package":"foo","target_project":"openSUSE:Factory","target_package":"foo","changes_entry":"- Fix CVE-2026-12345.\n","cves":["CVE-2026-12345"]}"#,
            "Fix foo",
        )
        .unwrap();
        assert_eq!(also.target_project.as_deref(), Some("openSUSE:Factory"));
        assert_eq!(also.cves.len(), 1);
        assert!(!also.without_cleanup);
        assert_eq!(also.source_rev, None);
        // The pair's checked-revision pin rides the object.
        let also = parse_also_submit(
            3,
            r#"{"source_project":"home:alice","source_package":"foo","changes_entry":"- Update.\n","source_rev":"42"}"#,
            "Update foo",
        )
        .unwrap();
        assert_eq!(also.source_rev.as_deref(), Some("42"));
        // A git SHA pin refuses at parse, like the primary pair's.
        let err = parse_also_submit(
            4,
            r#"{"source_project":"home:alice","source_package":"foo","changes_entry":"- Update.\n","source_rev":"0123456789abcdef0123456789abcdef01234567"}"#,
            "Update foo",
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
    }

    #[test]
    fn parse_source_revs_reads_package_revision_pairs() {
        let flags = vec![
            "foo=42".to_string(),
            "bar=0123456789ABCDEF0123456789abcdef".to_string(),
        ];
        assert_eq!(
            parse_source_revs(&flags).unwrap(),
            [("foo", "42"), ("bar", "0123456789ABCDEF0123456789abcdef")]
        );
        for flag in ["42", "=42", "foo=", ""] {
            let err = parse_source_revs(&[flag.to_string()]).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidInput, "{flag:?}");
            assert!(err.context.contains("package=revision"), "{}", err.context);
        }
    }

    #[test]
    fn normalized_source_rev_renders_the_filed_pin() {
        assert_eq!(normalized_source_rev(None), None);
        assert_eq!(normalized_source_rev(Some("+42")).as_deref(), Some("42"));
        assert_eq!(
            normalized_source_rev(Some("0123456789ABCDEF0123456789abcdef")).as_deref(),
            Some("0123456789abcdef0123456789abcdef")
        );
    }

    #[test]
    fn parse_also_submit_refuses_unknown_missing_and_mistyped_fields() {
        for text in [
            // A misspelled field must not file a different pair.
            r#"{"source_project":"home:alice","source_package":"foo","changes_entry":"- Update.\n","destination_project":"devel:tools"}"#,
            // No description of its own: the request carries one.
            r#"{"source_project":"home:alice","source_package":"foo","changes_entry":"- Update.\n","description":"Update foo"}"#,
            // The changes entry is required per pair.
            r#"{"source_project":"home:alice","source_package":"foo"}"#,
            // A CVE the changes entry does not name.
            r#"{"source_project":"home:alice","source_package":"foo","changes_entry":"- Update.\n","cves":["CVE-2026-12345"]}"#,
            // Not an object at all.
            r#"["submit"]"#,
        ] {
            let err = parse_also_submit(3, text, "Update foo").unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidInput, "{text}");
            assert!(err.context.contains("also-submit 3"), "{}", err.context);
        }
    }

    #[test]
    fn file_multi_action_text_names_every_action() {
        let description = "Grant alice the maintainer role on foo and set the bugowner";
        let payload = CreateRequestPayload::new(
            description,
            vec![
                CreateRequestAction::AddRole(
                    AddRolePayload::new(
                        "openSUSE:Factory",
                        Some("foo"),
                        Some(("alice", "maintainer")),
                        None,
                        description,
                    )
                    .unwrap(),
                ),
                CreateRequestAction::SetBugowner(
                    SetBugownerPayload::new(
                        "openSUSE:Factory",
                        Some("foo"),
                        Some("alice"),
                        None,
                        description,
                    )
                    .unwrap(),
                ),
            ],
        )
        .unwrap();
        let outcome = CreateRequestOutcome {
            id: None,
            superseded: Vec::new(),
            freshness: Vec::new(),
            no_recorded_devel: Vec::new(),
            warnings: Vec::new(),
            warnings_skipped: Vec::new(),
            validator_findings: Vec::new(),
            validator_skipped: Vec::new(),
            link_statuses: Vec::new(),
        };
        assert_eq!(
            file_multi_action_text(&payload, &outcome, None),
            "dry-run: would file multi-action request with 2 actions\naction 1: add_role person alice as maintainer on openSUSE:Factory/foo\naction 2: set_bugowner person alice on openSUSE:Factory/foo"
        );
        let json = file_multi_action_json(None, &payload, &outcome, None, &[]);
        assert_eq!(json["actions"][0]["type"], "add_role");
        assert_eq!(json["actions"][1]["type"], "set_bugowner");
        assert_eq!(json["superseded"], Value::Null);
    }

    fn sample_file_args() -> FileArgs {
        FileArgs {
            source_project: "home:alice:branches:test".to_string(),
            source_package: "foo".to_string(),
            target_project: Some("devel:languages:python".to_string()),
            target_package: Some("foo".to_string()),
            description: "Fix a bug".to_string(),
            changes_entry: "- Fix a bug (CVE-2026-1234)".to_string(),
            cve: vec!["CVE-2026-1234".to_string()],
            without_cleanup: false,
            source_rev: None,
            allow_missing_factory_dep: Vec::new(),
            also_submit_json: Vec::new(),
            force: false,
            entries: std::num::NonZeroUsize::new(1).unwrap(),
        }
    }

    #[test]
    fn file_request_text_carries_cves_in_all_four_arms() {
        let file = sample_file_args();
        let cves = parse_cves(&file);
        assert_eq!(
            file_request_text(
                Some("123"),
                None,
                None,
                &file,
                &cves,
                None,
                &[],
                &[],
                &[],
                &[],
                None
            ),
            "filed request 123 for home:alice:branches:test/foo to devel:languages:python/foo (CVE-2026-1234)"
        );
        assert_eq!(
            file_request_text(
                Some("123"),
                Some("122"),
                Some(&["122".to_string()]),
                &file,
                &cves,
                None,
                &[],
                &[],
                &[],
                &[],
                None
            ),
            "filed request 123 for home:alice:branches:test/foo to devel:languages:python/foo (CVE-2026-1234), superseded 122"
        );
        // A filing that supersedes several requests names them all,
        // in supersede order — including a plain file, not only a
        // refile.
        assert_eq!(
            file_request_text(
                Some("123"),
                None,
                Some(&["122".to_string(), "121".to_string()]),
                &file,
                &cves,
                None,
                &[],
                &[],
                &[],
                &[],
                None
            ),
            "filed request 123 for home:alice:branches:test/foo to devel:languages:python/foo (CVE-2026-1234), superseded 122, 121"
        );
        assert_eq!(
            file_request_text(
                None,
                None,
                None,
                &file,
                &cves,
                None,
                &[],
                &[],
                &[],
                &[],
                None
            ),
            "dry-run: would file request for home:alice:branches:test/foo to devel:languages:python/foo (CVE-2026-1234)"
        );
        assert_eq!(
            file_request_text(
                None,
                Some("122"),
                None,
                &file,
                &cves,
                None,
                &[],
                &[],
                &[],
                &[],
                None
            ),
            "dry-run: would file request for home:alice:branches:test/foo to devel:languages:python/foo (CVE-2026-1234) and supersede 122"
        );
        // The CVE ids belong to the new request: the parenthetical
        // rides the coordinates, before the superseded id — it must
        // never read as qualifying the superseded id.
        let refiled = file_request_text(
            Some("123"),
            Some("122"),
            Some(&["122".to_string()]),
            &file,
            &cves,
            None,
            &[],
            &[],
            &[],
            &[],
            None,
        );
        assert!(
            refiled.find("(CVE-2026-1234)").expect("CVE suffix present")
                < refiled
                    .find("superseded 122")
                    .expect("superseded id present"),
            "{refiled}"
        );
        // Lowercase input normalizes to uppercase in the text,
        // matching the filed request.
        let lower = FileArgs {
            cve: vec!["cve-2026-1234".to_string()],
            ..sample_file_args()
        };
        let lower_cves = parse_cves(&lower);
        assert!(
            file_request_text(
                Some("123"),
                None,
                None,
                &lower,
                &lower_cves,
                None,
                &[],
                &[],
                &[],
                &[],
                None
            )
            .contains("(CVE-2026-1234)"),
            "lowercase CVE must render normalized"
        );
        // No CVE claimed: no suffix — the description and the
        // `.changes` entry stay JSON-only (long free text).
        let plain = FileArgs {
            cve: vec![],
            ..sample_file_args()
        };
        assert_eq!(
            file_request_text(
                Some("123"),
                None,
                None,
                &plain,
                &[],
                None,
                &[],
                &[],
                &[],
                &[],
                None
            ),
            "filed request 123 for home:alice:branches:test/foo to devel:languages:python/foo"
        );
        let two = FileArgs {
            cve: vec!["CVE-2026-1234".to_string(), "CVE-2026-5678".to_string()],
            ..sample_file_args()
        };
        let two_cves = parse_cves(&two);
        assert!(
            file_request_text(
                Some("123"),
                None,
                None,
                &two,
                &two_cves,
                None,
                &[],
                &[],
                &[],
                &[],
                None
            )
            .ends_with("(CVE-2026-1234, CVE-2026-5678)"),
            "{}",
            file_request_text(
                Some("123"),
                None,
                None,
                &two,
                &two_cves,
                None,
                &[],
                &[],
                &[],
                &[],
                None
            )
        );
    }

    #[test]
    fn file_request_text_flattens_a_finding_to_one_line() {
        // A finding message carries server spec bytes: a tab, a
        // newline, an escape sequence, and U+2028 all flatten to
        // one terminal-safe line in the live text, never raw.
        let file = sample_file_args();
        let cves = parse_cves(&file);
        let finding = Finding::error(
            "source-entry-unresolved",
            "foo.spec: Source: a\tb\nc\u{1b}[31md\u{2028}e".to_string(),
        );
        let text = file_request_text(
            Some("123"),
            None,
            None,
            &file,
            &cves,
            None,
            &[],
            &[],
            &[finding],
            &[],
            None,
        );
        assert!(
            text.contains("error: source-entry-unresolved: foo.spec: Source: a b c\u{2026}d e"),
            "live text carries the flattened finding: {text}"
        );
        assert!(
            !text.contains("\u{1b}[31m"),
            "no raw escape survives in the live text: {text}"
        );
        assert_eq!(text.lines().count(), 2, "one finding is one line: {text}");
    }

    #[test]
    fn file_request_text_names_a_skipped_freshness_check() {
        // A live filing whose git-backed source could not be
        // freshness-checked says so in the text as well as the
        // payload; a filing with no freshness outcome says
        // nothing.
        let file = sample_file_args();
        let cves = parse_cves(&file);
        assert_eq!(
            file_request_text(
                Some("123"),
                None,
                None,
                &file,
                &cves,
                Some(FreshnessOutcome::SkippedNoToken),
                &[],
                &[],
                &[],
                &[],
                None
            ),
            "filed request 123 for home:alice:branches:test/foo to devel:languages:python/foo (CVE-2026-1234) (freshness check skipped: no Gitea token configured)"
        );
        assert_eq!(
            file_request_text(
                Some("123"),
                None,
                None,
                &file,
                &cves,
                Some(FreshnessOutcome::SkippedNoClient),
                &[],
                &[],
                &[],
                &[],
                None
            ),
            "filed request 123 for home:alice:branches:test/foo to devel:languages:python/foo (CVE-2026-1234) (freshness check skipped: no Gitea client configured)"
        );
        assert_eq!(
            file_request_text(
                Some("123"),
                None,
                None,
                &file,
                &cves,
                None,
                &[],
                &[],
                &[],
                &[],
                None
            ),
            "filed request 123 for home:alice:branches:test/foo to devel:languages:python/foo (CVE-2026-1234)"
        );
    }

    #[test]
    fn file_request_text_appends_no_devel_remediation() {
        let base = "filed request 123 for devel:tools/foo to openSUSE:Factory/foo".to_string();
        assert_eq!(
            append_no_devel_remediation(
                base.clone(),
                Some(
                    "remediation: record the devel project: geectl request file-change-devel --source-project 'devel:tools' --source-package 'foo' --target-project 'openSUSE:Factory' --target-package 'foo' --description 'Record devel:tools as the devel project of openSUSE:Factory/foo' --live"
                )
            ),
            "filed request 123 for devel:tools/foo to openSUSE:Factory/foo\nremediation: record the devel project: geectl request file-change-devel --source-project 'devel:tools' --source-package 'foo' --target-project 'openSUSE:Factory' --target-package 'foo' --description 'Record devel:tools as the devel project of openSUSE:Factory/foo' --live"
        );
        assert_eq!(append_no_devel_remediation(base.clone(), None), base);
    }

    #[test]
    fn no_devel_remediation_line_uses_the_live_and_dry_run_leads() {
        let data = NoRecordedDevel::new("devel:tools", "foo", "openSUSE:Factory", "foo")
            .with_source_git_backed(Some(false));
        assert_eq!(
            no_devel_remediation_line(&data, true),
            "remediation: record the devel project: geectl request file-change-devel --source-project 'devel:tools' --source-package 'foo' --target-project 'openSUSE:Factory' --target-package 'foo' --description 'Record devel:tools as the devel project of openSUSE:Factory/foo' --live"
        );
        assert!(
            no_devel_remediation_line(&data, false).starts_with(
                "remediation: record the devel project first: geectl request file-change-devel"
            ),
            "{}",
            no_devel_remediation_line(&data, false)
        );
    }

    /// Split a rendered command into argv words, honouring single
    /// quotes the way a POSIX shell does: `'...'` quotes literally,
    /// and `'\''` inside quotes is a literal single quote.
    fn shell_split(command: &str) -> Vec<String> {
        let mut words = Vec::new();
        let mut word = String::new();
        let mut quoted = false;
        let mut in_word = false;
        let mut chars = command.chars();
        while let Some(c) = chars.next() {
            match c {
                '\'' if !quoted => {
                    quoted = true;
                    in_word = true;
                }
                '\'' => quoted = false,
                '\\' if !quoted => {
                    if let Some(next) = chars.next() {
                        word.push(next);
                        in_word = true;
                    }
                }
                c if c.is_whitespace() && !quoted => {
                    if in_word {
                        words.push(std::mem::take(&mut word));
                        in_word = false;
                    }
                }
                c => {
                    word.push(c);
                    in_word = true;
                }
            }
        }
        if in_word {
            words.push(word);
        }
        words
    }

    #[test]
    fn shell_split_handles_single_quotes() {
        assert_eq!(shell_split("a 'b c' d"), vec!["a", "b c", "d"]);
        assert_eq!(shell_split("'a'\\''b'"), vec!["a'b"]);
    }

    #[test]
    fn rendered_change_devel_command_parses_as_file_change_devel() {
        // The exact argv the remediation renders parses with the
        // real top-level clap definition — including the global
        // `--live` trailing the subcommand — and yields the
        // coordinates it was rendered from.
        for data in [
            NoRecordedDevel::new("devel:tools", "foo", "openSUSE:Factory", "foo"),
            NoRecordedDevel::new(
                "home:alice:branches:openSUSE:Factory",
                "foo",
                "openSUSE:Factory",
                "foo",
            ),
        ] {
            let argv = shell_split(&change_devel_command(&data));
            let cli = crate::cli::Cli::try_parse_from(argv).expect("rendered command parses");
            assert!(cli.live, "rendered command carries --live");
            let expected_description = match data.proposed_devel_project() {
                Some(proposed) => format!(
                    "Record {proposed} as the devel project of {}/{}",
                    data.target_project,
                    data.target_package
                        .as_deref()
                        .unwrap_or("<factory-package>")
                ),
                None => format!(
                    "Record the devel project of {}/{}",
                    data.target_project,
                    data.target_package
                        .as_deref()
                        .unwrap_or("<factory-package>")
                ),
            };
            match cli.command {
                Some(crate::cli::Command::Request { command }) => match *command {
                    RequestCommand::FileChangeDevel {
                        source_project,
                        source_package,
                        target_project,
                        target_package,
                        description,
                    } => {
                        assert_eq!(
                            source_project,
                            data.proposed_devel_project().unwrap_or("<devel-project>")
                        );
                        assert_eq!(source_package, data.source_package);
                        assert_eq!(target_project, data.target_project);
                        assert_eq!(Some(target_package), data.target_package);
                        assert_eq!(description, expected_description);
                    }
                    other => panic!("unexpected request command: {other:?}"),
                },
                other => panic!("unexpected top-level command: {other:?}"),
            }
        }
    }

    #[test]
    fn rendered_refile_command_parses_as_refile() {
        // The exact argv the staleness refile renders parses with
        // the real top-level clap definition — including the global
        // `--live` trailing the subcommand — and yields the
        // coordinates it was rendered from. Cleanup follows the
        // action options: update (or none) keeps the source, even
        // from a branch subproject; cleanup deletes it, even from
        // a plain home:<user> source.
        for (source_project, sourceupdate, without_cleanup) in [
            ("home:alice", None, true),
            (
                "home:alice:branches:devel:example",
                Some(crate::obs::SourceUpdate::Update),
                true,
            ),
            ("home:alice", Some(crate::obs::SourceUpdate::Cleanup), false),
            (
                "home:alice:branches:foo",
                Some(crate::obs::SourceUpdate::Cleanup),
                false,
            ),
        ] {
            let command = refile_command(
                42,
                source_project,
                "foo",
                Some("devel:example"),
                Some("foo"),
                SubmitOptions {
                    sourceupdate,
                    updatelink: false,
                    makeoriginolder: false,
                },
            )
            .expect("refile path exists");
            let argv = shell_split(&command);
            let cli = crate::cli::Cli::try_parse_from(argv).expect("rendered command parses");
            assert!(cli.live, "rendered command carries --live");
            match cli.command {
                Some(crate::cli::Command::Request { command }) => match *command {
                    RequestCommand::Refile { file, supersede } => {
                        assert_eq!(file.source_project, source_project);
                        assert_eq!(file.source_package, "foo");
                        assert_eq!(file.target_project.as_deref(), Some("devel:example"));
                        assert_eq!(file.target_package.as_deref(), Some("foo"));
                        assert_eq!(file.description, "MSG");
                        assert_eq!(file.changes_entry, "MSG");
                        assert_eq!(file.without_cleanup, without_cleanup);
                        assert_eq!(supersede, "42");
                    }
                    other => panic!("unexpected request command: {other:?}"),
                },
                other => panic!("unexpected top-level command: {other:?}"),
            }
        }
    }

    #[test]
    fn rendered_refile_maintenance_incident_command_parses_as_refile() {
        // The exact argv a stale maintenance incident renders parses
        // with the real top-level clap definition — every package,
        // the release project when the incident names one, the
        // cleanup choice, the supersede id, and the global
        // `--live` trailing the subcommand.
        for with_cleanup in [false, true] {
            for release_project in [None, Some("openSUSE:Backports:SLE-15-SP7:Update")] {
                let command = refile_maintenance_incident_command(
                    42,
                    "home:alice",
                    &["foo".to_string(), "bar".to_string()],
                    "openSUSE:Maintenance",
                    release_project,
                    with_cleanup,
                );
                let argv = shell_split(&command);
                let cli = crate::cli::Cli::try_parse_from(argv).expect("rendered command parses");
                assert!(cli.live, "rendered command carries --live");
                match cli.command {
                    Some(crate::cli::Command::Request { command }) => match *command {
                        RequestCommand::RefileMaintenanceIncident {
                            incident,
                            supersede,
                        } => {
                            assert_eq!(incident.source_project, "home:alice");
                            assert_eq!(incident.source_package, ["foo", "bar"]);
                            assert_eq!(incident.target_project, "openSUSE:Maintenance");
                            assert_eq!(incident.release_project.as_deref(), release_project);
                            assert_eq!(incident.description, "MSG");
                            assert_eq!(incident.with_cleanup, with_cleanup);
                            assert_eq!(supersede, "42");
                        }
                        other => panic!("unexpected request command: {other:?}"),
                    },
                    other => panic!("unexpected top-level command: {other:?}"),
                }
            }
        }
    }

    #[test]
    fn forward_refusal_remediation_parses_as_file_change_devel() {
        // The forward refusal renders its remediation through the
        // same builder, with the refusal's own lead-in: strip the
        // lead, and the remaining argv parses with the real
        // top-level clap definition, yielding the coordinates the
        // refusal was rendered from.
        use crate::obs::payload::change_devel_remediation;
        for (lead, data) in [
            (
                "record the devel project first:",
                NoRecordedDevel::new("devel:tools", "foo", "openSUSE:Factory", "foo")
                    .with_source_git_backed(Some(false)),
            ),
            (
                "change the devel project:",
                NoRecordedDevel::new("devel:tools", "foo", "openSUSE:Factory", "foo")
                    .with_source_git_backed(Some(false)),
            ),
            (
                "record the devel project first:",
                NoRecordedDevel::new(
                    "home:alice:branches:openSUSE:Factory",
                    "foo",
                    "openSUSE:Factory",
                    "foo",
                )
                .with_source_git_backed(Some(false)),
            ),
        ] {
            let remediation = change_devel_remediation(&data, lead);
            let command = remediation
                .strip_prefix(lead)
                .expect("remediation starts with its lead")
                .trim_start();
            let argv = shell_split(command);
            let cli = crate::cli::Cli::try_parse_from(argv).expect("remediation argv parses");
            assert!(cli.live, "remediation argv carries --live");
            match cli.command {
                Some(crate::cli::Command::Request { command }) => match *command {
                    RequestCommand::FileChangeDevel {
                        source_project,
                        source_package,
                        target_project,
                        target_package,
                        description,
                    } => {
                        assert_eq!(
                            source_project,
                            data.proposed_devel_project().unwrap_or("<devel-project>")
                        );
                        assert_eq!(source_package, data.source_package);
                        assert_eq!(target_project, data.target_project);
                        assert_eq!(Some(target_package), data.target_package);
                        assert_eq!(
                            description,
                            match data.proposed_devel_project() {
                                Some(proposed) => format!(
                                    "Record {proposed} as the devel project of {}/{}",
                                    data.target_project,
                                    data.target_package
                                        .as_deref()
                                        .unwrap_or("<factory-package>")
                                ),
                                None => format!(
                                    "Record the devel project of {}/{}",
                                    data.target_project,
                                    data.target_package
                                        .as_deref()
                                        .unwrap_or("<factory-package>")
                                ),
                            }
                        );
                    }
                    other => panic!("unexpected request command: {other:?}"),
                },
                other => panic!("unexpected top-level command: {other:?}"),
            }
        }
    }

    #[test]
    fn forward_action_json_and_text_carry_the_remediation_as_its_own_field() {
        let action = ForwardActionResult::Skipped {
            source: "devel:languages:python/foo".to_string(),
            reason: "openSUSE:Factory/foo records no devel for devel:languages:python/foo"
                .to_string(),
            no_recorded_devel: Some(
                NoRecordedDevel::new("devel:languages:python", "foo", "openSUSE:Factory", "foo")
                    .with_source_git_backed(Some(false)),
            ),
        };
        let dry_run = DryRun::new(false);
        let value = forward_action_json(&action, &dry_run);
        assert_eq!(value["outcome"], "skipped");
        assert_eq!(
            value["reason"],
            "openSUSE:Factory/foo records no devel for devel:languages:python/foo"
        );
        assert!(
            value["no_recorded_devel_remediation"]
                .as_str()
                .unwrap()
                .starts_with("record the devel project: geectl request file-change-devel"),
            "{value}"
        );
        assert!(
            forward_action_text(&action, &dry_run).ends_with(
                "remediation: record the devel project: geectl request file-change-devel --source-project 'devel:languages:python' --source-package 'foo' --target-project 'openSUSE:Factory' --target-package 'foo' --description 'Record devel:languages:python as the devel project of openSUSE:Factory/foo' --live"
            ),
            "{}",
            forward_action_text(&action, &dry_run)
        );
        // A skip with no coordinates carries no remediation.
        let plain = ForwardActionResult::Skipped {
            source: "devel:languages:python/foo".to_string(),
            reason: "the action names no target project".to_string(),
            no_recorded_devel: None,
        };
        assert_eq!(
            forward_action_json(&plain, &dry_run)["no_recorded_devel_remediation"],
            serde_json::Value::Null
        );
        assert_eq!(
            forward_action_text(&plain, &dry_run),
            "skipped devel:languages:python/foo: the action names no target project"
        );
        // Unknown Factory coordinates name the intended
        // package, never a guessed command target.
        let unknown = ForwardActionResult::Skipped {
            source: "devel:languages:python/python-foo".to_string(),
            reason:
                "no openSUSE:Factory package records devel for devel:languages:python/python-foo"
                    .to_string(),
            no_recorded_devel: Some(
                NoRecordedDevel::unknown_factory_package(
                    "devel:languages:python",
                    "python-foo",
                    vec!["foo".to_string()],
                )
                .with_source_git_backed(Some(false)),
            ),
        };
        let value = forward_action_json(&unknown, &dry_run);
        let remediation = value["no_recorded_devel_remediation"].as_str().unwrap();
        assert!(
            remediation.contains("name the intended openSUSE:Factory package explicitly")
                && remediation.contains("openSUSE:Factory/foo")
                && !remediation.contains("file-change-devel")
                && !remediation.contains("openSUSE:Factory/python-foo"),
            "{value}"
        );
        // In dry-run the same skip names the command with the
        // before-filing lead-in.
        let planned = DryRun::new(true);
        assert!(
            forward_action_json(&action, &planned)["no_recorded_devel_remediation"]
                .as_str()
                .unwrap()
                .starts_with("record the devel project first: geectl request file-change-devel"),
            "{}",
            forward_action_json(&action, &planned)
        );
    }
    #[test]
    fn forward_json_and_text_carry_the_validator_findings() {
        let finding = Finding::warning(
            "copyright-holder-removed",
            "dropped copyright holder Ioda-Net Sàrl … Bruno Friedmann from foo.spec".to_string(),
        );
        let skipped =
            "skipped: entry-author-matches-submitter: no submitter identity resolved".to_string();
        let result = ForwardResult {
            id: 1398492,
            actions: vec![ForwardActionResult::Forwarded {
                source: "devel:languages:python/foo".to_string(),
                target: "openSUSE:Factory/foo".to_string(),
                new_id: Some("1400001".to_string()),
                validator_findings: vec![finding.clone()],
                validator_skipped: vec![skipped.clone()],
            }],
            validator_findings: vec![finding],
            validator_skipped: vec![skipped],
        };
        let dry_run = DryRun::new(false);
        let value = forward_json(&result, &dry_run);
        assert_eq!(
            value["validator_findings"][0]["rule"],
            "copyright-holder-removed"
        );
        assert_eq!(
            value["actions"][0]["validator_findings"][0]["message"],
            "dropped copyright holder Ioda-Net Sàrl … Bruno Friedmann from foo.spec"
        );
        assert!(
            value["validator_skipped"][0]
                .as_str()
                .unwrap()
                .contains("entry-author-matches-submitter"),
            "{value}"
        );
        let text = forward_text(&result, &dry_run);
        assert!(
            text.contains("warning: copyright-holder-removed: dropped copyright holder"),
            "live text carries the finding: {text}"
        );
        assert!(
            text.contains("skipped: entry-author-matches-submitter:"),
            "live text carries the skipped rule: {text}"
        );
        // Dry-run: the would-forward lines stay bare — the
        // finding rides the dry-run plan, not the text.
        let planned = DryRun::new(true);
        let dry = forward_text(&result, &planned);
        assert!(
            !dry.contains("copyright-holder-removed"),
            "dry-run text stays bare: {dry}"
        );
        // The JSON carries the report in either mode.
        let dry_value = forward_json(&result, &planned);
        assert_eq!(
            dry_value["validator_findings"][0]["rule"],
            "copyright-holder-removed"
        );
    }

    #[test]
    fn forward_text_flattens_a_finding_to_one_line() {
        // Same hostile finding through the forward text: one
        // flattened line, never raw bytes on the terminal.
        let finding = Finding::error(
            "source-entry-unresolved",
            "foo.spec: Source: a\tb\nc\u{1b}[31md\u{2028}e".to_string(),
        );
        let result = ForwardResult {
            id: 1398492,
            actions: vec![ForwardActionResult::Forwarded {
                source: "devel:languages:python/foo".to_string(),
                target: "openSUSE:Factory/foo".to_string(),
                new_id: Some("1400001".to_string()),
                validator_findings: vec![finding.clone()],
                validator_skipped: vec![],
            }],
            validator_findings: vec![finding],
            validator_skipped: vec![],
        };
        let dry_run = DryRun::new(false);
        let text = forward_text(&result, &dry_run);
        assert!(
            text.contains("error: source-entry-unresolved: foo.spec: Source: a b c\u{2026}d e"),
            "live text carries the flattened finding: {text}"
        );
        assert!(
            !text.contains("\u{1b}[31m"),
            "no raw escape survives in the live text: {text}"
        );
    }

    #[test]
    fn forward_json_strips_and_text_flattens_a_hostile_skipped_string() {
        // A skipped reason interpolates server-served values, so a
        // hostile file name carries bidi and zero-width bytes into
        // the string: the JSON strips them silently and the text
        // flattens the string to one line.
        let skipped =
            "skipped: changelog: file foo\u{202e}\u{200b}bar.changes\ninjected".to_string();
        let result = ForwardResult {
            id: 1398492,
            actions: vec![ForwardActionResult::Forwarded {
                source: "devel:languages:python/foo".to_string(),
                target: "openSUSE:Factory/foo".to_string(),
                new_id: Some("1400001".to_string()),
                validator_findings: vec![],
                validator_skipped: vec![skipped.clone()],
            }],
            validator_findings: vec![],
            validator_skipped: vec![skipped],
        };
        let dry_run = DryRun::new(false);
        let value = forward_json(&result, &dry_run);
        for slot in [
            value["validator_skipped"][0].as_str().unwrap(),
            value["actions"][0]["validator_skipped"][0]
                .as_str()
                .unwrap(),
        ] {
            assert!(!slot.contains("\u{202e}"), "bidi survives into JSON");
            assert!(!slot.contains("\u{200b}"), "zero-width survives into JSON");
            assert!(slot.contains("foobar.changes"), "readable tail survives");
        }
        let text = forward_text(&result, &dry_run);
        assert!(
            text.contains("skipped: changelog: file foo\u{2026}bar.changes injected"),
            "live text carries the flattened skip"
        );
    }

    #[test]
    fn file_request_text_flattens_a_hostile_skipped_string() {
        let file = sample_file_args();
        let cves = parse_cves(&file);
        let skipped =
            vec!["skipped: changelog: file foo\u{202e}\u{200b}bar.changes\ninjected".to_string()];
        let text = file_request_text(
            Some("123"),
            None,
            None,
            &file,
            &cves,
            None,
            &[],
            &[],
            &[],
            &skipped,
            None,
        );
        assert!(
            text.contains("skipped: changelog: file foo\u{2026}bar.changes injected"),
            "live text carries the flattened skip"
        );
    }

    fn file_args_for_target(source_project: &str, source_package: &str) -> FileArgs {
        FileArgs {
            source_project: source_project.to_string(),
            source_package: source_package.to_string(),
            target_project: None,
            target_package: None,
            description: "headline".to_string(),
            changes_entry: "- change".to_string(),
            cve: vec![],
            without_cleanup: false,
            source_rev: None,
            allow_missing_factory_dep: vec![],
            also_submit_json: vec![],
            force: false,
            entries: std::num::NonZeroUsize::new(1).unwrap(),
        }
    }

    #[test]
    fn explicit_target_hint_names_the_caller_surface_form() {
        // The osc shim's bare `sr` refusal names the positional
        // form it takes; every other caller names the flag.
        assert_eq!(
            explicit_target_hint("osc-sr", false),
            "pass the target explicitly (`sr DESTPRJ [DESTPKG]`)"
        );
        assert_eq!(
            explicit_target_hint("geectl", false),
            "pass --target-project explicitly"
        );
        // A devel source whose Factory package can carry
        // another name must name the package in every form.
        assert_eq!(
            explicit_target_hint("osc-sr", true),
            "pass the target explicitly (`sr DESTPRJ DESTPKG`)"
        );
        assert_eq!(
            explicit_target_hint("geectl", true),
            "pass --target-project and --target-package explicitly"
        );
        assert_eq!(
            explicit_target_hint("also-submit", true),
            "name target_project and target_package in its --also-submit-json object"
        );
        assert_eq!(
            explicit_target_hint("also-submit", false),
            "name target_project in its --also-submit-json object"
        );
    }

    #[test]
    fn resolve_submit_target_explicit_project_wins() {
        // Explicit flags win: no devel lookup happens at all, so
        // the client carries no canned response.
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let mut file = file_args_for_target("home:alice:branches:foo", "foo");
        file.target_project = Some("devel:languages:python".to_string());
        assert_eq!(
            resolve_submit_target(
                &client,
                &file.source_project,
                &file.source_package,
                file.target_project.as_deref(),
                file.target_package.as_deref(),
                "geectl",
            )
            .unwrap(),
            ("devel:languages:python".to_string(), "foo".to_string())
        );
    }

    #[test]
    fn resolve_submit_target_explicit_package_wins() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let mut file = file_args_for_target("home:alice:branches:foo", "foo");
        file.target_project = Some("devel:languages:python".to_string());
        file.target_package = Some("bar".to_string());
        assert_eq!(
            resolve_submit_target(
                &client,
                &file.source_project,
                &file.source_package,
                file.target_project.as_deref(),
                file.target_package.as_deref(),
                "geectl",
            )
            .unwrap(),
            ("devel:languages:python".to_string(), "bar".to_string())
        );
    }

    #[test]
    fn resolve_submit_target_defaults_to_the_recorded_devel_pair() {
        // A branch source defaults to the recorded devel project
        // and package of its package in Factory.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
            "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:languages:python\" package=\"python-foo\"/></package>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let file = file_args_for_target("home:alice:branches:devel:languages:python", "foo");
        assert_eq!(
            resolve_submit_target(
                &client,
                &file.source_project,
                &file.source_package,
                file.target_project.as_deref(),
                file.target_package.as_deref(),
                "geectl",
            )
            .unwrap(),
            (
                "devel:languages:python".to_string(),
                "python-foo".to_string()
            )
        );
    }

    #[test]
    fn resolve_submit_target_returns_factory_for_the_recorded_devel() {
        // The source IS the recorded devel project and package:
        // the target is Factory, never the source itself. No
        // recorded hop names a second, git-backed Factory
        // package.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:languages:python\" package=\"foo\"/></package>",
            )
            .with_get(
                &history_search_url("devel:languages:python", "foo"),
                "<collection matches=\"0\"></collection>",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let file = file_args_for_target("devel:languages:python", "foo");
        assert_eq!(
            resolve_submit_target(
                &client,
                &file.source_project,
                &file.source_package,
                file.target_project.as_deref(),
                file.target_package.as_deref(),
                "geectl",
            )
            .unwrap(),
            ("openSUSE:Factory".to_string(), "foo".to_string())
        );
    }

    #[test]
    fn resolve_submit_target_target_package_overrides_the_recorded_package() {
        // The record is read for the explicit target package: the
        // fixture stubs Factory/bar, not Factory/foo, and the explicit
        // package still overrides the recorded one.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/openSUSE:Factory/bar/_meta",
            "<package name=\"bar\" project=\"openSUSE:Factory\"><devel project=\"devel:languages:python\" package=\"python-foo\"/></package>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let mut file = file_args_for_target("home:alice:branches:devel:languages:python", "foo");
        file.target_package = Some("bar".to_string());
        assert_eq!(
            resolve_submit_target(
                &client,
                &file.source_project,
                &file.source_package,
                file.target_project.as_deref(),
                file.target_package.as_deref(),
                "geectl",
            )
            .unwrap(),
            ("devel:languages:python".to_string(), "bar".to_string())
        );
    }

    #[test]
    fn resolve_submit_target_reads_the_record_for_the_explicit_target_package() {
        // A rename keeps its Factory name: the source package is
        // `python-foo`, the Factory package is `foo`. The explicit
        // target package names the Factory package, so the record is
        // read for `foo` — reading it for the source name would 404
        // and refuse a filing the record supports.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
            "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:languages:python\" package=\"python-foo\"/></package>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let mut file =
            file_args_for_target("home:alice:branches:devel:languages:python", "python-foo");
        file.target_package = Some("foo".to_string());
        assert_eq!(
            resolve_submit_target(
                &client,
                &file.source_project,
                &file.source_package,
                file.target_project.as_deref(),
                file.target_package.as_deref(),
                "geectl",
            )
            .unwrap(),
            ("devel:languages:python".to_string(), "foo".to_string())
        );
    }

    #[test]
    fn resolve_submit_target_refuses_without_a_recorded_devel() {
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"></package>",
            )
            .with_get(
                crate::obs::devel_packages::DEVEL_PACKAGES_URL,
                "qux devel:tools\n",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let file = file_args_for_target("home:alice:branches:foo", "foo");
        let err = resolve_submit_target(
            &client,
            &file.source_project,
            &file.source_package,
            file.target_project.as_deref(),
            file.target_package.as_deref(),
            "geectl",
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.context.contains(
                "no recorded devel project for openSUSE:Factory/foo for home:alice:branches:foo/foo"
            ),
            "context: {}",
            err.context
        );
        // The git-backed status was never probed here, so the
        // remediation names neither the change-devel command
        // nor the git file.
        assert!(
            err.remediation().contains("could not be determined"),
            "remediation: {}",
            err.remediation()
        );
        assert!(
            !err.remediation().contains("file-change-devel"),
            "remediation: {}",
            err.remediation()
        );
    }

    #[test]
    fn resolve_submit_target_refusal_names_the_explicit_target_package() {
        // The refusal names the lookup key: the Factory package
        // actually looked up, not the source name — on a rename the
        // two differ, and the context names the Factory package.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"></package>",
            )
            .with_get(
                crate::obs::devel_packages::DEVEL_PACKAGES_URL,
                "qux devel:tools\n",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let mut file =
            file_args_for_target("home:alice:branches:devel:languages:python", "python-foo");
        file.target_package = Some("foo".to_string());
        let err = resolve_submit_target(
            &client,
            &file.source_project,
            &file.source_package,
            file.target_project.as_deref(),
            file.target_package.as_deref(),
            "geectl",
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.context
                .contains("no recorded devel project for openSUSE:Factory/foo"),
            "context: {}",
            err.context
        );
        // The git-backed status was never probed here, so the
        // remediation names the checked source, not the target —
        // and neither the change-devel command nor the git file.
        assert!(
            err.remediation().contains("could not be determined"),
            "remediation: {}",
            err.remediation()
        );
        assert!(
            err.remediation()
                .contains("home:alice:branches:devel:languages:python/python-foo"),
            "remediation: {}",
            err.remediation()
        );
        assert!(
            !err.remediation().contains("file-change-devel"),
            "remediation: {}",
            err.remediation()
        );
    }

    #[test]
    fn resolve_submit_target_defaults_a_renamed_devel_to_its_factory_package() {
        // No target named: the renamed devel package resolves
        // to the Factory package recording it, never to a new
        // Factory package under the devel name.
        let http = FakeHttp::new()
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
                "<collection matches=\"1\"><package name=\"foo\" project=\"openSUSE:Factory\"/></collection>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:languages:python\" package=\"python-foo\"/></package>",
            )
            .with_get(
                &history_search_url("devel:languages:python", "python-foo"),
                "<collection matches=\"0\"></collection>",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let file = file_args_for_target("devel:languages:python", "python-foo");
        assert_eq!(
            resolve_submit_target(
                &client,
                &file.source_project,
                &file.source_package,
                file.target_project.as_deref(),
                file.target_package.as_deref(),
                "geectl",
            )
            .unwrap(),
            ("openSUSE:Factory".to_string(), "foo".to_string())
        );
    }

    #[test]
    fn resolve_submit_target_refusal_for_a_devel_source_names_no_guessed_factory_package() {
        // No Factory package records the devel source: the
        // refusal must not steer the filer to a new Factory
        // package under the devel name. It names the explicit
        // target package instead, and the remediation records
        // the devel for the intended Factory package.
        let http = FakeHttp::new()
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
                "<collection matches=\"0\"></collection>",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let file = file_args_for_target("devel:languages:python", "python-foo");
        let err = resolve_submit_target(
            &client,
            &file.source_project,
            &file.source_package,
            file.target_project.as_deref(),
            file.target_package.as_deref(),
            "geectl",
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.context.contains("--target-package"),
            "context: {}",
            err.context
        );
        assert!(
            !err.context.contains("openSUSE:Factory/python-foo"),
            "context: {}",
            err.context
        );
        assert!(
            !err.remediation().contains("file-change-devel"),
            "remediation: {}",
            err.remediation()
        );
        assert!(
            !err.remediation().contains("openSUSE:Factory/python-foo"),
            "remediation: {}",
            err.remediation()
        );
        assert!(
            err.remediation().contains("intended"),
            "remediation: {}",
            err.remediation()
        );
    }

    #[test]
    fn resolve_submit_target_explicit_package_equal_to_the_source_is_not_diverted() {
        // Explicit --target-package equal to the source name,
        // no target project: Factory `foo` records the source
        // as its devel and no Factory package carries the
        // devel name. The explicit name is the lookup key, so
        // the filing refuses for want of a record instead of
        // resolving through the reverse lookup to a new
        // `openSUSE:Factory/python-foo`.
        let http = FakeHttp::new()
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
                "<collection matches=\"1\"><package name=\"foo\" project=\"openSUSE:Factory\"/></collection>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:languages:python\" package=\"python-foo\"/></package>",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let mut file = file_args_for_target("devel:languages:python", "python-foo");
        file.target_package = Some("python-foo".to_string());
        let err = resolve_submit_target(
            &client,
            &file.source_project,
            &file.source_package,
            file.target_project.as_deref(),
            file.target_package.as_deref(),
            "geectl",
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.context
                .contains("no recorded devel project for openSUSE:Factory/python-foo"),
            "context: {}",
            err.context
        );
        assert!(
            err.context.contains("--target-project"),
            "context: {}",
            err.context
        );
    }

    #[test]
    fn resolve_submit_target_several_dependents_refusal_requires_the_package_in_every_form() {
        // Several Factory packages record the devel source:
        // the refusal names them and requires the target
        // package explicitly in every caller form — naming
        // only the project would default the package to the
        // devel name and file a new Factory package under it.
        for form in ["geectl", "osc-sr", "also-submit"] {
            let http = FakeHttp::new()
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
                    "<collection matches=\"2\"><package name=\"foo\" project=\"openSUSE:Factory\"/><package name=\"bar\" project=\"openSUSE:Factory\"/></collection>",
                )
                .with_get(
                    "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                    "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:languages:python\" package=\"python-foo\"/></package>",
                )
                .with_get(
                    "https://api.opensuse.org/source/openSUSE:Factory/bar/_meta",
                    "<package name=\"bar\" project=\"openSUSE:Factory\"><devel project=\"devel:languages:python\" package=\"python-foo\"/></package>",
                );
            let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
            let file = file_args_for_target("devel:languages:python", "python-foo");
            let err = resolve_submit_target(
                &client,
                &file.source_project,
                &file.source_package,
                file.target_project.as_deref(),
                file.target_package.as_deref(),
                form,
            )
            .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidInput, "form {form}");
            assert!(
                err.context.contains("bar") && err.context.contains("foo"),
                "form {form} context: {}",
                err.context
            );
            assert!(
                err.context.contains(explicit_target_hint(form, true)),
                "form {form} context: {}",
                err.context
            );
        }
    }

    #[test]
    fn file_request_json_carries_normalized_cves() {
        let file = sample_file_args();
        let cves = parse_cves(&file);
        let filed = FiledRequest {
            id: "123".to_string(),
            superseded: vec!["122".to_string()],
            no_recorded_devel: None,
            freshness: FreshnessOutcome::SkippedNoClient,
        };
        let value = file_request_json(
            Some("123"),
            Some(&filed),
            &file,
            &cves,
            None,
            &[],
            &[],
            &[],
            &[],
            None,
        );
        assert_eq!(value["id"], json!(123));
        assert_eq!(value["superseded"], json!([122]));
        assert_eq!(value["freshness"], "skipped_no_client");
        // No superseded requests: an empty array, not null — the
        // open requests were read and there were none.
        let empty = FiledRequest {
            id: "123".to_string(),
            superseded: vec![],
            no_recorded_devel: None,
            freshness: FreshnessOutcome::SkippedNoClient,
        };
        assert_eq!(
            file_request_json(
                Some("123"),
                Some(&empty),
                &file,
                &cves,
                None,
                &[],
                &[],
                &[],
                &[],
                None
            )["superseded"],
            json!([])
        );
        assert_eq!(
            file_request_json(
                Some("123"),
                Some(&empty),
                &file,
                &cves,
                None,
                &[],
                &[],
                &[],
                &[],
                None
            )["freshness"],
            "skipped_no_client"
        );
        // A dry-run id of None reads as null, and so do the
        // superseded ids — the open requests are unknown there.
        assert_eq!(
            file_request_json(None, None, &file, &cves, None, &[], &[], &[], &[], None)["superseded"],
            serde_json::Value::Null
        );
        assert_eq!(value["source_project"], "home:alice:branches:test");
        assert_eq!(value["target_project"], "devel:languages:python");
        assert_eq!(value["cve"], json!(["CVE-2026-1234"]));
        assert_eq!(value["without_cleanup"], false);
        // The Factory target recorded no devel project: the JSON
        // carries the remediation value in live mode.
        let data = NoRecordedDevel::new("devel:tools", "foo", "openSUSE:Factory", "foo")
            .with_source_git_backed(Some(false));
        let value = no_devel_remediation_value(&data, true);
        let with_remediation = FiledRequest {
            id: "123".to_string(),
            superseded: vec![],
            no_recorded_devel: Some(data),
            freshness: FreshnessOutcome::SkippedNoClient,
        };
        assert_eq!(
            file_request_json(
                Some("123"),
                Some(&with_remediation),
                &file,
                &cves,
                Some(&value),
                &[],
                &[],
                &[],
                &[],
                None
            )["no_recorded_devel_remediation"],
            "record the devel project: geectl request file-change-devel --source-project 'devel:tools' --source-package 'foo' --target-project 'openSUSE:Factory' --target-package 'foo' --description 'Record devel:tools as the devel project of openSUSE:Factory/foo' --live"
        );
        assert_eq!(
            file_request_json(
                Some("123"),
                Some(&filed),
                &file,
                &cves,
                None,
                &[],
                &[],
                &[],
                &[],
                None
            )["no_recorded_devel_remediation"],
            serde_json::Value::Null
        );
        // Lowercase input normalizes to uppercase in the JSON,
        // matching the text.
        let lower = FileArgs {
            cve: vec!["cve-2026-1234".to_string()],
            ..sample_file_args()
        };
        let lower_cves = parse_cves(&lower);
        assert_eq!(
            file_request_json(
                Some("123"),
                Some(&filed),
                &lower,
                &lower_cves,
                None,
                &[],
                &[],
                &[],
                &[],
                None
            )["cve"],
            json!(["CVE-2026-1234"])
        );
        // No CVE claimed: an empty list.
        let plain = FileArgs {
            cve: vec![],
            ..sample_file_args()
        };
        assert_eq!(
            file_request_json(
                Some("123"),
                Some(&filed),
                &plain,
                &[],
                None,
                &[],
                &[],
                &[],
                &[],
                None
            )["cve"],
            json!([])
        );
        // A dry-run id of None reads as null.
        assert_eq!(
            file_request_json(None, None, &file, &cves, None, &[], &[], &[], &[], None)["id"],
            serde_json::Value::Null
        );
    }

    #[test]
    fn file_request_json_carries_validator_findings() {
        let file = sample_file_args();
        let cves = parse_cves(&file);
        let findings = vec![Finding::warning(
            "copyright-holder-removed",
            "dropped copyright holder Ioda-Net Sàrl … Bruno Friedmann from foo.spec".to_string(),
        )];
        let skipped = vec![
            "skipped: entry-author-matches-submitter: no submitter identity resolved".to_string(),
        ];
        let value = file_request_json(
            Some("123"),
            None,
            &file,
            &cves,
            None,
            &[],
            &[],
            &findings,
            &skipped,
            None,
        );
        assert_eq!(value["validator_findings"][0]["severity"], "warning");
        assert!(
            value["validator_skipped"][0]
                .as_str()
                .unwrap()
                .contains("entry-author-matches-submitter"),
            "JSON carries the skipped lookup rule: {value}"
        );
        assert_eq!(
            value["validator_findings"][0]["rule"],
            "copyright-holder-removed"
        );
        assert!(
            value["validator_findings"][0]["message"]
                .as_str()
                .unwrap()
                .contains("Ioda-Net"),
            "finding message carries the dropped holder: {value}"
        );
    }

    #[test]
    fn file_request_json_strips_terminal_controls_silently() {
        // A finding message and a link target carrying bidi,
        // zero-width and escape bytes: the JSON must carry the
        // stripped values, with no marker and no control bytes
        // left — the marked strip would leave its ellipsis in
        // machine-readable output.
        let file = sample_file_args();
        let cves = parse_cves(&file);
        let findings = vec![Finding::warning(
            "copyright-holder-removed",
            "\u{1b}[31mdropped copyright holder \u{202e}Ioda-Net\u{200b} from foo.spec".to_string(),
        )];
        let status = SourceLinkStatus::LinksElsewhere {
            project: "openSUSE:Factory\u{202e}".to_string(),
            package: "foo\u{200b}".to_string(),
        };
        let skipped = vec!["skipped: changelog: file foo\u{202e}\u{200b}bar.changes".to_string()];
        let value = file_request_json(
            Some("123"),
            None,
            &file,
            &cves,
            None,
            &[],
            &[],
            &findings,
            &skipped,
            Some(&status),
        );
        assert_eq!(
            value["validator_findings"][0]["message"],
            "dropped copyright holder Ioda-Net from foo.spec"
        );
        assert_eq!(value["link_status"]["project"], "openSUSE:Factory");
        assert_eq!(value["link_status"]["package"], "foo");
        assert_eq!(
            value["validator_skipped"][0],
            "skipped: changelog: file foobar.changes"
        );
        let serialized = value.to_string();
        assert!(
            !serialized.contains('\u{2026}'),
            "no strip marker in machine-readable output: {serialized}"
        );
        assert!(
            !serialized.contains('\u{202e}') && !serialized.contains('\u{200b}'),
            "no bidi or zero-width bytes in machine-readable output: {serialized}"
        );
    }

    #[test]
    fn file_request_text_renders_validator_findings_live_only() {
        let file = sample_file_args();
        let cves = parse_cves(&file);
        let findings = vec![Finding::warning(
            "copyright-holder-removed",
            "dropped copyright holder Ioda-Net Sàrl … Bruno Friedmann from foo.spec".to_string(),
        )];
        let skipped = vec![
            "skipped: entry-author-matches-submitter: no submitter identity resolved".to_string(),
        ];
        // Live: the finding rides the filed line.
        let text = file_request_text(
            Some("123"),
            None,
            None,
            &file,
            &cves,
            None,
            &[],
            &[],
            &findings,
            &skipped,
            None,
        );
        assert!(
            text.contains("warning: copyright-holder-removed: dropped copyright holder"),
            "live text carries the finding: {text}"
        );
        assert!(
            text.contains("skipped: entry-author-matches-submitter:"),
            "live text carries the skipped lookup rule: {text}"
        );
        // Dry-run: the would-file line stays bare — the finding
        // rides the dry-run plan, not the text.
        let dry = file_request_text(
            None,
            None,
            None,
            &file,
            &cves,
            None,
            &[],
            &[],
            &findings,
            &skipped,
            None,
        );
        assert!(
            !dry.contains("copyright-holder-removed"),
            "dry-run text stays bare: {dry}"
        );
        assert!(
            !dry.contains("entry-author-matches-submitter"),
            "dry-run text stays bare of the skipped rule: {dry}"
        );
    }

    #[test]
    fn file_request_json_carries_the_link_status() {
        let file = sample_file_args();
        let cves = parse_cves(&file);
        let status = SourceLinkStatus::LinksElsewhere {
            project: "home:other".to_string(),
            package: "foo".to_string(),
        };
        let value = file_request_json(
            Some("123"),
            None,
            &file,
            &cves,
            None,
            &[],
            &[],
            &[],
            &[],
            Some(&status),
        );
        assert_eq!(value["link_status"]["status"], "links_elsewhere");
        assert_eq!(value["link_status"]["project"], "home:other");
        assert_eq!(value["link_status"]["package"], "foo");
        // No status: null, not a made-up default.
        let value = file_request_json(
            Some("123"),
            None,
            &file,
            &cves,
            None,
            &[],
            &[],
            &[],
            &[],
            None,
        );
        assert!(
            value["link_status"].is_null(),
            "no status reads null: {value}"
        );
        // A broken link carries the expansion error.
        let status = SourceLinkStatus::LinkBroken {
            error: Some("expansion failed".to_string()),
        };
        let value = file_request_json(
            Some("123"),
            None,
            &file,
            &cves,
            None,
            &[],
            &[],
            &[],
            &[],
            Some(&status),
        );
        assert_eq!(value["link_status"]["status"], "link_broken");
        assert_eq!(value["link_status"]["error"], "expansion failed");
    }

    #[test]
    fn file_request_text_names_a_source_linking_elsewhere_live_only() {
        let file = sample_file_args();
        let cves = parse_cves(&file);
        let status = SourceLinkStatus::LinksElsewhere {
            project: "home:other".to_string(),
            package: "foo".to_string(),
        };
        let text = file_request_text(
            Some("123"),
            None,
            None,
            &file,
            &cves,
            None,
            &[],
            &[],
            &[],
            &[],
            Some(&status),
        );
        assert!(
            text.contains("(source links to home:other/foo, not the target)"),
            "live text names the other link target: {text}"
        );
        // Dry-run: the would-file line stays bare — the link status
        // rides the dry-run plan, not the text.
        let dry = file_request_text(
            None,
            None,
            None,
            &file,
            &cves,
            None,
            &[],
            &[],
            &[],
            &[],
            Some(&status),
        );
        assert!(
            !dry.contains("home:other"),
            "dry-run text stays bare of the link target: {dry}"
        );
        // A source that links to the target needs no note.
        let text = file_request_text(
            Some("123"),
            None,
            None,
            &file,
            &cves,
            None,
            &[],
            &[],
            &[],
            &[],
            Some(&SourceLinkStatus::LinksToTarget),
        );
        assert!(
            !text.contains("source links to"),
            "a link to the target adds no suffix: {text}"
        );
        // No link at all: named, live only.
        let text = file_request_text(
            Some("123"),
            None,
            None,
            &file,
            &cves,
            None,
            &[],
            &[],
            &[],
            &[],
            Some(&SourceLinkStatus::NoLink),
        );
        assert!(
            text.contains("(source has no _link)"),
            "live text names the missing link: {text}"
        );
    }

    #[test]
    fn file_request_text_strips_server_controls_from_the_link_suffix() {
        let file = sample_file_args();
        let cves = parse_cves(&file);
        // Tab and newline survive the stripper by design, so the
        // injected value is an ANSI escape: the stripper eats the
        // whole sequence and leaves one marker.
        let status = SourceLinkStatus::LinksElsewhere {
            project: "home:other\x1b[31mRED".to_string(),
            package: "foo".to_string(),
        };
        let text = file_request_text(
            Some("123"),
            None,
            None,
            &file,
            &cves,
            None,
            &[],
            &[],
            &[],
            &[],
            Some(&status),
        );
        assert!(
            text.contains("home:other\u{2026}RED"),
            "the injected escape is marked, not raw: {text}"
        );
        assert!(
            !text.contains("\x1b"),
            "no raw escape reaches the output: {text}"
        );
    }

    #[test]
    fn file_request_text_flattens_newline_and_tab_in_the_link_suffix() {
        let file = sample_file_args();
        let cves = parse_cves(&file);
        // A newline or tab in a server-controlled project or
        // package name must not break the one-line filed text:
        // the suffix flattens separators like the table cells do.
        let status = SourceLinkStatus::LinksElsewhere {
            project: "home:other\nINJECTED".to_string(),
            package: "foo\tBAR".to_string(),
        };
        let text = file_request_text(
            Some("123"),
            None,
            None,
            &file,
            &cves,
            None,
            &[],
            &[],
            &[],
            &[],
            Some(&status),
        );
        assert!(
            text.lines()
                .next()
                .unwrap_or("")
                .contains("source links to home:other INJECTED/foo BAR"),
            "the suffix stays on one line: {text}"
        );
        assert!(
            !text.contains("home:other\nINJECTED") && !text.contains("foo\tBAR"),
            "no raw separator survives in the suffix: {text}"
        );
    }

    fn parse_cves(file: &FileArgs) -> Vec<CveId> {
        file.cve
            .iter()
            .map(|cve| CveId::parse(cve).expect("sample CVE parses"))
            .collect()
    }

    fn open_submission_warning_fixture() -> OpenSubmission {
        OpenSubmission {
            reference: crate::pull_request::PullRequestRef::Obs(1398493),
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
    fn file_request_json_and_text_carry_open_submission_warnings() {
        let file = sample_file_args();
        let cves = parse_cves(&file);
        let filed = FiledRequest {
            id: "123".to_string(),
            superseded: vec!["122".to_string()],
            no_recorded_devel: None,
            freshness: FreshnessOutcome::SkippedNoClient,
        };
        let warnings = vec![open_submission_warning_fixture()];
        let value = file_request_json(
            Some("123"),
            Some(&filed),
            &file,
            &cves,
            None,
            &warnings,
            &[],
            &[],
            &[],
            None,
        );
        assert_eq!(value["warnings"][0]["reference"], "obs:1398493");
        assert_eq!(value["warnings"][0]["ownership"], "theirs");
        assert_eq!(value["warnings"][0]["direction"], "to_package");
        // Dry-run: the warnings ride the payload too.
        assert_eq!(
            file_request_json(
                None,
                None,
                &file,
                &cves,
                None,
                &warnings,
                &[],
                &[],
                &[],
                None
            )["warnings"][0]["reference"],
            "obs:1398493"
        );
        let text = file_request_text(
            Some("123"),
            None,
            Some(&["122".to_string()]),
            &file,
            &cves,
            None,
            &warnings,
            &[],
            &[],
            &[],
            None,
        );
        assert_eq!(
            text,
            "filed request 123 for home:alice:branches:test/foo to devel:languages:python/foo (CVE-2026-1234), superseded 122\nwarning: request obs:1398493 (\"Update foo\") by someone_else (theirs)"
        );
        // Dry-run text stays the would-file line.
        assert_eq!(
            file_request_text(
                None,
                None,
                None,
                &file,
                &cves,
                None,
                &warnings,
                &[],
                &[],
                &[],
                None
            ),
            "dry-run: would file request for home:alice:branches:test/foo to devel:languages:python/foo (CVE-2026-1234)"
        );
        // A warnings read the filing could not complete is named
        // too, in the payload and the live text — never silent.
        let skipped = vec![
            "open-pull-request warnings unavailable: the Gitea read failed: server error"
                .to_string(),
        ];
        let value = file_request_json(
            Some("123"),
            Some(&filed),
            &file,
            &cves,
            None,
            &warnings,
            &skipped,
            &[],
            &[],
            None,
        );
        assert_eq!(value["warnings_skipped"][0], skipped[0]);
        assert_eq!(value["warnings"][0]["reference"], "obs:1398493");
        let text = file_request_text(
            Some("123"),
            None,
            Some(&["122".to_string()]),
            &file,
            &cves,
            None,
            &warnings,
            &skipped,
            &[],
            &[],
            None,
        );
        assert_eq!(
            text,
            "filed request 123 for home:alice:branches:test/foo to devel:languages:python/foo (CVE-2026-1234), superseded 122\nwarning: request obs:1398493 (\"Update foo\") by someone_else (theirs)\nwarning: open-pull-request warnings unavailable: the Gitea read failed: server error"
        );
        // Dry-run text stays the would-file line even with a
        // skipped read: the skip rides the plan, not the text.
        assert_eq!(
            file_request_text(
                None,
                None,
                None,
                &file,
                &cves,
                None,
                &warnings,
                &skipped,
                &[],
                &[],
                None
            ),
            "dry-run: would file request for home:alice:branches:test/foo to devel:languages:python/foo (CVE-2026-1234)"
        );
    }

    #[test]
    fn filing_texts_carry_every_coordinate() {
        assert_eq!(
            file_change_devel_text(
                Some("123"),
                "devel:languages:python",
                "foo",
                "home:alice:branches:test",
                "foo"
            ),
            "filed change-devel request 123 for devel:languages:python/foo to home:alice:branches:test/foo"
        );
        assert_eq!(
            file_change_devel_text(
                None,
                "devel:languages:python",
                "foo",
                "home:alice:branches:test",
                "foo"
            ),
            "dry-run: would file change-devel request for devel:languages:python/foo to home:alice:branches:test/foo"
        );
        assert_eq!(
            file_delete_text(Some("123"), "openSUSE:Factory/foo", None),
            "filed delete request 123 for openSUSE:Factory/foo"
        );
        assert_eq!(
            file_delete_text(
                Some("123"),
                "openSUSE:Factory (repository standard)",
                Some(48)
            ),
            "filed delete request 123 for openSUSE:Factory (repository standard) (auto-accept in 48h)"
        );
        assert_eq!(
            file_delete_text(None, "openSUSE:Factory", Some(0)),
            "dry-run: would file delete request for openSUSE:Factory (auto-accept in 0h)"
        );
        let incident = MaintenanceIncidentArgs {
            source_project: "home:alice:branches:test".to_string(),
            source_package: vec!["foo".to_string(), "bar".to_string()],
            target_project: "openSUSE:Maintenance:1234".to_string(),
            release_project: Some("openSUSE:Leap:15.6:Update".to_string()),
            description: "Fix things".to_string(),
            with_cleanup: false,
            source_rev: Vec::new(),
        };
        assert_eq!(
            file_maintenance_incident_text(Some("123"), None, Some(&[]), &incident, &[]),
            "filed maintenance incident request 123 for foo, bar from home:alice:branches:test to openSUSE:Maintenance:1234, releasing into openSUSE:Leap:15.6:Update"
        );
        assert_eq!(
            file_maintenance_incident_text(
                Some("123"),
                None,
                Some(&["122".to_string(), "121".to_string()]),
                &incident,
                &[]
            ),
            "filed maintenance incident request 123 for foo, bar from home:alice:branches:test to openSUSE:Maintenance:1234, releasing into openSUSE:Leap:15.6:Update, superseded 122, 121"
        );
        assert_eq!(
            file_maintenance_incident_text(None, Some("122"), None, &incident, &[]),
            "dry-run: would file maintenance incident request for foo, bar from home:alice:branches:test to openSUSE:Maintenance:1234, releasing into openSUSE:Leap:15.6:Update and supersede 122"
        );
    }

    #[test]
    fn file_maintenance_incident_json_carries_numeric_superseded_ids() {
        // The superseded ids are JSON numbers, like the submit
        // filing's — never strings — and null in dry-run, where the
        // open requests are unknown.
        let incident = MaintenanceIncidentArgs {
            source_project: "home:alice:branches:test".to_string(),
            source_package: vec!["foo".to_string(), "bar".to_string()],
            target_project: "openSUSE:Maintenance:1234".to_string(),
            release_project: Some("openSUSE:Leap:15.6:Update".to_string()),
            description: "Fix things".to_string(),
            with_cleanup: false,
            source_rev: Vec::new(),
        };
        let filed = FiledMaintenanceIncident {
            id: "1400001".to_string(),
            superseded: vec!["1399001".to_string(), "1399002".to_string()],
        };
        let value = file_maintenance_incident_json(Some("1400001"), Some(&filed), &incident, &[]);
        assert_eq!(value["id"], json!(1400001));
        assert_eq!(value["superseded"], json!([1399001, 1399002]));
        let value = file_maintenance_incident_json(None, None, &incident, &[]);
        assert_eq!(value["id"], serde_json::Value::Null);
        assert_eq!(value["superseded"], serde_json::Value::Null);
        assert_eq!(value["source_revs"], json!({}));
        // A pinned filing renders the normalized pins as one
        // object, like the maintenance-release and release
        // filings, and the text names them.
        let pins = vec![
            ("foo".to_string(), "42".to_string()),
            ("bar".to_string(), "7".to_string()),
        ];
        let value = file_maintenance_incident_json(Some("1400001"), Some(&filed), &incident, &pins);
        assert_eq!(value["source_revs"], json!({"foo": "42", "bar": "7"}));
        assert_eq!(
            file_maintenance_incident_text(Some("123"), None, Some(&[]), &incident, &pins),
            "filed maintenance incident request 123 for foo, bar from home:alice:branches:test to openSUSE:Maintenance:1234, releasing into openSUSE:Leap:15.6:Update (pinned revs: foo=42, bar=7)"
        );
    }

    #[test]
    fn file_maintenance_release_text_names_source_and_target_packages() {
        let payload = MaintenanceReleasePayload::new(
            "openSUSE:Maintenance:1234",
            &[
                "foo.openSUSE_Leap_15.6_Update",
                "bar.openSUSE_Leap_15.6_Update",
            ],
            "openSUSE:Leap:15.6:Update",
            &[],
            "Release foo and bar",
        )
        .expect("test release payload");
        assert_eq!(
            file_maintenance_release_text(Some("123"), &payload),
            "filed maintenance release request 123 for foo.openSUSE_Leap_15.6_Update as foo, bar.openSUSE_Leap_15.6_Update as bar from openSUSE:Maintenance:1234 to openSUSE:Leap:15.6:Update"
        );
        assert_eq!(
            file_maintenance_release_text(None, &payload),
            "dry-run: would file maintenance release request for foo.openSUSE_Leap_15.6_Update as foo, bar.openSUSE_Leap_15.6_Update as bar from openSUSE:Maintenance:1234 to openSUSE:Leap:15.6:Update"
        );
    }

    #[test]
    fn file_maintenance_release_json_carries_derived_targets() {
        // The target packages are the effective ones — derived here,
        // since the flags name none — and the id is null in dry-run.
        let payload = MaintenanceReleasePayload::new(
            "openSUSE:Maintenance:1234",
            &["foo.openSUSE_Leap_15.6_Update"],
            "openSUSE:Leap:15.6:Update",
            &[],
            "Release foo",
        )
        .expect("test release payload");
        let value = file_maintenance_release_json(Some("1400001"), &payload);
        assert_eq!(value["id"], json!(1400001));
        assert_eq!(value["target_packages"], json!(["foo"]));
        let value = file_maintenance_release_json(None, &payload);
        assert_eq!(value["id"], serde_json::Value::Null);
        assert_eq!(value["target_packages"], json!(["foo"]));
    }

    #[test]
    fn file_release_text_names_source_packages() {
        let payload = ReleasePayload::new("home:alice", &["foo", "bar"], "Release foo and bar")
            .expect("test release payload");
        assert_eq!(
            file_release_text(Some("123"), &payload),
            "filed release request 123 for foo, bar from home:alice"
        );
        assert_eq!(
            file_release_text(None, &payload),
            "dry-run: would file release request for foo, bar from home:alice"
        );
    }

    #[test]
    fn file_release_text_project_level_names_the_project_only() {
        let payload = ReleasePayload::new("home:alice", &[], "Release everything")
            .expect("test release payload");
        assert_eq!(
            file_release_text(Some("123"), &payload),
            "filed release request 123 for home:alice"
        );
        assert_eq!(
            file_release_text(None, &payload),
            "dry-run: would file release request for home:alice"
        );
    }

    #[test]
    fn file_release_json_carries_source_packages_and_null_id_in_dry_run() {
        let payload = ReleasePayload::new("home:alice", &["foo"], "Release foo")
            .expect("test release payload");
        let value = file_release_json(Some("1400001"), &payload);
        assert_eq!(value["id"], json!(1400001));
        assert_eq!(value["source_packages"], json!(["foo"]));
        let value = file_release_json(None, &payload);
        assert_eq!(value["id"], serde_json::Value::Null);
        assert_eq!(value["source_packages"], json!(["foo"]));
    }

    /// The design doc's worked example for `request show`, pinned
    /// literally: id 1398977, state new, the submit action with rev
    /// 42, the factory-staging review.
    const DESIGN_SHOW_XML: &str = r#"<request creator="alice" id="1398977">
  <action type="submit">
    <source package="foo" project="openSUSE:Factory" rev="42" />
    <target project="openSUSE:Factory" />
  </action>
  <state name="new" who="alice" when="2026-11-21T10:00:00" created="2026-11-21T09:00:00" />
  <review by_group="factory-staging" state="accepted" />
</request>"#;

    #[test]
    fn show_text_matches_the_design_example() {
        let request = parse_request(DESIGN_SHOW_XML).expect("design example parses");
        let text = render_request_text(&request);
        for expected in [
            "id: 1398977",
            "state: new",
            "state by: alice",
            "state at: 2026-11-21T10:00:00",
            "created: 2026-11-21T09:00:00",
            "creator: alice",
            "action 1: submit openSUSE:Factory/foo rev 42 -> openSUSE:Factory",
            "review 1: by group:factory-staging state accepted",
        ] {
            assert!(
                text.contains(expected),
                "text missing {expected:?}:\n{text}"
            );
        }
    }

    #[test]
    fn build_search_passes_since_and_limit_through() {
        let search = build_search(
            vec![],
            vec![],
            vec![],
            vec![],
            vec![],
            vec![],
            vec![],
            Vec::new(),
            vec![],
            vec![],
            vec![],
            vec![],
            vec![],
            vec![],
            vec![],
            false,
            false,
            Some("2026-10-01".to_string()),
            Some(3),
        )
        .expect("a valid since and limit build");
        assert_eq!(search.limit_value(), Some(3));
        assert!(
            search
                .match_expr()
                .expect("the built search builds")
                .contains(
                    "(history[@when>='2026-10-01T00:00:00'] or state[@when>='2026-10-01T00:00:00'])"
                ),
            "since clause present"
        );
    }

    #[test]
    fn build_search_refuses_a_zero_limit() {
        let err = build_search(
            vec![],
            vec![],
            vec![],
            vec![],
            vec![],
            vec![],
            vec![],
            Vec::new(),
            vec![],
            vec![],
            vec![],
            vec![],
            vec![],
            vec![],
            vec![],
            false,
            false,
            None,
            Some(0),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
    }

    #[test]
    fn run_refuses_a_zero_limit_after_credential_lookup() {
        // Auth precedes validation: with no credentials the gate
        // fails closed before the limit is ever validated. (The
        // with-credentials half is covered by the CLI test
        // `request_search_with_zero_limit_fails_closed_without_credentials`.)
        let _env = crate::obs::test_support::pin_effective_env_unset();
        let cli =
            TestCli::try_parse_from(["geectl", "search", "--limit", "0"]).expect("search parses");
        let err = run_request(
            cli.command,
            &Debug::disabled(),
            true,
            None,
            Vec::new(),
            false,
        )
        .expect_err("a zero limit must fail at the gate without credentials");
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
    }

    #[test]
    fn search_coordinates_echo_since_and_limit() {
        assert_eq!(
            search_coordinates(&[
                ("since", &["2026-10-01".to_string()]),
                ("limit", &["3".to_string()]),
            ]),
            " since=2026-10-01 limit=3"
        );
    }

    #[test]
    fn list_default_states_defaults_to_new_and_review() {
        assert_eq!(
            list_default_states(vec![]),
            vec!["new".to_string(), "review".to_string()]
        );
        assert_eq!(
            list_default_states(vec!["declined".to_string()]),
            vec!["declined".to_string()]
        );
    }

    #[test]
    fn validate_list_scope_refuses_a_package_without_a_project() {
        let err = validate_list_scope(&[], &["foo".to_string()]).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(validate_list_scope(&["home:foo".to_string()], &["foo".to_string()]).is_ok());
        assert!(validate_list_scope(&[], &[]).is_ok());
    }

    #[test]
    fn list_text_matches_the_search_table() {
        let request = parse_request(REQUEST_XML).expect("fixture parses");
        let text = render_list_text("", &[request]).expect("table renders");
        let mut lines = text.lines();
        assert_eq!(lines.next().unwrap(), "list (1 request)");
        assert_eq!(lines.next().unwrap(), "ID  STATE  CREATOR ACTIONS");
        assert_eq!(
            lines.next().unwrap(),
            "123 review creator submit abc, add_role bar"
        );
        assert!(lines.next().is_none());
        assert_eq!(
            render_list_text(" project=foo", &[]).expect("table renders"),
            "list project=foo (0 requests)\nno requests"
        );
    }

    #[test]
    fn search_text_matches_the_design_example() {
        let request = parse_request(DESIGN_SHOW_XML).expect("design example parses");
        let text = render_search_text("", &[request]).expect("table renders");
        let mut lines = text.lines();
        assert_eq!(lines.next().unwrap(), "search (1 request)");
        assert_eq!(lines.next().unwrap(), "ID      STATE CREATOR ACTIONS");
        assert_eq!(lines.next().unwrap(), "1398977 new   alice   submit foo");
        assert!(lines.next().is_none());
    }

    fn bearer_client(http: &FakeHttp) -> ObsClient<'_> {
        ObsClient::with_credentials(
            http,
            Credentials::Bearer {
                token: "test-token".into(),
            },
        )
        .expect("a Bearer <redacted> builds a client")
    }

    #[test]
    fn forward_check_user_flag_wins_over_credentials_and_env() {
        let _dotenv = RestoreVar::remove("GEECTL_DOTENV");
        let _env_user = RestoreVar::set("GEECTL_OBS_USERNAME", "env-user");
        let http = FakeHttp::new();
        let client =
            ObsClient::with_credentials(&http, basic_credentials()).expect("Basic builds a client");
        assert_eq!(
            resolve_forward_check_user(Some("flag-user"), None, &client).unwrap(),
            "flag-user"
        );
    }

    #[test]
    fn forward_check_user_prefers_the_credentials_username() {
        let _dotenv = RestoreVar::remove("GEECTL_DOTENV");
        let _env_user = RestoreVar::set("GEECTL_OBS_USERNAME", "env-user");
        let http = FakeHttp::new();
        let client =
            ObsClient::with_credentials(&http, basic_credentials()).expect("Basic builds a client");
        assert_eq!(
            resolve_forward_check_user(None, None, &client).unwrap(),
            "scarabeus_iv"
        );
    }

    #[test]
    fn forward_check_user_falls_back_to_the_plain_variable() {
        let _dotenv = RestoreVar::remove("GEECTL_DOTENV");
        let _env_user = RestoreVar::set("GEECTL_OBS_USERNAME", "env-user");
        let http = FakeHttp::new();
        let client = bearer_client(&http);
        assert_eq!(
            resolve_forward_check_user(None, None, &client).unwrap(),
            "env-user"
        );
    }

    #[test]
    fn forward_check_user_under_instance_reads_the_alias_variable() {
        // Function-level only: through the CLI this state is
        // unreachable — an alias username set alongside the
        // alias token is a credential conflict, and set alone
        // it is a half-configured credential — so the alias
        // read can only return a value when the caller supplies
        // the credentials directly, as here. The CLI-reachable
        // behaviour (the refusal) is covered by
        // request_forward_check_under_instance_refuses_the_plain_username.
        let _dotenv = RestoreVar::remove("GEECTL_DOTENV");
        let _plain_user = RestoreVar::set("GEECTL_OBS_USERNAME", "plain-user");
        let _alias_user = RestoreVar::set("GEECTL_OBS_USERNAME_OTHER", "alias-user");
        let http = FakeHttp::new();
        let client = bearer_client(&http);
        assert_eq!(
            resolve_forward_check_user(None, Some("other"), &client).unwrap(),
            "alias-user"
        );
    }

    #[test]
    fn forward_check_user_under_instance_refuses_the_plain_variable() {
        let _dotenv = RestoreVar::remove("GEECTL_DOTENV");
        let _plain_user = RestoreVar::set("GEECTL_OBS_USERNAME", "plain-user");
        let _alias_user = RestoreVar::remove("GEECTL_OBS_USERNAME_OTHER");
        let http = FakeHttp::new();
        let client = bearer_client(&http);
        let err = resolve_forward_check_user(None, Some("other"), &client).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(
            err.context
                .contains("cannot determine account under --instance other"),
            "refusal names the instance: {}",
            err.context
        );
        assert!(
            err.context.contains("pass --user"),
            "refusal names --user: {}",
            err.context
        );
        assert!(
            !err.context.contains("GEECTL_OBS_USERNAME_OTHER"),
            "no variable can fix the alias run: {}",
            err.context
        );
    }

    #[test]
    fn forward_check_user_without_any_account_is_a_config_error() {
        let _dotenv = RestoreVar::remove("GEECTL_DOTENV");
        let _env_user = RestoreVar::remove("GEECTL_OBS_USERNAME");
        let http = FakeHttp::new();
        let client = bearer_client(&http);
        let err = resolve_forward_check_user(None, None, &client).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(
            err.context.contains("GEECTL_OBS_USERNAME"),
            "error names the variable: {}",
            err.context
        );
    }

    #[test]
    fn forward_check_user_treats_an_empty_variable_as_unset() {
        let _dotenv = RestoreVar::remove("GEECTL_DOTENV");
        let _env_user = RestoreVar::set("GEECTL_OBS_USERNAME", "");
        let http = FakeHttp::new();
        let client = bearer_client(&http);
        let err = resolve_forward_check_user(None, None, &client).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
    }

    fn forward_check_result(verdict: ForwardCheckVerdict) -> ForwardCheckResult {
        ForwardCheckResult {
            project: "home:foo".to_string(),
            package: "bar".to_string(),
            verdict,
            detail: String::new(),
            request_id: None,
            request_creator: None,
            request_state: None,
            current: None,
        }
    }

    #[test]
    fn clap_forward_check_deadline_secs_parses() {
        let cli =
            TestCli::try_parse_from(["geectl", "forward-check", "--mine", "--deadline-secs", "30"])
                .expect("forward-check parses");
        match cli.command {
            RequestCommand::ForwardCheck {
                deadline_secs,
                mine,
                ..
            } => {
                assert!(mine);
                assert_eq!(deadline_secs, Some(30));
            }
            other => panic!("unexpected command: {other:?}"),
        }
        let cli = TestCli::try_parse_from(["geectl", "forward-check", "--mine"])
            .expect("forward-check parses");
        assert!(matches!(
            cli.command,
            RequestCommand::ForwardCheck {
                deadline_secs: None,
                ..
            }
        ));
    }

    #[test]
    fn forward_check_exit_code_is_zero_when_clean() {
        let results = vec![forward_check_result(ForwardCheckVerdict::InFactory)];
        assert_eq!(forward_check_exit_code(&results, true), 0);
    }

    #[test]
    fn forward_check_exit_code_is_48_on_unknown_or_cut_off() {
        let unknown = vec![forward_check_result(ForwardCheckVerdict::Unknown)];
        assert_eq!(forward_check_exit_code(&unknown, true), 48);
        let clean = vec![forward_check_result(ForwardCheckVerdict::InFactory)];
        assert_eq!(forward_check_exit_code(&clean, false), 48);
        let mixed = vec![
            forward_check_result(ForwardCheckVerdict::Due),
            forward_check_result(ForwardCheckVerdict::Unknown),
        ];
        assert_eq!(forward_check_exit_code(&mixed, true), 48);
    }

    #[test]
    fn forward_check_exit_code_is_49_when_action_is_needed() {
        for verdict in [ForwardCheckVerdict::Due, ForwardCheckVerdict::MineDeclined] {
            let results = vec![forward_check_result(verdict)];
            assert_eq!(forward_check_exit_code(&results, true), 49);
        }
        let mut stale = forward_check_result(ForwardCheckVerdict::Forwarded);
        stale.current = Some(false);
        assert_eq!(forward_check_exit_code(&[stale], true), 49);
        let mut current = forward_check_result(ForwardCheckVerdict::Forwarded);
        current.current = Some(true);
        assert_eq!(forward_check_exit_code(&[current], true), 0);
        // FOREIGN-DECLINED is built with `current: Some(false)` (the
        // declined forward is for older sources), and it needs action:
        // the caller is eligible and the current sources were never
        // declined, so they check the old decline's reason before
        // filing. Its sibling DECLINED names a declined forward of
        // the current sources, which the caller cannot fix, so it
        // stays 0.
        let mut foreign = forward_check_result(ForwardCheckVerdict::ForeignDeclined);
        foreign.current = Some(false);
        assert_eq!(forward_check_exit_code(&[foreign], true), 49);
        let mut declined = forward_check_result(ForwardCheckVerdict::Declined);
        declined.current = Some(true);
        assert_eq!(forward_check_exit_code(&[declined], true), 0);
    }

    #[test]
    fn forward_check_lookups_without_deadline_looks_up_everything() {
        let todo = vec![
            ("home:foo".to_string(), "bar".to_string()),
            ("home:foo".to_string(), "baz".to_string()),
        ];
        let interrupted = AtomicBool::new(false);
        let run = forward_check_lookups(
            &todo,
            None,
            Instant::now(),
            &interrupted,
            |project, package| {
                Ok(ForwardCheckResult::unknown(
                    project,
                    package,
                    "lookup failed",
                ))
            },
        )
        .expect("lookups run");
        assert_eq!(run.results.len(), 2);
        assert!(run.not_looked_up.is_empty());
        assert_eq!(run.cut_off, None);
    }

    #[test]
    fn forward_check_lookups_deadline_cuts_off_before_new_lookups() {
        let todo = vec![
            ("home:foo".to_string(), "bar".to_string()),
            ("home:foo".to_string(), "baz".to_string()),
        ];
        let interrupted = AtomicBool::new(false);
        let calls = std::cell::Cell::new(0);
        let run = forward_check_lookups(
            &todo,
            Some(Duration::ZERO),
            Instant::now(),
            &interrupted,
            |_, _| {
                calls.set(calls.get() + 1);
                Ok(forward_check_result(ForwardCheckVerdict::InFactory))
            },
        )
        .expect("lookups run");
        assert_eq!(calls.get(), 0, "no lookup starts past the deadline");
        assert_eq!(run.results.len(), 2);
        assert!(
            run.results
                .iter()
                .all(|result| result.verdict == ForwardCheckVerdict::Unknown)
        );
        assert!(
            run.results
                .iter()
                .all(|result| result.detail == "not looked up (deadline)")
        );
        assert_eq!(run.not_looked_up, vec!["home:foo/bar", "home:foo/baz"]);
        assert_eq!(run.cut_off, Some(ForwardCheckCutOff::Deadline));
    }

    #[test]
    fn forward_check_lookups_deadline_passing_during_a_lookup_cuts_off() {
        // A lookup that runs past the deadline cuts the run off
        // at that lookup: the lookup that was running keeps its
        // result, the rest report UNKNOWN, and the run reads cut
        // off instead of complete.
        let todo = vec![
            ("home:foo".to_string(), "bar".to_string()),
            ("home:foo".to_string(), "baz".to_string()),
        ];
        let interrupted = AtomicBool::new(false);
        let run = forward_check_lookups(
            &todo,
            Some(Duration::from_millis(50)),
            Instant::now(),
            &interrupted,
            |_, _| {
                std::thread::sleep(Duration::from_millis(200));
                Ok(forward_check_result(ForwardCheckVerdict::InFactory))
            },
        )
        .expect("lookups run");
        assert_eq!(run.results.len(), 2);
        assert_eq!(run.results[0].verdict, ForwardCheckVerdict::InFactory);
        assert_eq!(run.results[1].verdict, ForwardCheckVerdict::Unknown);
        assert_eq!(run.results[1].detail, "not looked up (deadline)");
        assert_eq!(run.not_looked_up, vec!["home:foo/baz"]);
        assert_eq!(run.cut_off, Some(ForwardCheckCutOff::Deadline));
    }

    #[test]
    fn forward_check_lookups_deadline_passing_during_the_last_lookup_cuts_off() {
        // A deadline passing during the last lookup still marks
        // the run cut off, but nothing is left in not_looked_up:
        // the run reads incomplete, not complete.
        let todo = vec![("home:foo".to_string(), "bar".to_string())];
        let interrupted = AtomicBool::new(false);
        let run = forward_check_lookups(
            &todo,
            Some(Duration::from_millis(50)),
            Instant::now(),
            &interrupted,
            |_, _| {
                std::thread::sleep(Duration::from_millis(200));
                Ok(forward_check_result(ForwardCheckVerdict::InFactory))
            },
        )
        .expect("lookups run");
        assert_eq!(run.results.len(), 1);
        assert_eq!(run.results[0].verdict, ForwardCheckVerdict::InFactory);
        assert!(run.not_looked_up.is_empty());
        assert_eq!(run.cut_off, Some(ForwardCheckCutOff::Deadline));
        assert_eq!(
            forward_check_exit_code(&run.results, run.cut_off.is_none()),
            48
        );
        let text = render_forward_check_text(&run);
        assert!(
            text.contains("# INCOMPLETE: stopped (deadline) after the last package was looked up"),
            "{text}"
        );
    }

    #[test]
    fn forward_check_lookups_deadline_and_signal_during_last_lookup_says_attempted() {
        // A SIGTERM during the last lookup cuts it off
        // mid-decision, and the deadline wins the marker when
        // both hit at once: the row says "lookup cut off",
        // so the INCOMPLETE line must not claim the package
        // was looked up.
        let todo = vec![("home:foo".to_string(), "bar".to_string())];
        let interrupted = AtomicBool::new(false);
        let run = forward_check_lookups(
            &todo,
            Some(Duration::from_millis(50)),
            Instant::now(),
            &interrupted,
            |project, package| {
                interrupted.store(true, Ordering::Relaxed);
                std::thread::sleep(Duration::from_millis(200));
                Ok(ForwardCheckResult::unknown(
                    project,
                    package,
                    "lookup cut off (interrupted)",
                ))
            },
        )
        .expect("lookups run");
        assert_eq!(run.results.len(), 1);
        assert_eq!(run.results[0].verdict, ForwardCheckVerdict::Unknown);
        assert_eq!(run.results[0].detail, "lookup cut off (interrupted)");
        assert!(run.not_looked_up.is_empty());
        assert_eq!(run.cut_off, Some(ForwardCheckCutOff::Deadline));
        let text = render_forward_check_text(&run);
        assert!(
            text.contains("# INCOMPLETE: stopped (deadline) after the last package was attempted"),
            "{text}"
        );
    }

    #[test]
    fn forward_check_lookups_deadline_during_failed_last_lookup_says_attempted() {
        // A deadline passing during a failed last lookup still
        // marks the run cut off, but the package was never
        // looked up — its row is the failure, not a verdict —
        // so the INCOMPLETE line says "attempted", not
        // "looked up".
        let todo = vec![("home:foo".to_string(), "bar".to_string())];
        let interrupted = AtomicBool::new(false);
        let run = forward_check_lookups(
            &todo,
            Some(Duration::from_millis(50)),
            Instant::now(),
            &interrupted,
            |project, package| {
                std::thread::sleep(Duration::from_millis(200));
                Ok(ForwardCheckResult::unknown(
                    project,
                    package,
                    "lookup failed",
                ))
            },
        )
        .expect("lookups run");
        assert_eq!(run.results.len(), 1);
        assert_eq!(run.results[0].verdict, ForwardCheckVerdict::Unknown);
        assert!(run.not_looked_up.is_empty());
        assert_eq!(run.cut_off, Some(ForwardCheckCutOff::Deadline));
        let text = render_forward_check_text(&run);
        assert!(
            text.contains("# INCOMPLETE: stopped (deadline) after the last package was attempted"),
            "{text}"
        );
    }

    #[test]
    fn forward_check_lookups_sigterm_cuts_off() {
        let todo = vec![("home:foo".to_string(), "bar".to_string())];
        let interrupted = AtomicBool::new(true);
        let run = forward_check_lookups(&todo, None, Instant::now(), &interrupted, |_, _| {
            Ok(forward_check_result(ForwardCheckVerdict::InFactory))
        })
        .expect("lookups run");
        assert_eq!(run.results.len(), 1);
        assert_eq!(run.results[0].verdict, ForwardCheckVerdict::Unknown);
        assert_eq!(run.results[0].detail, "not looked up (interrupted)");
        assert_eq!(run.not_looked_up, vec!["home:foo/bar"]);
        assert_eq!(run.cut_off, Some(ForwardCheckCutOff::Signalled));
    }

    #[test]
    fn forward_check_lookups_sigterm_during_setup_cuts_off_an_empty_todo() {
        // With no packages the loop body never runs, so a SIGTERM
        // during setup would be silently ignored with exit 0
        // without the after-loop flag check: the run must read
        // cut off, with no results and nothing left unlooked.
        let todo: Vec<(String, String)> = Vec::new();
        let interrupted = AtomicBool::new(true);
        let run = forward_check_lookups(&todo, None, Instant::now(), &interrupted, |_, _| {
            Ok(forward_check_result(ForwardCheckVerdict::InFactory))
        })
        .expect("lookups run");
        assert_eq!(run.results.len(), 0);
        assert!(run.not_looked_up.is_empty());
        assert_eq!(run.cut_off, Some(ForwardCheckCutOff::Signalled));
    }

    #[test]
    fn forward_check_lookups_sigterm_during_a_lookup_cuts_off() {
        // A SIGTERM arriving mid-lookup cuts the run off at that
        // lookup, not at the next loop top: the lookup that was
        // running keeps its result, the rest report UNKNOWN, and
        // a signal during the last lookup still marks the run cut
        // off instead of reading complete.
        let todo = vec![
            ("home:foo".to_string(), "bar".to_string()),
            ("home:foo".to_string(), "baz".to_string()),
        ];
        let interrupted = AtomicBool::new(false);
        let run = forward_check_lookups(&todo, None, Instant::now(), &interrupted, |_, _| {
            interrupted.store(true, Ordering::Relaxed);
            Ok(forward_check_result(ForwardCheckVerdict::InFactory))
        })
        .expect("lookups run");
        assert_eq!(run.results.len(), 2);
        assert_eq!(run.results[0].verdict, ForwardCheckVerdict::InFactory);
        assert_eq!(run.results[1].verdict, ForwardCheckVerdict::Unknown);
        assert_eq!(run.results[1].detail, "not looked up (interrupted)");
        assert_eq!(run.not_looked_up, vec!["home:foo/baz"]);
        assert_eq!(run.cut_off, Some(ForwardCheckCutOff::Signalled));
    }

    #[test]
    fn forward_check_lookups_sigterm_during_the_last_lookup_leaves_nothing_unlooked() {
        // A signal during the last lookup still marks the run cut
        // off, but nothing is left in not_looked_up, so the
        // INCOMPLETE line must not claim packages went unlooked.
        // It says "attempted", not "looked up": a real lookup can
        // be cut off mid-decision, so the last package may not
        // have been fully looked up.
        let todo = vec![
            ("home:foo".to_string(), "bar".to_string()),
            ("home:foo".to_string(), "baz".to_string()),
        ];
        let interrupted = AtomicBool::new(false);
        let calls = std::cell::Cell::new(0);
        let run = forward_check_lookups(&todo, None, Instant::now(), &interrupted, |_, _| {
            calls.set(calls.get() + 1);
            if calls.get() == 2 {
                interrupted.store(true, Ordering::Relaxed);
            }
            Ok(forward_check_result(ForwardCheckVerdict::InFactory))
        })
        .expect("lookups run");
        assert_eq!(run.results.len(), 2);
        assert!(
            run.results
                .iter()
                .all(|result| result.verdict == ForwardCheckVerdict::InFactory)
        );
        assert!(run.not_looked_up.is_empty());
        assert_eq!(run.cut_off, Some(ForwardCheckCutOff::Signalled));
        let text = render_forward_check_text(&run);
        assert!(
            text.contains(
                "# INCOMPLETE: stopped (interrupted (SIGTERM)) after the last package was attempted"
            ),
            "{text}"
        );
    }

    #[test]
    fn forward_check_lookups_propagates_a_caller_fault() {
        let todo = vec![("home:foo".to_string(), "bar".to_string())];
        let interrupted = AtomicBool::new(false);
        let err = forward_check_lookups(&todo, None, Instant::now(), &interrupted, |_, _| {
            Err(GeectlError::new(ErrorKind::InvalidInput, "bad"))
        })
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
    }

    #[test]
    fn validate_forward_check_todo_rejects_an_invalid_name() {
        let todo = vec![("home:foo".to_string(), "bad?name".to_string())];
        let err = validate_forward_check_todo(&todo).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
    }

    #[test]
    fn validate_forward_check_todo_accepts_valid_names() {
        let todo = vec![
            ("home:foo".to_string(), "bar".to_string()),
            ("openSUSE:Factory".to_string(), "baz-qux_1.2".to_string()),
        ];
        validate_forward_check_todo(&todo).expect("valid names pass");
    }

    #[test]
    fn forward_check_lookup_result_maps_a_failed_lookup_to_unknown() {
        let result = forward_check_lookup_result(
            Err(GeectlError::new(ErrorKind::ServerError, "boom")),
            "home:foo",
            "bar",
        )
        .expect("a failed lookup is a row, not an error");
        assert_eq!(result.verdict, ForwardCheckVerdict::Unknown);
        let err = forward_check_lookup_result(
            Err(GeectlError::new(ErrorKind::InvalidInput, "bad")),
            "home:foo",
            "bar",
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        for kind in [
            ErrorKind::MissingCredentials,
            ErrorKind::CredentialsNotForwarded,
        ] {
            let err = forward_check_lookup_result(
                Err(GeectlError::new(kind, "no usable credential")),
                "home:foo",
                "bar",
            )
            .unwrap_err();
            assert_eq!(err.kind(), kind);
        }
    }

    #[test]
    fn render_forward_check_text_marks_an_incomplete_run() {
        let run = ForwardCheckRun {
            results: vec![forward_check_result(ForwardCheckVerdict::Unknown)],
            not_looked_up: vec!["home:foo/bar".to_string()],
            cut_off: Some(ForwardCheckCutOff::Deadline),
        };
        let text = render_forward_check_text(&run);
        assert!(
            text.contains("# INCOMPLETE: stopped (deadline) before every package was looked up"),
            "{text}"
        );
        let run = ForwardCheckRun {
            results: vec![forward_check_result(ForwardCheckVerdict::InFactory)],
            not_looked_up: Vec::new(),
            cut_off: Some(ForwardCheckCutOff::Signalled),
        };
        let text = render_forward_check_text(&run);
        assert!(
            text.contains(
                "# INCOMPLETE: stopped (interrupted (SIGTERM)) after the last package was attempted"
            ),
            "{text}"
        );
        let run = ForwardCheckRun {
            results: Vec::new(),
            not_looked_up: Vec::new(),
            cut_off: Some(ForwardCheckCutOff::Signalled),
        };
        let text = render_forward_check_text(&run);
        assert!(
            text.contains("# INCOMPLETE: stopped (interrupted (SIGTERM)) during setup"),
            "{text}"
        );
        let run = ForwardCheckRun {
            results: vec![forward_check_result(ForwardCheckVerdict::InFactory)],
            not_looked_up: Vec::new(),
            cut_off: None,
        };
        let text = render_forward_check_text(&run);
        assert!(!text.contains("INCOMPLETE"), "{text}");
    }

    #[test]
    fn forward_check_payload_carries_cut_off() {
        // The JSON must disambiguate a cut-off run even when
        // `not_looked_up` is empty: a cut-off during setup, or
        // during the last lookup, leaves the list empty, so without
        // the reason `complete: false` cannot tell a deadline from
        // an interruption.
        let run = ForwardCheckRun {
            results: vec![forward_check_result(ForwardCheckVerdict::InFactory)],
            not_looked_up: Vec::new(),
            cut_off: None,
        };
        let payload = forward_check_payload(&run);
        assert_eq!(payload["complete"], json!(true));
        assert!(payload["cut_off"].is_null());
        let run = ForwardCheckRun {
            results: vec![forward_check_result(ForwardCheckVerdict::InFactory)],
            not_looked_up: Vec::new(),
            cut_off: Some(ForwardCheckCutOff::Signalled),
        };
        let payload = forward_check_payload(&run);
        assert_eq!(payload["complete"], json!(false));
        assert!(payload["not_looked_up"].as_array().unwrap().is_empty());
        assert_eq!(payload["cut_off"], json!("interrupted"));
        let run = ForwardCheckRun {
            results: vec![forward_check_result(ForwardCheckVerdict::Unknown)],
            not_looked_up: vec!["home:foo/bar".to_string()],
            cut_off: Some(ForwardCheckCutOff::Deadline),
        };
        let payload = forward_check_payload(&run);
        assert_eq!(payload["complete"], json!(false));
        assert_eq!(payload["cut_off"], json!("deadline"));
    }
}
