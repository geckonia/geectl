//! Working-copy CLI leaves (`geectl checkout`, `checkout-pr`,
//! `update`, `status`, `diff`, `add`, `rm`, `addremove`, `commit`,
//! `pull`, `resolve`, `push`, `adopt`, `import-srcpkg`).
//!
//! Top-level leaves, not a group: the working copy is the agent's
//! checkout, and the leaves read like verbs. Each leaf operates on
//! the checkout in the current directory, except `checkout`, which
//! creates `<project>/<package>/` under the current directory,
//! and `adopt`, which takes the directory to adopt (the current
//! directory when omitted).
//! The agent checks out, moves into the checkout, and works there:
//! `status`, `diff`, `add`, `rm`, `addremove`, `commit`, `pull`,
//! `resolve`, and `push` take no path.
//!
//! Coordinate header (design rule 1): every text rendering opens
//! with one header line echoing the query coordinates
//! (`project: p package: k`). `diff` is a content command and stays
//! verbatim (design rule 4): its text IS the diff. The group's
//! mutations follow the CLI-wide rule: dry-run by default, the
//! global `--live` performs them, and the text opens with the
//! coordinate header, then `dry_run:`, then the result line and the
//! plan.

use crate::auth::{
    AuthProvider, Credentials, EnvGiteaAuth, GiteaSshKey, SecretValue, dispatch_for_call,
};
use crate::config::{self, DEFAULT_GITEA_URL};
use crate::debug::Debug;
use crate::error::{ErrorKind, GeectlError};
use crate::gitea::GiteaClient;
use crate::http::{Timeout, UreqClient};
use crate::obs::{DevelGuardBypass, DryRun, ObsClient, RevisionSpec};
use crate::output::CommandOutput;
use crate::plan::mutation_result;
use crate::pull_request::{PullRequestClient, PullRequestRef, PullRequestTarget};
use crate::table::with_header;
use crate::url::build_url;
use crate::working_copy::{
    self, Backend, Base, CheckoutProjectReport, CommitReport, MetaSync, PullReport, PushReport,
    StatusCode, UpdateReport, WorkingCopy,
};
use serde_json::json;
use std::path::{Path, PathBuf};

/// The resolved endpoints: the OBS base URL, the config file's
/// instances, the flagged instance when `--instance` names one,
/// and the effective config (for the commit service gate).
struct Endpoints {
    instances: Vec<(String, String)>,
    instance: Option<String>,
    config: config::Config,
}

fn endpoints(instance: Option<&str>) -> Result<Endpoints, GeectlError> {
    let path = config::config_path()?;
    let file_config = config::load_config_at(&path)?;
    let effective = config::effective_config(&file_config)?;
    Ok(Endpoints {
        instances: file_config.instances,
        instance: instance.map(str::to_string),
        config: effective.config,
    })
}

/// The Gitea credentials for a git-backed operation: the token
/// (when one is configured) and the instance URL it belongs to,
/// plus the SSH key (when one is configured) for checkouts whose
/// origin is an SSH remote. The key applies only when the
/// checkout's origin names this instance's host (see
/// `working_copy::ssh_key_for_origin`); a foreign origin keeps the
/// agent and the default keys.
struct GiteaCredentials {
    token: Option<SecretValue>,
    url: String,
    ssh_key: Option<PathBuf>,
}

/// The Gitea credentials for the configured instance. `None` when
/// neither a token nor a key is configured: a clone from a public
/// origin needs neither, and the leaves that do git network I/O
/// fail closed at their own gate with neither configured. The URL
/// scopes the token (see
/// `working_copy::GiteaAuth`): git only sends it to that
/// instance. The URL is the effective Gitea URL, not the flagged
/// alias's URL: the working-copy leaves are dual-backend — the
/// alias URL names the OBS host, while the checkout's git origin
/// lives on the Gitea host — so the alias URL as the base would
/// scope the token to the OBS host and withhold the SSH key from
/// the real origin. With `--instance`, strictly the flagged
/// alias's variables (see `resolve_gitea_for_instance_optional`),
/// like the Gitea client — the clone authenticates as the same
/// alias the API calls use, and a missing alias token reads as no
/// token instead of borrowing the plain token or cloning
/// anonymously. The key follows the same instance (see
/// `gitea_ssh_key_path`), and it is additive only: it
/// authenticates the git transport, it does not replace the token,
/// so an alias with a key but no token yields a key-only
/// credential — the push authenticates with the key, while an
/// `http(s)` origin still needs a token (see the gate in this
/// file and the operation gates in `working_copy`).
fn gitea_auth(
    endpoints: &Endpoints,
    instance: Option<&str>,
) -> Result<Option<GiteaCredentials>, GeectlError> {
    let url = endpoints
        .config
        .gitea_url
        .clone()
        .unwrap_or_else(|| DEFAULT_GITEA_URL.to_string());
    let token = dispatch_for_call(
        instance,
        |alias| match EnvGiteaAuth::credentials_for_instance_optional(alias, &endpoints.instances)?
        {
            Some(Credentials::Bearer { token }) => Ok(Some(token)),
            _ => Ok(None),
        },
        || match EnvGiteaAuth::credentials_for_url_optional(&url, &url, &endpoints.instances)? {
            Some(Credentials::Bearer { token }) => Ok(Some(token)),
            _ => Ok(None),
        },
    )?;
    let ssh_key = gitea_ssh_key_path(instance, &endpoints.instances)?;
    if token.is_none() && ssh_key.is_none() {
        return Ok(None);
    }
    Ok(Some(GiteaCredentials {
        token,
        url,
        ssh_key,
    }))
}

/// The configured Gitea SSH key path for `instance`: the alias's
/// own variable (`GEECTL_GITEA_SSH_KEY_<ALIAS>`) wins when set,
/// else the plain variable — the key is a git-transport
/// credential, not an API credential, so an alias without its own
/// key keeps using the single configured git key. `None` when
/// neither is set. A set-but-misconfigured key fails closed.
pub(crate) fn gitea_ssh_key_path(
    instance: Option<&str>,
    instances: &[(String, String)],
) -> Result<Option<PathBuf>, GeectlError> {
    let credentials = dispatch_for_call(
        instance,
        |alias| GiteaSshKey::credentials_for_instance(alias, instances),
        || GiteaSshKey.credentials(),
    )?;
    Ok(match credentials {
        Credentials::SshKey { path } => Some(path),
        _ => None,
    })
}

/// The configured Gitea instance as a `working_copy::GiteaAuth`,
/// when a token or a key is set.
fn gitea_auth_ref(auth: &Option<GiteaCredentials>) -> Option<working_copy::GiteaAuth<'_>> {
    auth.as_ref().map(|creds| working_copy::GiteaAuth {
        token: creds.token.as_ref(),
        url: creds.url.as_str(),
        ssh_key: creds.ssh_key.as_deref(),
    })
}

/// The Gitea transport credential, required: neither a token nor
/// a key configured fails closed with `MissingCredentials` here,
/// before the leaf validates or touches the network. The key is
/// additive: it authenticates the git transport, it does not
/// replace the token — an http(s) origin still needs a token,
/// which the gate checks against the live origin before
/// validation and the library re-checks at the operation.
fn require_gitea_auth(endpoints: &Endpoints) -> Result<GiteaCredentials, GeectlError> {
    gitea_auth(endpoints, endpoints.instance.as_deref())?.ok_or_else(|| {
        GeectlError::new(
            ErrorKind::MissingCredentials,
            "no Gitea token or SSH key configured (GEECTL_GITEA_TOKEN[_FILE] or GEECTL_GITEA_SSH_KEY[_FILE])",
        )
    })
}

/// The OBS client a working-copy leaf needs, decided from the
/// checkout the gate opens. The gate resolves the client before
/// the leaf validates, plans, mutates, or reads the server; a
/// leaf that needs none builds none.
enum ObsNeed {
    /// Every checkout needs the client (`pull`).
    Always,
    /// Every checkout except a pull-request checkout, which has
    /// no OBS side to sync (`commit`, `push`).
    UnlessPr,
    /// Only an OBS-backend checkout, or a pinned git-backed one
    /// whose obsinfo revision reads from the server (`update`).
    IfObsBackedOrPinned,
}

/// The Gitea transport credential a working-copy leaf needs,
/// decided from the checkout the gate opens.
enum GiteaNeed {
    /// Any git network I/O needs a credential: neither a token
    /// nor a key configured fails closed here (`push`).
    Strict,
    /// Only a git-backed checkout does git network I/O (`update`,
    /// `commit`).
    IfGitBacked,
    /// No git network I/O (`pull`, `diff`).
    Never,
}

/// The leaf the gate runs for: the name the credential refusal
/// carries, what the leaf's credential authenticates, and — for a
/// leaf that only fetches — which transport URL the gate judges.
/// A leaf that fetches and then pushes carries no single origin:
/// its gate judges every effective transport URL (the fetch URL
/// plus all push destinations).
struct GateLeaf {
    operation: &'static str,
    authenticates: &'static str,
    origin: Option<working_copy::OriginUrlKind>,
    fetches_and_pushes: bool,
}

impl GateLeaf {
    const UPDATE: Self = Self {
        operation: "update",
        authenticates: "the fetch authenticates",
        origin: Some(working_copy::OriginUrlKind::Fetch),
        fetches_and_pushes: false,
    };
    const COMMIT: Self = Self {
        operation: "commit",
        authenticates: "the push authenticates",
        origin: None,
        fetches_and_pushes: true,
    };
    const PULL: Self = Self {
        operation: "pull",
        authenticates: "the pull authenticates",
        origin: Some(working_copy::OriginUrlKind::Fetch),
        fetches_and_pushes: false,
    };
    const PUSH: Self = Self {
        operation: "push",
        authenticates: "the push authenticates",
        origin: None,
        fetches_and_pushes: true,
    };
}

/// The entry gate for working-copy leaves that touch a backend:
/// the opened checkout, the configured OBS base string, and the
/// clients the leaf needs, resolved before any validation,
/// planning, mutation, or network happens. The gate opens the
/// checkout first — a local metadata read — because the
/// required-client set depends on the checkout (a pull-request
/// checkout has no OBS side; an unpinned git-backed checkout
/// needs no OBS client); no validation, planning, mutation, or
/// network runs before the gate resolves. The update leaf
/// preflights its recorded pull request inside the gate, between
/// credential resolution and the scheme check below, so a
/// token-less refusal names the pull request instead of failing
/// with the generic credential error. The preflight reads the
/// record and checks the token only - no network, no mutation -
/// so it runs before the scheme check without weakening it.
/// `checkout`,
/// `checkout-pr`, and `adopt` create checkouts rather than
/// opening one, so they resolve their clients directly — the OBS
/// client strictly, the transport credential leniently (a public
/// or ambient-agent clone) — before any validation runs. A
/// missing checkout fails the leaf's own way
/// (`WorkingCopyNotFound`) before any
/// credential resolution, and a checkout recorded under another
/// instance refuses on the configured base string before any
/// client exists. The library re-validates each client against
/// the checkout at the operation. The gate also proves the
/// transport credential suits the checkout's live origin — an
/// http(s) origin needs a token — before any leaf validation
/// runs.
struct WorkingCopyGate<'a> {
    wc: WorkingCopy,
    obs_base: String,
    client: Option<ObsClient<'a>>,
    auth: Option<GiteaCredentials>,
    checked_submitted: Option<Option<working_copy::SubmittedRecord>>,
}

#[allow(clippy::too_many_arguments)]
fn gate_working_copy<'a>(
    http: &'a UreqClient,
    endpoints: &Endpoints,
    debug: &Debug,
    live: bool,
    obs_need: ObsNeed,
    gitea_need: GiteaNeed,
    leaf: GateLeaf,
    pr_preflight_rev: Option<Option<&str>>,
) -> Result<WorkingCopyGate<'a>, GeectlError> {
    let wc = open_working_copy(live, None)?;
    let (obs_base, _, _) = crate::cli_arms::obs_endpoint(endpoints.instance.as_deref())?;
    let obs_base = ObsClient::normalize_base(&obs_base)?;
    // A checkout recorded under another instance refuses here,
    // before any client exists; the library re-checks the same
    // string once the call runs.
    wc.check_apiurl(&obs_base)?;
    let client = match obs_need {
        ObsNeed::Always => Some(crate::cli_arms::obs_client_from(
            http,
            debug,
            endpoints.instance.as_deref(),
        )?),
        ObsNeed::UnlessPr => {
            if working_copy::is_pull_request_checkout(&wc) {
                None
            } else {
                Some(crate::cli_arms::obs_client_from(
                    http,
                    debug,
                    endpoints.instance.as_deref(),
                )?)
            }
        }
        ObsNeed::IfObsBackedOrPinned => {
            if working_copy::update_needs_obs_client(&wc) {
                Some(crate::cli_arms::obs_client_from(
                    http,
                    debug,
                    endpoints.instance.as_deref(),
                )?)
            } else {
                None
            }
        }
    };
    let auth = match gitea_need {
        GiteaNeed::Strict => Some(require_gitea_auth(endpoints)?),
        GiteaNeed::IfGitBacked => {
            if matches!(wc.backend, Backend::Git) {
                Some(require_gitea_auth(endpoints)?)
            } else {
                None
            }
        }
        GiteaNeed::Never => None,
    };
    // The update preflights its recorded pull request here,
    // between credential resolution and the scheme check: a
    // recorded pull request without a token refuses naming
    // the pull request, before the plan names the PR base or
    // live clears pending state, and before the generic
    // credential refusal below would hide which pull request
    // needs the token. Only the update leaf passes a revision
    // (`Some(rev)`); the other leaves pass `None` and take no
    // preflight. The checked record returns on the gate, so the
    // leaf uses that value instead of reading the record again.
    let checked_submitted =
        match pr_preflight_rev {
            Some(rev) if matches!(wc.backend, Backend::Git) => Some(
                working_copy::require_pr_token(&wc, rev, gitea_auth_ref(&auth).as_ref())?,
            ),
            _ => None,
        };
    // The credential must suit the checkout's live origin, not
    // merely exist: an http(s) origin authenticates with the
    // token header only, so a key-only credential fails closed
    // here with MissingCredentials — before any leaf validation
    // runs — instead of failing late on a 401. An SSH origin
    // takes either credential for the gate, but only the key
    // authenticates the SSH transport: the token only sets an
    // HTTP header git never sends over SSH, so a token-only
    // credential still needs a usable SSH identity for the
    // fetch or push itself. The origin is the effective URL
    // for the leaf's transport (`git remote get-url` applies
    // `url.*.insteadOf`), so a rewrite that turns an SSH origin
    // into an HTTPS one — or the reverse — is judged as the
    // transport git will use. A leaf that fetches and then
    // pushes (`commit`, `push`) judges every effective
    // transport URL — the fetch URL plus all push destinations
    // — because the fetch runs before the push and needs its
    // own credential; a leaf that only fetches judges the fetch
    // URL. OBS-backed checkouts run no git network I/O, so the
    // scheme never refuses them. The library re-checks the same
    // rule at the operation.
    if matches!(wc.backend, Backend::Git) && auth.is_some() {
        let auth_ref = gitea_auth_ref(&auth);
        if leaf.fetches_and_pushes {
            working_copy::require_gitea_auth_for_fetch_and_push(
                auth_ref.as_ref(),
                &wc,
                leaf.operation,
            )?;
        } else {
            // A fetch-only leaf always carries its origin; a
            // fetch-and-push leaf never reaches this branch.
            let origin = leaf
                .origin
                .expect("a fetch-only leaf always carries an origin");
            working_copy::require_gitea_auth_for_origin(
                auth_ref.as_ref(),
                || working_copy::live_origin_url(&wc, origin),
                leaf.operation,
                leaf.authenticates,
            )?;
        }
    }
    Ok(WorkingCopyGate {
        wc,
        obs_base,
        client,
        auth,
        checked_submitted,
    })
}

/// The current directory: the checkout root for every leaf but
/// `checkout`.
fn current_dir() -> Result<PathBuf, GeectlError> {
    std::env::current_dir().map_err(|e| {
        GeectlError::new(
            ErrorKind::InternalError,
            format!("failed to read the current directory: {e}"),
        )
    })
}

/// The working copy in the current directory, for `client`
/// when one is in use: the recorded apiurl must match the
/// client's, so a checkout from another instance refuses at open,
/// naming both URLs. `live` decides whether the record may be
/// healed from the root commit: a dry-run plan must not rewrite
/// `geectl.base-*` config, so it opens read-only. Leaves without
/// a client pass `None` and open unchecked.
fn open_working_copy(live: bool, client: Option<&ObsClient>) -> Result<WorkingCopy, GeectlError> {
    let dir = current_dir()?;
    match (live, client) {
        (true, Some(client)) => working_copy::open_for(client, &dir),
        (true, None) => working_copy::open(&dir),
        (false, Some(client)) => working_copy::open_read_for(client, &dir),
        (false, None) => working_copy::open_read(&dir),
    }
}

/// The dry-run plan, when dry-run is on.
fn plan_of(dry_run: &DryRun) -> Option<Vec<String>> {
    if dry_run.enabled() {
        Some(dry_run.plan())
    } else {
        None
    }
}

/// The backend name for JSON.
fn backend_name(backend: Backend) -> &'static str {
    match backend {
        Backend::Obs => "obs",
        Backend::Git => "git",
    }
}

/// The `status` letter for one state, in `git status --porcelain`
/// vocabulary.
fn status_letter(code: StatusCode) -> &'static str {
    match code {
        StatusCode::Added => "A",
        StatusCode::Modified => "M",
        StatusCode::Deleted => "D",
        StatusCode::Unknown => "?",
        StatusCode::Missing => "!",
        StatusCode::Conflicted => "C",
        StatusCode::Renamed => "R",
    }
}

/// The `status` name for one state, for JSON.
fn status_name(code: StatusCode) -> &'static str {
    match code {
        StatusCode::Added => "added",
        StatusCode::Modified => "modified",
        StatusCode::Deleted => "deleted",
        StatusCode::Unknown => "unknown",
        StatusCode::Missing => "missing",
        StatusCode::Conflicted => "conflicted",
        StatusCode::Renamed => "renamed",
    }
}

/// Adopt the osc working copy at `dir` (the current directory
/// when omitted) into a geectl working copy, in place; with
/// `recursive`, report over the tree of osc checkouts under `dir`
/// instead of adopting one directory.
pub fn adopt(
    dir: Option<&Path>,
    recursive: bool,
    debug: &Debug,
    live: bool,
    instance: Option<&str>,
) -> Result<CommandOutput, GeectlError> {
    let http = UreqClient::new(Timeout::default())?.with_debug(debug.clone());
    let endpoints = endpoints(instance)?;
    let dry_run = DryRun::new(!live).with_debug(debug.clone());
    // The gate resolves the OBS client and the transport
    // credential before the scan or the adopt plans: auth
    // precedes validation, in both modes. The recursive scan
    // classifies osc checkouts against the configured base and
    // converts nothing in dry-run, but it is a remote-capable
    // operation — its dry-run plan resolves credentials too.
    // The adopt clones from a public or ambient-agent origin
    // when no Gitea credential is configured, so the transport
    // credential stays lenient here.
    let client = crate::cli_arms::obs_client_from(&http, debug, endpoints.instance.as_deref())?;
    let auth = gitea_auth(&endpoints, instance)?;
    let auth = gitea_auth_ref(&auth);
    let dir = match dir {
        Some(dir) => dir.to_path_buf(),
        None => current_dir()?,
    };
    if recursive {
        let (obs_base, _, _) = crate::cli_arms::obs_endpoint(instance)?;
        let obs_base = ObsClient::normalize_base(&obs_base)?;
        let report = working_copy::adopt_recursive(
            Some(&client),
            &obs_base,
            &endpoints.instances,
            &dir,
            auth.as_ref(),
            &dry_run,
        )?;
        Ok(adopt_recursive_result(&dir, &report, dry_run.enabled()))
    } else {
        let report =
            working_copy::adopt(&client, &endpoints.instances, &dir, auth.as_ref(), &dry_run)?;
        Ok(adopt_result(
            &dir,
            report.as_ref(),
            dry_run.enabled(),
            plan_of(&dry_run),
        ))
    }
}

/// The `adopt` result: the adopted checkout's record when live,
/// the directory and the plan when dry-run.
fn adopt_result(
    dir: &Path,
    report: Option<&working_copy::AdoptReport>,
    dry_run: bool,
    plan: Option<Vec<String>>,
) -> CommandOutput {
    let header = format!("dir: {}", dir.display());
    match report {
        Some(report) => {
            let wc = &report.working_copy;
            let payload = json!({
                "project": wc.project,
                "package": wc.package,
                "dir": wc.root.to_string_lossy(),
                "backend": backend_name(wc.backend),
                "base": wc.base.to_json(),
                "added": report.added,
                "deleted": report.deleted,
                "status": report.status.iter().map(|entry| json!({
                    "path": entry.path,
                    "code": status_name(entry.code),
                })).collect::<Vec<_>>(),
            });
            let result_line = format!(
                "adopted {}/{} into {} ({} base {})",
                wc.project,
                wc.package,
                wc.root.display(),
                backend_name(wc.backend),
                wc.base.display()
            );
            mutation_result(payload, header, result_line, dry_run, plan)
        }
        None => {
            let payload = json!({
                "dir": dir.to_string_lossy(),
            });
            let result_line = format!("dry-run: would adopt {}", dir.display());
            mutation_result(payload, header, result_line, dry_run, plan)
        }
    }
}

/// The `adopt --recursive` result: the counts and one line per
/// directory, with the converted record when live. The report is
/// the result, not a plan: the per-directory lines follow the
/// count line, and `dry_run` still leads.
fn adopt_recursive_result(
    dir: &Path,
    report: &working_copy::AdoptRecursiveReport,
    dry_run: bool,
) -> CommandOutput {
    let header = format!("dir: {}", dir.display());
    let mut entries = Vec::new();
    let mut detail = Vec::new();
    for entry in &report.entries {
        let (outcome, outcome_text, reason) = match &entry.outcome {
            working_copy::AdoptScanOutcome::Clean => ("clean", "clean".to_string(), None),
            working_copy::AdoptScanOutcome::Changed => ("changed", "changed".to_string(), None),
            working_copy::AdoptScanOutcome::Refused(reason) => (
                "refused",
                format!("refused: {reason}"),
                Some(reason.clone()),
            ),
        };
        let mut item = json!({
            "dir": entry.dir.to_string_lossy(),
            "outcome": outcome,
        });
        if let Some(reason) = reason {
            item["reason"] = json!(reason);
        }
        if let Some(project) = &entry.project {
            item["project"] = json!(project);
        }
        if let Some(package) = &entry.package {
            item["package"] = json!(package);
        }
        if let Some(converted) = &entry.converted {
            let wc = &converted.working_copy;
            item["backend"] = json!(backend_name(wc.backend));
            item["base"] = wc.base.to_json();
        }
        entries.push(item);
        let mut line = format!("{}: {outcome_text}", entry.dir.display());
        if let Some(converted) = &entry.converted {
            let wc = &converted.working_copy;
            line.push_str(&format!(
                " ({} base {})",
                backend_name(wc.backend),
                wc.base.display()
            ));
        }
        detail.push(line);
    }
    let mut payload = json!({
        "dir": dir.to_string_lossy(),
        "clean": report.clean,
        "changed": report.changed,
        "refused": report.refused,
        "converted": report.converted,
        "entries": entries,
    });
    payload["dry_run"] = json!(dry_run);
    let result_line = format!(
        "clean: {} changed: {} refused: {} converted: {}",
        report.clean, report.changed, report.refused, report.converted
    );
    let mut lines = vec![header, format!("dry_run: {dry_run}"), result_line];
    lines.extend(detail);
    CommandOutput::new(payload, lines.join("\n"))
}
/// Check out package `package` in project `project` into
/// `<project>/<package>/` under the current directory; without a
/// package, every package in the project, one working copy each.
pub fn checkout(
    project: &str,
    package: Option<&str>,
    rev: Option<&str>,
    debug: &Debug,
    live: bool,
    instance: Option<&str>,
) -> Result<CommandOutput, GeectlError> {
    let http = UreqClient::new(Timeout::default())?.with_debug(debug.clone());
    let endpoints = endpoints(instance)?;
    // The clients resolve before any validation runs: auth
    // precedes validation, in both modes. The checkout clones
    // from a public or ambient-agent origin when no Gitea
    // credential is configured, so the transport credential
    // stays lenient here.
    let client = crate::cli_arms::obs_client_from(&http, debug, endpoints.instance.as_deref())?;
    let dry_run = DryRun::new(!live).with_debug(debug.clone());
    let auth = gitea_auth(&endpoints, instance)?;
    let auth = gitea_auth_ref(&auth);
    if package.is_none() && rev.is_some() {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            "checkout --rev needs a package: a revision pin is per package",
        ));
    }
    // The revision parses after the gate: a bad --rev fails as
    // InvalidInput once credentials resolve.
    let rev = rev.map(RevisionSpec::parse).transpose()?;
    let dir = current_dir()?;
    match package {
        Some(package) => {
            let target = working_copy::checkout_target(&dir, project, package)?;
            let wc = working_copy::checkout(
                &client,
                project,
                package,
                rev.as_ref(),
                &dir,
                auth.as_ref(),
                &dry_run,
            )?;
            Ok(checkout_result(
                project,
                package,
                &target,
                wc.as_ref(),
                dry_run.enabled(),
                plan_of(&dry_run),
            ))
        }
        None => {
            let project_dir = working_copy::checkout_project_target(&dir, project)?;
            let report =
                working_copy::checkout_project(&client, project, &dir, auth.as_ref(), &dry_run)?;
            Ok(checkout_project_result(
                project,
                &project_dir,
                &report,
                dry_run.enabled(),
                plan_of(&dry_run),
            ))
        }
    }
}

/// Validate every request-checkout source before any checkout
/// writes: each pinned revision parses, each target is a valid
/// checkout path and does not already exist, and each source's
/// discovery, revision-kind match, clone URL, git pin
/// agreement, and file plan pass. Returns the parsed revision and target per source, in
/// source order.
fn preflight_request_checkouts(
    dir: &Path,
    client: &ObsClient,
    sources: &[crate::obs::RequestCheckoutSource],
) -> Result<Vec<(Option<RevisionSpec>, PathBuf)>, GeectlError> {
    // Cheap local checks for every source first, then the
    // server-side discovery each checkout would refuse on.
    let mut planned = Vec::with_capacity(sources.len());
    for source in sources {
        let rev = source
            .source_rev
            .as_deref()
            .map(RevisionSpec::parse)
            .transpose()?;
        let target =
            working_copy::checkout_target(dir, &source.source_project, &source.source_package)?;
        working_copy::refuse_existing_checkout_target(&client.base, &target)?;
        planned.push((rev, target));
    }
    // Two sources whose targets differ only in case collide
    // mid-run on a case-insensitive filesystem.
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    for (_, target) in &planned {
        if !seen.insert(target.to_string_lossy().to_lowercase()) {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!(
                    "request checkout sources collide at {} on a case-insensitive filesystem",
                    target.display()
                ),
            ));
        }
    }
    for (source, (rev, _)) in sources.iter().zip(&planned) {
        working_copy::preflight_checkout(
            client,
            &source.source_project,
            &source.source_package,
            rev.as_ref(),
            dir,
        )?;
    }
    Ok(planned)
}

/// Check out submit request `id`'s source packages into
/// `<source-project>/<source-package>/` under the current
/// directory, at the revision each action pins. The request is
/// read first, in both modes, so a dry-run plans exactly the
/// checkouts a live run writes; a request with no checkoutable
/// action refuses before anything is written.
pub fn checkout_request(
    id: &str,
    debug: &Debug,
    live: bool,
    instance: Option<&str>,
) -> Result<CommandOutput, GeectlError> {
    let http = UreqClient::new(Timeout::default())?.with_debug(debug.clone());
    let endpoints = endpoints(instance)?;
    // The clients resolve before any validation runs: auth
    // precedes validation, in both modes, like `checkout`.
    let client = crate::cli_arms::obs_client_from(&http, debug, endpoints.instance.as_deref())?;
    let dry_run = DryRun::new(!live).with_debug(debug.clone());
    let auth = gitea_auth(&endpoints, instance)?;
    let auth = gitea_auth_ref(&auth);
    let request = client.show_request(id)?;
    let sources = crate::obs::request_checkout_sources(&request)?;
    let dir = current_dir()?;
    // Every revision and target validates before the first
    // checkout writes: a later refusal must not leave an
    // earlier checkout behind blocking the retry.
    let planned = preflight_request_checkouts(&dir, &client, &sources)?;
    let mut checkouts = Vec::new();
    let mut detail = Vec::new();
    for (source, (rev, target)) in sources.iter().zip(&planned) {
        let wc = working_copy::checkout(
            &client,
            &source.source_project,
            &source.source_package,
            rev.as_ref(),
            &dir,
            auth.as_ref(),
            &dry_run,
        )?;
        let mut entry = json!({
            "source_project": source.source_project,
            "source_package": source.source_package,
            "source_rev": source.source_rev,
            "dir": target.to_string_lossy(),
        });
        if let Some(wc) = &wc {
            entry["backend"] = json!(backend_name(wc.backend));
            entry["base"] = wc.base.to_json();
            detail.push(format!(
                "checked out {}/{} into {} ({} base {})",
                source.source_project,
                source.source_package,
                wc.root.display(),
                backend_name(wc.backend),
                wc.base.display()
            ));
        } else {
            detail.push(format!(
                "dry-run: would check out {}/{} into {}",
                source.source_project,
                source.source_package,
                target.display()
            ));
        }
        checkouts.push(entry);
    }
    let payload = json!({
        "id": request.id,
        "checkouts": checkouts,
    });
    let header = format!("id: {}", request.id);
    let result_line = detail.join("\n");
    Ok(mutation_result(
        payload,
        header,
        result_line,
        dry_run.enabled(),
        plan_of(&dry_run),
    ))
}

/// The `checkout` result: the checkout record when live, the target
/// path when dry-run.
fn checkout_result(
    project: &str,
    package: &str,
    target: &Path,
    wc: Option<&WorkingCopy>,
    dry_run: bool,
    plan: Option<Vec<String>>,
) -> CommandOutput {
    let header = format!("project: {project} package: {package}");
    match wc {
        Some(wc) => {
            let payload = json!({
                "project": project,
                "package": package,
                "dir": wc.root.to_string_lossy(),
                "backend": backend_name(wc.backend),
                "base": wc.base.to_json(),
            });
            let result_line = format!(
                "checked out {project}/{package} into {} ({} base {})",
                wc.root.display(),
                backend_name(wc.backend),
                wc.base.display()
            );
            mutation_result(payload, header, result_line, dry_run, plan)
        }
        None => {
            let payload = json!({
                "project": project,
                "package": package,
                "dir": target.to_string_lossy(),
            });
            let result_line = format!(
                "dry-run: would check out {project}/{package} into {}",
                target.display()
            );
            mutation_result(payload, header, result_line, dry_run, plan)
        }
    }
}

/// The `checkout` result without a package: the packages written
/// and the packages skipped, in alphabetical order. In dry-run
/// the plan names each target; the per-package lines carry the
/// live record only.
fn checkout_project_result(
    project: &str,
    project_dir: &Path,
    report: &CheckoutProjectReport,
    dry_run: bool,
    plan: Option<Vec<String>>,
) -> CommandOutput {
    let header = format!("project: {project}");
    let mut packages = Vec::new();
    let mut detail = Vec::new();
    for entry in &report.packages {
        match &entry.record {
            Some(wc) => {
                packages.push(json!({
                    "package": entry.package,
                    "dir": entry.dir.to_string_lossy(),
                    "backend": backend_name(wc.backend),
                    "base": wc.base.to_json(),
                }));
                detail.push(format!(
                    "{} ({} base {})",
                    entry.package,
                    backend_name(wc.backend),
                    wc.base.display()
                ));
            }
            None => {
                packages.push(json!({
                    "package": entry.package,
                    "dir": entry.dir.to_string_lossy(),
                }));
            }
        }
    }
    let mut skipped = Vec::new();
    for skip in &report.skipped {
        skipped.push(json!({
            "package": skip.package,
            "reason": skip.reason,
        }));
        detail.push(format!("skipped {}: {}", skip.package, skip.reason));
    }
    let count = report.packages.len();
    let noun = if count == 1 { "package" } else { "packages" };
    let mut result_line = if dry_run {
        format!(
            "dry-run: would check out {count} {noun} into {}",
            project_dir.display()
        )
    } else {
        format!("checked out {count} {noun} into {}", project_dir.display())
    };
    if !report.skipped.is_empty() {
        result_line.push_str(&format!(" ({} skipped)", report.skipped.len()));
    }
    if !detail.is_empty() {
        result_line.push('\n');
        result_line.push_str(&detail.join("\n"));
    }
    let payload = json!({
        "project": project,
        "packages": packages,
        "skipped": skipped,
    });
    mutation_result(payload, header, result_line, dry_run, plan)
}

/// The refusal for an OBS handle: `checkout-pr` checks out a
/// Gitea pull request, never an OBS submit request. Refused by the
/// public leaf after the gate resolves and again in the cores, as
/// enforcement — the pull-request group's `build-comment` refuses
/// its OBS handle the same way.
fn obs_reference_error(id: u64) -> GeectlError {
    GeectlError::new(
        ErrorKind::UnsupportedFlagForBackend,
        format!("checkout-pr checks out a Gitea pull request; {id} is an OBS submit request"),
    )
}

/// Check out the Gitea pull request `reference` into
/// `<owner>/<repo>/` under the current directory: the head repo at
/// its head branch, with the handle and the head repo and branch
/// recorded in `geectl.pr-ref`, `geectl.pr-head-repo`, and
/// `geectl.pr-head-branch`. Dry-run by default: the plan names the
/// reference and the target, and clones nothing — the head repo and
/// branch are known only after `pr_get`, so they are live-only
/// detail. Both modes build the Gitea client first (which fails
/// closed without a token, like the pull-request group's Gitea
/// arm); `--live` clones.
/// The OBS base comes from the configured instance without OBS
/// credentials: the checkout contacts Gitea, and the OBS handle
/// is used only for its configured base when checking and writing
/// local metadata.
pub fn checkout_pr(
    reference: &str,
    debug: &Debug,
    live: bool,
    instance: Option<&str>,
) -> Result<CommandOutput, GeectlError> {
    let http = UreqClient::new(Timeout::default())?.with_debug(debug.clone());
    let endpoints = endpoints(instance)?;
    let dry_run = DryRun::new(!live).with_debug(debug.clone());
    let dir = current_dir()?;
    // The gate resolves the Gitea client and the transport
    // credential before the handle parses: auth precedes
    // validation, in both modes. The checkout contacts Gitea
    // for the pull request and clones from a public or
    // ambient-agent origin when no credential is configured,
    // so the transport credential stays lenient here; the OBS
    // base only names the instance the record is associated
    // with, and needs no OBS credentials.
    let (obs_base, _, _) = crate::cli_arms::obs_endpoint(instance)?;
    let gitea = crate::cli_gitea::gitea_client(&http, debug, instance)?;
    let auth = gitea_auth(&endpoints, instance)?;
    let auth = gitea_auth_ref(&auth);
    // The handle parses after the gate: an invalid handle fails
    // as InvalidInput once credentials resolve (the pull-request
    // group parses its handles the same way).
    let reference: PullRequestRef = reference.parse()?;
    if let PullRequestRef::Obs(id) = &reference {
        return Err(obs_reference_error(*id));
    }
    if live {
        checkout_pr_with(&obs_base, &gitea, &reference, &dir, auth.as_ref())
    } else {
        checkout_pr_dry_run(&reference, gitea.base_url(), &dir, &dry_run)
    }
}

/// The live `checkout-pr` core over the clients the public leaf
/// builds: the OBS base names the instance the record is
/// associated with, the Gitea client resolves the pull request.
/// The OBS reference is refused again here, as enforcement.
pub(crate) fn checkout_pr_with(
    obs_base: &str,
    gitea: &GiteaClient,
    reference: &PullRequestRef,
    dir: &Path,
    auth: Option<&working_copy::GiteaAuth<'_>>,
) -> Result<CommandOutput, GeectlError> {
    let (owner, repo) = match reference {
        PullRequestRef::Gitea { owner, repo, .. } => (owner.as_str(), repo.as_str()),
        PullRequestRef::Obs(id) => return Err(obs_reference_error(*id)),
    };
    let target = working_copy::checkout_target(dir, owner, repo)?;
    let wc = working_copy::checkout_pull_request(obs_base, gitea, reference, dir, auth)?;
    Ok(checkout_pr_result(
        reference,
        owner,
        repo,
        &target,
        Some(&wc),
        false,
        None,
    ))
}

/// The dry-run `checkout-pr`: the plan names the reference and the
/// target. The head repo and branch are known only after `pr_get`,
/// so they are live-only detail — the plan stays honest about what
/// a dry-run knows. The scheme is known without the read, though:
/// the live checkout clones the head from this base and refuses a
/// non-http(s) scheme there, so the dry-run refuses the same way,
/// before the plan is recorded — a plan for a checkout that cannot
/// land is a lie.
fn checkout_pr_dry_run(
    reference: &PullRequestRef,
    gitea_base: &str,
    dir: &Path,
    dry_run: &DryRun,
) -> Result<CommandOutput, GeectlError> {
    let (owner, repo) = match reference {
        PullRequestRef::Gitea { owner, repo, .. } => (owner.as_str(), repo.as_str()),
        PullRequestRef::Obs(id) => return Err(obs_reference_error(*id)),
    };
    working_copy::http_clone_url(
        "pull-request head URL",
        &build_url(gitea_base, &[owner, &format!("{repo}.git")], &[]),
    )?;
    let target = working_copy::checkout_target(dir, owner, repo)?;
    // The live checkout refuses an existing target before the
    // pull-request read; the dry-run refuses here, before the plan
    // is recorded — a plan for a checkout that cannot land is a lie.
    working_copy::refuse_existing_target(&target)?;
    dry_run.allow(&format!("check out {reference} into {}", target.display()));
    Ok(checkout_pr_result(
        reference,
        owner,
        repo,
        &target,
        None,
        true,
        plan_of(dry_run),
    ))
}

/// The `checkout-pr` result: the checkout record when live, the
/// target path when dry-run. The header echoes the pull-request
/// handle; the payload carries the recorded head repo and branch.
fn checkout_pr_result(
    reference: &PullRequestRef,
    project: &str,
    package: &str,
    target: &Path,
    wc: Option<&WorkingCopy>,
    dry_run: bool,
    plan: Option<Vec<String>>,
) -> CommandOutput {
    let header = format!("pull request: {reference}");
    match wc {
        Some(wc) => {
            let payload = json!({
                "reference": reference.to_string(),
                "project": project,
                "package": package,
                "dir": wc.root.to_string_lossy(),
                "backend": backend_name(wc.backend),
                "base_rev": wc.base.as_git().unwrap_or_default(),
                "pr_head_repo": wc.pr_head_repo,
                "pr_head_branch": wc.pr_head_branch,
            });
            let result_line = match (wc.pr_head_repo.as_deref(), wc.pr_head_branch.as_deref()) {
                (Some(head_repo), Some(head_branch)) => format!(
                    "checked out {reference} into {} (git base {}, head {head_repo}@{head_branch})",
                    wc.root.display(),
                    wc.base.as_git().unwrap_or_default(),
                ),
                _ => format!(
                    "checked out {reference} into {} (git base {})",
                    wc.root.display(),
                    wc.base.as_git().unwrap_or_default(),
                ),
            };
            mutation_result(payload, header, result_line, dry_run, plan)
        }
        None => {
            let payload = json!({
                "reference": reference.to_string(),
                "project": project,
                "package": package,
                "dir": target.to_string_lossy(),
            });
            let result_line = format!(
                "dry-run: would check out {reference} into {}",
                target.display()
            );
            mutation_result(payload, header, result_line, dry_run, plan)
        }
    }
}

/// The error for an update on a checkout backed by a recorded pull
/// request without Gitea credentials: the pull-request read needs a
/// token.
pub(crate) fn update_needs_gitea_credentials(reference: &PullRequestRef) -> GeectlError {
    GeectlError::new(
        ErrorKind::MissingCredentials,
        format!(
            "updating a checkout backed by {reference} needs Gitea credentials (GEECTL_GITEA_TOKEN or GEECTL_GITEA_TOKEN_FILE)"
        ),
    )
}

/// Update the working copy in the current directory to the latest
/// base (or to `--rev`); `--continue` finishes a stopped rebase,
/// `--abort` abandons it.
pub fn update(
    rev: Option<&str>,
    continue_: bool,
    abort: bool,
    debug: &Debug,
    live: bool,
    instance: Option<&str>,
) -> Result<CommandOutput, GeectlError> {
    // A continue or abort is local git only: no OBS client, no
    // Gitea token — the rebase state and the stash are already in
    // the checkout.
    if continue_ {
        return update_continue(debug, live);
    }
    if abort {
        return update_abort(debug, live);
    }
    let http = UreqClient::new(Timeout::default())?.with_debug(debug.clone());
    let endpoints = endpoints(instance)?;
    let dry_run = DryRun::new(!live).with_debug(debug.clone());
    // The gate resolves the clients the update needs — the OBS
    // client for an OBS-backend checkout or a pinned git-backed
    // one, the Gitea transport credential for a git-backed one —
    // before the revision parses or the update plans: auth
    // precedes validation, in both modes.
    let mut gate = gate_working_copy(
        &http,
        &endpoints,
        debug,
        live,
        ObsNeed::IfObsBackedOrPinned,
        GiteaNeed::IfGitBacked,
        GateLeaf::UPDATE,
        Some(rev),
    )?;
    // The revision parses after the gate: a bad --rev fails as
    // InvalidInput once credentials resolve. The update itself
    // re-parses it when it resolves the target.
    if let Some(rev) = rev {
        RevisionSpec::parse(rev)?;
    }
    let auth = gitea_auth_ref(&gate.auth);
    // A recorded pull request names the update target, and the
    // reader below reads it with the gate-resolved token — the SSH
    // key authenticates the git transport only, never the API.
    // The gate proves the token before the plan names the PR base
    // or live clears pending state, so a token-less refusal leaves
    // both exactly as they were. A caller with an independently
    // authenticated reader preflights its own credential instead.
    // The preflight returns the checked record, so the plan and
    // the live update use that value instead of reading the record
    // again: one `git config` read per update, not one per step.
    // The checked record comes from the gate, which preflighted
    // it before the scheme check; see gate_working_copy.
    let checked_submitted = gate.checked_submitted;
    // The pull-request target read for the update: built from the
    // gate-resolved Gitea credentials, and read only when the
    // checkout backs a recorded pull request — a checkout without
    // one never constructs the client.
    let pr_target = |reference: &PullRequestRef| -> Result<PullRequestTarget, GeectlError> {
        let Some(auth) = auth.as_ref() else {
            return Err(update_needs_gitea_credentials(reference));
        };
        let Some(token) = auth.token else {
            return Err(update_needs_gitea_credentials(reference));
        };
        let gitea = GiteaClient::with_base(
            &http,
            auth.url,
            Credentials::Bearer {
                token: token.clone(),
            },
        )?;
        let pr = PullRequestClient::new(None, Some(&gitea)).show(reference)?;
        Ok(PullRequestTarget {
            status: pr.status,
            target: pr.target,
        })
    };
    let report = working_copy::update_checked(
        &mut gate.wc,
        gate.client.as_ref(),
        &gate.obs_base,
        rev,
        auth.as_ref(),
        &dry_run,
        &pr_target,
        checked_submitted,
    )?;
    Ok(update_result(
        &gate.wc,
        report.as_ref(),
        dry_run.enabled(),
        plan_of(&dry_run),
    ))
}

/// Continue a stopped rebase: stage the resolved files and finish
/// the rebase, reported as an update.
fn update_continue(debug: &Debug, live: bool) -> Result<CommandOutput, GeectlError> {
    use working_copy::ResolutionPlan;

    let dry_run = DryRun::new(!live).with_debug(debug.clone());
    let mut wc = open_working_copy(live, None)?;
    let Some(plan) = working_copy::plan_resolution(&wc, &dry_run)? else {
        let report = working_copy::update_continue(&mut wc, &dry_run)?;
        return Ok(update_result(&wc, report.as_ref(), false, None));
    };
    let action = match plan {
        ResolutionPlan::Continue { adopt_target: true } => {
            "dry-run: would continue the stopped rebase and adopt the parked update target"
        }
        ResolutionPlan::Continue {
            adopt_target: false,
        } => "dry-run: would continue the stopped rebase",
        ResolutionPlan::Stage { adopt_target: true } => {
            "dry-run: would stage the resolved files and adopt the parked update target"
        }
        ResolutionPlan::Stage {
            adopt_target: false,
        } => "dry-run: would stage the resolved files",
        ResolutionPlan::AdoptTarget => "dry-run: would adopt the parked update target",
        ResolutionPlan::Nothing => "nothing to continue",
    };
    Ok(mutation_result(
        json!({"project": wc.project, "package": wc.package}),
        format!("project: {} package: {}", wc.project, wc.package),
        format!("{action} in {}/{}", wc.project, wc.package),
        true,
        plan_of(&dry_run),
    ))
}

/// The `base_rev` payload value: the base revision (or git
/// head), null when the package has no revision yet — the same
/// shape `Base::to_json` renders, never the display string.
fn base_rev_json(base: &Base) -> serde_json::Value {
    if base.is_obs_empty() {
        serde_json::Value::Null
    } else {
        json!(base.display())
    }
}

/// Abandon a stopped rebase: drop the rebase state and restore
/// the pre-rebase tree.
fn update_abort(debug: &Debug, live: bool) -> Result<CommandOutput, GeectlError> {
    use working_copy::AbortOutcome;

    let dry_run = DryRun::new(!live).with_debug(debug.clone());
    let mut wc = open_working_copy(live, None)?;
    let header = format!("project: {} package: {}", wc.project, wc.package);
    let action = match working_copy::abort_rebase_outcome(&mut wc, &dry_run)? {
        AbortOutcome::Aborted => {
            let payload = json!({
                "project": wc.project,
                "package": wc.package,
                "aborted": true,
                "base_rev": base_rev_json(&wc.base),
            });
            let result_line = format!(
                "aborted the rebase in {}/{}; base unchanged at {}",
                wc.project,
                wc.package,
                wc.base.display()
            );
            return Ok(mutation_result(payload, header, result_line, false, None));
        }
        AbortOutcome::WouldAbort => "dry-run: would abort the stopped rebase",
        AbortOutcome::Nothing => "nothing to abort",
    };
    Ok(mutation_result(
        json!({"project": wc.project, "package": wc.package}),
        header,
        format!("{action} in {}/{}", wc.project, wc.package),
        true,
        plan_of(&dry_run),
    ))
}

/// The `update` result: the old and new base, the conflicts a
/// stopped rebase left, and the files the continue staged from
/// those conflicts.
fn update_result(
    wc: &WorkingCopy,
    report: Option<&UpdateReport>,
    dry_run: bool,
    plan: Option<Vec<String>>,
) -> CommandOutput {
    let header = format!("project: {} package: {}", wc.project, wc.package);
    match report {
        Some(report) => {
            let payload = json!({
                "project": wc.project,
                "package": wc.package,
                "updated": report.updated,
                "old_base": report.old_base.to_json(),
                "new_base": report.new_base.to_json(),
                "conflicts": report.conflicts,
                "resolved": report.resolved,
                "stash_remaining": report.stash_remaining,
            });
            let mut result_line = if !report.conflicts.is_empty() {
                format!(
                    "update stopped with conflicts in: {}",
                    report.conflicts.join(", ")
                )
            } else if !report.resolved.is_empty() {
                if report.updated {
                    format!(
                        "resolved {} in {}/{}; updated {}/{} to base {}",
                        report.resolved.join(", "),
                        wc.project,
                        wc.package,
                        wc.project,
                        wc.package,
                        report.new_base.display()
                    )
                } else {
                    format!(
                        "resolved {} in {}/{}",
                        report.resolved.join(", "),
                        wc.project,
                        wc.package
                    )
                }
            } else if report.updated {
                format!(
                    "updated {}/{} to base {}",
                    wc.project,
                    wc.package,
                    report.new_base.display()
                )
            } else {
                format!(
                    "{}/{} is already at base {}",
                    wc.project,
                    wc.package,
                    report.new_base.display()
                )
            };
            if report.stash_remaining {
                if !report.conflicts.is_empty() {
                    result_line.push_str(
                        "; stashed changes remain in the stash (resolve the conflicts, then run update --continue to restore them)",
                    );
                } else {
                    // Conflicts are resolved: a second update --continue
                    // would be refused, so point at resolve instead.
                    result_line.push_str(
                        "; stashed changes remain in the stash (run resolve to restore them)",
                    );
                }
            }
            mutation_result(payload, header, result_line, dry_run, plan)
        }
        None => {
            let payload = json!({
                "project": wc.project,
                "package": wc.package,
            });
            let result_line = format!("dry-run: would update {}/{}", wc.project, wc.package);
            mutation_result(payload, header, result_line, dry_run, plan)
        }
    }
}

/// Show the working copy's state against the base.
pub fn status(debug: &Debug) -> Result<CommandOutput, GeectlError> {
    let _ = debug;
    let wc = open_working_copy(false, None)?;
    let entries = working_copy::status(&wc)?;
    Ok(status_result(&wc, &entries))
}

/// The `status` result: the entries, one `{letter} {path}` line
/// each.
fn status_result(wc: &WorkingCopy, entries: &[working_copy::StatusEntry]) -> CommandOutput {
    let payload = json!({
        "project": wc.project,
        "package": wc.package,
        "entries": entries.iter().map(|entry| json!({
            "path": entry.path,
            "status": status_name(entry.code),
        })).collect::<Vec<_>>(),
    });
    let text = if entries.is_empty() {
        "no changes".to_string()
    } else {
        entries
            .iter()
            .map(|entry| format!("{} {}", status_letter(entry.code), entry.path))
            .collect::<Vec<_>>()
            .join("\n")
    };
    CommandOutput::new(
        payload,
        with_header(
            &format!("project: {} package: {}", wc.project, wc.package),
            text,
        ),
    )
}

/// Show the diff of the worktree and the index against the base.
/// A content command: the text IS the diff. A failed link-target
/// read degrades: the plain halves print and the failure is a
/// stderr note, not an error.
pub fn diff(debug: &Debug, instance: Option<&str>) -> Result<CommandOutput, GeectlError> {
    let _ = debug;
    let wc = open_working_copy(false, None)?;
    // The link read runs only on a linked checkout: an unlinked
    // `diff` stays purely local — no HTTP client, no config, no
    // credentials — exactly as before. A linked `diff` reads the
    // link target from the server, so it resolves credentials
    // strictly like every other OBS-touching leaf.
    let (diff, note) = if working_copy::is_linked(&wc)? {
        let http = UreqClient::new(Timeout::default())?.with_debug(debug.clone());
        let endpoints = endpoints(instance)?;
        let client = crate::cli_arms::obs_client_from(&http, debug, endpoints.instance.as_deref())?;
        working_copy::diff(&wc, Some(&client))?
    } else {
        working_copy::diff(&wc, None)?
    };
    if let Some(note) = note {
        eprintln!("{note}");
    }
    Ok(diff_result(&wc, &diff))
}

/// The `diff` result: the diff verbatim, or `no changes` when the
/// diff is empty.
fn diff_result(wc: &WorkingCopy, diff: &str) -> CommandOutput {
    let payload = json!({
        "project": wc.project,
        "package": wc.package,
        "diff": diff,
    });
    let text = if diff.trim().is_empty() {
        "no changes".to_string()
    } else {
        diff.to_string()
    };
    CommandOutput::new(payload, text)
}

/// Stage `files` for commit.
pub fn add(files: &[String], debug: &Debug, live: bool) -> Result<CommandOutput, GeectlError> {
    let _ = debug;
    let dry_run = DryRun::new(!live).with_debug(debug.clone());
    let wc = open_working_copy(live, None)?;
    working_copy::add(&wc, files, &dry_run)?;
    Ok(add_result(&wc, files, dry_run.enabled(), plan_of(&dry_run)))
}

/// The `add` result: the staged files.
fn add_result(
    wc: &WorkingCopy,
    files: &[String],
    dry_run: bool,
    plan: Option<Vec<String>>,
) -> CommandOutput {
    let header = format!("project: {} package: {}", wc.project, wc.package);
    let payload = json!({
        "project": wc.project,
        "package": wc.package,
        "files": files,
    });
    let result_line = if dry_run {
        format!(
            "dry-run: would stage {} in {}/{}",
            files.join(", "),
            wc.project,
            wc.package
        )
    } else {
        format!(
            "staged {} in {}/{}",
            files.join(", "),
            wc.project,
            wc.package
        )
    };
    mutation_result(payload, header, result_line, dry_run, plan)
}

/// Remove `files` from the working copy.
pub fn rm(files: &[String], debug: &Debug, live: bool) -> Result<CommandOutput, GeectlError> {
    let _ = debug;
    let dry_run = DryRun::new(!live).with_debug(debug.clone());
    let wc = open_working_copy(live, None)?;
    working_copy::rm(&wc, files, &dry_run)?;
    Ok(rm_result(&wc, files, dry_run.enabled(), plan_of(&dry_run)))
}

/// The `rm` result: the removed files.
fn rm_result(
    wc: &WorkingCopy,
    files: &[String],
    dry_run: bool,
    plan: Option<Vec<String>>,
) -> CommandOutput {
    let header = format!("project: {} package: {}", wc.project, wc.package);
    let payload = json!({
        "project": wc.project,
        "package": wc.package,
        "files": files,
    });
    let result_line = if dry_run {
        format!(
            "dry-run: would remove {} from {}/{}",
            files.join(", "),
            wc.project,
            wc.package
        )
    } else {
        format!(
            "removed {} from {}/{}",
            files.join(", "),
            wc.project,
            wc.package
        )
    };
    mutation_result(payload, header, result_line, dry_run, plan)
}

/// Stage new files and worktree deletions.
pub fn addremove(debug: &Debug, live: bool) -> Result<CommandOutput, GeectlError> {
    let _ = debug;
    let dry_run = DryRun::new(!live).with_debug(debug.clone());
    let wc = open_working_copy(live, None)?;
    working_copy::addremove(&wc, &dry_run)?;
    Ok(addremove_result(&wc, dry_run.enabled(), plan_of(&dry_run)))
}

/// The `addremove` result.
fn addremove_result(wc: &WorkingCopy, dry_run: bool, plan: Option<Vec<String>>) -> CommandOutput {
    let header = format!("project: {} package: {}", wc.project, wc.package);
    let payload = json!({
        "project": wc.project,
        "package": wc.package,
    });
    let result_line = if dry_run {
        format!(
            "dry-run: would stage new files and worktree deletions in {}/{}",
            wc.project, wc.package
        )
    } else {
        format!(
            "staged new files and worktree deletions in {}/{}",
            wc.project, wc.package
        )
    };
    mutation_result(payload, header, result_line, dry_run, plan)
}

/// The `import-srcpkg` options.
pub struct ImportSrcpkgOptions<'a> {
    /// The local source RPM path.
    pub srpm: &'a Path,
    /// The project to import into.
    pub project: &'a str,
    /// The package name; the SRPM name when omitted.
    pub name: Option<&'a str>,
    /// The package title; the SRPM summary when omitted.
    pub title: Option<&'a str>,
    /// The package description; the SRPM description when omitted.
    pub description: Option<&'a str>,
    /// Replace differing files and stage deletions of tracked
    /// files the SRPM does not carry.
    pub delete_old_files: bool,
    /// Commit the staged import.
    pub commit: bool,
    /// The commit message; a generated import message when omitted.
    pub message: Option<&'a str>,
}

/// The git-backed refusal: the preflight and the post-checkout
/// race defence refuse with one wording.
fn import_srcpkg_git_backed_error() -> GeectlError {
    GeectlError::new(
        ErrorKind::InvalidInput,
        "import-srcpkg into a git-backed (scmsync) checkout is not supported: the package files live in the repository, import there with git",
    )
}

/// Remove the checkout this run created at `target`. The caller
/// verified the target did not exist before the run, so the
/// removal preserves every pre-existing user file.
fn remove_fresh_checkout(target: &Path) {
    let _ = std::fs::remove_dir_all(target);
}

/// The tracked files an import renames by spelling alone: an
/// imported name that is not tracked verbatim but folds to a
/// tracked name (`Foo.spec` tracked, `foo.spec` imported). On a
/// case-insensitive checkout the extraction overwrites the
/// tracked file while the index keeps the old spelling, and
/// the stale-file filter then removes the imported file as
/// not carried by the SRPM.
fn import_alias_renames(tracked: &[String], imported: &[String]) -> Vec<(String, String)> {
    imported
        .iter()
        .filter(|name| !tracked.contains(name))
        .filter_map(|name| {
            tracked
                .iter()
                .find(|old| {
                    working_copy::folded_file_name(old) == working_copy::folded_file_name(name)
                })
                .map(|old| (old.clone(), name.clone()))
        })
        .collect()
}

/// Extract the SRPM payload into the fresh checkout and stage
/// it, staging deletions of tracked files the SRPM does not
/// carry when `delete_old_files` holds. A spelling-only rename
/// of a tracked file is staged explicitly before extraction
/// (see `import_alias_renames`); without `delete_old_files` it
/// refuses before anything is written, since the rename
/// deletes the old spelling. Returns the extracted names and
/// the staged deletions.
fn stage_import_files(
    wc: &WorkingCopy,
    files: &[crate::import_srcpkg::SourceFile],
    delete_old_files: bool,
    dry_run: &DryRun,
) -> Result<(Vec<String>, Vec<String>), GeectlError> {
    let file_names: Vec<String> = files.iter().map(|file| file.name.clone()).collect();
    let tracked = working_copy::tracked_files(wc)?;
    let renames = import_alias_renames(&tracked, &file_names);
    if !delete_old_files && let Some((old, new)) = renames.first() {
        return Err(GeectlError::new(
            ErrorKind::AlreadyExists,
            format!(
                "{new:?} already exists as {old:?} (pass --delete-old-files to rename it to the SRPM spelling)"
            ),
        ));
    }
    for (old, new) in &renames {
        working_copy::rename_tracked(wc, old, new, dry_run)?;
    }
    let extracted = crate::import_srcpkg::extract_source_files(&wc.root, files, delete_old_files)?;
    working_copy::add(wc, &extracted, dry_run)?;
    let mut deleted: Vec<String> = renames.iter().map(|(old, _)| old.clone()).collect();
    if delete_old_files {
        let keep: std::collections::BTreeSet<&str> =
            file_names.iter().map(String::as_str).collect();
        for entry in working_copy::status(wc)? {
            if entry.code == StatusCode::Deleted && !deleted.contains(&entry.path) {
                deleted.push(entry.path);
            }
        }
        // Tracked files the SRPM does not carry are still on
        // disk after extraction; remove and stage them.
        let tracked = working_copy::tracked_files(wc)?;
        let stale: Vec<String> = tracked
            .into_iter()
            .filter(|path| !keep.contains(path.as_str()))
            .collect();
        if !stale.is_empty() {
            working_copy::rm(wc, &stale, dry_run)?;
            deleted.extend(stale);
        }
    }
    Ok((extracted, deleted))
}

/// Re-apply explicit `--title`/`--description` values after
/// the import commit: the commit's meta sync writes the
/// spec's Summary and description into the package meta, so
/// an explicit value is written back over it, keeping the
/// synced URL and every other meta field. Returns the final
/// title and description. A failure is reported by the
/// caller, never errored: the source commit already landed.
fn reapply_explicit_meta(
    client: &ObsClient<'_>,
    project: &str,
    package: &str,
    title: Option<&str>,
    description: Option<&str>,
    dry_run: &DryRun,
) -> Result<(String, String), GeectlError> {
    let (body, mut meta) = client.read_package_meta(project, package)?;
    if let Some(title) = title {
        meta.title = Some(title.to_string());
    }
    if let Some(description) = description {
        meta.description = Some(description.to_string());
    }
    client.set_package_meta_from_snapshot(
        project,
        package,
        &meta,
        dry_run,
        DevelGuardBypass::from_flag(false),
        &body,
    )?;
    Ok((
        meta.title.unwrap_or_default(),
        meta.description.unwrap_or_default(),
    ))
}

/// Import a local source RPM into `project`: create the package
/// when absent, check it out under the current directory,
/// extract the payload into the checkout, stage it, and commit
/// when asked. Dry-run reads and validates the SRPM and plans
/// every step without touching the server or the disk.
#[allow(clippy::too_many_arguments)]
pub fn import_srcpkg(
    options: &ImportSrcpkgOptions<'_>,
    debug: &Debug,
    live: bool,
    instance: Option<&str>,
) -> Result<CommandOutput, GeectlError> {
    if options.message.is_some() && !options.commit {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            "--message needs --commit",
        ));
    }
    // An empty message aborts `git commit` on the git path and
    // sends an empty comment on the OBS path: refuse it here,
    // before the package creation, checkout, and staging a late
    // refusal inside the commit would leave behind.
    if options
        .message
        .is_some_and(|message| message.trim().is_empty())
    {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            "commit needs a non-empty --message",
        ));
    }
    let source = crate::import_srcpkg::read_source_package(options.srpm)?;
    let package = options.name.unwrap_or(&source.name);
    let title = options
        .title
        .or(source.summary.as_deref())
        .unwrap_or(package);
    let description = options
        .description
        .or(source.description.as_deref())
        .unwrap_or("");
    let http = UreqClient::new(Timeout::default())?.with_debug(debug.clone());
    let endpoints = endpoints(instance)?;
    // The clients and the commit endpoint resolve before the
    // plan and before any remote mutation, in both modes: a
    // misconfigured Gitea token or SSH key refuses here, not
    // after the package creation it would leave empty behind
    // for an import that never ran.
    let client = crate::cli_arms::obs_client_from(&http, debug, endpoints.instance.as_deref())?;
    let auth = gitea_auth(&endpoints, instance)?;
    let auth = gitea_auth_ref(&auth);
    let (obs_base, _, _) = crate::cli_arms::obs_endpoint(instance)?;
    let obs_base = ObsClient::normalize_base(&obs_base)?;
    let dry_run = DryRun::new(!live).with_debug(debug.clone());
    let dir = current_dir()?;
    let target = working_copy::checkout_target(&dir, options.project, package)?;
    working_copy::refuse_existing_target(&target)?;
    let file_names: Vec<String> = source.files.iter().map(|file| file.name.clone()).collect();
    if !live {
        dry_run.allow(&format!(
            "create package {}/{} if absent",
            options.project, package
        ));
        dry_run.allow(&format!(
            "check out {}/{} into {}",
            options.project,
            package,
            target.display()
        ));
        dry_run.allow(&format!(
            "extract {} file(s) from {} and stage them",
            file_names.len(),
            options.srpm.display()
        ));
        if options.delete_old_files {
            dry_run.allow("stage deletions of tracked files the SRPM does not carry");
        }
        if options.commit {
            dry_run.allow(&format!("commit {}/{}", options.project, package));
        }
        let header = format!("project: {} package: {}", options.project, package);
        let payload = json!({
            "project": options.project,
            "package": package,
            "srpm": options.srpm.to_string_lossy(),
            "title": title,
            "description": description,
            "url": source.url,
            "dir": target.to_string_lossy(),
            "files": file_names,
            "created": false,
            "title_description_applied": false,
            "committed": false,
            "meta_sync": {"outcome": "skipped", "reason": "dry-run"},
            "metadata_error": null,
        });
        let result_line = format!(
            "dry-run: would import {} into {}/{}",
            options.srpm.display(),
            options.project,
            package
        );
        return Ok(mutation_result(
            payload,
            header,
            result_line,
            true,
            plan_of(&dry_run),
        ));
    }
    let existing = client.list_packages(options.project)?;
    let created = !existing.iter().any(|name| name == package);
    if !created && working_copy::package_is_git_backed(&client, options.project, package)? {
        return Err(import_srcpkg_git_backed_error());
    }
    if created {
        client.create_package(options.project, package, title, description, &dry_run)?;
    }
    let mut wc = working_copy::checkout(
        &client,
        options.project,
        package,
        None,
        &dir,
        auth.as_ref(),
        &dry_run,
    )?
    .ok_or_else(|| {
        GeectlError::new(
            ErrorKind::InternalError,
            "live checkout returned no working copy",
        )
    })?;
    if wc.backend == Backend::Git {
        // The package became git-backed between the preflight
        // and the checkout, so the checkout cloned it. The
        // target did not exist before this run (checked above),
        // so removing the fresh clone preserves every
        // pre-existing user file and lets a retry reach the
        // preflight refusal.
        remove_fresh_checkout(&target);
        return Err(import_srcpkg_git_backed_error());
    }
    let (extracted, deleted) =
        match stage_import_files(&wc, &source.files, options.delete_old_files, &dry_run) {
            Ok(staged) => staged,
            Err(error) => {
                // Removing the fresh checkout lets the suggested
                // --delete-old-files retry run.
                remove_fresh_checkout(&target);
                return Err(error);
            }
        };
    let mut committed = false;
    let mut meta_sync: Option<MetaSync> = None;
    let mut metadata_error: Option<String> = None;
    // The creation values are the final meta until a commit's
    // meta sync overwrites them from the spec. For a package
    // that already existed nothing was applied, so the final
    // meta is unknown here and reported as null rather than
    // echoing the SRPM/explicit values as if they landed.
    let mut final_title = created.then(|| title.to_string());
    let mut final_description = created.then(|| description.to_string());
    let mut title_description_applied = created;
    if options.commit {
        let message = options.message.map(str::to_string).unwrap_or_else(|| {
            format!(
                "Import {package} from {}",
                options
                    .srpm
                    .file_name()
                    .map(|name| name.to_string_lossy().into_owned())
                    .unwrap_or_else(|| options.srpm.display().to_string())
            )
        });
        let skips = working_copy::ServiceSkips {
            local: false,
            server: false,
        };
        let report = working_copy::commit(
            &mut wc,
            Some(&client),
            &obs_base,
            &endpoints.config,
            &message,
            skips,
            true,
            false,
            auth.as_ref(),
            &dry_run,
            DevelGuardBypass::from_flag(false),
        )?;
        committed = report.is_some();
        if let Some(report) = report {
            // The sync outcome is part of the result: a failed
            // sync after a landed commit is reported, not
            // discarded.
            title_description_applied = created && report.meta_sync != MetaSync::Synced;
            if report.meta_sync == MetaSync::Synced {
                // Derive the result from the final values: read
                // the meta back. A no-op sync (spec values match
                // the creation values) leaves them applied; a
                // sync that changed them reports the synced
                // values as final, not applied.
                match client.read_package_meta(options.project, package) {
                    Ok((_, meta)) => {
                        // Empty and absent are one value: a
                        // blank meta element reads back absent,
                        // and an empty creation value is no
                        // value either.
                        let norm = |value: Option<String>| value.filter(|value| !value.is_empty());
                        final_title = norm(meta.title);
                        final_description = norm(meta.description);
                        title_description_applied = created
                            && final_title.as_deref() == (!title.is_empty()).then_some(title)
                            && final_description.as_deref()
                                == (!description.is_empty()).then_some(description);
                    }
                    Err(error) => {
                        final_title = None;
                        final_description = None;
                        title_description_applied = false;
                        metadata_error =
                            Some(format!("reading synced package meta failed: {error}"));
                    }
                }
            }
            meta_sync = Some(report.meta_sync);
            if options.title.is_some() || options.description.is_some() {
                // Explicit values win over the spec sync.
                match reapply_explicit_meta(
                    &client,
                    options.project,
                    package,
                    options.title,
                    options.description,
                    &dry_run,
                ) {
                    Ok((title, description)) => {
                        final_title = (!title.is_empty()).then_some(title);
                        final_description = (!description.is_empty()).then_some(description);
                        title_description_applied = true;
                        metadata_error = None;
                    }
                    Err(error) => {
                        title_description_applied = false;
                        metadata_error =
                            Some(format!("explicit title/description not applied: {error}"));
                    }
                }
            }
        }
    }
    let header = format!("project: {} package: {}", options.project, package);
    let payload = json!({
        "project": options.project,
        "package": package,
        "srpm": options.srpm.to_string_lossy(),
        "title": final_title,
        "description": final_description,
        "url": source.url,
        "dir": wc.root.to_string_lossy(),
        "files": extracted,
        "deleted": deleted,
        "created": created,
        "title_description_applied": title_description_applied,
        "committed": committed,
        "meta_sync": meta_sync
            .as_ref()
            .map(MetaSync::to_json)
            .unwrap_or_else(|| json!({"outcome": "skipped", "reason": "not committed"})),
        "metadata_error": metadata_error,
    });
    let mut result_line = format!(
        "imported {} into {}/{} ({} file(s){}{})",
        options.srpm.display(),
        options.project,
        package,
        extracted.len(),
        if created { ", package created" } else { "" },
        if committed { ", committed" } else { "" },
    );
    match &meta_sync {
        Some(MetaSync::Synced) => {
            result_line.push_str("; package meta synced from spec");
        }
        Some(MetaSync::Skipped(reason)) => {
            result_line.push_str(&format!("; package meta sync skipped: {reason}"));
        }
        Some(MetaSync::Failed(reason)) => {
            result_line.push_str(&format!("; package meta sync failed: {reason}"));
        }
        None => {}
    }
    if let Some(error) = &metadata_error {
        result_line.push_str(&format!("; package metadata error: {error}"));
    }
    Ok(mutation_result(payload, header, result_line, false, None))
}

/// Commit the staged changes. After the commit lands, the package
/// meta is synced from the spec unless `no_meta_sync` holds (see
/// `working_copy::commit`): the sync never fails the commit, its
/// outcome lands in the result.
#[allow(clippy::too_many_arguments)]
pub fn commit(
    message: &str,
    noservice: bool,
    no_local_services: bool,
    no_server_services: bool,
    no_meta_sync: bool,
    require_clean_worktree: bool,
    debug: &Debug,
    live: bool,
    instance: Option<&str>,
    bypass: DevelGuardBypass,
) -> Result<CommandOutput, GeectlError> {
    let http = UreqClient::new(Timeout::default())?.with_debug(debug.clone());
    let endpoints = endpoints(instance)?;
    let dry_run = DryRun::new(!live).with_debug(debug.clone());
    // The gate resolves the clients the commit needs — the OBS
    // client for every checkout except a pull-request checkout,
    // which has no OBS side to sync, the Gitea transport
    // credential for a git-backed one — before the message
    // validates or the commit plans: auth precedes validation,
    // in both modes.
    let mut gate = gate_working_copy(
        &http,
        &endpoints,
        debug,
        live,
        ObsNeed::UnlessPr,
        GiteaNeed::IfGitBacked,
        GateLeaf::COMMIT,
        None,
    )?;
    // Refused after the gate: an empty message aborts the git
    // commit and sends an empty comment on the OBS path.
    if message.trim().is_empty() {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            "commit needs a non-empty --message",
        ));
    }
    let auth = gitea_auth_ref(&gate.auth);
    // `--no-service` is the combined shorthand: both halves at
    // once. Each split flag skips its own half only.
    let skips = working_copy::ServiceSkips {
        local: noservice || no_local_services,
        server: noservice || no_server_services,
    };
    let report = working_copy::commit(
        &mut gate.wc,
        gate.client.as_ref(),
        &gate.obs_base,
        &endpoints.config,
        message,
        skips,
        !no_meta_sync,
        require_clean_worktree,
        auth.as_ref(),
        &dry_run,
        bypass,
    )?;
    Ok(commit_result(
        &gate.wc,
        report.as_ref(),
        dry_run.enabled(),
        plan_of(&dry_run),
    ))
}

/// The `commit` result: the new revision or the pushed head, the
/// files sent, the open requests the commit landed under, and the
/// package-meta sync outcome.
fn commit_result(
    wc: &WorkingCopy,
    report: Option<&CommitReport>,
    dry_run: bool,
    plan: Option<Vec<String>>,
) -> CommandOutput {
    let header = format!("project: {} package: {}", wc.project, wc.package);
    match report {
        Some(report) => {
            let payload = json!({
                "project": wc.project,
                "package": wc.package,
                "landed": report.landed.to_json(),
                "open_requests": report.open_requests,
                "files": report.files,
                "meta_sync": report.meta_sync.to_json(),
                "unstaged": report.unstaged,
                "index_flags": report.index_flags,
                "worktree_state_error": report.worktree_state_error,
            });
            let mut result_line = match &report.landed {
                Base::Obs { rev, .. } if !report.landed.is_obs_empty() => {
                    format!("committed {}/{} (revision {rev})", wc.project, wc.package)
                }
                Base::Obs { .. } => {
                    format!("committed {}/{} (no revision)", wc.project, wc.package)
                }
                Base::Git { head } => format!(
                    "committed {}/{} (pushed head {head})",
                    wc.project, wc.package
                ),
            };
            if !report.open_requests.is_empty() {
                result_line.push_str(&format!(
                    "; open requests: {}",
                    report.open_requests.join(", ")
                ));
            }
            if !report.unstaged.is_empty() {
                result_line.push_str(&format!(
                    "; unstaged (not committed): {}",
                    report.unstaged.join(", ")
                ));
            }
            if !report.index_flags.is_empty() {
                result_line.push_str(&format!("; index flags: {}", report.index_flags.join(", ")));
            }
            if let Some(error) = &report.worktree_state_error {
                result_line.push_str(&format!("; {error}"));
            }
            match &report.meta_sync {
                MetaSync::Synced => {
                    result_line.push_str("; package meta synced from spec");
                }
                MetaSync::Skipped(reason) => {
                    result_line.push_str(&format!("; package meta sync skipped: {reason}"));
                }
                MetaSync::Failed(reason) => {
                    result_line.push_str(&format!("; package meta sync failed: {reason}"));
                }
            }
            mutation_result(payload, header, result_line, dry_run, plan)
        }
        None => {
            let payload = json!({
                "project": wc.project,
                "package": wc.package,
            });
            let result_line = format!("dry-run: would commit {}/{}", wc.project, wc.package);
            mutation_result(payload, header, result_line, dry_run, plan)
        }
    }
}

/// Pull a linked package to the link target's latest revision.
pub fn pull(
    debug: &Debug,
    live: bool,
    instance: Option<&str>,
) -> Result<CommandOutput, GeectlError> {
    let http = UreqClient::new(Timeout::default())?.with_debug(debug.clone());
    let endpoints = endpoints(instance)?;
    let dry_run = DryRun::new(!live).with_debug(debug.clone());
    // The gate resolves the OBS client before the pull plans or
    // reads: `pull` resolves credentials even in dry-run, its
    // plan reads the authed expanded routes, and the plan is
    // read-only.
    let mut gate = gate_working_copy(
        &http,
        &endpoints,
        debug,
        live,
        ObsNeed::Always,
        GiteaNeed::Never,
        GateLeaf::PULL,
        None,
    )?;
    let client = gate.client.as_ref().expect("pull gate resolves OBS");
    let report = working_copy::pull(&mut gate.wc, client, &dry_run)?;
    Ok(pull_result(
        &gate.wc,
        report.as_ref(),
        dry_run.enabled(),
        plan_of(&dry_run),
    ))
}

/// The `pull` result: the old and new link revisions, and the
/// conflicts a stopped rebase left.
fn pull_result(
    wc: &WorkingCopy,
    report: Option<&PullReport>,
    dry_run: bool,
    plan: Option<Vec<String>>,
) -> CommandOutput {
    let header = format!("project: {} package: {}", wc.project, wc.package);
    match report {
        Some(report) => {
            let payload = json!({
                "project": wc.project,
                "package": wc.package,
                "updated": report.updated,
                "old_baserev": report.old_baserev,
                "new_baserev": report.new_baserev,
                "old_base": report.old_base.to_json(),
                "new_base": report.new_base.to_json(),
                "conflicts": report.conflicts,
                "stash_remaining": report.stash_remaining,
            });
            let mut result_line = if !report.conflicts.is_empty() {
                format!(
                    "pull stopped with conflicts in: {}",
                    report.conflicts.join(", ")
                )
            } else if report.updated {
                format!(
                    "pulled {}/{} to baserev {}",
                    wc.project, wc.package, report.new_baserev
                )
            } else {
                format!(
                    "{}/{} is already at baserev {}",
                    wc.project, wc.package, report.new_baserev
                )
            };
            if report.stash_remaining {
                result_line.push_str(
                    "; stashed changes remain in the stash (resolve the conflicts, then run update --continue to restore them)",
                );
            }
            mutation_result(payload, header, result_line, dry_run, plan)
        }
        None => {
            let payload = json!({
                "project": wc.project,
                "package": wc.package,
            });
            let result_line = format!("dry-run: would pull {}/{}", wc.project, wc.package);
            mutation_result(payload, header, result_line, dry_run, plan)
        }
    }
}

/// Stage the resolved files and continue a stopped rebase.
pub fn resolve(debug: &Debug, live: bool) -> Result<CommandOutput, GeectlError> {
    let _ = debug;
    let dry_run = DryRun::new(!live).with_debug(debug.clone());
    let mut wc = open_working_copy(live, None)?;
    // A parked target adopted by the resolve moves the record:
    // snapshot the wait and the record so the result names the
    // adoption instead of claiming nothing happened — and a
    // parked target that moves nothing is not claimed either.
    let parked = working_copy::pending_target_waiting(&wc)?;
    let old_base = wc.base.clone();
    let old_scmsync_url = wc.scmsync_url.clone();
    let resolved = working_copy::resolve(&mut wc, &dry_run)?;
    let adopted = parked
        && !working_copy::pending_target_waiting(&wc)?
        && (wc.base != old_base || wc.scmsync_url != old_scmsync_url);
    Ok(resolve_result(
        &wc,
        resolved.as_deref(),
        adopted,
        dry_run.enabled(),
        plan_of(&dry_run),
    ))
}

/// The `resolve` result: the files that were resolved, and
/// whether a parked update target was adopted along the way.
fn resolve_result(
    wc: &WorkingCopy,
    resolved: Option<&[String]>,
    adopted: bool,
    dry_run: bool,
    plan: Option<Vec<String>>,
) -> CommandOutput {
    let header = format!("project: {} package: {}", wc.project, wc.package);
    match resolved {
        Some(resolved) => {
            let payload = json!({
                "project": wc.project,
                "package": wc.package,
                "resolved": resolved,
                "adopted": adopted,
                "base_rev": base_rev_json(&wc.base),
            });
            let result_line = if resolved.is_empty() {
                if adopted {
                    format!(
                        "adopted the parked update target in {}/{}; base is now {}",
                        wc.project,
                        wc.package,
                        wc.base.display()
                    )
                } else {
                    format!("nothing to resolve in {}/{}", wc.project, wc.package)
                }
            } else if adopted {
                format!(
                    "resolved {} in {}/{} and adopted the parked update target; base is now {}",
                    resolved.join(", "),
                    wc.project,
                    wc.package,
                    wc.base.display()
                )
            } else {
                format!(
                    "resolved {} in {}/{}",
                    resolved.join(", "),
                    wc.project,
                    wc.package
                )
            };
            mutation_result(payload, header, result_line, dry_run, plan)
        }
        None => {
            let payload = json!({
                "project": wc.project,
                "package": wc.package,
            });
            let result_line = format!("dry-run: would resolve {}/{}", wc.project, wc.package);
            mutation_result(payload, header, result_line, dry_run, plan)
        }
    }
}

/// Push the working copy's branch to its origin: the leaf that
/// completes a rebase (`update`, then `update --continue`, then
/// `push`).
pub fn push(
    debug: &Debug,
    live: bool,
    instance: Option<&str>,
) -> Result<CommandOutput, GeectlError> {
    let http = UreqClient::new(Timeout::default())?.with_debug(debug.clone());
    let endpoints = endpoints(instance)?;
    let dry_run = DryRun::new(!live).with_debug(debug.clone());
    // The gate resolves the clients the push needs — the OBS
    // client for every checkout except a pull-request checkout,
    // which has no OBS side to sync, the Gitea transport
    // credential unconditionally — before the preflight or the
    // push plans: auth precedes validation, in both modes. A
    // dry-run push resolves the OBS client too: the plan reads
    // the server only when it moves the base, but the gate does
    // not know that before the preflight runs.
    let mut gate = gate_working_copy(
        &http,
        &endpoints,
        debug,
        live,
        ObsNeed::UnlessPr,
        GiteaNeed::Strict,
        GateLeaf::PUSH,
        None,
    )?;
    // The preflight refuses after the gate: an OBS-native
    // checkout or a detached HEAD. The recorded-instance check
    // still runs inside `working_copy::push`, after its own
    // preflight.
    working_copy::push_preflight(&gate.wc)?;
    let auth = gitea_auth_ref(&gate.auth);
    let pushed = working_copy::push(
        &mut gate.wc,
        gate.client.as_ref(),
        &gate.obs_base,
        auth.as_ref(),
        &dry_run,
    )?;
    Ok(push_result(
        &gate.wc,
        pushed.as_ref(),
        dry_run.enabled(),
        plan_of(&dry_run),
    ))
}

/// The `push` result: whether the branch moved, the pushed head,
/// the local branch pushed and the upstream branch on origin it
/// went to, and whether the OBS side synced the head.
fn push_result(
    wc: &WorkingCopy,
    pushed: Option<&PushReport>,
    dry_run: bool,
    plan: Option<Vec<String>>,
) -> CommandOutput {
    let header = format!("project: {} package: {}", wc.project, wc.package);
    match pushed {
        Some(report) => {
            let payload = json!({
                "project": wc.project,
                "package": wc.package,
                "pushed": report.pushed,
                "head": report.head,
                "branch": report.branch,
                "remote": report.remote,
                "upstream_branch": report.upstream_branch,
                "synced": report.synced,
            });
            let result_line = if report.pushed {
                format!(
                    "pushed {} to {}/{}",
                    report.head, report.remote, report.upstream_branch
                )
            } else {
                format!(
                    "already up to date on {}/{}",
                    report.remote, report.upstream_branch
                )
            };
            mutation_result(payload, header, result_line, dry_run, plan)
        }
        None => {
            let payload = json!({
                "project": wc.project,
                "package": wc.package,
            });
            let result_line = format!("dry-run: would push {}/{}", wc.project, wc.package);
            mutation_result(payload, header, result_line, dry_run, plan)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::obs::test_support::{FakeHttp, RestoreVar, TestTempDir, basic_credentials};
    use crate::working_copy::StatusEntry;

    fn wc() -> WorkingCopy {
        WorkingCopy {
            root: PathBuf::from("/tmp/home%3Aalice/foo"),
            project: "home:alice".to_string(),
            package: "foo".to_string(),
            apiurl: "https://api.opensuse.org".to_string(),
            backend: Backend::Obs,
            base: Base::Obs {
                rev: "1".to_string(),
                srcmd5: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
            },
            mtimes: Vec::new(),
            scmsync_url: None,
            scmsync_branch: None,
            pr_ref: None,
            pr_head_repo: None,
            pr_head_branch: None,
        }
    }

    /// A git checkout at `root` with `core.ignorecase` set, as
    /// a case-insensitive filesystem records it, carrying the
    /// given tracked files in its base commit.
    fn import_checkout(root: &Path, tracked: &[(&str, &str)]) -> WorkingCopy {
        let git = |args: &[&str]| {
            let out = crate::env::command("git")
                .arg("-C")
                .arg(root)
                .args(args)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "git {args:?}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).into_owned()
        };
        git(&["init", "--quiet"]);
        git(&["config", "core.ignorecase", "true"]);
        git(&["config", "user.name", "geectl"]);
        git(&["config", "user.email", "geectl@localhost"]);
        git(&["config", "commit.gpgsign", "false"]);
        for (name, content) in tracked {
            std::fs::write(root.join(name), content).unwrap();
        }
        git(&["add", "-A"]);
        git(&[
            "commit",
            "--quiet",
            "--no-verify",
            "-m",
            "geectl base 1 aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ]);
        let mut wc = wc();
        wc.root = root.to_path_buf();
        wc
    }

    fn git_out(root: &Path, args: &[&str]) -> String {
        // Exact spellings, like the geectl git runner: a plain
        // macOS git canonicalizes an NFD pathspec to NFC and
        // then cannot find the NFD index entry.
        let out = crate::env::command("git")
            .arg("-c")
            .arg("core.precomposeunicode=false")
            .arg("-C")
            .arg(root)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    fn source_file(name: &str, content: &[u8]) -> crate::import_srcpkg::SourceFile {
        crate::import_srcpkg::SourceFile {
            name: name.to_string(),
            content: content.to_vec(),
            permissions: 0o644,
        }
    }

    #[test]
    fn import_stages_a_case_only_rename_instead_of_deleting_the_import() {
        // The SRPM carries `foo.spec`, the checkout tracks
        // `Foo.spec`: on a case-insensitive checkout the
        // extraction overwrites the tracked file while the
        // index keeps `Foo.spec`, and the stale filter would
        // `git rm` the imported file. The rename is staged
        // explicitly, so the staged tree carries the imported
        // spelling and content.
        let dir = TestTempDir::new("import-case-rename");
        let wc = import_checkout(
            &dir.0,
            &[("Foo.spec", "old spec\n"), ("stale.txt", "stale\n")],
        );
        let files = vec![source_file("foo.spec", b"Name: foo\nVersion: 1\n")];
        let dry_run = DryRun::new(false);
        let (extracted, deleted) = stage_import_files(&wc, &files, true, &dry_run).unwrap();
        assert_eq!(extracted, ["foo.spec"]);
        assert!(
            deleted.iter().any(|i: &String| i == "Foo.spec"),
            "{deleted:?}"
        );
        assert!(
            deleted.iter().any(|i: &String| i == "stale.txt"),
            "{deleted:?}"
        );
        assert_eq!(working_copy::tracked_files(&wc).unwrap(), ["foo.spec"]);
        assert_eq!(
            git_out(&dir.0, &["show", ":foo.spec"]),
            "Name: foo\nVersion: 1\n"
        );
        let staged = git_out(&dir.0, &["diff", "--cached", "--name-status"]);
        assert!(staged.contains("D\tFoo.spec"), "{staged}");
        assert!(staged.contains("A\tfoo.spec"), "{staged}");
        assert_eq!(
            std::fs::read(dir.0.join("foo.spec")).unwrap(),
            b"Name: foo\nVersion: 1\n"
        );
    }

    #[test]
    fn import_refuses_a_case_only_rename_without_delete_old_files() {
        // Without --delete-old-files the rename deletes the
        // old spelling, so it refuses before writing: the
        // tracked file keeps its content and spelling.
        let dir = TestTempDir::new("import-case-refuse");
        let wc = import_checkout(&dir.0, &[("Foo.spec", "old spec\n")]);
        let files = vec![source_file("foo.spec", b"Name: foo\n")];
        let dry_run = DryRun::new(false);
        let err = stage_import_files(&wc, &files, false, &dry_run).unwrap_err();
        assert!(err.to_string().contains("--delete-old-files"), "{err}");
        assert_eq!(working_copy::tracked_files(&wc).unwrap(), ["Foo.spec"]);
        assert_eq!(
            std::fs::read(dir.0.join("Foo.spec")).unwrap(),
            b"old spec\n"
        );
        assert_eq!(git_out(&dir.0, &["status", "--porcelain"]), "");
    }

    #[test]
    fn import_stages_a_normalization_only_rename() {
        // The same alias through canonical equivalence: the
        // checkout tracks the NFC spelling, the SRPM carries
        // the NFD spelling, and a normalization-insensitive
        // checkout holds one file for both.
        let dir = TestTempDir::new("import-nfd-rename");
        let tracked_name = "r\u{e9}sum\u{e9}.spec";
        let imported_name = "re\u{301}sume\u{301}.spec";
        let wc = import_checkout(&dir.0, &[(tracked_name, "old spec\n")]);
        let files = vec![source_file(imported_name, b"Name: resume\n")];
        let dry_run = DryRun::new(false);
        let (_, deleted) = stage_import_files(&wc, &files, true, &dry_run).unwrap();
        assert_eq!(deleted, [tracked_name]);
        assert_eq!(working_copy::tracked_files(&wc).unwrap(), [imported_name]);
        assert_eq!(
            git_out(&dir.0, &["show", &format!(":{imported_name}")]),
            "Name: resume\n"
        );
    }

    #[test]
    fn import_stages_a_case_fold_only_rename() {
        // Lowercase keeps the final sigma and sigma spellings
        // apart; case folding does not, and a case-insensitive
        // checkout aliases them. The rename stages like the
        // case-only one.
        let dir = TestTempDir::new("import-sigma-rename");
        let tracked_name = "\u{3c2}.spec";
        let imported_name = "\u{3c3}.spec";
        let wc = import_checkout(&dir.0, &[(tracked_name, "old spec\n")]);
        let files = vec![source_file(imported_name, b"Name: sigma\n")];
        let dry_run = DryRun::new(false);
        let (_, deleted) = stage_import_files(&wc, &files, true, &dry_run).unwrap();
        assert_eq!(deleted, [tracked_name]);
        assert_eq!(working_copy::tracked_files(&wc).unwrap(), [imported_name]);
        assert_eq!(
            git_out(&dir.0, &["show", &format!(":{imported_name}")]),
            "Name: sigma\n"
        );
    }

    #[test]
    fn gate_leaf_judges_every_transport_for_fetch_and_push_leaves() {
        // `commit` and
        // `push` fetch origin before they push, so their gate
        // must judge the fetch URL as well as the push URLs;
        // `update` and `pull` only fetch. The library gate
        // itself is covered in `working_copy`; this pins the
        // leaf mapping that selects it. The asserts are const,
        // so a flipped leaf fails the build, not just the test.
        const {
            assert!(GateLeaf::COMMIT.fetches_and_pushes);
            assert!(GateLeaf::PUSH.fetches_and_pushes);
            assert!(!GateLeaf::UPDATE.fetches_and_pushes);
            assert!(!GateLeaf::PULL.fetches_and_pushes);
            // The invariant the fetch-only branch relies on: a leaf
            // either judges every transport (no single origin) or
            // its fetch URL — never neither, never both — so a
            // future leaf cannot carry a `None` origin with
            // `fetches_and_pushes` false and panic on `expect`.
            assert!(GateLeaf::COMMIT.fetches_and_pushes == GateLeaf::COMMIT.origin.is_none());
            assert!(GateLeaf::PUSH.fetches_and_pushes == GateLeaf::PUSH.origin.is_none());
            assert!(GateLeaf::UPDATE.fetches_and_pushes == GateLeaf::UPDATE.origin.is_none());
            assert!(GateLeaf::PULL.fetches_and_pushes == GateLeaf::PULL.origin.is_none());
            // A fetch-and-push leaf judges every effective
            // transport URL, so it carries no single origin;
            // a fetch-only leaf judges its fetch URL.
            assert!(GateLeaf::COMMIT.origin.is_none());
            assert!(GateLeaf::PUSH.origin.is_none());
            assert!(matches!(
                GateLeaf::UPDATE.origin,
                Some(working_copy::OriginUrlKind::Fetch)
            ));
            assert!(matches!(
                GateLeaf::PULL.origin,
                Some(working_copy::OriginUrlKind::Fetch)
            ));
        }
    }

    #[test]
    fn request_checkout_preflight_refuses_before_any_target_is_written() {
        // Two sources, only the second target present: preflight
        // refuses and the first target stays absent, so a retry
        // is not blocked by a half-finished first checkout.
        let dir = TestTempDir::new("request-checkout-preflight");
        let second = dir.0.join("home%3Abob").join("bar");
        std::fs::create_dir_all(&second).unwrap();
        let sources = vec![
            crate::obs::RequestCheckoutSource {
                source_project: "home:alice".to_string(),
                source_package: "foo".to_string(),
                source_rev: Some("3".to_string()),
            },
            crate::obs::RequestCheckoutSource {
                source_project: "home:bob".to_string(),
                source_package: "bar".to_string(),
                source_rev: None,
            },
        ];
        let err = {
            let http = FakeHttp::new();
            let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
            preflight_request_checkouts(&dir.0, &client, &sources).unwrap_err()
        };
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.to_string().contains("already exists"), "got {err}");
        assert!(!dir.0.join("home%3Aalice").join("foo").exists());
    }

    #[test]
    fn request_checkout_preflight_refuses_a_differing_git_pin_before_writing() {
        // The second source is git-backed with a URL pin its
        // source_rev disagrees with: preflight refuses and the
        // first target stays absent. The pin's first `a` is
        // percent-encoded (`%61`): the fragment decodes to the
        // same SHA the live checkout pins, so preflight must
        // read it as a pin, not a branch.
        let dir = TestTempDir::new("request-checkout-pin");
        let url_sha = "a".repeat(40);
        let encoded_url_sha = format!("%61{}", "a".repeat(39));
        let rev_sha = "b".repeat(40);
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo/_meta",
                "<package name=\"foo\" project=\"home:alice\"><scmsync>https://example.invalid/foo.git#main</scmsync></package>",
            )
            .with_get(
                "https://api.opensuse.org/source/home:bob/bar/_meta",
                &format!(
                    "<package name=\"bar\" project=\"home:bob\"><scmsync>https://example.invalid/bar.git#{encoded_url_sha}</scmsync></package>"
                ),
            )
            .with_get(
                "https://api.opensuse.org/source/home:bob/bar/_scmsync.obsinfo",
                &format!(
                    "mtime: 1774534342\ncommit: {url_sha}\nurl: https://example.invalid/bar.git\nrevision: {url_sha}\n"
                ),
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let sources = vec![
            crate::obs::RequestCheckoutSource {
                source_project: "home:alice".to_string(),
                source_package: "foo".to_string(),
                source_rev: None,
            },
            crate::obs::RequestCheckoutSource {
                source_project: "home:bob".to_string(),
                source_package: "bar".to_string(),
                source_rev: Some(rev_sha),
            },
        ];
        let err = preflight_request_checkouts(&dir.0, &client, &sources).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.to_string().contains("disagrees with the scmsync"),
            "got {err}"
        );
        assert!(!dir.0.join("home%3Aalice").join("foo").exists());
    }

    #[test]
    fn request_checkout_preflight_refuses_a_case_colliding_second_package() {
        // The second source's listing holds both `Foo.spec` and
        // `foo.spec`: preflight refuses on the filename
        // collision and the first target stays absent, so no
        // checkout is written before the refusal.
        let dir = TestTempDir::new("request-checkout-case-collision");
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo/_meta",
                "<package name=\"foo\" project=\"home:alice\"></package>",
            )
            .with_get_error(
                "https://api.opensuse.org/source/home:alice/foo/_scmsync.obsinfo",
                ErrorKind::NotFound,
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo",
                "<directory name=\"foo\" rev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" vrev=\"1\">\
                <entry md5=\"9444ad22a238286bca9bf649b2aef01d\" mtime=\"1282047302\" name=\"foo.spec\" size=\"10\" />\
                </directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/home:bob/bar/_meta",
                "<package name=\"bar\" project=\"home:bob\"></package>",
            )
            .with_get_error(
                "https://api.opensuse.org/source/home:bob/bar/_scmsync.obsinfo",
                ErrorKind::NotFound,
            )
            .with_get(
                "https://api.opensuse.org/source/home:bob/bar",
                "<directory name=\"bar\" rev=\"1\" srcmd5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" vrev=\"1\">\
                <entry md5=\"9444ad22a238286bca9bf649b2aef01d\" mtime=\"1282047302\" name=\"Foo.spec\" size=\"10\" />\
                <entry md5=\"d41d8cd98f00b204e9800998ecf8427e\" mtime=\"1282047302\" name=\"foo.spec\" size=\"10\" />\
                </directory>",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let sources = vec![
            crate::obs::RequestCheckoutSource {
                source_project: "home:alice".to_string(),
                source_package: "foo".to_string(),
                source_rev: None,
            },
            crate::obs::RequestCheckoutSource {
                source_project: "home:bob".to_string(),
                source_package: "bar".to_string(),
                source_rev: None,
            },
        ];
        let err = preflight_request_checkouts(&dir.0, &client, &sources).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.to_string().contains("collide case-insensitively"),
            "got {err}"
        );
        assert!(!dir.0.join("home%3Aalice").join("foo").exists());
        assert!(!dir.0.join("home%3Abob").join("bar").exists());
    }

    #[test]
    fn checkout_result_live_carries_the_record() {
        let dir = PathBuf::from("/tmp");
        let wc = wc();
        let target = dir.join("home%3Aalice").join("foo");
        let CommandOutput { text, .. } =
            checkout_result("home:alice", "foo", &target, Some(&wc), false, None);
        assert!(text.contains("project: home:alice package: foo"));
        assert!(text.contains("dry_run: false"));
        assert!(text.contains(&format!(
            "checked out home:alice/foo into {} (obs base 1)",
            wc.root.display()
        )));
    }

    #[test]
    fn checkout_result_dry_run_carries_the_target_and_the_plan() {
        let dir = PathBuf::from("/tmp");
        // The target names the percent-encoded directory
        // (`:` becomes `%3A`); the separators are the platform's.
        let target = dir.join("home%3Aalice").join("foo");
        let target_text = target.display().to_string();
        let CommandOutput { payload, text, .. } = checkout_result(
            "home:alice",
            "foo",
            &target,
            None,
            true,
            Some(vec![format!("checkout home:alice/foo into {target_text}")]),
        );
        assert_eq!(payload["dry_run"], json!(true));
        assert_eq!(payload["dir"], json!(target_text));
        assert_eq!(
            payload["plan"],
            json!([format!("checkout home:alice/foo into {target_text}")])
        );
        assert!(text.contains(&format!(
            "dry-run: would check out home:alice/foo into {target_text}"
        )));
    }

    #[test]
    fn adopt_result_live_carries_the_record() {
        let dir = PathBuf::from("/tmp").join("foo");
        let report = working_copy::AdoptReport {
            working_copy: wc(),
            added: vec!["new.txt".to_string()],
            deleted: vec!["old.txt".to_string()],
            status: vec![StatusEntry {
                path: "foo.spec".to_string(),
                code: StatusCode::Modified,
            }],
        };
        let CommandOutput { payload, text, .. } = adopt_result(&dir, Some(&report), false, None);
        assert_eq!(payload["project"], json!("home:alice"));
        assert_eq!(payload["package"], json!("foo"));
        assert_eq!(payload["added"], json!(["new.txt"]));
        assert_eq!(payload["deleted"], json!(["old.txt"]));
        assert_eq!(payload["status"][0]["path"], json!("foo.spec"));
        // `display` spells the path per-platform: `\tmp\foo` on Windows.
        assert!(text.contains(&format!("dir: {}", dir.display())));
        assert!(text.contains("dry_run: false"));
        assert!(text.contains(&format!(
            "adopted home:alice/foo into {} (obs base 1)",
            wc().root.display()
        )));
    }

    #[test]
    fn adopt_result_dry_run_carries_the_dir_and_the_plan() {
        let dir = PathBuf::from("/tmp").join("foo");
        let dir_text = dir.display().to_string();
        let CommandOutput { payload, text, .. } = adopt_result(
            &dir,
            None,
            true,
            Some(vec![format!("adopt {dir_text} (home:alice/foo)")]),
        );
        assert_eq!(payload["dry_run"], json!(true));
        assert_eq!(payload["dir"], json!(dir_text));
        assert_eq!(
            payload["plan"],
            json!([format!("adopt {dir_text} (home:alice/foo)")])
        );
        assert!(text.contains(&format!("dry-run: would adopt {dir_text}")));
    }

    #[test]
    fn adopt_recursive_result_counts_and_lines() {
        let dir = PathBuf::from("/tmp").join("tree");
        let clean = working_copy::AdoptScanEntry {
            dir: dir.join("clean-pkg"),
            project: Some("home:alice".to_string()),
            package: Some("clean-pkg".to_string()),
            outcome: working_copy::AdoptScanOutcome::Clean,
            converted: None,
        };
        let changed = working_copy::AdoptScanEntry {
            dir: dir.join("changed-pkg"),
            project: Some("home:alice".to_string()),
            package: Some("changed-pkg".to_string()),
            outcome: working_copy::AdoptScanOutcome::Changed,
            converted: Some(working_copy::AdoptReport {
                working_copy: wc(),
                added: vec![],
                deleted: vec![],
                status: vec![],
            }),
        };
        let refused = working_copy::AdoptScanEntry {
            dir: dir.join("broken-pkg"),
            project: Some("home:alice".to_string()),
            package: Some("broken-pkg".to_string()),
            outcome: working_copy::AdoptScanOutcome::Refused("conflict state".to_string()),
            converted: None,
        };
        let report = working_copy::AdoptRecursiveReport {
            entries: vec![clean, changed, refused],
            clean: 1,
            changed: 1,
            refused: 1,
            converted: 1,
        };
        let CommandOutput { payload, text, .. } = adopt_recursive_result(&dir, &report, false);
        assert_eq!(payload["clean"], json!(1));
        assert_eq!(payload["changed"], json!(1));
        assert_eq!(payload["refused"], json!(1));
        assert_eq!(payload["converted"], json!(1));
        assert_eq!(payload["entries"][2]["outcome"], json!("refused"));
        assert_eq!(payload["entries"][2]["reason"], json!("conflict state"));
        assert!(text.contains("clean: 1 changed: 1 refused: 1 converted: 1"));
        assert!(text.contains("clean-pkg: clean"));
        assert!(text.contains("changed-pkg: changed (obs base 1)"));
        assert!(text.contains("broken-pkg: refused: conflict state"));
    }

    fn wc_for(package: &str) -> WorkingCopy {
        WorkingCopy {
            root: PathBuf::from("/tmp").join("home%3Aalice").join(package),
            project: "home:alice".to_string(),
            package: package.to_string(),
            apiurl: "https://api.opensuse.org".to_string(),
            backend: Backend::Obs,
            base: Base::Obs {
                rev: "1".to_string(),
                srcmd5: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
            },
            mtimes: Vec::new(),
            scmsync_url: None,
            scmsync_branch: None,
            pr_ref: None,
            pr_head_repo: None,
            pr_head_branch: None,
        }
    }

    fn project_report() -> CheckoutProjectReport {
        use crate::working_copy::{CheckoutProjectPackage, ProjectCheckoutSkip};
        let project_dir = PathBuf::from("/tmp").join("home%3Aalice");
        CheckoutProjectReport {
            packages: vec![
                CheckoutProjectPackage {
                    package: "bar".to_string(),
                    dir: project_dir.join("bar"),
                    record: Some(wc_for("bar")),
                },
                CheckoutProjectPackage {
                    package: "foo".to_string(),
                    dir: project_dir.join("foo"),
                    record: Some(wc()),
                },
            ],
            skipped: vec![ProjectCheckoutSkip {
                package: "baz".to_string(),
                reason: "already checked out".to_string(),
            }],
        }
    }

    #[test]
    fn checkout_project_result_live_lists_packages_and_skips() {
        let project_dir = PathBuf::from("/tmp").join("home%3Aalice");
        let CommandOutput { payload, text, .. } =
            checkout_project_result("home:alice", &project_dir, &project_report(), false, None);
        assert!(text.contains("project: home:alice"));
        assert!(text.contains("dry_run: false"));
        assert!(text.contains(&format!(
            "checked out 2 packages into {} (1 skipped)",
            project_dir.display()
        )));
        assert!(text.contains("bar (obs base 1)"));
        assert!(text.contains("foo (obs base 1)"));
        assert!(text.contains("skipped baz: already checked out"));
        assert_eq!(payload["packages"][0]["package"], json!("bar"));
        assert_eq!(payload["packages"][0]["backend"], json!("obs"));
        assert_eq!(payload["packages"][1]["package"], json!("foo"));
        assert_eq!(payload["skipped"][0]["package"], json!("baz"));
        assert_eq!(
            payload["skipped"][0]["reason"],
            json!("already checked out")
        );
    }

    #[test]
    fn checkout_project_result_dry_run_carries_the_plan() {
        use crate::working_copy::CheckoutProjectPackage;
        let project_dir = PathBuf::from("/tmp").join("home%3Aalice");
        let report = CheckoutProjectReport {
            packages: vec![CheckoutProjectPackage {
                package: "foo".to_string(),
                dir: project_dir.join("foo"),
                record: None,
            }],
            skipped: Vec::new(),
        };
        let CommandOutput { payload, text, .. } = checkout_project_result(
            "home:alice",
            &project_dir,
            &report,
            true,
            Some(vec![format!(
                "checkout home:alice/foo into {}",
                project_dir.join("foo").display()
            )]),
        );
        assert_eq!(payload["dry_run"], json!(true));
        assert_eq!(payload["packages"][0]["package"], json!("foo"));
        assert!(payload["packages"][0].get("backend").is_none());
        assert!(text.contains(&format!(
            "dry-run: would check out 1 package into {}",
            project_dir.display()
        )));
        assert!(text.contains(&format!(
            "checkout home:alice/foo into {}",
            project_dir.join("foo").display()
        )));
    }

    #[test]
    fn update_result_names_the_new_base_and_the_conflicts() {
        let report = UpdateReport {
            updated: true,
            old_base: Base::Obs {
                rev: "1".to_string(),
                srcmd5: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
            },
            new_base: Base::Obs {
                rev: "2".to_string(),
                srcmd5: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string(),
            },
            conflicts: Vec::new(),
            resolved: Vec::new(),
            stash_remaining: false,
        };
        let CommandOutput { text, .. } = update_result(&wc(), Some(&report), false, None);
        assert!(text.contains("updated home:alice/foo to base 2"));
        let conflicted = UpdateReport {
            updated: false,
            old_base: Base::Obs {
                rev: "1".to_string(),
                srcmd5: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
            },
            new_base: Base::Obs {
                rev: "2".to_string(),
                srcmd5: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string(),
            },
            conflicts: vec!["foo.spec".to_string()],
            resolved: Vec::new(),
            stash_remaining: false,
        };
        let CommandOutput { text, .. } = update_result(&wc(), Some(&conflicted), false, None);
        assert!(text.contains("update stopped with conflicts in: foo.spec"));
        let current = UpdateReport {
            updated: false,
            old_base: Base::Obs {
                rev: "1".to_string(),
                srcmd5: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
            },
            new_base: Base::Obs {
                rev: "1".to_string(),
                srcmd5: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
            },
            conflicts: Vec::new(),
            resolved: Vec::new(),
            stash_remaining: false,
        };
        let CommandOutput { text, .. } = update_result(&wc(), Some(&current), false, None);
        assert!(text.contains("home:alice/foo is already at base 1"));
    }

    #[test]
    fn status_result_renders_one_letter_line_per_entry() {
        let entries = vec![
            StatusEntry {
                path: "foo.spec".to_string(),
                code: StatusCode::Modified,
            },
            StatusEntry {
                path: "new.txt".to_string(),
                code: StatusCode::Added,
            },
            StatusEntry {
                path: "gone.txt".to_string(),
                code: StatusCode::Missing,
            },
        ];
        let CommandOutput { payload, text, .. } = status_result(&wc(), &entries);
        assert_eq!(payload["entries"][0]["status"], json!("modified"));
        assert_eq!(payload["entries"][1]["status"], json!("added"));
        assert_eq!(payload["entries"][2]["status"], json!("missing"));
        assert!(
            text.contains("project: home:alice package: foo\nM foo.spec\nA new.txt\n! gone.txt")
        );
        let CommandOutput { text, .. } = status_result(&wc(), &[]);
        assert!(text.contains("no changes"));
    }

    #[test]
    fn diff_result_keeps_the_diff_verbatim() {
        let CommandOutput { text, .. } = diff_result(&wc(), "--- a/foo.spec\n+++ b/foo.spec\n");
        assert_eq!(text, "--- a/foo.spec\n+++ b/foo.spec\n");
        let CommandOutput { payload, text, .. } = diff_result(&wc(), "");
        assert_eq!(payload["diff"], json!(""));
        assert_eq!(text, "no changes");
    }

    #[test]
    fn commit_result_names_the_revision_and_the_open_requests() {
        let report = CommitReport {
            landed: Base::Obs {
                rev: "2".to_string(),
                srcmd5: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string(),
            },
            open_requests: vec!["42".to_string()],
            files: vec!["foo.spec".to_string()],
            unstaged: Vec::new(),
            index_flags: Vec::new(),
            worktree_state_error: None,
            meta_sync: MetaSync::Synced,
        };
        let CommandOutput { payload, text, .. } = commit_result(&wc(), Some(&report), false, None);
        assert_eq!(
            payload["landed"],
            json!({"kind": "obs", "rev": "2", "srcmd5": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"})
        );
        assert!(text.contains("committed home:alice/foo (revision 2); open requests: 42"));
        let pushed = CommitReport {
            landed: Base::Git {
                head: "abcdef1234567890abcdef1234567890abcdef12".to_string(),
            },
            open_requests: Vec::new(),
            files: vec!["foo.spec".to_string()],
            unstaged: Vec::new(),
            index_flags: Vec::new(),
            worktree_state_error: None,
            meta_sync: MetaSync::Skipped("disabled with --no-meta-sync".to_string()),
        };
        let CommandOutput { payload, text, .. } = commit_result(&wc(), Some(&pushed), false, None);
        assert_eq!(
            payload["landed"],
            json!({"kind": "git", "head": "abcdef1234567890abcdef1234567890abcdef12"})
        );
        assert!(text.contains(
            "committed home:alice/foo (pushed head abcdef1234567890abcdef1234567890abcdef12)"
        ));
    }

    #[test]
    fn commit_result_names_the_meta_sync_outcome() {
        let synced = CommitReport {
            landed: Base::Obs {
                rev: "2".to_string(),
                srcmd5: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string(),
            },
            open_requests: Vec::new(),
            files: vec!["foo.spec".to_string()],
            unstaged: Vec::new(),
            index_flags: Vec::new(),
            worktree_state_error: None,
            meta_sync: MetaSync::Synced,
        };
        let CommandOutput { payload, text, .. } = commit_result(&wc(), Some(&synced), false, None);
        assert_eq!(payload["meta_sync"], json!({"outcome": "synced"}));
        assert!(text.contains("package meta synced from spec"));
        let skipped = CommitReport {
            landed: Base::Obs {
                rev: "2".to_string(),
                srcmd5: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string(),
            },
            open_requests: Vec::new(),
            files: vec!["foo.spec".to_string()],
            unstaged: Vec::new(),
            index_flags: Vec::new(),
            worktree_state_error: None,
            meta_sync: MetaSync::Skipped("no spec file in home:alice/foo; name one".to_string()),
        };
        let CommandOutput { payload, text, .. } = commit_result(&wc(), Some(&skipped), false, None);
        assert_eq!(
            payload["meta_sync"],
            json!({"outcome": "skipped", "reason": "no spec file in home:alice/foo; name one"})
        );
        assert!(
            text.contains("package meta sync skipped: no spec file in home:alice/foo; name one")
        );
        let failed = CommitReport {
            landed: Base::Obs {
                rev: "2".to_string(),
                srcmd5: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string(),
            },
            open_requests: Vec::new(),
            files: vec!["foo.spec".to_string()],
            unstaged: Vec::new(),
            index_flags: Vec::new(),
            worktree_state_error: None,
            meta_sync: MetaSync::Failed("no canned GET response".to_string()),
        };
        let CommandOutput { payload, text, .. } = commit_result(&wc(), Some(&failed), false, None);
        assert_eq!(
            payload["meta_sync"],
            json!({"outcome": "failed", "reason": "no canned GET response"})
        );
        assert!(text.contains("package meta sync failed: no canned GET response"));
    }

    #[test]
    fn pull_result_names_the_new_baserev() {
        let report = PullReport {
            updated: true,
            old_baserev: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
            new_baserev: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string(),
            old_base: Base::Obs {
                rev: "1".to_string(),
                srcmd5: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
            },
            new_base: Base::Obs {
                rev: "2".to_string(),
                srcmd5: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string(),
            },
            conflicts: Vec::new(),
            stash_remaining: false,
        };
        let CommandOutput { text, .. } = pull_result(&wc(), Some(&report), false, None);
        assert!(text.contains("pulled home:alice/foo to baserev bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"));
    }

    #[test]
    fn push_result_live_carries_the_pushed_head() {
        let wc = wc();
        let report = PushReport {
            pushed: true,
            head: "abc123".to_string(),
            branch: "feat".to_string(),
            remote: "origin".to_string(),
            upstream_branch: "main".to_string(),
            synced: true,
        };
        let CommandOutput { payload, text, .. } = push_result(&wc, Some(&report), false, None);
        assert_eq!(payload["pushed"], json!(true));
        assert_eq!(payload["head"], json!("abc123"));
        assert_eq!(payload["branch"], json!("feat"));
        assert_eq!(payload["remote"], json!("origin"));
        assert_eq!(payload["upstream_branch"], json!("main"));
        assert_eq!(payload["synced"], json!(true));
        assert!(text.contains("pushed abc123 to origin/main"));
    }

    #[test]
    fn push_result_up_to_date_names_the_upstream() {
        let wc = wc();
        let report = PushReport {
            pushed: false,
            head: "abc123".to_string(),
            branch: "feat".to_string(),
            remote: "origin".to_string(),
            upstream_branch: "main".to_string(),
            synced: false,
        };
        let CommandOutput { text, .. } = push_result(&wc, Some(&report), false, None);
        assert!(text.contains("already up to date on origin/main"));
    }

    #[test]
    fn push_result_dry_run_carries_the_plan() {
        let wc = wc();
        let plan = vec!["would push home:alice/foo".to_string()];
        let CommandOutput { payload, text, .. } = push_result(&wc, None, true, Some(plan));
        assert_eq!(payload["project"], json!("home:alice"));
        assert_eq!(payload["package"], json!("foo"));
        assert!(text.contains("dry-run: would push home:alice/foo"));
    }

    #[test]
    fn resolve_result_names_an_adopted_parked_target() {
        let CommandOutput { text, .. } = resolve_result(&wc(), Some(&[]), true, false, None);
        assert!(text.contains("adopted the parked update target in home:alice/foo"));
        let CommandOutput { text, .. } =
            resolve_result(&wc(), Some(&["foo.spec".to_string()]), true, false, None);
        assert!(
            text.contains(
                "resolved foo.spec in home:alice/foo and adopted the parked update target"
            )
        );
    }

    #[test]
    fn resolve_result_names_the_resolved_files() {
        let CommandOutput { text, .. } =
            resolve_result(&wc(), Some(&["foo.spec".to_string()]), false, false, None);
        assert!(text.contains("resolved foo.spec in home:alice/foo"));
        let CommandOutput { text, .. } = resolve_result(&wc(), Some(&[]), false, false, None);
        assert!(text.contains("nothing to resolve in home:alice/foo"));
    }

    /// Point the config lookup at a fake home holding one
    /// instance, `example` at `https://api.example.org`: the
    /// client builder resolves the flagged alias through the
    /// shared gate, which reads the config file — so the tests
    /// pin the alias there, not in the ambient config.
    fn guard_example_config(dir: &TestTempDir) -> (RestoreVar, RestoreVar) {
        // The home subdir below is published as process HOME:
        // retain the dir so a concurrent git child never reads
        // a deleted home.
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
        (
            RestoreVar::set("XDG_CONFIG_HOME", xdg.to_str().unwrap()),
            RestoreVar::set("HOME", home.to_str().unwrap()),
        )
    }

    #[test]
    fn obs_client_with_flagged_instance_uses_the_alias_base() {
        // The flag selects the client base: a working copy recorded
        // from another instance refuses this client at open (pinned
        // by `open_for_refuses_another_instance` in working_copy),
        // so the flagged base is what the guard compares against.
        // With --instance the alias credentials resolve strictly,
        // so the test provides them; the assertion is only that the
        // flag selects the client base.
        let _config_dir = TestTempDir::new("flagged-base");
        let _config = guard_example_config(&_config_dir);
        let _user = RestoreVar::set("GEECTL_OBS_USERNAME_EXAMPLE", "alice");
        let _pass = RestoreVar::set("GEECTL_OBS_PASSWORD_EXAMPLE", "secret");
        let _api_key = RestoreVar::remove("GEECTL_OBS_APIKEY_EXAMPLE");
        let _api_key_file = RestoreVar::remove("GEECTL_OBS_APIKEY_FILE_EXAMPLE");
        let _pass_file = RestoreVar::remove("GEECTL_OBS_PASSWORD_FILE_EXAMPLE");
        let _ssh_key = RestoreVar::remove("GEECTL_OBS_SSH_KEY_EXAMPLE");
        let http = FakeHttp::new();
        let endpoints = Endpoints {
            instances: vec![("example".to_string(), "https://api.example.org".to_string())],
            instance: Some("example".to_string()),
            config: config::Config {
                obs_url: None,
                gitea_url: None,
                format: None,
                identity: None,
                instances: vec![],
                build_cache_dir: None,
                build_cache_cap_gib: None,
                build_selinux_relabel: None,
                build_repo_oss_fallback_url: None,
                build_buildcrab_binary: None,
                build_buildcrab_distro: None,
                build_buildcrab_distro_release: None,
            },
        };
        let client = crate::cli_arms::obs_client_from(
            &http,
            &Debug::disabled(),
            endpoints.instance.as_deref(),
        )
        .unwrap();
        assert_eq!(client.base, "https://api.example.org");
    }

    #[test]
    fn obs_client_fails_closed_without_credentials() {
        // Every OBS-touching working-copy leaf resolves strictly:
        // with nothing configured, the client construction fails
        // with MissingCredentials before any backend is contacted,
        // in dry-run as in live runs.
        let _env = crate::obs::test_support::pin_effective_env_unset();
        let _config_dir = TestTempDir::new("no-creds");
        let _config = guard_example_config(&_config_dir);
        let _user = RestoreVar::remove("GEECTL_OBS_USERNAME");
        let _pass = RestoreVar::remove("GEECTL_OBS_PASSWORD");
        let _pass_file = RestoreVar::remove("GEECTL_OBS_PASSWORD_FILE");
        let _plain_key = RestoreVar::remove("GEECTL_OBS_APIKEY");
        let _plain_key_file = RestoreVar::remove("GEECTL_OBS_APIKEY_FILE");
        let _plain_ssh_key = RestoreVar::remove("GEECTL_OBS_SSH_KEY");
        let http = FakeHttp::new();
        let endpoints = Endpoints {
            instances: vec![],
            instance: None,
            config: config::Config {
                obs_url: None,
                gitea_url: None,
                format: None,
                identity: None,
                instances: vec![],
                build_cache_dir: None,
                build_cache_cap_gib: None,
                build_selinux_relabel: None,
                build_repo_oss_fallback_url: None,
                build_buildcrab_binary: None,
                build_buildcrab_distro: None,
                build_buildcrab_distro_release: None,
            },
        };
        let err = crate::cli_arms::obs_client_from(
            &http,
            &Debug::disabled(),
            endpoints.instance.as_deref(),
        )
        .err()
        .expect("a credential-less client must refuse");
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn obs_client_resolves_credentials_in_dry_run_for_checkout_and_pull() {
        // The client resolves OBS credentials even in dry-run, and
        // refuses without them.
        let _env = crate::obs::test_support::pin_effective_env_unset();
        let _config_dir = TestTempDir::new("dry-run-creds");
        let _config = guard_example_config(&_config_dir);
        let _user = RestoreVar::set("GEECTL_OBS_USERNAME", "alice");
        let _key = RestoreVar::set(
            "GEECTL_OBS_SSH_KEY",
            "SHA256:uNiVztksCsDhcc0u9e8BujQXVUpKZIDTMczCvj3tD2s",
        );
        // An ambient API key or password file would shadow or refuse the SSH pair; keep them out.
        let _api_key = RestoreVar::remove("GEECTL_OBS_APIKEY");
        let _api_key_file = RestoreVar::remove("GEECTL_OBS_APIKEY_FILE");
        let _pass_file = RestoreVar::remove("GEECTL_OBS_PASSWORD_FILE");
        let _pass = RestoreVar::remove("GEECTL_OBS_PASSWORD");
        let http = FakeHttp::new();
        let endpoints = Endpoints {
            instances: vec![],
            instance: None,
            config: config::Config {
                obs_url: None,
                gitea_url: None,
                format: None,
                identity: None,
                instances: vec![],
                build_cache_dir: None,
                build_cache_cap_gib: None,
                build_selinux_relabel: None,
                build_repo_oss_fallback_url: None,
                build_buildcrab_binary: None,
                build_buildcrab_distro: None,
                build_buildcrab_distro_release: None,
            },
        };
        assert!(
            crate::cli_arms::obs_client_from(
                &http,
                &Debug::disabled(),
                endpoints.instance.as_deref()
            )
            .unwrap()
            .credentials()
            .username()
                == Some("alice")
        );
    }

    #[test]
    fn obs_client_live_update_without_any_credential_fails_closed() {
        // Live `update` reads OBS routes, like `push`: with no OBS
        // credential configured anywhere, an `--instance` flag
        // fails the call with MissingCredentials instead of
        // building a credential-less client.
        let _config_dir = TestTempDir::new("live-update-no-creds");
        let _config = guard_example_config(&_config_dir);
        let _user = RestoreVar::remove("GEECTL_OBS_USERNAME");
        let _pass = RestoreVar::remove("GEECTL_OBS_PASSWORD");
        let _api_key = RestoreVar::remove("GEECTL_OBS_APIKEY");
        let _api_key_file = RestoreVar::remove("GEECTL_OBS_APIKEY_FILE");
        let _pass_file = RestoreVar::remove("GEECTL_OBS_PASSWORD_FILE");
        let _ssh_key = RestoreVar::remove("GEECTL_OBS_SSH_KEY");
        let _alias_user = RestoreVar::remove("GEECTL_OBS_USERNAME_EXAMPLE");
        let _alias_pass = RestoreVar::remove("GEECTL_OBS_PASSWORD_EXAMPLE");
        let _alias_api_key = RestoreVar::remove("GEECTL_OBS_APIKEY_EXAMPLE");
        let _alias_api_key_file = RestoreVar::remove("GEECTL_OBS_APIKEY_FILE_EXAMPLE");
        let _alias_pass_file = RestoreVar::remove("GEECTL_OBS_PASSWORD_FILE_EXAMPLE");
        let _alias_ssh_key = RestoreVar::remove("GEECTL_OBS_SSH_KEY_EXAMPLE");
        let http = FakeHttp::new();
        let endpoints = Endpoints {
            instances: vec![("example".to_string(), "https://api.example.org".to_string())],
            instance: Some("example".to_string()),
            config: config::Config {
                obs_url: None,
                gitea_url: None,
                format: None,
                identity: None,
                instances: vec![],
                build_cache_dir: None,
                build_cache_cap_gib: None,
                build_selinux_relabel: None,
                build_repo_oss_fallback_url: None,
                build_buildcrab_binary: None,
                build_buildcrab_distro: None,
                build_buildcrab_distro_release: None,
            },
        };
        let err = crate::cli_arms::obs_client_from(
            &http,
            &Debug::disabled(),
            endpoints.instance.as_deref(),
        )
        .err()
        .expect("a credential-less client must refuse");
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn update_result_names_a_remaining_stash() {
        let report = UpdateReport {
            updated: false,
            old_base: Base::Obs {
                rev: "1".to_string(),
                srcmd5: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
            },
            new_base: Base::Obs {
                rev: "2".to_string(),
                srcmd5: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string(),
            },
            conflicts: vec!["foo.spec".to_string()],
            resolved: Vec::new(),
            stash_remaining: true,
        };
        let CommandOutput { payload, text, .. } = update_result(&wc(), Some(&report), false, None);
        assert_eq!(payload["stash_remaining"], json!(true));
        assert!(text.contains("stashed changes remain in the stash"));
        assert!(text.contains("run update --continue to restore them"));
    }

    #[test]
    fn update_result_names_the_resolved_files() {
        let report = UpdateReport {
            updated: true,
            old_base: Base::Git {
                head: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
            },
            new_base: Base::Git {
                head: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string(),
            },
            conflicts: Vec::new(),
            resolved: vec!["foo.spec".to_string()],
            stash_remaining: false,
        };
        let CommandOutput { payload, text, .. } = update_result(&wc(), Some(&report), false, None);
        assert_eq!(payload["resolved"], json!(["foo.spec"]));
        assert_eq!(payload["stash_remaining"], json!(false));
        assert!(text.contains("resolved foo.spec in home:alice/foo"));
        assert!(
            text.contains(
                "updated home:alice/foo to base bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
            )
        );
    }

    #[test]
    fn update_result_names_the_resolved_files_without_an_update() {
        let report = UpdateReport {
            updated: false,
            old_base: Base::Git {
                head: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
            },
            new_base: Base::Git {
                head: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
            },
            conflicts: Vec::new(),
            resolved: vec!["foo.spec".to_string()],
            stash_remaining: false,
        };
        let CommandOutput { payload, text, .. } = update_result(&wc(), Some(&report), false, None);
        assert_eq!(payload["resolved"], json!(["foo.spec"]));
        assert!(text.contains("resolved foo.spec in home:alice/foo"));
        assert!(!text.contains("updated home:alice/foo"));
    }

    #[test]
    fn commit_result_names_unstaged_and_index_flags() {
        let report = CommitReport {
            landed: Base::Obs {
                rev: "2".to_string(),
                srcmd5: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string(),
            },
            open_requests: Vec::new(),
            files: vec!["foo.spec".to_string()],
            meta_sync: MetaSync::Synced,
            unstaged: vec!["bar.txt".to_string()],
            index_flags: vec!["baz.txt (skip-worktree)".to_string()],
            worktree_state_error: None,
        };
        let CommandOutput { payload, text, .. } = commit_result(&wc(), Some(&report), false, None);
        assert_eq!(payload["unstaged"], json!(["bar.txt"]));
        assert_eq!(payload["index_flags"], json!(["baz.txt (skip-worktree)"]));
        assert_eq!(payload["worktree_state_error"], json!(null));
        assert!(text.contains("; unstaged (not committed): bar.txt"));
        assert!(text.contains("; index flags: baz.txt (skip-worktree)"));
        // A failed post-landing read keeps the report and names
        // the failure in it, instead of failing the commit.
        let failed_read = CommitReport {
            landed: Base::Obs {
                rev: "2".to_string(),
                srcmd5: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string(),
            },
            open_requests: Vec::new(),
            files: vec!["foo.spec".to_string()],
            meta_sync: MetaSync::Synced,
            unstaged: Vec::new(),
            index_flags: Vec::new(),
            worktree_state_error: Some(
                "the worktree state could not be read: git diff: fatal: bad object; run update, then check status"
                    .to_string(),
            ),
        };
        let CommandOutput { payload, text, .. } =
            commit_result(&wc(), Some(&failed_read), false, None);
        assert_eq!(
            payload["worktree_state_error"],
            json!(
                "the worktree state could not be read: git diff: fatal: bad object; run update, then check status"
            )
        );
        assert!(text.contains("the worktree state could not be read"));
    }

    #[test]
    fn commit_rejects_an_empty_message_before_any_resolution() {
        // The gate opens the checkout before the message check, so
        // with no checkout in the cwd the run fails
        // WorkingCopyNotFound. The InvalidInput half is pinned at
        // the CLI by `commit_empty_message_fails_with_credentials`.
        let _env = crate::obs::test_support::pin_effective_env_unset();
        let err = commit(
            "",
            false,
            false,
            false,
            false,
            false,
            &Debug::disabled(),
            false,
            None,
            DevelGuardBypass::Enforce,
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::WorkingCopyNotFound);
        let err = commit(
            "   ",
            false,
            false,
            false,
            false,
            false,
            &Debug::disabled(),
            false,
            None,
            DevelGuardBypass::Enforce,
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::WorkingCopyNotFound);
    }

    fn wc_pr() -> WorkingCopy {
        WorkingCopy {
            root: PathBuf::from("/tmp/alice/foo"),
            project: "alice".to_string(),
            package: "foo".to_string(),
            apiurl: "https://api.opensuse.org".to_string(),
            backend: Backend::Git,
            base: Base::Git {
                head: "0123456789abcdef0123456789abcdef01234567".to_string(),
            },
            mtimes: Vec::new(),
            scmsync_url: None,
            scmsync_branch: None,
            pr_ref: Some("gitea:alice/foo#7".to_string()),
            pr_head_repo: Some("bob/foo".to_string()),
            pr_head_branch: Some("feature".to_string()),
        }
    }

    fn pr_reference() -> PullRequestRef {
        PullRequestRef::Gitea {
            owner: "alice".to_string(),
            repo: "foo".to_string(),
            number: 7,
        }
    }

    #[test]
    fn resolve_result_empty_base_carries_a_null_base_rev() {
        // The payload names no revision for an empty base, never
        // the display string.
        let mut wc = wc_pr();
        wc.backend = Backend::Obs;
        wc.base = Base::obs_empty();
        let CommandOutput { payload, .. } = resolve_result(&wc, Some(&[]), true, false, None);
        assert_eq!(payload["base_rev"], serde_json::Value::Null);
        assert_eq!(
            base_rev_json(&Base::Obs {
                rev: "1".to_string(),
                srcmd5: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
            }),
            json!("1")
        );
    }

    #[test]
    fn checkout_pr_result_live_carries_the_record() {
        let dir = PathBuf::from("/tmp");
        let wc = wc_pr();
        let target = dir.join("alice").join("foo");
        let CommandOutput { payload, text, .. } = checkout_pr_result(
            &pr_reference(),
            "alice",
            "foo",
            &target,
            Some(&wc),
            false,
            None,
        );
        assert_eq!(payload["reference"], json!("gitea:alice/foo#7"));
        assert_eq!(payload["project"], json!("alice"));
        assert_eq!(payload["package"], json!("foo"));
        assert_eq!(payload["backend"], json!("git"));
        assert_eq!(
            payload["base_rev"],
            json!("0123456789abcdef0123456789abcdef01234567")
        );
        assert_eq!(payload["pr_head_repo"], json!("bob/foo"));
        assert_eq!(payload["pr_head_branch"], json!("feature"));
        assert_eq!(payload["dry_run"], json!(false));
        assert!(text.contains("pull request: gitea:alice/foo#7"));
        assert!(text.contains("dry_run: false"));
        assert!(text.contains(&format!(
            "checked out gitea:alice/foo#7 into {} (git base 0123456789abcdef0123456789abcdef01234567, head bob/foo@feature)",
            wc.root.display()
        )));
    }

    #[test]
    fn checkout_pr_result_dry_run_carries_the_target_and_the_plan() {
        let dir = PathBuf::from("/tmp");
        let target = dir.join("alice").join("foo");
        let target_text = target.display().to_string();
        let CommandOutput { payload, text, .. } = checkout_pr_result(
            &pr_reference(),
            "alice",
            "foo",
            &target,
            None,
            true,
            Some(vec![format!(
                "[dry-run] would: check out gitea:alice/foo#7 into {target_text}"
            )]),
        );
        assert_eq!(payload["reference"], json!("gitea:alice/foo#7"));
        assert_eq!(payload["dir"], json!(target_text));
        assert_eq!(payload["dry_run"], json!(true));
        assert_eq!(
            payload["plan"],
            json!([format!(
                "[dry-run] would: check out gitea:alice/foo#7 into {target_text}"
            )])
        );
        assert!(text.contains(&format!(
            "dry-run: would check out gitea:alice/foo#7 into {target_text}"
        )));
    }

    #[test]
    fn checkout_pr_dry_run_prints_the_plan() {
        let dir = PathBuf::from("/tmp");
        // The separators are the platform's: the plan names the
        // target as the platform spells it.
        let target_text = dir.join("alice").join("foo").display().to_string();
        let dry_run = DryRun::new(true);
        let CommandOutput { payload, text, .. } =
            checkout_pr_dry_run(&pr_reference(), "https://src.opensuse.org", &dir, &dry_run)
                .unwrap();
        assert_eq!(payload["reference"], json!("gitea:alice/foo#7"));
        assert_eq!(payload["dry_run"], json!(true));
        assert_eq!(
            payload["plan"],
            json!([format!(
                "[dry-run] would: check out gitea:alice/foo#7 into {target_text}"
            )])
        );
        assert!(text.contains("pull request: gitea:alice/foo#7"));
        assert!(text.contains(&format!(
            "dry-run: would check out gitea:alice/foo#7 into {target_text}"
        )));
    }

    #[test]
    fn checkout_pr_dry_run_refuses_a_non_http_gitea_base() {
        // The live checkout clones the head over http(s) and
        // refuses any other scheme; the dry-run refuses the same
        // way instead of planning a checkout that cannot land.
        let dir = PathBuf::from("/tmp");
        let dry_run = DryRun::new(true);
        let err = checkout_pr_dry_run(
            &pr_reference(),
            "ssh://git@src.opensuse.org",
            &dir,
            &dry_run,
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.to_string().contains("pull-request head URL"),
            "refusal names the head URL: {err}"
        );
    }

    #[test]
    fn checkout_pr_with_refuses_an_obs_reference() {
        // The refusal needs no OBS client: the base string is
        // all the leaf takes from the OBS side.
        let http = FakeHttp::new();
        let gitea = GiteaClient::with_base(
            &http,
            "https://src.opensuse.org",
            Credentials::Bearer {
                token: "test-token".into(),
            },
        )
        .unwrap();
        let err = checkout_pr_with(
            "https://api.opensuse.org",
            &gitea,
            &PullRequestRef::Obs(123),
            Path::new("/tmp"),
            None,
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::UnsupportedFlagForBackend);
        assert!(
            err.to_string().contains("is an OBS submit request"),
            "message: {err}"
        );
    }

    #[test]
    fn checkout_pr_refuses_an_obs_reference_before_any_resolution() {
        // Auth precedes the backend refusal: with no token the
        // gate fails closed (51). The UnsupportedFlag half is
        // pinned at the CLI by
        // `checkout_pr_obs_reference_fails_without_credentials`.
        // The token is cleared, not assumed absent: the CI test
        // job runs with a provisioned Gitea token in the
        // environment, which would pass the gate.
        let _token = RestoreVar::remove("GEECTL_GITEA_TOKEN");
        let _token_file = RestoreVar::remove("GEECTL_GITEA_TOKEN_FILE");
        let _env = crate::obs::test_support::pin_effective_env_unset();
        let err = checkout_pr("obs:123", &Debug::disabled(), false, None).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
    }

    #[test]
    fn checkout_pr_refuses_an_invalid_handle_before_any_resolution() {
        // Auth precedes the handle parse: with no token the gate
        // fails closed (51). The InvalidInput half is pinned at
        // the CLI by `checkout_pr_invalid_handle_fails`.
        // The token is cleared, not assumed absent: the CI test
        // job runs with a provisioned Gitea token in the
        // environment, which would pass the gate.
        let _token = RestoreVar::remove("GEECTL_GITEA_TOKEN");
        let _token_file = RestoreVar::remove("GEECTL_GITEA_TOKEN_FILE");
        let _env = crate::obs::test_support::pin_effective_env_unset();
        let err = checkout_pr("nonsense", &Debug::disabled(), false, None).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
    }
}
