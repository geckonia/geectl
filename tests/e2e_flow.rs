//! End-to-end flow tests: a submit request travelling home → devel →
//! Factory, and a maintenance update filed on either forge.
//!
//! These are layer 3 of the testing design (see
//! `docs/architecture.md`): live tests against real (temporary)
//! instances, asserting on **server state** — whatever geectl files
//! must reflect what the server actually holds. The flows file real
//! requests against the live test instance: scratch/test projects
//! only, never real devel or Factory projects, never production
//! packages. The live instance has no build worker; nothing here
//! builds a package.
//!
//! These tests run in the `live` CI job, which gates PRs: it is a
//! required status check. They are skipped unless the arm's
//! environment variable is set, so `cargo test` stays green without
//! an instance. Each test skips independently on its arm's missing
//! variable: OBS legs skip without `GEECTL_LIVE_URL`, Gitea legs
//! skip without `GEECTL_GITEA_URL`, bridge tests skip without
//! `SCMSYNC_GITEA_URL`. When `GEECTL_LIVE_REQUIRED` /
//! `GEECTL_GITEA_EXPECTED` / `GEECTL_SCMSYNC_EXPECTED` is set, a
//! missing URL panics instead (the `live` workflow sets all three
//! markers and wires all three URLs, so an absence there means the
//! wiring broke).
//!
//! The OBS instance is plain HTTP on localhost; the Gitea instance
//! likewise. That is the single sanctioned exception to geectl's
//! https-only URL rule, and it is safe because both instances are
//! loopback-only (the harness rejects any non-loopback URL
//! outright), ephemeral (created fresh per run, destroyed after),
//! and carry only ephemeral credentials.
//!
//! Flow 1 (OBS arm): branch home → devel with cleanup (the branch
//! package and its project are gone after accept), change_devel
//! setting the record, devel → Factory with the cleanup refusal
//! (the devel package survives the accept — the SR 1401757
//! regression). Flow 1 (Gitea arm): a pull request against the
//! devel branch, merged. Gitea has no devel concept: there is no
//! Gitea-side devel record to set, so the Gitea leg asserts
//! targeting (the PR's base branch is the devel branch), never a
//! persistent record. The durable "devel set" record is OBS package
//! meta only, asserted on the OBS arm.
//!
//! Flow 2 (OBS arm): `maintenance submit --backend obs` — a
//! maintenance update, a new package, and two packages at once,
//! each accepted into an incident project. Flow 2 (Gitea arm):
//! `maintenance submit --backend gitea` — a pull request against a
//! maintained branch, merged. "Multiple packages at once" is an
//! OBS-incident shape (one request, N actions) and has no Gitea
//! shape: one Gitea maintenance update is one PR, so there is no
//! Gitea multi-package leg. On Gitea a "new package" is a head
//! branch adding a new file; the maintained-branch test carries
//! that shape rather than adding a second test.
//!
//! Bridge (both flows): each Gitea merge leg has a bridge companion
//! that wires the same repo as the scmsync source of an OBS package
//! tracking the merged branch, and asserts the package's
//! `_scmsync.obsinfo` shows the merged HEAD after the merge. The
//! OBS backend fetches the repo over the shared compose network, so
//! the bridge URL names the Gitea container
//! (`SCMSYNC_GITEA_URL`), never the loopback URL the host uses.
//! That is the end-to-end proof across both forges: a Gitea merge
//! lands on the OBS side. The bridge is provisioned by the `live`
//! job (Gitea joins the OBS stack's network); without it the
//! bridge tests skip, and the Gitea legs still run on their own.
//!
//! The Factory legs need a project literally named
//! `openSUSE:Factory` on the dev instance, which no live test has
//! ever created: `ensure_factory_project` probes that first. If the
//! server refuses the name, those legs skip explicitly with the
//! named reason instead of faking the Factory assertions against a
//! scratch project — with a scratch target the exact-match rule
//! never runs, so the assertions would prove nothing.
//!
//! The harness helpers are copied from `tests/live_obs.rs` and
//! `tests/gitea.rs`, following their precedent of duplication over
//! sharing: the two live files already duplicate the whole
//! URL-validation harness.

// Integration tests drive the binary and the process environment directly, outside the library env seam.
#![allow(clippy::disallowed_methods)]
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Barrier};

use geectl::auth::{AuthProvider, Credentials, EnvGiteaAuth};
use geectl::config::Config;
use geectl::error::ErrorKind;
use geectl::gitea::{GiteaClient, GiteaPullRequestState, PrCreateOptions, RepoCreateOptions};
use geectl::http::{HttpClient, Timeout, UreqClient};
use geectl::obs::{
    BranchOptions, ChangeDevelPayload, CreatePackageOptions, DevelGuardBypass, DryRun,
    MaintenanceBranchOptions, ObsClient, Request, RequestAction, RequestState, SourceUpdate,
    SrFiling, SrPayload,
};
use geectl::pull_request::{PullRequestClient, PullRequestRef, SubmitTarget};
use geectl::url::sanitize_url_for_error;
use geectl::validators::ValidatorRegistry;
use geectl::working_copy;
use geectl::working_copy::ServiceSkips;

#[path = "common/mod.rs"]
mod common;

/// The literal Factory project name. The Factory legs file against
/// a project with exactly this name, so `check_target`'s
/// exact-match rule and `check_new_factory_dependencies` run.
const FACTORY_PROJECT: &str = "openSUSE:Factory";

/// The skip reason for the Factory legs, when the live instance
/// cannot host a literal `openSUSE:Factory` project.
const FACTORY_SKIP_REASON: &str = "the live instance cannot host a literal openSUSE:Factory project, so `check_target`'s Factory exact-match rule and `check_new_factory_dependencies` are not exercised";

/// The host part of an `http://` URL's authority: the text after
/// `http://` up to the next `/`, `?`, or `#`, minus any userinfo
/// (the text before the LAST `@` — a password may itself contain
/// `@`) and any `:port`, with IPv6 brackets stripped when the
/// closing bracket is followed by the end of the authority or a
/// `:port`. A prefix check would also accept
/// `http://127.0.0.1.evil.com`, which is not loopback, and without
/// the userinfo strip `http://127.0.0.1:80@evil.com` would be
/// classified loopback while ureq resolves the real host to
/// evil.com. A bracketed host counts only when the closing bracket
/// is followed by the end of the authority or a `:port`, so
/// `http://[::1]evil.com` is not loopback. An unterminated bracket
/// is not a host at all.
fn url_host(url: &str) -> &str {
    let after_scheme = url.strip_prefix("http://").unwrap_or("");
    let authority_end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let authority = &after_scheme[..authority_end];
    let hostport = match authority.rfind('@') {
        Some(at) => &authority[at + 1..],
        None => authority,
    };
    if let Some(bracketed) = hostport.strip_prefix('[') {
        match bracketed.split_once(']') {
            Some((inside, rest)) if rest.is_empty() || rest.starts_with(':') => inside,
            _ => "",
        }
    } else {
        hostport.split(':').next().unwrap_or("")
    }
}

/// Whether `url` points at a loopback host. The hostname comparison
/// is case-insensitive (DNS), so `LOCALHOST` is loopback. The
/// 127.0.0.0/8 range is loopback, not just 127.0.0.1 — the same
/// check `http.rs` uses (`IpAddr::is_loopback`), so the harness
/// and the transport agree on what loopback means.
fn is_loopback_url(url: &str) -> bool {
    let host = url_host(url);
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .map(|ip| ip.is_loopback())
            .unwrap_or(false)
}

/// Validate a live base URL: trim whitespace, strip trailing
/// slashes, require a bare base (no path, query, or fragment), and
/// require a loopback host. Returns the cleaned URL, or the reason it
/// is invalid. Pure, so it is unit-testable; `live_url` turns the
/// error into a panic at the boundary.
fn validate_live_base(raw: &str) -> Result<String, String> {
    // Trim, strip trailing slashes, and trim again: a space before a
    // trailing slash (`...:3000 /`) would otherwise survive the strip
    // and leave a trailing space in the base.
    let url = raw.trim().trim_end_matches('/').trim().to_string();
    // The scheme is checked first: the bare-base check below sees the
    // `//` in any `scheme://` URL, so a non-http URL such as
    // `https://127.0.0.1:3000` would otherwise be reported as a
    // bare-base violation instead of a scheme violation.
    if !url.starts_with("http://") {
        return Err(format!(
            "must be an http:// URL (the live instance is plain HTTP on loopback); got {}",
            sanitize_url_for_error(&url)
        ));
    }
    // Credentials go through the auth provider, never the URL: a base
    // carrying userinfo is rejected outright, before any other check
    // could report it.
    let after_scheme = url.strip_prefix("http://").unwrap_or(&url);
    let authority_end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    if after_scheme[..authority_end].contains('@') {
        return Err(format!(
            "must not contain userinfo (credentials go through the auth provider, not the URL); got {}",
            sanitize_url_for_error(&url)
        ));
    }
    // The base must be bare (scheme + authority only): the tests
    // append paths themselves (`{base}/about`), so a base with a path,
    // query, or fragment would double the path or silently drop it.
    // Reject at the boundary with a clear message, not a confusing
    // loopback-assert failure downstream.
    if after_scheme.contains(['/', '?', '#']) {
        return Err(format!(
            "must be a bare base URL (http://127.0.0.1:3000), with no path, query, or fragment; got {}",
            sanitize_url_for_error(&url)
        ));
    }
    if !is_loopback_url(&url) {
        return Err(format!(
            "must be a loopback URL (http://127.0.0.1, http://localhost, or http://[::1]); got {}",
            sanitize_url_for_error(&url)
        ));
    }
    Ok(url)
}

/// The live OBS instance's base URL, from the environment.
///
/// Returns `None` (skip the test) when `GEECTL_LIVE_URL` is unset or
/// empty. When `GEECTL_LIVE_REQUIRED` is set, a missing or empty
/// value panics instead: the live workflow sets that marker and
/// wires the URL, so its absence means the wiring broke, and a silent
/// skip would go green while hiding drift. A present but invalid
/// value panics in both cases: the instance is plain HTTP, so
/// pointing the harness at a non-localhost server would send
/// requests (and credentials) in cleartext over a real network.
/// That must fail fast, not silently.
fn live_url() -> Option<String> {
    let raw = match std::env::var("GEECTL_LIVE_URL") {
        Ok(v) if !v.trim().is_empty() => v,
        _ => {
            if std::env::var_os("GEECTL_LIVE_REQUIRED").is_some() {
                panic!(
                    "GEECTL_LIVE_URL is not set or empty: the live workflow must wire it (see .github/workflows/live.yml)"
                );
            }
            eprintln!("skipping live test: GEECTL_LIVE_URL is not set");
            return None;
        }
    };
    match validate_live_base(&raw) {
        Ok(url) => Some(url),
        Err(reason) => panic!("GEECTL_LIVE_URL {reason}"),
    }
}

/// Validate a Gitea base URL: trim whitespace, strip trailing
/// slashes, require a bare base (no path, query, or fragment), and
/// require a loopback host. Returns the cleaned URL, or the reason it
/// is invalid. Pure, so it is unit-testable; `gitea_url` turns the
/// error into a panic at the boundary.
fn validate_gitea_base(raw: &str) -> Result<String, String> {
    // Trim, strip trailing slashes, and trim again: a space before a
    // trailing slash (`...:3002 /`) would otherwise survive the strip
    // and leave a trailing space in the base.
    let url = raw.trim().trim_end_matches('/').trim().to_string();
    // The scheme is checked first: the bare-base check below sees the
    // `//` in any `scheme://` URL, so a non-http URL such as
    // `https://127.0.0.1:3002` would otherwise be reported as a
    // bare-base violation instead of a scheme violation.
    if !url.starts_with("http://") {
        return Err(format!(
            "must be an http:// URL (the Gitea instance is plain HTTP on loopback); got {}",
            sanitize_url_for_error(&url)
        ));
    }
    // Credentials go through the auth provider, never the URL: a base
    // carrying userinfo is rejected outright, before any other check
    // could report it.
    let after_scheme = url.strip_prefix("http://").unwrap_or(&url);
    let authority_end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    if after_scheme[..authority_end].contains('@') {
        return Err(format!(
            "must not contain userinfo (credentials go through the auth provider, not the URL); got {}",
            sanitize_url_for_error(&url)
        ));
    }
    // The base must be bare (scheme + authority only): the tests
    // append paths themselves (`{base}/api/v1/...`), so a base with a
    // path, query, or fragment would double the path or silently drop
    // it. Reject at the boundary with a clear message, not a confusing
    // loopback-assert failure downstream.
    if after_scheme.contains(['/', '?', '#']) {
        return Err(format!(
            "must be a bare base URL (http://127.0.0.1:3002), with no path, query, or fragment; got {}",
            sanitize_url_for_error(&url)
        ));
    }
    if !is_loopback_url(&url) {
        return Err(format!(
            "must be a loopback URL (http://127.0.0.1, http://localhost, or http://[::1]); got {}",
            sanitize_url_for_error(&url)
        ));
    }
    Ok(url)
}

/// The live Gitea instance's base URL, from the environment.
///
/// Returns `None` (skip the test) when `GEECTL_GITEA_URL` is unset
/// or empty — unless the run is in a job that provisions an instance
/// (see below). Rejects any URL that is not loopback-only: the
/// instance is plain HTTP, so pointing the harness at a non-localhost
/// server would send the token in cleartext over a real network.
/// That must fail fast, not silently.
fn gitea_url() -> Option<String> {
    let url = match std::env::var("GEECTL_GITEA_URL") {
        Ok(url) if !url.trim().is_empty() => url,
        _ => {
            // Only a job that provisions an instance expects the URL:
            // the `live` job sets GEECTL_GITEA_EXPECTED, so a missing
            // URL there means provisioning failed to run or to export
            // it — fail loudly instead of silently skipping the whole
            // live suite. Other jobs do not provision and skip
            // quietly.
            if std::env::var_os("GEECTL_GITEA_EXPECTED").is_some_and(|v| !v.is_empty()) {
                panic!("GEECTL_GITEA_URL is not set: the provision step must export it");
            }
            eprintln!("skipping Gitea live test: GEECTL_GITEA_URL is not set");
            return None;
        }
    };
    match validate_gitea_base(&url) {
        Ok(url) => Some(url),
        Err(reason) => panic!("GEECTL_GITEA_URL {reason}"),
    }
}

/// The default Gitea container name on the shared compose
/// network: the only non-loopback host the bridge URL may name.
/// A parallel stack provisions Gitea under its own name
/// (`GITEA_CONTAINER_NAME` in tests/gitea/provision.sh) and sets
/// the same variable here, so the bridge URL follows the stack.
const SCMSYNC_CONTAINER_NAME: &str = "geectl-gitea-live";

fn scmsync_container_name() -> String {
    match std::env::var("GITEA_CONTAINER_NAME") {
        Ok(name) if valid_container_name(&name) => name,
        Ok(name) => panic!("GITEA_CONTAINER_NAME must be a single DNS label; got {name:?}"),
        Err(_) => SCMSYNC_CONTAINER_NAME.to_string(),
    }
}

/// A container bridge hostname is one DNS label: dotted or
/// underscored names are not hostnames, and a pure-numeric or hex
/// name is an address spelling to a resolver, never this stack's
/// Gitea. The same bound seed.py and the harness enforce. Pure.
fn valid_container_name(name: &str) -> bool {
    let label = !name.is_empty()
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        && name
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric())
        && name
            .chars()
            .last()
            .is_some_and(|c| c.is_ascii_alphanumeric())
        && name.chars().any(|c| c.is_ascii_alphabetic() || c == '-');
    let hex_ip = name.len() > 2
        && name[..2].eq_ignore_ascii_case("0x")
        && name[2..].chars().all(|c| c.is_ascii_hexdigit());
    label && !hex_ip
}

/// Validate a bridge base URL: trim whitespace, strip trailing
/// slashes, require a bare base (no path, query, or fragment), and
/// require exactly the Gitea container name. The OBS backend fetches
/// the repo over the shared compose network, so the bridge URL names
/// the container; a loopback URL would point at the backend's own
/// loopback from inside its container, never at Gitea, and any other
/// host would be an unrelated machine, which this suite never
/// targets. Pure, so it is unit-testable; `scmsync_gitea_url` turns
/// the error into a panic at the boundary.
fn validate_scmsync_base(raw: &str) -> Result<String, String> {
    validate_scmsync_base_for(raw, &scmsync_container_name())
}

fn validate_scmsync_base_for(raw: &str, container_name: &str) -> Result<String, String> {
    let url = raw.trim().trim_end_matches('/').trim().to_string();
    if !url.starts_with("http://") {
        return Err(format!(
            "must be an http:// URL (the bridge is plain HTTP on the shared compose network); got {}",
            sanitize_url_for_error(&url)
        ));
    }
    let after_scheme = url.strip_prefix("http://").unwrap_or(&url);
    let authority_end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    if after_scheme[..authority_end].contains('@') {
        return Err(format!(
            "must not contain userinfo (credentials go through the auth provider, not the URL); got {}",
            sanitize_url_for_error(&url)
        ));
    }
    if after_scheme.contains(['/', '?', '#']) {
        return Err(format!(
            "must be a bare base URL (http://{container_name}:3000), with no path, query, or fragment; got {}",
            sanitize_url_for_error(&url)
        ));
    }
    let host = url_host(&url);
    if !host.eq_ignore_ascii_case(container_name) {
        return Err(format!(
            "must be the Gitea container (http://{container_name}:3000); got {}",
            sanitize_url_for_error(&url)
        ));
    }
    Ok(url)
}

/// The Gitea base URL the OBS backend uses to fetch a repo over the
/// shared compose network: the Gitea container's name on that
/// network (`http://geectl-gitea-live:3000`), never the loopback URL
/// the host uses. Set by the `live` job (see
/// `.github/workflows/live.yml`); unset on a local run without the
/// bridge provisioned.
///
/// Returns `None` (skip the bridge test) when `SCMSYNC_GITEA_URL`
/// is unset or empty — unless `GEECTL_SCMSYNC_EXPECTED` is set, in
/// which case a missing URL panics (the `live` job provisions the
/// bridge, so an absence there means the wiring broke).
fn scmsync_gitea_url() -> Option<String> {
    let raw = match std::env::var("SCMSYNC_GITEA_URL") {
        Ok(v) if !v.trim().is_empty() => v,
        _ => {
            if std::env::var_os("GEECTL_SCMSYNC_EXPECTED").is_some_and(|v| !v.is_empty()) {
                panic!("SCMSYNC_GITEA_URL is not set: the bridge provisioning must export it");
            }
            eprintln!("skipping bridge test: SCMSYNC_GITEA_URL is not set");
            return None;
        }
    };
    match validate_scmsync_base(&raw) {
        Ok(url) => Some(url),
        Err(reason) => panic!("SCMSYNC_GITEA_URL {reason}"),
    }
}

/// The live instance's bootstrap admin credentials (the OBS
/// development defaults, ephemeral, never a real credential).
/// Overridable via `GEECTL_LIVE_OBS_USERNAME` /
/// `GEECTL_LIVE_OBS_PASSWORD` if the provisioning ever changes
/// them.
fn live_credentials() -> Credentials {
    let username =
        std::env::var("GEECTL_LIVE_OBS_USERNAME").unwrap_or_else(|_| "Admin".to_string());
    let password =
        std::env::var("GEECTL_LIVE_OBS_PASSWORD").unwrap_or_else(|_| "opensuse".to_string());
    Credentials::Basic {
        username,
        password: password.into(),
    }
}

/// A client for the live instance, authenticated with the
/// bootstrap admin credentials.
fn live_client_authed(base: &str) -> ObsClient<'_> {
    let http = Box::leak(Box::new(
        UreqClient::new(Timeout::default()).expect("default timeout is valid"),
    ));
    ObsClient::with_base_and_credentials(http, base, live_credentials())
        .expect("the live base is a loopback http URL")
}

/// A client for the Gitea instance, authenticated through geectl's own
/// `EnvGiteaAuth` (Bearer token from `GEECTL_GITEA_TOKEN` or
/// `GEECTL_GITEA_TOKEN_FILE`).
///
/// Call only after `gitea_url()` returned `Some` (the URL is set).
/// Panics when no token is configured — the provision script always
/// creates one, so a missing token is a broken setup, not a reason to
/// skip.
fn gitea_client() -> UreqClient {
    let credentials = EnvGiteaAuth
        .credentials()
        .expect("reading the Gitea token from the environment");
    match credentials {
        Credentials::None => panic!(
            "GEECTL_GITEA_URL is set but no Gitea token is configured; \
             set GEECTL_GITEA_TOKEN or GEECTL_GITEA_TOKEN_FILE \
             (provision.sh writes the token to tests/gitea/.gitea-token)"
        ),
        Credentials::Bearer { .. } => {
            UreqClient::with_auth(Timeout::default(), Some(Box::new(EnvGiteaAuth)))
                .expect("default timeout is valid")
        }
        // EnvGiteaAuth only ever resolves None or Bearer; anything else
        // would be a bug in the auth layer.
        _ => panic!("the Gitea token resolved to unexpected credentials"),
    }
}

/// The provisioned Gitea token, for the CLI runs: the binary
/// resolves it from the same environment variables, so the helper
/// hands it over rather than re-reading the token file.
fn gitea_token() -> String {
    match EnvGiteaAuth
        .credentials()
        .expect("reading the Gitea token from the environment")
    {
        Credentials::Bearer { token } => token.expose().to_string(),
        _ => panic!("the provisioned Gitea token must resolve to a Bearer"),
    }
}

/// The Gitea user provision.sh created (`GITEA_USER`, default
/// `geectl`): the same variable the provision script reads, so an
/// overridden user does not make the harness assert against a user
/// that does not exist.
fn gitea_user() -> String {
    std::env::var("GITEA_USER")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| "geectl".to_string())
}

/// The typed Gitea client over `http`: the production client the
/// pull-request operations run through.
fn typed_client<'a>(http: &'a UreqClient, base: &str) -> GiteaClient<'a> {
    let credentials = EnvGiteaAuth
        .credentials()
        .expect("reading the Gitea token from the environment");
    GiteaClient::with_base(http, base, credentials).expect("typed Gitea client construction")
}

/// The login of the live credentials (the bootstrap admin by
/// default). The maintenance branch project is derived from it
/// (`home:<user>:branches:...`), so the branch test builds the
/// expected name from the same source as the credentials.
fn live_username() -> String {
    match live_credentials() {
        Credentials::Basic { username, .. } => username,
        _ => unreachable!("live credentials are Basic"),
    }
}

/// Redact the live username where it appears as a `home:<user>`
/// project in a diagnostic string: `home:<user>:` becomes
/// `home:[redacted]:`, and the bare form `home:<user>` at a segment
/// boundary (`/`, `?`, `#`, `"`, ` `, or end-of-string) becomes
/// `home:[redacted]`. Segment-scoped, not a bare username replace, so
/// a username that appears elsewhere (a package name, say) is left
/// alone, and a longer name sharing the prefix (`home:Administrator`)
/// is never corrupted. Only the text that reaches a panic message or
/// an assertion is redacted — the polling and the comparisons still
/// use the real values.
fn redact_live_username(text: &str) -> String {
    let user = live_username();
    let mut out = text.replace(&format!("home:{user}:"), "home:[redacted]:");
    for boundary in ['/', '?', '#', '"', ' '] {
        out = out.replace(
            &format!("home:{user}{boundary}"),
            &format!("home:[redacted]{boundary}"),
        );
    }
    if let Some(prefix) = out.strip_suffix(&format!("home:{user}")) {
        out = format!("{prefix}home:[redacted]");
    }
    out
}

/// A per-call counter folded into the suffix: the clock reading
/// alone is not enough — two parallel tests can read the same
/// nanosecond tick (the clock's granularity is coarser than a
/// nanosecond), and the dedup guard then trips on the shared name.
/// The counter makes every call distinct within the process; the pid
/// keeps it distinct across processes.
static SUFFIX_COUNTER: AtomicU64 = AtomicU64::new(0);

/// A suffix that makes a test's projects unique: the process id plus
/// a nanosecond timestamp plus a per-call counter. The live tests
/// run in parallel in one process, and the instance is shared with
/// the `live` target's tests, so two tests must never create the
/// same project — a name collision would file one test's request
/// against another's branch. Only digits and hyphens: a valid OBS
/// name fragment.
fn unique_suffix() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system time is after the epoch")
        .as_nanos();
    let n = SUFFIX_COUNTER.fetch_add(1, Ordering::Relaxed);
    format!("{}-{nanos}-{n}", std::process::id())
}

/// A package name unique to this test run. The projects already
/// differ per test, so the package entities never collide — but the
/// name must still be unique: the open-SR search is scoped by target
/// package name only, so a shared name lets one test's open request
/// block another test's filing.
fn live_package() -> String {
    format!("geectl-live-pkg-{}", unique_suffix())
}

/// A repository name unique to this run, so the test can run twice
/// against one instance (e.g. a local re-run without teardown)
/// without colliding with its own previous creation. The timestamp is
/// nanoseconds: two calls in the same process within a second do not
/// collide. The process id is included so two test processes do not
/// collide either. The counter is included so two calls in the same
/// nanosecond do not collide either.
fn unique_repo_name() -> String {
    format!("geectl-live-{}", unique_suffix())
}

/// Ensure the `factory-maintainers` group exists on the live
/// instance and carries an explicit maintainer role on `project`:
/// a Factory filing refuses a source project without it, and the
/// development instance seeds no such group. The group write is
/// idempotent; the project meta is read back and the group element
/// inserted, preserving the rest of the document.
fn ensure_factory_maintainers_maintainer(base: &str, project: &str) {
    let http = Box::leak(Box::new(
        UreqClient::new(Timeout::default()).expect("default timeout is valid"),
    ));
    // Seed the group once per test process: every test thread
    // reaching here would otherwise PUT the same group
    // concurrently. The document carries the shape the server
    // accepts and returns: a maintainer element plus members
    // nested under a person envelope.
    static GROUP_SEEDED: std::sync::OnceLock<()> = std::sync::OnceLock::new();
    GROUP_SEEDED.get_or_init(|| {
        let user = live_username();
        let group = format!(
            "<group><title>factory-maintainers</title>\
             <maintainer userid=\"{user}\"/>\
             <person><person userid=\"{user}\"/></person></group>"
        );
        let body = http
            .put(
                &format!("{base}/group/factory-maintainers"),
                &group,
                &live_credentials(),
            )
            .map_err(|err| redact_live_username(&format!("{err}")))
            .expect("PUT factory-maintainers group on the live instance");
        assert!(
            response_is_status_ok(&body),
            "creating the factory-maintainers group did not return <status code=\"ok\"/>; body: {body}"
        );
    });
    let meta = http
        .get_with(
            &format!("{base}/source/{project}/_meta"),
            &live_credentials(),
        )
        .map_err(|err| redact_live_username(&format!("{err}")))
        .expect("GET project _meta from the live instance");
    if meta.contains("factory-maintainers") {
        return;
    }
    let updated = meta.replace(
        "</project>",
        "<group groupid=\"factory-maintainers\" role=\"maintainer\"/></project>",
    );
    assert_ne!(updated, meta, "project _meta has no closing tag: {meta}");
    let body = http
        .put(
            &format!("{base}/source/{project}/_meta"),
            &updated,
            &live_credentials(),
        )
        .map_err(|err| redact_live_username(&format!("{err}")))
        .expect("PUT project _meta with factory-maintainers on the live instance");
    assert!(
        response_is_status_ok(&body),
        "adding factory-maintainers to {project} did not return <status code=\"ok\"/>; body: {body}"
    );
}

/// Create a uniquely-named source project plus the package in it.
/// Returns the source project name. The project is deliberately NOT
/// a `home:<user>` project: the live tests exercise the non-home
/// filing path, where cleanup is refused and the request keeps the
/// source. The instance is destroyed after the run, so the leftover
/// branches never pile up.
///
/// The package creation goes through the library, which retries a
/// not-found for a bounded 30 s: the server's API and backend are
/// separate processes, and the API replies to the project creation
/// before the backend has the project registered — the immediately
/// following package creation can then 404 on the just-created
/// project. The retry lives in the library so sequential consumers
/// get it too; the harness does not retry around the call.
fn create_source_branch(client: &ObsClient<'_>, package: &str) -> String {
    let source_project = format!("geectl-tmp-src-{}", unique_suffix());
    client
        .create_project(
            &source_project,
            "geectl e2e-flow test branch",
            "Created by the geectl e2e-flow test; the instance is destroyed after the run.",
            &DryRun::new(false),
        )
        .expect("create source project on the live instance");
    let base = live_url().expect("create_source_branch runs on the live instance");
    ensure_factory_maintainers_maintainer(&base, &source_project);
    client
        .create_package(
            &source_project,
            package,
            "geectl e2e-flow test package",
            "Created by the geectl e2e-flow test; the instance is destroyed after the run.",
            &DryRun::new(false),
        )
        .expect("create source package on the live instance");
    source_project
}

/// Upload a spec file for `package` at `version` into the package:
/// the source has content, so a filing from it carries a change and
/// an incident filing pins a source revision.
/// Upload a spec at the given version: the filing runs the
/// changelog validator, which requires a changelog line in the
/// spec, so the minimal spec carries one.
fn upload_spec_version(client: &ObsClient<'_>, project: &str, package: &str, version: &str) {
    client
        .upload_file(
            project,
            package,
            &format!("{package}.spec"),
            &format!("Name: {package}\nVersion: {version}\n\n%changelog\n"),
            &DryRun::new(false),
            DevelGuardBypass::Enforce,
        )
        .expect("upload a spec file to the live instance");
}

/// Upload a `.changes` file carrying the submission's entry: a
/// filing refuses a submission that carries no `.changes` file
/// differing from the target, so the fixture states the entry
/// instead of relying on the server to carry one.
fn upload_changes(client: &ObsClient<'_>, project: &str, package: &str, changes_entry: &str) {
    client
        .upload_file(
            project,
            package,
            &format!("{package}.changes"),
            changes_entry,
            &DryRun::new(false),
            DevelGuardBypass::Enforce,
        )
        .expect("upload a .changes file to the live instance");
}

/// A submit-request description and `.changes` entry for the live
/// tests: source branch to target, version `version`.
/// The entry carries a substantive sub-bullet nested under the update
/// line: the changelog validator refuses a bare update with no
/// summary, and requires detail grouped as sub-bullets.
fn flow_description(package: &str, version: &str) -> (String, String) {
    (
        format!("Update {package} to {version}: e2e-flow test submission"),
        format!(
            "-------------------------------------------------------------------\nFri Nov 20 07:00:00 UTC 2026 - Tomáš Chvátal <tomas.chvatal@gmail.com>\n\n- Update to version {version}.\n  * Test submission for the e2e-flow live run.\n"
        ),
    )
}

/// The submit action of a filed request: its source project and
/// package, its target project and package (when the action names
/// them), and what the request does with the source branch on
/// accept. Panics naming the request when it carries no submit
/// action — the live tests file submits, so a missing one means the
/// filing did not do what the test asked.
fn submit_action(
    request: &Request,
) -> (&str, &str, Option<&str>, Option<&str>, Option<SourceUpdate>) {
    let Some(RequestAction::Submit {
        source_project,
        source_package,
        target_project,
        target_package,
        sourceupdate,
        ..
    }) = request.actions.first()
    else {
        panic!("request {} must carry a submit action", request.id);
    };
    (
        source_project,
        source_package,
        target_project.as_deref(),
        target_package.as_deref(),
        *sourceupdate,
    )
}

/// The value of attribute `attr` in the first element starting at
/// `marker` (e.g. `<state name="new">` via marker `<state `, attr
/// `name`). None when the marker or the attribute is absent.
/// Attribute order does not matter: the search starts at the marker,
/// not at a fixed offset. The marker must end in a space (or the
/// attribute itself): `<source ` does not match `<sourceupdate>`.
fn xml_attr_after(body: &str, marker: &str, attr: &str) -> Option<String> {
    let after = body.split_once(marker)?.1;
    let needle = format!("{attr}=\"");
    let value = after.split_once(&needle)?.1;
    Some(value.split('"').next()?.to_string())
}

/// The request's state name (`new`, `superseded`, `accepted`, ...):
/// the first `<state name="...">` in the document, which is the
/// request's current state.
fn request_state(body: &str) -> Option<String> {
    xml_attr_after(body, "<state ", "name")
}

/// The raw request XML for `id`, read back from the server. The
/// library has no read-a-request operation (an agent files and
/// supersedes; reading one back is test verification), so the harness
/// reads it through geectl's own HTTP client with the admin
/// credentials.
fn request_xml(base: &str, id: &str) -> String {
    let http = Box::leak(Box::new(
        UreqClient::new(Timeout::default()).expect("default timeout is valid"),
    ));
    http.get_with(&format!("{base}/request/{id}"), &live_credentials())
        .map_err(|err| redact_live_username(&format!("{err}")))
        .expect("GET the filed request back from the server")
}

/// True when `body` is a `<status code="ok"/>` document. The harness
/// cannot use the crate-internal `parse_status_ok` (integration tests
/// cannot see `pub(crate)` items), so it carries this small check:
/// the `<status` tag must carry the `code="ok"` attribute.
fn response_is_status_ok(body: &str) -> bool {
    let Some(pos) = body.find("<status") else {
        return false;
    };
    let after_tag = &body[pos + "<status".len()..];
    let first = match after_tag.chars().next() {
        Some(c) => c,
        None => return false,
    };
    if !(first.is_whitespace() || first == '/' || first == '>') {
        return false;
    }
    let Some(end) = after_tag.find('>') else {
        return false;
    };
    // The token must be exactly the attribute: `code="okx"` must not
    // match, so a bare prefix check is not enough.
    after_tag[..end].split_whitespace().any(|token| {
        token == "code=\"ok\""
            || token.starts_with("code=\"ok\"/")
            || token.starts_with("code=\"ok\">")
    })
}

/// True when the public directory listing for `path` (`project`, or
/// `project/package`) answers 200. A 404 reads as false (the path is
/// gone); anything else is a failure, not an answer. The reads are
/// public, so no credentials.
fn public_path_exists(base: &str, path: &str) -> bool {
    let http = Box::leak(Box::new(
        UreqClient::new(Timeout::default()).expect("default timeout is valid"),
    ));
    match http.get(&format!("{base}/public/source/{path}")) {
        Ok(_) => true,
        Err(err) if err.kind() == ErrorKind::NotFound => false,
        Err(err) => panic!(
            "GET /public/source/{} failed unexpectedly: {}",
            redact_live_username(path),
            redact_live_username(&format!("{err}"))
        ),
    }
}

/// Poll until the public path is gone, for up to a minute: a deletion
/// runs through the backend, so the test must not assert the instant
/// the delete returns. Panics naming what is still there when the
/// deadline passes.
fn wait_until_gone(base: &str, path: &str) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while std::time::Instant::now() < deadline {
        if !public_path_exists(base, path) {
            return;
        }
        std::thread::sleep(std::time::Duration::from_secs(2));
    }
    panic!(
        "{} still exists on the server 60s after the operation",
        redact_live_username(path)
    );
}

/// Poll until the public path exists, for up to a minute: the target
/// package lands through the backend on accept. Panics naming what
/// is still missing when the deadline passes.
fn wait_until_present(base: &str, path: &str) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while std::time::Instant::now() < deadline {
        if public_path_exists(base, path) {
            return;
        }
        std::thread::sleep(std::time::Duration::from_secs(2));
    }
    panic!(
        "{} is still missing on the server 60s after the accept",
        redact_live_username(path)
    );
}

/// The commit OBS last synced for a scmsync package, or `None`
/// when the first sync has not landed: reads `_scmsync.obsinfo`
/// and returns its `commit:` line. The file does not exist until
/// the first sync, so a missing file means "not synced yet", not an
/// error. The same primitive `working_copy::commit` polls.
fn obs_sync_commit(base: &str, project: &str, package: &str) -> Option<String> {
    let http = Box::leak(Box::new(
        UreqClient::new(Timeout::default()).expect("default timeout is valid"),
    ));
    let body = http
        .get_with(
            &format!("{base}/source/{project}/{package}/_scmsync.obsinfo"),
            &live_credentials(),
        )
        .ok()?;
    body.lines()
        .find_map(|line| {
            line.strip_prefix("commit:")
                .map(|value| value.trim().to_string())
        })
        .filter(|value| !value.is_empty())
}

/// Force a scmsync re-sync for `project`/`package` with `service
/// trigger`, which the backend routes to the re-sync for a
/// git-backed package: native scmsync never re-syncs on its own
/// (no polling, webhook-driven only), and the bridge tests set up
/// no webhook. Panics when the trigger is refused — a refused
/// trigger would make the wait that follows pointless.
fn trigger_scmsync_sync(base: &str, project: &str, package: &str) {
    let dir = LiveTempDir::new();
    let output = live_geectl_both(&dir, Some(base), None)
        .args(["--live", "service", "trigger", project, package])
        .output()
        .expect("run the geectl binary");
    let value = cli_stdout_json(output, "service trigger");
    assert_eq!(
        value["triggered"],
        serde_json::json!(true),
        "the trigger must queue the re-sync; output: {value}"
    );
}

/// Poll until OBS shows `head` as the synced commit for the scmsync
/// package, for up to five minutes: the bridge normally syncs in
/// seconds to ~2 minutes. Panics naming the last-seen commit when
/// the deadline passes.
fn wait_for_scmsync_commit(base: &str, project: &str, package: &str, head: &str) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(300);
    let mut last_seen: Option<String> = None;
    while std::time::Instant::now() < deadline {
        let seen = obs_sync_commit(base, project, package);
        if seen.as_deref() == Some(head) {
            return;
        }
        last_seen = seen;
        std::thread::sleep(std::time::Duration::from_secs(5));
    }
    panic!(
        "OBS did not sync {project}/{package} to {head} within 300s; last synced commit: {}",
        last_seen.as_deref().unwrap_or("<none>")
    );
}

/// Poll until the server reports the pull request mergeable, for
/// up to two minutes: Gitea computes mergeability asynchronously
/// after the PR is created, and a merge before the check finishes
/// answers 405 ("Please try again later"). Panics naming the
/// last-seen flag when the deadline passes.
fn wait_for_mergeable(client: &GiteaClient, owner: &str, repo: &str, number: u64) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
    let mut last_seen: Option<bool> = None;
    while std::time::Instant::now() < deadline {
        let pr = client
            .pr_get(owner, repo, number)
            .expect("read the pull request back");
        if pr.mergeable == Some(true) {
            return;
        }
        last_seen = pr.mergeable;
        std::thread::sleep(std::time::Duration::from_secs(2));
    }
    panic!(
        "pull request {owner}/{repo}#{number} never read mergeable within 120s; last seen: {last_seen:?}"
    );
}

/// The `_meta` document of a package, read back from the server. The
/// library has no read-a-package-meta operation, so the harness
/// reads it through geectl's own HTTP client with the admin
/// credentials.
fn package_meta(base: &str, project: &str, package: &str) -> String {
    let http = Box::leak(Box::new(
        UreqClient::new(Timeout::default()).expect("default timeout is valid"),
    ));
    http.get_with(
        &format!("{base}/source/{project}/{package}/_meta"),
        &live_credentials(),
    )
    .map_err(|err| redact_live_username(&format!("{err}")))
    .expect("GET package _meta from the live instance")
}

/// The content of a file in a package, read back from the server.
/// The library has no read-a-file operation (an agent uploads
/// files; reading one back is test verification), so the harness
/// reads it through geectl's own HTTP client with the admin
/// credentials. The landing proof where the target package
/// pre-exists: `wait_until_present` on it proves nothing about
/// the new content, so the tests read the spec back and assert
/// the landed version.
fn file_content(base: &str, project: &str, package: &str, filename: &str) -> String {
    let http = Box::leak(Box::new(
        UreqClient::new(Timeout::default()).expect("default timeout is valid"),
    ));
    http.get_with(
        &format!("{base}/source/{project}/{package}/{filename}"),
        &live_credentials(),
    )
    .map_err(|err| redact_live_username(&format!("{err}")))
    .expect("GET the uploaded file back from the server")
}

/// Set attribute `namespace:name` on a project: POST the
/// `<attributes>` document to the project's `_attribute`.
fn set_project_attribute(base: &str, project: &str, namespace: &str, name: &str) {
    let http = Box::leak(Box::new(
        UreqClient::new(Timeout::default()).expect("default timeout is valid"),
    ));
    let xml =
        format!("<attributes><attribute namespace=\"{namespace}\" name=\"{name}\"/></attributes>");
    let body = http
        .post(
            &format!("{base}/source/{project}/_attribute"),
            &xml,
            &live_credentials(),
        )
        .map_err(|err| redact_live_username(&format!("{err}")))
        .expect("POST project attribute on the live instance");
    assert!(
        response_is_status_ok(&body),
        "setting attribute {namespace}:{name} on {project} did not return <status code=\"ok\"/>; body: {body}"
    );
}

/// Rewrite a project's `_meta` with the given kind (`maintenance`,
/// `maintenance_release`, ...). The library's `create_project`
/// writes no kind; the kind lives in the `_meta` document, so the
/// harness writes it directly, the same way the library writes
/// `_meta` for `create_project`.
fn set_project_kind(base: &str, project: &str, kind: &str) {
    let http = Box::leak(Box::new(
        UreqClient::new(Timeout::default()).expect("default timeout is valid"),
    ));
    let meta = format!(
        "<project name=\"{project}\" kind=\"{kind}\"><title>geectl e2e-flow test</title><description>Created by the geectl e2e-flow test; the instance is destroyed after the run.</description></project>"
    );
    let body = http
        .put(
            &format!("{base}/source/{project}/_meta"),
            &meta,
            &live_credentials(),
        )
        .map_err(|err| redact_live_username(&format!("{err}")))
        .expect("PUT project _meta with kind on the live instance");
    assert!(
        response_is_status_ok(&body),
        "setting kind {kind} on {project} did not return <status code=\"ok\"/>; body: {body}"
    );
}

/// Create a uniquely-named project carrying `kind` in its `_meta`.
/// Returns the project name.
fn create_kind_project(client: &ObsClient<'_>, base: &str, kind: &str) -> String {
    let project = format!("geectl-tmp-{kind}-{}", unique_suffix());
    client
        .create_project(
            &project,
            "geectl e2e-flow test",
            "Created by the geectl e2e-flow test; the instance is destroyed after the run.",
            &DryRun::new(false),
        )
        .expect("create project on the live instance");
    set_project_kind(base, &project, kind);
    project
}

/// Create a project of `kind` whose name carries a colon, so the live
/// run exercises the `:` to `_` translation where the name feeds an
/// extended package name.
fn create_kind_project_colon(client: &ObsClient<'_>, base: &str, kind: &str) -> String {
    let project = format!("geectl-tmp-{kind}:{}", unique_suffix());
    client
        .create_project(
            &project,
            "geectl e2e-flow test",
            "Created by the geectl e2e-flow test; the instance is destroyed after the run.",
            &DryRun::new(false),
        )
        .expect("create project on the live instance");
    set_project_kind(base, &project, kind);
    project
}

/// Create a package named `package` in `project` that syncs its
/// sources from `branch` of `repo` on the Gitea instance the OBS
/// backend reaches at `scmsync_base`. The caller names the package,
/// so the spec committed to the repo can carry the same name. The
/// instance is destroyed after the run, so the leftover project
/// never piles up.
fn create_scmsync_package_in(
    client: &ObsClient<'_>,
    project: &str,
    package: &str,
    scmsync_base: &str,
    owner: &str,
    repo: &str,
    branch: &str,
) {
    client
        .create_package_with_options(
            project,
            package,
            "geectl e2e-flow test",
            "Created by the geectl e2e-flow test; the instance is destroyed after the run.",
            &CreatePackageOptions {
                scmsync: Some(format!("{scmsync_base}/{owner}/{repo}.git#{branch}")),
                force: false,
            },
            &DryRun::new(false),
        )
        .expect("create scmsync package on the live instance");
}

/// Create a uniquely-named scratch project plus a package in it
/// that syncs its sources from `branch` of `repo` on the Gitea
/// instance the OBS backend reaches at `scmsync_base`. Returns
/// `(project, package)`. The instance is destroyed after the run,
/// so the leftover project never piles up.
fn create_scmsync_package(
    client: &ObsClient<'_>,
    scmsync_base: &str,
    owner: &str,
    repo: &str,
    branch: &str,
) -> (String, String) {
    let project = format!("geectl-tmp-scmsync-{}", unique_suffix());
    client
        .create_project(
            &project,
            "geectl e2e-flow test",
            "Created by the geectl e2e-flow test; the instance is destroyed after the run.",
            &DryRun::new(false),
        )
        .expect("create project on the live instance");
    let package = live_package();
    create_scmsync_package_in(
        client,
        &project,
        &package,
        scmsync_base,
        owner,
        repo,
        branch,
    );
    (project, package)
}

/// An organization name unique to this run. Shorter than
/// `unique_repo_name`: Gitea caps usernames at 39 characters, and
/// `geectl-live-<pid>-<nanos>` can exceed it. The counter keeps
/// two calls in the same second apart.
fn unique_org_name() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system time is after the epoch")
        .as_secs();
    format!(
        "geectl-org-{}-{secs}-{}",
        std::process::id(),
        SUFFIX_COUNTER.fetch_add(1, Ordering::Relaxed)
    )
}

/// Create an organization through the raw API and return its name.
/// Org creation is not a phase-1 operation, so the setup stays raw;
/// the assertions then go through the typed operations.
fn create_org_raw(http: &UreqClient, base: &str) -> String {
    let org = unique_org_name();
    let body = serde_json::json!({ "username": org }).to_string();
    let created = http
        .post_json(&format!("{base}/api/v1/orgs"), &body)
        .expect("POST /api/v1/orgs on the Gitea instance");
    let created: serde_json::Value =
        serde_json::from_str(&created).expect("POST /api/v1/orgs returns valid JSON");
    assert_eq!(
        created["username"].as_str(),
        Some(org.as_str()),
        "POST /api/v1/orgs did not return the created organization; body: {created}"
    );
    org
}

/// Create a template repository in an organization through the
/// raw API. The setup stays raw: the test needs the template to
/// exist before the CLI run under test.
fn create_template_repo_raw(http: &UreqClient, base: &str, org: &str, name: &str) {
    let body = serde_json::json!({
        "name": name,
        "private": false,
        "template": true,
    })
    .to_string();
    http.post_json(&format!("{base}/api/v1/orgs/{org}/repos"), &body)
        .expect("POST /api/v1/orgs/{org}/repos on the Gitea instance");
}

/// Create a low-permission user on the live Gitea instance
/// through the admin API: a regular user with no org membership
/// and no team grant, so pool writes refuse it with 403. The test
/// user is an admin (provision.sh), so the admin call is allowed.
/// The password never forces a change: a user created with the
/// default must-change flag cannot mint a token until the password
/// is changed. Returns the login and the password.
fn create_lowperm_user_raw(http: &UreqClient, base: &str) -> (String, String) {
    // A short suffix: Gitea usernames cap at 39 characters, and
    // `unique_suffix` (pid + nanoseconds + counter) pushes
    // `geectl-lowperm-` over it. Seconds plus the counter is
    // unique enough for a user per run.
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system time is after the epoch")
        .as_secs();
    let counter = SUFFIX_COUNTER.fetch_add(1, Ordering::Relaxed);
    let username = format!("geectl-lowperm-{secs}-{counter}");
    // The password is generated per run from the same unique suffix,
    // never a constant: a hard-coded password trips CodeQL
    // (rust/hard-coded-cryptographic-value).
    let password = format!("geectl-e2e-lowperm-{secs}-{counter}");
    let body = serde_json::json!({
        "login_name": username,
        "username": username,
        "email": format!("{username}@test.invalid"),
        "password": password,
        "send_notify": false,
        "must_change_password": false,
    })
    .to_string();
    let created = http
        .post_json(&format!("{base}/api/v1/admin/users"), &body)
        .expect("POST /api/v1/admin/users on the Gitea instance");
    let created: serde_json::Value =
        serde_json::from_str(&created).expect("POST /api/v1/admin/users returns valid JSON");
    assert_eq!(
        created["login"].as_str(),
        Some(username.as_str()),
        "POST /api/v1/admin/users did not return the created user; body: {created}"
    );
    (username, password)
}

/// Mint a personal access token for a user, authenticating as the
/// user (Basic): the token-create route does not accept an admin
/// token for another user. The token value is the `sha1` field —
/// the create response carries no `token` field. Scoped to
/// everything: the denied legs assert the permission refusal, not
/// a scope refusal.
fn create_user_token_raw(http: &UreqClient, base: &str, username: &str, password: &str) -> String {
    let body = serde_json::json!({ "name": "geectl-e2e", "scopes": ["all"] }).to_string();
    let created = http
        .post_json_with(
            &format!("{base}/api/v1/users/{username}/tokens"),
            &body,
            &Credentials::Basic {
                username: username.to_string(),
                password: password.into(),
            },
        )
        .expect("POST /api/v1/users/{username}/tokens on the Gitea instance");
    let created: serde_json::Value = serde_json::from_str(&created)
        .expect("POST /api/v1/users/{username}/tokens returns valid JSON");
    created["sha1"]
        .as_str()
        .expect("the token-create response carries the token as `sha1`")
        .to_string()
}

/// Delete a user through the admin API. Best effort: the guard
/// calls it on drop, and a delete failure must not panic out of a
/// destructor.
fn delete_user_raw(http: &UreqClient, base: &str, username: &str, admin_token: &str) {
    let _ = http.delete(
        &format!("{base}/api/v1/admin/users/{username}"),
        &Credentials::Bearer {
            token: admin_token.into(),
        },
    );
}

/// Guard a low-permission user: deleted on drop, so a failed
/// assertion never leaves the user behind on the instance. The
/// admin token is taken at construction: reading it on drop could
/// panic during unwinding.
struct LiveUser<'a> {
    http: &'a UreqClient,
    base: String,
    username: String,
    admin_token: String,
}

impl<'a> LiveUser<'a> {
    fn new(http: &'a UreqClient, base: &str, username: &str, admin_token: &str) -> Self {
        Self {
            http,
            base: base.to_string(),
            username: username.to_string(),
            admin_token: admin_token.into(),
        }
    }
}

impl Drop for LiveUser<'_> {
    fn drop(&mut self) {
        delete_user_raw(self.http, &self.base, &self.username, &self.admin_token);
    }
}

/// Create the template repository in an organization when it
/// does not exist yet: the pool-create denied leg needs the pool
/// template to exist, and the pool org persists across runs, so a
/// re-run finds it and leaves it alone.
fn ensure_template_repo_raw(http: &UreqClient, base: &str, org: &str, name: &str) {
    match http.get(&format!("{base}/api/v1/repos/{org}/{name}")) {
        Ok(_) => {}
        Err(err) if err.kind() == ErrorKind::NotFound => {
            create_template_repo_raw(http, base, org, name);
        }
        Err(err) => panic!("GET the template repository on the Gitea instance: {err}"),
    }
}

/// A temp dir under the system temp dir, removed on drop: the
/// isolated HOME/XDG_CONFIG_HOME for a live CLI run.
struct LiveTempDir(std::path::PathBuf);

impl LiveTempDir {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("geectl-e2e-flow-cli-{}", unique_suffix()));
        std::fs::create_dir_all(&path).expect("create temp dir");
        LiveTempDir(path)
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for LiveTempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The built geectl binary against the live instances, with an
/// isolated HOME/XDG_CONFIG_HOME and the live URLs + credentials in
/// the environment: the same binary `cargo test` builds for the
/// CLI tests (`CARGO_BIN_EXE_geectl`). Either arm's base may be
/// `None` — a leg that needs only one arm must not require the
/// other arm's wiring — and a missing arm's variables are removed,
/// so ambient credentials can never leak into a hermetic run.
/// Proxy variables are removed too: the live bases are loopback,
/// and a proxy would send them off-host.
fn live_geectl_both(
    dir: &LiveTempDir,
    obs_base: Option<&str>,
    gitea_base: Option<&str>,
) -> Command {
    // The shared isolated runner owns the removal list: every
    // GEECTL_* variable and the proxy variables are removed
    // first, then each arm sets only what the leg needs.
    let mut cmd = common::geectl_isolated(dir.path());
    if let Some(base) = obs_base {
        let (username, password) = match live_credentials() {
            Credentials::Basic { username, password } => (username, password.expose().to_string()),
            _ => unreachable!("live credentials are Basic"),
        };
        cmd.env("GEECTL_OBS_URL", base)
            .env("GEECTL_OBS_USERNAME", username)
            .env("GEECTL_OBS_PASSWORD", password);
    }
    if let Some(base) = gitea_base {
        cmd.env("GEECTL_GITEA_URL", base)
            .env("GEECTL_GITEA_TOKEN", gitea_token());
    }
    cmd
}

/// The request id from a `request file` / `request file-change-devel`
/// CLI run: the JSON `id` is a number for a numeric id, a string
/// otherwise.
fn cli_request_id(value: &serde_json::Value) -> String {
    match &value["id"] {
        serde_json::Value::Number(number) => number.to_string(),
        serde_json::Value::String(id) => id.clone(),
        _ => panic!("the CLI output must carry a request id; output: {value}"),
    }
}

/// The filed handle from a `maintenance submit` CLI run: the JSON
/// `reference` string (`obs:<id>` or `gitea:<owner>/<repo>#<number>`).
fn cli_reference(value: &serde_json::Value) -> String {
    value["reference"]
        .as_str()
        .expect("the CLI output must carry a filed reference")
        .to_string()
}

/// The request id from a `maintenance submit --backend obs` CLI run.
fn cli_obs_reference_id(value: &serde_json::Value) -> String {
    let reference = cli_reference(value);
    reference
        .strip_prefix("obs:")
        .expect("an OBS maintenance submit must return an obs: handle")
        .to_string()
}

/// The repo, owner, and pull request number from a `maintenance
/// submit --backend gitea` CLI run.
fn cli_gitea_reference(value: &serde_json::Value) -> (String, String, u64) {
    let reference = cli_reference(value);
    let without_prefix = reference
        .strip_prefix("gitea:")
        .expect("a Gitea maintenance submit must return a gitea: handle");
    let (repo, number) = without_prefix
        .rsplit_once('#')
        .expect("a gitea: handle carries #<number>");
    let (owner, repo) = repo
        .split_once('/')
        .expect("a gitea: handle carries <owner>/<repo>");
    (
        owner.to_string(),
        repo.to_string(),
        number
            .parse()
            .expect("a gitea: handle carries a numeric PR"),
    )
}

/// The stdout JSON of a CLI run that must succeed: the failure
/// message carries the stderr, so a red run names the command that
/// failed.
fn cli_stdout_json(output: std::process::Output, what: &str) -> serde_json::Value {
    assert!(
        output.status.success(),
        "{what} failed; stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_str(String::from_utf8_lossy(&output.stdout).trim())
        .expect("the CLI prints valid JSON on stdout")
}

/// The stderr of a denied CLI run: exit 4, and the JSON error
/// carrying code `auth_failed`, the facts in `context`, and the
/// request venue in `remediation`. The CLI prints errors as JSON
/// on stderr in the default format.
fn cli_stderr_json_denied(output: std::process::Output, what: &str) -> serde_json::Value {
    assert_eq!(
        output.status.code(),
        Some(4),
        "{what} must exit 4; stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&output.stderr).trim())
            .expect("the CLI prints a JSON error on stderr");
    assert_eq!(
        value["error"]["code"],
        "auth_failed",
        "{what} must fail as auth_failed; stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        value["error"]["remediation"]
            .as_str()
            .unwrap_or_default()
            .contains("admin team"),
        "{what} must name the request venue in the remediation; stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    value
}

/// The incident package name the accept lands: the source package
/// extended with the release project, `:` translated to `_`.
/// Pure, so it is unit-testable; the accept tests compare the
/// server's own target name against it.
fn extended_incident_package(package: &str, release_project: &str) -> String {
    format!("{package}.{release_project}").replace(':', "_")
}

/// Make sure the literal Factory project exists on the live
/// instance, creating it when it does not. True when the project is
/// there afterwards; false when the server refuses the name — the
/// Factory legs then skip explicitly (see `FACTORY_SKIP_REASON`)
/// instead of faking the Factory assertions against a scratch
/// project. The create is idempotent across parallel tests: a
/// create that loses the race to another test's create still reads
/// the project back afterwards. When `GEECTL_FACTORY_EXPECTED` is
/// set (the `live` job sets it), a refused name panics instead of
/// skipping, so the Factory coverage cannot silently drop in CI.
fn ensure_factory_project(client: &ObsClient<'_>) -> bool {
    if client.project_meta(FACTORY_PROJECT).is_ok() {
        return true;
    }
    let _ = client.create_project(
        FACTORY_PROJECT,
        "geectl e2e-flow test Factory stand-in",
        "Created by the geectl e2e-flow test; the instance is destroyed after the run.",
        &DryRun::new(false),
    );
    if client.project_meta(FACTORY_PROJECT).is_ok() {
        return true;
    }
    if std::env::var_os("GEECTL_FACTORY_EXPECTED").is_some_and(|v| !v.is_empty()) {
        panic!(
            "the live instance cannot host a literal openSUSE:Factory project, but GEECTL_FACTORY_EXPECTED is set: {FACTORY_SKIP_REASON}"
        );
    }
    eprintln!("skipping e2e_flow Factory leg: {FACTORY_SKIP_REASON}");
    false
}

/// Flow 1 setup: an origin project holding the package (v1 spec),
/// and a devel project holding the same package (v1 spec). The
/// Factory package is created per test, after
/// `ensure_factory_project`, because only the Factory legs need it.
struct Flow1Setup {
    origin_project: String,
    devel_project: String,
    package: String,
}

fn setup_flow1(client: &ObsClient<'_>) -> Flow1Setup {
    let package = live_package();
    let origin_project = create_source_branch(client, &package);
    upload_spec_version(client, &origin_project, &package, "1.0");
    let devel_project = create_source_branch(client, &package);
    upload_spec_version(client, &devel_project, &package, "1.0");
    Flow1Setup {
        origin_project,
        devel_project,
        package,
    }
}

/// Create the package in the literal Factory project, with a v1
/// spec. The package must exist there before the change_devel leg,
/// or `check_target` sees `NoTargetPackage` and the Factory filing
/// proceeds without ever verifying the devel record.
fn create_factory_package(client: &ObsClient<'_>, package: &str) {
    client
        .create_package(
            FACTORY_PROJECT,
            package,
            "geectl e2e-flow test package",
            "Created by the geectl e2e-flow test; the instance is destroyed after the run.",
            &DryRun::new(false),
        )
        .expect("create package in the Factory project on the live instance");
    upload_spec_version(client, FACTORY_PROJECT, package, "1.0");
}

/// File a change_devel request and accept it: the record is set
/// before the test's own assertions run. Returns the request id.
fn file_and_accept_change_devel(
    client: &ObsClient<'_>,
    devel_project: &str,
    package: &str,
    target_project: &str,
) -> String {
    let dry = DryRun::new(false);
    let filing = SrFiling::new(client, &dry, ValidatorRegistry::new());
    let payload = ChangeDevelPayload::new(
        devel_project,
        package,
        target_project,
        package,
        &format!("Change devel of {package} to {devel_project}: e2e-flow test"),
    )
    .expect("e2e-flow change devel payload");
    let id = filing
        .file_change_devel(&payload)
        .expect("file a change devel request on the live instance")
        .expect("live filing returns a request id");
    client
        .accept_request(&id, "accepted by the geectl e2e-flow test", false, &dry)
        .expect("accept the change devel request on the live instance");
    id
}

/// A maintenance incident setup: a source branch holding the package
/// (with a spec file), a maintenance target project, and a
/// maintenance_release project. Returns `(source_project,
/// target_project, release_project, package)`.
fn setup_incident(client: &ObsClient<'_>, base: &str) -> (String, String, String, String) {
    let package = live_package();
    let source_project = create_source_branch(client, &package);
    upload_spec_version(client, &source_project, &package, "1.0");
    let target_project = create_kind_project(client, base, "maintenance");
    // The live instance is a fresh OBS with no project flagged as the
    // central maintenance project, and the accept path needs one: the
    // branch into the incident runs `add_channels`, which looks the
    // maintained projects up through `Project.get_maintenance_project!`
    // and 404s with `unknown_project` when none is flagged. Production
    // OBS instances have one; flag this test's maintenance project so
    // the instance models one.
    set_project_attribute(base, &target_project, "OBS", "MaintenanceProject");
    // The release project name carries a colon, so the accept test
    // exercises the `:` to `_` translation in the extended incident
    // package name live.
    let release_project = create_kind_project_colon(client, base, "maintenance_release");
    (source_project, target_project, release_project, package)
}

/// A maintenance incident setup with two packages in the source
/// branch, for the multi-package leg: one incident files one action
/// per package. Returns `(source_project, target_project,
/// release_project, package_a, package_b)`.
fn setup_incident_two(
    client: &ObsClient<'_>,
    base: &str,
) -> (String, String, String, String, String) {
    let package_a = live_package();
    let package_b = live_package();
    let source_project = create_source_branch(client, &package_a);
    client
        .create_package(
            &source_project,
            &package_b,
            "geectl e2e-flow test package",
            "Created by the geectl e2e-flow test; the instance is destroyed after the run.",
            &DryRun::new(false),
        )
        .expect("create second package in the source branch on the live instance");
    upload_spec_version(client, &source_project, &package_a, "1.0");
    upload_spec_version(client, &source_project, &package_b, "1.0");
    let target_project = create_kind_project(client, base, "maintenance");
    set_project_attribute(base, &target_project, "OBS", "MaintenanceProject");
    let release_project = create_kind_project_colon(client, base, "maintenance_release");
    (
        source_project,
        target_project,
        release_project,
        package_a,
        package_b,
    )
}

/// The incident package the accept lands, read back from the
/// accepted request: its target project is the incident project the
/// server created under the maintenance project, and its target
/// package is the extended name. Returns `(incident_project,
/// incident_package)`.
fn accepted_incident_target(base: &str, id: &str) -> (String, String) {
    let accepted = request_xml(base, id);
    assert_eq!(
        request_state(&accepted).as_deref(),
        Some("accepted"),
        "incident {id} must be accepted; body: {accepted}"
    );
    let incident_project = xml_attr_after(&accepted, "<target ", "project")
        .expect("the accepted incident must name its incident project");
    let incident_package = xml_attr_after(&accepted, "<target ", "package")
        .expect("the accepted incident must name its incident package");
    (incident_project, incident_package)
}

/// A maintenance-branch setup for the with-cleanup incident leg: a
/// maintained project holding the package, branched into the home
/// branch project `home:<user>:branches:OBS_Maintained:<package>`,
/// plus the maintenance target and release projects the incident
/// files to. Returns `(branch_project, branch_package,
/// target_project, release_project, package)`. The branch package
/// name is `<package>.<maintained_project>`; the incident's extended
/// name does NOT carry it — the accept resolves the branch's link
/// to the maintained package, so the incident package extends the
/// original package name.
fn setup_maintenance_branch(
    client: &ObsClient<'_>,
    base: &str,
) -> (String, String, String, String, String) {
    let package = live_package();
    let maintained_project = create_source_branch(client, &package);
    upload_spec_version(client, &maintained_project, &package, "1.0");
    set_project_attribute(base, &maintained_project, "OBS", "Maintained");
    let options = MaintenanceBranchOptions::new();
    let dry = DryRun::new(false);
    let branched = client
        .maintenance_branch(&package, &options, &dry)
        .expect("branch the maintained package on the live instance")
        .expect("live branch returns a result");
    let branch_project = branched.target_project;
    let branch_package = branched
        .target_package
        .expect("a single-package maintenance branch names its package");
    assert_eq!(
        redact_live_username(&branch_project),
        redact_live_username(&format!(
            "home:{}:branches:OBS_Maintained:{package}",
            live_username()
        )),
        "the maintenance branch must land in the filer's home branch project"
    );
    // Bump the spec in the branch so the incident carries a change.
    upload_spec_version(client, &branch_project, &branch_package, "2.0");
    let target_project = create_kind_project(client, base, "maintenance");
    set_project_attribute(base, &target_project, "OBS", "MaintenanceProject");
    let release_project = create_kind_project_colon(client, base, "maintenance_release");
    (
        branch_project,
        branch_package,
        target_project,
        release_project,
        package,
    )
}

/// A repository guard: deletes the repo when the test ends — or
/// panics — so a raw creation does not leak onto the instance. It
/// is built before the creation, so a failing create — or an
/// assertion after it — still cleans up.
struct LiveRepo<'a> {
    client: &'a GiteaClient<'a>,
    owner: String,
    repo: String,
    /// Set once the repository is deleted, so the drop cleanup
    /// does not delete it twice.
    deleted: bool,
}

impl<'a> LiveRepo<'a> {
    /// Guard a repository that may not exist yet on the instance.
    fn new(client: &'a GiteaClient<'a>, owner: &str, repo: &str) -> Self {
        Self {
            client,
            owner: owner.to_string(),
            repo: repo.to_string(),
            deleted: false,
        }
    }
}

impl Drop for LiveRepo<'_> {
    fn drop(&mut self) {
        if !self.deleted {
            // Best effort: the test already failed if this runs
            // during unwinding, and a delete failure must not
            // panic out of a destructor.
            let _ = self.client.repo_delete(
                &self.owner,
                &self.repo,
                true,
                geectl::gitea::ShippedHistoryGuardBypass::Enforce,
                &DryRun::new(false),
            );
        }
    }
}

/// Create a repository through the typed operation and return the
/// created repo. A live create always returns `Some`. The default
/// branch is named explicitly: the branch tests commit onto it, so
/// it must be the branch the repo records.
fn create_repo_typed(
    client: &GiteaClient,
    name: &str,
    default_branch: &str,
) -> geectl::gitea::GiteaRepository {
    client
        .repo_create(
            name,
            &RepoCreateOptions {
                private: false,
                description: None,
                default_branch: Some(default_branch.to_string()),
                org: None,
            },
            &DryRun::new(false),
        )
        .expect("typed repo_create creates the repository")
        .expect("a non-dry-run create returns the repo")
}

/// Create the `pool` org on the live Gitea instance when it does
/// not exist yet: the maintenance-branch leg resolves the pool repo
/// for the release, and the org is the pool's home. A re-run
/// without teardown finds the org and leaves it alone. The test
/// user is an admin (provision.sh), so org creation is allowed.
fn ensure_pool_org(http: &UreqClient, base: &str) {
    match http.get(&format!("{base}/api/v1/orgs/pool")) {
        Ok(_) => {}
        Err(err) if err.kind() == ErrorKind::NotFound => {
            // Two tests can race here: both GET a 404, then both
            // POST, and the second POST fails on the UNIQUE
            // constraint because the first already created the
            // org. A failed POST is fine when the org exists
            // afterwards: the other test won the race.
            if let Err(post_err) =
                http.post_json(&format!("{base}/api/v1/orgs"), r#"{"username": "pool"}"#)
            {
                match http.get(&format!("{base}/api/v1/orgs/pool")) {
                    Ok(_) => {}
                    Err(_) => panic!("create the pool org on the Gitea instance: {post_err}"),
                }
            }
        }
        Err(err) => panic!("GET the pool org on the Gitea instance: {err}"),
    }
}

/// The address of a repository on the live instance, for the raw
/// setup helpers — base URL + owner + repo in one value, so the
/// helpers stay under clippy's argument limit.
struct RepoAddr<'a> {
    base: &'a str,
    owner: &'a str,
    repo: &'a str,
}

/// Create a file (and its commit) through the raw contents API
/// and return the commit SHA. `new_branch` creates the branch from
/// `branch` instead of committing onto it — the branch-creation
/// setup the branch tests use, since branch creation itself is a
/// phase-4 operation. Create and update are separate verbs on
/// the contents API: a POST creates and 422s when the file
/// already exists, so the helper PUTs when the GET found the file
/// on the branch. A file onto a new branch still goes through
/// `create_branch_raw` first: the update PUTs onto the branch,
/// never through `new_branch`. Raw setup, like
/// `create_repo_typed`'s typed counterpart: the assertions then
/// go through the typed operations.
fn create_commit_raw(
    http: &UreqClient,
    at: &RepoAddr,
    path: &str,
    content: &str,
    branch: &str,
    new_branch: Option<&str>,
) -> String {
    use base64::Engine as _;
    // The contents API splits create from update: a POST creates
    // and 422s on a path that already exists, even with its blob
    // SHA — the update is a PUT carrying that SHA. Read the blob
    // SHA first: its presence selects the verb below. The
    // maintenance leg bumps the spec 1.0 -> 2.0 on a new branch,
    // which re-posts the same path.
    let existing_sha = match http.get(&format!(
        "{}/api/v1/repos/{}/{}/contents/{path}?ref={branch}",
        at.base, at.owner, at.repo
    )) {
        Ok(body) => {
            let value: serde_json::Value =
                serde_json::from_str(&body).expect("GET the contents API returns valid JSON");
            Some(
                value["sha"]
                    .as_str()
                    .expect("the contents API returns the blob SHA")
                    .to_string(),
            )
        }
        Err(err) if err.kind() == ErrorKind::NotFound => None,
        Err(err) => panic!("GET the contents API on the Gitea instance: {err}"),
    };
    let mut body = serde_json::json!({
        "message": format!("add {path}"),
        "content": base64::engine::general_purpose::STANDARD.encode(content),
        "branch": branch,
    });
    if let Some(sha) = &existing_sha {
        body["sha"] = serde_json::Value::String(sha.clone());
    }
    if existing_sha.is_none()
        && let Some(new_branch) = new_branch
    {
        body["new_branch"] = serde_json::Value::String(new_branch.to_string());
    }
    let url = format!(
        "{}/api/v1/repos/{}/{}/contents/{path}",
        at.base, at.owner, at.repo
    );
    let created = if existing_sha.is_some() {
        let credentials = Credentials::Bearer {
            token: gitea_token().into(),
        };
        http.put_json_with(&url, &body.to_string(), &credentials)
            .expect("PUT the contents API on the Gitea instance")
    } else {
        http.post_json(&url, &body.to_string())
            .expect("POST the contents API on the Gitea instance")
    };
    let created: serde_json::Value =
        serde_json::from_str(&created).expect("POST the contents API returns valid JSON");
    created["commit"]["sha"]
        .as_str()
        .expect("the contents API returns the commit SHA")
        .to_string()
}

/// Create a branch from an existing branch through the raw
/// branches API. Branch creation kept apart from file creation:
/// the contents API's `new_branch` cannot carry a file the base
/// branch already has, so a branch that then takes an updated file
/// is created here and committed onto afterwards.
fn create_branch_raw(http: &UreqClient, at: &RepoAddr, new_branch: &str, old_branch: &str) {
    let created = http
        .post_json(
            &format!("{}/api/v1/repos/{}/{}/branches", at.base, at.owner, at.repo),
            &serde_json::json!({
                "new_branch_name": new_branch,
                "old_branch_name": old_branch,
            })
            .to_string(),
        )
        .expect("POST the branches API on the Gitea instance");
    let created: serde_json::Value =
        serde_json::from_str(&created).expect("POST the branches API returns valid JSON");
    assert_eq!(
        created["name"].as_str(),
        Some(new_branch),
        "the branches API must create the named branch"
    );
}

/// Create a repository with an explicit default branch and a first
/// commit on it. The caller owns the `LiveRepo` guard: the guard
/// must live in the test, not in a helper — a guard built here
/// would drop at the helper's return and delete the repo before
/// the test files against it.
fn gitea_repo_setup(http: &UreqClient, client: &GiteaClient, owner: &str, repo: &str, base: &str) {
    create_repo_typed(client, repo, "main");
    let addr = RepoAddr { base, owner, repo };
    create_commit_raw(http, &addr, "README.md", "e2e-flow test\n", "main", None);
}

/// Flow 1, OBS arm: branch home → devel with the default cleanup,
/// filed through the CLI. After accept the devel package landed and
/// the home branch package *and* project are gone: cleanup deletes
/// the source project with its last package when it is not a
/// top-level `home:<user>` project.
#[test]
fn e2e_flow_home_to_devel_accept_cleans_up_branch() {
    let Some(base) = live_url() else {
        return;
    };
    let client = live_client_authed(&base);
    let setup = setup_flow1(&client);
    let dry = DryRun::new(false);
    // Branch the origin package: the server creates the branch in
    // the filer's branch project `home:<user>:branches:<origin>` —
    // a real home project, so the default cleanup applies to it.
    let branched = client
        .branch_package(
            &setup.origin_project,
            &setup.package,
            &BranchOptions::default(),
            &dry,
            DevelGuardBypass::Enforce,
        )
        .expect("branch the origin package on the live instance")
        .expect("live branching returns a target");
    let branch_project = branched.target_project;
    assert_eq!(
        branched.target_package, setup.package,
        "the branch must keep the package name"
    );
    // Bump the spec in the branch: a submit with no source changes
    // is refused by the server.
    upload_spec_version(&client, &branch_project, &setup.package, "2.0");
    // File through the CLI with the default payload (cleanup): no
    // `--without-cleanup` flag.
    let (description, changes_entry) = flow_description(&setup.package, "2.0");
    // The submission must carry a `.changes` file differing from
    // the target: the branch carries only the bumped spec otherwise.
    upload_changes(&client, &branch_project, &setup.package, &changes_entry);
    let dir = LiveTempDir::new();
    let output = live_geectl_both(&dir, Some(&base), None)
        .args([
            "--live",
            "request",
            "file",
            "--source-project",
            &branch_project,
            "--source-package",
            &setup.package,
            "--target-project",
            &setup.devel_project,
            "--target-package",
            &setup.package,
            "--description",
            &description,
            "--changes-entry",
            &changes_entry,
        ])
        .output()
        .expect("run the geectl binary");
    let value = cli_stdout_json(output, "request file");
    let id = cli_request_id(&value);
    let request = client
        .show_request(&id)
        .expect("read back the filed request");
    assert_eq!(
        request.state.name,
        RequestState::New,
        "filed request {id} must be new"
    );
    let (source, _, target, _, sourceupdate) = submit_action(&request);
    assert_eq!(
        source, branch_project,
        "filed request {id} must come from the home branch project"
    );
    assert_eq!(
        target,
        Some(setup.devel_project.as_str()),
        "filed request {id} must target the devel project"
    );
    assert_eq!(
        sourceupdate,
        Some(SourceUpdate::Cleanup),
        "the filed request {id} must carry cleanup (the default)"
    );
    // Accept with plain `accept_request`, not `pull-request merge`:
    // the merge verb always forwards after accepting, and this devel
    // package has no link parent, so the forward has nothing valid
    // to do.
    client
        .accept_request(&id, "accepted by the geectl e2e-flow test", false, &dry)
        .expect("accept the request on the live instance");
    let accepted = request_xml(&base, &id);
    assert_eq!(
        request_state(&accepted).as_deref(),
        Some("accepted"),
        "request {id} must be accepted; body: {accepted}"
    );
    wait_until_present(&base, &format!("{}/{}", setup.devel_project, setup.package));
    // The devel package pre-existed, so presence alone proves
    // nothing about the new content: read the landed spec back.
    let spec = format!("{}.spec", setup.package);
    assert!(
        file_content(&base, &setup.devel_project, &setup.package, &spec).contains("Version: 2.0"),
        "the devel package must carry the v2 spec after the accept"
    );
    wait_until_gone(&base, &format!("{branch_project}/{}", setup.package));
    wait_until_gone(&base, &branch_project);
}

/// Flow 1, OBS arm: change_devel sets the record, filed through
/// the CLI. After accept the Factory package `_meta` names the
/// devel project and package.
#[test]
fn e2e_flow_change_devel_accept_sets_devel_on_server() {
    let Some(base) = live_url() else {
        return;
    };
    let client = live_client_authed(&base);
    if !ensure_factory_project(&client) {
        return;
    }
    let setup = setup_flow1(&client);
    create_factory_package(&client, &setup.package);
    let dir = LiveTempDir::new();
    let output = live_geectl_both(&dir, Some(&base), None)
        .args([
            "--live",
            "request",
            "file-change-devel",
            "--source-project",
            &setup.devel_project,
            "--source-package",
            &setup.package,
            "--target-project",
            FACTORY_PROJECT,
            "--target-package",
            &setup.package,
            "--description",
            &format!(
                "Change devel of {} to {}: e2e-flow test",
                setup.package, setup.devel_project
            ),
        ])
        .output()
        .expect("run the geectl binary");
    let value = cli_stdout_json(output, "request file-change-devel");
    let id = cli_request_id(&value);
    let body = request_xml(&base, &id);
    assert_eq!(
        request_state(&body).as_deref(),
        Some("new"),
        "filed request {id} must be new; body: {body}"
    );
    assert_eq!(
        xml_attr_after(&body, "<action ", "type").as_deref(),
        Some("change_devel"),
        "filed request {id} must be a change devel; body: {body}"
    );
    assert_eq!(
        xml_attr_after(&body, "<source ", "project").as_deref(),
        Some(setup.devel_project.as_str()),
        "filed request {id} must name the new devel project; body: {body}"
    );
    assert_eq!(
        xml_attr_after(&body, "<target ", "project").as_deref(),
        Some(FACTORY_PROJECT),
        "filed request {id} must target the Factory project; body: {body}"
    );
    let dry = DryRun::new(false);
    client
        .accept_request(&id, "accepted by the geectl e2e-flow test", false, &dry)
        .expect("accept the request on the live instance");
    let accepted = request_xml(&base, &id);
    assert_eq!(
        request_state(&accepted).as_deref(),
        Some("accepted"),
        "request {id} must be accepted; body: {accepted}"
    );
    // The Factory package's _meta now names the devel package.
    let meta = package_meta(&base, FACTORY_PROJECT, &setup.package);
    assert!(
        meta.contains(&format!(
            "<devel project=\"{}\" package=\"{}\"/>",
            setup.devel_project, setup.package
        )),
        "the Factory package {}/{} must name its new devel; meta: {meta}",
        FACTORY_PROJECT,
        setup.package
    );
}

/// Flow 1, OBS arm: devel → Factory. The default-cleanup filing is
/// refused before any POST (the error names the devel source and
/// `--without-cleanup`); the `without_cleanup` filing succeeds,
/// carries no sourceupdate, and after accept the Factory package
/// landed and the devel package still exists — the SR 1401757
/// regression assertion (cleanup must never delete a devel
/// package). This filing also exercises `check_target`'s
/// exact-match rule (the Factory package records devel == source)
/// and `check_new_factory_dependencies` (the minimal v2 spec has no
/// `Requires:`).
#[test]
fn e2e_flow_devel_to_factory_refuses_cleanup_and_keeps_devel() {
    let Some(base) = live_url() else {
        return;
    };
    let client = live_client_authed(&base);
    if !ensure_factory_project(&client) {
        return;
    }
    let setup = setup_flow1(&client);
    create_factory_package(&client, &setup.package);
    let dry = DryRun::new(false);
    // Record the devel first: the Factory filing below only
    // succeeds from the recorded devel.
    file_and_accept_change_devel(
        &client,
        &setup.devel_project,
        &setup.package,
        FACTORY_PROJECT,
    );
    // Bump the devel package so the Factory submission carries a
    // change.
    upload_spec_version(&client, &setup.devel_project, &setup.package, "2.0");
    let (description, changes_entry) = flow_description(&setup.package, "2.0");
    // The submission must carry a `.changes` file differing from
    // the target: the devel package carries only the bumped spec otherwise.
    upload_changes(
        &client,
        &setup.devel_project,
        &setup.package,
        &changes_entry,
    );
    let payload = SrPayload::new(
        &setup.devel_project,
        &setup.package,
        FACTORY_PROJECT,
        &setup.package,
        &description,
        &changes_entry,
        &[],
    )
    .expect("e2e-flow Factory payload");
    let filing = SrFiling::new(&client, &dry, ValidatorRegistry::new());
    let refused = filing
        .file(&payload)
        .expect_err("filing from devel with default cleanup must be refused");
    let message = format!("{refused}");
    assert!(
        message.contains(&setup.devel_project),
        "the refusal must name the devel source {}; message: {message}",
        setup.devel_project
    );
    assert!(
        message.contains("--without-cleanup"),
        "the refusal must name --without-cleanup; message: {message}"
    );
    // The CLI refuses the same way: one assertion that the command
    // exits non-zero with the message.
    let dir = LiveTempDir::new();
    let output = live_geectl_both(&dir, Some(&base), None)
        .args([
            "--live",
            "request",
            "file",
            "--source-project",
            &setup.devel_project,
            "--source-package",
            &setup.package,
            "--target-project",
            FACTORY_PROJECT,
            "--target-package",
            &setup.package,
            "--description",
            &description,
            "--changes-entry",
            &changes_entry,
        ])
        .output()
        .expect("run the geectl binary");
    assert!(
        !output.status.success(),
        "request file with default cleanup must fail; stdout: {}",
        String::from_utf8_lossy(&output.stdout)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("--without-cleanup"),
        "the CLI refusal must name --without-cleanup; stderr: {stderr}"
    );
    assert!(
        stderr.contains(&setup.devel_project),
        "the CLI refusal must name the devel source; stderr: {stderr}"
    );
    // The same payload without cleanup files, carries no
    // sourceupdate (devel is not the filer's branch project, so no
    // `<options>` renders), and accepts with the devel surviving.
    let id = filing
        .file(&payload.without_cleanup())
        .expect("file a submit request without cleanup on the live instance")
        .expect("live filing returns a request id")
        .id;
    let request = client
        .show_request(&id)
        .expect("read back the filed request");
    let (_, _, _, _, sourceupdate) = submit_action(&request);
    assert_eq!(
        sourceupdate, None,
        "a without-cleanup filing from devel must carry no sourceupdate"
    );
    client
        .accept_request(&id, "accepted by the geectl e2e-flow test", false, &dry)
        .expect("accept the request on the live instance");
    let accepted = request_xml(&base, &id);
    assert_eq!(
        request_state(&accepted).as_deref(),
        Some("accepted"),
        "request {id} must be accepted; body: {accepted}"
    );
    wait_until_present(&base, &format!("{FACTORY_PROJECT}/{}", setup.package));
    // The Factory package pre-existed, so presence alone proves
    // nothing about the new content: read the landed spec back.
    let spec = format!("{}.spec", setup.package);
    assert!(
        file_content(&base, FACTORY_PROJECT, &setup.package, &spec).contains("Version: 2.0"),
        "the Factory package must carry the v2 spec after the accept"
    );
    assert!(
        public_path_exists(&base, &format!("{}/{}", setup.devel_project, setup.package)),
        "the devel package must survive the Factory accept (SR 1401757)"
    );
    assert!(
        public_path_exists(&base, &setup.devel_project),
        "the devel project must survive the Factory accept"
    );
}

/// Flow 1, OBS arm, negative companion: with the Factory package's
/// devel set to project D, a Factory filing from a *different*
/// project E is refused, naming the recorded devel D. This is the
/// positive proof that the previous test's filing succeeded from
/// the record, not from a missing check.
#[test]
fn e2e_flow_factory_leg_refuses_a_non_devel_source() {
    let Some(base) = live_url() else {
        return;
    };
    let client = live_client_authed(&base);
    if !ensure_factory_project(&client) {
        return;
    }
    let setup = setup_flow1(&client);
    create_factory_package(&client, &setup.package);
    let dry = DryRun::new(false);
    file_and_accept_change_devel(
        &client,
        &setup.devel_project,
        &setup.package,
        FACTORY_PROJECT,
    );
    let other_project = create_source_branch(&client, &setup.package);
    upload_spec_version(&client, &other_project, &setup.package, "2.0");
    let (description, changes_entry) = flow_description(&setup.package, "2.0");
    let payload = SrPayload::new(
        &other_project,
        &setup.package,
        FACTORY_PROJECT,
        &setup.package,
        &description,
        &changes_entry,
        &[],
    )
    .expect("e2e-flow Factory payload")
    .without_cleanup();
    let refused = SrFiling::new(&client, &dry, ValidatorRegistry::new())
        .file(&payload)
        .expect_err("a Factory filing from a non-devel source must be refused");
    let message = format!("{refused}");
    assert!(
        message.contains(&setup.devel_project),
        "the refusal must name the recorded devel {}; message: {message}",
        setup.devel_project
    );
    assert!(
        message.contains("records devel"),
        "the refusal must name the recorded devel rule; message: {message}"
    );
}

/// Flow 1, OBS arm, chained on one package: home → devel with
/// cleanup, change_devel setting the record, then devel → Factory
/// with `--without-cleanup`. Each leg is already covered on its own
/// package above; the composition is the coverage here — the three
/// legs run in sequence against the same package, so a leg that
/// leaves the wrong server state breaks the next one. All three
/// filings go through the CLI.
#[test]
fn e2e_flow_full_chain_home_devel_factory() {
    let Some(base) = live_url() else {
        return;
    };
    let client = live_client_authed(&base);
    if !ensure_factory_project(&client) {
        return;
    }
    let setup = setup_flow1(&client);
    create_factory_package(&client, &setup.package);
    let dry = DryRun::new(false);
    let dir = LiveTempDir::new();
    // Leg 1: home → devel with the default cleanup.
    let branched = client
        .branch_package(
            &setup.origin_project,
            &setup.package,
            &BranchOptions::default(),
            &dry,
            DevelGuardBypass::Enforce,
        )
        .expect("branch the origin package on the live instance")
        .expect("live branching returns a target");
    let branch_project = branched.target_project;
    upload_spec_version(&client, &branch_project, &setup.package, "2.0");
    let (description, changes_entry) = flow_description(&setup.package, "2.0");
    // The submission must carry a `.changes` file differing from
    // the target: the branch carries only the bumped spec otherwise.
    upload_changes(&client, &branch_project, &setup.package, &changes_entry);
    let output = live_geectl_both(&dir, Some(&base), None)
        .args([
            "--live",
            "request",
            "file",
            "--source-project",
            &branch_project,
            "--source-package",
            &setup.package,
            "--target-project",
            &setup.devel_project,
            "--target-package",
            &setup.package,
            "--description",
            &description,
            "--changes-entry",
            &changes_entry,
        ])
        .output()
        .expect("run the geectl binary");
    let value = cli_stdout_json(output, "request file");
    let id = cli_request_id(&value);
    client
        .accept_request(&id, "accepted by the geectl e2e-flow test", false, &dry)
        .expect("accept the request on the live instance");
    wait_until_present(&base, &format!("{}/{}", setup.devel_project, setup.package));
    // The devel package pre-existed, so presence alone proves
    // nothing about the new content: read the landed spec back.
    let spec = format!("{}.spec", setup.package);
    assert!(
        file_content(&base, &setup.devel_project, &setup.package, &spec).contains("Version: 2.0"),
        "the devel package must carry the v2 spec after the accept"
    );
    wait_until_gone(&base, &format!("{branch_project}/{}", setup.package));
    wait_until_gone(&base, &branch_project);
    // Leg 2: change_devel sets the record.
    let output = live_geectl_both(&dir, Some(&base), None)
        .args([
            "--live",
            "request",
            "file-change-devel",
            "--source-project",
            &setup.devel_project,
            "--source-package",
            &setup.package,
            "--target-project",
            FACTORY_PROJECT,
            "--target-package",
            &setup.package,
            "--description",
            &format!(
                "Change devel of {} to {}: e2e-flow test",
                setup.package, setup.devel_project
            ),
        ])
        .output()
        .expect("run the geectl binary");
    let value = cli_stdout_json(output, "request file-change-devel");
    let id = cli_request_id(&value);
    client
        .accept_request(&id, "accepted by the geectl e2e-flow test", false, &dry)
        .expect("accept the request on the live instance");
    let meta = package_meta(&base, FACTORY_PROJECT, &setup.package);
    assert!(
        meta.contains(&format!(
            "<devel project=\"{}\" package=\"{}\"/>",
            setup.devel_project, setup.package
        )),
        "the Factory package {}/{} must name its new devel; meta: {meta}",
        FACTORY_PROJECT,
        setup.package
    );
    // Leg 3: devel → Factory with `--without-cleanup`. The devel
    // package already carries the v2 spec from leg 1, which is the
    // version this leg files; re-upload it to state the version
    // explicitly. The Factory package pre-exists, so presence alone
    // proves nothing about the new content landing: the accept
    // below reads the landed spec back and asserts Version 2.0.
    // Re-state the `.changes` entry too: the filing must carry a
    // `.changes` file differing from Factory's, which has none.
    upload_spec_version(&client, &setup.devel_project, &setup.package, "2.0");
    upload_changes(
        &client,
        &setup.devel_project,
        &setup.package,
        &changes_entry,
    );
    let output = live_geectl_both(&dir, Some(&base), None)
        .args([
            "--live",
            "request",
            "file",
            "--source-project",
            &setup.devel_project,
            "--source-package",
            &setup.package,
            "--target-project",
            FACTORY_PROJECT,
            "--target-package",
            &setup.package,
            "--description",
            &description,
            "--changes-entry",
            &changes_entry,
            "--without-cleanup",
        ])
        .output()
        .expect("run the geectl binary");
    let value = cli_stdout_json(output, "request file");
    let id = cli_request_id(&value);
    let request = client
        .show_request(&id)
        .expect("read back the filed request");
    assert_eq!(
        request.state.name,
        RequestState::New,
        "filed request {id} must be new"
    );
    let (source, _, target, _, sourceupdate) = submit_action(&request);
    assert_eq!(
        source, setup.devel_project,
        "filed request {id} must come from the devel project"
    );
    assert_eq!(
        target,
        Some(FACTORY_PROJECT),
        "filed request {id} must target the Factory project"
    );
    assert_eq!(
        sourceupdate, None,
        "a without-cleanup filing from devel must carry no sourceupdate"
    );
    client
        .accept_request(&id, "accepted by the geectl e2e-flow test", false, &dry)
        .expect("accept the request on the live instance");
    let accepted = request_xml(&base, &id);
    assert_eq!(
        request_state(&accepted).as_deref(),
        Some("accepted"),
        "request {id} must be accepted; body: {accepted}"
    );
    wait_until_present(&base, &format!("{FACTORY_PROJECT}/{}", setup.package));
    // The Factory package pre-existed, so presence alone proves
    // nothing about the new content: read the landed spec back.
    let spec = format!("{}.spec", setup.package);
    assert!(
        file_content(&base, FACTORY_PROJECT, &setup.package, &spec).contains("Version: 2.0"),
        "the Factory package must carry the v2 spec after the accept"
    );
    assert!(
        public_path_exists(&base, &format!("{}/{}", setup.devel_project, setup.package)),
        "the devel package must survive the Factory accept (SR 1401757)"
    );
    assert!(
        public_path_exists(&base, &setup.devel_project),
        "the devel project must survive the Factory accept"
    );
}

/// Flow 1, OBS arm, the git flow: a git working copy checked out
/// from the devel package, edited and committed through the
/// library, then `pull-request submit` from the checkout dir files
/// the Factory leg. The source is the devel project, not home, so
/// cleanup would be refused — that is why `--without-cleanup` is
/// required. After accept the Factory package landed and the devel
/// package still exists (SR 1401757). The mechanics copy the live
/// precedent `live_pull_request_submit_cli_files_a_request`
/// (`tests/live_obs.rs`).
#[test]
fn e2e_flow_git_checkout_submit_to_factory() {
    let Some(base) = live_url() else {
        return;
    };
    let client = live_client_authed(&base);
    if !ensure_factory_project(&client) {
        return;
    }
    let setup = setup_flow1(&client);
    create_factory_package(&client, &setup.package);
    let dry = DryRun::new(false);
    file_and_accept_change_devel(
        &client,
        &setup.devel_project,
        &setup.package,
        FACTORY_PROJECT,
    );
    let dir = LiveTempDir::new();
    let spec = format!("{}.spec", setup.package);
    let mut wc = working_copy::checkout(
        &client,
        &setup.devel_project,
        &setup.package,
        None,
        dir.path(),
        None,
        &DryRun::new(false),
    )
    .expect("checkout the devel package")
    .expect("checkout is live, not a dry run");
    let (description, changes_entry) = flow_description(&setup.package, "2.0");
    std::fs::write(
        wc.root.join(&spec),
        format!("Name: {}\nVersion: 2.0\n\n%changelog\n", setup.package),
    )
    .expect("edit the spec");
    // The submission must carry a `.changes` file differing from
    // the target: the checkout carries only the bumped spec otherwise.
    let changes = format!("{}.changes", setup.package);
    std::fs::write(wc.root.join(&changes), &changes_entry).expect("write the changes file");
    working_copy::add(&wc, std::slice::from_ref(&spec), &DryRun::new(false))
        .expect("stage the edit");
    working_copy::add(&wc, std::slice::from_ref(&changes), &DryRun::new(false))
        .expect("stage the changes file");
    working_copy::commit(
        &mut wc,
        Some(&client),
        &base,
        &Config::default(),
        "Update to version 2",
        ServiceSkips::none(),
        true,
        false,
        None,
        &DryRun::new(false),
        DevelGuardBypass::Enforce,
    )
    .expect("commit the edit")
    .expect("commit is live, not a dry run");
    let output = live_geectl_both(&dir, Some(&base), None)
        .current_dir(&wc.root)
        .args([
            "--live",
            "pull-request",
            "submit",
            "--target-project",
            FACTORY_PROJECT,
            "--description",
            &description,
            "--changes-entry",
            &changes_entry,
            "--without-cleanup",
        ])
        .output()
        .expect("run the geectl binary");
    let value = cli_stdout_json(output, "pull-request submit");
    let reference = value["reference"]
        .as_str()
        .expect("a filed handle carries a reference");
    let id = reference
        .strip_prefix("obs:")
        .expect("a pull-request submit to Factory must return an obs: handle");
    let request = client
        .show_request(id)
        .expect("read back the filed request");
    assert_eq!(
        request.state.name,
        RequestState::New,
        "filed request {id} must be new"
    );
    let (source, _, target, _, sourceupdate) = submit_action(&request);
    assert_eq!(
        source, setup.devel_project,
        "filed request {id} must come from the devel project"
    );
    assert_eq!(
        target,
        Some(FACTORY_PROJECT),
        "filed request {id} must target the Factory project"
    );
    assert_eq!(
        sourceupdate, None,
        "a without-cleanup filing from devel must carry no sourceupdate"
    );
    client
        .accept_request(id, "accepted by the geectl e2e-flow test", false, &dry)
        .expect("accept the request on the live instance");
    let accepted = request_xml(&base, id);
    assert_eq!(
        request_state(&accepted).as_deref(),
        Some("accepted"),
        "request {id} must be accepted; body: {accepted}"
    );
    wait_until_present(&base, &format!("{FACTORY_PROJECT}/{}", setup.package));
    // The Factory package pre-existed, so presence alone proves
    // nothing about the new content: read the landed spec back.
    assert!(
        file_content(&base, FACTORY_PROJECT, &setup.package, &spec).contains("Version: 2.0"),
        "the Factory package must carry the v2 spec after the accept"
    );
    assert!(
        public_path_exists(&base, &format!("{}/{}", setup.devel_project, setup.package)),
        "the devel package must survive the Factory accept (SR 1401757)"
    );
}

/// Flow 1, OBS arm: home → devel filing a package that is new to
/// the devel project. The package exists only in the origin project
/// (asserted absent from devel first — that absence is what
/// distinguishes this leg from the update leg); after accept it
/// lands in devel and the home branch package *and* project are
/// gone (cleanup). The new-package counterpart of the existing
/// home → devel leg.
#[test]
fn e2e_flow_home_to_devel_accept_creates_new_package() {
    let Some(base) = live_url() else {
        return;
    };
    let client = live_client_authed(&base);
    let package = live_package();
    let origin_project = create_source_branch(&client, &package);
    upload_spec_version(&client, &origin_project, &package, "1.0");
    let devel_project = format!("geectl-tmp-devel-{}", unique_suffix());
    client
        .create_project(
            &devel_project,
            "geectl e2e-flow test devel project",
            "Created by the geectl e2e-flow test; the instance is destroyed after the run.",
            &DryRun::new(false),
        )
        .expect("create devel project on the live instance");
    assert!(
        !public_path_exists(&base, &format!("{devel_project}/{package}")),
        "the package must be absent from the devel project before filing"
    );
    let dry = DryRun::new(false);
    let branched = client
        .branch_package(
            &origin_project,
            &package,
            &BranchOptions::default(),
            &dry,
            DevelGuardBypass::Enforce,
        )
        .expect("branch the origin package on the live instance")
        .expect("live branching returns a target");
    let branch_project = branched.target_project;
    upload_spec_version(&client, &branch_project, &package, "2.0");
    let (description, changes_entry) = flow_description(&package, "2.0");
    // First submission into devel: the whole package is the
    // submission, so the spec needs its matching changes file.
    upload_changes(&client, &branch_project, &package, &changes_entry);
    let dir = LiveTempDir::new();
    let output = live_geectl_both(&dir, Some(&base), None)
        .args([
            "--live",
            "request",
            "file",
            "--source-project",
            &branch_project,
            "--source-package",
            &package,
            "--target-project",
            &devel_project,
            "--target-package",
            &package,
            "--description",
            &description,
            "--changes-entry",
            &changes_entry,
        ])
        .output()
        .expect("run the geectl binary");
    let value = cli_stdout_json(output, "request file");
    let id = cli_request_id(&value);
    let request = client
        .show_request(&id)
        .expect("read back the filed request");
    assert_eq!(
        request.state.name,
        RequestState::New,
        "filed request {id} must be new"
    );
    let (source, _, target, _, sourceupdate) = submit_action(&request);
    assert_eq!(
        source, branch_project,
        "filed request {id} must come from the home branch project"
    );
    assert_eq!(
        target,
        Some(devel_project.as_str()),
        "filed request {id} must target the devel project"
    );
    assert_eq!(
        sourceupdate,
        Some(SourceUpdate::Cleanup),
        "the filed request {id} must carry cleanup (the default)"
    );
    client
        .accept_request(&id, "accepted by the geectl e2e-flow test", false, &dry)
        .expect("accept the request on the live instance");
    let accepted = request_xml(&base, &id);
    assert_eq!(
        request_state(&accepted).as_deref(),
        Some("accepted"),
        "request {id} must be accepted; body: {accepted}"
    );
    wait_until_present(&base, &format!("{devel_project}/{package}"));
    wait_until_gone(&base, &format!("{branch_project}/{package}"));
    wait_until_gone(&base, &branch_project);
}

/// Flow 1, Gitea arm: a pull request against the devel branch,
/// merged. The assertion is targeting only — the created PR's base
/// branch is the devel branch, and after merge it reads back
/// closed and merged. There is no Gitea-side devel record: Gitea
/// has no devel concept, so no persistent record exists to assert.
/// The durable record is asserted on the OBS arm instead (the
/// change_devel test above).
#[test]
fn e2e_flow_gitea_pr_targets_devel_branch_and_merges() {
    let Some(base) = gitea_url() else {
        return;
    };
    let http = gitea_client();
    let client = typed_client(&http, &base);
    let owner = gitea_user();
    let repo = unique_repo_name();
    let _guard = LiveRepo::new(&client, &owner, &repo);
    gitea_repo_setup(&http, &client, &owner, &repo, &base);
    let addr = RepoAddr {
        base: &base,
        owner: &owner,
        repo: &repo,
    };
    create_commit_raw(
        &http,
        &addr,
        "devel.txt",
        "devel branch\n",
        "main",
        Some("devel"),
    );
    create_commit_raw(
        &http,
        &addr,
        "feature.txt",
        "feature change\n",
        "devel",
        Some("feature"),
    );
    let pr_client = PullRequestClient::new(None, Some(&client));
    let dry = DryRun::new(false);
    let (submitted, _, _) = pr_client
        .submit(
            &SubmitTarget::Gitea {
                owner: owner.clone(),
                repo: repo.clone(),
                options: PrCreateOptions::new(
                    "feature",
                    "devel",
                    "Target the devel branch: e2e-flow test",
                )
                .expect("e2e-flow PR options"),
            },
            &[],
            &dry,
        )
        .expect("open the pull request on the Gitea instance");
    let submitted = submitted.expect("live submit returns a handle");
    let PullRequestRef::Gitea { number, .. } = submitted.reference else {
        panic!("a Gitea submit must return a gitea: handle");
    };
    let created = client
        .pr_get(&owner, &repo, number)
        .expect("read the created pull request back");
    assert_eq!(
        created.base.branch, "devel",
        "the pull request must target the devel branch"
    );
    assert_eq!(
        created.head.branch, "feature",
        "the pull request must come from the feature branch"
    );
    assert_eq!(created.state, "open", "the pull request must be open");
    pr_client
        .merge(
            &PullRequestRef::Gitea {
                owner: owner.clone(),
                repo: repo.clone(),
                number,
            },
            None,
            None,
            false,
            &dry,
        )
        .expect("merge the pull request on the Gitea instance");
    let merged = client
        .pr_get(&owner, &repo, number)
        .expect("read the merged pull request back");
    assert_eq!(merged.state, "closed", "the pull request must be closed");
    assert!(merged.merged, "the pull request must read back merged");
}

/// Flow 6 (new package from the pool template): `gitea
/// pool-create` generates the pool repo from the template and
/// creates the OBS package tracking it. The template fixture is a
/// template repo in a uniquely-named org (the test Gitea has no
/// pool org), and the OBS package lands in a scratch project. The
/// assertions are the generated repo carrying the template's Git
/// Content files and the OBS package's meta carrying the scmsync
/// URL the leaf reported. The OBS sync is asynchronous and is not
/// waited for. Skips when either live instance is missing.
#[test]
fn e2e_flow_pool_create_from_template() {
    let Some(base) = live_url() else {
        return;
    };
    let Some(gbase) = gitea_url() else {
        return;
    };
    let http = gitea_client();
    let client = typed_client(&http, &gbase);
    let obs = live_client_authed(&base);
    // The template fixture: a template repo in a uniquely-named
    // org, carrying the pool template's Git Content files on its
    // default branch.
    let org = create_org_raw(&http, &gbase);
    create_template_repo_raw(&http, &gbase, &org, "new_package");
    let template_branch = client
        .repo_get(&org, "new_package")
        .expect("typed repo_get reads the template repository")
        .default_branch;
    let addr = RepoAddr {
        base: &gbase,
        owner: &org,
        repo: "new_package",
    };
    create_commit_raw(
        &http,
        &addr,
        ".gitattributes",
        "*.tar filter=lfs diff=lfs merge=lfs -text\n",
        &template_branch,
        None,
    );
    create_commit_raw(
        &http,
        &addr,
        ".gitignore",
        "*.obscpio\n",
        &template_branch,
        None,
    );
    // The OBS scratch project the package lands in.
    let project = format!("geectl-tmp-pool-create-{}", unique_suffix());
    obs.create_project(
        &project,
        "geectl e2e-flow test",
        "Created by the geectl e2e-flow test; the instance is destroyed after the run.",
        &DryRun::new(false),
    )
    .expect("create project on the live instance");
    let package = live_package();
    let _repo_guard = LiveRepo::new(&client, &org, &package);
    let dir = LiveTempDir::new();
    let output = live_geectl_both(&dir, Some(&base), Some(&gbase))
        .args([
            "--live",
            "gitea",
            "pool-create",
            &package,
            "--project",
            &project,
            "--title",
            "geectl e2e-flow test",
            "--description",
            "Created by the geectl e2e-flow test; the instance is destroyed after the run.",
            "--org",
            &org,
            "--template",
            &format!("{org}/new_package"),
        ])
        .output()
        .expect("run the geectl binary");
    let value = cli_stdout_json(output, "gitea pool-create");
    assert_eq!(value["package"], package);
    assert_eq!(value["project"], project);
    assert_eq!(value["git_backed"], true);
    assert_eq!(value["branch"], template_branch);
    assert_eq!(value["repository"]["full_name"], format!("{org}/{package}"));
    let scmsync_url = value["scmsync_url"]
        .as_str()
        .expect("the pool-create output carries a scmsync URL");
    // The generated repo carries the template's Git Content
    // files on the branch the leaf reported.
    let attributes = client
        .raw_file(&org, &package, ".gitattributes", None)
        .expect("the generated repo carries the template .gitattributes");
    assert!(
        attributes.contains("filter=lfs"),
        "the generated .gitattributes must carry the template's LFS lines; got {attributes:?}"
    );
    let ignore = client
        .raw_file(&org, &package, ".gitignore", None)
        .expect("the generated repo carries the template .gitignore");
    assert!(
        ignore.contains("*.obscpio"),
        "the generated .gitignore must carry the template's lines; got {ignore:?}"
    );
    // And the OBS package's meta carries the scmsync URL the leaf
    // reported — the package is git-backed from creation.
    let meta = obs
        .package_meta(&project, &package)
        .expect("read the created package meta");
    assert_eq!(
        meta.scmsync.as_deref(),
        Some(scmsync_url),
        "the OBS package must track the generated repository"
    );
}

/// Flow 6 (new package from the pool template), bridge:
/// `gitea pool-create` with `--scmsync-base` wires the
/// backend-fetchable base and the OBS sync lands. The leaf
/// builds the scmsync URL from the base, not the clone URL:
/// on a test instance the clone URL names loopback, which
/// the OBS backend inside its container cannot fetch, so the
/// sync never lands while the leaf still reports git_backed.
/// With the base the package's `_scmsync.obsinfo`
/// must show the created head. Skips when the bridge is not
/// provisioned (`SCMSYNC_GITEA_URL` unset).
#[test]
fn e2e_flow_pool_create_wires_backend_fetchable_scmsync_and_syncs() {
    let Some(base) = live_url() else {
        return;
    };
    let Some(gbase) = gitea_url() else {
        return;
    };
    let Some(scmsync_base) = scmsync_gitea_url() else {
        return;
    };
    let http = gitea_client();
    let client = typed_client(&http, &gbase);
    let obs = live_client_authed(&base);
    // The template fixture: a template repo in a uniquely-named
    // org, carrying the pool template's Git Content files on its
    // default branch.
    let org = create_org_raw(&http, &gbase);
    create_template_repo_raw(&http, &gbase, &org, "new_package");
    let template_branch = client
        .repo_get(&org, "new_package")
        .expect("typed repo_get reads the template repository")
        .default_branch;
    let addr = RepoAddr {
        base: &gbase,
        owner: &org,
        repo: "new_package",
    };
    create_commit_raw(
        &http,
        &addr,
        ".gitattributes",
        "*.tar filter=lfs diff=lfs merge=lfs -text\n",
        &template_branch,
        None,
    );
    create_commit_raw(
        &http,
        &addr,
        ".gitignore",
        "*.obscpio\n",
        &template_branch,
        None,
    );
    // The OBS scratch project the package lands in.
    let project = format!("geectl-tmp-pool-sync-{}", unique_suffix());
    obs.create_project(
        &project,
        "geectl e2e-flow test",
        "Created by the geectl e2e-flow test; the instance is destroyed after the run.",
        &DryRun::new(false),
    )
    .expect("create project on the live instance");
    let package = live_package();
    let _repo_guard = LiveRepo::new(&client, &org, &package);
    let dir = LiveTempDir::new();
    let output = live_geectl_both(&dir, Some(&base), Some(&gbase))
        .args([
            "--live",
            "gitea",
            "pool-create",
            &package,
            "--project",
            &project,
            "--title",
            "geectl e2e-flow test",
            "--description",
            "Created by the geectl e2e-flow test; the instance is destroyed after the run.",
            "--org",
            &org,
            "--template",
            &format!("{org}/new_package"),
            "--scmsync-base",
            &scmsync_base,
        ])
        .output()
        .expect("run the geectl binary");
    let value = cli_stdout_json(output, "gitea pool-create");
    assert_eq!(value["package"], package);
    assert_eq!(value["project"], project);
    assert_eq!(value["git_backed"], true);
    assert_eq!(value["branch"], template_branch);
    assert_eq!(value["repository"]["full_name"], format!("{org}/{package}"));
    let scmsync_url = value["scmsync_url"]
        .as_str()
        .expect("the pool-create output carries a scmsync URL");
    assert!(
        scmsync_url.starts_with(&scmsync_base),
        "the scmsync URL must use the backend-fetchable base, not the loopback clone URL; got {scmsync_url}"
    );
    let head = value["head"]
        .as_str()
        .expect("the pool-create output carries the created head");
    // The OBS package's meta carries the scmsync URL the leaf
    // reported — the package is git-backed from creation.
    let meta = obs
        .package_meta(&project, &package)
        .expect("read the created package meta");
    assert_eq!(
        meta.scmsync.as_deref(),
        Some(scmsync_url),
        "the OBS package must track the generated repository"
    );
    // And the sync must land: the backend fetches the repo from
    // the base and the obsinfo commit is the created head. With
    // the loopback URL wired instead, this wait times out after
    // 300s with no synced commit — the failure the sweep hit.
    wait_for_scmsync_commit(&base, &project, &package, head);
}

/// `gitea branch-create` cuts a release branch on a pool repo:
/// dry-run first (branch absent), live cut from the default
/// branch, live cut of a second branch from the first. The repo
/// is a template repo in a uniquely-named org (the test Gitea has
/// no pool org) with a commit on its default branch, so the cut
/// has a source to name; the template flag is incidental, the
/// helper is the org-repo creator. Skips when the live Gitea
/// instance is missing.
#[test]
fn e2e_flow_gitea_branch_create() {
    let Some(gbase) = gitea_url() else {
        return;
    };
    let http = gitea_client();
    let client = typed_client(&http, &gbase);
    let org = create_org_raw(&http, &gbase);
    create_template_repo_raw(&http, &gbase, &org, "branch-src");
    let _repo_guard = LiveRepo::new(&client, &org, "branch-src");
    let default_branch = client
        .repo_get(&org, "branch-src")
        .expect("typed repo_get reads the fixture repository")
        .default_branch;
    let addr = RepoAddr {
        base: &gbase,
        owner: &org,
        repo: "branch-src",
    };
    create_commit_raw(
        &http,
        &addr,
        "README.md",
        "branch-create fixture\n",
        &default_branch,
        None,
    );
    let dir = LiveTempDir::new();
    // Dry-run: plans, branch absent.
    let output = live_geectl_both(&dir, None, Some(&gbase))
        .args([
            "gitea",
            "branch-create",
            &org,
            "branch-src",
            "slfo-1.2",
            "--from",
            &default_branch,
        ])
        .output()
        .expect("run the geectl binary");
    let value = cli_stdout_json(output, "gitea branch-create dry-run");
    assert_eq!(value["dry_run"], true);
    assert_eq!(value["branch"], "slfo-1.2");
    assert!(value["created"].is_null());
    assert_eq!(
        client
            .branch_get(&org, "branch-src", "slfo-1.2")
            .unwrap_err()
            .kind(),
        ErrorKind::NotFound,
        "the dry-run must not create the branch"
    );
    // Live cut from the default branch.
    let output = live_geectl_both(&dir, None, Some(&gbase))
        .args([
            "--live",
            "gitea",
            "branch-create",
            &org,
            "branch-src",
            "slfo-1.2",
        ])
        .output()
        .expect("run the geectl binary");
    let value = cli_stdout_json(output, "gitea branch-create");
    assert_eq!(value["branch"], "slfo-1.2");
    assert_eq!(value["created"]["name"], "slfo-1.2");
    let head = client
        .branch_head(&org, "branch-src", "slfo-1.2")
        .expect("typed branch_head reads the cut branch");
    assert_eq!(value["created"]["commit"]["id"], head);
    // Live cut of a second branch from the first: same head.
    let output = live_geectl_both(&dir, None, Some(&gbase))
        .args([
            "--live",
            "gitea",
            "branch-create",
            &org,
            "branch-src",
            "factory",
            "--from",
            "slfo-1.2",
        ])
        .output()
        .expect("run the geectl binary");
    let value = cli_stdout_json(output, "gitea branch-create --from");
    assert_eq!(value["branch"], "factory");
    assert_eq!(
        client
            .branch_head(&org, "branch-src", "factory")
            .expect("typed branch_head reads the second cut branch"),
        head,
        "the --from cut must start at the source branch head"
    );
}

/// `gitea branch-create` as a regular user with no pool
/// permission fails closed with the creation ask: exit 4, code
/// `auth_failed`, the context carrying the branch facts and the
/// remediation carrying the request venue. The user is created
/// through the admin API with no org membership and no team
/// grant; its token is minted as the user. Skips when the live
/// Gitea instance is missing.
#[test]
fn e2e_flow_gitea_branch_create_permission_denied() {
    let Some(gbase) = gitea_url() else {
        return;
    };
    let http = gitea_client();
    let client = typed_client(&http, &gbase);
    let (username, password) = create_lowperm_user_raw(&http, &gbase);
    let _user_guard = LiveUser::new(&http, &gbase, &username, &gitea_token());
    let token = create_user_token_raw(&http, &gbase, &username, &password);
    // The pool org, so the remediation is the pool request venue,
    // not the generic owner guidance: the fixture repo is unique
    // per run, so parallel runs never collide on it.
    ensure_pool_org(&http, &gbase);
    let repo = format!("branch-src-{}", unique_suffix());
    create_template_repo_raw(&http, &gbase, "pool", &repo);
    let _repo_guard = LiveRepo::new(&client, "pool", &repo);
    let default_branch = client
        .repo_get("pool", &repo)
        .expect("typed repo_get reads the fixture repository")
        .default_branch;
    let addr = RepoAddr {
        base: &gbase,
        owner: "pool",
        repo: &repo,
    };
    create_commit_raw(
        &http,
        &addr,
        "README.md",
        "denied fixture\n",
        &default_branch,
        None,
    );
    let dir = LiveTempDir::new();
    let output = live_geectl_both(&dir, None, Some(&gbase))
        .env("GEECTL_GITEA_TOKEN", &token)
        .args([
            "--live",
            "gitea",
            "branch-create",
            "pool",
            &repo,
            "slfo-1.2",
        ])
        .output()
        .expect("run the geectl binary");
    let denied = cli_stderr_json_denied(output, "gitea branch-create as a low-permission user");
    let context = denied["error"]["context"].as_str().unwrap_or_default();
    assert!(context.contains("slfo-1.2"), "got {context}");
    assert!(context.contains(&repo), "got {context}");
    assert!(context.contains("lacks permission"), "got {context}");
    assert!(
        client
            .branch_get("pool", &repo, "slfo-1.2")
            .unwrap_err()
            .kind()
            == ErrorKind::NotFound,
        "the refused create must not leave the branch behind"
    );
}

/// `gitea pool-create` as a regular user with no pool permission
/// fails closed with the creation ask: exit 4, code
/// `auth_failed`, the context carrying the package and template
/// facts and the remediation carrying the request venue. The
/// template fixture is the same as the pool-create leg; the
/// generate refuses before any OBS write, so the OBS project is
/// never touched. Skips when either live instance is missing.
#[test]
fn e2e_flow_gitea_pool_create_permission_denied() {
    let Some(base) = live_url() else {
        return;
    };
    let Some(gbase) = gitea_url() else {
        return;
    };
    let http = gitea_client();
    let client = typed_client(&http, &gbase);
    let (username, password) = create_lowperm_user_raw(&http, &gbase);
    let _user_guard = LiveUser::new(&http, &gbase, &username, &gitea_token());
    let token = create_user_token_raw(&http, &gbase, &username, &password);
    // The pool org, so the remediation is the pool request venue:
    // the template persists across runs, so it is created only
    // when missing.
    ensure_pool_org(&http, &gbase);
    ensure_template_repo_raw(&http, &gbase, "pool", "new_package");
    let org = "pool";
    let package = live_package();
    let _repo_guard = LiveRepo::new(&client, org, &package);
    let project = format!("geectl-tmp-pool-denied-{}", unique_suffix());
    let dir = LiveTempDir::new();
    let output = live_geectl_both(&dir, Some(&base), Some(&gbase))
        .env("GEECTL_GITEA_TOKEN", &token)
        .args([
            "--live",
            "gitea",
            "pool-create",
            &package,
            "--project",
            &project,
            "--title",
            "geectl e2e-flow test",
            "--description",
            "Created by the geectl e2e-flow test; the instance is destroyed after the run.",
            "--org",
            org,
            "--template",
            &format!("{org}/new_package"),
        ])
        .output()
        .expect("run the geectl binary");
    let denied = cli_stderr_json_denied(output, "gitea pool-create as a low-permission user");
    let context = denied["error"]["context"].as_str().unwrap_or_default();
    assert!(context.contains(&package), "got {context}");
    assert!(
        context.contains(&format!("{org}/new_package")),
        "got {context}"
    );
    assert!(context.contains("lacks permission"), "got {context}");
    assert_eq!(
        client.repo_get(org, &package).unwrap_err().kind(),
        ErrorKind::NotFound,
        "the refused generate must not leave the repository behind"
    );
}

/// Flow 1, Gitea→OBS bridge: a merge on Gitea lands on the OBS
/// side. The repo is the scmsync source of an OBS package tracking
/// the `devel` branch: after the feature PR merges into `devel`,
/// the package's `_scmsync.obsinfo` must show the merged HEAD.
/// Skips when the bridge is not provisioned (`SCMSYNC_GITEA_URL`
/// unset): the OBS backend fetches the repo over the shared compose
/// network, so the bridge needs the Gitea container on that network.
#[test]
fn e2e_flow_gitea_pr_merge_syncs_to_obs() {
    let Some(obs_base) = live_url() else {
        return;
    };
    let Some(gitea_base) = gitea_url() else {
        return;
    };
    let Some(scmsync_base) = scmsync_gitea_url() else {
        return;
    };
    let obs_client = live_client_authed(&obs_base);
    let http = gitea_client();
    let client = typed_client(&http, &gitea_base);
    let owner = gitea_user();
    let repo = unique_repo_name();
    let _guard = LiveRepo::new(&client, &owner, &repo);
    gitea_repo_setup(&http, &client, &owner, &repo, &gitea_base);
    let addr = RepoAddr {
        base: &gitea_base,
        owner: &owner,
        repo: &repo,
    };
    create_commit_raw(
        &http,
        &addr,
        "devel.txt",
        "devel branch\n",
        "main",
        Some("devel"),
    );
    let devel_head = client
        .branch_head(&owner, &repo, "devel")
        .expect("read the devel branch head");
    let (project, package) =
        create_scmsync_package(&obs_client, &scmsync_base, &owner, &repo, "devel");
    wait_for_scmsync_commit(&obs_base, &project, &package, &devel_head);
    create_commit_raw(
        &http,
        &addr,
        "feature.txt",
        "feature change\n",
        "devel",
        Some("feature"),
    );
    let pr_client = PullRequestClient::new(None, Some(&client));
    let dry = DryRun::new(false);
    let (submitted, _, _) = pr_client
        .submit(
            &SubmitTarget::Gitea {
                owner: owner.clone(),
                repo: repo.clone(),
                options: PrCreateOptions::new(
                    "feature",
                    "devel",
                    "Target the devel branch: e2e-flow test",
                )
                .expect("e2e-flow PR options"),
            },
            &[],
            &dry,
        )
        .expect("open the pull request on the Gitea instance");
    let submitted = submitted.expect("live submit returns a handle");
    let PullRequestRef::Gitea { number, .. } = submitted.reference else {
        panic!("a Gitea submit must return a gitea: handle");
    };
    let created = client
        .pr_get(&owner, &repo, number)
        .expect("read the created pull request back");
    assert_eq!(
        created.base.branch, "devel",
        "the pull request must target the devel branch"
    );
    assert_eq!(
        created.head.branch, "feature",
        "the pull request must come from the feature branch"
    );
    assert_eq!(created.state, "open", "the pull request must be open");
    pr_client
        .merge(
            &PullRequestRef::Gitea {
                owner: owner.clone(),
                repo: repo.clone(),
                number,
            },
            None,
            None,
            false,
            &dry,
        )
        .expect("merge the pull request on the Gitea instance");
    let merged = client
        .pr_get(&owner, &repo, number)
        .expect("read the merged pull request back");
    assert_eq!(merged.state, "closed", "the pull request must be closed");
    assert!(merged.merged, "the pull request must read back merged");
    let merged_head = client
        .branch_head(&owner, &repo, "devel")
        .expect("read the merged devel head");
    assert_ne!(
        merged_head, devel_head,
        "the merge must advance the devel branch"
    );
    trigger_scmsync_sync(&obs_base, &project, &package);
    wait_for_scmsync_commit(&obs_base, &project, &package, &merged_head);
}

/// Flow 1, Gitea arm, negative companion: `--base factory` on a
/// `pool` repo is refused. The
/// refusal names the devel branch and the OBS submit route. The
/// flags name the whole target, so the flags-only path is
/// exercised: the head must be qualified (`owner:branch`), because
/// the flags path has no checkout to qualify a bare head with — a
/// bare head is refused before the factory rule is reached. The
/// test drives the CLI from a git clone stamped as a geectl git
/// checkout, but the stamped record is setup only: with all three
/// flags given, `pull-request submit` never opens the working
/// copy. The refusal under test comes from the submit path itself,
/// before anything files.
#[test]
fn e2e_flow_gitea_pool_factory_base_is_refused() {
    let Some(base) = gitea_url() else {
        return;
    };
    let http = gitea_client();
    let client = typed_client(&http, &base);
    let owner = gitea_user();
    let repo = unique_repo_name();
    let _guard = LiveRepo::new(&client, &owner, &repo);
    gitea_repo_setup(&http, &client, &owner, &repo, &base);
    let addr = RepoAddr {
        base: &base,
        owner: &owner,
        repo: &repo,
    };
    create_commit_raw(
        &http,
        &addr,
        "devel.txt",
        "devel branch\n",
        "main",
        Some("devel"),
    );
    create_commit_raw(
        &http,
        &addr,
        "feature.txt",
        "feature change\n",
        "devel",
        Some("feature"),
    );
    let dir = LiveTempDir::new();
    let clone_dir = dir.path().join("checkout");
    let cloned = Command::new("git")
        .args([
            "clone",
            &format!("{base}/{owner}/{repo}.git"),
            clone_dir.to_str().expect("temp dir is UTF-8"),
        ])
        // A proxy would send the loopback clone off-host: scrub the
        // proxy variables, mirroring live_geectl_both.
        .env_remove("ALL_PROXY")
        .env_remove("all_proxy")
        .env_remove("HTTP_PROXY")
        .env_remove("http_proxy")
        .env_remove("HTTPS_PROXY")
        .env_remove("https_proxy")
        .output()
        .expect("run git clone");
    assert!(
        cloned.status.success(),
        "git clone failed; stderr: {}",
        String::from_utf8_lossy(&cloned.stderr)
    );
    let head = git_output(&clone_dir, &["rev-parse", "HEAD"]);
    for (key, value) in [
        ("apiurl", base.as_str()),
        ("project", owner.as_str()),
        ("package", repo.as_str()),
        ("backend", "git"),
        ("base-rev", head.as_str()),
        ("base-srcmd5", ""),
    ] {
        let stamped = Command::new("git")
            .current_dir(&clone_dir)
            .args(["config", "--local", &format!("geectl.{key}"), value])
            .output()
            .expect("run git config");
        assert!(
            stamped.status.success(),
            "git config geectl.{key} failed; stderr: {}",
            String::from_utf8_lossy(&stamped.stderr)
        );
    }
    let output = live_geectl_both(&dir, None, Some(&base))
        .current_dir(&clone_dir)
        .args([
            "--live",
            "pull-request",
            "submit",
            "--repo",
            &format!("pool/{repo}"),
            "--head",
            &format!("{owner}:feature"),
            "--base",
            "factory",
            "--title",
            "Target the factory branch: e2e-flow test",
        ])
        .output()
        .expect("run the geectl binary");
    assert!(
        !output.status.success(),
        "a pull request onto a pool factory branch must be refused; stdout: {}",
        String::from_utf8_lossy(&output.stdout)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("the factory branch does not take pull requests"),
        "the refusal must name the factory rule; stderr: {stderr}"
    );
    assert!(
        stderr.contains("target the devel branch"),
        "the refusal must name the devel branch; stderr: {stderr}"
    );
    assert!(
        stderr.contains("OBS submit request"),
        "the refusal must name the OBS submit route; stderr: {stderr}"
    );
}

/// Flow 1, Gitea arm: filing from a renamed fork. The flags-only
/// submit resolves the head repo by the fork relationship, not by
/// name: the fork is renamed after forking, so a lookup by
/// `{head_owner}/{target-repo-name}` would 404, and the pull
/// request still lands with the renamed fork as its head repo. The
/// leg runs from a plain directory with no working copy at all:
/// with all three flags given, `pull-request submit` never opens
/// one.
#[test]
fn e2e_flow_gitea_submit_from_a_renamed_fork() {
    let Some(base) = gitea_url() else {
        return;
    };
    let http = gitea_client();
    let client = typed_client(&http, &base);
    let owner = gitea_user();
    let target = unique_repo_name();
    let renamed = format!("{target}-renamed");
    // The target lives in the pool org: a user cannot fork their
    // own repo (Gitea 409s), so the target must belong to someone
    // else — the pool org, which the maintenance leg already uses
    // as a repo home.
    ensure_pool_org(&http, &base);
    let _target_guard = LiveRepo::new(&client, "pool", &target);
    let _fork_guard = LiveRepo::new(&client, &owner, &renamed);
    client
        .repo_create(
            &target,
            &RepoCreateOptions {
                private: false,
                description: None,
                default_branch: Some("main".to_string()),
                org: Some("pool".to_string()),
            },
            &DryRun::new(false),
        )
        .expect("create the target repo in the pool org")
        .expect("a non-dry-run create returns the repo");
    let target_addr = RepoAddr {
        base: &base,
        owner: "pool",
        repo: &target,
    };
    create_commit_raw(
        &http,
        &target_addr,
        "README.md",
        "e2e-flow test\n",
        "main",
        None,
    );
    // Fork the target, then rename the fork: the fork's name no
    // longer matches the target's.
    let forked = http
        .post_json(&format!("{base}/api/v1/repos/pool/{target}/forks"), "{}")
        .expect("fork the target repo on the Gitea instance");
    let forked: serde_json::Value =
        serde_json::from_str(&forked).expect("the fork call returns a repo");
    let expected_full_name = format!("{owner}/{target}");
    assert_eq!(
        forked["full_name"].as_str(),
        Some(expected_full_name.as_str()),
        "a fresh fork keeps the target's name; body: {forked}"
    );
    http.patch_json_with(
        &format!("{base}/api/v1/repos/{owner}/{target}"),
        &format!(r#"{{"name": "{renamed}"}}"#),
        &Credentials::Bearer {
            token: gitea_token().into(),
        },
    )
    .expect("rename the fork on the Gitea instance");
    let fork_addr = RepoAddr {
        base: &base,
        owner: &owner,
        repo: &renamed,
    };
    create_commit_raw(
        &http,
        &fork_addr,
        "feature.txt",
        "renamed fork change\n",
        "main",
        Some("feature"),
    );
    let dir = LiveTempDir::new();
    let output = live_geectl_both(&dir, None, Some(&base))
        .current_dir(dir.path())
        .args([
            "--live",
            "pull-request",
            "submit",
            "--repo",
            &format!("pool/{target}"),
            "--head",
            &format!("{owner}:feature"),
            "--base",
            "main",
            "--title",
            "Renamed fork: e2e-flow test",
        ])
        .output()
        .expect("run the geectl binary");
    assert!(
        output.status.success(),
        "filing from a renamed fork must succeed; stdout: {} stderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let prs = client
        .pr_list("pool", &target, GiteaPullRequestState::Open)
        .expect("list the open pull requests on the target repo");
    let pr = prs
        .iter()
        .find(|pr| pr.title == "Renamed fork: e2e-flow test")
        .expect("the filed pull request is listed on the target repo");
    assert_eq!(
        pr.head.branch, "feature",
        "the head branch is the feature branch"
    );
    // The head label stays unasserted: the provisioned 1.24.7
    // answers the bare branch name ("feature") for the head label
    // on both the list and the single read, even for a fork head
    // — the model doc's qualified form ("owner:branch on a fork")
    // does not hold for this reader — so the label is display-only
    // here and the repo + branch assertions pin the behaviour.
    assert_eq!(
        pr.head
            .repo
            .as_ref()
            .expect("the head repo is present while the fork exists")
            .full_name,
        format!("{owner}/{renamed}"),
        "the head repo is the renamed fork, not the target name"
    );
    assert_eq!(pr.base.branch, "main", "the base branch is main");
}

/// Run `git` in `dir` and return its trimmed stdout. Panics when
/// git fails: the clone and the record stamping are test setup, and
/// a setup failure must name the git command that failed.
fn git_output(dir: &std::path::Path, args: &[&str]) -> String {
    let output = Command::new("git")
        .current_dir(dir)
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
        .expect("run git");
    assert!(
        output.status.success(),
        "git {} failed; stderr: {}",
        args.join(" "),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).trim().to_string()
}

/// The arguments for one `maintenance submit --backend obs` CLI
/// call, grouped so the filing helper stays under clippy's
/// argument limit.
struct IncidentCliArgs<'a> {
    dir: &'a LiveTempDir,
    base: &'a str,
    source_project: &'a str,
    source_packages: &'a [&'a str],
    target_project: &'a str,
    release_project: &'a str,
    description: &'a str,
    with_cleanup: bool,
}

/// File a maintenance incident through the CLI and return its
/// request id. All OBS flow-2 legs drive `maintenance submit
/// --backend obs`: the new surface has no live coverage yet, so the
/// CLI is the surface under test, not the library filing the
/// `live_obs` suite already proves.
fn file_maintenance_incident_cli(args: IncidentCliArgs<'_>) -> String {
    let mut cmd = live_geectl_both(args.dir, Some(args.base), None);
    cmd.args([
        "--live",
        "maintenance",
        "submit",
        "--backend",
        "obs",
        "--source-project",
        args.source_project,
        "--target-project",
        args.target_project,
        "--release-project",
        args.release_project,
        "--description",
        args.description,
    ]);
    for package in args.source_packages {
        cmd.arg("--source-package").arg(package);
    }
    if args.with_cleanup {
        cmd.arg("--with-cleanup");
    }
    let output = cmd.output().expect("run the geectl binary");
    let value = cli_stdout_json(output, "maintenance submit");
    cli_obs_reference_id(&value)
}

/// Accept an incident and return the incident project the server
/// created under the maintenance project. The accepted request's
/// first action names it; every action of one incident shares it.
fn accept_incident_project(client: &ObsClient<'_>, base: &str, id: &str) -> String {
    let dry = DryRun::new(false);
    client
        .accept_request(id, "accepted by the geectl e2e-flow test", false, &dry)
        .expect("accept the incident on the live instance");
    let (incident_project, _) = accepted_incident_target(base, id);
    incident_project
}

/// Flow 2, OBS arm: a maintenance update through `maintenance
/// submit --backend obs`. The filed incident is new, carries one
/// `maintenance_incident` action to the maintenance project with
/// the release project, and after accept the incident package
/// lands under the extended name in the incident project.
#[test]
fn e2e_flow_maintenance_submit_update_accept_creates_incident() {
    let Some(base) = live_url() else {
        return;
    };
    let client = live_client_authed(&base);
    let (source_project, target_project, release_project, package) = setup_incident(&client, &base);
    let dir = LiveTempDir::new();
    let id = file_maintenance_incident_cli(IncidentCliArgs {
        dir: &dir,
        base: &base,
        source_project: &source_project,
        source_packages: &[&package],
        target_project: &target_project,
        release_project: &release_project,
        description: &format!("Maintenance incident for {package}: e2e-flow test"),
        with_cleanup: false,
    });
    let body = request_xml(&base, &id);
    assert_eq!(
        request_state(&body).as_deref(),
        Some("new"),
        "filed incident {id} must be new; body: {body}"
    );
    assert_eq!(
        xml_attr_after(&body, "<action ", "type").as_deref(),
        Some("maintenance_incident"),
        "filed request {id} must be a maintenance incident; body: {body}"
    );
    assert_eq!(
        body.matches("<action ").count(),
        1,
        "the incident must carry exactly one action; body: {body}"
    );
    assert_eq!(
        xml_attr_after(&body, "<source ", "project").as_deref(),
        Some(source_project.as_str()),
        "filed incident {id} must come from the branch; body: {body}"
    );
    assert_eq!(
        xml_attr_after(&body, "<source ", "package").as_deref(),
        Some(package.as_str()),
        "filed incident {id} must carry the branch package; body: {body}"
    );
    assert_eq!(
        xml_attr_after(&body, "<target ", "project").as_deref(),
        Some(target_project.as_str()),
        "filed incident {id} must target the maintenance project; body: {body}"
    );
    assert_eq!(
        xml_attr_after(&body, "<target ", "releaseproject").as_deref(),
        Some(release_project.as_str()),
        "filed incident {id} must release into the release project; body: {body}"
    );
    let (incident_project, incident_package) = {
        let dry = DryRun::new(false);
        client
            .accept_request(&id, "accepted by the geectl e2e-flow test", false, &dry)
            .expect("accept the incident on the live instance");
        accepted_incident_target(&base, &id)
    };
    assert!(
        incident_project.starts_with(&format!("{target_project}:")),
        "the incident project {incident_project} must sit under the maintenance project {target_project}"
    );
    assert_eq!(
        incident_package,
        extended_incident_package(&package, &release_project),
        "the incident package must be the source extended with the release project"
    );
    wait_until_present(&base, &incident_project);
    wait_until_present(&base, &format!("{incident_project}/{incident_package}"));
}

/// The open maintenance-incident request ids for one source
/// package and target project, from the OBS search API: the
/// maintenance incident identity (target + source package +
/// release project is narrowed by the library's own search shape;
/// the probe reads the same match the filing uses).
fn open_maintenance_incident_ids(base: &str, target_project: &str, package: &str) -> Vec<String> {
    let http = Box::leak(Box::new(
        UreqClient::new(Timeout::default()).expect("default timeout is valid"),
    ));
    let match_expr = format!(
        "(state/@name='new' or state/@name='review') and action[@type='maintenance_incident' and source/@package='{package}' and target/@project='{target_project}']"
    );
    let encoded: String = match_expr
        .chars()
        .flat_map(|c| match c {
            'A'..='Z' | 'a'..='z' | '0'..='9' | '-' | '_' | '.' | '~' => vec![c],
            _ => format!("%{:02X}", c as u32).chars().collect(),
        })
        .collect();
    let body = http
        .get_with(
            &format!("{base}/search/request?match={encoded}"),
            &live_credentials(),
        )
        .expect("search open maintenance incidents on the live instance");
    let mut ids = Vec::new();
    let mut rest = body.as_str();
    while let Some(pos) = rest.find("<request ") {
        let after = &rest[pos + "<request ".len()..];
        // `<request id="123" ...>` — read the id attribute directly.
        if let Some(v) = after.strip_prefix("id=\"")
            && let Some((id, _)) = v.split_once('"')
        {
            ids.push(id.to_string());
        }
        rest = after;
    }
    ids
}

/// The filed incident id of a `maintenance submit --backend obs` CLI
/// run, or the failure, without panicking: concurrent filings need
/// both outcomes observed, not the first failure aborting the test.
#[allow(clippy::too_many_arguments)]
fn try_file_maintenance_incident_cli(
    dir: &LiveTempDir,
    base: &str,
    source_project: &str,
    source_packages: &[&str],
    target_project: &str,
    release_project: &str,
    description: &str,
) -> Result<String, String> {
    let mut cmd = live_geectl_both(dir, Some(base), None);
    cmd.args([
        "--live",
        "maintenance",
        "submit",
        "--backend",
        "obs",
        "--source-project",
        source_project,
        "--target-project",
        target_project,
        "--release-project",
        release_project,
        "--description",
        description,
    ]);
    for package in source_packages {
        cmd.arg("--source-package").arg(package);
    }
    let output = cmd
        .output()
        .map_err(|e| format!("run the geectl binary: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "maintenance submit failed: {}",
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    let value = cli_stdout_json(output, "maintenance submit");
    Ok(cli_obs_reference_id(&value))
}

/// File the same maintenance incident from `count` threads at once:
/// a barrier releases them together, so the filings start at the same
/// time — it does not guarantee their check-create windows overlap,
/// so one round can still serialize end to end and pass through the
/// pre-create supersede without exercising the post-create sweep.
/// Callers repeat the round so serialization across every round is
/// negligible. Returns one result per filing, in spawn order.
fn file_maintenance_incident_concurrently(
    base: &str,
    source_project: &str,
    target_project: &str,
    release_project: &str,
    package: &str,
    desc: &str,
    count: usize,
) -> Vec<Result<String, String>> {
    let barrier = Arc::new(Barrier::new(count));
    let mut handles = Vec::with_capacity(count);
    for _ in 0..count {
        let barrier = Arc::clone(&barrier);
        let base = base.to_string();
        let source_project = source_project.to_string();
        let target_project = target_project.to_string();
        let release_project = release_project.to_string();
        let package = package.to_string();
        let desc = desc.to_string();
        handles.push(std::thread::spawn(move || {
            barrier.wait();
            let dir = LiveTempDir::new();
            try_file_maintenance_incident_cli(
                &dir,
                &base,
                &source_project,
                &[&package],
                &target_project,
                &release_project,
                &desc,
            )
        }));
    }
    handles
        .into_iter()
        .enumerate()
        .map(|(index, handle)| {
            handle
                .join()
                .unwrap_or_else(|_| panic!("concurrent submit thread {index} panicked"))
        })
        .collect()
}

/// Flow 2, OBS arm: two concurrent `maintenance submit --backend obs`
/// filings for the same package converge to exactly one open incident.
/// The pre-create check and the create are not atomic, so without the
/// post-create sweep both filings stay open; the sweep supersedes the
/// older of the two, and the newer filing wins, whichever order the
/// sweeps run in. The barrier only synchronizes the threads' start:
/// overlap of the check-create windows is what exercises the sweep,
/// so the filing runs three rounds — serialization across every
/// round is negligible — and the sweep logic itself is pinned by the
/// deterministic unit tests.
#[test]
fn e2e_flow_maintenance_submit_concurrent_same_package_converges() {
    let Some(base) = live_url() else {
        return;
    };
    let client = live_client_authed(&base);
    let (source_project, target_project, release_project, package) = setup_incident(&client, &base);
    let desc = format!("Maintenance incident for {package}: e2e-flow test");
    // The barrier only synchronizes the threads' start, so one round
    // can serialize end to end and pass via the pre-create supersede
    // without exercising the sweep. Three rounds make serialization
    // across every round negligible.
    for round in 0..3 {
        let results = file_maintenance_incident_concurrently(
            &base,
            &source_project,
            &target_project,
            &release_project,
            &package,
            &desc,
            2,
        );
        assert_eq!(results.len(), 2);
        for (index, result) in results.iter().enumerate() {
            assert!(
                result.is_ok(),
                "concurrent submit {index} must file: {result:?}"
            );
        }
        let open = open_maintenance_incident_ids(&base, &target_project, &package);
        assert_eq!(
            open.len(),
            1,
            "round {round}: concurrent submits must leave exactly one open incident; got {open:?} (results={results:?})"
        );
    }
}

/// Flow 2, OBS arm: three concurrent `maintenance submit --backend
/// obs` filings for the same package converge to exactly one open
/// incident. Two-way convergence does not prove three-way: with three
/// filings, two sweeps can queue the same oldest incident, and the
/// second supersede of it fails on the server (a transition out of a
/// final state is refused), so the sweep must skip the already-closed
/// target and supersede the rest instead of aborting the list. Like
/// the two-way leg, the filing runs three rounds: the barrier only
/// synchronizes the threads' start, so serialization across every
/// round is negligible.
#[test]
fn e2e_flow_maintenance_submit_concurrent_three_way_same_package_converges() {
    let Some(base) = live_url() else {
        return;
    };
    let client = live_client_authed(&base);
    let (source_project, target_project, release_project, package) = setup_incident(&client, &base);
    let desc = format!("Maintenance incident for {package}: e2e-flow test");
    // Three rounds, as in the two-way leg: one round can serialize
    // end to end without exercising the sweep.
    for round in 0..3 {
        let results = file_maintenance_incident_concurrently(
            &base,
            &source_project,
            &target_project,
            &release_project,
            &package,
            &desc,
            3,
        );
        assert_eq!(results.len(), 3);
        for (index, result) in results.iter().enumerate() {
            assert!(
                result.is_ok(),
                "concurrent submit {index} must file: {result:?}"
            );
        }
        let open = open_maintenance_incident_ids(&base, &target_project, &package);
        assert_eq!(
            open.len(),
            1,
            "round {round}: concurrent submits must leave exactly one open incident; got {open:?} (results={results:?})"
        );
    }
}

/// Flow 2, OBS arm: a new package through `maintenance submit
/// --backend obs`. The package exists only in the source branch —
/// it is absent from the release project before filing (asserted
/// first: that absence is what distinguishes this leg from the
/// update leg) — and after accept it lands under the extended name
/// in the incident project.
#[test]
fn e2e_flow_maintenance_submit_new_package_accept_creates_incident() {
    let Some(base) = live_url() else {
        return;
    };
    let client = live_client_authed(&base);
    let (source_project, target_project, release_project, package) = setup_incident(&client, &base);
    assert!(
        !public_path_exists(&base, &format!("{release_project}/{package}")),
        "the package must be absent from the release project before filing"
    );
    let dir = LiveTempDir::new();
    let id = file_maintenance_incident_cli(IncidentCliArgs {
        dir: &dir,
        base: &base,
        source_project: &source_project,
        source_packages: &[&package],
        target_project: &target_project,
        release_project: &release_project,
        description: &format!("Maintenance incident for {package}: e2e-flow test"),
        with_cleanup: false,
    });
    let incident_project = accept_incident_project(&client, &base, &id);
    assert!(
        incident_project.starts_with(&format!("{target_project}:")),
        "the incident project {incident_project} must sit under the maintenance project {target_project}"
    );
    let incident_package = extended_incident_package(&package, &release_project);
    wait_until_present(&base, &incident_project);
    wait_until_present(&base, &format!("{incident_project}/{incident_package}"));
}

/// Flow 2, OBS arm: two packages at once through one `maintenance
/// submit --backend obs` call. The filed request carries one
/// `maintenance_incident` action per package, and accept lands
/// both extended packages in the incident project. No existing live
/// test files a multi-package incident: the server's multi-action
/// accept is unproven live, so a refusal here is a product/server
/// question, not a test bug.
#[test]
fn e2e_flow_maintenance_submit_multiple_packages_accept_creates_incident() {
    let Some(base) = live_url() else {
        return;
    };
    let client = live_client_authed(&base);
    let (source_project, target_project, release_project, package_a, package_b) =
        setup_incident_two(&client, &base);
    let dir = LiveTempDir::new();
    let id = file_maintenance_incident_cli(IncidentCliArgs {
        dir: &dir,
        base: &base,
        source_project: &source_project,
        source_packages: &[&package_a, &package_b],
        target_project: &target_project,
        release_project: &release_project,
        description: &format!(
            "Maintenance incident for {package_a} and {package_b}: e2e-flow test"
        ),
        with_cleanup: false,
    });
    let body = request_xml(&base, &id);
    assert_eq!(
        request_state(&body).as_deref(),
        Some("new"),
        "filed incident {id} must be new; body: {body}"
    );
    assert_eq!(
        body.matches("<action ").count(),
        2,
        "the incident must carry one maintenance_incident action per package; body: {body}"
    );
    assert_eq!(
        body.matches("<source ").count(),
        2,
        "the incident must carry one source per package; body: {body}"
    );
    assert!(
        body.contains(&format!("package=\"{package_a}\"")),
        "the incident must carry package {package_a}; body: {body}"
    );
    assert!(
        body.contains(&format!("package=\"{package_b}\"")),
        "the incident must carry package {package_b}; body: {body}"
    );
    let incident_project = accept_incident_project(&client, &base, &id);
    assert!(
        incident_project.starts_with(&format!("{target_project}:")),
        "the incident project {incident_project} must sit under the maintenance project {target_project}"
    );
    for package in [&package_a, &package_b] {
        let incident_package = extended_incident_package(package, &release_project);
        wait_until_present(&base, &format!("{incident_project}/{incident_package}"));
    }
}

/// Flow 2, OBS arm, negative: `--with-cleanup` from the (non-home)
/// scratch source branch is refused at the opt-in — before anything
/// files. The error names the source and the home-only rule.
#[test]
fn e2e_flow_maintenance_submit_with_cleanup_from_non_home_is_refused() {
    let Some(base) = live_url() else {
        return;
    };
    let client = live_client_authed(&base);
    let (source_project, target_project, release_project, package) = setup_incident(&client, &base);
    let dir = LiveTempDir::new();
    let output = live_geectl_both(&dir, Some(&base), None)
        .args([
            "--live",
            "maintenance",
            "submit",
            "--backend",
            "obs",
            "--source-project",
            &source_project,
            "--source-package",
            &package,
            "--target-project",
            &target_project,
            "--release-project",
            &release_project,
            "--description",
            &format!("Maintenance incident for {package}: e2e-flow test"),
            "--with-cleanup",
        ])
        .output()
        .expect("run the geectl binary");
    assert!(
        !output.status.success(),
        "--with-cleanup from a non-home source must be refused; stdout: {}",
        String::from_utf8_lossy(&output.stdout)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains(&source_project),
        "the refusal must name the source {source_project}; stderr: {stderr}"
    );
    assert!(
        stderr.contains("omit --with-cleanup"),
        "the refusal must name the home-only rule; stderr: {stderr}"
    );
}

/// Flow 2, OBS arm: `--with-cleanup` from a home maintenance
/// branch. The package is branched from the maintained project
/// into `home:<user>:branches:OBS_Maintained:<package>` — a real
/// home project, so cleanup is allowed — and after accept the
/// branch package is gone while the incident package landed.
#[test]
fn e2e_flow_maintenance_submit_with_cleanup_from_home_branch_deletes_branch() {
    let Some(base) = live_url() else {
        return;
    };
    let client = live_client_authed(&base);
    let (branch_project, branch_package, target_project, release_project, package) =
        setup_maintenance_branch(&client, &base);
    let dir = LiveTempDir::new();
    let id = file_maintenance_incident_cli(IncidentCliArgs {
        dir: &dir,
        base: &base,
        source_project: &branch_project,
        source_packages: &[&branch_package],
        target_project: &target_project,
        release_project: &release_project,
        description: &format!("Maintenance incident for {package}: e2e-flow test"),
        with_cleanup: true,
    });
    // Accept through the same inline shape as the update leg: the
    // incident package name comes from the server, not from the
    // test's own formula.
    let (incident_project, incident_package) = {
        let dry = DryRun::new(false);
        client
            .accept_request(&id, "accepted by the geectl e2e-flow test", false, &dry)
            .expect("accept the incident on the live instance");
        accepted_incident_target(&base, &id)
    };
    assert!(
        incident_project.starts_with(&format!("{target_project}:")),
        "the incident project {incident_project} must sit under the maintenance project {target_project}"
    );
    assert_eq!(
        incident_package,
        extended_incident_package(&package, &release_project),
        "the incident package must extend the source package name, not the branch package name: the accept resolves the branch's link to the maintained package"
    );
    wait_until_present(&base, &format!("{incident_project}/{incident_package}"));
    wait_until_gone(&base, &format!("{branch_project}/{branch_package}"));
    wait_until_gone(&base, &branch_project);
}

/// Flow 2, OBS arm: a maintenance update from Factory through
/// `maintenance submit --backend obs`. The package is branched
/// from the Factory project, bumped to v2 in the branch, and filed
/// as an incident to the maintenance project with an explicit
/// release project. After accept the incident package lands under
/// the extended name in the incident project, and the Factory
/// package still exists — the update came from it, it is not
/// consumed by it. This test has no Gitea part, and no build
/// verification: the dev instance has no build worker, so
/// server-side build verification is not coverable in this suite.
#[test]
fn e2e_flow_maintenance_submit_update_from_factory_accept_creates_incident() {
    let Some(base) = live_url() else {
        return;
    };
    let client = live_client_authed(&base);
    if !ensure_factory_project(&client) {
        return;
    }
    let package = live_package();
    create_factory_package(&client, &package);
    let dry = DryRun::new(false);
    let branched = client
        .branch_package(
            FACTORY_PROJECT,
            &package,
            &BranchOptions::default(),
            &dry,
            DevelGuardBypass::Enforce,
        )
        .expect("branch the Factory package on the live instance")
        .expect("live branching returns a target");
    let branch_project = branched.target_project;
    assert_eq!(
        branched.target_package, package,
        "the branch must keep the package name"
    );
    upload_spec_version(&client, &branch_project, &package, "2.0");
    let target_project = create_kind_project(&client, &base, "maintenance");
    set_project_attribute(&base, &target_project, "OBS", "MaintenanceProject");
    let release_project = create_kind_project_colon(&client, &base, "maintenance_release");
    let dir = LiveTempDir::new();
    let id = file_maintenance_incident_cli(IncidentCliArgs {
        dir: &dir,
        base: &base,
        source_project: &branch_project,
        source_packages: &[&package],
        target_project: &target_project,
        release_project: &release_project,
        description: &format!("Maintenance incident for {package}: e2e-flow test"),
        with_cleanup: false,
    });
    let body = request_xml(&base, &id);
    assert_eq!(
        request_state(&body).as_deref(),
        Some("new"),
        "filed incident {id} must be new; body: {body}"
    );
    assert_eq!(
        xml_attr_after(&body, "<action ", "type").as_deref(),
        Some("maintenance_incident"),
        "filed request {id} must be a maintenance incident; body: {body}"
    );
    assert_eq!(
        body.matches("<action ").count(),
        1,
        "the incident must carry exactly one action; body: {body}"
    );
    assert_eq!(
        xml_attr_after(&body, "<source ", "project").as_deref(),
        Some(branch_project.as_str()),
        "filed incident {id} must come from the Factory branch; body: {body}"
    );
    assert_eq!(
        xml_attr_after(&body, "<target ", "project").as_deref(),
        Some(target_project.as_str()),
        "filed incident {id} must target the maintenance project; body: {body}"
    );
    assert_eq!(
        xml_attr_after(&body, "<target ", "releaseproject").as_deref(),
        Some(release_project.as_str()),
        "filed incident {id} must release into the release project; body: {body}"
    );
    let incident_project = accept_incident_project(&client, &base, &id);
    assert!(
        incident_project.starts_with(&format!("{target_project}:")),
        "the incident project {incident_project} must sit under the maintenance project {target_project}"
    );
    let incident_package = extended_incident_package(&package, &release_project);
    wait_until_present(&base, &incident_project);
    wait_until_present(&base, &format!("{incident_project}/{incident_package}"));
    assert!(
        public_path_exists(&base, &format!("{FACTORY_PROJECT}/{package}")),
        "the Factory package must still exist after the incident accept"
    );
}

/// Flow 2, Gitea arm: a maintenance update through `maintenance
/// submit --backend gitea` — a pull request against a maintained
/// branch, merged. The handle is `gitea:<owner>/<repo>#<number>`,
/// the PR's base is the maintained branch, state `open`, and the
/// Gitea arm never supersedes. The head adds a new file the base
/// lacks: on Gitea a "new package" is a head branch adding a new
/// file, so this test carries that shape rather than adding a
/// second test. There is no Gitea multi-package leg: "multiple
/// packages at once" is an OBS-incident shape (one request, N
/// actions), and one Gitea maintenance update is one PR.
#[test]
fn e2e_flow_maintenance_submit_gitea_pr_targets_maintained_branch_and_merges() {
    let Some(base) = gitea_url() else {
        return;
    };
    let http = gitea_client();
    let client = typed_client(&http, &base);
    let owner = gitea_user();
    let repo = unique_repo_name();
    let _guard = LiveRepo::new(&client, &owner, &repo);
    gitea_repo_setup(&http, &client, &owner, &repo, &base);
    let addr = RepoAddr {
        base: &base,
        owner: &owner,
        repo: &repo,
    };
    create_commit_raw(
        &http,
        &addr,
        "maintenance.txt",
        "maintained branch\n",
        "main",
        Some("maintenance"),
    );
    create_commit_raw(
        &http,
        &addr,
        "new-package.txt",
        "new package\n",
        "maintenance",
        Some("fix"),
    );
    let dir = LiveTempDir::new();
    let output = live_geectl_both(&dir, None, Some(&base))
        .args([
            "--live",
            "maintenance",
            "submit",
            "--backend",
            "gitea",
            "--repo",
            &format!("{owner}/{repo}"),
            "--head",
            "fix",
            "--base",
            "maintenance",
            "--title",
            "Maintenance update: e2e-flow test",
        ])
        .output()
        .expect("run the geectl binary");
    let value = cli_stdout_json(output, "maintenance submit");
    assert_eq!(
        value["superseded"],
        serde_json::json!([]),
        "the Gitea arm never supersedes; output: {value}"
    );
    let (ref_owner, ref_repo, number) = cli_gitea_reference(&value);
    assert_eq!(ref_owner, owner, "the handle must name the repo owner");
    assert_eq!(ref_repo, repo, "the handle must name the repo");
    let created = client
        .pr_get(&owner, &repo, number)
        .expect("read the created pull request back");
    assert_eq!(
        created.base.branch, "maintenance",
        "the pull request must target the maintained branch"
    );
    assert_eq!(
        created.head.branch, "fix",
        "the pull request must come from the fix branch"
    );
    assert_eq!(created.state, "open", "the pull request must be open");
    let pr_client = PullRequestClient::new(None, Some(&client));
    let dry = DryRun::new(false);
    pr_client
        .merge(
            &PullRequestRef::Gitea {
                owner: owner.clone(),
                repo: repo.clone(),
                number,
            },
            None,
            None,
            false,
            &dry,
        )
        .expect("merge the pull request on the Gitea instance");
    let merged = client
        .pr_get(&owner, &repo, number)
        .expect("read the merged pull request back");
    assert_eq!(merged.state, "closed", "the pull request must be closed");
    assert!(merged.merged, "the pull request must read back merged");
}

/// Flow 2, Gitea arm: `maintenance maintenance-branch --backend
/// gitea` sets up a git-backed maintenance branch: the pool repo
/// is forked and the OBS maintenance branch package tracks the
/// fork via scmsync. The pool repo is created on the test Gitea
/// instance (org `pool`, branch `slfo-1.2` for `leap-16.0`); the
/// CLI runs with both forges' env. Server state is asserted on
/// both sides: the fork exists on Gitea, and the OBS package meta
/// in the maintenance branch project carries the fork's scmsync
/// URL. No sync is waited for: the OBS backend cannot fetch the
/// loopback Gitea URL, so the scmsync proof is the meta, not a
/// completed sync — the bridge legs cover syncing. Skips without
/// both URLs.
#[test]
fn e2e_flow_maintenance_branch_gitea_forks_pool_and_tracks_maintenance_branch() {
    let Some(obs_base) = live_url() else {
        return;
    };
    let Some(gitea_base) = gitea_url() else {
        return;
    };
    let http = gitea_client();
    let client = typed_client(&http, &gitea_base);
    let owner = gitea_user();
    let package = live_package();
    ensure_pool_org(&http, &gitea_base);
    let _pool_guard = LiveRepo::new(&client, "pool", &package);
    client
        .repo_create(
            &package,
            &RepoCreateOptions {
                private: false,
                description: None,
                default_branch: Some("main".to_string()),
                org: Some("pool".to_string()),
            },
            &DryRun::new(false),
        )
        .expect("create the pool repo on the Gitea instance")
        .expect("a non-dry-run create returns the repo");
    let addr = RepoAddr {
        base: &gitea_base,
        owner: "pool",
        repo: &package,
    };
    create_commit_raw(&http, &addr, "README.md", "e2e-flow test\n", "main", None);
    create_commit_raw(
        &http,
        &addr,
        "slfo.txt",
        "codestream branch\n",
        "main",
        Some("slfo-1.2"),
    );
    let pool_head = client
        .branch_head("pool", &package, "slfo-1.2")
        .expect("read the pool branch head");
    let _fork_guard = LiveRepo::new(&client, &owner, &package);
    let dir = LiveTempDir::new();
    let output = live_geectl_both(&dir, Some(&obs_base), Some(&gitea_base))
        .args([
            "--live",
            "maintenance",
            "maintenance-branch",
            "--backend",
            "gitea",
            "--package",
            &package,
            "--release",
            "leap-16.0",
        ])
        .output()
        .expect("run the geectl binary");
    let value = cli_stdout_json(output, "maintenance maintenance-branch");
    assert_eq!(value["backend"], "gitea", "output: {value}");
    assert_eq!(value["owner"], owner, "output: {value}");
    assert_eq!(value["repo"], package, "output: {value}");
    assert_eq!(value["branch"], "slfo-1.2", "output: {value}");
    assert_eq!(value["head"], pool_head, "output: {value}");
    let expected_scmsync = format!("{gitea_base}/{owner}/{package}#slfo-1.2");
    assert_eq!(value["scmsync"], expected_scmsync, "output: {value}");
    let target_project = format!("home:{}:branches:OBS_Maintained:{package}", live_username());
    assert_eq!(value["target_project"], target_project, "output: {value}");
    assert_eq!(value["target_package"], package, "output: {value}");
    let fork = client
        .repo_get(&owner, &package)
        .expect("read the fork back from the Gitea instance");
    assert_eq!(
        fork.parent
            .as_ref()
            .expect("the fork must name its parent")
            .full_name,
        format!("pool/{package}"),
        "the fork must come from the pool repo"
    );
    let meta = package_meta(&obs_base, &target_project, &package);
    assert!(
        meta.contains(&format!("<scmsync>{expected_scmsync}</scmsync>")),
        "the OBS package meta must carry the fork's scmsync URL; meta: {meta}"
    );
}

/// `maintenance maintenance-branch --backend gitea` with
/// `--scmsync-base` wires the backend-fetchable base and the OBS
/// sync lands. With the base the package's `_scmsync.obsinfo`
/// must show the created head. Skips when the bridge is not
/// provisioned (`SCMSYNC_GITEA_URL` unset).
#[test]
fn e2e_flow_maintenance_branch_scmsync_base_wires_backend_fetchable_scmsync_and_syncs() {
    let Some(obs_base) = live_url() else {
        return;
    };
    let Some(gitea_base) = gitea_url() else {
        return;
    };
    let Some(scmsync_base) = scmsync_gitea_url() else {
        return;
    };
    let http = gitea_client();
    let client = typed_client(&http, &gitea_base);
    let owner = gitea_user();
    let package = live_package();
    ensure_pool_org(&http, &gitea_base);
    let _pool_guard = LiveRepo::new(&client, "pool", &package);
    client
        .repo_create(
            &package,
            &RepoCreateOptions {
                private: false,
                description: None,
                default_branch: Some("main".to_string()),
                org: Some("pool".to_string()),
            },
            &DryRun::new(false),
        )
        .expect("create the pool repo on the Gitea instance")
        .expect("a non-dry-run create returns the repo");
    let addr = RepoAddr {
        base: &gitea_base,
        owner: "pool",
        repo: &package,
    };
    create_commit_raw(&http, &addr, "README.md", "e2e-flow test\n", "main", None);
    create_commit_raw(
        &http,
        &addr,
        "slfo.txt",
        "codestream branch\n",
        "main",
        Some("slfo-1.2"),
    );
    let pool_head = client
        .branch_head("pool", &package, "slfo-1.2")
        .expect("read the pool branch head");
    let _fork_guard = LiveRepo::new(&client, &owner, &package);
    let dir = LiveTempDir::new();
    let output = live_geectl_both(&dir, Some(&obs_base), Some(&gitea_base))
        .args([
            "--live",
            "maintenance",
            "maintenance-branch",
            "--backend",
            "gitea",
            "--package",
            &package,
            "--release",
            "leap-16.0",
            "--scmsync-base",
            &scmsync_base,
        ])
        .output()
        .expect("run the geectl binary");
    let value = cli_stdout_json(output, "maintenance maintenance-branch");
    assert_eq!(value["backend"], "gitea", "output: {value}");
    assert_eq!(value["owner"], owner, "output: {value}");
    assert_eq!(value["repo"], package, "output: {value}");
    assert_eq!(value["branch"], "slfo-1.2", "output: {value}");
    assert_eq!(value["head"], pool_head, "output: {value}");
    let expected_scmsync = format!("{scmsync_base}/{owner}/{package}#slfo-1.2");
    assert_eq!(value["scmsync"], expected_scmsync, "output: {value}");
    let target_project = format!("home:{}:branches:OBS_Maintained:{package}", live_username());
    assert_eq!(value["target_project"], target_project, "output: {value}");
    assert_eq!(value["target_package"], package, "output: {value}");
    let meta = package_meta(&obs_base, &target_project, &package);
    assert!(
        meta.contains(&format!("<scmsync>{expected_scmsync}</scmsync>")),
        "the OBS package meta must carry the backend-fetchable scmsync URL; meta: {meta}"
    );
    // And the sync must land: the backend fetches the fork from
    // the base and the obsinfo commit is the pool branch head.
    // With the loopback URL wired instead, this wait times out
    // after 300s with no synced commit.
    wait_for_scmsync_commit(&obs_base, &target_project, &package, &pool_head);
}

/// Flow 2, Gitea arm, dry-run companion: the maintenance-branch
/// plan names the fork and the maintenance branch package without
/// touching either forge — no pool repo is needed, so the plan is
/// asserted without one. Skips without both URLs: the CLI still
/// resolves both clients' credentials before planning.
#[test]
fn e2e_flow_maintenance_branch_gitea_dry_run_plans_without_a_pool_repo() {
    let Some(obs_base) = live_url() else {
        return;
    };
    let Some(gitea_base) = gitea_url() else {
        return;
    };
    let package = live_package();
    let dir = LiveTempDir::new();
    let output = live_geectl_both(&dir, Some(&obs_base), Some(&gitea_base))
        .args([
            "maintenance",
            "maintenance-branch",
            "--backend",
            "gitea",
            "--package",
            &package,
            "--release",
            "leap-16.0",
        ])
        .output()
        .expect("run the geectl binary");
    let value = cli_stdout_json(output, "maintenance maintenance-branch");
    assert_eq!(value["backend"], "gitea", "output: {value}");
    assert_eq!(value["dry_run"], true, "output: {value}");
    assert_eq!(
        value["plan"],
        serde_json::json!([format!(
            "[dry-run] would: set up git-backed maintenance branch for package {package} (leap-16.0, branch slfo-1.2): Gitea fork pool/{package} + OBS package in the default maintenance branch project/{package}"
        )]),
        "output: {value}"
    );
}

/// Flow 2, Gitea→OBS bridge: a maintenance merge on Gitea lands
/// on the OBS side. Same shape as the Flow 1 bridge, tracking the
/// `maintenance` branch: after the fix PR merges, the scmsync
/// package's `_scmsync.obsinfo` must show the merged HEAD. Skips
/// when the bridge is not provisioned (`SCMSYNC_GITEA_URL` unset).
#[test]
fn e2e_flow_maintenance_gitea_pr_merge_syncs_to_obs() {
    let Some(obs_base) = live_url() else {
        return;
    };
    let Some(gitea_base) = gitea_url() else {
        return;
    };
    let Some(scmsync_base) = scmsync_gitea_url() else {
        return;
    };
    let obs_client = live_client_authed(&obs_base);
    let http = gitea_client();
    let client = typed_client(&http, &gitea_base);
    let owner = gitea_user();
    let repo = unique_repo_name();
    let _guard = LiveRepo::new(&client, &owner, &repo);
    gitea_repo_setup(&http, &client, &owner, &repo, &gitea_base);
    let addr = RepoAddr {
        base: &gitea_base,
        owner: &owner,
        repo: &repo,
    };
    create_commit_raw(
        &http,
        &addr,
        "maintenance.txt",
        "maintained branch\n",
        "main",
        Some("maintenance"),
    );
    let maintenance_head = client
        .branch_head(&owner, &repo, "maintenance")
        .expect("read the maintained branch head");
    let (project, package) =
        create_scmsync_package(&obs_client, &scmsync_base, &owner, &repo, "maintenance");
    wait_for_scmsync_commit(&obs_base, &project, &package, &maintenance_head);
    create_commit_raw(
        &http,
        &addr,
        "new-package.txt",
        "new package\n",
        "maintenance",
        Some("fix"),
    );
    let dir = LiveTempDir::new();
    let output = live_geectl_both(&dir, None, Some(&gitea_base))
        .args([
            "--live",
            "maintenance",
            "submit",
            "--backend",
            "gitea",
            "--repo",
            &format!("{owner}/{repo}"),
            "--head",
            "fix",
            "--base",
            "maintenance",
            "--title",
            "Maintenance update: e2e-flow test",
        ])
        .output()
        .expect("run the geectl binary");
    let value = cli_stdout_json(output, "maintenance submit");
    assert_eq!(
        value["superseded"],
        serde_json::json!([]),
        "the Gitea arm never supersedes; output: {value}"
    );
    let (ref_owner, ref_repo, number) = cli_gitea_reference(&value);
    assert_eq!(ref_owner, owner, "the handle must name the repo owner");
    assert_eq!(ref_repo, repo, "the handle must name the repo");
    let created = client
        .pr_get(&owner, &repo, number)
        .expect("read the created pull request back");
    assert_eq!(
        created.base.branch, "maintenance",
        "the pull request must target the maintained branch"
    );
    assert_eq!(
        created.head.branch, "fix",
        "the pull request must come from the fix branch"
    );
    assert_eq!(created.state, "open", "the pull request must be open");
    let pr_client = PullRequestClient::new(None, Some(&client));
    let dry = DryRun::new(false);
    pr_client
        .merge(
            &PullRequestRef::Gitea {
                owner: owner.clone(),
                repo: repo.clone(),
                number,
            },
            None,
            None,
            false,
            &dry,
        )
        .expect("merge the pull request on the Gitea instance");
    let merged = client
        .pr_get(&owner, &repo, number)
        .expect("read the merged pull request back");
    assert_eq!(merged.state, "closed", "the pull request must be closed");
    assert!(merged.merged, "the pull request must read back merged");
    let merged_head = client
        .branch_head(&owner, &repo, "maintenance")
        .expect("read the merged maintained head");
    assert_ne!(
        merged_head, maintenance_head,
        "the merge must advance the maintained branch"
    );
    trigger_scmsync_sync(&obs_base, &project, &package);
    wait_for_scmsync_commit(&obs_base, &project, &package, &merged_head);
}

/// Flow 2, Gitea→OBS bridge for a maintenance package: the update
/// is developed on a Gitea leaf branch and lands on the OBS side.
/// The scmsync package lives in a maintenance project (kind
/// `maintenance` + the `OBS:MaintenanceProject` attribute) and
/// tracks the repo's `maintenance` branch: after the fix PR merges,
/// the package's `_scmsync.obsinfo` must show the merged HEAD. This
/// is the Gitea half of the Factory-sourced maintenance scenario;
/// the OBS incident half is
/// `e2e_flow_maintenance_submit_update_from_factory_accept_creates_incident`.
/// Skips when the bridge is not provisioned (`SCMSYNC_GITEA_URL`
/// unset). OBS build verification is not covered: the dev instance
/// provisions no build worker, so no test builds a package.
#[test]
fn e2e_flow_maintenance_gitea_leaf_branch_syncs_to_obs_maintenance_package() {
    let Some(obs_base) = live_url() else {
        return;
    };
    let Some(gitea_base) = gitea_url() else {
        return;
    };
    let Some(scmsync_base) = scmsync_gitea_url() else {
        return;
    };
    let obs_client = live_client_authed(&obs_base);
    let http = gitea_client();
    let client = typed_client(&http, &gitea_base);
    let owner = gitea_user();
    let repo = unique_repo_name();
    let package = live_package();
    let spec = format!("{package}.spec");
    let _guard = LiveRepo::new(&client, &owner, &repo);
    gitea_repo_setup(&http, &client, &owner, &repo, &gitea_base);
    let addr = RepoAddr {
        base: &gitea_base,
        owner: &owner,
        repo: &repo,
    };
    let v1 = format!("Name: {package}\nVersion: 1.0\n");
    // Commit onto main first, then branch maintenance from it: the
    // spec lands on the new branch through the branch, not through
    // the contents API's `new_branch`.
    create_commit_raw(&http, &addr, &spec, &v1, "main", None);
    create_branch_raw(&http, &addr, "maintenance", "main");
    let maintenance_head = client
        .branch_head(&owner, &repo, "maintenance")
        .expect("read the maintained branch head");
    let maintenance_project = create_kind_project(&obs_client, &obs_base, "maintenance");
    set_project_attribute(&obs_base, &maintenance_project, "OBS", "MaintenanceProject");
    create_scmsync_package_in(
        &obs_client,
        &maintenance_project,
        &package,
        &scmsync_base,
        &owner,
        &repo,
        "maintenance",
    );
    let scmsync_package = package.clone();
    wait_for_scmsync_commit(
        &obs_base,
        &maintenance_project,
        &scmsync_package,
        &maintenance_head,
    );
    let v2 = format!("Name: {package}\nVersion: 2.0\n");
    // Same shape as the v1 setup: branch first, then update the
    // spec onto the branch. Posting the bump with `new_branch`
    // 422s — the spec already exists on maintenance.
    create_branch_raw(&http, &addr, "fix", "maintenance");
    create_commit_raw(&http, &addr, &spec, &v2, "fix", None);
    let dir = LiveTempDir::new();
    let output = live_geectl_both(&dir, None, Some(&gitea_base))
        .args([
            "--live",
            "maintenance",
            "submit",
            "--backend",
            "gitea",
            "--repo",
            &format!("{owner}/{repo}"),
            "--head",
            "fix",
            "--base",
            "maintenance",
            "--title",
            "Maintenance update: e2e-flow test",
        ])
        .output()
        .expect("run the geectl binary");
    let value = cli_stdout_json(output, "maintenance submit");
    assert_eq!(
        value["superseded"],
        serde_json::json!([]),
        "the Gitea arm never supersedes; output: {value}"
    );
    let (ref_owner, ref_repo, number) = cli_gitea_reference(&value);
    assert_eq!(ref_owner, owner, "the handle must name the repo owner");
    assert_eq!(ref_repo, repo, "the handle must name the repo");
    let created = client
        .pr_get(&owner, &repo, number)
        .expect("read the created pull request back");
    assert_eq!(
        created.base.branch, "maintenance",
        "the pull request must target the maintained branch"
    );
    assert_eq!(
        created.head.branch, "fix",
        "the pull request must come from the fix branch"
    );
    assert_eq!(created.state, "open", "the pull request must be open");
    wait_for_mergeable(&client, &owner, &repo, number);
    let pr_client = PullRequestClient::new(None, Some(&client));
    let dry = DryRun::new(false);
    pr_client
        .merge(
            &PullRequestRef::Gitea {
                owner: owner.clone(),
                repo: repo.clone(),
                number,
            },
            None,
            None,
            false,
            &dry,
        )
        .expect("merge the pull request on the Gitea instance");
    let merged = client
        .pr_get(&owner, &repo, number)
        .expect("read the merged pull request back");
    assert_eq!(merged.state, "closed", "the pull request must be closed");
    assert!(merged.merged, "the pull request must read back merged");
    let merged_head = client
        .branch_head(&owner, &repo, "maintenance")
        .expect("read the merged maintained head");
    assert_ne!(
        merged_head, maintenance_head,
        "the merge must advance the maintained branch"
    );
    trigger_scmsync_sync(&obs_base, &maintenance_project, &scmsync_package);
    wait_for_scmsync_commit(
        &obs_base,
        &maintenance_project,
        &scmsync_package,
        &merged_head,
    );
}

/// Flow 1, OBS→Gitea bridge: `remote convert-to-gitea` on a live
/// OBS package. The leaf creates the Gitea repo, pushes the
/// package's source to it, wires the package scmsync to it, and
/// waits for the OBS side to sync the pushed head. The test asserts
/// the whole live path from the server's own records: the CLI's
/// result names the repo, branch, pushed head and scmsync URL; the
/// Gitea `main` head is the pushed head; the OBS package's
/// `_scmsync.obsinfo` commit is the pushed head. This is the live
/// coverage for `remote convert-to-gitea`;
/// the parse, dry-run, refusal and sync-confirmation paths are unit
/// tests there, not live tests here. Skips when the OBS instance,
/// the Gitea instance, or the bridge is not provisioned.
/// The conversion passes `--scmsync-base` with the bridge URL:
/// the provision sets Gitea's ROOT_URL to the loopback URL, which
/// the OBS backend (inside its container) cannot fetch, so the
/// leaf wires the scmsync URL from the Gitea container's name on
/// the shared compose network instead.
#[test]
fn e2e_flow_remote_convert_to_gitea_converts_package_live() {
    let Some(obs_base) = live_url() else {
        return;
    };
    let Some(gitea_base) = gitea_url() else {
        return;
    };
    let Some(scmsync_base) = scmsync_gitea_url() else {
        return;
    };
    let obs_client = live_client_authed(&obs_base);
    let http = gitea_client();
    let client = typed_client(&http, &gitea_base);
    let owner = gitea_user();
    let package = live_package();
    let project = create_source_branch(&obs_client, &package);
    upload_spec_version(&obs_client, &project, &package, "1.0");
    let repo = unique_repo_name();
    let _guard = LiveRepo::new(&client, &owner, &repo);
    let dir = LiveTempDir::new();
    let output = live_geectl_both(&dir, Some(&obs_base), Some(&gitea_base))
        .args([
            "--live",
            "remote",
            "convert-to-gitea",
            "--repo",
            &repo,
            "--scmsync-base",
            &scmsync_base,
            &project,
            &package,
        ])
        .output()
        .expect("run the geectl binary");
    let value = cli_stdout_json(output, "remote convert-to-gitea");
    assert_eq!(
        value["git_backed"], true,
        "the conversion must report the package git-backed; output: {value}"
    );
    assert_eq!(
        value["repo"],
        format!("{owner}/{repo}"),
        "the result must name the created repo; output: {value}"
    );
    assert_eq!(
        value["branch"], "main",
        "the result must name the main branch; output: {value}"
    );
    let head = value["head"]
        .as_str()
        .expect("the result must carry the pushed head");
    assert_eq!(
        head.len(),
        40,
        "the pushed head must be a full SHA; output: {value}"
    );
    let scmsync_url = value["scmsync_url"]
        .as_str()
        .expect("the result must carry the scmsync URL");
    assert!(
        scmsync_url.contains(&repo) && scmsync_url.ends_with("#main"),
        "the scmsync URL must name the repo and the main branch; output: {value}"
    );
    assert!(
        scmsync_url.starts_with(&scmsync_base),
        "the scmsync URL must use the backend-fetchable base, not the loopback clone URL; output: {value}"
    );
    let gitea_head = client
        .branch_head(&owner, &repo, "main")
        .expect("read the created repo's main head");
    assert_eq!(
        gitea_head, head,
        "the Gitea main head must be the pushed head"
    );
    let synced = obs_sync_commit(&obs_base, &project, &package)
        .expect("the OBS package must report a synced commit after the conversion");
    assert_eq!(
        synced, head,
        "the OBS package must have synced the pushed head"
    );
}

/// Push a newer commit on top of a converted repo's pushed head:
/// wait for the head to appear, clone it, bump the spec to 2.0,
/// commit and push. Returns the newer head, or an error message.
/// The push races the backend's first fetch; the caller retries
/// the conversion when the push loses.
fn push_newer_head(
    gitea_base: &str,
    owner: &str,
    repo: &str,
    package: &str,
    token: &str,
) -> Result<String, String> {
    let remote = format!("{gitea_base}/{owner}/{repo}.git");
    let mut head = String::new();
    for _ in 0..600 {
        let output = Command::new("git")
            .args(["ls-remote", &remote, "HEAD"])
            .env_remove("ALL_PROXY")
            .env_remove("all_proxy")
            .env_remove("HTTP_PROXY")
            .env_remove("http_proxy")
            .env_remove("HTTPS_PROXY")
            .env_remove("https_proxy")
            .output()
            .map_err(|err| format!("git ls-remote failed to run: {err}"))?;
        if output.status.success()
            && let Some(sha) = String::from_utf8_lossy(&output.stdout)
                .split_whitespace()
                .next()
            && sha.len() == 40
        {
            head = sha.to_string();
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    if head.is_empty() {
        return Err(format!("the pushed head never appeared on {owner}/{repo}"));
    }
    let dir = std::env::temp_dir().join(format!("geectl-e2e-pusher-{}", unique_suffix()));
    let clone = Command::new("git")
        .args([
            "clone",
            "--depth",
            "1",
            &remote,
            dir.to_str().expect("temp dir is UTF-8"),
        ])
        .env_remove("ALL_PROXY")
        .env_remove("all_proxy")
        .env_remove("HTTP_PROXY")
        .env_remove("http_proxy")
        .env_remove("HTTPS_PROXY")
        .env_remove("https_proxy")
        .output()
        .map_err(|err| format!("git clone failed to run: {err}"))?;
    if !clone.status.success() {
        return Err(format!(
            "git clone failed; stderr: {}",
            String::from_utf8_lossy(&clone.stderr)
        ));
    }
    std::fs::write(
        dir.join(format!("{package}.spec")),
        format!("Name: {package}\nVersion: 2.0\n"),
    )
    .map_err(|err| format!("write the bumped spec failed: {err}"))?;
    for args in [
        vec!["add", &format!("{package}.spec")],
        vec![
            "-c",
            "user.name=Tomáš Chvátal",
            "-c",
            "user.email=tomas.chvatal@gmail.com",
            "commit",
            "-m",
            "Update to version 2.0",
        ],
    ] {
        let run = Command::new("git")
            .current_dir(&dir)
            .args([
                "-c",
                "commit.gpgsign=false",
                "-c",
                "tag.gpgsign=false",
                "-c",
                "push.gpgsign=false",
            ])
            .args(&args)
            .output()
            .map_err(|err| format!("git {} failed to run: {err}", args.join(" ")))?;
        if !run.status.success() {
            return Err(format!(
                "git {} failed; stderr: {}",
                args.join(" "),
                String::from_utf8_lossy(&run.stderr)
            ));
        }
    }
    let push = Command::new("git")
        .current_dir(&dir)
        .args([
            "-c",
            "commit.gpgsign=false",
            "-c",
            "tag.gpgsign=false",
            "-c",
            "push.gpgsign=false",
        ])
        .args([
            "-c",
            &format!("http.extraHeader=Authorization: token {token}"),
            "push",
            "origin",
            "main",
        ])
        .env_remove("ALL_PROXY")
        .env_remove("all_proxy")
        .env_remove("HTTP_PROXY")
        .env_remove("http_proxy")
        .env_remove("HTTPS_PROXY")
        .env_remove("https_proxy")
        .output()
        .map_err(|err| format!("git push failed to run: {err}"))?;
    if !push.status.success() {
        return Err(format!(
            "git push failed; stderr: {}",
            String::from_utf8_lossy(&push.stderr)
        ));
    }
    let newer = git_output(&dir, &["rev-parse", "HEAD"]);
    let _ = std::fs::remove_dir_all(&dir);
    Ok(newer)
}

#[test]
fn e2e_flow_remote_convert_to_gitea_accepts_newer_synced_head() {
    let Some(obs_base) = live_url() else {
        return;
    };
    let Some(gitea_base) = gitea_url() else {
        return;
    };
    let Some(scmsync_base) = scmsync_gitea_url() else {
        return;
    };
    let obs_client = live_client_authed(&obs_base);
    let http = gitea_client();
    let client = typed_client(&http, &gitea_base);
    let owner = gitea_user();
    let token = gitea_token();

    // A newer commit pushed to the same branch while the poll
    // waits is what the backend fetches on its first sync: the
    // convert must report the synced head instead of failing the
    // wait for the pushed head it never sees. The push races the
    // backend's first fetch, so the leg retries the whole
    // conversion (fresh fixture each time) until the push wins
    // the race, up to 3 attempts.
    for attempt in 1..=3 {
        let package = live_package();
        let project = create_source_branch(&obs_client, &package);
        upload_spec_version(&obs_client, &project, &package, "1.0");
        let repo = unique_repo_name();
        let _guard = LiveRepo::new(&client, &owner, &repo);
        let dir = LiveTempDir::new();
        let pusher = {
            let gitea_base = gitea_base.clone();
            let owner = owner.clone();
            let repo = repo.clone();
            let package = package.clone();
            let token = token.clone();
            std::thread::spawn(move || {
                push_newer_head(&gitea_base, &owner, &repo, &package, &token)
            })
        };
        let output = live_geectl_both(&dir, Some(&obs_base), Some(&gitea_base))
            .args([
                "--live",
                "remote",
                "convert-to-gitea",
                "--repo",
                &repo,
                "--scmsync-base",
                &scmsync_base,
                &project,
                &package,
            ])
            .output()
            .expect("run the geectl binary");
        let newer = match pusher.join() {
            Ok(Ok(newer)) => newer,
            Ok(Err(err)) => panic!("the pusher failed on attempt {attempt}: {err}"),
            Err(_) => panic!("the pusher thread panicked on attempt {attempt}"),
        };
        if !output.status.success() {
            if attempt < 3 {
                continue;
            }
            panic!(
                "the conversion failed on attempt {attempt}; stderr: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
        let value = cli_stdout_json(output, "remote convert-to-gitea");
        let head = value["head"]
            .as_str()
            .expect("the result must carry the synced head");
        if head != newer {
            if attempt < 3 {
                // The backend fetched the pushed head before the
                // newer commit landed: fresh fixture, try again.
                continue;
            }
            panic!(
                "the conversion reported the pushed head, not the newer synced head {newer}; output: {value}"
            );
        }
        let synced = obs_sync_commit(&obs_base, &project, &package)
            .expect("the OBS package must report a synced commit after the conversion");
        assert_eq!(
            synced, newer,
            "the OBS package must have synced the newer head"
        );
        let gitea_head = client
            .branch_head(&owner, &repo, "main")
            .expect("read the created repo's main head");
        assert_eq!(
            gitea_head, newer,
            "the Gitea main head must be the newer head"
        );
        return;
    }
    unreachable!("the retry loop returns or panics");
}

/// Two concurrent converts of the same package with different
/// `--repo` race: both pass the pre-wire re-check. The
/// package-meta guard narrows the wire race to its
/// guard-read-to-PUT transit — a winner wire the loser's guard
/// re-read observes conflicts on the scmsync field and the
/// loser fails at the wire as became-git-backed — and a wire
/// landing inside that transit is caught by the post-poll
/// confirm, so exactly one wins in practice: a loser whose poll
/// tick and confirm both complete before the winner's wire
/// lands still succeeds, but the window is the inter-wire gap
/// against the poll interval and the sync lag.
#[test]
fn e2e_flow_remote_convert_to_gitea_concurrent_converts_exactly_one_wins() {
    let Some(obs_base) = live_url() else {
        return;
    };
    let Some(gitea_base) = gitea_url() else {
        return;
    };
    let Some(scmsync_base) = scmsync_gitea_url() else {
        return;
    };
    let obs_client = live_client_authed(&obs_base);
    let http = gitea_client();
    let client = typed_client(&http, &gitea_base);
    let owner = gitea_user();

    let package = live_package();
    let project = create_source_branch(&obs_client, &package);
    upload_spec_version(&obs_client, &project, &package, "1.0");
    let repo_a = unique_repo_name();
    let repo_b = unique_repo_name();
    let _guard_a = LiveRepo::new(&client, &owner, &repo_a);
    let _guard_b = LiveRepo::new(&client, &owner, &repo_b);

    let dir_a = LiveTempDir::new();
    let dir_b = LiveTempDir::new();
    let (out_a, out_b) = std::thread::scope(|scope| {
        let handle_a = scope.spawn(|| {
            live_geectl_both(&dir_a, Some(&obs_base), Some(&gitea_base))
                .args([
                    "--live",
                    "remote",
                    "convert-to-gitea",
                    "--repo",
                    &repo_a,
                    "--scmsync-base",
                    &scmsync_base,
                    &project,
                    &package,
                ])
                .output()
                .expect("run the geectl binary")
        });
        let handle_b = scope.spawn(|| {
            live_geectl_both(&dir_b, Some(&obs_base), Some(&gitea_base))
                .args([
                    "--live",
                    "remote",
                    "convert-to-gitea",
                    "--repo",
                    &repo_b,
                    "--scmsync-base",
                    &scmsync_base,
                    &project,
                    &package,
                ])
                .output()
                .expect("run the geectl binary")
        });
        (
            handle_a.join().expect("the first convert thread joins"),
            handle_b.join().expect("the second convert thread joins"),
        )
    });
    assert!(
        out_a.status.success() ^ out_b.status.success(),
        "exactly one convert must win; a={} b={}; stderr a: {}; stderr b: {}",
        out_a.status,
        out_b.status,
        String::from_utf8_lossy(&out_a.stderr),
        String::from_utf8_lossy(&out_b.stderr),
    );
    let (winner_output, loser_output, winner_repo, loser_repo) = if out_a.status.success() {
        (out_a, out_b, repo_a, repo_b)
    } else {
        (out_b, out_a, repo_b, repo_a)
    };
    let value = cli_stdout_json(winner_output, "remote convert-to-gitea");
    let head = value["head"]
        .as_str()
        .expect("the winner must carry the synced head");
    assert_eq!(
        value["repo"].as_str(),
        Some(format!("{owner}/{winner_repo}").as_str()),
        "the winner result must name the winning repo"
    );
    let loser_stderr = String::from_utf8_lossy(&loser_output.stderr);
    assert!(
        loser_stderr.contains("became git-backed while converting"),
        "the loser must fail as became-git-backed; stderr: {loser_stderr}"
    );
    assert!(
        loser_stderr.contains(&winner_repo),
        "the loser error must name the wired repo {winner_repo}; stderr: {loser_stderr}"
    );
    let synced = obs_sync_commit(&obs_base, &project, &package)
        .expect("the OBS package must report a synced commit after the conversion");
    assert_eq!(
        synced, head,
        "the OBS package must have synced the winner head"
    );
    let loser_head = client
        .branch_head(&owner, &loser_repo, "main")
        .expect("read the loser repo's main head");
    assert!(
        !loser_head.is_empty(),
        "the loser repo must carry its own pushed head"
    );
}

/// Flow 2, Gitea arm, negative companion: a `--base` the target
/// repo does not carry is refused as `InvalidInput` before anything
/// is created.
#[test]
fn e2e_flow_maintenance_submit_gitea_unknown_base_is_refused() {
    let Some(base) = gitea_url() else {
        return;
    };
    let http = gitea_client();
    let client = typed_client(&http, &base);
    let owner = gitea_user();
    let repo = unique_repo_name();
    let _guard = LiveRepo::new(&client, &owner, &repo);
    gitea_repo_setup(&http, &client, &owner, &repo, &base);
    let dir = LiveTempDir::new();
    let output = live_geectl_both(&dir, None, Some(&base))
        .args([
            "--live",
            "maintenance",
            "submit",
            "--backend",
            "gitea",
            "--repo",
            &format!("{owner}/{repo}"),
            "--head",
            "main",
            "--base",
            "no-such-branch",
            "--title",
            "Maintenance update: e2e-flow test",
        ])
        .output()
        .expect("run the geectl binary");
    assert!(
        !output.status.success(),
        "an unknown --base must be refused; stdout: {}",
        String::from_utf8_lossy(&output.stdout)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("no-such-branch"),
        "the refusal must name the unknown base; stderr: {stderr}"
    );
    assert!(
        stderr.contains("does not exist on"),
        "the refusal must name the missing branch; stderr: {stderr}"
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_live_base_accepts_loopback_bases() {
        assert_eq!(
            validate_live_base("http://127.0.0.1:3000").unwrap(),
            "http://127.0.0.1:3000"
        );
        assert_eq!(
            validate_live_base("http://localhost:3001/").unwrap(),
            "http://localhost:3001"
        );
    }

    #[test]
    fn validate_live_base_rejects_non_loopback_and_userinfo() {
        assert!(validate_live_base("https://127.0.0.1:3000").is_err());
        assert!(validate_live_base("http://127.0.0.1.evil.com:3000").is_err());
        assert!(validate_live_base("http://user:pass@127.0.0.1:3000").is_err());
        assert!(validate_live_base("http://127.0.0.1:3000/path").is_err());
    }

    #[test]
    fn validate_gitea_base_accepts_loopback_bases() {
        assert_eq!(
            validate_gitea_base("http://127.0.0.1:3002").unwrap(),
            "http://127.0.0.1:3002"
        );
        assert_eq!(
            validate_gitea_base("http://localhost:3002/").unwrap(),
            "http://localhost:3002"
        );
    }

    #[test]
    fn validate_gitea_base_rejects_non_loopback_and_userinfo() {
        assert!(validate_gitea_base("https://127.0.0.1:3002").is_err());
        assert!(validate_gitea_base("http://127.0.0.1.evil.com:3002").is_err());
        assert!(validate_gitea_base("http://user:pass@127.0.0.1:3002").is_err());
        assert!(validate_gitea_base("http://127.0.0.1:3002/path").is_err());
    }

    #[test]
    fn validate_scmsync_base_accepts_the_container_name() {
        assert_eq!(
            validate_scmsync_base("http://geectl-gitea-live:3000").unwrap(),
            "http://geectl-gitea-live:3000"
        );
    }

    #[test]
    fn validate_scmsync_base_for_accepts_a_parallel_stack_name() {
        assert_eq!(
            validate_scmsync_base_for("http://stack-a-gitea:3000", "stack-a-gitea").unwrap(),
            "http://stack-a-gitea:3000"
        );
        assert!(
            validate_scmsync_base_for("http://geectl-gitea-live:3000", "stack-a-gitea").is_err()
        );
    }

    #[test]
    fn valid_container_name_is_one_dns_label() {
        assert!(valid_container_name("geectl-gitea-live"));
        assert!(valid_container_name("9stack-gitea"));
        for name in [
            "",
            "stack.gitea",
            "stack_gitea",
            "-stack",
            "stack-",
            "2130706433",
            "0x7f000001",
        ] {
            assert!(!valid_container_name(name), "{name}");
        }
    }

    #[test]
    fn validate_scmsync_base_rejects_other_hosts_and_userinfo() {
        assert!(validate_scmsync_base("http://other-host:3000").is_err());
        assert!(validate_scmsync_base("http://127.0.0.1:3002/").is_err());
        assert!(validate_scmsync_base("http://geectl-gitea-live.evil.com:3000").is_err());
        assert!(validate_scmsync_base("http://user:pass@geectl-gitea-live:3000").is_err());
        assert!(validate_scmsync_base("https://geectl-gitea-live:3000").is_err());
        assert!(validate_scmsync_base("http://geectl-gitea-live:3000/path").is_err());
    }

    #[test]
    fn extended_incident_package_translates_colons() {
        assert_eq!(extended_incident_package("foo", "rel:1"), "foo.rel_1");
        assert_eq!(extended_incident_package("foo", "rel"), "foo.rel");
    }

    #[test]
    fn cli_request_id_reads_numeric_and_string_ids() {
        assert_eq!(cli_request_id(&serde_json::json!({"id": 123})), "123");
        assert_eq!(cli_request_id(&serde_json::json!({"id": "123"})), "123");
    }
}
