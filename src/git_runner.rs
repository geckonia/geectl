//! The shared `git` runner: the fixed flags, scrubbed environment,
//! spawn-error mapping, pipe draining, timeout, and failure
//! classification every local `git` call runs through. `working_copy`
//! and `checkout_record` both use it, so no hand-synced copy can
//! drift or be half-hardened by a working-copy-only review.

use crate::error::{ErrorKind, GeectlError};
use crate::url::redact_credentials_in_text;
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// The git binary's fixed timeout: generous, since a clone or a
/// fetch of a large repository takes a while and a local operation
/// never should.
pub(crate) const GIT_TIMEOUT: Duration = Duration::from_secs(300);

/// The outcome of one `git` run: whether it succeeded, the
/// captured stdout and stderr, and the exit code. The code is
/// what tells a missing key (`git config --get` exits 1, `--unset`
/// exits 5) from a broken config (exit 128): trace output on
/// stderr makes the two indistinguishable without it.
pub(crate) struct GitOutput {
    pub(crate) success: bool,
    pub(crate) code: Option<i32>,
    pub(crate) stdout: Vec<u8>,
    pub(crate) stderr: Vec<u8>,
}

/// Environment variables scrubbed from every `git` call: a
/// caller's `GIT_DIR`, `GIT_WORK_TREE`, or `GIT_INDEX_FILE` would
/// redirect the call at another repository (or at the update
/// tree's temporary index), a `GIT_CONFIG_*` would inject config,
/// and `GIT_SSH_COMMAND`/`GIT_ASKPASS` would hand the transport to
/// the caller's helpers. The identity variables ARE scrubbed, so
/// the author/committer identity comes from the checkout's own
/// repo-local config, never the caller's environment. The date
/// variables are NOT scrubbed: the author/committer dates pin
/// deterministic synthesized commits. `extra_env` is applied after
/// the scrub, so the call's own values (the token header, the
/// temporary index) win.
pub(crate) const GIT_ENV_SCRUB: &[&str] = &[
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_COMMON_DIR",
    "GIT_NAMESPACE",
    "GIT_PREFIX",
    "GIT_CONFIG",
    "GIT_CONFIG_PARAMETERS",
    "GIT_CONFIG_COUNT",
    "GIT_CONFIG_SYSTEM",
    "GIT_CONFIG_GLOBAL",
    "GIT_CONFIG_NOSYSTEM",
    "GIT_CEILING_DIRECTORIES",
    "GIT_DISCOVERY_ACROSS_FILESYSTEM",
    "GIT_AUTHOR_NAME",
    "GIT_AUTHOR_EMAIL",
    "GIT_COMMITTER_NAME",
    "GIT_COMMITTER_EMAIL",
    "GIT_ASKPASS",
    "GIT_SSH",
    "GIT_SSH_COMMAND",
    "GIT_ALLOW_PROTOCOL",
    "GIT_PROTOCOL_FROM_USER",
    "GIT_LITERAL_PATHSPECS",
    "GIT_QUARANTINE_PATH",
    "GIT_EXEC_PATH",
    "GIT_TEMPLATE_DIR",
    "GIT_DEFAULT_HASH",
    "GIT_DEFAULT_BRANCH",
];

/// Build the `git` command: the fixed `-c` flags, the scrubbed
/// environment, and the fixed environment, before the subcommand.
/// No signing and no line-ending conversion: the working copy
/// holds the server bytes exactly on every platform. No
/// Unicode precomposition either: on macOS git otherwise
/// rewrites an NFD file name to NFC in the index, so the
/// tracked spelling stops matching the server spelling and a
/// normalization-only rename's destination canonicalizes onto
/// its source. No hooks:
/// user hooks must not run on synthesized commits, rebases, or
/// pushes. No color: parsed output (`stash list` and friends)
/// must never carry ANSI escapes, whatever `color.ui` the user
/// set. No credential helper and no askpass program: geectl
/// credentials come from the environment or a secret file,
/// never from a helper, and a helper would run with the token
/// header (`GIT_CONFIG_VALUE_0`) in its environment — an empty
/// `credential.helper` resets the configured helper list,
/// per-URL `credential.<url>.helper` entries included, and an
/// empty `core.askPass` leaves no askpass program. No
/// fsmonitor hook: a planted `.git/config` in an adopted
/// checkout must not get a configured command executed by an
/// ordinary git operation. The bound: proxy settings
/// (`http.proxy`, `remote.<name>.proxy`, `core.gitProxy`) and
/// config-defined filter/diff drivers and merge tools are not
/// neutralized — git offers no wildcard reset for the
/// per-remote and per-driver forms, and a user proxy is a
/// legitimate transport requirement — so a checkout's config
/// stays trusted for transport routing and those drivers.
/// `globals` are `git`-level
/// options placed before the subcommand
/// (`--literal-pathspecs`); `extra_env` is applied after the
/// scrub.
pub(crate) fn git_command(
    dir: &Path,
    globals: &[&str],
    subcommand: &str,
    args: &[&str],
    extra_env: &[(&str, &str)],
) -> Command {
    let mut cmd = crate::env::command("git");
    cmd.arg("-c")
        .arg("commit.gpgsign=false")
        .arg("-c")
        .arg("tag.gpgsign=false")
        .arg("-c")
        .arg("push.gpgsign=false")
        .arg("-c")
        .arg("merge.verifySignatures=false")
        .arg("-c")
        .arg("core.autocrlf=false")
        .arg("-c")
        .arg("core.precomposeunicode=false")
        .arg("-c")
        .arg("protocol.ext.allow=never")
        .arg("-c")
        .arg("core.hooksPath=/dev/null")
        .arg("-c")
        .arg("color.ui=false")
        .arg("-c")
        .arg("credential.helper=")
        .arg("-c")
        .arg("core.askPass=")
        .arg("-c")
        .arg("core.fsmonitor=false")
        .args(globals)
        .arg(subcommand)
        .args(args);
    cmd.current_dir(dir);
    for key in GIT_ENV_SCRUB {
        cmd.env_remove(key);
    }
    for n in 0..16 {
        cmd.env_remove(format!("GIT_CONFIG_KEY_{n}"));
        cmd.env_remove(format!("GIT_CONFIG_VALUE_{n}"));
    }
    cmd.env("GIT_TERMINAL_PROMPT", "0");
    cmd.env("GIT_EDITOR", "true");
    cmd.env("GIT_SEQUENCE_EDITOR", "true");
    cmd.env("LC_ALL", "C");
    for (key, value) in extra_env {
        cmd.env(key, value);
    }
    cmd
}

/// Run the `git` binary in `dir` with `subcommand` and `args`,
/// argv-only, with a fixed environment and a fixed timeout. The
/// error carries the subcommand and the bounded stderr, never the
/// full argv: argv can carry a token (the clone header passes
/// through the environment, not argv, for the same reason).
pub(crate) fn run_git(
    dir: &Path,
    subcommand: &str,
    args: &[&str],
    extra_env: &[(&str, &str)],
) -> Result<GitOutput, GeectlError> {
    run_git_inner(dir, &[], subcommand, args, extra_env, GIT_TIMEOUT)
}

fn poll_delay(elapsed: Duration, timeout: Duration) -> Duration {
    // Short local reads often finish inside the first 5 ms.
    let interval = if elapsed < Duration::from_millis(10) {
        1
    } else {
        5
    };
    Duration::from_millis(interval).min(timeout.saturating_sub(elapsed))
}

/// Run `git` with `globals` before the subcommand, `extra_env`
/// after the scrub, and the given timeout.
pub(crate) fn run_git_inner(
    dir: &Path,
    globals: &[&str],
    subcommand: &str,
    args: &[&str],
    extra_env: &[(&str, &str)],
    timeout: Duration,
) -> Result<GitOutput, GeectlError> {
    if !dir.is_dir() {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!("git working directory does not exist: {}", dir.display()),
        ));
    }
    let mut cmd = git_command(dir, globals, subcommand, args, extra_env);
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = match cmd.spawn() {
        Ok(child) => child,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(GeectlError::new(
                ErrorKind::NoGit,
                "git is not installed or not on PATH",
            ));
        }
        Err(e) => {
            return Err(GeectlError::new(
                ErrorKind::InternalError,
                format!("failed to run git {subcommand}: {e}"),
            ));
        }
    };
    // The pipes are drained on reader threads while the main thread
    // polls: a child that fills a pipe with output (a `git show` of
    // a large file) must not block forever waiting for a reader.
    let stdout_thread = child.stdout.take().map(|mut out| {
        crate::env::spawn_thread(move || {
            let mut buf = Vec::new();
            let _ = out.read_to_end(&mut buf);
            buf
        })
    });
    let stderr_thread = child.stderr.take().map(|mut err| {
        crate::env::spawn_thread(move || {
            let mut buf = Vec::new();
            let _ = err.read_to_end(&mut buf);
            buf
        })
    });
    let started = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let stdout = stdout_thread
                    .map(|thread| thread.join().unwrap_or_default())
                    .unwrap_or_default();
                let stderr = stderr_thread
                    .map(|thread| thread.join().unwrap_or_default())
                    .unwrap_or_default();
                return Ok(GitOutput {
                    success: status.success(),
                    code: status.code(),
                    stdout,
                    stderr,
                });
            }
            Ok(None) => {
                let delay = poll_delay(started.elapsed(), timeout);
                if delay.is_zero() {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(GeectlError::new(
                        ErrorKind::Timeout,
                        format!(
                            "git {subcommand} timed out after {} seconds",
                            timeout.as_secs()
                        ),
                    ));
                }
                std::thread::sleep(delay);
            }
            Err(e) => {
                return Err(GeectlError::new(
                    ErrorKind::InternalError,
                    format!("failed to wait for git {subcommand}: {e}"),
                ));
            }
        }
    }
}

/// The error kind for a failed `git` run, from its stderr: an
/// auth failure, a network failure, a non-fast-forward, an
/// overwrite a rebase would do, or a missing repository are
/// distinct, actionable states — not an internal error. Anything
/// else stays `InternalError`: the failure is the tool's, not the
/// caller's or the network's. The HTTP codes match only as tokens
/// (`http 401`, `error: 401`, `401 unauthorized`): a bare `401` /
/// `403` digit run also matches a SHA, a file name, or a port.
pub(crate) fn classify_git_failure(stderr: &str) -> ErrorKind {
    let lower = stderr.to_ascii_lowercase();
    if lower.contains("not a git repository") {
        ErrorKind::WorkingCopyNotFound
    } else if lower.contains("authentication failed")
        || lower.contains("permission denied (publickey)")
        || lower.contains("permission denied, please try again")
        || lower.contains("could not read username")
        || lower.contains("http 401")
        || lower.contains("http 403")
        || lower.contains("status 401")
        || lower.contains("status 403")
        || lower.contains("error: 401")
        || lower.contains("error: 403")
        || lower.contains("code 401")
        || lower.contains("code 403")
        || lower.contains("401 unauthorized")
        || lower.contains("403 forbidden")
    {
        ErrorKind::AuthFailed
    } else if lower.contains("could not resolve host")
        || lower.contains("connection refused")
        || lower.contains("failed to connect")
        || lower.contains("network is unreachable")
        || lower.contains("connection reset")
        || lower.contains("connection timed out")
        || lower.contains("unable to connect")
    {
        ErrorKind::NetworkError
    } else if lower.contains("non-fast-forward")
        || lower.contains("fetch first")
        || lower.contains("updates were rejected because the remote contains work")
    {
        ErrorKind::WorkingCopyOutdated
    } else if lower.contains("untracked working tree files would be overwritten") {
        ErrorKind::FileConflict
    } else {
        ErrorKind::InternalError
    }
}

/// The context text of a failed `git` run: the subcommand and the
/// bounded, credential-redacted stderr. Split out of `git_error`
/// so a caller that names the operation in its own words (the
/// upstream lookup below) carries the same bounded text instead
/// of re-deriving it.
fn git_failure_context(subcommand: &str, stderr: &[u8]) -> String {
    let text = String::from_utf8_lossy(stderr);
    // Git names the remote URL in a failure line, so a URL with
    // embedded credentials would reach the error message verbatim:
    // redact before surfacing — and before the bound, so a
    // credential past the cut cannot leak its userinfo prefix.
    let redacted = redact_credentials_in_text(&text);
    let bounded: String = redacted.chars().take(2048).collect();
    if bounded.trim().is_empty() {
        format!("git {subcommand} failed")
    } else {
        format!("git {subcommand} failed: {}", bounded.trim())
    }
}

pub(crate) fn git_error(subcommand: &str, stderr: &[u8]) -> GeectlError {
    // Classification reads the raw text — its tokens survive
    // redaction, and the kind must not change with the message.
    let text = String::from_utf8_lossy(stderr);
    GeectlError::new(
        classify_git_failure(&text),
        git_failure_context(subcommand, stderr),
    )
}

/// Where `HEAD` points in `dir`: a local branch, a detached
/// HEAD, or a non-branch ref HEAD was symref'd to by hand
/// (`refs/remotes/origin/main` and kin). The full ref decides:
/// the abbreviated form of a non-branch ref reads like a branch
/// name (`origin/main`), so a caller that needs a branch must
/// never take it for one.
pub(crate) enum HeadBranch {
    /// `HEAD` is symref'd to `refs/heads/<name>`.
    Branch(String),
    /// `HEAD` names a commit directly.
    Detached,
    /// `HEAD` is symref'd to a ref outside `refs/heads/`.
    NonBranch(String),
}

/// Read where `HEAD` points in `dir`. `symbolic-ref`, not
/// `rev-parse --abbrev-ref HEAD`: an unborn branch (no commit
/// yet) still names its branch here, while rev-parse fails on
/// the missing HEAD commit — and the abbreviated form misreads
/// a non-branch symref as a branch name. Exit 1 is a detached
/// HEAD; anything else is a checkout git cannot read, and a
/// success with no ref is a failure too, never a detached HEAD.
pub(crate) fn head_branch(dir: &Path) -> Result<HeadBranch, GeectlError> {
    let out = run_git(dir, "symbolic-ref", &["--quiet", "HEAD"], &[])?;
    if !out.success {
        if out.code == Some(1) {
            return Ok(HeadBranch::Detached);
        }
        return Err(git_error("symbolic-ref", &out.stderr));
    }
    let full = String::from_utf8_lossy(&out.stdout)
        .trim_end_matches(['\r', '\n'])
        .to_string();
    if full.is_empty() {
        return Err(GeectlError::new(
            ErrorKind::InternalError,
            "git symbolic-ref returned no ref for HEAD",
        ));
    }
    match full.strip_prefix("refs/heads/") {
        Some(branch) if !branch.is_empty() => Ok(HeadBranch::Branch(branch.to_string())),
        _ => Ok(HeadBranch::NonBranch(full)),
    }
}

/// The upstream head SHA (`@{u}`) of the branch checked out in
/// `dir`: `Ok(Some(sha))` when the upstream resolves, `Ok(None)`
/// only when the checkout genuinely has no upstream — a detached
/// HEAD, or a branch with neither `branch.<name>.remote` nor
/// `branch.<name>.merge` configured. An upstream that is
/// configured but cannot be resolved (a remote-tracking ref that
/// is gone, a remote that does not exist, half of the pair
/// configured), like HEAD symref'd to a non-branch ref, is a
/// lookup failure and an error, never `None`:
/// callers lease a push against this head or skip an outdated
/// check on `None`, so reading a failed lookup as no upstream
/// would push unleased or skip the check silently.
pub(crate) fn upstream_head(dir: &Path) -> Result<Option<String>, GeectlError> {
    resolve_upstream(dir, &["@{u}"])
}

/// The upstream's full ref name (`refs/remotes/origin/<branch>`),
/// under the same `None`-only-when-genuinely-absent rule as
/// [`upstream_head`].
pub(crate) fn upstream_full_ref(dir: &Path) -> Result<Option<String>, GeectlError> {
    resolve_upstream(dir, &["--symbolic-full-name", "@{u}"])
}

/// The upstream's abbreviated ref name (`origin/<branch>`), under
/// the same `None`-only-when-genuinely-absent rule as
/// [`upstream_head`].
pub(crate) fn upstream_abbrev_ref(dir: &Path) -> Result<Option<String>, GeectlError> {
    resolve_upstream(
        dir,
        &["--abbrev-ref", "--symbolic-full-name", "@{upstream}"],
    )
}

/// Resolve `@{u}` with `rev-parse` `args`, distinguishing a
/// genuinely absent upstream from a failed lookup. The absence
/// decision reads the branch's upstream configuration, never the
/// `rev-parse` exit: both fail with 128, and the stderr wording
/// is not a contract. A branch with either half of the pair
/// configured has an upstream the lookup must resolve or refuse
/// on; a detached HEAD has no branch to configure one on.
fn resolve_upstream(dir: &Path, args: &[&str]) -> Result<Option<String>, GeectlError> {
    if !upstream_configured(dir)? {
        return Ok(None);
    }
    let out = run_git(dir, "rev-parse", args, &[])?;
    if !out.success {
        return Err(upstream_lookup_error("rev-parse", &out.stderr));
    }
    let resolved = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if resolved.is_empty() {
        return Err(GeectlError::new(
            ErrorKind::InternalError,
            "the checkout's upstream could not be resolved: git rev-parse returned no upstream",
        ));
    }
    Ok(Some(resolved))
}

/// The upstream configuration of the branch checked out in
/// `dir`: each half of `branch.<name>.remote` /
/// `branch.<name>.merge` when present, an empty value included
/// — a configured empty half is a lookup that fails, not an
/// absent upstream. `None` only for a detached HEAD, which has
/// no branch to configure an upstream on. HEAD symref'd to a
/// non-branch ref, or a branch or config git cannot read, is
/// an error, never "no upstream": that reading is what
/// [`resolve_upstream`] refuses to conflate with a failed
/// lookup, and a caller that only names the upstream (the
/// update plan, whose fetch can restore a gone tracking ref)
/// still tells the two apart.
struct UpstreamConfig {
    remote: Option<String>,
    merge: Option<String>,
}

fn upstream_config(dir: &Path) -> Result<Option<UpstreamConfig>, GeectlError> {
    let branch = match head_branch(dir)? {
        HeadBranch::Branch(branch) => branch,
        HeadBranch::Detached => return Ok(None),
        HeadBranch::NonBranch(full) => {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!(
                    "the checkout's upstream could not be resolved: HEAD points at {full}, not a branch"
                ),
            ));
        }
    };
    Ok(Some(UpstreamConfig {
        remote: config_value(dir, &format!("branch.{branch}.remote"))?,
        merge: config_value(dir, &format!("branch.{branch}.merge"))?,
    }))
}

/// Whether the branch checked out in `dir` has an upstream
/// configured: either half of the pair present, under the
/// [`upstream_config`] rules for a detached HEAD and a
/// non-branch symref.
pub(crate) fn upstream_configured(dir: &Path) -> Result<bool, GeectlError> {
    Ok(upstream_config(dir)?
        .is_some_and(|config| config.remote.is_some() || config.merge.is_some()))
}

/// Whether `git fetch origin` can restore the checkout's
/// upstream tracking ref, so a caller that does not fetch (the
/// update plan) may name the rebase the live fetch would then
/// resolve. True only for the gone-tracking-ref shape: both
/// halves of the pair configured, the remote the live fetch
/// fetches (`origin`, with a URL configured), a merge ref that
/// names a branch, and an origin fetch refspec mapping that
/// merge ref to a tracking ref. Every other configured but
/// unresolvable upstream — an unknown remote, half of the
/// pair, a remote the origin fetch does not restore, a
/// malformed merge ref, no mapping fetch refspec — stays
/// unresolvable after that fetch and reads false, so the
/// caller refuses it like the live path refuses after
/// fetching. A HEAD or config git cannot read is an error.
pub(crate) fn upstream_restorable_by_origin_fetch(dir: &Path) -> Result<bool, GeectlError> {
    let Some(config) = upstream_config(dir)? else {
        return Ok(false);
    };
    let (Some(remote), Some(merge)) = (config.remote, config.merge) else {
        return Ok(false);
    };
    if remote != "origin" || !merge_names_a_branch(dir, &merge)? {
        return Ok(false);
    }
    if !config_values(dir, "remote.origin.url")?
        .iter()
        .any(|url| !url.trim().is_empty())
    {
        return Ok(false);
    }
    let refspecs = config_values(dir, "remote.origin.fetch")?;
    // A negative refspec excludes refs from the fetch; which
    // ones it excludes is not judged here, so its presence
    // refuses the shape instead of promising a restore the
    // exclusion may prevent.
    if refspecs.iter().any(|spec| spec.starts_with('^')) {
        return Ok(false);
    }
    for spec in &refspecs {
        if let Some(dst) = fetch_refspec_destination(spec, &merge)
            && ref_is_well_formed(dir, &dst)?
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Whether a `branch.<name>.merge` value names a branch:
/// `refs/heads/<branch>` with a well-formed ref. Anything
/// else — a bare branch name, a tag ref, an empty value —
/// names no branch a fetch restores a tracking ref for.
fn merge_names_a_branch(dir: &Path, merge: &str) -> Result<bool, GeectlError> {
    match merge.strip_prefix("refs/heads/") {
        Some(branch) if !branch.is_empty() => ref_is_well_formed(dir, merge),
        _ => Ok(false),
    }
}

/// Whether git accepts `name` as a ref name under `refs/`.
/// A name git rejects reads false; the check itself failing
/// to run is the runner's error, never a judgement. The
/// `refs/` prefix is judged here, never passed through: a
/// destination outside it is no tracking ref, and a leading
/// `-` would parse as a `check-ref-format` option instead of
/// the name.
fn ref_is_well_formed(dir: &Path, name: &str) -> Result<bool, GeectlError> {
    if !name.starts_with("refs/") {
        return Ok(false);
    }
    let out = run_git(dir, "check-ref-format", &[name], &[])?;
    Ok(out.success)
}

/// The tracking ref a fetch refspec maps `merge` to, when it
/// maps it at all: an exact source, or a single-`*` source
/// pattern whose capture fills the destination's `*`. A
/// refspec with no destination writes `FETCH_HEAD` only, and
/// a source that is not the merge ref (an abbreviated branch
/// name included) maps some other ref, so neither restores
/// this upstream.
fn fetch_refspec_destination(refspec: &str, merge: &str) -> Option<String> {
    let spec = refspec.strip_prefix('+').unwrap_or(refspec);
    let (src, dst) = spec.split_once(':')?;
    if dst.is_empty() {
        return None;
    }
    let Some((src_prefix, src_suffix)) = src.split_once('*') else {
        return (src == merge && !dst.contains('*')).then(|| dst.to_string());
    };
    if src_suffix.contains('*') {
        return None;
    }
    let captured = merge.strip_prefix(src_prefix)?.strip_suffix(src_suffix)?;
    let (dst_prefix, dst_suffix) = dst.split_once('*')?;
    if dst_suffix.contains('*') {
        return None;
    }
    Some(format!("{dst_prefix}{captured}{dst_suffix}"))
}

/// One config value, `None` when the key is absent. Exit 1 is
/// a missing key; anything else is a config git cannot read,
/// which must not read as absent.
fn config_value(dir: &Path, key: &str) -> Result<Option<String>, GeectlError> {
    let out = run_git(dir, "config", &["--get", key], &[])?;
    if out.success {
        return Ok(Some(
            String::from_utf8_lossy(&out.stdout)
                .trim_end_matches(['\r', '\n'])
                .to_string(),
        ));
    }
    if out.code == Some(1) {
        return Ok(None);
    }
    Err(upstream_lookup_error("config", &out.stderr))
}

/// Every value of a multi-valued config key, empty when the
/// key is absent, under the [`config_value`] exit rules.
fn config_values(dir: &Path, key: &str) -> Result<Vec<String>, GeectlError> {
    let out = run_git(dir, "config", &["--get-all", key], &[])?;
    if out.success {
        return Ok(String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(str::to_string)
            .collect());
    }
    if out.code == Some(1) {
        return Ok(Vec::new());
    }
    Err(upstream_lookup_error("config", &out.stderr))
}

/// A failed upstream lookup, in the lookup's own words with the
/// git failure carried after them: the caller refuses, and the
/// message never reads as a checkout with no upstream. The kind
/// still classifies from the raw stderr, as `git_error` does.
fn upstream_lookup_error(subcommand: &str, stderr: &[u8]) -> GeectlError {
    let text = String::from_utf8_lossy(stderr);
    GeectlError::new(
        classify_git_failure(&text),
        format!(
            "the checkout's upstream could not be resolved: {}",
            git_failure_context(subcommand, stderr)
        ),
    )
}

#[cfg(test)]
mod tests {
    #[test]
    fn polling_backs_off_without_oversleeping_the_budget() {
        use super::{Duration, poll_delay};
        let ms = Duration::from_millis;
        assert_eq!(poll_delay(ms(9), ms(50)), ms(1));
        assert_eq!(poll_delay(ms(10), ms(50)), ms(5));
        assert_eq!(poll_delay(ms(10), ms(12)), ms(2));
        let short = Duration::from_micros(100);
        assert_eq!(poll_delay(Duration::ZERO, short), short);
        assert_eq!(poll_delay(ms(12), ms(12)), Duration::ZERO);
        assert_eq!(poll_delay(ms(13), ms(12)), Duration::ZERO);
        assert_eq!(poll_delay(Duration::ZERO, Duration::ZERO), Duration::ZERO);
    }

    use super::*;

    fn git_ok(dir: &Path, args: &[&str]) {
        let out = run_git(dir, args[0], &args[1..], &[]).unwrap();
        assert!(
            out.success,
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[test]
    fn upstream_resolution_tells_no_upstream_from_a_failed_lookup() {
        let dir = crate::obs::test_support::TestTempDir::new("upstream-resolution");
        let root = &dir.0;
        git_ok(root, &["init", "--quiet", "-b", "main"]);
        // A real origin remote: without its fetch refspec,
        // refs/remotes/origin/main is not a remote-tracking
        // branch and @{u} cannot resolve through it.
        git_ok(root, &["remote", "add", "origin", root.to_str().unwrap()]);
        git_ok(root, &["config", "--local", "user.name", "geectl"]);
        git_ok(
            root,
            &["config", "--local", "user.email", "geectl@localhost"],
        );
        // An unborn branch has no upstream and no HEAD commit:
        // genuinely absent, not a lookup failure.
        assert_eq!(upstream_head(root).unwrap(), None);
        std::fs::write(root.join("foo.spec"), "Name: foo\n").unwrap();
        git_ok(root, &["add", "-A"]);
        git_ok(root, &["commit", "--quiet", "-m", "initial"]);
        let head =
            String::from_utf8_lossy(&run_git(root, "rev-parse", &["HEAD"], &[]).unwrap().stdout)
                .trim()
                .to_string();

        // No upstream configured: genuinely absent, not an error.
        assert_eq!(upstream_head(root).unwrap(), None);
        assert_eq!(upstream_full_ref(root).unwrap(), None);
        assert_eq!(upstream_abbrev_ref(root).unwrap(), None);
        assert!(!upstream_configured(root).unwrap());

        // Half of the pair configured: a lookup failure, either way.
        git_ok(root, &["config", "--local", "branch.main.remote", "origin"]);
        let err = upstream_head(root).unwrap_err();
        assert!(
            err.to_string()
                .contains("the checkout's upstream could not be resolved"),
            "partial upstream is a lookup failure: {err}"
        );
        assert!(upstream_configured(root).unwrap());
        git_ok(
            root,
            &["config", "--local", "--unset", "branch.main.remote"],
        );
        git_ok(
            root,
            &["config", "--local", "branch.main.merge", "refs/heads/main"],
        );
        assert!(upstream_head(root).is_err());
        git_ok(root, &["config", "--local", "branch.main.remote", "origin"]);

        // Both halves configured but the tracking ref is gone: a
        // lookup failure, never no upstream.
        let err = upstream_head(root).unwrap_err();
        assert!(
            err.to_string()
                .contains("the checkout's upstream could not be resolved"),
            "gone tracking ref is a lookup failure: {err}"
        );

        // The tracking ref present: the upstream resolves.
        git_ok(root, &["update-ref", "refs/remotes/origin/main", &head]);
        assert_eq!(upstream_head(root).unwrap(), Some(head.clone()));
        assert_eq!(
            upstream_full_ref(root).unwrap(),
            Some("refs/remotes/origin/main".to_string())
        );
        assert_eq!(
            upstream_abbrev_ref(root).unwrap(),
            Some("origin/main".to_string())
        );

        // A dotted branch name still reads its own config pair.
        git_ok(root, &["checkout", "--quiet", "-b", "release-1.2"]);
        git_ok(
            root,
            &["config", "--local", "branch.release-1.2.remote", "origin"],
        );
        git_ok(
            root,
            &[
                "config",
                "--local",
                "branch.release-1.2.merge",
                "refs/heads/main",
            ],
        );
        assert_eq!(upstream_head(root).unwrap(), Some(head));

        // HEAD symref'd to a non-branch ref is not a branch
        // named after that ref: it is a lookup failure, never a
        // checkout with no upstream.
        git_ok(root, &["symbolic-ref", "HEAD", "refs/remotes/origin/main"]);
        let err = upstream_head(root).unwrap_err();
        assert!(
            err.to_string().contains("refs/remotes/origin/main"),
            "non-branch HEAD names the ref it points at: {err}"
        );
        assert!(upstream_configured(root).is_err());
        git_ok(root, &["symbolic-ref", "HEAD", "refs/heads/release-1.2"]);

        // A detached HEAD has no branch to configure an upstream
        // on: genuinely absent.
        git_ok(root, &["checkout", "--quiet", "--detach", "HEAD"]);
        assert_eq!(upstream_head(root).unwrap(), None);
        assert!(!upstream_configured(root).unwrap());
    }

    #[test]
    fn upstream_restorable_by_origin_fetch_judges_the_gone_tracking_ref_shape() {
        let dir = crate::obs::test_support::TestTempDir::new("upstream-restorable");
        let root = &dir.0;
        git_ok(root, &["init", "--quiet", "-b", "main"]);
        git_ok(root, &["remote", "add", "origin", root.to_str().unwrap()]);
        git_ok(root, &["remote", "add", "other", root.to_str().unwrap()]);
        let set_pair = |remote: &str, merge: &str| {
            git_ok(root, &["config", "--local", "branch.main.remote", remote]);
            git_ok(root, &["config", "--local", "branch.main.merge", merge]);
        };
        let set_fetch = |spec: &str| {
            git_ok(
                root,
                &["config", "--local", "--unset-all", "remote.origin.fetch"],
            );
            git_ok(root, &["config", "--local", "remote.origin.fetch", spec]);
        };

        // The gone-tracking-ref shape: both halves, origin,
        // a branch merge ref, the standard mapping refspec.
        set_pair("origin", "refs/heads/main");
        assert!(upstream_restorable_by_origin_fetch(root).unwrap());
        // A slash branch in the merge ref maps through the
        // same wildcard.
        set_pair("origin", "refs/heads/feature/x");
        assert!(upstream_restorable_by_origin_fetch(root).unwrap());
        // An exact mapping refspec restores its own branch
        // and no other.
        set_fetch("+refs/heads/feature/x:refs/remotes/origin/feature/x");
        assert!(upstream_restorable_by_origin_fetch(root).unwrap());
        set_pair("origin", "refs/heads/main");
        assert!(!upstream_restorable_by_origin_fetch(root).unwrap());
        // A refspec with no destination, a destination that
        // is no tracking ref, and an abbreviated source map
        // nothing the upstream resolves through.
        set_fetch("+refs/heads/main");
        assert!(!upstream_restorable_by_origin_fetch(root).unwrap());
        set_fetch("+refs/heads/main:FETCH_HEAD");
        assert!(!upstream_restorable_by_origin_fetch(root).unwrap());
        set_fetch("+refs/heads/main:--help");
        assert!(!upstream_restorable_by_origin_fetch(root).unwrap());
        set_fetch("+main:refs/remotes/origin/main");
        assert!(!upstream_restorable_by_origin_fetch(root).unwrap());
        // A negative refspec refuses the shape: its exclusion
        // is not judged.
        set_fetch("+refs/heads/*:refs/remotes/origin/*");
        git_ok(
            root,
            &[
                "config",
                "--local",
                "--add",
                "remote.origin.fetch",
                "^refs/heads/main",
            ],
        );
        assert!(!upstream_restorable_by_origin_fetch(root).unwrap());
        set_fetch("+refs/heads/*:refs/remotes/origin/*");
        assert!(upstream_restorable_by_origin_fetch(root).unwrap());

        // An unknown remote, a known remote the origin fetch
        // does not fetch, and empty halves restore nothing.
        set_pair("nosuchremote", "refs/heads/main");
        assert!(!upstream_restorable_by_origin_fetch(root).unwrap());
        set_pair("other", "refs/heads/main");
        assert!(!upstream_restorable_by_origin_fetch(root).unwrap());
        set_pair("", "refs/heads/main");
        assert!(!upstream_restorable_by_origin_fetch(root).unwrap());
        set_pair("origin", "");
        assert!(!upstream_restorable_by_origin_fetch(root).unwrap());
        // A merge ref that names no branch.
        set_pair("origin", "main");
        assert!(!upstream_restorable_by_origin_fetch(root).unwrap());
        set_pair("origin", "refs/tags/v1");
        assert!(!upstream_restorable_by_origin_fetch(root).unwrap());
        set_pair("origin", "refs/heads/a..b");
        assert!(!upstream_restorable_by_origin_fetch(root).unwrap());
        // Half of the pair, and no pair at all.
        set_pair("origin", "refs/heads/main");
        git_ok(root, &["config", "--local", "--unset", "branch.main.merge"]);
        assert!(!upstream_restorable_by_origin_fetch(root).unwrap());
        git_ok(
            root,
            &["config", "--local", "--unset", "branch.main.remote"],
        );
        assert!(!upstream_restorable_by_origin_fetch(root).unwrap());

        // Origin with no URL, or an empty one, is no remote
        // the fetch can restore from.
        set_pair("origin", "refs/heads/main");
        git_ok(
            root,
            &["config", "--local", "--unset-all", "remote.origin.url"],
        );
        assert!(!upstream_restorable_by_origin_fetch(root).unwrap());
        git_ok(root, &["config", "--local", "remote.origin.url", ""]);
        assert!(!upstream_restorable_by_origin_fetch(root).unwrap());
        git_ok(
            root,
            &[
                "config",
                "--local",
                "remote.origin.url",
                root.to_str().unwrap(),
            ],
        );
        assert!(upstream_restorable_by_origin_fetch(root).unwrap());

        // A slash branch reads its own config pair.
        git_ok(root, &["checkout", "--quiet", "-b", "feature/x"]);
        git_ok(
            root,
            &["config", "--local", "branch.feature/x.remote", "origin"],
        );
        git_ok(
            root,
            &[
                "config",
                "--local",
                "branch.feature/x.merge",
                "refs/heads/main",
            ],
        );
        assert!(upstream_restorable_by_origin_fetch(root).unwrap());
    }

    #[test]
    fn fetch_refspec_destination_maps_only_the_merge_ref() {
        assert_eq!(
            fetch_refspec_destination(
                "+refs/heads/*:refs/remotes/origin/*",
                "refs/heads/feature/x"
            ),
            Some("refs/remotes/origin/feature/x".to_string())
        );
        assert_eq!(
            fetch_refspec_destination(
                "refs/heads/main:refs/remotes/origin/main",
                "refs/heads/main"
            ),
            Some("refs/remotes/origin/main".to_string())
        );
        // No destination, an empty destination, a deletion
        // source, an abbreviated source, and a second `*`
        // map nothing.
        for spec in [
            "+refs/heads/main",
            "+refs/heads/main:",
            "+:refs/remotes/origin/main",
            "+main:refs/remotes/origin/main",
            "+refs/heads/*/*:refs/remotes/origin/*",
            "+refs/heads/*:refs/remotes/origin/main",
            "+refs/heads/main:refs/remotes/origin/*",
        ] {
            assert_eq!(
                fetch_refspec_destination(spec, "refs/heads/main"),
                None,
                "{spec}"
            );
        }
    }

    #[test]
    fn git_command_disables_credential_helpers_askpass_and_signing() {
        // Geectl credentials come from the environment or a secret
        // file, never from a git credential helper or an askpass
        // program: both would run as git subprocesses with the
        // token header in their environment. An empty
        // credential.helper resets the configured helper list, and
        // an empty core.askPass leaves no askpass program.
        let cmd = git_command(Path::new("."), &[], "status", &[], &[]);
        let args: Vec<String> = cmd
            .get_args()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect();
        assert!(
            args.iter().any(|arg| arg == "credential.helper="),
            "credential helpers must be reset: {args:?}"
        );
        assert!(
            args.iter().any(|arg| arg == "core.askPass="),
            "askpass must be disabled: {args:?}"
        );
        // No signing: a developer's global signing config must not
        // sign geectl's synthesized commits or pushes, or make a
        // fixture merge verify signatures.
        for pin in [
            "core.fsmonitor=false",
            "core.precomposeunicode=false",
            "commit.gpgsign=false",
            "tag.gpgsign=false",
            "push.gpgsign=false",
            "merge.verifySignatures=false",
        ] {
            assert!(
                args.iter().any(|arg| arg == pin),
                "{pin} must be pinned: {args:?}"
            );
        }
    }

    #[test]
    fn git_error_redacts_a_credential_bearing_remote_url() {
        // A failed push names the remote URL in stderr; the
        // credential in it must not reach the error message, while
        // the host and path still name the resource and the kind
        // still classifies the failure.
        let err = git_error(
            "push",
            b"fatal: unable to access 'https://user:pass@example.com/pool/repo.git/': The requested URL returned error: 403",
        );
        let text = err.to_string();
        assert!(
            !text.contains("user:pass") && !text.contains("pass@"),
            "git stderr must never carry a credential into the error; error: {text}"
        );
        assert!(
            text.contains("https://example.com/pool/repo.git/"),
            "the redacted URL still names the resource; error: {text}"
        );
        assert_eq!(err.kind(), ErrorKind::AuthFailed);
    }

    #[test]
    fn git_error_leaves_credential_free_stderr_alone() {
        let err = git_error(
            "fetch",
            b"fatal: repository 'https://example.com/pool/repo.git/' not found",
        );
        assert!(
            err.to_string()
                .contains("fatal: repository 'https://example.com/pool/repo.git/' not found"),
            "credential-free stderr passes through unchanged; error: {err}"
        );
    }

    #[test]
    fn git_error_message_stays_within_the_bound() {
        // The surfaced message is capped at 2048 chars of stderr:
        // a long failure line must not pass unbounded text into
        // the error.
        let stderr = vec![b'x'; 3000];
        let err = git_error("fetch", &stderr);
        assert!(
            err.to_string().contains(&"x".repeat(2048)),
            "the bound keeps the first 2048 chars; error len: {}",
            err.to_string().len()
        );
        assert!(
            !err.to_string().contains(&"x".repeat(2049)),
            "the message must stay bounded at 2048 chars of stderr"
        );
    }
}
