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
/// `credential.helper` resets the configured helper list and
/// an empty `core.askPass` leaves no askpass program. A
/// per-URL `credential.<url>.helper` the user configured for
/// one host still applies to that host; the geectl credential
/// variables are already scrubbed from the child environment
/// (see `crate::env::command`). `globals` are `git`-level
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

pub(crate) fn git_error(subcommand: &str, stderr: &[u8]) -> GeectlError {
    let text = String::from_utf8_lossy(stderr);
    // Git names the remote URL in a failure line, so a URL with
    // embedded credentials would reach the error message verbatim:
    // redact before surfacing — and before the bound, so a
    // credential past the cut cannot leak its userinfo prefix.
    // Classification still reads the raw text — its tokens survive
    // redaction, and the kind must not change with the message.
    let redacted = redact_credentials_in_text(&text);
    let bounded: String = redacted.chars().take(2048).collect();
    let message = if bounded.trim().is_empty() {
        format!("git {subcommand} failed")
    } else {
        format!("git {subcommand} failed: {}", bounded.trim())
    };
    GeectlError::new(classify_git_failure(&text), message)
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
