//! Shared git operations for the staging leaves: clone, fetch,
//! and push over http(s) with the Gitea token header scoped to
//! the configured instance, plus the local git calls those
//! leaves compose. Every call runs through the shared git
//! runner, so the scrubbed environment and failure
//! classification apply unchanged.

use std::path::Path;

use crate::error::{ErrorKind, GeectlError};
use crate::git_runner::{GIT_TIMEOUT, git_error, run_git, run_git_inner};
use crate::url::sanitize_url_for_error;
use crate::working_copy::{
    GiteaAuth, commit_identity, git_with_identity, http_clone_url, token_env,
};

/// Run `git` in `dir` and return stdout as text. A non-zero exit
/// is an error carrying the subcommand and the bounded stderr.
pub(crate) fn git(dir: &Path, subcommand: &str, args: &[&str]) -> Result<String, GeectlError> {
    let output = run_git(dir, subcommand, args, &[])?;
    if output.success {
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    } else {
        Err(git_error(subcommand, &output.stderr))
    }
}

/// Run `git` in `dir` and return the raw outcome: whether it
/// succeeded, stdout, and stderr as text. For commands whose
/// non-zero exit is data, not failure.
pub(crate) fn git_status(
    dir: &Path,
    subcommand: &str,
    args: &[&str],
) -> Result<(bool, String, String), GeectlError> {
    let output = run_git(dir, subcommand, args, &[])?;
    Ok((
        output.success,
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    ))
}

/// The environment for a network git operation: the token header
/// scoped to the Gitea instance (when a token is configured) and
/// the http(s)-only transport restriction. A remote on another
/// host receives no token: git matches the scoped header against
/// the instance URL prefix.
fn network_env<'a>(
    auth: Option<&GiteaAuth<'a>>,
    header: &'a mut String,
    key: &'a mut String,
) -> Vec<(&'a str, &'a str)> {
    let mut env: Vec<(&str, &str)> = match auth {
        Some(auth) => token_env(auth, header, key),
        None => Vec::new(),
    };
    env.push(("GIT_ALLOW_PROTOCOL", "http:https"));
    env
}

/// Run a network git operation (clone, fetch, push) in `dir`
/// with the token header scoped to the instance. Only http(s)
/// transports run, whatever a remote URL names.
pub(crate) fn git_network(
    dir: &Path,
    subcommand: &str,
    args: &[&str],
    auth: Option<&GiteaAuth<'_>>,
) -> Result<String, GeectlError> {
    let mut header = String::new();
    let mut key = String::new();
    let env = network_env(auth, &mut header, &mut key);
    let output = run_git_inner(dir, &[], subcommand, args, &env, GIT_TIMEOUT)?;
    if output.success {
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    } else {
        Err(git_error(subcommand, &output.stderr))
    }
}

/// Validate a caller-supplied repository URL for a network git
/// operation: http(s) only, no userinfo, no query or fragment.
/// A userinfo-bearing URL would put a credential in argv and in
/// the clone's stored remote config; the token header is the
/// only credential a network operation carries.
fn validate_repo_url(url: &str) -> Result<String, GeectlError> {
    let normalized = http_clone_url("repository URL", url)?.into_owned();
    let parsed = url::Url::parse(&normalized).map_err(|_| {
        GeectlError::new(
            ErrorKind::InvalidInput,
            format!(
                "invalid repository URL: {}",
                sanitize_url_for_error(&normalized)
            ),
        )
    })?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            "repository URL must not carry userinfo: credentials travel in the scoped token header, never in the URL",
        ));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!(
                "repository URL must not carry a query or fragment: {}",
                sanitize_url_for_error(&normalized)
            ),
        ));
    }
    Ok(normalized)
}

/// Clone `url` into `target`, checking out `branch` when one is
/// named, and return the cloned HEAD. The parent of `target` is
/// created; `target` itself must not hold a checkout yet — git
/// refuses a non-empty target.
pub(crate) fn clone_repo(
    url: &str,
    branch: Option<&str>,
    target: &Path,
    auth: Option<&GiteaAuth<'_>>,
) -> Result<String, GeectlError> {
    let url = validate_repo_url(url)?;
    let parent = target.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent).map_err(|e| {
        GeectlError::new(
            ErrorKind::InternalError,
            format!("failed to create {}: {e}", parent.display()),
        )
    })?;
    let target_str = target.to_string_lossy().into_owned();
    let mut args: Vec<&str> = Vec::new();
    let branch_arg;
    if let Some(branch) = branch.filter(|branch| !branch.is_empty()) {
        branch_arg = format!("--branch={branch}");
        args.push(&branch_arg);
    }
    args.push("--");
    args.push(&url);
    args.push(&target_str);
    git_network(parent, "clone", &args, auth)?;
    Ok(git(target, "rev-parse", &["HEAD"])?.trim().to_string())
}

/// Commit the staged changes in `dir` with the resolved commit
/// identity (the configured git identity, else the synthesized
/// pair). The identity rides per-invocation, never into the
/// repo config.
pub(crate) fn commit_staged(dir: &Path, message: &str) -> Result<String, GeectlError> {
    let identity = commit_identity(dir)?;
    git_with_identity(dir, &identity, "commit", &["-m", message], &[])?;
    Ok(git(dir, "rev-parse", &["HEAD"])?.trim().to_string())
}

/// The HEAD commit of `dir`.
pub(crate) fn head_sha(dir: &Path) -> Result<String, GeectlError> {
    Ok(git(dir, "rev-parse", &["HEAD"])?.trim().to_string())
}

/// Resolve `rev` in `dir` to a commit SHA; `None` when it does
/// not resolve.
pub(crate) fn resolve_rev(dir: &Path, rev: &str) -> Result<Option<String>, GeectlError> {
    let spec = format!("{rev}^{{commit}}");
    let (success, stdout, _) = git_status(dir, "rev-parse", &["--verify", "--quiet", &spec])?;
    if success {
        Ok(Some(stdout.trim().to_string()))
    } else {
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_repo_url_accepts_plain_http_urls() {
        assert_eq!(
            validate_repo_url("https://src.opensuse.org/pool/systemd.git").unwrap(),
            "https://src.opensuse.org/pool/systemd.git"
        );
        assert_eq!(
            validate_repo_url("HTTPS://src.opensuse.org/pool/systemd.git").unwrap(),
            "https://src.opensuse.org/pool/systemd.git"
        );
    }

    #[test]
    fn validate_repo_url_refuses_userinfo_query_fragment_and_ssh() {
        for url in [
            "https://user:pass@src.opensuse.org/pool/systemd.git",
            "https://src.opensuse.org/pool/systemd.git?x=1",
            "https://src.opensuse.org/pool/systemd.git#factory",
            "git@src.opensuse.org:pool/systemd.git",
            "ssh://git@src.opensuse.org/pool/systemd.git",
            "file:///tmp/repo",
            "/tmp/repo",
            // A hostless http(s) URL names no repository.
            "https://",
            "https:///pool/systemd.git",
        ] {
            let err = validate_repo_url(url).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidInput, "url: {url}");
            assert!(
                !err.to_string().contains("pass"),
                "the refusal never echoes a credential; error: {err}"
            );
        }
    }
}
