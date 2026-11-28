//! The checkout record: the `geectl.*` git config keys that make a
//! directory a working copy, and the read path over them.
//!
//! The record is the checkout: a directory without it is not a
//! working copy. `local_build` reads the record through this module
//! so it does not depend on `working_copy`; `working_copy`
//! re-exports the record types and the open functions, so callers
//! do not change.
//!
//! The record is read with local `git` calls only (`rev-parse`,
//! `config`, `rev-list`, `log`, and the heal write `config
//! --local`). They run through a small private runner below that
//! mirrors the shared runner in `working_copy` (`run_git_inner`):
//! the same fixed flags, scrubbed environment, spawn-error mapping,
//! pipe draining, and timeout. It is a copy because the record
//! reader cannot use that runner -- it lives in the module this one
//! breaks the cycle with. If the shared runner's environment
//! handling changes, change this one the same way; the `open_read`
//! tests pin the read path end to end.

use crate::error::{ErrorKind, GeectlError};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// The git config keys that make up the checkout record.
const CONFIG_KEYS: [&str; 6] = [
    "apiurl",
    "project",
    "package",
    "backend",
    "base-rev",
    "base-srcmd5",
];

/// Which backend a working copy talks to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backend {
    /// An OBS-native package: the base is a synthesized root commit.
    Obs,
    /// A git-backed package: the base is the pushed head of the
    /// cloned repository.
    Git,
}

impl Backend {
    /// The config value for this backend.
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Backend::Obs => "obs",
            Backend::Git => "git",
        }
    }

    /// Parse a config value. Anything else is not a backend.
    fn parse(value: &str) -> Option<Backend> {
        match value {
            "obs" => Some(Backend::Obs),
            "git" => Some(Backend::Git),
            _ => None,
        }
    }
}

/// One file's mtime in the working-copy state: the file name,
/// relative to the checkout root, and its modification time as
/// seconds and nanoseconds since the epoch. The record is the
/// worktree's mtimes as of the last base move (checkout, commit,
/// update, pull, resolve), so a later read can tell files the
/// checkout itself wrote from ones edited since.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileMtime {
    /// The file name, relative to the checkout root.
    pub name: String,
    /// Modification time, seconds since the epoch.
    pub secs: u64,
    /// Modification time, nanoseconds past `secs`.
    pub nanos: u32,
}

/// The base a checkout stands on: an OBS revision with its source
/// md5, or a git head SHA. One value, one meaning, on both
/// backends — no field whose meaning depends on a sibling.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Base {
    /// An OBS revision: the revision number and its source md5.
    Obs { rev: String, srcmd5: String },
    /// A git head SHA.
    Git { head: String },
}

impl Base {
    /// The OBS revision and source md5, when this is an OBS base.
    pub fn as_obs(&self) -> Option<(&str, &str)> {
        match self {
            Base::Obs { rev, srcmd5 } => Some((rev, srcmd5)),
            Base::Git { .. } => None,
        }
    }

    /// The git head SHA, when this is a git base.
    pub fn as_git(&self) -> Option<&str> {
        match self {
            Base::Obs { .. } => None,
            Base::Git { head } => Some(head),
        }
    }

    /// The backend this base belongs to: an OBS base is
    /// OBS-native, a git base is git-backed. The one place the
    /// backend/base tie is stated, so a record never pairs them
    /// across kinds.
    pub fn backend(&self) -> Backend {
        match self {
            Base::Obs { .. } => Backend::Obs,
            Base::Git { .. } => Backend::Git,
        }
    }

    /// The base as one JSON object: `{"kind": "obs", "rev", "srcmd5"}`
    /// or `{"kind": "git", "head"}`.
    pub fn to_json(&self) -> serde_json::Value {
        match self {
            Base::Obs { rev, srcmd5 } => serde_json::json!({
                "kind": "obs",
                "rev": rev,
                "srcmd5": srcmd5,
            }),
            Base::Git { head } => serde_json::json!({
                "kind": "git",
                "head": head,
            }),
        }
    }

    /// The base as one short string for human-facing text: the
    /// revision number for an OBS base, the head SHA for a git one.
    pub fn display(&self) -> &str {
        match self {
            Base::Obs { rev, .. } => rev,
            Base::Git { head } => head,
        }
    }
}

/// One checked-out package: its root, its coordinates, and its base.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkingCopy {
    /// The checkout root (`<dir>/<project>/<package>/`).
    pub root: PathBuf,
    /// The OBS project.
    pub project: String,
    /// The OBS package.
    pub package: String,
    /// The OBS API URL the checkout came from.
    pub apiurl: String,
    /// The backend kind.
    pub backend: Backend,
    /// The base the checkout stands on.
    pub base: Base,
    /// The files' mtimes as of the last base move, sorted by
    /// name. Empty for a checkout recorded before mtimes existed.
    pub mtimes: Vec<FileMtime>,
    /// The scmsync URL the git-backed checkout was cloned from, as
    /// recorded at checkout (with the `#branch` fragment when the
    /// server named one). None for an OBS-native checkout, and for
    /// a git-backed checkout recorded before this field existed.
    pub scmsync_url: Option<String>,
    /// The branch the scmsync URL's fragment names, when one is
    /// present and non-empty: the branch the checkout tracks, and
    /// the pull-request base it defaults to. None otherwise.
    pub scmsync_branch: Option<String>,
    /// The pull-request handle (`gitea:owner/repo#number`) the
    /// checkout came from. `Some` only for a checkout of a pull
    /// request's head branch: an OBS or scmsync checkout has none.
    pub pr_ref: Option<String>,
    /// The head repo (`owner/name`) of the pull request the
    /// checkout came from. `Some` only for a pull-request checkout.
    pub pr_head_repo: Option<String>,
    /// The head branch of the pull request the checkout came from:
    /// the branch the checkout tracks, and the branch a commit
    /// pushes to. `Some` only for a pull-request checkout.
    pub pr_head_branch: Option<String>,
}

impl WorkingCopy {
    /// The git commit the base is: the synthesized root commit for
    /// an OBS-native checkout, the recorded head SHA for a
    /// git-backed one.
    pub fn base_commit(&self) -> Result<String, GeectlError> {
        match &self.base {
            Base::Obs { .. } => root_commit(&self.root),
            Base::Git { head } => Ok(head.clone()),
        }
    }

    /// Refuse when the checkout's recorded apiurl differs from
    /// `apiurl`: the checkout came from another OBS instance, and
    /// operating on it with this client would read or file against
    /// the wrong server. The refusal names both URLs.
    pub fn check_apiurl(&self, apiurl: &str) -> Result<(), GeectlError> {
        if self.apiurl != apiurl {
            return Err(GeectlError::new(
                ErrorKind::ConfigError,
                format!(
                    "the working copy at {} was checked out from {}, but the client is using {}: check it out again from the right instance, pass --instance <alias> for that instance, or fix the configured OBS URL",
                    self.root.display(),
                    self.apiurl,
                    apiurl
                ),
            ));
        }
        Ok(())
    }
}

/// Open the working copy at `dir`: read the checkout record, and
/// check it against the base commit. A directory that is not a git
/// repository, or a repository without any `geectl.*` record, is
/// not a working copy. A record missing some keys, a backend that
/// does not parse, or a root commit that is not a base commit, is
/// an inconsistent checkout. When the root commit carries newer
/// base coordinates than the record (a rebase finished without the
/// record being updated), the record is rewritten from the root:
/// the history is the source of truth, the record follows it.
pub fn open(dir: &Path) -> Result<WorkingCopy, GeectlError> {
    open_inner(dir, true)
}

/// Open the working copy at `dir` without touching local state:
/// the record is read, never rewritten. Read paths (`status`,
/// `diff`) and dry-run plans use this: a read must not rewrite
/// `geectl.base-*` config. When the root commit disagrees with
/// the record, the root's coordinates are returned (the history
/// is the source of truth) and the record is left stale on disk.
pub fn open_read(dir: &Path) -> Result<WorkingCopy, GeectlError> {
    open_inner(dir, false)
}

fn open_inner(dir: &Path, heal: bool) -> Result<WorkingCopy, GeectlError> {
    if !dir.is_dir() {
        return Err(GeectlError::new(
            ErrorKind::WorkingCopyNotFound,
            "the directory is not a geectl working copy",
        ));
    }
    let (is_repo, _, _) = record_git_status(dir, "rev-parse", &["--git-dir"])?;
    if !is_repo {
        return Err(GeectlError::new(
            ErrorKind::WorkingCopyNotFound,
            "the directory is not a geectl working copy",
        ));
    }
    // The checkout root is the repository top level: a
    // subdirectory is not a checkout. `diff --name-only` is
    // root-relative while `ls-files` and `:(literal)` pathspecs
    // are cwd-relative, so opening a subdirectory would read the
    // index wrong and treat changed files as deleted.
    let toplevel = record_git(dir, "rev-parse", &["--show-toplevel"])?;
    let toplevel = toplevel.trim();
    let canonical_dir = std::fs::canonicalize(dir).map_err(|e| {
        GeectlError::new(
            ErrorKind::InternalError,
            format!("failed to resolve {}: {e}", dir.display()),
        )
    })?;
    let canonical_top = std::fs::canonicalize(toplevel).map_err(|e| {
        GeectlError::new(
            ErrorKind::InternalError,
            format!("failed to resolve the checkout root {toplevel}: {e}"),
        )
    })?;
    if canonical_dir != canonical_top {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!(
                "{} is a subdirectory of the checkout at {}: run working-copy commands from the checkout root",
                dir.display(),
                toplevel
            ),
        ));
    }
    let mut values: Vec<Option<String>> = Vec::new();
    for key in CONFIG_KEYS {
        values.push(git_config_get(dir, key)?);
    }
    let missing = values.iter().filter(|value| value.is_none()).count();
    if missing == CONFIG_KEYS.len() {
        return Err(GeectlError::new(
            ErrorKind::WorkingCopyNotFound,
            "the directory is not a geectl working copy",
        ));
    }
    if missing > 0 {
        return Err(GeectlError::new(
            ErrorKind::WorkingCopyInconsistent,
            "the working copy record is incomplete: some geectl.* keys are missing",
        ));
    }
    let values: Vec<String> = values.into_iter().map(|value| value.unwrap()).collect();
    let [apiurl, project, package, backend, base_rev, base_srcmd5] =
        <[String; 6]>::try_from(values).map_err(|_| {
            GeectlError::new(
                ErrorKind::WorkingCopyInconsistent,
                "the working copy record is incomplete",
            )
        })?;
    let backend = Backend::parse(&backend).ok_or_else(|| {
        GeectlError::new(
            ErrorKind::WorkingCopyInconsistent,
            format!("the working copy backend is not obs or git: {backend:?}"),
        )
    })?;
    // The scmsync keys are optional: a checkout recorded
    // before they existed opens with neither, and the submit
    // defaults fall back to the target's default branch.
    // The mtimes key is optional: a checkout recorded before
    // mtimes existed opens with an empty record, and a malformed
    // value is an inconsistent checkout, not a silent skip.
    let mtimes = match git_config_get(dir, "mtimes")? {
        None => Vec::new(),
        Some(encoded) => decode_mtimes(&encoded)?,
    };
    // The record keeps the base as two keys (`base-rev` /
    // `base-srcmd5`); the struct reads them as one base: an OBS
    // revision with its md5, or a git head SHA.
    let base = match backend {
        Backend::Obs => Base::Obs {
            rev: base_rev,
            srcmd5: base_srcmd5,
        },
        Backend::Git => Base::Git { head: base_rev },
    };
    let mut working_copy = WorkingCopy {
        root: dir.to_path_buf(),
        project,
        package,
        apiurl,
        backend,
        base,
        mtimes,
        scmsync_url: git_config_get(dir, "scmsync-url")?,
        scmsync_branch: git_config_get(dir, "scmsync-branch")?.filter(|branch| !branch.is_empty()),
        pr_ref: git_config_get(dir, "pr-ref")?.filter(|value| !value.is_empty()),
        pr_head_repo: git_config_get(dir, "pr-head-repo")?.filter(|value| !value.is_empty()),
        pr_head_branch: git_config_get(dir, "pr-head-branch")?.filter(|value| !value.is_empty()),
    };
    if backend == Backend::Obs {
        let root = root_commit(dir)?;
        let message = root_message(dir, &root)?;
        let (rev, srcmd5) = parse_base_message(&message).ok_or_else(|| {
            GeectlError::new(
                ErrorKind::WorkingCopyInconsistent,
                "the working copy root commit is not a geectl base commit",
            )
        })?;
        if working_copy.base.as_obs() != Some((rev.as_str(), srcmd5.as_str())) {
            if heal {
                git_config_set(dir, "base-rev", &rev)?;
                git_config_set(dir, "base-srcmd5", &srcmd5)?;
            }
            working_copy.base = Base::Obs { rev, srcmd5 };
        }
    }
    Ok(working_copy)
}

/// The root commit of the checkout in `dir`: the one whose message
/// parses as a geectl base commit. A history with two roots (a
/// manual merge in the working copy) does not pick one arbitrarily:
/// no parsing root, or more than one, is an inconsistent working
/// copy.
pub(crate) fn root_commit(dir: &Path) -> Result<String, GeectlError> {
    let out = record_git(dir, "rev-list", &["--max-parents=0", "HEAD"])?;
    let roots: Vec<&str> = out
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();
    if roots.is_empty() {
        return Err(GeectlError::new(
            ErrorKind::WorkingCopyInconsistent,
            "the working copy has no commits",
        ));
    }
    let mut found: Vec<String> = Vec::new();
    for root in &roots {
        let message = root_message(dir, root)?;
        if parse_base_message(&message).is_some() {
            found.push((*root).to_string());
        }
    }
    match found.len() {
        1 => Ok(found.into_iter().next().unwrap()),
        0 => Err(GeectlError::new(
            ErrorKind::WorkingCopyInconsistent,
            "the working copy root commit is not a geectl base commit",
        )),
        _ => Err(GeectlError::new(
            ErrorKind::WorkingCopyInconsistent,
            "the working copy has more than one root commit that parses as a geectl base commit",
        )),
    }
}

/// The base coordinates from a root commit message
/// (`geectl base <rev> <srcmd5>`). `None` when the message is not a
/// base message.
pub(crate) fn parse_base_message(message: &str) -> Option<(String, String)> {
    let rest = message.trim().strip_prefix("geectl base ")?;
    let mut parts = rest.split_whitespace();
    let rev = parts.next()?.to_string();
    let srcmd5 = parts.next()?.to_string();
    if parts.next().is_some() {
        return None;
    }
    Some((rev, srcmd5))
}

/// The root commit message for the repository in `dir`.
pub(crate) fn root_message(dir: &Path, root: &str) -> Result<String, GeectlError> {
    record_git(dir, "log", &["-1", "--format=%B", root])
}

/// Read one `geectl.*` config key. `Ok(None)` when the key is not
/// set (a missing key is silent on stderr); a stderr on failure
/// means the config itself is broken, and that is an error.
pub(crate) fn git_config_get(dir: &Path, key: &str) -> Result<Option<String>, GeectlError> {
    let (success, stdout, stderr) = record_git_status(
        dir,
        "config",
        &["--local", "--get", &format!("geectl.{key}")],
    )?;
    if success {
        Ok(Some(stdout.trim_end_matches('\n').to_string()))
    } else if stderr.trim().is_empty() {
        Ok(None)
    } else {
        Err(record_git_error("config", stderr.as_bytes()))
    }
}

/// Write one `geectl.*` config key. Values never carry newlines:
/// the record stays one line per key.
pub(crate) fn git_config_set(dir: &Path, key: &str, value: &str) -> Result<(), GeectlError> {
    if value.contains(['\n', '\r']) {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!("geectl.{key} value must not contain a newline"),
        ));
    }
    record_git(dir, "config", &["--local", &format!("geectl.{key}"), value])?;
    Ok(())
}

/// Encode mtimes as one record line: `name=secs.nanos` entries
/// joined by `,`. The record stays one line per key
/// (`git_config_set` refuses newlines), so the name escapes the
/// structural characters: `%` → `%25`, `,` → `%2C`, `=` →
/// `%3D`, and any control character → `%XX`. Anything else —
/// including `/` for files in subdirectories — is verbatim.
pub(crate) fn encode_mtimes(mtimes: &[FileMtime]) -> String {
    mtimes
        .iter()
        .map(|mtime| {
            format!(
                "{}={}.{}",
                escape_mtime_name(&mtime.name),
                mtime.secs,
                mtime.nanos
            )
        })
        .collect::<Vec<_>>()
        .join(",")
}

fn escape_mtime_name(name: &str) -> String {
    let mut escaped = String::new();
    for ch in name.chars() {
        match ch {
            '%' => escaped.push_str("%25"),
            ',' => escaped.push_str("%2C"),
            '=' => escaped.push_str("%3D"),
            c if c.is_control() => escaped.push_str(&format!("%{:02X}", c as u32)),
            c => escaped.push(c),
        }
    }
    escaped
}

/// Decode a record line written by `encode_mtimes`. A value that
/// does not parse is an inconsistent checkout: the record is
/// corrupt, and a guessed record would be worse than a refusal.
fn decode_mtimes(encoded: &str) -> Result<Vec<FileMtime>, GeectlError> {
    let malformed = || {
        GeectlError::new(
            ErrorKind::WorkingCopyInconsistent,
            "the working copy mtimes record is malformed",
        )
    };
    if encoded.is_empty() {
        return Ok(Vec::new());
    }
    let mut mtimes = Vec::new();
    for entry in encoded.split(',') {
        let (name, stamp) = entry.split_once('=').ok_or_else(malformed)?;
        let (secs, nanos) = stamp.split_once('.').ok_or_else(malformed)?;
        let secs: u64 = secs.parse().map_err(|_| malformed())?;
        let nanos: u32 = nanos.parse().map_err(|_| malformed())?;
        mtimes.push(FileMtime {
            name: unescape_mtime_name(name).ok_or_else(malformed)?,
            secs,
            nanos,
        });
    }
    Ok(mtimes)
}

fn unescape_mtime_name(escaped: &str) -> Option<String> {
    let bytes = escaped.as_bytes();
    let mut name = String::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = escaped.get(i + 1..i + 3)?;
            let byte = u8::from_str_radix(hex, 16).ok()?;
            // The escape only ever encodes ASCII, so a decoded
            // byte is a char by construction.
            name.push(byte as char);
            i += 3;
        } else {
            // `name` is UTF-8: advance one char, not one byte.
            let ch = escaped[i..].chars().next()?;
            name.push(ch);
            i += ch.len_utf8();
        }
    }
    Some(name)
}

/// The git binary's fixed timeout for the record read path, as in
/// `working_copy::GIT_TIMEOUT`: generous, since a local operation
/// never should take this long.
const RECORD_GIT_TIMEOUT: Duration = Duration::from_secs(300);

/// Environment variables scrubbed from every record git call.
/// Mirrors `working_copy::GIT_ENV_SCRUB`: a caller's `GIT_DIR`,
/// `GIT_WORK_TREE`, or `GIT_INDEX_FILE` would redirect the call at
/// another repository, and a `GIT_CONFIG_*` would inject config.
/// Keep in sync with that list.
const RECORD_GIT_ENV_SCRUB: &[&str] = &[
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

/// The outcome of one record git run: whether it succeeded and its
/// captured output.
struct RecordGitOutput {
    success: bool,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

/// Build the `git` command for the record read path: the fixed `-c`
/// flags, the scrubbed environment, and the fixed environment, as
/// in `working_copy::git_command`. No signing and no line-ending
/// conversion, no hooks, no color, and `LC_ALL=C` so error text
/// classifies in English.
fn record_git_command(dir: &Path, subcommand: &str, args: &[&str]) -> Command {
    let mut cmd = Command::new("git");
    cmd.arg("-c")
        .arg("commit.gpgsign=false")
        .arg("-c")
        .arg("core.autocrlf=false")
        .arg("-c")
        .arg("protocol.ext.allow=never")
        .arg("-c")
        .arg("core.hooksPath=/dev/null")
        .arg("-c")
        .arg("color.ui=false")
        .arg(subcommand)
        .args(args);
    cmd.current_dir(dir);
    for key in RECORD_GIT_ENV_SCRUB {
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
    cmd
}

/// Run `git` in `dir` with `subcommand` and `args`, with a fixed
/// environment and a fixed timeout. Mirrors
/// `working_copy::run_git_inner`: the pipes are drained on reader
/// threads while the main thread polls, and a spawn failure maps to
/// `NoGit` / `InternalError` the same way.
fn record_run_git(
    dir: &Path,
    subcommand: &str,
    args: &[&str],
) -> Result<RecordGitOutput, GeectlError> {
    if !dir.is_dir() {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!("git working directory does not exist: {}", dir.display()),
        ));
    }
    let mut cmd = record_git_command(dir, subcommand, args);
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
    let stdout_thread = child.stdout.take().map(|mut out| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = out.read_to_end(&mut buf);
            buf
        })
    });
    let stderr_thread = child.stderr.take().map(|mut err| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = err.read_to_end(&mut buf);
            buf
        })
    });
    let deadline = Instant::now() + RECORD_GIT_TIMEOUT;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let stdout = stdout_thread
                    .map(|thread| thread.join().unwrap_or_default())
                    .unwrap_or_default();
                let stderr = stderr_thread
                    .map(|thread| thread.join().unwrap_or_default())
                    .unwrap_or_default();
                return Ok(RecordGitOutput {
                    success: status.success(),
                    stdout,
                    stderr,
                });
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(GeectlError::new(
                        ErrorKind::Timeout,
                        format!(
                            "git {subcommand} timed out after {} seconds",
                            RECORD_GIT_TIMEOUT.as_secs()
                        ),
                    ));
                }
                std::thread::sleep(Duration::from_millis(5));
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
fn record_classify_git_failure(stderr: &str) -> ErrorKind {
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

/// The error for a failed record git run, from its bounded stderr.
/// Mirrors `working_copy::git_error`.
fn record_git_error(subcommand: &str, stderr: &[u8]) -> GeectlError {
    let text = String::from_utf8_lossy(stderr);
    let bounded: String = text.chars().take(2048).collect();
    let message = if bounded.trim().is_empty() {
        format!("git {subcommand} failed")
    } else {
        format!("git {subcommand} failed: {}", bounded.trim())
    };
    GeectlError::new(record_classify_git_failure(&text), message)
}

/// Run `git` and return its stdout as text. A non-zero exit is an
/// error carrying the subcommand and the bounded stderr.
fn record_git(dir: &Path, subcommand: &str, args: &[&str]) -> Result<String, GeectlError> {
    let output = record_run_git(dir, subcommand, args)?;
    if output.success {
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    } else {
        Err(record_git_error(subcommand, &output.stderr))
    }
}

/// Run `git` and return whether it succeeded with its stdout and
/// stderr as text. A spawn failure is an error; a non-zero exit is
/// reported through the success flag, so the caller can tell a
/// missing key from a broken config.
fn record_git_status(
    dir: &Path,
    subcommand: &str,
    args: &[&str],
) -> Result<(bool, String, String), GeectlError> {
    let output = record_run_git(dir, subcommand, args)?;
    Ok((
        output.success,
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mtimes_encode_decode_round_trips() {
        let mtimes = vec![
            FileMtime {
                name: "a,b".to_string(),
                secs: 1,
                nanos: 2,
            },
            FileMtime {
                name: "a=b".to_string(),
                secs: 3,
                nanos: 4,
            },
            FileMtime {
                name: "a%b".to_string(),
                secs: 5,
                nanos: 6,
            },
            FileMtime {
                name: "sub/dir/file".to_string(),
                secs: 7,
                nanos: 8,
            },
            FileMtime {
                name: "plain".to_string(),
                secs: 9,
                nanos: 0,
            },
        ];
        assert_eq!(decode_mtimes(&encode_mtimes(&mtimes)).unwrap(), mtimes);
        assert_eq!(decode_mtimes("").unwrap(), Vec::<FileMtime>::new());
        assert_eq!(encode_mtimes(&[]), "");
        assert!(decode_mtimes("bogus").is_err());
        assert!(decode_mtimes("a=1").is_err());
        assert!(decode_mtimes("a=1.x").is_err());
    }
}
