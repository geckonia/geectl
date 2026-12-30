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
//! --local`). They run through the shared runner in `git_runner`:
//! the same fixed flags, scrubbed environment, spawn-error mapping,
//! pipe draining, and timeout as `working_copy`. The `open_read`
//! tests pin the read path end to end.

use crate::error::{ErrorKind, GeectlError};
use crate::git_runner::{git_error, run_git};
use crate::url::sanitize_url_for_error;
use std::path::{Path, PathBuf};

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
///
/// An OBS package with no revision yet (newly created, checked
/// out empty so its first files commit as revision 1) is the
/// `Obs` variant with both fields empty: the same empty pair the
/// checkout record stores. The variant set is the 0.5 public
/// shape, so a downstream exhaustive match keeps compiling
/// across the 0.5 line; `is_obs_empty` and `as_obs` judge the
/// empty pair, never a bare field read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Base {
    /// An OBS revision: the revision number and its source md5,
    /// both empty when the package has no revision yet.
    Obs { rev: String, srcmd5: String },
    /// A git head SHA.
    Git { head: String },
}

impl Base {
    /// The OBS revision and source md5, when this base carries
    /// one: `None` for a git base and for an OBS package with no
    /// revision yet.
    pub fn as_obs(&self) -> Option<(&str, &str)> {
        match self {
            Base::Obs { rev, srcmd5 } if !(rev.is_empty() && srcmd5.is_empty()) => {
                Some((rev, srcmd5))
            }
            Base::Obs { .. } | Base::Git { .. } => None,
        }
    }

    /// The base of an OBS package with no revision yet.
    pub fn obs_empty() -> Self {
        Base::Obs {
            rev: String::new(),
            srcmd5: String::new(),
        }
    }

    /// Whether this is an OBS package with no revision yet.
    pub fn is_obs_empty(&self) -> bool {
        matches!(self, Base::Obs { rev, srcmd5 } if rev.is_empty() && srcmd5.is_empty())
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
    /// (both null when the package has no revision yet) or
    /// `{"kind": "git", "head"}`.
    pub fn to_json(&self) -> serde_json::Value {
        match self {
            Base::Obs { .. } if self.is_obs_empty() => serde_json::json!({
                "kind": "obs",
                "rev": null,
                "srcmd5": null,
            }),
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
    /// revision number for an OBS base (`none` when the package
    /// has no revision yet), the head SHA for a git one.
    pub fn display(&self) -> &str {
        match self {
            Base::Obs { .. } if self.is_obs_empty() => "none",
            Base::Obs { rev, .. } => rev,
            Base::Git { head } => head,
        }
    }

    /// The root-commit message an OBS base synthesizes
    /// (`geectl base <rev> <srcmd5>`, or `geectl base none` when
    /// the package has no revision yet). `None` for a git base,
    /// whose root is a real commit, never synthesized.
    pub(crate) fn root_message(&self) -> Option<String> {
        match self {
            Base::Obs { .. } if self.is_obs_empty() => Some("geectl base none".to_string()),
            Base::Obs { rev, srcmd5 } => Some(format!("geectl base {rev} {srcmd5}")),
            Base::Git { .. } => None,
        }
    }
}

/// One checked-out package: its root, its coordinates, and its base.
#[derive(Clone, PartialEq, Eq)]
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

// Manual Debug: the apiurl and the recorded scmsync URL can
// embed credentials, and logging a working copy must not leak
// them. The fields keep the recorded spelling; only the Debug
// form strips the userinfo, like every error naming a URL.
impl std::fmt::Debug for WorkingCopy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WorkingCopy")
            .field("root", &self.root)
            .field("project", &self.project)
            .field("package", &self.package)
            .field("apiurl", &sanitize_url_for_error(&self.apiurl))
            .field("backend", &self.backend)
            .field("base", &self.base)
            .field("mtimes", &self.mtimes)
            .field(
                "scmsync_url",
                &self.scmsync_url.as_deref().map(sanitize_url_for_error),
            )
            .field("scmsync_branch", &self.scmsync_branch)
            .field("pr_ref", &self.pr_ref)
            .field("pr_head_repo", &self.pr_head_repo)
            .field("pr_head_branch", &self.pr_head_branch)
            .finish()
    }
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
                    sanitize_url_for_error(&self.apiurl),
                    sanitize_url_for_error(apiurl)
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
    let (is_repo, _, _, _) = record_git_status(dir, "rev-parse", &["--git-dir"])?;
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
    let config = git_config_read_all(dir)?;
    let get = |key: &str| config.get(key).map(|value| (*value).to_owned());
    let values = CONFIG_KEYS.map(get);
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
    let [apiurl, project, package, backend, base_rev, base_srcmd5] = values.map(Option::unwrap);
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
    let mtimes = match config.get("mtimes") {
        None => Vec::new(),
        Some(encoded) => decode_mtimes(encoded)?,
    };
    // A git base carries no md5: the record writes an empty
    // `base-srcmd5` for one, so a non-empty value pairs a git
    // backend with an OBS base and the record is inconsistent.
    if backend == Backend::Git && !base_srcmd5.is_empty() {
        return Err(GeectlError::new(
            ErrorKind::WorkingCopyInconsistent,
            format!(
                "the working copy record pairs a git backend with a base srcmd5: {base_srcmd5:?}"
            ),
        ));
    }
    // The record keeps the base as two keys (`base-rev` /
    // `base-srcmd5`); the struct reads them as one base: an OBS
    // revision with its md5, an OBS package with no revision yet
    // (both keys empty), or a git head SHA. A record with only
    // one of the pair empty reads as the pair it carries; the
    // root-commit check below heals it to the root's base.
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
        scmsync_url: get("scmsync-url"),
        scmsync_branch: get("scmsync-branch").filter(|branch| !branch.is_empty()),
        pr_ref: get("pr-ref").filter(|value| !value.is_empty()),
        pr_head_repo: get("pr-head-repo").filter(|value| !value.is_empty()),
        pr_head_branch: get("pr-head-branch").filter(|value| !value.is_empty()),
    };
    if backend == Backend::Obs {
        let root = root_commit(dir)?;
        let message = root_message(dir, &root)?;
        let root_base = parse_base_message(&message).ok_or_else(|| {
            GeectlError::new(
                ErrorKind::WorkingCopyInconsistent,
                "the working copy root commit is not a geectl base commit",
            )
        })?;
        if working_copy.base != root_base {
            if heal {
                let (rev, srcmd5) = match &root_base {
                    Base::Obs { rev, srcmd5 } => (rev.as_str(), srcmd5.as_str()),
                    Base::Git { .. } => ("", ""),
                };
                git_config_set(dir, "base-rev", rev)?;
                git_config_set(dir, "base-srcmd5", srcmd5)?;
            }
            working_copy.base = root_base;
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

/// The base from a root commit message (`geectl base <rev>
/// <srcmd5>`, or `geectl base none` for a package with no
/// revision yet). `None` when the message is not a base message.
pub(crate) fn parse_base_message(message: &str) -> Option<Base> {
    let rest = message.trim().strip_prefix("geectl base ")?;
    let mut parts = rest.split_whitespace();
    let rev = parts.next()?;
    match parts.next() {
        None if rev == "none" => Some(Base::obs_empty()),
        Some(srcmd5) if rev != "none" && parts.next().is_none() => Some(Base::Obs {
            rev: rev.to_string(),
            srcmd5: srcmd5.to_string(),
        }),
        _ => None,
    }
}

/// The root commit message for the repository in `dir`.
pub(crate) fn root_message(dir: &Path, root: &str) -> Result<String, GeectlError> {
    record_git(dir, "log", &["-1", "--format=%B", root])
}

/// Read every `geectl.*` config key in one `git config` call:
/// the NUL-delimited `--get-regexp` output as a map. Like
/// `--get`, the last value wins when a key is set more than
/// once, and only NUL separates records, so a value carrying
/// newlines cannot inject a key. A failure is an error — the same
/// rule as `git_config_get` — except exit 1, which is how
/// `--get-regexp` reports no match: a repo with no `geectl.*` key
/// simply yields an empty map, even when the invocation writes
/// trace output to stderr.
fn git_config_read_all(
    dir: &Path,
) -> Result<std::collections::HashMap<String, String>, GeectlError> {
    let (success, code, stdout, stderr) = record_git_status(
        dir,
        "config",
        &["--local", "--null", "--get-regexp", r"^geectl\.[^.]+$"],
    )?;
    if !success && code != Some(1) {
        return Err(git_error("config", stderr.as_bytes()));
    }
    // Like --get, keep the last value; only NUL separates records.
    let mut config = std::collections::HashMap::new();
    for entry in stdout.split_terminator('\0') {
        let (key, value) = entry.split_once('\n').unwrap_or((entry, ""));
        if let Some(key) = key.strip_prefix("geectl.") {
            config.insert(key.to_owned(), value.trim_end_matches('\n').to_owned());
        }
    }
    Ok(config)
}

/// Read one `geectl.*` config key. `Ok(None)` when the key is not
/// set: `git config --get` exits 1 for a missing key, whatever
/// trace output lands on stderr. Any other failure means the
/// config itself is broken, and that is an error.
pub(crate) fn git_config_get(dir: &Path, key: &str) -> Result<Option<String>, GeectlError> {
    let (success, code, stdout, stderr) = record_git_status(
        dir,
        "config",
        &["--local", "--get", &format!("geectl.{key}")],
    )?;
    if success {
        Ok(Some(stdout.trim_end_matches('\n').to_string()))
    } else if code == Some(1) {
        Ok(None)
    } else {
        Err(git_error("config", stderr.as_bytes()))
    }
}

/// Unset one `geectl.*` config key. `Ok(())` whether the key was
/// set or already absent: `--unset-all` exits 5 for a missing key.
/// Any other failure means the config itself is broken, and that
/// is an error. `--unset-all`, not `--unset`: these keys are
/// singletons, and `--unset` exits 5 on a duplicated key while
/// leaving every value in place — a duplicated handle would
/// survive the clear while its provenance went away. `--unset-all`
/// removes every value, and exits 5 only when the key is absent.
pub(crate) fn git_config_unset(dir: &Path, key: &str) -> Result<(), GeectlError> {
    let (success, code, _, stderr) = record_git_status(
        dir,
        "config",
        &["--local", "--unset-all", &format!("geectl.{key}")],
    )?;
    if success || code == Some(5) {
        Ok(())
    } else {
        Err(git_error("config", stderr.as_bytes()))
    }
}

/// Read several `geectl.*` config keys in one `git config` call:
/// one entry per requested key, in order, `None` for a missing
/// key. The read goes through the shared record reader, so the
/// three provenance keys cost one invocation, not three.
pub(crate) fn git_config_get_many<const N: usize>(
    dir: &Path,
    keys: [&str; N],
) -> Result<[Option<String>; N], GeectlError> {
    let config = git_config_read_all(dir)?;
    Ok(keys.map(|key| config.get(key).map(|value| (*value).to_owned())))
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

/// Run `git` and return its stdout as text. A non-zero exit is an
/// error carrying the subcommand and the bounded stderr.
fn record_git(dir: &Path, subcommand: &str, args: &[&str]) -> Result<String, GeectlError> {
    let output = run_git(dir, subcommand, args, &[])?;
    if output.success {
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    } else {
        Err(git_error(subcommand, &output.stderr))
    }
}

/// Run `git` and return whether it succeeded, its exit code,
/// and its stdout and stderr as text. A spawn failure is an error;
/// a non-zero exit is reported through the success flag and the
/// code, so the caller can tell a missing key from a broken
/// config: `git config --get` exits 1 for a missing key and 128
/// for a broken config, whatever trace output lands on stderr.
pub(crate) fn record_git_status(
    dir: &Path,
    subcommand: &str,
    args: &[&str],
) -> Result<(bool, Option<i32>, String, String), GeectlError> {
    let output = run_git(dir, subcommand, args, &[])?;
    Ok((
        output.success,
        output.code,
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

    #[test]
    fn base_public_shape_stays_the_two_05_variants() {
        // The 0.5 public shape: a downstream exhaustive match
        // over Obs/Git compiles unchanged, and the empty package
        // reads through the judging accessors, not a new variant.
        fn kind(base: &Base) -> &'static str {
            match base {
                Base::Obs { .. } => "obs",
                Base::Git { .. } => "git",
            }
        }
        let empty = Base::obs_empty();
        assert_eq!(kind(&empty), "obs");
        assert!(empty.is_obs_empty());
        assert_eq!(empty.as_obs(), None);
        assert_eq!(empty.display(), "none");
        assert_eq!(
            empty.to_json(),
            serde_json::json!({"kind": "obs", "rev": null, "srcmd5": null})
        );
        let landed = Base::Obs {
            rev: "1".to_string(),
            srcmd5: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
        };
        assert!(!landed.is_obs_empty());
        assert_eq!(
            landed.as_obs(),
            Some(("1", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"))
        );
    }

    #[test]
    fn parse_base_message_reads_the_empty_base() {
        assert_eq!(
            parse_base_message("geectl base none\n"),
            Some(Base::obs_empty())
        );
        assert_eq!(
            parse_base_message("geectl base 1 aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"),
            Some(Base::Obs {
                rev: "1".to_string(),
                srcmd5: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
            })
        );
        assert_eq!(parse_base_message("geectl base none aaaa\n"), None);
        assert_eq!(parse_base_message("geectl base 1\n"), None);
        assert_eq!(parse_base_message("a user commit\n"), None);
    }

    #[test]
    fn working_copy_debug_redacts_recorded_url_userinfo() {
        // The recorded scmsync URL (and the apiurl) can embed
        // credentials; Debug must never print them, while the
        // fields themselves keep the recorded spelling.
        let wc = WorkingCopy {
            root: PathBuf::from("/tmp/pkg"),
            project: "home:alice".to_string(),
            package: "foo".to_string(),
            apiurl: "https://user:S3CRET-TOKEN@api.opensuse.org".to_string(),
            backend: Backend::Git,
            base: Base::Git {
                head: "a".repeat(40),
            },
            mtimes: Vec::new(),
            scmsync_url: Some(
                "https://user:S3CRET-TOKEN@src.opensuse.org/pool/foo.git#main".to_string(),
            ),
            scmsync_branch: Some("main".to_string()),
            pr_ref: None,
            pr_head_repo: None,
            pr_head_branch: None,
        };
        let debug = format!("{wc:?}");
        assert!(!debug.contains("S3CRET-TOKEN"), "{debug}");
        assert!(debug.contains("https://api.opensuse.org"), "{debug}");
        assert!(
            debug.contains("https://src.opensuse.org/pool/foo.git#main"),
            "{debug}"
        );
    }
}
