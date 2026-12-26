//! The `.changes` target: where the target snapshot comes from, and
//! how it resolves from context.
//!
//! The target names the baseline a `.changes` comparison runs
//! against: an OBS project/package, a git ref in the checkout, or a
//! directory holding the target's files. `validate` takes the
//! resolved target as arguments; this module resolves it, so the
//! precedence lives in one place and no caller re-derives it.
//!
//! Precedence:
//!
//! 1. An explicitly named target wins.
//! 2. A branched `.osc` checkout's link origin, or its committed
//!    copy (`.osc/sources`) when it links nothing.
//! 3. The OBS target of a geectl working copy, when it names
//!    another project.
//! 4. A geectl working copy: its upstream ref when git-backed, else
//!    its first commit; with no commit yet, the OBS target from
//!    step 3 stands in.
//! 5. A plain git checkout's upstream ref.
//!
//! `resolve_changelog_target_server` is the directory-less half of
//! the same precedence — the link origin, then the supplied devel —
//! for a caller with no checkout, the worktree-less daemon, which
//! holds both inputs already. Where the leaf fails closed, the
//! variant returns `None`: with no checkout there is no GitRef or
//! directory to fall back to, and no other project means no target.
//!
//! No step resolves, no target: the resolution fails closed
//! (`InvalidInput`, exit 2), never targetless-green. A read that
//! cannot be told apart from a new package (the package missing on
//! OBS) falls back, never fails; any other read failure aborts the
//! resolution instead of resolving from the checkout's own history.
//! The one exception is an inconsistent working copy: a root that
//! is not a geectl base commit keeps `WorkingCopyInconsistent`
//! (exit 27) instead of `InvalidInput`.

use crate::checkout_record::{git_config_get, root_commit};
use crate::error::{ErrorKind, GeectlError};
use crate::git_runner::{run_git, upstream_abbrev_ref};
use crate::obs::ObsClient;
use crate::obs_name::{spelling_key, valid_obs_name};
use std::path::{Path, PathBuf};

/// Where the target snapshot comes from: an OBS project/package,
/// a git ref in the checkout, or a directory holding the target's
/// files. Exactly one source; the three spell the same comparison
/// against three baselines, named by `--target-project` /
/// `--target-package`, `--target-git-ref` and `--target-dir`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    Obs((String, String)),
    GitRef(String),
    Dir(PathBuf),
}

/// Validate the explicit target flags: exactly one source, or none.
/// `--target-project` and `--target-package` go together; the three
/// sources refuse each other.
pub fn resolve_target(
    target_project: Option<String>,
    target_package: Option<String>,
    target_git_ref: Option<String>,
    target_dir: Option<PathBuf>,
) -> Result<Option<Target>, GeectlError> {
    // An explicitly named target must name something: an empty
    // project, package or ref names no target at all, and an
    // explicit directory must exist, so a typo fails here instead
    // of printing the missing path and exiting 0.
    for (flag, value) in [
        ("--target-project", target_project.as_deref()),
        ("--target-package", target_package.as_deref()),
        ("--target-git-ref", target_git_ref.as_deref()),
    ] {
        if value.is_some_and(|value| value.trim().is_empty()) {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("{flag} must not be empty"),
            ));
        }
    }
    if let Some(dir) = &target_dir
        && !dir.is_dir()
    {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!("--target-dir is not a directory: {}", dir.display()),
        ));
    }
    match (target_project, target_package, target_git_ref, target_dir) {
        (Some(project), Some(package), None, None) => Ok(Some(Target::Obs((project, package)))),
        (None, None, Some(git_ref), None) => Ok(Some(Target::GitRef(git_ref))),
        (None, None, None, Some(dir)) => Ok(Some(Target::Dir(dir))),
        (None, None, None, None) => Ok(None),
        (Some(_), None, None, None) | (None, Some(_), None, None) => Err(GeectlError::new(
            ErrorKind::InvalidInput,
            "--target-project and --target-package go together: pass both or neither",
        )),
        _ => Err(GeectlError::new(
            ErrorKind::InvalidInput,
            "--target-project/--target-package, --target-git-ref and --target-dir are three ways to name the target: pass exactly one",
        )),
    }
}

/// Resolve the `.changes` target for the package in `dir`, following
/// the precedence in the module docs. The already-resolved explicit
/// target wins; the rest reads the checkout (git config, `.osc`
/// files, upstream, root commit) and the OBS instance (link origin,
/// devel project). Reads the instance; nothing filed.
pub fn resolve_changelog_target(
    client: &ObsClient<'_>,
    dir: &Path,
    explicit: Option<Target>,
) -> Result<Target, GeectlError> {
    // An explicitly named target wins.
    if let Some(target) = explicit {
        return Ok(target);
    }
    // A branched .osc checkout compares against its link origin, not
    // the committed copy: after one osc commit the committed copy is
    // the branch's own, so a rename already committed would compare
    // clean. Only a direct commit (no link origin) counts against
    // the committed copy. This runs before any git call: a pure
    // .osc checkout resolves without git, and without a git binary
    // on PATH.
    if let Some(version) = osc_store_version(dir)? {
        return osc_target(client, dir, version);
    }
    let in_repo = in_git_repo(dir)?;
    let own = git_config(dir, in_repo, "project")?;
    // The OBS target for a geectl working copy, when it names
    // another project than the checkout's own.
    let obs_target = match &own {
        Some(own) => {
            let package = package_name(dir, in_repo)?;
            obs_target(client, own, &package)?
        }
        None => None,
    };
    if let Some((project, package)) = &obs_target
        && Some(project) != own.as_ref()
    {
        return Ok(Target::Obs((project.clone(), package.clone())));
    }
    if own.is_some() {
        let backend = git_config(dir, in_repo, "backend")?;
        return working_copy_target(dir, backend.as_deref(), &obs_target);
    }
    // A plain git checkout compares against its upstream, which must
    // exist: a checkout with no upstream — or a directory that is
    // no checkout at all — has no target to compare against. A
    // configured upstream that cannot be resolved is a lookup
    // failure and refuses instead of reading as no upstream.
    if in_repo && let Some(upstream) = git_upstream(dir)? {
        return Ok(Target::GitRef(upstream));
    }
    Err(no_target_for(dir, in_repo))
}

/// The local-only half of [`resolve_changelog_target`]: the
/// precedence steps that need no server — the explicit target,
/// then a plain git checkout's upstream ref. Returns `Some` when
/// a local step resolves, `None` when only a server step can
/// decide: a `.osc` checkout (its link origin is a server read)
/// or a geectl working copy (its OBS target is a server read, and
/// it precedes the local git ref). The caller builds the client
/// only on `None`, so a plain git checkout resolves with no
/// credentials and no OBS read. A corrupt `.osc` store, or a
/// broken git config, still fails here — local errors need no
/// client to report.
pub fn resolve_changelog_target_local(
    dir: &Path,
    explicit: Option<Target>,
) -> Result<Option<Target>, GeectlError> {
    if let Some(target) = explicit {
        return Ok(Some(target));
    }
    if osc_store_version(dir)?.is_some() {
        return Ok(None);
    }
    let in_repo = in_git_repo(dir)?;
    if git_config(dir, in_repo, "project")?.is_some() {
        return Ok(None);
    }
    if !in_repo {
        return Err(no_target_for(dir, in_repo));
    }
    match git_upstream(dir)? {
        Some(upstream) => Ok(Some(Target::GitRef(upstream))),
        None => Err(no_target_for(dir, in_repo)),
    }
}

/// No resolvable target for `dir`: fail closed (`InvalidInput`,
/// exit 2), never targetless-green. The reason names the fix; a
/// checkout git cannot read is told apart from a directory that
/// is no checkout at all.
fn no_target_for(dir: &Path, in_repo: bool) -> GeectlError {
    no_target(if in_repo {
        "no target to compare the .changes against - pass --target-git-ref <target-remote>/<branch> for a git checkout with no upstream"
    } else if dir.join(".git").symlink_metadata().is_ok() {
        "no target to compare the .changes against - the directory's git checkout could not be read: pass --target-project <project> --target-package <package>, --target-git-ref <target-remote>/<branch>, or --target-dir <path>"
    } else {
        "no target to compare the .changes against - the directory is not a git checkout: pass --target-project <project> --target-package <package>, --target-git-ref <target-remote>/<branch>, or --target-dir <path>"
    })
}

/// The server half of `resolve_changelog_target`: the OBS precedence
/// with no directory, for a caller that has no checkout — the
/// worktree-less daemon. `own` is the project the checkout would
/// commit to (the daemon's branch project), `package` the branch
/// package, `devel` the already-resolved (devel project, devel
/// package) — `None` when the caller resolved none. Returns the
/// target when the precedence names another project, else `None`:
/// a new package has no other project to compare against, and
/// returning the branch's own project would compare the branch
/// against itself. Reads the instance; nothing filed.
pub fn resolve_changelog_target_server(
    client: &ObsClient<'_>,
    own: &str,
    package: &str,
    devel: Option<(String, String)>,
) -> Result<Option<(String, String)>, GeectlError> {
    // 1. Link origin (leaf step 2/3): a maintenance origin wins.
    let origin = match client.link_target(own, package) {
        Ok(origin) => origin,
        Err(err) if err.status() == Some(404) => None,
        Err(err) => return Err(err),
    };
    if let Some(target) = maintenance_origin(&origin)? {
        return Ok(Some(target));
    }
    // 2. The supplied devel, when it names another project. The
    // devel is an input, never re-read: re-reading `package_meta`
    // would lose the git-index fallback the caller's step-1
    // resolution already applied.
    if let Some((project, package)) = devel {
        validate_server_names(&project, &package)?;
        if project != own {
            return Ok(Some((project, package)));
        }
    }
    // 3. Otherwise None — never origin-or-own.
    Ok(None)
}

/// No resolvable target: fail closed (`InvalidInput`, exit 2 — the
/// skill's `notarget` rc 2), never targetless-green. The reason
/// names the fix.
fn no_target(reason: &str) -> GeectlError {
    GeectlError::new(ErrorKind::InvalidInput, reason.to_string())
}

/// One `geectl.*` config key, read only when `dir` is inside a git
/// work tree: outside one there is no config to read, and the read
/// itself would fail. A broken config inside a repository fails
/// loudly, like every other config read.
fn git_config(dir: &Path, in_repo: bool, key: &str) -> Result<Option<String>, GeectlError> {
    if !in_repo {
        return Ok(None);
    }
    git_config_get(dir, key)
}

/// Whether `dir` is inside a git work tree.
fn in_git_repo(dir: &Path) -> Result<bool, GeectlError> {
    let out = run_git(dir, "rev-parse", &["--git-dir"], &[])?;
    Ok(out.success)
}

/// The package name for `dir`: `geectl.package` when set, else the
/// directory's own name.
fn package_name(dir: &Path, in_repo: bool) -> Result<String, GeectlError> {
    if let Some(package) = git_config(dir, in_repo, "package")? {
        let package = package.trim().to_string();
        if !package.is_empty() {
            return Ok(package);
        }
    }
    let absolute = std::fs::canonicalize(dir).map_err(|err| {
        GeectlError::new(
            ErrorKind::InvalidInput,
            format!("cannot read package directory {}: {err}", dir.display()),
        )
    })?;
    absolute
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .ok_or_else(|| {
            GeectlError::new(
                ErrorKind::InvalidInput,
                format!("cannot name the package in {}", dir.display()),
            )
        })
}

/// The SR target for a geectl working copy in project `own`: the
/// link origin for maintenance work, else the package's devel
/// project in `openSUSE:Factory`, else the origin or the checkout's
/// own project. A package OBS does not hold yet has no link to
/// read and no devel project to name: that is a new package, and
/// the origin-or-own fallback stands, so the caller still resolves
/// a target `validate` skips.
fn obs_target(
    client: &ObsClient<'_>,
    own: &str,
    package: &str,
) -> Result<Option<(String, String)>, GeectlError> {
    let origin = match client.link_target(own, package) {
        Ok(origin) => origin,
        Err(err) if err.status() == Some(404) => None,
        Err(err) => return Err(err),
    };
    // Maintenance work: the branched update project is the target.
    if let Some(target) = maintenance_origin(&origin)? {
        return Ok(Some(target));
    }
    match client.package_meta("openSUSE:Factory", package) {
        Ok(meta) => match meta.devel {
            Some((project, package)) => {
                validate_server_names(&project, &package)?;
                Ok(Some((project, package)))
            }
            None => Ok(Some(origin_or_own(origin, own, package)?)),
        },
        Err(err) if err.status() == Some(404) => {
            // Not in Factory by this spelling: Factory may hold the
            // package under another spelling, and resolving to the
            // origin would compare against the wrong baseline.
            if let Some(variant) = spelling_variant(client, package)? {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!(
                        "package {package} is not in openSUSE:Factory, but {variant} is: pass --target-project/--target-package with the right spelling"
                    ),
                ));
            }
            Ok(Some(origin_or_own(origin, own, package)?))
        }
        Err(err) => Err(err),
    }
}

/// The link origin when it names a maintenance project: maintenance
/// work compares against the branched update project. Any other
/// origin — or no origin — leaves the caller to decide: the origin
/// never becomes a target here, so it is not validated either.
fn maintenance_origin(
    origin: &Option<(String, String)>,
) -> Result<Option<(String, String)>, GeectlError> {
    let Some((project, package)) = origin else {
        return Ok(None);
    };
    let is_maintenance = (project.starts_with("openSUSE:") || project.starts_with("SUSE:"))
        && project != "openSUSE:Factory";
    if !is_maintenance {
        return Ok(None);
    }
    validate_server_names(project, package)?;
    Ok(Some((project.clone(), package.clone())))
}

/// The link origin when the server named one -- validated, since
/// server text never becomes a target unvalidated -- else the
/// checkout's own project/package.
fn origin_or_own(
    origin: Option<(String, String)>,
    own: &str,
    package: &str,
) -> Result<(String, String), GeectlError> {
    match origin {
        Some((project, package)) => {
            validate_server_names(&project, &package)?;
            Ok((project, package))
        }
        None => Ok((own.to_string(), package.to_string())),
    }
}

/// The Factory spelling of `package`, when the package list holds
/// one under another spelling (`devel-of.sh`'s `key()`).
/// The guard only fires when it can run: a Factory list that cannot
/// be read because the project does not exist on the instance
/// leaves the fallback to stand; any other list failure fails
/// closed, like `devel-of.sh`'s exit 5.
fn spelling_variant(client: &ObsClient<'_>, package: &str) -> Result<Option<String>, GeectlError> {
    let packages = match client.list_packages("openSUSE:Factory") {
        Ok(packages) => packages,
        // No such project on another instance: the guard cannot
        // run, and the fallback stands. Any other failure fails
        // closed: the meta read just before it already answered,
        // so a list failure here is a failure between two reads of
        // the same instance — never read as a new package.
        Err(err) if err.status() == Some(404) => return Ok(None),
        Err(err) => return Err(err),
    };
    let wanted = spelling_key(package);
    for candidate in packages {
        if candidate != package && spelling_key(&candidate) == wanted {
            return Ok(Some(candidate));
        }
    }
    Ok(None)
}

/// A (project, package) pair the server named must be names at
/// all: a server answer carrying a name outside the OBS shape
/// never becomes a target.
fn validate_server_names(project: &str, package: &str) -> Result<(), GeectlError> {
    for (what, name) in [("project", project), ("package", package)] {
        if !valid_obs_name(name) {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("the server named an invalid {what}: {name:?}"),
            ));
        }
    }
    Ok(())
}

/// An osc package checkout's `.osc/` store layout: 1.0 keeps the
/// pristine copies beside the metadata, in `.osc/` itself; 2.0
/// keeps them under `.osc/sources/`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OscStoreVersion {
    V1,
    V2,
}

impl OscStoreVersion {
    /// The directory holding the store's committed copy.
    fn committed_copy_dir(&self, store_dir: &Path) -> PathBuf {
        match self {
            OscStoreVersion::V1 => store_dir.to_path_buf(),
            OscStoreVersion::V2 => store_dir.join("sources"),
        }
    }
}

/// The `.osc/` store layout for `dir`, when it is an osc package
/// checkout. A store whose version osc does not record, or records
/// a version this leaf does not know, is corrupt: fail closed
/// instead of falling through to the git paths, which would
/// resolve a target from a checkout that is not what it claims.
fn osc_store_version(dir: &Path) -> Result<Option<OscStoreVersion>, GeectlError> {
    let store_dir = dir.join(".osc");
    if !store_dir.is_dir() {
        return Ok(None);
    }
    match read_first_line(&store_dir.join("_osclib_version")).as_deref() {
        Some("1.0") => Ok(Some(OscStoreVersion::V1)),
        Some("2.0") => Ok(Some(OscStoreVersion::V2)),
        Some(other) => Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!(
                "{}: unknown .osc/ format: _osclib_version is {other:?}, expected 1.0 or 2.0; check the package out again with a current osc",
                dir.display()
            ),
        )),
        None => Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!(
                "{}: unknown .osc/ format: no _osclib_version; check the package out again with a current osc",
                dir.display()
            ),
        )),
    }
}

/// A branched `.osc` checkout's target: its link origin, or its
/// committed copy when it links nothing. An unreadable link, or a
/// checkout that names no project or package, has no target to
/// compare against: fail closed. A link read that fails keeps its
/// kind: a transient failure (server, auth, timeout) is not bad
/// input, and automation tells them apart by kind, not message.
fn osc_target(
    client: &ObsClient<'_>,
    dir: &Path,
    version: OscStoreVersion,
) -> Result<Target, GeectlError> {
    let project = read_first_line(&dir.join(".osc").join("_project"));
    let package = read_first_line(&dir.join(".osc").join("_package"));
    let (Some(project), Some(package)) = (project, package) else {
        return Err(no_target(
            "cannot read the checkout's project or package from .osc/_project and .osc/_package",
        ));
    };
    match client.link_target(&project, &package) {
        Ok(Some((project, package))) => {
            validate_server_names(&project, &package)?;
            Ok(Target::Obs((project, package)))
        }
        Ok(None) => {
            let sources = version.committed_copy_dir(&dir.join(".osc"));
            let absolute = std::fs::canonicalize(&sources).map_err(|err| {
                GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!("cannot read target directory {}: {err}", sources.display()),
                )
            })?;
            Ok(Target::Dir(absolute))
        }
        Err(err) => Err(err),
    }
}

/// The first line of a file, trimmed; `None` when the file is
/// missing, unreadable, or blank.
fn read_first_line(path: &Path) -> Option<String> {
    let text = std::fs::read_to_string(path).ok()?;
    let line = text.lines().next()?.trim().to_string();
    if line.is_empty() { None } else { Some(line) }
}

/// The target for a geectl working copy: its upstream ref when
/// git-backed, else its first commit (the checkout); with no
/// commit yet, the OBS target stands in.
fn working_copy_target(
    dir: &Path,
    backend: Option<&str>,
    obs_target: &Option<(String, String)>,
) -> Result<Target, GeectlError> {
    if backend == Some("git") {
        // A git-backed working copy takes no geectl commit: a change
        // goes by git PR, so it compares against the upstream ref
        // like any git checkout, not its first commit (which would
        // count the package's whole history).
        return match git_upstream(dir)? {
            Some(upstream) => Ok(Target::GitRef(upstream)),
            None => Err(no_target(
                "no target to compare the .changes against - pass --target-git-ref <target-remote>/<branch> for a git checkout with no upstream",
            )),
        };
    }
    // Any other backend value is not a working copy this leaf
    // knows: `git` is the git-backed form, `obs` (or an unset
    // backend, from before the key existed) is the committed form,
    // and anything else fails closed instead of silently resolving
    // as the committed form.
    if let Some(backend) = backend
        && backend != "obs"
    {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!("unknown geectl.backend {backend:?}: expected \"git\" or \"obs\""),
        ));
    }
    if !has_commits(dir)? {
        // No commit yet: no committed copy, so the OBS target the
        // checkout commits to stands in (a package the target does
        // not have yet is a new package, and validate skips it).
        return match obs_target {
            Some((project, package)) => Ok(Target::Obs((project.clone(), package.clone()))),
            None => Err(no_target(
                "no target to compare the .changes against - the SR target could not be resolved, pass --target-project/--target-package",
            )),
        };
    }
    // A geectl working copy committed to its own project compares
    // against its first commit (the checkout). A root that is not a
    // geectl base commit, or more than one of them, is an
    // inconsistent working copy: fail closed rather than pick a
    // root arbitrarily.
    Ok(Target::GitRef(root_commit(dir)?))
}

/// The checkout's upstream ref (`@{upstream}`), when it has one.
/// `None` only for a checkout that genuinely has no upstream; a
/// configured upstream that cannot be resolved is a lookup
/// failure and an error, never a silent fall-through to another
/// target.
fn git_upstream(dir: &Path) -> Result<Option<String>, GeectlError> {
    upstream_abbrev_ref(dir)
}

/// Whether the checkout in `dir` has any commit: `HEAD`
/// resolves. (The roots themselves are read once, inside
/// `root_commit`.)
fn has_commits(dir: &Path) -> Result<bool, GeectlError> {
    let out = run_git(dir, "rev-parse", &["--verify", "HEAD"], &[])?;
    Ok(out.success)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::obs::test_support::{FakeHttp, RestoreVar, TestTempDir, basic_credentials};

    const DIRECTORY_FIXTURE: &str = "<directory name=\"foo\" rev=\"3\" vrev=\"1\" srcmd5=\"0123456789abcdef0123456789abcdef\">\
        <entry name=\"foo.spec\" md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" size=\"1234\" mtime=\"1700000000\"/>\
        <entry name=\"foo.changes\" md5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" size=\"567\" mtime=\"1700000001\"/>\
        <entry name=\"_link\"/>\
        <linkinfo project=\"home:Admin\" package=\"foo\"/>\
        </directory>";

    /// A sandbox dir with a fake HOME, so the developer's git
    /// config cannot leak into the fixture. The fake home is
    /// populated and retained BEFORE `HOME` points at it, so no
    /// git child can inherit a path that a later unwind deletes.
    /// The fake home is returned alongside the sandbox dir and
    /// kept alive by the caller: HOME points at it for the whole
    /// test, so dropping it early would leave git children
    /// reading a directory that no longer exists.
    fn sandbox(tag: &str) -> (TestTempDir, TestTempDir, RestoreVar) {
        let home = TestTempDir::new("target-home");
        std::fs::write(
            home.0.join(".gitconfig"),
            "[user]\n\tname = geectl\n\temail = geectl@localhost\n",
        )
        .unwrap();
        // Retain before exposing: the populated home must outlive
        // the test even if an assertion below unwinds.
        home.keep();
        let home_var = RestoreVar::set("HOME", home.0.to_str().unwrap());
        (TestTempDir::new(tag), home, home_var)
    }

    fn git(dir: &Path, args: &[&str]) {
        let status = crate::env::command("git")
            .args([
                "-c",
                "commit.gpgsign=false",
                "-c",
                "tag.gpgsign=false",
                "-c",
                "push.gpgsign=false",
            ])
            .args(args)
            .current_dir(dir)
            .status()
            .unwrap();
        assert!(status.success(), "git {args:?} failed in {}", dir.display());
    }

    fn git_out(dir: &Path, args: &[&str]) -> String {
        let out = crate::env::command("git")
            .args([
                "-c",
                "commit.gpgsign=false",
                "-c",
                "tag.gpgsign=false",
                "-c",
                "push.gpgsign=false",
            ])
            .args(args)
            .current_dir(dir)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {args:?} failed in {}: {}",
            dir.display(),
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    fn commit(dir: &Path, message: &str) {
        git(dir, &["add", "-A"]);
        git(dir, &["commit", "--quiet", "-m", message]);
    }

    fn resolve(client: &ObsClient<'_>, dir: &Path) -> Result<Target, GeectlError> {
        resolve_changelog_target(client, dir, None)
    }

    #[test]
    fn sandbox_keeps_fake_home_alive_for_the_test() {
        let (_dir, fake_home, _home) = sandbox("target-home-kept");
        assert!(fake_home.0.is_dir(), "fake HOME was removed");
        assert!(
            fake_home.0.join(".gitconfig").is_file(),
            "fake HOME lost its .gitconfig"
        );
        assert_eq!(
            crate::env::var("HOME").unwrap(),
            fake_home.0.to_str().unwrap(),
            "HOME does not point at the fake home"
        );
    }

    #[test]
    fn sandbox_keeps_fake_home_gitconfig_readable_after_teardown() {
        // The populated fake home must stay readable after the
        // sandbox scope ends: a git child that captured HOME
        // while the test ran reads the global config after the
        // teardown, and deleting the home would leave #1168's
        // stale-child race open (see the review findings on
        // merged #1172). The scope end IS the teardown, so the
        // read after it only passes when the fixture retained
        // the home.
        let home_path = {
            let (_dir, fake_home, _home) = sandbox("target-home-teardown");
            fake_home.0.clone()
        };
        assert!(
            home_path.join(".gitconfig").is_file(),
            "the kept home's gitconfig survives the teardown"
        );
        let out = crate::env::command("git")
            .args(["config", "--global", "--get", "user.name"])
            .env("HOME", &home_path)
            .output()
            .unwrap();
        assert!(out.status.success(), "git config --global failed");
        assert_eq!(
            String::from_utf8_lossy(&out.stdout).trim(),
            "geectl",
            "the kept home's global user.name is still readable after teardown"
        );
    }

    #[test]
    fn local_resolution_returns_a_plain_git_checkout_upstream() {
        // A clone tracks its origin: the upstream ref resolves
        // with no client at all — the local half takes none.
        let (parent, _home, _home_var) = sandbox("target-local-plain-git");
        let src = TestTempDir::new("target-local-plain-git-src");
        git(&src.0, &["init", "--quiet", "-b", "main"]);
        std::fs::write(src.0.join("foo.spec"), "Name: foo\n").unwrap();
        commit(&src.0, "seed");
        git(
            &parent.0,
            &["clone", "--quiet", src.0.to_str().unwrap(), "pkg"],
        );
        assert_eq!(
            resolve_changelog_target_local(&parent.0.join("pkg"), None).unwrap(),
            Some(Target::GitRef("origin/main".to_string()))
        );
    }

    #[test]
    fn local_resolution_fails_closed_for_a_checkout_without_upstream() {
        let (dir, _home, _home_var) = sandbox("target-local-no-upstream");
        git(&dir.0, &["init", "--quiet", "-b", "main"]);
        std::fs::write(dir.0.join("foo.spec"), "Name: foo\n").unwrap();
        commit(&dir.0, "seed");
        let err = resolve_changelog_target_local(&dir.0, None).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.to_string().contains("no target to compare"),
            "error: {err}"
        );
    }

    #[test]
    fn local_resolution_refuses_a_configured_upstream_that_cannot_resolve() {
        // The clone tracks origin, then the upstream is pointed
        // at a remote that does not exist: `@{upstream}` cannot
        // resolve. That is a lookup failure, not a checkout with
        // no upstream, so the resolution refuses with the lookup
        // failure instead of the no-target refusal.
        let (parent, _home, _home_var) = sandbox("target-local-upstream-lookup");
        let src = TestTempDir::new("target-local-upstream-lookup-src");
        git(&src.0, &["init", "--quiet", "-b", "main"]);
        std::fs::write(src.0.join("foo.spec"), "Name: foo\n").unwrap();
        commit(&src.0, "seed");
        git(
            &parent.0,
            &["clone", "--quiet", src.0.to_str().unwrap(), "pkg"],
        );
        let pkg = parent.0.join("pkg");
        git(
            &pkg,
            &["config", "--local", "branch.main.remote", "nosuchremote"],
        );
        let err = resolve_changelog_target_local(&pkg, None).unwrap_err();
        assert!(
            err.to_string()
                .contains("the checkout's upstream could not be resolved"),
            "refusal names the lookup failure: {err}"
        );
        assert!(
            !err.to_string().contains("no target to compare"),
            "lookup failure is not reported as no target: {err}"
        );
    }

    #[test]
    fn local_resolution_defers_to_the_server_for_an_osc_checkout() {
        let dir = TestTempDir::new("target-local-osc");
        let osc = dir.0.join(".osc");
        std::fs::create_dir_all(osc.join("sources")).unwrap();
        std::fs::write(osc.join("_osclib_version"), "2.0\n").unwrap();
        std::fs::write(osc.join("_project"), "home:bob\n").unwrap();
        std::fs::write(osc.join("_package"), "foo\n").unwrap();
        assert_eq!(resolve_changelog_target_local(&dir.0, None).unwrap(), None);
    }

    #[test]
    fn local_resolution_defers_to_the_server_for_a_geectl_working_copy() {
        let (dir, _home, _home_var) = sandbox("target-local-geectl-wc");
        git(&dir.0, &["init", "--quiet", "-b", "main"]);
        git(
            &dir.0,
            &["config", "--local", "geectl.project", "home:alice"],
        );
        assert_eq!(resolve_changelog_target_local(&dir.0, None).unwrap(), None);
    }

    #[test]
    fn explicit_target_wins_without_touching_the_checkout() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let target = resolve_changelog_target(
            &client,
            Path::new("does-not-exist"),
            Some(Target::Obs((
                "openSUSE:Factory".to_string(),
                "foo".to_string(),
            ))),
        )
        .unwrap();
        assert_eq!(
            target,
            Target::Obs(("openSUSE:Factory".to_string(), "foo".to_string()))
        );
        let target = resolve_changelog_target(
            &client,
            Path::new("does-not-exist"),
            Some(Target::GitRef("origin/main".to_string())),
        )
        .unwrap();
        assert_eq!(target, Target::GitRef("origin/main".to_string()));
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn osc_checkout_resolves_to_its_link_origin() {
        let dir = TestTempDir::new("target-osc-link");
        let osc = dir.0.join(".osc");
        std::fs::create_dir_all(osc.join("sources")).unwrap();
        std::fs::write(osc.join("_osclib_version"), "2.0\n").unwrap();
        std::fs::write(osc.join("_project"), "home:bob\n").unwrap();
        std::fs::write(osc.join("_package"), "foo\n").unwrap();
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:bob/foo",
            DIRECTORY_FIXTURE,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            resolve(&client, &dir.0).unwrap(),
            Target::Obs(("home:Admin".to_string(), "foo".to_string()))
        );
    }

    #[test]
    fn osc_checkout_without_a_link_resolves_to_its_committed_copy() {
        let dir = TestTempDir::new("target-osc-direct");
        let osc = dir.0.join(".osc");
        std::fs::create_dir_all(osc.join("sources")).unwrap();
        std::fs::write(osc.join("_osclib_version"), "2.0\n").unwrap();
        std::fs::write(osc.join("_project"), "home:bob\n").unwrap();
        std::fs::write(osc.join("_package"), "foo\n").unwrap();
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:bob/foo",
            "<directory><entry name=\"foo.spec\"/></directory>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let target = resolve(&client, &dir.0).unwrap();
        assert_eq!(
            target,
            Target::Dir(std::fs::canonicalize(osc.join("sources")).unwrap())
        );
    }

    #[test]
    fn osc_checkout_with_an_unreadable_link_fails_closed() {
        // The link read keeps its kind: a missing package is
        // NotFound (exit 3), not bad input.
        let dir = TestTempDir::new("target-osc-bad-link");
        let osc = dir.0.join(".osc");
        std::fs::create_dir_all(osc.join("sources")).unwrap();
        std::fs::write(osc.join("_osclib_version"), "2.0\n").unwrap();
        std::fs::write(osc.join("_project"), "home:bob\n").unwrap();
        std::fs::write(osc.join("_package"), "foo\n").unwrap();
        let http = FakeHttp::new().with_get_error(
            "https://api.opensuse.org/source/home:bob/foo",
            ErrorKind::NotFound,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = resolve(&client, &dir.0).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
        assert_eq!(err.exit_code(), 3);
    }

    #[test]
    fn osc_checkout_with_a_failing_link_read_fails_closed() {
        // A transient link failure is a server error (exit 6):
        // automation tells it apart from bad input by kind.
        let dir = TestTempDir::new("target-osc-link-server-error");
        let osc = dir.0.join(".osc");
        std::fs::create_dir_all(osc.join("sources")).unwrap();
        std::fs::write(osc.join("_osclib_version"), "2.0\n").unwrap();
        std::fs::write(osc.join("_project"), "home:bob\n").unwrap();
        std::fs::write(osc.join("_package"), "foo\n").unwrap();
        let http = FakeHttp::new().with_get_error(
            "https://api.opensuse.org/source/home:bob/foo",
            ErrorKind::ServerError,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = resolve(&client, &dir.0).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert_eq!(err.exit_code(), 6);
    }

    #[test]
    fn osc_checkout_without_a_project_has_no_target() {
        let dir = TestTempDir::new("target-osc-no-project");
        let osc = dir.0.join(".osc");
        std::fs::create_dir_all(osc.join("sources")).unwrap();
        std::fs::write(osc.join("_osclib_version"), "2.0\n").unwrap();
        std::fs::write(osc.join("_package"), "foo\n").unwrap();
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = resolve(&client, &dir.0).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn dangling_git_symlink_reads_as_unreadable_checkout() {
        // A dangling `.git` symlink is a checkout git cannot read,
        // not a non-checkout: `symlink_metadata` succeeds on the
        // link itself where `exists` follows it to nothing.
        let (dir, _fake_home, _home) = sandbox("target-dangling-git");
        #[cfg(unix)]
        std::os::unix::fs::symlink("does-not-exist", dir.0.join(".git")).unwrap();
        #[cfg(windows)]
        std::os::windows::fs::symlink_file("does-not-exist", dir.0.join(".git")).unwrap();
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = resolve(&client, &dir.0).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.context
                .contains("the directory's git checkout could not be read"),
            "dangling .git symlink must read as unreadable, not as no checkout: {}",
            err.context
        );
    }

    #[test]
    fn working_copy_with_a_maintenance_link_resolves_to_the_origin() {
        let (dir, _fake_home, _home) = sandbox("target-maint");
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:bob/foo",
            "<directory><linkinfo project=\"openSUSE:Maintenance:123\" package=\"foo\"/></directory>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        // The dir is the package dir: its basename is the package name.
        let pkg = dir.0.join("foo");
        std::fs::create_dir_all(&pkg).unwrap();
        git(&pkg, &["init", "--quiet"]);
        git(&pkg, &["config", "--local", "geectl.project", "home:bob"]);
        assert_eq!(
            resolve(&client, &pkg).unwrap(),
            Target::Obs(("openSUSE:Maintenance:123".to_string(), "foo".to_string()))
        );
        // The devel lookup never ran: the maintenance origin is the target.
        assert_eq!(http.get_calls().len(), 1);
    }

    #[test]
    fn working_copy_resolves_to_the_devel_project() {
        let (dir, _fake_home, _home) = sandbox("target-devel");
        let pkg = dir.0.join("foo");
        std::fs::create_dir_all(&pkg).unwrap();
        git(&pkg, &["init", "--quiet"]);
        git(&pkg, &["config", "--local", "geectl.project", "home:bob"]);
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:bob/foo",
                "<directory><linkinfo project=\"home:alice\" package=\"foo\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:languages:python\" package=\"foo\"/></package>",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            resolve(&client, &pkg).unwrap(),
            Target::Obs(("devel:languages:python".to_string(), "foo".to_string()))
        );
    }

    #[test]
    fn working_copy_without_commits_resolves_to_its_own_project_for_a_new_package() {
        let (dir, _fake_home, _home) = sandbox("target-new-pkg");
        let pkg = dir.0.join("foo");
        std::fs::create_dir_all(&pkg).unwrap();
        git(&pkg, &["init", "--quiet"]);
        git(&pkg, &["config", "--local", "geectl.project", "home:bob"]);
        let http = FakeHttp::new()
            .with_get_error(
                "https://api.opensuse.org/source/home:bob/foo",
                ErrorKind::NotFound,
            )
            .with_get_error(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                ErrorKind::NotFound,
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory",
                "<directory><entry name=\"bar\"/></directory>",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            resolve(&client, &pkg).unwrap(),
            Target::Obs(("home:bob".to_string(), "foo".to_string()))
        );
    }

    #[test]
    fn misspelled_package_fails_closed_with_the_factory_spelling() {
        let (dir, _fake_home, _home) = sandbox("target-spelling");
        let pkg = dir.0.join("foo");
        std::fs::create_dir_all(&pkg).unwrap();
        git(&pkg, &["init", "--quiet"]);
        git(&pkg, &["config", "--local", "geectl.project", "home:bob"]);
        let http = FakeHttp::new()
            .with_get_error(
                "https://api.opensuse.org/source/home:bob/foo",
                ErrorKind::NotFound,
            )
            .with_get_error(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                ErrorKind::NotFound,
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory",
                "<directory><entry name=\"Foo\"/></directory>",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = resolve(&client, &pkg).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.to_string().contains("Foo"),
            "error names the Factory spelling: {err}"
        );
    }

    #[test]
    fn working_copy_with_a_failing_link_read_fails_closed() {
        let (dir, _fake_home, _home) = sandbox("target-link-server-error");
        let pkg = dir.0.join("foo");
        std::fs::create_dir_all(&pkg).unwrap();
        git(&pkg, &["init", "--quiet"]);
        git(&pkg, &["config", "--local", "geectl.project", "home:bob"]);
        let http = FakeHttp::new().with_get_error(
            "https://api.opensuse.org/source/home:bob/foo",
            ErrorKind::ServerError,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = resolve(&client, &pkg).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        // The devel lookup never ran: the failure aborts resolution.
        assert_eq!(http.get_calls().len(), 1);
    }

    #[test]
    fn working_copy_with_a_failing_factory_meta_read_fails_closed() {
        let (dir, _fake_home, _home) = sandbox("target-meta-server-error");
        let pkg = dir.0.join("foo");
        std::fs::create_dir_all(&pkg).unwrap();
        git(&pkg, &["init", "--quiet"]);
        git(&pkg, &["config", "--local", "geectl.project", "home:bob"]);
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:bob/foo",
                "<directory><linkinfo project=\"home:alice\" package=\"foo\"/></directory>",
            )
            .with_get_error(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                ErrorKind::ServerError,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = resolve(&client, &pkg).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        // The spelling-variant list never ran.
        assert_eq!(http.get_calls().len(), 2);
    }

    #[test]
    fn working_copy_with_a_failing_factory_list_fails_closed() {
        let (dir, _fake_home, _home) = sandbox("target-list-server-error");
        let pkg = dir.0.join("foo");
        std::fs::create_dir_all(&pkg).unwrap();
        git(&pkg, &["init", "--quiet"]);
        git(&pkg, &["config", "--local", "geectl.project", "home:bob"]);
        let http = FakeHttp::new()
            .with_get_error(
                "https://api.opensuse.org/source/home:bob/foo",
                ErrorKind::NotFound,
            )
            .with_get_error(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                ErrorKind::NotFound,
            )
            .with_get_error(
                "https://api.opensuse.org/source/openSUSE:Factory",
                ErrorKind::ServerError,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = resolve(&client, &pkg).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        // The list was the last read: resolution aborted, no fallback.
        assert_eq!(http.get_calls().len(), 3);
    }

    #[test]
    fn working_copy_with_a_base_commit_resolves_to_its_first_commit() {
        let (dir, _fake_home, _home) = sandbox("target-root");
        let pkg = dir.0.join("foo");
        std::fs::create_dir_all(&pkg).unwrap();
        git(&pkg, &["init", "--quiet"]);
        git(&pkg, &["config", "--local", "geectl.project", "home:bob"]);
        git(&pkg, &["config", "--local", "user.name", "geectl"]);
        git(
            &pkg,
            &["config", "--local", "user.email", "geectl@localhost"],
        );
        std::fs::write(pkg.join("foo.spec"), "Name: foo\n").unwrap();
        commit(
            &pkg,
            "geectl base 0123456789abcdef0123456789abcdef 0123456789abcdef0123456789abcdef",
        );
        // A link origin that is the checkout's own project does not
        // beat the first commit: the target is the checkout itself.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:bob/foo",
                "<directory><entry name=\"foo.spec\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"></package>",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let root = git_out(&pkg, &["rev-parse", "HEAD"]);
        assert_eq!(resolve(&client, &pkg).unwrap(), Target::GitRef(root));
        // The OBS reads happened: the link and the Factory meta
        // were both fetched, not skipped.
        let calls: Vec<String> = http.get_calls().into_iter().map(|(url, _)| url).collect();
        assert!(
            calls
                .iter()
                .any(|i| i == "https://api.opensuse.org/source/home:bob/foo"),
            "calls: {calls:?}"
        );
        assert!(
            calls
                .iter()
                .any(|i| i == "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta"),
            "calls: {calls:?}"
        );
    }

    #[test]
    fn spelling_variants_match_case_and_separators_only() {
        assert_eq!(spelling_key("python-Authlib"), "python-authlib");
        assert_eq!(spelling_key("foo_bar.baz"), "foo-bar-baz");
        assert_ne!(spelling_key("foo-bar"), spelling_key("foobar"));
    }

    #[test]
    fn spelling_variants_match_python3_flavours_and_separator_runs() {
        // `devel-of.sh`'s key(): the flavour prefix reads as `python`.
        assert_eq!(spelling_key("python3-foo"), "python-foo");
        assert_eq!(spelling_key("python3.11-foo"), "python-foo");
        assert_eq!(spelling_key("python311-foo"), "python-foo");
        // No separator after the prefix: no strip.
        assert_eq!(spelling_key("python3foo"), "python3foo");
        // Separator runs collapse to one `-`.
        assert_eq!(spelling_key("foo--bar"), "foo-bar");
        assert_eq!(spelling_key("foo_.bar"), "foo-bar");
    }

    #[test]
    fn resolve_target_mixed_sources_report_the_three_ways_error() {
        let err = resolve_target(
            Some("openSUSE:Factory".to_string()),
            None,
            Some("main".to_string()),
            None,
        )
        .unwrap_err();
        assert!(err.to_string().contains("three ways"), "error: {err}");
    }

    #[test]
    fn resolve_target_half_an_obs_target_reports_go_together() {
        let err =
            resolve_target(Some("openSUSE:Factory".to_string()), None, None, None).unwrap_err();
        assert!(err.to_string().contains("go together"), "error: {err}");
    }

    #[test]
    fn resolve_target_empty_strings_are_refused() {
        for (project, package, git_ref) in [
            (Some("".to_string()), Some("foo".to_string()), None),
            (
                Some("openSUSE:Factory".to_string()),
                Some("".to_string()),
                None,
            ),
            (
                Some("openSUSE:Factory".to_string()),
                Some("   ".to_string()),
                None,
            ),
            (None, None, Some("".to_string())),
        ] {
            let err = resolve_target(project, package, git_ref, None).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidInput);
            assert!(
                err.to_string().contains("must not be empty"),
                "error: {err}"
            );
        }
    }

    #[test]
    fn resolve_target_dir_must_exist() {
        let err = resolve_target(
            None,
            None,
            None,
            Some(PathBuf::from("/nonexistent-dir-xyz")),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.to_string().contains("is not a directory"),
            "error: {err}"
        );
        let dir = TestTempDir::new("target-dir-exists");
        let target = resolve_target(None, None, None, Some(dir.0.clone())).unwrap();
        assert_eq!(target, Some(Target::Dir(dir.0.clone())));
    }

    #[test]
    fn osc_v1_checkout_without_a_link_resolves_to_its_committed_copy() {
        // A 1.0 store keeps its pristine copies in `.osc/` itself,
        // not under `.osc/sources/`.
        let dir = TestTempDir::new("target-osc-v1");
        let osc = dir.0.join(".osc");
        std::fs::create_dir_all(&osc).unwrap();
        std::fs::write(osc.join("_osclib_version"), "1.0\n").unwrap();
        std::fs::write(osc.join("_project"), "home:bob\n").unwrap();
        std::fs::write(osc.join("_package"), "foo\n").unwrap();
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:bob/foo",
            "<directory><entry name=\"foo.spec\"/></directory>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let target = resolve(&client, &dir.0).unwrap();
        assert_eq!(target, Target::Dir(std::fs::canonicalize(&osc).unwrap()));
    }

    #[test]
    fn osc_checkout_with_an_unknown_store_version_fails_closed() {
        let dir = TestTempDir::new("target-osc-bad-version");
        let osc = dir.0.join(".osc");
        std::fs::create_dir_all(&osc).unwrap();
        std::fs::write(osc.join("_osclib_version"), "3.0\n").unwrap();
        std::fs::write(osc.join("_project"), "home:bob\n").unwrap();
        std::fs::write(osc.join("_package"), "foo\n").unwrap();
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = resolve(&client, &dir.0).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn osc_checkout_without_a_store_version_fails_closed() {
        let dir = TestTempDir::new("target-osc-no-version");
        let osc = dir.0.join(".osc");
        std::fs::create_dir_all(&osc).unwrap();
        std::fs::write(osc.join("_project"), "home:bob\n").unwrap();
        std::fs::write(osc.join("_package"), "foo\n").unwrap();
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = resolve(&client, &dir.0).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn osc_checkout_with_an_invalid_server_link_origin_fails_closed() {
        let dir = TestTempDir::new("target-osc-bad-origin");
        let osc = dir.0.join(".osc");
        std::fs::create_dir_all(osc.join("sources")).unwrap();
        std::fs::write(osc.join("_osclib_version"), "2.0\n").unwrap();
        std::fs::write(osc.join("_project"), "home:bob\n").unwrap();
        std::fs::write(osc.join("_package"), "foo\n").unwrap();
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:bob/foo",
            "<directory><linkinfo project=\"bad name\" package=\"foo\"/></directory>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = resolve(&client, &dir.0).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.to_string().contains("invalid project"), "error: {err}");
    }

    #[test]
    fn working_copy_with_an_unknown_backend_is_refused() {
        let (dir, _fake_home, _home) = sandbox("target-bad-backend");
        let pkg = dir.0.join("foo");
        std::fs::create_dir_all(&pkg).unwrap();
        git(&pkg, &["init", "--quiet"]);
        git(&pkg, &["config", "--local", "geectl.project", "home:bob"]);
        git(&pkg, &["config", "--local", "geectl.backend", "svn"]);
        let http = FakeHttp::new()
            .with_get_error(
                "https://api.opensuse.org/source/home:bob/foo",
                ErrorKind::NotFound,
            )
            .with_get_error(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                ErrorKind::NotFound,
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory",
                "<directory><entry name=\"bar\"/></directory>",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = resolve(&client, &pkg).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.to_string().contains("geectl.backend"), "error: {err}");
    }

    #[test]
    fn working_copy_with_an_invalid_server_devel_name_fails_closed() {
        let (dir, _fake_home, _home) = sandbox("target-bad-devel");
        let pkg = dir.0.join("foo");
        std::fs::create_dir_all(&pkg).unwrap();
        git(&pkg, &["init", "--quiet"]);
        git(&pkg, &["config", "--local", "geectl.project", "home:bob"]);
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:bob/foo",
                "<directory><linkinfo project=\"home:alice\" package=\"foo\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"bad name\" package=\"foo\"/></package>",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = resolve(&client, &pkg).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.to_string().contains("invalid project"), "error: {err}");
    }

    #[test]
    fn working_copy_with_an_invalid_server_link_origin_in_the_fallback_fails_closed() {
        let (dir, _fake_home, _home) = sandbox("target-bad-fallback-origin");
        let pkg = dir.0.join("foo");
        std::fs::create_dir_all(&pkg).unwrap();
        git(&pkg, &["init", "--quiet"]);
        git(&pkg, &["config", "--local", "geectl.project", "home:bob"]);
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:bob/foo",
                "<directory><linkinfo project=\"bad name\" package=\"foo\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"/>",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = resolve(&client, &pkg).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.to_string().contains("invalid project"), "error: {err}");
    }

    #[test]
    fn working_copy_with_an_invalid_server_link_origin_and_no_factory_package_fails_closed() {
        let (dir, _fake_home, _home) = sandbox("target-bad-fallback-origin-no-factory");
        let pkg = dir.0.join("foo");
        std::fs::create_dir_all(&pkg).unwrap();
        git(&pkg, &["init", "--quiet"]);
        git(&pkg, &["config", "--local", "geectl.project", "home:bob"]);
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:bob/foo",
                "<directory><linkinfo project=\"bad name\" package=\"foo\"/></directory>",
            )
            .with_get_error(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                ErrorKind::NotFound,
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory",
                "<directory><entry name=\"bar\"/></directory>",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = resolve(&client, &pkg).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.to_string().contains("invalid project"), "error: {err}");
    }

    #[test]
    fn gone_link_read_is_an_error_not_a_new_package() {
        // A 410 link read is gone for good, not "no package yet":
        // reading it as new would compare the .changes against
        // the wrong baseline.
        let http = FakeHttp::new().with_get_error_status(
            "https://api.opensuse.org/source/home:bob/foo",
            ErrorKind::NotFound,
            410,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = resolve_changelog_target_server(&client, "home:bob", "foo", None).unwrap_err();
        assert_eq!(err.status(), Some(410));
    }

    #[test]
    fn server_variant_returns_the_maintenance_link_origin() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:bob/foo",
            "<directory><linkinfo project=\"openSUSE:Maintenance:123\" package=\"foo\"/></directory>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            resolve_changelog_target_server(
                &client,
                "home:bob",
                "foo",
                Some(("devel:languages:python".to_string(), "foo".to_string())),
            )
            .unwrap(),
            Some(("openSUSE:Maintenance:123".to_string(), "foo".to_string()))
        );
        // The maintenance origin wins: the supplied devel is never consulted.
        assert_eq!(http.get_calls().len(), 1);
    }

    #[test]
    fn server_variant_returns_the_suse_maintenance_link_origin() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:bob/foo",
            "<directory><linkinfo project=\"SUSE:Maintenance:123\" package=\"foo\"/></directory>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            resolve_changelog_target_server(
                &client,
                "home:bob",
                "foo",
                Some(("devel:languages:python".to_string(), "foo".to_string())),
            )
            .unwrap(),
            Some(("SUSE:Maintenance:123".to_string(), "foo".to_string()))
        );
        // The SUSE: arm of the maintenance predicate wins, same as openSUSE:.
        assert_eq!(http.get_calls().len(), 1);
    }

    #[test]
    fn server_variant_returns_the_supplied_devel() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:bob/foo",
            "<directory><linkinfo project=\"home:alice\" package=\"foo\"/></directory>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            resolve_changelog_target_server(
                &client,
                "home:bob",
                "foo",
                Some(("devel:languages:python".to_string(), "foo".to_string())),
            )
            .unwrap(),
            Some(("devel:languages:python".to_string(), "foo".to_string()))
        );
        // The devel is supplied, never re-read: one server read only.
        assert_eq!(http.get_calls().len(), 1);
    }

    #[test]
    fn server_variant_returns_none_for_a_new_package() {
        let http = FakeHttp::new().with_get_error(
            "https://api.opensuse.org/source/home:bob/foo",
            ErrorKind::NotFound,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            resolve_changelog_target_server(&client, "home:bob", "foo", None).unwrap(),
            None
        );
        assert_eq!(http.get_calls().len(), 1);
    }

    #[test]
    fn server_variant_returns_none_without_a_devel_or_maintenance_origin() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:bob/foo",
            "<directory><linkinfo project=\"home:alice\" package=\"foo\"/></directory>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            resolve_changelog_target_server(&client, "home:bob", "foo", None).unwrap(),
            None
        );
    }

    #[test]
    fn server_variant_returns_none_when_the_devel_names_the_own_project() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:bob/foo",
            "<directory><linkinfo project=\"home:alice\" package=\"foo\"/></directory>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            resolve_changelog_target_server(
                &client,
                "home:bob",
                "foo",
                Some(("home:bob".to_string(), "foo".to_string())),
            )
            .unwrap(),
            None
        );
    }

    #[test]
    fn server_variant_with_a_failing_link_read_fails_closed() {
        let http = FakeHttp::new().with_get_error(
            "https://api.opensuse.org/source/home:bob/foo",
            ErrorKind::ServerError,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = resolve_changelog_target_server(
            &client,
            "home:bob",
            "foo",
            Some(("devel:languages:python".to_string(), "foo".to_string())),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert_eq!(http.get_calls().len(), 1);
    }

    #[test]
    fn server_variant_with_an_invalid_maintenance_origin_fails_closed() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:bob/foo",
            "<directory><linkinfo project=\"openSUSE:Maintenance:123\" package=\"bad name\"/></directory>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = resolve_changelog_target_server(&client, "home:bob", "foo", None).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.to_string().contains("invalid package"), "error: {err}");
    }

    #[test]
    fn server_variant_with_an_invalid_supplied_devel_fails_closed() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:bob/foo",
            "<directory><linkinfo project=\"home:alice\" package=\"foo\"/></directory>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = resolve_changelog_target_server(
            &client,
            "home:bob",
            "foo",
            Some(("bad name".to_string(), "foo".to_string())),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.to_string().contains("invalid project"), "error: {err}");
    }
}
