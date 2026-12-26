//! End-to-end local build: real engine, real podman, real local OBS.
//!
//! Runs only when `GEECTL_LOCAL_BUILD_E2E` is `1` (the local-build-e2e CI
//! job sets it). Without the marker the test skips, so `cargo test` stays
//! green without podman or a local OBS instance. With
//! `GEECTL_LOCAL_BUILD_E2E_REQUIRED` set, a missing marker or shape
//! panics instead of skipping: the shapes job is a required check,
//! and a dropped marker must not go green with both shapes skipped.
//!
//! With the marker set, the test builds the fixture package
//! (`tests/local_build_e2e/geectl-e2e-hello.spec`) against the local OBS instance
//! the job provisions: the instance serves the buildinfo, buildconfig,
//! and base-system RPMs for the fixture project through a
//! download-on-demand repository backed by the Tumbleweed OSS
//! repository. The instance's bootstrap admin credentials (`Admin` /
//! `opensuse`, the OBS development defaults) authenticate the client —
//! no real OBS credential is used anywhere. A missing `GEECTL_LIVE_URL`
//! with the marker set fails the test: the job must wire it, so a
//! silent skip would hide a broken fixture.
//!
//! A second test runs the checked-in OBS `_service` service chain
//! (recompress, cargo_vendor, cargo_audit) on a synthetic tarball:
//! the service run makes no OBS client call, so the instance URL
//! is only a formality there.

// Integration tests drive the binary and the process environment directly, outside the library env seam.
#![allow(clippy::disallowed_methods)]
use geectl::auth::Credentials;
use geectl::debug::Debug;
use geectl::error::ErrorKind;
use geectl::http::{Timeout, UreqClient, is_loopback_url};
use geectl::local_build::{
    BuildRequest, LocalBuild, ServiceRunMode, ServiceRunRecord, ServiceRunRequest,
    selinux_enforcing,
};
use geectl::obs::ObsClient;
use geectl::url::sanitize_url_for_error;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// Whether the required-check marker is set:
/// `GEECTL_LOCAL_BUILD_E2E_REQUIRED` present in the environment.
/// The marker (not `CI` or `GITHUB_ACTIONS`) is the signal: the
/// per-PR `test` job also runs under CI, but with no local OBS
/// instance, so the tests must skip there.
fn required() -> bool {
    std::env::var_os("GEECTL_LOCAL_BUILD_E2E_REQUIRED").is_some()
}

/// Marker enabling the test: `GEECTL_LOCAL_BUILD_E2E=1`. When the
/// required marker is set, any other value panics instead: the
/// shapes job is a required check, so its absence means the
/// wiring broke, and a silent skip would go green while hiding
/// drift.
fn enabled() -> bool {
    enabled_from(
        std::env::var("GEECTL_LOCAL_BUILD_E2E").ok().as_deref(),
        required(),
    )
}

fn enabled_from(marker: Option<&str>, required: bool) -> bool {
    match marker {
        Some("1") => true,
        _ if required => panic!(
            "GEECTL_LOCAL_BUILD_E2E is not set to 1: the local-build-e2e workflow must wire it"
        ),
        _ => false,
    }
}

/// The container shape the build runs in, from
/// `GEECTL_LOCAL_BUILD_E2E_SHAPE`: `rootless` (the default) or
/// `privileged`. An unknown value fails fast: a typo must not
/// silently run the rootless shape. When the required marker is
/// set, a missing shape fails fast too: the privileged step
/// silently running rootless would report both shapes green
/// with only one shape built.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Shape {
    Rootless,
    Privileged,
}

fn shape() -> Shape {
    shape_from(
        std::env::var("GEECTL_LOCAL_BUILD_E2E_SHAPE")
            .ok()
            .as_deref(),
        required(),
    )
}

fn shape_from(shape: Option<&str>, required: bool) -> Shape {
    match shape {
        Some("privileged") => Shape::Privileged,
        Some("rootless") => Shape::Rootless,
        None if !required => Shape::Rootless,
        None => panic!(
            "GEECTL_LOCAL_BUILD_E2E_SHAPE is not set: the local-build-e2e workflow must wire it"
        ),
        Some(other) => {
            panic!("GEECTL_LOCAL_BUILD_E2E_SHAPE must be 'rootless' or 'privileged'; got '{other}'")
        }
    }
}

#[test]
fn required_marker_turns_a_missing_e2e_marker_into_a_failure() {
    assert!(enabled_from(Some("1"), true));
    assert!(enabled_from(Some("1"), false));
    assert!(!enabled_from(None, false));
    assert!(!enabled_from(Some("true"), false));
    assert_eq!(shape_from(Some("privileged"), true), Shape::Privileged);
    assert_eq!(shape_from(Some("rootless"), true), Shape::Rootless);
    assert_eq!(shape_from(None, false), Shape::Rootless);
}

#[test]
#[should_panic(expected = "GEECTL_LOCAL_BUILD_E2E is not set to 1")]
fn required_marker_panics_without_the_e2e_marker() {
    enabled_from(None, true);
}

#[test]
#[should_panic(expected = "GEECTL_LOCAL_BUILD_E2E is not set to 1")]
fn required_marker_panics_on_a_mistyped_e2e_marker() {
    enabled_from(Some("true"), true);
}

#[test]
#[should_panic(expected = "GEECTL_LOCAL_BUILD_E2E_SHAPE is not set")]
fn required_marker_panics_without_a_shape() {
    shape_from(None, true);
}

/// Validate a live-instance base URL: `http://`, bare (no path, query,
/// or fragment), no userinfo, and loopback. The same rule as the live
/// harness, on the same shared primitives — the bootstrap credentials
/// must never be sent to a remote host.
fn validate_live_base(raw: &str) -> Result<String, String> {
    let url = raw.trim().trim_end_matches('/').to_string();
    // Shown in error messages: the URL with any userinfo stripped,
    // so a rejected base never echoes a password.
    let shown = sanitize_url_for_error(&url);
    // The scheme is checked first: the bare-base check below sees the
    // `//` in any `scheme://` URL, so a non-http URL such as
    // `https://127.0.0.1:3000` would otherwise be reported as a
    // bare-base violation instead of a scheme violation.
    if !url.starts_with("http://") {
        return Err(format!(
            "must be an http:// URL (the live instance is plain HTTP on loopback); got {shown}"
        ));
    }
    // The base must be bare (scheme + authority only): the tests
    // append paths themselves (`{base}/about`), so a base with a path,
    // query, or fragment would double the path or silently drop it.
    // Reject at the boundary with a clear message, not a confusing
    // loopback-assert failure downstream.
    let after_scheme = url.strip_prefix("http://").unwrap_or(&url);
    if after_scheme.contains(['/', '?', '#']) {
        return Err(format!(
            "must be a bare base URL (http://127.0.0.1:3000), with no path, query, or fragment; got {shown}"
        ));
    }
    // No userinfo in the base: credentials go through the auth
    // provider, not the URL. The authority is the whole remainder here
    // (the bare-base check above already rejected any path, query, or
    // fragment), so any `@` is a credential separator.
    if after_scheme.contains('@') {
        return Err(format!(
            "must not contain userinfo (no username or password in the URL); credentials go through the auth provider; got {shown}"
        ));
    }
    if !is_loopback_url(&url) {
        return Err(format!(
            "must be a loopback URL (http://127.0.0.1, http://localhost, or http://[::1]); got {shown}"
        ));
    }
    Ok(url)
}

/// The local OBS instance's base URL. Panics when the marker is set
/// and the URL is missing or invalid: in the e2e job the URL must be
/// wired, so a silent skip would hide a broken fixture.
fn live_base() -> String {
    match std::env::var("GEECTL_LIVE_URL") {
        Ok(url) if !url.trim().is_empty() => match validate_live_base(&url) {
            Ok(base) => base,
            Err(reason) => panic!("GEECTL_LIVE_URL {reason}"),
        },
        _ => {
            panic!("GEECTL_LIVE_URL is not set or empty: the local-build-e2e workflow must wire it")
        }
    }
}

/// The local instance's bootstrap admin credentials (the OBS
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

/// A temp dir unique per test, removed on drop.
struct TempDir(PathBuf);

static COUNTER: AtomicU64 = AtomicU64::new(0);

impl TempDir {
    fn new() -> Self {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "geectl-local-build-e2e-test-{}-{n}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        TempDir(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Whether `binary` resolves on `PATH`.
fn on_path(binary: &str) -> bool {
    let Some(path) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&path).any(|dir| {
        dir.join(binary).is_file() || (cfg!(windows) && dir.join(format!("{binary}.exe")).is_file())
    })
}

/// Run `git` in `dir`, failing the test with the command's stderr
/// when it exits non-zero.
fn git_output(dir: &Path, args: &[&str]) -> std::process::Output {
    std::process::Command::new("git")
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
        .unwrap_or_else(|err| panic!("cannot run git {}: {err}", args.join(" ")))
}

/// Run `git` in `dir`, failing the test unless it exits zero.
fn run_git(dir: &Path, args: &[&str]) {
    let output = git_output(dir, args);
    assert!(
        output.status.success(),
        "git {} failed: {}",
        args.join(" "),
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Copy every entry of `src` into `dst`, recursing into
/// subdirectories.
fn copy_dir_contents(src: &Path, dst: &Path) {
    for entry in fs::read_dir(src).expect("read fixture dir") {
        let entry = entry.expect("read fixture entry");
        let target = dst.join(entry.file_name());
        let ty = entry.file_type().expect("fixture entry type");
        if ty.is_dir() {
            fs::create_dir_all(&target).expect("create staged subdir");
            copy_dir_contents(&entry.path(), &target);
        } else if ty.is_file() {
            fs::copy(entry.path(), &target).expect("copy fixture file");
        } else {
            panic!("unexpected fixture entry type: {}", entry.path().display());
        }
    }
}

/// Stage the fixture as a git checkout: copy `tests/local_build_e2e`
/// into a fresh temp dir and commit it there, so the staged source
/// carries its own `.git`.
///
/// The engine's `copy_sources` takes the git branch whenever the
/// source dir, its parent, or its grandparent holds `.git` — and
/// then requires `git` on PATH in the container ("need git to check
/// file status"). Pointing the build test at the checked-in
/// fixture dir directly fails: its `.git` sits two parents up
/// on the host — but only the source dir itself is bind-mounted
/// into the
/// container, so inside the container the parent and grandparent
/// checks see the container's own empty parents and the git branch
/// never runs: the build succeeds whether or not the container
/// carries git, so a missing-git regression passes CI green. A staged
/// checkout puts `.git` inside the mounted dir itself, so the git
/// branch runs and the missing-git failure surfaces in CI.
fn stage_fixture_as_git_checkout() -> TempDir {
    assert!(
        on_path("git"),
        "git is not on PATH: staging the fixture as a checkout needs it"
    );
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let staged = TempDir::new();
    copy_dir_contents(&manifest_dir.join("tests/local_build_e2e"), staged.path());
    run_git(
        staged.path(),
        &["-c", "init.defaultBranch=main", "init", "-q"],
    );
    run_git(staged.path(), &["add", "-A"]);
    run_git(
        staged.path(),
        &[
            "-c",
            "user.name=geectl-e2e",
            "-c",
            "user.email=geectl-e2e@invalid",
            "commit",
            "-qm",
            "e2e fixture",
        ],
    );
    staged
}

/// The staging itself, without podman or a live instance: the
/// staged fixture is a real checkout whose files are tracked and
/// whose log answers, so the e2e build's git branch has what it
/// needs. Runs on every `cargo test`, marker or not.
#[test]
fn staged_fixture_is_a_git_checkout() {
    let staged = stage_fixture_as_git_checkout();
    assert!(
        staged.path().join(".git").is_dir(),
        "staged fixture carries no .git"
    );
    let tracked = git_output(staged.path(), &["ls-files"]);
    assert!(
        tracked.status.success(),
        "git ls-files failed: {}",
        String::from_utf8_lossy(&tracked.stderr)
    );
    let tracked = String::from_utf8_lossy(&tracked.stdout);
    assert!(
        tracked.lines().any(|line| line == "geectl-e2e-hello.spec"),
        "the spec is not tracked in the staged checkout: {tracked}"
    );
    let log = git_output(staged.path(), &["log", "-n1", "--pretty=format:%ct", "."]);
    assert!(
        log.status.success(),
        "git log failed: {}",
        String::from_utf8_lossy(&log.stderr)
    );
    assert!(
        !String::from_utf8_lossy(&log.stdout).trim().is_empty(),
        "git log answers no timestamp for the staged checkout"
    );
}

#[test]
fn real_podman_build_of_fixture_package_succeeds() {
    if !enabled() {
        eprintln!("skipping local-build e2e test: GEECTL_LOCAL_BUILD_E2E is not set to 1");
        return;
    }
    assert!(
        on_path("podman"),
        "podman is not on PATH: the local-build-e2e workflow installs it"
    );
    // The debug channel is on in this test: the run talks to a
    // live backend, and a failure without the channel is
    // undiagnosable — the download-on-demand warm failure in
    // `download_dep` reports only through it.
    let debug = Debug::new(true, false);
    let http = Box::leak(Box::new(
        UreqClient::new(Timeout::default())
            .expect("default timeout is valid")
            .with_debug(debug.clone()),
    ));
    let base = live_base();
    let client = ObsClient::with_base_and_credentials(http, &base, live_credentials())
        .expect("the live base is a loopback http URL")
        .with_debug(debug.clone());
    let shape = shape();
    eprintln!(
        "local-build e2e shape: {}",
        if shape == Shape::Privileged {
            "privileged"
        } else {
            "rootless"
        }
    );
    let cache = TempDir::new();
    // The fixture is staged as a git checkout (see
    // `stage_fixture_as_git_checkout`): the engine's copy_sources
    // git branch only runs when `.git` is visible inside the
    // container, and only the source dir itself is bind-mounted.
    let staged = stage_fixture_as_git_checkout();
    let source = staged.path().to_path_buf();
    let mut request =
        BuildRequest::new(source, "geectl:e2e", "standard", std::env::consts::ARCH).live();
    request.privileged = shape == Shape::Privileged;
    let record = LocalBuild::new(Some(&client), cache.path().to_path_buf())
        .with_debug(debug)
        .build(&request)
        .expect("local build succeeds");
    assert_eq!(record.verdict, "green");
    assert_eq!(record.exit_code, 0);
    assert_eq!(
        record.privileged, request.privileged,
        "build record shape does not match the requested shape"
    );
    assert!(
        record.engine_version.is_some(),
        "engine answered no version; log: {}",
        record.log_path.display()
    );
    assert!(
        record.image_digest.is_some(),
        "podman answered no image digest; log: {}",
        record.log_path.display()
    );
    assert!(
        !record.rpms.is_empty(),
        "build record carries no RPMs; log: {}",
        record.log_path.display()
    );
    for rpm in &record.rpms {
        assert!(rpm.is_file(), "built RPM missing: {}", rpm.display());
        assert!(
            rpm.file_name()
                .is_some_and(|name| name.to_string_lossy().contains("geectl-e2e-hello")),
            "unexpected RPM built: {}",
            rpm.display()
        );
    }
    // The git branch ran: copy_sources sets the source mtime from
    // `git log` only on that branch (the fixture carries no
    // `_scmsync.obsinfo`, the only other source of the timestamp),
    // so the log line proves the branch ran rather than the plain
    // copy.
    let log = fs::read_to_string(&record.log_path).expect("read the build log");
    assert!(
        log.contains("setting source mtime to"),
        "the build log carries no source-mtime line: copy_sources did not take the git branch; log: {}",
        record.log_path.display()
    );
}

/// The checked-in OBS `_service` service chain runs for real:
/// recompress turns the synthetic tarball into the `.tar.zst`
/// the srcdirs name, cargo_vendor vendors its one registry
/// dependency into `vendor.tar.zst`, and cargo_audit passes the
/// lockfile. A bare-dir srcdir makes cargo_vendor fail. The
/// tarball is a minimal Cargo project with one `itoa` dependency:
/// a zero-dependency project makes cargo_vendor fail with "no
/// dependency to vendor". Runs only with the e2e marker, like
/// the build test above.
#[test]
fn service_chain_of_checked_in_service_file_runs() {
    if !enabled() {
        eprintln!("skipping local-build e2e test: GEECTL_LOCAL_BUILD_E2E is not set to 1");
        return;
    }
    assert!(
        on_path("podman"),
        "podman is not on PATH: the local-build-e2e workflow installs it"
    );
    assert!(
        on_path("tar"),
        "tar is not on PATH: the fixture tarball is built with the host tar"
    );
    let version = env!("CARGO_PKG_VERSION");
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));

    // The fixture: a minimal Cargo project with one registry
    // dependency, tarred the way tar_scm tars a checkout (files
    // at the tarball root), next to the checked-in _service.
    let staging = TempDir::new();
    fs::create_dir_all(staging.path().join("src")).unwrap();
    fs::write(
        staging.path().join("Cargo.toml"),
        format!(
            "[package]\nname = \"geectl\"\nversion = \"{version}\"\nedition = \"2021\"\n\n[lib]\npath = \"src/lib.rs\"\n\n[dependencies]\nitoa = \"1\"\n"
        ),
    )
    .unwrap();
    fs::write(
        staging.path().join("Cargo.lock"),
        format!(
            "# This file is automatically @generated by Cargo.\n# It is not intended for manual editing.\nversion = 4\n\n[[package]]\nname = \"geectl\"\nversion = \"{version}\"\ndependencies = [\n \"itoa\",\n]\n\n[[package]]\nname = \"itoa\"\nversion = \"1.0.19\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"3bd1574e617a9a6c1f8f8181bd7e841e1f20e4277607ef28945765188d6284d4\"\n"
        ),
    )
    .unwrap();
    fs::write(staging.path().join("src/lib.rs"), "").unwrap();
    let fixture = TempDir::new();
    let tarball = format!("geectl-{version}.tar");
    let tar = std::process::Command::new("tar")
        .args(["-cf", tarball.as_str(), "-C"])
        .arg(staging.path())
        .arg(".")
        .current_dir(fixture.path())
        .output()
        .expect("run tar");
    assert!(
        tar.status.success(),
        "tar failed: {}",
        String::from_utf8_lossy(&tar.stderr)
    );
    fs::copy(
        manifest_dir.join("packaging/obs/_service"),
        fixture.path().join("_service"),
    )
    .expect("copy the checked-in _service");

    let debug = Debug::new(true, false);
    let http = Box::leak(Box::new(
        UreqClient::new(Timeout::default())
            .expect("default timeout is valid")
            .with_debug(debug.clone()),
    ));
    let base = live_base();
    let client = ObsClient::with_base_and_credentials(http, &base, live_credentials())
        .expect("the live base is a loopback http URL")
        .with_debug(debug.clone());
    let cache = TempDir::new();
    // The vertical resolves the bind-mount relabel from the host
    // SELinux state, as `from_config` does: without it the
    // container cannot read the bind-mounted source directory on
    // an enforcing host, and every service glob matches nothing.
    let build = LocalBuild::new(Some(&client), cache.path().to_path_buf())
        .with_selinux_relabel(selinux_enforcing())
        .with_debug(debug);
    // The checked-in _service carries its services as manual
    // (they run by hand, never on the server), so the chain runs
    // under manualrun - the mode that selects stored manual
    // services. disabledrun selects stored disabled only.
    let run = |service: &str| -> ServiceRunRecord {
        let mut request =
            ServiceRunRequest::new(fixture.path().to_path_buf(), ServiceRunMode::ManualRun).live();
        request.service = Some(service.to_string());
        build
            .service_run(&request)
            .unwrap_or_else(|err| panic!("{service} service run failed: {err}"))
    };
    let assert_ran = |record: &ServiceRunRecord, service: &str| {
        assert_eq!(record.ran.len(), 1, "one service ran: {service}");
        assert_eq!(record.ran[0].name, service);
        assert_eq!(
            record.ran[0].exit_code, 0,
            "{service} failed: {}",
            record.ran[0].stderr
        );
    };

    let record = run("recompress");
    assert_ran(&record, "recompress");
    assert!(
        fixture
            .path()
            .join(format!("geectl-{version}.tar.zst"))
            .is_file(),
        "recompress produced no tar.zst"
    );
    let record = run("cargo_vendor");
    assert_ran(&record, "cargo_vendor");
    assert!(
        fixture.path().join("vendor.tar.zst").is_file(),
        "cargo_vendor produced no vendor.tar.zst"
    );
    let record = run("cargo_audit");
    assert_ran(&record, "cargo_audit");

    // A bare-dir srcdir: cargo_vendor fails instead of
    // vendoring, with the "Unsupported format found" the
    // _service comment warns about. The directory exists, so
    // the missing-srcdir refusal does not fire: the service's
    // own error is what pins this case.
    let bare = TempDir::new();
    fs::copy(
        fixture.path().join(format!("geectl-{version}.tar.zst")),
        bare.path().join(format!("geectl-{version}.tar.zst")),
    )
    .expect("copy the tarball");
    fs::create_dir(bare.path().join("geectl")).expect("create the bare srcdir");
    let service = fs::read_to_string(manifest_dir.join("packaging/obs/_service"))
        .expect("read the checked-in _service");
    fs::write(
        bare.path().join("_service"),
        service.replace(&format!("geectl-{version}.tar.zst"), "geectl"),
    )
    .expect("write the bare _service");
    let mut request =
        ServiceRunRequest::new(bare.path().to_path_buf(), ServiceRunMode::ManualRun).live();
    request.service = Some("cargo_vendor".to_string());
    let err = build
        .service_run(&request)
        .expect_err("cargo_vendor succeeded with a bare-dir srcdir");
    assert_eq!(err.kind(), ErrorKind::ServiceFailed);

    // A renamed tarball: the chain produces the tarball named
    // for the fetched revision while the srcdir names the bump
    // target, so cargo_vendor is handed a path that no longer
    // exists. The run refuses before invoking cargo_vendor,
    // naming the expected path and the tarball the chain
    // actually produced, instead of the service's cryptic
    // "Unsupported format found" / `infer::get_from_path`
    // ENOENT.
    let skewed = TempDir::new();
    let skewed_tarball = "geectl-0.3.2.tar";
    let tar = std::process::Command::new("tar")
        .args(["-cf", skewed_tarball, "-C"])
        .arg(staging.path())
        .arg(".")
        .current_dir(skewed.path())
        .output()
        .expect("run tar");
    assert!(
        tar.status.success(),
        "tar failed: {}",
        String::from_utf8_lossy(&tar.stderr)
    );
    // The reduced chain: recompress, cargo_vendor and
    // cargo_audit only. The full checked-in _service would also
    // select tar_scm, which fails on the not-yet-existing
    // release tag before the chain reaches cargo_vendor.
    fs::write(
        skewed.path().join("_service"),
        format!(
            "<services>\n    <service name=\"recompress\" mode=\"manual\">\n        <param name=\"file\">*.tar</param>\n        <param name=\"compression\">zst</param>\n    </service>\n    <service name=\"cargo_vendor\" mode=\"manual\">\n        <param name=\"srcdir\">geectl-{version}.tar.zst</param>\n        <param name=\"compression\">zst</param>\n        <param name=\"update\">false</param>\n        <param name=\"filter\">true</param>\n        <param name=\"versioned-dirs\">false</param>\n    </service>\n    <service name=\"cargo_audit\" mode=\"manual\">\n        <param name=\"srcdir\">geectl-{version}.tar.zst</param>\n    </service>\n</services>\n"
        ),
    )
    .expect("write the reduced _service");
    let request =
        ServiceRunRequest::new(skewed.path().to_path_buf(), ServiceRunMode::ManualRun).live();
    let err = build
        .service_run(&request)
        .expect_err("service run succeeded with a renamed tarball");
    assert_eq!(err.kind(), ErrorKind::InvalidInput);
    let message = format!("{err}");
    assert!(
        message.contains("cargo_vendor")
            && message.contains(&format!("geectl-{version}.tar.zst"))
            && message.contains("geectl-0.3.2.tar.zst"),
        "renamed-tarball refusal names the service, the expected path and the produced tarball: {message}"
    );
    assert!(
        skewed.path().join("geectl-0.3.2.tar.zst").is_file(),
        "recompress produced no tar.zst before the refusal"
    );
    // The chain re-run over existing outputs: the commit gate
    // re-runs the manual services after an explicit manualrun
    // already generated the tarball and vendor archive, so
    // recompress places its output over the existing
    // `.tar.zst` and cargo_vendor must still read it in the
    // same container. A host-side rename over the existing
    // file leaves it unopenable inside a Mac podman machine's
    // virtiofs mount (stat succeeds, open is ENOENT) and
    // cargo_vendor fails with "Unsupported format found";
    // placement over an existing file writes in place.
    let rerun = TempDir::new();
    fs::write(
        rerun.path().join("_service"),
        format!(
            "<services>\n    <service name=\"recompress\" mode=\"manual\">\n        <param name=\"file\">*.tar</param>\n        <param name=\"compression\">zst</param>\n    </service>\n    <service name=\"cargo_vendor\" mode=\"manual\">\n        <param name=\"srcdir\">geectl-{version}.tar.zst</param>\n        <param name=\"compression\">zst</param>\n        <param name=\"update\">false</param>\n        <param name=\"filter\">true</param>\n        <param name=\"versioned-dirs\">false</param>\n    </service>\n    <service name=\"cargo_audit\" mode=\"manual\">\n        <param name=\"srcdir\">geectl-{version}.tar.zst</param>\n    </service>\n</services>\n"
        ),
    )
    .expect("write the reduced _service");
    for pass in 1..=2 {
        // tar_scm regenerates the .tar on every pass and
        // recompress removes it; recreate it the same way.
        let tar = std::process::Command::new("tar")
            .args(["-cf", tarball.as_str(), "-C"])
            .arg(staging.path())
            .arg(".")
            .current_dir(rerun.path())
            .output()
            .expect("run tar");
        assert!(
            tar.status.success(),
            "tar failed: {}",
            String::from_utf8_lossy(&tar.stderr)
        );
        let request =
            ServiceRunRequest::new(rerun.path().to_path_buf(), ServiceRunMode::ManualRun).live();
        let record = build
            .service_run(&request)
            .unwrap_or_else(|err| panic!("chain pass {pass} failed: {err}"));
        assert_eq!(record.ran.len(), 3, "chain pass {pass} ran every service");
        assert!(
            rerun
                .path()
                .join(format!("geectl-{version}.tar.zst"))
                .is_file(),
            "chain pass {pass} produced no tar.zst"
        );
        assert!(
            rerun.path().join("vendor.tar.zst").is_file(),
            "chain pass {pass} produced no vendor.tar.zst"
        );
    }

    // A symlinked srcdir is Unix-only: creating the link needs
    // std::os::unix, which does not exist on Windows.
    #[cfg(unix)]
    symlinked_srcdir_is_refused(&build, staging.path(), version);
}

/// A symlinked srcdir: the link names the bump target while its
/// target is a tarball outside the source directory. The host-side
/// exists() follows the link and passes, but the service in the
/// container cannot follow a host-side link out of the bind mount —
/// it would fail with its own cryptic error. The run refuses before
/// invoking cargo_vendor, naming the link.
#[cfg(unix)]
fn symlinked_srcdir_is_refused(build: &LocalBuild, staging: &Path, version: &str) {
    let linked = TempDir::new();
    let outside = TempDir::new();
    let outside_tarball = "geectl-0.3.2.tar";
    let tar = std::process::Command::new("tar")
        .args(["-cf", outside_tarball, "-C"])
        .arg(staging)
        .arg(".")
        .current_dir(outside.path())
        .output()
        .expect("run tar");
    assert!(
        tar.status.success(),
        "tar failed: {}",
        String::from_utf8_lossy(&tar.stderr)
    );
    std::os::unix::fs::symlink(
        outside.path().join(outside_tarball),
        linked.path().join(format!("geectl-{version}.tar.zst")),
    )
    .expect("link the outside tarball");
    fs::write(
        linked.path().join("_service"),
        format!(
            "<services>\n    <service name=\"cargo_vendor\" mode=\"manual\">\n        <param name=\"srcdir\">geectl-{version}.tar.zst</param>\n        <param name=\"compression\">zst</param>\n        <param name=\"update\">false</param>\n        <param name=\"filter\">true</param>\n        <param name=\"versioned-dirs\">false</param>\n    </service>\n</services>\n"
        ),
    )
    .expect("write the linked _service");
    let request =
        ServiceRunRequest::new(linked.path().to_path_buf(), ServiceRunMode::ManualRun).live();
    let err = build
        .service_run(&request)
        .expect_err("service run succeeded with a symlinked srcdir");
    assert_eq!(err.kind(), ErrorKind::InvalidInput);
    let message = format!("{err}");
    assert!(
        message.contains("cargo_vendor")
            && message.contains(&format!("geectl-{version}.tar.zst"))
            && message.contains("symlink"),
        "symlink-srcdir refusal names the service, the expected path and the link: {message}"
    );
    assert!(
        !linked.path().join("vendor.tar.zst").is_file(),
        "cargo_vendor ran before the symlink refusal"
    );
}
