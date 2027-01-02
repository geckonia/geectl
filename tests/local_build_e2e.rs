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
//! The build test checks the fixture package out from the
//! instance and builds that checkout through the build leaf's
//! own sequence (run-mode service run, build gate, engine
//! build) with the validator registry wired, exactly as the
//! CLI leaf does: a checkout identical to the server is the
//! representative local-build proof, and the gate must not
//! refuse it as a submission carrying no `.changes` entry.
//! The standalone `precommit` leaf still refuses the same
//! tree, and the gate shapes beside it (a patch change before
//! its changelog entry, an older EVR, a plain directory) pin
//! the same split against the real server base.
//!
//! The same test then creates a brand-new empty package in the
//! fixture project, checks it out before any revision exists,
//! commits the fixture spec as its first revision, and builds
//! that checkout: the first-package shape, end to end.
//!
//! A second test runs the checked-in OBS `_service` service chain
//! (recompress, cargo_vendor, cargo_audit) on a synthetic tarball:
//! the service run makes no OBS client call, so the instance URL
//! is only a formality there.

// Integration tests drive the binary and the process environment directly,
// outside the library env seam.
#![allow(clippy::disallowed_methods)]
use geectl::auth::Credentials;
use geectl::config::Config;
use geectl::debug::Debug;
use geectl::error::ErrorKind;
use geectl::http::{Timeout, UreqClient, is_loopback_url};
use geectl::local_build::{
    BuildRecord, BuildRequest, LocalBuild, PrecommitRecord, ServiceRunMode, ServiceRunRecord,
    ServiceRunRequest, selinux_enforcing,
};
use geectl::obs::{DevelGuardBypass, DryRun, ObsClient};
use geectl::url::sanitize_url_for_error;
use geectl::validators::ValidatorRegistry;
use geectl::working_copy;
use geectl::working_copy::ServiceSkips;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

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

/// Check the fixture package out from the live instance: a real
/// working copy of `geectl:e2e/geectl-e2e-hello`, identical to
/// the server target the provision script uploaded. The temp
/// dir owns the checkout and must outlive it.
fn checkout_fixture_package(client: &ObsClient) -> (TempDir, PathBuf) {
    let dir = TempDir::new();
    let wc = working_copy::checkout(
        client,
        "geectl:e2e",
        "geectl-e2e-hello",
        None,
        dir.path(),
        None,
        &DryRun::new(false),
    )
    .expect("checkout the fixture package")
    .expect("checkout is live, not a dry run");
    let root = wc.root.clone();
    assert!(
        root.join("geectl-e2e-hello.spec").is_file(),
        "the checkout carries no fixture spec: {}",
        root.display()
    );
    (dir, root)
}

/// The build leaf's gate sequence for `source`: the run-mode
/// service run, then the build gate over its record, sharing
/// `deadline` — the sequence `local-build build` runs before
/// the engine, so the gate judges the tree as a local build,
/// never as a submission.
fn build_gate(build: &LocalBuild, source: &Path, deadline: std::time::Instant) -> PrecommitRecord {
    let service_req = ServiceRunRequest::new(source.to_path_buf(), ServiceRunMode::Run).live();
    let services = build
        .service_run_with_deadline(&service_req, deadline)
        .expect("run-mode service run succeeds");
    build
        .precommit_with_deadline(source, None, 3600, deadline, false, Some(&services))
        .expect("build gate passes")
}

/// Assert the gate record names every rule in `rules` as
/// skipped: a submission-delta rule a local build does not run
/// reports skipped, never passed silently.
fn assert_gate_skips(record: &PrecommitRecord, rules: &[&str]) {
    for rule in rules {
        assert!(
            record
                .skipped
                .iter()
                .any(|line| line.contains(&format!("skipped: {rule}: a local build"))),
            "build gate does not name {rule} as skipped for a local build: {:?}",
            record.skipped
        );
    }
}

/// The submission-delta rules: the ones that judge what a
/// submission carries over its base, never the tree itself.
const SUBMISSION_DELTA_RULES: [&str; 3] = [
    "submission-carries-entry",
    "patches-mentioned-in-changelog",
    "version-downgrade",
];

/// A package name unique to this run: the rootless and
/// privileged shapes run against the same instance in sequence,
/// so the empty package each shape creates must not be the one
/// the other shape already committed a first revision into.
/// Only digits and hyphens past the prefix: a valid OBS name,
/// and a valid spec `Name:`.
fn unique_empty_package_name() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system time is after the epoch")
        .as_nanos();
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    format!("geectl-e2e-empty-{}-{nanos}-{n}", std::process::id())
}

/// Wait until the scheduler resolves `package`'s buildinfo in
/// the fixture repository: a package committed seconds ago is
/// registered by the backend asynchronously, and the buildinfo
/// read answers 404 (or an unresolved error) until the
/// scheduler has scanned the new revision. The repository's
/// download-on-demand payload is already resolved for the
/// fixture package, so this waits on registration, not on a
/// fresh metadata fetch.
fn wait_for_buildinfo(client: &ObsClient, package: &str) {
    let deadline = std::time::Instant::now() + Duration::from_secs(600);
    let mut last;
    loop {
        match client.buildinfo("geectl:e2e", package, "standard", std::env::consts::ARCH) {
            Ok(info) if info.error.is_none() && !info.bdeps.is_empty() => return,
            Ok(info) => last = format!("error: {:?}, {} deps", info.error, info.bdeps.len()),
            Err(err) => last = format!("{err}"),
        }
        assert!(
            std::time::Instant::now() < deadline,
            "buildinfo for {package} did not resolve within 600s; last: {last}"
        );
        std::thread::sleep(Duration::from_secs(5));
    }
}

/// Assert a green engine build of `package`: verdict, exit
/// code, container shape, engine and image identity, the built
/// RPMs, and the copy_sources git branch (the log's
/// source-mtime line, which only that branch writes for a
/// checkout carrying no `_scmsync.obsinfo`).
fn assert_green_build(record: &BuildRecord, package: &str, privileged: bool) {
    assert_eq!(record.verdict, "green");
    assert_eq!(record.exit_code, 0);
    assert_eq!(
        record.privileged, privileged,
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
                .is_some_and(|name| name.to_string_lossy().contains(package)),
            "unexpected RPM built: {}",
            rpm.display()
        );
    }
    let log = fs::read_to_string(&record.log_path).expect("read the build log");
    assert!(
        log.contains("setting source mtime to"),
        "the build log carries no source-mtime line: copy_sources did not take the git branch; log: {}",
        record.log_path.display()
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
    assert!(
        on_path("git"),
        "git is not on PATH: checking the fixture package out needs it"
    );
    let cache = TempDir::new();
    // The validator registry the CLI leaf wires on every
    // local-build gate: without it the gate judges nothing and
    // a submission rule leaking into a build passes unseen.
    let validators = ValidatorRegistry::new();
    let build = LocalBuild::new(Some(&client), cache.path().to_path_buf())
        .with_validators(Some(&validators))
        .with_debug(debug);
    // The identical-checkout shape: the fixture package checked
    // out from the server, unmodified. Building the exact
    // committed tree is the representative proof for a package
    // already uploaded, so the build gate must pass it and name
    // the submission-delta rules as skipped; the standalone
    // precommit leaf judges a submission and still refuses the
    // same tree for carrying no new `.changes` entry.
    let (_identical_dir, source) = checkout_fixture_package(&client);
    let err = build
        .precommit(&source, None, 3600, false)
        .expect_err("standalone precommit passed a checkout identical to the server");
    assert!(
        format!("{err}").contains("submission-carries-entry"),
        "standalone precommit refuses the identical tree on submission-carries-entry: {err}"
    );
    let deadline = std::time::Instant::now() + Duration::from_secs(3600);
    let gate = build_gate(&build, &source, deadline);
    assert_gate_skips(&gate, &SUBMISSION_DELTA_RULES);

    // A patch change before its changelog entry: the tree a
    // packager builds to prove the patch compiles, before the
    // entry is written. The build gate passes it; the
    // standalone leaf refuses it on the unmentioned patch.
    let (_patched_dir, patched) = checkout_fixture_package(&client);
    let spec_path = patched.join("geectl-e2e-hello.spec");
    let spec = fs::read_to_string(&spec_path).expect("read the checked-out spec");
    let patched_spec = spec
        .replace(
            "BuildArch:      noarch\n",
            "BuildArch:      noarch\nPatch0:         fix.patch\n",
        )
        .replace("%prep\n", "%prep\n%patch -P 0 -p1\n");
    assert_ne!(
        patched_spec, spec,
        "the patch edit did not land in the spec"
    );
    fs::write(&spec_path, patched_spec).expect("write the patched spec");
    fs::write(
        patched.join("fix.patch"),
        "--- a/x\n+++ b/x\n@@ -1 +1 @@\n-a\n+b\n",
    )
    .expect("write the patch");
    let err = build
        .precommit(&patched, None, 3600, false)
        .expect_err("standalone precommit passed a patch change with no changelog entry");
    assert!(
        format!("{err}").contains("patches-mentioned-in-changelog"),
        "standalone precommit refuses the unmentioned patch: {err}"
    );
    let gate = build_gate(
        &build,
        &patched,
        std::time::Instant::now() + Duration::from_secs(3600),
    );
    assert_gate_skips(&gate, &SUBMISSION_DELTA_RULES);

    // An older EVR than the server target: building it locally
    // files no downgrade against the target, so the build gate
    // passes it while the standalone leaf refuses it.
    let (_older_dir, older) = checkout_fixture_package(&client);
    let spec_path = older.join("geectl-e2e-hello.spec");
    let spec = fs::read_to_string(&spec_path).expect("read the checked-out spec");
    let older_spec = spec.replace("Version:        1.0", "Version:        0.9");
    assert_ne!(
        older_spec, spec,
        "the version edit did not land in the spec"
    );
    fs::write(&spec_path, older_spec).expect("write the older spec");
    let err = build
        .precommit(&older, None, 3600, false)
        .expect_err("standalone precommit passed an older EVR");
    assert!(
        format!("{err}").contains("version-downgrade"),
        "standalone precommit refuses the older EVR: {err}"
    );
    let gate = build_gate(
        &build,
        &older,
        std::time::Instant::now() + Duration::from_secs(3600),
    );
    assert_gate_skips(&gate, &SUBMISSION_DELTA_RULES);

    // A plain directory: no checkout record names a base, so
    // the gate has nothing to compare against and passes the
    // tree as it stands, naming no submission-delta skip.
    let plain = TempDir::new();
    fs::copy(
        source.join("geectl-e2e-hello.spec"),
        plain.path().join("geectl-e2e-hello.spec"),
    )
    .expect("copy the fixture spec into a plain directory");
    let gate = build_gate(
        &build,
        plain.path(),
        std::time::Instant::now() + Duration::from_secs(3600),
    );
    assert!(
        gate.skipped
            .iter()
            .all(|line| !line.contains("submission-carries-entry")),
        "plain-directory gate names a base-relative skip with no base: {:?}",
        gate.skipped
    );

    // The build itself, on the identical checkout, sharing the
    // gate's deadline as the CLI leaf shares one budget across
    // the service run, the gate, and the engine. The checkout
    // is a git working copy, so the engine's copy_sources git
    // branch runs: `.git` sits inside the bind-mounted source
    // dir itself.
    let mut request = BuildRequest::new(
        source.clone(),
        "geectl:e2e",
        "standard",
        std::env::consts::ARCH,
    )
    .live();
    request.privileged = shape == Shape::Privileged;
    let record = build
        .build_with_deadline(&request, deadline)
        .expect("local build of the identical checkout succeeds");
    assert_green_build(&record, "geectl-e2e-hello", request.privileged);

    // The empty-package shape: a brand-new package in the
    // fixture project has no revision yet, so checkout succeeds
    // as an empty working copy on the empty OBS base, the first
    // spec commits as revision 1, and that checkout builds.
    // The spec is the fixture spec under the new package's
    // name, so the build is the same ordinary shape as above.
    let package = unique_empty_package_name();
    client
        .create_package(
            "geectl:e2e",
            &package,
            "geectl local-build e2e empty package",
            "Created by the local-build e2e test; the instance is destroyed after the run.",
            &DryRun::new(false),
        )
        .expect("create the empty package");
    let empty_dir = TempDir::new();
    let mut wc = working_copy::checkout(
        &client,
        "geectl:e2e",
        &package,
        None,
        empty_dir.path(),
        None,
        &DryRun::new(false),
    )
    .expect("checkout the empty package")
    .expect("checkout is live, not a dry run");
    assert_eq!(wc.backend, working_copy::Backend::Obs);
    assert!(
        matches!(&wc.base, working_copy::Base::Obs { rev, srcmd5 } if rev.is_empty() && srcmd5.is_empty()),
        "the empty package stands on the empty OBS base: {:?}",
        wc.base
    );
    assert_eq!(wc.base.as_obs(), None, "the empty base carries no revision");
    assert!(
        working_copy::status(&wc)
            .expect("status the empty checkout")
            .is_empty(),
        "the empty checkout is clean"
    );
    let spec_name = format!("{package}.spec");
    assert!(
        !wc.root.join(&spec_name).exists(),
        "the empty checkout already carries a spec"
    );
    let fixture_spec =
        fs::read_to_string(source.join("geectl-e2e-hello.spec")).expect("read the fixture spec");
    let spec = fixture_spec.replace("geectl-e2e-hello", &package);
    assert_ne!(spec, fixture_spec, "the spec rename did not land");
    fs::write(wc.root.join(&spec_name), &spec).expect("write the first spec");
    working_copy::add(&wc, std::slice::from_ref(&spec_name), &DryRun::new(false))
        .expect("stage the first spec");
    let report = working_copy::commit(
        &mut wc,
        Some(&client),
        &base,
        &Config::default(),
        "Initial commit",
        ServiceSkips::none(),
        true,
        false,
        None,
        &DryRun::new(false),
        DevelGuardBypass::Enforce,
    )
    .expect("commit the first spec")
    .expect("commit is live, not a dry run");
    assert!(
        matches!(&report.landed, working_copy::Base::Obs { rev, .. } if rev == "1"),
        "the first commit lands as revision 1: {:?}",
        report.landed
    );
    assert_eq!(wc.base.as_obs().map(|(rev, _)| rev), Some("1"));
    assert!(
        working_copy::status(&wc)
            .expect("status after the first commit")
            .is_empty(),
        "the working copy is clean after the first commit"
    );
    // The committed checkout is identical to the server, so the
    // build gate passes it naming the submission-delta rules as
    // skipped, exactly as for the fixture package.
    let deadline = std::time::Instant::now() + Duration::from_secs(3600);
    let gate = build_gate(&build, &wc.root, deadline);
    assert_gate_skips(&gate, &SUBMISSION_DELTA_RULES);
    wait_for_buildinfo(&client, &package);
    let mut request = BuildRequest::new(
        wc.root.clone(),
        "geectl:e2e",
        "standard",
        std::env::consts::ARCH,
    )
    .live();
    request.privileged = shape == Shape::Privileged;
    let record = build
        .build_with_deadline(&request, deadline)
        .expect("local build of the first-revision checkout succeeds");
    assert_green_build(&record, &package, request.privileged);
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
