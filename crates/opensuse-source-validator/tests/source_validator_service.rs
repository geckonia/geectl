//! The OBS source service entry: the successor contract to the
//! shell `source_validator` service. The service runner invokes
//! it in the package directory with `--outdir DIR` and no other
//! parameters; it validates the sources in place, writes
//! nothing, and exits 0 clean / 1 on any finding or refusal.
//! No network, no auth.

#![cfg(feature = "registry")]
use std::ffi::OsStr;
use std::fs;
use std::path::Path;
use std::process::{Command, Output};

// The binary under test is the subject; no test pins to reach it.
#[allow(clippy::disallowed_methods)]
fn run_in(dir: &Path, args: &[&OsStr]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_source_validator"))
        .args(args)
        .current_dir(dir)
        .output()
        .expect("run source_validator")
}

fn package(dir: &Path, spec: &str) {
    fs::create_dir_all(dir).expect("create package dir");
    fs::write(dir.join("foo.spec"), spec).expect("write spec");
    fs::write(dir.join("foo-1.0.tar.gz"), b"tarball").expect("write tarball");
    fs::write(
        dir.join("foo.changes"),
        "-------------------------------------------------------------------\n\
         Mon Dec 22 10:00:00 UTC 2026 - Packager <packager@example.com>\n\n\
         - Initial package\n",
    )
    .expect("write changes");
}

const GOOD_SPEC: &str = "\
Name:           foo
Version:        1.0
Release:        0
Summary:        Foo
License:        MIT
Source0:        foo-%{version}.tar.gz

%description
Foo.

%prep
%setup -q

%files
%license LICENSE

%changelog
";

#[test]
fn clean_package_in_cwd_passes_with_outdir_and_writes_nothing() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let dir = tmp.path().join("foo");
    package(&dir, GOOD_SPEC);
    let outdir = tmp.path().join("out");
    fs::create_dir_all(&outdir).expect("create outdir");
    let out = run_in(&dir, &[OsStr::new("--outdir"), outdir.as_os_str()]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout: {stdout} stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        stdout.contains("skipped:"),
        "skipped rules surface: {stdout}"
    );
    // A plain local archive source is not downloadable, so it
    // emits no archive-read skip notice; that notice is for
    // downloadable HTTP(S) sources only. The man page, README
    // and service definition state exactly this caveat.
    assert!(
        !stdout.contains("referenced archives are not read"),
        "no archive notice for a local source: {stdout}"
    );
    // A validator produces no service output files.
    assert_eq!(
        fs::read_dir(&outdir).expect("read outdir").count(),
        0,
        "outdir stays empty"
    );
}

#[test]
fn clean_package_without_outdir_passes() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let dir = tmp.path().join("foo");
    package(&dir, GOOD_SPEC);
    let out = run_in(&dir, &[]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn error_finding_exits_one() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let dir = tmp.path().join("foo");
    package(
        &dir,
        &GOOD_SPEC.replace("foo-%{version}.tar.gz", "bar-%{version}.tar.gz"),
    );
    let outdir = tmp.path().join("out");
    fs::create_dir_all(&outdir).expect("create outdir");
    let out = run_in(&dir, &[OsStr::new("--outdir"), outdir.as_os_str()]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(1), "stdout: {stdout}");
    assert!(stdout.contains("error:"), "error finding: {stdout}");
}

#[test]
fn unknown_parameter_refuses() {
    // The predecessor service accepts no parameters beyond
    // --outdir; anything else is a runner/configuration error
    // and must not pass as a clean validation.
    let tmp = tempfile::tempdir().expect("tempdir");
    let dir = tmp.path().join("foo");
    package(&dir, GOOD_SPEC);
    for args in [
        vec![OsStr::new("--bogus")],
        vec![OsStr::new("--force")],
        vec![OsStr::new("somedir")],
        vec![OsStr::new("--outdir=/tmp")],
        vec![OsStr::new("--help")],
        vec![OsStr::new("--version")],
    ] {
        let out = run_in(&dir, &args);
        assert_eq!(
            out.status.code(),
            Some(1),
            "{args:?} stdout: {}",
            String::from_utf8_lossy(&out.stdout)
        );
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("Unknown parameter"),
            "{args:?} stderr names the refusal"
        );
    }
}

#[test]
fn outdir_needs_one_existing_directory() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let dir = tmp.path().join("foo");
    package(&dir, GOOD_SPEC);
    // Missing value.
    let out = run_in(&dir, &[OsStr::new("--outdir")]);
    assert_eq!(out.status.code(), Some(1));
    // Nonexistent directory: the runner creates it, so its
    // absence is a misconfiguration, not a clean pass.
    let missing = tmp.path().join("nope");
    let out = run_in(&dir, &[OsStr::new("--outdir"), missing.as_os_str()]);
    assert_eq!(out.status.code(), Some(1));
    // A regular file is not an outdir.
    let file = dir.join("foo.spec");
    let out = run_in(&dir, &[OsStr::new("--outdir"), file.as_os_str()]);
    assert_eq!(out.status.code(), Some(1));
    // Given twice.
    let outdir = tmp.path().join("out");
    fs::create_dir_all(&outdir).expect("create outdir");
    let out = run_in(
        &dir,
        &[
            OsStr::new("--outdir"),
            outdir.as_os_str(),
            OsStr::new("--outdir"),
            outdir.as_os_str(),
        ],
    );
    assert_eq!(out.status.code(), Some(1));
}

#[test]
fn specless_cwd_refuses() {
    // A directory with no .spec is not a package; the service
    // must not report it clean.
    let tmp = tempfile::tempdir().expect("tempdir");
    let dir = tmp.path().join("foo");
    fs::create_dir_all(&dir).expect("create");
    fs::write(dir.join("_link"), "<link/>").expect("write");
    let out = run_in(&dir, &[]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("no .spec file"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[cfg(unix)]
#[test]
fn symlink_entry_refuses() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let dir = tmp.path().join("foo");
    package(&dir, GOOD_SPEC);
    std::os::unix::fs::symlink("/etc/passwd", dir.join("evil.spec")).expect("symlink");
    let out = run_in(&dir, &[]);
    assert_eq!(out.status.code(), Some(1));
}

#[test]
fn service_definition_declares_no_parameters() {
    // The .service definition installed beside the binary is
    // the runner-facing contract: service name source_validator,
    // no declared parameters (matching the predecessor), so the
    // runner passes only --outdir.
    let definition = include_str!("../obs/source_validator.service");
    assert!(
        definition.contains("<service name=\"source_validator\">"),
        "service name: {definition}"
    );
    assert!(
        !definition.contains("<parameter"),
        "no parameters declared: {definition}"
    );
}
