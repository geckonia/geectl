//! The standalone packager-facing check binary: exit status and
//! findings over a local package directory, no network, no auth.

#![cfg(feature = "registry")]
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

// The binary under test is the subject; no test pins to reach it.
#[allow(clippy::disallowed_methods)]
fn run(args: &[&Path]) -> Output {
    let args: Vec<&OsStr> = args.iter().map(|arg| arg.as_os_str()).collect();
    run_os(&args)
}

// The binary under test is the subject; no test pins to reach it.
#[allow(clippy::disallowed_methods)]
fn run_os(args: &[&OsStr]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_opensuse-source-check"))
        .args(args)
        .output()
        .expect("run opensuse-source-check")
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
fn clean_package_passes_and_reports_skipped() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let dir = tmp.path().join("foo");
    package(&dir, GOOD_SPEC);
    let out = run(&[&dir]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(0), "stdout: {stdout}");
    assert!(
        stdout.contains("skipped:"),
        "skipped rules surface: {stdout}"
    );
    // A plain local archive source is not downloadable, so it
    // emits no archive-read skip notice; that notice is for
    // downloadable HTTP(S) sources only.
    assert!(
        !stdout.contains("referenced archives are not read"),
        "no archive notice for a local source: {stdout}"
    );
}

#[test]
fn downgrade_against_base_refuses_on_every_target_kind() {
    // The full-EVR guard judges against --base whatever target
    // kind is named, Tumbleweed included, and with none named.
    let tmp = tempfile::tempdir().expect("tempdir");
    let dir = tmp.path().join("foo");
    package(&dir, GOOD_SPEC);
    let base = tmp.path().join("base");
    package(
        &base,
        &GOOD_SPEC.replace("Version:        1.0", "Version:        2.0"),
    );
    for target in [Some("tumbleweed"), Some("release"), None] {
        let mut args: Vec<&OsStr> = vec![OsStr::new("--base"), base.as_os_str()];
        if let Some(kind) = target {
            args.push(OsStr::new("--target"));
            args.push(OsStr::new(kind));
        }
        args.push(dir.as_os_str());
        let out = run_os(&args);
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert_eq!(out.status.code(), Some(1), "{target:?}: {stdout}");
        assert!(
            stdout.contains(
                "error: version-downgrade: foo.spec: filed EVR 1.0-0 is older than 2.0-0 in the target — a downgrade"
            ),
            "{target:?}: {stdout}"
        );
    }
}

#[test]
fn history_rewrite_against_base_refuses_unless_recorded() {
    // The head rewrites the older entry against --base: the
    // check refuses it, and --allow-history-rewrite records
    // the deliberate rewrite, skipped with its reason.
    let tmp = tempfile::tempdir().expect("tempdir");
    let base = tmp.path().join("base");
    package(&base, GOOD_SPEC);
    let dir = tmp.path().join("foo");
    package(&dir, GOOD_SPEC);
    fs::write(
        dir.join("foo.changes"),
        "-------------------------------------------------------------------\n\
         Wed Dec 23 10:00:00 UTC 2026 - Packager <packager@example.com>\n\n\
         - Fix a crash (boo#123456)\n\n\
         -------------------------------------------------------------------\n\
         Mon Dec 22 10:00:00 UTC 2026 - Packager <packager@example.com>\n\n\
         - Initial packages\n",
    )
    .expect("write rewritten changes");
    let out = run_os(&[OsStr::new("--base"), base.as_os_str(), dir.as_os_str()]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(1), "stdout: {stdout}");
    assert!(
        stdout.contains("history is not preserved"),
        "default refuses the rewrite: {stdout}"
    );
    let out = run_os(&[
        OsStr::new("--base"),
        base.as_os_str(),
        OsStr::new("--allow-history-rewrite"),
        dir.as_os_str(),
    ]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        !stdout.contains("history is not preserved"),
        "recorded override does not refuse: {stdout}"
    );
    assert!(
        stdout.contains("history rewrite is allowed"),
        "skip carries its reason: {stdout}"
    );
}

#[test]
fn forbidden_files_path_fails() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let dir = tmp.path().join("foo");
    package(
        &dir,
        &GOOD_SPEC.replace("%license LICENSE", "/usr/man/man1/foo.1.gz"),
    );
    let out = run(&[&dir]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(1), "stdout: {stdout}");
    assert!(
        stdout.contains("error: files-forbidden-path:"),
        "forbidden path finding: {stdout}"
    );
}

#[test]
fn missing_source_file_fails() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let dir = tmp.path().join("foo");
    package(
        &dir,
        &GOOD_SPEC.replace("foo-%{version}.tar.gz", "bar-%{version}.tar.gz"),
    );
    let out = run(&[&dir]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(1), "stdout: {stdout}");
    assert!(stdout.contains("error:"), "error finding: {stdout}");
}

#[test]
fn unreadable_directory_is_usage_failure() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let missing = tmp.path().join("nope");
    let out = run(&[&missing]);
    assert_eq!(out.status.code(), Some(2));
}

#[cfg(unix)]
#[test]
fn symlink_entry_refuses() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let dir = tmp.path().join("foo");
    package(&dir, GOOD_SPEC);
    std::os::unix::fs::symlink("/etc/passwd", dir.join("evil.spec")).expect("symlink");
    let out = run(&[&dir]);
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn specless_directory_refuses() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let dir = tmp.path().join("foo");
    fs::create_dir_all(&dir).expect("create");
    fs::write(dir.join("_link"), "<link/>").expect("write");
    let out = run(&[&dir]);
    assert_eq!(out.status.code(), Some(2));
}

// APFS rejects a non-UTF-8 name at creation (EILSEQ), so this
// behaviour cannot be exercised on macOS at all.
#[cfg(all(unix, not(target_os = "macos")))]
#[test]
fn non_utf8_parent_directory_works_positional_and_base() {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;

    let tmp = tempfile::tempdir().expect("tempdir");
    let mut parent_name = b"bad-".to_vec();
    parent_name.push(0xff);
    parent_name.extend_from_slice(b"-parent");
    let parent = tmp.path().join(OsString::from_vec(parent_name));
    let dir = parent.join("foo");
    package(&dir, GOOD_SPEC);
    let base = parent.join("base");
    package(&base, GOOD_SPEC);
    // The base carries an older entry, so the package entry is a
    // real submission diff rather than an identical .changes.
    fs::write(
        base.join("foo.changes"),
        "-------------------------------------------------------------------\n\
         Sun Dec 21 10:00:00 UTC 2026 - Packager <packager@example.com>\n\n\
         - Older package\n",
    )
    .expect("write base changes");
    fs::write(
        dir.join("foo.changes"),
        "-------------------------------------------------------------------\n\
         Mon Dec 22 10:00:00 UTC 2026 - Packager <packager@example.com>\n\n\
         - Initial package\n\n\
         -------------------------------------------------------------------\n\
         Sun Dec 21 10:00:00 UTC 2026 - Packager <packager@example.com>\n\n\
         - Older package\n",
    )
    .expect("write package changes");

    let positional = run(&[&dir]);
    assert_eq!(
        positional.status.code(),
        Some(0),
        "positional stdout: {} stderr: {}",
        String::from_utf8_lossy(&positional.stdout),
        String::from_utf8_lossy(&positional.stderr)
    );

    let with_base = run_os(&[OsStr::new("--base"), base.as_os_str(), dir.as_os_str()]);
    assert_eq!(
        with_base.status.code(),
        Some(0),
        "--base stdout: {} stderr: {}",
        String::from_utf8_lossy(&with_base.stdout),
        String::from_utf8_lossy(&with_base.stderr)
    );
}

#[test]
fn url_source_reports_archives_not_read() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let dir = tmp.path().join("foo");
    package(
        &dir,
        &GOOD_SPEC.replace(
            "foo-%{version}.tar.gz",
            "https://example.com/foo-%{version}.tar.gz",
        ),
    );
    let out = run(&[&dir]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(0), "stdout: {stdout}");
    assert!(
        stdout.contains("referenced archives are not read or digest-checked"),
        "offline scope is explicit: {stdout}"
    );
}

#[test]
fn specless_base_compares_against_existing_changes() {
    // A submission adding the first spec compares against the
    // base .changes: the no-spec gate is head-only, as in the
    // geectl comparison.
    let tmp = tempfile::tempdir().expect("tempdir");
    let base = tmp.path().join("base");
    fs::create_dir_all(&base).expect("create base");
    fs::write(
        base.join("foo.changes"),
        "-------------------------------------------------------------------\n\
         Sun Dec 21 10:00:00 UTC 2026 - Packager <packager@example.com>\n\n\
         - Older package\n",
    )
    .expect("write base changes");
    let dir = tmp.path().join("foo");
    package(&dir, GOOD_SPEC);
    fs::write(
        dir.join("foo.changes"),
        "-------------------------------------------------------------------\n\
         Mon Dec 22 10:00:00 UTC 2026 - Packager <packager@example.com>\n\n\
         - Initial package\n\n\
         -------------------------------------------------------------------\n\
         Sun Dec 21 10:00:00 UTC 2026 - Packager <packager@example.com>\n\n\
         - Older package\n",
    )
    .expect("write package changes");
    let out = run_os(&[OsStr::new("--base"), base.as_os_str(), dir.as_os_str()]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout: {stdout} stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    // The spec-less base has no holders to compare, and says so.
    assert!(
        stdout.contains("skipped: copyright-holder: the base set carries no .spec file"),
        "copyright skip surfaces: {stdout}"
    );
    // Pin that the base was actually read: identical .changes
    // against the spec-less base carries no new entry. Dropping
    // or filtering a spec-less base would pass this clean.
    fs::copy(base.join("foo.changes"), dir.join("foo.changes")).expect("copy changes");
    let out = run_os(&[OsStr::new("--base"), base.as_os_str(), dir.as_os_str()]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(1), "stdout: {stdout}");
    assert!(
        stdout.contains("submission-carries-entry"),
        "base comparison ran: {stdout}"
    );
}

#[test]
fn missing_changes_file_fails_without_base() {
    // No --base: the whole package is the submission, so a spec
    // with no .changes must not pass clean.
    let tmp = tempfile::tempdir().expect("tempdir");
    let dir = tmp.path().join("foo");
    package(&dir, GOOD_SPEC);
    fs::remove_file(dir.join("foo.changes")).expect("remove changes");
    let out = run(&[&dir]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(1), "stdout: {stdout}");
    assert!(
        stdout.contains("spec-has-changes-file"),
        "missing changes reported: {stdout}"
    );
}

#[test]
fn help_does_not_mask_invalid_args() {
    let out = run_os(&[OsStr::new("--bogus"), OsStr::new("--help")]);
    assert_eq!(out.status.code(), Some(2));
    let out = run_os(&[OsStr::new("--help")]);
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("-V, --version"),
        "usage names the version flag: {stdout}"
    );
}

#[test]
fn version_prints_name_and_crate_version() {
    for flag in ["-V", "--version"] {
        let out = run_os(&[OsStr::new(flag)]);
        assert_eq!(
            out.status.code(),
            Some(0),
            "{flag} stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&out.stdout),
            format!("opensuse-source-check {}\n", env!("CARGO_PKG_VERSION")),
            "{flag} stdout"
        );
        assert!(out.stderr.is_empty(), "{flag} stderr is empty");
    }
}

#[test]
fn version_does_not_mask_invalid_args() {
    // Like --help, --version is a solo flag: combined with a
    // directory, repeated, or beside an unknown option it is a
    // usage failure, never a version print that hides the rest.
    for args in [
        vec!["--version", "--version"],
        vec!["-V", "-V"],
        vec!["--version", "somedir"],
        vec!["somedir", "--version"],
        vec!["--bogus", "--version"],
        vec!["--help", "--version"],
    ] {
        let args: Vec<&OsStr> = args.iter().map(OsStr::new).collect();
        let out = run_os(&args);
        assert_eq!(
            out.status.code(),
            Some(2),
            "{args:?} stdout: {}",
            String::from_utf8_lossy(&out.stdout)
        );
    }
}

#[test]
fn specless_head_refuses_even_with_base() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let base = tmp.path().join("base");
    package(&base, GOOD_SPEC);
    let dir = tmp.path().join("foo");
    fs::create_dir_all(&dir).expect("create");
    fs::write(dir.join("_link"), "<link/>").expect("write");
    let out = run_os(&[OsStr::new("--base"), base.as_os_str(), dir.as_os_str()]);
    assert_eq!(out.status.code(), Some(2));
}

/// A base/head pair whose `.changes` compare clean: the base
/// carries the older entry, the head carries the new entry on
/// top of it. The new entry mentions dropping `fix.patch`, so
/// a base-only patch of that name deletes changelog-clean —
/// the base file name is still compared, only its bytes are
/// not read.
fn base_and_head(tmp: &Path) -> (PathBuf, PathBuf) {
    let base = tmp.join("base");
    package(&base, GOOD_SPEC);
    fs::write(
        base.join("foo.changes"),
        "-------------------------------------------------------------------\n\
         Sun Dec 21 10:00:00 UTC 2026 - Packager <packager@example.com>\n\n\
         - Older package\n",
    )
    .expect("write base changes");
    let dir = tmp.join("foo");
    package(&dir, GOOD_SPEC);
    fs::write(
        dir.join("foo.changes"),
        "-------------------------------------------------------------------\n\
         Mon Dec 22 10:00:00 UTC 2026 - Packager <packager@example.com>\n\n\
         - Initial package; drop fix.patch\n\n\
         -------------------------------------------------------------------\n\
         Sun Dec 21 10:00:00 UTC 2026 - Packager <packager@example.com>\n\n\
         - Older package\n",
    )
    .expect("write package changes");
    (base, dir)
}

#[test]
fn oversized_base_byte_file_does_not_fail_the_check() {
    // The byte-content validator judges the head only, so a
    // byte-judged file that exists only in the base is listed by
    // name and never read: an oversized base patch must not fail
    // the load. The same file in the head still refuses.
    use opensuse_source_validator::changelog::validate::MAX_VALIDATOR_FILE_BYTES;

    let tmp = tempfile::tempdir().expect("tempdir");
    let (base, dir) = base_and_head(tmp.path());
    // Sparse: the length is the point, not the content.
    let oversized = fs::File::create(base.join("fix.patch")).expect("create base patch");
    oversized
        .set_len((MAX_VALIDATOR_FILE_BYTES + 1) as u64)
        .expect("extend base patch past the cap");
    drop(oversized);
    let out = run_os(&[OsStr::new("--base"), base.as_os_str(), dir.as_os_str()]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout: {} stderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let oversized = fs::File::create(dir.join("fix.patch")).expect("create head patch");
    oversized
        .set_len((MAX_VALIDATOR_FILE_BYTES + 1) as u64)
        .expect("extend head patch past the cap");
    drop(oversized);
    let out = run_os(&[OsStr::new("--base"), base.as_os_str(), dir.as_os_str()]);
    assert_eq!(
        out.status.code(),
        Some(2),
        "an oversized head patch still refuses the load: stdout: {} stderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[cfg(unix)]
#[test]
fn symlinked_base_byte_file_does_not_fail_the_check() {
    // As the oversized case, for the symlink refusal: a linked
    // byte-judged file in the base alone is listed by name, never
    // read; the same link in the head still refuses the load.
    let tmp = tempfile::tempdir().expect("tempdir");
    let (base, dir) = base_and_head(tmp.path());
    let target = tmp.path().join("target.patch");
    fs::write(&target, b"--- a/foo\n+++ b/foo\n@@ -1 +1 @@\n-a\n+b\n").expect("write target patch");
    std::os::unix::fs::symlink(&target, base.join("fix.patch")).expect("symlink base patch");
    let out = run_os(&[OsStr::new("--base"), base.as_os_str(), dir.as_os_str()]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout: {} stderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    std::os::unix::fs::symlink(&target, dir.join("fix.patch")).expect("symlink head patch");
    let out = run_os(&[OsStr::new("--base"), base.as_os_str(), dir.as_os_str()]);
    assert_eq!(
        out.status.code(),
        Some(2),
        "a symlinked head patch still refuses the load: stdout: {} stderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn empty_patch_fails_the_byte_content_check() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let dir = tmp.path().join("foo");
    package(
        &dir,
        &GOOD_SPEC.replace(
            "Source0:        foo-%{version}.tar.gz\n",
            "Source0:        foo-%{version}.tar.gz\nPatch0:         fix.patch\n",
        ),
    );
    fs::write(dir.join("fix.patch"), b"").expect("write empty patch");
    let out = run(&[&dir]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_ne!(out.status.code(), Some(0), "stdout: {stdout}");
    assert!(
        stdout.contains("patch-empty"),
        "the byte rule names itself: {stdout}"
    );
}
