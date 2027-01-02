//! Integration tests: the CLI as a binary (help, version, output shape).
//!
//! These run the built binary via `cargo test` (using `CARGO_BIN_EXE_geectl`,
//! set by Cargo for integration tests). They assert the machine contract:
//! `--help` and `--version` exit 0, the version payload is valid JSON on
//! stdout, and errors go to stderr with a structured shape.

// Integration tests drive the binary and the process environment directly,
// outside the library env seam.
#![allow(clippy::disallowed_methods)]
use geectl::changelog::changes::{parse_changes, parse_header};
use std::process::Command;

#[path = "common/mod.rs"]
mod common;

use common::geectl_isolated;

fn geectl() -> Command {
    Command::new(env!("CARGO_BIN_EXE_geectl"))
}

#[test]
fn help_exits_zero() {
    let out = geectl().arg("--help").output().unwrap();
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("geectl"));
}

#[test]
fn ptf_set_release_previews_applies_and_skips_an_identical_release() {
    let dir = tempfile::tempdir().unwrap();
    let spec = dir.path().join("widget.SPEC");
    let old = b"Name: widget\r\n# legacy byte: \xe9\r\nRelease:  1%{?dist}\r\n";
    let new = b"Name: widget\r\n# legacy byte: \xe9\r\nRelease:  <CI_CNT>.3.PTF.42.0\r\n";
    std::fs::write(&spec, old).unwrap();
    let run = |live, format| {
        let mut cmd = geectl_isolated(dir.path());
        cmd.current_dir(dir.path()).args([
            "--format",
            format,
            "ptf",
            "set-release",
            "--bug",
            "42",
            "--base-build",
            "3",
            "--repository",
            "ignored",
        ]);
        if live {
            cmd.arg("--live");
        }
        let out = cmd.output().unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        out.stdout
    };
    let json = |live| serde_json::from_slice::<serde_json::Value>(&run(live, "json")).unwrap();

    let preview = json(false);
    assert_eq!(preview["dry_run"], true);
    assert_eq!(preview["changed"], true);
    assert_eq!(preview["old_release"], "1%{?dist}");
    assert_eq!(preview["new_release"], "<CI_CNT>.3.PTF.42.0");
    assert!(
        preview["plan"][0]
            .as_str()
            .unwrap()
            .starts_with("[dry-run] would:")
    );
    let text = String::from_utf8(run(false, "text")).unwrap();
    assert_eq!(text.lines().next(), Some("dir: ."));
    assert!(text.contains(&format!(
        "{}: would set Release `{}` to `{}`",
        preview["spec"].as_str().unwrap(),
        preview["old_release"].as_str().unwrap(),
        preview["new_release"].as_str().unwrap(),
    )));
    assert_eq!(std::fs::read(&spec).unwrap(), old);

    let applied = json(true);
    assert_eq!(applied["dry_run"], false);
    assert_eq!(applied["changed"], true);
    assert_eq!(std::fs::read(&spec).unwrap(), new);

    assert_eq!(json(true)["changed"], false);
}

#[test]
fn ptf_set_release_validates_bug_before_detecting_base_build() {
    // Auth precedes validation: the detection arm resolves the
    // client before validating --bug, so with no credentials the
    // run fails closed (51); with credentials the bad --bug
    // fails as InvalidInput.
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("widget.spec"), "Release: 1\n").unwrap();
    let args = [
        "ptf",
        "set-release",
        "--bug",
        "invalid",
        "--repository",
        "standard",
        "--arch",
        "x86_64",
    ];
    let out = geectl_isolated(dir.path())
        .current_dir(dir.path())
        .args(args)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(51));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    let out = geectl_isolated(dir.path())
        .current_dir(dir.path())
        .args(args)
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("--bug must contain only digits"));
}

#[test]
fn ptf_set_release_refuses_revisionless_checkout_without_binary_lookup() {
    // A newly created package checks out empty, on the empty
    // base. Base-build detection has no pinned sources to
    // compare against a released build, so set-release refuses
    // before any binary lookup and points at --base-build.
    let (addr, rx) = serve_routes_queued(
        "application/xml",
        &[
            (
                "GET",
                "/source/home:alice/foo/_meta",
                &[(
                    200,
                    "<package name=\"foo\" project=\"home:alice\"></package>",
                )],
            ),
            (
                "GET",
                "/source/home:alice/foo/_scmsync.obsinfo",
                &[(404, "")],
            ),
            (
                "GET",
                "/source/home:alice/foo",
                &[(200, "<directory name=\"foo\" count=\"0\"></directory>")],
            ),
        ],
    );
    let dir = tempfile::tempdir().unwrap();
    let run = |args: &[&str], cwd: &std::path::Path| {
        geectl_isolated(dir.path())
            .current_dir(cwd)
            .env("GEECTL_OBS_URL", format!("http://{addr}"))
            .env("GEECTL_OBS_USERNAME", "test")
            .env("GEECTL_OBS_PASSWORD", "test")
            .args(args)
            .output()
            .unwrap()
    };
    let out = run(&["checkout", "--live", "home:alice", "foo"], dir.path());
    assert!(
        out.status.success(),
        "checkout: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let checkout = dir.path().join("home%3Aalice").join("foo");
    std::fs::write(checkout.join("foo.spec"), "Release: 1\n").unwrap();
    let out = run(
        &[
            "ptf",
            "set-release",
            "--bug",
            "42",
            "--repository",
            "standard",
            "--arch",
            "x86_64",
        ],
        &checkout,
    );
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("no revision yet"),
        "missing-revision error: {stderr}"
    );
    assert!(
        stderr.contains("--base-build"),
        "--base-build hint: {stderr}"
    );
    let requests: Vec<(String, String, String)> = rx.try_iter().collect();
    assert!(
        requests
            .iter()
            .all(|(_, target, _)| !target.starts_with("/build/")),
        "no binary lookup: {requests:?}"
    );
}

#[test]
fn ptf_create_wait_secs_is_bounded_after_auth() {
    // --wait-secs is a local wait like every --deadline-secs leaf:
    // past the 7-day bound it is refused as InvalidInput, but only
    // after the client resolves (auth precedes validation), so
    // with no credentials the run fails closed first.
    let dir = tempfile::tempdir().unwrap();
    let args = [
        "ptf",
        "create",
        "openSUSE:Maintenance:1",
        "widget",
        "--revision",
        "1",
        "--repository",
        "standard",
        "--arch",
        "x86_64",
        "--bug",
        "42",
        "--patch",
        "fix.patch",
        "--message",
        "fix",
        "--author",
        "A U Thor <a@example.com>",
        "--wait-secs",
        "604801",
    ];
    let out = geectl_isolated(dir.path())
        .current_dir(dir.path())
        .args(args)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(51));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    let out = geectl_isolated(dir.path())
        .current_dir(dir.path())
        .args(args)
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr)
            .contains("--wait-secs must be between 0 and 604800 seconds (got 604801)"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn timeout_bounds_are_checked_at_every_dispatch_site() {
    // The shared bound helper is unit-tested in cli.rs; these
    // cases pin the dispatch calls themselves: deleting any one
    // `validate_timeout_secs` call lets its leaf run past the
    // bound (here: into a refused loopback connection, or the
    // local leaf's own failure) instead of refusing as
    // InvalidInput naming the flag. Auth precedes validation
    // where the leaf resolves a client: with no credentials the
    // run fails closed (51) first. The local-build service-run,
    // spec-cleaner, and chroot leaves resolve no client, so
    // their bound fires unconditionally. (`ptf create
    // --wait-secs` above and `request forward-check
    // --deadline-secs` in cli_request.rs carry their own
    // cases.)
    let dir = tempfile::tempdir().unwrap();
    let obs: &[(&str, &str)] = &[
        ("GEECTL_OBS_URL", "http://127.0.0.1:9"),
        ("GEECTL_OBS_USERNAME", "test"),
        ("GEECTL_OBS_PASSWORD", "test"),
    ];
    let both: &[(&str, &str)] = &[
        ("GEECTL_OBS_URL", "http://127.0.0.1:9"),
        ("GEECTL_OBS_USERNAME", "test"),
        ("GEECTL_OBS_PASSWORD", "test"),
        ("GEECTL_GITEA_URL", "http://127.0.0.1:9"),
        ("GEECTL_GITEA_TOKEN", "tok-fake"),
    ];
    // (args, credentials, missing-credentials-first, bound message)
    type Case<'a> = (&'a [&'a str], &'a [(&'a str, &'a str)], bool, &'a str);
    let cases: &[Case<'_>] = &[
        (
            &[
                "branch",
                "create",
                "--project",
                "games",
                "--package",
                "descent3",
                "--first-build-deadline-secs",
                "604801",
            ],
            both,
            true,
            "--first-build-deadline-secs must be between 0 and 604800 seconds (got 604801)",
        ),
        (
            &[
                "build",
                "wait-for-results",
                "home:alice",
                "--deadline-secs",
                "604801",
            ],
            obs,
            true,
            "--deadline-secs must be between 0 and 604800 seconds (got 604801)",
        ),
        (
            &[
                "build",
                "verdict",
                "home:alice",
                "foo",
                "--deadline-secs",
                "604801",
            ],
            obs,
            true,
            "--deadline-secs must be between 0 and 604800 seconds (got 604801)",
        ),
        (
            &[
                "pull-request",
                "pr-build-status",
                "gitea:owner/repo#1",
                "--deadline-secs",
                "604801",
            ],
            both,
            true,
            "--deadline-secs must be between 0 and 604800 seconds (got 604801)",
        ),
        // Every local-build leaf arm of the one dispatch match:
        // precommit and build resolve credentials first, the
        // other three resolve no client.
        (
            &[
                "local-build",
                "service-run",
                "src",
                "--timeout-secs",
                "604801",
            ],
            &[],
            false,
            "--timeout-secs must be between 1 and 604800 seconds (got 604801)",
        ),
        (
            &[
                "local-build",
                "precommit",
                "src",
                "--timeout-secs",
                "604801",
            ],
            obs,
            true,
            "--timeout-secs must be between 1 and 604800 seconds (got 604801)",
        ),
        (
            &[
                "local-build",
                "spec-cleaner",
                "src",
                "foo.spec",
                "--timeout-secs",
                "604801",
            ],
            &[],
            false,
            "--timeout-secs must be between 1 and 604800 seconds (got 604801)",
        ),
        (
            &[
                "local-build",
                "build",
                "src",
                "--project",
                "home:alice",
                "--repository",
                "standard",
                "--timeout-secs",
                "604801",
            ],
            obs,
            true,
            "--timeout-secs must be between 1 and 604800 seconds (got 604801)",
        ),
        (
            &[
                "local-build",
                "chroot",
                "src",
                "--project",
                "home:alice",
                "--repository",
                "standard",
                "--timeout-secs",
                "604801",
            ],
            &[],
            false,
            "--timeout-secs must be between 1 and 604800 seconds (got 604801)",
        ),
        // Zero is not a local-build timeout: the chroot leaf
        // refuses it at the same dispatch check, before the
        // leaf reads stdin or touches the root.
        (
            &[
                "local-build",
                "chroot",
                "src",
                "--project",
                "home:alice",
                "--repository",
                "standard",
                "--timeout-secs",
                "0",
            ],
            &[],
            false,
            "--timeout-secs must be between 1 and 604800 seconds (got 0)",
        ),
    ];
    for (args, credentials, missing_first, bound) in cases {
        if *missing_first {
            let out = geectl_isolated(dir.path())
                .current_dir(dir.path())
                .args(*args)
                .output()
                .unwrap();
            assert_eq!(out.status.code(), Some(51), "args: {args:?}");
            let value: serde_json::Value =
                serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
            assert_eq!(
                value["error"]["code"], "missing_credentials",
                "args: {args:?}"
            );
        }
        let mut cmd = geectl_isolated(dir.path());
        cmd.current_dir(dir.path()).args(*args);
        for (name, value) in *credentials {
            cmd.env(name, value);
        }
        let out = cmd.output().unwrap();
        assert_eq!(
            out.status.code(),
            Some(2),
            "args: {args:?} stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let value: serde_json::Value =
            serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
        assert_eq!(value["error"]["code"], "invalid_input", "args: {args:?}");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains(bound),
            "args: {args:?} stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[cfg(unix)]
#[test]
fn ptf_set_release_refuses_a_symlink_spec() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("target");
    std::fs::write(&target, "Release: 1\n").unwrap();
    std::os::unix::fs::symlink(&target, dir.path().join("widget.spec")).unwrap();
    let out = geectl_isolated(dir.path())
        .current_dir(dir.path())
        .args([
            "ptf",
            "set-release",
            "--bug",
            "42",
            "--base-build",
            "3",
            "--live",
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("not a regular spec file"));
    assert_eq!(std::fs::read_to_string(target).unwrap(), "Release: 1\n");
}

#[test]
fn version_flag_exits_zero() {
    let out = geectl().arg("--version").output().unwrap();
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("geectl"));
}

/// The binary must run under a 1 MiB main-thread stack: the Windows
/// main thread carries 1 MiB, and the unoptimized CLI parse needs
/// more than that. The limit is set in a shell wrapper so the test
/// needs no unsafe code.
#[test]
#[cfg(unix)]
fn version_flag_exits_zero_under_one_mib_stack() {
    let out = Command::new("sh")
        .args([
            "-c",
            "ulimit -s 1024; exec \"$@\"",
            "sh",
            env!("CARGO_BIN_EXE_geectl"),
            "--version",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("geectl"));
}

#[test]
fn version_subcommand_prints_json_on_stdout() {
    let out = geectl().arg("version").output().unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    let value: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap();
    assert_eq!(value["name"], "geectl");
    assert!(value["version"].is_string());
    // Nothing but the payload on stdout.
    assert_eq!(stdout.trim().lines().count(), 1);
}

#[test]
fn no_subcommand_prints_version_payload() {
    let out = geectl().output().unwrap();
    assert!(out.status.success());
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["name"], "geectl");
}

#[test]
fn text_format_prints_human_readable_version() {
    let out = geectl()
        .args(["--format", "text", "version"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.trim().starts_with("geectl "));
}

#[test]
fn unknown_flag_fails_with_json_error_on_stderr() {
    let out = geectl().arg("--no-such-flag").output().unwrap();
    assert!(!out.status.success());
    // Parse errors go through the single JSON error path (exit 2,
    // InvalidInput), not clap's default usage text. Stdout stays
    // empty: it carries only the result payload.
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stdout).is_empty());
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
    assert!(value["error"]["message"].is_string());
}

// --- config show / config init integration tests (isolated env) ---

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// Counter for temp dir names: the pid plus a nanosecond timestamp
/// alone collide when two tests run in the same nanosecond, so each
/// call also takes a distinct counter value.
static TEMP_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

/// A temp dir under the system temp dir, removed on drop.
struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let n = TEMP_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "geectl-cli-test-{}-{nanos}-{n}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("create temp dir");
        TempDir(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

impl AsRef<Path> for TempDir {
    fn as_ref(&self) -> &Path {
        &self.0
    }
}

#[test]
fn config_show_with_no_config_reports_defaults() {
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["config", "show"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["obs_url"], "https://api.opensuse.org");
    assert_eq!(value["obs_url_source"], "default");
    assert_eq!(value["gitea_url"], "https://src.opensuse.org");
    assert_eq!(value["gitea_url_source"], "default");
    assert_eq!(value["obs_auth"]["status"], "not_configured");
    assert_eq!(value["gitea_auth"]["status"], "not_configured");
    assert_eq!(value["gitea_ssh_key"]["status"], "not_configured");
    // The exact path, not a suffix: a suffix check passes for a
    // config file in the wrong directory.
    assert_eq!(
        value["config_file"].as_str().unwrap(),
        dir.0.join("geectl").join("config.toml").to_str().unwrap()
    );
}

#[test]
fn config_show_reports_config_file_source() {
    let dir = TempDir::new();
    let config_dir = dir.0.join("geectl");
    fs::create_dir_all(&config_dir).unwrap();
    fs::write(
        config_dir.join("config.toml"),
        "obs_url = \"https://obs.example.com\"\n",
    )
    .unwrap();
    let out = geectl_isolated(&dir)
        .args(["config", "show"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["obs_url"], "https://obs.example.com");
    assert_eq!(value["obs_url_source"], "config");
    assert_eq!(value["gitea_url_source"], "default");
}

#[test]
fn config_show_reports_environment_source() {
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["config", "show"])
        .env("GEECTL_OBS_URL", "https://obs.example.com")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["obs_url"], "https://obs.example.com");
    assert_eq!(value["obs_url_source"], "environment");
}

/// Write a PEM SSH key file into the temp dir (0600 on unix, so
/// the mode check passes) and return its path.
fn write_ssh_key(dir: &TempDir, name: &str) -> PathBuf {
    let path = dir.0.join(name);
    fs::write(
        &path,
        "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n",
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    path
}

/// Write a `.env` file into the temp dir (0600 on unix, so the mode
/// check passes) and return its path.
fn write_dotenv(dir: &TempDir, content: &str) -> PathBuf {
    let path = dir.0.join(".env");
    fs::write(&path, content).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    path
}

#[test]
fn config_show_reports_dotenv_source() {
    let dir = TempDir::new();
    write_dotenv(&dir, "GEECTL_OBS_URL=https://obs.example.com\n");
    let out = geectl_isolated(&dir)
        .env("GEECTL_DOTENV", "1")
        .args(["config", "show"])
        .current_dir(&dir.0)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    // A value from the file resolves like the equivalent environment
    // variable, and reports the same source.
    assert_eq!(value["obs_url"], "https://obs.example.com");
    assert_eq!(value["obs_url_source"], "environment");
}

#[test]
fn dotenv_credentials_resolve_like_environment_variables() {
    let dir = TempDir::new();
    write_dotenv(
        &dir,
        "GEECTL_OBS_USERNAME=alice\nGEECTL_OBS_PASSWORD=s3cr3t\n",
    );
    let out = geectl_isolated(&dir)
        .env("GEECTL_DOTENV", "1")
        .args(["config", "show"])
        .current_dir(&dir.0)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let value: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap();
    assert_eq!(value["obs_auth"]["status"], "configured");
    assert_eq!(value["obs_auth"]["username"], "alice");
    // The password must not appear anywhere in the output.
    assert!(!stdout.contains("s3cr3t"));
    assert!(!String::from_utf8_lossy(&out.stderr).contains("s3cr3t"));
}

#[test]
fn request_forward_check_mine_reads_the_account_from_dotenv() {
    // The account fallback reads the environment snapshot, so a
    // GEECTL_OBS_USERNAME supplied via .env names the account
    // for token credentials, like one from the process
    // environment. The token lives on the alias scope and the
    // username on the plain scope: credential resolution takes
    // the alias Bearer <redacted> (the alias scope wins once any alias
    // variable is set) and the fallback takes the plain
    // username as the identity label — the two scopes are not
    // checked against each other. The stub answers the --mine
    // search with an empty collection, so the run succeeds with
    // no pairs; with the old direct process-env read it failed
    // "cannot determine account".
    let (addr, rx) = serve_routes_queued(
        "application/xml",
        &[(
            "GET",
            "/search/request",
            &[(200, "<collection matches=\"0\"></collection>")],
        )],
    );
    let dir = TempDir::new();
    write_instances_config(&dir, &format!("[instances]\nother = \"http://{addr}\"\n"));
    write_dotenv(
        &dir,
        "GEECTL_OBS_USERNAME=dotenv-user\nGEECTL_OBS_APIKEY_OTHER=test-token\n",
    );
    let out = geectl_isolated(&dir)
        .env("GEECTL_DOTENV", "1")
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .args(["request", "forward-check", "--mine"])
        .current_dir(&dir.0)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["count"], 0);
    // The account the verdicts are judged for travels as the
    // search creator: the stub answers every search the same,
    // so only the captured request shows which account the run
    // judged for.
    let requests: Vec<(String, String, String)> = rx.try_iter().collect();
    assert!(
        requests
            .iter()
            .any(|(_, target, _)| target.starts_with("/search/request")
                && target.contains("dotenv-user")),
        "the search names dotenv-user as creator: {requests:?}"
    );
}

#[test]
fn request_forward_check_under_instance_refuses_the_plain_username() {
    // Under --instance the plain username is never borrowed for
    // another instance: with an alias token and only the plain
    // username set, the run refuses instead of judging the
    // verdicts for the default instance's account. The refusal
    // names the --instance flag, not a variable to set — no
    // alias username variable can fix this run (set alongside
    // the token it is a credential conflict; set alone it is a
    // half-configured credential), so --user is the way out.
    // The stub is never reached — the refusal happens before
    // any search — but it stands so a run that wrongly
    // proceeded would succeed and fail this test instead of
    // passing silently.
    let addr = serve_routes(&[("/search/request", "<collection matches=\"0\"></collection>")]);
    let dir = TempDir::new();
    write_instances_config(&dir, &format!("[instances]\nother = \"http://{addr}\"\n"));
    write_dotenv(
        &dir,
        "GEECTL_OBS_USERNAME=plain-user\nGEECTL_OBS_APIKEY_OTHER=test-token\n",
    );
    let out = geectl_isolated(&dir)
        .env("GEECTL_DOTENV", "1")
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .args(["--instance", "other", "request", "forward-check", "--mine"])
        .current_dir(&dir.0)
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert_eq!(out.status.code(), Some(9));
    let stderr = String::from_utf8_lossy(&out.stderr);
    let value: serde_json::Value = serde_json::from_str(stderr.trim()).unwrap();
    assert_eq!(value["error"]["code"], "config_error");
    let context = value["error"]["context"].as_str().unwrap();
    assert!(
        context.contains("cannot determine account under --instance other"),
        "refusal names the instance: {context}"
    );
    assert!(
        context.contains("pass --user"),
        "refusal names --user: {context}"
    );
}

#[test]
fn request_forward_check_due_verdict_exits_49() {
    // A complete run whose verdict needs action exits 49: the
    // stub answers every forward-check read for one pair over
    // the authenticated routes — no
    // own requests, no Factory package records the devel pair
    // (git-backed shape: the reverse search is empty and the
    // by-name Factory read covers it), the devel tree holds
    // one spec, no forwards,
    // Factory holds the package with different files, and the
    // user maintains the package — so the verdict is DUE and the
    // process exits 49, not 0.
    let (addr, _rx) = serve_routes_queued(
        "application/xml",
        &[
            (
                "GET",
                "/search/request",
                &[
                    (200, "<collection matches=\"0\"></collection>"),
                    (200, "<collection matches=\"0\"></collection>"),
                ],
            ),
            (
                "GET",
                "/search/package",
                &[(200, "<collection matches=\"0\"></collection>")],
            ),
            (
                "GET",
                "/source/devel:languages:python/python-foo",
                &[(
                    200,
                    "<directory name=\"devel:languages:python/python-foo\" rev=\"2\" vrev=\"2\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"><entry name=\"python-foo.spec\" md5=\"11111111111111111111111111111111\" size=\"120\" mtime=\"1700000000\"/></directory>",
                )],
            ),
            (
                "GET",
                "/source/devel:languages:python/python-foo/_meta",
                &[(
                    200,
                    "<package name=\"python-foo\" project=\"devel:languages:python\"><person userid=\"alice\" role=\"maintainer\"/></package>",
                )],
            ),
            (
                "GET",
                "/source/devel:languages:python/_meta",
                &[(200, "<project name=\"devel:languages:python\"></project>")],
            ),
            (
                "GET",
                "/source/openSUSE:Factory/python-foo/_meta",
                &[(404, "")],
            ),
            (
                "GET",
                "/source/openSUSE:Factory",
                &[(
                    200,
                    "<directory name=\"openSUSE:Factory\" rev=\"2\" vrev=\"2\" srcmd5=\"22222222222222222222222222222222\"><entry name=\"python-bar\" md5=\"11111111111111111111111111111111\" size=\"120\" mtime=\"1700000000\"/></directory>",
                )],
            ),
            (
                "GET",
                "/source/openSUSE:Factory/python-foo",
                &[(
                    200,
                    "<directory name=\"openSUSE:Factory/python-foo\" rev=\"2\" vrev=\"2\" srcmd5=\"22222222222222222222222222222222\"><entry name=\"python-foo.spec\" md5=\"22222222222222222222222222222222\" size=\"120\" mtime=\"1700000000\"/></directory>",
                )],
            ),
            (
                "GET",
                "/source/devel:languages:python/python-foo/_history",
                &[(
                    200,
                    "<revisionlist><revision rev=\"2\" vrev=\"1\"><srcmd5>aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa</srcmd5><version>1.0</version><time>1700000000</time><user>alice</user><comment>x</comment><requestid>99</requestid></revision></revisionlist>",
                )],
            ),
        ],
    );
    let dir = TempDir::new();
    write_instances_config(&dir, &format!("[instances]\nother = \"http://{addr}\"\n"));
    write_dotenv(
        &dir,
        "GEECTL_OBS_USERNAME=alice\nGEECTL_OBS_APIKEY_OTHER=test-token\n",
    );
    let out = geectl_isolated(&dir)
        .env("GEECTL_DOTENV", "1")
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .args([
            "request",
            "forward-check",
            "--user",
            "alice",
            "devel:languages:python",
            "python-foo",
        ])
        .current_dir(&dir.0)
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(49),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["results"][0]["verdict"], "DUE");
    assert_eq!(value["complete"], true);
}

#[test]
fn request_forward_check_zero_deadline_exits_48() {
    // A zero deadline cuts the run off before the first lookup:
    // the pair reports UNKNOWN with the deadline detail, the run
    // reads incomplete, and the process exits 48. The stub serves
    // only the project meta the setup read needs — no search
    // request may arrive at all, which pins that no lookup ran.
    let (addr, rx) = serve_routes_queued(
        "application/xml",
        &[(
            "GET",
            "/public/source/devel:languages:python/_meta",
            &[(200, "<project name=\"devel:languages:python\"></project>")],
        )],
    );
    let dir = TempDir::new();
    write_instances_config(&dir, &format!("[instances]\nother = \"http://{addr}\"\n"));
    write_dotenv(
        &dir,
        "GEECTL_OBS_USERNAME=alice\nGEECTL_OBS_APIKEY_OTHER=test-token\n",
    );
    let out = geectl_isolated(&dir)
        .env("GEECTL_DOTENV", "1")
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .args([
            "request",
            "forward-check",
            "--user",
            "alice",
            "--deadline-secs",
            "0",
            "devel:languages:python",
            "python-foo",
        ])
        .current_dir(&dir.0)
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(48),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["results"][0]["verdict"], "UNKNOWN");
    assert_eq!(value["results"][0]["detail"], "not looked up (deadline)");
    assert_eq!(value["complete"], false);
    assert_eq!(
        value["not_looked_up"][0],
        "devel:languages:python/python-foo"
    );
    let requests: Vec<(String, String, String)> = rx.try_iter().collect();
    assert!(
        !requests
            .iter()
            .any(|(_, target, _)| target.starts_with("/search/request")),
        "no lookup ran: {requests:?}"
    );
}

/// A stub OBS that answers the forward-check setup reads at once
/// but holds the first request search for 60s: the binary blocks
/// in the lookup read, so a second SIGTERM must kill it there
/// instead of waiting out the read timeout. The slow answer is
/// served on its own thread, so the setup reads are not held
/// behind it.
// Only the unix-only second-SIGTERM test calls this helper, so
// it is gated the same way: on Windows the test is compiled out
// and the helper would be dead code.
#[cfg(unix)]
fn serve_forward_check_slow_search() -> (
    std::net::SocketAddr,
    std::sync::mpsc::Receiver<(String, String, String)>,
) {
    use std::io::Write;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else {
                continue;
            };
            let request = read_request(&mut stream);
            let text = String::from_utf8_lossy(&request).into_owned();
            let mut lines = text.lines();
            let first = lines.next().unwrap_or("");
            let mut parts = first.split_whitespace();
            let method = parts.next().unwrap_or("").to_string();
            let target = parts.next().unwrap_or("").to_string();
            let body = text.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
            let _ = tx.send((method, target.clone(), body));
            let path = target.split('?').next().unwrap_or("").to_string();
            // Each connection on its own thread: the slow search
            // must not hold the setup reads behind it.
            std::thread::spawn(move || {
                let slow = path == "/search/request";
                if slow {
                    std::thread::sleep(std::time::Duration::from_secs(60));
                }
                let (status, resp_body) = if slow {
                    (200, "<collection matches=\"0\"></collection>".to_string())
                } else if path == "/public/source/devel:languages:python/_meta" {
                    (
                        200,
                        "<project name=\"devel:languages:python\"></project>".to_string(),
                    )
                } else {
                    (404, String::new())
                };
                let reason = if status == 200 { "OK" } else { "Not Found" };
                let response = format!(
                    "HTTP/1.1 {status} {reason}\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    resp_body.len(),
                    resp_body
                );
                let _ = stream.write_all(response.as_bytes());
                let _ = stream.flush();
                let _ = stream.shutdown(std::net::Shutdown::Write);
            });
        }
    });
    (addr, rx)
}

#[test]
#[cfg(unix)]
fn request_forward_check_second_sigterm_kills_mid_lookup() {
    // The stub holds the first lookup read for 60s. The first
    // SIGTERM only arms the cut-off, so the run stays in the read;
    // the second must kill it at once, with exit 143 — not after
    // the 30s read timeout.
    let (addr, rx) = serve_forward_check_slow_search();
    let dir = TempDir::new();
    write_instances_config(&dir, &format!("[instances]\nother = \"http://{addr}\"\n"));
    write_dotenv(
        &dir,
        "GEECTL_OBS_USERNAME=alice\nGEECTL_OBS_APIKEY_OTHER=test-token\n",
    );
    let mut child = geectl_isolated(&dir)
        .env("GEECTL_DOTENV", "1")
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .args([
            "request",
            "forward-check",
            "--user",
            "alice",
            "devel:languages:python",
            "python-foo",
        ])
        .current_dir(&dir.0)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let pid = child.id();
    let term = |pid: u32| {
        let status = Command::new("kill")
            .args(["-TERM", &pid.to_string()])
            .status()
            .unwrap();
        assert!(status.success(), "kill -TERM {pid} failed");
    };
    // Wait until the stub records the search request: the binary
    // is blocked in the lookup read from here on. If it exits
    // first, the run never reached the lookup — report stderr.
    let start = std::time::Instant::now();
    loop {
        if rx
            .try_iter()
            .any(|(_, target, _)| target.starts_with("/search/request"))
        {
            break;
        }
        if let Some(status) = child.try_wait().unwrap() {
            let mut stderr = String::new();
            if let Some(mut pipe) = child.stderr.take() {
                use std::io::Read;
                let _ = pipe.read_to_string(&mut stderr);
            }
            panic!("binary exited before the lookup: {status} stderr: {stderr}");
        }
        assert!(
            start.elapsed() < std::time::Duration::from_secs(30),
            "binary never started the lookup"
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    term(pid);
    std::thread::sleep(std::time::Duration::from_secs(2));
    assert!(
        child.try_wait().unwrap().is_none(),
        "first SIGTERM killed the run instead of arming the cut-off"
    );
    term(pid);
    let start = std::time::Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        assert!(
            start.elapsed() < std::time::Duration::from_secs(10),
            "second SIGTERM did not kill the run mid-lookup"
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    };
    assert_eq!(
        status.code(),
        Some(143),
        "second SIGTERM exit code is 143 (128 + SIGTERM)"
    );
}

#[test]
fn real_environment_overrides_dotenv() {
    let dir = TempDir::new();
    write_dotenv(&dir, "GEECTL_OBS_URL=https://file.example.com\n");
    let out = geectl_isolated(&dir)
        .env("GEECTL_DOTENV", "1")
        .args(["config", "show"])
        .current_dir(&dir.0)
        .env("GEECTL_OBS_URL", "https://real.example.com")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["obs_url"], "https://real.example.com");
    assert_eq!(value["obs_url_source"], "environment");
}

#[test]
fn dotenv_malformed_file_fails_fast() {
    let dir = TempDir::new();
    write_dotenv(&dir, "GEECTL_OBS_PASSWORD=s3cr3t-value\nGEECTL_BROKEN\n");
    let out = geectl_isolated(&dir)
        .env("GEECTL_DOTENV", "1")
        .arg("version")
        .current_dir(&dir.0)
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    let value: serde_json::Value = serde_json::from_str(stderr.trim()).unwrap();
    assert_eq!(value["error"]["code"], "config_error");
    let context = value["error"]["context"].as_str().unwrap();
    assert!(context.contains(".env"), "{context}");
    assert!(context.contains("line 2"), "{context}");
    assert!(!stderr.contains("s3cr3t-value"));
}

#[test]
#[cfg(unix)]
fn dotenv_group_readable_file_is_refused() {
    use std::os::unix::fs::PermissionsExt;
    let dir = TempDir::new();
    let path = write_dotenv(&dir, "GEECTL_OBS_PASSWORD=s3cr3t-value\n");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    let out = geectl_isolated(&dir)
        .env("GEECTL_DOTENV", "1")
        .arg("version")
        .current_dir(&dir.0)
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    let value: serde_json::Value = serde_json::from_str(stderr.trim()).unwrap();
    assert_eq!(value["error"]["code"], "config_error");
    let context = value["error"]["context"].as_str().unwrap();
    assert!(context.contains("readable by group or other"), "{context}");
    assert!(context.contains("chmod 600"), "{context}");
    assert!(!stderr.contains("s3cr3t-value"));
}

#[test]
fn dotenv_without_opt_in_is_ignored() {
    let dir = TempDir::new();
    // A 0644 file carrying geectl keys — and a malformed line — must
    // not fail a run that never opted into `.env` loading.
    let _path = write_dotenv(
        &dir,
        "GEECTL_OBS_URL=https://file.example.com\nBROKEN LINE\n",
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&_path, fs::Permissions::from_mode(0o644)).unwrap();
    }
    let out = geectl_isolated(&dir)
        .arg("version")
        .current_dir(&dir.0)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn dotenv_opted_in_ignores_a_file_without_geectl_keys() {
    let dir = TempDir::new();
    let _path = write_dotenv(&dir, "OTHER=1\nBROKEN LINE\n");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&_path, fs::Permissions::from_mode(0o644)).unwrap();
    }
    let out = geectl_isolated(&dir)
        .env("GEECTL_DOTENV", "1")
        .arg("version")
        .current_dir(&dir.0)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn dotenv_glued_export_is_malformed() {
    let dir = TempDir::new();
    write_dotenv(&dir, "exportGEECTL_OBS_URL=https://file.example.com\n");
    let out = geectl_isolated(&dir)
        .env("GEECTL_DOTENV", "1")
        .arg("version")
        .current_dir(&dir.0)
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    let value: serde_json::Value = serde_json::from_str(stderr.trim()).unwrap();
    assert_eq!(value["error"]["code"], "config_error");
    let context = value["error"]["context"].as_str().unwrap();
    assert!(context.contains(".env"), "{context}");
    assert!(context.contains("line 1"), "{context}");
    assert!(!stderr.contains("file.example.com"));
}

#[test]
fn dotenv_opt_in_from_the_file_itself_does_not_count() {
    let dir = TempDir::new();
    // GEECTL_DOTENV=1 in the file must not opt the file in.
    write_dotenv(
        &dir,
        "GEECTL_DOTENV=1\nGEECTL_OBS_URL=https://file.example.com\n",
    );
    let out = geectl_isolated(&dir)
        .args(["config", "show"])
        .current_dir(&dir.0)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["obs_url"], "https://api.opensuse.org");
    assert_eq!(value["obs_url_source"], "default");
}

#[test]
fn debug_reports_dotenv_loaded_without_values() {
    let dir = TempDir::new();
    write_dotenv(&dir, "GEECTL_GITEA_TOKEN=sekrit-token-value\n");
    let out = geectl_isolated(&dir)
        .env("GEECTL_DOTENV", "1")
        .args(["--debug", "version"])
        .current_dir(&dir.0)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("loaded .env"), "{stderr}");
    assert!(!stderr.contains("sekrit-token-value"), "{stderr}");
}

#[test]
fn config_show_reports_obs_username_but_never_the_password() {
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["config", "show"])
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "s3cr3t")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let value: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap();
    assert_eq!(value["obs_auth"]["status"], "configured");
    assert_eq!(value["obs_auth"]["username"], "alice");
    // The password must not appear anywhere in the output.
    assert!(!stdout.contains("s3cr3t"));
    assert!(!String::from_utf8_lossy(&out.stderr).contains("s3cr3t"));
}

#[test]
fn config_show_reports_alias_token_for_the_configured_instance() {
    let dir = TempDir::new();
    let config_dir = dir.0.join("geectl");
    fs::create_dir_all(&config_dir).unwrap();
    fs::write(
        config_dir.join("config.toml"),
        "[instances]\nmyinstance = \"https://src.opensuse.org\"\n",
    )
    .unwrap();
    let out = geectl_isolated(&dir)
        .args(["config", "show"])
        .env("GEECTL_GITEA_TOKEN_MYINSTANCE", "alias-token")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let value: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap();
    // The default URL is named in [instances], so the alias token
    // is the credential it uses — not "not_configured".
    assert_eq!(value["gitea_auth"]["status"], "configured");
    assert_eq!(value["instances"]["myinstance"], "https://src.opensuse.org");
    // The token must not appear anywhere in the output.
    assert!(!stdout.contains("alias-token"));
    assert!(!String::from_utf8_lossy(&out.stderr).contains("alias-token"));
}

#[test]
fn config_show_text_format_renders_instances() {
    let dir = TempDir::new();
    let config_dir = dir.0.join("geectl");
    fs::create_dir_all(&config_dir).unwrap();
    fs::write(
        config_dir.join("config.toml"),
        "[instances]\nmyinstance = \"https://src.opensuse.org\"\n",
    )
    .unwrap();
    let out = geectl_isolated(&dir)
        .args(["--format", "text", "config", "show"])
        .env("GEECTL_GITEA_TOKEN_MYINSTANCE", "alias-token")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("instances: myinstance -> https://src.opensuse.org"));
    assert!(stdout.contains("gitea_auth: configured"));
}

#[test]
fn config_show_refuses_a_credential_in_the_config_file() {
    let dir = TempDir::new();
    let config_dir = dir.0.join("geectl");
    fs::create_dir_all(&config_dir).unwrap();
    fs::write(config_dir.join("config.toml"), "password = \"s3cr3t\"\n").unwrap();
    let out = geectl_isolated(&dir)
        .args(["config", "show"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    // A config error: exit 9, structured JSON on stderr, nothing on
    // stdout, and the secret value nowhere in the output.
    assert_eq!(out.status.code(), Some(9));
    assert!(String::from_utf8_lossy(&out.stdout).is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    let value: serde_json::Value = serde_json::from_str(stderr.trim()).unwrap();
    assert_eq!(value["error"]["code"], "config_error");
    assert!(!stderr.contains("s3cr3t"));
}

#[test]
fn config_init_is_dry_run_by_default_and_live_creates_the_template_0600() {
    let dir = TempDir::new();
    let path = dir.0.join("geectl").join("config.toml");
    // Dry-run is the default, like every mutation: the plan is
    // reported and nothing is written.
    let out = geectl_isolated(&dir)
        .args(["config", "init"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["created"], false);
    assert_eq!(value["live"], false);
    assert_eq!(value["written"], false);
    assert_eq!(
        value["config_file"].as_str().unwrap(),
        path.to_str().unwrap()
    );
    assert!(
        !path.exists(),
        "dry-run config init wrote {}",
        path.display()
    );
    let out = geectl_isolated(&dir)
        .args(["--format", "text", "config", "init"])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        format!(
            "dry-run: would create {} (pass --live to write)",
            path.display()
        )
    );
    assert!(
        !path.exists(),
        "dry-run config init wrote {}",
        path.display()
    );
    // `--live` writes the template.
    let out = geectl_isolated(&dir)
        .args(["--live", "config", "init"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["created"], true);
    assert_eq!(value["live"], true);
    assert_eq!(value["written"], true);
    // The exact path, not a suffix: a suffix check passes for a
    // config file in the wrong directory.
    assert_eq!(
        value["config_file"].as_str().unwrap(),
        path.to_str().unwrap()
    );
    let contents = fs::read_to_string(&path).unwrap();
    assert!(contents.contains("obs_url = \"https://api.opensuse.org\""));
    assert!(contents.contains("Credentials are NEVER stored here"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "config file must be 0600 from the first byte");
    }
    // A second init refuses to overwrite, in dry-run and live
    // alike: the dry-run plan must not promise a refused write.
    for args in [vec!["config", "init"], vec!["--live", "config", "init"]] {
        let out = geectl_isolated(&dir).args(&args).output().unwrap();
        assert!(!out.status.success(), "{args:?} overwrote the config");
        assert_eq!(out.status.code(), Some(9));
        assert_eq!(fs::read_to_string(&path).unwrap(), contents);
    }
}

#[test]
fn config_init_dry_run_refuses_when_the_config_path_cannot_be_stated() {
    // A regular file where the config directory belongs: stat of
    // the config path fails with ENOTDIR on unix (NotFound on
    // Windows, where the parent probe refuses instead). The
    // dry-run must refuse (ConfigError) instead of promising a
    // create the live run cannot perform. `--format` is explicit
    // so format resolution returns before reading the config
    // file: the payload's own stat check is the guard under test,
    // not the config load.
    let dir = TempDir::new();
    fs::write(dir.0.join("geectl"), "not a directory").unwrap();
    let path = dir.0.join("geectl").join("config.toml");
    let out = geectl_isolated(&dir)
        .args(["--format", "json", "config", "init"])
        .output()
        .unwrap();
    assert!(
        !out.status.success(),
        "dry-run promised a create under a file"
    );
    assert_eq!(out.status.code(), Some(9));
    assert!(String::from_utf8_lossy(&out.stdout).is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    let value: serde_json::Value = serde_json::from_str(stderr.trim()).unwrap();
    assert_eq!(value["error"]["code"], "config_error");
    let context = value["error"]["context"].as_str().unwrap();
    assert!(context.contains(&path.display().to_string()), "{stderr}");
    assert!(
        context.contains("cannot check") || context.contains("is not a directory"),
        "{stderr}"
    );
    assert!(!context.contains("already exists"), "{stderr}");
}

#[test]
#[cfg(unix)]
fn config_init_dry_run_refuses_a_read_only_parent() {
    // A read-only config directory: the live write cannot
    // create the template there, so the dry-run plan refuses
    // instead of promising the create, and writes nothing.
    use std::os::unix::fs::PermissionsExt;
    let dir = TempDir::new();
    let parent = dir.0.join("geectl");
    fs::create_dir(&parent).unwrap();
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o500)).unwrap();
    let out = geectl_isolated(&dir)
        .args(["--format", "json", "config", "init"])
        .output()
        .unwrap();
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(
        !out.status.success(),
        "dry-run promised a create in a read-only directory"
    );
    assert_eq!(out.status.code(), Some(9));
    assert!(String::from_utf8_lossy(&out.stdout).is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    let value: serde_json::Value = serde_json::from_str(stderr.trim()).unwrap();
    assert_eq!(value["error"]["code"], "config_error");
    let context = value["error"]["context"].as_str().unwrap();
    assert!(context.contains("not writable"), "{stderr}");
    assert!(context.contains(&parent.display().to_string()), "{stderr}");
    assert!(!parent.join("config.toml").exists());
}

#[test]
fn config_show_text_format_renders_urls_and_sources() {
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["--format", "text", "config", "show"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("obs_url: https://api.opensuse.org (default)"));
    assert!(stdout.contains("gitea_url: https://src.opensuse.org (default)"));
    assert!(stdout.contains("obs_auth: not_configured"));
}

#[test]
fn config_show_rejects_an_http_env_url() {
    // Env endpoint URLs are validated like file values: http is not
    // an endpoint URL.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["config", "show"])
        .env("GEECTL_OBS_URL", "http://api.opensuse.org")
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert_eq!(out.status.code(), Some(9));
    assert!(String::from_utf8_lossy(&out.stdout).is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    let value: serde_json::Value = serde_json::from_str(stderr.trim()).unwrap();
    assert_eq!(value["error"]["code"], "config_error");
    // The variable name is in "context" (the specific detail);
    // "message" is the generic kind text.
    assert!(
        value["error"]["context"]
            .as_str()
            .unwrap()
            .contains("GEECTL_OBS_URL"),
        "{stderr}"
    );
}

#[test]
fn config_show_rejects_a_userinfo_env_url_without_echoing_the_secret() {
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["config", "show"])
        .env("GEECTL_OBS_URL", "https://user:secret@api.opensuse.org")
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert_eq!(out.status.code(), Some(9));
    let stderr = String::from_utf8_lossy(&out.stderr);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!stderr.contains("secret"), "{stderr}");
    assert!(!stdout.contains("secret"), "{stdout}");
    let value: serde_json::Value = serde_json::from_str(stderr.trim()).unwrap();
    assert_eq!(value["error"]["code"], "config_error");
    // The detail is in "context"; "message" is the generic kind text.
    assert!(
        value["error"]["context"]
            .as_str()
            .unwrap()
            .contains("userinfo"),
        "{stderr}"
    );
}

#[test]
fn config_show_reports_auth_error_with_code_and_remediation() {
    // A half-configured OBS pair (username, no password source) is a
    // config error, reported in the auth status — not as a failed
    // `config show`: the URLs are fine, the credential is not.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["config", "show"])
        .env("GEECTL_OBS_USERNAME", "alice")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["obs_auth"]["status"], "error");
    assert_eq!(value["obs_auth"]["code"], "config_error");
    assert!(
        value["obs_auth"]["message"]
            .as_str()
            .unwrap()
            .contains("GEECTL_OBS_USERNAME"),
        "{}",
        value["obs_auth"]
    );
    assert!(value["obs_auth"]["remediation"].is_string());
    assert!(
        !value["obs_auth"]["remediation"]
            .as_str()
            .unwrap()
            .is_empty()
    );
}

#[test]
fn config_show_text_format_renders_an_auth_error() {
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["--format", "text", "config", "show"])
        .env("GEECTL_OBS_USERNAME", "alice")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("obs_auth: error:"), "{stdout}");
    assert!(stdout.contains("GEECTL_OBS_USERNAME"), "{stdout}");
}

// --- debug channel ---

/// The debug lines for an isolated `version` run: the startup
/// line for the given arguments, the config line for the default
/// endpoints with no credentials, then the counters summary —
/// all zero, a version run sends no request and touches no cache.
fn expected_debug_lines(args: &str) -> String {
    format!(
        "geectl {} {args}\nconfig: obs api.opensuse.org (auth: none), gitea src.opensuse.org (auth: none)\nmetrics http_requests=0 http_retries=0 http_errors=0 cache_hits=0 cache_misses=0\n",
        env!("CARGO_PKG_VERSION")
    )
}

#[test]
fn debug_off_by_default_emits_no_debug_lines() {
    let dir = TempDir::new();
    let out = geectl_isolated(&dir).arg("version").output().unwrap();
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).is_empty());
}

#[test]
fn debug_flag_emits_startup_and_config_lines() {
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["--debug", "version"])
        .output()
        .unwrap();
    assert!(out.status.success());
    // Stdout is exactly the JSON payload: debug never changes it.
    let stdout = String::from_utf8_lossy(&out.stdout);
    let value: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap();
    assert_eq!(value["name"], "geectl");
    assert_eq!(stdout.trim().lines().count(), 1);
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        expected_debug_lines("--debug version")
    );
}

#[test]
fn debug_metrics_close_the_stream_on_a_format_error() {
    // A format-resolution failure returns after the debug
    // startup lines: the counters summary still closes the
    // stream, so the debug transcript never ends mid-run.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["--debug", "version"])
        .env("GEECTL_FORMAT", "yaml")
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains(
            "metrics http_requests=0 http_retries=0 http_errors=0 cache_hits=0 cache_misses=0"
        ),
        "{stderr}"
    );
}

#[test]
fn debug_env_enables_without_flag() {
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .env("GEECTL_DEBUG", "1")
        .arg("version")
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        expected_debug_lines("version")
    );
}

#[test]
fn dotenv_debug_enables_without_flag() {
    let dir = TempDir::new();
    write_dotenv(&dir, "GEECTL_DEBUG=1\n");
    let out = geectl_isolated(&dir)
        .env("GEECTL_DOTENV", "1")
        .arg("version")
        .current_dir(&dir.0)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    // The file supplies GEECTL_DEBUG through the same path as the
    // flag: the startup line, the loaded-file line, then the config
    // line, all on stderr.
    let expected = format!(
        "geectl {} version\nloaded .env\nconfig: obs api.opensuse.org (auth: none), gitea src.opensuse.org (auth: none)\nmetrics http_requests=0 http_retries=0 http_errors=0 cache_hits=0 cache_misses=0\n",
        env!("CARGO_PKG_VERSION")
    );
    assert_eq!(String::from_utf8_lossy(&out.stderr), expected);
}

#[test]
fn real_debug_env_overrides_dotenv() {
    let dir = TempDir::new();
    write_dotenv(&dir, "GEECTL_DEBUG=1\n");
    let out = geectl_isolated(&dir)
        .env("GEECTL_DOTENV", "1")
        .env("GEECTL_DEBUG", "0")
        .arg("version")
        .current_dir(&dir.0)
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).is_empty(),
        "real GEECTL_DEBUG=0 must win over GEECTL_DEBUG=1 in the file"
    );
}

#[test]
fn debug_env_values_other_than_one_disable_without_flag() {
    for value in ["", "0", "yes"] {
        let dir = TempDir::new();
        let out = geectl_isolated(&dir)
            .env("GEECTL_DEBUG", value)
            .arg("version")
            .output()
            .unwrap();
        assert!(out.status.success());
        assert!(
            String::from_utf8_lossy(&out.stderr).is_empty(),
            "GEECTL_DEBUG={value:?} must not enable the channel"
        );
    }
}

#[test]
fn debug_flag_after_subcommand_works() {
    // The flags are global, so they parse after the subcommand too.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["version", "--debug"])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        expected_debug_lines("version --debug")
    );
}

#[test]
fn debug_body_implies_debug() {
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["--debug-body", "version"])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        expected_debug_lines("--debug-body version")
    );
}

#[test]
fn debug_lines_are_identical_in_text_format() {
    // Composition with --format is orthogonal: the same debug lines
    // in both modes, and stdout carries the text payload.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["--format", "text", "--debug", "version"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(
        stdout.trim(),
        format!("geectl {}", env!("CARGO_PKG_VERSION"))
    );
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        expected_debug_lines("--format text --debug version")
    );
}

#[test]
fn debug_config_line_never_shows_a_secret() {
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["--debug", "version"])
        .env("GEECTL_OBS_USERNAME", "alice-test")
        .env("GEECTL_OBS_PASSWORD", "hunter2-fake")
        .env("GEECTL_GITEA_TOKEN", "tok-fake")
        .output()
        .unwrap();
    assert!(out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    // The config line names the auth kinds, never the values.
    assert!(stderr.contains(
        "config: obs api.opensuse.org (auth: basic), gitea src.opensuse.org (auth: bearer)"
    ));
    for secret in ["alice-test", "hunter2-fake", "tok-fake"] {
        assert!(!stderr.contains(secret), "debug line leaked {secret}");
    }
}

#[test]
fn debug_config_line_reports_alias_credentials() {
    // Alias-only credentials (no plain variables): the debug
    // config line must report the OBS auth kind for the effective
    // URL, not the plain variables only.
    let dir = TempDir::new();
    let config_dir = dir.0.join("geectl");
    fs::create_dir_all(&config_dir).unwrap();
    fs::write(
        config_dir.join("config.toml"),
        "[instances]\nexample = \"https://api.opensuse.org\"\n",
    )
    .unwrap();
    let out = geectl_isolated(&dir)
        .args(["--debug", "version"])
        .env("GEECTL_OBS_USERNAME_EXAMPLE", "target-user")
        .env("GEECTL_OBS_PASSWORD_EXAMPLE", "target-secret")
        .output()
        .unwrap();
    assert!(out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains(
        "config: obs api.opensuse.org (auth: basic), gitea src.opensuse.org (auth: none)"
    ));
    assert!(!stderr.contains("target-secret"));
}

#[test]
fn debug_config_line_reports_the_flagged_obs_auth() {
    // With `--instance`, the debug config line resolves OBS auth
    // with the same per-instance resolver as `config show`:
    // alias-only credentials read as `basic` for the flagged host,
    // not `none`. The Gitea host stays the effective one; the
    // Gitea side reads `none` here because no alias token is set.
    let dir = TempDir::new();
    write_instances_config(&dir, "[instances]\nexample = \"https://api.example.org\"\n");
    let out = geectl_isolated(&dir)
        .args(["--instance", "example", "--debug", "version"])
        .env("GEECTL_OBS_USERNAME_EXAMPLE", "alias-user")
        .env("GEECTL_OBS_PASSWORD_EXAMPLE", "alias-secret")
        .output()
        .unwrap();
    assert!(out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains(
        "config: obs api.example.org (auth: basic), gitea src.opensuse.org (auth: none)"
    ));
    assert!(!stderr.contains("alias-secret"));
}

#[test]
fn debug_config_line_reports_no_host_for_malformed_alias_urls() {
    // A malformed `[instances]` URL loads (it fails only when the
    // instance is read), and the debug line must not name a host
    // for it: the `url` crate repairs `https:///api.example.org`
    // into host `api.example.org`, while instance validation
    // refuses that spelling, so reporting the repaired host would
    // name a server no API call can use. The line still prints,
    // with an empty host slot, and no host spelling appears
    // anywhere on the line.
    for bad in [
        "https:///api.example.org",
        "https://api.example.org:notaport",
        "https://api.example.org:0",
        "https://api.example.org?x=1",
    ] {
        let dir = TempDir::new();
        write_instances_config(&dir, &format!("[instances]\nexample = \"{bad}\"\n"));
        let out = geectl_isolated(&dir)
            .args(["--instance", "example", "--debug", "version"])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{bad}: stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("config: obs  (auth: none), gitea src.opensuse.org (auth: none)"),
            "{bad}: stderr: {stderr}"
        );
        assert!(
            !stderr.contains("api.example.org"),
            "{bad}: stderr: {stderr}"
        );
    }
}

#[test]
fn debug_config_line_reports_the_flagged_gitea_account_on_the_effective_host() {
    // With `--instance`, the debug config line names the effective
    // Gitea host with the alias token's kind — not the plain
    // token's: the flag selects the account, never the host.
    let dir = TempDir::new();
    write_instances_config(
        &dir,
        "[instances]\nexample = \"https://gitea.example.org\"\n",
    );
    let out = geectl_isolated(&dir)
        .args(["--instance", "example", "--debug", "version"])
        .env("GEECTL_GITEA_URL", "https://src.opensuse.org")
        .env("GEECTL_GITEA_TOKEN", "plain-token")
        .env("GEECTL_GITEA_TOKEN_EXAMPLE", "alias-token")
        .output()
        .unwrap();
    assert!(out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("gitea src.opensuse.org (auth: bearer)"),
        "stderr: {stderr}"
    );
    assert!(!stderr.contains("alias-token"));
    assert!(!stderr.contains("plain-token"));
}

#[test]
fn debug_config_line_reports_the_alias_ssh_key_kind() {
    // With `--instance` and an alias key but no token, the debug
    // config line reads the key for the flagged instance: kind
    // `ssh` on the effective host, not the plain key or `none`.
    let dir = TempDir::new();
    let alias_key = write_ssh_key(&dir, "id_example");
    write_instances_config(
        &dir,
        "[instances]\nexample = \"https://gitea.example.org\"\n",
    );
    let out = geectl_isolated(&dir)
        .args(["--instance", "example", "--debug", "version"])
        .env("GEECTL_GITEA_SSH_KEY_EXAMPLE", &alias_key)
        .output()
        .unwrap();
    assert!(out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("gitea src.opensuse.org (auth: ssh)"),
        "stderr: {stderr}"
    );
    assert!(!stderr.contains("BEGIN OPENSSH"));
}

// --- remote-read integration tests ---

#[test]
fn remote_help_lists_every_command() {
    let out = geectl().args(["remote", "--help"]).output().unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    for command in [
        "cat",
        "download",
        "list-files",
        "list-packages",
        "package-log",
        "revision-patch",
        "project-meta",
        "package-meta",
        "search-packages",
        "search-projects",
        "owners",
        "owners-for-binary",
        "owners-for-package",
        "maintainers",
        "whois",
        "link-target",
        "project-diff",
        "diff-packages",
        "devel-project",
        "repo-add",
        "repo-remove",
        "upload-file",
        "create-project",
        "create-package",
        "create-token",
        "delete-package",
        "delete-project",
        "undelete-package",
        "undelete-project",
        "aggregate-package",
        "release-package",
        "release-project",
        "lock",
        "unlock",
        "add-channels",
        "add-containers",
        "list-projects",
    ] {
        assert!(
            stdout.contains(command),
            "remote --help is missing {command}"
        );
    }
}

#[test]
fn remote_cat_help_names_the_rev_flag() {
    let out = geectl().args(["remote", "cat", "--help"]).output().unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("--rev"));
    assert!(stdout.contains("project"));
    assert!(stdout.contains("package"));
    assert!(stdout.contains("file"));
}

#[test]
fn remote_download_help_names_the_rev_and_output_flags() {
    let out = geectl()
        .args(["remote", "download", "--help"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("--rev"));
    assert!(stdout.contains("--output"));
    assert!(stdout.contains("project"));
    assert!(stdout.contains("package"));
    assert!(stdout.contains("file"));
}

#[test]
fn remote_download_without_output_fails_with_parse_error() {
    let out = geectl()
        .args([
            "remote",
            "download",
            "openSUSE:Factory",
            "foo",
            "foo-1.0.tar.gz",
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn remote_unknown_command_fails_with_json_error() {
    let out = geectl().args(["remote", "frobnicate"]).output().unwrap();
    assert!(!out.status.success());
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stdout).is_empty());
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
}

#[test]
fn remote_invalid_name_fails_fast_without_network() {
    // An invalid OBS name is rejected by the library before any HTTP
    // call: the error is InvalidInput (exit 2) and the run never
    // touches the network, so no server is needed.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["remote", "list-packages", "!!not-a-name"])
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stdout).is_empty());
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
    assert!(value["error"]["message"].is_string());
    assert!(value["error"]["remediation"].is_string());
}

#[test]
fn remote_invalid_name_in_text_mode_renders_text_error() {
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "--format",
            "text",
            "remote",
            "list-packages",
            "!!not-a-name",
        ])
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stdout).is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    // Unified error rendering (the request group owns write_error):
    // the context names the failure in the `error:` line itself;
    // there is no separate `context:` line.
    assert!(stderr.contains("error: invalid OBS project name: \"!!not-a-name\""));
    assert!(stderr.contains("remediation:"));
    // Text mode carries no JSON error payload.
    assert!(!stderr.contains("\"error\""));
}

#[test]
fn remote_invalid_range_fails_closed_without_credentials() {
    // Auth precedes validation: with no credentials the run
    // fails closed (51); with credentials the bad range fails
    // as InvalidInput before any network.
    let dir = TempDir::new();
    let args = [
        "remote",
        "package-log",
        "openSUSE:Factory",
        "vim",
        "--range",
        "not-a-range",
    ];
    let out = geectl_isolated(&dir).args(args).output().unwrap();
    assert_eq!(out.status.code(), Some(51));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    let out = geectl_isolated(&dir)
        .args(args)
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert_eq!(out.status.code(), Some(2));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
}

#[test]
fn remote_invalid_list_files_rev_fails_closed_without_credentials() {
    // Auth precedes validation: with no credentials the run
    // fails closed (51); with credentials the bad rev fails as
    // InvalidInput before any network.
    let dir = TempDir::new();
    let args = [
        "remote",
        "list-files",
        "openSUSE:Factory",
        "vim",
        "--rev",
        "not-a-rev",
    ];
    let out = geectl_isolated(&dir).args(args).output().unwrap();
    assert_eq!(out.status.code(), Some(51));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    let out = geectl_isolated(&dir)
        .args(args)
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert_eq!(out.status.code(), Some(2));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
}

#[test]
fn remote_convert_to_gitea_dry_run_without_credentials_fails_closed() {
    // Auth precedes planning: with no OBS credentials and no
    // Gitea token the dry run fails closed (51) instead of
    // planning; with both configured it plans from local data.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["remote", "convert-to-gitea", "home:alice", "foo"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(51));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    let out = geectl_isolated(&dir)
        .args(["remote", "convert-to-gitea", "home:alice", "foo"])
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .env("GEECTL_GITEA_TOKEN", "tok-fake")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["git_backed"], false);
    assert_eq!(value["repo"], "foo");
    assert_eq!(value["branch"], "main");
}

#[test]
fn remote_convert_to_gitea_live_invalid_name_fails_fast_without_credentials() {
    // Auth precedes validation: a bad name fails closed (51) with
    // no credentials configured, and as InvalidInput once both
    // clients resolve.
    let dir = TempDir::new();
    let args = [
        "--live",
        "remote",
        "convert-to-gitea",
        "!!not-a-name",
        "foo",
    ];
    let out = geectl_isolated(&dir).args(args).output().unwrap();
    assert_eq!(out.status.code(), Some(51));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    let out = geectl_isolated(&dir)
        .args(args)
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .env("GEECTL_GITEA_TOKEN", "tok-fake")
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert_eq!(out.status.code(), Some(2));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
}

#[test]
fn remote_convert_to_gitea_live_org_team_name_fails_fast_without_credentials() {
    // Auth precedes validation: the derived team name fails closed
    // (51) with no credentials configured, and as InvalidInput
    // once both clients resolve.
    let dir = TempDir::new();
    let repo = "a".repeat(244);
    let args = [
        "--live",
        "remote",
        "convert-to-gitea",
        "home:alice",
        "foo",
        "--repo",
        &repo,
        "--org",
        "openSUSE",
    ];
    let out = geectl_isolated(&dir).args(args).output().unwrap();
    assert_eq!(out.status.code(), Some(51));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    let out = geectl_isolated(&dir)
        .args(args)
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .env("GEECTL_GITEA_TOKEN", "tok-fake")
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert_eq!(out.status.code(), Some(2));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
}

#[test]
fn remote_package_log_limit_returns_only_the_latest_entry() {
    let addr = serve_once(
        "<revisionlist>\
        <revision rev=\"1\" vrev=\"1\">\
        <srcmd5>aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa</srcmd5>\
        <version>1.0</version><time>1700000000</time><user>Admin</user>\
        <comment>Initial import</comment>\
        </revision>\
        <revision rev=\"2\" vrev=\"1\">\
        <srcmd5>bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb</srcmd5>\
        <version>1.1</version><time>1700000001</time><user>Admin</user>\
        <comment>Update to 1.1</comment>\
        </revision>\
        <revision rev=\"3\" vrev=\"1\">\
        <srcmd5>cccccccccccccccccccccccccccccccc</srcmd5>\
        <version>1.2</version><time>1700000002</time><user>Admin</user>\
        <comment>Update to 1.2</comment><requestid>123</requestid>\
        </revision>\
        </revisionlist>",
    );
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "remote",
            "package-log",
            "openSUSE:Factory",
            "foo",
            "--limit",
            "1",
        ])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["limit"].as_u64(), Some(1));
    assert_eq!(
        value["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry["rev"].as_u64().unwrap())
            .collect::<Vec<_>>(),
        vec![3]
    );
}

#[test]
fn remote_package_log_limit_zero_fails_fast_without_network() {
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "remote",
            "package-log",
            "openSUSE:Factory",
            "vim",
            "--limit",
            "0",
        ])
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert_eq!(out.status.code(), Some(2));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
}

#[test]
fn remote_unreachable_server_fails_with_network_error() {
    // The base URL points at a closed loopback port: no server
    // answers, so the library fails with a network error and the CLI
    // reports it structurally, without ever reaching a real OBS.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["remote", "list-packages", "openSUSE:Factory"])
        .env("GEECTL_OBS_URL", "http://127.0.0.1:1")
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).is_empty());
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "network_error");
    assert!(value["error"]["message"].is_string());
    assert!(value["error"]["remediation"].is_string());
}

#[test]
fn remote_owners_for_package_needs_credentials() {
    // No credentials configured: the credential gate fires before
    // any request, so no server is needed.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["remote", "owners-for-package", "vim"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert_eq!(out.status.code(), Some(51));
    assert!(String::from_utf8_lossy(&out.stdout).is_empty());
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
}

#[test]
fn remote_owners_for_package_rejects_an_invalid_name() {
    // An invalid OBS name is rejected by the library before any HTTP
    // call, so no server is needed; the client still needs dummy
    // credentials to construct.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["remote", "owners-for-package", "foo/bar"])
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stdout).is_empty());
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
    assert!(value["error"]["message"].is_string());
    assert!(value["error"]["remediation"].is_string());
}

const OWNER_SEARCH_BODY: &str = "<collection matches=\"2\"><owner rootproject=\"openSUSE:Factory\" project=\"devel:languages:python\" package=\"foo\"><person name=\"Admin\" role=\"maintainer\"/><person name=\"scarabeus_iv\" role=\"bugowner\"/><group name=\"factory-maintainers\" role=\"maintainer\"/></owner><owner rootproject=\"openSUSE:Factory\" project=\"openSUSE:Factory\"><person name=\"Admin\" role=\"maintainer\"/></owner></collection>";
const ADMIN_PERSON_BODY: &str = "<person><login>Admin</login><email>admin@example.com</email><realname>Admin User</realname><state>confirmed</state></person>";
const SCARABEUS_PERSON_BODY: &str = "<person><login>scarabeus_iv</login><email>scarabeus@example.com</email><state>confirmed</state></person>";

#[test]
fn remote_owners_for_package_json_reports_package_and_owners() {
    // The search plus one whois per distinct person: the fixture
    // answers each path, so the enrichment runs offline.
    let addr = serve_routes(&[
        ("/search/owner", OWNER_SEARCH_BODY),
        ("/person/Admin", ADMIN_PERSON_BODY),
        ("/person/scarabeus_iv", SCARABEUS_PERSON_BODY),
    ]);
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["remote", "owners-for-package", "foo"])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "secret")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["package"], "foo");
    assert_eq!(value["owners"].as_array().unwrap().len(), 2);
    assert_eq!(value["owners"][0]["root_project"], "openSUSE:Factory");
    assert_eq!(value["owners"][0]["project"], "devel:languages:python");
    assert_eq!(value["owners"][0]["package"], "foo");
    assert_eq!(
        value["owners"][0]["persons"][0]["email"],
        "admin@example.com"
    );
    assert_eq!(
        value["owners"][0]["persons"][1]["email"],
        "scarabeus@example.com"
    );
    assert_eq!(value["owners"][0]["persons"][0]["realname"], "Admin User");
    assert!(value["owners"][0]["persons"][1]["realname"].is_null());
}

#[test]
fn remote_owners_for_package_text_mode_opens_with_the_package_header() {
    let addr = serve_routes(&[
        ("/search/owner", OWNER_SEARCH_BODY),
        ("/person/Admin", ADMIN_PERSON_BODY),
        ("/person/scarabeus_iv", SCARABEUS_PERSON_BODY),
    ]);
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["--format", "text", "remote", "owners-for-package", "foo"])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "secret")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.starts_with("package: foo\n"), "{stdout}");
    assert!(
        stdout.contains("openSUSE:Factory devel:languages:python foo: persons: Admin (maintainer) <admin@example.com>, scarabeus_iv (bugowner) <scarabeus@example.com>; groups: factory-maintainers (maintainer)"),
        "{stdout}"
    );
}

#[test]
fn remote_owners_for_package_verbose_text_renders_realname() {
    let addr = serve_routes(&[
        ("/search/owner", OWNER_SEARCH_BODY),
        ("/person/Admin", ADMIN_PERSON_BODY),
        ("/person/scarabeus_iv", SCARABEUS_PERSON_BODY),
    ]);
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "--format",
            "text",
            "remote",
            "owners-for-package",
            "foo",
            "--verbose",
        ])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "secret")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.starts_with("package: foo\n"), "{stdout}");
    assert!(
        stdout.contains("persons: Admin (Admin User <admin@example.com>), scarabeus_iv (<scarabeus@example.com>); groups: factory-maintainers (maintainer)"),
        "{stdout}"
    );
}

// --- remote-read success-path fixture tests ---

/// A one-shot HTTP fixture: serves a single canned response to the
/// first connection, then the thread ends. Lets a remote command run
/// its success path offline. The thread is not joined:
/// if the binary never connects, the test fails on its own assertion
/// and the blocked thread dies with the test process.
/// A one-shot HTTP fixture serving an explicit status line: the
/// same single-connection shape as `serve_once`, for the failure
/// paths (a credentialed read answered 401).
fn serve_once_status(status: u16, reason: &str, body: &str) -> std::net::SocketAddr {
    use std::io::Write;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let body = body.to_string();
    let reason = reason.to_string();
    std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let _ = read_request(&mut stream);
        let response = format!(
            "HTTP/1.1 {status} {reason}\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let _ = stream.write_all(response.as_bytes());
        let _ = stream.flush();
        let _ = stream.shutdown(std::net::Shutdown::Write);
    });
    addr
}

/// A routing HTTP fixture: serves canned responses by (method,
/// path), each route answering from a queue of (status, body) in
/// order and reusing its last answer once the queue is empty; the
/// query string is ignored when matching, so a POST with query
/// parameters matches its path. Every request's method, target,
/// and body is recorded on the returned channel. For commands
/// that fan out across endpoints, where one canned body cannot
/// answer every request. The thread is not joined, like
/// `serve_once`.
/// One canned route: (method, path, answers in order).
type Route<'a> = (&'a str, &'a str, &'a [(u16, &'a str)]);
/// A route's remaining answers: (status, body), in order.
type AnswerQueue = std::collections::VecDeque<(u16, String)>;

fn serve_routes_queued(
    content_type: &str,
    routes: &[Route<'_>],
) -> (
    std::net::SocketAddr,
    std::sync::mpsc::Receiver<(String, String, String)>,
) {
    use std::io::Write;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let content_type = content_type.to_string();
    let mut table: Vec<(String, String, AnswerQueue)> = routes
        .iter()
        .map(|(method, path, answers)| {
            (
                method.to_string(),
                path.to_string(),
                answers
                    .iter()
                    .map(|(status, body)| (*status, body.to_string()))
                    .collect(),
            )
        })
        .collect();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else {
                continue;
            };
            let request = read_request(&mut stream);
            let text = String::from_utf8_lossy(&request).into_owned();
            let mut lines = text.lines();
            let first = lines.next().unwrap_or("");
            let mut parts = first.split_whitespace();
            let method = parts.next().unwrap_or("").to_string();
            let target = parts.next().unwrap_or("").to_string();
            let body = text.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
            let _ = tx.send((method.clone(), target.clone(), body));
            let path = target.split('?').next().unwrap_or("").to_string();
            let (status, resp_body) = table
                .iter_mut()
                .find(|(m, p, _)| *m == method && *p == path)
                .map(|(_, _, answers)| {
                    if answers.len() > 1 {
                        answers.pop_front().unwrap()
                    } else {
                        answers.front().unwrap().clone()
                    }
                })
                .unwrap_or_else(|| {
                    // An OSRT:Config read no route names answers
                    // the empty attributes document a
                    // config-less project returns.
                    if path.ends_with("/_attribute/OSRT:Config") {
                        (200, "<attributes/>\n".to_string())
                    } else {
                        (404, String::new())
                    }
                });
            let reason = match status {
                200 => "OK",
                202 => "Accepted",
                _ => "Not Found",
            };
            let response = format!(
                "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                resp_body.len(),
                resp_body
            );
            let _ = stream.write_all(response.as_bytes());
            let _ = stream.flush();
            let _ = stream.shutdown(std::net::Shutdown::Write);
        }
    });
    (addr, rx)
}

fn serve_once(body: &str) -> std::net::SocketAddr {
    serve_once_status(200, "OK", body)
}

/// A one-shot HTTP fixture that records the request target: the same
/// single-connection shape as `serve_once`, for commands whose
/// behaviour is which URL they hit. The thread is not joined, like
/// `serve_once`.
fn serve_once_recording(body: &str) -> (std::net::SocketAddr, std::sync::mpsc::Receiver<String>) {
    use std::io::Write;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let body = body.to_string();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let request = read_request(&mut stream);
        let target = String::from_utf8_lossy(&request)
            .lines()
            .next()
            .unwrap_or("")
            .split_whitespace()
            .nth(1)
            .unwrap_or("")
            .to_string();
        let _ = tx.send(target);
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let _ = stream.write_all(response.as_bytes());
        let _ = stream.flush();
        let _ = stream.shutdown(std::net::Shutdown::Write);
    });
    (addr, rx)
}

/// Read one request (headers + body) from a loopback connection:
/// the body length comes from Content-Length (a request without one
/// has no body). A single read can return only the headers when the
/// body arrives in a later segment, and answering before the body is
/// read resets the client's write on Windows, which the client reads
/// as a transport failure.
fn read_request(stream: &mut std::net::TcpStream) -> Vec<u8> {
    use std::io::Read;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    let header_end = end + 4;
                    let header_text = String::from_utf8_lossy(&buf[..end]);
                    let content_length: usize = header_text
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            if k.trim().eq_ignore_ascii_case("content-length") {
                                v.trim().parse().ok()
                            } else {
                                None
                            }
                        })
                        .unwrap_or(0);
                    if buf.len() >= header_end + content_length {
                        break;
                    }
                }
            }
            Err(_) => break,
        }
    }
    buf
}

/// A one-shot HTTP fixture serving raw bytes: the same
/// single-connection shape as `serve_once`, for downloads whose body
/// is not valid UTF-8.
fn serve_once_bytes(body: &[u8]) -> std::net::SocketAddr {
    use std::io::Write;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let body = body.to_vec();
    std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let _ = read_request(&mut stream);
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        let _ = stream.write_all(response.as_bytes());
        let _ = stream.write_all(&body);
        let _ = stream.flush();
        let _ = stream.shutdown(std::net::Shutdown::Write);
    });
    addr
}

/// The origin repo of the submit fixture: a fork of pool/repo
/// whose default branch is main.
const SUBMIT_FORK_REPO_JSON: &str = r#"{"owner": {"login": "owner"}, "name": "repo", "full_name": "owner/repo", "parent": {"owner": {"login": "pool"}, "name": "repo", "full_name": "pool/repo"}, "default_branch": "main", "private": false, "clone_url": "http://127.0.0.1/owner/repo.git", "ssh_url": "gitea@127.0.0.1:owner/repo.git"}"#;

/// The parent repo of the submit fixture: no parent, default
/// branch devel (the fallback base).
const SUBMIT_PARENT_REPO_JSON: &str = r#"{"owner": {"login": "pool"}, "name": "repo", "full_name": "pool/repo", "parent": null, "default_branch": "devel", "private": false, "clone_url": "http://127.0.0.1/pool/repo.git", "ssh_url": "gitea@127.0.0.1:pool/repo.git"}"#;

/// A repo that is not a fork: the parent default has nothing to
/// resolve.
const SUBMIT_NOFORK_REPO_JSON: &str = r#"{"owner": {"login": "owner"}, "name": "repo", "full_name": "owner/repo", "parent": null, "default_branch": "main", "private": false, "clone_url": "http://127.0.0.1/owner/repo.git", "ssh_url": "gitea@127.0.0.1:owner/repo.git"}"#;

/// A recording Gitea fixture for the build-link comment: every
/// request is recorded (method, target, body) on the channel, and
/// the comment POST answers with a canned created comment. Other
/// paths answer 404. The thread is not joined, like `serve_many`:
/// by the time the binary exits, every request it made has been
/// recorded, so draining the channel after the run is exact.
fn serve_gitea_comments() -> (
    std::net::SocketAddr,
    std::sync::mpsc::Receiver<(String, String, String)>,
) {
    use std::io::Write;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else {
                continue;
            };
            let request = read_request(&mut stream);
            let text = String::from_utf8_lossy(&request).to_string();
            let first = text.lines().next().unwrap_or("");
            let mut parts = first.split_whitespace();
            let method = parts.next().unwrap_or("").to_string();
            let target = parts.next().unwrap_or("").to_string();
            let body = text
                .split_once("\r\n\r\n")
                .map(|(_, body)| body)
                .unwrap_or("")
                .to_string();
            let _ = tx.send((method, target.clone(), body.clone()));
            let (status, response_body) =
                if target == "/api/v1/repos/owner/repo/issues/122/comments" {
                    // The created comment echoes the posted body,
                    // like the server answers it.
                    let posted = serde_json::from_str::<serde_json::Value>(&body)
                        .ok()
                        .and_then(|value| value["body"].as_str().map(str::to_string))
                        .unwrap_or_default();
                    (
                        "200 OK".to_string(),
                        serde_json::json!({
                            "id": 7,
                            "user": {"login": "scarabeusiv"},
                            "body": posted,
                            "created_at": "2026-11-25T20:00:00Z",
                        })
                        .to_string(),
                    )
                } else {
                    ("404 Not Found".to_string(), String::new())
                };
            let response = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                response_body.len(),
                response_body
            );
            let _ = stream.write_all(response.as_bytes());
            let _ = stream.flush();
            let _ = stream.shutdown(std::net::Shutdown::Write);
        }
    });
    (addr, rx)
}

/// A one-shot Gitea fixture for the edit reads: the PATCH of a
/// pull request answers the edited PR, carrying the new title and
/// body. Anything else answers 404.
fn serve_gitea_edit() -> (
    std::net::SocketAddr,
    std::sync::mpsc::Receiver<(String, String, String)>,
) {
    use std::io::Write;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else {
                continue;
            };
            let request = read_request(&mut stream);
            let text = String::from_utf8_lossy(&request).to_string();
            let first = text.lines().next().unwrap_or("");
            let mut parts = first.split_whitespace();
            let method = parts.next().unwrap_or("").to_string();
            let target = parts.next().unwrap_or("").to_string();
            let body = text
                .split_once("\r\n\r\n")
                .map(|(_, body)| body)
                .unwrap_or("")
                .to_string();
            let _ = tx.send((method, target.clone(), body));
            let (status, response_body) = if target == "/api/v1/repos/owner/repo/pulls/122" {
                (
                    "200 OK".to_string(),
                    r#"{"number": 122, "user": {"login": "scarabeusiv"}, "title": "New title", "body": "New body.", "labels": [], "state": "open", "draft": false, "merged": false, "mergeable": true, "head": {"label": "scarabeusiv:pool-pr", "ref": "pool-pr", "sha": "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa", "repo": {"full_name": "scarabeusiv/repo"}}, "base": {"label": "main", "ref": "main", "sha": "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa", "repo": {"full_name": "owner/repo"}}}"#
                        .to_string(),
                )
            } else if target == "/api/v1/repos/owner/repo/pulls/122/reviews?page=1&limit=50" {
                // The edit re-reads the reviews after the PATCH,
                // like show() does; the PR carries none here.
                ("200 OK".to_string(), "[]".to_string())
            } else {
                ("404 Not Found".to_string(), String::new())
            };
            let response = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                response_body.len(),
                response_body
            );
            let _ = stream.write_all(response.as_bytes());
            let _ = stream.flush();
            let _ = stream.shutdown(std::net::Shutdown::Write);
        }
    });
    (addr, rx)
}

/// A many-shot Gitea fixture for the submit reads: repo bodies by
/// exact path, and a branch body built from the requested branch
/// name (the branch parse requires the name to match the request)
/// for the branches listed; any other branch answers 404.
/// Anything else answers 404 too. For commands whose reads fan out
/// (the parent resolution, then the base verification), where one
/// canned body cannot answer every request.
fn serve_gitea_submit(repos: &[(&str, &str)], branches: &[&str]) -> std::net::SocketAddr {
    use std::io::Write;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let repos: Vec<(String, String)> = repos
        .iter()
        .map(|(path, body)| (path.to_string(), body.to_string()))
        .collect();
    let branches: Vec<String> = branches.iter().map(|name| name.to_string()).collect();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else {
                continue;
            };
            let request = read_request(&mut stream);
            let target = String::from_utf8_lossy(&request)
                .lines()
                .next()
                .unwrap_or("")
                .split_whitespace()
                .nth(1)
                .unwrap_or("")
                .to_string();
            let (status, body) = match repos.iter().find(|(path, _)| path == &target) {
                Some((_, body)) => ("200 OK".to_string(), body.clone()),
                None if target == "/api/v1/user" => {
                    ("200 OK".to_string(), r#"{"login": "owner"}"#.to_string())
                }
                None if target.contains("/pulls?state=open") => {
                    ("200 OK".to_string(), "[]".to_string())
                }
                None => match target.split_once("/branches/") {
                    Some((_, name)) if branches.iter().any(|branch| branch == name) => (
                        "200 OK".to_string(),
                        format!(
                            r#"{{"name": "{name}", "commit": {{"id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "message": "initial", "url": "http://127.0.0.1/api/v1/repos/pool/repo/git/commits/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}, "protected": false}}"#
                        ),
                    ),
                    _ => ("404 Not Found".to_string(), String::new()),
                },
            };
            let response = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(response.as_bytes());
            let _ = stream.flush();
            let _ = stream.shutdown(std::net::Shutdown::Write);
        }
    });
    addr
}

/// A many-shot HTTP fixture: serves the same canned response to
/// every connection, until the test process ends. For commands that
/// fan out (a diff lists both sides, then reads files), where one
/// canned body answers every request. The thread is not joined,
/// like `serve_once`: if the binary never connects, the
/// test fails on its own assertion and the thread dies with the
/// test process.
fn serve_many(body: &str) -> std::net::SocketAddr {
    use std::io::Write;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let body = body.to_string();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else {
                continue;
            };
            let _ = read_request(&mut stream);
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(response.as_bytes());
            let _ = stream.flush();
            let _ = stream.shutdown(std::net::Shutdown::Write);
        }
    });
    addr
}

/// A multi-connection HTTP fixture answering by request path:
/// each route is a path prefix and the body served for it, so one
/// command that fans out over several endpoints (an owner search
/// plus a `whois` per person) can run offline. An unmatched path
/// gets a 404; the thread is not joined, like `serve_once`.
fn serve_routes(routes: &[(&str, &str)]) -> std::net::SocketAddr {
    use std::io::Write;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let routes: Vec<(String, String)> = routes
        .iter()
        .map(|(path, body)| (path.to_string(), body.to_string()))
        .collect();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else {
                continue;
            };
            let request = read_request(&mut stream);
            let target = String::from_utf8_lossy(&request)
                .lines()
                .next()
                .unwrap_or("")
                .split_whitespace()
                .nth(1)
                .unwrap_or("")
                .to_string();
            let path = target.split('?').next().unwrap_or("");
            let (status, reason, body) = match routes
                .iter()
                .find(|(prefix, _)| path.starts_with(prefix.as_str()))
            {
                Some((_, body)) => (200, "OK", body.clone()),
                // An OSRT:Config read no route names answers the
                // empty attributes document a config-less
                // project returns, so routing defaults stand.
                None if path.ends_with("/_attribute/OSRT:Config") => {
                    (200, "OK", "<attributes/>\n".to_string())
                }
                None => (404, "Not Found", "<status code=\"not_found\"/>".to_string()),
            };
            let response = format!(
                "HTTP/1.1 {status} {reason}\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(response.as_bytes());
            let _ = stream.flush();
            let _ = stream.shutdown(std::net::Shutdown::Write);
        }
    });
    addr
}

#[test]
fn remote_list_packages_text_mode_renders_the_table() {
    let addr = serve_once("<directory><entry name=\"curl\"/><entry name=\"vim\"/></directory>");
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "--format",
            "text",
            "remote",
            "list-packages",
            "openSUSE:Factory",
        ])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(stdout.trim(), "project: openSUSE:Factory\nNAME\ncurl\nvim");
}

#[test]
fn remote_list_files_text_mode_opens_with_the_coordinate_header() {
    let addr = serve_once(
        "<directory><entry name=\"vim.spec\" size=\"1234\" mtime=\"1700000000\" md5=\"deadbeefdeadbeefdeadbeefdeadbeef\"/></directory>",
    );
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "--format",
            "text",
            "remote",
            "list-files",
            "openSUSE:Factory",
            "vim",
        ])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let mut lines = stdout.lines();
    assert_eq!(
        lines.next(),
        Some("project: openSUSE:Factory package: vim"),
        "{stdout}"
    );
    assert!(stdout.contains("vim.spec"), "{stdout}");
    // The md5 stays JSON-only.
    assert!(
        !stdout.contains("deadbeefdeadbeefdeadbeefdeadbeef"),
        "{stdout}"
    );
}

#[test]
fn remote_list_files_rev_carries_rev_in_the_payload_and_keeps_the_text_table() {
    // The fixture answers the one request whatever its query is; the
    // library unit tests pin `?rev=` on the wire. This pins the CLI
    // half: the payload carries the parsed revision — a number as a
    // number, an md5 as a string — and the text stays the design
    // table under the coordinate header.
    let body = "<directory><entry name=\"vim.spec\" size=\"1234\" mtime=\"1700000000\" md5=\"deadbeefdeadbeefdeadbeefdeadbeef\"/></directory>";
    let dir = TempDir::new();
    let addr = serve_once(body);
    let out = geectl_isolated(&dir)
        .args([
            "remote",
            "list-files",
            "openSUSE:Factory",
            "vim",
            "--rev",
            "2",
        ])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["rev"].as_u64(), Some(2));
    assert_eq!(value["files"][0]["name"], "vim.spec");
    let addr = serve_once(body);
    let out = geectl_isolated(&dir)
        .args([
            "remote",
            "list-files",
            "openSUSE:Factory",
            "vim",
            "--rev",
            "0123456789abcdef0123456789abcdef",
        ])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(
        value["rev"].as_str(),
        Some("0123456789abcdef0123456789abcdef")
    );
    let addr = serve_once(body);
    let out = geectl_isolated(&dir)
        .args([
            "--format",
            "text",
            "remote",
            "list-files",
            "openSUSE:Factory",
            "vim",
            "--rev",
            "2",
        ])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(
        stdout.lines().next(),
        Some("project: openSUSE:Factory package: vim"),
        "{stdout}"
    );
    assert!(stdout.contains("vim.spec"), "{stdout}");
}

#[test]
fn remote_devel_project_target_project_carries_the_target_in_payload_and_text() {
    // The fixture answers the one request whatever its path is; the
    // library unit tests pin the meta read, and the live tests pin
    // the pair on a non-Factory project. This pins the CLI half:
    // `--target-project` reaches the payload and the header, and the
    // default stays Factory.
    let body = "<package name=\"foo\" project=\"test:factory\"><devel project=\"test:devel\" package=\"foo\"/></package>";
    let dir = TempDir::new();
    let addr = serve_once(body);
    let out = geectl_isolated(&dir)
        .args([
            "remote",
            "devel-project",
            "foo",
            "--target-project",
            "test:factory",
        ])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["project"], "test:factory");
    assert_eq!(value["package"], "foo");
    assert_eq!(value["devel_project"], "test:devel");
    assert_eq!(value["devel_package"], "foo");
    let addr = serve_once(body);
    let out = geectl_isolated(&dir)
        .args([
            "--format",
            "text",
            "remote",
            "devel-project",
            "foo",
            "--target-project",
            "test:factory",
        ])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(
        stdout.lines().next(),
        Some("project: test:factory package: foo"),
        "{stdout}"
    );
    assert!(
        stdout.contains("devel project: test:devel package: foo"),
        "{stdout}"
    );
    // The default target is Factory.
    let addr = serve_once(body);
    let out = geectl_isolated(&dir)
        .args(["remote", "devel-project", "foo"])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["project"], "openSUSE:Factory");
}

#[test]
fn remote_list_files_include_deleted_carries_flag_in_payload_and_keeps_the_text_table() {
    // The fixture answers the one request whatever its query is; the
    // library unit tests pin `?deleted=1` on the wire. This pins the
    // CLI half: the payload carries the flag, and the text stays the
    // design table under the coordinate header. The deleted listing
    // is a credentialed read, so the fixture calls carry credentials.
    let body = "<directory><entry name=\"vim.spec\" size=\"1234\" mtime=\"1700000000\" md5=\"deadbeefdeadbeefdeadbeefdeadbeef\"/></directory>";
    let dir = TempDir::new();
    let addr = serve_once(body);
    let out = geectl_isolated(&dir)
        .args([
            "remote",
            "list-files",
            "openSUSE:Factory",
            "vim",
            "--include-deleted",
        ])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "s3cr3t")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["include_deleted"], true);
    assert_eq!(value["files"][0]["name"], "vim.spec");
    let addr = serve_once(body);
    let out = geectl_isolated(&dir)
        .args([
            "--format",
            "text",
            "remote",
            "list-files",
            "openSUSE:Factory",
            "vim",
            "--include-deleted",
        ])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "s3cr3t")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(
        stdout.lines().next(),
        Some("project: openSUSE:Factory package: vim"),
        "{stdout}"
    );
    assert!(stdout.contains("vim.spec"), "{stdout}");
}

#[test]
fn remote_list_packages_json_mode_renders_the_payload() {
    let addr = serve_once("<directory><entry name=\"curl\"/><entry name=\"vim\"/></directory>");
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["remote", "list-packages", "openSUSE:Factory"])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["project"], "openSUSE:Factory");
    assert_eq!(value["packages"], serde_json::json!(["curl", "vim"]));
}

#[test]
fn remote_download_writes_binary_bytes_to_disk() {
    // A binary body (NULs, non-UTF-8) downloads to --output and the
    // payload names the file instead of carrying the bytes.
    let bytes: &[u8] = &[0xED, 0xAB, 0x00, 0xEE, 0xDB, 0xFF];
    let addr = serve_once_bytes(bytes);
    let dir = TempDir::new();
    let output = dir.0.join("foo-1.0.tar.gz");
    let out = geectl_isolated(&dir)
        .args([
            "remote",
            "download",
            "openSUSE:Factory",
            "foo",
            "foo-1.0.tar.gz",
            "--output",
            output.to_str().unwrap(),
        ])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["project"], "openSUSE:Factory");
    assert_eq!(value["package"], "foo");
    assert_eq!(value["file"], "foo-1.0.tar.gz");
    assert_eq!(value["rev"], serde_json::Value::Null);
    assert_eq!(value["path"], output.to_str().unwrap());
    assert_eq!(value["size_bytes"], 6);
    assert_eq!(std::fs::read(&output).unwrap(), bytes);
}

#[test]
fn remote_download_text_mode_renders_the_confirmation_line() {
    let bytes: &[u8] = &[1, 2, 3];
    let addr = serve_once_bytes(bytes);
    let dir = TempDir::new();
    let output = dir.0.join("foo-1.0.tar.gz");
    let out = geectl_isolated(&dir)
        .args([
            "--format",
            "text",
            "remote",
            "download",
            "openSUSE:Factory",
            "foo",
            "foo-1.0.tar.gz",
            "--output",
            output.to_str().unwrap(),
        ])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(
        stdout.trim(),
        format!(
            "project: openSUSE:Factory package: foo file: foo-1.0.tar.gz\ndownloaded foo-1.0.tar.gz (3 bytes) to {}",
            output.display()
        )
    );
    assert_eq!(std::fs::read(&output).unwrap(), bytes);
}

#[test]
fn remote_download_rev_forms_are_accepted() {
    // Both rev forms reach the server: the exact `?rev=` value is
    // pinned at the library level; here the CLI accepts the forms
    // and the payload echoes the normalized spec.
    for rev in ["2", "aabbccddaabbccddaabbccddaabbccdd"] {
        let addr = serve_once_bytes(&[1]);
        let dir = TempDir::new();
        let output = dir.0.join("foo-1.0.tar.gz");
        let out = geectl_isolated(&dir)
            .args([
                "remote",
                "download",
                "openSUSE:Factory",
                "foo",
                "foo-1.0.tar.gz",
                "--rev",
                rev,
                "--output",
                output.to_str().unwrap(),
            ])
            .env("GEECTL_OBS_URL", format!("http://{addr}"))
            .env("GEECTL_OBS_USERNAME", "test")
            .env("GEECTL_OBS_PASSWORD", "test")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "rev {rev}: stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let value: serde_json::Value =
            serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
        assert_eq!(value["rev"], rev);
        assert_eq!(std::fs::read(&output).unwrap(), vec![1]);
    }
}

#[test]
fn remote_download_invalid_rev_fails_fast_without_network() {
    let dir = TempDir::new();
    let output = dir.0.join("foo-1.0.tar.gz");
    let out = geectl_isolated(&dir)
        .args([
            "remote",
            "download",
            "openSUSE:Factory",
            "foo",
            "foo-1.0.tar.gz",
            "--rev",
            "not-a-rev",
            "--output",
            output.to_str().unwrap(),
        ])
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert_eq!(out.status.code(), Some(2));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
    assert!(!output.exists());
}

#[test]
fn remote_download_missing_file_is_an_error() {
    let addr = serve_once_status(404, "Not Found", "");
    let dir = TempDir::new();
    let output = dir.0.join("nope.tar.gz");
    let out = geectl_isolated(&dir)
        .args([
            "remote",
            "download",
            "openSUSE:Factory",
            "foo",
            "nope.tar.gz",
            "--output",
            output.to_str().unwrap(),
        ])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert!(!out.status.success());
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "not_found");
    assert!(!output.exists());
}

#[test]
fn remote_unknown_command_in_text_mode_stays_json() {
    // A parse error has no parsed Cli yet, so it stays JSON even in
    // text mode: the parse-error path is JSON, never a guess.
    let out = geectl()
        .args(["--format", "text", "remote", "frobnicate"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stdout).is_empty());
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
}

// --- remote credential resolution ---
//
// Credentials resolve once, the same in dry-run and live: a half-set
// env (username without password) fails fast with a config error
// before any work, even for a public read. A public read is no
// exception: it resolves credentials and runs authenticated.

#[test]
fn remote_list_packages_fails_with_config_error() {
    // Credentials resolve the same in dry-run and live: a
    // half-configured set fails fast before any work.
    let addr = serve_once("<directory><entry name=\"curl\"/><entry name=\"vim\"/></directory>");
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["remote", "list-packages", "openSUSE:Factory"])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(9));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "config_error");
}
#[test]
fn remote_list_packages_reads_the_authenticated_route() {
    // The public read now runs authenticated: the client refuses
    // to construct without credentials, so the fixture read carries
    // dummy credentials.
    let addr = serve_once("<directory><entry name=\"curl\"/><entry name=\"vim\"/></directory>");
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["remote", "list-packages", "openSUSE:Factory"])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["packages"], serde_json::json!(["curl", "vim"]));
}

#[test]
fn remote_cat_fails_with_config_error() {
    // Credentials resolve the same in dry-run and live: a
    // half-configured set fails fast before any work.
    let addr = serve_once("hello from the fixture");
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["remote", "cat", "openSUSE:Factory", "vim", "vim.spec"])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(9));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "config_error");
}
#[test]
fn remote_public_reads_fail_with_config_error() {
    // Credentials resolve the same in dry-run and live: a
    // half-configured set fails fast before any work.
    let cases: &[(&[&str], &str, bool)] = &[
        (
            &["remote", "list-files", "openSUSE:Factory", "vim"],
            "<directory><entry name=\"vim.spec\" size=\"1234\" mtime=\"1700000000\" md5=\"deadbeefdeadbeefdeadbeefdeadbeef\"/></directory>",
            false,
        ),
        (
            &["remote", "project-meta", "openSUSE:Factory"],
            "<project name=\"openSUSE:Factory\"><title>T</title><description>D</description></project>",
            false,
        ),
        (
            &["remote", "package-meta", "openSUSE:Factory", "vim"],
            "<package name=\"vim\" project=\"openSUSE:Factory\"><title>T</title><description>D</description></package>",
            false,
        ),
        (
            &["remote", "link-target", "openSUSE:Factory", "vim"],
            "<directory><linkinfo project=\"openSUSE:Factory\" package=\"vim\"/></directory>",
            false,
        ),
        (
            &["remote", "devel-project", "foo"],
            "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:languages:python\" package=\"python-foo\"/></package>",
            false,
        ),
        (
            &["remote", "revision-patch", "openSUSE:Factory", "vim", "1"],
            "<directory/>",
            false,
        ),
        (
            &[
                "remote",
                "diff-packages",
                "openSUSE:Factory",
                "vim",
                "openSUSE:Factory",
                "vim",
            ],
            "<directory/>",
            true,
        ),
        (
            &[
                "remote",
                "project-diff",
                "openSUSE:Factory",
                "openSUSE:Factory",
            ],
            "<directory/>",
            true,
        ),
    ];
    for (args, body, many) in cases {
        let addr = if *many {
            serve_many(body)
        } else {
            serve_once(body)
        };
        let dir = TempDir::new();
        let out = geectl_isolated(&dir)
            .args(*args)
            .env("GEECTL_OBS_URL", format!("http://{addr}"))
            .env("GEECTL_OBS_USERNAME", "alice")
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(9), "args {args:?}");
        let value: serde_json::Value =
            serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
        assert_eq!(value["error"]["code"], "config_error", "args {args:?}");
    }
}
#[test]
fn remote_search_packages_with_half_set_credentials_fails_with_config_error() {
    // The credentialed reads still resolve up front and fail fast on
    // a half-set env.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["remote", "search-packages", "vim"])
        .env("GEECTL_OBS_USERNAME", "alice")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(9));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "config_error");
}

#[test]
fn remote_list_files_include_deleted_with_half_set_credentials_fails_with_config_error() {
    // The deleted listing is a credentialed read, so it fails fast
    // on a half-set env like the other credentialed reads.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "remote",
            "list-files",
            "openSUSE:Factory",
            "vim",
            "--include-deleted",
        ])
        .env("GEECTL_OBS_USERNAME", "alice")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(9));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "config_error");
}

#[test]
fn remote_list_files_include_deleted_without_credentials_fails_closed() {
    // No credentials at all: the deleted listing fails fast with a
    // missing-credentials error instead of sending an unauthenticated
    // request for the server to 401.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "remote",
            "list-files",
            "openSUSE:Factory",
            "vim",
            "--include-deleted",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(51));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    assert!(
        value["error"]["context"]
            .as_str()
            .unwrap()
            .contains("no OBS credentials configured")
    );
}

#[test]
fn remote_search_packages_by_devel_project_with_half_set_credentials_fails_with_config_error() {
    // The devel-project form is a credentialed read too, so it fails
    // fast like the term form.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "remote",
            "search-packages",
            "--devel-project",
            "devel:languages:python",
        ])
        .env("GEECTL_OBS_USERNAME", "alice")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(9));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "config_error");
}

#[test]
fn remote_search_packages_exact_without_term_fails_with_invalid_input() {
    // `--exact` needs a term to filter on: clap refuses it with
    // --devel-project alone through the single JSON error path.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "remote",
            "search-packages",
            "--exact",
            "--devel-project",
            "devel:languages:python",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stdout).is_empty());
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
}

#[test]
fn remote_search_packages_without_term_or_devel_project_fails_with_invalid_input() {
    // A term is required unless --devel-project is given: clap
    // refuses the bare leaf through the single JSON error path.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["remote", "search-packages"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stdout).is_empty());
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
}

#[test]
fn remote_list_projects_with_half_set_credentials_fails_with_config_error() {
    // `list-projects` has no public route: it reads with the
    // client's credentials, so it fails fast like the searches.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["remote", "list-projects"])
        .env("GEECTL_OBS_USERNAME", "alice")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(9));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "config_error");
}

#[test]
fn remote_list_staging_projects_with_half_set_credentials_fails_with_config_error() {
    // The staging read needs credentials, so it fails fast like the
    // other credentialed reads.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["remote", "list-staging-projects", "openSUSE:Factory"])
        .env("GEECTL_OBS_USERNAME", "alice")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(9));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "config_error");
}

#[test]
fn remote_staging_project_with_half_set_credentials_fails_with_config_error() {
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["remote", "staging-project", "openSUSE:Factory", "A"])
        .env("GEECTL_OBS_USERNAME", "alice")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(9));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "config_error");
}

#[test]
fn remote_search_projects_by_person_with_half_set_credentials_fails_with_config_error() {
    // The person search needs credentials, so it fails fast like the
    // other credentialed reads.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["remote", "search-projects-by-person", "alice"])
        .env("GEECTL_OBS_USERNAME", "alice")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(9));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "config_error");
}

#[test]
fn remote_search_packages_by_person_with_half_set_credentials_fails_with_config_error() {
    // The package person search needs credentials, so it fails fast
    // like the project form.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["remote", "search-packages-by-person", "alice"])
        .env("GEECTL_OBS_USERNAME", "alice")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(9));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "config_error");
}

#[test]
fn person_search_both_arms_returns_one_unified_list() {
    // Both arms run against fixture servers: the OBS
    // person-match answers one project, the Gitea user search
    // one user. The JSON payload carries one list, each entry
    // naming its source and kind, OBS first then Gitea.
    let obs_addr = serve_once(
        "<collection matches=\"1\"><project name=\"devel:languages:python\"><title>Python</title><description>Python packages</description></project></collection>",
    );
    let gitea_addr = serve_once(
        r#"{"ok": true, "data": [{"login": "alice", "full_name": "Alice", "email": "alice@example.com"}]}"#,
    );
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["person", "search", "alice"])
        .env("GEECTL_OBS_URL", format!("http://{obs_addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "test-password")
        .env("GEECTL_GITEA_URL", format!("http://{gitea_addr}"))
        .env("GEECTL_GITEA_TOKEN", "test-token")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["query"], "alice");
    assert!(value["backend"].is_null());
    assert!(value.get("projects").is_none());
    assert!(value.get("users").is_none());
    let results = value["results"].as_array().unwrap();
    assert_eq!(results.len(), 2);
    assert_eq!(results[0]["source"], "obs");
    assert_eq!(results[0]["kind"], "project");
    assert_eq!(results[0]["name"], "devel:languages:python");
    assert_eq!(results[0]["title"], "Python");
    assert_eq!(results[0]["description"], "Python packages");
    assert_eq!(results[1]["source"], "gitea");
    assert_eq!(results[1]["kind"], "user");
    assert_eq!(results[1]["login"], "alice");
    assert_eq!(results[1]["full_name"], "Alice");
    assert_eq!(results[1]["email"], "alice@example.com");
}

#[test]
fn person_search_text_mode_renders_one_unified_table() {
    let obs_addr = serve_once(
        "<collection matches=\"1\"><project name=\"devel:languages:python\"><title>Python</title><description>Python packages</description></project></collection>",
    );
    let gitea_addr = serve_once(
        r#"{"ok": true, "data": [{"login": "alice", "full_name": "Alice", "email": "alice@example.com"}]}"#,
    );
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["--format", "text", "person", "search", "alice"])
        .env("GEECTL_OBS_URL", format!("http://{obs_addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "test-password")
        .env("GEECTL_GITEA_URL", format!("http://{gitea_addr}"))
        .env("GEECTL_GITEA_TOKEN", "test-token")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("query: alice"), "stdout: {stdout}");
    assert!(!stdout.contains("OBS projects:"), "stdout: {stdout}");
    assert!(!stdout.contains("Gitea users:"), "stdout: {stdout}");
    assert!(stdout.contains("SOURCE"), "stdout: {stdout}");
    assert!(stdout.contains("KIND"), "stdout: {stdout}");
    assert!(
        stdout.contains("devel:languages:python"),
        "stdout: {stdout}"
    );
    assert!(stdout.contains("alice@example.com"), "stdout: {stdout}");
}

#[test]
fn person_search_with_no_credentials_fails_with_missing_credentials_error() {
    // No arm has credentials: both arms are skipped, so the
    // library fails closed naming the first arm in scope — the
    // OBS credentials.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["person", "search", "alice"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(51));
    let stderr = String::from_utf8_lossy(&out.stderr);
    let value: serde_json::Value = serde_json::from_str(stderr.trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    assert!(stderr.contains("OBS credentials"), "stderr: {stderr}");
}

#[test]
fn person_search_empty_query_fails_closed_without_credentials() {
    // Auth precedes validation for the unscoped search too:
    // with no credentials the gate fails closed (51) before
    // the query validates; with credentials an empty query
    // fails as InvalidInput.
    let dir = TempDir::new();
    let args = ["person", "search", ""];
    let out = geectl_isolated(&dir).args(args).output().unwrap();
    assert_eq!(out.status.code(), Some(51));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    let out = geectl_isolated(&dir)
        .args(args)
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("invalid_input"), "stderr: {stderr}");
}

#[test]
fn person_memberships_empty_login_fails_closed_without_credentials() {
    // Auth precedes validation for the unscoped list too:
    // with no credentials the gate fails closed (51) before
    // the query validates; with credentials an empty login
    // fails as InvalidInput.
    let dir = TempDir::new();
    let args = ["person", "memberships", ""];
    let out = geectl_isolated(&dir).args(args).output().unwrap();
    assert_eq!(out.status.code(), Some(51));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    let out = geectl_isolated(&dir)
        .args(args)
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("invalid_input"), "stderr: {stderr}");
}

#[test]
fn person_search_gitea_scoped_with_no_token_fails_with_missing_credentials_error() {
    // Scoped to Gitea, the OBS arm never runs: only the missing
    // token fails the search.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["person", "search", "alice", "--backend", "gitea"])
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "test-password")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(51));
    let stderr = String::from_utf8_lossy(&out.stderr);
    let value: serde_json::Value = serde_json::from_str(stderr.trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    assert!(stderr.contains("Gitea token"), "stderr: {stderr}");
}

#[test]
fn person_search_with_only_a_gitea_token_runs_the_gitea_arm() {
    // Only the Gitea token is configured: the OBS arm is
    // skipped and the search returns the Gitea users in the one
    // table, with a note naming the skipped arm — and no OBS row.
    // request is attempted: the recording stub proves it — a
    // request would land in its channel before the process exits.
    let (obs_addr, obs_requests) = serve_once_recording(
        "<collection matches=\"1\"><project name=\"devel:languages:python\"><title>Python</title><description>Python packages</description></project></collection>",
    );
    let gitea_addr = serve_once(
        r#"{"ok": true, "data": [{"login": "alice", "full_name": "Alice", "email": "alice@example.com"}]}"#,
    );
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["--format", "text", "person", "search", "alice"])
        .env("GEECTL_OBS_URL", format!("http://{obs_addr}"))
        .env("GEECTL_GITEA_URL", format!("http://{gitea_addr}"))
        .env("GEECTL_GITEA_TOKEN", "test-token")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout
            .lines()
            .any(|line| line.starts_with("gitea") && line.contains("alice@example.com")),
        "stdout: {stdout}"
    );
    assert!(stdout.contains("alice@example.com"), "stdout: {stdout}");
    assert!(!stdout.contains("OBS projects:"), "stdout: {stdout}");
    assert!(
        stdout.contains("note: skipped the obs arm"),
        "stdout: {stdout}"
    );
    assert!(
        obs_requests
            .recv_timeout(std::time::Duration::from_secs(1))
            .is_err(),
        "the skipped OBS arm must not attempt any OBS request"
    );
}

#[test]
fn person_search_with_only_obs_credentials_runs_the_obs_arm() {
    // Only the OBS credentials are configured: the Gitea arm is
    // skipped and the search returns the OBS projects, with the
    // skipped arm named in the payload.
    let obs_addr = serve_once(
        "<collection matches=\"1\"><project name=\"devel:languages:python\"><title>Python</title><description>Python packages</description></project></collection>",
    );
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["person", "search", "alice"])
        .env("GEECTL_OBS_URL", format!("http://{obs_addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "test-password")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    let results = value["results"].as_array().unwrap();
    assert_eq!(results.len(), 1);
    assert_eq!(results[0]["source"], "obs");
    assert_eq!(results[0]["kind"], "project");
    assert_eq!(results[0]["name"], "devel:languages:python");
    assert_eq!(value["skipped"][0]["backend"], "gitea");
    assert!(
        value["skipped"][0]["reason"]
            .as_str()
            .unwrap()
            .contains("Gitea token"),
        "payload: {value}"
    );
}

#[test]
fn person_search_obs_scoped_returns_only_obs_entries() {
    // Scoped to OBS, the Gitea arm never runs: no token is
    // configured, and its construction would fail if touched.
    // The payload names the backend and carries only the OBS
    // entries.
    let obs_addr = serve_once(
        "<collection matches=\"1\"><project name=\"devel:languages:python\"><title>Python</title><description>Python packages</description></project></collection>",
    );
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["person", "search", "alice", "--backend", "obs"])
        .env("GEECTL_OBS_URL", format!("http://{obs_addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "test-password")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["query"], "alice");
    assert_eq!(value["backend"], "obs");
    let results = value["results"].as_array().unwrap();
    assert_eq!(results.len(), 1);
    assert_eq!(results[0]["source"], "obs");
    assert_eq!(results[0]["kind"], "project");
    assert_eq!(results[0]["name"], "devel:languages:python");
    assert_eq!(results[0]["title"], "Python");
}

#[test]
fn person_search_gitea_scoped_returns_only_gitea_entries() {
    // Scoped to Gitea, the OBS arm never runs: no OBS credentials
    // are configured, and its arm would fail if touched. The
    // payload names the backend and carries only the Gitea
    // entries.
    let gitea_addr = serve_once(
        r#"{"ok": true, "data": [{"login": "alice", "full_name": "Alice", "email": "alice@example.com"}]}"#,
    );
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["person", "search", "alice", "--backend", "gitea"])
        .env("GEECTL_GITEA_URL", format!("http://{gitea_addr}"))
        .env("GEECTL_GITEA_TOKEN", "test-token")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["query"], "alice");
    assert_eq!(value["backend"], "gitea");
    let results = value["results"].as_array().unwrap();
    assert_eq!(results.len(), 1);
    assert_eq!(results[0]["source"], "gitea");
    assert_eq!(results[0]["kind"], "user");
    assert_eq!(results[0]["login"], "alice");
    assert_eq!(results[0]["full_name"], "Alice");
    assert_eq!(results[0]["email"], "alice@example.com");
}

#[test]
fn person_search_obs_scoped_with_no_obs_credentials_fails_with_missing_credentials_error() {
    // Scoped to OBS, the Gitea arm never runs: only the missing
    // OBS credentials fail the search.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["person", "search", "alice", "--backend", "obs"])
        .env("GEECTL_GITEA_TOKEN", "test-token")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(51));
    let stderr = String::from_utf8_lossy(&out.stderr);
    let value: serde_json::Value = serde_json::from_str(stderr.trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    assert!(stderr.contains("OBS credentials"), "stderr: {stderr}");
}

#[test]
fn remote_count_scmsync_projects_with_half_set_credentials_fails_with_config_error() {
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "remote",
            "count-scmsync-projects",
            "https://github.com/openSUSE/",
        ])
        .env("GEECTL_OBS_USERNAME", "alice")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(9));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "config_error");
}

#[test]
fn remote_list_scmsync_projects_with_half_set_credentials_fails_with_config_error() {
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "remote",
            "list-scmsync-projects",
            "https://github.com/openSUSE/",
        ])
        .env("GEECTL_OBS_USERNAME", "alice")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(9));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "config_error");
}

#[test]
fn remote_list_scmsync_projects_with_a_quote_in_the_prefix_fails_with_invalid_input() {
    // The quote is rejected before any request, even with
    // credentials configured.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["remote", "list-scmsync-projects", "https://example.com/x'"])
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "s3cr3t")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
}

#[test]
fn remote_list_scmsync_projects_with_limit_zero_fails_with_invalid_input() {
    // A limit of 0 is rejected before any request, even with
    // credentials configured.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "remote",
            "list-scmsync-projects",
            "--limit",
            "0",
            "https://github.com/openSUSE/",
        ])
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "s3cr3t")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
}

#[test]
fn remote_list_scmsync_projects_reports_the_payload_shape() {
    let addr = serve_once(
        "<collection matches=\"2\"><project name=\"home:alice:branches:foo\"/><project name=\"home:alice:branches:bar\"/></collection>",
    );
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "remote",
            "list-scmsync-projects",
            "https://github.com/openSUSE/",
        ])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "s3cr3t")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["url_prefix"], "https://github.com/openSUSE/");
    assert_eq!(value["matches"].as_u64(), Some(2));
    assert_eq!(value["truncated"].as_bool(), Some(false));
    assert_eq!(
        value["projects"],
        serde_json::json!(["home:alice:branches:foo", "home:alice:branches:bar"])
    );
}

#[test]
fn remote_list_scmsync_projects_text_mode_opens_with_the_url_prefix_header() {
    let addr = serve_once(
        "<collection matches=\"2\"><project name=\"home:alice:branches:foo\"/><project name=\"home:alice:branches:bar\"/></collection>",
    );
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "--format",
            "text",
            "remote",
            "list-scmsync-projects",
            "https://github.com/openSUSE/",
        ])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "s3cr3t")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(
        stdout.trim(),
        "url-prefix: https://github.com/openSUSE/\nNAME\nhome:alice:branches:foo\nhome:alice:branches:bar"
    );
}

#[test]
fn remote_list_scmsync_projects_empty_result_reports_an_empty_list() {
    let addr = serve_once("<collection matches=\"0\"/>");
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "remote",
            "list-scmsync-projects",
            "https://github.com/openSUSE/",
        ])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "s3cr3t")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["url_prefix"], "https://github.com/openSUSE/");
    assert_eq!(value["matches"].as_u64(), Some(0));
    assert_eq!(value["truncated"].as_bool(), Some(false));
    assert_eq!(value["projects"], serde_json::json!([]));
}

#[test]
fn remote_list_scmsync_projects_past_the_end_reports_an_empty_page() {
    // An offset past the last match is an empty page, not an error:
    // the server's total says 3 matches exist and the page starts
    // at 5, so the JSON payload carries an empty list with the total.
    let addr = serve_once("<collection matches=\"3\"/>");
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "remote",
            "list-scmsync-projects",
            "--limit",
            "2",
            "--offset",
            "5",
            "https://github.com/openSUSE/",
        ])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "s3cr3t")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["url_prefix"], "https://github.com/openSUSE/");
    assert_eq!(value["limit"].as_u64(), Some(2));
    assert_eq!(value["offset"].as_u64(), Some(5));
    assert_eq!(value["matches"].as_u64(), Some(3));
    assert_eq!(value["truncated"].as_bool(), Some(false));
    assert_eq!(value["projects"], serde_json::json!([]));
}

#[test]
fn remote_list_scmsync_projects_past_the_end_text_mode_flags_the_empty_page() {
    // The same past-end page in text mode renders the designed
    // empty-page line, not a no-matches line and not an error.
    let addr = serve_once("<collection matches=\"3\"/>");
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "--format",
            "text",
            "remote",
            "list-scmsync-projects",
            "--limit",
            "2",
            "--offset",
            "5",
            "https://github.com/openSUSE/",
        ])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "s3cr3t")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("no projects on this page"));
    assert!(stdout.contains("3 matches in total"));
}

// --- unconfigured credentialed read ---
//
// With nothing configured the credentialed read fails closed at
// construction (exit 51) before any request reaches the server.
// The half-set case fails fast with a config error; the
// unconfigured case never contacts the server — both fail closed,
// never an empty result.

#[test]
fn remote_list_projects_without_credentials_fails_with_auth_error() {
    // `list-projects` has no public route, and the client refuses
    // to construct without credentials, so with none configured
    // the call fails closed (exit 51) before any request reaches
    // the server — the 401 fixture below is never contacted.
    let addr = serve_once_status(
        401,
        "Unauthorized",
        "<status code=\"401\"><summary>Unauthorized</summary></status>",
    );
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["remote", "list-projects"])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(51));
    assert!(String::from_utf8_lossy(&out.stdout).is_empty());
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    assert_eq!(
        value["error"]["context"],
        "no OBS credentials configured (GEECTL_OBS_USERNAME + GEECTL_OBS_SSH_KEY (SSH Signature, preferred; for api.opensuse.org register the public key in SUSE ID at id.suse.com, Settings → Credentials → Keys, not on the OBS profile); or GEECTL_OBS_USERNAME + GEECTL_OBS_PASSWORD[_FILE] (Basic, fallback only); GEECTL_OBS_APIKEY[_FILE] (Bearer, only on instances supporting it — api.opensuse.org rejects Bearer, OBS tokens are trigger-scoped only))"
    );
    assert!(value["error"]["message"].is_string());
    assert!(value["error"]["remediation"].is_string());
}

#[test]
fn remote_project_diff_annotate_requests_with_half_set_credentials_fails_with_config_error() {
    // The diff reads public data through the authenticated client, and
    // `--annotate-requests` adds the open-request search; the command
    // fails fast on a half-set env.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "remote",
            "project-diff",
            "openSUSE:Factory",
            "openSUSE:Factory",
            "--annotate-requests",
        ])
        .env("GEECTL_OBS_USERNAME", "alice")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(9));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "config_error");
}

#[test]
fn remote_repo_add_fails_with_config_error() {
    // A half-configured credential set fails in both modes: the
    // dry run resolves credentials before planning, like live.
    for live in [false, true] {
        let dir = TempDir::new();
        let mut cmd = geectl_isolated(&dir);
        cmd.env("GEECTL_OBS_USERNAME", "alice").current_dir(&dir.0);
        if live {
            cmd.arg("--live");
        }
        let out = cmd
            .args([
                "remote",
                "repo-add",
                "openSUSE:Factory",
                "standard",
                "--arch",
                "x86_64",
                "--path",
                "openSUSE:Factory/standard",
            ])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(9));
        let value: serde_json::Value =
            serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
        assert_eq!(value["error"]["code"], "config_error");
    }
}
#[test]
fn remote_set_package_meta_devel_package_alone_fails_in_dry_run() {
    // `--devel-package` without `--devel-project` needs a devel
    // project already set on the package, which only the current
    // meta can say — and the dry-run read needs credentials, so
    // without them the call fails with missing credentials before
    // the pair is even checked. (The pair itself is covered by the
    // lib test `merge_package_meta_devel_package_alone_needs_a_devel_project`.)
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "remote",
            "set-package-meta",
            "P",
            "K",
            "--devel-package",
            "other",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(51));
    assert!(String::from_utf8_lossy(&out.stdout).is_empty());
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    assert_eq!(
        value["error"]["context"],
        "no OBS credentials configured (GEECTL_OBS_USERNAME + GEECTL_OBS_SSH_KEY (SSH Signature, preferred; for api.opensuse.org register the public key in SUSE ID at id.suse.com, Settings → Credentials → Keys, not on the OBS profile); or GEECTL_OBS_USERNAME + GEECTL_OBS_PASSWORD[_FILE] (Basic, fallback only); GEECTL_OBS_APIKEY[_FILE] (Bearer, only on instances supporting it — api.opensuse.org rejects Bearer, OBS tokens are trigger-scoped only))"
    );
}

#[test]
fn remote_repo_remove_fails_with_config_error() {
    // A half-configured credential set fails in both modes: the
    // dry run resolves credentials before planning, like live.
    for live in [false, true] {
        let dir = TempDir::new();
        let mut cmd = geectl_isolated(&dir);
        cmd.env("GEECTL_OBS_USERNAME", "alice").current_dir(&dir.0);
        if live {
            cmd.arg("--live");
        }
        let out = cmd
            .args(["remote", "repo-remove", "openSUSE:Factory", "standard"])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(9));
        let value: serde_json::Value =
            serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
        assert_eq!(value["error"]["code"], "config_error");
    }
}
#[test]
fn remote_upload_file_dry_run_fails_with_config_error() {
    // Credentials resolve the same in dry-run and live: a
    // half-configured set fails fast before any work.
    let dir = TempDir::new();
    let from = dir.0.join("vim.spec");
    std::fs::write(&from, "Name: vim\n").unwrap();
    let out = geectl_isolated(&dir)
        .args([
            "remote",
            "upload-file",
            "openSUSE:Factory",
            "vim",
            "vim.spec",
            "--from",
        ])
        .arg(&from)
        .env("GEECTL_OBS_USERNAME", "alice")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(9));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "config_error");
}
#[test]
fn remote_create_project_dry_run_fails_closed_without_credentials() {
    // Auth precedes planning: with no credentials the dry run
    // fails closed (51) instead of planning; with valid
    // credentials it plans. The half-configured failure is
    // covered by
    // `remote_create_project_live_with_half_set_credentials_fails_with_config_error`.
    let dir = TempDir::new();
    let args = [
        "remote",
        "create-project",
        "home:alice",
        "--title",
        "Alice",
        "--description",
        "Alice's project",
    ];
    let out = geectl_isolated(&dir).args(args).output().unwrap();
    assert_eq!(out.status.code(), Some(51));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    let out = geectl_isolated(&dir)
        .args(args)
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "secret")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("parse stdout payload");
    assert_eq!(value["dry_run"], true);
}
#[test]
fn remote_create_group_dry_run_fails_closed_without_credentials() {
    // Auth precedes planning, like create-project: with no
    // credentials the dry run fails closed (51); with valid
    // credentials it plans and writes nothing.
    let dir = TempDir::new();
    let args = [
        "remote",
        "create-group",
        "factory-maintainers",
        "--email",
        "factory@example.com",
        "--member",
        "alice",
        "--maintainer",
        "alice",
    ];
    let out = geectl_isolated(&dir).args(args).output().unwrap();
    assert_eq!(out.status.code(), Some(51));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    let out = geectl_isolated(&dir)
        .args(args)
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "secret")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("parse stdout payload");
    assert_eq!(value["dry_run"], true);
    assert_eq!(value["title"], "factory-maintainers");
    assert_eq!(value["email"], "factory@example.com");
    assert_eq!(value["members"], serde_json::json!(["alice"]));
    assert_eq!(value["maintainers"], serde_json::json!(["alice"]));
}

#[test]
fn remote_create_project_live_with_half_set_credentials_fails_with_config_error() {
    // A live mutation does need credentials, so it fails fast.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "--live",
            "remote",
            "create-project",
            "home:alice",
            "--title",
            "Alice",
            "--description",
            "Alice's project",
        ])
        .env("GEECTL_OBS_USERNAME", "alice")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(9));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "config_error");
}

#[test]
fn remote_create_package_fails_with_config_error() {
    // A half-configured credential set fails in both modes: the
    // dry run resolves credentials before planning, like live.
    // Both creation forms are covered: the direct form and the options
    // form (`--scmsync` selects it).
    for live in [false, true] {
        let dir = TempDir::new();
        for args in [
            vec![
                "remote",
                "create-package",
                "home:alice",
                "vim",
                "--title",
                "Vi",
                "--description",
                "Vi IMproved",
            ],
            vec![
                "remote",
                "create-package",
                "home:alice",
                "vim",
                "--title",
                "Vi",
                "--description",
                "Vi IMproved",
                "--scmsync",
                "https://example.com/vim#main",
                "--force",
            ],
        ] {
            let mut cmd = geectl_isolated(&dir);
            cmd.env("GEECTL_OBS_USERNAME", "alice").current_dir(&dir.0);
            if live {
                cmd.arg("--live");
            }
            let out = cmd.args(&args).output().unwrap();
            assert_eq!(out.status.code(), Some(9), "args {args:?} live={live}");
            let value: serde_json::Value =
                serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
            assert_eq!(value["error"]["code"], "config_error", "args {args:?}");
        }
    }
}
#[test]
fn remote_delete_package_dry_run_fails_with_config_error() {
    // Credentials resolve the same in dry-run and live: a
    // half-configured set fails fast before any work.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["remote", "delete-package", "home:alice", "vim", "--force"])
        .env("GEECTL_OBS_USERNAME", "alice")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(9));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "config_error");
}
#[test]
fn remote_delete_link_dry_run_fails_with_config_error() {
    // Credentials resolve the same in dry-run and live: a
    // half-configured set fails fast before any work.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["remote", "delete-link", "home:alice", "vim"])
        .env("GEECTL_OBS_USERNAME", "alice")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(9));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "config_error");
}
#[test]
fn remote_delete_link_live_with_half_set_credentials_fails_with_config_error() {
    // A live mutation does need credentials, so it fails fast.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["--live", "remote", "delete-link", "home:alice", "vim"])
        .env("GEECTL_OBS_USERNAME", "alice")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(9));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "config_error");
}

#[test]
fn remote_delete_file_dry_run_fails_with_config_error() {
    // Credentials resolve the same in dry-run and live: a
    // half-configured set fails fast before any work.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["remote", "delete-file", "home:alice", "vim", "foo.spec"])
        .env("GEECTL_OBS_USERNAME", "alice")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(9));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "config_error");
}
#[test]
fn remote_delete_file_live_with_half_set_credentials_fails_with_config_error() {
    // A live mutation does need credentials, so it fails fast.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "--live",
            "remote",
            "delete-file",
            "home:alice",
            "vim",
            "foo.spec",
        ])
        .env("GEECTL_OBS_USERNAME", "alice")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(9));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "config_error");
}

#[test]
fn remote_delete_file_invalid_name_fails_with_json_error() {
    // Client-side validation: no server is contacted, so the name
    // fails in dry-run and live alike; live is the path a user hits.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "--live",
            "remote",
            "delete-file",
            "home:alice",
            "vim",
            "../x",
        ])
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "s3cr3t")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
}

#[test]
fn remote_delete_file_missing_file_is_not_found() {
    // The server 404s a delete of a file that is not there: exit 3,
    // `not_found` on stderr. The loopback server answers one
    // connection; DELETE is never retried, so one is enough.
    let addr = serve_once_status(404, "Not Found", "");
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "--live",
            "remote",
            "delete-file",
            "home:alice",
            "vim",
            "missing.spec",
        ])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "s3cr3t")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(3));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "not_found");
}

#[test]
fn remote_set_project_meta_dry_run_fails_with_config_error() {
    // Credentials resolve the same in dry-run and live: a
    // half-configured set fails fast before any work.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "remote",
            "set-project-meta",
            "home:alice",
            "--title",
            "Alice",
        ])
        .env("GEECTL_OBS_USERNAME", "alice")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(9));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "config_error");
}
#[test]
fn remote_set_project_meta_live_with_half_set_credentials_fails_with_config_error() {
    // A live mutation does need credentials, so it fails fast.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "--live",
            "remote",
            "set-project-meta",
            "home:alice",
            "--title",
            "Alice",
        ])
        .env("GEECTL_OBS_USERNAME", "alice")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(9));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "config_error");
}

#[test]
fn remote_set_package_meta_dry_run_fails_with_config_error() {
    // Credentials resolve the same in dry-run and live: a
    // half-configured set fails fast before any work.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "remote",
            "set-package-meta",
            "home:alice",
            "vim",
            "--title",
            "Vim",
        ])
        .env("GEECTL_OBS_USERNAME", "alice")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(9));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "config_error");
}
#[test]
fn remote_set_package_meta_live_with_half_set_credentials_fails_with_config_error() {
    // A live mutation does need credentials, so it fails fast.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "--live",
            "remote",
            "set-package-meta",
            "home:alice",
            "vim",
            "--title",
            "Vim",
        ])
        .env("GEECTL_OBS_USERNAME", "alice")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(9));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "config_error");
}

#[test]
fn remote_set_package_meta_live_keeps_scmsync() {
    // The public route omits `<scmsync>`, so the live read must use the authenticated route.
    let scmsync = "https://src.opensuse.org/jengelh/vim.git#master";
    let public_meta =
        "<package name=\"vim\" project=\"home:alice\"><title>Old title</title></package>";
    let authed_meta = format!(
        "<package name=\"vim\" project=\"home:alice\"><title>Old title</title><scmsync>{scmsync}</scmsync></package>"
    );
    let (addr, rx) = serve_routes_queued(
        "application/xml",
        &[
            (
                "GET",
                "/public/source/home:alice/vim/_meta",
                &[(200, public_meta)],
            ),
            (
                "GET",
                "/source/home:alice/vim/_meta",
                &[(200, authed_meta.as_str())],
            ),
            (
                "PUT",
                "/source/home:alice/vim/_meta",
                &[(200, "<status code=\"ok\" />")],
            ),
        ],
    );
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "--live",
            "remote",
            "set-package-meta",
            "home:alice",
            "vim",
            "--title",
            "Vim",
        ])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "test-password")
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "stderr: {stderr}");
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["dry_run"], false, "payload: {value}");
    assert_eq!(value["scmsync"], scmsync, "payload: {value}");
    assert_eq!(value["title"], "Vim", "payload: {value}");
    let requests: Vec<(String, String, String)> = rx.try_iter().collect();
    assert!(
        requests
            .iter()
            .all(|(_, target, _)| !target.starts_with("/public/")),
        "no public read: {requests:?}"
    );
    let puts: Vec<String> = requests
        .iter()
        .filter(|(method, _, _)| method == "PUT")
        .map(|(_, _, body)| body.clone())
        .collect();
    assert_eq!(puts.len(), 1, "PUT bodies: {puts:?}");
    assert!(
        puts[0].contains(&format!("<scmsync>{scmsync}</scmsync>")),
        "PUT body: {}",
        puts[0]
    );
}

#[test]
fn remote_set_project_meta_live_keeps_scmsync() {
    // Same terms as the package half, for the project route.
    let scmsync = "https://src.opensuse.org/adamm/git.git#main";
    let public_meta = "<project name=\"home:alice\"><title>Old title</title></project>";
    let authed_meta = format!(
        "<project name=\"home:alice\"><title>Old title</title><scmsync>{scmsync}</scmsync></project>"
    );
    let (addr, rx) = serve_routes_queued(
        "application/xml",
        &[
            (
                "GET",
                "/public/source/home:alice/_meta",
                &[(200, public_meta)],
            ),
            (
                "GET",
                "/source/home:alice/_meta",
                &[(200, authed_meta.as_str())],
            ),
            (
                "PUT",
                "/source/home:alice/_meta",
                &[(200, "<status code=\"ok\" />")],
            ),
        ],
    );
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "--live",
            "remote",
            "set-project-meta",
            "home:alice",
            "--title",
            "Alice",
        ])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "test-password")
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "stderr: {stderr}");
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["dry_run"], false, "payload: {value}");
    assert_eq!(value["scmsync"], scmsync, "payload: {value}");
    assert_eq!(value["title"], "Alice", "payload: {value}");
    let requests: Vec<(String, String, String)> = rx.try_iter().collect();
    assert!(
        requests
            .iter()
            .all(|(_, target, _)| !target.starts_with("/public/")),
        "no public read: {requests:?}"
    );
    let puts: Vec<String> = requests
        .iter()
        .filter(|(method, _, _)| method == "PUT")
        .map(|(_, _, body)| body.clone())
        .collect();
    assert_eq!(puts.len(), 1, "PUT bodies: {puts:?}");
    assert!(
        puts[0].contains(&format!("<scmsync>{scmsync}</scmsync>")),
        "PUT body: {}",
        puts[0]
    );
}

#[test]
fn remote_set_project_meta_live_retained_invalid_devel_puts_nothing() {
    // A live --devel-project naming the legacy value the server
    // already holds is a no-op: the write validates devel only on
    // change, so the flag check must not fail it as typed.
    let legacy = "<project name=\"home:alice\"><title>Old title</title><devel project=\"legacy/project\"/></project>";
    let (addr, rx) = serve_routes_queued(
        "application/xml",
        &[
            ("GET", "/public/source/home:alice/_meta", &[(404, "")]),
            ("GET", "/source/home:alice/_meta", &[(200, legacy)]),
            (
                "PUT",
                "/source/home:alice/_meta",
                &[(200, "<status code=\"ok\" />")],
            ),
        ],
    );
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "--live",
            "remote",
            "set-project-meta",
            "home:alice",
            "--devel-project",
            "legacy/project",
        ])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "test-password")
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "stderr: {stderr}");
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["dry_run"], false, "payload: {value}");
    assert_eq!(value["devel"], "legacy/project", "payload: {value}");
    let requests: Vec<(String, String, String)> = rx.try_iter().collect();
    assert!(
        requests
            .iter()
            .all(|(_, target, _)| !target.starts_with("/public/")),
        "no public read: {requests:?}"
    );
    assert!(
        requests.iter().all(|(method, _, _)| method != "PUT"),
        "no PUT for a no-op write: {requests:?}"
    );
}

#[test]
fn remote_set_project_meta_live_add_person_keeps_scmsync() {
    // The result re-read after a person change uses the authenticated route too.
    let scmsync = "https://src.opensuse.org/adamm/git.git#main";
    let before = format!(
        "<project name=\"home:alice\"><title>Old title</title><scmsync>{scmsync}</scmsync><person userid=\"bob\" role=\"maintainer\"/></project>"
    );
    let after = format!(
        "<project name=\"home:alice\"><title>Old title</title><scmsync>{scmsync}</scmsync><person userid=\"bob\" role=\"maintainer\"/><person userid=\"carol\" role=\"reviewer\"/></project>"
    );
    let (addr, rx) = serve_routes_queued(
        "application/xml",
        &[
            ("GET", "/public/source/home:alice/_meta", &[(404, "")]),
            (
                "GET",
                "/source/home:alice/_meta",
                &[
                    (200, before.as_str()),
                    (200, before.as_str()),
                    (200, before.as_str()),
                    (200, after.as_str()),
                ],
            ),
            (
                "PUT",
                "/source/home:alice/_meta",
                &[(200, "<status code=\"ok\" />")],
            ),
        ],
    );
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "--live",
            "remote",
            "set-project-meta",
            "home:alice",
            "--add-person",
            "carol:reviewer",
        ])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "test-password")
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "stderr: {stderr}");
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["dry_run"], false, "payload: {value}");
    assert_eq!(value["scmsync"], scmsync, "payload: {value}");
    assert!(
        value["persons"].as_array().is_some_and(|persons| persons
            .iter()
            .any(|person| person["name"] == "carol" && person["role"] == "reviewer")),
        "payload: {value}"
    );
    let requests: Vec<(String, String, String)> = rx.try_iter().collect();
    assert!(
        requests
            .iter()
            .all(|(_, target, _)| !target.starts_with("/public/")),
        "no public read: {requests:?}"
    );
    let puts: Vec<String> = requests
        .iter()
        .filter(|(method, _, _)| method == "PUT")
        .map(|(_, _, body)| body.clone())
        .collect();
    assert_eq!(puts.len(), 1, "PUT bodies: {puts:?}");
    assert!(puts[0].contains("carol"), "PUT body: {}", puts[0]);
    assert!(puts[0].contains("<scmsync>"), "PUT body: {}", puts[0]);
}

#[test]
fn remote_set_package_meta_live_add_person_keeps_scmsync() {
    // Same terms as the project half, for the package route.
    let scmsync = "https://src.opensuse.org/jengelh/vim.git#master";
    let before = format!(
        "<package name=\"vim\" project=\"home:alice\"><title>Old title</title><scmsync>{scmsync}</scmsync><person userid=\"bob\" role=\"maintainer\"/></package>"
    );
    let after = format!(
        "<package name=\"vim\" project=\"home:alice\"><title>Old title</title><scmsync>{scmsync}</scmsync><person userid=\"bob\" role=\"maintainer\"/><person userid=\"carol\" role=\"reviewer\"/></package>"
    );
    let (addr, rx) = serve_routes_queued(
        "application/xml",
        &[
            ("GET", "/public/source/home:alice/vim/_meta", &[(404, "")]),
            (
                "GET",
                "/source/home:alice/vim/_meta",
                &[
                    (200, before.as_str()),
                    (200, before.as_str()),
                    (200, before.as_str()),
                    (200, after.as_str()),
                ],
            ),
            (
                "PUT",
                "/source/home:alice/vim/_meta",
                &[(200, "<status code=\"ok\" />")],
            ),
        ],
    );
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "--live",
            "remote",
            "set-package-meta",
            "home:alice",
            "vim",
            "--add-person",
            "carol:reviewer",
        ])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "test-password")
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "stderr: {stderr}");
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["dry_run"], false, "payload: {value}");
    assert_eq!(value["scmsync"], scmsync, "payload: {value}");
    assert!(
        value["persons"].as_array().is_some_and(|persons| persons
            .iter()
            .any(|person| person["name"] == "carol" && person["role"] == "reviewer")),
        "payload: {value}"
    );
    let requests: Vec<(String, String, String)> = rx.try_iter().collect();
    assert!(
        requests
            .iter()
            .all(|(_, target, _)| !target.starts_with("/public/")),
        "no public read: {requests:?}"
    );
    let puts: Vec<String> = requests
        .iter()
        .filter(|(method, _, _)| method == "PUT")
        .map(|(_, _, body)| body.clone())
        .collect();
    assert_eq!(puts.len(), 1, "PUT bodies: {puts:?}");
    assert!(puts[0].contains("carol"), "PUT body: {}", puts[0]);
    assert!(puts[0].contains("<scmsync>"), "PUT body: {}", puts[0]);
}

#[test]
fn remote_set_package_meta_live_without_any_credentials_fails_with_missing_credentials_error() {
    // The guard fails closed before any read: the stub records zero requests.
    let (addr, rx) = serve_routes_queued(
        "application/xml",
        &[
            (
                "GET",
                "/public/source/home:alice/vim/_meta",
                &[(
                    200,
                    "<package name=\"vim\" project=\"home:alice\"><title>Old title</title></package>",
                )],
            ),
            (
                "GET",
                "/source/home:alice/vim/_meta",
                &[(
                    200,
                    "<package name=\"vim\" project=\"home:alice\"><title>Old title</title></package>",
                )],
            ),
        ],
    );
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "--live",
            "remote",
            "set-package-meta",
            "home:alice",
            "vim",
            "--title",
            "Vim",
        ])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(51));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    assert_eq!(
        value["error"]["context"],
        "no OBS credentials configured (GEECTL_OBS_USERNAME + GEECTL_OBS_SSH_KEY (SSH Signature, preferred; for api.opensuse.org register the public key in SUSE ID at id.suse.com, Settings → Credentials → Keys, not on the OBS profile); or GEECTL_OBS_USERNAME + GEECTL_OBS_PASSWORD[_FILE] (Basic, fallback only); GEECTL_OBS_APIKEY[_FILE] (Bearer, only on instances supporting it — api.opensuse.org rejects Bearer, OBS tokens are trigger-scoped only))"
    );
    let requests: Vec<(String, String, String)> = rx.try_iter().collect();
    assert!(
        requests.is_empty(),
        "no request before the guard: {requests:?}"
    );
}

#[test]
fn remote_set_project_meta_live_without_any_credentials_fails_with_missing_credentials_error() {
    // Same terms as the package half: the stub records zero requests.
    let (addr, rx) = serve_routes_queued(
        "application/xml",
        &[
            (
                "GET",
                "/public/source/home:alice/_meta",
                &[(
                    200,
                    "<project name=\"home:alice\"><title>Old title</title></project>",
                )],
            ),
            (
                "GET",
                "/source/home:alice/_meta",
                &[(
                    200,
                    "<project name=\"home:alice\"><title>Old title</title></project>",
                )],
            ),
        ],
    );
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "--live",
            "remote",
            "set-project-meta",
            "home:alice",
            "--title",
            "Alice",
        ])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(51));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    assert_eq!(
        value["error"]["context"],
        "no OBS credentials configured (GEECTL_OBS_USERNAME + GEECTL_OBS_SSH_KEY (SSH Signature, preferred; for api.opensuse.org register the public key in SUSE ID at id.suse.com, Settings → Credentials → Keys, not on the OBS profile); or GEECTL_OBS_USERNAME + GEECTL_OBS_PASSWORD[_FILE] (Basic, fallback only); GEECTL_OBS_APIKEY[_FILE] (Bearer, only on instances supporting it — api.opensuse.org rejects Bearer, OBS tokens are trigger-scoped only))"
    );
    let requests: Vec<(String, String, String)> = rx.try_iter().collect();
    assert!(
        requests.is_empty(),
        "no request before the guard: {requests:?}"
    );
}

#[test]
fn remote_lock_live_with_half_set_credentials_fails_with_config_error() {
    // A live mutation does need credentials, so it fails fast.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["--live", "remote", "lock", "openSUSE:Factory"])
        .env("GEECTL_OBS_USERNAME", "alice")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(9));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "config_error");
}

#[test]
fn remote_unlock_live_with_half_set_credentials_fails_with_config_error() {
    // A live mutation does need credentials, so it fails fast.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "--live",
            "remote",
            "unlock",
            "openSUSE:Factory",
            "--comment",
            "unlocking",
        ])
        .env("GEECTL_OBS_USERNAME", "alice")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(9));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "config_error");
}

#[test]
fn remote_add_channels_live_with_half_set_credentials_fails_with_config_error() {
    // A live mutation does need credentials, so it fails fast.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["--live", "remote", "add-channels", "openSUSE:Factory"])
        .env("GEECTL_OBS_USERNAME", "alice")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(9));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "config_error");
}

#[test]
fn remote_add_containers_live_with_half_set_credentials_fails_with_config_error() {
    // A live mutation does need credentials, so it fails fast.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "--live",
            "remote",
            "add-containers",
            "openSUSE:Factory",
            "vim",
        ])
        .env("GEECTL_OBS_USERNAME", "alice")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(9));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "config_error");
}

#[test]
fn remote_set_project_meta_add_person_dry_run_fails_with_config_error() {
    // Credentials resolve the same in dry-run and live: a
    // half-configured set fails fast before any work.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "remote",
            "set-project-meta",
            "home:alice",
            "--add-person",
            "alice:maintainer",
        ])
        .env("GEECTL_OBS_USERNAME", "alice")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(9));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "config_error");
}
#[test]
fn remote_set_project_meta_field_and_person_flags_dry_run() {
    // A field flag and a person flag combine: the meta write plans
    // first, then the role grant. The dry run reads the current
    // meta, so the mock serves one with an old title and no
    // persons.
    let dir = TempDir::new();
    let addr = serve_routes(&[(
        "/source/home:alice/_meta",
        "<project name=\"home:alice\"><title>Old title</title></project>",
    )]);
    let out = geectl_isolated(&dir)
        .args([
            "remote",
            "set-project-meta",
            "home:alice",
            "--title",
            "Alice",
            "--add-person",
            "alice:maintainer",
        ])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "test-password")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["dry_run"], true);
    assert_eq!(value["title"], "Alice");
    assert_eq!(value["persons"][0]["name"], "alice");
    assert_eq!(
        value["plan"],
        serde_json::json!([
            "[dry-run] would: set project meta of home:alice",
            "[dry-run] would: add maintainer role for person alice on project home:alice"
        ])
    );
}

#[test]
fn remote_set_project_meta_mixed_plan_names_the_set_when_a_person_grant_would_happen() {
    // The mixed plan: the title already matches, so the meta write
    // is a skip, but the person grant would happen. The meta-slice
    // skip is gated on a would-do-free full plan, so the headline
    // stays a would-set — like the person-only would-do case —
    // while the plan still carries both lines.
    let dir = TempDir::new();
    let addr = serve_routes(&[(
        "/source/home:alice/_meta",
        "<project name=\"home:alice\"><title>Alice</title></project>",
    )]);
    let out = geectl_isolated(&dir)
        .args([
            "remote",
            "set-project-meta",
            "home:alice",
            "--title",
            "Alice",
            "--add-person",
            "bob:maintainer",
        ])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "test-password")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["dry_run"], true);
    assert_eq!(
        value["plan"],
        serde_json::json!([
            "[dry-run] would skip: project meta of home:alice already matches",
            "[dry-run] would: add maintainer role for person bob on project home:alice"
        ])
    );
    let out = geectl_isolated(&dir)
        .args([
            "--format",
            "text",
            "remote",
            "set-project-meta",
            "home:alice",
            "--title",
            "Alice",
            "--add-person",
            "bob:maintainer",
        ])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "test-password")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("dry-run: would set project meta of home:alice (title: Alice; add-person: bob:maintainer)"),
        "stdout: {stdout}"
    );
    assert!(
        !stdout.contains("dry-run: would skip: project meta of home:alice already matches"),
        "stdout: {stdout}"
    );
}

#[test]
fn remote_set_project_meta_mixed_plan_names_the_set_when_a_person_removal_would_happen() {
    // The removal variant: the title already matches, so the meta
    // write is a skip, but the person removal would happen. The
    // meta-slice skip is gated on a would-do-free full plan, so the
    // headline stays a would-set while the plan still carries both
    // lines.
    let dir = TempDir::new();
    let addr = serve_routes(&[(
        "/source/home:alice/_meta",
        "<project name=\"home:alice\"><title>Alice</title><person userid=\"alice\" role=\"maintainer\"/><person userid=\"bob\" role=\"maintainer\"/></project>",
    )]);
    let out = geectl_isolated(&dir)
        .args([
            "remote",
            "set-project-meta",
            "home:alice",
            "--title",
            "Alice",
            "--remove-person",
            "bob",
        ])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "test-password")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["dry_run"], true);
    assert_eq!(
        value["plan"],
        serde_json::json!([
            "[dry-run] would skip: project meta of home:alice already matches",
            "[dry-run] would: remove maintainer role for person bob from project home:alice"
        ])
    );
    let out = geectl_isolated(&dir)
        .args([
            "--format",
            "text",
            "remote",
            "set-project-meta",
            "home:alice",
            "--title",
            "Alice",
            "--remove-person",
            "bob",
        ])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "test-password")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains(
            "dry-run: would set project meta of home:alice (title: Alice; remove-person: bob)"
        ),
        "stdout: {stdout}"
    );
    assert!(
        !stdout.contains("dry-run: would skip: project meta of home:alice already matches"),
        "stdout: {stdout}"
    );
}

#[test]
fn remote_set_package_meta_person_flags_dry_run_records_removal_before_addition() {
    // Removal applies before addition: the plan lists the removal
    // first, so the pair moves a person to a new role. The dry run
    // reads the current meta, so the mock serves one where bob
    // holds reviewer; the removal plans per role from that read.
    let dir = TempDir::new();
    let addr = serve_routes(&[(
        "/source/home:alice/vim/_meta",
        "<package name=\"vim\" project=\"home:alice\"><title>Vim</title><person userid=\"bob\" role=\"reviewer\"/></package>",
    )]);
    let out = geectl_isolated(&dir)
        .args([
            "remote",
            "set-package-meta",
            "home:alice",
            "vim",
            "--add-person",
            "alice:maintainer",
            "--remove-person",
            "bob",
        ])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "test-password")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["dry_run"], true);
    assert_eq!(value["project"], "home:alice");
    assert_eq!(value["name"], "vim");
    assert_eq!(
        value["plan"],
        serde_json::json!([
            "[dry-run] would: remove reviewer role for person bob from package home:alice/vim",
            "[dry-run] would: add maintainer role for person alice on package home:alice/vim"
        ])
    );
    assert_eq!(value["persons"][0]["name"], "alice");
    assert_eq!(value["persons"][0]["role"], "maintainer");
}

#[test]
fn remote_set_package_meta_mixed_plan_names_the_set_when_a_person_grant_would_happen() {
    // The mixed plan on the package arm: the title already matches,
    // so the meta write is a skip, but the person grant would
    // happen. The meta-slice skip is gated on a would-do-free full
    // plan, so the headline stays a would-set while the plan still
    // carries both lines.
    let dir = TempDir::new();
    let addr = serve_routes(&[(
        "/source/home:alice/vim/_meta",
        "<package name=\"vim\" project=\"home:alice\"><title>Vim</title></package>",
    )]);
    let out = geectl_isolated(&dir)
        .args([
            "remote",
            "set-package-meta",
            "home:alice",
            "vim",
            "--title",
            "Vim",
            "--add-person",
            "bob:maintainer",
        ])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "test-password")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["dry_run"], true);
    assert_eq!(
        value["plan"],
        serde_json::json!([
            "[dry-run] would skip: package meta of home:alice/vim already matches",
            "[dry-run] would: add maintainer role for person bob on package home:alice/vim"
        ])
    );
    let out = geectl_isolated(&dir)
        .args([
            "--format",
            "text",
            "remote",
            "set-package-meta",
            "home:alice",
            "vim",
            "--title",
            "Vim",
            "--add-person",
            "bob:maintainer",
        ])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "test-password")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("dry-run: would set package meta of home:alice/vim (title: Vim; add-person: bob:maintainer)"),
        "stdout: {stdout}"
    );
    assert!(
        !stdout.contains("dry-run: would skip: package meta of home:alice/vim already matches"),
        "stdout: {stdout}"
    );
}

#[test]
fn remote_set_package_meta_mixed_plan_names_the_set_when_a_person_removal_would_happen() {
    // The removal variant on the package arm: the title already
    // matches, so the meta write is a skip, but the person removal
    // would happen. The meta-slice skip is gated on a would-do-free
    // full plan, so the headline stays a would-set while the plan
    // still carries both lines.
    let dir = TempDir::new();
    let addr = serve_routes(&[(
        "/source/home:alice/vim/_meta",
        "<package name=\"vim\" project=\"home:alice\"><title>Vim</title><person userid=\"alice\" role=\"maintainer\"/><person userid=\"bob\" role=\"maintainer\"/></package>",
    )]);
    let out = geectl_isolated(&dir)
        .args([
            "remote",
            "set-package-meta",
            "home:alice",
            "vim",
            "--title",
            "Vim",
            "--remove-person",
            "bob",
        ])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "test-password")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["dry_run"], true);
    assert_eq!(
        value["plan"],
        serde_json::json!([
            "[dry-run] would skip: package meta of home:alice/vim already matches",
            "[dry-run] would: remove maintainer role for person bob from package home:alice/vim"
        ])
    );
    let out = geectl_isolated(&dir)
        .args([
            "--format",
            "text",
            "remote",
            "set-package-meta",
            "home:alice",
            "vim",
            "--title",
            "Vim",
            "--remove-person",
            "bob",
        ])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "test-password")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains(
            "dry-run: would set package meta of home:alice/vim (title: Vim; remove-person: bob)"
        ),
        "stdout: {stdout}"
    );
    assert!(
        !stdout.contains("dry-run: would skip: package meta of home:alice/vim already matches"),
        "stdout: {stdout}"
    );
}

#[test]
fn remote_set_project_meta_add_person_without_colon_fails() {
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "remote",
            "set-project-meta",
            "home:alice",
            "--add-person",
            "alice",
        ])
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stdout).is_empty());
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
    assert_eq!(
        value["error"]["context"],
        "invalid person role \"alice\": expected LOGIN:ROLE"
    );
}

#[test]
fn remote_set_project_meta_add_person_with_invalid_role_fails_in_dry_run() {
    // The role is validated by the library call before the dry-run
    // guard, so an invalid role fails without a server.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "remote",
            "set-project-meta",
            "home:alice",
            "--add-person",
            "alice:admin",
        ])
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
    assert_eq!(
        value["error"]["context"],
        "invalid OBS role \"admin\" for project \"home:alice\"; roles are maintainer, bugowner, reviewer, downloader, reader"
    );
}

#[test]
fn remote_set_project_meta_add_person_with_invalid_login_fails_in_dry_run() {
    // The login is validated up front, so a bad login fails without
    // a server, as a login error rather than a role error.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "remote",
            "set-project-meta",
            "home:alice",
            "--add-person",
            "a/b:maintainer",
        ])
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
    assert_eq!(
        value["error"]["context"],
        "invalid OBS person name: \"a/b\""
    );
}

#[test]
fn remote_set_project_meta_handover_dry_run_grants_the_maintainer_first() {
    // A maintainer grant to someone who is not being removed applies
    // before the removal, so a handover in one call keeps a
    // maintainer; the removal plans per role from the current meta
    // the dry run reads.
    let dir = TempDir::new();
    let addr = serve_routes(&[(
        "/source/home:alice/_meta",
        "<project name=\"home:alice\"><person userid=\"alice\" role=\"maintainer\"/></project>",
    )]);
    let out = geectl_isolated(&dir)
        .args([
            "remote",
            "set-project-meta",
            "home:alice",
            "--add-person",
            "bob:maintainer",
            "--remove-person",
            "alice",
        ])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "test-password")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["dry_run"], true);
    assert_eq!(
        value["plan"],
        serde_json::json!([
            "[dry-run] would: add maintainer role for person bob on project home:alice",
            "[dry-run] would: remove maintainer role for person alice from project home:alice"
        ])
    );
    assert_eq!(value["persons"][0]["name"], "bob");
    assert_eq!(value["persons"][0]["role"], "maintainer");
}

#[test]
fn remote_set_project_meta_same_person_move_dry_run_removes_before_adding() {
    // The same-login move removes first, then adds: the plan lists
    // the removal before the grant, so the person ends on the new
    // role only. The dry run reads the current meta, so the mock
    // serves one where alice holds maintainer — with bob holding it
    // too, so the move does not strand the project with none.
    let dir = TempDir::new();
    let addr = serve_routes(&[(
        "/source/home:alice/_meta",
        "<project name=\"home:alice\"><person userid=\"alice\" role=\"maintainer\"/><person userid=\"bob\" role=\"maintainer\"/></project>",
    )]);
    let out = geectl_isolated(&dir)
        .args([
            "remote",
            "set-project-meta",
            "home:alice",
            "--remove-person",
            "alice",
            "--add-person",
            "alice:reviewer",
        ])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "test-password")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["dry_run"], true);
    assert_eq!(
        value["plan"],
        serde_json::json!([
            "[dry-run] would: remove maintainer role for person alice from project home:alice",
            "[dry-run] would: add reviewer role for person alice on project home:alice"
        ])
    );
    assert_eq!(value["persons"][0]["name"], "bob");
    assert_eq!(value["persons"][0]["role"], "maintainer");
    assert_eq!(value["persons"][1]["name"], "alice");
    assert_eq!(value["persons"][1]["role"], "reviewer");
}

#[test]
fn remote_set_project_meta_remove_person_with_invalid_login_fails() {
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "remote",
            "set-project-meta",
            "home:alice",
            "--remove-person",
            "a/b",
        ])
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
    assert_eq!(
        value["error"]["context"],
        "invalid OBS person name: \"a/b\""
    );
}

#[test]
fn remote_set_project_meta_without_any_flag_fails() {
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["remote", "set-project-meta", "home:alice"])
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
    assert_eq!(
        value["error"]["context"],
        "set-project-meta needs at least one of --from-file, --title, --description, --url, --scmsync, --devel-project, --kind, --add-person, --remove-person"
    );
}

#[test]
fn remote_set_package_meta_without_any_flag_fails() {
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["remote", "set-package-meta", "home:alice", "vim"])
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
    assert_eq!(
        value["error"]["context"],
        "set-package-meta needs at least one of --from-file, --title, --description, --url, --scmsync, --releasename, --devel-project, --devel-package, --add-person, --remove-person"
    );
}

#[test]
fn remote_set_project_meta_from_file_dry_run() {
    // The whole-file write plans the file's meta: title,
    // description, URL, devel project, person, and repository.
    // The dry run reads the current meta, so the mock serves one
    // the file differs from.
    let dir = TempDir::new();
    let addr = serve_routes(&[(
        "/source/home:alice/_meta",
        "<project name=\"home:alice\"><title>Old title</title><description>Old description</description></project>",
    )]);
    let file = dir.0.join("meta.xml");
    fs::write(
        &file,
        "<project name=\"home:alice\">\
         <title>Alice</title>\
         <description>Home project</description>\
         <url>https://example.org</url>\
         <devel project=\"openSUSE:Factory\"/>\
         <person userid=\"alice\" role=\"maintainer\"/>\
         <repository name=\"standard\">\
         <path project=\"openSUSE:Factory\" repository=\"standard\"/>\
         <arch>x86_64</arch>\
         </repository></project>",
    )
    .unwrap();
    let out = geectl_isolated(&dir)
        .args([
            "remote",
            "set-project-meta",
            "home:alice",
            "--from-file",
            file.to_str().unwrap(),
        ])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "test-password")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["dry_run"], true);
    assert_eq!(value["name"], "home:alice");
    assert_eq!(value["title"], "Alice");
    assert_eq!(value["description"], "Home project");
    assert_eq!(value["url"], "https://example.org");
    assert_eq!(value["devel"], "openSUSE:Factory");
    assert_eq!(value["persons"][0]["name"], "alice");
    assert_eq!(value["repositories"][0]["name"], "standard");
    assert_eq!(
        value["plan"],
        serde_json::json!(["[dry-run] would: set project meta of home:alice"])
    );
    // The text result line names the file it was written from.
    let out = geectl_isolated(&dir)
        .args([
            "--format",
            "text",
            "remote",
            "set-project-meta",
            "home:alice",
            "--from-file",
            file.to_str().unwrap(),
        ])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "test-password")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains(&format!(
            "dry-run: would set project meta of home:alice (from-file: {})",
            file.display()
        )),
        "stdout: {stdout}"
    );
}

#[test]
fn remote_set_project_meta_from_file_retained_invalid_role_dry_run() {
    // A file-based set carrying a retained role outside the local
    // five must not fail at file read: the write judges only what
    // changes, so the retained `admin` rides along with the title
    // change.
    let dir = TempDir::new();
    let addr = serve_routes(&[(
        "/source/home:alice/_meta",
        "<project name=\"home:alice\"><title>Old title</title><person userid=\"bob\" role=\"admin\"/></project>",
    )]);
    let file = dir.0.join("meta.xml");
    fs::write(
        &file,
        "<project name=\"home:alice\">\
         <title>New title</title>\
         <person userid=\"bob\" role=\"admin\"/></project>",
    )
    .unwrap();
    let out = geectl_isolated(&dir)
        .args([
            "remote",
            "set-project-meta",
            "home:alice",
            "--from-file",
            file.to_str().unwrap(),
        ])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "test-password")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["dry_run"], true);
    assert_eq!(value["title"], "New title");
    assert_eq!(value["persons"][0]["name"], "bob");
    assert_eq!(value["persons"][0]["role"], "admin");
    assert_eq!(
        value["plan"],
        serde_json::json!(["[dry-run] would: set project meta of home:alice"])
    );
}

#[test]
fn remote_set_project_meta_from_file_json_dry_run() {
    // The whole-file write takes the typed JSON `remote
    // project-meta` emits: title, description, URL, devel project,
    // person, and a repository carrying its full settings.
    // The dry run reads the current meta, so the mock serves one
    // the file differs from.
    let dir = TempDir::new();
    let addr = serve_routes(&[(
        "/source/home:alice/_meta",
        "<project name=\"home:alice\"><title>Old title</title><description>Old description</description></project>",
    )]);
    let file = dir.0.join("meta.json");
    fs::write(
        &file,
        r#"{"name": "home:alice", "title": "Alice",
        "description": "Home project", "url": "https://example.org",
        "scmsync": null, "devel": "openSUSE:Factory",
        "persons": [{"name": "alice", "role": "maintainer", "email": null}],
        "groups": [],
        "repositories": [{"name": "standard",
        "arch": ["x86_64", "aarch64"],
        "paths": [{"project": "openSUSE:Factory", "repository": "standard"}],
        "rebuild": "local", "block": "all", "linkedbuild": "all",
        "downloads": [{"arch": "x86_64", "url": "https://example.org/repo",
        "repotype": "rpmmd", "archfilter": null, "pubkey": null,
        "master": {"url": "https://example.org/master", "sslfingerprint": "AA:BB"}}],
        "release_targets": [{"project": "openSUSE:Factory", "repository": "snapshot", "trigger": "manual"}],
        "hostsystem": [{"project": "openSUSE:Factory", "repository": "standard"}]}]}"#,
    )
    .unwrap();
    let out = geectl_isolated(&dir)
        .args([
            "remote",
            "set-project-meta",
            "home:alice",
            "--from-file",
            file.to_str().unwrap(),
        ])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "test-password")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["dry_run"], true);
    assert_eq!(value["name"], "home:alice");
    assert_eq!(value["title"], "Alice");
    assert_eq!(value["description"], "Home project");
    assert_eq!(value["url"], "https://example.org");
    assert_eq!(value["devel"], "openSUSE:Factory");
    assert_eq!(value["persons"][0]["name"], "alice");
    let repo = &value["repositories"][0];
    assert_eq!(repo["name"], "standard");
    assert_eq!(repo["arch"][1], "aarch64");
    assert_eq!(repo["rebuild"], "local");
    assert_eq!(repo["downloads"][0]["master"]["sslfingerprint"], "AA:BB");
    assert_eq!(repo["release_targets"][0]["trigger"], "manual");
    assert_eq!(
        value["plan"],
        serde_json::json!(["[dry-run] would: set project meta of home:alice"])
    );
}

#[test]
fn remote_set_package_meta_from_file_dry_run() {
    // The whole-file write plans the file's meta: title, URL,
    // release name, devel pair, and person.
    let dir = TempDir::new();
    let addr = serve_routes(&[(
        "/source/home:alice/vim/_meta",
        "<package name=\"vim\" project=\"home:alice\"><title>Old title</title></package>",
    )]);
    let file = dir.0.join("meta.xml");
    fs::write(
        &file,
        "<package name=\"vim\" project=\"home:alice\">\
         <title>Vim</title>\
         <url>https://example.org/vim</url>\
         <releasename>vim</releasename>\
         <devel project=\"devel:languages:vim\" package=\"vim\"/>\
         <person userid=\"alice\" role=\"maintainer\"/>\
         </package>",
    )
    .unwrap();
    let out = geectl_isolated(&dir)
        .args([
            "remote",
            "set-package-meta",
            "home:alice",
            "vim",
            "--from-file",
            file.to_str().unwrap(),
        ])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "test-password")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["dry_run"], true);
    assert_eq!(value["project"], "home:alice");
    assert_eq!(value["name"], "vim");
    assert_eq!(value["title"], "Vim");
    assert_eq!(value["url"], "https://example.org/vim");
    assert_eq!(value["releasename"], "vim");
    assert_eq!(value["devel"]["project"], "devel:languages:vim");
    assert_eq!(value["devel"]["package"], "vim");
    assert_eq!(value["persons"][0]["name"], "alice");
    assert_eq!(
        value["plan"],
        serde_json::json!(["[dry-run] would: set package meta of home:alice/vim"])
    );
}

#[test]
fn remote_set_package_meta_from_file_json_dry_run() {
    // The whole-file write takes the typed JSON `remote
    // package-meta` emits: title, URL, release name, devel pair,
    // and person. The dry run reads the current meta, so the
    // mock serves one the file differs from.
    let dir = TempDir::new();
    let addr = serve_routes(&[(
        "/source/home:alice/vim/_meta",
        "<package name=\"vim\" project=\"home:alice\"><title>Old title</title></package>",
    )]);
    let file = dir.0.join("meta.json");
    fs::write(
        &file,
        r#"{"name": "vim", "project": "home:alice", "title": "Vim",
        "description": null, "url": "https://example.org/vim",
        "scmsync": null, "releasename": "vim",
        "devel": {"project": "devel:languages:vim", "package": "vim"},
        "persons": [{"name": "alice", "role": "maintainer", "email": null}],
        "groups": []}"#,
    )
    .unwrap();
    let out = geectl_isolated(&dir)
        .args([
            "remote",
            "set-package-meta",
            "home:alice",
            "vim",
            "--from-file",
            file.to_str().unwrap(),
        ])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "test-password")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["dry_run"], true);
    assert_eq!(value["project"], "home:alice");
    assert_eq!(value["name"], "vim");
    assert_eq!(value["title"], "Vim");
    assert_eq!(value["url"], "https://example.org/vim");
    assert_eq!(value["releasename"], "vim");
    assert_eq!(value["devel"]["project"], "devel:languages:vim");
    assert_eq!(value["devel"]["package"], "vim");
    assert_eq!(value["persons"][0]["name"], "alice");
    assert_eq!(
        value["plan"],
        serde_json::json!(["[dry-run] would: set package meta of home:alice/vim"])
    );
}

#[test]
fn remote_set_project_meta_from_file_with_field_flag_fails() {
    // Bimodal: `--from-file` and a field flag together are a
    // usage error, before any file is read.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "remote",
            "set-project-meta",
            "home:alice",
            "--from-file",
            "meta.xml",
            "--title",
            "Alice",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stdout).is_empty());
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
    assert!(
        value["error"]["context"]
            .as_str()
            .unwrap()
            .contains("cannot be used with"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn remote_set_package_meta_from_file_with_person_flag_fails() {
    // Bimodal: `--from-file` and a person flag together are a
    // usage error too — the file already carries the persons.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "remote",
            "set-package-meta",
            "home:alice",
            "vim",
            "--from-file",
            "meta.xml",
            "--add-person",
            "alice:maintainer",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
    assert!(
        value["error"]["context"]
            .as_str()
            .unwrap()
            .contains("cannot be used with"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn remote_set_project_meta_from_file_missing_file_fails() {
    let dir = TempDir::new();
    let file = dir.0.join("no-such-meta.xml");
    let out = geectl_isolated(&dir)
        .args([
            "remote",
            "set-project-meta",
            "home:alice",
            "--from-file",
            file.to_str().unwrap(),
        ])
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
    let context = value["error"]["context"].as_str().unwrap();
    assert!(context.contains("cannot read "));
    assert!(
        context.contains(&file.display().to_string()),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn remote_set_project_meta_from_file_malformed_fails() {
    let dir = TempDir::new();
    let file = dir.0.join("meta.xml");
    fs::write(&file, "not a meta document").unwrap();
    let out = geectl_isolated(&dir)
        .args([
            "remote",
            "set-project-meta",
            "home:alice",
            "--from-file",
            file.to_str().unwrap(),
        ])
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
    assert_eq!(
        value["error"]["context"],
        format!(
            "cannot parse meta file {}: not a <project> document",
            file.display()
        )
    );
}

#[test]
fn remote_set_package_meta_from_file_wrong_project_fails() {
    // The file's project must match the package: a file written
    // for another project fails in dry-run, before any write.
    let dir = TempDir::new();
    let file = dir.0.join("meta.xml");
    fs::write(
        &file,
        "<package name=\"vim\" project=\"other\"><title>Vim</title></package>",
    )
    .unwrap();
    let out = geectl_isolated(&dir)
        .args([
            "remote",
            "set-package-meta",
            "home:alice",
            "vim",
            "--from-file",
            file.to_str().unwrap(),
        ])
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
    assert_eq!(
        value["error"]["context"],
        "package meta is for \"other\"/\"vim\", not \"home:alice\"/\"vim\""
    );
}

#[test]
fn remote_set_project_meta_from_file_wrong_project_fails() {
    // The file's project must match the project: a file written
    // for another project fails in dry-run, before any write.
    let dir = TempDir::new();
    let file = dir.0.join("meta.xml");
    fs::write(
        &file,
        "<project name=\"other\"><title>Other</title></project>",
    )
    .unwrap();
    let out = geectl_isolated(&dir)
        .args([
            "remote",
            "set-project-meta",
            "home:alice",
            "--from-file",
            file.to_str().unwrap(),
        ])
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
    assert_eq!(
        value["error"]["context"],
        "project meta is for \"other\", not \"home:alice\""
    );
}

#[test]
fn remote_set_package_meta_from_file_missing_file_fails() {
    let dir = TempDir::new();
    let file = dir.0.join("no-such-meta.xml");
    let out = geectl_isolated(&dir)
        .args([
            "remote",
            "set-package-meta",
            "home:alice",
            "vim",
            "--from-file",
            file.to_str().unwrap(),
        ])
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
    let context = value["error"]["context"].as_str().unwrap();
    assert!(context.contains("cannot read "));
    assert!(
        context.contains(&file.display().to_string()),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn remote_set_package_meta_from_file_malformed_fails() {
    let dir = TempDir::new();
    let file = dir.0.join("meta.xml");
    fs::write(&file, "not a meta document").unwrap();
    let out = geectl_isolated(&dir)
        .args([
            "remote",
            "set-package-meta",
            "home:alice",
            "vim",
            "--from-file",
            file.to_str().unwrap(),
        ])
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
    assert_eq!(
        value["error"]["context"],
        format!(
            "cannot parse meta file {}: not a <package> document",
            file.display()
        )
    );
}

#[test]
fn remote_set_project_meta_from_file_package_document_fails() {
    // The project leaf takes a `<project>` document, not a
    // `<package>` one.
    let dir = TempDir::new();
    let file = dir.0.join("meta.xml");
    fs::write(
        &file,
        "<package name=\"vim\" project=\"home:alice\"><title>Vim</title></package>",
    )
    .unwrap();
    let out = geectl_isolated(&dir)
        .args([
            "remote",
            "set-project-meta",
            "home:alice",
            "--from-file",
            file.to_str().unwrap(),
        ])
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
    assert_eq!(
        value["error"]["context"],
        format!(
            "cannot parse meta file {}: not a <project> document",
            file.display()
        )
    );
}

#[test]
fn remote_set_project_meta_add_person_live_with_half_set_credentials_fails_with_config_error() {
    // A live person change needs credentials: resolution and client
    // construction run before the library call.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "--live",
            "remote",
            "set-project-meta",
            "home:alice",
            "--add-person",
            "alice:maintainer",
        ])
        .env("GEECTL_OBS_USERNAME", "alice")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(9));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "config_error");
}

#[test]
fn remote_update_package_meta_from_spec_dry_run_fails_with_config_error() {
    // Credentials resolve the same in dry-run and live: a
    // half-configured set fails fast before any work.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "remote",
            "update-package-meta-from-spec",
            "home:alice",
            "vim",
        ])
        .env("GEECTL_OBS_USERNAME", "alice")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(9));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "config_error");
}
#[test]
fn remote_update_package_meta_from_spec_live_with_half_set_credentials_fails_with_config_error() {
    // A live mutation does need credentials, so it fails fast.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "--live",
            "remote",
            "update-package-meta-from-spec",
            "home:alice",
            "vim",
        ])
        .env("GEECTL_OBS_USERNAME", "alice")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(9));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "config_error");
}

#[test]
fn remote_set_project_meta_title_dry_run_skips_when_already_matching() {
    // A flag that sets the title to the value the meta already
    // carries plans as a skip: the result line names the skip,
    // not a write the plan just said would not happen.
    let dir = TempDir::new();
    let addr = serve_routes(&[(
        "/source/home:alice/_meta",
        "<project name=\"home:alice\"><title>Alice</title></project>",
    )]);
    let out = geectl_isolated(&dir)
        .args([
            "remote",
            "set-project-meta",
            "home:alice",
            "--title",
            "Alice",
        ])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "test-password")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["dry_run"], true);
    assert_eq!(
        value["plan"],
        serde_json::json!(["[dry-run] would skip: project meta of home:alice already matches"])
    );
    let out = geectl_isolated(&dir)
        .args([
            "--format",
            "text",
            "remote",
            "set-project-meta",
            "home:alice",
            "--title",
            "Alice",
        ])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "test-password")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("dry-run: would skip: project meta of home:alice already matches"),
        "stdout: {stdout}"
    );
    assert!(
        !stdout.contains("would set project meta"),
        "stdout: {stdout}"
    );
}

#[test]
fn remote_set_package_meta_title_dry_run_skips_when_already_matching() {
    // Same skip shape on the package arm: a title flag matching
    // the current title plans as a skip, and the result line says
    // so instead of asserting the write.
    let dir = TempDir::new();
    let addr = serve_routes(&[(
        "/source/home:alice/vim/_meta",
        "<package name=\"vim\" project=\"home:alice\"><title>Vim</title></package>",
    )]);
    let out = geectl_isolated(&dir)
        .args([
            "--format",
            "text",
            "remote",
            "set-package-meta",
            "home:alice",
            "vim",
            "--title",
            "Vim",
        ])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "test-password")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("dry-run: would skip: package meta of home:alice/vim already matches"),
        "stdout: {stdout}"
    );
    assert!(
        !stdout.contains("would set package meta"),
        "stdout: {stdout}"
    );
}

#[test]
fn remote_update_package_meta_from_spec_dry_run_skips_when_already_matching() {
    // A spec whose title, URL, and description already match the
    // current meta plans as a skip, and the result line says so
    // instead of asserting the update.
    let dir = TempDir::new();
    let addr = serve_routes(&[
        (
            "/source/home:alice/vim/vim.spec",
            "Name: vim\nSummary: Vim editor\nUrl: https://example.org/vim\n%description\nVim edits text.\n",
        ),
        (
            "/source/home:alice/vim/_meta",
            "<package name=\"vim\" project=\"home:alice\"><title>Vim editor</title><description>Vim edits text.</description><url>https://example.org/vim</url></package>",
        ),
    ]);
    let out = geectl_isolated(&dir)
        .args([
            "--format",
            "text",
            "remote",
            "update-package-meta-from-spec",
            "home:alice",
            "vim",
            "--spec",
            "vim.spec",
        ])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "test-password")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains(
            "dry-run: would skip: package meta of home:alice/vim already matches the spec"
        ),
        "stdout: {stdout}"
    );
    assert!(
        !stdout.contains("would update package meta"),
        "stdout: {stdout}"
    );
}

#[test]
fn remote_repo_disable_dry_run_skips_when_already_disabled() {
    // A repository the package meta already disables plans as a
    // skip: the result line names the skip, not a disable the plan
    // just said would not happen.
    let dir = TempDir::new();
    let addr = serve_routes(&[
        (
            "/source/home:alice/_meta",
            "<project name=\"home:alice\"><title>Alice</title><repository name=\"standard\"><path project=\"openSUSE:Factory\" repository=\"standard\"/><arch>x86_64</arch></repository></project>",
        ),
        (
            "/source/home:alice/vim/_meta",
            "<package name=\"vim\" project=\"home:alice\"><title>Vim</title><build><disable repository=\"standard\"/></build></package>",
        ),
    ]);
    let out = geectl_isolated(&dir)
        .args([
            "--format",
            "text",
            "remote",
            "repo-disable",
            "home:alice",
            "vim",
            "standard",
        ])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "test-password")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains(
            "dry-run: would skip: repository standard already disabled for package home:alice/vim"
        ),
        "stdout: {stdout}"
    );
    assert!(
        !stdout.contains("dry-run: would disable repository"),
        "stdout: {stdout}"
    );
}

#[test]
fn remote_repo_disable_dry_run_skip_names_the_bypass_with_force() {
    // With --force the skip line names the bypass, like the
    // would-do line: the plan ran under the bypass even though
    // nothing would change.
    let dir = TempDir::new();
    let addr = serve_routes(&[
        (
            "/source/home:alice/_meta",
            "<project name=\"home:alice\"><title>Alice</title><repository name=\"standard\"><path project=\"openSUSE:Factory\" repository=\"standard\"/><arch>x86_64</arch></repository></project>",
        ),
        (
            "/source/home:alice/vim/_meta",
            "<package name=\"vim\" project=\"home:alice\"><title>Vim</title><build><disable repository=\"standard\"/></build></package>",
        ),
    ]);
    let out = geectl_isolated(&dir)
        .args([
            "--format",
            "text",
            "remote",
            "repo-disable",
            "home:alice",
            "vim",
            "standard",
            "--force",
        ])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "test-password")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains(
            "dry-run: would skip: repository standard already disabled for package home:alice/vim (bypass-devel-guard)"
        ),
        "stdout: {stdout}"
    );
}

#[test]
fn remote_repo_disable_dry_run_plans_when_enabled() {
    // The other side of the same distinction: a repository the
    // package builds in still plans the disable.
    let dir = TempDir::new();
    let addr = serve_routes(&[
        (
            "/source/home:alice/_meta",
            "<project name=\"home:alice\"><title>Alice</title><repository name=\"standard\"><path project=\"openSUSE:Factory\" repository=\"standard\"/><arch>x86_64</arch></repository></project>",
        ),
        (
            "/source/home:alice/vim/_meta",
            "<package name=\"vim\" project=\"home:alice\"><title>Vim</title></package>",
        ),
    ]);
    let out = geectl_isolated(&dir)
        .args([
            "--format",
            "text",
            "remote",
            "repo-disable",
            "home:alice",
            "vim",
            "standard",
        ])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "test-password")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("dry-run: would disable repository standard for package home:alice/vim"),
        "stdout: {stdout}"
    );
}

#[test]
fn remote_repo_enable_dry_run_skips_when_already_enabled() {
    // A repository the package builds in by default (no build
    // flags at all) plans an enable as a skip.
    let dir = TempDir::new();
    let addr = serve_routes(&[
        (
            "/source/home:alice/_meta",
            "<project name=\"home:alice\"><title>Alice</title><repository name=\"standard\"><path project=\"openSUSE:Factory\" repository=\"standard\"/><arch>x86_64</arch></repository></project>",
        ),
        (
            "/source/home:alice/vim/_meta",
            "<package name=\"vim\" project=\"home:alice\"><title>Vim</title></package>",
        ),
    ]);
    let out = geectl_isolated(&dir)
        .args([
            "--format",
            "text",
            "remote",
            "repo-enable",
            "home:alice",
            "vim",
            "standard",
        ])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "test-password")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains(
            "dry-run: would skip: repository standard already enabled for package home:alice/vim"
        ),
        "stdout: {stdout}"
    );
    assert!(
        !stdout.contains("dry-run: would enable repository"),
        "stdout: {stdout}"
    );
}

#[test]
fn remote_repo_enable_dry_run_plans_when_disabled() {
    // The other side: a repository the package meta disables
    // still plans the re-enable.
    let dir = TempDir::new();
    let addr = serve_routes(&[
        (
            "/source/home:alice/_meta",
            "<project name=\"home:alice\"><title>Alice</title><repository name=\"standard\"><path project=\"openSUSE:Factory\" repository=\"standard\"/><arch>x86_64</arch></repository></project>",
        ),
        (
            "/source/home:alice/vim/_meta",
            "<package name=\"vim\" project=\"home:alice\"><title>Vim</title><build><disable repository=\"standard\"/></build></package>",
        ),
    ]);
    let out = geectl_isolated(&dir)
        .args([
            "--format",
            "text",
            "remote",
            "repo-enable",
            "home:alice",
            "vim",
            "standard",
        ])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "test-password")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("dry-run: would enable repository standard for package home:alice/vim"),
        "stdout: {stdout}"
    );
}

#[test]
fn remote_repo_disable_dry_run_reports_changed_when_the_flag_would_change() {
    // In dry-run `changed` means the flag would change: a
    // repository the package builds in reports true.
    let dir = TempDir::new();
    let addr = serve_routes(&[
        (
            "/source/home:alice/_meta",
            "<project name=\"home:alice\"><title>Alice</title><repository name=\"standard\"><path project=\"openSUSE:Factory\" repository=\"standard\"/><arch>x86_64</arch></repository></project>",
        ),
        (
            "/source/home:alice/vim/_meta",
            "<package name=\"vim\" project=\"home:alice\"><title>Vim</title></package>",
        ),
    ]);
    let out = geectl_isolated(&dir)
        .args(["remote", "repo-disable", "home:alice", "vim", "standard"])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "test-password")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["dry_run"], true);
    assert_eq!(value["changed"], true);
    assert_eq!(value["bypass_devel_guard"], false);
}

#[test]
fn remote_repo_disable_force_names_the_bypass_in_both_formats() {
    // --force bypasses the opt-in devel-project write guard: the
    // payload and the dry-run plan name it, like the other
    // bypass leaves.
    let dir = TempDir::new();
    let addr = serve_routes(&[
        (
            "/source/home:alice/_meta",
            "<project name=\"home:alice\"><title>Alice</title><repository name=\"standard\"><path project=\"openSUSE:Factory\" repository=\"standard\"/><arch>x86_64</arch></repository></project>",
        ),
        (
            "/source/home:alice/vim/_meta",
            "<package name=\"vim\" project=\"home:alice\"><title>Vim</title></package>",
        ),
    ]);
    let out = geectl_isolated(&dir)
        .args([
            "remote",
            "repo-disable",
            "--force",
            "home:alice",
            "vim",
            "standard",
        ])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "test-password")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["dry_run"], true);
    assert_eq!(value["changed"], true);
    assert_eq!(value["bypass_devel_guard"], true);
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("(bypass-devel-guard)"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn remote_repo_disable_dry_run_reports_unchanged_when_already_disabled() {
    // The other side: a repository the package meta already
    // disables reports false in dry-run, like a skip.
    let dir = TempDir::new();
    let addr = serve_routes(&[
        (
            "/source/home:alice/_meta",
            "<project name=\"home:alice\"><title>Alice</title><repository name=\"standard\"><path project=\"openSUSE:Factory\" repository=\"standard\"/><arch>x86_64</arch></repository></project>",
        ),
        (
            "/source/home:alice/vim/_meta",
            "<package name=\"vim\" project=\"home:alice\"><title>Vim</title><build><disable repository=\"standard\"/></build></package>",
        ),
    ]);
    let out = geectl_isolated(&dir)
        .args(["remote", "repo-disable", "home:alice", "vim", "standard"])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "test-password")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["dry_run"], true);
    assert_eq!(value["changed"], false);
}

#[test]
fn remote_repo_enable_dry_run_reports_changed_when_the_flag_would_change() {
    // Same distinction on the enable arm: a repository the package
    // meta disables reports true in dry-run.
    let dir = TempDir::new();
    let addr = serve_routes(&[
        (
            "/source/home:alice/_meta",
            "<project name=\"home:alice\"><title>Alice</title><repository name=\"standard\"><path project=\"openSUSE:Factory\" repository=\"standard\"/><arch>x86_64</arch></repository></project>",
        ),
        (
            "/source/home:alice/vim/_meta",
            "<package name=\"vim\" project=\"home:alice\"><title>Vim</title><build><disable repository=\"standard\"/></build></package>",
        ),
    ]);
    let out = geectl_isolated(&dir)
        .args(["remote", "repo-enable", "home:alice", "vim", "standard"])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "test-password")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["dry_run"], true);
    assert_eq!(value["changed"], true);
}

#[test]
fn remote_repo_enable_dry_run_reports_unchanged_when_already_enabled() {
    // The other side: a repository the package builds in by
    // default reports false in dry-run, like a skip.
    let dir = TempDir::new();
    let addr = serve_routes(&[
        (
            "/source/home:alice/_meta",
            "<project name=\"home:alice\"><title>Alice</title><repository name=\"standard\"><path project=\"openSUSE:Factory\" repository=\"standard\"/><arch>x86_64</arch></repository></project>",
        ),
        (
            "/source/home:alice/vim/_meta",
            "<package name=\"vim\" project=\"home:alice\"><title>Vim</title></package>",
        ),
    ]);
    let out = geectl_isolated(&dir)
        .args(["remote", "repo-enable", "home:alice", "vim", "standard"])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "test-password")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["dry_run"], true);
    assert_eq!(value["changed"], false);
}

#[test]
fn meta_set_obs_dry_run_skips_when_already_matching() {
    // `meta set` goes through the same set-meta detection: a
    // description the meta already carries plans as a skip, and
    // the result line names the skip instead of the write.
    let dir = TempDir::new();
    let addr = serve_routes(&[(
        "/source/home:foo/_meta",
        "<project name=\"home:foo\"><title>Foo</title><description>Something</description></project>",
    )]);
    let out = geectl_isolated(&dir)
        .args([
            "--format",
            "text",
            "meta",
            "set",
            "--project",
            "home:foo",
            "--description",
            "Something",
        ])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "test-password")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("dry-run: would skip: project meta of home:foo already matches"),
        "stdout: {stdout}"
    );
    assert!(!stdout.contains("would set meta of"), "stdout: {stdout}");
}

#[test]
fn remote_delete_project_fails_with_config_error() {
    // A half-configured credential set fails in both modes: the
    // dry run resolves credentials before planning, like live.
    for live in [false, true] {
        let dir = TempDir::new();
        let mut cmd = geectl_isolated(&dir);
        cmd.env("GEECTL_OBS_USERNAME", "alice").current_dir(&dir.0);
        if live {
            cmd.arg("--live");
        }
        let out = cmd
            .args([
                "remote",
                "delete-project",
                "home:alice",
                "--recursive",
                "--force",
                "--comment",
                "cleanup",
            ])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(9));
        let value: serde_json::Value =
            serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
        assert_eq!(value["error"]["code"], "config_error");
    }
}
#[test]
fn remote_undelete_package_dry_run_fails_with_config_error() {
    // Credentials resolve the same in dry-run and live: a
    // half-configured set fails fast before any work.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["remote", "undelete-package", "home:alice", "vim"])
        .env("GEECTL_OBS_USERNAME", "alice")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(9));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "config_error");
}
#[test]
fn remote_undelete_project_fails_with_config_error() {
    // A half-configured credential set fails in both modes: the
    // dry run resolves credentials before planning, like live.
    for live in [false, true] {
        let dir = TempDir::new();
        let mut cmd = geectl_isolated(&dir);
        cmd.env("GEECTL_OBS_USERNAME", "alice").current_dir(&dir.0);
        if live {
            cmd.arg("--live");
        }
        let out = cmd
            .args(["remote", "undelete-project", "home:alice"])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(9));
        let value: serde_json::Value =
            serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
        assert_eq!(value["error"]["code"], "config_error");
    }
}
#[test]
fn remote_aggregate_package_fails_with_config_error() {
    // A half-configured credential set fails in both modes: the
    // dry run resolves credentials before planning, like live.
    for live in [false, true] {
        let dir = TempDir::new();
        let mut cmd = geectl_isolated(&dir);
        cmd.env("GEECTL_OBS_USERNAME", "alice").current_dir(&dir.0);
        if live {
            cmd.arg("--live");
        }
        let out = cmd
            .args([
                "remote",
                "aggregate-package",
                "openSUSE:Factory",
                "vim",
                "home:alice",
                "vim",
                "--repository-map",
                "standard=standard",
                "--no-sources",
                "--disable-publish",
            ])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(9));
        let value: serde_json::Value =
            serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
        assert_eq!(value["error"]["code"], "config_error");
    }
}
#[test]
fn remote_release_package_dry_run_fails_with_config_error() {
    // Credentials resolve the same in dry-run and live: a
    // half-configured set fails fast before any work.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "remote",
            "release-package",
            "home:alice",
            "vim",
            "--repository",
            "standard",
            "--arch",
            "x86_64",
            "--target-project",
            "openSUSE:Factory",
            "--target-repository",
            "standard",
            "--set-release",
            "1.0",
            "--no-delay",
        ])
        .env("GEECTL_OBS_USERNAME", "alice")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(9));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "config_error");
}
#[test]
fn remote_release_project_dry_run_fails_with_config_error() {
    // Credentials resolve the same in dry-run and live: a
    // half-configured set fails fast before any work.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "remote",
            "release-project",
            "home:alice",
            "--repository",
            "standard",
            "--arch",
            "x86_64",
            "--target-project",
            "openSUSE:Factory",
            "--target-repository",
            "standard",
            "--set-release",
            "1.0",
            "--no-delay",
        ])
        .env("GEECTL_OBS_USERNAME", "alice")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(9));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "config_error");
}
#[test]
fn remote_lock_fails_with_config_error() {
    // A half-configured credential set fails in both modes: the
    // dry run resolves credentials before planning, like live.
    for live in [false, true] {
        let dir = TempDir::new();
        let mut cmd = geectl_isolated(&dir);
        cmd.env("GEECTL_OBS_USERNAME", "alice").current_dir(&dir.0);
        if live {
            cmd.arg("--live");
        }
        let out = cmd
            .args([
                "remote",
                "lock",
                "openSUSE:Factory",
                "vim",
                "--comment",
                "freeze for release",
            ])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(9));
        let value: serde_json::Value =
            serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
        assert_eq!(value["error"]["code"], "config_error");
    }
}
#[test]
fn remote_unlock_fails_with_config_error() {
    // A half-configured credential set fails in both modes: the
    // dry run resolves credentials before planning, like live.
    for live in [false, true] {
        let dir = TempDir::new();
        let mut cmd = geectl_isolated(&dir);
        cmd.env("GEECTL_OBS_USERNAME", "alice").current_dir(&dir.0);
        if live {
            cmd.arg("--live");
        }
        let out = cmd
            .args([
                "remote",
                "unlock",
                "openSUSE:Factory",
                "vim",
                "--comment",
                "release done",
            ])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(9));
        let value: serde_json::Value =
            serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
        assert_eq!(value["error"]["code"], "config_error");
    }
}
#[test]
fn remote_unlock_empty_message_fails_with_invalid_input() {
    // The server requires a comment, so an empty message is refused
    // before the dry-run guard — a dry-run preview must never
    // promise an unlock the server would refuse.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["remote", "unlock", "openSUSE:Factory", "--comment", ""])
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stdout).is_empty());
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
}

#[test]
fn remote_add_channels_dry_run_fails_with_config_error() {
    // Credentials resolve the same in dry-run and live: a
    // half-configured set fails fast before any work.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "remote",
            "add-channels",
            "openSUSE:Factory",
            "vim",
            "--enable-all",
        ])
        .env("GEECTL_OBS_USERNAME", "alice")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(9));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "config_error");
}
#[test]
fn remote_add_channels_both_modes_fails_with_invalid_input() {
    // `--enable-all` and `--skip-disabled` conflict at parse time:
    // clap refuses the combination through the single JSON error path.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "remote",
            "add-channels",
            "openSUSE:Factory",
            "--enable-all",
            "--skip-disabled",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stdout).is_empty());
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
}

#[test]
fn remote_add_containers_dry_run_fails_with_config_error() {
    // Credentials resolve the same in dry-run and live: a
    // half-configured set fails fast before any work.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "remote",
            "add-containers",
            "openSUSE:Factory",
            "vim",
            "--extend-package-names",
        ])
        .env("GEECTL_OBS_USERNAME", "alice")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(9));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "config_error");
}
#[test]
fn remote_repo_add_live_with_half_set_credentials_fails_with_config_error() {
    // A live mutation does need credentials, so it fails fast.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "--live",
            "remote",
            "repo-add",
            "openSUSE:Factory",
            "standard",
            "--arch",
            "x86_64",
            "--path",
            "openSUSE:Factory/standard",
        ])
        .env("GEECTL_OBS_USERNAME", "alice")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(9));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "config_error");
}

#[test]
fn remote_repo_remove_live_with_half_set_credentials_fails_with_config_error() {
    // A live mutation does need credentials, so it fails fast.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "--live",
            "remote",
            "repo-remove",
            "openSUSE:Factory",
            "standard",
        ])
        .env("GEECTL_OBS_USERNAME", "alice")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(9));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "config_error");
    // The context names the half-set pair, which only the CLI-level
    // fail-fast produces: a missing-credentials refusal reports a
    // missing-credentials message instead. This pins the fail-fast
    // layer, not just the code.
    assert!(
        value["error"]["context"]
            .as_str()
            .unwrap()
            .contains("is set but no SSH key (GEECTL_OBS_SSH_KEY) or password source (GEECTL_OBS_PASSWORD or GEECTL_OBS_PASSWORD_FILE) is"),
        "context: {}",
        value["error"]["context"]
    );
}

// --- remote mutation CLI pins ---
//
// The live-creds failure and the invalid-input rejections,
// parametrized across the remote mutation leaves. Credentials resolve
// before the command runs, and the input checks run before any
// network, so none of these needs a server.

/// A live remote mutation with half-set credentials fails fast with a
/// config error (exit 9). The context names the half-set pair, which
/// only the CLI-level fail-fast produces: a missing-credentials refusal
/// reports a missing-credentials message instead. This pins the
/// fail-fast layer, not just the code.
fn remote_live_mutation_with_half_set_credentials_fails(args: &[String]) {
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["--live", "remote"])
        .args(args)
        .env("GEECTL_OBS_USERNAME", "alice")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(9), "args: {args:?}");
    assert!(
        String::from_utf8_lossy(&out.stdout).is_empty(),
        "args: {args:?}"
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "config_error");
    assert!(
        value["error"]["context"]
            .as_str()
            .unwrap()
            .contains("is set but no SSH key (GEECTL_OBS_SSH_KEY) or password source (GEECTL_OBS_PASSWORD or GEECTL_OBS_PASSWORD_FILE) is"),
        "context: {}",
        value["error"]["context"]
    );
}

#[test]
fn remote_live_mutations_with_half_set_credentials_fail_with_config_error() {
    // The create-project, repo-add and repo-remove leaves already
    // have their own live-creds tests above; this loop pins the
    // remaining live mutations the same way.
    let dir = TempDir::new();
    let from = dir.0.join("vim.spec");
    std::fs::write(&from, "Name: vim\n").unwrap();
    let from = from.to_string_lossy().into_owned();
    let cases: Vec<Vec<String>> = vec![
        vec![
            "upload-file".into(),
            "openSUSE:Factory".into(),
            "vim".into(),
            "vim.spec".into(),
            "--from".into(),
            from,
        ],
        vec![
            "create-package".into(),
            "home:alice".into(),
            "vim".into(),
            "--title".into(),
            "Vi".into(),
            "--description".into(),
            "Vi IMproved".into(),
        ],
        vec![
            "delete-package".into(),
            "home:alice".into(),
            "vim".into(),
            "--force".into(),
        ],
        vec![
            "delete-project".into(),
            "home:alice".into(),
            "--recursive".into(),
            "--force".into(),
            "--comment".into(),
            "cleanup".into(),
        ],
        vec!["undelete-package".into(), "home:alice".into(), "vim".into()],
        vec!["undelete-project".into(), "home:alice".into()],
        vec![
            "aggregate-package".into(),
            "openSUSE:Factory".into(),
            "vim".into(),
            "home:alice".into(),
            "vim".into(),
            "--repository-map".into(),
            "standard=standard".into(),
            "--no-sources".into(),
            "--disable-publish".into(),
        ],
        vec![
            "release-package".into(),
            "home:alice".into(),
            "vim".into(),
            "--repository".into(),
            "standard".into(),
            "--arch".into(),
            "x86_64".into(),
            "--target-project".into(),
            "openSUSE:Factory".into(),
            "--target-repository".into(),
            "standard".into(),
            "--set-release".into(),
            "1.0".into(),
            "--no-delay".into(),
        ],
        vec![
            "release-project".into(),
            "home:alice".into(),
            "--repository".into(),
            "standard".into(),
            "--arch".into(),
            "x86_64".into(),
            "--target-project".into(),
            "openSUSE:Factory".into(),
            "--target-repository".into(),
            "standard".into(),
            "--set-release".into(),
            "1.0".into(),
            "--no-delay".into(),
        ],
    ];
    for args in cases {
        remote_live_mutation_with_half_set_credentials_fails(&args);
    }
}

/// A remote mutation with invalid input fails fast (exit 2) with a
/// structured `invalid_input` error on stderr and empty stdout.
fn remote_mutation_invalid_input_fails(args: &[String], context: &str) {
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["remote"])
        .args(args)
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert!(!out.status.success(), "args: {args:?}");
    assert_eq!(out.status.code(), Some(2), "args: {args:?}");
    assert!(
        String::from_utf8_lossy(&out.stdout).is_empty(),
        "args: {args:?}"
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
    assert!(
        value["error"]["context"]
            .as_str()
            .unwrap()
            .contains(context),
        "context: {}",
        value["error"]["context"]
    );
}

#[test]
fn remote_upload_file_missing_from_fails_with_invalid_input() {
    let dir = TempDir::new();
    let missing = dir.0.join("missing.spec");
    // The operating system text for a missing file differs per
    // platform; derive it from the platform.
    let context = format!(
        "cannot read {}: {}",
        missing.display(),
        std::io::Error::from_raw_os_error(2)
    );
    remote_mutation_invalid_input_fails(
        &[
            "upload-file".to_string(),
            "openSUSE:Factory".to_string(),
            "vim".to_string(),
            "vim.spec".to_string(),
            "--from".to_string(),
            missing.to_string_lossy().into_owned(),
        ],
        &context,
    );
}

#[test]
fn remote_upload_file_non_utf8_from_fails_with_invalid_input() {
    let dir = TempDir::new();
    let bad = dir.0.join("bad.spec");
    std::fs::write(&bad, [0xff, 0xfe, b'b', b'a', b'd']).unwrap();
    let context = format!(
        "cannot read {}: stream did not contain valid UTF-8",
        bad.display()
    );
    remote_mutation_invalid_input_fails(
        &[
            "upload-file".to_string(),
            "openSUSE:Factory".to_string(),
            "vim".to_string(),
            "vim.spec".to_string(),
            "--from".to_string(),
            bad.to_string_lossy().into_owned(),
        ],
        &context,
    );
}

#[test]
fn remote_upload_file_non_utf8_from_binary_dry_run_succeeds() {
    // The binary upload takes bytes, so the same file the text
    // upload rejects uploads in dry-run.
    let dir = TempDir::new();
    let bad = dir.0.join("bad.spec");
    std::fs::write(&bad, [0xff, 0xfe, b'b', b'a', b'd']).unwrap();
    let out = geectl_isolated(&dir)
        .args([
            "remote",
            "upload-file",
            "openSUSE:Factory",
            "vim",
            "vim.spec",
            "--binary",
            "--from",
        ])
        .arg(&bad)
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["dry_run"], true);
    assert_eq!(value["rev"], serde_json::Value::Null);
}

#[test]
fn remote_repo_add_bad_path_fails_with_invalid_input() {
    // `--path` is the `PROJECT/REPOSITORY` coordinate: a value with
    // no `/`, or an empty side, is an input error naming the form.
    for path in ["no-slash-here", "openSUSE:Factory/", "/standard"] {
        let context = format!("invalid repository path {path:?}: expected PROJECT/REPOSITORY");
        remote_mutation_invalid_input_fails(
            &[
                "repo-add".to_string(),
                "openSUSE:Factory".to_string(),
                "standard".to_string(),
                "--arch".to_string(),
                "x86_64".to_string(),
                "--path".to_string(),
                path.to_string(),
            ],
            &context,
        );
    }
}

#[test]
fn remote_aggregate_package_bad_repository_map_fails_with_invalid_input() {
    for mapping in ["no-equals", "=target", "source="] {
        let context = format!("invalid repository mapping {mapping:?}: expected SOURCE=TARGET");
        remote_mutation_invalid_input_fails(
            &[
                "aggregate-package".to_string(),
                "openSUSE:Factory".to_string(),
                "vim".to_string(),
                "home:alice".to_string(),
                "vim".to_string(),
                "--repository-map".to_string(),
                mapping.to_string(),
            ],
            &context,
        );
    }
}

#[test]
fn remote_release_target_repository_without_target_project_fails_with_invalid_input() {
    // Both release leaves validate the pair the same way.
    let context = "releasing to a target repository needs a target project";
    remote_mutation_invalid_input_fails(
        &[
            "release-package".to_string(),
            "home:alice".to_string(),
            "vim".to_string(),
            "--target-repository".to_string(),
            "standard".to_string(),
        ],
        context,
    );
    remote_mutation_invalid_input_fails(
        &[
            "release-project".to_string(),
            "home:alice".to_string(),
            "--target-repository".to_string(),
            "standard".to_string(),
        ],
        context,
    );
    // The second branch of the same validation: a target project
    // needs a repository and a target repository.
    remote_mutation_invalid_input_fails(
        &[
            "release-package".to_string(),
            "home:alice".to_string(),
            "vim".to_string(),
            "--target-project".to_string(),
            "openSUSE:Factory".to_string(),
        ],
        "releasing to a target project needs a repository and a target repository",
    );
}

#[test]
fn remote_mutation_bad_project_name_fails_with_invalid_input() {
    // The library validates names before the dry-run guard in every
    // mutation leaf; aggregate-package pins it here.
    remote_mutation_invalid_input_fails(
        &[
            "aggregate-package".to_string(),
            "!!bad".to_string(),
            "vim".to_string(),
            "home:alice".to_string(),
            "vim".to_string(),
        ],
        "invalid OBS project name: \"!!bad\"",
    );
}

// --- branch/copy/link integration tests (isolated env, dry-run) ---
//
// The dry-run guard runs before the first HTTP call in all ten
// operations, so these need no server -- but the OBS client is
// built strictly now, so the helper sets dummy credentials. The
// plan lives in the JSON
// payload in JSON mode and on stdout in text mode; the guard also
// prints each plan line to stderr as it records it.

/// Run an isolated dry-run branch command and return its JSON
/// payload: exit 0, stdout is the payload with `dry_run: true` and
/// a non-empty `[dry-run]` plan. The plan lines are also printed to
/// stderr, one per line, as the dry-run guard records them — that
/// is the `[dry-run]` output, not the debug channel.
fn branch_dry_json(dir: &TempDir, args: &[&str]) -> serde_json::Value {
    let out = geectl_isolated(dir)
        .args(["branch"])
        .args(args)
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "args: {args:?}\nstderr: {stderr}");
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["dry_run"], true, "payload: {value}");
    let plan = value["plan"].as_array().expect("payload carries a plan");
    assert!(!plan.is_empty(), "plan must not be empty: {value}");
    let stderr_lines: Vec<&str> = stderr.lines().collect();
    assert_eq!(
        stderr_lines.len(),
        plan.len(),
        "stderr lines must match the plan: {stderr:?} vs {plan:?}"
    );
    for (line, expected) in stderr_lines.iter().zip(plan.iter()) {
        assert!(line.contains("[dry-run]"), "stderr line: {line}");
        assert_eq!(*line, expected.as_str().expect("plan lines are strings"));
    }
    value
}

/// A branch command with missing required flags: exit 2, a JSON
/// error on stderr, empty stdout.
fn branch_missing_flags(args: &[&str]) {
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["branch"])
        .args(args)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2), "args: {args:?}");
    assert!(String::from_utf8_lossy(&out.stdout).is_empty());
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
    assert!(value["error"]["message"].is_string());
}

#[test]
fn branch_help_exits_zero() {
    let out = geectl().args(["branch", "--help"]).output().unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("branch-package"), "{stdout}");
    assert!(stdout.contains("copy-package"), "{stdout}");
    assert!(stdout.contains("Branch a git-backed package"), "{stdout}");
}

#[test]
fn branch_commands_reject_missing_required_flags() {
    for args in [
        ["branch"],
        ["branch-package"],
        ["copy-package"],
        ["copy-project"],
        ["set-devel-project"],
        ["link-package"],
        ["repair-link"],
        ["set-link-rev"],
        ["set-link-rev-project"],
        ["link-to-branch"],
        ["detach-branch"],
    ] {
        branch_missing_flags(&args);
    }
}

#[test]
fn branch_package_dry_run() {
    let dir = TempDir::new();
    let value = branch_dry_json(
        &dir,
        &[
            "branch-package",
            "--project",
            "test:factory",
            "--package",
            "foo",
        ],
    );
    assert_eq!(value["source_project"], "test:factory");
    assert_eq!(value["source_package"], "foo");
    // The target is the requested one when the flags named it, else
    // null: the server resolves it only when live.
    assert_eq!(value["target_project"], serde_json::Value::Null);
    assert_eq!(value["target_package"], serde_json::Value::Null);
}

#[test]
fn branch_create_dry_run() {
    // The composite leaf's dry-run needs OBS credentials and a
    // Gitea token to construct the clients (the library's rule:
    // both are required even in dry-run), but touches no server:
    // the guard records the plan before any read.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "branch",
            "create",
            "--project",
            "games",
            "--package",
            "descent3",
        ])
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .env("GEECTL_GITEA_TOKEN", "test-token")
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "stderr: {stderr}");
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["dry_run"], true, "payload: {value}");
    assert_eq!(value["source_project"], "games");
    assert_eq!(value["source_package"], "descent3");
    assert_eq!(value["target_project"], serde_json::Value::Null);
    assert_eq!(value["target_package"], serde_json::Value::Null);
    let plan = value["plan"].as_array().expect("payload carries a plan");
    assert_eq!(plan.len(), 1);
    assert!(
        plan[0]
            .as_str()
            .unwrap()
            .contains("fork git-backed package games/descent3"),
        "plan: {plan:?}"
    );
}

/// Fresh routing fake servers for the `branch create` live test,
/// one pair per run: the Gitea fork lands, the test project is
/// reused, the OBS fork lands in it, and the source project's
/// repositories are copied into it. The build-results route
/// answers from a two-answer queue - the baseline read takes the
/// previous build's matrix and the wait's first poll takes the
/// settled one - so a run exhausts the queue: the settled answer
/// is sticky once the queue is empty, and a second run against
/// the same servers would read the settled matrix as its baseline
/// and poll it until the deadline, the state never moving past
/// the baseline. Each run therefore gets its own servers.
fn branch_live_servers() -> (
    std::net::SocketAddr,
    std::net::SocketAddr,
    std::sync::mpsc::Receiver<(String, String, String)>,
) {
    let fork_body = r#"{"id": 7, "owner": {"login": "fbui"}, "name": "descent3", "full_name": "fbui/descent3", "parent": {"owner": {"login": "jengelh"}, "name": "descent3", "full_name": "jengelh/descent3"}, "default_branch": "master", "private": false, "clone_url": "http://127.0.0.1/fbui/descent3.git", "ssh_url": "gitea@127.0.0.1:fbui/descent3.git"}"#;
    let (gitea_addr, _gitea_rx) = serve_routes_queued(
        "application/json",
        &[
            ("GET", "/api/v1/user", &[(200, r#"{"login": "fbui"}"#)]),
            (
                "GET",
                "/api/v1/repos/fbui/descent3",
                &[(404, ""), (200, fork_body)],
            ),
            (
                "POST",
                "/api/v1/repos/jengelh/descent3/forks",
                &[(202, fork_body)],
            ),
        ],
    );
    let scmsync = format!("http://{gitea_addr}/jengelh/descent3#master");
    let package_meta = format!(
        "<package name=\"descent3\" project=\"games\"><title>t</title><scmsync>{scmsync}</scmsync></package>"
    );
    let target_meta = "<project name=\"home:fbui:test:descent3\"></project>";
    let source_meta = "<project name=\"games\"><repository name=\"openSUSE_Factory\" rebuild=\"local\" block=\"all\"><arch>x86_64</arch><arch>aarch64</arch><path project=\"openSUSE:Factory\" repository=\"snapshot\"/></repository><repository name=\"openSUSE_Tumbleweed\" block=\"never\"><arch>x86_64</arch><path project=\"openSUSE:Tumbleweed\" repository=\"standard\"/></repository></project>";
    let fork_status = "<status code=\"ok\"><summary>Ok</summary><data name=\"targetproject\">home:fbui:test:descent3</data><data name=\"targetpackage\">descent3</data><data name=\"sourceproject\">games</data><data name=\"sourcepackage\">descent3</data></status>";
    let (obs_addr, obs_rx) = serve_routes_queued(
        "application/xml",
        &[
            (
                "GET",
                "/source/games/descent3/_meta",
                &[(200, package_meta.as_str())],
            ),
            (
                "GET",
                "/public/source/home:fbui:test:descent3/_meta",
                &[(200, target_meta)],
            ),
            ("POST", "/source/games/descent3", &[(200, fork_status)]),
            ("GET", "/public/source/games/_meta", &[(200, source_meta)]),
            // The repository copy reads the source project on the
            // authenticated route: `list_repositories` is
            // `GET /source/<project>/_meta`, and the mock 404s
            // anything it does not can -- so the source meta is
            // canned on the authenticated route too.
            ("GET", "/source/games/_meta", &[(200, source_meta)]),
            (
                "GET",
                "/source/home:fbui:test:descent3/_meta",
                &[(200, target_meta)],
            ),
            // The copy resolves each rebuild source live: the
            // Factory repo builds against `openSUSE:Factory/snapshot`
            // and the second repo against
            // `openSUSE:Tumbleweed/standard`, and both targets exist.
            (
                "GET",
                "/source/openSUSE:Factory/_meta",
                &[(
                    200,
                    "<project name=\"openSUSE:Factory\"><repository name=\"snapshot\"><arch>x86_64</arch></repository></project>",
                )],
            ),
            (
                "GET",
                "/source/openSUSE:Tumbleweed/_meta",
                &[(
                    200,
                    "<project name=\"openSUSE:Tumbleweed\"><repository name=\"standard\"><arch>x86_64</arch></repository></project>",
                )],
            ),
            (
                "PUT",
                "/source/home:fbui:test:descent3/_meta",
                &[(200, "<status code=\"ok\" />")],
            ),
            // The build-results route answers in order: the
            // baseline read takes the previous build's matrix,
            // and the wait's first poll takes the new build's
            // settled matrix — a different state, with the package
            // in both copied repositories.
            (
                "GET",
                "/build/home:fbui:test:descent3/_result",
                &[
                    (
                        200,
                        "<resultlist state=\"9f2c8e41\"><result project=\"home:fbui:test:descent3\" repository=\"openSUSE_Tumbleweed\" arch=\"x86_64\" code=\"published\" state=\"published\"><status package=\"descent3\" code=\"succeeded\" /></result></resultlist>",
                    ),
                    (
                        200,
                        "<resultlist state=\"a1b2c3d4\"><result project=\"home:fbui:test:descent3\" repository=\"openSUSE_Factory\" arch=\"x86_64\" code=\"published\" state=\"published\"><status package=\"descent3\" code=\"succeeded\" /></result><result project=\"home:fbui:test:descent3\" repository=\"openSUSE_Tumbleweed\" arch=\"x86_64\" code=\"published\" state=\"published\"><status package=\"descent3\" code=\"succeeded\" /></result></resultlist>",
                    ),
                ],
            ),
        ],
    );
    (gitea_addr, obs_addr, obs_rx)
}

/// Fresh routing fake servers for the dead-repository notice test:
/// one pair per run: the Gitea fork lands, the test project is
/// reused, the OBS fork lands in it, and the source project's
/// repositories are copied into it. The build-results route
/// answers from a two-answer queue - the baseline read takes the
/// previous build's matrix and the wait's first poll takes the
/// settled one - so a run exhausts the queue: the settled answer
/// is sticky once the queue is empty, and a second run against
/// the same servers would read the settled matrix as its baseline
/// and poll it until the deadline, the state never moving past
/// the baseline. Each run therefore gets its own servers.
fn branch_live_servers_with_dead_repo() -> (
    std::net::SocketAddr,
    std::net::SocketAddr,
    std::sync::mpsc::Receiver<(String, String, String)>,
) {
    let fork_body = r#"{"id": 7, "owner": {"login": "fbui"}, "name": "descent3", "full_name": "fbui/descent3", "parent": {"owner": {"login": "jengelh"}, "name": "descent3", "full_name": "jengelh/descent3"}, "default_branch": "master", "private": false, "clone_url": "http://127.0.0.1/fbui/descent3.git", "ssh_url": "gitea@127.0.0.1:fbui/descent3.git"}"#;
    let (gitea_addr, _gitea_rx) = serve_routes_queued(
        "application/json",
        &[
            ("GET", "/api/v1/user", &[(200, r#"{"login": "fbui"}"#)]),
            (
                "GET",
                "/api/v1/repos/fbui/descent3",
                &[(404, ""), (200, fork_body)],
            ),
            (
                "POST",
                "/api/v1/repos/jengelh/descent3/forks",
                &[(202, fork_body)],
            ),
        ],
    );
    let scmsync = format!("http://{gitea_addr}/jengelh/descent3#master");
    let package_meta = format!(
        "<package name=\"descent3\" project=\"games\"><title>t</title><scmsync>{scmsync}</scmsync></package>"
    );
    let target_meta = "<project name=\"home:fbui:test:descent3\"></project>";
    let dead_repo = "<repository name=\"dead\"><arch>x86_64</arch><path project=\"openSUSE:Factory:NonFree\" repository=\"standard\"/></repository>";
    let target_meta_with_dead =
        format!("<project name=\"home:fbui:test:descent3\">{dead_repo}</project>");
    let source_meta = format!(
        "<project name=\"games\"><repository name=\"openSUSE_Factory\" rebuild=\"local\" block=\"all\"><arch>x86_64</arch><arch>aarch64</arch><path project=\"openSUSE:Factory\" repository=\"snapshot\"/></repository><repository name=\"openSUSE_Tumbleweed\" block=\"never\"><arch>x86_64</arch><path project=\"openSUSE:Tumbleweed\" repository=\"standard\"/></repository>{dead_repo}</project>"
    );
    let fork_status = "<status code=\"ok\"><summary>Ok</summary><data name=\"targetproject\">home:fbui:test:descent3</data><data name=\"targetpackage\">descent3</data><data name=\"sourceproject\">games</data><data name=\"sourcepackage\">descent3</data></status>";
    let (obs_addr, obs_rx) = serve_routes_queued(
        "application/xml",
        &[
            (
                "GET",
                "/source/games/descent3/_meta",
                &[(200, package_meta.as_str())],
            ),
            (
                "GET",
                "/public/source/home:fbui:test:descent3/_meta",
                &[(200, target_meta)],
            ),
            ("POST", "/source/games/descent3", &[(200, fork_status)]),
            (
                "GET",
                "/public/source/games/_meta",
                &[(200, source_meta.as_str())],
            ),
            // The repository copy reads the source project on the
            // authenticated route: `list_repositories` is
            // `GET /source/<project>/_meta`, and the mock 404s
            // anything it does not can -- so the source meta is
            // canned on the authenticated route too.
            ("GET", "/source/games/_meta", &[(200, source_meta.as_str())]),
            (
                "GET",
                "/source/home:fbui:test:descent3/_meta",
                &[(200, target_meta_with_dead.as_str())],
            ),
            // The copy resolves each rebuild source live: the
            // Factory repo builds against `openSUSE:Factory/snapshot`
            // and the second repo against
            // `openSUSE:Tumbleweed/standard`, and both targets exist.
            (
                "GET",
                "/source/openSUSE:Factory/_meta",
                &[(
                    200,
                    "<project name=\"openSUSE:Factory\"><repository name=\"snapshot\"><arch>x86_64</arch></repository></project>",
                )],
            ),
            (
                "GET",
                "/source/openSUSE:Tumbleweed/_meta",
                &[(
                    200,
                    "<project name=\"openSUSE:Tumbleweed\"><repository name=\"standard\"><arch>x86_64</arch></repository></project>",
                )],
            ),
            // The dead repository's only rebuild source does not
            // resolve: its project meta is a 404.
            (
                "GET",
                "/source/openSUSE:Factory:NonFree/_meta",
                &[(404, "")],
            ),
            (
                "PUT",
                "/source/home:fbui:test:descent3/_meta",
                &[(200, "<status code=\"ok\" />")],
            ),
            // The build-results route answers in order: the
            // baseline read takes the previous build's matrix,
            // and the wait's first poll takes the new build's
            // settled matrix — a different state, with the package
            // in both copied repositories.
            (
                "GET",
                "/build/home:fbui:test:descent3/_result",
                &[
                    (
                        200,
                        "<resultlist state=\"9f2c8e41\"><result project=\"home:fbui:test:descent3\" repository=\"openSUSE_Tumbleweed\" arch=\"x86_64\" code=\"published\" state=\"published\"><status package=\"descent3\" code=\"succeeded\" /></result></resultlist>",
                    ),
                    (
                        200,
                        "<resultlist state=\"a1b2c3d4\"><result project=\"home:fbui:test:descent3\" repository=\"openSUSE_Factory\" arch=\"x86_64\" code=\"published\" state=\"published\"><status package=\"descent3\" code=\"succeeded\" /></result><result project=\"home:fbui:test:descent3\" repository=\"openSUSE_Tumbleweed\" arch=\"x86_64\" code=\"published\" state=\"published\"><status package=\"descent3\" code=\"succeeded\" /></result></resultlist>",
                    ),
                ],
            ),
        ],
    );
    (gitea_addr, obs_addr, obs_rx)
}

#[test]
fn branch_create_live_copies_the_source_repositories() {
    // The leaf end to end, against routing fake servers for both
    // backends: the Gitea fork lands, the test project is reused,
    // the OBS fork lands in it, and the source project's
    // repositories are copied into it — the PUT bodies carry the
    // Factory repo (its build blocks) and the second repo verbatim.
    // Each run gets fresh servers: the first run exhausts the
    // build-results queue (see `branch_live_servers`).
    let (gitea_addr, obs_addr, obs_rx) = branch_live_servers();
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "--live",
            "branch",
            "create",
            "--project",
            "games",
            "--package",
            "descent3",
            "--target-project",
            "home:fbui:test:descent3",
            "--first-build-deadline-secs",
            "600",
        ])
        .env("GEECTL_OBS_URL", format!("http://{obs_addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "test-password")
        .env("GEECTL_GITEA_URL", format!("http://{gitea_addr}"))
        .env("GEECTL_GITEA_TOKEN", "test-token")
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "stderr: {stderr}");
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["dry_run"], false, "payload: {value}");
    assert_eq!(value["source_project"], "games");
    assert_eq!(value["source_package"], "descent3");
    assert_eq!(value["owner"], "fbui");
    assert_eq!(value["repo"], "descent3");
    assert_eq!(value["branch"], "master");
    assert_eq!(
        value["scmsync"],
        format!("http://{gitea_addr}/fbui/descent3#master")
    );
    assert_eq!(value["target_project"], "home:fbui:test:descent3");
    assert_eq!(value["target_package"], "descent3");
    // The first build settled: the wait read the matrix once and
    // reported it.
    assert_eq!(value["first_build"]["state"], "settled");
    assert_eq!(
        value["first_build"]["results"]["results"][0]["statuses"][0]["code"],
        "succeeded"
    );
    // The copies: one PUT per source repository, each carrying
    // the repository verbatim — Factory first (its build blocks),
    // then the second repo.
    let puts: Vec<String> = obs_rx
        .try_iter()
        .filter(|(method, _, _)| method == "PUT")
        .map(|(_, _, body)| body)
        .collect();
    assert_eq!(puts.len(), 2, "PUT bodies: {puts:?}");
    assert!(
        puts[0].contains("<repository name=\"openSUSE_Factory\" rebuild=\"local\" block=\"all\">"),
        "PUT 0: {}",
        puts[0]
    );
    assert!(
        puts[1].contains("<repository name=\"openSUSE_Tumbleweed\" block=\"never\">"),
        "PUT 1: {}",
        puts[1]
    );
    // The text rendering names the fork and its scmsync URL; the
    // second run re-forks and re-copies the same repositories
    // against fresh servers, so its wait settles the same way.
    let (gitea_addr, obs_addr, _obs_rx) = branch_live_servers();
    let out = geectl_isolated(&dir)
        .args([
            "--live",
            "--format",
            "text",
            "branch",
            "create",
            "--project",
            "games",
            "--package",
            "descent3",
            "--target-project",
            "home:fbui:test:descent3",
            "--first-build-deadline-secs",
            "600",
        ])
        .env("GEECTL_OBS_URL", format!("http://{obs_addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "test-password")
        .env("GEECTL_GITEA_URL", format!("http://{gitea_addr}"))
        .env("GEECTL_GITEA_TOKEN", "test-token")
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "stderr: {stderr}");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("branch games/descent3 -> home:fbui:test:descent3"),
        "stdout: {stdout}"
    );
    assert!(
        stdout.contains("fork: fbui/descent3#master"),
        "stdout: {stdout}"
    );
    assert!(
        stdout.contains(&format!(
            "scmsync: http://{gitea_addr}/fbui/descent3#master"
        )),
        "stdout: {stdout}"
    );
    assert!(stdout.contains("first build: settled"), "stdout: {stdout}");
}

#[test]
fn copy_package_dry_run() {
    let dir = TempDir::new();
    let value = branch_dry_json(
        &dir,
        &[
            "copy-package",
            "--source-project",
            "test:factory",
            "--source-package",
            "foo",
            "--target-project",
            "test:target",
            "--target-package",
            "foo",
        ],
    );
    assert_eq!(value["source_project"], "test:factory");
    assert_eq!(value["target_project"], "test:target");
    assert_eq!(value["revision"], serde_json::Value::Null);
}
#[test]
fn copy_package_to_apiurl_dry_run() {
    // A valid URL value: loopback http is a valid base. The target
    // client is built strictly, so the target instance needs its own
    // credentials: an [instances] entry plus the alias variables.
    let dir = TempDir::new();
    let config_dir = dir.0.join("geectl");
    fs::create_dir_all(&config_dir).unwrap();
    fs::write(
        config_dir.join("config.toml"),
        "[instances]\ntarget = \"http://127.0.0.1:3000\"\n",
    )
    .unwrap();
    let out = geectl_isolated(&dir)
        .args([
            "branch",
            "copy-package",
            "--source-project",
            "test:factory",
            "--source-package",
            "foo",
            "--target-project",
            "test:target",
            "--target-package",
            "foo",
            "--to-api-url",
            "http://127.0.0.1:3000",
        ])
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .env("GEECTL_OBS_USERNAME_TARGET", "target-user")
        .env("GEECTL_OBS_PASSWORD_TARGET", "target-secret")
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "stderr: {stderr}");
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["dry_run"], true, "payload: {value}");
    assert_eq!(value["target_api_url"], "http://127.0.0.1:3000");
    assert_eq!(value["revision"], serde_json::Value::Null);
    // Dry text never reports counts: the payload omits them.
    assert!(value.get("copied_files").is_none());
    assert!(value.get("skipped_files").is_none());
}
#[test]
fn copy_project_dry_run() {
    let dir = TempDir::new();
    let value = branch_dry_json(
        &dir,
        &[
            "copy-project",
            "--source-project",
            "test:factory",
            "--target-project",
            "test:target",
        ],
    );
    assert_eq!(value["source_project"], "test:factory");
    assert_eq!(value["target_project"], "test:target");
}

#[test]
fn set_devel_project_dry_run() {
    // The dry run reads the current meta, so the mock serves a
    // package without a devel and the credentials are configured.
    let dir = TempDir::new();
    let addr = serve_routes(&[
        (
            "/search/project/id",
            "<collection matches=\"0\"></collection>",
        ),
        (
            "/source/test:factory/foo/_meta",
            "<package name=\"foo\" project=\"test:factory\"><title>Foo</title></package>",
        ),
    ]);
    let out = geectl_isolated(&dir)
        .args([
            "branch",
            "set-devel-project",
            "--project",
            "test:factory",
            "--package",
            "foo",
            "--devel-project",
            "devel:languages:python",
            "--devel-package",
            "foo",
        ])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "test-password")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["dry_run"], true);
    assert_eq!(value["project"], "test:factory");
    assert_eq!(value["package"], "foo");
    assert_eq!(value["devel_project"], "devel:languages:python");
    assert_eq!(value["devel_package"], "foo");
    assert_eq!(
        value["plan"],
        serde_json::json!([
            "[dry-run] would: set devel project of test:factory/foo to devel:languages:python/foo"
        ])
    );
}

#[test]
fn set_devel_project_redundant_package_attribute_dry_run_plans_the_write() {
    // The server meta carries the redundant package attribute and
    // the call omits it: the live write would drop the attribute,
    // so the dry run plans the write instead of skipping as
    // already set.
    let dir = TempDir::new();
    let addr = serve_routes(&[
        (
            "/search/project/id",
            "<collection matches=\"0\"></collection>",
        ),
        (
            "/source/test:factory/foo/_meta",
            "<package name=\"foo\" project=\"test:factory\"><title>Foo</title><devel project=\"devel:languages:python\" package=\"foo\"/></package>",
        ),
    ]);
    let out = geectl_isolated(&dir)
        .args([
            "branch",
            "set-devel-project",
            "--project",
            "test:factory",
            "--package",
            "foo",
            "--devel-project",
            "devel:languages:python",
        ])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "test-password")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["dry_run"], true);
    assert_eq!(
        value["plan"],
        serde_json::json!([
            "[dry-run] would: set devel project of test:factory/foo to devel:languages:python"
        ])
    );
}

#[test]
fn set_devel_project_removal_dry_run() {
    // Without --devel-project the devel project is removed: the
    // payload's devel fields are null. The mock serves a package
    // that has the devel, so the removal plans instead of
    // skipping as already unset.
    let dir = TempDir::new();
    let addr = serve_routes(&[
        (
            "/search/project/id",
            "<collection matches=\"0\"></collection>",
        ),
        (
            "/source/test:factory/foo/_meta",
            "<package name=\"foo\" project=\"test:factory\"><title>Foo</title><devel project=\"devel:languages:python\" package=\"foo\"/></package>",
        ),
    ]);
    let out = geectl_isolated(&dir)
        .args([
            "branch",
            "set-devel-project",
            "--project",
            "test:factory",
            "--package",
            "foo",
        ])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "test-password")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["dry_run"], true);
    assert_eq!(value["devel_project"], serde_json::Value::Null);
    assert_eq!(value["devel_package"], serde_json::Value::Null);
    assert_eq!(
        value["plan"],
        serde_json::json!(["[dry-run] would: unset devel project of test:factory/foo"])
    );
}

#[test]
fn link_package_dry_run() {
    let dir = TempDir::new();
    let value = branch_dry_json(
        &dir,
        &[
            "link-package",
            "--source-project",
            "test:factory",
            "--source-package",
            "foo",
            "--target-project",
            "test:target",
            "--target-package",
            "foo",
        ],
    );
    assert_eq!(value["source_project"], "test:factory");
    assert_eq!(value["target_package"], "foo");
}

#[test]
fn repair_link_dry_run() {
    let dir = TempDir::new();
    let value = branch_dry_json(
        &dir,
        &[
            "repair-link",
            "--project",
            "test:factory",
            "--package",
            "foo",
        ],
    );
    assert_eq!(value["project"], "test:factory");
    assert_eq!(value["package"], "foo");
}

#[test]
fn set_link_rev_dry_run() {
    let dir = TempDir::new();
    let value = branch_dry_json(
        &dir,
        &[
            "set-link-rev",
            "--project",
            "test:factory",
            "--package",
            "foo",
            "--revision",
            "latest",
        ],
    );
    assert_eq!(value["project"], "test:factory");
    assert_eq!(value["package"], "foo");
    // The requested revision is not echoed in dry text: the payload
    // revision is null until the set happens.
    assert_eq!(value["revision"], serde_json::Value::Null);
}

#[test]
fn set_link_rev_invalid_revision_fails_closed_without_credentials() {
    // Auth precedes validation: the revision parses after the
    // gate, so with no credentials the run fails closed (51);
    // with credentials a git SHA refuses as InvalidInput.
    let dir = TempDir::new();
    let args = [
        "branch",
        "set-link-rev",
        "--project",
        "test:factory",
        "--package",
        "foo",
        "--revision",
        "0123456789abcdef0123456789abcdef01234567",
    ];
    let out = geectl_isolated(&dir).args(args).output().unwrap();
    assert_eq!(out.status.code(), Some(51));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    let out = geectl_isolated(&dir)
        .args(args)
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
}

#[test]
fn set_link_rev_project_invalid_revision_fails_closed_without_credentials() {
    // Auth precedes validation: the revision parses after the
    // gate, so with no credentials the run fails closed (51);
    // with credentials a git SHA refuses as InvalidInput.
    let dir = TempDir::new();
    let args = [
        "branch",
        "set-link-rev-project",
        "--project",
        "test:factory",
        "--revision",
        "0123456789abcdef0123456789abcdef01234567",
    ];
    let out = geectl_isolated(&dir).args(args).output().unwrap();
    assert_eq!(out.status.code(), Some(51));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    let out = geectl_isolated(&dir)
        .args(args)
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
}

#[test]
fn set_link_rev_project_dry_run() {
    let dir = TempDir::new();
    let value = branch_dry_json(
        &dir,
        &[
            "set-link-rev-project",
            "--project",
            "test:factory",
            "--revision",
            "latest",
        ],
    );
    assert_eq!(value["project"], "test:factory");
    // The set is empty by construction in dry-run.
    assert_eq!(value["set"], serde_json::json!([]));
}

#[test]
fn link_to_branch_dry_run() {
    let dir = TempDir::new();
    let value = branch_dry_json(
        &dir,
        &[
            "link-to-branch",
            "--project",
            "test:factory",
            "--package",
            "foo",
        ],
    );
    assert_eq!(value["project"], "test:factory");
    assert_eq!(value["package"], "foo");
}

#[test]
fn detach_branch_dry_run() {
    let dir = TempDir::new();
    let value = branch_dry_json(
        &dir,
        &[
            "detach-branch",
            "--project",
            "test:factory",
            "--package",
            "foo",
        ],
    );
    assert_eq!(value["project"], "test:factory");
    assert_eq!(value["package"], "foo");
    assert_eq!(value["revision"], serde_json::Value::Null);
}

#[test]
fn branch_create_live_removes_dead_repository_with_a_stderr_notice() {
    // The reused test project still carries the source's dead
    // repository, so the live copy removes it there and says so on
    // stderr; a dry-run prints no notice line.
    let (gitea_addr, obs_addr, obs_rx) = branch_live_servers_with_dead_repo();
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "--live",
            "branch",
            "create",
            "--project",
            "games",
            "--package",
            "descent3",
            "--target-project",
            "home:fbui:test:descent3",
            "--first-build-deadline-secs",
            "600",
        ])
        .env("GEECTL_OBS_URL", format!("http://{obs_addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "test-password")
        .env("GEECTL_GITEA_URL", format!("http://{gitea_addr}"))
        .env("GEECTL_GITEA_TOKEN", "test-token")
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "stderr: {stderr}");
    assert!(
        stderr.contains("notice: removed dead repository dead from test project home:fbui:test:descent3: none of its rebuild sources resolve"),
        "stderr: {stderr}"
    );
    let puts: Vec<String> = obs_rx
        .try_iter()
        .filter(|(method, _, _)| method == "PUT")
        .map(|(_, _, body)| body)
        .collect();
    assert_eq!(puts.len(), 3, "PUT bodies: {puts:?}");
    assert!(
        puts[0].contains("<repository name=\"openSUSE_Factory\""),
        "PUT 0: {}",
        puts[0]
    );
    assert!(
        puts[1].contains("<repository name=\"openSUSE_Tumbleweed\""),
        "PUT 1: {}",
        puts[1]
    );
    assert!(
        !puts[2].contains("<repository name=\"dead\""),
        "PUT 2: {}",
        puts[2]
    );
    // A dry-run run against fresh servers prints no notice: the
    // copy records the plan and removes nothing.
    let (gitea_addr, obs_addr, _obs_rx) = branch_live_servers_with_dead_repo();
    let out = geectl_isolated(&dir)
        .args([
            "branch",
            "create",
            "--project",
            "games",
            "--package",
            "descent3",
            "--target-project",
            "home:fbui:test:descent3",
            "--first-build-deadline-secs",
            "600",
        ])
        .env("GEECTL_OBS_URL", format!("http://{obs_addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "test-password")
        .env("GEECTL_GITEA_URL", format!("http://{gitea_addr}"))
        .env("GEECTL_GITEA_TOKEN", "test-token")
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "stderr: {stderr}");
    assert!(!stderr.contains("notice:"), "stderr: {stderr}");
}

#[test]
fn branch_package_dry_run_text_echoes_the_header() {
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "--format",
            "text",
            "branch",
            "branch-package",
            "--project",
            "test:factory",
            "--package",
            "foo",
        ])
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    // The header line echoes the query coordinates; the JSON
    // payload's names appear in it.
    assert!(
        stdout.starts_with("branch-package test:factory/foo\ndry_run: true\n"),
        "{stdout}"
    );
    assert!(stdout.contains("[dry-run]"), "{stdout}");
}

#[test]
fn set_link_rev_project_dry_run_text_echoes_the_header() {
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "--format",
            "text",
            "branch",
            "set-link-rev-project",
            "--project",
            "test:factory",
            "--revision",
            "latest",
        ])
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.starts_with("set-link-rev-project test:factory\ndry_run: true\n"),
        "{stdout}"
    );
    assert!(stdout.contains("[dry-run]"), "{stdout}");
    // Dry: the set is empty by construction, so there is no
    // `no links set` line.
    assert!(!stdout.contains("no links set"), "{stdout}");
}

#[test]
fn copy_package_to_apiurl_rejects_a_malformed_url_in_dry_run() {
    // Auth precedes validation: the source client resolves
    // before the target URL is validated, so with no credentials
    // the run fails closed (51); with credentials the malformed
    // URL fails as InvalidInput before any read.
    let dir = TempDir::new();
    let args = [
        "branch",
        "copy-package",
        "--source-project",
        "test:factory",
        "--source-package",
        "foo",
        "--target-project",
        "test:target",
        "--target-package",
        "foo",
        "--to-api-url",
        "notaurl",
    ];
    let out = geectl_isolated(&dir).args(args).output().unwrap();
    assert_eq!(out.status.code(), Some(51));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    let out = geectl_isolated(&dir)
        .args(args)
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stdout).is_empty());
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
    assert!(value["error"]["message"].is_string());
}
#[test]
fn copy_package_to_apiurl_dry_run_text_echoes_the_target_instance() {
    // The target client is built strictly, so the target instance
    // needs its own credentials: an [instances] entry plus the
    // alias variables.
    let dir = TempDir::new();
    let config_dir = dir.0.join("geectl");
    fs::create_dir_all(&config_dir).unwrap();
    fs::write(
        config_dir.join("config.toml"),
        "[instances]\ntarget = \"http://127.0.0.1:3000\"\n",
    )
    .unwrap();
    let out = geectl_isolated(&dir)
        .args([
            "--format",
            "text",
            "branch",
            "copy-package",
            "--source-project",
            "test:factory",
            "--source-package",
            "foo",
            "--target-project",
            "test:target",
            "--target-package",
            "foo",
            "--to-api-url",
            "http://127.0.0.1:3000",
        ])
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .env("GEECTL_OBS_USERNAME_TARGET", "target-user")
        .env("GEECTL_OBS_PASSWORD_TARGET", "target-secret")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    // The target instance rides the header after `@`.
    assert!(
        stdout.starts_with(
            "copy-package test:factory/foo -> test:target/foo @ http://127.0.0.1:3000\ndry_run: true\n"
        ),
        "{stdout}"
    );
    assert!(stdout.contains("[dry-run]"), "{stdout}");
}
// --- build commands integration tests (isolated env) ---

/// Assert a group `--help` lists exactly `names`: every name is
/// present and the Commands entry count matches, so a new leaf
/// cannot land without joining the list. The +1 is clap's
/// auto-generated `help` subcommand. An entry line is two spaces
/// plus a name; wrapped descriptions are deeper-indented
/// continuations.
fn assert_help_lists_exactly(text: &str, group: &str, names: &[&str]) {
    for name in names {
        assert!(text.contains(name), "{group} --help misses {name}");
    }
    let entries = text
        .lines()
        .skip_while(|line| !line.starts_with("Commands:"))
        .skip(1)
        .take_while(|line| !line.trim().is_empty())
        .filter(|line| {
            line.starts_with("  ") && line.chars().nth(2).is_some_and(|c| !c.is_whitespace())
        })
        .count();
    assert_eq!(
        entries,
        names.len() + 1,
        "{group} --help lists a subcommand the test does not name"
    );
}

#[test]
fn build_help_lists_all_subcommands() {
    let out = geectl().args(["build", "--help"]).output().unwrap();
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    let names = [
        "results",
        "wait-for-results",
        "project-health",
        "verdict",
        "display",
        "build-log",
        "build-status",
        "job-status",
        "rebuild-package",
        "restart-build",
        "abort-build",
        "wipe-binaries",
        "buildinfo",
        "buildconfig",
        "build-history",
        "job-history",
        "list-binaries",
        "download-binary",
        "fileinfo",
        "dependson",
        "whatdependson",
        "whatdependson-substring",
        "check-constraints",
        "list-repositories",
        "check-sonames",
    ];
    assert_help_lists_exactly(&text, "build", &names);
}

#[test]
fn build_buildconfig_help_lists_the_alternative_project_flag() {
    let out = geectl()
        .args(["build", "buildconfig", "--help"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.contains("--alternative-project <ALTERNATIVE_PROJECT>"),
        "{text}"
    );
    assert!(text.contains("another project instead"), "{text}");
}

#[test]
fn build_buildconfig_reads_the_alternative_project() {
    // The alternative project is the fetch project: the request goes
    // to the alternative project's `_buildconfig`, while the payload
    // still names the project the config was read for. The stub
    // answers whatever it is asked, so the recorded target is the
    // proof of which project was fetched.
    let dir = TempDir::new();
    let (addr, target) = serve_once_recording("Macro: test 1\n");
    let out = geectl_isolated(&dir)
        .args([
            "build",
            "buildconfig",
            "testproject",
            "standard",
            "--alternative-project",
            "openSUSE:Factory",
        ])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "s3cr3t")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        target
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("the stub saw one request"),
        "/build/openSUSE:Factory/standard/_buildconfig"
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["project"], "testproject");
    assert_eq!(value["repository"], "standard");
    assert_eq!(value["alternative_project"], "openSUSE:Factory");
    assert_eq!(value["buildconfig"], "Macro: test 1\n");
    // Without the flag the same project is fetched, with a null
    // alternative project.
    let (addr, target) = serve_once_recording("Macro: test 1\n");
    let out = geectl_isolated(&dir)
        .args(["build", "buildconfig", "testproject", "standard"])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "s3cr3t")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        target
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("the stub saw one request"),
        "/build/testproject/standard/_buildconfig"
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["project"], "testproject");
    assert_eq!(value["alternative_project"], serde_json::Value::Null);
    assert_eq!(value["buildconfig"], "Macro: test 1\n");
}

#[test]
fn build_buildconfig_rejects_a_bad_alternative_project_before_any_request() {
    // The name validation runs in the library before any HTTP: with
    // the base URL on a closed port the failure is invalid_input, not
    // a network error — no request ever goes out.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "build",
            "buildconfig",
            "testproject",
            "standard",
            "--alternative-project",
            "bad name!",
        ])
        .env("GEECTL_OBS_URL", "http://127.0.0.1:1")
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "s3cr3t")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stdout).is_empty());
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
}

#[test]
fn build_whatdependson_substring_filters_the_whole_table() {
    // The substring form reads the whole dependson table and filters
    // client-side: the request carries no package, and only the
    // consumers whose dependencies contain the needle come back,
    // with only the matching dep tokens.
    let dir = TempDir::new();
    let (addr, target) = serve_once_recording(
        "<builddepinfo><package name=\"mbedtls\"><pkgdep>libmbedtls14</pkgdep><pkgdep>libmbedcrypto7</pkgdep><pkgdep>zlib</pkgdep></package><package name=\"other\"><pkgdep>zlib</pkgdep></package></builddepinfo>",
    );
    let out = geectl_isolated(&dir)
        .args([
            "build",
            "whatdependson-substring",
            "testproject",
            "mbed",
            "standard",
            "x86_64",
        ])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "s3cr3t")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        target
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("the stub saw one request"),
        "/build/testproject/standard/x86_64/_builddepinfo?view=pkgnames"
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["needle"], "mbed");
    assert_eq!(value["packages"].as_array().unwrap().len(), 1);
    assert_eq!(value["packages"][0]["name"], "mbedtls");
    assert_eq!(
        value["packages"][0]["dependencies"],
        serde_json::json!(["libmbedtls14", "libmbedcrypto7"])
    );
}

#[test]
fn service_help_lists_all_subcommands() {
    let out = geectl().args(["service", "--help"]).output().unwrap();
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    for name in ["list", "state", "trigger"] {
        assert!(text.contains(name), "service --help misses {name}");
    }
}

#[test]
fn service_trigger_dry_run_with_credentials_reports_plan() {
    // The trigger is a mutation with dry-run as the default: the
    // plan is printed and nothing goes out, and the JSON payload
    // carries the plan. The client is built credentialed, so the
    // mock serves the authenticated `_service` listing and file,
    // which the trigger validates after the gate resolves.
    let dir = TempDir::new();
    let addr = serve_routes(&[
        (
            "/source/P/K/_service",
            "<services><service name=\"download_url\" mode=\"manual\"><param name=\"host\">example.com</param></service><service name=\"format_spec_file\"/></services>",
        ),
        (
            "/source/P/K",
            "<directory name=\"K\"><entry name=\"_service\" md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" size=\"1\" mtime=\"1\"/></directory>",
        ),
    ]);
    let out = geectl_isolated(&dir)
        .args(["service", "trigger", "P", "K"])
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["triggered"], false);
    assert_eq!(value["queued"], false);
    assert_eq!(value["dry_run"], true);
    assert_eq!(value["service"], serde_json::Value::Null);
    assert_eq!(value["code"], serde_json::Value::Null);
    assert_eq!(
        value["plan"],
        serde_json::json!([
            "[dry-run] would: trigger services for P/K; skipped (never run on the server): download_url (manual)"
        ])
    );
    // The named form plans the service it is for.
    let out = geectl_isolated(&dir)
        .args([
            "service",
            "trigger",
            "P",
            "K",
            "--service",
            "format_spec_file",
        ])
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["triggered"], false);
    assert_eq!(value["queued"], false);
    assert_eq!(value["dry_run"], true);
    assert_eq!(value["service"], "format_spec_file");
    assert_eq!(value["code"], serde_json::Value::Null);
    assert_eq!(
        value["plan"],
        serde_json::json!([
            "[dry-run] would: trigger services for P/K (service format_spec_file); skipped (never run on the server): download_url (manual)"
        ])
    );
}

#[test]
fn service_trigger_dry_run_with_absent_instance_alias_plans() {
    // With `--instance` and the alias's credentials configured, a
    // dry-run trigger plans against the flagged instance. The
    // trigger reads the authenticated `_service` listing first,
    // so the alias points at the mock serving it.
    let dir = TempDir::new();
    let addr = serve_routes(&[
        (
            "/source/P/K/_service",
            "<services><service name=\"download_url\" mode=\"manual\"><param name=\"host\">example.com</param></service><service name=\"format_spec_file\"/></services>",
        ),
        (
            "/source/P/K",
            "<directory name=\"K\"><entry name=\"_service\" md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" size=\"1\" mtime=\"1\"/></directory>",
        ),
    ]);
    write_instances_config(&dir, &format!("[instances]\nexample = \"http://{addr}\"\n"));
    let out = geectl_isolated(&dir)
        .args(["--instance", "example", "service", "trigger", "P", "K"])
        .env("GEECTL_OBS_USERNAME_EXAMPLE", "test")
        .env("GEECTL_OBS_PASSWORD_EXAMPLE", "test")
        .env_remove("GEECTL_OBS_APIKEY_EXAMPLE")
        .env_remove("GEECTL_OBS_APIKEY_FILE_EXAMPLE")
        .env_remove("GEECTL_OBS_PASSWORD_FILE_EXAMPLE")
        .env_remove("GEECTL_OBS_SSH_KEY_EXAMPLE")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["dry_run"], true);
    assert_eq!(
        value["plan"],
        serde_json::json!([
            "[dry-run] would: trigger services for P/K; skipped (never run on the server): download_url (manual)"
        ])
    );
}

#[test]
fn service_trigger_dry_run_with_half_set_instance_credentials_fails_with_config_error() {
    // A half-set alias pair fails fast in dry-run too: the flagged
    // instance stays strict whenever anything is configured anywhere.
    let dir = TempDir::new();
    write_instances_config(&dir, "[instances]\nexample = \"https://api.example.org\"\n");
    let out = geectl_isolated(&dir)
        .args(["--instance", "example", "service", "trigger", "P", "K"])
        .env("GEECTL_OBS_USERNAME_EXAMPLE", "alice")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(9));
    assert!(
        out.stdout.is_empty(),
        "stdout must carry no plan on a closed failure: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "config_error");
}

#[test]
fn service_trigger_live_against_closed_port_fails_with_network_error() {
    // `--live` flows through main.rs into the trigger: with
    // credentials set and the base URL on a closed loopback port,
    // the POST fails with a network error instead of silently
    // dry-running.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["--live", "service", "trigger", "P", "K"])
        .env("GEECTL_OBS_URL", "http://127.0.0.1:1")
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "s3cr3t")
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).is_empty());
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "network_error");
}

#[test]
fn service_trigger_dry_run_fails_fast_on_half_set_credentials() {
    // The service group resolves credentials up front: a
    // half-configured pair fails fast before any work, even for a
    // dry-run trigger, which reads no server once credentials
    // resolve.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["service", "trigger", "P", "K"])
        .env("GEECTL_OBS_USERNAME", "alice")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(9));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "config_error");
}

#[test]
fn top_help_lists_the_service_group() {
    let out = geectl().arg("--help").output().unwrap();
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.contains("service"),
        "top --help misses the service group"
    );
}

#[test]
fn gitea_pool_create_invalid_args_fail_fast_without_credentials() {
    // Auth precedes validation: a bad --project, --org,
    // --template, --package or --scmsync-base fails closed (51)
    // in a live run with no token configured, and as InvalidInput
    // once the token resolves.
    let dir = TempDir::new();
    let cases: [&[&str]; 5] = [
        &[
            "--live",
            "gitea",
            "pool-create",
            "foo",
            "--project",
            "!!bad",
            "--title",
            "t",
            "--description",
            "d",
        ],
        &[
            "--live",
            "gitea",
            "pool-create",
            "foo",
            "--project",
            "home:alice",
            "--title",
            "t",
            "--description",
            "d",
            "--org",
            "!!bad",
        ],
        &[
            "--live",
            "gitea",
            "pool-create",
            "foo",
            "--project",
            "home:alice",
            "--title",
            "t",
            "--description",
            "d",
            "--template",
            "not-a-repo",
        ],
        &[
            "--live",
            "gitea",
            "pool-create",
            "!!bad",
            "--project",
            "home:alice",
            "--title",
            "t",
            "--description",
            "d",
        ],
        &[
            "--live",
            "gitea",
            "pool-create",
            "foo",
            "--project",
            "home:alice",
            "--title",
            "t",
            "--description",
            "d",
            "--scmsync-base",
            "https://example.com/with/path",
        ],
    ];
    for args in cases {
        let out = geectl_isolated(&dir).args(args).output().unwrap();
        assert_eq!(out.status.code(), Some(51), "args: {args:?}");
        let value: serde_json::Value =
            serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
        assert_eq!(
            value["error"]["code"], "missing_credentials",
            "args: {args:?}"
        );
        let out = geectl_isolated(&dir)
            .args(args)
            .env("GEECTL_GITEA_TOKEN", "tok-fake")
            .output()
            .unwrap();
        assert!(!out.status.success(), "args: {args:?}");
        assert_eq!(out.status.code(), Some(2), "args: {args:?}");
        let value: serde_json::Value =
            serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
        assert_eq!(value["error"]["code"], "invalid_input", "args: {args:?}");
    }
}

#[test]
fn gitea_pool_create_dry_run_fails_closed_without_credentials() {
    // Auth precedes planning: with no token the dry run fails
    // closed (51) instead of planning; with a token it plans
    // from local data.
    let dir = TempDir::new();
    let args = [
        "gitea",
        "pool-create",
        "foo",
        "--project",
        "home:alice",
        "--title",
        "t",
        "--description",
        "d",
    ];
    let out = geectl_isolated(&dir).args(args).output().unwrap();
    assert_eq!(out.status.code(), Some(51));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    let out = geectl_isolated(&dir)
        .args(args)
        .env("GEECTL_GITEA_TOKEN", "tok-fake")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["package"], "foo");
    assert_eq!(value["project"], "home:alice");
    assert_eq!(value["template"], "pool/new_package");
    assert_eq!(value["org"], "pool");
    assert_eq!(value["git_backed"], false);
    // Three notes without --scmsync-base: the fetch-base note only
    // appears when a base is given.
    assert_eq!(value["plan"].as_array().unwrap().len(), 3);
}

#[test]
fn check_install_conflicts_same_package_fails_fast_without_credentials() {
    // Auth precedes validation: comparing a package with itself
    // fails closed (51) with no credentials configured, and as
    // InvalidInput once credentials resolve.
    let dir = TempDir::new();
    let args = [
        "check",
        "install-conflicts",
        "home:alice",
        "foo",
        "foo",
        "standard",
        "x86_64",
    ];
    let out = geectl_isolated(&dir).args(args).output().unwrap();
    assert_eq!(out.status.code(), Some(51));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    let out = geectl_isolated(&dir)
        .args(args)
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert_eq!(out.status.code(), Some(2));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
}

#[test]
fn request_forward_check_invalid_name_fails_fast_without_credentials() {
    // Auth precedes validation: a bad name from the arguments, or
    // from the batch file, fails closed (51) with no credentials
    // configured, and as InvalidInput once credentials resolve.
    let dir = TempDir::new();
    let args = ["request", "forward-check", "!!bad/foo"];
    let out = geectl_isolated(&dir).args(args).output().unwrap();
    assert_eq!(out.status.code(), Some(51));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    let out = geectl_isolated(&dir)
        .args(args)
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert_eq!(out.status.code(), Some(2));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
    let batch = dir.0.join("batch.txt");
    fs::write(&batch, "!!bad/foo\n").unwrap();
    let batch_args = [
        "request",
        "forward-check",
        "--batch",
        batch.to_str().unwrap(),
    ];
    let out = geectl_isolated(&dir).args(batch_args).output().unwrap();
    assert_eq!(out.status.code(), Some(51));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    let out = geectl_isolated(&dir)
        .args(batch_args)
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert_eq!(out.status.code(), Some(2));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
}

#[test]
fn gitea_help_lists_the_subcommands() {
    let out = geectl().args(["gitea", "--help"]).output().unwrap();
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    for name in [
        "repo-get",
        "repo-list",
        "repo-search",
        "repo-create",
        "repo-delete",
        "repo-fork",
        "pool-create",
        "branch-list",
        "branch-get",
        "branch-head",
        "raw-file",
        "commit-statuses",
        "maintainers",
        "build-comment",
    ] {
        assert!(text.contains(name), "gitea --help misses {name}");
    }
}

#[test]
fn top_help_lists_the_gitea_group() {
    let out = geectl().arg("--help").output().unwrap();
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("gitea"), "top --help misses the gitea group");
}

#[test]
fn pull_request_help_lists_the_subcommands() {
    let out = geectl().args(["pull-request", "--help"]).output().unwrap();
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    for name in [
        "show",
        "diff",
        "search",
        "approve",
        "request-changes",
        "comment",
        "comments",
        "pr-build-status",
        "pr-staging",
        "request-review",
        "cancel-review-request",
        "merge",
        "decline",
        "withdraw",
        "reopen",
        "submit",
    ] {
        assert!(text.contains(name), "pull-request --help misses {name}");
    }
}

#[test]
fn pull_request_search_gitea_skipped_read_back_goes_to_stderr() {
    // A Gitea search item whose read-back 404s is skipped, not
    // fatal: the JSON payload carries it under `skipped_items`
    // and one `skipped: <reference>: <error>` line goes to
    // stderr, never to stdout.
    let issue = r#"{"number": 7, "user": {"login": "alice"}, "title": "change_review_state", "body": "A test PR body.", "labels": [], "state": "open", "pull_request": {"merged": false, "draft": false}, "repository": {"full_name": "alice/foo"}}"#;
    let search_body = format!("[{issue}]");
    let (gitea_addr, _rx) = serve_routes_queued(
        "application/json",
        &[
            (
                "GET",
                "/api/v1/repos/issues/search",
                &[(200, search_body.as_str())],
            ),
            ("GET", "/api/v1/repos/alice/foo/pulls/7", &[(404, "")]),
        ],
    );
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["pull-request", "search", "--backend", "gitea"])
        .env("GEECTL_GITEA_URL", format!("http://{gitea_addr}"))
        .env("GEECTL_GITEA_TOKEN", "test-token")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let value: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap();
    assert_eq!(value["count"], 0);
    assert_eq!(value["pull_requests"].as_array().unwrap().len(), 0);
    let skipped = value["skipped_items"].as_array().unwrap();
    assert_eq!(skipped.len(), 1);
    assert_eq!(skipped[0]["kind"], "not_found");
    assert!(
        !stdout.contains("skipped:"),
        "skipped read-backs are stderr diagnostics, never stdout text:\n{stdout}"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("skipped: gitea:alice/foo#7:"),
        "stderr: {stderr}"
    );
}

#[test]
fn top_help_lists_the_pull_request_group() {
    let out = geectl().arg("--help").output().unwrap();
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.contains("pull-request"),
        "top --help misses the pull-request group"
    );
}

#[test]
fn top_help_lists_the_meta_group() {
    let out = geectl().arg("--help").output().unwrap();
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("meta"), "top --help misses the meta group");
}

#[test]
fn meta_help_lists_the_set_subcommand() {
    let out = geectl().args(["meta", "--help"]).output().unwrap();
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("set"), "meta --help misses set");
}

#[test]
fn meta_set_help_names_the_target_and_field_flags() {
    let out = geectl().args(["meta", "set", "--help"]).output().unwrap();
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    for flag in [
        "--project",
        "--package",
        "--repo",
        "--description",
        "--url",
        "--clear",
        "--from-file",
    ] {
        assert!(text.contains(flag), "meta set --help misses {flag}");
    }
}

#[test]
fn meta_set_obs_dry_run_without_credentials_fails() {
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "meta",
            "set",
            "--project",
            "home:alice",
            "--description",
            "A project",
        ])
        .output()
        .unwrap();
    // A dry-run write reads the current meta to say whether the
    // write would happen, so without credentials the plan fails
    // with missing credentials, like the live path.
    assert_eq!(out.status.code(), Some(51));
    assert!(String::from_utf8_lossy(&out.stdout).is_empty());
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
}

#[test]
fn meta_set_obs_dry_run_with_flagged_instance_fails() {
    // The flagged instance resolves no credentials either: with
    // `[instances] example` configured and no variables anywhere,
    // the dry-run read has nothing to read with, so the plan fails
    // with missing credentials, like the live path.
    let dir = TempDir::new();
    write_instances_config(&dir, "[instances]\nexample = \"https://api.example.org\"\n");
    let out = geectl_isolated(&dir)
        .args([
            "--instance",
            "example",
            "meta",
            "set",
            "--project",
            "home:alice",
            "--description",
            "A project",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(51));
    assert!(String::from_utf8_lossy(&out.stdout).is_empty());
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
}

#[test]
fn meta_set_obs_dry_run_with_flagged_instance_fails_at_construction() {
    // Pins the `meta set` call-site polarity (G3-N1) under
    // authorized-only remote: with the flagged instance and no
    // credentials anywhere, client construction itself refuses
    // with the missing-alias error before any merge read, so the
    // dry-run plan never builds. If the call site built a
    // credential-less client, the failure would land at the merge
    // read instead, so this test fails on a regression of either
    // `meta set` call site.
    let dir = TempDir::new();
    write_instances_config(&dir, "[instances]\nexample = \"https://api.example.org\"\n");
    let out = geectl_isolated(&dir)
        .args([
            "--instance",
            "example",
            "meta",
            "set",
            "--project",
            "home:alice",
            "--description",
            "A project",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(51));
    assert!(String::from_utf8_lossy(&out.stdout).is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    let value: serde_json::Value = serde_json::from_str(stderr.trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    assert!(
        stderr.contains("no credentials configured for instance"),
        "dry-run meta set with a flagged instance must fail at client construction, got: {stderr}"
    );
    assert!(
        !stderr.contains("cannot set meta on an OBS project without OBS credentials"),
        "dry-run meta set must not fail at the merge read, got: {stderr}"
    );
}

#[test]
fn meta_set_from_file_dry_run_with_flagged_instance_fails_at_construction() {
    // Pins the `meta set --from-file` call-site polarity (G3-N1)
    // under authorized-only remote: with the flagged instance and
    // no credentials anywhere, client construction itself refuses
    // with the missing-alias error before any write, so the
    // dry-run plan never builds. If the call site built a
    // credential-less client, the failure would land at the write
    // prelude instead, so this test fails on a regression of the
    // from-file call site.
    let dir = TempDir::new();
    let file = dir.0.join("meta.json");
    fs::write(
        &file,
        r#"{"name": "home:alice", "title": "Alice",
        "description": "Whole description", "url": "https://example.org/whole",
        "scmsync": null, "devel": null,
        "persons": [], "groups": [], "repositories": []}"#,
    )
    .unwrap();
    write_instances_config(&dir, "[instances]\nexample = \"https://api.example.org\"\n");
    let out = geectl_isolated(&dir)
        .args([
            "--instance",
            "example",
            "meta",
            "set",
            "--project",
            "home:alice",
            "--from-file",
            file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(51));
    assert!(String::from_utf8_lossy(&out.stdout).is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    let value: serde_json::Value = serde_json::from_str(stderr.trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    assert!(
        stderr.contains("no credentials configured for instance"),
        "dry-run meta set --from-file with a flagged instance must fail at client construction, got: {stderr}"
    );
    assert!(
        !stderr.contains("cannot set project meta without OBS credentials"),
        "dry-run meta set --from-file must not fail at the write prelude, got: {stderr}"
    );
}

#[test]
fn meta_set_obs_dry_run_with_half_set_instance_credentials_fails_with_config_error() {
    // A half-set alias pair fails fast in dry-run too: the flagged
    // instance stays strict whenever anything is configured anywhere.
    let dir = TempDir::new();
    write_instances_config(&dir, "[instances]\nexample = \"https://api.example.org\"\n");
    let out = geectl_isolated(&dir)
        .args([
            "--instance",
            "example",
            "meta",
            "set",
            "--project",
            "home:alice",
            "--description",
            "A project",
        ])
        .env("GEECTL_OBS_USERNAME_EXAMPLE", "alice")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(9));
    assert!(
        out.stdout.is_empty(),
        "stdout must carry no plan on a closed failure: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "config_error");
}

#[test]
fn meta_set_obs_dry_run_with_unknown_instance_fails_closed() {
    // An unknown alias fails closed in dry-run: no plan, a
    // configuration error, exit 9.
    let dir = TempDir::new();
    write_instances_config(&dir, "[instances]\nexample = \"https://api.example.org\"\n");
    let out = geectl_isolated(&dir)
        .args([
            "--instance",
            "missing",
            "meta",
            "set",
            "--project",
            "home:alice",
            "--description",
            "A project",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(9));
    assert!(
        out.stdout.is_empty(),
        "stdout must carry no plan on a closed failure: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "config_error");
}

#[test]
fn request_accept_dry_run_with_absent_instance_alias_fails_closed() {
    // With `--instance` and no variables set for the alias, a
    // dry-run state change fails closed: authorized-only remote
    // builds the flagged instance's client first, so the missing
    // alias credentials refuse the call before any planning.
    let dir = TempDir::new();
    write_instances_config(&dir, "[instances]\nexample = \"https://api.example.org\"\n");
    let out = geectl_isolated(&dir)
        .args(["--instance", "example", "request", "accept", "42"])
        .env_remove("GEECTL_OBS_USERNAME_EXAMPLE")
        .env_remove("GEECTL_OBS_PASSWORD_EXAMPLE")
        .env_remove("GEECTL_OBS_APIKEY_EXAMPLE")
        .env_remove("GEECTL_OBS_APIKEY_FILE_EXAMPLE")
        .env_remove("GEECTL_OBS_PASSWORD_FILE_EXAMPLE")
        .env_remove("GEECTL_OBS_SSH_KEY_EXAMPLE")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(51));
    assert!(
        out.stdout.is_empty(),
        "stdout must carry no plan on a closed failure: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("GEECTL_OBS_APIKEY_EXAMPLE"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn request_show_dry_run_with_absent_instance_alias_fails_closed() {
    // A read always resolves strictly, in dry-run too: it executes
    // immediately, so a dry-run read with no credentials for the
    // flagged alias fails closed naming the alias's variables,
    // like the live read.
    let dir = TempDir::new();
    write_instances_config(&dir, "[instances]\nexample = \"https://api.example.org\"\n");
    let out = geectl_isolated(&dir)
        .args(["--instance", "example", "request", "show", "42"])
        .env_remove("GEECTL_OBS_USERNAME_EXAMPLE")
        .env_remove("GEECTL_OBS_PASSWORD_EXAMPLE")
        .env_remove("GEECTL_OBS_APIKEY_EXAMPLE")
        .env_remove("GEECTL_OBS_APIKEY_FILE_EXAMPLE")
        .env_remove("GEECTL_OBS_PASSWORD_FILE_EXAMPLE")
        .env_remove("GEECTL_OBS_SSH_KEY_EXAMPLE")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(51));
    assert!(
        out.stdout.is_empty(),
        "stdout must carry no plan on a closed failure: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("GEECTL_OBS_APIKEY_EXAMPLE"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn request_try_change_state_dry_run_with_absent_instance_alias_fails_closed() {
    // The credential gate runs before the read, so it stays strict
    // in dry-run too: with no credentials for the flagged alias it
    // fails closed naming the alias's variables instead of planning
    // anonymously.
    let dir = TempDir::new();
    write_instances_config(&dir, "[instances]\nexample = \"https://api.example.org\"\n");
    let out = geectl_isolated(&dir)
        .args([
            "--instance",
            "example",
            "request",
            "try-change-state",
            "42",
            "accepted",
        ])
        .env_remove("GEECTL_OBS_USERNAME_EXAMPLE")
        .env_remove("GEECTL_OBS_PASSWORD_EXAMPLE")
        .env_remove("GEECTL_OBS_APIKEY_EXAMPLE")
        .env_remove("GEECTL_OBS_APIKEY_FILE_EXAMPLE")
        .env_remove("GEECTL_OBS_PASSWORD_FILE_EXAMPLE")
        .env_remove("GEECTL_OBS_SSH_KEY_EXAMPLE")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(51));
    assert!(
        out.stdout.is_empty(),
        "stdout must carry no plan on a closed failure: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("GEECTL_OBS_APIKEY_EXAMPLE"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn service_list_dry_run_with_absent_instance_alias_fails_closed() {
    // A service listing is a read: it executes immediately, so it
    // stays strict in dry-run too — with no credentials for the
    // flagged alias it fails closed naming the alias's variables.
    let dir = TempDir::new();
    write_instances_config(&dir, "[instances]\nexample = \"https://api.example.org\"\n");
    let out = geectl_isolated(&dir)
        .args(["--instance", "example", "service", "list", "foo", "bar"])
        .env_remove("GEECTL_OBS_USERNAME_EXAMPLE")
        .env_remove("GEECTL_OBS_PASSWORD_EXAMPLE")
        .env_remove("GEECTL_OBS_APIKEY_EXAMPLE")
        .env_remove("GEECTL_OBS_APIKEY_FILE_EXAMPLE")
        .env_remove("GEECTL_OBS_PASSWORD_FILE_EXAMPLE")
        .env_remove("GEECTL_OBS_SSH_KEY_EXAMPLE")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(51));
    assert!(
        out.stdout.is_empty(),
        "stdout must carry no plan on a closed failure: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("GEECTL_OBS_APIKEY_EXAMPLE"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn request_file_factory_target_dry_run_with_absent_instance_alias_fails_closed() {
    // A Factory filing verifies the recorded devel first, so it
    // reads before it plans: with no credentials for the flagged
    // alias the dry run fails closed naming the alias's variables.
    let dir = TempDir::new();
    write_instances_config(&dir, "[instances]\nexample = \"https://api.example.org\"\n");
    let out = geectl_isolated(&dir)
        .args([
            "--instance",
            "example",
            "request",
            "file",
            "--source-project",
            "science",
            "--source-package",
            "gsl",
            "--target-project",
            "openSUSE:Factory",
            "--target-package",
            "gsl",
            "--description",
            "Update gsl to 2.0",
            "--changes-entry",
            "- Update to version 2.0.",
        ])
        .env_remove("GEECTL_OBS_USERNAME_EXAMPLE")
        .env_remove("GEECTL_OBS_PASSWORD_EXAMPLE")
        .env_remove("GEECTL_OBS_APIKEY_EXAMPLE")
        .env_remove("GEECTL_OBS_APIKEY_FILE_EXAMPLE")
        .env_remove("GEECTL_OBS_PASSWORD_FILE_EXAMPLE")
        .env_remove("GEECTL_OBS_SSH_KEY_EXAMPLE")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(51));
    assert!(
        out.stdout.is_empty(),
        "stdout must carry no plan on a closed failure: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("GEECTL_OBS_APIKEY_EXAMPLE"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn request_file_non_factory_target_dry_run_with_absent_instance_alias_fails_closed() {
    // A filing to a devel target verifies the recorded devel
    // first, so it reads before it plans: with no credentials for
    // the flagged alias the dry run fails closed naming the
    // alias's variables.
    let dir = TempDir::new();
    write_instances_config(&dir, "[instances]\nexample = \"https://api.example.org\"\n");
    // A non-home source opts out of cleanup: the alias
    // credentials, not the source-update value, are what this test
    // exercises.
    let out = geectl_isolated(&dir)
        .args([
            "--instance",
            "example",
            "request",
            "file",
            "--source-project",
            "science",
            "--source-package",
            "gsl",
            "--target-project",
            "devel:languages:python",
            "--target-package",
            "gsl",
            "--description",
            "Update gsl to 2.0",
            "--changes-entry",
            "- Update to version 2.0.",
            "--without-cleanup",
        ])
        .env_remove("GEECTL_OBS_USERNAME_EXAMPLE")
        .env_remove("GEECTL_OBS_PASSWORD_EXAMPLE")
        .env_remove("GEECTL_OBS_APIKEY_EXAMPLE")
        .env_remove("GEECTL_OBS_APIKEY_FILE_EXAMPLE")
        .env_remove("GEECTL_OBS_PASSWORD_FILE_EXAMPLE")
        .env_remove("GEECTL_OBS_SSH_KEY_EXAMPLE")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(51));
    assert!(
        out.stdout.is_empty(),
        "stdout must carry no plan on a closed failure: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("GEECTL_OBS_APIKEY_EXAMPLE"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn gitea_cleanup_forks_dry_run_with_absent_instance_alias_fails_closed() {
    // The Gitea half's token gate fires at client construction,
    // before the OBS half runs: with no token for the flagged
    // alias it fails closed naming the alias's token variables
    // instead of listing anonymously.
    let dir = TempDir::new();
    write_instances_config(&dir, "[instances]\nexample = \"https://api.example.org\"\n");
    let out = geectl_isolated(&dir)
        .args(["--instance", "example", "gitea", "cleanup-forks"])
        .env_remove("GEECTL_OBS_USERNAME_EXAMPLE")
        .env_remove("GEECTL_OBS_PASSWORD_EXAMPLE")
        .env_remove("GEECTL_OBS_APIKEY_EXAMPLE")
        .env_remove("GEECTL_OBS_APIKEY_FILE_EXAMPLE")
        .env_remove("GEECTL_OBS_PASSWORD_FILE_EXAMPLE")
        .env_remove("GEECTL_OBS_SSH_KEY_EXAMPLE")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(51));
    assert!(
        out.stdout.is_empty(),
        "stdout must carry no plan on a closed failure: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("GEECTL_GITEA_TOKEN_EXAMPLE"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn pull_request_comment_obs_dry_run_with_absent_instance_alias_plans() {
    // With `--instance` and the alias's credentials configured, a
    // dry-run OBS act plans against the flagged instance.
    let dir = TempDir::new();
    write_instances_config(&dir, "[instances]\nexample = \"https://api.example.org\"\n");
    let out = geectl_isolated(&dir)
        .args([
            "--instance",
            "example",
            "pull-request",
            "comment",
            "--comment",
            "noted",
            "obs:42",
        ])
        .env("GEECTL_OBS_USERNAME_EXAMPLE", "test")
        .env("GEECTL_OBS_PASSWORD_EXAMPLE", "test")
        .env_remove("GEECTL_OBS_APIKEY_EXAMPLE")
        .env_remove("GEECTL_OBS_APIKEY_FILE_EXAMPLE")
        .env_remove("GEECTL_OBS_PASSWORD_FILE_EXAMPLE")
        .env_remove("GEECTL_OBS_SSH_KEY_EXAMPLE")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["dry_run"], true);
}

#[test]
fn pull_request_submit_gitea_dry_run_with_absent_instance_alias_plans() {
    // With `--instance` and the alias's token set, a dry-run
    // Gitea submit plans against the flagged instance.
    let dir = TempDir::new();
    write_instances_config(&dir, "[instances]\nexample = \"https://api.example.org\"\n");
    let checkout = git_submit_checkout(&dir);
    let addr = serve_gitea_submit(
        &[("/api/v1/repos/owner/repo", SUBMIT_FORK_REPO_JSON)],
        &["main"],
    );
    let origin = format!("http://{addr}/owner/repo");
    git_in(
        &checkout,
        &["config", "--local", "remote.origin.url", origin.as_str()],
    );
    let out = geectl_isolated(&dir)
        .current_dir(&checkout)
        .args([
            "--instance",
            "example",
            "pull-request",
            "submit",
            "--base",
            "main",
            "--title",
            "Update foo",
        ])
        .env("GEECTL_GITEA_URL", format!("http://{addr}"))
        .env("GEECTL_GITEA_TOKEN_EXAMPLE", "test-token")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["dry_run"], true);
    assert_eq!(
        value["plan"][0],
        "[dry-run] would: create pull request in pool/repo from owner:main to main"
    );
}

#[test]
fn branch_package_dry_run_with_absent_instance_alias_plans() {
    // With `--instance` and no variables set for the alias, a
    // dry-run branch fails closed: the flagged instance resolves
    // strictly, so a missing credential for it is MissingCredentials
    // (exit 51) before any plan is produced.
    let dir = TempDir::new();
    write_instances_config(&dir, "[instances]\nexample = \"https://api.example.org\"\n");
    let out = geectl_isolated(&dir)
        .args([
            "--instance",
            "example",
            "branch",
            "branch-package",
            "--project",
            "test:factory",
            "--package",
            "foo",
        ])
        .env_remove("GEECTL_OBS_USERNAME_EXAMPLE")
        .env_remove("GEECTL_OBS_PASSWORD_EXAMPLE")
        .env_remove("GEECTL_OBS_APIKEY_EXAMPLE")
        .env_remove("GEECTL_OBS_APIKEY_FILE_EXAMPLE")
        .env_remove("GEECTL_OBS_PASSWORD_FILE_EXAMPLE")
        .env_remove("GEECTL_OBS_SSH_KEY_EXAMPLE")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(51));
    assert!(
        out.stdout.is_empty(),
        "stdout must carry no plan on a closed failure: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    assert_eq!(
        value["error"]["context"],
        "no credentials configured for instance \"example\"; set GEECTL_OBS_USERNAME_EXAMPLE and GEECTL_OBS_SSH_KEY_EXAMPLE (SSH Signature, preferred); or GEECTL_OBS_USERNAME_EXAMPLE and GEECTL_OBS_PASSWORD_EXAMPLE (or GEECTL_OBS_PASSWORD_FILE_EXAMPLE) (Basic, fallback only); (GEECTL_OBS_APIKEY_EXAMPLE (or GEECTL_OBS_APIKEY_FILE_EXAMPLE) Bearer only on instances supporting it)"
    );
}

#[test]
fn maintenance_branch_dry_run_with_absent_instance_alias_plans() {
    // With `--instance` and no variables set for the alias, a
    // dry-run maintenance branch fails closed: the flagged
    // instance resolves strictly, so a missing credential for it
    // is MissingCredentials (exit 51) before any plan is produced.
    let dir = TempDir::new();
    write_instances_config(&dir, "[instances]\nexample = \"https://api.example.org\"\n");
    let out = geectl_isolated(&dir)
        .args([
            "--instance",
            "example",
            "maintenance",
            "maintenance-branch",
            "--package",
            "foo",
        ])
        .env_remove("GEECTL_OBS_USERNAME_EXAMPLE")
        .env_remove("GEECTL_OBS_PASSWORD_EXAMPLE")
        .env_remove("GEECTL_OBS_APIKEY_EXAMPLE")
        .env_remove("GEECTL_OBS_APIKEY_FILE_EXAMPLE")
        .env_remove("GEECTL_OBS_PASSWORD_FILE_EXAMPLE")
        .env_remove("GEECTL_OBS_SSH_KEY_EXAMPLE")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(51));
    assert!(
        out.stdout.is_empty(),
        "stdout must carry no plan on a closed failure: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    assert_eq!(
        value["error"]["context"],
        "no credentials configured for instance \"example\"; set GEECTL_OBS_USERNAME_EXAMPLE and GEECTL_OBS_SSH_KEY_EXAMPLE (SSH Signature, preferred); or GEECTL_OBS_USERNAME_EXAMPLE and GEECTL_OBS_PASSWORD_EXAMPLE (or GEECTL_OBS_PASSWORD_FILE_EXAMPLE) (Basic, fallback only); (GEECTL_OBS_APIKEY_EXAMPLE (or GEECTL_OBS_APIKEY_FILE_EXAMPLE) Bearer only on instances supporting it)"
    );
}

#[test]
fn prjconf_clean_dry_run_with_absent_instance_alias_fails_closed() {
    // Clean reads the config first — the strict credential
    // resolution runs before any read — so a dry-run clean with no
    // credentials for the
    // flagged alias fails closed instead of planning. The gate does
    // not apply here: there is no plan to unlock.
    let dir = TempDir::new();
    write_instances_config(&dir, "[instances]\nexample = \"https://api.example.org\"\n");
    let out = geectl_isolated(&dir)
        .args(["--instance", "example", "prjconf", "clean", "home:alice"])
        .env_remove("GEECTL_OBS_USERNAME_EXAMPLE")
        .env_remove("GEECTL_OBS_PASSWORD_EXAMPLE")
        .env_remove("GEECTL_OBS_APIKEY_EXAMPLE")
        .env_remove("GEECTL_OBS_APIKEY_FILE_EXAMPLE")
        .env_remove("GEECTL_OBS_PASSWORD_FILE_EXAMPLE")
        .env_remove("GEECTL_OBS_SSH_KEY_EXAMPLE")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(51));
    assert!(
        out.stdout.is_empty(),
        "stdout must carry no plan on a closed failure: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
}

#[test]
fn request_accept_dry_run_with_half_set_instance_credentials_fails_with_config_error() {
    // A half-set alias pair fails fast in dry-run too: the flagged
    // instance stays strict whenever anything is configured anywhere.
    let dir = TempDir::new();
    write_instances_config(&dir, "[instances]\nexample = \"https://api.example.org\"\n");
    let out = geectl_isolated(&dir)
        .args(["--instance", "example", "request", "accept", "42"])
        .env("GEECTL_OBS_USERNAME_EXAMPLE", "alice")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(9));
    assert!(
        out.stdout.is_empty(),
        "stdout must carry no plan on a closed failure: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "config_error");
}

#[test]
fn pull_request_comment_obs_dry_run_with_half_set_instance_credentials_fails_with_config_error() {
    // A half-set alias pair fails fast in dry-run too: the flagged
    // instance stays strict whenever anything is configured anywhere.
    let dir = TempDir::new();
    write_instances_config(&dir, "[instances]\nexample = \"https://api.example.org\"\n");
    let out = geectl_isolated(&dir)
        .args([
            "--instance",
            "example",
            "pull-request",
            "comment",
            "--comment",
            "noted",
            "obs:42",
        ])
        .env("GEECTL_OBS_USERNAME_EXAMPLE", "alice")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(9));
    assert!(
        out.stdout.is_empty(),
        "stdout must carry no plan on a closed failure: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "config_error");
}

#[test]
fn branch_package_dry_run_with_half_set_instance_credentials_fails_with_config_error() {
    // A half-set alias pair fails fast in dry-run too: the flagged
    // instance stays strict whenever anything is configured anywhere.
    let dir = TempDir::new();
    write_instances_config(&dir, "[instances]\nexample = \"https://api.example.org\"\n");
    let out = geectl_isolated(&dir)
        .args([
            "--instance",
            "example",
            "branch",
            "branch-package",
            "--project",
            "test:factory",
            "--package",
            "foo",
        ])
        .env("GEECTL_OBS_USERNAME_EXAMPLE", "alice")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(9));
    assert!(
        out.stdout.is_empty(),
        "stdout must carry no plan on a closed failure: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "config_error");
}

#[test]
fn maintenance_branch_dry_run_with_half_set_instance_credentials_fails_with_config_error() {
    // A half-set alias pair fails fast in dry-run too: the flagged
    // instance stays strict whenever anything is configured anywhere.
    let dir = TempDir::new();
    write_instances_config(&dir, "[instances]\nexample = \"https://api.example.org\"\n");
    let out = geectl_isolated(&dir)
        .args([
            "--instance",
            "example",
            "maintenance",
            "maintenance-branch",
            "--package",
            "foo",
        ])
        .env("GEECTL_OBS_USERNAME_EXAMPLE", "alice")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(9));
    assert!(
        out.stdout.is_empty(),
        "stdout must carry no plan on a closed failure: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "config_error");
}

#[test]
fn maintenance_branch_obs_flag_fails_closed_without_credentials() {
    // Auth precedes validation: the other-arm flag refuses
    // after the OBS client resolves, so with no credentials the
    // run fails closed (51); with credentials it refuses as
    // unsupported for the backend.
    let dir = TempDir::new();
    let args = [
        "maintenance",
        "maintenance-branch",
        "--package",
        "foo",
        "--backend",
        "obs",
        "--release",
        "leap-16.0",
    ];
    let out = geectl_isolated(&dir).args(args).output().unwrap();
    assert_eq!(out.status.code(), Some(51));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    let out = geectl_isolated(&dir)
        .args(args)
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(38));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "unsupported_flag_for_backend");
}

#[test]
fn maintenance_branch_version_with_live_fails_closed_without_credentials() {
    // Auth precedes validation: the --version/--live refusal
    // runs after the OBS client resolves, so with no credentials
    // the run fails closed (51); with credentials it fails as
    // InvalidInput.
    let dir = TempDir::new();
    let args = [
        "maintenance",
        "maintenance-branch",
        "--package",
        "foo",
        "--version",
        "--live",
    ];
    let out = geectl_isolated(&dir).args(args).output().unwrap();
    assert_eq!(out.status.code(), Some(51));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    let out = geectl_isolated(&dir)
        .args(args)
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
}

#[test]
fn maintenance_branch_gitea_flag_fails_closed_without_credentials() {
    // Auth precedes validation: the other-arm flag refuses
    // after both clients resolve, so with no credentials the
    // run fails closed (51); with credentials it refuses as
    // unsupported for the backend.
    let dir = TempDir::new();
    let args = [
        "maintenance",
        "maintenance-branch",
        "--package",
        "foo",
        "--backend",
        "gitea",
        "--release",
        "leap-16.0",
        "--attribute",
        "OBS:Maintained",
    ];
    let out = geectl_isolated(&dir).args(args).output().unwrap();
    assert_eq!(out.status.code(), Some(51));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    let out = geectl_isolated(&dir)
        .args(args)
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .env("GEECTL_GITEA_TOKEN", "tok-fake")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(38));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "unsupported_flag_for_backend");
}

#[test]
fn maintenance_branch_gitea_missing_release_fails_closed_without_credentials() {
    // Auth precedes validation: the required --release check
    // runs after both clients resolve, so with no credentials
    // the run fails closed (51); with credentials the missing
    // flag fails as InvalidInput.
    let dir = TempDir::new();
    let args = [
        "maintenance",
        "maintenance-branch",
        "--package",
        "foo",
        "--backend",
        "gitea",
    ];
    let out = geectl_isolated(&dir).args(args).output().unwrap();
    assert_eq!(out.status.code(), Some(51));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    let out = geectl_isolated(&dir)
        .args(args)
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .env("GEECTL_GITEA_TOKEN", "tok-fake")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
}

#[test]
fn maintenance_submit_missing_flags_fails_closed_without_credentials() {
    // Auth precedes validation: the filing builds after the
    // arm's client resolves, so with no credentials the run
    // fails closed (51); with credentials the missing flag
    // fails as InvalidInput.
    let dir = TempDir::new();
    let args = ["maintenance", "submit", "--backend", "obs"];
    let out = geectl_isolated(&dir).args(args).output().unwrap();
    assert_eq!(out.status.code(), Some(51));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    let out = geectl_isolated(&dir)
        .args(args)
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
}

#[test]
fn meta_set_from_file_dry_run() {
    // The unified leaf writes a whole OBS project meta from the
    // typed JSON file: description and URL come from the file, and
    // the plan names the file. The dry-run plan needs credentials
    // like the live write: the test sets them so the plan exercises
    // the credentialed path. The dry run reads the current meta,
    // so the mock serves one the file differs from.
    let dir = TempDir::new();
    let addr = serve_routes(&[(
        "/source/home:alice/_meta",
        "<project name=\"home:alice\"><title>Old title</title><description>Old description</description></project>",
    )]);
    let file = dir.0.join("meta.json");
    fs::write(
        &file,
        r#"{"name": "home:alice", "title": "Alice",
        "description": "Whole description", "url": "https://example.org/whole",
        "scmsync": null, "devel": null,
        "persons": [], "groups": [], "repositories": []}"#,
    )
    .unwrap();
    let out = geectl_isolated(&dir)
        .args([
            "meta",
            "set",
            "--project",
            "home:alice",
            "--from-file",
            file.to_str().unwrap(),
        ])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "secret")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["dry_run"], true);
    assert_eq!(value["backend"], "obs");
    assert_eq!(value["project"], "home:alice");
    assert_eq!(value["description"], "Whole description");
    assert_eq!(value["url"], "https://example.org/whole");
    assert_eq!(
        value["fields"],
        serde_json::json!([format!("from-file: {}", file.display())])
    );
    assert_eq!(
        value["plan"],
        serde_json::json!(["[dry-run] would: set project meta of home:alice"])
    );
}

#[test]
fn meta_set_from_file_refuses_a_gitea_target() {
    // Auth precedes validation: the Gitea client resolves before
    // the whole-file refusal, so with no token the run fails
    // closed (51); with a token the flag refuses as InvalidInput,
    // naming the missing Gitea concept.
    let dir = TempDir::new();
    let file = dir.0.join("meta.json");
    fs::write(
        &file,
        r#"{"name": "home:alice", "title": "Alice",
        "description": "Whole description", "url": null,
        "scmsync": null, "devel": null,
        "persons": [], "groups": [], "repositories": []}"#,
    )
    .unwrap();
    let args = [
        "meta",
        "set",
        "--repo",
        "pool/systemd",
        "--from-file",
        file.to_str().unwrap(),
    ];
    let out = geectl_isolated(&dir).args(args).output().unwrap();
    assert_eq!(out.status.code(), Some(51));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    let out = geectl_isolated(&dir)
        .args(args)
        .env("GEECTL_GITEA_TOKEN", "tok-fake")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
    assert!(
        value["error"]["context"]
            .as_str()
            .unwrap()
            .contains("no whole-file meta concept"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn meta_set_malformed_repo_fails_closed_without_token() {
    // Auth precedes validation: the --repo value parses inside
    // the Gitea arm, after the client resolves, so with no token
    // the run fails closed (51); with a token the malformed repo
    // fails as InvalidInput.
    let dir = TempDir::new();
    let args = [
        "meta",
        "set",
        "--repo",
        "pool",
        "--description",
        "New description",
    ];
    let out = geectl_isolated(&dir).args(args).output().unwrap();
    assert_eq!(out.status.code(), Some(51));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    let out = geectl_isolated(&dir)
        .args(args)
        .env("GEECTL_GITEA_TOKEN", "tok-fake")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
}

#[test]
fn meta_set_from_file_conflicts_with_description() {
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "meta",
            "set",
            "--project",
            "home:alice",
            "--from-file",
            "meta.json",
            "--description",
            "New description",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
}

#[test]
fn top_help_lists_the_working_copy_leaves() {
    let out = geectl().arg("--help").output().unwrap();
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    for name in [
        "checkout",
        "checkout-pr",
        "update",
        "status",
        "diff",
        "add",
        "rm",
        "addremove",
        "import-srcpkg",
        "commit",
        "pull",
        "resolve",
    ] {
        assert!(text.contains(name), "top --help misses {name}");
    }
}

#[test]
fn checkout_pr_help_names_the_reference() {
    let out = geectl().args(["checkout-pr", "--help"]).output().unwrap();
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.contains("gitea:"),
        "checkout-pr --help misses the handle form"
    );
}

#[test]
fn update_help_names_continue_and_abort() {
    let out = geectl().args(["update", "--help"]).output().unwrap();
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.contains("--continue"),
        "update --help misses --continue"
    );
    assert!(
        text.contains("Continue a stopped rebase"),
        "update --help misses the --continue description"
    );
    assert!(text.contains("--abort"), "update --help misses --abort");
    assert!(
        text.contains("Abandon a stopped rebase"),
        "update --help misses the --abort description"
    );
}

#[test]
fn checkout_pr_dry_run_without_credentials_fails_closed() {
    // Auth precedes planning: with no token the dry run fails
    // closed (51) instead of planning; with a token it clones
    // nothing and the plan names the reference and the target.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["checkout-pr", "gitea:alice/foo#7"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(51));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    let out = geectl_isolated(&dir)
        .args(["checkout-pr", "gitea:alice/foo#7"])
        .env("GEECTL_GITEA_TOKEN", "tok-fake")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["reference"], "gitea:alice/foo#7");
    assert_eq!(value["project"], "alice");
    assert_eq!(value["package"], "foo");
    assert_eq!(value["dry_run"], true);
    let target = value["dir"].as_str().unwrap();
    let suffix = format!("alice{}foo", std::path::MAIN_SEPARATOR);
    assert!(target.ends_with(&suffix), "dir: {target}");
    let plan_line = format!("[dry-run] would: check out gitea:alice/foo#7 into {target}");
    assert_eq!(value["plan"][0].as_str(), Some(plan_line.as_str()));
}

#[test]
fn checkout_pr_dry_run_refuses_an_existing_target() {
    // Auth precedes the target check: with no token the dry run
    // fails closed (51); with a token the existing target refuses
    // as InvalidInput.
    let dir = TempDir::new();
    let target = dir.0.join("alice").join("foo");
    std::fs::create_dir_all(&target).unwrap();
    let out = geectl_isolated(&dir)
        .current_dir(&dir.0)
        .args(["checkout-pr", "gitea:alice/foo#7"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(51));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    let out = geectl_isolated(&dir)
        .current_dir(&dir.0)
        .args(["checkout-pr", "gitea:alice/foo#7"])
        .env("GEECTL_GITEA_TOKEN", "tok-fake")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stdout).is_empty());
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
    assert!(
        value["error"]["context"]
            .as_str()
            .unwrap()
            .contains("checkout target already exists"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn checkout_pr_text_dry_run_prints_the_header_and_the_plan() {
    // Auth precedes planning: with no token the dry run fails
    // closed (51); with a token the text names the reference and
    // the plan.
    let dir = TempDir::new();
    let args = ["--format", "text", "checkout-pr", "gitea:alice/foo#7"];
    let out = geectl_isolated(&dir).args(args).output().unwrap();
    assert_eq!(out.status.code(), Some(51));
    // Text format renders the error as plain text, not JSON:
    // the code is not printed, only the message.
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("no Gitea token configured"),
        "stderr: {stderr}"
    );
    let out = geectl_isolated(&dir)
        .args(args)
        .env("GEECTL_GITEA_TOKEN", "tok-fake")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("pull request: gitea:alice/foo#7"));
    assert!(text.contains("dry_run: true"));
    assert!(text.contains("dry-run: would check out gitea:alice/foo#7 into "));
}

#[test]
fn checkout_pr_obs_reference_fails_without_credentials() {
    // Auth precedes the backend refusal: with no token the dry
    // run fails closed (51); with a token the OBS arm refuses
    // as unsupported for the backend.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["checkout-pr", "obs:123"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(51));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    let out = geectl_isolated(&dir)
        .args(["checkout-pr", "obs:123"])
        .env("GEECTL_GITEA_TOKEN", "tok-fake")
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert_eq!(out.status.code(), Some(38));
    assert!(String::from_utf8_lossy(&out.stdout).is_empty());
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "unsupported_flag_for_backend");
    // The detail is in "context"; "message" is the generic kind text.
    assert!(
        value["error"]["context"]
            .as_str()
            .unwrap()
            .contains("is an OBS submit request"),
        "context: {}",
        value["error"]["context"]
    );
}

#[test]
fn checkout_invalid_rev_fails_fast_without_credentials() {
    // Auth precedes validation: a bad --rev fails closed (51)
    // with no credentials configured, and as InvalidInput once
    // credentials resolve.
    let dir = TempDir::new();
    let args = ["checkout", "home:alice", "foo", "--rev", "not-a-rev"];
    let out = geectl_isolated(&dir).args(args).output().unwrap();
    assert_eq!(out.status.code(), Some(51));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    let out = geectl_isolated(&dir)
        .args(args)
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert_eq!(out.status.code(), Some(2));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
}

#[test]
fn checkout_pr_invalid_handle_fails() {
    // Auth precedes the handle parse: with no token the run fails
    // closed (51); with a token the malformed handle fails as
    // InvalidInput.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["checkout-pr", "nonsense"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(51));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    let out = geectl_isolated(&dir)
        .args(["checkout-pr", "nonsense"])
        .env("GEECTL_GITEA_TOKEN", "tok-fake")
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert_eq!(out.status.code(), Some(2));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
    // The detail is in "context"; "message" is the generic kind text.
    assert!(
        value["error"]["context"]
            .as_str()
            .unwrap()
            .contains("invalid pull-request handle"),
        "context: {}",
        value["error"]["context"]
    );
}

#[test]
fn pull_request_merge_obs_dry_run_with_credentials_plans() {
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["pull-request", "merge", "obs:123"])
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    // A dry-run merge plans with its arm's credentials; the
    // cleanup leg reads the request with them and reports a
    // read failure in its cleanup section instead of failing
    // the merge.
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["dry_run"], true);
    assert_eq!(
        value["plan"][0],
        "[dry-run] would: change state of submit request 123 to accepted (unverified: dry-run does not read the request back)"
    );
    assert_eq!(
        value["plan"][1],
        "[dry-run] would: forward request 123 after merge"
    );
    // The cleanup read runs against the real OBS host here, so
    // its failure wording depends on the sandbox (a 401 with
    // network access, a network error without): pin only that
    // the cleanup ran and reports a read failure, not the old
    // no-credentials refusal.
    let cleanup_error = value["cleanup"]["error"].as_str().unwrap();
    assert!(
        !cleanup_error.is_empty() && !cleanup_error.contains("without OBS credentials"),
        "cleanup: {}",
        value["cleanup"]
    );
}

#[test]
fn pull_request_merge_obs_text_dry_run_with_credentials_plans() {
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["--format", "text", "pull-request", "merge", "obs:123"])
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    // A dry-run merge plans with its arm's credentials; in text
    // mode the plan renders as the one-line summary, with the
    // cleanup leg noting it did not run.
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "dry-run: would merge obs:123; branch cleanup not run; would forward after merge"
    );
}

#[test]
fn pull_request_merge_obs_dry_run_forward_message_names_the_changes_entry() {
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["pull-request", "merge", "obs:123", "-m", "- custom entry"])
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "test-password")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert!(
        value["plan"].as_array().unwrap().iter().any(|line| line
            .as_str()
            .unwrap_or("")
            .contains("[dry-run] would: forward request 123 after merge with changes entry: - custom entry")),
        "plan: {}",
        value["plan"]
    );
}

#[test]
fn pull_request_merge_obs_live_without_credentials_fails_with_missing_credentials_error() {
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["--live", "pull-request", "merge", "obs:123"])
        .output()
        .unwrap();
    // MissingCredentials exits 51; a live merge needs OBS Basic
    // credentials and fails loudly without them.
    assert_eq!(out.status.code(), Some(51));
    assert!(String::from_utf8_lossy(&out.stdout).is_empty());
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    assert!(
        value["error"]["context"]
            .as_str()
            .unwrap()
            .contains("GEECTL_OBS_USERNAME")
    );
}

#[test]
fn pull_request_merge_gitea_dry_run_with_token_prints_plan() {
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["pull-request", "merge", "gitea:openSUSE/geectl#122"])
        .env("GEECTL_GITEA_TOKEN", "test-token")
        .output()
        .unwrap();
    // A dry-run Gitea merge plans with a token: the client plans
    // the merge, and the forward preflight is skipped without
    // OBS credentials — the forward is planned unverified.
    assert!(out.status.success());
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["reference"], "gitea:openSUSE/geectl#122");
    assert_eq!(value["status"], serde_json::Value::Null);
    assert_eq!(value["dry_run"], true);
    let plan = value["plan"].as_array().expect("payload carries a plan");
    assert_eq!(plan.len(), 3);
    assert!(
        plan[0]
            .as_str()
            .unwrap()
            .contains("merge pull request openSUSE/geectl#122"),
        "plan: {plan:?}"
    );
    assert_eq!(
        plan[1],
        "[dry-run] would: forward gitea:openSUSE/geectl#122 after merge"
    );
    assert_eq!(
        plan[2],
        "[dry-run] note: forward preflight skipped: no OBS credentials, so the forward was not verified"
    );
    // The merge-time cleanup cannot resolve the branch home without
    // OBS credentials, so it reports instead of planning deletes.
    assert_eq!(value["cleanup"]["outcomes"], serde_json::json!([]));
    assert!(
        value["cleanup"]["error"]
            .as_str()
            .unwrap()
            .contains("OBS credentials"),
        "cleanup: {:?}",
        value["cleanup"]
    );
}

#[test]
fn pull_request_cleanup_obs_dry_run_without_credentials_fails_closed() {
    // Auth precedes planning: with no credentials the dry run
    // fails closed (51) instead of planning from the local
    // record; with credentials it plans — the state is unknown
    // until the live check, and the fixture checkout has no build
    // roots to plan.
    let dir = TempDir::new();
    let checkout = obs_submit_checkout(&dir, "https://api.opensuse.org");
    git_in(
        &checkout,
        &["config", "--local", "geectl.submitted-request", "1398492"],
    );
    let out = geectl_isolated(&dir)
        .current_dir(&checkout)
        .args(["pull-request", "cleanup"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(51));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    let out = geectl_isolated(&dir)
        .current_dir(&checkout)
        .args(["pull-request", "cleanup"])
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["dry_run"], true);
    assert_eq!(value["recorded"], "obs:1398492");
    assert_eq!(value["state"], serde_json::Value::Null);
    assert!(value["plan"].as_array().unwrap().is_empty());
}

#[test]
fn pull_request_cleanup_gitea_dry_run_without_credentials_fails_closed() {
    // Auth precedes planning: with no token the dry run fails
    // closed (51) instead of planning from the local record; with
    // a token it plans — the state is unknown until the live
    // check, and the fixture checkout has no build roots to plan.
    let dir = TempDir::new();
    let checkout = git_submit_checkout(&dir);
    git_in(
        &checkout,
        &[
            "config",
            "--local",
            "geectl.submitted-pull-request",
            "gitea:openSUSE/geectl#122",
        ],
    );
    let out = geectl_isolated(&dir)
        .current_dir(&checkout)
        .args(["pull-request", "cleanup"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(51));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    let out = geectl_isolated(&dir)
        .current_dir(&checkout)
        .args(["pull-request", "cleanup"])
        .env("GEECTL_GITEA_TOKEN", "tok-fake")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["dry_run"], true);
    assert_eq!(value["recorded"], "gitea:openSUSE/geectl#122");
    assert_eq!(value["state"], serde_json::Value::Null);
    assert!(value["plan"].as_array().unwrap().is_empty());
}

#[test]
fn pull_request_merge_obs_with_a_method_is_unsupported_flag() {
    // Auth precedes the backend refusal: with no credentials the
    // run fails closed (51); with credentials --method refuses as
    // unsupported for the OBS backend.
    let dir = TempDir::new();
    let args = ["pull-request", "merge", "obs:123", "--method", "squash"];
    let out = geectl_isolated(&dir).args(args).output().unwrap();
    assert_eq!(out.status.code(), Some(51));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("missing_credentials"), "stderr: {stderr}");
    let out = geectl_isolated(&dir)
        .args(args)
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    // UnsupportedFlagForBackend exits 38; --method does not apply to OBS.
    // The assertions are substrings, not a JSON parse.
    assert_eq!(out.status.code(), Some(38));
    assert!(String::from_utf8_lossy(&out.stdout).is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("unsupported_flag_for_backend"),
        "stderr: {stderr}"
    );
    assert!(stderr.contains("--method squash"), "stderr: {stderr}");
}

#[test]
fn pull_request_merge_gitea_with_force_is_unsupported_flag_without_credentials() {
    // Auth precedes the backend refusal: with no token the run
    // fails closed (51); with a token --force refuses as
    // unsupported for the Gitea backend.
    let dir = TempDir::new();
    let args = [
        "pull-request",
        "merge",
        "gitea:openSUSE/geectl#122",
        "--force",
    ];
    let out = geectl_isolated(&dir).args(args).output().unwrap();
    assert_eq!(out.status.code(), Some(51));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("missing_credentials"), "stderr: {stderr}");
    let out = geectl_isolated(&dir)
        .args(args)
        .env("GEECTL_GITEA_TOKEN", "tok-fake")
        .output()
        .unwrap();
    // UnsupportedFlagForBackend exits 38; --force does not apply to Gitea.
    assert_eq!(out.status.code(), Some(38));
    assert!(String::from_utf8_lossy(&out.stdout).is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("unsupported_flag_for_backend"),
        "stderr: {stderr}"
    );
    assert!(stderr.contains("--force"), "stderr: {stderr}");
}

#[test]
fn pull_request_merge_obs_with_no_forward_is_unsupported_flag() {
    // Auth precedes the backend refusal: with no credentials the
    // run fails closed (51); with credentials --no-forward refuses
    // as unsupported for the OBS backend.
    let dir = TempDir::new();
    let args = ["pull-request", "merge", "obs:123", "--no-forward"];
    let out = geectl_isolated(&dir).args(args).output().unwrap();
    assert_eq!(out.status.code(), Some(51));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("missing_credentials"), "stderr: {stderr}");
    let out = geectl_isolated(&dir)
        .args(args)
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    // UnsupportedFlagForBackend exits 38; --no-forward does not apply to OBS.
    // The assertions are substrings, not a JSON parse.
    assert_eq!(out.status.code(), Some(38));
    assert!(String::from_utf8_lossy(&out.stdout).is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("unsupported_flag_for_backend"),
        "stderr: {stderr}"
    );
    assert!(stderr.contains("--no-forward"), "stderr: {stderr}");
}

#[test]
fn pull_request_diff_gitea_with_xml_is_unsupported_flag_without_credentials() {
    // Auth precedes the backend refusal: with no token the run
    // fails closed (51); with a token --xml refuses as unsupported
    // for a Gitea pull request.
    let dir = TempDir::new();
    let args = ["pull-request", "diff", "gitea:openSUSE/geectl#122", "--xml"];
    let out = geectl_isolated(&dir).args(args).output().unwrap();
    assert_eq!(out.status.code(), Some(51));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("missing_credentials"), "stderr: {stderr}");
    let out = geectl_isolated(&dir)
        .args(args)
        .env("GEECTL_GITEA_TOKEN", "tok-fake")
        .output()
        .unwrap();
    // UnsupportedFlagForBackend exits 38; --xml does not apply to a Gitea pull
    // request.
    assert_eq!(out.status.code(), Some(38));
    assert!(String::from_utf8_lossy(&out.stdout).is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("unsupported_flag_for_backend"),
        "stderr: {stderr}"
    );
    assert!(stderr.contains("--xml"), "stderr: {stderr}");
}

#[test]
fn pull_request_approve_gitea_with_malformed_commit_is_invalid_input() {
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "pull-request",
            "approve",
            "gitea:openSUSE/geectl#122",
            "--commit",
            "not-a-sha",
        ])
        .env("GEECTL_GITEA_TOKEN", "tok-fake")
        .output()
        .unwrap();
    // InvalidInput exits 2; a malformed --commit is refused
    // before the head is read, so no server is contacted: the
    // token is a dummy and the host is never reached.
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stdout).is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("invalid_input"), "stderr: {stderr}");
    assert!(stderr.contains("not a full commit SHA"), "stderr: {stderr}");
}

#[test]
fn pull_request_search_with_closed_state_fails_closed_without_credentials() {
    // Auth precedes the query build: with no credentials the
    // gate fails closed (51); with credentials a closed filter
    // refuses as InvalidInput.
    let dir = TempDir::new();
    let args = ["pull-request", "search", "--state", "closed"];
    let out = geectl_isolated(&dir).args(args).output().unwrap();
    assert_eq!(out.status.code(), Some(51));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    let out = geectl_isolated(&dir)
        .args(args)
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .env("GEECTL_GITEA_TOKEN", "tok-fake")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stdout).is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("invalid_input"), "stderr: {stderr}");
    assert!(stderr.contains("--state closed"), "stderr: {stderr}");
}

#[test]
fn pull_request_search_with_declined_state_fails_closed_without_credentials() {
    // Auth precedes the query build: with no credentials the
    // gate fails closed (51); with credentials a declined filter
    // refuses as InvalidInput.
    let dir = TempDir::new();
    let args = ["pull-request", "search", "--state", "declined"];
    let out = geectl_isolated(&dir).args(args).output().unwrap();
    assert_eq!(out.status.code(), Some(51));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    let out = geectl_isolated(&dir)
        .args(args)
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .env("GEECTL_GITEA_TOKEN", "tok-fake")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stdout).is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("invalid_input"), "stderr: {stderr}");
    assert!(stderr.contains("--state declined"), "stderr: {stderr}");
}

#[test]
fn pull_request_search_empty_reviewer_group_fails_with_credentials() {
    // Auth precedes the query build for a scoped backend: with no
    // credentials the gate fails closed (51); with credentials an
    // empty reviewer group refuses as InvalidInput.
    let dir = TempDir::new();
    let args = [
        "pull-request",
        "search",
        "--backend",
        "obs",
        "--reviewer-group",
        "",
    ];
    let out = geectl_isolated(&dir).args(args).output().unwrap();
    assert_eq!(out.status.code(), Some(51));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    let out = geectl_isolated(&dir)
        .args(args)
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("invalid_input"), "stderr: {stderr}");
    assert!(
        stderr.contains("an XPath reviewer group value must not be empty"),
        "stderr: {stderr}"
    );
}

#[test]
fn pull_request_search_invalid_repo_fails_closed_without_credentials() {
    // Auth precedes the query build for the unscoped search too:
    // with no credentials the gate fails closed (51); with
    // credentials a malformed --repo refuses as InvalidInput.
    let dir = TempDir::new();
    let args = ["pull-request", "search", "--repo", "badvalue"];
    let out = geectl_isolated(&dir).args(args).output().unwrap();
    assert_eq!(out.status.code(), Some(51));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    let out = geectl_isolated(&dir)
        .args(args)
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .env("GEECTL_GITEA_TOKEN", "tok-fake")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("invalid_input"), "stderr: {stderr}");
}

#[test]
fn pull_request_search_with_reviewer_on_obs_reaches_credentials() {
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "pull-request",
            "search",
            "--reviewer",
            "plusky",
            "--backend",
            "obs",
        ])
        .output()
        .unwrap();
    // The reviewer filter accepts the OBS backend: validation
    // passes and the call reaches OBS credential resolution, which
    // fails without credentials.
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    let value: serde_json::Value = serde_json::from_str(stderr.trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
}

#[test]
fn pull_request_search_with_no_credentials_fails_with_missing_credentials_error() {
    // No arm has credentials: both arms are skipped, so the
    // library fails closed naming the first arm in scope — the
    // OBS credentials.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["pull-request", "search"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(51));
    let stderr = String::from_utf8_lossy(&out.stderr);
    let value: serde_json::Value = serde_json::from_str(stderr.trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    assert!(stderr.contains("OBS credentials"), "stderr: {stderr}");
}

#[test]
fn pull_request_search_with_only_a_gitea_token_runs_the_gitea_arm() {
    // Only the Gitea token is configured: the OBS arm is
    // skipped and the search returns the Gitea pull requests,
    // with the skipped arm named in the payload. The global
    // search reads each surviving pull request back, so the
    // fixture serves the search and the read-back on their own
    // routes — a one-shot server cannot answer both.
    let (gitea_addr, _rx) = serve_routes_queued(
        "application/json",
        &[
            (
                "GET",
                "/api/v1/repos/issues/search",
                &[(
                    200,
                    r#"[{"number": 122, "user": {"login": "scarabeusiv"}, "title": "change_review_state", "body": "A test PR body.", "labels": [], "state": "open", "pull_request": {"merged": false, "draft": false}, "repository": {"full_name": "openSUSE/geectl"}}]"#,
                )],
            ),
            (
                "GET",
                "/api/v1/repos/openSUSE/geectl/pulls/122",
                &[(
                    200,
                    r#"{"number": 122, "user": {"login": "scarabeusiv"}, "title": "change_review_state", "body": "A test PR body.", "labels": [{"name": "bug"}], "state": "open", "draft": false, "merged": false, "mergeable": true, "head": {"label": "scarabeusiv:change-review-state", "ref": "change-review-state", "sha": "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa", "repo": {"full_name": "scarabeusiv/geectl"}}, "base": {"label": "main", "ref": "main", "sha": "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa", "repo": {"full_name": "openSUSE/geectl"}}}"#,
                )],
            ),
        ],
    );
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["pull-request", "search"])
        .env("GEECTL_GITEA_URL", format!("http://{gitea_addr}"))
        .env("GEECTL_GITEA_TOKEN", "test-token")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["count"], 1);
    assert_eq!(
        value["pull_requests"][0]["reference"],
        "gitea:openSUSE/geectl#122"
    );
    assert_eq!(value["skipped"][0]["backend"], "obs");
    assert!(
        value["skipped"][0]["reason"]
            .as_str()
            .unwrap()
            .contains("OBS credentials"),
        "payload: {value}"
    );
}

#[test]
fn pull_request_search_with_only_obs_credentials_runs_the_obs_arm() {
    // Only the OBS credentials are configured: the Gitea arm is
    // skipped and the search returns the OBS requests, with the
    // skipped arm named in the payload.
    let obs_addr = serve_once(
        "<collection matches=\"1\"><request creator=\"creator\" id=\"123\"><action type=\"submit\"><source package=\"abc\" project=\"xyz\" /><options><sourceupdate>cleanup</sourceupdate><updatelink>1</updatelink></options><acceptinfo rev=\"5\" srcmd5=\"deadbeefdeadbeefdeadbeefdeadbeef\" /></action><action type=\"add_role\"><target project=\"home:foo\" /><person name=\"bar\" role=\"maintainer\" /><group name=\"groupxyz\" role=\"reader\" /></action><state approver=\"someone\" name=\"review\" when=\"2010-12-27T01:36:29\" who=\"abc\" /><review by_group=\"group1\" state=\"new\" when=\"2010-12-28T00:11:22\" who=\"abc\"><comment>review start</comment></review><history when=\"2010-12-11T00:00:00\" who=\"creator\"><description>Created request</description></history></request></collection>",
    );
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["pull-request", "search"])
        .env("GEECTL_OBS_URL", format!("http://{obs_addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "test-password")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["count"], 1);
    assert_eq!(value["pull_requests"][0]["reference"], "obs:123");
    assert_eq!(value["skipped"][0]["backend"], "gitea");
    assert!(
        value["skipped"][0]["reason"]
            .as_str()
            .unwrap()
            .contains("Gitea token"),
        "payload: {value}"
    );
}

#[test]
fn pull_request_merge_gitea_dry_run_prints_forward_plan() {
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["pull-request", "merge", "gitea:openSUSE/geectl#122"])
        .env("GEECTL_GITEA_TOKEN", "tok-fake")
        .output()
        .unwrap();
    // A dry-run Gitea merge prints without a server: the plan
    // names the merge, the forward that would follow it, and the
    // note that the forward preflight was skipped without OBS
    // credentials — the forward is planned unverified.
    assert!(out.status.success());
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["reference"], "gitea:openSUSE/geectl#122");
    assert_eq!(value["status"], serde_json::Value::Null);
    assert_eq!(value["dry_run"], true);
    let plan = value["plan"].as_array().expect("payload carries a plan");
    assert_eq!(plan.len(), 3);
    assert!(
        plan[0]
            .as_str()
            .unwrap()
            .contains("merge pull request openSUSE/geectl#122"),
        "plan: {plan:?}"
    );
    assert_eq!(
        plan[1],
        "[dry-run] would: forward gitea:openSUSE/geectl#122 after merge"
    );
    assert_eq!(
        plan[2],
        "[dry-run] note: forward preflight skipped: no OBS credentials, so the forward was not verified"
    );
    // The merge-time cleanup cannot resolve the branch home without
    // OBS credentials, so it reports instead of planning deletes.
    assert_eq!(value["cleanup"]["outcomes"], serde_json::json!([]));
    assert!(
        value["cleanup"]["error"]
            .as_str()
            .unwrap()
            .contains("OBS credentials"),
        "cleanup: {:?}",
        value["cleanup"]
    );
}

#[test]
fn pull_request_merge_gitea_dry_run_forward_message_names_the_changes_entry() {
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "pull-request",
            "merge",
            "gitea:openSUSE/geectl#122",
            "-m",
            "- custom entry",
        ])
        .env("GEECTL_GITEA_TOKEN", "tok-fake")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    let plan = value["plan"].as_array().expect("payload carries a plan");
    assert_eq!(plan.len(), 3);
    assert_eq!(
        plan[1],
        "[dry-run] would: forward gitea:openSUSE/geectl#122 after merge with changes entry: - custom entry"
    );
}

#[test]
fn pull_request_merge_gitea_text_dry_run_prints_forward_plan() {
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "--format",
            "text",
            "pull-request",
            "merge",
            "gitea:openSUSE/geectl#122",
        ])
        .env("GEECTL_GITEA_TOKEN", "tok-fake")
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "dry-run: would merge gitea:openSUSE/geectl#122; branch cleanup not run; would forward after merge"
    );
}

#[test]
fn pull_request_merge_gitea_dry_run_with_no_forward_prints_no_forward_plan() {
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "pull-request",
            "merge",
            "gitea:openSUSE/geectl#122",
            "--no-forward",
        ])
        .env("GEECTL_GITEA_TOKEN", "tok-fake")
        .output()
        .unwrap();
    assert!(out.status.success());
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    let plan = value["plan"].as_array().expect("payload carries a plan");
    assert_eq!(plan.len(), 1);
    assert_eq!(value["cleanup"]["outcomes"], serde_json::json!([]));
    assert!(
        value["cleanup"]["error"]
            .as_str()
            .unwrap()
            .contains("OBS credentials"),
        "cleanup: {:?}",
        value["cleanup"]
    );
    assert!(
        plan[0]
            .as_str()
            .unwrap()
            .contains("merge pull request openSUSE/geectl#122"),
        "plan: {plan:?}"
    );
    let out = geectl_isolated(&dir)
        .args([
            "--format",
            "text",
            "pull-request",
            "merge",
            "gitea:openSUSE/geectl#122",
            "--no-forward",
        ])
        .env("GEECTL_GITEA_TOKEN", "tok-fake")
        .output()
        .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "dry-run: would merge gitea:openSUSE/geectl#122; branch cleanup not run"
    );
}

/// The reason phrase matching a stub status code, so a routing
/// stub's status line reads like a real server's (`HTTP/1.1 500
/// Internal Server Error`, never `HTTP/1.1 500 OK`). Covers the
/// codes the merge-forward stubs answer with.
fn http_reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        404 => "Not Found",
        500 => "Internal Server Error",
        _ => "Unknown",
    }
}

/// A routing stub Gitea server for the live merge-then-forward:
/// the merge POST, the pull-request read, the reviews read, and
/// the repo read each get their canned answer, by method and
/// request target. Anything else is a 404. The PR merges into
/// `pool/systemd` on `factory`; the repo's clone URL spells the
/// scmsync repo the OBS stub's package syncs from.
fn serve_gitea_merge_forward() -> (
    std::net::SocketAddr,
    std::sync::Arc<std::sync::Mutex<Vec<String>>>,
) {
    use std::io::Write;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen_in_thread = std::sync::Arc::clone(&seen);
    let pr_json = r#"{"number":7,"title":"Update systemd to 257","body":"Update systemd to 257","state":"closed","draft":false,"merged":true,"user":{"login":"scarabeus_iv"},"labels":[],"head":{"label":"scarabeus_iv:systemd-257","ref":"systemd-257","sha":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","repo":{"full_name":"scarabeus_iv/systemd"}},"base":{"label":"factory","ref":"factory","sha":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","repo":{"full_name":"pool/systemd"}}}"#;
    // The pre-merge read: the same PR open and mergeable, for the merge
    // pre-check (and the forward preflight) before the merge POST lands.
    // The replaces below rewrite every occurrence, so each target must occur
    // exactly once in the closed JSON — a second occurrence would silently
    // corrupt the fixture.
    assert_eq!(pr_json.matches("\"state\":\"closed\"").count(), 1);
    assert_eq!(pr_json.matches("\"merged\":true").count(), 1);
    let pr_open_json = pr_json
        .replace("\"state\":\"closed\"", "\"state\":\"open\"")
        .replace("\"merged\":true", "\"merged\":false,\"mergeable\":true");
    let repo_json = format!(
        r#"{{"owner":{{"login":"pool"}},"name":"systemd","full_name":"pool/systemd","default_branch":"factory","private":false,"clone_url":"http://{addr}/pool/systemd.git","ssh_url":"git@{addr}:pool/systemd.git"}}"#
    );
    let head_repo_json = format!(
        r#"{{"owner":{{"login":"scarabeus_iv"}},"name":"systemd","full_name":"scarabeus_iv/systemd","default_branch":"main","private":false,"clone_url":"http://{addr}/scarabeus_iv/systemd.git","ssh_url":"git@{addr}:scarabeus_iv/systemd.git"}}"#
    );
    let merged = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let merged_in_thread = std::sync::Arc::clone(&merged);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else {
                continue;
            };
            let request = read_request(&mut stream);
            let text = String::from_utf8_lossy(&request).into_owned();
            seen_in_thread
                .lock()
                .unwrap()
                .push(text.lines().next().unwrap_or("").to_string());
            let mut parts = text.lines().next().unwrap_or("").split_whitespace();
            let method = parts.next().unwrap_or("");
            let target = parts.next().unwrap_or("");
            let (status, body) = if method == "POST" && target.contains("/pulls/7/merge") {
                merged_in_thread.store(true, std::sync::atomic::Ordering::SeqCst);
                (200, "{}".to_string())
            } else if target.contains("/pulls/7/reviews") {
                (200, "[]".to_string())
            } else if target.contains("/pulls/7") {
                if merged_in_thread.load(std::sync::atomic::Ordering::SeqCst) {
                    (200, pr_json.to_string())
                } else {
                    (200, pr_open_json.to_string())
                }
            } else if target == "/api/v1/repos/pool/systemd" {
                (200, repo_json.clone())
            } else if target == "/api/v1/repos/scarabeus_iv/systemd" {
                (200, head_repo_json.clone())
            } else {
                (404, "{}".to_string())
            };
            let reason = http_reason(status);
            let response = format!(
                "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(response.as_bytes());
            let _ = stream.flush();
            let _ = stream.shutdown(std::net::Shutdown::Write);
        }
    });
    (addr, seen)
}

/// Project-meta body for a stub request target, when the target is
/// a project meta read, as opposed to a
/// package meta read with one more segment: a plain project with
/// the factory-maintainers group as maintainer and no scmsync.
fn project_meta_stub_body(target: &str) -> Option<String> {
    let path = target.split("?").next().unwrap_or(target);
    let segments: Vec<&str> = path.split("/").collect();
    if segments.len() == 4 && segments[1] == "source" && segments[3] == "_meta" {
        let project = segments[2];
        Some(format!(
            "<project name=\"{project}\"><title>{project}</title><group groupid=\"factory-maintainers\" role=\"maintainer\"/></project>"
        ))
    } else {
        None
    }
}

/// A routing stub OBS server for the live Gitea merge-then-forward:
/// the scmsync package search, the candidate meta, the target
/// package's directory listing, the link parent's meta, the
/// maintenance search, the filing dedup search, and the create
/// POST each get their canned answer. The candidate package
/// `devel:systemd/systemd` syncs from the Gitea stub's repo on
/// `factory` and links to `openSUSE:Factory/systemd`.
fn serve_obs_gitea_merge_forward(
    gitea_addr: std::net::SocketAddr,
) -> (
    std::net::SocketAddr,
    std::sync::Arc<std::sync::Mutex<Vec<String>>>,
) {
    use std::io::Write;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen_in_thread = std::sync::Arc::clone(&seen);
    let search_xml = "<collection matches=\"1\"><package name=\"systemd\" project=\"devel:systemd\"><title>systemd</title><description>System and Session Manager</description></package></collection>";
    let candidate_meta = format!(
        "<package name=\"systemd\" project=\"devel:systemd\"><scmsync>http://{gitea_addr}/pool/systemd#factory</scmsync></package>"
    );
    let parent_meta = "<package name=\"systemd\" project=\"openSUSE:Factory\"><devel project=\"devel:systemd\" package=\"systemd\"/></package>";
    let directory_xml =
        "<directory><linkinfo project=\"openSUSE:Factory\" package=\"systemd\" /></directory>";
    let empty_collection = "<collection matches=\"0\"></collection>";
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else {
                continue;
            };
            let request = read_request(&mut stream);
            let text = String::from_utf8_lossy(&request).into_owned();
            seen_in_thread
                .lock()
                .unwrap()
                .push(text.lines().next().unwrap_or("").to_string());
            let mut parts = text.lines().next().unwrap_or("").split_whitespace();
            let method = parts.next().unwrap_or("");
            let target = parts.next().unwrap_or("");
            let (status, body) = if method == "POST" && target.contains("cmd=create") {
                (
                    200,
                    "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>".to_string(),
                )
            } else if let Some(body) = project_meta_stub_body(target) {
                (200, body)
            } else if target.contains("/_meta") && target.contains("openSUSE:Factory") {
                (200, parent_meta.to_string())
            } else if target.contains("/_meta") {
                (200, candidate_meta.clone())
            } else if target.contains("search/package") {
                (200, search_xml.to_string())
            } else if target.contains("search/project/id") || target.contains("search/request") {
                (200, empty_collection.to_string())
            } else if target.contains("/source/devel:systemd/systemd/systemd.spec") {
                (200, "Name: systemd\nVersion: 257\n".to_string())
            } else if target.contains("/source/openSUSE:Factory/systemd/systemd.spec") {
                (200, "Name: systemd\nVersion: 256\n".to_string())
            } else if target.contains("/_attribute/OSRT:Config") {
                // An explicit allowing config: the filing guard
                // reads it instead of failing open.
                (
                    200,
                    "<attributes><attribute namespace=\"OSRT\" name=\"Config\"><value>check-source-allow-source-in-sle = True\n</value></attribute></attributes>".to_string(),
                )
            } else if target.starts_with("/source/") {
                (200, directory_xml.to_string())
            } else {
                (404, "<status code=\"not_found\" />".to_string())
            };
            let reason = http_reason(status);
            let response = format!(
                "HTTP/1.1 {status} {reason}\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(response.as_bytes());
            let _ = stream.flush();
            let _ = stream.shutdown(std::net::Shutdown::Write);
        }
    });
    (addr, seen)
}

/// A routing stub OBS server for the live Gitea merge-then-forward
/// with an ambiguous scmsync repo: the package search returns two
/// packages synced from the same repo, so the forward must refuse
/// to guess which one the merge targeted. The candidate metas both
/// name the Gitea stub's repo on `factory`; everything else answers
/// like `serve_obs_gitea_merge_forward`.
fn serve_obs_gitea_merge_forward_ambiguous(
    gitea_addr: std::net::SocketAddr,
) -> (
    std::net::SocketAddr,
    std::sync::Arc<std::sync::Mutex<Vec<String>>>,
) {
    use std::io::Write;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen_in_thread = std::sync::Arc::clone(&seen);
    let search_xml = "<collection matches=\"2\"><package name=\"systemd\" project=\"devel:systemd\"><title>systemd</title><description>System and Session Manager</description></package><package name=\"systemd\" project=\"home:alice\"><title>systemd</title><description>System and Session Manager</description></package></collection>";
    let candidate_meta = format!(
        "<package name=\"systemd\" project=\"devel:systemd\"><scmsync>http://{gitea_addr}/pool/systemd#factory</scmsync></package>"
    );
    let parent_meta = "<package name=\"systemd\" project=\"openSUSE:Factory\"><devel project=\"devel:systemd\" package=\"systemd\"/></package>";
    let directory_xml =
        "<directory><linkinfo project=\"openSUSE:Factory\" package=\"systemd\" /></directory>";
    let empty_collection = "<collection matches=\"0\"></collection>";
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else {
                continue;
            };
            let request = read_request(&mut stream);
            let text = String::from_utf8_lossy(&request).into_owned();
            seen_in_thread
                .lock()
                .unwrap()
                .push(text.lines().next().unwrap_or("").to_string());
            let mut parts = text.lines().next().unwrap_or("").split_whitespace();
            let method = parts.next().unwrap_or("");
            let target = parts.next().unwrap_or("");
            let (status, body) = if method == "POST" && target.contains("cmd=create") {
                (
                    200,
                    "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>".to_string(),
                )
            } else if let Some(body) = project_meta_stub_body(target) {
                (200, body)
            } else if target.contains("/_meta") && target.contains("openSUSE:Factory") {
                (200, parent_meta.to_string())
            } else if target.contains("/_meta") {
                (200, candidate_meta.clone())
            } else if target.contains("search/package") {
                (200, search_xml.to_string())
            } else if target.contains("search/project/id") || target.contains("search/request") {
                (200, empty_collection.to_string())
            } else if target.contains("/_attribute/OSRT:Config") {
                // An explicit allowing config: the filing guard
                // reads it instead of failing open.
                (
                    200,
                    "<attributes><attribute namespace=\"OSRT\" name=\"Config\"><value>check-source-allow-source-in-sle = True\n</value></attribute></attributes>".to_string(),
                )
            } else if target.starts_with("/source/") {
                (200, directory_xml.to_string())
            } else {
                (404, "<status code=\"not_found\" />".to_string())
            };
            let reason = http_reason(status);
            let response = format!(
                "HTTP/1.1 {status} {reason}\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(response.as_bytes());
            let _ = stream.flush();
            let _ = stream.shutdown(std::net::Shutdown::Write);
        }
    });
    (addr, seen)
}

/// An OBS stub for an aliased filing: the alias URL serves the OBS
/// backend only. The source package syncs from the Gitea stub's own
/// repo on `factory`, with the obsinfo commit matching the branch
/// head — so a freshness client that mistakes the alias URL for the
/// Gitea host reads the branch from here and fails.
fn serve_obs_aliased_filing(
    gitea_addr: std::net::SocketAddr,
) -> (
    std::net::SocketAddr,
    std::sync::Arc<std::sync::Mutex<Vec<String>>>,
) {
    use std::io::Write;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen_in_thread = std::sync::Arc::clone(&seen);
    let head = "2ec4b574be01c905f83a91b026682b839cfce0521a5b24d164c818d54d0880ec";
    let source_meta = format!(
        "<package name=\"gsl\" project=\"science\"><scmsync>http://{gitea_addr}/adamm/gsl.git#factory</scmsync></package>"
    );
    let obsinfo = format!(
        "mtime: 1774534342\ncommit: {head}\nurl: http://{gitea_addr}/adamm/gsl.git\nrevision: factory\n"
    );
    let empty_collection = "<collection matches=\"0\"></collection>";
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else {
                continue;
            };
            let request = read_request(&mut stream);
            let text = String::from_utf8_lossy(&request).into_owned();
            seen_in_thread
                .lock()
                .unwrap()
                .push(text.lines().next().unwrap_or("").to_string());
            let mut parts = text.lines().next().unwrap_or("").split_whitespace();
            let method = parts.next().unwrap_or("");
            let target = parts.next().unwrap_or("");
            let (status, body) = if method == "POST" && target.contains("cmd=create") {
                (
                    200,
                    "<request id=\"1400001\" creator=\"alice\"></request>".to_string(),
                )
            } else if target.contains("/_scmsync.obsinfo") {
                (200, obsinfo.clone())
            } else if target.contains("/source/openSUSE:Factory/gsl/_meta") {
                // The Factory record names the filing target as
                // the devel: the submit check reads the record
                // from the meta and never falls back to the
                // devel-packages index.
                (
                    200,
                    "<package name=\"gsl\" project=\"openSUSE:Factory\"><devel project=\"devel:languages:python\" package=\"gsl\"/></package>"
                        .to_string(),
                )
            } else if let Some(body) = project_meta_stub_body(target) {
                (200, body)
            } else if target.contains("/_meta") {
                (200, source_meta.clone())
            } else if target.contains("search/request") {
                (200, empty_collection.to_string())
            } else if target.contains("/source/science/gsl/gsl.spec") {
                (200, "Name: gsl\nVersion: 2.0\n".to_string())
            } else if target.contains("/source/devel:languages:python/gsl/gsl.spec") {
                (200, "Name: gsl\nVersion: 1.0\n".to_string())
            } else {
                (404, "<status code=\"not_found\" />".to_string())
            };
            let reason = http_reason(status);
            let response = format!(
                "HTTP/1.1 {status} {reason}\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(response.as_bytes());
            let _ = stream.flush();
            let _ = stream.shutdown(std::net::Shutdown::Write);
        }
    });
    (addr, seen)
}

/// A Gitea stub for the freshness check's branch read: it answers
/// only the branch endpoint, and records the authorization header
/// it was called with, so the test proves which token the lazy
/// client carried.
fn serve_gitea_branch() -> (
    std::net::SocketAddr,
    std::sync::Arc<std::sync::Mutex<Vec<String>>>,
) {
    use std::io::Write;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen_in_thread = std::sync::Arc::clone(&seen);
    let head = "2ec4b574be01c905f83a91b026682b839cfce0521a5b24d164c818d54d0880ec";
    let branch = format!(
        "{{\"name\": \"factory\", \"commit\": {{\"id\": \"{head}\", \"message\": \"OBS bridge sync\"}}, \"protected\": false}}"
    );
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else {
                continue;
            };
            let request = read_request(&mut stream);
            let text = String::from_utf8_lossy(&request).into_owned();
            let mut recorded = text.lines().next().unwrap_or("").to_string();
            if let Some(auth) = text
                .lines()
                .find(|l| l.to_ascii_lowercase().starts_with("authorization:"))
            {
                recorded.push('\n');
                recorded.push_str(auth);
            }
            seen_in_thread.lock().unwrap().push(recorded);
            let mut parts = text.lines().next().unwrap_or("").split_whitespace();
            let method = parts.next().unwrap_or("");
            let target = parts.next().unwrap_or("");
            let (status, body) =
                if method == "GET" && target.contains("/api/v1/repos/adamm/gsl/branches/factory") {
                    (200, branch.clone())
                } else if method == "GET" && target.contains("/pulls?state=open") {
                    (200, "[]".to_string())
                } else {
                    (404, "{\"message\":\"not found\"}".to_string())
                };
            let reason = http_reason(status);
            let response = format!(
                "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(response.as_bytes());
            let _ = stream.flush();
            let _ = stream.shutdown(std::net::Shutdown::Write);
        }
    });
    (addr, seen)
}

#[test]
fn request_file_aliased_filing_uses_the_flagged_token_on_the_effective_gitea_host() {
    // The freshness check's lazy Gitea client resolves the branch
    // read to the effective Gitea host with the flagged alias's
    // token: the alias URL is the OBS host, never the Gitea host.
    // A client using the alias URL as the host would read the
    // branch from the OBS stub and fail; a client using the plain
    // token would carry the wrong credential.
    let (gitea_addr, gitea_seen) = serve_gitea_branch();
    let (obs_addr, obs_seen) = serve_obs_aliased_filing(gitea_addr);
    let dir = TempDir::new();
    write_instances_config(
        &dir,
        &format!("[instances]\nexample = \"http://{obs_addr}\"\n"),
    );
    // A non-home source opts out of cleanup: the aliased
    // token routing, not the source-update value, is what this
    // test exercises.
    let out = geectl_isolated(&dir)
        .args([
            "--live",
            "--instance",
            "example",
            "request",
            "file",
            "--source-project",
            "science",
            "--source-package",
            "gsl",
            "--target-project",
            "devel:languages:python",
            "--target-package",
            "gsl",
            "--description",
            "Update gsl to 2.0",
            "--changes-entry",
            "- Update to version 2.0.",
            "--without-cleanup",
        ])
        .env("GEECTL_GITEA_URL", format!("http://{gitea_addr}"))
        .env("GEECTL_GITEA_TOKEN", "plain-token")
        .env("GEECTL_GITEA_TOKEN_EXAMPLE", "test-token")
        .env("GEECTL_OBS_USERNAME_EXAMPLE", "alice")
        .env("GEECTL_OBS_PASSWORD_EXAMPLE", "test-password")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["id"], 1400001);
    let gitea_seen = gitea_seen.lock().unwrap();
    assert!(
        gitea_seen
            .iter()
            .any(|r| r.contains("/api/v1/repos/adamm/gsl/branches/factory")),
        "gitea requests: {gitea_seen:?}"
    );
    assert!(
        gitea_seen.iter().any(|r| r.contains("test-token")),
        "gitea requests: {gitea_seen:?}"
    );
    assert!(
        !gitea_seen.iter().any(|r| r.contains("plain-token")),
        "gitea requests: {gitea_seen:?}"
    );
    let obs_seen = obs_seen.lock().unwrap();
    assert!(
        obs_seen.iter().any(|r| r.contains("cmd=create")),
        "obs requests: {obs_seen:?}"
    );
    assert!(
        !obs_seen
            .iter()
            .any(|r| r.contains("/api/v1/repos/adamm/gsl/branches/factory")),
        "obs requests: {obs_seen:?}"
    );
}

/// An OBS stub for a live aliased `pull-request submit`: the alias
/// URL serves the OBS backend only, including the base-revision
/// listing the submit refusal reads. The source package syncs from
/// the Gitea stub's own repo on `factory`, with the obsinfo commit
/// matching the branch head.
fn serve_obs_aliased_submit(
    gitea_addr: std::net::SocketAddr,
) -> (
    std::net::SocketAddr,
    std::sync::Arc<std::sync::Mutex<Vec<String>>>,
) {
    use std::io::Write;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen_in_thread = std::sync::Arc::clone(&seen);
    let head = "2ec4b574be01c905f83a91b026682b839cfce0521a5b24d164c818d54d0880ec";
    let source_meta = format!(
        "<package name=\"foo\" project=\"home:alice\"><scmsync>http://{gitea_addr}/adamm/gsl.git#factory</scmsync></package>"
    );
    let obsinfo = format!(
        "mtime: 1774534342\ncommit: {head}\nurl: http://{gitea_addr}/adamm/gsl.git\nrevision: factory\n"
    );
    let listing = "<directory name=\"foo\" rev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" vrev=\"1\">\
        <entry md5=\"9444ad22a238286bca9bf649b2aef01d\" mtime=\"1282047302\" name=\"foo.spec\" size=\"10\" />\
        <entry md5=\"9444ad22a238286bca9bf649b2aef01d\" mtime=\"1282047302\" name=\"foo.changes\" size=\"10\" />\
        </directory>";
    let empty_collection = "<collection matches=\"0\"></collection>";
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else {
                continue;
            };
            let request = read_request(&mut stream);
            let text = String::from_utf8_lossy(&request).into_owned();
            seen_in_thread
                .lock()
                .unwrap()
                .push(text.lines().next().unwrap_or("").to_string());
            let mut parts = text.lines().next().unwrap_or("").split_whitespace();
            let method = parts.next().unwrap_or("");
            let target = parts.next().unwrap_or("");
            let (status, body) = if method == "POST" && target.contains("cmd=create") {
                (
                    200,
                    "<request id=\"1400001\" creator=\"alice\"></request>".to_string(),
                )
            } else if target.contains("/_scmsync.obsinfo") {
                (200, obsinfo.clone())
            } else if let Some(body) = project_meta_stub_body(target) {
                (200, body)
            } else if target.contains("/_meta") {
                (200, source_meta.clone())
            } else if target.contains("search/request") {
                (200, empty_collection.to_string())
            } else if target.contains("/source/home:alice/foo/foo.spec") {
                (200, "Name: foo\nVersion: 2.0\n%changelog\n".to_string())
            } else if target.contains("/source/home:alice/foo/foo.changes") {
                (200, "-------------------------------------------------------------------\nMon Dec 22 10:00:00 UTC 2026 - Packager <packager@example.com>\n\n- Initial package\n".to_string())
            } else if target.contains("/source/home:devel/foo/foo.spec") {
                (200, "Name: foo\nVersion: 1.0\n".to_string())
            } else if target.contains("/source/home:alice/foo") {
                (200, listing.to_string())
            } else {
                (404, "<status code=\"not_found\" />".to_string())
            };
            let reason = http_reason(status);
            let response = format!(
                "HTTP/1.1 {status} {reason}\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(response.as_bytes());
            let _ = stream.flush();
            let _ = stream.shutdown(std::net::Shutdown::Write);
        }
    });
    (addr, seen)
}

#[test]
fn pull_request_submit_obs_live_aliased_filing_uses_the_flagged_token_on_the_effective_gitea_host()
{
    // The OBS-arm submit threads the flagged instance into the
    // filing path, so the freshness check's lazy Gitea client
    // resolves the branch read to the effective Gitea host with
    // the flagged alias's token: the alias URL is the OBS host,
    // never the Gitea host. Without the threading, the check would
    // use the plain token and the filing would carry the wrong
    // credential.
    let (gitea_addr, gitea_seen) = serve_gitea_branch();
    let (obs_addr, obs_seen) = serve_obs_aliased_submit(gitea_addr);
    let dir = TempDir::new();
    write_instances_config(
        &dir,
        &format!("[instances]\nexample = \"http://{obs_addr}\"\n"),
    );
    let checkout = obs_submit_checkout(&dir, &format!("http://{obs_addr}"));
    let out = geectl_isolated(&dir)
        .current_dir(&checkout)
        .args([
            "--live",
            "--instance",
            "example",
            "pull-request",
            "submit",
            "--target-project",
            "home:devel",
            "--description",
            "Update foo",
            "--changes-entry",
            "- Update to 1.1.",
        ])
        .env("GEECTL_GITEA_URL", format!("http://{gitea_addr}"))
        .env("GEECTL_GITEA_TOKEN", "plain-token")
        .env("GEECTL_GITEA_TOKEN_EXAMPLE", "test-token")
        .env("GEECTL_OBS_USERNAME_EXAMPLE", "alice")
        .env("GEECTL_OBS_PASSWORD_EXAMPLE", "test-password")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["reference"], "obs:1400001");
    assert_eq!(value["dry_run"], false);
    let gitea_seen = gitea_seen.lock().unwrap();
    assert!(
        gitea_seen
            .iter()
            .any(|r| r.contains("/api/v1/repos/adamm/gsl/branches/factory")),
        "gitea requests: {gitea_seen:?}"
    );
    assert!(
        gitea_seen.iter().any(|r| r.contains("test-token")),
        "gitea requests: {gitea_seen:?}"
    );
    assert!(
        !gitea_seen.iter().any(|r| r.contains("plain-token")),
        "gitea requests: {gitea_seen:?}"
    );
    let obs_seen = obs_seen.lock().unwrap();
    assert!(
        obs_seen.iter().any(|r| r.contains("cmd=create")),
        "obs requests: {obs_seen:?}"
    );
    assert!(
        !obs_seen
            .iter()
            .any(|r| r.contains("/api/v1/repos/adamm/gsl/branches/factory")),
        "obs requests: {obs_seen:?}"
    );
}

#[test]
fn pull_request_submit_obs_live_aliased_filing_without_the_alias_token_skips_freshness() {
    // --instance with no alias token skips the freshness check
    // instead of failing on the missing token: the filing lands
    // with freshness skipped_no_token. The open-submissions
    // warnings skip their Gitea reads entirely too — no client
    // builds without a token — so no Gitea request happens at
    // all, and no branch read happens either.
    let (gitea_addr, gitea_seen) = serve_gitea_branch();
    let (obs_addr, obs_seen) = serve_obs_aliased_submit(gitea_addr);
    let dir = TempDir::new();
    write_instances_config(
        &dir,
        &format!("[instances]\nexample = \"http://{obs_addr}\"\n"),
    );
    let checkout = obs_submit_checkout(&dir, &format!("http://{obs_addr}"));
    let out = geectl_isolated(&dir)
        .current_dir(&checkout)
        .args([
            "--live",
            "--instance",
            "example",
            "pull-request",
            "submit",
            "--target-project",
            "home:devel",
            "--description",
            "Update foo",
            "--changes-entry",
            "- Update to 1.1.",
        ])
        .env("GEECTL_GITEA_URL", format!("http://{gitea_addr}"))
        .env_remove("GEECTL_GITEA_TOKEN")
        .env_remove("GEECTL_GITEA_TOKEN_EXAMPLE")
        .env("GEECTL_OBS_USERNAME_EXAMPLE", "alice")
        .env("GEECTL_OBS_PASSWORD_EXAMPLE", "test-password")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["reference"], "obs:1400001");
    assert_eq!(value["freshness"], "skipped_no_token");
    let gitea_seen = gitea_seen.lock().unwrap();
    assert!(gitea_seen.is_empty(), "gitea requests: {gitea_seen:?}");
    assert!(
        !gitea_seen.iter().any(|r| r.contains("/branches/")),
        "gitea requests: {gitea_seen:?}"
    );
    let obs_seen = obs_seen.lock().unwrap();
    assert!(
        obs_seen.iter().any(|r| r.contains("cmd=create")),
        "obs requests: {obs_seen:?}"
    );
}

#[test]
fn pull_request_merge_gitea_live_forwards_after_merge() {
    let (gitea_addr, gitea_seen) = serve_gitea_merge_forward();
    let (obs_addr, obs_seen) = serve_obs_gitea_merge_forward(gitea_addr);
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["--live", "pull-request", "merge", "gitea:pool/systemd#7"])
        .env("GEECTL_GITEA_URL", format!("http://{gitea_addr}"))
        .env("GEECTL_GITEA_TOKEN", "test-token")
        .env("GEECTL_OBS_URL", format!("http://{obs_addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "test-password")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["reference"], "gitea:pool/systemd#7");
    assert_eq!(value["status"], "merged");
    assert_eq!(value["dry_run"], false);
    assert_eq!(value["forward"]["actions"][0]["outcome"], "forwarded");
    assert_eq!(
        value["forward"]["actions"][0]["source"],
        "devel:systemd/systemd"
    );
    assert_eq!(
        value["forward"]["actions"][0]["target"],
        "openSUSE:Factory/systemd"
    );
    assert_eq!(value["forward"]["actions"][0]["new_id"], 1400001);
    // The head syncs no OBS package in this stub (the search answers
    // the devel package, whose scmsync names the base repo), so the
    // merge-time cleanup has nothing to clean up: empty outcomes,
    // silent in text.
    assert_eq!(value["cleanup"]["outcomes"], serde_json::json!([]));
    // The guards must drop before the next run: the stub threads
    // take the same lock per request, and holding it across the
    // run would stall every response.
    {
        let gitea_seen = gitea_seen.lock().unwrap();
        assert!(
            gitea_seen
                .iter()
                .any(|r| r.contains("POST") && r.contains("/pulls/7/merge")),
            "gitea requests: {gitea_seen:?}"
        );
        assert!(
            gitea_seen.iter().any(|r| r.contains("/pulls/7")),
            "gitea requests: {gitea_seen:?}"
        );
    }
    {
        let obs_seen = obs_seen.lock().unwrap();
        assert!(
            obs_seen.iter().any(|r| r.contains("search/package")),
            "obs requests: {obs_seen:?}"
        );
        assert!(
            obs_seen.iter().any(|r| r.contains("cmd=create")),
            "obs requests: {obs_seen:?}"
        );
    }
    // The merge pre-check refuses an already-merged PR, so the text run needs
    // fresh servers with the PR open again.
    let (gitea_addr, _gitea_seen) = serve_gitea_merge_forward();
    let (obs_addr, _obs_seen) = serve_obs_gitea_merge_forward(gitea_addr);
    let out = geectl_isolated(&dir)
        .args([
            "--live",
            "--format",
            "text",
            "pull-request",
            "merge",
            "gitea:pool/systemd#7",
        ])
        .env("GEECTL_GITEA_URL", format!("http://{gitea_addr}"))
        .env("GEECTL_GITEA_TOKEN", "test-token")
        .env("GEECTL_OBS_URL", format!("http://{obs_addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "test-password")
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "merged gitea:pool/systemd#7 (now merged); forwarded devel:systemd/systemd to openSUSE:Factory/systemd as request 1400001"
    );
}

#[test]
fn pull_request_merge_gitea_live_preflight_refuses_before_the_merge() {
    // The preflight finds two OBS packages synced from the merged
    // repo and refuses to guess which one the merge targeted — the
    // merge never lands, and nothing is filed.
    let (gitea_addr, gitea_seen) = serve_gitea_merge_forward();
    let (obs_addr, obs_seen) = serve_obs_gitea_merge_forward_ambiguous(gitea_addr);
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["--live", "pull-request", "merge", "gitea:pool/systemd#7"])
        .env("GEECTL_GITEA_URL", format!("http://{gitea_addr}"))
        .env("GEECTL_GITEA_TOKEN", "test-token")
        .env("GEECTL_OBS_URL", format!("http://{obs_addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "test-password")
        .output()
        .unwrap();
    assert!(
        !out.status.success(),
        "the ambiguous merge exited 0: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(
        stderr.contains("refusing to guess which one the merge targeted"),
        "stderr: {stderr}"
    );
    // The guards must drop before the next run: the stub threads
    // take the same lock per request, and holding it across the
    // run would stall every response.
    {
        let gitea_seen = gitea_seen.lock().unwrap();
        assert!(
            !gitea_seen
                .iter()
                .any(|r| r.contains("POST") && r.contains("/pulls/7/merge")),
            "the merge landed before the preflight refused: {gitea_seen:?}"
        );
    }
    {
        let obs_seen = obs_seen.lock().unwrap();
        assert!(
            !obs_seen.iter().any(|r| r.contains("cmd=create")),
            "a forward was filed for an ambiguous merge: {obs_seen:?}"
        );
    }
}

/// A routing stub OBS server for the live Gitea merge-then-cleanup:
/// like `serve_obs_gitea_merge_forward`, plus the head-side scmsync
/// search (the fork repo), the home test project package meta
/// carrying the fork's scmsync, the home test project meta carrying
/// `marker` in its description, the package and project deletes,
/// and the public project listing. The head search and the base
/// search answer differently: the search target carries the repo
/// URL, so the fork's owner routes to the home package and anything
/// else to the devel package. `delete_status` is the HTTP status the
/// package delete answers with: 200 deletes, anything else fails
/// the delete (the merge still stands).
fn serve_obs_gitea_merge_cleanup(
    gitea_addr: std::net::SocketAddr,
    marker: &str,
    delete_status: u16,
) -> (
    std::net::SocketAddr,
    std::sync::Arc<std::sync::Mutex<Vec<String>>>,
) {
    use std::io::Write;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen_in_thread = std::sync::Arc::clone(&seen);
    let marker = marker.to_string();
    let base_search_xml = "<collection matches=\"1\"><package name=\"systemd\" project=\"devel:systemd\"><title>systemd</title><description>System and Session Manager</description></package></collection>";
    let home_search_xml = "<collection matches=\"1\"><package name=\"systemd\" project=\"home:alice:branches:pool\"><title>systemd</title><description>System and Session Manager</description></package></collection>";
    let base_candidate_meta = format!(
        "<package name=\"systemd\" project=\"devel:systemd\"><scmsync>http://{gitea_addr}/pool/systemd#factory</scmsync></package>"
    );
    let home_candidate_meta = format!(
        "<package name=\"systemd\" project=\"home:alice:branches:pool\"><scmsync>http://{gitea_addr}/scarabeus_iv/systemd#systemd-257</scmsync></package>"
    );
    let home_project_meta = format!(
        "<project name=\"home:alice:branches:pool\"><title>Branch project for package systemd</title><description>Test project for the systemd-257 branch\n{marker}</description></project>"
    );
    let parent_meta = "<package name=\"systemd\" project=\"openSUSE:Factory\"><devel project=\"devel:systemd\" package=\"systemd\"/></package>";
    let directory_xml =
        "<directory><linkinfo project=\"openSUSE:Factory\" package=\"systemd\" /></directory>";
    let empty_collection = "<collection matches=\"0\"></collection>";
    let empty_directory = "<directory></directory>";
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else {
                continue;
            };
            let request = read_request(&mut stream);
            let text = String::from_utf8_lossy(&request).into_owned();
            seen_in_thread
                .lock()
                .unwrap()
                .push(text.lines().next().unwrap_or("").to_string());
            let mut parts = text.lines().next().unwrap_or("").split_whitespace();
            let method = parts.next().unwrap_or("");
            let target = parts.next().unwrap_or("");
            let (status, body) = if method == "POST" && target.contains("cmd=create") {
                (
                    200,
                    "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>".to_string(),
                )
            } else if method == "DELETE"
                && target.contains("/source/home:alice:branches:pool/systemd")
            {
                if delete_status == 200 {
                    (200, "<status code=\"ok\" />".to_string())
                } else {
                    (
                        delete_status,
                        "<status code=\"error\" summary=\"boom\" />".to_string(),
                    )
                }
            } else if method == "DELETE" && target.contains("/source/home:alice:branches:pool") {
                (200, "<status code=\"ok\" />".to_string())
            } else if target.contains("/_meta")
                && target.contains("/source/home:alice:branches:pool/systemd")
            {
                (200, home_candidate_meta.clone())
            } else if target.contains("/_meta")
                && target.contains("/source/home:alice:branches:pool")
            {
                (200, home_project_meta.clone())
            } else if let Some(body) = project_meta_stub_body(target) {
                (200, body)
            } else if target.contains("/_meta") && target.contains("openSUSE:Factory") {
                (200, parent_meta.to_string())
            } else if target.contains("/_meta") {
                (200, base_candidate_meta.clone())
            } else if target.contains("search/package") && target.contains("devel%2F%40project") {
                // The devel-delete guard's dependent search: no package
                // in the stub's world records the branch as its devel
                // package, so it reads empty — the generic branches
                // below answer a different query with a match.
                (200, empty_collection.to_string())
            } else if target.contains("search/package") && target.contains("scarabeus_iv") {
                (200, home_search_xml.to_string())
            } else if target.contains("search/package") {
                (200, base_search_xml.to_string())
            } else if target.contains("search/project/id") || target.contains("search/request") {
                (200, empty_collection.to_string())
            } else if target.contains("/public/source/") {
                (200, empty_directory.to_string())
            } else if target.contains("/source/devel:systemd/systemd/systemd.spec") {
                (200, "Name: systemd\nVersion: 257\n".to_string())
            } else if target.contains("/source/openSUSE:Factory/systemd/systemd.spec") {
                (200, "Name: systemd\nVersion: 256\n".to_string())
            } else if target.contains("/_attribute/OSRT:Config") {
                // An explicit allowing config: the filing guard
                // reads it instead of failing open.
                (
                    200,
                    "<attributes><attribute namespace=\"OSRT\" name=\"Config\"><value>check-source-allow-source-in-sle = True\n</value></attribute></attributes>".to_string(),
                )
            } else if target.starts_with("/source/") {
                (200, directory_xml.to_string())
            } else {
                (404, "<status code=\"not_found\" />".to_string())
            };
            let reason = if status == 200 {
                "OK"
            } else if status == 404 {
                "Not Found"
            } else {
                "Internal Server Error"
            };
            let response = format!(
                "HTTP/1.1 {status} {reason}\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(response.as_bytes());
            let _ = stream.flush();
            let _ = stream.shutdown(std::net::Shutdown::Write);
        }
    });
    (addr, seen)
}

/// The marker the cleanup stub's home test project carries: the
/// fork `scarabeus_iv/systemd#systemd-257`, forked from
/// `pool/systemd`, living in `home:alice:branches:pool/systemd`.
const GITEA_MERGE_CLEANUP_MARKER: &str = "geectl-branch: fork=scarabeus_iv/systemd#systemd-257 source=pool/systemd target=home:alice:branches:pool/systemd";

/// The live Gitea merge against the cleanup stub, with the
/// `GEECTL_*` variables pointed at the stubs.
fn gitea_merge_cleanup_env(
    dir: &TempDir,
    gitea_addr: std::net::SocketAddr,
    obs_addr: std::net::SocketAddr,
) -> std::process::Command {
    let mut cmd = geectl_isolated(dir);
    cmd.env("GEECTL_GITEA_URL", format!("http://{gitea_addr}"));
    cmd.env("GEECTL_GITEA_TOKEN", "test-token");
    cmd.env("GEECTL_OBS_URL", format!("http://{obs_addr}"));
    cmd.env("GEECTL_OBS_USERNAME", "alice");
    cmd.env("GEECTL_OBS_PASSWORD", "test-password");
    cmd
}

#[test]
fn pull_request_merge_gitea_live_cleanup_deletes_the_branch_home() {
    let (gitea_addr, _gitea_seen) = serve_gitea_merge_forward();
    let (obs_addr, obs_seen) =
        serve_obs_gitea_merge_cleanup(gitea_addr, GITEA_MERGE_CLEANUP_MARKER, 200);
    let dir = TempDir::new();
    let out = gitea_merge_cleanup_env(&dir, gitea_addr, obs_addr)
        .args(["--live", "pull-request", "merge", "gitea:pool/systemd#7"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["reference"], "gitea:pool/systemd#7");
    assert_eq!(value["status"], "merged");
    assert_eq!(value["forward"]["actions"][0]["outcome"], "forwarded");
    let outcomes = value["cleanup"]["outcomes"]
        .as_array()
        .expect("cleanup carries outcomes");
    assert_eq!(outcomes.len(), 1);
    assert_eq!(outcomes[0]["source"], "home:alice:branches:pool/systemd");
    assert_eq!(outcomes[0]["package"]["outcome"], "deleted");
    assert_eq!(outcomes[0]["project"]["outcome"], "deleted");
    {
        let obs_seen = obs_seen.lock().unwrap();
        assert!(
            obs_seen.iter().any(|r| r.starts_with("DELETE")
                && r.contains("/source/home:alice:branches:pool/systemd")),
            "obs requests: {obs_seen:?}"
        );
        assert!(
            obs_seen.iter().any(|r| r.starts_with("DELETE")
                && r.contains("/source/home:alice:branches:pool")
                && !r.contains("/systemd")),
            "obs requests: {obs_seen:?}"
        );
    }
    // The merge pre-check refuses an already-merged PR, so the text run needs
    // fresh servers with the PR open again.
    let (gitea_addr, _gitea_seen) = serve_gitea_merge_forward();
    let (obs_addr, _obs_seen) =
        serve_obs_gitea_merge_cleanup(gitea_addr, GITEA_MERGE_CLEANUP_MARKER, 200);
    let out = gitea_merge_cleanup_env(&dir, gitea_addr, obs_addr)
        .args([
            "--live",
            "--format",
            "text",
            "pull-request",
            "merge",
            "gitea:pool/systemd#7",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "merged gitea:pool/systemd#7 (now merged); branch cleanup:\ndeleted home package home:alice:branches:pool/systemd and test project home:alice:branches:pool; forwarded devel:systemd/systemd to openSUSE:Factory/systemd as request 1400001"
    );
}

#[test]
fn pull_request_merge_gitea_live_cleanup_skips_on_marker_mismatch() {
    let (gitea_addr, _gitea_seen) = serve_gitea_merge_forward();
    let (obs_addr, obs_seen) = serve_obs_gitea_merge_cleanup(
        gitea_addr,
        "geectl-branch: fork=scarabeus_iv/other#other-branch source=pool/other target=home:alice:branches:pool/other",
        200,
    );
    let dir = TempDir::new();
    let out = gitea_merge_cleanup_env(&dir, gitea_addr, obs_addr)
        .args(["--live", "pull-request", "merge", "gitea:pool/systemd#7"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["status"], "merged");
    assert_eq!(value["forward"]["actions"][0]["outcome"], "forwarded");
    let outcomes = value["cleanup"]["outcomes"]
        .as_array()
        .expect("cleanup carries outcomes");
    assert_eq!(outcomes.len(), 1);
    assert_eq!(outcomes[0]["package"]["outcome"], "skipped");
    assert_eq!(outcomes[0]["project"]["outcome"], "skipped");
    {
        let obs_seen = obs_seen.lock().unwrap();
        assert!(
            !obs_seen.iter().any(|r| r.starts_with("DELETE")),
            "a delete ran on a mismatched marker: {obs_seen:?}"
        );
    }
    // The merge pre-check refuses an already-merged PR, so the text run needs
    // fresh servers with the PR open again.
    let (gitea_addr, _gitea_seen) = serve_gitea_merge_forward();
    let (obs_addr, _obs_seen) = serve_obs_gitea_merge_cleanup(
        gitea_addr,
        "geectl-branch: fork=scarabeus_iv/other#other-branch source=pool/other target=home:alice:branches:pool/other",
        200,
    );
    let out = gitea_merge_cleanup_env(&dir, gitea_addr, obs_addr)
        .args([
            "--live",
            "--format",
            "text",
            "pull-request",
            "merge",
            "gitea:pool/systemd#7",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "merged gitea:pool/systemd#7 (now merged); branch cleanup:\nkept home package home:alice:branches:pool/systemd: test project marker names home:alice:branches:pool/other (fork scarabeus_iv/other#other-branch), not home:alice:branches:pool/systemd; forwarded devel:systemd/systemd to openSUSE:Factory/systemd as request 1400001"
    );
}

#[test]
fn pull_request_merge_gitea_dry_run_cleanup_plans_the_deletes() {
    let (gitea_addr, _gitea_seen) = serve_gitea_merge_forward();
    let (obs_addr, obs_seen) =
        serve_obs_gitea_merge_cleanup(gitea_addr, GITEA_MERGE_CLEANUP_MARKER, 200);
    let dir = TempDir::new();
    let out = gitea_merge_cleanup_env(&dir, gitea_addr, obs_addr)
        .args(["pull-request", "merge", "gitea:pool/systemd#7"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["dry_run"], true);
    let outcomes = value["cleanup"]["outcomes"]
        .as_array()
        .expect("cleanup carries outcomes");
    assert_eq!(outcomes.len(), 1);
    assert_eq!(outcomes[0]["package"]["outcome"], "deleted");
    assert_eq!(outcomes[0]["project"]["outcome"], "deleted");
    let plan = value["cleanup"]["plan"]
        .as_array()
        .expect("cleanup carries a plan");
    assert!(
        plan.iter().any(|p| p.as_str().unwrap()
            == "[dry-run] would: delete package home:alice:branches:pool/systemd (unverified: dry-run does not check for open requests or a devel-package use)"),
        "cleanup plan: {plan:?}"
    );
    assert!(
        plan.iter()
            .any(|p| p.as_str().unwrap()
                == "[dry-run] would: delete project home:alice:branches:pool (unverified: dry-run does not check the project is empty)"),
        "cleanup plan: {plan:?}"
    );
    {
        let obs_seen = obs_seen.lock().unwrap();
        assert!(
            !obs_seen.iter().any(|r| r.starts_with("DELETE")),
            "a dry-run deleted: {obs_seen:?}"
        );
    }
    let out = gitea_merge_cleanup_env(&dir, gitea_addr, obs_addr)
        .args([
            "--format",
            "text",
            "pull-request",
            "merge",
            "gitea:pool/systemd#7",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "dry-run: would merge gitea:pool/systemd#7; dry-run: branch cleanup:\nwould delete home package home:alice:branches:pool/systemd and test project home:alice:branches:pool; would forward after merge"
    );
}

#[test]
fn pull_request_merge_gitea_live_cleanup_failure_does_not_fail_the_merge() {
    let (gitea_addr, _gitea_seen) = serve_gitea_merge_forward();
    let (obs_addr, _obs_seen) =
        serve_obs_gitea_merge_cleanup(gitea_addr, GITEA_MERGE_CLEANUP_MARKER, 500);
    let dir = TempDir::new();
    let out = gitea_merge_cleanup_env(&dir, gitea_addr, obs_addr)
        .args(["--live", "pull-request", "merge", "gitea:pool/systemd#7"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["status"], "merged");
    assert_eq!(value["forward"]["actions"][0]["outcome"], "forwarded");
    let outcomes = value["cleanup"]["outcomes"]
        .as_array()
        .expect("cleanup carries outcomes");
    assert_eq!(outcomes.len(), 1);
    assert_eq!(outcomes[0]["package"]["outcome"], "failed");
    assert_eq!(outcomes[0]["project"]["outcome"], "skipped");
    // The merge pre-check refuses an already-merged PR, so the text run needs
    // fresh servers with the PR open again.
    let (gitea_addr, _gitea_seen) = serve_gitea_merge_forward();
    let (obs_addr, _obs_seen) =
        serve_obs_gitea_merge_cleanup(gitea_addr, GITEA_MERGE_CLEANUP_MARKER, 500);
    let out = gitea_merge_cleanup_env(&dir, gitea_addr, obs_addr)
        .args([
            "--live",
            "--format",
            "text",
            "pull-request",
            "merge",
            "gitea:pool/systemd#7",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stdout)
            .contains("could not delete home package home:alice:branches:pool/systemd"),
        "text: {}",
        String::from_utf8_lossy(&out.stdout)
    );
}

#[test]
fn pull_request_merge_gitea_dry_run_verifies_the_forward_when_credentials_are_available() {
    // With both servers up, the dry-run preflight resolves the
    // hop: the plan names the verified forward, with no skip note.
    let (gitea_addr, _gitea_seen) = serve_gitea_merge_forward();
    let (obs_addr, _obs_seen) = serve_obs_gitea_merge_forward(gitea_addr);
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["pull-request", "merge", "gitea:pool/systemd#7"])
        .env("GEECTL_GITEA_URL", format!("http://{gitea_addr}"))
        .env("GEECTL_GITEA_TOKEN", "test-token")
        .env("GEECTL_OBS_URL", format!("http://{obs_addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "test-password")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["reference"], "gitea:pool/systemd#7");
    assert_eq!(value["status"], serde_json::Value::Null);
    assert_eq!(value["dry_run"], true);
    let plan = value["plan"].as_array().expect("payload carries a plan");
    assert_eq!(plan.len(), 2);
    assert_eq!(
        plan[1],
        "[dry-run] would: forward gitea:pool/systemd#7 after merge"
    );
    // The head syncs no OBS package in this stub, so the cleanup
    // plans nothing: empty outcomes.
    assert_eq!(value["cleanup"]["outcomes"], serde_json::json!([]));
}

#[test]
fn pull_request_merge_gitea_dry_run_preflight_refuses_an_ambiguous_forward() {
    // The same ambiguous repo in dry-run: the preflight refuses,
    // so the dry-run fails instead of printing "would forward".
    let (gitea_addr, gitea_seen) = serve_gitea_merge_forward();
    let (obs_addr, _obs_seen) = serve_obs_gitea_merge_forward_ambiguous(gitea_addr);
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["pull-request", "merge", "gitea:pool/systemd#7"])
        .env("GEECTL_GITEA_URL", format!("http://{gitea_addr}"))
        .env("GEECTL_GITEA_TOKEN", "test-token")
        .env("GEECTL_OBS_URL", format!("http://{obs_addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "test-password")
        .output()
        .unwrap();
    assert!(
        !out.status.success(),
        "the ambiguous dry-run exited 0: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(
        stderr.contains("refusing to guess which one the merge targeted"),
        "stderr: {stderr}"
    );
    {
        let gitea_seen = gitea_seen.lock().unwrap();
        assert!(
            !gitea_seen
                .iter()
                .any(|r| r.contains("POST") && r.contains("/pulls/7/merge")),
            "a dry-run merged: {gitea_seen:?}"
        );
    }
}

#[test]
fn pull_request_merge_gitea_live_without_obs_credentials_fails_before_the_merge() {
    // A live Gitea merge without OBS credentials fails at the
    // preflight, before the merge: the forward cannot be
    // validated, so the pull request stays open.
    let (gitea_addr, gitea_seen) = serve_gitea_merge_forward();
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["--live", "pull-request", "merge", "gitea:pool/systemd#7"])
        .env("GEECTL_GITEA_URL", format!("http://{gitea_addr}"))
        .env("GEECTL_GITEA_TOKEN", "test-token")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(51));
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(stderr.contains("GEECTL_OBS_USERNAME"), "stderr: {stderr}");
    {
        let gitea_seen = gitea_seen.lock().unwrap();
        assert!(
            !gitea_seen
                .iter()
                .any(|r| r.contains("POST") && r.contains("/pulls/7/merge")),
            "the merge landed without OBS credentials: {gitea_seen:?}"
        );
    }
}

/// A routing stub OBS server for the live Gitea merge-then-forward
/// with a chosen create outcome and package-search outcome: the
/// create POST either files (200 with a request id) or fails (500),
/// and the scmsync package search either finds the one synced
/// package or finds nothing. Everything else answers like
/// `serve_obs_gitea_merge_forward`.
fn serve_obs_gitea_merge_forward_outcomes(
    gitea_addr: std::net::SocketAddr,
    create_fails: bool,
    search_finds_package: bool,
) -> (
    std::net::SocketAddr,
    std::sync::Arc<std::sync::Mutex<Vec<String>>>,
) {
    use std::io::Write;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen_in_thread = std::sync::Arc::clone(&seen);
    let search_xml = "<collection matches=\"1\"><package name=\"systemd\" project=\"devel:systemd\"><title>systemd</title><description>System and Session Manager</description></package></collection>";
    let candidate_meta = format!(
        "<package name=\"systemd\" project=\"devel:systemd\"><scmsync>http://{gitea_addr}/pool/systemd#factory</scmsync></package>"
    );
    let parent_meta = "<package name=\"systemd\" project=\"openSUSE:Factory\"><devel project=\"devel:systemd\" package=\"systemd\"/></package>";
    let directory_xml =
        "<directory><linkinfo project=\"openSUSE:Factory\" package=\"systemd\" /></directory>";
    let empty_collection = "<collection matches=\"0\"></collection>";
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else {
                continue;
            };
            let request = read_request(&mut stream);
            let text = String::from_utf8_lossy(&request).into_owned();
            seen_in_thread
                .lock()
                .unwrap()
                .push(text.lines().next().unwrap_or("").to_string());
            let mut parts = text.lines().next().unwrap_or("").split_whitespace();
            let method = parts.next().unwrap_or("");
            let target = parts.next().unwrap_or("");
            let (status, body) = if method == "POST" && target.contains("cmd=create") {
                if create_fails {
                    (500, "<status code=\"internal_error\" />".to_string())
                } else {
                    (
                        200,
                        "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>".to_string(),
                    )
                }
            } else if let Some(body) = project_meta_stub_body(target) {
                (200, body)
            } else if target.contains("/_meta") && target.contains("openSUSE:Factory") {
                (200, parent_meta.to_string())
            } else if target.contains("/_meta") {
                (200, candidate_meta.clone())
            } else if target.contains("search/package") {
                if search_finds_package {
                    (200, search_xml.to_string())
                } else {
                    (200, empty_collection.to_string())
                }
            } else if target.contains("search/project/id") || target.contains("search/request") {
                (200, empty_collection.to_string())
            } else if target.contains("/source/devel:systemd/systemd/systemd.spec") {
                (200, "Name: systemd\nVersion: 257\n".to_string())
            } else if target.contains("/source/openSUSE:Factory/systemd/systemd.spec") {
                (200, "Name: systemd\nVersion: 256\n".to_string())
            } else if target.contains("/_attribute/OSRT:Config") {
                // An explicit allowing config: the filing guard
                // reads it instead of failing open.
                (
                    200,
                    "<attributes><attribute namespace=\"OSRT\" name=\"Config\"><value>check-source-allow-source-in-sle = True\n</value></attribute></attributes>".to_string(),
                )
            } else if target.starts_with("/source/") {
                (200, directory_xml.to_string())
            } else {
                (404, "<status code=\"not_found\" />".to_string())
            };
            let reason = http_reason(status);
            let response = format!(
                "HTTP/1.1 {status} {reason}\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(response.as_bytes());
            let _ = stream.flush();
            let _ = stream.shutdown(std::net::Shutdown::Write);
        }
    });
    (addr, seen)
}

#[test]
fn pull_request_merge_gitea_live_merge_stands_when_the_forward_fails() {
    // The filing POST 500s: the preflight verifies the hop (the
    // dry-run forward never files), the merge lands, and the live
    // forward then fails — the failure is reported with the merge
    // standing, and nothing is filed.
    let (gitea_addr, gitea_seen) = serve_gitea_merge_forward();
    let (obs_addr, obs_seen) = serve_obs_gitea_merge_forward_outcomes(gitea_addr, true, true);
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["--live", "pull-request", "merge", "gitea:pool/systemd#7"])
        .env("GEECTL_GITEA_URL", format!("http://{gitea_addr}"))
        .env("GEECTL_GITEA_TOKEN", "test-token")
        .env("GEECTL_OBS_URL", format!("http://{obs_addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "test-password")
        .output()
        .unwrap();
    assert!(
        !out.status.success(),
        "the failed-forward merge exited 0: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(out.status.code(), Some(6));
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(
        stderr.contains("merged gitea:pool/systemd#7, but the forward failed"),
        "stderr: {stderr}"
    );
    assert!(stderr.contains("returned 500"), "stderr: {stderr}");
    // The guards must drop before the next run: the stub threads
    // take the same lock per request, and holding it across the
    // run would stall every response.
    {
        let gitea_seen = gitea_seen.lock().unwrap();
        assert!(
            gitea_seen
                .iter()
                .any(|r| r.contains("POST") && r.contains("/pulls/7/merge")),
            "the merge never landed: {gitea_seen:?}"
        );
    }
    {
        let obs_seen = obs_seen.lock().unwrap();
        assert!(
            obs_seen.iter().any(|r| r.contains("cmd=create")),
            "the forward never attempted the filing: {obs_seen:?}"
        );
    }
}

#[test]
fn pull_request_merge_gitea_live_no_package_forwards_nothing() {
    // No OBS package syncs from the merged repo: the merge lands,
    // the forward reports the hop skipped, and nothing is filed.
    let (gitea_addr, gitea_seen) = serve_gitea_merge_forward();
    let (obs_addr, obs_seen) = serve_obs_gitea_merge_forward_outcomes(gitea_addr, false, false);
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["--live", "pull-request", "merge", "gitea:pool/systemd#7"])
        .env("GEECTL_GITEA_URL", format!("http://{gitea_addr}"))
        .env("GEECTL_GITEA_TOKEN", "test-token")
        .env("GEECTL_OBS_URL", format!("http://{obs_addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "test-password")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["reference"], "gitea:pool/systemd#7");
    assert_eq!(value["status"], "merged");
    assert_eq!(value["dry_run"], false);
    assert_eq!(value["forward"]["actions"][0]["outcome"], "skipped");
    assert_eq!(
        value["forward"]["actions"][0]["source"],
        "pool/systemd#factory"
    );
    assert_eq!(
        value["forward"]["actions"][0]["reason"],
        format!("no OBS package is synced from http://{gitea_addr}/pool/systemd#factory")
    );
    {
        let gitea_seen = gitea_seen.lock().unwrap();
        assert!(
            gitea_seen
                .iter()
                .any(|r| r.contains("POST") && r.contains("/pulls/7/merge")),
            "gitea requests: {gitea_seen:?}"
        );
    }
    {
        let obs_seen = obs_seen.lock().unwrap();
        assert!(
            !obs_seen.iter().any(|r| r.contains("cmd=create")),
            "a forward was filed with no package synced: {obs_seen:?}"
        );
    }
    // The merge pre-check refuses an already-merged PR, so the text run needs
    // fresh servers with the PR open again.
    let (gitea_addr, _gitea_seen) = serve_gitea_merge_forward();
    let (obs_addr, _obs_seen) = serve_obs_gitea_merge_forward_outcomes(gitea_addr, false, false);
    let out = geectl_isolated(&dir)
        .args([
            "--live",
            "--format",
            "text",
            "pull-request",
            "merge",
            "gitea:pool/systemd#7",
        ])
        .env("GEECTL_GITEA_URL", format!("http://{gitea_addr}"))
        .env("GEECTL_GITEA_TOKEN", "test-token")
        .env("GEECTL_OBS_URL", format!("http://{obs_addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "test-password")
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        format!(
            "merged gitea:pool/systemd#7 (now merged); skipped pool/systemd#factory: no OBS package is synced from http://{gitea_addr}/pool/systemd#factory"
        )
    );
}

#[test]
fn pull_request_merge_gitea_live_with_no_forward_merges_without_forwarding() {
    // `--no-forward` skips the preflight and the forward: the merge
    // lands with no OBS server involved at all, so no OBS
    // credentials are needed and the payload carries no forward.
    let (gitea_addr, gitea_seen) = serve_gitea_merge_forward();
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "--live",
            "pull-request",
            "merge",
            "gitea:pool/systemd#7",
            "--no-forward",
        ])
        .env("GEECTL_GITEA_URL", format!("http://{gitea_addr}"))
        .env("GEECTL_GITEA_TOKEN", "test-token")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["reference"], "gitea:pool/systemd#7");
    assert_eq!(value["status"], "merged");
    assert_eq!(value["dry_run"], false);
    assert!(value.get("forward").is_none(), "payload: {value}");
    {
        let gitea_seen = gitea_seen.lock().unwrap();
        assert!(
            gitea_seen
                .iter()
                .any(|r| r.contains("POST") && r.contains("/pulls/7/merge")),
            "gitea requests: {gitea_seen:?}"
        );
    }
}
/// Run git in `dir`, asserting success.
fn git_in(dir: &std::path::Path, args: &[&str]) {
    // Match geectl's git_command line-ending policy: a fixture-built
    // checkout must hold the server bytes exactly, or the Windows
    // runner's core.autocrlf=true writes CRLF worktree files that
    // geectl's stash pop then refuses to overwrite. Signing is off
    // for the same reason: a developer's global commit.gpgsign=true
    // must not sign fixture commits, and a rebase started here
    // records the signing option in its state, where the later
    // `update --continue` in the isolated HOME cannot honour it.
    let status = Command::new("git")
        .current_dir(dir)
        .args([
            "-c",
            "core.autocrlf=false",
            "-c",
            "commit.gpgsign=false",
            "-c",
            "tag.gpgsign=false",
            "-c",
            "push.gpgsign=false",
        ])
        .args(args)
        .output()
        .unwrap()
        .status;
    assert!(
        status.success(),
        "git {} failed in {}",
        args.join(" "),
        dir.display()
    );
}

/// The repo root for the bump-version tests, or `None` outside a
/// git checkout. The tests run `scripts/bump-version.sh` on a
/// scratch worktree: repository machinery that the published
/// .crate does not ship (no `scripts/`, `crates/`, or `.git`), so
/// from the .crate they skip. In a checkout the machinery must be
/// present and a missing script or workflow fails the test.
#[cfg(unix)]
fn bump_test_repo() -> Option<PathBuf> {
    let repo = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    if repo.join(".git").exists() {
        Some(repo)
    } else {
        eprintln!("skipping bump-version test: not a git checkout");
        None
    }
}

/// Stale check scopes to release surfaces: docs copy fails,
/// unrelated workflow occurrence does not.
#[test]
#[cfg(unix)]
fn bump_version_stale_check_scopes_to_release_surfaces() {
    let Some(repo) = bump_test_repo() else {
        return;
    };
    let current = env!("CARGO_PKG_VERSION");
    let mut parts: Vec<u64> = current
        .split('.')
        .map(|p| p.parse().expect("semver part"))
        .collect();
    assert_eq!(parts.len(), 3, "CARGO_PKG_VERSION is X.Y.Z");
    parts[2] += 1;
    let next = format!("{}.{}.{}", parts[0], parts[1], parts[2]);

    let dir = TempDir::new();
    fs::remove_dir(&dir.0).expect("remove temp dir for worktree");
    let wt = dir.0.to_str().expect("temp path is UTF-8");
    let git = |args: &[&str], cwd: &PathBuf| -> std::process::Output {
        Command::new("git")
            .args([
                "-c",
                "commit.gpgsign=false",
                "-c",
                "tag.gpgsign=false",
                "-c",
                "push.gpgsign=false",
            ])
            .args(args)
            .current_dir(cwd)
            .output()
            .expect("run git")
    };
    let out = git(&["worktree", "add", wt, "HEAD"], &repo);
    assert!(
        out.status.success(),
        "git worktree add: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    // Plant a stale release-surface copy and an unrelated workflow
    // occurrence of the same string; commit both (the script refuses
    // a dirty tree).
    fs::write(
        dir.0.join("docs/stale-version-fixture.md"),
        format!("geectl {current}\n"),
    )
    .expect("write docs fixture");
    let workflow = dir.0.join(".github/workflows/lint.yml");
    let mut text = fs::read_to_string(&workflow).expect("read workflow");
    text.push_str(&format!("# unrelated tool {current}\n"));
    fs::write(&workflow, text).expect("write workflow fixture");
    for args in [
        vec![
            "add",
            "docs/stale-version-fixture.md",
            ".github/workflows/lint.yml",
        ],
        vec![
            "-c",
            "user.name=geectl",
            "-c",
            "user.email=geectl@localhost",
            "commit",
            "--quiet",
            "--no-verify",
            "-m",
            "fixture stale",
        ],
    ] {
        let out = git(&args, &dir.0);
        assert!(
            out.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let bump = Command::new("bash")
        .args(["scripts/bump-version.sh", &next])
        .current_dir(&dir.0)
        .output()
        .expect("run bump-version.sh");
    let stderr = String::from_utf8_lossy(&bump.stderr);
    assert!(
        !bump.status.success(),
        "bump-version.sh succeeded with a stale docs copy"
    );
    assert!(
        stderr.contains("docs/stale-version-fixture.md"),
        "bump names the stale docs copy: {stderr}"
    );
    assert!(
        !stderr.contains("lint.yml"),
        "bump does not name the unrelated workflow occurrence: {stderr}"
    );
    let out = git(&["worktree", "remove", "--force", wt], &repo);
    assert!(
        out.status.success(),
        "git worktree remove: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// A hand-built OBS-native checkout at `<dir>/checkout`: a root
/// commit with the base message and the `geectl.*` record, base
/// rev 1, srcmd5 of all `a`s, apiurl the fixture URL.
fn obs_submit_checkout(dir: &TempDir, apiurl: &str) -> std::path::PathBuf {
    let checkout = dir.0.join("checkout");
    std::fs::create_dir_all(&checkout).unwrap();
    git_in(&checkout, &["init", "--quiet"]);
    git_in(&checkout, &["config", "--local", "user.name", "geectl"]);
    git_in(
        &checkout,
        &["config", "--local", "user.email", "geectl@localhost"],
    );
    std::fs::write(checkout.join("foo.spec"), "Name: foo\n").unwrap();
    git_in(&checkout, &["add", "-A"]);
    git_in(
        &checkout,
        &[
            "commit",
            "--quiet",
            "--no-verify",
            "-m",
            "geectl base 1 aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ],
    );
    for (key, value) in [
        ("geectl.apiurl", apiurl),
        ("geectl.project", "home:alice"),
        ("geectl.package", "foo"),
        ("geectl.backend", "obs"),
        ("geectl.base-rev", "1"),
        ("geectl.base-srcmd5", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
    ] {
        git_in(&checkout, &["config", "--local", key, value]);
    }
    checkout
}

/// A hand-built git-backed checkout at `<dir>/checkout`: branch
/// `main`, origin `https://src.opensuse.org/owner/repo` — the
/// default instance, so the origin host matches — base the head
/// commit. The shape a real `checkout` records.
fn git_submit_checkout(dir: &TempDir) -> std::path::PathBuf {
    let checkout = dir.0.join("checkout");
    std::fs::create_dir_all(&checkout).unwrap();
    git_in(&checkout, &["init", "--quiet", "-b", "main"]);
    git_in(&checkout, &["config", "--local", "user.name", "geectl"]);
    git_in(
        &checkout,
        &["config", "--local", "user.email", "geectl@localhost"],
    );
    std::fs::write(checkout.join("foo.spec"), "Name: foo\n").unwrap();
    git_in(&checkout, &["add", "-A"]);
    git_in(
        &checkout,
        &["commit", "--quiet", "--no-verify", "-m", "initial"],
    );
    let head = git_head(&checkout);
    git_in(
        &checkout,
        &[
            "config",
            "--local",
            "remote.origin.url",
            "https://src.opensuse.org/owner/repo",
        ],
    );
    for (key, value) in [
        ("geectl.apiurl", "https://api.opensuse.org"),
        ("geectl.project", "home:alice"),
        ("geectl.package", "foo"),
        ("geectl.backend", "git"),
        ("geectl.base-rev", head.as_str()),
        ("geectl.base-srcmd5", ""),
    ] {
        git_in(&checkout, &["config", "--local", key, value]);
    }
    checkout
}

/// The HEAD SHA of the repo at `dir`.
fn git_head(dir: &std::path::Path) -> String {
    let out = Command::new("git")
        .current_dir(dir)
        .args(["rev-parse", "HEAD"])
        .output()
        .unwrap();
    assert!(out.status.success(), "rev-parse failed");
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

/// A git-backed checkout with a stopped rebase at `<dir>/checkout`:
/// branch `main` at the recorded base, an `upstream` branch one
/// commit ahead changing the same line of `foo.spec`, and a local
/// commit changing that line, so `git rebase upstream` stops with
/// `foo.spec` unmerged. Returns the checkout, the recorded base
/// SHA, and the upstream head SHA.
fn stopped_rebase_checkout(dir: &TempDir) -> (std::path::PathBuf, String, String) {
    stopped_rebase_checkout_with_stash(dir, false)
}

/// A stopped rebase with two stranded autostash entries on `bar.txt`
/// and the conflict resolved: the continue restores only the newest
/// entry. Returns the checkout, the recorded base SHA, and the
/// upstream head SHA.
fn stranded_autostash_checkout(dir: &TempDir) -> (std::path::PathBuf, String, String) {
    let (checkout, base, upstream) = stopped_rebase_checkout_with_stash(dir, true);
    std::fs::write(checkout.join("foo.spec"), "Name: resolved\n").unwrap();
    (checkout, base, upstream)
}

fn stopped_rebase_checkout_with_stash(
    dir: &TempDir,
    strand: bool,
) -> (std::path::PathBuf, String, String) {
    let checkout = git_submit_checkout(dir);
    let base = git_head(&checkout);
    if strand {
        // A second tracked file the rebase does not touch, with two
        // autostash entries stranded on it before the rebase starts.
        std::fs::write(checkout.join("bar.txt"), "bar\n").unwrap();
        git_in(&checkout, &["add", "-A"]);
        git_in(
            &checkout,
            &["commit", "--quiet", "--no-verify", "-m", "add bar"],
        );
        std::fs::write(checkout.join("bar.txt"), "bar v1\n").unwrap();
        git_in(&checkout, &["stash", "push", "-m", "geectl autostash"]);
        std::fs::write(checkout.join("bar.txt"), "bar v2\n").unwrap();
        git_in(&checkout, &["stash", "push", "-m", "geectl autostash"]);
    }
    git_in(&checkout, &["branch", "upstream"]);
    git_in(&checkout, &["checkout", "--quiet", "upstream"]);
    std::fs::write(checkout.join("foo.spec"), "Name: remote\n").unwrap();
    git_in(&checkout, &["add", "-A"]);
    git_in(
        &checkout,
        &["commit", "--quiet", "--no-verify", "-m", "remote change"],
    );
    let upstream = git_head(&checkout);
    git_in(&checkout, &["checkout", "--quiet", "main"]);
    std::fs::write(checkout.join("foo.spec"), "Name: local\n").unwrap();
    git_in(&checkout, &["add", "-A"]);
    git_in(
        &checkout,
        &["commit", "--quiet", "--no-verify", "-m", "local change"],
    );
    // Signing off, matching git_in: the rebase records the signing
    // option in its state for the later `update --continue`.
    let status = Command::new("git")
        .current_dir(&checkout)
        .args([
            "-c",
            "core.autocrlf=false",
            "-c",
            "commit.gpgsign=false",
            "-c",
            "tag.gpgsign=false",
            "-c",
            "push.gpgsign=false",
        ])
        .args(["rebase", "upstream"])
        .output()
        .unwrap()
        .status;
    assert!(!status.success(), "rebase unexpectedly succeeded");
    assert!(
        checkout.join(".git/rebase-merge").is_dir(),
        "no rebase-merge state"
    );
    (checkout, base, upstream)
}

#[test]
fn pull_request_submit_obs_dry_run_prints_plan() {
    let dir = TempDir::new();
    let addr = serve_routes(&[
        (
            "/source/home:alice/foo/foo.spec",
            "Name: foo\nVersion: 1.1\n%changelog\n",
        ),
        (
            "/source/home:alice/foo/foo.changes",
            "-------------------------------------------------------------------\nMon Dec 22 10:00:00 UTC 2026 - Packager <packager@example.com>\n\n- Initial package\n",
        ),
        (
            "/source/home:alice/foo",
            "<directory name=\"foo\" rev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" vrev=\"1\">\
        <entry md5=\"9444ad22a238286bca9bf649b2aef01d\" mtime=\"1282047302\" name=\"foo.spec\" size=\"10\" />\
        <entry md5=\"9444ad22a238286bca9bf649b2aef01d\" mtime=\"1282047302\" name=\"foo.changes\" size=\"10\" />\
        </directory>",
        ),
        (
            "/source/openSUSE:Factory/foo/_meta",
            "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"home:devel\" package=\"foo\"/></package>",
        ),
        ("/search/request", "<collection matches=\"0\"></collection>"),
    ]);
    let checkout = obs_submit_checkout(&dir, &format!("http://{addr}"));
    let out = geectl_isolated(&dir)
        .current_dir(&checkout)
        .args([
            "pull-request",
            "submit",
            "--target-project",
            "home:devel",
            "--description",
            "Update foo",
            "--changes-entry",
            "- Update to 1.1.",
        ])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "test-password")
        .env("GEECTL_GITEA_TOKEN", "test-token")
        .output()
        .unwrap();
    // A dry-run submit on OBS prints the plan with credentials
    // configured: the plan names no acting user, and the network
    // reads are the base revision for the freshness check and the
    // open-submissions search (empty here, so no warning lines).
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["reference"], serde_json::Value::Null);
    assert_eq!(value["superseded"], serde_json::Value::Null);
    assert_eq!(value["dry_run"], true);
    assert_eq!(
        value["plan"][0],
        "[dry-run] would: file submit request for foo to home:devel (unverified: dry-run does not check the scmsync target, the SLE/SLFO guard, source freshness, or open requests)"
    );
}

#[test]
fn pull_request_submit_obs_dry_run_without_credentials_fails_closed() {
    let dir = TempDir::new();
    let addr = serve_once(
        "<directory name=\"foo\" rev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" vrev=\"1\">\
        <entry md5=\"9444ad22a238286bca9bf649b2aef01d\" mtime=\"1282047302\" name=\"foo.spec\" size=\"10\" />\
        </directory>",
    );
    let checkout = obs_submit_checkout(&dir, &format!("http://{addr}"));
    let out = geectl_isolated(&dir)
        .current_dir(&checkout)
        .args([
            "pull-request",
            "submit",
            "--target-project",
            "home:devel",
            "--description",
            "Update foo",
            "--changes-entry",
            "- Update to 1.1.",
        ])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .output()
        .unwrap();
    // A dry-run submit on OBS needs its arm's credentials to
    // build its client now, so without them it fails closed
    // naming the missing credentials instead of planning.
    assert_eq!(out.status.code(), Some(51));
    assert!(
        out.stdout.is_empty(),
        "stdout must carry no plan on a closed failure: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    assert!(
        value["error"]["context"]
            .as_str()
            .unwrap()
            .contains("no OBS credentials configured"),
        "context: {}",
        value["error"]["context"]
    );
}

#[test]
fn pull_request_submit_obs_dry_run_with_instance_and_no_credentials_fails_closed() {
    // A filing verifies the devel record for every target against
    // the Factory package meta, so a dry-run plan needs credentials
    // like a live filing does: a flagged alias with nothing
    // configured fails closed naming the alias's variables instead
    // of planning, like `request file`.
    let dir = TempDir::new();
    let addr = serve_once(
        "<directory name=\"foo\" rev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" vrev=\"1\">\
        <entry md5=\"9444ad22a238286bca9bf649b2aef01d\" mtime=\"1282047302\" name=\"foo.spec\" size=\"10\" />\
        </directory>",
    );
    write_instances_config(&dir, &format!("[instances]\nother = \"http://{addr}\"\n"));
    let checkout = obs_submit_checkout(&dir, &format!("http://{addr}"));
    let out = geectl_isolated(&dir)
        .current_dir(&checkout)
        .args([
            "--instance",
            "other",
            "pull-request",
            "submit",
            "--target-project",
            "home:devel",
            "--description",
            "Update foo",
            "--changes-entry",
            "- Update to 1.1.",
        ])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .env_remove("GEECTL_OBS_USERNAME_OTHER")
        .env_remove("GEECTL_OBS_PASSWORD_OTHER")
        .env_remove("GEECTL_OBS_APIKEY_OTHER")
        .env_remove("GEECTL_OBS_APIKEY_FILE_OTHER")
        .env_remove("GEECTL_OBS_PASSWORD_FILE_OTHER")
        .env_remove("GEECTL_OBS_SSH_KEY_OTHER")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(51));
    assert!(
        out.stdout.is_empty(),
        "stdout must carry no plan on a closed failure: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("GEECTL_OBS_APIKEY_OTHER"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn pull_request_submit_obs_title_and_body_file_the_description() {
    let dir = TempDir::new();
    let addr = serve_routes(&[
        (
            "/source/home:alice/foo/foo.spec",
            "Name: foo\nVersion: 1.1\n%changelog\n",
        ),
        (
            "/source/home:alice/foo/foo.changes",
            "-------------------------------------------------------------------\nMon Dec 22 10:00:00 UTC 2026 - Packager <packager@example.com>\n\n- Initial package\n",
        ),
        (
            "/source/home:alice/foo",
            "<directory name=\"foo\" rev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" vrev=\"1\">\
        <entry md5=\"9444ad22a238286bca9bf649b2aef01d\" mtime=\"1282047302\" name=\"foo.spec\" size=\"10\" />\
        <entry md5=\"9444ad22a238286bca9bf649b2aef01d\" mtime=\"1282047302\" name=\"foo.changes\" size=\"10\" />
        </directory>",
        ),
        (
            "/source/openSUSE:Factory/foo/_meta",
            "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"home:devel\" package=\"foo\"/></package>",
        ),
        (
            "/search/request",
            "<collection matches=\"0\"></collection>",
        ),
    ]);
    let checkout = obs_submit_checkout(&dir, &format!("http://{addr}"));
    let out = geectl_isolated(&dir)
        .current_dir(&checkout)
        .args([
            "pull-request",
            "submit",
            "--target-project",
            "home:devel",
            "--title",
            "Update foo",
            "--body",
            "The body.",
            "--changes-entry",
            "- Update to 1.1.",
        ])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "test-password")
        .env("GEECTL_GITEA_TOKEN", "test-token")
        .output()
        .unwrap();
    // The shared --title/--body pair files on OBS too: the title
    // is the description headline, the body follows it (the
    // derivation itself is covered by the obs_submit_target unit
    // test); the dry-run plan is the same as the --description
    // spelling's. The credentials are configured: a dry-run act
    // needs its arm's credentials to build its client.
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["reference"], serde_json::Value::Null);
    assert_eq!(value["dry_run"], true);
    assert_eq!(
        value["plan"][0],
        "[dry-run] would: file submit request for foo to home:devel (unverified: dry-run does not check the scmsync target, the SLE/SLFO guard, source freshness, or open requests)"
    );
}

#[test]
fn pull_request_submit_obs_text_dry_run_prints_plan() {
    let dir = TempDir::new();
    let addr = serve_routes(&[
        (
            "/source/home:alice/foo/foo.spec",
            "Name: foo\nVersion: 1.1\n%changelog\n",
        ),
        (
            "/source/home:alice/foo/foo.changes",
            "-------------------------------------------------------------------\nMon Dec 22 10:00:00 UTC 2026 - Packager <packager@example.com>\n\n- Initial package\n",
        ),
        (
            "/source/home:alice/foo",
            "<directory name=\"foo\" rev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" vrev=\"1\">\
        <entry md5=\"9444ad22a238286bca9bf649b2aef01d\" mtime=\"1282047302\" name=\"foo.spec\" size=\"10\" />\
        <entry md5=\"9444ad22a238286bca9bf649b2aef01d\" mtime=\"1282047302\" name=\"foo.changes\" size=\"10\" />\
        </directory>",
        ),
        (
            "/source/openSUSE:Factory/foo/_meta",
            "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"home:devel\" package=\"foo\"/></package>",
        ),
        ("/search/request", "<collection matches=\"0\"></collection>"),
    ]);
    let checkout = obs_submit_checkout(&dir, &format!("http://{addr}"));
    let out = geectl_isolated(&dir)
        .current_dir(&checkout)
        .args([
            "--format",
            "text",
            "pull-request",
            "submit",
            "--target-project",
            "home:devel",
            "--description",
            "Update foo",
            "--changes-entry",
            "- Update to 1.1.",
        ])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "test-password")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "dry-run: would file a submit request for home:alice/foo to home:devel"
    );
}

#[test]
fn pull_request_submit_gitea_dry_run_prints_plan() {
    let dir = TempDir::new();
    let checkout = git_submit_checkout(&dir);
    // The fixture instance answers the parent resolution and the
    // base verification: the origin is a fork of pool/repo, and
    // main exists on the target.
    let addr = serve_gitea_submit(
        &[("/api/v1/repos/owner/repo", SUBMIT_FORK_REPO_JSON)],
        &["main"],
    );
    let origin = format!("http://{addr}/owner/repo");
    git_in(
        &checkout,
        &["config", "--local", "remote.origin.url", origin.as_str()],
    );
    let out = geectl_isolated(&dir)
        .current_dir(&checkout)
        .args([
            "pull-request",
            "submit",
            "--base",
            "main",
            "--title",
            "Update foo",
        ])
        .env("GEECTL_GITEA_URL", format!("http://{addr}"))
        .env("GEECTL_GITEA_TOKEN", "test-token")
        .output()
        .unwrap();
    // A dry-run submit on Gitea prints with a token configured
    // (the client needs one to build); the plan reads the parent
    // and the base but files nothing — the token is sent only on
    // those reads, never on a filing POST. The dry-run plan does
    // not fetch, and pr_create posts nothing.
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["reference"], serde_json::Value::Null);
    assert_eq!(value["superseded"], serde_json::Value::Null);
    assert_eq!(value["dry_run"], true);
    assert_eq!(
        value["plan"][0],
        "[dry-run] would: create pull request in pool/repo from owner:main to main"
    );
}

#[test]
fn pull_request_submit_gitea_text_dry_run_prints_plan() {
    let dir = TempDir::new();
    let checkout = git_submit_checkout(&dir);
    let addr = serve_gitea_submit(
        &[("/api/v1/repos/owner/repo", SUBMIT_FORK_REPO_JSON)],
        &["main"],
    );
    let origin = format!("http://{addr}/owner/repo");
    git_in(
        &checkout,
        &["config", "--local", "remote.origin.url", origin.as_str()],
    );
    let out = geectl_isolated(&dir)
        .current_dir(&checkout)
        .args([
            "--format",
            "text",
            "pull-request",
            "submit",
            "--base",
            "main",
            "--title",
            "Update foo",
        ])
        .env("GEECTL_GITEA_URL", format!("http://{addr}"))
        .env("GEECTL_GITEA_TOKEN", "test-token")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "dry-run: would open a pull request for pool/repo from owner:main to main"
    );
}

#[test]
fn pull_request_submit_gitea_instance_flag_uses_the_alias_token() {
    let dir = TempDir::new();
    let checkout = git_submit_checkout(&dir);
    let addr = serve_gitea_submit(
        &[("/api/v1/repos/owner/repo", SUBMIT_FORK_REPO_JSON)],
        &["main"],
    );
    let origin = format!("http://{addr}/owner/repo");
    git_in(
        &checkout,
        &["config", "--local", "remote.origin.url", origin.as_str()],
    );
    write_instances_config(&dir, "[instances]\nexample = \"https://api.example.org\"\n");
    // The alias URL names the OBS host, not the Gitea host: the
    // git side keeps the configured Gitea URL (the mock server),
    // and the flag selects only the alias's token variables.
    let out = geectl_isolated(&dir)
        .current_dir(&checkout)
        .args([
            "--instance",
            "example",
            "pull-request",
            "submit",
            "--base",
            "main",
            "--title",
            "Update foo",
        ])
        .env("GEECTL_GITEA_URL", format!("http://{addr}"))
        .env("GEECTL_GITEA_TOKEN_EXAMPLE", "alias-token")
        .output()
        .unwrap();
    // The flagged alias's token files the dry-run plan: no plain
    // token is set, so success proves the alias token resolved.
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(
        value["plan"][0],
        "[dry-run] would: create pull request in pool/repo from owner:main to main"
    );
}

#[test]
fn pull_request_submit_gitea_instance_flag_never_borrows_the_plain_token() {
    let dir = TempDir::new();
    let checkout = git_submit_checkout(&dir);
    let addr = serve_gitea_submit(
        &[("/api/v1/repos/owner/repo", SUBMIT_FORK_REPO_JSON)],
        &["main"],
    );
    let origin = format!("http://{addr}/owner/repo");
    git_in(
        &checkout,
        &["config", "--local", "remote.origin.url", origin.as_str()],
    );
    write_instances_config(&dir, "[instances]\nexample = \"https://api.example.org\"\n");
    // The alias URL names the OBS host, so the origin-host check
    // runs against the configured Gitea URL (the mock server) and
    // passes; the token resolution is what fails: the plain token
    // never serves the flagged alias.
    let out = geectl_isolated(&dir)
        .current_dir(&checkout)
        .args([
            "--instance",
            "example",
            "pull-request",
            "submit",
            "--base",
            "main",
            "--title",
            "Update foo",
        ])
        .env("GEECTL_GITEA_URL", format!("http://{addr}"))
        .env("GEECTL_GITEA_TOKEN", "plain-token")
        .output()
        .unwrap();
    // The plain token belongs to the configured instance and never
    // serves the flagged one: the call fails naming the alias vars.
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("GEECTL_GITEA_TOKEN_EXAMPLE"),
        "stderr: {stderr}"
    );
}

#[test]
fn pull_request_submit_gitea_instance_flag_unknown_alias_names_the_known_aliases() {
    let dir = TempDir::new();
    let checkout = git_submit_checkout(&dir);
    let addr = serve_gitea_submit(
        &[("/api/v1/repos/owner/repo", SUBMIT_FORK_REPO_JSON)],
        &["main"],
    );
    let origin = format!("http://{addr}/owner/repo");
    git_in(
        &checkout,
        &["config", "--local", "remote.origin.url", origin.as_str()],
    );
    write_instances_config(&dir, "[instances]\nexample = \"https://api.example.org\"\n");
    let out = geectl_isolated(&dir)
        .current_dir(&checkout)
        .args([
            "--instance",
            "missing",
            "pull-request",
            "submit",
            "--base",
            "main",
            "--title",
            "Update foo",
        ])
        .env("GEECTL_GITEA_URL", format!("http://{addr}"))
        .env("GEECTL_GITEA_TOKEN", "plain-token")
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("missing"), "stderr: {stderr}");
    assert!(stderr.contains("example"), "stderr: {stderr}");
}

#[test]
fn pull_request_submit_obs_with_repo_is_unsupported_flag() {
    let dir = TempDir::new();
    let checkout = obs_submit_checkout(&dir, "https://api.opensuse.org");
    let args = [
        "pull-request",
        "submit",
        "--target-project",
        "home:devel",
        "--description",
        "Update foo",
        "--changes-entry",
        "- Update to 1.1.",
        "--repo",
        "owner/repo",
    ];
    let out = geectl_isolated(&dir)
        .current_dir(&checkout)
        .args(args)
        .output()
        .unwrap();
    // UnsupportedFlagForBackend exits 38; --repo does not apply to an
    // OBS-native checkout. Auth precedes validation: with no
    // credentials the run fails closed (51); with credentials the
    // flag refuses before any network read.
    assert_eq!(out.status.code(), Some(51));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    let out = geectl_isolated(&dir)
        .current_dir(&checkout)
        .args(args)
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(38));
    assert!(String::from_utf8_lossy(&out.stdout).is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("unsupported_flag_for_backend"),
        "stderr: {stderr}"
    );
    assert!(stderr.contains("--repo"), "stderr: {stderr}");
}

#[test]
fn pull_request_submit_gitea_with_target_project_is_unsupported_flag() {
    let dir = TempDir::new();
    let checkout = git_submit_checkout(&dir);
    let args = [
        "pull-request",
        "submit",
        "--target-project",
        "home:devel",
        "--base",
        "main",
        "--title",
        "Update foo",
    ];
    let out = geectl_isolated(&dir)
        .current_dir(&checkout)
        .args(args)
        .output()
        .unwrap();
    // UnsupportedFlagForBackend exits 38; --target-project does not apply to a
    // git-backed checkout. Auth precedes validation: with no token
    // the run fails closed (51); with a token the flag refuses.
    assert_eq!(out.status.code(), Some(51));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    let out = geectl_isolated(&dir)
        .current_dir(&checkout)
        .args(args)
        .env("GEECTL_GITEA_TOKEN", "test-token")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(38));
    assert!(String::from_utf8_lossy(&out.stdout).is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("unsupported_flag_for_backend"),
        "stderr: {stderr}"
    );
    assert!(stderr.contains("--target-project"), "stderr: {stderr}");
}

/// A submit invocation that must fail with UnsupportedFlagForBackend
/// (exit 38): the args, and the substring the error must name. Every
/// case runs with credentials configured (OBS pair and Gitea token;
/// each arm uses its own): the refusal fires after the gate and
/// before any network read.
fn assert_submit_unsupported_flag(
    dir: &TempDir,
    checkout: &std::path::Path,
    args: &[&str],
    needle: &str,
) {
    let out = geectl_isolated(dir)
        .current_dir(checkout)
        .args(["pull-request", "submit"])
        .args(args)
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .env("GEECTL_GITEA_TOKEN", "test-token")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(38), "args: {args:?}");
    assert!(String::from_utf8_lossy(&out.stdout).is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("unsupported_flag_for_backend"),
        "args: {args:?} stderr: {stderr}"
    );
    assert!(stderr.contains(needle), "args: {args:?} stderr: {stderr}");
}

/// A submit invocation that must fail with InvalidInput (exit 2):
/// the args, and the substring the error must name. Every case
/// runs with credentials configured (OBS pair and Gitea token;
/// each arm uses its own): the refusal fires after the gate and
/// before any network read.
fn assert_submit_invalid_input(
    dir: &TempDir,
    checkout: &std::path::Path,
    args: &[&str],
    needle: &str,
) {
    let out = geectl_isolated(dir)
        .current_dir(checkout)
        .args(["pull-request", "submit"])
        .args(args)
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .env("GEECTL_GITEA_TOKEN", "test-token")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2), "args: {args:?}");
    assert!(String::from_utf8_lossy(&out.stdout).is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("invalid_input"),
        "args: {args:?} stderr: {stderr}"
    );
    assert!(stderr.contains(needle), "args: {args:?} stderr: {stderr}");
}

#[test]
fn pull_request_approve_commit_pin_on_obs_fails_closed_without_credentials() {
    // Auth precedes validation: a --commit pin is Gitea-only, and
    // the refusal runs after the arm's client resolves, so with
    // no credentials the run fails closed (51); with credentials
    // it refuses as unsupported for the backend.
    let dir = TempDir::new();
    let args = [
        "pull-request",
        "approve",
        "obs:123",
        "--commit",
        "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa",
    ];
    let out = geectl_isolated(&dir).args(args).output().unwrap();
    assert_eq!(out.status.code(), Some(51));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    let out = geectl_isolated(&dir)
        .args(args)
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(38));
    assert!(String::from_utf8_lossy(&out.stdout).is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("unsupported_flag_for_backend"),
        "stderr: {stderr}"
    );
    assert!(stderr.contains("--commit"), "stderr: {stderr}");
}

#[test]
fn pull_request_submit_obs_missing_required_flags_are_invalid_input() {
    let dir = TempDir::new();
    let checkout = obs_submit_checkout(&dir, "https://api.opensuse.org");
    // Each required flag missing in turn; the other two present.
    assert_submit_invalid_input(
        &dir,
        &checkout,
        &[
            "--description",
            "Update foo",
            "--changes-entry",
            "- Update to 1.1.",
        ],
        "--target-project",
    );
    assert_submit_invalid_input(
        &dir,
        &checkout,
        &[
            "--target-project",
            "home:devel",
            "--changes-entry",
            "- Update to 1.1.",
        ],
        "--description",
    );
    assert_submit_invalid_input(
        &dir,
        &checkout,
        &[
            "--target-project",
            "home:devel",
            "--description",
            "Update foo",
        ],
        "--changes-entry",
    );
}

#[test]
fn pull_request_submit_gitea_missing_required_flags_are_invalid_input() {
    let dir = TempDir::new();
    let checkout = git_submit_checkout(&dir);
    // --base now defaults (the scmsync branch, else the target's
    // default branch); only --title stays required.
    assert_submit_invalid_input(&dir, &checkout, &["--base", "main"], "--title");
}

#[test]
fn pull_request_submit_obs_foreign_flags_are_unsupported_flag() {
    let dir = TempDir::new();
    let checkout = obs_submit_checkout(&dir, "https://api.opensuse.org");
    let base = [
        "--target-project",
        "home:devel",
        "--description",
        "Update foo",
        "--changes-entry",
        "- Update to 1.1.",
    ];
    for (flag, value) in [
        ("--repo", "owner/repo"),
        ("--head", "feature"),
        ("--base", "main"),
    ] {
        let mut args: Vec<&str> = base.to_vec();
        args.push(flag);
        args.push(value);
        assert_submit_unsupported_flag(&dir, &checkout, &args, flag);
    }
    let mut args: Vec<&str> = base.to_vec();
    args.push("--draft");
    assert_submit_unsupported_flag(&dir, &checkout, &args, "--draft");
}

#[test]
fn pull_request_submit_gitea_foreign_flags_are_unsupported_flag() {
    let dir = TempDir::new();
    let checkout = git_submit_checkout(&dir);
    let base = ["--base", "main", "--title", "Update foo"];
    for (flag, value) in [
        ("--target-project", "home:devel"),
        ("--target-package", "foo"),
        ("--description", "Update foo"),
        ("--changes-entry", "- Update to 1.1."),
        ("--cve", "CVE-2026-1234"),
    ] {
        let mut args: Vec<&str> = base.to_vec();
        args.push(flag);
        args.push(value);
        assert_submit_unsupported_flag(&dir, &checkout, &args, flag);
    }
    let mut args: Vec<&str> = base.to_vec();
    args.push("--without-cleanup");
    assert_submit_unsupported_flag(&dir, &checkout, &args, "--without-cleanup");
}

#[test]
fn pull_request_submit_gitea_foreign_host_is_invalid_input() {
    let dir = TempDir::new();
    let checkout = git_submit_checkout(&dir);
    // The fixture origin is the default instance; point it at a
    // foreign host instead: same owner/repo shape, wrong instance.
    git_in(
        &checkout,
        &[
            "config",
            "--local",
            "remote.origin.url",
            "https://codeberg.org/owner/repo",
        ],
    );
    let out = geectl_isolated(&dir)
        .current_dir(&checkout)
        .args([
            "pull-request",
            "submit",
            "--base",
            "main",
            "--title",
            "Update foo",
        ])
        .env("GEECTL_GITEA_TOKEN", "test-token")
        .output()
        .unwrap();
    // InvalidInput exits 2; the origin host is not the configured
    // instance. The refusal precedes any filing, so the token is
    // never sent anywhere.
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stdout).is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("invalid_input"), "stderr: {stderr}");
    assert!(
        stderr.contains("not the configured Gitea instance"),
        "stderr: {stderr}"
    );
    assert!(stderr.contains("pass --repo"), "stderr: {stderr}");
}

#[test]
fn pull_request_submit_gitea_alias_token_dry_run_prints_plan() {
    let dir = TempDir::new();
    // A custom instance under an alias: the token lives only in
    // the alias variable, never in the plain one. The instance is
    // a loopback fixture, so the parent resolution and the base
    // verification answer.
    let addr = serve_gitea_submit(
        &[("/api/v1/repos/owner/repo", SUBMIT_FORK_REPO_JSON)],
        &["main"],
    );
    let config_dir = dir.0.join("geectl");
    std::fs::create_dir_all(&config_dir).unwrap();
    std::fs::write(
        config_dir.join("config.toml"),
        format!("[instances]\ncustom = \"http://{addr}\"\n"),
    )
    .unwrap();
    let checkout = git_submit_checkout(&dir);
    let origin = format!("http://{addr}/owner/repo");
    git_in(
        &checkout,
        &["config", "--local", "remote.origin.url", origin.as_str()],
    );
    let out = geectl_isolated(&dir)
        .current_dir(&checkout)
        .args([
            "pull-request",
            "submit",
            "--base",
            "main",
            "--title",
            "Update foo",
        ])
        .env("GEECTL_GITEA_URL", format!("http://{addr}"))
        .env("GEECTL_GITEA_TOKEN_CUSTOM", "alias-token")
        .output()
        .unwrap();
    // The alias token resolves for the client and the fetch alike:
    // one resolution, shared. The dry-run plan prints; the reads
    // resolve the parent and the base, nothing is filed.
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["reference"], serde_json::Value::Null);
    assert_eq!(value["dry_run"], true);
    assert_eq!(
        value["plan"][0],
        "[dry-run] would: create pull request in pool/repo from owner:main to main"
    );
}

#[test]
fn pull_request_submit_gitea_base_with_path_reports_the_base() {
    let dir = TempDir::new();
    let checkout = git_submit_checkout(&dir);
    // The origin host matches the configured base; the base itself
    // is malformed (a path). Auth precedes validation: with no
    // token the run fails closed (51); with a token the base
    // validates first and the error names the base, never the
    // missing token.
    git_in(
        &checkout,
        &[
            "config",
            "--local",
            "remote.origin.url",
            "https://host/owner/repo",
        ],
    );
    let args = [
        "pull-request",
        "submit",
        "--base",
        "main",
        "--title",
        "Update foo",
    ];
    let out = geectl_isolated(&dir)
        .current_dir(&checkout)
        .args(args)
        .env("GEECTL_GITEA_URL", "https://host/evil")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(51));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    let out = geectl_isolated(&dir)
        .current_dir(&checkout)
        .args(args)
        .env("GEECTL_GITEA_URL", "https://host/evil")
        .env("GEECTL_GITEA_TOKEN", "test-token")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stdout).is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    // The base validates first: the error names the base, never
    // the token.
    assert!(stderr.contains("invalid_input"), "stderr: {stderr}");
    assert!(stderr.contains("Gitea base URL"), "stderr: {stderr}");
    assert!(
        !stderr.contains("no Gitea token configured"),
        "stderr: {stderr}"
    );
}

#[test]
fn pull_request_submit_gitea_pool_factory_base_is_invalid_input() {
    let dir = TempDir::new();
    let checkout = git_submit_checkout(&dir);
    assert_submit_invalid_input(
        &dir,
        &checkout,
        &[
            "--repo",
            "pool/repo",
            "--base",
            "factory",
            "--title",
            "Update foo",
        ],
        "the factory branch does not take pull requests",
    );
}

#[test]
fn pull_request_submit_gitea_non_pool_factory_default_base_plans() {
    let dir = TempDir::new();
    let checkout = git_submit_checkout(&dir);
    let addr = serve_gitea_submit(
        &[
            (
                "/api/v1/repos/owner/repo",
                r#"{"owner": {"login": "owner"}, "name": "repo", "full_name": "owner/repo", "parent": {"owner": {"login": "tree-sitter"}, "name": "tree-sitter-javascript", "full_name": "tree-sitter/tree-sitter-javascript"}, "default_branch": "main", "private": false, "clone_url": "http://127.0.0.1/owner/repo.git", "ssh_url": "gitea@127.0.0.1:owner/repo.git"}"#,
            ),
            (
                "/api/v1/repos/tree-sitter/tree-sitter-javascript",
                r#"{"owner": {"login": "tree-sitter"}, "name": "tree-sitter-javascript", "full_name": "tree-sitter/tree-sitter-javascript", "parent": null, "default_branch": "factory", "private": false, "clone_url": "http://127.0.0.1/tree-sitter/tree-sitter-javascript.git", "ssh_url": "gitea@127.0.0.1:tree-sitter/tree-sitter-javascript.git"}"#,
            ),
        ],
        &["factory"],
    );
    let origin = format!("http://{addr}/owner/repo");
    git_in(
        &checkout,
        &["config", "--local", "remote.origin.url", origin.as_str()],
    );
    let out = geectl_isolated(&dir)
        .current_dir(&checkout)
        .args(["pull-request", "submit", "--title", "Update foo"])
        .env("GEECTL_GITEA_URL", format!("http://{addr}"))
        .env("GEECTL_GITEA_TOKEN", "test-token")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(
        value["plan"][0],
        "[dry-run] would: create pull request in tree-sitter/tree-sitter-javascript from owner:main to factory"
    );
}

#[test]
fn pull_request_submit_gitea_base_defaults_from_the_scmsync_branch() {
    let dir = TempDir::new();
    let checkout = git_submit_checkout(&dir);
    git_in(
        &checkout,
        &["config", "--local", "geectl.scmsync-branch", "devel"],
    );
    let addr = serve_gitea_submit(
        &[("/api/v1/repos/owner/repo", SUBMIT_FORK_REPO_JSON)],
        &["devel"],
    );
    let origin = format!("http://{addr}/owner/repo");
    git_in(
        &checkout,
        &["config", "--local", "remote.origin.url", origin.as_str()],
    );
    let out = geectl_isolated(&dir)
        .current_dir(&checkout)
        .args(["pull-request", "submit", "--title", "Update foo"])
        .env("GEECTL_GITEA_URL", format!("http://{addr}"))
        .env("GEECTL_GITEA_TOKEN", "test-token")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(
        value["plan"][0],
        "[dry-run] would: create pull request in pool/repo from owner:main to devel"
    );
}

#[test]
fn pull_request_submit_gitea_base_defaults_from_the_target_default_branch() {
    let dir = TempDir::new();
    let checkout = git_submit_checkout(&dir);
    // No scmsync branch on this checkout: the base falls back to
    // the target repo's default branch (devel on pool/repo).
    let addr = serve_gitea_submit(
        &[
            ("/api/v1/repos/owner/repo", SUBMIT_FORK_REPO_JSON),
            ("/api/v1/repos/pool/repo", SUBMIT_PARENT_REPO_JSON),
        ],
        &["devel"],
    );
    let origin = format!("http://{addr}/owner/repo");
    git_in(
        &checkout,
        &["config", "--local", "remote.origin.url", origin.as_str()],
    );
    let out = geectl_isolated(&dir)
        .current_dir(&checkout)
        .args(["pull-request", "submit", "--title", "Update foo"])
        .env("GEECTL_GITEA_URL", format!("http://{addr}"))
        .env("GEECTL_GITEA_TOKEN", "test-token")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(
        value["plan"][0],
        "[dry-run] would: create pull request in pool/repo from owner:main to devel"
    );
}

#[test]
fn pull_request_submit_gitea_origin_not_a_fork_is_invalid_input() {
    let dir = TempDir::new();
    let checkout = git_submit_checkout(&dir);
    let addr = serve_gitea_submit(
        &[("/api/v1/repos/owner/repo", SUBMIT_NOFORK_REPO_JSON)],
        &[],
    );
    let origin = format!("http://{addr}/owner/repo");
    git_in(
        &checkout,
        &["config", "--local", "remote.origin.url", origin.as_str()],
    );
    let out = geectl_isolated(&dir)
        .current_dir(&checkout)
        .args(["pull-request", "submit", "--title", "Update foo"])
        .env("GEECTL_GITEA_URL", format!("http://{addr}"))
        .env("GEECTL_GITEA_TOKEN", "test-token")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stdout).is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("invalid_input"), "stderr: {stderr}");
    assert!(stderr.contains("not a fork"), "stderr: {stderr}");
}

#[test]
fn pull_request_submit_gitea_target_not_parent_is_invalid_input() {
    let dir = TempDir::new();
    let checkout = git_submit_checkout(&dir);
    let addr = serve_gitea_submit(&[("/api/v1/repos/owner/repo", SUBMIT_FORK_REPO_JSON)], &[]);
    let origin = format!("http://{addr}/owner/repo");
    git_in(
        &checkout,
        &["config", "--local", "remote.origin.url", origin.as_str()],
    );
    let out = geectl_isolated(&dir)
        .current_dir(&checkout)
        .args([
            "pull-request",
            "submit",
            "--repo",
            "other/repo",
            "--base",
            "main",
            "--title",
            "Update foo",
        ])
        .env("GEECTL_GITEA_URL", format!("http://{addr}"))
        .env("GEECTL_GITEA_TOKEN", "test-token")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stdout).is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("invalid_input"), "stderr: {stderr}");
    assert!(stderr.contains("not the parent"), "stderr: {stderr}");
}

#[test]
fn pull_request_submit_gitea_missing_base_is_invalid_input() {
    let dir = TempDir::new();
    let checkout = git_submit_checkout(&dir);
    // The fixture answers the parent resolution only: the base
    // branch read answers 404.
    let addr = serve_gitea_submit(&[("/api/v1/repos/owner/repo", SUBMIT_FORK_REPO_JSON)], &[]);
    let origin = format!("http://{addr}/owner/repo");
    git_in(
        &checkout,
        &["config", "--local", "remote.origin.url", origin.as_str()],
    );
    let out = geectl_isolated(&dir)
        .current_dir(&checkout)
        .args([
            "pull-request",
            "submit",
            "--base",
            "nope",
            "--title",
            "Update foo",
        ])
        .env("GEECTL_GITEA_URL", format!("http://{addr}"))
        .env("GEECTL_GITEA_TOKEN", "test-token")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stdout).is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("invalid_input"), "stderr: {stderr}");
    assert!(
        stderr.contains("does not exist on pool/repo"),
        "stderr: {stderr}"
    );
}

#[test]
fn build_results_without_credentials_fails_with_missing_credentials_error() {
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["build", "results", "openSUSE:Factory"])
        .output()
        .unwrap();
    // MissingCredentials exits 51; the build reads require OBS Basic
    // credentials and fail loudly without them.
    assert_eq!(out.status.code(), Some(51));
    assert!(String::from_utf8_lossy(&out.stdout).is_empty());
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    assert!(
        value["error"]["context"]
            .as_str()
            .unwrap()
            .contains("GEECTL_OBS_USERNAME")
    );
}

#[test]
fn pull_request_show_obs_without_credentials_fails_with_missing_credentials_error() {
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["pull-request", "show", "obs:123"])
        .output()
        .unwrap();
    // MissingCredentials exits 51; an `obs:` read needs OBS Basic
    // credentials and fails loudly without them.
    assert_eq!(out.status.code(), Some(51));
    assert!(String::from_utf8_lossy(&out.stdout).is_empty());
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    assert!(
        value["error"]["context"]
            .as_str()
            .unwrap()
            .contains("GEECTL_OBS_USERNAME")
    );
}

#[test]
fn pull_request_show_gitea_without_credentials_fails_with_missing_credentials_error() {
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["pull-request", "show", "gitea:openSUSE/geectl#122"])
        .output()
        .unwrap();
    // MissingCredentials exits 51; a `gitea:` read needs the Bearer token
    // and fails loudly without it.
    assert_eq!(out.status.code(), Some(51));
    assert!(String::from_utf8_lossy(&out.stdout).is_empty());
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    assert!(
        value["error"]["context"]
            .as_str()
            .unwrap()
            .contains("GEECTL_GITEA_TOKEN")
    );
}

#[test]
fn pull_request_show_garbage_handle_fails_closed_without_credentials() {
    // Auth precedes the handle parse: with no credentials the run
    // fails closed (51); with credentials the bad handle fails as
    // InvalidInput before any read.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["pull-request", "show", "garbage"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(51));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    let out = geectl_isolated(&dir)
        .args(["pull-request", "show", "garbage"])
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
    assert!(
        value["error"]["context"]
            .as_str()
            .unwrap()
            .contains("invalid pull-request handle"),
        "context: {}",
        value["error"]["context"]
    );
}

#[test]
fn pull_request_diff_garbage_handle_fails_closed_without_credentials() {
    // Auth precedes the handle parse: with no credentials the run
    // fails closed (51); with credentials the bad handle fails as
    // InvalidInput before any read.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["pull-request", "diff", "garbage"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(51));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    let out = geectl_isolated(&dir)
        .args(["pull-request", "diff", "garbage"])
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
    assert!(
        value["error"]["context"]
            .as_str()
            .unwrap()
            .contains("invalid pull-request handle"),
        "context: {}",
        value["error"]["context"]
    );
}

#[test]
fn pull_request_comments_garbage_handle_fails_closed_without_credentials() {
    // Auth precedes the handle parse: with no credentials the run
    // fails closed (51); with credentials the bad handle fails as
    // InvalidInput before any read.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["pull-request", "comments", "garbage"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(51));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    let out = geectl_isolated(&dir)
        .args(["pull-request", "comments", "garbage"])
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
    assert!(
        value["error"]["context"]
            .as_str()
            .unwrap()
            .contains("invalid pull-request handle"),
        "context: {}",
        value["error"]["context"]
    );
}

#[test]
fn pull_request_comment_garbage_handle_fails_closed_without_credentials() {
    // Auth precedes the handle parse: with no credentials the run
    // fails closed (51); with credentials the bad handle fails as
    // InvalidInput before any read.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["pull-request", "comment", "garbage", "--body", "hi"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(51));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    let out = geectl_isolated(&dir)
        .args(["pull-request", "comment", "garbage", "--body", "hi"])
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
    assert!(
        value["error"]["context"]
            .as_str()
            .unwrap()
            .contains("invalid pull-request handle"),
        "context: {}",
        value["error"]["context"]
    );
}

#[test]
fn pull_request_approve_garbage_handle_fails_closed_without_credentials() {
    // Auth precedes the handle parse: with no credentials the run
    // fails closed (51); with credentials the bad handle fails as
    // InvalidInput before any read.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["pull-request", "approve", "garbage"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(51));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    let out = geectl_isolated(&dir)
        .args(["pull-request", "approve", "garbage"])
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
    assert!(
        value["error"]["context"]
            .as_str()
            .unwrap()
            .contains("invalid pull-request handle"),
        "context: {}",
        value["error"]["context"]
    );
}

#[test]
fn pull_request_request_changes_garbage_handle_fails_closed_without_credentials() {
    // Auth precedes the handle parse: with no credentials the run
    // fails closed (51); with credentials the bad handle fails as
    // InvalidInput before any read.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["pull-request", "request-changes", "garbage"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(51));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    let out = geectl_isolated(&dir)
        .args(["pull-request", "request-changes", "garbage"])
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
    assert!(
        value["error"]["context"]
            .as_str()
            .unwrap()
            .contains("invalid pull-request handle"),
        "context: {}",
        value["error"]["context"]
    );
}

#[test]
fn pull_request_request_review_garbage_handle_fails_closed_without_credentials() {
    // Auth precedes the handle parse: with no credentials the run
    // fails closed (51); with credentials the bad handle fails as
    // InvalidInput before any read.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "pull-request",
            "request-review",
            "garbage",
            "--reviewer",
            "alice",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(51));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    let out = geectl_isolated(&dir)
        .args([
            "pull-request",
            "request-review",
            "garbage",
            "--reviewer",
            "alice",
        ])
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
    assert!(
        value["error"]["context"]
            .as_str()
            .unwrap()
            .contains("invalid pull-request handle"),
        "context: {}",
        value["error"]["context"]
    );
}

#[test]
fn pull_request_cancel_review_request_garbage_handle_fails_closed_without_credentials() {
    // Auth precedes the handle parse: with no credentials the run
    // fails closed (51); with credentials the bad handle fails as
    // InvalidInput before any read.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "pull-request",
            "cancel-review-request",
            "garbage",
            "--reviewer",
            "alice",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(51));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    let out = geectl_isolated(&dir)
        .args([
            "pull-request",
            "cancel-review-request",
            "garbage",
            "--reviewer",
            "alice",
        ])
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
    assert!(
        value["error"]["context"]
            .as_str()
            .unwrap()
            .contains("invalid pull-request handle"),
        "context: {}",
        value["error"]["context"]
    );
}

#[test]
fn pull_request_merge_garbage_handle_fails_closed_without_credentials() {
    // Auth precedes the handle parse: with no credentials the run
    // fails closed (51); with credentials the bad handle fails as
    // InvalidInput before any read.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["pull-request", "merge", "garbage"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(51));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    let out = geectl_isolated(&dir)
        .args(["pull-request", "merge", "garbage"])
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
    assert!(
        value["error"]["context"]
            .as_str()
            .unwrap()
            .contains("invalid pull-request handle"),
        "context: {}",
        value["error"]["context"]
    );
}

#[test]
fn pull_request_decline_garbage_handle_fails_closed_without_credentials() {
    // Auth precedes the handle parse: with no credentials the run
    // fails closed (51); with credentials the bad handle fails as
    // InvalidInput before any read.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["pull-request", "decline", "garbage"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(51));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    let out = geectl_isolated(&dir)
        .args(["pull-request", "decline", "garbage"])
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
    assert!(
        value["error"]["context"]
            .as_str()
            .unwrap()
            .contains("invalid pull-request handle"),
        "context: {}",
        value["error"]["context"]
    );
}

#[test]
fn pull_request_withdraw_garbage_handle_fails_closed_without_credentials() {
    // Auth precedes the handle parse: with no credentials the run
    // fails closed (51); with credentials the bad handle fails as
    // InvalidInput before any read.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["pull-request", "withdraw", "garbage"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(51));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    let out = geectl_isolated(&dir)
        .args(["pull-request", "withdraw", "garbage"])
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
    assert!(
        value["error"]["context"]
            .as_str()
            .unwrap()
            .contains("invalid pull-request handle"),
        "context: {}",
        value["error"]["context"]
    );
}

#[test]
fn pull_request_reopen_garbage_handle_fails_closed_without_credentials() {
    // Auth precedes the handle parse: with no credentials the run
    // fails closed (51); with credentials the bad handle fails as
    // InvalidInput before any read.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["pull-request", "reopen", "garbage"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(51));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    let out = geectl_isolated(&dir)
        .args(["pull-request", "reopen", "garbage"])
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
    assert!(
        value["error"]["context"]
            .as_str()
            .unwrap()
            .contains("invalid pull-request handle"),
        "context: {}",
        value["error"]["context"]
    );
}

#[test]
fn gitea_maintainers_without_credentials_fails_with_missing_credentials_error() {
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["gitea", "maintainers", "pool", "systemd"])
        .output()
        .unwrap();
    // MissingCredentials exits 51; a `gitea:` read needs the Bearer <redacted>
    // and fails loudly without it.
    assert_eq!(out.status.code(), Some(51));
    assert!(String::from_utf8_lossy(&out.stdout).is_empty());
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    assert!(
        value["error"]["context"]
            .as_str()
            .unwrap()
            .contains("GEECTL_GITEA_TOKEN")
    );
}

#[test]
fn build_results_without_credentials_renders_text_error() {
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["--format", "text", "build", "results", "openSUSE:Factory"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(51));
    assert!(String::from_utf8_lossy(&out.stdout).is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    // Text mode renders `error:` + `remediation:` lines, not JSON.
    assert!(stderr.contains("error: no OBS credentials configured (GEECTL_OBS_USERNAME + GEECTL_OBS_SSH_KEY (SSH Signature, preferred; for api.opensuse.org register the public key in SUSE ID at id.suse.com, Settings → Credentials → Keys, not on the OBS profile); or GEECTL_OBS_USERNAME + GEECTL_OBS_PASSWORD[_FILE] (Basic, fallback only); GEECTL_OBS_APIKEY[_FILE] (Bearer, only on instances supporting it — api.opensuse.org rejects Bearer, OBS tokens are trigger-scoped only))"));
    assert!(stderr.contains("remediation: configure credentials and retry"));
    assert!(serde_json::from_str::<serde_json::Value>(stderr.trim()).is_err());
}

#[test]
fn build_results_all_instances_conflicts_with_oldstate() {
    // A state hash is per instance, so the merged read refuses it:
    // clap refuses the combination as a parse error (exit 2) before
    // any work runs.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "build",
            "results",
            "openSUSE:Factory",
            "--all-instances",
            "--oldstate",
            "abc123",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stdout).is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("all-instances"), "stderr: {stderr}");
    assert!(stderr.contains("oldstate"), "stderr: {stderr}");
}

#[test]
fn build_results_all_instances_without_credentials_fails_with_missing_credentials_error() {
    // One configured instance only: the merged read reports that
    // instance's own failure unchanged (exit 51, the missing
    // credentials named).
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["build", "results", "openSUSE:Factory", "--all-instances"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(51));
    assert!(String::from_utf8_lossy(&out.stdout).is_empty());
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    assert!(
        value["error"]["context"]
            .as_str()
            .unwrap()
            .contains("GEECTL_OBS_USERNAME")
    );
}

#[test]
fn build_results_all_instances_merges_two_stub_instances() {
    // The merged read itself (`results_all_instances`) against two
    // stub instances: the default instance answers one matrix, the
    // `[instances]` entry another, and one view carries both — text
    // and JSON alike.
    let factory = serve_many(
        "<resultlist state=\"aaa\"><result project=\"testproject\" repository=\"standard\" arch=\"x86_64\" code=\"published\" state=\"published\"><status package=\"foo\" code=\"succeeded\" /></result></resultlist>",
    );
    let local = serve_many(
        "<resultlist state=\"bbb\"><result project=\"testproject\" repository=\"standard\" arch=\"x86_64\" code=\"published\" state=\"published\"><status package=\"foo\" code=\"failed\" /></result></resultlist>",
    );
    let dir = TempDir::new();
    let config_dir = dir.0.join("geectl");
    fs::create_dir_all(&config_dir).unwrap();
    fs::write(
        config_dir.join("config.toml"),
        format!("[instances]\nlocal = \"http://{local}\"\n"),
    )
    .unwrap();
    let run = |format: &str| {
        geectl_isolated(&dir)
            .args([
                "--format",
                format,
                "build",
                "results",
                "testproject",
                "--all-instances",
            ])
            .env("GEECTL_OBS_URL", format!("http://{factory}"))
            .env("GEECTL_OBS_USERNAME", "factory-user")
            .env("GEECTL_OBS_PASSWORD", "factory-secret")
            .env("GEECTL_OBS_USERNAME_LOCAL", "local-user")
            .env("GEECTL_OBS_PASSWORD_LOCAL", "local-secret")
            .output()
            .unwrap()
    };
    let out = run("text");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        format!(
            "project: testproject\ninstance: default (http://{factory})\nREPOSITORY ARCH   PACKAGE CODE\nstandard   x86_64 foo     succeeded\n1 succeeded\nstate: aaa\ninstance: local (http://{local})\nREPOSITORY ARCH   PACKAGE CODE\nstandard   x86_64 foo     failed\n1 failed\nstate: bbb"
        )
    );
    let out = run("json");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["project"], "testproject");
    assert_eq!(value["instances"][0]["alias"], "default");
    assert_eq!(
        value["instances"][0]["api_url"],
        format!("http://{factory}")
    );
    assert_eq!(value["instances"][0]["state"], "aaa");
    assert_eq!(
        value["instances"][0]["results"][0]["statuses"][0]["code"],
        "succeeded"
    );
    assert_eq!(value["instances"][1]["alias"], "local");
    assert_eq!(value["instances"][1]["api_url"], format!("http://{local}"));
    assert_eq!(value["instances"][1]["state"], "bbb");
    assert_eq!(
        value["instances"][1]["results"][0]["statuses"][0]["code"],
        "failed"
    );
}

/// One resultlist cell for the build-comment serve tests: the
/// `local` stub instance reports `foo` succeeded in
/// `standard/x86_64`.
const BUILD_COMMENT_RESULTS_XML: &str = r#"<resultlist state="aaa"><result project="testproject" repository="standard" arch="x86_64" code="published" state="published"><status package="foo" code="succeeded" /></result></resultlist>"#;

/// The build-comment serve setup: the default (production)
/// instance has no credentials, so its read fails as that
/// instance's error without any network; the `local` stub
/// instance answers the results; the Gitea stub records the
/// post. Returns the Gitea address and its recorder plus the
/// temp dir holding the `[instances]` config.
fn build_comment_setup() -> (
    std::net::SocketAddr,
    std::sync::mpsc::Receiver<(String, String, String)>,
    TempDir,
) {
    let results = serve_many(BUILD_COMMENT_RESULTS_XML);
    let (gitea, recorded) = serve_gitea_comments();
    let dir = TempDir::new();
    let config_dir = dir.0.join("geectl");
    fs::create_dir_all(&config_dir).unwrap();
    fs::write(
        config_dir.join("config.toml"),
        format!("[instances]\nlocal = \"http://{results}\"\n"),
    )
    .unwrap();
    (gitea, recorded, dir)
}

fn build_comment_env(
    cmd: &mut std::process::Command,
    gitea: std::net::SocketAddr,
) -> &mut std::process::Command {
    cmd.env("GEECTL_OBS_URL", "https://api.opensuse.org")
        .env("GEECTL_OBS_USERNAME_LOCAL", "local-user")
        .env("GEECTL_OBS_PASSWORD_LOCAL", "local-secret")
        .env("GEECTL_GITEA_URL", format!("http://{gitea}"))
        .env("GEECTL_GITEA_TOKEN", "dummy-token")
        // The default instance must fail on missing credentials, not
        // find an API key in the ambient environment: strip it, so
        // the read stays offline and deterministic.
        .env_remove("GEECTL_OBS_APIKEY")
        .env_remove("GEECTL_OBS_APIKEY_FILE")
        .env_remove("GEECTL_OBS_SSH_KEY")
}

#[test]
fn gitea_build_comment_dry_run_plans_and_posts_nothing() {
    let (gitea, recorded, dir) = build_comment_setup();
    let link = "https://build.opensuse.org/package/show/testproject/foo";
    let run = |format: &str| {
        let mut cmd = geectl_isolated(&dir);
        cmd.args([
            "--format",
            format,
            "gitea",
            "build-comment",
            "gitea:owner/repo#122",
            "--project",
            "testproject",
            "--package",
            "foo",
        ]);
        build_comment_env(&mut cmd, gitea);
        cmd.output().unwrap()
    };
    let out = run("text");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(stdout.contains(link), "stdout: {stdout}");
    assert!(
        stdout.contains("instance: default (https://api.opensuse.org): error:"),
        "stdout: {stdout}"
    );
    assert!(stdout.contains("GEECTL_OBS_USERNAME"), "stdout: {stdout}");
    assert!(
        stdout.contains("instance: local (http://"),
        "stdout: {stdout}"
    );
    assert!(
        stdout.contains("standard/x86_64: succeeded"),
        "stdout: {stdout}"
    );
    assert!(
        stdout.contains(
            "dry-run: would post the build-link comment on gitea:owner/repo#122 for testproject/foo:"
        ),
        "stdout: {stdout}"
    );
    // The plan carries the comment post; the Gitea stub saw nothing.
    let out = run("json");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["link"], link);
    assert_eq!(value["comment"], serde_json::Value::Null);
    assert_eq!(value["dry_run"], true);
    let plan = value["plan"].as_array().expect("payload carries a plan");
    assert!(
        plan.iter().any(|line| line
            .as_str()
            .unwrap()
            .contains("comment on pull request owner/repo#122")),
        "plan: {plan:?}"
    );
    assert!(
        recorded.try_iter().next().is_none(),
        "dry-run posted to Gitea"
    );
}

#[test]
fn gitea_build_comment_dry_run_plans_with_a_token() {
    // A dry-run act plans with its arm's token: the
    // build-comment plan needs a Gitea token to build its client.
    let (gitea, recorded, dir) = build_comment_setup();
    let mut cmd = geectl_isolated(&dir);
    cmd.args([
        "--format",
        "text",
        "gitea",
        "build-comment",
        "gitea:owner/repo#122",
        "--project",
        "testproject",
        "--package",
        "foo",
    ]);
    build_comment_env(&mut cmd, gitea);
    cmd.env("GEECTL_GITEA_TOKEN", "test-token");
    let out = cmd.output().unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(
        stdout.contains(
            "dry-run: would post the build-link comment on gitea:owner/repo#122 for testproject/foo:"
        ),
        "stdout: {stdout}"
    );
    assert!(
        recorded.try_iter().next().is_none(),
        "dry-run posted to Gitea"
    );
}

#[test]
fn gitea_build_comment_invalid_project_fails_closed_without_token() {
    // Auth precedes validation: the Gitea client builds before
    // the build link forms, so with no token the run fails
    // closed (51); with a token the invalid project fails as
    // InvalidInput.
    let dir = TempDir::new();
    let args = [
        "gitea",
        "build-comment",
        "gitea:owner/repo#122",
        "--project",
        "!!not-a-name",
        "--package",
        "foo",
    ];
    let out = geectl_isolated(&dir).args(args).output().unwrap();
    assert!(!out.status.success());
    assert_eq!(out.status.code(), Some(51));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    let out = geectl_isolated(&dir)
        .args(args)
        .env("GEECTL_GITEA_TOKEN", "tok-fake")
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert_eq!(out.status.code(), Some(2));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
}

#[test]
fn gitea_build_comment_invalid_reference_fails_closed_without_token() {
    // Auth precedes validation: the handle parses after the
    // Gitea client resolves, so with no token the run fails
    // closed (51); with a token the bad handle fails as
    // InvalidInput.
    let dir = TempDir::new();
    let args = [
        "gitea",
        "build-comment",
        "nonsense",
        "--project",
        "testproject",
        "--package",
        "foo",
    ];
    let out = geectl_isolated(&dir).args(args).output().unwrap();
    assert_eq!(out.status.code(), Some(51));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    let out = geectl_isolated(&dir)
        .args(args)
        .env("GEECTL_GITEA_TOKEN", "tok-fake")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
}

#[test]
fn gitea_build_comment_live_posts_once() {
    let (gitea, recorded, dir) = build_comment_setup();
    let link = "https://build.opensuse.org/package/show/testproject/foo";
    let mut cmd = geectl_isolated(&dir);
    cmd.args([
        "--live",
        "--format",
        "text",
        "gitea",
        "build-comment",
        "gitea:owner/repo#122",
        "--project",
        "testproject",
        "--package",
        "foo",
    ]);
    build_comment_env(&mut cmd, gitea);
    let out = cmd.output().unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(
        stdout.contains(
            "posted the build-link comment on gitea:owner/repo#122 (comment 7 by scarabeusiv) for testproject/foo:"
        ),
        "stdout: {stdout}"
    );
    assert!(stdout.contains(link), "stdout: {stdout}");
    let requests: Vec<_> = recorded.try_iter().collect();
    assert_eq!(requests.len(), 1, "live posts exactly once: {requests:?}");
    let (method, target, body) = &requests[0];
    assert_eq!(method, "POST");
    assert_eq!(target, "/api/v1/repos/owner/repo/issues/122/comments");
    let posted: serde_json::Value = serde_json::from_str(body).unwrap();
    let comment = posted["body"].as_str().unwrap();
    assert!(comment.contains(link), "posted body: {comment}");
    assert!(
        comment.contains("instance: default (https://api.opensuse.org): error:"),
        "posted body: {comment}"
    );
    assert!(
        comment.contains("standard/x86_64: succeeded"),
        "posted body: {comment}"
    );
}

#[test]
fn gitea_build_comment_refuses_an_obs_reference() {
    // Auth precedes validation: the OBS refusal runs after the
    // Gitea client resolves, so with no token the run fails
    // closed (51); with a token it refuses as unsupported for
    // the backend.
    let dir = TempDir::new();
    let args = [
        "gitea",
        "build-comment",
        "obs:123",
        "--project",
        "testproject",
        "--package",
        "foo",
    ];
    let out = geectl_isolated(&dir).args(args).output().unwrap();
    assert_eq!(out.status.code(), Some(51));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    let out = geectl_isolated(&dir)
        .args(args)
        .env("GEECTL_GITEA_TOKEN", "tok-fake")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(38));
    assert!(String::from_utf8_lossy(&out.stdout).is_empty());
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "unsupported_flag_for_backend");
    assert!(
        value["error"]["context"]
            .as_str()
            .unwrap()
            .contains("OBS submit request"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn gitea_build_comment_refuses_a_non_production_host() {
    // The stub stands in for a non-production OBS: the link forms
    // before the results read, so the stub answers nothing and the
    // Gitea stub sees no post.
    let results = serve_many(BUILD_COMMENT_RESULTS_XML);
    let (gitea, recorded) = serve_gitea_comments();
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "gitea",
            "build-comment",
            "gitea:owner/repo#122",
            "--project",
            "testproject",
            "--package",
            "foo",
        ])
        .env("GEECTL_OBS_URL", format!("http://{results}"))
        .env("GEECTL_OBS_USERNAME", "stub-user")
        .env("GEECTL_OBS_PASSWORD", "stub-secret")
        .env("GEECTL_GITEA_URL", format!("http://{gitea}"))
        .env("GEECTL_GITEA_TOKEN", "dummy-token")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    assert!(stderr.contains("api.opensuse.org"), "stderr: {stderr}");
    assert!(stderr.contains(&format!("{results}")), "stderr: {stderr}");
    assert!(
        recorded.try_iter().next().is_none(),
        "a refused host posts nothing"
    );
}

#[test]
fn gitea_build_comment_web_base_override_links_a_loopback_instance() {
    // The stub stands in for a loopback OBS: the API host is the
    // stub address, which the production-only mapping refuses —
    // with --web-base naming the same address, the link is built
    // under it and the dry-run plans the post.
    let results = serve_many(BUILD_COMMENT_RESULTS_XML);
    let (gitea, recorded) = serve_gitea_comments();
    let dir = TempDir::new();
    let link = format!("http://{results}/package/show/testproject/foo");
    let run = |format: &str| {
        let mut cmd = geectl_isolated(&dir);
        cmd.args([
            "--format",
            format,
            "gitea",
            "build-comment",
            "gitea:owner/repo#122",
            "--project",
            "testproject",
            "--package",
            "foo",
            "--web-base",
            &format!("http://{results}"),
        ]);
        cmd.env("GEECTL_OBS_URL", format!("http://{results}"))
            .env("GEECTL_OBS_USERNAME", "stub-user")
            .env("GEECTL_OBS_PASSWORD", "stub-secret")
            .env("GEECTL_GITEA_URL", format!("http://{gitea}"))
            .env("GEECTL_GITEA_TOKEN", "dummy-token");
        cmd.output().unwrap()
    };
    let out = run("text");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(stdout.contains(&link), "stdout: {stdout}");
    assert!(
        stdout.contains("standard/x86_64: succeeded"),
        "stdout: {stdout}"
    );
    assert!(
        stdout.contains(
            "dry-run: would post the build-link comment on gitea:owner/repo#122 for testproject/foo:"
        ),
        "stdout: {stdout}"
    );
    let out = run("json");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["link"], link);
    assert_eq!(value["comment"], serde_json::Value::Null);
    assert_eq!(value["dry_run"], true);
    assert!(
        recorded.try_iter().next().is_none(),
        "dry-run posted to Gitea"
    );
}

#[test]
fn gitea_build_comment_web_base_override_live_posts_the_loopback_link() {
    let results = serve_many(BUILD_COMMENT_RESULTS_XML);
    let (gitea, recorded) = serve_gitea_comments();
    let dir = TempDir::new();
    let link = format!("http://{results}/package/show/testproject/foo");
    let mut cmd = geectl_isolated(&dir);
    cmd.args([
        "--live",
        "--format",
        "text",
        "gitea",
        "build-comment",
        "gitea:owner/repo#122",
        "--project",
        "testproject",
        "--package",
        "foo",
        "--web-base",
        &format!("http://{results}"),
    ]);
    cmd.env("GEECTL_OBS_URL", format!("http://{results}"))
        .env("GEECTL_OBS_USERNAME", "stub-user")
        .env("GEECTL_OBS_PASSWORD", "stub-secret")
        .env("GEECTL_GITEA_URL", format!("http://{gitea}"))
        .env("GEECTL_GITEA_TOKEN", "dummy-token");
    let out = cmd.output().unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(
        stdout.contains(
            "posted the build-link comment on gitea:owner/repo#122 (comment 7 by scarabeusiv) for testproject/foo:"
        ),
        "stdout: {stdout}"
    );
    assert!(stdout.contains(&link), "stdout: {stdout}");
    let requests: Vec<_> = recorded.try_iter().collect();
    assert_eq!(requests.len(), 1, "live posts exactly once: {requests:?}");
    let (method, target, body) = &requests[0];
    assert_eq!(method, "POST");
    assert_eq!(target, "/api/v1/repos/owner/repo/issues/122/comments");
    let posted: serde_json::Value = serde_json::from_str(body).unwrap();
    let comment = posted["body"].as_str().unwrap();
    assert!(comment.contains(&link), "posted body: {comment}");
    assert!(
        comment.contains("standard/x86_64: succeeded"),
        "posted body: {comment}"
    );
}

#[test]
fn gitea_build_comment_live_without_credentials_fails_with_missing_credentials_error() {
    // No credentials, live: the Gitea client is built first, so the
    // missing token fails before the OBS results read — no comment
    // is posted. (A dry run fails closed (51) without a token, like
    // live; see `gitea_build_comment_dry_run_plans_with_a_token`.)
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "--live",
            "gitea",
            "build-comment",
            "gitea:owner/repo#122",
            "--project",
            "testproject",
            "--package",
            "foo",
        ])
        .env_remove("GEECTL_OBS_APIKEY")
        .env_remove("GEECTL_OBS_APIKEY_FILE")
        .env_remove("GEECTL_OBS_SSH_KEY")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(51));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    assert!(
        value["error"]["context"]
            .as_str()
            .unwrap()
            .contains("GEECTL_GITEA_TOKEN"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn edit_setup() -> (
    std::net::SocketAddr,
    std::sync::mpsc::Receiver<(String, String, String)>,
    TempDir,
) {
    let (gitea, recorded) = serve_gitea_edit();
    let dir = TempDir::new();
    (gitea, recorded, dir)
}

fn edit_env(
    cmd: &mut std::process::Command,
    gitea: std::net::SocketAddr,
) -> &mut std::process::Command {
    cmd.env("GEECTL_GITEA_URL", format!("http://{gitea}"))
        .env("GEECTL_GITEA_TOKEN", "dummy-token")
}

#[test]
fn pull_request_edit_dry_run_plans_and_patches_nothing() {
    let (gitea, recorded, dir) = edit_setup();
    let run = |format: &str| {
        let mut cmd = geectl_isolated(&dir);
        cmd.args([
            "--format",
            format,
            "pull-request",
            "edit",
            "gitea:owner/repo#122",
            "--title",
            "New title",
            "--body",
            "New body.",
        ]);
        edit_env(&mut cmd, gitea);
        cmd.output().unwrap()
    };
    let out = run("text");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(
        stdout.contains(
            "dry-run: would edit gitea:owner/repo#122 \u{2014} title: New title \u{2014} body: New body."
        ),
        "stdout: {stdout}"
    );
    // The plan carries the edit; the Gitea stub saw nothing.
    let out = run("json");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["pull_request"], serde_json::Value::Null);
    assert_eq!(value["dry_run"], true);
    let plan = value["plan"].as_array().expect("payload carries a plan");
    assert!(
        plan.iter().any(|line| line
            .as_str()
            .unwrap()
            .contains("edit pull request owner/repo#122")),
        "plan: {plan:?}"
    );
    assert!(
        recorded.try_iter().next().is_none(),
        "dry-run patched Gitea"
    );
}

#[test]
fn pull_request_edit_live_patches_once() {
    let (gitea, recorded, dir) = edit_setup();
    let mut cmd = geectl_isolated(&dir);
    cmd.args([
        "--live",
        "--format",
        "text",
        "pull-request",
        "edit",
        "gitea:owner/repo#122",
        "--title",
        "New title",
        "--body",
        "New body.",
    ]);
    edit_env(&mut cmd, gitea);
    let out = cmd.output().unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(
        stdout.contains(
            "edited gitea:owner/repo#122 \u{2014} title: New title \u{2014} body: New body."
        ),
        "stdout: {stdout}"
    );
    let requests: Vec<_> = recorded.try_iter().collect();
    assert_eq!(
        requests.len(),
        2,
        "live patches once and re-reads the reviews: {requests:?}"
    );
    let (method, target, body) = &requests[0];
    assert_eq!(method, "PATCH");
    assert_eq!(target, "/api/v1/repos/owner/repo/pulls/122");
    assert_eq!(body, r#"{"title":"New title","body":"New body."}"#);
    let (method, target, _) = &requests[1];
    assert_eq!(method, "GET");
    assert_eq!(
        target,
        "/api/v1/repos/owner/repo/pulls/122/reviews?page=1&limit=50"
    );
}

#[test]
fn pull_request_edit_live_title_only_echoes_no_body() {
    // The live text echoes the requested fields, not the
    // resulting record: a title-only edit carries no body suffix
    // even though the stub's PATCH response carries a body.
    let (gitea, recorded, dir) = edit_setup();
    let mut cmd = geectl_isolated(&dir);
    cmd.args([
        "--live",
        "--format",
        "text",
        "pull-request",
        "edit",
        "gitea:owner/repo#122",
        "--title",
        "New title",
    ]);
    edit_env(&mut cmd, gitea);
    let out = cmd.output().unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(
        stdout.contains("edited gitea:owner/repo#122 \u{2014} title: New title"),
        "stdout: {stdout}"
    );
    assert!(!stdout.contains("\u{2014} body:"), "stdout: {stdout}");
    let requests: Vec<_> = recorded.try_iter().collect();
    assert_eq!(
        requests.len(),
        2,
        "live patches once and re-reads the reviews: {requests:?}"
    );
    let (method, target, body) = &requests[0];
    assert_eq!(method, "PATCH");
    assert_eq!(target, "/api/v1/repos/owner/repo/pulls/122");
    assert_eq!(body, r#"{"title":"New title"}"#);
}

#[test]
fn pull_request_edit_obs_reference_fails_closed_without_credentials() {
    // Auth precedes validation: the OBS refusal runs after the
    // Gitea client resolves, so with no token the run fails
    // closed (51); with a token it refuses as unsupported for
    // the backend.
    let dir = TempDir::new();
    let args = ["pull-request", "edit", "obs:123", "--title", "New title"];
    let out = geectl_isolated(&dir).args(args).output().unwrap();
    assert_eq!(out.status.code(), Some(51));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    let out = geectl_isolated(&dir)
        .args(args)
        .env("GEECTL_GITEA_TOKEN", "tok-fake")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(38));
    assert!(String::from_utf8_lossy(&out.stdout).is_empty());
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "unsupported_flag_for_backend");
    assert!(
        value["error"]["context"]
            .as_str()
            .unwrap()
            .contains("OBS submit request"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn pull_request_edit_invalid_reference_fails_closed_without_credentials() {
    // Auth precedes validation: the handle parses after the
    // Gitea client resolves, so with no token the run fails
    // closed (51); with a token the bad handle fails as
    // InvalidInput.
    let dir = TempDir::new();
    let args = ["pull-request", "edit", "nonsense", "--title", "New title"];
    let out = geectl_isolated(&dir).args(args).output().unwrap();
    assert_eq!(out.status.code(), Some(51));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    let out = geectl_isolated(&dir)
        .args(args)
        .env("GEECTL_GITEA_TOKEN", "tok-fake")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
}

#[test]
fn pull_request_pr_build_status_invalid_reference_fails_closed_without_credentials() {
    // Auth precedes validation: the handle parses after both
    // clients resolve, so with no credentials the run fails
    // closed (51); with credentials the bad handle fails as
    // InvalidInput.
    let dir = TempDir::new();
    let args = ["pull-request", "pr-build-status", "nonsense"];
    let out = geectl_isolated(&dir).args(args).output().unwrap();
    assert_eq!(out.status.code(), Some(51));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    let out = geectl_isolated(&dir)
        .args(args)
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .env("GEECTL_GITEA_TOKEN", "tok-fake")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
}

#[test]
fn pull_request_pr_staging_invalid_reference_fails_closed_without_credentials() {
    // Auth precedes validation: the handle parses after both
    // clients resolve, so with no credentials the run fails
    // closed (51); with credentials the bad handle fails as
    // InvalidInput.
    let dir = TempDir::new();
    let args = ["pull-request", "pr-staging", "nonsense"];
    let out = geectl_isolated(&dir).args(args).output().unwrap();
    assert_eq!(out.status.code(), Some(51));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    let out = geectl_isolated(&dir)
        .args(args)
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .env("GEECTL_GITEA_TOKEN", "tok-fake")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
}

#[test]
fn pull_request_validate_invalid_reference_fails_closed_without_credentials() {
    // Auth precedes validation: the handle parses after the
    // clients resolve, so with no token the run fails closed
    // (51); with a token the bad handle fails as InvalidInput.
    let dir = TempDir::new();
    let args = ["pull-request", "validate", "nonsense"];
    let out = geectl_isolated(&dir).args(args).output().unwrap();
    assert_eq!(out.status.code(), Some(51));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    let out = geectl_isolated(&dir)
        .args(args)
        .env("GEECTL_GITEA_TOKEN", "tok-fake")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
}

#[test]
fn pull_request_edit_without_title_or_body_is_refused() {
    // The Gitea client builds from the token, but the refusal
    // lands before any network, so no stub answers are needed.
    let (gitea, _recorded, dir) = edit_setup();
    let mut cmd = geectl_isolated(&dir);
    cmd.args(["pull-request", "edit", "gitea:owner/repo#122"]);
    edit_env(&mut cmd, gitea);
    let out = cmd.output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stdout).is_empty());
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
    assert!(
        value["error"]["context"]
            .as_str()
            .unwrap()
            .contains("--title or --body"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn build_log_last_and_lastsucceeded_conflict() {
    // The two selectors name different logs: clap refuses the
    // combination as a parse error (exit 2) before any work runs.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "build",
            "build-log",
            "openSUSE:Factory",
            "foo",
            "standard",
            "x86_64",
            "--last",
            "--last-succeeded",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stdout).is_empty());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("last-succeeded"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn build_log_single_positional_that_is_not_a_url_fails_closed_without_credentials() {
    // Auth precedes validation: the coordinates resolve after
    // the client, so with no credentials the run fails closed
    // (51); with credentials a bare project name fails in
    // resolution (exit 2, invalid_input).
    let dir = TempDir::new();
    let args = ["build", "build-log", "openSUSE:Factory"];
    let out = geectl_isolated(&dir).args(args).output().unwrap();
    assert_eq!(out.status.code(), Some(51));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    let out = geectl_isolated(&dir)
        .args(args)
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stdout).is_empty());
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
    assert!(
        value["error"]["context"]
            .as_str()
            .unwrap()
            .contains("not a build-log URL"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn build_log_url_with_coordinates_fails_closed_without_credentials() {
    // Auth precedes validation: the coordinates resolve after
    // the client, so with no credentials the run fails closed
    // (51); with credentials a pasted URL takes no other
    // coordinates (exit 2, invalid_input).
    let dir = TempDir::new();
    let args = [
        "build",
        "build-log",
        "https://api.opensuse.org/build/p/r/a/k/_log",
        "k",
        "r",
        "a",
    ];
    let out = geectl_isolated(&dir).args(args).output().unwrap();
    assert_eq!(out.status.code(), Some(51));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    let out = geectl_isolated(&dir)
        .args(args)
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stdout).is_empty());
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
    assert!(
        value["error"]["context"]
            .as_str()
            .unwrap()
            .contains("no other coordinates"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn build_log_multibuild_on_flavored_package_fails_closed_without_credentials() {
    // Auth precedes validation: the coordinates resolve after
    // the client, so with no credentials the run fails closed
    // (51); with credentials --multibuild on a package that
    // already carries a flavor refuses (exit 2, invalid_input).
    let dir = TempDir::new();
    let args = [
        "build",
        "build-log",
        "p",
        "k:flavor1",
        "r",
        "a",
        "--multibuild",
        "flavor2",
    ];
    let out = geectl_isolated(&dir).args(args).output().unwrap();
    assert_eq!(out.status.code(), Some(51));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    let out = geectl_isolated(&dir)
        .args(args)
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stdout).is_empty());
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
    assert!(
        value["error"]["context"]
            .as_str()
            .unwrap()
            .contains("already carries a flavor"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn build_verdict_invalid_scope_fails_fast_without_credentials() {
    // Auth precedes validation: a bad --repos/--arches regex or
    // --target fails closed (51) with no credentials configured,
    // and as InvalidInput once credentials resolve.
    let dir = TempDir::new();
    let cases: [&[&str]; 4] = [
        &["build", "verdict", "home:alice", "foo", "--repos", "[bad"],
        &["build", "verdict", "home:alice", "foo", "--arches", "[bad"],
        &["build", "verdict", "home:alice", "foo", "--target", "!!bad"],
        &[
            "build",
            "verdict",
            "home:alice",
            "foo",
            "--target",
            "home:alice/foo/bar",
        ],
    ];
    for args in cases {
        let out = geectl_isolated(&dir).args(args).output().unwrap();
        assert_eq!(out.status.code(), Some(51), "args: {args:?}");
        let value: serde_json::Value =
            serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
        assert_eq!(
            value["error"]["code"], "missing_credentials",
            "args: {args:?}"
        );
        let out = geectl_isolated(&dir)
            .args(args)
            .env("GEECTL_OBS_USERNAME", "test")
            .env("GEECTL_OBS_PASSWORD", "test")
            .output()
            .unwrap();
        assert!(!out.status.success(), "args: {args:?}");
        assert_eq!(out.status.code(), Some(2), "args: {args:?}");
        let value: serde_json::Value =
            serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
        assert_eq!(value["error"]["code"], "invalid_input", "args: {args:?}");
    }
}

#[test]
fn build_download_binary_without_output_fails_with_parse_error() {
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "build",
            "download-binary",
            "openSUSE:Factory",
            "foo",
            "standard",
            "x86_64",
            "foo-1.0-1.x86_64.rpm",
        ])
        .output()
        .unwrap();
    // `--output` is required: a missing required argument is a parse
    // error (exit 2, InvalidInput) with a JSON error on stderr.
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stdout).is_empty());
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
}

#[test]
fn build_download_binary_refuses_an_existing_destination_before_downloading() {
    // Auth precedes validation: the client resolves before the
    // existing-destination refusal, so with no credentials the
    // run fails closed (51); with credentials it refuses as
    // AlreadyExists before any download, leaving the file alone.
    let dir = TempDir::new();
    let output = dir.0.join("foo-1.0-1.x86_64.rpm");
    fs::write(&output, b"existing").unwrap();
    let args = [
        "build",
        "download-binary",
        "openSUSE:Factory",
        "foo",
        "standard",
        "x86_64",
        "foo-1.0-1.x86_64.rpm",
        "--output",
        output.to_str().unwrap(),
    ];
    let out = geectl_isolated(&dir).args(args).output().unwrap();
    assert_eq!(out.status.code(), Some(51));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    let out = geectl_isolated(&dir)
        .args(args)
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(10));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "already_exists");
    assert_eq!(fs::read(&output).unwrap(), b"existing");
}

#[test]
fn remote_public_read_with_instance_alias_reads_the_authenticated_route() {
    // The `--instance` read runs against the alias URL with the
    // alias's credentials: the client refuses to construct without
    // them, so the fixture read carries the alias's dummy pair.
    let addr = serve_once("<directory><entry name=\"curl\"/><entry name=\"vim\"/></directory>");
    let dir = TempDir::new();
    let config_dir = dir.0.join("geectl");
    fs::create_dir_all(&config_dir).unwrap();
    fs::write(
        config_dir.join("config.toml"),
        format!("[instances]\nexample = \"http://{addr}\"\n"),
    )
    .unwrap();
    let out = geectl_isolated(&dir)
        .args([
            "--instance",
            "example",
            "remote",
            "list-packages",
            "openSUSE:Factory",
        ])
        .env("GEECTL_OBS_USERNAME_EXAMPLE", "test")
        .env("GEECTL_OBS_PASSWORD_EXAMPLE", "test")
        .env_remove("GEECTL_OBS_APIKEY_EXAMPLE")
        .env_remove("GEECTL_OBS_APIKEY_FILE_EXAMPLE")
        .env_remove("GEECTL_OBS_PASSWORD_FILE_EXAMPLE")
        .env_remove("GEECTL_OBS_SSH_KEY_EXAMPLE")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["packages"], serde_json::json!(["curl", "vim"]));
}

#[test]
fn build_list_repositories_without_credentials_fails_closed() {
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["build", "list-repositories", "openSUSE:Factory"])
        .output()
        .unwrap();
    // An authenticated read of the project meta: without
    // credentials it fails closed with MissingCredentials
    // before any backend is contacted.
    assert_eq!(out.status.code(), Some(51));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
}

#[test]
fn build_list_repositories_half_configured_credentials_fails_with_config_error() {
    // `list-repositories` resolves credentials strictly, so a
    // half-configured set fails fast here.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["build", "list-repositories", "openSUSE:Factory"])
        .env("GEECTL_OBS_USERNAME", "alice")
        .output()
        .unwrap();
    // A half-configured set fails fast with ConfigError, like
    // the credentialed reads: the strict resolution gate runs
    // before any list-repositories read.
    assert_eq!(out.status.code(), Some(9));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "config_error");
}
#[test]
fn build_rebuild_restart_abort_fails_with_config_error() {
    // A half-configured credential set fails in both modes: the
    // dry run resolves credentials before planning, like live.
    for live in [false, true] {
        let dir = TempDir::new();
        for leaf in ["rebuild-package", "restart-build", "abort-build"] {
            let mut cmd = geectl_isolated(&dir);
            cmd.env("GEECTL_OBS_USERNAME", "alice").current_dir(&dir.0);
            if live {
                cmd.arg("--live");
            }
            let out = cmd
                .args([
                    "build",
                    leaf,
                    "openSUSE:Factory",
                    "vim",
                    "standard",
                    "x86_64",
                ])
                .output()
                .unwrap();
            assert_eq!(out.status.code(), Some(9), "leaf {leaf} live={live}");
            let value: serde_json::Value =
                serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
            assert_eq!(
                value["error"]["code"], "config_error",
                "leaf {leaf} live={live}"
            );
        }
    }
}
#[test]
fn build_wipe_binaries_fails_with_config_error() {
    // A half-configured credential set fails in both modes: the
    // dry run resolves credentials before planning, like live.
    for live in [false, true] {
        let dir = TempDir::new();
        let mut cmd = geectl_isolated(&dir);
        cmd.env("GEECTL_OBS_USERNAME", "alice").current_dir(&dir.0);
        if live {
            cmd.arg("--live");
        }
        let out = cmd
            .args(["build", "wipe-binaries", "openSUSE:Factory", "--all"])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(9));
        let value: serde_json::Value =
            serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
        assert_eq!(value["error"]["code"], "config_error");
    }
}
#[test]
fn build_wipe_binaries_without_scope_fails_with_invalid_input() {
    // An unscoped wipe would delete every binary in the project, so
    // the leaf refuses it before the dry-run guard.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["build", "wipe-binaries", "openSUSE:Factory"])
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stdout).is_empty());
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
}

#[test]
fn build_wipe_binaries_all_with_status_filter_fails_with_invalid_input() {
    // `all` combines with no status filter: the combination is
    // refused instead of silently dropping the filter.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "build",
            "wipe-binaries",
            "openSUSE:Factory",
            "--all",
            "--build-failed",
        ])
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stdout).is_empty());
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
}

#[test]
fn build_rebuild_package_live_with_half_set_credentials_fails_with_config_error() {
    // A live mutation does need credentials, so it fails fast.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "--live",
            "build",
            "rebuild-package",
            "openSUSE:Factory",
            "vim",
            "standard",
            "x86_64",
        ])
        .env("GEECTL_OBS_USERNAME", "alice")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(9));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "config_error");
}

#[test]
fn build_restart_build_live_with_half_set_credentials_fails_with_config_error() {
    // A live mutation does need credentials, so it fails fast.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "--live",
            "build",
            "restart-build",
            "openSUSE:Factory",
            "vim",
            "standard",
            "x86_64",
        ])
        .env("GEECTL_OBS_USERNAME", "alice")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(9));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "config_error");
}

#[test]
fn build_abort_build_live_with_half_set_credentials_fails_with_config_error() {
    // A live mutation does need credentials, so it fails fast.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "--live",
            "build",
            "abort-build",
            "openSUSE:Factory",
            "vim",
            "standard",
            "x86_64",
        ])
        .env("GEECTL_OBS_USERNAME", "alice")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(9));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "config_error");
}

#[test]
fn build_wipe_binaries_live_with_half_set_credentials_fails_with_config_error() {
    // A live mutation does need credentials, so it fails fast. The
    // `--all` scope carries the wipe past the scope refusal to
    // credential resolution.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "--live",
            "build",
            "wipe-binaries",
            "openSUSE:Factory",
            "--all",
        ])
        .env("GEECTL_OBS_USERNAME", "alice")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(9));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "config_error");
}

#[test]
fn build_results_with_half_set_credentials_fails_with_config_error() {
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["build", "results", "openSUSE:Factory"])
        .env("GEECTL_OBS_USERNAME", "alice")
        .output()
        .unwrap();
    // The credentialed reads resolve credentials eagerly and fail loud
    // on a half-set env.
    assert_eq!(out.status.code(), Some(9));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "config_error");
}

#[test]
fn build_unknown_subcommand_fails_with_parse_error() {
    let out = geectl().args(["build", "frobnicate"]).output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stdout).is_empty());
}

// --- Docs no-help-blocks guard, alias credentials,
// supersede guard, whole-project guard, output-format default ---

#[test]
fn docs_carry_no_verbatim_help_output() {
    // The docs carry a per-command reference, not the binary's --help
    // output: verbatim blocks drifted with nothing verifying them, so
    // they are gone. This test guards the removal — a `Usage: geectl`
    // line anywhere in docs/ fails here. The binary's --help is the
    // source of truth for the full text.
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let docs_dir = manifest.join("docs");
    for entry in fs::read_dir(&docs_dir).expect("docs/") {
        let path = entry.expect("docs entry").path();
        if path.extension().is_some_and(|e| e == "md") {
            let text = fs::read_to_string(&path).expect("read doc");
            assert!(
                !text.contains("Usage: geectl"),
                "{} carries verbatim --help output; the docs reference commands in one line each and point at `geectl <group> --help` instead",
                path.display()
            );
        }
    }
}

#[test]
fn local_build_dry_run_build_with_absent_instance_alias_fails_closed() {
    // Auth precedes the build: with `--instance` and no variables
    // set for the alias, the dry run fails closed (51) instead of
    // planning; with the alias credentials it reaches the input
    // validation, which fails on the empty source directory.
    let dir = TempDir::new();
    let config_dir = dir.0.join("geectl");
    fs::create_dir_all(&config_dir).unwrap();
    fs::write(
        config_dir.join("config.toml"),
        "[instances]\nexample = \"https://api.opensuse.org\"\n",
    )
    .unwrap();
    let src = dir.0.join("src");
    fs::create_dir_all(&src).unwrap();
    let args = [
        "--instance",
        "example",
        "local-build",
        "build",
        src.to_str().unwrap(),
        "--project",
        "home:alice",
        "--repository",
        "standard",
    ];
    let out = geectl_isolated(&dir)
        .args(args)
        .env_remove("GEECTL_OBS_USERNAME_EXAMPLE")
        .env_remove("GEECTL_OBS_PASSWORD_EXAMPLE")
        .env_remove("GEECTL_OBS_APIKEY_EXAMPLE")
        .env_remove("GEECTL_OBS_APIKEY_FILE_EXAMPLE")
        .env_remove("GEECTL_OBS_PASSWORD_FILE_EXAMPLE")
        .env_remove("GEECTL_OBS_SSH_KEY_EXAMPLE")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(51));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    let out = geectl_isolated(&dir)
        .args(args)
        .env("GEECTL_OBS_USERNAME_EXAMPLE", "test")
        .env("GEECTL_OBS_PASSWORD_EXAMPLE", "test")
        .env_remove("GEECTL_OBS_APIKEY_EXAMPLE")
        .env_remove("GEECTL_OBS_APIKEY_FILE_EXAMPLE")
        .env_remove("GEECTL_OBS_PASSWORD_FILE_EXAMPLE")
        .env_remove("GEECTL_OBS_SSH_KEY_EXAMPLE")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    // The dry-run note line precedes the JSON error on stderr,
    // so the code is checked as text, not parsed.
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("invalid_input"), "stderr: {stderr}");
}

#[test]
fn local_build_live_invalid_project_fails_fast_without_credentials() {
    // Auth precedes validation: a bad project fails closed (51)
    // in a live build with no credentials configured, and as
    // InvalidInput once credentials resolve.
    let dir = TempDir::new();
    let src = dir.0.join("src");
    fs::create_dir_all(&src).unwrap();
    let args = [
        "--live",
        "local-build",
        "build",
        src.to_str().unwrap(),
        "--project",
        "!!not-a-name",
        "--repository",
        "standard",
    ];
    let out = geectl_isolated(&dir).args(args).output().unwrap();
    assert_eq!(out.status.code(), Some(51));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    let out = geectl_isolated(&dir)
        .args(args)
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert_eq!(out.status.code(), Some(2));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
}

#[test]
fn local_build_chroot_dry_run_reads_commands_from_stdin() {
    // The dry run prints the plan — the resolved root plus the
    // piped commands — and touches nothing: no server call, no
    // root, no credentials. The blank line in the piped input is
    // dropped, not run.
    use std::io::Write;
    let dir = TempDir::new();
    let source = dir.0.join("source");
    std::fs::create_dir_all(&source).unwrap();
    std::fs::write(source.join("foo.spec"), "Name: foo\n").unwrap();
    let mut child = geectl_isolated(&dir)
        .args([
            "--format",
            "text",
            "local-build",
            "chroot",
            source.to_str().unwrap(),
            "--project",
            "testproject",
            "--repository",
            "standard",
        ])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(b"echo hi\n\nrpm -qa\n").unwrap();
    drop(stdin);
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    // The root prints with the platform-native separator, so
    // normalize before matching a forward-slash path fragment.
    let slashes = text.replace('\\', "/");
    assert!(
        slashes.contains("build-roots/testproject/foo/standard-"),
        "stdout: {text}"
    );
    assert!(text.contains("run: echo hi"), "stdout: {text}");
    assert!(text.contains("run: rpm -qa"), "stdout: {text}");
}

#[test]
fn copy_package_to_apiurl_with_plain_credentials_fails_clearly() {
    // Plain (default-instance) credentials must never be forwarded
    // to the target: a different-URL target with only plain creds
    // configured fails with a config error naming the `[instances]`
    // entry to add (no alias matches the target URL yet).
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "branch",
            "copy-package",
            "--source-project",
            "test:factory",
            "--source-package",
            "foo",
            "--target-project",
            "test:target",
            "--target-package",
            "foo",
            "--to-api-url",
            "http://127.0.0.1:3000",
        ])
        .env("GEECTL_OBS_USERNAME", "plain-user")
        .env("GEECTL_OBS_PASSWORD", "plain-secret")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(50));
    let stderr = String::from_utf8_lossy(&out.stderr);
    let value: serde_json::Value = serde_json::from_str(stderr.trim()).unwrap();
    assert_eq!(value["error"]["code"], "credentials_not_forwarded");
    // The specific failure is in `context`; `message` is the kind's
    // one-sentence summary.
    let message = value["error"]["context"].as_str().unwrap();
    assert!(message.contains("[instances]"), "stderr: {stderr}");
    assert!(
        message.contains("http://127.0.0.1:3000"),
        "stderr: {stderr}"
    );
    // The default's credentials never leak into the message.
    assert!(!stderr.contains("plain-user"));
    assert!(!stderr.contains("plain-secret"));
}

#[test]
fn copy_package_to_apiurl_with_alias_defined_but_unset_names_the_alias_vars() {
    // An alias matches the target URL but its variables are not
    // set, while plain credentials exist: the error names the alias
    // variables, not the `[instances]` entry (the alias exists).
    let dir = TempDir::new();
    let config_dir = dir.0.join("geectl");
    fs::create_dir_all(&config_dir).unwrap();
    fs::write(
        config_dir.join("config.toml"),
        "[instances]\ntarget = \"http://127.0.0.1:3000\"\n",
    )
    .unwrap();
    let out = geectl_isolated(&dir)
        .args([
            "branch",
            "copy-package",
            "--source-project",
            "test:factory",
            "--source-package",
            "foo",
            "--target-project",
            "test:target",
            "--target-package",
            "foo",
            "--to-api-url",
            "http://127.0.0.1:3000",
        ])
        .env("GEECTL_OBS_USERNAME", "plain-user")
        .env("GEECTL_OBS_PASSWORD", "plain-secret")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(50));
    let stderr = String::from_utf8_lossy(&out.stderr);
    let value: serde_json::Value = serde_json::from_str(stderr.trim()).unwrap();
    assert_eq!(value["error"]["code"], "credentials_not_forwarded");
    let message = value["error"]["context"].as_str().unwrap();
    assert!(
        message.contains("GEECTL_OBS_USERNAME_TARGET"),
        "stderr: {stderr}"
    );
    assert!(
        message.contains("GEECTL_OBS_PASSWORD_TARGET"),
        "stderr: {stderr}"
    );
    assert!(!stderr.contains("plain-user"));
    assert!(!stderr.contains("plain-secret"));
}

#[test]
fn copy_package_to_apiurl_with_alias_credentials_dry_runs() {
    // Alias credentials for the target let the dry run proceed;
    // the source client is built strictly too, so the dry run
    // also sets dummy credentials for the source instance.
    let dir = TempDir::new();
    let config_dir = dir.0.join("geectl");
    fs::create_dir_all(&config_dir).unwrap();
    fs::write(
        config_dir.join("config.toml"),
        "[instances]\ntarget = \"http://127.0.0.1:3000\"\n",
    )
    .unwrap();
    let out = geectl_isolated(&dir)
        .args([
            "branch",
            "copy-package",
            "--source-project",
            "test:factory",
            "--source-package",
            "foo",
            "--target-project",
            "test:target",
            "--target-package",
            "foo",
            "--to-api-url",
            "http://127.0.0.1:3000",
        ])
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .env("GEECTL_OBS_USERNAME_TARGET", "target-user")
        .env("GEECTL_OBS_PASSWORD_TARGET", "target-secret")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["dry_run"], true);
    assert_eq!(value["target_api_url"], "http://127.0.0.1:3000");
}

#[test]
fn copy_package_to_apiurl_same_instance_refuses() {
    // `--to-apiurl` means another instance: pointing it at the
    // configured instance would silently take the degraded
    // client-side copy instead of the same-instance server copy,
    // so it is refused with the fix (omit the flag). The source
    // client is built strictly first, so the test sets dummy
    // credentials for it: otherwise the missing-credential
    // refusal (exit 51) pre-empts the same-instance refusal
    // (exit 2).
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "branch",
            "copy-package",
            "--source-project",
            "test:factory",
            "--source-package",
            "foo",
            "--target-project",
            "test:target",
            "--target-package",
            "foo",
            "--to-api-url",
            "https://api.opensuse.org",
        ])
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
    assert!(
        value["error"]["context"]
            .as_str()
            .unwrap()
            .contains("omit --to-api-url"),
        "{}",
        value["error"]["context"]
    );
}

#[test]
fn meta_set_clear_description_dry_run_plans() {
    // A dry-run OBS clear plans the clear, like any dry-run
    // meta write; the credentials are configured, since a dry-run
    // write needs its arm's credentials to build its client. The
    // mock serves a meta with a description, so the clear plans
    // instead of skipping as already clear.
    let dir = TempDir::new();
    let addr = serve_routes(&[(
        "/source/home:foo/_meta",
        "<project name=\"home:foo\"><title>Foo</title><description>Something</description></project>",
    )]);
    let out = geectl_isolated(&dir)
        .args([
            "meta",
            "set",
            "--project",
            "home:foo",
            "--clear",
            "description",
        ])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "test-password")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["dry_run"], true);
    assert_eq!(value["fields"], serde_json::json!(["clear description"]));
    assert_eq!(value["description"], serde_json::Value::Null);
}

#[test]
fn request_list_warns_it_is_deprecated() {
    // `request list` keeps working, but a successful run warns
    // that `request search` is the leaf to use. The warning
    // fires on success only: a failing run's stderr is the JSON
    // error alone.
    let addr = serve_once("<collection matches=\"0\"></collection>");
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["request", "list"])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "test-password")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stderr)
            .contains("warning: `request list` is deprecated; use `request search` instead"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn request_supersede_without_live_prints_the_plan() {
    // Without --live the supersede prints its plan like every
    // mutation: no network happens and the supersede is not
    // called (the client is built with credentials, so an
    // unknown --instance still fails the dry run).
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["request", "supersede", "123", "124"])
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["dry_run"], true);
    assert_eq!(value["old_id"], 123);
    assert_eq!(value["new_id"], 124);
    assert_eq!(
        value["plan"][0],
        "[dry-run] would: supersede request 123 with 124"
    );
    assert!(
        String::from_utf8_lossy(&out.stderr)
            .contains("[dry-run] would: supersede request 123 with 124"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn request_supersede_dry_run_with_unknown_instance_fails() {
    // A dry-run supersede validates the instance like every other
    // request mutation: an unknown alias plans nothing, it fails
    // with the config error instead of planning success and
    // failing only live.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "--instance",
            "missing",
            "request",
            "supersede",
            "123",
            "124",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(9));
    let stderr = String::from_utf8_lossy(&out.stderr);
    let value: serde_json::Value = serde_json::from_str(stderr.trim()).unwrap();
    assert_eq!(value["error"]["code"], "config_error");
    let context = value["error"]["context"].as_str().unwrap();
    assert!(context.contains("unknown instance"), "{context}");
    assert!(context.contains("missing"), "{context}");
}

#[test]
fn request_file_delete_whole_project_without_flag_refuses() {
    // Auth precedes validation: the whole-project refusal runs
    // after the client resolves, so with no credentials the run
    // fails closed (51); with credentials it refuses as
    // InvalidInput naming --whole-project.
    let dir = TempDir::new();
    let args = [
        "request",
        "file-delete",
        "--target-project",
        "test:delete-me",
        "--description",
        "removing",
    ];
    let out = geectl_isolated(&dir).args(args).output().unwrap();
    assert_eq!(out.status.code(), Some(51));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    let out = geectl_isolated(&dir)
        .args(args)
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    let value: serde_json::Value = serde_json::from_str(stderr.trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
    assert!(
        value["error"]["context"]
            .as_str()
            .unwrap()
            .contains("--whole-project"),
        "stderr: {stderr}"
    );
}

#[test]
fn request_file_delete_whole_project_dry_run_with_flag() {
    // With --whole-project the dry run files nothing, returns no id,
    // and carries the plan (B3: request payloads include `plan` like
    // the other groups). The dry-run open-delete check reads the
    // search from the mock (empty, so nothing blocks the plan).
    let dir = TempDir::new();
    let addr = serve_routes(&[("/search/request", "<collection matches=\"0\"></collection>")]);
    let out = geectl_isolated(&dir)
        .args([
            "request",
            "file-delete",
            "--target-project",
            "test:delete-me",
            "--whole-project",
            "--description",
            "removing",
        ])
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["dry_run"], true);
    assert_eq!(value["id"], serde_json::Value::Null);
    let plan = value["plan"].as_array().expect("payload carries a plan");
    assert!(!plan.is_empty(), "plan must not be empty: {value}");
}

#[test]
fn geectl_format_env_selects_text_output() {
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["version"])
        .env("GEECTL_FORMAT", "text")
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stdout)
            .trim()
            .starts_with("geectl "),
        "stdout: {}",
        String::from_utf8_lossy(&out.stdout)
    );
}

#[test]
fn geectl_format_env_invalid_fails_with_config_error() {
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["version"])
        .env("GEECTL_FORMAT", "yaml")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(9));
    let stderr = String::from_utf8_lossy(&out.stderr);
    let value: serde_json::Value = serde_json::from_str(stderr.trim()).unwrap();
    assert_eq!(value["error"]["code"], "config_error");
    assert!(
        value["error"]["context"]
            .as_str()
            .unwrap()
            .contains("GEECTL_FORMAT"),
        "stderr: {stderr}"
    );
}

#[test]
fn config_show_reports_format_from_env() {
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["config", "show"])
        .env("GEECTL_FORMAT", "text")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    // The env selects text output, so the format line is in the text
    // rendering, not a JSON field.
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("format: text (environment)"), "{stdout}");
}

#[test]
fn config_show_reports_format_from_config_file() {
    let dir = TempDir::new();
    let config_dir = dir.0.join("geectl");
    fs::create_dir_all(&config_dir).unwrap();
    fs::write(config_dir.join("config.toml"), "format = \"text\"\n").unwrap();
    let out = geectl_isolated(&dir)
        .args(["config", "show"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("format: text (config)"), "{stdout}");
}

#[test]
fn config_show_reports_obs_auth_from_alias_credentials() {
    // Alias-only credentials (no plain variables): config show
    // must report the OBS status for the effective URL, not the
    // plain variables only.
    let dir = TempDir::new();
    let config_dir = dir.0.join("geectl");
    fs::create_dir_all(&config_dir).unwrap();
    fs::write(
        config_dir.join("config.toml"),
        "[instances]\nexample = \"https://api.opensuse.org\"\n",
    )
    .unwrap();
    let out = geectl_isolated(&dir)
        .args(["config", "show"])
        .env("GEECTL_OBS_USERNAME_EXAMPLE", "target-user")
        .env("GEECTL_OBS_PASSWORD_EXAMPLE", "target-secret")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let value: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap();
    assert_eq!(value["obs_auth"]["status"], "configured");
    assert_eq!(value["obs_auth"]["username"], "target-user");
    assert_eq!(value["instances"]["example"], "https://api.opensuse.org");
    assert!(!stdout.contains("target-secret"));
    assert!(!String::from_utf8_lossy(&out.stderr).contains("target-secret"));
}

#[test]
fn config_show_reports_instances_table() {
    let dir = TempDir::new();
    let config_dir = dir.0.join("geectl");
    fs::create_dir_all(&config_dir).unwrap();
    fs::write(
        config_dir.join("config.toml"),
        "[instances]\nexample = \"https://api.opensuse.org\"\nlocal = \"http://127.0.0.1:3001\"\n",
    )
    .unwrap();
    let out = geectl_isolated(&dir)
        .args(["config", "show"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["instances"]["example"], "https://api.opensuse.org");
    assert_eq!(value["instances"]["local"], "http://127.0.0.1:3001");
    // And in text form, as `alias -> url` pairs sorted by alias.
    let out = geectl_isolated(&dir)
        .args(["--format", "text", "config", "show"])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains(
            "instances: example -> https://api.opensuse.org, local -> http://127.0.0.1:3001"
        ),
        "{stdout}"
    );
}

#[test]
fn config_show_reports_build_defaults_when_unset() {
    let dir = TempDir::new();
    // Pin XDG_CACHE_HOME: the default dir is derived from it (else
    // $HOME/.cache), and the ambient environment must not leak in.
    let out = geectl_isolated(&dir)
        .env("XDG_CACHE_HOME", &dir.0)
        .args(["config", "show"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(
        value["build_cache_dir"],
        dir.0.join("geectl").to_str().unwrap()
    );
    assert_eq!(value["build_cache_dir_source"], "default");
    assert_eq!(value["build_cache_cap_gib"], 20);
    assert_eq!(value["build_cache_cap_gib_source"], "default");
    assert_eq!(
        value["build_repo_oss_fallback_url"],
        "https://cdn.opensuse.org/tumbleweed/repo/oss/"
    );
    assert_eq!(value["build_repo_oss_fallback_url_source"], "default");
    // And in text form, each line states the default that applies.
    let out = geectl_isolated(&dir)
        .env("XDG_CACHE_HOME", &dir.0)
        .args(["--format", "text", "config", "show"])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains(&format!(
            "build_cache_dir: {} (default)",
            dir.0.join("geectl").to_str().unwrap()
        )),
        "{stdout}"
    );
    assert!(
        stdout.contains("build_cache_cap_gib: 20 GiB (default)"),
        "{stdout}"
    );
    assert!(
        stdout.contains(
            "build_repo_oss_fallback_url: https://cdn.opensuse.org/tumbleweed/repo/oss/ (default)"
        ),
        "{stdout}"
    );
}

#[test]
fn config_show_reports_build_values_from_config_file() {
    let dir = TempDir::new();
    let config_dir = dir.0.join("geectl");
    fs::create_dir_all(&config_dir).unwrap();
    fs::write(
        config_dir.join("config.toml"),
        "[build]\ncache_dir = \"/srv/geectl-cache\"\ncache_cap_gib = 40\nrepo_oss_fallback_url = \"https://mirror.example.org/tumbleweed/repo/oss\"\n",
    )
    .unwrap();
    let out = geectl_isolated(&dir)
        .args(["config", "show"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    // The binary absolutizes the configured dir with
    // `std::path::absolute`, which on Windows adds the current drive
    // and normalizes the separators; the expectation uses the same call.
    let expected = std::path::absolute("/srv/geectl-cache")
        .unwrap_or_else(|_| std::path::PathBuf::from("/srv/geectl-cache"));
    assert_eq!(value["build_cache_dir"], expected.to_str().unwrap());
    assert_eq!(value["build_cache_dir_source"], "config");
    assert_eq!(value["build_cache_cap_gib"], 40);
    assert_eq!(value["build_cache_cap_gib_source"], "config");
    assert_eq!(
        value["build_repo_oss_fallback_url"],
        "https://mirror.example.org/tumbleweed/repo/oss/"
    );
    assert_eq!(value["build_repo_oss_fallback_url_source"], "config");
    let out = geectl_isolated(&dir)
        .args(["--format", "text", "config", "show"])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains(&format!(
            "build_cache_dir: {} (config)",
            expected.to_str().unwrap()
        )),
        "{stdout}"
    );
    assert!(
        stdout.contains("build_cache_cap_gib: 40 GiB (config)"),
        "{stdout}"
    );
    assert!(
        stdout.contains(
            "build_repo_oss_fallback_url: https://mirror.example.org/tumbleweed/repo/oss/ (config)"
        ),
        "{stdout}"
    );
}

#[test]
fn config_show_reports_build_cache_dir_from_config_file_when_cap_unset() {
    let dir = TempDir::new();
    let config_dir = dir.0.join("geectl");
    fs::create_dir_all(&config_dir).unwrap();
    fs::write(
        config_dir.join("config.toml"),
        "[build]\ncache_dir = \"relative/geectl-cache\"\n",
    )
    .unwrap();
    let out = geectl_isolated(&dir)
        .args(["config", "show"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    // A relative configured dir is reported absolutized, the way
    // the build resolves it, not verbatim. The expectation uses the
    // same `std::path::absolute` call the binary uses, so the
    // separators match on every platform.
    let expected = std::path::absolute("relative/geectl-cache")
        .unwrap_or_else(|_| std::path::PathBuf::from("relative/geectl-cache"));
    assert_eq!(value["build_cache_dir"], expected.to_str().unwrap());
    assert_eq!(value["build_cache_dir_source"], "config");
    assert_eq!(value["build_cache_cap_gib"], 20);
    assert_eq!(value["build_cache_cap_gib_source"], "default");
    let out = geectl_isolated(&dir)
        .args(["--format", "text", "config", "show"])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains(&format!(
            "build_cache_dir: {} (config)",
            expected.to_str().unwrap()
        )),
        "{stdout}"
    );
    assert!(
        stdout.contains("build_cache_cap_gib: 20 GiB (default)"),
        "{stdout}"
    );
}

#[test]
fn config_show_reports_build_cap_from_config_file_when_dir_unset() {
    let dir = TempDir::new();
    let config_dir = dir.0.join("geectl");
    fs::create_dir_all(&config_dir).unwrap();
    fs::write(
        config_dir.join("config.toml"),
        "[build]\ncache_cap_gib = 40\n",
    )
    .unwrap();
    let out = geectl_isolated(&dir)
        .env("XDG_CACHE_HOME", &dir.0)
        .args(["config", "show"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(
        value["build_cache_dir"],
        dir.0.join("geectl").to_str().unwrap()
    );
    assert_eq!(value["build_cache_dir_source"], "default");
    assert_eq!(value["build_cache_cap_gib"], 40);
    assert_eq!(value["build_cache_cap_gib_source"], "config");
    let out = geectl_isolated(&dir)
        .env("XDG_CACHE_HOME", &dir.0)
        .args(["--format", "text", "config", "show"])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains(&format!(
            "build_cache_dir: {} (default)",
            dir.0.join("geectl").to_str().unwrap()
        )),
        "{stdout}"
    );
    assert!(
        stdout.contains("build_cache_cap_gib: 40 GiB (config)"),
        "{stdout}"
    );
}

#[test]
fn config_show_reports_error_source_when_default_cache_dir_unresolvable() {
    let dir = TempDir::new();
    // USERPROFILE is the Windows home fallback: without clearing
    // it the cache dir resolves on Windows and the error is not
    // exercised.
    let out = geectl_isolated(&dir)
        .env_remove("XDG_CACHE_HOME")
        .env_remove("USERPROFILE")
        .env("HOME", "")
        .args(["config", "show"])
        .output()
        .unwrap();
    // The command still succeeds: one unresolvable tunable must
    // not fail the whole diagnostic.
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert!(value["build_cache_dir"].is_null());
    assert_eq!(value["build_cache_dir_source"], "error");
    assert_eq!(value["build_cache_cap_gib"], 20);
    assert_eq!(value["build_cache_cap_gib_source"], "default");
    let out = geectl_isolated(&dir)
        .env_remove("XDG_CACHE_HOME")
        .env_remove("USERPROFILE")
        .env("HOME", "")
        .args(["--format", "text", "config", "show"])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("build_cache_dir: - (error)"), "{stdout}");
}

// --- changelog validate / changelog generate integration tests ---

/// A package directory fixture: spec + `.changes` (+ optional NEWS
/// tarball for the 2.0 version). `changes_entry` is the body of the
/// newest entry.
fn changelog_fixture(dir: &TempDir, changes_entry: &str, with_news: bool) -> PathBuf {
    changelog_fixture_dated(
        dir,
        changes_entry,
        with_news,
        "Wed May 27 16:31:48 UTC 2026",
    )
}

fn changelog_fixture_dated(
    dir: &TempDir,
    changes_entry: &str,
    with_news: bool,
    newest_header: &str,
) -> PathBuf {
    let pkg = dir.0.join("foo");
    fs::create_dir_all(&pkg).unwrap();
    fs::write(
        pkg.join("foo.spec"),
        "Name:           foo\nVersion:        2.0\nLicense:        GPL-3.0-only\nSource0:        foo-2.0.tar.gz\nPatch0:         new.patch\nBuildRequires:  pkgconfig\n\n%changelog\n",
    )
    .unwrap();
    let sep = "-".repeat(67);
    fs::write(
        pkg.join("foo.changes"),
        format!(
            "{sep}\n{newest_header} - Jane Packager <jane@example.com>\n\n{changes_entry}\n\n{sep}\nTue May 26 10:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n- Initial package\n"
        ),
    )
    .unwrap();
    fs::write(pkg.join("new.patch"), "new patch content\n").unwrap();
    if with_news {
        let news_dir = pkg.join("foo-2.0");
        fs::create_dir_all(&news_dir).unwrap();
        fs::write(
            news_dir.join("NEWS"),
            "## 1.0\n\n- Old news\n\n## 2.0\n\n- Fix a crash in the parser\n- Add a new subcommand\n",
        )
        .unwrap();
        let status = std::process::Command::new("tar")
            .args(["-czf", "foo-2.0.tar.gz", "foo-2.0"])
            .current_dir(&pkg)
            .status()
            .unwrap();
        assert!(status.success());
    }
    pkg
}

#[test]
fn changelog_validate_clean_fixture_exits_zero() {
    let dir = TempDir::new();
    let pkg = changelog_fixture(
        &dir,
        "- Update to 2.0\n  * Fix a crash in the parser (boo#1234567)",
        false,
    );
    let out = geectl_isolated(&dir)
        .args(["changelog", "validate"])
        .arg(&pkg)
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    let value: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap();
    assert_eq!(value["verdict"], "pass");
    assert!(value["findings"].as_array().unwrap().is_empty());
    // No target is given, so the target-relative rules skip with a
    // reason instead of passing silently: submission-carries-entry
    // needs a target to compare the `.changes` files against.
    let skipped = value["skipped"].as_array().unwrap();
    assert!(
        skipped
            .iter()
            .any(|s| s["rule"] == "submission-carries-entry"
                && s["reason"] == "no base given — nothing to compare against"),
        "skipped: {skipped:?}"
    );
    // The text rendering opens with the coordinate header and ends
    // with the verdict line.
    let out = geectl_isolated(&dir)
        .args(["--format", "text", "changelog", "validate"])
        .arg(&pkg)
        .output()
        .unwrap();
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.starts_with("dir: "));
    assert!(text.contains("OK: clean"));
    assert!(
        text.contains(
            "skipped submission-carries-entry: no base given — nothing to compare against"
        ),
        "text: {text}"
    );
}

#[test]
fn changelog_validate_bare_update_with_news_exits_24() {
    let dir = TempDir::new();
    let pkg = changelog_fixture(&dir, "- Update to 2.0", true);
    let out = geectl_isolated(&dir)
        .args(["changelog", "validate"])
        .arg(&pkg)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(24));
    assert!(String::from_utf8_lossy(&out.stdout).is_empty());
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "validation_failed");
    let context = value["error"]["context"].as_str().unwrap();
    assert!(context.contains("entry-needs-detail"), "context: {context}");
    assert!(context.contains("foo.changes:4:"), "context: {context}");
}

#[test]
fn changelog_validate_author_mismatch_exits_24() {
    // the fixture entry is authored by Jane Packager; an
    // env-resolved identity for someone else flags entry-author-matches-submitter.
    let dir = TempDir::new();
    let pkg = changelog_fixture(
        &dir,
        "- Update to 2.0\n  * Fix a crash in the parser (boo#1234567)",
        false,
    );
    let out = geectl_isolated(&dir)
        .env("VC_REALNAME", "Someone Else")
        .env("VC_MAILADDR", "else@example.com")
        .args(["changelog", "validate"])
        .arg(&pkg)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(24));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "validation_failed");
    let context = value["error"]["context"].as_str().unwrap();
    assert!(
        context.contains("entry-author-matches-submitter"),
        "context: {context}"
    );
    assert!(context.contains("foo.changes:2:"), "context: {context}");
}

#[test]
fn changelog_validate_expect_cve_passes_when_mentioned() {
    let dir = TempDir::new();
    let pkg = changelog_fixture(
        &dir,
        "- Update to 2.0\n  * Fix a heap overflow (CVE-2026-12345, boo#1234567)",
        false,
    );
    let out = geectl_isolated(&dir)
        .args([
            "changelog",
            "validate",
            "--expect-cve",
            "CVE-2026-12345",
            "--expect-bug",
            "boo#1234567",
        ])
        .arg(&pkg)
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    let value: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap();
    assert_eq!(value["verdict"], "pass");
}

#[test]
fn changelog_validate_expect_cve_missing_exits_24() {
    let dir = TempDir::new();
    let pkg = changelog_fixture(
        &dir,
        "- Update to 2.0\n  * Fix a heap overflow (CVE-2026-12345, boo#1234567)",
        false,
    );
    let out = geectl_isolated(&dir)
        .args(["changelog", "validate", "--expect-cve", "CVE-2026-99999"])
        .arg(&pkg)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(24));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "validation_failed");
    let context = value["error"]["context"].as_str().unwrap();
    assert!(context.contains("bug-references"), "context: {context}");
    assert!(context.contains("CVE-2026-99999"), "context: {context}");
    assert!(context.contains("foo.changes:2:"), "context: {context}");
}

#[test]
fn changelog_validate_expect_bug_missing_exits_24() {
    let dir = TempDir::new();
    let pkg = changelog_fixture(
        &dir,
        "- Update to 2.0\n  * Fix a heap overflow (CVE-2026-12345, boo#1234567)",
        false,
    );
    let out = geectl_isolated(&dir)
        .args(["changelog", "validate", "--expect-bug", "gh#123"])
        .arg(&pkg)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(24));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "validation_failed");
    let context = value["error"]["context"].as_str().unwrap();
    assert!(context.contains("bug-references"), "context: {context}");
    assert!(context.contains("gh#123"), "context: {context}");
}

#[test]
fn changelog_validate_expect_ref_invalid_exits_2() {
    // A malformed expected id fails as invalid input — never as a
    // validation failure, and never as a silent non-match.
    let dir = TempDir::new();
    let pkg = changelog_fixture(
        &dir,
        "- Update to 2.0\n  * Fix a heap overflow (CVE-2026-12345, boo#1234567)",
        false,
    );
    let out = geectl_isolated(&dir)
        .args(["changelog", "validate", "--expect-cve", "CVE-2026-12"])
        .arg(&pkg)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
    let out = geectl_isolated(&dir)
        .args(["changelog", "validate", "--expect-bug", "bnc#1234567"])
        .arg(&pkg)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
}

#[test]
fn changelog_validate_submission_ignores_a_cve_in_frozen_history() {
    // The CVE lives in the target's newest entry; the local
    // submission adds an entry that never mentions it. With
    // --entries 2 the frozen entry must not satisfy the check. The
    // local newest header differs from the target's, so the added
    // entry is demonstrably new and the finding must sit on its
    // header line (line 2), not at the fallback location.
    let target_dir = TempDir::new();
    let target = changelog_fixture(
        &target_dir,
        "- Update to 2.0\n  * Fix a heap overflow (CVE-2026-12345)",
        false,
    );
    let local_dir = TempDir::new();
    let local = changelog_fixture_dated(
        &local_dir,
        "- Update to 2.1",
        false,
        "Tue Jun  2 16:31:48 UTC 2026",
    );
    let out = geectl_isolated(&local_dir)
        .args(["changelog", "validate", "--submission", "--target-dir"])
        .arg(&target)
        .args(["--entries", "2", "--expect-cve", "CVE-2026-12345"])
        .arg(&local)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(24));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "validation_failed");
    let context = value["error"]["context"].as_str().unwrap();
    assert!(context.contains("bug-references"), "context: {context}");
    assert!(context.contains("CVE-2026-12345"), "context: {context}");
    assert!(
        context.contains("foo.changes:2: bug-references:"),
        "context: {context}"
    );
}

#[test]
fn changelog_validate_expect_leading_zero_ids_canonicalize() {
    // CVE-2026-012345 is CVE-2026-12345; boo#001234567 is
    // boo#1234567 — leading zeros canonicalize at the boundary.
    let dir = TempDir::new();
    let pkg = changelog_fixture(
        &dir,
        "- Update to 2.0\n  * Fix a heap overflow (CVE-2026-12345, boo#1234567)",
        false,
    );
    let out = geectl_isolated(&dir)
        .args([
            "changelog",
            "validate",
            "--expect-cve",
            "CVE-2026-012345",
            "--expect-bug",
            "boo#001234567",
        ])
        .arg(&pkg)
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    let value: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap();
    assert_eq!(value["verdict"], "pass");
}

#[test]
fn changelog_validate_expect_all_zero_ids_exit_2() {
    // An all-zero number is not an id: refuse it instead of
    // canonicalizing to the unmatchable CVE-YYYY-0 / boo#0.
    let dir = TempDir::new();
    let pkg = changelog_fixture(
        &dir,
        "- Update to 2.0\n  * Fix a heap overflow (CVE-2026-12345, boo#1234567)",
        false,
    );
    let out = geectl_isolated(&dir)
        .args(["changelog", "validate", "--expect-cve", "CVE-2026-0000"])
        .arg(&pkg)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
    let out = geectl_isolated(&dir)
        .args(["changelog", "validate", "--expect-bug", "boo#0000"])
        .arg(&pkg)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
}

#[test]
fn changelog_validate_expect_cve_in_any_changes_file_passes() {
    // Two .changes files: foo's new entry cites the CVE, bar's does
    // not. The expected set is per package, so one citation
    // satisfies it — no finding on either file.
    let dir = TempDir::new();
    let pkg = changelog_fixture(
        &dir,
        "- Update to 2.0\n  * Fix a heap overflow (CVE-2026-12345, boo#1234567)",
        false,
    );
    fs::write(
        pkg.join("bar.spec"),
        "Name:           bar\nVersion:        2.0\nLicense:        GPL-3.0-only\nSource0:        bar-2.0.tar.gz\nPatch0:         new.patch\nBuildRequires:  pkgconfig\n\n%changelog\n",
    )
    .unwrap();
    let sep = "-".repeat(67);
    fs::write(
        pkg.join("bar.changes"),
        format!(
            "{sep}\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.0\n  * Rebuild with the new compiler flags\n\n{sep}\nTue May 26 10:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n- Initial package\n"
        ),
    )
    .unwrap();
    let out = geectl_isolated(&dir)
        .args([
            "changelog",
            "validate",
            "--expect-cve",
            "CVE-2026-12345",
            "--expect-bug",
            "boo#1234567",
        ])
        .arg(&pkg)
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    let value: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap();
    assert_eq!(value["verdict"], "pass");
}

#[test]
fn changelog_validate_git_ref_reads_the_committed_tree() {
    // the working tree carries a bare update, but the
    // committed tree is clean — plain validate fails, --git-ref
    // HEAD passes. The repo's git identity is the fixture author,
    // so entry-author-matches-submitter matches on both paths.
    let dir = TempDir::new();
    let pkg = changelog_fixture(
        &dir,
        "- Update to 2.0\n  * Fix a crash in the parser (boo#1234567)",
        false,
    );
    git_in(&pkg, &["init", "--quiet"]);
    git_in(&pkg, &["config", "--local", "user.name", "Jane Packager"]);
    git_in(
        &pkg,
        &["config", "--local", "user.email", "jane@example.com"],
    );
    git_in(&pkg, &["add", "-A"]);
    git_in(&pkg, &["commit", "--quiet", "-m", "base"]);
    // Break the working tree's newest entry.
    let sep = "-".repeat(67);
    fs::write(
        pkg.join("foo.changes"),
        format!(
            "{sep}\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.0\n\n{sep}\nTue May 26 10:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n- Initial package\n"
        ),
    )
    .unwrap();
    let out = geectl_isolated(&dir)
        .args(["changelog", "validate"])
        .arg(&pkg)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(24));
    let out = geectl_isolated(&dir)
        .args(["changelog", "validate", "--git-ref", "HEAD"])
        .arg(&pkg)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["verdict"], "pass");
    assert_eq!(value["git_ref"], "HEAD");
    let out = geectl_isolated(&dir)
        .args([
            "--format",
            "text",
            "changelog",
            "validate",
            "--git-ref",
            "HEAD",
        ])
        .arg(&pkg)
        .output()
        .unwrap();
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.starts_with("dir: "));
    assert!(text.contains("ref: HEAD"), "text: {text}");
    assert!(text.contains("OK: clean"), "text: {text}");
}

#[test]
fn changelog_validate_git_ref_errors_are_invalid_input() {
    // a ref outside a repository, and an unknown ref, fail
    // as invalid input — never as a validation failure.
    let dir = TempDir::new();
    let pkg = changelog_fixture(
        &dir,
        "- Update to 2.0\n- Fix a crash in the parser (boo#1234567)",
        false,
    );
    let out = geectl_isolated(&dir)
        .args(["changelog", "validate", "--git-ref", "HEAD"])
        .arg(&pkg)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
    git_in(&pkg, &["init", "--quiet"]);
    let out = geectl_isolated(&dir)
        .args(["changelog", "validate", "--git-ref", "refs/nope/nope"])
        .arg(&pkg)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
}

#[test]
fn changelog_validate_missing_dir_fails_with_invalid_input() {
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["changelog", "validate"])
        .arg(dir.0.join("no-such-package"))
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
}

#[test]
fn changelog_validate_two_target_sources_fails_with_credentials() {
    // Auth precedes the target routing: with no credentials the
    // gate fails closed (51); with credentials two target sources
    // refuse as InvalidInput.
    let dir = TempDir::new();
    let args = [
        "changelog",
        "validate",
        ".",
        "--target-project",
        "home:alice",
        "--target-package",
        "foo",
        "--target-git-ref",
        "HEAD",
    ];
    let out = geectl_isolated(&dir)
        .current_dir(&dir.0)
        .args(args)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(51));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    let out = geectl_isolated(&dir)
        .current_dir(&dir.0)
        .args(args)
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
    assert!(
        value["error"]["context"]
            .as_str()
            .unwrap()
            .contains("three ways to name the target"),
        "context: {}",
        value["error"]["context"]
    );
}

/// Replace the header line's date-time with a fixed placeholder, so two
/// runs stamped from separate `SystemTime::now()` reads compare equal
/// across a UTC second/minute/hour/day boundary. The author is kept.
fn normalize_header_time(entry: &str) -> String {
    let mut out = String::with_capacity(entry.len());
    for line in entry.split_inclusive('\n') {
        let stripped = line.strip_suffix('\n').unwrap_or(line);
        match parse_header(stripped) {
            Some(header) => {
                out.push_str(&format!("HEADER - {}", header.author));
                if line.ends_with('\n') {
                    out.push('\n');
                }
            }
            None => out.push_str(line),
        }
    }
    out
}

#[test]
fn changelog_generate_prints_draft_with_news_slots() {
    // The bump shape: the spec is at 2.0 while the newest
    // `.changes` entry is still at 1.0, so the version is new and
    // the NEWS section is extracted as a highlights slot.
    let dir = TempDir::new();
    let pkg = changelog_fixture(&dir, "- Update to 1.0", true);
    let out = geectl_isolated(&dir)
        .args(["changelog", "generate"])
        .arg(&pkg)
        .args(["--author", "Jane Packager <jane@example.com>"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    let value: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap();
    assert_eq!(value["needs_detail"], true);
    assert_eq!(value["news_found"], true);
    let entry = value["entry"].as_str().unwrap();
    assert!(entry.contains("- Update to version 2.0:"));
    assert!(entry.contains("TODO"));
    assert!(entry.contains("Fix a crash in the parser"));
    // The text rendering is the entry itself, verbatim.
    let out = geectl_isolated(&dir)
        .args(["--format", "text", "changelog", "generate"])
        .arg(&pkg)
        .args(["--author", "Jane Packager <jane@example.com>"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    // The two runs stamp the header from separate `SystemTime::now()`
    // reads, so the seconds can differ by one across a UTC second
    // boundary; the timestamps must still be within a second.
    let json_header = entry
        .lines()
        .find_map(parse_header)
        .expect("generated entry carries a header");
    let text_header = text
        .lines()
        .find_map(parse_header)
        .expect("generated entry carries a header");
    assert!((json_header.timestamp - text_header.timestamp).abs() <= 1);
    // The text rendering is the entry itself, verbatim, apart from the
    // wall-clock time in the header line.
    assert_eq!(normalize_header_time(&text), normalize_header_time(entry));
}

#[test]
fn changelog_generate_write_refuses_incomplete_draft() {
    // The bump shape (see `changelog_generate_prints_draft_with_news_slots`):
    // the draft carries the NEWS highlights slot, so `--write` refuses it.
    let dir = TempDir::new();
    let pkg = changelog_fixture(&dir, "- Update to 1.0", true);
    let before = fs::read_to_string(pkg.join("foo.changes")).unwrap();
    let out = geectl_isolated(&dir)
        .args(["changelog", "generate"])
        .arg(&pkg)
        .args(["--author", "Jane Packager <jane@example.com>", "--write"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(24));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "validation_failed");
    assert!(
        value["error"]["context"]
            .as_str()
            .unwrap()
            .contains("refusing to write an incomplete entry")
    );
    // The file is untouched.
    assert_eq!(fs::read_to_string(pkg.join("foo.changes")).unwrap(), before);
}

#[test]
fn changelog_generate_write_refuses_slot_only_draft() {
    // No NEWS tarball: no detail is demanded, but the draft still
    // carries the no-news TODO slot — `--write` refuses it. (The
    // `--write` success path, a slot-free draft, needs a target diff
    // and is covered at the lib level by
    // `generate_license_only_change_has_no_slots`.) The fixture is
    // the bump shape, so the slot exists at all.
    let dir = TempDir::new();
    let pkg = changelog_fixture(&dir, "- Update to 1.0", false);
    let before = fs::read_to_string(pkg.join("foo.changes")).unwrap();
    let out = geectl_isolated(&dir)
        .args(["changelog", "generate"])
        .arg(&pkg)
        .args(["--author", "Jane Packager <jane@example.com>", "--write"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(24));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "validation_failed");
    assert!(
        value["error"]["context"]
            .as_str()
            .unwrap()
            .contains("unfilled TODO slot"),
        "context: {}",
        value["error"]["context"]
    );
    // The file is untouched.
    assert_eq!(fs::read_to_string(pkg.join("foo.changes")).unwrap(), before);
}

#[test]
fn changelog_generate_message_hotfix_carries_only_the_message() {
    // The hotfix shape: the spec is at 2.0 and the newest
    // `.changes` entry already documents 2.0, so the version is
    // unchanged — no version line, no summarize slot. The message
    // is the whole entry.
    let dir = TempDir::new();
    let pkg = changelog_fixture(&dir, "- Update to 2.0", false);
    let out = geectl_isolated(&dir)
        .args(["changelog", "generate"])
        .arg(&pkg)
        .args([
            "--author",
            "Jane Packager <jane@example.com>",
            "-m",
            "Fix the parser crash",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["needs_detail"], false);
    assert_eq!(value["slots"], 0);
    let entry = value["entry"].as_str().unwrap();
    assert!(entry.contains("- Fix the parser crash"));
    assert!(!entry.contains("Update to"));
    assert!(!entry.contains("TODO"));
}

#[test]
fn changelog_identity_instance_flag_resolves_the_author_on_the_flagged_instance() {
    // `changelog identity` built the OBS client from the
    // default endpoint even with `--instance X`, so the author
    // resolved on the default instance. The fixture is the flagged
    // instance only and no plain credentials are set, so success
    // proves the author came from the flagged instance's whois.
    let addr = serve_routes(&[("/person/Admin", ADMIN_PERSON_BODY)]);
    let dir = TempDir::new();
    let pkg = dir.0.join("pkg");
    fs::create_dir_all(&pkg).unwrap();
    write_instances_config(&dir, &format!("[instances]\nexample = \"http://{addr}\"\n"));
    let out = geectl_isolated(&dir)
        .current_dir(&pkg)
        .args(["--instance", "example", "changelog", "identity", "."])
        .env("GEECTL_OBS_USERNAME_EXAMPLE", "Admin")
        .env("GEECTL_OBS_PASSWORD_EXAMPLE", "secret")
        .env_remove("VC_REALNAME")
        .env_remove("VC_MAILADDR")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["author"], "Admin User <admin@example.com>");
}

#[test]
fn changelog_identity_instance_without_credentials_falls_through_to_git() {
    // with `--instance` and no credential configured for the
    // named instance, the OBS level yields nothing and the chain
    // falls through to git identity — the same as no `--instance`
    // with nothing configured. The fake server answers the whois
    // route, so the git author proves the OBS lookup was skipped,
    // not merely failed.
    let addr = serve_routes(&[("/person/Admin", ADMIN_PERSON_BODY)]);
    let dir = TempDir::new();
    let pkg = dir.0.join("pkg");
    fs::create_dir_all(&pkg).unwrap();
    git_in(&pkg, &["init", "--quiet"]);
    git_in(&pkg, &["config", "--local", "user.name", "Git Author"]);
    git_in(
        &pkg,
        &["config", "--local", "user.email", "git@example.com"],
    );
    write_instances_config(&dir, &format!("[instances]\nexample = \"http://{addr}\"\n"));
    let out = geectl_isolated(&dir)
        .current_dir(&pkg)
        .args(["--instance", "example", "changelog", "identity", "."])
        .env_remove("GEECTL_OBS_USERNAME_EXAMPLE")
        .env_remove("GEECTL_OBS_PASSWORD_EXAMPLE")
        .env_remove("GEECTL_OBS_PASSWORD_FILE_EXAMPLE")
        .env_remove("GEECTL_OBS_SSH_KEY_EXAMPLE")
        .env_remove("GEECTL_OBS_APIKEY_EXAMPLE")
        .env_remove("GEECTL_OBS_APIKEY_FILE_EXAMPLE")
        .env_remove("VC_REALNAME")
        .env_remove("VC_MAILADDR")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["author"], "Git Author <git@example.com>");
}

#[test]
fn changelog_identity_instance_half_set_credential_still_errors() {
    // a half-set credential for the named instance is still
    // a configuration error — it is reported, never silently
    // masked by the git author. Git identity is present, so
    // falling through would succeed; the failure proves the
    // half-set credential was reported instead.
    let addr = serve_routes(&[("/person/Admin", ADMIN_PERSON_BODY)]);
    let dir = TempDir::new();
    let pkg = dir.0.join("pkg");
    fs::create_dir_all(&pkg).unwrap();
    git_in(&pkg, &["init", "--quiet"]);
    git_in(&pkg, &["config", "--local", "user.name", "Git Author"]);
    git_in(
        &pkg,
        &["config", "--local", "user.email", "git@example.com"],
    );
    write_instances_config(&dir, &format!("[instances]\nexample = \"http://{addr}\"\n"));
    let out = geectl_isolated(&dir)
        .current_dir(&pkg)
        .args(["--instance", "example", "changelog", "identity", "."])
        .env("GEECTL_OBS_USERNAME_EXAMPLE", "Admin")
        .env_remove("GEECTL_OBS_PASSWORD_EXAMPLE")
        .env_remove("GEECTL_OBS_PASSWORD_FILE_EXAMPLE")
        .env_remove("GEECTL_OBS_SSH_KEY_EXAMPLE")
        .env_remove("GEECTL_OBS_APIKEY_EXAMPLE")
        .env_remove("GEECTL_OBS_APIKEY_FILE_EXAMPLE")
        .env_remove("VC_REALNAME")
        .env_remove("VC_MAILADDR")
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert_eq!(out.status.code(), Some(9));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("GEECTL_OBS_PASSWORD_EXAMPLE"),
        "stderr: {stderr}"
    );
}

#[test]
fn changelog_validate_target_read_with_missing_instance_credentials() {
    // The target read resolves the flagged instance's
    // credentials first now, so a missing instance credential
    // fails it closed naming the alias's variables before any
    // server read: the fake server answers nothing either way.
    let addr = serve_routes(&[]);
    let dir = TempDir::new();
    let pkg = changelog_fixture(
        &dir,
        "- Update to 2.0\n  * Fix a crash in the parser (boo#1234567)",
        false,
    );
    write_instances_config(&dir, &format!("[instances]\nexample = \"http://{addr}\"\n"));
    let out = geectl_isolated(&dir)
        .args(["--instance", "example", "changelog", "validate"])
        .arg(&pkg)
        .args([
            "--target-project",
            "openSUSE:Factory",
            "--target-package",
            "foo",
        ])
        .env_remove("GEECTL_OBS_USERNAME_EXAMPLE")
        .env_remove("GEECTL_OBS_PASSWORD_EXAMPLE")
        .env_remove("GEECTL_OBS_PASSWORD_FILE_EXAMPLE")
        .env_remove("GEECTL_OBS_SSH_KEY_EXAMPLE")
        .env_remove("GEECTL_OBS_APIKEY_EXAMPLE")
        .env_remove("GEECTL_OBS_APIKEY_FILE_EXAMPLE")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(51));
    assert!(
        out.stdout.is_empty(),
        "stdout must carry no verdict on a closed failure: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("GEECTL_OBS_APIKEY_EXAMPLE"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn changelog_identity_instance_flag_never_borrows_the_plain_obs_credentials() {
    // The flagged alias names the default OBS URL, so a lenient
    // per-URL identity lookup would borrow the plain credentials
    // and contact the default host. The strict per-instance path
    // fails first, naming the alias variables, before any server
    // contact — so no mock server is needed here.
    let dir = TempDir::new();
    let pkg = dir.0.join("pkg");
    fs::create_dir_all(&pkg).unwrap();
    write_instances_config(
        &dir,
        "[instances]\nexample = \"https://api.opensuse.org\"\n",
    );
    let out = geectl_isolated(&dir)
        .current_dir(&pkg)
        .args(["--instance", "example", "changelog", "identity", "."])
        .env("GEECTL_OBS_USERNAME", "plain-user")
        .env("GEECTL_OBS_PASSWORD", "plain-secret")
        .env_remove("VC_REALNAME")
        .env_remove("VC_MAILADDR")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(51));
    let stderr = String::from_utf8_lossy(&out.stderr);
    let value: serde_json::Value = serde_json::from_str(stderr.trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    let message = value["error"]["context"].as_str().unwrap();
    assert!(
        message.contains("GEECTL_OBS_USERNAME_EXAMPLE"),
        "stderr: {stderr}"
    );
    assert!(!stderr.contains("plain-user"));
    assert!(!stderr.contains("plain-secret"));
}

#[test]
fn config_show_instance_flag_with_plain_credentials_reports_obs_error() {
    // The show peeks at the OBS level without the network:
    // plain credentials are set elsewhere, so the alias with no
    // token is a misconfiguration — the level reports `obs
    // (error)`, like `generate` fails closed, instead of falling
    // through to git.
    let dir = TempDir::new();
    let pkg = dir.0.join("pkg");
    fs::create_dir_all(&pkg).unwrap();
    std::process::Command::new("git")
        .args(["init", "--quiet"])
        .current_dir(&pkg)
        .output()
        .unwrap();
    for (key, value) in [
        ("user.name", "Git Author"),
        ("user.email", "git@example.com"),
    ] {
        std::process::Command::new("git")
            .args(["config", "--local", key, value])
            .current_dir(&pkg)
            .output()
            .unwrap();
    }
    write_instances_config(
        &dir,
        "[instances]\nexample = \"https://api.opensuse.org\"\n",
    );
    let out = geectl_isolated(&dir)
        .current_dir(&pkg)
        .args(["--instance", "example", "config", "show"])
        .env("GEECTL_OBS_USERNAME", "plain-user")
        .env("GEECTL_OBS_PASSWORD", "plain-secret")
        .env_remove("VC_REALNAME")
        .env_remove("VC_MAILADDR")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert!(value["identity"].is_null());
    assert_eq!(value["identity_source"], "obs (error)");
}

#[test]
fn config_show_instance_flag_without_any_credential_falls_through_to_git_identity() {
    // The same peek with nothing configured anywhere: the alias
    // reads as not configured, so the level falls through to
    // git. (`config_show_reports_the_git_identity_level` covers
    // the same fall-through without the flag.)
    let dir = TempDir::new();
    let pkg = dir.0.join("pkg");
    fs::create_dir_all(&pkg).unwrap();
    std::process::Command::new("git")
        .args(["init", "--quiet"])
        .current_dir(&pkg)
        .output()
        .unwrap();
    for (key, value) in [
        ("user.name", "Git Author"),
        ("user.email", "git@example.com"),
    ] {
        std::process::Command::new("git")
            .args(["config", "--local", key, value])
            .current_dir(&pkg)
            .output()
            .unwrap();
    }
    write_instances_config(
        &dir,
        "[instances]
example = \"https://api.opensuse.org\"
",
    );
    let out = geectl_isolated(&dir)
        .current_dir(&pkg)
        .args(["--instance", "example", "config", "show"])
        .env_remove("VC_REALNAME")
        .env_remove("VC_MAILADDR")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["identity"], "Git Author <git@example.com>");
    assert_eq!(value["identity_source"], "git");
}

#[test]
fn changelog_generate_message_hotfix_skips_news() {
    // The hotfix shape with upstream NEWS: the version is
    // unchanged, so no NEWS is extracted — no highlights slot, no
    // version line, no detail demanded. The message is the entry.
    // (The bump shape, where the message replaces the highlights
    // slot, is pinned at the lib level by
    // `message_replaces_the_highlights_slot_when_news_exists`.)
    let dir = TempDir::new();
    let pkg = changelog_fixture(&dir, "- Update to 2.0", true);
    let out = geectl_isolated(&dir)
        .args(["changelog", "generate"])
        .arg(&pkg)
        .args([
            "--author",
            "Jane Packager <jane@example.com>",
            "-m",
            "Rework the parser error path",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["needs_detail"], false);
    assert_eq!(value["news_found"], false);
    assert_eq!(value["slots"], 0);
    let entry = value["entry"].as_str().unwrap();
    assert!(entry.contains("- Rework the parser error path"));
    assert!(!entry.contains("Update to"));
    assert!(!entry.contains("Upstream highlights"));
    assert!(!entry.contains("Fix a crash"));
    assert!(!entry.contains("TODO"));
}

#[test]
fn changelog_generate_hotfix_message_write_prepends_and_validates() {
    // The hotfix shape, end to end: the written entry is just the
    // message — no version line, no NEWS — and it validates clean.
    let dir = TempDir::new();
    let pkg = changelog_fixture(&dir, "- Update to 2.0", true);
    let before = fs::read_to_string(pkg.join("foo.changes")).unwrap();
    let out = geectl_isolated(&dir)
        .args(["changelog", "generate"])
        .arg(&pkg)
        .args([
            "--author",
            "Jane Packager <jane@example.com>",
            "-m",
            "fix bug123",
            "--write",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let after = fs::read_to_string(pkg.join("foo.changes")).unwrap();
    assert!(after.ends_with(&before));
    let written = parse_changes(&after);
    let first = written.entries.first().expect("a written entry");
    let bullets: Vec<String> = first
        .bullets()
        .into_iter()
        .map(|(_, text, _)| text)
        .collect();
    assert_eq!(bullets, vec!["- fix bug123"]);
    // The written entry validates clean on its own.
    let out = geectl_isolated(&dir)
        .args(["changelog", "validate"])
        .arg(&pkg)
        .output()
        .unwrap();
    assert!(out.status.success());
}

#[test]
fn changelog_generate_live_counts_as_write() {
    // The global --live counts as --write for generate: a live
    // run without --write still prepends the entry.
    let dir = TempDir::new();
    let pkg = changelog_fixture(&dir, "- Update to 2.0", true);
    let before = fs::read_to_string(pkg.join("foo.changes")).unwrap();
    let out = geectl_isolated(&dir)
        .args(["--live", "changelog", "generate"])
        .arg(&pkg)
        .args([
            "--author",
            "Jane Packager <jane@example.com>",
            "-m",
            "fix bug123",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let after = fs::read_to_string(pkg.join("foo.changes")).unwrap();
    assert!(after.ends_with(&before));
    let written = parse_changes(&after);
    let first = written.entries.first().expect("a written entry");
    let bullets: Vec<String> = first
        .bullets()
        .into_iter()
        .map(|(_, text, _)| text)
        .collect();
    assert_eq!(bullets, vec!["- fix bug123"]);
}

#[test]
fn changelog_generate_hotfix_without_message_is_nothing_to_generate() {
    // The hotfix shape without a message or a target diff: there
    // is nothing to generate, so the command refuses loudly
    // instead of printing a bare header.
    let dir = TempDir::new();
    let pkg = changelog_fixture(&dir, "- Update to 2.0", true);
    let out = geectl_isolated(&dir)
        .args(["changelog", "generate"])
        .arg(&pkg)
        .args(["--author", "Jane Packager <jane@example.com>"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
    assert!(
        value["error"]["context"]
            .as_str()
            .unwrap()
            .contains("nothing to generate"),
        "context: {}",
        value["error"]["context"]
    );
}

#[test]
fn changelog_generate_message_write_prepends_and_validates() {
    let dir = TempDir::new();
    let pkg = changelog_fixture(&dir, "- Update to 2.0", false);
    let before = fs::read_to_string(pkg.join("foo.changes")).unwrap();
    let out = geectl_isolated(&dir)
        .args(["changelog", "generate"])
        .arg(&pkg)
        .args([
            "--author",
            "Jane Packager <jane@example.com>",
            "-m",
            "Fix the parser crash",
            "--write",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let after = fs::read_to_string(pkg.join("foo.changes")).unwrap();
    assert!(after.contains("- Fix the parser crash"));
    assert!(after.ends_with(&before));
    // The written entry validates clean on its own.
    let out = geectl_isolated(&dir)
        .args(["changelog", "validate"])
        .arg(&pkg)
        .output()
        .unwrap();
    assert!(out.status.success());
}

#[test]
fn changelog_generate_message_multiline_and_repeatable() {
    let dir = TempDir::new();
    let pkg = changelog_fixture(&dir, "- Update to 2.0", false);
    let out = geectl_isolated(&dir)
        .args(["changelog", "generate"])
        .arg(&pkg)
        .args([
            "--author",
            "Jane Packager <jane@example.com>",
            "-m",
            "First line\nsecond line",
            "-m",
            "Second bullet",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    let entry = value["entry"].as_str().unwrap();
    assert!(entry.contains("- First line\n  second line\n"));
    assert!(entry.contains("- Second bullet\n"));
}

#[test]
fn changelog_generate_message_empty_is_refused() {
    let dir = TempDir::new();
    let pkg = changelog_fixture(&dir, "- Update to 2.0", false);
    let out = geectl_isolated(&dir)
        .args(["changelog", "generate"])
        .arg(&pkg)
        .args(["--author", "Jane Packager <jane@example.com>", "-m", ""])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
    assert!(
        value["error"]["context"]
            .as_str()
            .unwrap()
            .contains("--message must carry text")
    );
}

#[test]
fn changelog_target_flags_go_together() {
    // Auth precedes validation: the gate resolves OBS when the
    // flags name an OBS target, so with no credentials the run
    // fails closed (51); with credentials the lone
    // --target-project fails as InvalidInput.
    let dir = TempDir::new();
    let pkg = changelog_fixture(&dir, "- Update to 2.0", false);
    let args = ["--target-project", "openSUSE:Factory"];
    let out = geectl_isolated(&dir)
        .args(["changelog", "validate"])
        .arg(&pkg)
        .args(args)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(51));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    let out = geectl_isolated(&dir)
        .args(["changelog", "validate"])
        .arg(&pkg)
        .args(args)
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
}

#[test]
fn changelog_generate_without_author_fails() {
    let dir = TempDir::new();
    let pkg = changelog_fixture(&dir, "- Update to 2.0", false);
    let out = geectl_isolated(&dir)
        .args(["changelog", "generate"])
        .arg(&pkg)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
}

#[test]
fn changelog_validate_entries_flag_lints_older_entries() {
    // The older entry opens with a `* ` bullet at the top level: the
    // default `--entries 1` lints only the newest entry (pass), while
    // `--entries 2` lints it too (exit 24).
    let dir = TempDir::new();
    let pkg = dir.0.join("foo");
    fs::create_dir_all(&pkg).unwrap();
    fs::write(
        pkg.join("foo.spec"),
        "Name:           foo\nVersion:        2.0\nLicense:        GPL-3.0-only\n\n%changelog\n",
    )
    .unwrap();
    let sep = "-".repeat(67);
    fs::write(
        pkg.join("foo.changes"),
        format!(
            "{sep}\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.0\n  * Fix a crash\n\n{sep}\nTue May 26 10:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n* Bad top star\n"
        ),
    )
    .unwrap();
    let out = geectl_isolated(&dir)
        .args(["changelog", "validate"])
        .arg(&pkg)
        .output()
        .unwrap();
    assert!(out.status.success());
    let out = geectl_isolated(&dir)
        .args(["changelog", "validate"])
        .arg(&pkg)
        .args(["--entries", "2"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(24));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "validation_failed");
    assert!(
        value["error"]["context"]
            .as_str()
            .unwrap()
            .contains("changes-file-format"),
        "context: {}",
        value["error"]["context"]
    );
}

#[test]
fn prjconf_help_lists_the_subcommands() {
    let out = geectl().args(["prjconf", "--help"]).output().unwrap();
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    assert_help_lists_exactly(&text, "prjconf", &["show", "set", "validate", "clean"]);
}

#[test]
fn top_help_lists_the_prjconf_group() {
    let out = geectl().arg("--help").output().unwrap();
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.contains("prjconf"),
        "top --help misses the prjconf group"
    );
}

#[test]
fn prjconf_validate_help_exits_zero() {
    let out = geectl()
        .args(["prjconf", "validate", "--help"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("geectl prjconf validate"), "{text}");
    assert!(text.contains("<PROJECT>"), "{text}");
}

#[test]
fn prjconf_clean_help_lists_the_path_dependent_opt_in() {
    let out = geectl()
        .args(["prjconf", "clean", "--help"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("--include-path-dependent"), "{text}");
}

/// The prjconf reads fail closed without OBS credentials: no
/// anonymous request is attempted.
fn prjconf_fails_closed_without_credentials(args: &[&str]) {
    let dir = TempDir::new();
    let out = geectl_isolated(&dir).args(args).output().unwrap();
    assert!(
        !out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        out.status.code(),
        Some(51),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    assert!(
        value["error"]["context"]
            .as_str()
            .unwrap()
            .contains("no OBS credentials configured")
    );
}

#[test]
fn prjconf_show_fails_closed_without_credentials() {
    prjconf_fails_closed_without_credentials(&["prjconf", "show", "openSUSE:Factory"]);
}

#[test]
fn prjconf_validate_fails_closed_without_credentials() {
    prjconf_fails_closed_without_credentials(&["prjconf", "validate", "openSUSE:Factory"]);
}

#[test]
fn prjconf_clean_fails_closed_without_credentials() {
    prjconf_fails_closed_without_credentials(&["prjconf", "clean", "openSUSE:Factory"]);
}

#[test]
fn changelog_resolve_target_explicit_obs_target_prints_it() {
    let dir = TempDir::new();
    let pkg = changelog_fixture(&dir, "- Update to 2.0", false);
    let out = geectl_isolated(&dir)
        .args([
            "changelog",
            "resolve-target",
            "--target-project",
            "openSUSE:Factory",
            "--target-package",
            "foo",
        ])
        .arg(&pkg)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["target_project"], "openSUSE:Factory");
    assert_eq!(value["target_package"], "foo");
    assert_eq!(value["target_git_ref"], serde_json::Value::Null);
    assert_eq!(value["target_dir"], serde_json::Value::Null);
    let out = geectl_isolated(&dir)
        .args([
            "--format",
            "text",
            "changelog",
            "resolve-target",
            "--target-project",
            "openSUSE:Factory",
            "--target-package",
            "foo",
        ])
        .arg(&pkg)
        .output()
        .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "target: openSUSE:Factory/foo"
    );
}

#[test]
fn changelog_resolve_target_explicit_git_ref_prints_it() {
    let dir = TempDir::new();
    let pkg = changelog_fixture(&dir, "- Update to 2.0", false);
    let out = geectl_isolated(&dir)
        .args([
            "changelog",
            "resolve-target",
            "--target-git-ref",
            "origin/main",
        ])
        .arg(&pkg)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["target_git_ref"], "origin/main");
    assert_eq!(value["target_project"], serde_json::Value::Null);
}

#[test]
fn changelog_resolve_target_git_ref_with_terminal_controls_is_stripped_in_text() {
    // The JSON keeps the raw value (escaped); the text line strips
    // the control sequence, like the Obs arm.
    let dir = TempDir::new();
    let pkg = changelog_fixture(&dir, "- Update to 2.0", false);
    let out = geectl_isolated(&dir)
        .args([
            "changelog",
            "resolve-target",
            "--target-git-ref",
            "origin/main\u{1b}[31m",
        ])
        .arg(&pkg)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["target_git_ref"], "origin/main\u{1b}[31m");
    let out = geectl_isolated(&dir)
        .args([
            "--format",
            "text",
            "changelog",
            "resolve-target",
            "--target-git-ref",
            "origin/main\u{1b}[31m",
        ])
        .arg(&pkg)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert_eq!(text.trim(), "target ref: origin/main");
    assert!(!text.contains('\u{1b}'), "text: {text:?}");
}

#[test]
fn changelog_resolve_target_osc_checkout_resolves_without_git() {
    // A pure .osc checkout resolves before any git call, so the
    // target resolves with no git binary on PATH at all.
    let (addr, requests) = serve_routes_queued(
        "application/xml",
        &[(
            "GET",
            "/source/home:bob/foo",
            &[(200, "<directory><entry name=\"foo.spec\"/></directory>")],
        )],
    );
    let dir = TempDir::new();
    let pkg = dir.0.join("pkg");
    let osc = pkg.join(".osc");
    std::fs::create_dir_all(osc.join("sources")).unwrap();
    std::fs::write(osc.join("_osclib_version"), "2.0\n").unwrap();
    std::fs::write(osc.join("_project"), "home:bob\n").unwrap();
    std::fs::write(osc.join("_package"), "foo\n").unwrap();
    write_instances_config(&dir, &format!("[instances]\nexample = \"http://{addr}\"\n"));
    // A PATH with no git in it: the child cannot spawn git at all.
    let empty_path = TempDir::new();
    let out = geectl_isolated(&dir)
        .env("PATH", &empty_path.0)
        .args(["--instance", "example", "changelog", "resolve-target"])
        .env("GEECTL_OBS_USERNAME_EXAMPLE", "test")
        .env("GEECTL_OBS_PASSWORD_EXAMPLE", "test")
        .arg(&pkg)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(
        value["target_dir"],
        std::fs::canonicalize(osc.join("sources"))
            .unwrap()
            .to_str()
            .unwrap()
    );
    let mut requested = vec![];
    while let Ok((_method, target, _body)) = requests.try_recv() {
        requested.push(target);
    }
    assert!(
        requested
            .iter()
            .any(|i: &String| i == "/source/home:bob/foo"),
        "requested: {requested:?}"
    );
}

#[test]
fn changelog_resolve_target_plain_git_checkout_uses_its_upstream() {
    // A clone tracks its origin: the upstream ref is the target,
    // with no OBS read at all — the local resolution runs before
    // any client is built, so no credentials are configured.
    let dir = TempDir::new();
    let seed = seed_bare_repo(&dir);
    let pkg = dir.0.join("pkg");
    git_in(&dir.0, &["clone", "--quiet", seed.to_str().unwrap(), "pkg"]);
    let out = geectl_isolated(&dir)
        .args(["changelog", "resolve-target"])
        .arg(&pkg)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["target_git_ref"], "origin/main");
}

#[test]
fn changelog_resolve_target_plain_git_checkout_without_upstream_fails_closed() {
    // No upstream and no OBS target: the local resolution fails
    // closed, with no credentials configured.
    let dir = TempDir::new();
    let pkg = changelog_fixture(&dir, "- Update to 2.0", false);
    git_in(&pkg, &["init", "--quiet"]);
    let out = geectl_isolated(&dir)
        .args(["changelog", "resolve-target"])
        .arg(&pkg)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
    assert!(
        value["error"]["context"]
            .as_str()
            .unwrap()
            .contains("no target to compare"),
        "context: {}",
        value["error"]["context"]
    );
}

#[test]
fn changelog_resolve_target_explicit_target_ignores_unknown_instance() {
    // An explicitly named target needs no OBS: a call that names one
    // must not fail on an unknown --instance.
    let dir = TempDir::new();
    let pkg = changelog_fixture(&dir, "- Update to 2.0", false);
    let out = geectl_isolated(&dir)
        .args([
            "--instance",
            "no-such-instance",
            "changelog",
            "resolve-target",
            "--target-project",
            "openSUSE:Factory",
            "--target-package",
            "foo",
        ])
        .arg(&pkg)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["target_project"], "openSUSE:Factory");
    assert_eq!(value["target_package"], "foo");
}

#[test]
fn changelog_resolve_target_explicit_target_ignores_malformed_config_with_format_flag() {
    // The format is resolved before dispatch and reads the config
    // file only when no --format flag is given: with the format on
    // the flag, a malformed config cannot fail a call whose explicit
    // target never touches OBS or the config.
    let dir = TempDir::new();
    let pkg = changelog_fixture(&dir, "- Update to 2.0", false);
    let config_dir = dir.0.join("geectl");
    fs::create_dir_all(&config_dir).unwrap();
    fs::write(config_dir.join("config.toml"), "this is not toml [[[\n").unwrap();
    let out = geectl_isolated(&dir)
        .args([
            "--format",
            "text",
            "changelog",
            "resolve-target",
            "--target-project",
            "openSUSE:Factory",
            "--target-package",
            "foo",
        ])
        .arg(&pkg)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "target: openSUSE:Factory/foo"
    );
}

#[test]
fn changelog_resolve_target_malformed_config_fails_without_format_flag() {
    // Without --format, the format is resolved from the config file
    // before dispatch: a malformed config fails the call at startup,
    // even when the explicit target would never touch OBS.
    let dir = TempDir::new();
    let pkg = changelog_fixture(&dir, "- Update to 2.0", false);
    let config_dir = dir.0.join("geectl");
    fs::create_dir_all(&config_dir).unwrap();
    fs::write(config_dir.join("config.toml"), "this is not toml [[[\n").unwrap();
    let out = geectl_isolated(&dir)
        .args([
            "changelog",
            "resolve-target",
            "--target-project",
            "openSUSE:Factory",
            "--target-package",
            "foo",
        ])
        .arg(&pkg)
        .output()
        .unwrap();
    assert!(!out.status.success());
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "config_error");
}

#[test]
fn changelog_resolve_target_plain_directory_names_no_checkout() {
    // A plain directory is no git checkout: the failure names that
    // instead of claiming a checkout with no upstream.
    let dir = TempDir::new();
    let pkg = changelog_fixture(&dir, "- Update to 2.0", false);
    let out = geectl_isolated(&dir)
        .args(["changelog", "resolve-target"])
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .arg(&pkg)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
    assert!(
        value["error"]["context"]
            .as_str()
            .unwrap()
            .contains("not a git checkout"),
        "context: {}",
        value["error"]["context"]
    );
}

#[test]
fn changelog_resolve_target_corrupt_checkout_names_unreadable() {
    // A directory with a .git that git cannot read is a broken
    // checkout, not a plain directory: the failure says so instead
    // of claiming it is not a git checkout.
    let dir = TempDir::new();
    let pkg = changelog_fixture(&dir, "- Update to 2.0", false);
    fs::write(pkg.join(".git"), "not a gitfile\n").unwrap();
    let out = geectl_isolated(&dir)
        .args(["changelog", "resolve-target"])
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .arg(&pkg)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
    assert!(
        value["error"]["context"]
            .as_str()
            .unwrap()
            .contains("could not be read"),
        "context: {}",
        value["error"]["context"]
    );
}

#[test]
fn changelog_resolve_target_working_copy_uses_its_first_commit() {
    // The OBS reads run against a fake instance: the package links
    // nothing and Factory names no devel project, so the OBS target
    // is the checkout's own project and the first commit wins.
    let (addr, requests) = serve_routes_queued(
        "application/xml",
        &[
            (
                "GET",
                "/source/home:bob/foo",
                &[(200, "<directory><entry name=\"foo.spec\"/></directory>")],
            ),
            (
                "GET",
                "/source/openSUSE:Factory/foo/_meta",
                &[(
                    200,
                    "<package name=\"foo\" project=\"openSUSE:Factory\"></package>",
                )],
            ),
        ],
    );
    let dir = TempDir::new();
    let pkg = changelog_fixture(&dir, "- Update to 2.0", false);
    git_in(&pkg, &["init", "--quiet"]);
    git_in(&pkg, &["config", "--local", "user.name", "Jane Packager"]);
    git_in(
        &pkg,
        &["config", "--local", "user.email", "jane@example.com"],
    );
    git_in(&pkg, &["config", "--local", "geectl.project", "home:bob"]);
    git_in(&pkg, &["add", "-A"]);
    git_in(
        &pkg,
        &[
            "commit",
            "--quiet",
            "-m",
            "geectl base 0123456789abcdef0123456789abcdef 0123456789abcdef0123456789abcdef",
        ],
    );
    write_instances_config(&dir, &format!("[instances]\nexample = \"http://{addr}\"\n"));
    let out = geectl_isolated(&dir)
        .args(["--instance", "example", "changelog", "resolve-target"])
        .env("GEECTL_OBS_USERNAME_EXAMPLE", "test")
        .env("GEECTL_OBS_PASSWORD_EXAMPLE", "test")
        .arg(&pkg)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    let head = git_out(&pkg, &["rev-parse", "HEAD"]);
    assert_eq!(value["target_git_ref"], head);
    // The OBS reads happened: the link and the Factory meta were
    // both requested, not skipped.
    let mut requested = vec![];
    while let Ok((_method, target, _body)) = requests.try_recv() {
        requested.push(target);
    }
    assert!(
        requested
            .iter()
            .any(|i: &String| i == "/source/home:bob/foo"),
        "requested: {requested:?}"
    );
    assert!(
        requested
            .iter()
            .any(|i: &String| i == "/source/openSUSE:Factory/foo/_meta"),
        "requested: {requested:?}"
    );
}

#[test]
fn changelog_resolve_target_git_backed_working_copy_uses_its_upstream() {
    // A git-backed working copy compares against its upstream, not
    // its first commit (which would count the package's whole
    // history). The clone's seed commit is not a geectl base
    // commit, so the root-commit leg would fail loudly instead.
    let addr = serve_routes(&[
        (
            "/source/home:bob/foo",
            "<directory><entry name=\"foo.spec\"/></directory>",
        ),
        (
            "/source/openSUSE:Factory/foo/_meta",
            "<package name=\"foo\" project=\"openSUSE:Factory\"></package>",
        ),
    ]);
    let dir = TempDir::new();
    let seed = seed_bare_repo(&dir);
    let pkg = dir.0.join("pkg");
    git_in(&dir.0, &["clone", "--quiet", seed.to_str().unwrap(), "pkg"]);
    git_in(&pkg, &["config", "--local", "geectl.project", "home:bob"]);
    git_in(&pkg, &["config", "--local", "geectl.backend", "git"]);
    write_instances_config(&dir, &format!("[instances]\nexample = \"http://{addr}\"\n"));
    let out = geectl_isolated(&dir)
        .args(["--instance", "example", "changelog", "resolve-target"])
        .env("GEECTL_OBS_USERNAME_EXAMPLE", "test")
        .env("GEECTL_OBS_PASSWORD_EXAMPLE", "test")
        .arg(&pkg)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["target_git_ref"], "origin/main");
}

/// A bare repo with one commit on `main`, for clone-based
/// fixtures: returns the bare repo's path.
fn seed_bare_repo(dir: &TempDir) -> PathBuf {
    let remote = dir.0.join("remote.git");
    git_in(&dir.0, &["init", "--bare", "--quiet", "remote.git"]);
    let seed = dir.0.join("seed");
    git_in(
        &dir.0,
        &["clone", "--quiet", remote.to_str().unwrap(), "seed"],
    );
    git_in(&seed, &["config", "--local", "user.name", "Jane Packager"]);
    git_in(
        &seed,
        &["config", "--local", "user.email", "jane@example.com"],
    );
    fs::write(seed.join("foo.spec"), "Name:           foo\n").unwrap();
    git_in(&seed, &["add", "-A"]);
    git_in(&seed, &["commit", "--quiet", "-m", "seed"]);
    git_in(&seed, &["push", "--quiet", "origin", "HEAD:main"]);
    git_in(&remote, &["symbolic-ref", "HEAD", "refs/heads/main"]);
    remote
}

fn git_out(dir: &std::path::Path, args: &[&str]) -> String {
    let out = std::process::Command::new("git")
        .current_dir(dir)
        .args([
            "-c",
            "core.autocrlf=false",
            "-c",
            "commit.gpgsign=false",
            "-c",
            "tag.gpgsign=false",
            "-c",
            "push.gpgsign=false",
        ])
        .args(args)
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

// --- local-build log integration tests ---

/// Plant a build root's log under the isolated cache dir: the root
/// the build's own coordinates name, with a spec source dir naming
/// the package. Returns the source dir.
fn local_build_log_fixture(dir: &TempDir) -> PathBuf {
    let source = dir.0.join("source");
    fs::create_dir_all(&source).unwrap();
    fs::write(source.join("foo.spec"), "Name: foo\n").unwrap();
    let root = dir
        .0
        .join("geectl")
        .join("build-roots")
        // The library percent-encodes `:` in cache paths, so the
        // fixture plants the encoded name the log read looks up.
        .join("home%3Afoo")
        .join("foo")
        .join(format!("standard-{}", std::env::consts::ARCH));
    fs::create_dir_all(&root).unwrap();
    fs::write(
        root.join(".build.log"),
        "first\nfinished \"build foo.spec\"\n",
    )
    .unwrap();
    source
}

#[test]
fn local_build_log_prints_the_last_build_log() {
    let dir = TempDir::new();
    let source = local_build_log_fixture(&dir);
    let arch = std::env::consts::ARCH;
    // Text is the log verbatim (design rule 4): no header line.
    let out = geectl_isolated(&dir)
        .env("XDG_CACHE_HOME", &dir.0)
        .args([
            "--format",
            "text",
            "local-build",
            "log",
            source.to_str().unwrap(),
            "--project",
            "home:foo",
            "--repository",
            "standard",
            "--arch",
            arch,
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "first\nfinished \"build foo.spec\"\n"
    );
    // The tail arm prints only the last lines.
    let out = geectl_isolated(&dir)
        .env("XDG_CACHE_HOME", &dir.0)
        .args([
            "--format",
            "text",
            "local-build",
            "log",
            source.to_str().unwrap(),
            "--project",
            "home:foo",
            "--repository",
            "standard",
            "--arch",
            arch,
            "--tail",
            "1",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "finished \"build foo.spec\"\n"
    );
    // JSON (the default format) carries the record: the lines, the
    // truncation flag, and the verdict (null: no build record here).
    let out = geectl_isolated(&dir)
        .env("XDG_CACHE_HOME", &dir.0)
        .args([
            "local-build",
            "log",
            source.to_str().unwrap(),
            "--project",
            "home:foo",
            "--repository",
            "standard",
            "--arch",
            arch,
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["project"], "home:foo");
    assert_eq!(value["repo"], "standard");
    assert_eq!(value["arch"], arch);
    assert_eq!(value["log"]["truncated"], false);
    assert_eq!(value["log"]["verdict"], serde_json::Value::Null);
    assert_eq!(
        value["log"]["lines"],
        serde_json::json!(["first", "finished \"build foo.spec\""])
    );
    // The bare form reads the newest log across the package's build
    // roots — the same log here, with the coordinates resolved.
    let out = geectl_isolated(&dir)
        .env("XDG_CACHE_HOME", &dir.0)
        .args([
            "local-build",
            "log",
            source.to_str().unwrap(),
            "--project",
            "home:foo",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["repo"], "standard");
    assert_eq!(value["arch"], arch);
    assert_eq!(
        value["log"]["lines"],
        serde_json::json!(["first", "finished \"build foo.spec\""])
    );
}

#[test]
fn local_build_log_missing_log_fails_with_invalid_input() {
    // A source whose package never built: no log file, so the read
    // fails closed naming the log path.
    let dir = TempDir::new();
    let source = dir.0.join("source");
    fs::create_dir_all(&source).unwrap();
    fs::write(source.join("foo.spec"), "Name: foo\n").unwrap();
    let out = geectl_isolated(&dir)
        .env("XDG_CACHE_HOME", &dir.0)
        .args([
            "local-build",
            "log",
            source.to_str().unwrap(),
            "--project",
            "home:foo",
            "--repository",
            "standard",
            "--arch",
            std::env::consts::ARCH,
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stdout).is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    let value: serde_json::Value = serde_json::from_str(stderr.trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
    assert!(
        value["error"]["context"]
            .as_str()
            .unwrap()
            .contains("no build log at"),
        "stderr: {stderr}"
    );
}

#[test]
fn local_build_log_single_coordinate_is_refused() {
    // One of --repository/--arch alone names no root: the leaf
    // refuses both single-flag forms with the both-or-neither
    // text, before any log read.
    let dir = TempDir::new();
    let source = dir.0.join("source");
    fs::create_dir_all(&source).unwrap();
    fs::write(source.join("foo.spec"), "Name: foo\n").unwrap();
    for flag in ["--repository", "--arch"] {
        let value = if flag == "--repository" {
            "standard"
        } else {
            std::env::consts::ARCH
        };
        let out = geectl_isolated(&dir)
            .env("XDG_CACHE_HOME", &dir.0)
            .args([
                "local-build",
                "log",
                source.to_str().unwrap(),
                "--project",
                "home:foo",
                flag,
                value,
            ])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&out.stdout).is_empty());
        let stderr = String::from_utf8_lossy(&out.stderr);
        let parsed: serde_json::Value = serde_json::from_str(stderr.trim()).unwrap();
        assert_eq!(parsed["error"]["code"], "invalid_input");
        assert!(
            parsed["error"]["context"]
                .as_str()
                .unwrap()
                .contains("local-build log takes --repository and --arch together"),
            "stderr: {stderr}"
        );
    }
}

// --- config import-oscrc integration tests (isolated env) ---

/// Write a fixture oscrc into the temp dir and return its path. The
/// passwords are obviously fake; every test asserts they never appear
/// in any output.
fn write_oscrc(dir: &TempDir, content: &str) -> PathBuf {
    let path = dir.0.join("oscrc");
    fs::write(&path, content).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    path
}

const OSRC_SINGLE: &str = "\
[general]
apiurl = https://api.opensuse.org

[https://api.opensuse.org]
user = fakeuser@example.com
pass = fake-password-7XQ2
";

const OSRC_TWO: &str = "\
[general]
apiurl = https://api.opensuse.org

[https://api.opensuse.org]
user = fakeuser@example.com
pass = fake-password-7XQ2

[https://obs.example.com]
user = otheruser
pass = fake-password-9ZQ4
";

const OSRC_NO_USER: &str = "\
[general]
apiurl = https://api.opensuse.org

[https://api.opensuse.org]
pass = fake-password-7XQ2
";

fn assert_no_fake_password(out: &std::process::Output) {
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stdout.contains("fake-password-7XQ2") && !stdout.contains("fake-password-9ZQ4"),
        "password leaked to stdout: {stdout}"
    );
    assert!(
        !stderr.contains("fake-password-7XQ2") && !stderr.contains("fake-password-9ZQ4"),
        "password leaked to stderr: {stderr}"
    );
}

#[test]
fn config_import_oscrc_dry_run_plans_without_writing() {
    let dir = TempDir::new();
    let oscrc = write_oscrc(&dir, OSRC_SINGLE);
    let out = geectl_isolated(&dir)
        .args(["config", "import-oscrc", "--oscrc"])
        .arg(&oscrc)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["live"], false);
    assert_eq!(value["written"], false);
    assert_eq!(value["outcome"], "added");
    assert_eq!(value["alias"], "api_opensuse_org");
    assert_eq!(value["apiurl"], "https://api.opensuse.org");
    assert_eq!(value["username"], "fakeuser@example.com");
    assert_eq!(
        value["username_var"],
        "GEECTL_OBS_USERNAME_API_OPENSUSE_ORG"
    );
    assert_eq!(
        value["password_var"],
        "GEECTL_OBS_PASSWORD_API_OPENSUSE_ORG"
    );
    assert_eq!(
        value["set_username"],
        "GEECTL_OBS_USERNAME_API_OPENSUSE_ORG=fakeuser@example.com"
    );
    // The config file is not created by a dry run.
    assert!(!dir.0.join("geectl").join("config.toml").exists());
    assert_no_fake_password(&out);
    // The text rendering carries the same facts and no password.
    let out = geectl_isolated(&dir)
        .args(["config", "import-oscrc", "--format", "text", "--oscrc"])
        .arg(&oscrc)
        .output()
        .unwrap();
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("api_opensuse_org"), "{text}");
    assert!(text.contains("fakeuser@example.com"), "{text}");
    assert!(
        text.contains("GEECTL_OBS_PASSWORD_API_OPENSUSE_ORG"),
        "{text}"
    );
    assert!(text.contains("would add"), "{text}");
    assert_no_fake_password(&out);
}

#[test]
fn config_import_oscrc_live_writes_instance() {
    let dir = TempDir::new();
    let oscrc = write_oscrc(&dir, OSRC_SINGLE);
    let out = geectl_isolated(&dir)
        .args(["config", "import-oscrc", "--live", "--oscrc"])
        .arg(&oscrc)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["live"], true);
    assert_eq!(value["written"], true);
    assert_eq!(value["outcome"], "added");
    assert_no_fake_password(&out);
    // A read of the config shows the imported mapping and no secret.
    let config_text = fs::read_to_string(dir.0.join("geectl").join("config.toml")).unwrap();
    assert!(
        config_text.contains("api_opensuse_org = \"https://api.opensuse.org\""),
        "{config_text}"
    );
    assert!(!config_text.contains("fake-password-7XQ2"), "{config_text}");
    let out = geectl_isolated(&dir)
        .args(["config", "show"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(
        value["instances"]["api_opensuse_org"],
        "https://api.opensuse.org"
    );
}

#[test]
fn config_import_oscrc_two_sections_imports_both() {
    // Every section carrying a username is imported in one run:
    // no --apiurl needed. A dry run plans both and writes nothing.
    let dir = TempDir::new();
    let oscrc = write_oscrc(&dir, OSRC_TWO);
    let out = geectl_isolated(&dir)
        .args(["config", "import-oscrc", "--oscrc"])
        .arg(&oscrc)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["live"], false);
    assert_eq!(value["written"], false);
    let imports = value["imports"].as_array().unwrap();
    assert_eq!(imports.len(), 2);
    assert_eq!(imports[0]["alias"], "api_opensuse_org");
    assert_eq!(imports[0]["apiurl"], "https://api.opensuse.org");
    assert_eq!(imports[0]["username"], "fakeuser@example.com");
    assert_eq!(imports[0]["outcome"], "added");
    assert_eq!(imports[1]["alias"], "obs_example_com");
    assert_eq!(imports[1]["apiurl"], "https://obs.example.com");
    assert_eq!(imports[1]["username"], "otheruser");
    assert_eq!(imports[1]["outcome"], "added");
    // A multi-import reports only `imports`: no scalar mirrors.
    assert!(value["alias"].is_null(), "{value}");
    assert!(value["outcome"].is_null(), "{value}");
    assert_no_fake_password(&out);
    // The config file is not created by a dry run.
    assert!(!dir.0.join("geectl").join("config.toml").exists());
    // The text rendering carries both imports and no password.
    let out = geectl_isolated(&dir)
        .args(["config", "import-oscrc", "--format", "text", "--oscrc"])
        .arg(&oscrc)
        .output()
        .unwrap();
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.contains("import: api_opensuse_org -> https://api.opensuse.org"),
        "{text}"
    );
    assert!(
        text.contains("import: obs_example_com -> https://obs.example.com"),
        "{text}"
    );
    assert!(text.contains("would add"), "{text}");
    assert_no_fake_password(&out);
}

#[test]
fn config_import_oscrc_two_sections_live_writes_both() {
    let dir = TempDir::new();
    let oscrc = write_oscrc(&dir, OSRC_TWO);
    let out = geectl_isolated(&dir)
        .args(["config", "import-oscrc", "--live", "--oscrc"])
        .arg(&oscrc)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["live"], true);
    assert_eq!(value["written"], true);
    assert_eq!(value["imports"][0]["outcome"], "added");
    assert_eq!(value["imports"][1]["outcome"], "added");
    assert_no_fake_password(&out);
    let config_text = fs::read_to_string(dir.0.join("geectl").join("config.toml")).unwrap();
    assert!(
        config_text.contains("api_opensuse_org = \"https://api.opensuse.org\""),
        "{config_text}"
    );
    assert!(
        config_text.contains("obs_example_com = \"https://obs.example.com\""),
        "{config_text}"
    );
    assert!(!config_text.contains("fake-password-7XQ2"), "{config_text}");
    assert!(!config_text.contains("fake-password-9ZQ4"), "{config_text}");
}

#[test]
fn config_import_oscrc_apiurl_selects_section() {
    let dir = TempDir::new();
    let oscrc = write_oscrc(&dir, OSRC_TWO);
    let out = geectl_isolated(&dir)
        .args([
            "config",
            "import-oscrc",
            "--apiurl",
            "https://obs.example.com",
            "--live",
            "--oscrc",
        ])
        .arg(&oscrc)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["alias"], "obs_example_com");
    assert_eq!(value["apiurl"], "https://obs.example.com");
    assert_eq!(value["username"], "otheruser");
    assert_no_fake_password(&out);
}

#[test]
fn config_import_oscrc_section_without_user_refused() {
    let dir = TempDir::new();
    let oscrc = write_oscrc(&dir, OSRC_NO_USER);
    let out = geectl_isolated(&dir)
        .args([
            "config",
            "import-oscrc",
            "--apiurl",
            "https://api.opensuse.org",
            "--live",
            "--oscrc",
        ])
        .arg(&oscrc)
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("no username"), "{stderr}");
    assert_no_fake_password(&out);
    assert!(!dir.0.join("geectl").join("config.toml").exists());
}

#[test]
fn config_import_oscrc_malformed_fails_closed() {
    let dir = TempDir::new();
    let marker = "MARKER-NOT-A-SECRET-123";
    let oscrc = write_oscrc(
        &dir,
        &format!("[general]\napiurl = https://api.opensuse.org\nbogus line {marker}\n"),
    );
    let out = geectl_isolated(&dir)
        .args(["config", "import-oscrc", "--live", "--oscrc"])
        .arg(&oscrc)
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("malformed"), "{stderr}");
    assert!(
        !stderr.contains(marker),
        "error must not echo the line: {stderr}"
    );
    assert_no_fake_password(&out);
    assert!(!dir.0.join("geectl").join("config.toml").exists());
}

#[test]
fn config_import_oscrc_missing_file_fails() {
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "config",
            "import-oscrc",
            "--oscrc",
            dir.0.join("no-such-oscrc").to_str().unwrap(),
            "--live",
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("cannot read oscrc"), "{stderr}");
    assert!(!dir.0.join("geectl").join("config.toml").exists());
}

#[test]
fn config_import_oscrc_existing_alias_refuses_and_force_replaces() {
    let dir = TempDir::new();
    let oscrc = write_oscrc(&dir, OSRC_SINGLE);
    let config_dir = dir.0.join("geectl");
    fs::create_dir_all(&config_dir).unwrap();
    fs::write(
        config_dir.join("config.toml"),
        "[instances]\napi_opensuse_org = \"https://other.example.com\"\n",
    )
    .unwrap();
    // Without --force: refused, file untouched.
    let out = geectl_isolated(&dir)
        .args(["config", "import-oscrc", "--live", "--oscrc"])
        .arg(&oscrc)
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("already names"), "{stderr}");
    assert!(stderr.contains("--force"), "{stderr}");
    assert_no_fake_password(&out);
    let before = fs::read_to_string(config_dir.join("config.toml")).unwrap();
    assert!(before.contains("other.example.com"), "{before}");
    // With --force: replaced.
    let out = geectl_isolated(&dir)
        .args(["config", "import-oscrc", "--live", "--force", "--oscrc"])
        .arg(&oscrc)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["outcome"], "replaced");
    assert_eq!(value["written"], true);
    assert_no_fake_password(&out);
    let after = fs::read_to_string(config_dir.join("config.toml")).unwrap();
    assert!(
        after.contains("api_opensuse_org = \"https://api.opensuse.org\""),
        "{after}"
    );
    assert!(!after.contains("other.example.com"), "{after}");
}

/// Occurrences of the exact srcdir param for the new tarball
/// inside the named service block of an OBS `_service` file: the
/// block is the text from `<service name="NAME"` to the next
/// `</service>`, so a count in one service never sees another
/// service's srcdir.
#[cfg(unix)]
fn service_srcdir_count(service: &str, name: &str, needle: &str) -> usize {
    let start = match service.find(&format!("<service name=\"{name}\"")) {
        Some(start) => start,
        None => return 0,
    };
    let block = &service[start..];
    let end = block.find("</service>").unwrap_or(block.len());
    block[..end].matches(needle).count()
}

/// The version bump regenerates the man pages and moves the OBS
/// `_service` names: a bump must leave no stale version anywhere,
/// including the `.TH` headers under man/ and the tar_scm revision
/// and cargo srcdirs under packaging/obs/. Release run 45789359871
/// failed `post-release-bump` because the bump never regenerated
/// them, so 165 pages still stamped 0.2.2. Runs the real script on a
/// scratch worktree of this repo and asserts the bump succeeds and
/// the pages and the `_service` carry the new version.
#[test]
#[cfg(unix)]
fn bump_version_regenerates_assets() {
    let Some(repo) = bump_test_repo() else {
        return;
    };
    let current = env!("CARGO_PKG_VERSION");
    let mut parts: Vec<u64> = current
        .split('.')
        .map(|p| p.parse().expect("semver part"))
        .collect();
    assert_eq!(parts.len(), 3, "CARGO_PKG_VERSION is X.Y.Z");
    parts[2] += 1;
    let next = format!("{}.{}.{}", parts[0], parts[1], parts[2]);

    // Scratch worktree: a cheap hardlinked checkout, clean by
    // construction (the script refuses a dirty tree). TempDir creates
    // the dir; `git worktree add` wants the path gone.
    let dir = TempDir::new();
    fs::remove_dir(&dir.0).expect("remove temp dir for worktree");
    let git = |args: &[&str]| -> std::process::Output {
        Command::new("git")
            .args([
                "-c",
                "commit.gpgsign=false",
                "-c",
                "tag.gpgsign=false",
                "-c",
                "push.gpgsign=false",
            ])
            .args(args)
            .current_dir(&repo)
            .output()
            .expect("run git")
    };
    let wt = dir.0.to_str().expect("temp path is UTF-8");
    let out = git(&["worktree", "add", wt, "HEAD"]);
    assert!(
        out.status.success(),
        "git worktree add: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    // The _service pins the manifest's release line on entry: the
    // bump moves it with the manifest, never from a stale pin.
    let service_before = fs::read_to_string(dir.0.join("packaging/obs/_service"))
        .expect("read packaging/obs/_service");
    assert!(
        service_before.contains(&format!("<param name=\"revision\">v{current}</param>")),
        "_service tar_scm revision pins {current} on entry"
    );
    let needle_before = format!("<param name=\"srcdir\">geectl-{current}.tar.zst</param>");
    assert_eq!(
        service_srcdir_count(&service_before, "cargo_vendor", &needle_before),
        1,
        "cargo_vendor srcdir pins {current} on entry"
    );
    assert_eq!(
        service_srcdir_count(&service_before, "cargo_audit", &needle_before),
        1,
        "cargo_audit srcdir pins {current} on entry"
    );
    // The worktree build is fresh: a shared target dir would
    // deadlock, since the outer `cargo test` holds the target lock.
    let bump = Command::new("bash")
        .args(["scripts/bump-version.sh", &next])
        .current_dir(&dir.0)
        .output()
        .expect("run bump-version.sh");
    let stderr = String::from_utf8_lossy(&bump.stderr);
    assert!(bump.status.success(), "bump-version.sh failed: {stderr}");
    let manifest = fs::read_to_string(dir.0.join("Cargo.toml")).expect("read Cargo.toml");
    assert!(
        manifest.contains(&format!("version = \"{next}\"")),
        "Cargo.toml carries {next}"
    );
    let mut stale = Vec::new();
    for entry in fs::read_dir(dir.0.join("man")).expect("read man/") {
        let path = entry.expect("man entry").path();
        if path.extension().is_some_and(|e| e == "1") {
            let text = fs::read_to_string(&path).expect("read man page");
            assert!(text.contains(&next), "{} carries {next}", path.display());
            if text.contains(current) {
                stale.push(path);
            }
        }
    }
    assert!(
        stale.is_empty(),
        "man pages still stamp {current}: {stale:?}"
    );
    let service = fs::read_to_string(dir.0.join("packaging/obs/_service"))
        .expect("read packaging/obs/_service");
    assert!(
        service.contains(&format!("<param name=\"revision\">v{next}</param>")),
        "_service tar_scm revision carries {next}"
    );
    let needle = format!("<param name=\"srcdir\">geectl-{next}.tar.zst</param>");
    assert_eq!(
        service_srcdir_count(&service, "cargo_vendor", &needle),
        1,
        "cargo_vendor srcdir carries {next}"
    );
    assert_eq!(
        service_srcdir_count(&service, "cargo_audit", &needle),
        1,
        "cargo_audit srcdir carries {next}"
    );
    let out = git(&["worktree", "remove", "--force", wt]);
    assert!(
        out.status.success(),
        "git worktree remove: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// The checked-in `_service` tar_scm URL names the org repo: the
/// repo moved from scarabeusiv/geectl to geckonia/geectl, and a
/// regeneration from the stale URL would pull the redirect, not
/// the org repo.
#[test]
fn checked_in_service_points_at_the_org_repo() {
    let repo = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let service = fs::read_to_string(repo.join("packaging/obs/_service"))
        .expect("read packaging/obs/_service");
    assert!(
        service.contains("<param name=\"url\">https://github.com/geckonia/geectl</param>"),
        "tar_scm URL must name geckonia/geectl"
    );
    assert!(
        !service.contains("scarabeusiv/geectl"),
        "no stale scarabeusiv/geectl URL may remain in _service"
    );
}

/// The checked-in CLI reference, read from the repo root.
fn cli_md() -> String {
    let repo = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    fs::read_to_string(repo.join("docs/cli.md")).expect("read docs/cli.md")
}

/// Every leaf of the clap command tree, as a spaced invocation
/// (`remote cat`, `request file`, `version`), in definition order.
/// The same walk `geectl-gen` uses for the man pages.
fn cli_leaf_commands(cmd: &clap::Command) -> Vec<String> {
    fn walk(cmd: &clap::Command, path: &mut Vec<String>, out: &mut Vec<String>) {
        let subs: Vec<&clap::Command> = cmd.get_subcommands().collect();
        if subs.is_empty() {
            out.push(path.join(" "));
            return;
        }
        for sub in subs {
            path.push(sub.get_name().to_string());
            walk(sub, path, out);
            path.pop();
        }
    }
    let mut out = Vec::new();
    let mut path = Vec::new();
    walk(cmd, &mut path, &mut out);
    out
}

/// `docs/cli.md` must name every leaf command the binary offers:
/// the reference lists every command with what it does, so a leaf
/// with no entry is a gap in the reference, not a doc nit. The
/// guard is derived from the clap
/// tree, the same source `geectl-gen` uses, so adding a leaf
/// without documenting it fails the gate, and deleting a section
/// fails it too. A leaf counts as documented when its backticked
/// invocation opens a reference bullet: a line starting with
/// "- `geectl <leaf> " (with arguments) or "- `geectl <leaf>`"
/// (with none). A prose or code-block mention does not count. The
/// boundary matters: "- `geectl request file " must not match
/// `request file-add-role`.
fn cli_leaf_is_documented(doc: &str, leaf: &str) -> bool {
    let with_args = format!("- `geectl {leaf} ");
    let bare = format!("- `geectl {leaf}`");
    doc.lines()
        .any(|line| line.starts_with(&with_args) || line.starts_with(&bare))
}

#[test]
fn cli_md_covers_every_leaf_command() {
    let doc = cli_md();
    let missing: Vec<String> = cli_leaf_commands(&geectl::cli_command())
        .into_iter()
        .filter(|leaf| !cli_leaf_is_documented(&doc, leaf))
        .collect();
    assert!(
        missing.is_empty(),
        "docs/cli.md is missing {} leaf commands: {missing:?}",
        missing.len()
    );
}

/// The bullet is the contract, not any mention: deleting the
/// `request file` bullet must fail the guard even though the prose
/// `` `geectl request file --help` `` still names the leaf, and a
/// fenced code-block mention alone must not count either.
#[test]
fn cli_md_leaf_bullet_is_required() {
    let doc = cli_md();
    // Deleting the request file bullet leaves only the prose mention.
    let without_request_file: String = doc
        .lines()
        .filter(|line| !line.starts_with("- `geectl request file "))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        !cli_leaf_is_documented(&without_request_file, "request file"),
        "deleting the request file bullet must leave the leaf undocumented"
    );
    // A fenced code-block mention alone does not document the leaf.
    let code_block_only = "```\n`geectl remote versions foo`\n```\n";
    assert!(
        !cli_leaf_is_documented(code_block_only, "remote versions"),
        "a code-block mention must not document the leaf"
    );
    // Sanity: the reference documents both leaves by bullet.
    assert!(cli_leaf_is_documented(&doc, "request file"));
    assert!(cli_leaf_is_documented(&doc, "remote versions"));
}

/// `docs/cli.md` must carry one `## <group>` section per command
/// group, so a rebase that drops a whole section fails the gate
/// instead of sailing through: the same truncation that took the
/// request entries also took sixteen sections. `config` has no
/// section by design: its leaves are listed in `## Top level`.
/// The working-copy leaves are top-level commands, so they share
/// the `## Working copy` section instead of one per leaf.
#[test]
fn cli_md_has_a_section_for_every_command_group() {
    let doc = cli_md();
    let mut missing = Vec::new();
    for group in geectl::cli_command().get_subcommands() {
        if group.get_subcommands().next().is_none() {
            continue;
        }
        if group.get_name() == "config" {
            continue;
        }
        let heading = format!("## `{}`", group.get_name());
        if !doc.contains(&heading) {
            missing.push(group.get_name().to_string());
        }
    }
    if !doc.contains("## Working copy") {
        missing.push("Working copy".to_string());
    }
    assert!(
        missing.is_empty(),
        "docs/cli.md is missing {} sections: {missing:?}",
        missing.len()
    );
}

/// The `_service` verification is per service, not file-wide: a
/// minified single-line `_service` still verifies (one srcdir per
/// service), a header comment naming the tarball is never rewritten
/// by the anchored substitution, and a srcdir naming a different
/// version in one service fails the bump. Each scenario runs the
/// real script on its own scratch worktree of this repo.
#[test]
#[cfg(unix)]
fn bump_version_service_verification_is_per_service() {
    let Some(repo) = bump_test_repo() else {
        return;
    };
    let current = env!("CARGO_PKG_VERSION");
    let mut parts: Vec<u64> = current
        .split('.')
        .map(|p| p.parse().expect("semver part"))
        .collect();
    assert_eq!(parts.len(), 3, "CARGO_PKG_VERSION is X.Y.Z");
    parts[2] += 1;
    let next = format!("{}.{}.{}", parts[0], parts[1], parts[2]);

    let git = |args: &[&str]| -> std::process::Output {
        Command::new("git")
            .args([
                "-c",
                "commit.gpgsign=false",
                "-c",
                "tag.gpgsign=false",
                "-c",
                "push.gpgsign=false",
            ])
            .args(args)
            .current_dir(&repo)
            .output()
            .expect("run git")
    };
    // A scratch worktree at HEAD with the _service fixture applied
    // and committed (the script refuses a dirty tree).
    let worktree = |mutate: &dyn Fn(&PathBuf)| -> TempDir {
        let dir = TempDir::new();
        fs::remove_dir(&dir.0).expect("remove temp dir for worktree");
        let wt = dir.0.to_str().expect("temp path is UTF-8");
        let out = git(&["worktree", "add", wt, "HEAD"]);
        assert!(
            out.status.success(),
            "git worktree add: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        mutate(&dir.0);
        let git_wt = |args: &[&str]| -> std::process::Output {
            Command::new("git")
                .args([
                    "-c",
                    "commit.gpgsign=false",
                    "-c",
                    "tag.gpgsign=false",
                    "-c",
                    "push.gpgsign=false",
                ])
                .args(args)
                .current_dir(&dir.0)
                .output()
                .expect("run git in worktree")
        };
        let out = git_wt(&["add", "packaging/obs/_service"]);
        assert!(
            out.status.success(),
            "git add: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        // -c, not config --local: a worktree shares the main repo
        // config, so writing identity there clobbers the developer's.
        let out = git_wt(&[
            "-c",
            "user.name=geectl",
            "-c",
            "user.email=geectl@localhost",
            "commit",
            "--quiet",
            "--no-verify",
            "-m",
            "fixture _service",
        ]);
        assert!(
            out.status.success(),
            "git commit: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        dir
    };
    let remove = |dir: &TempDir| {
        let wt = dir.0.to_str().expect("temp path is UTF-8");
        let out = git(&["worktree", "remove", "--force", wt]);
        assert!(
            out.status.success(),
            "git worktree remove: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    let bump = |dir: &TempDir| -> std::process::Output {
        Command::new("bash")
            .args(["scripts/bump-version.sh", &next])
            .current_dir(&dir.0)
            .output()
            .expect("run bump-version.sh")
    };

    // Minified single-line _service plus a bait comment naming the
    // old tarball: the bump succeeds, the bait is untouched, and
    // each service carries exactly one srcdir for the new tarball.
    let minified = worktree(&|wt| {
        let path = wt.join("packaging/obs/_service");
        let service = fs::read_to_string(&path).expect("read _service");
        let bait = format!("<!-- was geectl-{current}.tar.zst -->\n");
        let minified = service.replace('\n', "");
        fs::write(&path, format!("{bait}{minified}")).expect("write _service");
    });
    let out = bump(&minified);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "bump-version.sh failed: {stderr}");
    let service =
        fs::read_to_string(minified.0.join("packaging/obs/_service")).expect("read _service");
    assert!(
        service.contains(&format!("<!-- was geectl-{current}.tar.zst -->")),
        "bait comment still names the old tarball"
    );
    let needle = format!("<param name=\"srcdir\">geectl-{next}.tar.zst</param>");
    assert_eq!(
        service_srcdir_count(&service, "cargo_vendor", &needle),
        1,
        "minified cargo_vendor srcdir carries {next}"
    );
    assert_eq!(
        service_srcdir_count(&service, "cargo_audit", &needle),
        1,
        "minified cargo_audit srcdir carries {next}"
    );
    remove(&minified);

    // The audit srcdir naming a different version: the bump fails
    // with the per-service mismatch, and nothing is rewritten.
    let wrong = worktree(&|wt| {
        let path = wt.join("packaging/obs/_service");
        let service = fs::read_to_string(&path).expect("read _service");
        let audit = service
            .find("<service name=\"cargo_audit\"")
            .expect("cargo_audit service");
        let (head, tail) = service.split_at(audit);
        let tail = tail.replacen(
            &format!("geectl-{current}.tar.zst"),
            "geectl-9.9.9.tar.zst",
            1,
        );
        fs::write(&path, format!("{head}{tail}")).expect("write _service");
    });
    let out = bump(&wrong);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success(),
        "bump-version.sh succeeded with a wrong audit srcdir"
    );
    assert!(
        stderr.contains("cargo_audit srcdirs=0"),
        "bump fails on the per-service mismatch: {stderr}"
    );
    remove(&wrong);
}

/// A hand-built OBS-native checkout at `<dir>/checkout`: a root
/// commit with the base message and the `geectl.*` record, base
/// rev 1, srcmd5 of all `a`s, apiurl the default instance URL.
fn obs_native_checkout(dir: &TempDir) -> std::path::PathBuf {
    let checkout = dir.0.join("checkout");
    std::fs::create_dir_all(&checkout).unwrap();
    git_in(&checkout, &["init", "--quiet"]);
    git_in(&checkout, &["config", "--local", "user.name", "geectl"]);
    git_in(
        &checkout,
        &["config", "--local", "user.email", "geectl@localhost"],
    );
    std::fs::write(checkout.join("foo.spec"), "Name: foo\n").unwrap();
    git_in(&checkout, &["add", "-A"]);
    git_in(
        &checkout,
        &[
            "commit",
            "--quiet",
            "--no-verify",
            "-m",
            "geectl base 1 aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ],
    );
    for (key, value) in [
        ("geectl.apiurl", "https://api.opensuse.org"),
        ("geectl.project", "home:alice"),
        ("geectl.package", "foo"),
        ("geectl.backend", "obs"),
        ("geectl.base-rev", "1"),
        ("geectl.base-srcmd5", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
    ] {
        git_in(&checkout, &["config", "--local", key, value]);
    }
    checkout
}

fn write_instances_config(dir: &TempDir, content: &str) {
    let config_dir = dir.0.join("geectl");
    fs::create_dir_all(&config_dir).unwrap();
    fs::write(config_dir.join("config.toml"), content).unwrap();
}

#[test]
fn instance_flag_beats_environment_in_config_show() {
    let dir = TempDir::new();
    write_instances_config(&dir, "[instances]\nexample = \"https://api.example.org\"\n");
    let out = geectl_isolated(&dir)
        .args(["--instance", "example", "config", "show"])
        .env("GEECTL_OBS_URL", "https://obs.example.com")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["obs_url"], "https://api.example.org");
    assert_eq!(value["obs_url_source"], "flag");
}

#[test]
fn instance_flag_selects_the_gitea_account_not_the_host_in_config_show() {
    // The flag selects the Gitea account, never the host: `config
    // show --instance example` reports the effective Gitea URL
    // with its own source and the alias token's status — not the
    // alias URL, and not the default instance's token.
    let dir = TempDir::new();
    write_instances_config(
        &dir,
        "[instances]\nexample = \"https://gitea.example.org\"\n",
    );
    let out = geectl_isolated(&dir)
        .args(["--instance", "example", "config", "show"])
        .env("GEECTL_GITEA_URL", "https://src.opensuse.org")
        .env("GEECTL_GITEA_TOKEN", "plain-token")
        .env("GEECTL_GITEA_TOKEN_EXAMPLE", "alias-token")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let value: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap();
    assert_eq!(value["gitea_url"], "https://src.opensuse.org");
    assert_eq!(value["gitea_url_source"], "environment");
    assert_eq!(value["gitea_auth"]["status"], "configured");
    assert!(!stdout.contains("alias-token"));
    assert!(!String::from_utf8_lossy(&out.stderr).contains("alias-token"));
}

#[test]
fn config_show_with_instance_never_borrows_the_plain_obs_credentials() {
    // The flagged alias names the default OBS URL, so a lenient
    // per-URL status would match the plain credentials. The
    // per-instance path reports the flagged alias as not configured
    // instead — it reads only the alias's own variables, never the
    // plain ones — and no plain credential value leaks into the
    // output.
    let dir = TempDir::new();
    write_instances_config(
        &dir,
        "[instances]\nexample = \"https://api.opensuse.org\"\n",
    );
    let out = geectl_isolated(&dir)
        .args(["--instance", "example", "config", "show"])
        .env("GEECTL_OBS_USERNAME", "plain-user")
        .env("GEECTL_OBS_PASSWORD", "plain-secret")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let value: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap();
    assert_eq!(value["obs_auth"]["status"], "not_configured");
    assert!(!stdout.contains("plain-user"));
    assert!(!stdout.contains("plain-secret"));
    assert!(!String::from_utf8_lossy(&out.stderr).contains("plain-secret"));
}

#[test]
fn config_show_reports_the_config_identity_level() {
    // The `[identity]` section wins the funnel, and `config show`
    // reports it with its source.
    let dir = TempDir::new();
    write_instances_config(
        &dir,
        "[identity]\nname = \"Config Author\"\nemail = \"config@example.com\"\n",
    );
    let out = geectl_isolated(&dir)
        .current_dir(&dir.0)
        .args(["config", "show"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["identity"], "Config Author <config@example.com>");
    assert_eq!(value["identity_source"], "config");
}

#[test]
fn config_show_reports_the_env_identity_level() {
    // No `[identity]` in the config: the `VC_REALNAME` /
    // `VC_MAILADDR` environment is the level reported.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .current_dir(&dir.0)
        .args(["config", "show"])
        .env("VC_REALNAME", "Env Author")
        .env("VC_MAILADDR", "env@example.com")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["identity"], "Env Author <env@example.com>");
    assert_eq!(value["identity_source"], "env");
}

#[test]
fn config_show_reports_env_unresolved_for_a_half_set_env_identity() {
    // VC_REALNAME without VC_MAILADDR is a refused env level, not
    // a fatal error: the show reports `env (unresolved)` and exits 0.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .current_dir(&dir.0)
        .args(["config", "show"])
        .env("VC_REALNAME", "Half Author")
        .env_remove("VC_MAILADDR")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert!(value["identity"].is_null());
    assert_eq!(value["identity_source"], "env (unresolved)");
}

#[test]
fn config_show_reports_no_identity_when_nothing_identifies() {
    // Isolated, no config or env identity, no OBS username, and
    // the working directory is no repo: no level yields one.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .current_dir(&dir.0)
        .args(["config", "show"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert!(value["identity"].is_null());
    assert_eq!(value["identity_source"], "none");
}

#[test]
fn config_show_reports_obs_unresolved_without_the_flag() {
    // No config or env identity, but the flagged alias carries an
    // OBS username: OBS might still identify the author, so the
    // level reports `obs (unresolved)` — and no whois call is
    // made, so no mock server is needed here. No credential value
    // leaks into the output.
    let dir = TempDir::new();
    write_instances_config(&dir, "[instances]\nexample = \"https://api.example.org\"\n");
    let out = geectl_isolated(&dir)
        .current_dir(&dir.0)
        .args(["--instance", "example", "config", "show"])
        .env("GEECTL_OBS_USERNAME_EXAMPLE", "alias-user")
        .env("GEECTL_OBS_PASSWORD_EXAMPLE", "alias-secret")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let value: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap();
    assert!(value["identity"].is_null());
    assert_eq!(value["identity_source"], "obs (unresolved)");
    // The username is reported by `obs_auth` by design; the
    // password must never appear.
    assert_eq!(value["obs_auth"]["username"], "alias-user");
    assert!(!stdout.contains("alias-secret"));
}

#[test]
fn config_show_reports_obs_error_for_a_misconfigured_obs_credential() {
    // A half-configured OBS credential is a read error, not an
    // absence: the OBS level reports `obs (error)` instead of
    // falling through to git and misattributing the level.
    let dir = TempDir::new();
    write_instances_config(&dir, "[instances]\nexample = \"https://api.example.org\"\n");
    let out = geectl_isolated(&dir)
        .current_dir(&dir.0)
        .args(["--instance", "example", "config", "show"])
        .env("GEECTL_OBS_USERNAME_EXAMPLE", "alias-user")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert!(value["identity"].is_null());
    assert_eq!(value["identity_source"], "obs (error)");
}

#[test]
fn config_show_resolve_identity_reports_the_obs_identity_level() {
    // With `--resolve-identity` the OBS lookup runs over the
    // network, like a generate: the fixture is the flagged
    // instance only, so success proves the author came from the
    // flagged instance's whois.
    let addr = serve_routes(&[("/person/Admin", ADMIN_PERSON_BODY)]);
    let dir = TempDir::new();
    write_instances_config(&dir, &format!("[instances]\nexample = \"http://{addr}\"\n"));
    let out = geectl_isolated(&dir)
        .current_dir(&dir.0)
        .args([
            "--instance",
            "example",
            "config",
            "show",
            "--resolve-identity",
        ])
        .env("GEECTL_OBS_USERNAME_EXAMPLE", "Admin")
        .env("GEECTL_OBS_PASSWORD_EXAMPLE", "secret")
        .env_remove("VC_REALNAME")
        .env_remove("VC_MAILADDR")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let value: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap();
    assert_eq!(value["identity"], "Admin User <admin@example.com>");
    assert_eq!(value["identity_source"], "obs");
    assert!(!stdout.contains("secret"));
}

#[test]
fn config_show_reports_the_git_identity_level() {
    // No config, env, or OBS identity: the working copy's local
    // git identity is the level reported.
    let dir = TempDir::new();
    let repo = dir.0.join("repo");
    fs::create_dir_all(&repo).unwrap();
    git_in(&repo, &["init", "--quiet"]);
    git_in(&repo, &["config", "--local", "user.name", "Git Author"]);
    git_in(
        &repo,
        &["config", "--local", "user.email", "git@example.com"],
    );
    let out = geectl_isolated(&dir)
        .current_dir(&repo)
        .args(["config", "show"])
        .env_remove("VC_REALNAME")
        .env_remove("VC_MAILADDR")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["identity"], "Git Author <git@example.com>");
    assert_eq!(value["identity_source"], "git");
}

#[test]
fn config_show_with_instance_reports_the_alias_ssh_key() {
    // With `--instance`, the flagged alias's own key variable is
    // the key reported — not the plain key — and only the path is
    // shown, never the key itself.
    let dir = TempDir::new();
    let alias_key = write_ssh_key(&dir, "id_example");
    let plain_key = write_ssh_key(&dir, "id_plain");
    write_instances_config(
        &dir,
        "[instances]\nexample = \"https://gitea.example.org\"\n",
    );
    let out = geectl_isolated(&dir)
        .current_dir(&dir.0)
        .args(["--instance", "example", "config", "show"])
        .env("GEECTL_GITEA_SSH_KEY_EXAMPLE", &alias_key)
        .env("GEECTL_GITEA_SSH_KEY", &plain_key)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let value: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap();
    assert_eq!(value["gitea_ssh_key"]["status"], "configured");
    assert_eq!(
        value["gitea_ssh_key"]["path"].as_str(),
        Some(alias_key.to_str().unwrap())
    );
    assert!(!stdout.contains("BEGIN OPENSSH"));
}

#[test]
fn config_show_with_instance_falls_back_to_the_plain_ssh_key() {
    // An alias without its own key keeps using the single
    // configured git key: the alias form overrides, it does not
    // strictly replace.
    let dir = TempDir::new();
    let plain_key = write_ssh_key(&dir, "id_plain");
    write_instances_config(
        &dir,
        "[instances]\nexample = \"https://gitea.example.org\"\n",
    );
    let out = geectl_isolated(&dir)
        .current_dir(&dir.0)
        .args(["--instance", "example", "config", "show"])
        .env("GEECTL_GITEA_SSH_KEY", &plain_key)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["gitea_ssh_key"]["status"], "configured");
    assert_eq!(
        value["gitea_ssh_key"]["path"].as_str(),
        Some(plain_key.to_str().unwrap())
    );
}

#[test]
fn instance_flag_with_missing_credentials_fails_closed() {
    // Plain credentials and another instance's credentials are set;
    // neither may serve the flagged instance: the call fails naming
    // the flagged alias's variables, and no credential value leaks.
    let dir = TempDir::new();
    write_instances_config(
        &dir,
        "[instances]\nexample = \"https://api.example.org\"\nother = \"https://other.example.org\"\n",
    );
    let out = geectl_isolated(&dir)
        .args(["--instance", "example", "remote", "list-projects"])
        .env("GEECTL_OBS_USERNAME", "plain-user")
        .env("GEECTL_OBS_PASSWORD", "plain-secret")
        .env("GEECTL_OBS_USERNAME_OTHER", "other-user")
        .env("GEECTL_OBS_PASSWORD_OTHER", "other-secret")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(51));
    let stderr = String::from_utf8_lossy(&out.stderr);
    let value: serde_json::Value = serde_json::from_str(stderr.trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    let message = value["error"]["context"].as_str().unwrap();
    assert!(message.contains("example"), "stderr: {stderr}");
    assert!(
        message.contains("GEECTL_OBS_USERNAME_EXAMPLE"),
        "stderr: {stderr}"
    );
    assert!(!stderr.contains("plain-user"));
    assert!(!stderr.contains("plain-secret"));
    assert!(!stderr.contains("other-user"));
    assert!(!stderr.contains("other-secret"));
}

#[test]
fn instance_flag_unknown_alias_fails_naming_the_known_aliases() {
    let dir = TempDir::new();
    write_instances_config(&dir, "[instances]\nexample = \"https://api.example.org\"\n");
    let out = geectl_isolated(&dir)
        .args(["--instance", "missing", "config", "show"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(9));
    let stderr = String::from_utf8_lossy(&out.stderr);
    let value: serde_json::Value = serde_json::from_str(stderr.trim()).unwrap();
    assert_eq!(value["error"]["code"], "config_error");
    let message = value["error"]["context"].as_str().unwrap();
    assert!(message.contains("missing"), "stderr: {stderr}");
    assert!(message.contains("example"), "stderr: {stderr}");
}

#[test]
fn instance_flag_obs_leaf_success_reads_from_the_flagged_endpoint() {
    // Positive path: with the alias's credentials set, an OBS leaf
    // succeeds against the flagged endpoint and returns its data.
    // The default URL is unreachable and the plain credentials
    // belong to another instance, so success plus the fixture's
    // project names proves the call went to the flagged endpoint
    // with the flagged instance's own credentials.
    let addr = serve_routes(&[(
        "/source",
        "<directory><entry name=\"home:flagged\"/><entry name=\"openSUSE:Factory\"/></directory>",
    )]);
    let dir = TempDir::new();
    write_instances_config(&dir, &format!("[instances]\nexample = \"http://{addr}\"\n"));
    let out = geectl_isolated(&dir)
        .args(["--instance", "example", "remote", "list-projects"])
        .env("GEECTL_OBS_URL", "https://unreachable.example.invalid")
        .env("GEECTL_OBS_USERNAME", "plain-user")
        .env("GEECTL_OBS_PASSWORD", "plain-secret")
        .env("GEECTL_OBS_USERNAME_EXAMPLE", "alias-user")
        .env("GEECTL_OBS_PASSWORD_EXAMPLE", "alias-secret")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    let projects = value["projects"].as_array().unwrap();
    assert!(projects.iter().any(|p| p == "home:flagged"));
    assert!(projects.iter().any(|p| p == "openSUSE:Factory"));
}

#[test]
fn instance_flag_gitea_leaf_uses_the_alias_token() {
    // The flag selects the account on every Gitea leaf, not just on
    // pull-request filing: with only the alias token set, a `gitea`
    // read succeeds and returns the fixture's repository. The host
    // stays the configured URL (the mock server); the alias names
    // an OBS host and selects only its token.
    let addr = serve_routes(&[("/api/v1/repos/owner/repo", SUBMIT_FORK_REPO_JSON)]);
    let dir = TempDir::new();
    write_instances_config(&dir, "[instances]\nexample = \"https://api.example.org\"\n");
    let out = geectl_isolated(&dir)
        .args([
            "--instance",
            "example",
            "gitea",
            "repo-get",
            "owner",
            "repo",
        ])
        .env("GEECTL_GITEA_URL", format!("http://{addr}"))
        .env("GEECTL_GITEA_TOKEN_EXAMPLE", "alias-token")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["full_name"], "owner/repo");
}

#[test]
fn instance_flag_gitea_leaf_never_borrows_the_plain_token() {
    // The plain token belongs to the configured instance and never
    // serves the flagged one: the call fails naming the alias vars.
    let addr = serve_routes(&[("/api/v1/repos/owner/repo", SUBMIT_FORK_REPO_JSON)]);
    let dir = TempDir::new();
    write_instances_config(&dir, "[instances]\nexample = \"https://api.example.org\"\n");
    let out = geectl_isolated(&dir)
        .args([
            "--instance",
            "example",
            "gitea",
            "repo-get",
            "owner",
            "repo",
        ])
        .env("GEECTL_GITEA_URL", format!("http://{addr}"))
        .env("GEECTL_GITEA_TOKEN", "plain-token")
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("GEECTL_GITEA_TOKEN_EXAMPLE"),
        "stderr: {stderr}"
    );
}

#[test]
fn instance_flag_person_search_gitea_uses_the_alias_token() {
    // `person search --backend gitea` builds its own Gitea client:
    // the flag selects the account there too — the host stays the
    // configured URL (the mock server), while the alias names an
    // OBS host and selects only its token.
    let gitea_addr = serve_once(
        r#"{"ok": true, "data": [{"login": "alice", "full_name": "Alice", "email": "alice@example.com"}]}"#,
    );
    let dir = TempDir::new();
    write_instances_config(&dir, "[instances]\nexample = \"https://api.example.org\"\n");
    let out = geectl_isolated(&dir)
        .args([
            "--instance",
            "example",
            "person",
            "search",
            "alice",
            "--backend",
            "gitea",
        ])
        .env("GEECTL_GITEA_URL", format!("http://{gitea_addr}"))
        .env("GEECTL_GITEA_TOKEN_EXAMPLE", "alias-token")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["results"][0]["login"], "alice");
}

#[test]
fn instance_flag_beats_working_copy_state() {
    // A checkout recorded from the default instance refuses an
    // `--instance` call for another instance, naming both URLs.
    // The refusal fires before any server contact: `update` opens
    // the working copy against the client first.
    let dir = TempDir::new();
    write_instances_config(&dir, "[instances]\nother = \"https://api.example.org\"\n");
    let checkout = obs_native_checkout(&dir);
    let out = geectl_isolated(&dir)
        .args(["--instance", "other", "update"])
        .env("GEECTL_OBS_USERNAME_OTHER", "alice")
        .env("GEECTL_OBS_PASSWORD_OTHER", "secret")
        .current_dir(&checkout)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(9));
    let stderr = String::from_utf8_lossy(&out.stderr);
    let value: serde_json::Value = serde_json::from_str(stderr.trim()).unwrap();
    assert_eq!(value["error"]["code"], "config_error");
    let message = value["error"]["context"].as_str().unwrap();
    assert!(
        message.contains("https://api.opensuse.org"),
        "stderr: {stderr}"
    );
    assert!(
        message.contains("https://api.example.org"),
        "stderr: {stderr}"
    );
}

#[test]
fn update_continue_and_abort_conflict_with_rev_and_each_other() {
    let dir = TempDir::new();
    let sha = "0123456789abcdef0123456789abcdef01234567";
    let cases: [(&[&str], &str, &str); 3] = [
        (
            &["update", "--continue", "--rev", sha],
            "--continue",
            "--rev",
        ),
        (&["update", "--abort", "--rev", sha], "--abort", "--rev"),
        (
            &["update", "--continue", "--abort"],
            "--continue",
            "--abort",
        ),
    ];
    for (args, first, second) in cases {
        let out = geectl_isolated(&dir).args(args).output().unwrap();
        assert_eq!(out.status.code(), Some(2), "args: {args:?}");
        let value: serde_json::Value =
            serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
        assert_eq!(value["error"]["code"], "invalid_input");
        let context = value["error"]["context"].as_str().unwrap();
        assert!(context.contains("cannot be used with"), "stderr: {context}");
        assert!(
            context.contains(first) && context.contains(second),
            "stderr: {context}"
        );
    }
}

#[test]
fn commit_empty_message_fails_with_credentials() {
    // Auth precedes the message check: with no credentials the
    // gate fails closed (51); with credentials an empty message
    // refuses as InvalidInput.
    let dir = TempDir::new();
    let checkout = obs_submit_checkout(&dir, "https://api.opensuse.org");
    let out = geectl_isolated(&dir)
        .current_dir(&checkout)
        .args(["commit", "--message", ""])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(51));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    let out = geectl_isolated(&dir)
        .current_dir(&checkout)
        .args(["commit", "--message", ""])
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
}

#[test]
fn update_invalid_rev_fails_fast_without_credentials() {
    // Auth precedes validation: a bad --rev fails closed (51)
    // with no credentials configured, and as InvalidInput once
    // credentials resolve.
    let dir = TempDir::new();
    let checkout = obs_submit_checkout(&dir, "https://api.opensuse.org");
    let out = geectl_isolated(&dir)
        .current_dir(&checkout)
        .args(["update", "--rev", "not-a-rev"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(51));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    let out = geectl_isolated(&dir)
        .current_dir(&checkout)
        .args(["update", "--rev", "not-a-rev"])
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert_eq!(out.status.code(), Some(2));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
}

#[test]
fn update_continue_dry_run_plans_the_staged_files() {
    let dir = TempDir::new();
    let (checkout, _base, upstream) = stopped_rebase_checkout(&dir);
    // Resolve the content but leave it unstaged: the plan stages it.
    std::fs::write(checkout.join("foo.spec"), "Name: resolved\n").unwrap();
    let out = geectl_isolated(&dir)
        .current_dir(&checkout)
        .args(["update", "--continue"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["dry_run"], true);
    assert_eq!(value["project"], "home:alice");
    assert_eq!(value["package"], "foo");
    assert!(value.get("updated").is_none(), "payload: {value}");
    let plan = value["plan"].as_array().unwrap();
    let plan: Vec<&str> = plan.iter().map(|v| v.as_str().unwrap()).collect();
    assert!(
        plan.iter()
            .any(|line| line.contains("would stage foo.spec")),
        "plan: {plan:?}"
    );
    assert!(
        plan.iter()
            .any(|line| line.contains("would continue the rebase")),
        "plan: {plan:?}"
    );
    // The text rendering names the same plan.
    let out = geectl_isolated(&dir)
        .current_dir(&checkout)
        .args(["--format", "text", "update", "--continue"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.contains("dry-run: would continue the stopped rebase in home:alice/foo"),
        "text: {text}"
    );
    assert!(text.contains("would stage foo.spec"), "text: {text}");

    git_in(
        &checkout,
        &["config", "--local", "geectl.pending-base-rev", &upstream],
    );
    let out = geectl_isolated(&dir)
        .current_dir(&checkout)
        .args(["--format", "text", "update", "--continue"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.contains(
            "would continue the stopped rebase and adopt the parked update target in home:alice/foo"
        ),
        "{text}"
    );
}

#[test]
fn update_continue_live_names_the_resolved_files() {
    let dir = TempDir::new();
    let (checkout, base, upstream) = stopped_rebase_checkout(&dir);
    std::fs::write(checkout.join("foo.spec"), "Name: resolved\n").unwrap();
    let out = geectl_isolated(&dir)
        .current_dir(&checkout)
        .args(["update", "--continue", "--live"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["dry_run"], false);
    assert_eq!(value["updated"], true);
    assert_eq!(
        value["old_base"],
        serde_json::json!({"kind": "git", "head": base})
    );
    assert_eq!(
        value["new_base"],
        serde_json::json!({"kind": "git", "head": upstream})
    );
    assert_eq!(value["conflicts"], serde_json::json!([]));
    assert_eq!(value["resolved"], serde_json::json!(["foo.spec"]));
    assert_eq!(value["stash_remaining"], false);
    assert!(!checkout.join(".git/rebase-merge").is_dir());
}

#[test]
fn update_continue_live_names_a_remaining_stash() {
    let dir = TempDir::new();
    let (checkout, _base, upstream) = stranded_autostash_checkout(&dir);
    let out = geectl_isolated(&dir)
        .current_dir(&checkout)
        .args(["update", "--continue", "--live"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["dry_run"], false);
    assert_eq!(value["updated"], true);
    assert_eq!(
        value["new_base"],
        serde_json::json!({"kind": "git", "head": upstream})
    );
    assert_eq!(value["resolved"], serde_json::json!(["foo.spec"]));
    assert_eq!(value["stash_remaining"], true);
    // The newest entry was restored; the older one remains stranded.
    assert_eq!(
        std::fs::read_to_string(checkout.join("bar.txt")).unwrap(),
        "bar v2\n"
    );
    // The text rendering names both the resolution and the remainder.
    let dir = TempDir::new();
    let (checkout, _base, upstream) = stranded_autostash_checkout(&dir);
    let out = geectl_isolated(&dir)
        .current_dir(&checkout)
        .args(["--format", "text", "update", "--continue", "--live"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.contains(&format!(
            "resolved foo.spec in home:alice/foo; updated home:alice/foo to base {upstream}; stashed changes remain in the stash (run resolve to restore them)"
        )),
        "text: {text}"
    );
}

#[test]
fn update_abort_dry_run_plans_the_abort() {
    let dir = TempDir::new();
    let (checkout, _base, _upstream) = stopped_rebase_checkout(&dir);
    let out = geectl_isolated(&dir)
        .current_dir(&checkout)
        .args(["update", "--abort"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["dry_run"], true);
    assert_eq!(value["project"], "home:alice");
    assert_eq!(value["package"], "foo");
    assert!(value.get("aborted").is_none(), "payload: {value}");
    let plan = value["plan"].as_array().unwrap();
    let plan: Vec<&str> = plan.iter().map(|v| v.as_str().unwrap()).collect();
    assert!(
        plan.iter()
            .any(|line| line.contains("would: abort the stopped rebase in")),
        "plan: {plan:?}"
    );
    let out = geectl_isolated(&dir)
        .current_dir(&checkout)
        .args(["--format", "text", "update", "--abort"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.contains("dry-run: would abort the stopped rebase in home:alice/foo"),
        "text: {text}"
    );
}

#[test]
fn update_abort_live_restores_the_tree() {
    let dir = TempDir::new();
    let (checkout, base, _upstream) = stopped_rebase_checkout(&dir);
    let out = geectl_isolated(&dir)
        .current_dir(&checkout)
        .args(["update", "--abort", "--live"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["dry_run"], false);
    assert_eq!(value["aborted"], true);
    assert_eq!(value["base_rev"], base);
    assert!(!checkout.join(".git/rebase-merge").is_dir());
    assert_eq!(
        std::fs::read_to_string(checkout.join("foo.spec")).unwrap(),
        "Name: local\n"
    );
}

#[test]
fn update_abort_dry_run_plans_nothing_without_a_rebase() {
    let dir = TempDir::new();
    let checkout = git_submit_checkout(&dir);
    let out = geectl_isolated(&dir)
        .current_dir(&checkout)
        .args(["update", "--abort"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["dry_run"], true);
    assert!(value.get("aborted").is_none(), "payload: {value}");
    let plan = value["plan"].as_array().unwrap();
    let plan: Vec<&str> = plan.iter().map(|v| v.as_str().unwrap()).collect();
    assert!(
        plan.iter()
            .any(|line| line.contains("nothing to abort: no rebase is in progress")),
        "plan: {plan:?}"
    );
    let trace = dir.0.join("abort-trace.json");
    let out = geectl_isolated(&dir)
        .current_dir(&checkout)
        .env("GIT_TRACE2_EVENT", &trace)
        .args(["--format", "text", "update", "--abort"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.contains("nothing to abort in home:alice/foo"),
        "{text}"
    );
    assert!(
        text.contains("nothing to abort: no rebase is in progress"),
        "{text}"
    );
    // A second probe could see a different rebase than the one used by the plan.
    let events = std::fs::read_to_string(trace).unwrap();
    assert_eq!(events.matches("\"--absolute-git-dir\"").count(), 1);
}

#[test]
fn update_continue_preview_stages_resolutions_after_rebase_quit() {
    let dir = TempDir::new();
    let (checkout, _, upstream) = stopped_rebase_checkout(&dir);
    git_in(&checkout, &["rebase", "--quit"]);
    std::fs::write(checkout.join("foo.spec"), "Name: resolved\n").unwrap();
    for parked in [false, true] {
        if parked {
            git_in(
                &checkout,
                &["config", "--local", "geectl.pending-base-rev", &upstream],
            );
        }
        let out = geectl_isolated(&dir)
            .current_dir(&checkout)
            .args(["--format", "text", "update", "--continue"])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let text = String::from_utf8_lossy(&out.stdout);
        let action = if parked {
            "would stage the resolved files and adopt the parked update target in home:alice/foo"
        } else {
            "would stage the resolved files in home:alice/foo"
        };
        assert!(text.contains(action), "{text}");
        assert!(text.contains("would stage foo.spec"), "{text}");
        assert!(!text.contains("would continue the rebase"), "{text}");
    }
}

#[test]
fn update_continue_preview_preserves_the_parked_target_across_output_modes() {
    let dir = TempDir::new();
    let checkout = git_submit_checkout(&dir);
    let head = git_head(&checkout);
    let key = "geectl.pending-base-rev";
    git_in(&checkout, &["config", "--local", key, &head]);
    for format in ["json", "text"] {
        let preview = |debug: bool| {
            let mut cmd = geectl_isolated(&dir);
            cmd.current_dir(&checkout).args(["--format", format]);
            if debug {
                cmd.arg("--debug");
            }
            let out = cmd.args(["update", "--continue"]).output().unwrap();
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
            assert_eq!(git_out(&checkout, &["config", "--local", key]).trim(), head);
            out
        };
        let plain = preview(false);
        let debug = preview(true);
        assert_ne!(debug.stderr, plain.stderr);
        assert_eq!(debug.stdout, plain.stdout);
        if format == "json" {
            let result: serde_json::Value = serde_json::from_slice(&plain.stdout).unwrap();
            assert_eq!(result["dry_run"], true);
            assert!(result["plan"].as_array().unwrap().iter().any(|line| {
                line.as_str()
                    .unwrap()
                    .contains("would adopt the parked update target")
            }));
        } else {
            assert!(
                String::from_utf8_lossy(&plain.stdout)
                    .contains("dry-run: would adopt the parked update target in home:alice/foo")
            );
        }
    }
}

#[test]
fn update_continue_dry_run_plans_nothing_without_a_rebase() {
    let dir = TempDir::new();
    let checkout = git_submit_checkout(&dir);
    let out = geectl_isolated(&dir)
        .current_dir(&checkout)
        .args(["update", "--continue"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["dry_run"], true);
    assert!(value.get("updated").is_none(), "payload: {value}");
    let plan = value["plan"].as_array().unwrap();
    let plan: Vec<&str> = plan.iter().map(|v| v.as_str().unwrap()).collect();
    assert!(
        plan.iter().any(|line| line
            .contains("nothing to resolve: no conflicts and no rebase in progress")),
        "plan: {plan:?}"
    );
    let out = geectl_isolated(&dir)
        .current_dir(&checkout)
        .args(["--format", "text", "update", "--continue"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.contains("nothing to continue in home:alice/foo"),
        "text: {text}"
    );
}

/// One mode-independent credential rule, proven across
/// every command group that resolves OBS credentials. Each row is a
/// mutation (or, for `working-copy`, `local-build`, and `changelog`,
/// a leaf that resolves credentials before its own failure) run in
/// dry-run and live, under each credential state, against a dead OBS
/// URL (and a dead Gitea URL) so a live run that passes resolution
/// fails on the transport, never on the real server.
///
/// The `gitea` row resolves no OBS credentials: it proves the Gitea
/// arm follows the same shape (a dry run fails closed (51) without
/// a token; a live run fails closed without one) whatever the OBS
/// state, and the
/// conflicting-token case is pinned by
/// `gitea_repo_create_with_conflicting_token_fails_with_config_error`.
/// `person` is not in the table: it resolves no OBS credentials and
/// has no dry-run mode (its reads always need the Gitea token); that
/// rule is pinned by the person/gitea read tests.
///
/// The table asserts the resolution outcome, not the operation:
/// half-configured credentials fail with a `ConfigError` in both
/// modes (the context names the credential variable, proving the
/// failure is the resolution, not the operation); conflicting
/// credentials — a token and a Basic pair set for one scope —
/// resolve to the token, so they behave like valid
/// credentials in both modes. Auth precedes the operation in both
/// modes: a dry run resolves credentials before planning, so with
/// no credentials it fails closed (51) instead of planning, and
/// with valid credentials the dry run plans (or reaches the leaf's
/// own failure) and the live run reaches the operation (which
/// fails on the dead URL with them) — except the `meta`,
/// `service` and `branch` rows, whose dry runs read after the
/// gate: the meta merge reads the current meta (the dead URL
/// with credentials), the trigger reads the `_service` file
/// (the dead URL in both states), and branching Factory reads
/// the recorded devel project before planning. A malformed credential value (a NUL byte in the
/// password) cannot cross execve, so that state is not covered here.
#[test]
fn credentials_resolve_the_same_in_dry_run_and_live_for_every_group() {
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    enum Expected {
        /// The run plans (exit 0).
        Plan,
        /// Resolution itself failed (exit 9, `config_error`, the
        /// context names the credential variable).
        ResolutionConfigError,
        /// Resolution passed but the operation needs credentials
        /// (exit 51, `missing_credentials`).
        OperationMissingCredentials,
        /// Resolution passed and the live call hit the dead URL
        /// (exit 7, `network_error`).
        NetworkError,
        /// The leaf's own failure, reached after resolution.
        WorkingCopyNotFound,
        /// The leaf's own failure, reached after resolution.
        InvalidInput,
    }

    struct Row {
        group: &'static str,
        args: &'static [&'static str],
        dry_absent: Expected,
        dry_valid: Expected,
        live_absent: Expected,
        live_valid: Expected,
        /// False when the group resolves no OBS credentials (the
        /// OBS state then cannot change the outcome).
        resolves_obs: bool,
    }

    fn error_code(out: &std::process::Output) -> (i32, String, String) {
        let code = out.status.code().unwrap_or(-1);
        let stderr = String::from_utf8_lossy(&out.stderr);
        // A leaf may print a plain-text notice to stderr before
        // the error (local-build announces the cache cleanup
        // it would install); the JSON error is the last line.
        let last = stderr.trim().lines().last().unwrap_or("");
        let value: serde_json::Value = serde_json::from_str(last)
            .unwrap_or_else(|_| panic!("stderr is not a JSON error: {stderr}"));
        let error = value["error"]["code"].as_str().unwrap().to_string();
        let context = value["error"]["context"].as_str().unwrap_or("").to_string();
        (code, error, context)
    }

    fn check(out: &std::process::Output, expected: Expected, group: &str, live: bool, state: &str) {
        let label = format!("{group} live={live} state={state}");
        match expected {
            Expected::Plan => assert!(
                out.status.success(),
                "{label}: expected a plan, got exit {:?}\nstdout: {}\nstderr: {}",
                out.status.code(),
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr),
            ),
            Expected::ResolutionConfigError => {
                let (code, error, context) = error_code(out);
                assert_eq!((code, error.as_str()), (9, "config_error"), "{label}");
                assert!(
                    context.contains("GEECTL_OBS_USERNAME"),
                    "{label}: expected the resolution failure to name the credential variable, got: {context}"
                );
            }
            Expected::OperationMissingCredentials => {
                let (code, error, _) = error_code(out);
                assert_eq!(
                    (code, error.as_str()),
                    (51, "missing_credentials"),
                    "{label}"
                );
            }
            Expected::NetworkError => {
                let (code, error, _) = error_code(out);
                assert_eq!((code, error.as_str()), (7, "network_error"), "{label}");
            }
            Expected::WorkingCopyNotFound => {
                let (code, error, _) = error_code(out);
                assert_eq!(
                    (code, error.as_str()),
                    (25, "working_copy_not_found"),
                    "{label}"
                );
            }
            Expected::InvalidInput => {
                let (code, error, _) = error_code(out);
                assert_eq!((code, error.as_str()), (2, "invalid_input"), "{label}");
            }
        }
    }

    let rows: &[Row] = &[
        // Authorized-only remote: a dry run constructs its arm's
        // client first, so with no credentials it fails closed (51)
        // instead of planning — the dry-run absent column pins that.
        Row {
            group: "request",
            args: &["request", "accept", "42", "--comment", "looks good"],
            dry_absent: Expected::OperationMissingCredentials,
            dry_valid: Expected::Plan,
            live_absent: Expected::OperationMissingCredentials,
            live_valid: Expected::NetworkError,
            resolves_obs: true,
        },
        Row {
            group: "remote",
            args: &[
                "remote",
                "repo-add",
                "openSUSE:Factory",
                "standard",
                "--arch",
                "x86_64",
                "--path",
                "openSUSE:Factory/standard",
            ],
            // Auth precedes planning: the dry run resolves
            // its client first, so with no credentials it fails
            // closed (51) instead of planning.
            dry_absent: Expected::OperationMissingCredentials,
            dry_valid: Expected::Plan,
            live_absent: Expected::OperationMissingCredentials,
            live_valid: Expected::NetworkError,
            resolves_obs: true,
        },
        Row {
            group: "build",
            args: &[
                "build",
                "rebuild-package",
                "openSUSE:Factory",
                "vim",
                "standard",
                "x86_64",
            ],
            // Auth precedes planning: the dry run resolves
            // its client first, so with no credentials it fails
            // closed (51) instead of planning.
            dry_absent: Expected::OperationMissingCredentials,
            dry_valid: Expected::Plan,
            live_absent: Expected::OperationMissingCredentials,
            live_valid: Expected::NetworkError,
            resolves_obs: true,
        },
        Row {
            group: "meta",
            args: &[
                "meta",
                "set",
                "--project",
                "home:alice",
                "--description",
                "D",
            ],
            // The dry-run merge reads the current meta first: with
            // no credentials the read fails with missing
            // credentials, and with credentials the read hits the dead
            // URL.
            dry_absent: Expected::OperationMissingCredentials,
            dry_valid: Expected::NetworkError,
            live_absent: Expected::OperationMissingCredentials,
            live_valid: Expected::NetworkError,
            resolves_obs: true,
        },
        Row {
            group: "pull-request",
            args: &["pull-request", "merge", "obs:123"],
            dry_absent: Expected::OperationMissingCredentials,
            dry_valid: Expected::Plan,
            live_absent: Expected::OperationMissingCredentials,
            live_valid: Expected::NetworkError,
            resolves_obs: true,
        },
        Row {
            group: "service",
            args: &["service", "trigger", "P", "K"],
            // The dry-run trigger builds its client first, so with
            // no credentials it fails closed before the `_service`
            // read; with credentials the read hits the dead URL.
            dry_absent: Expected::OperationMissingCredentials,
            dry_valid: Expected::NetworkError,
            live_absent: Expected::OperationMissingCredentials,
            live_valid: Expected::NetworkError,
            resolves_obs: true,
        },
        Row {
            group: "branch",
            args: &[
                "branch",
                "branch-package",
                "--project",
                "openSUSE:Factory",
                "--package",
                "vim",
            ],
            dry_absent: Expected::OperationMissingCredentials,
            dry_valid: Expected::NetworkError,
            live_absent: Expected::OperationMissingCredentials,
            live_valid: Expected::NetworkError,
            resolves_obs: true,
        },
        Row {
            group: "working-copy",
            args: &["update"],
            // The leaf opens the working copy — local state —
            // before resolving any credentials (the client-need
            // decision needs the checkout), so a missing working
            // copy fails the leaf's own way in every state.
            dry_absent: Expected::WorkingCopyNotFound,
            dry_valid: Expected::WorkingCopyNotFound,
            live_absent: Expected::WorkingCopyNotFound,
            live_valid: Expected::WorkingCopyNotFound,
            resolves_obs: true,
        },
        Row {
            group: "local-build",
            args: &[
                "local-build",
                "build",
                ".",
                "--project",
                "home:alice",
                "--repo",
                "standard",
            ],
            // Auth precedes validation: the dry run resolves
            // its client first, so with no credentials it fails
            // closed (51) instead of failing the input; with
            // credentials the empty directory holds no .spec, so
            // the input fails. The live run refuses absent
            // credentials before the leaf runs.
            dry_absent: Expected::OperationMissingCredentials,
            dry_valid: Expected::InvalidInput,
            live_absent: Expected::OperationMissingCredentials,
            live_valid: Expected::InvalidInput,
            resolves_obs: true,
        },
        Row {
            group: "maintenance",
            args: &["maintenance", "maintenance-branch", "--package", "vim"],
            dry_absent: Expected::OperationMissingCredentials,
            dry_valid: Expected::Plan,
            live_absent: Expected::OperationMissingCredentials,
            live_valid: Expected::NetworkError,
            resolves_obs: true,
        },
        Row {
            group: "gitea",
            args: &["gitea", "repo-create", "newrepo"],
            // Auth precedes planning: the dry run resolves its
            // client first, so with no token it fails closed (51)
            // instead of planning. (The OBS states never vary a
            // Gitea token, so every dry cell expects 51.)
            dry_absent: Expected::OperationMissingCredentials,
            dry_valid: Expected::Plan,
            live_absent: Expected::OperationMissingCredentials,
            live_valid: Expected::OperationMissingCredentials,
            resolves_obs: false,
        },
        Row {
            group: "gitea",
            args: &["gitea", "branch-create", "alice", "foo", "newbranch"],
            // Auth precedes planning, as above.
            dry_absent: Expected::OperationMissingCredentials,
            dry_valid: Expected::Plan,
            live_absent: Expected::OperationMissingCredentials,
            live_valid: Expected::OperationMissingCredentials,
            resolves_obs: false,
        },
        Row {
            group: "changelog",
            args: &[
                "changelog",
                "generate",
                ".",
                "--target-project",
                "openSUSE:Factory",
                "--target-package",
                "vim",
            ],
            // Auth precedes validation: with no credentials
            // the gate refuses (51) before the leaf runs; with
            // valid credentials the identity lookup hits the dead
            // URL, the failure is swallowed into a warning, and
            // the leaf fails the same way — the target is never
            // read in this empty directory. The mode axis is
            // degenerate here (generate ignores `--live`), so both
            // modes agree per state.
            dry_absent: Expected::OperationMissingCredentials,
            dry_valid: Expected::InvalidInput,
            live_absent: Expected::OperationMissingCredentials,
            live_valid: Expected::InvalidInput,
            resolves_obs: true,
        },
    ];
    let states: &[(&str, &[(&str, &str)])] = &[
        ("absent", &[]),
        ("half", &[("GEECTL_OBS_USERNAME", "alice")]),
        (
            "conflicting",
            &[
                ("GEECTL_OBS_USERNAME", "alice"),
                ("GEECTL_OBS_PASSWORD", "secret"),
                ("GEECTL_OBS_APIKEY", "key123"),
            ],
        ),
        (
            "valid",
            &[
                ("GEECTL_OBS_USERNAME", "alice"),
                ("GEECTL_OBS_PASSWORD", "secret"),
            ],
        ),
    ];
    // The cells are independent — each runs its own
    // subprocess in its own temp dir — so they run
    // concurrently across a small worker pool instead of one
    // after another: the live cells each wait out a network
    // retry cycle against the dead URL, and serially that is
    // minutes of pure waiting. The per-cell assertions are
    // unchanged.
    let cells: Vec<(usize, bool, usize)> = (0..rows.len())
        .flat_map(|r| {
            [false, true]
                .into_iter()
                .flat_map(move |live| (0..states.len()).map(move |s| (r, live, s)))
        })
        .collect();
    let next = std::sync::atomic::AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| {
                loop {
                    let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let Some((r, live, s)) = cells.get(i) else {
                        break;
                    };
                    let (r, live, s) = (*r, *live, *s);
                    let row = &rows[r];
                    let (state, vars) = &states[s];
                    let expected = if !row.resolves_obs {
                        // The OBS state cannot change the outcome: the
                        // run fails closed without a token (51) in both
                        // modes, so the absent column pins both.
                        if live {
                            row.live_absent
                        } else {
                            row.dry_absent
                        }
                    } else {
                        // "conflicting" resolves like "valid": the token
                        // takes precedence over the Basic pair, so the
                        // password is ignored and the run proceeds on
                        // the token.
                        match (*state, live) {
                            // The working-copy leaf opens the checkout
                            // before resolving credentials, so a missing
                            // working copy fails the leaf's own way even
                            // with a half-configured set.
                            ("half", _) if row.group == "working-copy" => {
                                Expected::WorkingCopyNotFound
                            }
                            ("half", _) => Expected::ResolutionConfigError,
                            ("absent", false) => row.dry_absent,
                            ("valid" | "conflicting", false) => row.dry_valid,
                            ("absent", true) => row.live_absent,
                            ("valid" | "conflicting", true) => row.live_valid,
                            _ => unreachable!(),
                        }
                    };
                    let dir = TempDir::new();
                    let mut cmd = geectl_isolated(&dir);
                    cmd.env("GEECTL_OBS_URL", "http://127.0.0.1:9")
                        .env("GEECTL_GITEA_URL", "http://127.0.0.1:9")
                        .env_remove("GEECTL_OBS_APIKEY")
                        .env_remove("GEECTL_OBS_SSH_KEY")
                        .current_dir(&dir.0);
                    for (name, value) in *vars {
                        cmd.env(name, value);
                    }
                    if live {
                        cmd.arg("--live");
                    }
                    let out = cmd.args(row.args).output().unwrap();
                    check(&out, expected, row.group, live, state);
                }
            });
        }
    });
}

#[test]
fn working_copy_pull_outside_a_checkout_fails_before_credentials() {
    // The checkout opens before any client exists: outside a
    // working copy, pull fails the leaf's own way
    // (working_copy_not_found) instead of failing closed on
    // missing credentials — in dry-run as in live.
    for live in [false, true] {
        let dir = TempDir::new();
        let mut cmd = geectl_isolated(&dir);
        if live {
            cmd.arg("--live");
        }
        let out = cmd.args(["pull"]).current_dir(&dir.0).output().unwrap();
        assert_eq!(out.status.code(), Some(25));
        let stderr = String::from_utf8_lossy(&out.stderr);
        let value: serde_json::Value = serde_json::from_str(stderr.trim()).unwrap();
        assert_eq!(value["error"]["code"], "working_copy_not_found");
    }
}

/// The Gitea token follows the same rule as the OBS
/// credentials — a conflicting token (both the variable and the
/// file) fails in dry-run and live alike.
#[test]
fn gitea_repo_create_dry_run_with_instance_alias_token_plans() {
    // With `--instance` and the alias's token configured, a
    // dry-run plans the create after the client resolves.
    let dir = TempDir::new();
    let config_dir = dir.0.join("geectl");
    fs::create_dir_all(&config_dir).unwrap();
    fs::write(
        config_dir.join("config.toml"),
        "[instances]\nexample = \"https://gitea.example.org\"\n",
    )
    .unwrap();
    let out = geectl_isolated(&dir)
        .args([
            "--format",
            "text",
            "--instance",
            "example",
            "gitea",
            "repo-create",
            "newrepo",
        ])
        .env("GEECTL_GITEA_URL", "http://127.0.0.1:9")
        .env("GEECTL_GITEA_TOKEN_EXAMPLE", "test-token")
        .current_dir(&dir.0)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(
        stdout.contains("dry-run: would create repository newrepo"),
        "stdout: {stdout}"
    );
}

#[test]
fn gitea_create_with_an_invalid_name_fails_closed_without_a_token() {
    // Auth precedes validation: a bad name (or a `--from` SHA)
    // fails closed (51) with no token configured, and as
    // InvalidInput once the token resolves, in dry-run and live
    // alike.
    let cases: &[(&[&str], bool)] = &[
        (&["gitea", "repo-create", "bad name!"], false),
        (&["gitea", "repo-create", "bad name!"], true),
        (
            &[
                "gitea",
                "branch-create",
                "alice",
                "foo",
                "newbranch",
                "--from",
                "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
            ],
            false,
        ),
        (
            &[
                "gitea",
                "branch-create",
                "alice",
                "foo",
                "newbranch",
                "--from",
                "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
            ],
            true,
        ),
    ];
    for (args, live) in cases {
        let dir = TempDir::new();
        let mut cmd = geectl_isolated(&dir);
        cmd.env_remove("GEECTL_GITEA_TOKEN")
            .env_remove("GEECTL_GITEA_TOKEN_FILE")
            .current_dir(&dir.0);
        if *live {
            cmd.arg("--live");
        }
        let out = cmd.args(*args).output().unwrap();
        assert_eq!(out.status.code(), Some(51), "args={args:?} live={live}");
        let value: serde_json::Value =
            serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
        assert_eq!(
            value["error"]["code"], "missing_credentials",
            "args={args:?} live={live}"
        );
        let mut cmd = geectl_isolated(&dir);
        cmd.env("GEECTL_GITEA_TOKEN", "tok-fake")
            .current_dir(&dir.0);
        if *live {
            cmd.arg("--live");
        }
        let out = cmd.args(*args).output().unwrap();
        assert_eq!(out.status.code(), Some(2), "args={args:?} live={live}");
        let value: serde_json::Value =
            serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
        assert_eq!(
            value["error"]["code"], "invalid_input",
            "args={args:?} live={live}"
        );
    }
}

/// Every mutation whose library method validates and plans
/// before any server read has a client-free plan function — the
/// CLI resolves credentials before calling it, so without
/// credentials each fails closed (51) instead of planning; with
/// credentials each plans. Each case runs with no OBS or
/// Gitea credentials configured.
#[test]
fn mutation_dry_runs_fail_closed_without_credentials() {
    // Auth precedes planning: with no credentials every dry-run
    // mutation fails closed (51) instead of planning; with
    // credentials each plans.
    let cases: &[&[&str]] = &[
        &["gitea", "repo-delete", "alice", "foo"],
        &["gitea", "repo-fork", "alice", "foo"],
        &[
            "remote",
            "create-project",
            "home:alice:test",
            "--title",
            "t",
            "--description",
            "d",
        ],
        &[
            "remote",
            "create-package",
            "home:alice:test",
            "foo",
            "--title",
            "t",
            "--description",
            "d",
        ],
        &[
            "remote",
            "create-package",
            "home:alice:test",
            "foo",
            "--title",
            "t",
            "--description",
            "d",
            "--force",
        ],
        &["remote", "create-token", "--operation", "workflow"],
        &["remote", "delete-token", "42"],
        &["remote", "repo-remove", "home:alice:test", "standard"],
        &["remote", "delete-project", "home:alice:test"],
        &["remote", "undelete-project", "home:alice:test"],
        &["remote", "lock", "home:alice:test"],
        &["remote", "unlock", "home:alice:test", "--message", "reason"],
        &[
            "remote",
            "repo-add",
            "home:alice:test",
            "standard",
            "--arch",
            "x86_64",
            "--path",
            "openSUSE:Factory/standard",
        ],
        &[
            "build",
            "rebuild-package",
            "home:alice:test",
            "foo",
            "standard",
            "x86_64",
        ],
        &[
            "build",
            "restart-build",
            "home:alice:test",
            "foo",
            "standard",
            "x86_64",
        ],
        &[
            "build",
            "abort-build",
            "home:alice:test",
            "foo",
            "standard",
            "x86_64",
        ],
        &["build", "wipe-binaries", "home:alice:test", "foo", "--all"],
    ];
    for args in cases {
        let dir = TempDir::new();
        let out = geectl_isolated(&dir)
            .env_remove("GEECTL_SCM_TOKEN")
            .env_remove("GEECTL_SCM_TOKEN_FILE")
            .current_dir(&dir.0)
            .args(*args)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(51), "args={args:?}");
        let value: serde_json::Value =
            serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
        assert_eq!(
            value["error"]["code"], "missing_credentials",
            "args={args:?}"
        );
        let out = geectl_isolated(&dir)
            .env("GEECTL_OBS_USERNAME", "test")
            .env("GEECTL_OBS_PASSWORD", "test")
            .env("GEECTL_GITEA_TOKEN", "tok-fake")
            .env_remove("GEECTL_SCM_TOKEN")
            .env_remove("GEECTL_SCM_TOKEN_FILE")
            .current_dir(&dir.0)
            .args(*args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "args={args:?} stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let value: serde_json::Value =
            serde_json::from_slice(&out.stdout).expect("parse stdout payload");
        assert_eq!(value["dry_run"], true, "args={args:?}");
        assert!(
            value["plan"].is_array(),
            "args={args:?} stdout: {}",
            String::from_utf8_lossy(&out.stdout)
        );
    }
}

/// Auth precedes validation for the same mutations: a bad name,
/// option, or message fails closed (51) with no credentials
/// configured, in dry-run and live alike, and as InvalidInput
/// once credentials resolve. A live run with valid arguments and
/// no credentials still fails closed with MissingCredentials.
#[test]
fn mutation_invalid_input_fails_closed_without_credentials() {
    let cases: &[&[&str]] = &[
        &["gitea", "repo-delete", "bad name!", "foo"],
        &["gitea", "repo-fork", "alice", "bad name!"],
        &[
            "remote",
            "create-project",
            "bad name!",
            "--title",
            "t",
            "--description",
            "d",
        ],
        &[
            "remote",
            "create-package",
            "home:alice:test",
            "bad name!",
            "--title",
            "t",
            "--description",
            "d",
        ],
        &[
            "remote",
            "create-token",
            "--operation",
            "workflow",
            "--project",
            "home:alice:test",
        ],
        &["remote", "repo-remove", "bad name!", "standard"],
        &["remote", "delete-project", "bad name!"],
        &["remote", "undelete-project", "bad name!"],
        &["remote", "lock", "bad name!"],
        &["remote", "unlock", "home:alice:test", "--message", "   "],
        &[
            "remote",
            "repo-add",
            "bad name!",
            "standard",
            "--arch",
            "x86_64",
            "--path",
            "openSUSE:Factory/standard",
        ],
        &[
            "build",
            "rebuild-package",
            "bad name!",
            "foo",
            "standard",
            "x86_64",
        ],
        &["build", "wipe-binaries", "bad name!"],
        // Rows that validate after the gate: revision 0 and a
        // blank repo-search query — InvalidInput with credentials,
        // MissingCredentials without.
        &["remote", "revision-patch", "openSUSE:Factory", "vim", "0"],
        &["gitea", "repo-search", ""],
    ];
    for args in cases {
        for live in [false, true] {
            let dir = TempDir::new();
            let mut cmd = geectl_isolated(&dir);
            cmd.env_remove("GEECTL_SCM_TOKEN")
                .env_remove("GEECTL_SCM_TOKEN_FILE")
                .current_dir(&dir.0);
            if live {
                cmd.arg("--live");
            }
            let out = cmd.args(*args).output().unwrap();
            assert_eq!(out.status.code(), Some(51), "args={args:?} live={live}");
            let value: serde_json::Value =
                serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
            assert_eq!(
                value["error"]["code"], "missing_credentials",
                "args={args:?} live={live}"
            );
            let mut cmd = geectl_isolated(&dir);
            cmd.env("GEECTL_OBS_USERNAME", "test")
                .env("GEECTL_OBS_PASSWORD", "test")
                .env("GEECTL_GITEA_TOKEN", "tok-fake")
                .env_remove("GEECTL_SCM_TOKEN")
                .env_remove("GEECTL_SCM_TOKEN_FILE")
                .current_dir(&dir.0);
            if live {
                cmd.arg("--live");
            }
            let out = cmd.args(*args).output().unwrap();
            assert_eq!(out.status.code(), Some(2), "args={args:?} live={live}");
            let value: serde_json::Value =
                serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
            assert_eq!(
                value["error"]["code"], "invalid_input",
                "args={args:?} live={live}"
            );
        }
    }
    // Live with valid arguments and no credentials fails closed.
    for args in [
        &["gitea", "repo-delete", "--force", "alice", "foo"][..],
        &[
            "remote",
            "create-project",
            "home:alice:test",
            "--title",
            "t",
            "--description",
            "d",
        ][..],
    ] {
        let dir = TempDir::new();
        let out = geectl_isolated(&dir)
            .current_dir(&dir.0)
            .arg("--live")
            .args(args)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(51), "args={args:?}");
        let value: serde_json::Value =
            serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
        assert_eq!(
            value["error"]["code"], "missing_credentials",
            "args={args:?}"
        );
    }
    // Live repo-delete without --force refuses after the gate:
    // with no token it fails closed (51); with a token the force
    // check refuses as InvalidInput.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .current_dir(&dir.0)
        .arg("--live")
        .args(["gitea", "repo-delete", "alice", "foo"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(51));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    let out = geectl_isolated(&dir)
        .current_dir(&dir.0)
        .arg("--live")
        .args(["gitea", "repo-delete", "alice", "foo"])
        .env("GEECTL_GITEA_TOKEN", "tok-fake")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "invalid_input");
}

#[test]
fn gitea_repo_delete_live_forced_production_without_obs_credentials_fails_before_repo_get() {
    // The forced production deletion resolves the required OBS
    // client before its first Gitea request: with no OBS
    // credentials it fails closed with MissingCredentials, and
    // the repo is never read — a repo_get first would fail on
    // the unreachable production host instead.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .env("GEECTL_GITEA_URL", "https://src.opensuse.org")
        .env("GEECTL_GITEA_TOKEN", "test-token")
        .current_dir(&dir.0)
        .arg("--live")
        .args(["gitea", "repo-delete", "--force", "alice", "foo"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(51));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
}

/// A conflicting Gitea token fails the create in both modes:
/// the dry run resolves the token before planning, like the live
/// run, so the conflict fails fast there too.
#[test]
fn gitea_repo_create_with_conflicting_token_fails_with_config_error() {
    for live in [false, true] {
        let dir = TempDir::new();
        let mut cmd = geectl_isolated(&dir);
        cmd.env("GEECTL_GITEA_URL", "http://127.0.0.1:9")
            .env("GEECTL_GITEA_TOKEN", "tok123")
            .env("GEECTL_GITEA_TOKEN_FILE", "/nonexistent")
            .current_dir(&dir.0);
        if live {
            cmd.arg("--live");
        }
        let out = cmd
            .args(["gitea", "repo-create", "newrepo"])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(9), "live={live}");
        let value: serde_json::Value =
            serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
        assert_eq!(value["error"]["code"], "config_error", "live={live}");
    }
}

/// Assert the `pull-request cleanup` polarity for the checkout's
/// recorded request: a dry run plans from the local record with
/// the flagged instance's credentials, a live run fails closed
/// naming the flagged instance's variables. The two call sites
/// (recorded request id, recorded `obs:` handle) share the
/// runner, so both tests run the same assertions.
fn assert_pull_request_cleanup_polarity(dir: &TempDir, checkout: &std::path::Path) {
    // Dry run: plans with the flagged instance's credentials.
    let out = geectl_isolated(dir)
        .current_dir(checkout)
        .args(["--instance", "example", "pull-request", "cleanup"])
        .env("GEECTL_OBS_USERNAME_EXAMPLE", "test")
        .env("GEECTL_OBS_PASSWORD_EXAMPLE", "test")
        .env_remove("GEECTL_OBS_APIKEY_EXAMPLE")
        .env_remove("GEECTL_OBS_APIKEY_FILE_EXAMPLE")
        .env_remove("GEECTL_OBS_PASSWORD_FILE_EXAMPLE")
        .env_remove("GEECTL_OBS_SSH_KEY_EXAMPLE")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["dry_run"], true);
    assert_eq!(value["recorded"], serde_json::json!("obs:1398492"));
    assert_eq!(value["state"], serde_json::Value::Null);
    // Live: fails closed before any server read, naming the
    // flagged instance's variables.
    let out = geectl_isolated(dir)
        .current_dir(checkout)
        .args(["--live", "--instance", "example", "pull-request", "cleanup"])
        .env_remove("GEECTL_OBS_USERNAME_EXAMPLE")
        .env_remove("GEECTL_OBS_PASSWORD_EXAMPLE")
        .env_remove("GEECTL_OBS_APIKEY_EXAMPLE")
        .env_remove("GEECTL_OBS_APIKEY_FILE_EXAMPLE")
        .env_remove("GEECTL_OBS_PASSWORD_FILE_EXAMPLE")
        .env_remove("GEECTL_OBS_SSH_KEY_EXAMPLE")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(51));
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("GEECTL_OBS_APIKEY_EXAMPLE"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn pull_request_cleanup_dry_run_plans_and_live_fails_closed_for_recorded_request() {
    // The cleanup call sites pass `live` to the OBS runner: a dry
    // run plans the wipe from the local record with the flagged
    // instance's credentials, a live run fails closed without
    // them. The inversion that
    // passed `live` as `plan` gave live runs the discarding client
    // and dry runs the strict one; this pins the recorded-request
    // call site.
    let dir = TempDir::new();
    write_instances_config(&dir, "[instances]\nexample = \"https://api.example.org\"\n");
    let checkout = git_submit_checkout(&dir);
    git_in(
        &checkout,
        &["config", "--local", "geectl.submitted-request", "1398492"],
    );
    assert_pull_request_cleanup_polarity(&dir, &checkout);
}

#[test]
fn pull_request_cleanup_dry_run_plans_and_live_fails_closed_for_recorded_handle() {
    // Same polarity pin for the recorded-handle call site: a
    // recorded `obs:` pull-request handle reaches the same runner.
    let dir = TempDir::new();
    write_instances_config(&dir, "[instances]\nexample = \"https://api.example.org\"\n");
    let checkout = git_submit_checkout(&dir);
    git_in(
        &checkout,
        &[
            "config",
            "--local",
            "geectl.submitted-pull-request",
            "obs:1398492",
        ],
    );
    assert_pull_request_cleanup_polarity(&dir, &checkout);
}

/// A source RPM fixture for the import-srcpkg tests: package
/// `foo` carrying `foo.spec`, written into `dir`.
fn import_srcpkg_srpm(dir: &std::path::Path) -> std::path::PathBuf {
    let mut builder = rpm::PackageBuilder::new("foo", "1.0", "MIT", "src", "Foo summary");
    builder
        .with_file_contents(b"Name: foo\n".to_vec(), rpm::FileOptions::new("./foo.spec"))
        .unwrap();
    let srpm = dir.join("foo-1.0-1.src.rpm");
    builder.build().unwrap().write_file(&srpm).unwrap();
    srpm
}

/// A bare git origin with one commit on `main`, served over
/// smart HTTP by `git http-backend` on 127.0.0.1: the scmsync
/// clone target a git-backed checkout clones. Returns the clone
/// URL. The server thread is not joined, like `serve_routes`.
fn serve_git_origin(dir: &std::path::Path) -> String {
    git_in(dir, &["init", "--bare", "-b", "main", "origin"]);
    let origin = dir.join("origin");
    git_in(&origin, &["config", "http.receivepack", "true"]);
    git_in(dir, &["clone", "--quiet", "origin", "origin-work"]);
    let work = dir.join("origin-work");
    git_in(&work, &["config", "--local", "user.name", "geectl"]);
    git_in(
        &work,
        &["config", "--local", "user.email", "geectl@localhost"],
    );
    std::fs::write(work.join("foo.spec"), "Name: foo\n").unwrap();
    git_in(&work, &["add", "-A"]);
    git_in(
        &work,
        &["commit", "--quiet", "--no-verify", "-m", "initial"],
    );
    git_in(&work, &["push", "--quiet", "origin", "main"]);
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let root = dir.to_path_buf();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else {
                continue;
            };
            let root = root.clone();
            std::thread::spawn(move || serve_git_http_backend(stream, &root));
        }
    });
    format!("http://{addr}/origin")
}

/// One smart-HTTP git request, answered by `git http-backend`
/// rooted at `root` with the CGI environment (all request
/// headers as `HTTP_*`, so `Git-Protocol: version=2` reaches
/// it). The response goes back with `Connection: close`.
fn serve_git_http_backend(stream: std::net::TcpStream, root: &std::path::Path) {
    use std::io::{BufReader, Read, Write};
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(60)));
    // One handle for the whole connection: the reader is turned
    // back into the stream for the response, so no second file
    // descriptor (and no failing clone) per request.
    let mut reader = BufReader::new(stream);
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while head.len() < 65536 {
        match reader.read(&mut byte) {
            Ok(0) | Err(_) => return,
            Ok(_) => {
                head.push(byte[0]);
                if head.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
        }
    }
    let head_text = String::from_utf8_lossy(&head).into_owned();
    let mut lines = head_text.lines();
    let Some(request_line) = lines.next() else {
        return;
    };
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("GET").to_string();
    let target = parts.next().unwrap_or("/").to_string();
    let (path, query) = match target.split_once('?') {
        Some((path, query)) => (path.to_string(), query.to_string()),
        None => (target.clone(), String::new()),
    };
    let mut content_length = 0usize;
    let mut content_type = String::new();
    let mut header_env: Vec<(String, String)> = Vec::new();
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim();
        let value = value.trim().to_string();
        if name.eq_ignore_ascii_case("content-length") {
            content_length = value.parse().unwrap_or(0);
        } else if name.eq_ignore_ascii_case("content-type") {
            content_type = value.clone();
        }
        let env_name = format!("HTTP_{}", name.to_ascii_uppercase().replace('-', "_"));
        header_env.push((env_name, value));
    }
    let mut body = vec![0u8; content_length];
    if reader.read_exact(&mut body).is_err() {
        return;
    }
    let mut stream = reader.into_inner();
    // `git --exec-path` locates `git-http-backend` for this git
    // installation.
    let exec_path = Command::new("git")
        .arg("--exec-path")
        .output()
        .map(|out| String::from_utf8_lossy(&out.stdout).trim().to_string())
        .unwrap_or_default();
    let backend = std::path::PathBuf::from(exec_path).join("git-http-backend");
    let mut cmd = Command::new(backend);
    cmd.env("GIT_PROJECT_ROOT", root);
    cmd.env("GIT_HTTP_EXPORT_ALL", "1");
    cmd.env("PATH_INFO", &path);
    cmd.env("QUERY_STRING", &query);
    cmd.env("REQUEST_METHOD", &method);
    cmd.env("REMOTE_ADDR", "127.0.0.1");
    if !content_type.is_empty() {
        cmd.env("CONTENT_TYPE", &content_type);
    }
    cmd.env("CONTENT_LENGTH", content_length.to_string());
    for (name, value) in header_env {
        cmd.env(name, value);
    }
    cmd.stdin(std::process::Stdio::piped());
    cmd.stdout(std::process::Stdio::piped());
    cmd.stderr(std::process::Stdio::null());
    let output = cmd.spawn().and_then(|mut child| {
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(&body);
        }
        child.wait_with_output()
    });
    let Ok(output) = output else {
        let _ = stream.write_all(
            b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        );
        return;
    };
    let stdout = output.stdout;
    let (headers, body) = match stdout.windows(4).position(|w| w == b"\r\n\r\n") {
        Some(pos) => (&stdout[..pos], &stdout[pos + 4..]),
        None => match stdout.windows(2).position(|w| w == b"\n\n") {
            Some(pos) => (&stdout[..pos], &stdout[pos + 2..]),
            None => (&stdout[..], &stdout[stdout.len()..]),
        },
    };
    let headers_text = String::from_utf8_lossy(headers).into_owned();
    let mut status = "200 OK".to_string();
    let mut header_lines = Vec::new();
    for line in headers_text.lines() {
        if let Some(value) = line.strip_prefix("Status:") {
            status = value.trim().to_string();
        } else if !line.trim().is_empty() {
            header_lines.push(line.to_string());
        }
    }
    let mut response = format!("HTTP/1.1 {status}\r\n");
    for line in header_lines {
        response.push_str(&line);
        response.push_str("\r\n");
    }
    response.push_str(&format!("Content-Length: {}\r\n", body.len()));
    response.push_str("Connection: close\r\n\r\n");
    let _ = stream.write_all(response.as_bytes());
    let _ = stream.write_all(body);
}

#[test]
fn import_srcpkg_dry_run_plans_and_refuses_existing_target() {
    let dir = tempfile::tempdir().unwrap();
    let srpm = import_srcpkg_srpm(dir.path());
    let run = |dir: &std::path::Path| {
        geectl_isolated(dir)
            .current_dir(dir)
            .args([
                "import-srcpkg",
                srpm.to_str().unwrap(),
                "--project",
                "home:test",
            ])
            .env("GEECTL_OBS_USERNAME", "test")
            .env("GEECTL_OBS_PASSWORD", "test")
            .output()
            .unwrap()
    };
    let out = run(dir.path());
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["dry_run"], true);
    assert_eq!(value["title_description_applied"], false);
    std::fs::create_dir_all(dir.path().join("home%3Atest").join("foo")).unwrap();
    let out = run(dir.path());
    assert_eq!(out.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("checkout target already exists"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn import_srcpkg_live_refuses_a_git_backed_package_without_a_target() {
    let dir = tempfile::tempdir().unwrap();
    let srpm = import_srcpkg_srpm(dir.path());
    let addr = serve_routes(&[
        (
            "/source/home:test/foo/_meta",
            "<package name=\"foo\" project=\"home:test\"><title>Foo</title><description>Foo</description><scmsync>https://example.org/foo.git</scmsync></package>",
        ),
        (
            "/source/home:test",
            "<directory><entry name=\"foo\"/></directory>",
        ),
    ]);
    let out = geectl_isolated(dir.path())
        .current_dir(dir.path())
        .args([
            "import-srcpkg",
            srpm.to_str().unwrap(),
            "--project",
            "home:test",
            "--live",
        ])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(2),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("git-backed (scmsync)"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!dir.path().join("home%3Atest").exists());
}

#[test]
fn import_srcpkg_live_resolves_gitea_auth_before_creating_the_package() {
    // A misconfigured Gitea SSH key refuses before any server
    // contact: resolving it after the package creation would
    // leave an empty remote package behind for an import that
    // never ran, even though a git-backed import is refused.
    let dir = tempfile::tempdir().unwrap();
    let srpm = import_srcpkg_srpm(dir.path());
    let (addr, requests) = serve_routes_queued(
        "application/xml",
        &[
            ("GET", "/source/home:test", &[(200, "<directory/>")]),
            (
                "PUT",
                "/source/home:test/foo/_meta",
                &[(200, "<status code=\"ok\"/>")],
            ),
        ],
    );
    let out = geectl_isolated(dir.path())
        .current_dir(dir.path())
        .args([
            "import-srcpkg",
            srpm.to_str().unwrap(),
            "--project",
            "home:test",
            "--live",
        ])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .env("GEECTL_GITEA_SSH_KEY", dir.path().join("no-such-key"))
        .output()
        .unwrap();
    assert!(
        !out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("cannot read SSH key"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let seen: Vec<_> = requests.try_iter().collect();
    assert!(seen.is_empty(), "no request before auth resolves: {seen:?}");
    assert!(!dir.path().join("home%3Atest").exists());
}

#[test]
fn import_srcpkg_refuses_an_empty_commit_message_before_any_mutation() {
    // An empty --message is predictable from the arguments: it
    // refuses up front, in both modes, not inside the commit
    // after the package creation, checkout, and staging.
    let dir = tempfile::tempdir().unwrap();
    let srpm = import_srcpkg_srpm(dir.path());
    let (addr, requests) = serve_routes_queued(
        "application/xml",
        &[
            ("GET", "/source/home:test", &[(200, "<directory/>")]),
            (
                "PUT",
                "/source/home:test/foo/_meta",
                &[(200, "<status code=\"ok\"/>")],
            ),
        ],
    );
    for live in [false, true] {
        let mut cmd = geectl_isolated(dir.path());
        cmd.current_dir(dir.path())
            .args([
                "import-srcpkg",
                srpm.to_str().unwrap(),
                "--project",
                "home:test",
                "--commit",
                "--message",
                "  ",
            ])
            .env("GEECTL_OBS_URL", format!("http://{addr}"))
            .env("GEECTL_OBS_USERNAME", "test")
            .env("GEECTL_OBS_PASSWORD", "test");
        if live {
            cmd.arg("--live");
        }
        let out = cmd.output().unwrap();
        assert_eq!(
            out.status.code(),
            Some(2),
            "live={live} stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("non-empty --message"),
            "live={live} stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let seen: Vec<_> = requests.try_iter().collect();
    assert!(seen.is_empty(), "no request before validation: {seen:?}");
    assert!(!dir.path().join("home%3Atest").exists());
}

#[test]
fn import_srcpkg_live_cleans_the_clone_when_scmsync_appears_after_preflight() {
    // The two discovery reads answer differently: the package
    // is not git-backed at preflight and is git-backed at
    // checkout, so the checkout clones it and the refusal
    // removes the clone this run created. A retry then reaches
    // the git-backed refusal again, not the existing-target
    // refusal a leftover clone would cause.
    let dir = tempfile::tempdir().unwrap();
    let srpm = import_srcpkg_srpm(dir.path());
    let origin = serve_git_origin(dir.path());
    let plain = "<package name=\"foo\" project=\"home:test\"><title>Foo</title><description>Foo</description></package>";
    let synced = format!(
        "<package name=\"foo\" project=\"home:test\"><title>Foo</title><description>Foo</description><scmsync>{origin}#main</scmsync></package>"
    );
    let (addr, _requests) = serve_routes_queued(
        "application/xml",
        &[
            (
                "GET",
                "/source/home:test",
                &[(200, "<directory><entry name=\"foo\"/></directory>")],
            ),
            (
                "GET",
                "/source/home:test/foo/_meta",
                &[(200, plain), (200, synced.as_str())],
            ),
            (
                "GET",
                "/source/home:test/foo/_scmsync.obsinfo",
                &[(404, "")],
            ),
        ],
    );
    let run = || {
        geectl_isolated(dir.path())
            .current_dir(dir.path())
            .args([
                "import-srcpkg",
                srpm.to_str().unwrap(),
                "--project",
                "home:test",
                "--live",
            ])
            .env("GEECTL_OBS_URL", format!("http://{addr}"))
            .env("GEECTL_OBS_USERNAME", "test")
            .env("GEECTL_OBS_PASSWORD", "test")
            .output()
            .unwrap()
    };
    for attempt in 1..=2 {
        let out = run();
        assert_eq!(
            out.status.code(),
            Some(2),
            "attempt {attempt} stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("git-backed (scmsync)"),
            "attempt {attempt} stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            !dir.path().join("home%3Atest").join("foo").exists(),
            "attempt {attempt} left the clone behind"
        );
    }
}

/// A live import-srcpkg --commit fixture: a new package whose
/// spec Summary/description differ from any CLI values, with
/// the OBS routes create/checkout/commit/meta-sync need.
/// `spec_read` answers the meta sync's spec read.
fn import_srcpkg_commit_fixture(
    spec_read: (u16, &str),
) -> (
    tempfile::TempDir,
    std::path::PathBuf,
    std::net::SocketAddr,
    std::sync::mpsc::Receiver<(String, String, String)>,
) {
    import_srcpkg_commit_fixture_final_meta(
        spec_read,
        (
            200,
            "<package name=\"foo\" project=\"home:test\"><title>Spec summary</title><description>Spec description.</description><url>https://example.com/foo</url></package>",
        ),
        false,
    )
}

fn import_srcpkg_commit_fixture_final_meta(
    spec_read: (u16, &str),
    final_meta: (u16, &str),
    existing: bool,
) -> (
    tempfile::TempDir,
    std::path::PathBuf,
    std::net::SocketAddr,
    std::sync::mpsc::Receiver<(String, String, String)>,
) {
    let dir = tempfile::tempdir().unwrap();
    let spec = "Name: foo\nVersion: 1.0\nRelease: 1\nSummary: Spec summary\nLicense: MIT\nUrl: https://example.com/foo\n\n%description\nSpec description.\n";
    let mut builder = rpm::PackageBuilder::new("foo", "1.0", "MIT", "src", "Spec summary");
    builder.description("Spec description.");
    builder
        .with_file_contents(
            spec.as_bytes().to_vec(),
            rpm::FileOptions::new("./foo.spec"),
        )
        .unwrap();
    let srpm = dir.path().join("foo-1.0-1.src.rpm");
    builder.build().unwrap().write_file(&srpm).unwrap();
    let empty_listing = "<directory name=\"foo\" rev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" vrev=\"1\"></directory>";
    let spec_listing = "<directory name=\"foo\" rev=\"2\" srcmd5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" vrev=\"2\"><entry md5=\"5860bfcefa09769d8e2afccc019547ba\" mtime=\"1282047302\" name=\"foo.spec\" size=\"130\" /></directory>";
    let cli_meta = "<package name=\"foo\" project=\"home:test\"><title>CLI title</title><description>CLI description</description></package>";
    let project_listing = if existing {
        "<directory count=\"1\"><entry name=\"foo\"/></directory>"
    } else {
        "<directory/>"
    };
    let (addr, requests) = serve_routes_queued(
        "application/xml",
        &[
            ("GET", "/source/home:test", &[(200, project_listing)]),
            (
                "PUT",
                "/source/home:test/foo/_meta",
                &[(200, "<status code=\"ok\"/>")],
            ),
            (
                "GET",
                "/source/home:test/foo/_meta",
                &[
                    (200, cli_meta),
                    (200, cli_meta),
                    (200, cli_meta),
                    final_meta,
                ],
            ),
            (
                "GET",
                "/source/home:test/foo/_scmsync.obsinfo",
                &[(404, "")],
            ),
            (
                "GET",
                "/source/home:test/foo",
                &[
                    (200, empty_listing),
                    (200, empty_listing),
                    (200, spec_listing),
                ],
            ),
            ("GET", "/source/home:test/foo/foo.spec", &[spec_read]),
            (
                "POST",
                "/source/home:test/foo",
                &[(
                    200,
                    "<directory name=\"foo\" rev=\"2\" srcmd5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" vrev=\"2\"></directory>",
                )],
            ),
            (
                "PUT",
                "/source/home:test/foo/foo.spec",
                &[(200, "<status code=\"ok\"/>")],
            ),
            (
                "GET",
                "/search/request",
                &[(200, "<collection matches=\"0\"></collection>")],
            ),
        ],
    );
    (dir, srpm, addr, requests)
}

fn run_import_srcpkg_commit(
    dir: &std::path::Path,
    srpm: &std::path::Path,
    addr: std::net::SocketAddr,
    extra: &[&str],
) -> std::process::Output {
    geectl_isolated(dir)
        .current_dir(dir)
        .args([
            "import-srcpkg",
            srpm.to_str().unwrap(),
            "--project",
            "home:test",
            "--commit",
            "--live",
        ])
        .args(extra)
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap()
}

#[test]
fn import_srcpkg_commit_preserves_explicit_title_and_description() {
    // A new package imported with --commit and explicit
    // --title/--description differing from the spec: the
    // commit's meta sync writes the spec values, then the
    // explicit values are written back, so the final OBS meta
    // and the JSON agree. The sync outcome is reported.
    let spec = "Name: foo\nVersion: 1.0\nRelease: 1\nSummary: Spec summary\nLicense: MIT\nUrl: https://example.com/foo\n\n%description\nSpec description.\n";
    let (dir, srpm, addr, requests) = import_srcpkg_commit_fixture((200, spec));
    let out = run_import_srcpkg_commit(
        dir.path(),
        &srpm,
        addr,
        &["--title", "CLI title", "--description", "CLI description"],
    );
    let seen: Vec<_> = requests.try_iter().collect();
    assert!(
        out.status.success(),
        "stderr: {} requests: {seen:?}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["created"], true, "{value} requests: {seen:?}");
    assert_eq!(value["committed"], true, "{value}");
    assert_eq!(value["title"], "CLI title", "{value}");
    assert_eq!(value["description"], "CLI description", "{value}");
    assert_eq!(value["title_description_applied"], true, "{value}");
    assert_eq!(value["meta_sync"]["outcome"], "synced", "{value}");
    assert_eq!(value["metadata_error"], serde_json::Value::Null, "{value}");
    // The final meta write carries the explicit values and
    // keeps the URL the spec sync wrote.
    let meta_puts: Vec<&str> = seen
        .iter()
        .filter(|(method, target, _)| {
            method == "PUT" && target.starts_with("/source/home:test/foo/_meta")
        })
        .map(|(_, _, body)| body.as_str())
        .collect();
    let final_meta = meta_puts.last().expect("a final meta write");
    assert!(
        final_meta.contains("<title>CLI title</title>"),
        "{final_meta}"
    );
    assert!(
        final_meta.contains("<description>CLI description</description>"),
        "{final_meta}"
    );
    assert!(
        final_meta.contains("<url>https://example.com/foo</url>"),
        "{final_meta}"
    );
}

#[test]
fn import_srcpkg_commit_synced_matching_meta_stays_applied() {
    // No explicit overrides and the spec values match the
    // creation values: the sync is a no-op, so the payload
    // reports the matching values as final and applied.
    let spec = "Name: foo\nVersion: 1.0\nRelease: 1\nSummary: Spec summary\nLicense: MIT\nUrl: https://example.com/foo\n\n%description\nSpec description.\n";
    let (dir, srpm, addr, _requests) = import_srcpkg_commit_fixture((200, spec));
    let out = run_import_srcpkg_commit(dir.path(), &srpm, addr, &[]);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["created"], true, "{value}");
    assert_eq!(value["meta_sync"]["outcome"], "synced", "{value}");
    assert_eq!(value["title"], "Spec summary", "{value}");
    assert_eq!(value["description"], "Spec description.", "{value}");
    assert_eq!(value["title_description_applied"], true, "{value}");
}

#[test]
fn import_srcpkg_commit_synced_differing_meta_reports_synced_values() {
    // No explicit overrides and the spec values differ from
    // the SRPM header values the package was created with:
    // the sync overwrites them, so the payload reports the
    // synced values as final and not applied.
    let spec = "Name: foo\nVersion: 1.0\nRelease: 1\nSummary: Other summary\nLicense: MIT\nUrl: https://example.com/foo\n\n%description\nOther description.\n";
    let final_meta = "<package name=\"foo\" project=\"home:test\"><title>Other summary</title><description>Other description.</description><url>https://example.com/foo</url></package>";
    let (dir, srpm, addr, _requests) =
        import_srcpkg_commit_fixture_final_meta((200, spec), (200, final_meta), false);
    let out = run_import_srcpkg_commit(dir.path(), &srpm, addr, &[]);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["created"], true, "{value}");
    assert_eq!(value["meta_sync"]["outcome"], "synced", "{value}");
    assert_eq!(value["title"], "Other summary", "{value}");
    assert_eq!(value["description"], "Other description.", "{value}");
    assert_eq!(value["title_description_applied"], false, "{value}");
}

#[test]
fn import_srcpkg_commit_readback_failure_reports_metadata_error() {
    // The sync lands but reading the final meta back fails:
    // the payload reports null values, not applied, and the
    // readback failure as the metadata error.
    let spec = "Name: foo\nVersion: 1.0\nRelease: 1\nSummary: Spec summary\nLicense: MIT\nUrl: https://example.com/foo\n\n%description\nSpec description.\n";
    let (dir, srpm, addr, _requests) = import_srcpkg_commit_fixture_final_meta(
        (200, spec),
        (500, "<status code=\"error\"/>"),
        false,
    );
    let out = run_import_srcpkg_commit(dir.path(), &srpm, addr, &[]);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["meta_sync"]["outcome"], "synced", "{value}");
    assert_eq!(value["title"], serde_json::Value::Null, "{value}");
    assert_eq!(value["title_description_applied"], false, "{value}");
    assert!(
        value["metadata_error"]
            .as_str()
            .is_some_and(|error| error.contains("reading synced package meta failed")),
        "{value}"
    );
}

#[test]
fn import_srcpkg_existing_package_reports_no_creation_values() {
    // The package already exists and no commit syncs meta:
    // nothing was applied, so the payload reports null
    // title/description rather than the SRPM values.
    let spec = "Name: foo\nVersion: 1.0\nRelease: 1\nSummary: Spec summary\nLicense: MIT\nUrl: https://example.com/foo\n\n%description\nSpec description.\n";
    let (dir, srpm, addr, _requests) = import_srcpkg_commit_fixture_final_meta(
        (200, spec),
        (
            200,
            "<package name=\"foo\" project=\"home:test\"><title>Spec summary</title><description>Spec description.</description></package>",
        ),
        true,
    );
    let out = geectl_isolated(dir.path())
        .current_dir(dir.path())
        .args([
            "import-srcpkg",
            srpm.to_str().unwrap(),
            "--project",
            "home:test",
            "--live",
        ])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["created"], false, "{value}");
    assert_eq!(value["title"], serde_json::Value::Null, "{value}");
    assert_eq!(value["description"], serde_json::Value::Null, "{value}");
    assert_eq!(value["title_description_applied"], false, "{value}");
}

#[test]
fn import_srcpkg_commit_reports_a_failed_meta_sync() {
    // The source commit lands and the meta sync then fails
    // reading the spec back: the import still succeeds, the
    // JSON reports the failed sync, and the creation
    // title/description stand as the final meta.
    let (dir, srpm, addr, requests) =
        import_srcpkg_commit_fixture((500, "<status code=\"error\"/>"));
    let out = run_import_srcpkg_commit(dir.path(), &srpm, addr, &[]);
    let seen: Vec<_> = requests.try_iter().collect();
    assert!(
        out.status.success(),
        "stderr: {} requests: {seen:?}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["created"], true, "{value} requests: {seen:?}");
    assert_eq!(value["committed"], true, "{value}");
    assert_eq!(value["title"], "Spec summary", "{value}");
    assert_eq!(value["description"], "Spec description.", "{value}");
    assert_eq!(value["title_description_applied"], true, "{value}");
    assert_eq!(value["meta_sync"]["outcome"], "failed", "{value}");
    assert_eq!(value["metadata_error"], serde_json::Value::Null, "{value}");
}
