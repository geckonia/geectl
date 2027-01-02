//! Integration tests: the `request` command group as a binary.
//!
//! These run the built binary via `cargo test` (using
//! `CARGO_BIN_EXE_geectl`, set by Cargo for integration tests).
//! Dry-run mutations need no network — the library records
//! the plan before any HTTP — but they do need credentials: the
//! gate resolves the client before planning, so they run fully
//! offline in an isolated environment with credentials configured,
//! except `try-change-state`, whose dry run reads the request back
//! first and so needs credentials and a server. Reads refuse
//! without credentials before any request, with MissingCredentials
//! (exit 51).

// Integration tests drive the binary and the process environment directly,
// outside the library env seam.
#![allow(clippy::disallowed_methods)]
use serde_json::json;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
#[path = "common/mod.rs"]
mod common;

use common::geectl_isolated;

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
            "geectl-cli-request-test-{}-{nanos}-{n}",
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

/// The dry-run payload of a mutation carries a non-empty `plan`:
/// the recorded lines of what the run would have done.
fn assert_plan_non_empty(value: &serde_json::Value) {
    let plan = value["plan"].as_array().expect("payload carries a plan");
    assert!(!plan.is_empty(), "plan must not be empty: {value}");
}

/// The stderr JSON error of a failed run: code and message.
fn error_of(out: &std::process::Output) -> serde_json::Value {
    serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim())
        .expect("stderr is a JSON error")
}

/// One parseable request document for the stub-server test: the
/// library's own fixture shape, so the stub answers what the real
/// server sends.
const REQUEST_STUB_XML: &str = r#"<request creator="creator" id="42">
  <action type="submit">
    <source package="bar" project="foo" rev="1" />
    <target package="bar" project="foobar" />
  </action>
  <action type="delete">
    <target project="deleteme" />
  </action>
  <state name="accepted" when="2010-12-27T01:36:29" who="user1" />
  <history when="2010-12-13T13:02:03" who="creator">
    <description>Create Request</description>
    <comment>foobar</comment>
  </history>
  <title>title of the request</title>
  <description>this is a
very long
description</description>
</request>"#;

/// The same request in `review` state: the dry-run read finds it
/// movable, so the change would happen.
const REQUEST_STUB_XML_REVIEW: &str = r#"<request creator="creator" id="42">
  <action type="submit">
    <source package="bar" project="foo" rev="1" />
    <target package="bar" project="foobar" />
  </action>
  <action type="delete">
    <target project="deleteme" />
  </action>
  <state name="review" when="2010-12-27T01:36:29" who="user1" />
  <history when="2010-12-13T13:02:03" who="creator">
    <description>Create Request</description>
    <comment>foobar</comment>
  </history>
  <title>title of the request</title>
  <description>this is a
very long
description</description>
</request>"#;

/// A one-shot stub OBS server: accepts a single connection, records
/// the request target, and answers with the given XML body.
fn stub_obs_server(body: &str) -> (u16, std::sync::mpsc::Receiver<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind the stub server");
    let port = listener.local_addr().expect("stub address").port();
    let (tx, rx) = std::sync::mpsc::channel();
    let body = body.to_string();
    std::thread::spawn(move || {
        let Ok((mut stream, _)) = listener.accept() else {
            return;
        };
        let mut request = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            match stream.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    request.extend_from_slice(&buf[..n]);
                    if request.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        let text = String::from_utf8_lossy(&request).to_string();
        let target = text
            .lines()
            .next()
            .unwrap_or("")
            .split_whitespace()
            .nth(1)
            .unwrap_or("")
            .to_string();
        let _ = tx.send(target);
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let _ = stream.write_all(response.as_bytes());
        let _ = stream.flush();
    });
    (port, rx)
}

/// Percent-decode a URL target (`%XX` and `+` as space).
fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
                if let Ok(byte) = u8::from_str_radix(hex, 16) {
                    out.push(byte);
                    i += 3;
                    continue;
                }
                out.push(bytes[i]);
                i += 1;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).to_string()
}

#[test]
fn request_help_lists_the_subcommands() {
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["request", "--help"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    for command in [
        "show",
        "log",
        "search",
        "list",
        "forward-check",
        "diff",
        "list-comments",
        "accept",
        "decline",
        "revoke",
        "change-state",
        "try-change-state",
        "add-review",
        "change-review-state",
        "add-comment",
        "file",
        "refile",
        "supersede",
        "file-change-devel",
        "file-delete",
        "file-maintenance-incident",
        "refile-maintenance-incident",
    ] {
        assert!(text.contains(command), "help names {command}");
    }
}

#[test]
fn request_show_without_credentials_fails_with_missing_credentials_error() {
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["request", "show", "42"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(51));
    assert!(String::from_utf8_lossy(&out.stdout).is_empty());
    assert_eq!(error_of(&out)["error"]["code"], "missing_credentials");
}

#[test]
fn request_search_without_credentials_fails_with_missing_credentials_error() {
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["request", "search", "--creator", "alice"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(51));
    assert_eq!(error_of(&out)["error"]["code"], "missing_credentials");
}

#[test]
fn request_search_with_reviewer_without_credentials_fails_with_missing_credentials_error() {
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["request", "search", "--reviewer", "alice"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(51));
    assert_eq!(error_of(&out)["error"]["code"], "missing_credentials");
}

#[test]
fn request_list_without_credentials_fails_with_missing_credentials_error() {
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["request", "list"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(51));
    assert_eq!(error_of(&out)["error"]["code"], "missing_credentials");
}

#[test]
fn request_list_with_project_without_credentials_fails_with_missing_credentials_error() {
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["request", "list", "--project", "openSUSE:Factory"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(51));
    assert_eq!(error_of(&out)["error"]["code"], "missing_credentials");
}

#[test]
fn request_list_with_package_without_project_fails_closed_without_credentials() {
    // Auth precedes validation: `--package` names a package
    // inside a project, so it is refused after the client
    // resolves — closed (51) with no credentials configured,
    // and as InvalidInput once they resolve.
    let dir = TempDir::new();
    let args = ["request", "list", "--package", "foo"];
    let out = geectl_isolated(&dir).args(args).output().unwrap();
    assert_eq!(out.status.code(), Some(51));
    assert_eq!(error_of(&out)["error"]["code"], "missing_credentials");
    let out = geectl_isolated(&dir)
        .args(args)
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(error_of(&out)["error"]["code"], "invalid_input");
}

#[test]
fn request_list_with_invalid_since_fails_closed_without_credentials() {
    // Auth precedes validation: the date validates while the
    // search builds after the client resolves, so a bad date
    // fails closed (51) with no credentials configured, and as
    // InvalidInput once they resolve.
    let dir = TempDir::new();
    let args = ["request", "list", "--since", "garbage"];
    let out = geectl_isolated(&dir).args(args).output().unwrap();
    assert_eq!(out.status.code(), Some(51));
    assert_eq!(error_of(&out)["error"]["code"], "missing_credentials");
    let out = geectl_isolated(&dir)
        .args(args)
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(error_of(&out)["error"]["code"], "invalid_input");
}

#[test]
fn request_list_with_zero_limit_fails_closed_without_credentials() {
    // Auth precedes validation: the limit validates while the
    // search builds after the client resolves, so a zero limit
    // fails closed (51) with no credentials configured, and as
    // InvalidInput once they resolve.
    let dir = TempDir::new();
    let args = ["request", "list", "--limit", "0"];
    let out = geectl_isolated(&dir).args(args).output().unwrap();
    assert_eq!(out.status.code(), Some(51));
    assert_eq!(error_of(&out)["error"]["code"], "missing_credentials");
    let out = geectl_isolated(&dir)
        .args(args)
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(error_of(&out)["error"]["code"], "invalid_input");
}

#[test]
fn request_forward_check_without_pair_or_mine_or_batch_fails() {
    // Auth precedes validation: no pair and no --mine and no
    // --batch fails closed (51) with no credentials configured,
    // and as InvalidInput once they resolve.
    let dir = TempDir::new();
    let args = ["request", "forward-check"];
    let out = geectl_isolated(&dir).args(args).output().unwrap();
    assert_eq!(out.status.code(), Some(51));
    assert_eq!(error_of(&out)["error"]["code"], "missing_credentials");
    let out = geectl_isolated(&dir)
        .args(args)
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(error_of(&out)["error"]["code"], "invalid_input");
}

#[test]
fn request_forward_check_with_mine_and_pair_fails() {
    // Auth precedes validation: --mine with a pair fails closed
    // (51) with no credentials configured, and as InvalidInput
    // once they resolve.
    let dir = TempDir::new();
    let args = [
        "request",
        "forward-check",
        "devel:Tools",
        "python-foo",
        "--mine",
    ];
    let out = geectl_isolated(&dir).args(args).output().unwrap();
    assert_eq!(out.status.code(), Some(51));
    assert_eq!(error_of(&out)["error"]["code"], "missing_credentials");
    let out = geectl_isolated(&dir)
        .args(args)
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(error_of(&out)["error"]["code"], "invalid_input");
}

#[test]
fn request_forward_check_with_since_without_mine_fails() {
    // Auth precedes validation: --since without --mine fails
    // closed (51) with no credentials configured, and as
    // InvalidInput once they resolve.
    let dir = TempDir::new();
    let args = [
        "request",
        "forward-check",
        "devel:Tools",
        "python-foo",
        "--since",
        "2026-11-01",
    ];
    let out = geectl_isolated(&dir).args(args).output().unwrap();
    assert_eq!(out.status.code(), Some(51));
    assert_eq!(error_of(&out)["error"]["code"], "missing_credentials");
    let out = geectl_isolated(&dir)
        .args(args)
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(error_of(&out)["error"]["code"], "invalid_input");
}

#[test]
fn request_forward_check_with_invalid_since_with_mine_fails() {
    // Auth precedes validation: a bad --since fails closed (51)
    // with no credentials configured, and as InvalidInput once
    // they resolve.
    let dir = TempDir::new();
    let args = ["request", "forward-check", "--mine", "--since", "garbage"];
    let out = geectl_isolated(&dir).args(args).output().unwrap();
    assert_eq!(out.status.code(), Some(51));
    assert_eq!(error_of(&out)["error"]["code"], "missing_credentials");
    let out = geectl_isolated(&dir)
        .args(args)
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(error_of(&out)["error"]["code"], "invalid_input");
}

#[test]
fn request_forward_check_with_invalid_deadline_secs_fails() {
    // A non-numeric value fails parsing before any check. A
    // numeric value past the seven-day bound reaches the
    // dispatch check, which runs after the client resolves:
    // missing credentials take precedence (51), and with
    // credentials the bound refuses as InvalidInput naming the
    // flag, before any lookup. Zero stays valid for this
    // deadline (covered end to end by
    // `request_forward_check_zero_deadline_exits_48` in cli.rs).
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "request",
            "forward-check",
            "--mine",
            "--deadline-secs",
            "abc",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(error_of(&out)["error"]["code"], "invalid_input");
    let args = [
        "request",
        "forward-check",
        "--mine",
        "--deadline-secs",
        "604801",
    ];
    let out = geectl_isolated(&dir).args(args).output().unwrap();
    assert_eq!(out.status.code(), Some(51));
    assert_eq!(error_of(&out)["error"]["code"], "missing_credentials");
    let out = geectl_isolated(&dir)
        .args(args)
        .env("GEECTL_OBS_URL", "http://127.0.0.1:9")
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(error_of(&out)["error"]["code"], "invalid_input");
    assert!(
        String::from_utf8_lossy(&out.stderr)
            .contains("--deadline-secs must be between 0 and 604800 seconds (got 604801)"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn request_forward_check_with_missing_batch_fails() {
    // Auth precedes validation: a missing batch file fails closed
    // (51) with no credentials configured, and as InvalidInput
    // once they resolve.
    let dir = TempDir::new();
    let args = [
        "request",
        "forward-check",
        "--batch",
        "/nonexistent/batch.txt",
    ];
    let out = geectl_isolated(&dir).args(args).output().unwrap();
    assert_eq!(out.status.code(), Some(51));
    assert_eq!(error_of(&out)["error"]["code"], "missing_credentials");
    let out = geectl_isolated(&dir)
        .args(args)
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(error_of(&out)["error"]["code"], "invalid_input");
}

#[test]
fn request_forward_check_with_pair_without_credentials_fails_with_config_error() {
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["request", "forward-check", "devel:Tools", "python-foo"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(51));
    assert_eq!(error_of(&out)["error"]["code"], "missing_credentials");
}

#[test]
fn request_forward_check_with_mine_without_credentials_fails_with_config_error() {
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["request", "forward-check", "--mine"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(51));
    assert_eq!(error_of(&out)["error"]["code"], "missing_credentials");
}

#[test]
fn request_forward_check_with_batch_line_naming_two_packages_fails() {
    // Auth precedes validation: more than one package on a batch
    // line fails closed (51) with no credentials configured, and
    // as InvalidInput naming the file and line once they resolve.
    let dir = TempDir::new();
    let batch = dir.0.join("batch.txt");
    fs::write(&batch, "devel:Tools python-foo other\n").expect("write the batch file");
    let out = geectl_isolated(&dir)
        .args(["request", "forward-check", "--batch"])
        .arg(&batch)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(51));
    assert_eq!(error_of(&out)["error"]["code"], "missing_credentials");
    let out = geectl_isolated(&dir)
        .args(["request", "forward-check", "--batch"])
        .arg(&batch)
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(error_of(&out)["error"]["code"], "invalid_input");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("batch.txt:1:"),
        "stderr names the batch line: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn request_forward_check_with_empty_batch_fails() {
    // Auth precedes validation: an empty batch fails closed (51)
    // with no credentials configured, and as InvalidInput once
    // they resolve.
    let dir = TempDir::new();
    let batch = dir.0.join("batch.txt");
    fs::write(&batch, "# only a comment\n\n").expect("write the batch file");
    let out = geectl_isolated(&dir)
        .args(["request", "forward-check", "--batch"])
        .arg(&batch)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(51));
    assert_eq!(error_of(&out)["error"]["code"], "missing_credentials");
    let out = geectl_isolated(&dir)
        .args(["request", "forward-check", "--batch"])
        .arg(&batch)
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(error_of(&out)["error"]["code"], "invalid_input");
}

#[test]
fn request_forward_check_with_slash_pair_batch_without_credentials_fails_with_config_error() {
    // A prj/pkg batch line parses, then the credential gate fires.
    let dir = TempDir::new();
    let batch = dir.0.join("batch.txt");
    fs::write(&batch, "devel:Tools/python-foo\n").expect("write the batch file");
    let out = geectl_isolated(&dir)
        .args(["request", "forward-check", "--batch"])
        .arg(&batch)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(51));
    assert_eq!(error_of(&out)["error"]["code"], "missing_credentials");
}

#[test]
fn request_forward_check_with_slash_pair_without_credentials_fails_with_config_error() {
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["request", "forward-check", "devel:Tools/python-foo"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(51));
    assert_eq!(error_of(&out)["error"]["code"], "missing_credentials");
}

#[test]
fn request_forward_check_with_mine_and_batch_fails() {
    // Auth precedes validation: --mine with --batch fails closed
    // (51) with no credentials configured, and as InvalidInput
    // once they resolve.
    let dir = TempDir::new();
    let batch = dir.0.join("batch.txt");
    fs::write(&batch, "devel:Tools python-foo\n").expect("write the batch file");
    let out = geectl_isolated(&dir)
        .args(["request", "forward-check", "--mine", "--batch"])
        .arg(&batch)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(51));
    assert_eq!(error_of(&out)["error"]["code"], "missing_credentials");
    let out = geectl_isolated(&dir)
        .args(["request", "forward-check", "--mine", "--batch"])
        .arg(&batch)
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(error_of(&out)["error"]["code"], "invalid_input");
}

#[test]
fn request_forward_check_with_user_without_credentials_fails_with_missing_credentials_error() {
    // Missing credentials is global, not per-package: the
    // pair path fails exit 51 like --mine, instead of degrading
    // to an UNKNOWN row with exit 0.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "request",
            "forward-check",
            "devel:Tools",
            "python-foo",
            "--user",
            "alice",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(51));
    assert_eq!(error_of(&out)["error"]["code"], "missing_credentials");
}

#[test]
fn request_forward_check_with_batch_without_credentials_fails_with_config_error() {
    // The batch parses after the client resolves, so a good
    // batch file reaches the credential gate and fails closed
    // 51 without credentials.
    let dir = TempDir::new();
    let batch = dir.0.join("batch.txt");
    fs::write(&batch, "devel:Tools python-foo\n").expect("write the batch file");
    let out = geectl_isolated(&dir)
        .args(["request", "forward-check", "--batch"])
        .arg(&batch)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(51));
    assert_eq!(error_of(&out)["error"]["code"], "missing_credentials");
}

#[test]
fn request_list_against_a_stub_server_lists_with_the_open_states() {
    // The leaf runs the search end to end: the stub records the
    // match the leaf sent, so the test pins the default states
    // (new, review) in the request itself, not only in the helper.
    // The stub returns its canned collection without filtering, so
    // the payload assertions pin the shape (id, count), while the
    // state assertion reads the sent match.
    let collection = format!("<collection matches=\"1\">\n{REQUEST_STUB_XML}\n</collection>");
    let (port, target_rx) = stub_obs_server(&collection);
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .env("GEECTL_OBS_URL", format!("http://127.0.0.1:{port}"))
        .env("GEECTL_OBS_USERNAME", "tester")
        .env("GEECTL_OBS_PASSWORD", "secret")
        .args(["request", "list"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let payload: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).expect("stdout is JSON");
    assert_eq!(payload["count"], 1);
    assert_eq!(payload["requests"][0]["id"], 42);
    let target = target_rx
        .recv_timeout(std::time::Duration::from_secs(10))
        .expect("the stub saw the search request");
    let query = percent_decode(&target);
    assert!(
        query.contains("state[@name='new' or @name='review']"),
        "list sends the open states: {query}"
    );
    assert!(
        !query.contains("declined"),
        "list does not send declined: {query}"
    );
}

#[test]
fn request_accept_with_global_live_reaches_the_handler() {
    // `--live` is global now: given before the subcommand, it must
    // reach the handler as live, so the run resolves credentials up
    // front and fails with ConfigError when none are configured —
    // instead of printing a dry-run plan.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["--live", "request", "accept", "42"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(51));
    assert!(String::from_utf8_lossy(&out.stdout).is_empty());
    assert_eq!(error_of(&out)["error"]["code"], "missing_credentials");
}

#[test]
fn request_accept_with_global_live_after_the_leaf_reaches_the_handler() {
    // A global flag is accepted at any level, including after the
    // leaf — the same live run, the same ConfigError.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["request", "accept", "42", "--live"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(51));
    assert!(String::from_utf8_lossy(&out.stdout).is_empty());
    assert_eq!(error_of(&out)["error"]["code"], "missing_credentials");
}

#[test]
fn request_accept_dry_run_prints_plan_and_changes_nothing() {
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["request", "accept", "42", "--comment", "looks good"])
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
    assert_eq!(value["id"], json!(42));
    assert_eq!(value["state"], "accepted");
    assert_eq!(value["dry_run"], true);
    assert_plan_non_empty(&value);
    assert!(
        value["plan"].as_array().unwrap().iter().any(|line| line
            .as_str()
            .unwrap_or("")
            .contains("[dry-run] would: forward request 42 after accept")),
        "plan: {}",
        value["plan"]
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("[dry-run]"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn request_accept_dry_run_text_renders_the_plan() {
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["--format", "text", "request", "accept", "42"])
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "dry-run: would change request 42 to accepted; branch cleanup not run; would forward after accept"
    );
}

#[test]
fn request_accept_dry_run_forward_message_names_the_changes_entry() {
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["request", "accept", "42", "-m", "- custom entry"])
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
    assert!(
        value["plan"].as_array().unwrap().iter().any(|line| line
            .as_str()
            .unwrap_or("")
            .contains("[dry-run] would: forward request 42 after accept with changes entry: - custom entry")),
        "plan: {}",
        value["plan"]
    );
}

#[test]
fn request_accept_dry_run_text_forward_message_names_the_changes_entry() {
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "--format",
            "text",
            "request",
            "accept",
            "42",
            "-m",
            "- custom entry",
        ])
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "dry-run: would change request 42 to accepted; branch cleanup not run; would forward after accept with changes entry: - custom entry"
    );
}
#[test]
fn request_accept_dry_run_with_no_forward_omits_the_forward() {
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "--format",
            "text",
            "request",
            "accept",
            "42",
            "--no-forward",
        ])
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "dry-run: would change request 42 to accepted; branch cleanup not run"
    );
}

#[test]
fn request_change_state_rejects_a_final_state() {
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["request", "change-state", "42", "superseded"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(error_of(&out)["error"]["code"], "invalid_input");
}

#[test]
fn request_file_dry_run_returns_a_null_id() {
    // A dry-run filing verifies the devel target first, so the
    // stub answers the Factory meta read recording the target as
    // the devel, and credentials are configured for the read.
    let (obs_addr, _seen) = serve_routes(vec![(
        "/source/openSUSE:Factory/foo/_meta".to_string(),
        "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:languages:python\" package=\"foo\"/></package>"
            .to_string(),
    ),
    (
        "/search/request".to_string(),
        "<collection matches=\"0\"></collection>".to_string(),
    ),
    ]);
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "request",
            "file",
            "--source-project",
            "home:scarabeus_iv:branches:devel:languages:python",
            "--source-package",
            "foo",
            "--target-project",
            "devel:languages:python",
            "--target-package",
            "foo",
            "--description",
            "Submit foo",
            "--changes-entry",
            "- Fix CVE-2026-12345.",
            "--cve",
            "CVE-2026-12345",
        ])
        .env("GEECTL_OBS_URL", format!("http://{obs_addr}"))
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
    assert_eq!(value["id"], serde_json::Value::Null);
    assert_eq!(value["dry_run"], true);
    assert_plan_non_empty(&value);
    assert_eq!(
        value["source_project"],
        "home:scarabeus_iv:branches:devel:languages:python"
    );
    assert_eq!(value["target_project"], "devel:languages:python");
    assert_eq!(value["description"], "Submit foo");
    assert_eq!(value["changes_entry"], "- Fix CVE-2026-12345.");
    assert_eq!(value["cve"], json!(["CVE-2026-12345"]));
    assert_eq!(value["without_cleanup"], false);
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("[dry-run]"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// A dry-run `request file` to a devel target whose Factory package
/// records no devel project files nothing: the dedicated field stays
/// null and the remedy rides the plan, in both the JSON payload and
/// the text — the command records the target, not the source, as the
/// devel of the Factory package.
#[test]
fn request_file_dry_run_devel_target_without_recorded_devel_names_the_command_in_the_plan() {
    let (obs_addr, _seen) = serve_routes(vec![
        (
            "/search/package".to_string(),
            "<collection matches=\"0\"></collection>".to_string(),
        ),
        (
            "/source/openSUSE:Factory/foo/_meta".to_string(),
            "<package name=\"foo\" project=\"openSUSE:Factory\"></package>".to_string(),
        ),
        (
            "/source/devel:languages:python/foo/_meta".to_string(),
            "<package name=\"foo\" project=\"devel:languages:python\"></package>".to_string(),
        ),
        (
            "/search/request".to_string(),
            "<collection matches=\"0\"></collection>".to_string(),
        ),
    ]);
    let dir = TempDir::new();
    let file_args = [
        "request",
        "file",
        "--source-project",
        "home:scarabeus_iv:branches:devel:languages:python",
        "--source-package",
        "foo",
        "--target-project",
        "devel:languages:python",
        "--target-package",
        "foo",
        "--description",
        "Submit foo",
        "--changes-entry",
        "- Fix CVE-2026-12345.",
        "--cve",
        "CVE-2026-12345",
    ];
    let out = geectl_isolated(&dir)
        .args(file_args)
        .env("GEECTL_OBS_URL", format!("http://{obs_addr}"))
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
    assert_eq!(value["id"], serde_json::Value::Null);
    assert_eq!(value["dry_run"], true);
    assert_eq!(
        value["no_recorded_devel_remediation"],
        serde_json::Value::Null
    );
    let plan = value["plan"].as_array().expect("payload carries a plan");
    assert!(
        plan.iter().any(|line| line.as_str()
            == Some("[dry-run] no openSUSE:Factory package records devel devel:languages:python/foo: submission from home:scarabeus_iv:branches:devel:languages:python/foo to devel:languages:python/foo proceeds without Factory-record verification")),
        "plan: {plan:?}"
    );
    assert!(
        plan.iter().any(|line| line.as_str()
            == Some("[dry-run] remediation: name the intended openSUSE:Factory package explicitly, or record devel:languages:python/foo as its devel project first")),
        "plan: {plan:?}"
    );
    // Text mode carries the same command as its own line.
    let out = geectl_isolated(&dir)
        .args(["--format", "text"])
        .args(file_args)
        .env("GEECTL_OBS_URL", format!("http://{obs_addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "s3cr3t")
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "dry-run: would file request for home:scarabeus_iv:branches:devel:languages:python/foo to devel:languages:python/foo (CVE-2026-12345)\nremediation: name the intended openSUSE:Factory package explicitly, or record devel:languages:python/foo as its devel project first"
    );
}

/// A dry-run `request file-multi-action` whose submit action
/// targets a devel project the Factory package does not record
/// files nothing: the dedicated field stays empty, and the remedy
/// rides both the JSON plan and the text, as on `request file`.
#[test]
fn request_file_multi_action_dry_run_names_no_devel_remediation_in_text_and_plan() {
    let (obs_addr, _seen) = serve_routes(vec![
        (
            "/search/package".to_string(),
            "<collection matches=\"0\"></collection>".to_string(),
        ),
        (
            "/source/openSUSE:Factory/foo/_meta".to_string(),
            "<package name=\"foo\" project=\"openSUSE:Factory\"></package>".to_string(),
        ),
        (
            "/source/devel:languages:python/foo/_meta".to_string(),
            "<package name=\"foo\" project=\"devel:languages:python\"></package>".to_string(),
        ),
        (
            "/search/request".to_string(),
            "<collection matches=\"0\"></collection>".to_string(),
        ),
    ]);
    let dir = TempDir::new();
    let multi_args = [
        "request",
        "file-multi-action",
        "--description",
        "Submit foo",
        "--action-json",
        r#"{"type":"submit","source_project":"home:alice:branches:devel:languages:python","source_package":"foo","target_project":"devel:languages:python","target_package":"foo","changes_entry":"- Fix CVE-2026-12345.\n","cves":["CVE-2026-12345"]}"#,
        "--action-json",
        r#"{"type":"add_role","target_project":"devel:languages:python","target_package":"foo","person":{"name":"alice","role":"maintainer"}}"#,
    ];
    let out = geectl_isolated(&dir)
        .args(multi_args)
        .env("GEECTL_OBS_URL", format!("http://{obs_addr}"))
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
    assert_eq!(value["id"], serde_json::Value::Null);
    assert_eq!(value["dry_run"], true);
    assert_eq!(value["no_recorded_devel_remediations"], json!([]));
    let plan = value["plan"].as_array().expect("payload carries a plan");
    assert!(
        plan.iter().any(|line| line.as_str()
            == Some("[dry-run] remediation: name the intended openSUSE:Factory package explicitly, or record devel:languages:python/foo as its devel project first")),
        "plan: {plan:?}"
    );
    // Text mode carries the same command as its own line.
    let out = geectl_isolated(&dir)
        .args(["--format", "text"])
        .args(multi_args)
        .env("GEECTL_OBS_URL", format!("http://{obs_addr}"))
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
        String::from_utf8_lossy(&out.stdout).trim(),
        "dry-run: would file multi-action request with 2 actions\naction 1: submit home:alice:branches:devel:languages:python/foo -> devel:languages:python/foo\naction 2: add_role person alice as maintainer on devel:languages:python/foo\nremediation: name the intended openSUSE:Factory package explicitly, or record devel:languages:python/foo as its devel project first"
    );
}

/// A dry-run `request file` with `--also-submit-json` files the
/// primary pair and the extra pair as ONE multi-action request:
/// the payload carries both submit actions, and the plan names
/// the multi-action filing, so lockstep packages stage together
/// instead of splitting across requests. The extra pair names
/// no target: its recorded devel pair resolves, rename
/// included, like the primary pair's would. A `refile` with the
/// flag refuses: it supersedes one named request with one pair.
#[test]
fn request_file_also_submit_dry_run_files_one_multi_action_request() {
    let (obs_addr, _seen) = serve_routes(vec![
        (
            "/search/package".to_string(),
            "<collection matches=\"0\"></collection>".to_string(),
        ),
        (
            "/source/openSUSE:Factory/foo/_meta".to_string(),
            "<package name=\"foo\" project=\"openSUSE:Factory\"></package>".to_string(),
        ),
        (
            "/source/openSUSE:Factory/bar/_meta".to_string(),
            "<package name=\"bar\" project=\"openSUSE:Factory\"><devel project=\"devel:languages:python\" package=\"python-bar\"/></package>".to_string(),
        ),
        (
            "/source/openSUSE:Factory/python-bar/_meta".to_string(),
            "<package name=\"python-bar\" project=\"openSUSE:Factory\"></package>".to_string(),
        ),
        (
            "/search/request".to_string(),
            "<collection matches=\"0\"></collection>".to_string(),
        ),
    ]);
    let dir = TempDir::new();
    let file_args = [
        "request",
        "file",
        "--source-project",
        "home:alice:branches:devel:languages:python",
        "--source-package",
        "foo",
        "--target-project",
        "devel:languages:python",
        "--target-package",
        "foo",
        "--description",
        "Update foo and bar",
        "--changes-entry",
        "- Update foo.\n",
        "--also-submit-json",
        r#"{"source_project":"home:alice:branches:devel:languages:python","source_package":"bar","changes_entry":"- Update bar.\n"}"#,
    ];
    let out = geectl_isolated(&dir)
        .args(file_args)
        .env("GEECTL_OBS_URL", format!("http://{obs_addr}"))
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
    assert_eq!(value["id"], serde_json::Value::Null);
    assert_eq!(value["dry_run"], true);
    let actions = value["actions"]
        .as_array()
        .expect("payload carries actions");
    assert_eq!(actions.len(), 2, "{value}");
    assert_eq!(actions[0]["type"], "submit");
    assert_eq!(actions[0]["source_package"], "foo");
    assert_eq!(actions[1]["type"], "submit");
    assert_eq!(actions[1]["source_package"], "bar");
    assert_eq!(actions[1]["target_project"], "devel:languages:python");
    // The extra pair named no target: the recorded devel pair
    // stands, rename included.
    assert_eq!(actions[1]["target_package"], "python-bar");
    let plan = value["plan"].as_array().expect("payload carries a plan");
    assert!(
        plan.iter().any(|line| line
            .as_str()
            .is_some_and(|line| line.contains("file multi-action request with 2 actions"))),
        "plan: {plan:?}"
    );
    // Text mode names both pairs.
    let out = geectl_isolated(&dir)
        .args(["--format", "text"])
        .args(file_args)
        .env("GEECTL_OBS_URL", format!("http://{obs_addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "s3cr3t")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.contains("dry-run: would file multi-action request with 2 actions"),
        "{text}"
    );
    assert!(text.contains("action 2: submit"), "{text}");
    // A refile refuses the extra pairs instead of dropping the
    // supersede.
    let mut refile_args = file_args.to_vec();
    refile_args[1] = "refile";
    refile_args.extend(["--supersede", "42"]);
    let out = geectl_isolated(&dir)
        .args(&refile_args)
        .env("GEECTL_OBS_URL", format!("http://{obs_addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "s3cr3t")
        .output()
        .unwrap();
    assert!(!out.status.success());
    let error = error_of(&out);
    assert!(
        error["error"]["context"]
            .as_str()
            .is_some_and(|message| message.contains("refile files one submit pair")),
        "{error}"
    );
}

/// A routing stub HTTP server: answers each request with the body
/// of the first route whose needle the request target contains,
/// recording every request target. Unmatched requests get a 404, so
/// an unexpected request fails the test loudly instead of passing
/// silently — except project-meta reads, which answer a plain
/// project with the factory-maintainers group as maintainer, and
/// `OSRT:Config` reads, which answer the empty `<attributes/>`
/// document a config-less project returns, unless a route names
/// either read explicitly. The thread is not joined: if the binary never connects,
/// the test fails on its own assertion and the thread dies with the
/// test process.
fn serve_routes(
    routes: Vec<(String, String)>,
) -> (
    std::net::SocketAddr,
    std::sync::Arc<std::sync::Mutex<Vec<String>>>,
) {
    use std::io::Write;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen_in_thread = std::sync::Arc::clone(&seen);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else {
                continue;
            };
            let request = read_request(&mut stream);
            let text = String::from_utf8_lossy(&request).into_owned();
            let target = text
                .lines()
                .next()
                .unwrap_or("")
                .split_whitespace()
                .nth(1)
                .unwrap_or("")
                .to_string();
            seen_in_thread.lock().unwrap().push(target.clone());
            let body = routes
                .iter()
                .find(|(needle, _)| target.contains(needle.as_str()))
                .map(|(_, body)| body.clone())
                .or_else(|| {
                    // OSRT:Config reads the routes do not name:
                    // the empty attributes document a project
                    // carrying no config returns, so the routing
                    // defaults stand as they do live.
                    if target.ends_with("/_attribute/OSRT:Config") {
                        return Some("<attributes/>\n".to_string());
                    }
                    // Project-meta reads the routes do not name: a
                    // plain project with the factory-maintainers
                    // group as maintainer and no scmsync.
                    let project = target
                        .strip_prefix("/source/")
                        .and_then(|rest| rest.strip_suffix("/_meta"))
                        .filter(|middle| !middle.contains('/'))?;
                    Some(format!(
                        "<project name=\"{project}\"><title>{project}</title><group groupid=\"factory-maintainers\" role=\"maintainer\"/></project>"
                    ))
                });
            let (status, body) = match body {
                Some(body) => ("200 OK", body),
                None => ("404 Not Found", "<status code=\"not_found\" />".to_string()),
            };
            let response = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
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

/// The `science/gsl` obsinfo body, shaped like the live file.
fn gsl_obsinfo(commit: &str) -> String {
    format!(
        "mtime: 1774534342\ncommit: {commit}\nurl: https://src.opensuse.org/adamm/gsl.git\nrevision: factory\n"
    )
}

/// The `science/gsl` obsinfo commit; the branch-head answer
/// for the current-source test.
const CLI_GSL_HEAD: &str = "2ec4b574be01c905f83a91b026682b839cfce0521a5b24d164c818d54d0880ec";
/// A different commit: the branch-head answer for the stale test.
const CLI_OTHER_HEAD: &str = "abcdef1234567890abcdef1234567890abcdef12";

/// The `request file --live` arguments for the git-backed
/// `science/gsl` source. The source is not a home project, so the
/// filing opts out of cleanup: the freshness checks, not the
/// source-update value, are what these tests exercise.
fn gsl_file_args() -> Vec<&'static str> {
    vec![
        "--live",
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
    ]
}

/// A live `request file` from a stale git-backed source refuses
/// before filing: the OBS side lags the git head, so no submit
/// request is created. The Gitea stub answers the branch head; the
/// OBS stub answers the source meta and the obsinfo.
#[test]
fn request_file_live_stale_git_backed_source_refuses() {
    let (gitea_addr, gitea_seen) = serve_routes(vec![(
        "/api/v1/repos/adamm/gsl/branches/factory".to_string(),
        format!(
            r#"{{"name": "factory", "commit": {{"id": "{CLI_OTHER_HEAD}", "message": "OBS bridge sync"}}, "protected": false}}"#
        ),
    )]);
    let (obs_addr, obs_seen) = serve_routes(vec![
        (
            "/search/package".to_string(),
            "<collection matches=\"0\"></collection>".to_string(),
        ),
        (
            "/source/science/gsl/_meta".to_string(),
            format!(
                "<package name=\"gsl\" project=\"science\"><scmsync>http://{gitea_addr}/adamm/gsl.git#factory</scmsync></package>"
            ),
        ),
        (
            "/source/science/gsl/_scmsync.obsinfo".to_string(),
            gsl_obsinfo(CLI_GSL_HEAD),
        ),
        (
            "/source/devel:languages:python/_meta".to_string(),
            "<project name=\"devel:languages:python\"><title>Python</title></project>".to_string(),
        ),
        (
            "/search/request".to_string(),
            "<collection matches=\"0\"></collection>".to_string(),
        ),
        (
            "/request?cmd=create&addrevision=1".to_string(),
            "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>".to_string(),
        ),
    ]);
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(gsl_file_args())
        .env("GEECTL_OBS_URL", format!("http://{obs_addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "s3cr3t")
        .env("GEECTL_GITEA_URL", format!("http://{gitea_addr}"))
        .env("GEECTL_GITEA_TOKEN", "test-token")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let err = error_of(&out);
    assert_eq!(err["error"]["code"], "invalid_input");
    assert!(
        err["error"]["context"]
            .as_str()
            .unwrap()
            .contains("refusing to submit science/gsl"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        err["error"]["context"]
            .as_str()
            .unwrap()
            .contains("has not synced the git head yet"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    // The branch head was read, but nothing was filed: no create
    // POST reached the OBS stub.
    assert!(
        gitea_seen
            .lock()
            .unwrap()
            .iter()
            .any(|t| t.contains("/api/v1/repos/adamm/gsl/branches/factory")),
        "gitea requests: {:?}",
        gitea_seen.lock().unwrap()
    );
    assert!(
        !obs_seen
            .lock()
            .unwrap()
            .iter()
            .any(|t| t.contains("cmd=create")),
        "obs requests: {:?}",
        obs_seen.lock().unwrap()
    );
}

/// A live `request file` from a current git-backed source files:
/// the OBS side carries the git head, so the submit request is
/// created.
#[test]
fn request_file_live_current_git_backed_source_files() {
    let (gitea_addr, _) = serve_routes(vec![(
        "/api/v1/repos/adamm/gsl/branches/factory".to_string(),
        format!(
            r#"{{"name": "factory", "commit": {{"id": "{CLI_GSL_HEAD}", "message": "OBS bridge sync"}}, "protected": false}}"#
        ),
    )]);
    let (obs_addr, obs_seen) = serve_routes(vec![
        (
            "/search/package".to_string(),
            "<collection matches=\"0\"></collection>".to_string(),
        ),
        (
            "/source/science/gsl/_meta".to_string(),
            format!(
                "<package name=\"gsl\" project=\"science\"><scmsync>http://{gitea_addr}/adamm/gsl.git#factory</scmsync></package>"
            ),
        ),
        (
            "/source/science/gsl/_scmsync.obsinfo".to_string(),
            gsl_obsinfo(CLI_GSL_HEAD),
        ),
        (
            "/source/devel:languages:python/_meta".to_string(),
            "<project name=\"devel:languages:python\"><title>Python</title></project>".to_string(),
        ),
        (
            "/source/science/gsl/gsl.spec".to_string(),
            "Name: gsl\nVersion: 2.0\n".to_string(),
        ),
        (
            "/source/devel:languages:python/gsl/gsl.spec".to_string(),
            "Name: gsl\nVersion: 1.0\n".to_string(),
        ),
        (
            "/search/request".to_string(),
            "<collection matches=\"0\"></collection>".to_string(),
        ),
        (
            "/request?cmd=create&addrevision=1".to_string(),
            "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>".to_string(),
        ),
    ]);
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(gsl_file_args())
        .env("GEECTL_OBS_URL", format!("http://{obs_addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "s3cr3t")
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
    assert_eq!(value["id"], json!(1400001));
    assert_eq!(value["dry_run"], false);
    assert!(
        obs_seen
            .lock()
            .unwrap()
            .iter()
            .any(|t| t.contains("cmd=create")),
        "obs requests: {:?}",
        obs_seen.lock().unwrap()
    );
}

/// A live `request file` refuses when the filed version is older
/// than the target's: the source carries 1.0, the target 2.0, so
/// no submit request is created.
#[test]
fn request_file_live_version_downgrade_refuses() {
    let (gitea_addr, _) = serve_routes(vec![(
        "/api/v1/repos/adamm/gsl/branches/factory".to_string(),
        format!(
            r#"{{"name": "factory", "commit": {{"id": "{CLI_GSL_HEAD}", "message": "OBS bridge sync"}}, "protected": false}}"#
        ),
    )]);
    let (obs_addr, obs_seen) = serve_routes(vec![
        (
            "/search/package".to_string(),
            "<collection matches=\"0\"></collection>".to_string(),
        ),
        (
            "/source/science/gsl/_meta".to_string(),
            format!(
                "<package name=\"gsl\" project=\"science\"><scmsync>http://{gitea_addr}/adamm/gsl.git#factory</scmsync></package>"
            ),
        ),
        (
            "/source/science/gsl/_scmsync.obsinfo".to_string(),
            gsl_obsinfo(CLI_GSL_HEAD),
        ),
        (
            "/source/devel:languages:python/_meta".to_string(),
            "<project name=\"devel:languages:python\"><title>Python</title></project>".to_string(),
        ),
        (
            "/source/science/gsl/gsl.spec".to_string(),
            "Name: gsl\nVersion: 1.0\n".to_string(),
        ),
        (
            "/source/devel:languages:python/gsl/gsl.spec".to_string(),
            "Name: gsl\nVersion: 2.0\n".to_string(),
        ),
        (
            "/search/request".to_string(),
            "<collection matches=\"0\"></collection>".to_string(),
        ),
        (
            "/request?cmd=create&addrevision=1".to_string(),
            "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>".to_string(),
        ),
        // The target package meta is served explicitly: the listing routes
        // below match any URL under the package path, so without this the
        // target devel check would read a directory body for its _meta and fail
        // the filing as a server error. The recorded devel matches the source,
        // so the check proceeds.
        (
            "/source/devel:languages:python/gsl/_meta".to_string(),
            "<package name=\"gsl\" project=\"devel:languages:python\"><devel project=\"science\" package=\"gsl\"/></package>".to_string(),
        ),
        // The registry check reads the file sets from the
        // package listings: without them the check skips as
        // "no package" and the downgrade files. The listing
        // routes come last so they never shadow the file reads
        // above (route matching is first-needle-wins). Entry
        // md5s are 32-hex: parse_directory rejects shorter ones.
        // Neither listing carries a .changes file, so the refusal also carries
        // a submission-carries-entry finding; the assertion below checks only
        // the downgrade part.
        (
            "/source/science/gsl".to_string(),
            "<directory><entry name=\"gsl.spec\" size=\"1234\" mtime=\"1700000000\" md5=\"deadbeefdeadbeefdeadbeefdeadbeef\"/></directory>".to_string(),
        ),
        (
            "/source/devel:languages:python/gsl".to_string(),
            "<directory><entry name=\"gsl.spec\" size=\"1234\" mtime=\"1700000000\" md5=\"deadbeefdeadbeefdeadbeefdeadbeef\"/></directory>".to_string(),
        ),
    ]);
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(gsl_file_args())
        .env("GEECTL_OBS_URL", format!("http://{obs_addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "s3cr3t")
        .env("GEECTL_GITEA_URL", format!("http://{gitea_addr}"))
        .env("GEECTL_GITEA_TOKEN", "test-token")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let err = error_of(&out);
    assert_eq!(err["error"]["code"], "invalid_input");
    assert!(
        err["error"]["context"]
            .as_str()
            .unwrap()
            .contains("version-downgrade: gsl.spec: filed EVR 1.0 is older than 2.0 in the target \u{2014} a downgrade"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    // Nothing was filed: no create POST reached the OBS stub.
    assert!(
        !obs_seen
            .lock()
            .unwrap()
            .iter()
            .any(|t| t.contains("cmd=create")),
        "obs requests: {:?}",
        obs_seen.lock().unwrap()
    );
}

/// The `request file --live` arguments for a devel to Factory
/// filing: the new-dependency check runs on Factory targets only,
/// so these tests file to openSUSE:Factory. A non-home source, so
/// the filing opts out of cleanup.
fn foo_file_args() -> Vec<&'static str> {
    vec![
        "--live",
        "request",
        "file",
        "--source-project",
        "devel:languages:python",
        "--source-package",
        "foo",
        "--target-project",
        "openSUSE:Factory",
        "--target-package",
        "foo",
        "--description",
        "Update foo to 2.0",
        "--changes-entry",
        "- Update to version 2.0.",
        "--without-cleanup",
    ]
}

/// A live `request file` whose source adds a hard dependency
/// missing from Factory refuses before filing: the new dep is
/// named, with the flag that allows it, and no submit request
/// is created. The Factory meta read 404s on the stub, like a
/// package Factory does not hold, and the published-binary probe
/// answers not-available, like a binary the repository does not
/// carry.
#[test]
fn request_file_live_new_dep_missing_from_factory_refuses() {
    let (obs_addr, obs_seen) = serve_routes(vec![
        (
            "/source/devel:languages:python/foo/_meta".to_string(),
            "<package name=\"foo\" project=\"home:scarabeus_iv\"></package>".to_string(),
        ),
        (
            "/source/devel:languages:python/foo/foo.spec".to_string(),
            "Name: foo\nVersion: 2.0\nRequires: bar\nRequires: baz\n".to_string(),
        ),
        (
            "/source/openSUSE:Factory/foo/foo.spec".to_string(),
            "Name: foo\nVersion: 2.0\nRequires: bar\n".to_string(),
        ),
        (
            "/source/openSUSE:Factory/foo/_meta".to_string(),
            "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:languages:python\" package=\"foo\"/></package>".to_string(),
        ),
        (
            "/search/published/binary/id?match=%40name%3D%27baz%27%20and%20%40project%3D%27openSUSE%3AFactory%27%20and%20%40repository%3D%27standard%27".to_string(),
            "<collection matches=\"0\"></collection>".to_string(),
        ),
        (
            "/search/request".to_string(),
            "<collection matches=\"0\"></collection>".to_string(),
        ),
        (
            "/request?cmd=create&addrevision=1".to_string(),
            "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>".to_string(),
        ),
    ]);
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(foo_file_args())
        .env("GEECTL_OBS_URL", format!("http://{obs_addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "s3cr3t")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let err = error_of(&out);
    assert_eq!(err["error"]["code"], "invalid_input");
    let context = err["error"]["context"].as_str().unwrap();
    assert!(
        context.contains("new hard dependency"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        context.contains("`baz`"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        context.contains("not in openSUSE:Factory"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        context.contains("--allow-missing-factory-dep baz"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !obs_seen
            .lock()
            .unwrap()
            .iter()
            .any(|t| t.contains("cmd=create")),
        "obs requests: {:?}",
        obs_seen.lock().unwrap()
    );
}

/// A missing dep on a ONE-line multi-dep `Requires:` is refused
/// too: `Requires: bar, baz` checks both deps, not just the first.
/// The stub holds `bar` in Factory and 404s `baz` (no route), so a
/// whole-line read would have filed this — `bar,` fails the name
/// check and `baz` would never have been seen. The
/// published-binary probe returns no match for `baz`.
#[test]
fn request_file_live_multi_dep_line_refuses() {
    let (obs_addr, obs_seen) = serve_routes(vec![
        (
            "/source/devel:languages:python/foo/_meta".to_string(),
            "<package name=\"foo\" project=\"home:scarabeus_iv\"></package>".to_string(),
        ),
        (
            "/source/devel:languages:python/foo/foo.spec".to_string(),
            "Name: foo\nVersion: 2.0\nRequires: bar, baz\n".to_string(),
        ),
        (
            // The target carries no deps, so both deps on the one
            // line are new and both are read from Factory.
            "/source/openSUSE:Factory/foo/foo.spec".to_string(),
            "Name: foo\nVersion: 2.0\n".to_string(),
        ),
        (
            "/source/openSUSE:Factory/bar/_meta".to_string(),
            "<package name=\"bar\" project=\"openSUSE:Factory\"/>".to_string(),
        ),
        (
            "/source/openSUSE:Factory/foo/_meta".to_string(),
            "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:languages:python\" package=\"foo\"/></package>".to_string(),
        ),
        (
            "/search/published/binary/id?match=%40name%3D%27baz%27%20and%20%40project%3D%27openSUSE%3AFactory%27%20and%20%40repository%3D%27standard%27".to_string(),
            "<collection matches=\"0\"></collection>".to_string(),
        ),
        (
            "/search/request".to_string(),
            "<collection matches=\"0\"></collection>".to_string(),
        ),
        (
            "/request?cmd=create&addrevision=1".to_string(),
            "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>".to_string(),
        ),
    ]);
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(foo_file_args())
        .env("GEECTL_OBS_URL", format!("http://{obs_addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "s3cr3t")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let err = error_of(&out);
    assert_eq!(err["error"]["code"], "invalid_input");
    let context = err["error"]["context"].as_str().unwrap();
    assert!(
        context.contains("`baz`"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        context.contains("not in openSUSE:Factory"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let seen = obs_seen.lock().unwrap();
    assert!(
        !seen.iter().any(|t| t.contains("cmd=create")),
        "obs requests: {seen:?}"
    );
    // Both deps on the one line were read from Factory: `bar`
    // exists, `baz` 404s — the refusal names the missing one.
    assert!(
        seen.iter()
            .any(|t| t.contains("/source/openSUSE:Factory/bar/_meta")),
        "obs requests: {seen:?}"
    );
    assert!(
        seen.iter()
            .any(|t| t.contains("/source/openSUSE:Factory/baz/_meta")),
        "obs requests: {seen:?}"
    );
}

/// The same missing dep, named with `--allow-missing-factory-dep`:
/// the check passes it and the filing proceeds.
#[test]
fn request_file_live_missing_dep_allowed_by_flag_files() {
    let (obs_addr, obs_seen) = serve_routes(vec![
        (
            "/source/devel:languages:python/foo/_meta".to_string(),
            "<package name=\"foo\" project=\"home:scarabeus_iv\"></package>".to_string(),
        ),
        (
            "/source/devel:languages:python/foo/foo.spec".to_string(),
            "Name: foo\nVersion: 2.0\nRequires: bar\nRequires: baz\n".to_string(),
        ),
        (
            "/source/openSUSE:Factory/foo/foo.spec".to_string(),
            "Name: foo\nVersion: 2.0\nRequires: bar\n".to_string(),
        ),
        (
            "/source/openSUSE:Factory/foo/_meta".to_string(),
            "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:languages:python\" package=\"foo\"/></package>".to_string(),
        ),
        (
            "/search/request".to_string(),
            "<collection matches=\"0\"></collection>".to_string(),
        ),
        (
            "/request?cmd=create&addrevision=1".to_string(),
            "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>".to_string(),
        ),
    ]);
    let dir = TempDir::new();
    let mut args = foo_file_args();
    args.push("--allow-missing-factory-dep");
    args.push("baz");
    let out = geectl_isolated(&dir)
        .args(args)
        .env("GEECTL_OBS_URL", format!("http://{obs_addr}"))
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
    assert_eq!(value["id"], json!(1400001));
    assert_eq!(value["dry_run"], false);
    assert!(
        obs_seen
            .lock()
            .unwrap()
            .iter()
            .any(|t| t.contains("cmd=create")),
        "obs requests: {:?}",
        obs_seen.lock().unwrap()
    );
    assert!(
        !obs_seen
            .lock()
            .unwrap()
            .iter()
            .any(|t| t.contains("/source/openSUSE:Factory/baz/_meta")),
        "allowed dep costs no Factory read: {:?}",
        obs_seen.lock().unwrap()
    );
}

/// A live `request file` from a git-backed source files with no
/// Gitea token configured: the freshness check resolves its client
/// lazily, after the source meta says `<scmsync>` — and with no
/// token the check is off, so the filing proceeds exactly as
/// before, the Gitea stub sees no request, and the debug channel
/// records the skip.
#[test]
fn request_file_live_without_gitea_token_files_with_skip_recorded() {
    let (gitea_addr, gitea_seen) = serve_routes(vec![(
        "/api/v1/repos/adamm/gsl/branches/factory".to_string(),
        format!(
            r#"{{"name": "factory", "commit": {{"id": "{CLI_GSL_HEAD}", "message": "OBS bridge sync"}}, "protected": false}}"#
        ),
    )]);
    let (obs_addr, obs_seen) = serve_routes(vec![
        (
            "/search/package".to_string(),
            "<collection matches=\"0\"></collection>".to_string(),
        ),
        (
            "/source/science/gsl/_meta".to_string(),
            format!(
                "<package name=\"gsl\" project=\"science\"><scmsync>http://{gitea_addr}/adamm/gsl.git#factory</scmsync></package>"
            ),
        ),
        (
            "/source/science/gsl/_scmsync.obsinfo".to_string(),
            gsl_obsinfo(CLI_GSL_HEAD),
        ),
        (
            "/source/devel:languages:python/_meta".to_string(),
            "<project name=\"devel:languages:python\"><title>Python</title></project>".to_string(),
        ),
        (
            "/source/science/gsl/gsl.spec".to_string(),
            "Name: gsl\nVersion: 2.0\n".to_string(),
        ),
        (
            "/source/devel:languages:python/gsl/gsl.spec".to_string(),
            "Name: gsl\nVersion: 1.0\n".to_string(),
        ),
        (
            "/search/request".to_string(),
            "<collection matches=\"0\"></collection>".to_string(),
        ),
        (
            "/request?cmd=create&addrevision=1".to_string(),
            "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>".to_string(),
        ),
    ]);
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["--debug"])
        .args(gsl_file_args())
        .env("GEECTL_OBS_URL", format!("http://{obs_addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "s3cr3t")
        .env("GEECTL_GITEA_URL", format!("http://{gitea_addr}"))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["id"], json!(1400001));
    assert_eq!(value["dry_run"], false);
    assert_eq!(value["freshness"], "skipped_no_token");
    // The Gitea stub saw nothing: the client never resolved, so no
    // branch head was read.
    assert!(
        gitea_seen.lock().unwrap().is_empty(),
        "gitea requests: {:?}",
        gitea_seen.lock().unwrap()
    );
    // The create POST did reach the OBS stub.
    assert!(
        obs_seen
            .lock()
            .unwrap()
            .iter()
            .any(|t| t.contains("cmd=create")),
        "obs requests: {:?}",
        obs_seen.lock().unwrap()
    );
    // The skip is recorded on the debug channel.
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains(
            "decision: no Gitea token configured; the filing-path freshness check is off"
        ),
        "{stderr}"
    );
}

#[test]
fn request_file_refuses_a_cve_missing_from_the_changes_entry() {
    // Auth precedes validation: the payload validates after the
    // client resolves, so with no credentials the run fails
    // closed (51); with credentials the CVE check refuses as
    // InvalidInput.
    let dir = TempDir::new();
    let args = [
        "request",
        "file",
        "--source-project",
        "home:scarabeus_iv:branches:devel:languages:python",
        "--source-package",
        "foo",
        "--target-project",
        "devel:languages:python",
        "--target-package",
        "foo",
        "--description",
        "Submit foo",
        "--changes-entry",
        "- Some other fix.",
        "--cve",
        "CVE-2026-12345",
    ];
    let out = geectl_isolated(&dir).args(args).output().unwrap();
    assert_eq!(out.status.code(), Some(51));
    assert_eq!(error_of(&out)["error"]["code"], "missing_credentials");
    let out = geectl_isolated(&dir)
        .args(args)
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(error_of(&out)["error"]["code"], "invalid_input");
}

#[test]
fn request_file_delete_dry_run_names_the_target() {
    let dir = TempDir::new();
    let (addr, _seen) = serve_routes(vec![
        (
            "/search/request".to_string(),
            "<collection matches=\"0\"></collection>".to_string(),
        ),
        (
            "/search/package".to_string(),
            "<collection matches=\"0\"></collection>".to_string(),
        ),
    ]);
    let out = geectl_isolated(&dir)
        .args([
            "request",
            "file-delete",
            "--target-project",
            "foo",
            "--package",
            "bar",
            "--description",
            "Drop bar",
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
    assert_eq!(value["target"], "foo/bar");
    assert_eq!(value["description"], "Drop bar");
    assert_eq!(value["dry_run"], true);
    assert_plan_non_empty(&value);
}

#[test]
fn request_file_delete_dry_run_text_names_the_target() {
    // The dry-run text names the target, like the JSON payload's
    // `target` field; the description stays JSON-only.
    let dir = TempDir::new();
    let (addr, _seen) = serve_routes(vec![(
        "/search/request".to_string(),
        "<collection matches=\"0\"></collection>".to_string(),
    )]);
    let out = geectl_isolated(&dir)
        .args([
            "--format",
            "text",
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
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "dry-run: would file delete request for test:delete-me"
    );
}

#[test]
fn request_file_delete_accept_in_hours_names_the_timer() {
    let dir = TempDir::new();
    let (addr, _seen) = serve_routes(vec![
        (
            "/search/request".to_string(),
            "<collection matches=\"0\"></collection>".to_string(),
        ),
        (
            "/search/package".to_string(),
            "<collection matches=\"0\"></collection>".to_string(),
        ),
    ]);
    let out = geectl_isolated(&dir)
        .args([
            "request",
            "file-delete",
            "--target-project",
            "foo",
            "--package",
            "bar",
            "--description",
            "Drop bar",
            "--accept-in-hours",
            "48",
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
    assert_eq!(value["accept_in_hours"], 48);
    assert_eq!(value["dry_run"], true);
    assert_plan_non_empty(&value);
    let text = geectl_isolated(&dir)
        .args([
            "--format",
            "text",
            "request",
            "file-delete",
            "--target-project",
            "foo",
            "--package",
            "bar",
            "--description",
            "Drop bar",
            "--accept-in-hours",
            "48",
        ])
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&text.stdout);
    assert!(
        text.contains("auto-accept in 48h"),
        "text names the timer: {text}"
    );
}

/// Split a rendered command into argv words, honouring single
/// quotes the way a POSIX shell does: `'...'` quotes literally,
/// and `'\''` inside quotes is a literal single quote.
fn shell_split(command: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut quoted = false;
    let mut in_word = false;
    let mut chars = command.chars();
    while let Some(c) = chars.next() {
        match c {
            '\'' if !quoted => {
                quoted = true;
                in_word = true;
            }
            '\'' => quoted = false,
            '\\' if !quoted => {
                if let Some(next) = chars.next() {
                    word.push(next);
                    in_word = true;
                }
            }
            c if c.is_whitespace() && !quoted => {
                if in_word {
                    words.push(std::mem::take(&mut word));
                    in_word = false;
                }
            }
            c => {
                word.push(c);
                in_word = true;
            }
        }
    }
    if in_word {
        words.push(word);
    }
    words
}

/// The exact change-devel argv the no-recorded-devel remediation
/// renders: split into words, the words minus `--live` run through
/// the real dispatch — and the dry run refuses fail-closed without
/// credentials: client construction requires OBS credentials before
/// any backend contact.
#[test]
fn rendered_change_devel_command_dry_run_refuses_without_credentials() {
    let command = "geectl request file-change-devel --source-project 'devel:tools' --source-package 'foo' --target-project 'openSUSE:Factory' --target-package 'foo' --description 'Record devel:tools as the devel project of openSUSE:Factory/foo' --live";
    let argv = shell_split(command);
    assert_eq!(
        argv.iter().map(String::as_str).collect::<Vec<_>>(),
        [
            "geectl",
            "request",
            "file-change-devel",
            "--source-project",
            "devel:tools",
            "--source-package",
            "foo",
            "--target-project",
            "openSUSE:Factory",
            "--target-package",
            "foo",
            "--description",
            "Record devel:tools as the devel project of openSUSE:Factory/foo",
            "--live",
        ]
    );
    let dir = TempDir::new();
    // The rendered command ends with `--live`; the test executes
    // the same argv as a dry run instead.
    let args: Vec<&str> = argv[1..argv.len() - 1].iter().map(String::as_str).collect();
    let out = geectl_isolated(&dir).args(&args).output().unwrap();
    assert!(
        !out.status.success(),
        "stdout: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
    assert_eq!(value["error"]["code"], "missing_credentials");
    assert!(
        value["error"]["context"]
            .as_str()
            .unwrap_or("")
            .contains("no OBS credentials configured (GEECTL_OBS_USERNAME + GEECTL_OBS_SSH_KEY (SSH Signature, preferred; for api.opensuse.org register the public key in SUSE ID at id.suse.com, Settings → Credentials → Keys, not on the OBS profile); or GEECTL_OBS_USERNAME + GEECTL_OBS_PASSWORD[_FILE] (Basic, fallback only); GEECTL_OBS_APIKEY[_FILE] (Bearer, only on instances supporting it — api.opensuse.org rejects Bearer, OBS tokens are trigger-scoped only))"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn request_file_change_devel_dry_run_names_the_description() {
    let dir = TempDir::new();
    let (addr, _seen) = serve_routes(vec![(
        "/search/request".to_string(),
        "<collection matches=\"0\"></collection>".to_string(),
    )]);
    let out = geectl_isolated(&dir)
        .args([
            "request",
            "file-change-devel",
            "--source-project",
            "devel:foo",
            "--source-package",
            "bar",
            "--target-project",
            "home:foo",
            "--target-package",
            "bar",
            "--description",
            "Move bar to devel",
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
    assert_eq!(value["id"], serde_json::Value::Null);
    assert_eq!(value["dry_run"], true);
    assert_plan_non_empty(&value);
    assert_eq!(value["description"], "Move bar to devel");
}

#[test]
fn request_file_delete_refuses_both_targets() {
    // Clap's `conflicts_with` refuses --package with --repository
    // as a parse error (exit 2) before any code runs, so the
    // refusal fires without credentials — the arm's own
    // both-targets branch is unreachable.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "request",
            "file-delete",
            "--target-project",
            "foo",
            "--package",
            "bar",
            "--repository",
            "baz",
            "--description",
            "Drop bar",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(error_of(&out)["error"]["code"], "invalid_input");
}

#[test]
fn request_add_review_dry_run_names_the_reviewer() {
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "request",
            "add-review",
            "42",
            "--group",
            "factory-staging",
            "--comment",
            "please review",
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
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["review"]["by_group"], "factory-staging");
    assert_eq!(value["dry_run"], true);
    assert_plan_non_empty(&value);
}

#[test]
fn request_change_review_state_dry_run_names_the_reviewer_and_state() {
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "request",
            "change-review-state",
            "42",
            "declined",
            "--group",
            "factory-staging",
            "--comment",
            "not this way",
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
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["target_state"], "declined");
    assert_eq!(value["review"]["by_group"], "factory-staging");
    assert_eq!(value["comment"], "not this way");
    assert_eq!(value["dry_run"], true);
    assert_plan_non_empty(&value);
}

#[test]
fn request_change_review_state_dry_run_text_renders_the_plan() {
    // The agreement test: every identifying field the JSON payload
    // carries appears in the text rendering.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "--format",
            "text",
            "request",
            "change-review-state",
            "42",
            "declined",
            "--group",
            "factory-staging",
            "--comment",
            "not this way",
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
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "dry-run: would change the review by group factory-staging on request 42 to declined — not this way"
    );
}

#[test]
fn request_change_review_state_rejects_final_states() {
    for state in ["superseded", "obsoleted"] {
        let dir = TempDir::new();
        let out = geectl_isolated(&dir)
            .args([
                "request",
                "change-review-state",
                "42",
                state,
                "--user",
                "Admin",
            ])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2));
        assert_eq!(error_of(&out)["error"]["code"], "invalid_input");
    }
}

#[test]
fn request_change_review_state_without_a_target_fails() {
    // Auth precedes validation: the review target validates
    // after the client resolves, so with no credentials the run
    // fails closed (51); with credentials the missing target
    // refuses as InvalidInput.
    let dir = TempDir::new();
    let args = ["request", "change-review-state", "42", "accepted"];
    let out = geectl_isolated(&dir).args(args).output().unwrap();
    assert_eq!(out.status.code(), Some(51));
    assert_eq!(error_of(&out)["error"]["code"], "missing_credentials");
    let out = geectl_isolated(&dir)
        .args(args)
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(error_of(&out)["error"]["code"], "invalid_input");
}

#[test]
fn request_file_maintenance_incident_dry_run_returns_a_null_id() {
    let dir = TempDir::new();
    let (addr, _seen) = serve_routes(vec![(
        "/search/request".to_string(),
        "<collection matches=\"0\"></collection>".to_string(),
    )]);
    let out = geectl_isolated(&dir)
        .args([
            "request",
            "file-maintenance-incident",
            "--source-project",
            "home:scarabeus_iv:branches:openSUSE:Maintenance",
            "--source-package",
            "foo",
            "--source-package",
            "bar",
            "--target-project",
            "openSUSE:Maintenance",
            "--description",
            "Fix foo and bar",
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
    assert_eq!(value["id"], serde_json::Value::Null);
    assert_eq!(value["dry_run"], true);
    assert_plan_non_empty(&value);
    assert_eq!(value["source_packages"], json!(["foo", "bar"]));
    assert_eq!(value["target_project"], "openSUSE:Maintenance");
    assert_eq!(value["description"], "Fix foo and bar");
    assert_eq!(value["with_cleanup"], false);
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("[dry-run]"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn request_file_maintenance_release_dry_run_returns_a_null_id() {
    let dir = TempDir::new();
    let (addr, _seen) = serve_routes(vec![("/search/request".to_string(), "<collection matches=\"0\"></collection>".to_string()),
        ("/source/openSUSE:Maintenance:1234/foo.openSUSE_Leap_15.6_Update".to_string(), "<directory name=\"foo.openSUSE_Leap_15.6_Update\" rev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" vrev=\"1\"><entry md5=\"9444ad22a238286bca9bf649b2aef01d\" mtime=\"1282047302\" name=\"foo.spec\" size=\"10\" /></directory>".to_string())]);
    let out = geectl_isolated(&dir)
        .args([
            "request",
            "file-maintenance-release",
            "--source-project",
            "openSUSE:Maintenance:1234",
            "--source-package",
            "foo.openSUSE_Leap_15.6_Update",
            "--target-project",
            "openSUSE:Leap:15.6:Update",
            "--description",
            "Release foo",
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
    assert_eq!(value["id"], serde_json::Value::Null);
    assert_eq!(value["dry_run"], true);
    assert_plan_non_empty(&value);
    assert_eq!(
        value["source_packages"],
        json!(["foo.openSUSE_Leap_15.6_Update"])
    );
    assert_eq!(value["target_project"], "openSUSE:Leap:15.6:Update");
    assert_eq!(value["target_packages"], json!(["foo"]));
    assert_eq!(value["description"], "Release foo");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("[dry-run]"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn request_file_maintenance_incident_refuses_no_source_package() {
    // Auth precedes validation: the payload builds after the
    // client resolves, so with no credentials the run fails
    // closed (51), and as InvalidInput once they resolve.
    let dir = TempDir::new();
    let args = [
        "request",
        "file-maintenance-incident",
        "--source-project",
        "home:scarabeus_iv:branches:openSUSE:Maintenance",
        "--target-project",
        "openSUSE:Maintenance",
        "--description",
        "Fix nothing",
    ];
    let out = geectl_isolated(&dir).args(args).output().unwrap();
    assert_eq!(out.status.code(), Some(51));
    assert_eq!(error_of(&out)["error"]["code"], "missing_credentials");
    let out = geectl_isolated(&dir)
        .args(args)
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(error_of(&out)["error"]["code"], "invalid_input");
}

#[test]
fn request_refile_maintenance_incident_dry_run_returns_a_null_id() {
    let dir = TempDir::new();
    let (addr, _seen) = serve_routes(vec![("/search/request".to_string(), "<collection matches=\"0\"></collection>".to_string()),
        ("/request/42".to_string(), "<request creator=\"alice\" id=\"42\"><action type=\"maintenance_incident\"><source project=\"home:scarabeus_iv:branches:openSUSE:Maintenance\" package=\"foo\" /><target project=\"openSUSE:Maintenance\" /></action><state name=\"new\" who=\"alice\" when=\"2026-11-29T00:00:00\" /></request>".to_string())]);
    let out = geectl_isolated(&dir)
        .args([
            "request",
            "refile-maintenance-incident",
            "--source-project",
            "home:scarabeus_iv:branches:openSUSE:Maintenance",
            "--source-package",
            "foo",
            "--target-project",
            "openSUSE:Maintenance",
            "--description",
            "Fix foo again",
            "--supersede",
            "42",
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
    assert_eq!(value["id"], serde_json::Value::Null);
    assert_eq!(value["dry_run"], true);
    assert_plan_non_empty(&value);
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("[dry-run]"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn request_file_live_invalid_payload_fails_closed_without_credentials() {
    // Auth precedes validation: the payload validates after the
    // client resolves, so a live filing with an invalid source
    // name fails closed (51) with no credentials configured, and
    // as InvalidInput once they resolve.
    let dir = TempDir::new();
    let args = [
        "--live",
        "request",
        "file",
        "--source-project",
        "bad name",
        "--source-package",
        "foo",
        "--description",
        "Fix foo",
        "--changes-entry",
        "- Fix foo",
    ];
    let out = geectl_isolated(&dir).args(args).output().unwrap();
    assert_eq!(out.status.code(), Some(51));
    assert_eq!(error_of(&out)["error"]["code"], "missing_credentials");
    let out = geectl_isolated(&dir)
        .args(args)
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(error_of(&out)["error"]["code"], "invalid_input");
}

#[test]
fn request_refile_maintenance_incident_live_malformed_supersede_fails_closed_without_credentials() {
    // Auth precedes validation: a malformed --supersede fails
    // closed (51) with no credentials configured, and as
    // InvalidInput once they resolve.
    let dir = TempDir::new();
    let args = [
        "--live",
        "request",
        "refile-maintenance-incident",
        "--source-project",
        "home:scarabeus_iv:branches:openSUSE:Maintenance",
        "--source-package",
        "foo",
        "--target-project",
        "openSUSE:Maintenance",
        "--description",
        "Fix foo again",
        "--supersede",
        "abc",
    ];
    let out = geectl_isolated(&dir).args(args).output().unwrap();
    assert_eq!(out.status.code(), Some(51));
    assert_eq!(error_of(&out)["error"]["code"], "missing_credentials");
    let out = geectl_isolated(&dir)
        .args(args)
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(error_of(&out)["error"]["code"], "invalid_input");
}

#[test]
fn request_supersede_dry_run_validates_ids_before_planning() {
    // Auth precedes validation: a malformed, zero, or identical
    // pair fails closed (51) with no credentials configured, and
    // as InvalidInput once they resolve — in dry-run too, so the
    // plan never prints success for a supersede the live call
    // refuses.
    let dir = TempDir::new();
    for (old_id, new_id) in [("abc", "43"), ("0", "43"), ("42", "0"), ("42", "42")] {
        let out = geectl_isolated(&dir)
            .args(["request", "supersede", old_id, new_id])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(51), "ids: {old_id} {new_id}");
        assert_eq!(error_of(&out)["error"]["code"], "missing_credentials");
        let out = geectl_isolated(&dir)
            .args(["request", "supersede", old_id, new_id])
            .env("GEECTL_OBS_USERNAME", "test")
            .env("GEECTL_OBS_PASSWORD", "test")
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2), "ids: {old_id} {new_id}");
        assert_eq!(error_of(&out)["error"]["code"], "invalid_input");
        assert!(
            !String::from_utf8_lossy(&out.stdout).contains("would: supersede"),
            "ids: {old_id} {new_id}"
        );
    }
}

#[test]
fn request_supersede_without_credentials_fails_with_missing_credentials_error() {
    // With --live the no-dry-run guard passes and the library fails
    // closed: a supersede needs OBS Basic credentials. Without
    // --live the command refuses as invalid input instead (see
    // tests/cli.rs).
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["--live", "request", "supersede", "42", "43"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(51));
    assert_eq!(error_of(&out)["error"]["code"], "missing_credentials");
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

/// A many-shot HTTP fixture answering every request with a status-ok
/// body: the supersede POST needs one canned answer, and the test
/// runs the command twice (JSON and text) against the same server.
/// The thread is not joined: if the binary never connects, the test
/// fails on its own assertion and the thread dies with the test
/// process.
fn serve_supersede_ok() -> (
    std::net::SocketAddr,
    std::sync::Arc<std::sync::Mutex<Vec<String>>>,
) {
    use std::io::Write;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let body = "<status code=\"ok\" />";
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen_in_thread = std::sync::Arc::clone(&seen);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else {
                continue;
            };
            let request = read_request(&mut stream);
            seen_in_thread
                .lock()
                .unwrap()
                .push(String::from_utf8_lossy(&request).into_owned());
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
    (addr, seen)
}

#[test]
fn request_supersede_live_shape_carries_ids_and_dry_run_false() {
    // With --live the command performs the supersede and reports the
    // pair with dry_run false, in both formats.
    let (addr, seen) = serve_supersede_ok();
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["--live", "request", "supersede", "42", "43"])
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
    assert_eq!(value["old_id"], 42);
    assert_eq!(value["new_id"], 43);
    assert_eq!(value["dry_run"], false);
    let out = geectl_isolated(&dir)
        .args([
            "--format",
            "text",
            "--live",
            "request",
            "supersede",
            "42",
            "43",
        ])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "s3cr3t")
        .output()
        .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "superseded request 42 with 43"
    );
    let seen = seen.lock().unwrap();
    assert!(
        seen.iter()
            .any(|r| r.contains("request/42") && r.contains("superseded_by=43")),
        "recorded requests: {seen:?}"
    );
}

/// A routing stub OBS server for the live accept-then-forward: the
/// changestate POST, the request read, the target package's
/// directory listing, the maintenance search, the filing dedup
/// search, and the create POST each get their canned answer, by
/// method and request target. Anything else is a 404. The seen
/// request lines are recorded so the test can prove the accept
/// landed before the forward was filed.
/// What a real OBS returns for a project-meta read: a `<project>`
/// document. Answering package meta for every `/_meta` URL
/// makes the accept-time cleanup read a package document as a
/// project and report a failure; the project carries no branch
/// marker, so the cleanup skips it.
const PROJECT_META_XML: &str = "<project name=\"home:scarabeus_iv\"><description>Test project for the master branch of home:scarabeus_iv/foo</description><group groupid=\"factory-maintainers\" role=\"maintainer\"/></project>";

/// A project-meta URL carries one path segment between `/source/`
/// and `/_meta`; a package-meta URL carries two.
fn is_project_meta_url(target: &str) -> bool {
    target
        .strip_prefix("/source/")
        .and_then(|rest| rest.strip_suffix("/_meta"))
        .is_some_and(|middle| !middle.contains('/'))
}

fn serve_accept_forward_live() -> (
    std::net::SocketAddr,
    std::sync::Arc<std::sync::Mutex<Vec<String>>>,
) {
    use std::io::Write;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen_in_thread = std::sync::Arc::clone(&seen);
    let request_xml = "<request id=\"42\" creator=\"scarabeus_iv\"><action type=\"submit\"><source project=\"home:scarabeus_iv\" package=\"foo\" /><target project=\"devel:languages:python\" package=\"foo\" /></action><state name=\"accepted\" who=\"alice\" when=\"2026-11-24T00:00:00Z\" /><description>Update foo to 2.0</description></request>";
    let directory_xml =
        "<directory><linkinfo project=\"openSUSE:Factory\" package=\"foo\" /></directory>";
    let meta_xml = "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:languages:python\" package=\"foo\"/></package>";
    let empty_collection = "<collection matches=\"0\"></collection>";
    let ok = "<status code=\"ok\" />";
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
            let (status, body) = if method == "POST" && target.contains("changestate") {
                (200, ok.to_string())
            } else if method == "POST" && target.contains("cmd=create") {
                (
                    200,
                    "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>".to_string(),
                )
            } else if is_project_meta_url(target) {
                (200, PROJECT_META_XML.to_string())
            } else if target.contains("/_meta") {
                (200, meta_xml.to_string())
            } else if target.contains("search/project/id") || target.contains("search/request") {
                (200, empty_collection.to_string())
            } else if target.contains("/source/devel:languages:python/foo/foo.spec") {
                (200, "Name: foo\nVersion: 2.0\n".to_string())
            } else if target.contains("/source/openSUSE:Factory/foo/foo.spec") {
                (200, "Name: foo\nVersion: 1.0\n".to_string())
            } else if target.contains("/_attribute/OSRT:Config") {
                // An explicit allowing config: the filing guard
                // reads it instead of failing open.
                (
                    200,
                    "<attributes><attribute namespace=\"OSRT\" name=\"Config\"><value>check-source-allow-source-in-sle = True\n</value></attribute></attributes>".to_string(),
                )
            } else if target.starts_with("/source/") {
                (200, directory_xml.to_string())
            } else if target.starts_with("/request/") {
                (200, request_xml.to_string())
            } else {
                (404, "<status code=\"not_found\" />".to_string())
            };
            let response = format!(
                "HTTP/1.1 {status} OK\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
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
fn request_accept_live_forwards_after_accept() {
    let (addr, seen) = serve_accept_forward_live();
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["--live", "request", "accept", "42"])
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
    assert_eq!(value["state"], "accepted");
    assert_eq!(value["dry_run"], false);
    assert_eq!(value["forward"]["actions"][0]["outcome"], "forwarded");
    assert_eq!(
        value["forward"]["actions"][0]["target"],
        "openSUSE:Factory/foo"
    );
    assert_eq!(value["forward"]["actions"][0]["new_id"], 1400001);
    // The guard must drop before the second run: the stub thread
    // takes the same lock per request, and holding it across the
    // run would stall every response.
    {
        let seen = seen.lock().unwrap();
        let change = seen
            .iter()
            .position(|r| r.contains("changestate") && r.contains("newstate=accepted"))
            .expect("no changestate POST recorded");
        let create = seen
            .iter()
            .position(|r| r.contains("cmd=create"))
            .expect("no create POST recorded");
        assert!(
            change < create,
            "the forward was filed before the accept landed: {seen:?}"
        );
    }
    let out = geectl_isolated(&dir)
        .args(["--live", "--format", "text", "request", "accept", "42"])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "s3cr3t")
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "changed request 42 to accepted; forwarded request 42\nforwarded devel:languages:python/foo to openSUSE:Factory/foo as request 1400001\nskipped: source-vs-base validators: no .spec file in devel:languages:python/foo"
    );
}

/// A routing stub OBS server for a live accept whose forward is
/// refused: the link parent's meta records a different devel
/// package (a rename). The request read answers the post-accept
/// state, like the live server would after the accept lands. The
/// seen request lines are recorded so the test can prove the
/// accept landed and nothing was declined or filed.
fn serve_accept_forward_refused() -> (
    std::net::SocketAddr,
    std::sync::Arc<std::sync::Mutex<Vec<String>>>,
) {
    use std::io::Write;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen_in_thread = std::sync::Arc::clone(&seen);
    let request_xml = "<request id=\"42\" creator=\"scarabeus_iv\"><action type=\"submit\"><source project=\"home:scarabeus_iv\" package=\"foo\" /><target project=\"devel:languages:python\" package=\"foo\" /></action><state name=\"accepted\" who=\"alice\" when=\"2026-11-24T00:00:00Z\" /><description>Update foo to 2.0</description></request>";
    let directory_xml =
        "<directory><linkinfo project=\"openSUSE:Factory\" package=\"foo\" /></directory>";
    let meta_xml = "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:languages:python\" package=\"bar\"/></package>";
    let empty_collection = "<collection matches=\"0\"></collection>";
    let ok = "<status code=\"ok\" />";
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
            let (status, body) = if method == "POST" && target.contains("changestate") {
                (200, ok.to_string())
            } else if method == "POST" && target.contains("cmd=create") {
                (
                    200,
                    "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>".to_string(),
                )
            } else if is_project_meta_url(target) {
                (200, PROJECT_META_XML.to_string())
            } else if target.contains("/_meta") {
                (200, meta_xml.to_string())
            } else if target.contains("search/project/id") || target.contains("search/request") {
                (200, empty_collection.to_string())
            } else if target.contains("_scmsync.obsinfo") {
                (404, "<status code=\"not_found\" />".to_string())
            } else if target.contains("/_attribute/OSRT:Config") {
                // An explicit allowing config: the filing guard
                // reads it instead of failing open.
                (
                    200,
                    "<attributes><attribute namespace=\"OSRT\" name=\"Config\"><value>check-source-allow-source-in-sle = True\n</value></attribute></attributes>".to_string(),
                )
            } else if target.starts_with("/source/") {
                (200, directory_xml.to_string())
            } else if target.starts_with("/request/") {
                (200, request_xml.to_string())
            } else {
                (404, "<status code=\"not_found\" />".to_string())
            };
            let response = format!(
                "HTTP/1.1 {status} OK\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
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
/// A routing stub OBS server for a live accept whose forward
/// fails transiently: the link parent's directory listing answers
/// 500, so the forward fails after the accept lands. The request
/// read answers the post-accept state. The seen request lines are
/// recorded so the test can prove the accept landed and nothing
/// was declined or filed.
fn serve_accept_forward_transient_error() -> (
    std::net::SocketAddr,
    std::sync::Arc<std::sync::Mutex<Vec<String>>>,
) {
    use std::io::Write;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen_in_thread = std::sync::Arc::clone(&seen);
    let request_xml = "<request id=\"42\" creator=\"scarabeus_iv\"><action type=\"submit\"><source project=\"home:scarabeus_iv\" package=\"foo\" /><target project=\"devel:languages:python\" package=\"foo\" /></action><state name=\"accepted\" who=\"alice\" when=\"2026-11-24T00:00:00Z\" /><description>Update foo to 2.0</description></request>";
    let meta_xml = "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:languages:python\" package=\"bar\"/></package>";
    let empty_collection = "<collection matches=\"0\"></collection>";
    let ok = "<status code=\"ok\" />";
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
            let (status, body) = if method == "POST" && target.contains("changestate") {
                (200, ok.to_string())
            } else if method == "POST" && target.contains("cmd=create") {
                (
                    200,
                    "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>".to_string(),
                )
            } else if is_project_meta_url(target) {
                (200, PROJECT_META_XML.to_string())
            } else if target.contains("/_meta") {
                (200, meta_xml.to_string())
            } else if target.contains("search/project/id") || target.contains("search/request") {
                (200, empty_collection.to_string())
            } else if target.starts_with("/source/") {
                (500, "<status code=\"internal_error\" />".to_string())
            } else if target.starts_with("/request/") {
                (200, request_xml.to_string())
            } else {
                (404, "<status code=\"not_found\" />".to_string())
            };
            let response = format!(
                "HTTP/1.1 {status} OK\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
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

/// A routing stub OBS server for a live accept whose forward
/// fails transiently at the devel record: the hop resolves from the
/// link parent, but the link parent's meta read answers 500, so the
/// forward fails after the accept lands. The same shape as
/// `serve_accept_forward_refused`, with a `ServerError` check
/// failure instead of a refusal. The request read answers the
/// post-accept state. The seen request lines are recorded so the
/// test can prove the accept landed and nothing was declined or
/// filed.
fn serve_accept_forward_transient_check_error() -> (
    std::net::SocketAddr,
    std::sync::Arc<std::sync::Mutex<Vec<String>>>,
) {
    use std::io::Write;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen_in_thread = std::sync::Arc::clone(&seen);
    let request_xml = "<request id=\"42\" creator=\"scarabeus_iv\"><action type=\"submit\"><source project=\"home:scarabeus_iv\" package=\"foo\" /><target project=\"devel:languages:python\" package=\"foo\" /></action><state name=\"accepted\" who=\"alice\" when=\"2026-11-24T00:00:00Z\" /><description>Update foo to 2.0</description></request>";
    let directory_xml =
        "<directory><linkinfo project=\"openSUSE:Factory\" package=\"foo\" /></directory>";
    let empty_collection = "<collection matches=\"0\"></collection>";
    let ok = "<status code=\"ok\" />";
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
            let (status, body) = if method == "POST" && target.contains("changestate") {
                (200, ok.to_string())
            } else if method == "POST" && target.contains("cmd=create") {
                (
                    200,
                    "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>".to_string(),
                )
            } else if is_project_meta_url(target) {
                (200, PROJECT_META_XML.to_string())
            } else if target.contains("/_meta") {
                (500, "<status code=\"internal_error\" />".to_string())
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
            } else if target.starts_with("/request/") {
                (200, request_xml.to_string())
            } else {
                (404, "<status code=\"not_found\" />".to_string())
            };
            let response = format!(
                "HTTP/1.1 {status} OK\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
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
fn request_accept_live_accepts_when_the_forward_is_refused() {
    // The refused fixture: the accept lands, and the forward then
    // refuses on the renamed devel — the refusal is reported, the
    // accepted request stands, and nothing is declined or filed.
    let (addr, seen) = serve_accept_forward_refused();
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["--live", "request", "accept", "42"])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "s3cr3t")
        .output()
        .unwrap();
    assert!(
        !out.status.success(),
        "the refused accept exited 0: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(
        stderr.contains("accepted request 42, but the forward failed"),
        "stderr: {stderr}"
    );
    assert!(
        stderr.contains("devel:languages:python/bar"),
        "stderr: {stderr}"
    );
    {
        let seen = seen.lock().unwrap();
        assert!(
            seen.iter()
                .any(|r| r.contains("changestate") && r.contains("newstate=accepted")),
            "no accept changestate recorded: {seen:?}"
        );
        assert!(
            !seen.iter().any(|r| r.contains("newstate=declined")),
            "the refusal declined the accepted request: {seen:?}"
        );
        assert!(
            !seen.iter().any(|r| r.contains("cmd=create")),
            "a forward was filed after the refusal: {seen:?}"
        );
    }
}

/// A routing stub OBS server for a live accept whose forward is
/// refused: the link parent's package meta records `devel` as its
/// devel, or no devel at all when `devel` is `None`. The request
/// read answers the post-accept state, like the live server would
/// after the accept lands. The seen request targets are recorded so
/// the test can prove the accept landed and nothing was declined
/// or filed. The source package's meta carries no scmsync and its
/// obsinfo is absent, so the source reads as not git-backed.
fn serve_accept_forward_with_parent_meta(
    devel: Option<(&str, &str)>,
) -> (
    std::net::SocketAddr,
    std::sync::Arc<std::sync::Mutex<Vec<String>>>,
) {
    use std::io::Write;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen_in_thread = std::sync::Arc::clone(&seen);
    let request_xml = "<request id=\"42\" creator=\"scarabeus_iv\"><action type=\"submit\"><source project=\"home:scarabeus_iv\" package=\"foo\" /><target project=\"devel:languages:python\" package=\"foo\" /></action><state name=\"accepted\" who=\"alice\" when=\"2026-11-24T00:00:00Z\" /><description>Update foo to 2.0</description></request>";
    let directory_xml =
        "<directory><linkinfo project=\"openSUSE:Factory\" package=\"foo\" /></directory>";
    let meta_xml = match devel {
        Some((project, package)) => format!(
            "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"{project}\" package=\"{package}\"/></package>"
        ),
        None => "<package name=\"foo\" project=\"openSUSE:Factory\"></package>".to_string(),
    };
    let source_meta_xml = "<package name=\"foo\" project=\"devel:languages:python\"></package>";
    let empty_collection = "<collection matches=\"0\"></collection>";
    let ok = "<status code=\"ok\" />";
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
            // Route order matters: the exact package-meta URLs
            // precede the `/_meta` catch-all, and the absent
            // obsinfo precedes the `/source/` directory read.
            let (status, body) = if method == "POST" && target.contains("changestate") {
                (200, ok.to_string())
            } else if method == "POST" && target.contains("cmd=create") {
                (
                    200,
                    "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>".to_string(),
                )
            } else if is_project_meta_url(target) {
                (200, PROJECT_META_XML.to_string())
            } else if target.contains("/source/openSUSE:Factory/foo/_meta") {
                (200, meta_xml.to_string())
            } else if target.contains("/source/devel:languages:python/foo/_meta") {
                (200, source_meta_xml.to_string())
            } else if target.contains("/_meta") {
                (200, PROJECT_META_XML.to_string())
            } else if target.contains("_scmsync.obsinfo") {
                (404, "<status code=\"not_found\" />".to_string())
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
            } else if target.starts_with("/request/") {
                (200, request_xml.to_string())
            } else {
                (404, "<status code=\"not_found\" />".to_string())
            };
            let response = format!(
                "HTTP/1.1 {status} OK\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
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
fn request_accept_live_forward_refused_with_no_devel_names_the_change_devel_command() {
    // The link parent records no devel at all: the accept lands,
    // the forward refuses, and the refusal names the change-devel
    // command that records the source as the devel.
    let (addr, seen) = serve_accept_forward_with_parent_meta(None);
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["--live", "request", "accept", "42"])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "s3cr3t")
        .output()
        .unwrap();
    assert!(
        !out.status.success(),
        "the refused accept exited 0: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(out.status.code(), Some(2));
    // JSON surface (the default format): the refusal is
    // `error.context` and the change-devel command is the
    // structured `error.remediation` field, never buried in the
    // context and never alongside the generic remediation.
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    let value: serde_json::Value = serde_json::from_str(stderr.trim()).expect("stderr is JSON");
    assert_eq!(value["error"]["code"], "invalid_input");
    assert_eq!(
        value["error"]["context"],
        "accepted request 42, but the forward failed: invalid_input: the input is invalid (refusing to forward devel:languages:python/foo: openSUSE:Factory/foo records no devel project)"
    );
    assert_eq!(
        value["error"]["remediation"],
        "record the devel project first: geectl request file-change-devel --source-project 'devel:languages:python' --source-package 'foo' --target-project 'openSUSE:Factory' --target-package 'foo' --description 'Record devel:languages:python as the devel project of openSUSE:Factory/foo' --live"
    );
    // Text surface: the same refusal and hint, as `error:` lines.
    let out = geectl_isolated(&dir)
        .args(["--live", "--format", "text", "request", "accept", "42"])
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "s3cr3t")
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(
        stderr.contains("refusing to forward devel:languages:python/foo: openSUSE:Factory/foo records no devel project"),
        "stderr: {stderr}"
    );
    assert!(
        stderr.contains("remediation: record the devel project first: geectl request file-change-devel --source-project 'devel:languages:python' --source-package 'foo' --target-project 'openSUSE:Factory' --target-package 'foo' --description 'Record devel:languages:python as the devel project of openSUSE:Factory/foo' --live"),
        "stderr: {stderr}"
    );
    // One authoritative hint: a single `remediation:` line, and
    // never the kind's generic "fix the input" line.
    assert_eq!(
        stderr.matches("remediation:").count(),
        1,
        "stderr: {stderr}"
    );
    assert!(
        !stderr.contains("fix the input and retry"),
        "stderr: {stderr}"
    );
    {
        let seen = seen.lock().unwrap();
        assert!(
            seen.iter()
                .any(|r| r.contains("changestate") && r.contains("newstate=accepted")),
            "no accept changestate recorded: {seen:?}"
        );
        assert!(
            !seen.iter().any(|r| r.contains("cmd=create")),
            "a forward was filed after the refusal: {seen:?}"
        );
    }
}

#[test]
fn request_accept_live_forward_refused_with_other_devel_names_the_change_devel_command() {
    // The link parent records devel:languages:ruby, not the
    // forwarding source devel:languages:python: the accept lands,
    // the forward refuses, and the refusal names the change-devel
    // command that records the source as the devel.
    let (addr, seen) = serve_accept_forward_with_parent_meta(Some(("devel:languages:ruby", "foo")));
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["--live", "request", "accept", "42"])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "s3cr3t")
        .output()
        .unwrap();
    assert!(
        !out.status.success(),
        "the refused accept exited 0: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(out.status.code(), Some(2));
    // JSON surface (the default format): the refusal is
    // `error.context` and the change-devel command is the
    // structured `error.remediation` field, never buried in the
    // context and never alongside the generic remediation.
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    let value: serde_json::Value = serde_json::from_str(stderr.trim()).expect("stderr is JSON");
    assert_eq!(value["error"]["code"], "invalid_input");
    assert_eq!(
        value["error"]["context"],
        "accepted request 42, but the forward failed: invalid_input: the input is invalid (refusing to forward devel:languages:python/foo: openSUSE:Factory/foo records devel devel:languages:ruby/foo, not devel:languages:python/foo)"
    );
    assert_eq!(
        value["error"]["remediation"],
        "change the devel project: geectl request file-change-devel --source-project 'devel:languages:python' --source-package 'foo' --target-project 'openSUSE:Factory' --target-package 'foo' --description 'Record devel:languages:python as the devel project of openSUSE:Factory/foo' --live"
    );
    // Text surface: the same refusal and hint, as `error:` lines.
    let out = geectl_isolated(&dir)
        .args(["--live", "--format", "text", "request", "accept", "42"])
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "s3cr3t")
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(
        stderr.contains("refusing to forward devel:languages:python/foo: openSUSE:Factory/foo records devel devel:languages:ruby/foo, not devel:languages:python/foo"),
        "stderr: {stderr}"
    );
    assert!(
        stderr.contains("remediation: change the devel project: geectl request file-change-devel --source-project 'devel:languages:python' --source-package 'foo' --target-project 'openSUSE:Factory' --target-package 'foo' --description 'Record devel:languages:python as the devel project of openSUSE:Factory/foo' --live"),
        "stderr: {stderr}"
    );
    // One authoritative hint: a single `remediation:` line, and
    // never the kind's generic "fix the input" line.
    assert_eq!(
        stderr.matches("remediation:").count(),
        1,
        "stderr: {stderr}"
    );
    assert!(
        !stderr.contains("fix the input and retry"),
        "stderr: {stderr}"
    );
    {
        let seen = seen.lock().unwrap();
        assert!(
            seen.iter()
                .any(|r| r.contains("changestate") && r.contains("newstate=accepted")),
            "no accept changestate recorded: {seen:?}"
        );
        assert!(
            !seen.iter().any(|r| r.contains("cmd=create")),
            "a forward was filed after the refusal: {seen:?}"
        );
    }
}

#[test]
fn request_accept_live_transient_check_failure_accepts_and_reports() {
    // The same refused fixture shape, but the hop read fails
    // transiently (500) instead of refusing: the accept lands,
    // the forward fails with the server's error, and the request
    // stays accepted with the work queued — nothing is declined
    // or filed.
    let (addr, seen) = serve_accept_forward_transient_error();
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["--live", "request", "accept", "42"])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "s3cr3t")
        .output()
        .unwrap();
    assert!(
        !out.status.success(),
        "the transient accept exited 0: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(out.status.code(), Some(6));
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(
        stderr.contains("accepted request 42, but the forward failed"),
        "stderr: {stderr}"
    );
    assert!(stderr.contains("returned 500"), "stderr: {stderr}");
    {
        let seen = seen.lock().unwrap();
        assert!(
            seen.iter()
                .any(|r| r.contains("changestate") && r.contains("newstate=accepted")),
            "no accept changestate recorded: {seen:?}"
        );
        assert!(
            !seen.iter().any(|r| r.contains("newstate=declined")),
            "the transient failure declined the accepted request: {seen:?}"
        );
        assert!(
            !seen.iter().any(|r| r.contains("cmd=create")),
            "a forward was filed after the transient failure: {seen:?}"
        );
    }
}

#[test]
fn request_accept_live_transient_devel_check_failure_accepts_and_reports() {
    // The refused fixture shape, but the devel-record read fails
    // transiently (500) instead of returning a mismatched devel:
    // the hop resolves, the forward fails with a ServerError
    // after the accept lands, and the request stays accepted with
    // the work queued — nothing is declined or filed.
    let (addr, seen) = serve_accept_forward_transient_check_error();
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["--live", "request", "accept", "42"])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "s3cr3t")
        .output()
        .unwrap();
    assert!(
        !out.status.success(),
        "the transient accept exited 0: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(out.status.code(), Some(6));
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(
        stderr.contains("accepted request 42, but the forward failed"),
        "stderr: {stderr}"
    );
    assert!(stderr.contains("returned 500"), "stderr: {stderr}");
    {
        let seen = seen.lock().unwrap();
        assert!(
            seen.iter()
                .any(|r| r.contains("changestate") && r.contains("newstate=accepted")),
            "no accept changestate recorded: {seen:?}"
        );
        assert!(
            !seen.iter().any(|r| r.contains("newstate=declined")),
            "the transient failure declined the accepted request: {seen:?}"
        );
        assert!(
            !seen.iter().any(|r| r.contains("cmd=create")),
            "a forward was filed after the transient check failure: {seen:?}"
        );
    }
}

#[test]
fn request_accept_live_no_forward_skips_the_gate() {
    // The same refused fixture: with --no-forward the accept
    // runs without the devel check, so the request is accepted
    // and nothing is declined or filed.
    let (addr, seen) = serve_accept_forward_refused();
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["--live", "request", "accept", "42", "--no-forward"])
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
    assert_eq!(value["state"], "accepted");
    assert_eq!(value["dry_run"], false);
    {
        let seen = seen.lock().unwrap();
        assert!(
            seen.iter()
                .any(|r| r.contains("changestate") && r.contains("newstate=accepted")),
            "no accept changestate recorded: {seen:?}"
        );
        assert!(
            !seen.iter().any(|r| r.contains("newstate=declined")),
            "the gate declined a --no-forward accept: {seen:?}"
        );
        assert!(
            !seen.iter().any(|r| r.contains("cmd=create")),
            "a forward was filed for a --no-forward accept: {seen:?}"
        );
    }
}

#[test]
fn pull_request_merge_obs_live_forwards_after_merge() {
    // The OBS arm of `pull-request merge` merges with the
    // accept-coupled forward: the same routing stub serves it, and
    // the merge must land before the forward is filed.
    let (addr, seen) = serve_accept_forward_live();
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["--live", "pull-request", "merge", "obs:42"])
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
    assert_eq!(value["reference"], "obs:42");
    assert_eq!(value["status"], "merged");
    assert_eq!(value["dry_run"], false);
    assert_eq!(value["forward"]["actions"][0]["outcome"], "forwarded");
    assert_eq!(
        value["forward"]["actions"][0]["target"],
        "openSUSE:Factory/foo"
    );
    assert_eq!(value["forward"]["actions"][0]["new_id"], 1400001);
    // The guard must drop before the second run: the stub thread
    // takes the same lock per request, and holding it across the
    // run would stall every response.
    {
        let seen = seen.lock().unwrap();
        let change = seen
            .iter()
            .position(|r| r.contains("changestate") && r.contains("newstate=accepted"))
            .expect("no changestate POST recorded");
        let create = seen
            .iter()
            .position(|r| r.contains("cmd=create"))
            .expect("no create POST recorded");
        assert!(
            change < create,
            "the forward was filed before the merge landed: {seen:?}"
        );
    }
    let out = geectl_isolated(&dir)
        .args([
            "--live",
            "--format",
            "text",
            "pull-request",
            "merge",
            "obs:42",
        ])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "s3cr3t")
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "merged obs:42 (now merged); forwarded request 42\nforwarded devel:languages:python/foo to openSUSE:Factory/foo as request 1400001\nskipped: source-vs-base validators: no .spec file in devel:languages:python/foo"
    );
}

#[test]
fn pull_request_merge_obs_live_merges_when_the_forward_is_refused() {
    // The same rename fixture: the merge lands, and the forward
    // then refuses — the refusal is reported, the merged request
    // stands, and nothing is declined or filed.
    let (addr, seen) = serve_accept_forward_refused();
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["--live", "pull-request", "merge", "obs:42"])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "s3cr3t")
        .output()
        .unwrap();
    assert!(
        !out.status.success(),
        "the refused merge exited 0: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(
        stderr.contains("merged request 42, but the forward failed"),
        "stderr: {stderr}"
    );
    assert!(
        stderr.contains("devel:languages:python/bar"),
        "stderr: {stderr}"
    );
    assert!(
        stderr.contains("\"remediation\":\"change the devel project:"),
        "stderr: {stderr}"
    );
    {
        let seen = seen.lock().unwrap();
        assert!(
            seen.iter()
                .any(|r| r.contains("changestate") && r.contains("newstate=accepted")),
            "no accept changestate recorded: {seen:?}"
        );
        assert!(
            !seen.iter().any(|r| r.contains("newstate=declined")),
            "the refusal declined the merged request: {seen:?}"
        );
        assert!(
            !seen.iter().any(|r| r.contains("cmd=create")),
            "a forward was filed after the refusal: {seen:?}"
        );
    }
}

/// A routing stub OBS server for a live merge whose target package
/// has no link parent and whose Factory package records no devel:
/// the merge lands and the forward reports the hop skipped,
/// filing nothing.
fn serve_merge_no_link_parent() -> (
    std::net::SocketAddr,
    std::sync::Arc<std::sync::Mutex<Vec<String>>>,
) {
    use std::io::Write;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen_in_thread = std::sync::Arc::clone(&seen);
    let request_xml = "<request id=\"42\" creator=\"scarabeus_iv\"><action type=\"submit\"><source project=\"home:scarabeus_iv\" package=\"foo\" /><target project=\"devel:languages:python\" package=\"foo\" /></action><state name=\"accepted\" who=\"alice\" when=\"2026-11-24T00:00:00Z\" /><description>Update foo to 2.0</description></request>";
    let directory_xml = "<directory></directory>";
    let meta_xml = "<package name=\"foo\" project=\"openSUSE:Factory\"></package>";
    let empty_collection = "<collection matches=\"0\"></collection>";
    let ok = "<status code=\"ok\" />";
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
            let (status, body) = if method == "POST" && target.contains("changestate") {
                (200, ok.to_string())
            } else if method == "POST" && target.contains("cmd=create") {
                (
                    200,
                    "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>".to_string(),
                )
            } else if is_project_meta_url(target) {
                (200, PROJECT_META_XML.to_string())
            } else if target.contains("/_meta") {
                (200, meta_xml.to_string())
            } else if target.contains("search/project/id")
                || target.contains("search/request")
                || target.contains("search/package")
            {
                (200, empty_collection.to_string())
            } else if target.contains("_scmsync.obsinfo") {
                (404, "<status code=\"not_found\" />".to_string())
            } else if target.contains("/_attribute/OSRT:Config") {
                // An explicit allowing config: the filing guard
                // reads it instead of failing open.
                (
                    200,
                    "<attributes><attribute namespace=\"OSRT\" name=\"Config\"><value>check-source-allow-source-in-sle = True\n</value></attribute></attributes>".to_string(),
                )
            } else if target.starts_with("/source/") {
                (200, directory_xml.to_string())
            } else if target.starts_with("/request/") {
                (200, request_xml.to_string())
            } else {
                (404, "<status code=\"not_found\" />".to_string())
            };
            let response = format!(
                "HTTP/1.1 {status} OK\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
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
fn pull_request_merge_obs_live_no_link_parent_forwards_nothing() {
    // No link parent and no recorded Factory devel mean no hop:
    // the merge lands, the forward reports the action skipped,
    // and nothing is filed.
    let (addr, seen) = serve_merge_no_link_parent();
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["--live", "pull-request", "merge", "obs:42"])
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
    assert_eq!(value["reference"], "obs:42");
    assert_eq!(value["status"], "merged");
    assert_eq!(value["dry_run"], false);
    assert_eq!(value["forward"]["actions"][0]["outcome"], "skipped");
    assert_eq!(
        value["forward"]["actions"][0]["reason"],
        "no openSUSE:Factory package records devel for devel:languages:python/foo"
    );
    assert_eq!(
        value["forward"]["actions"][0]["no_recorded_devel_remediation"],
        "name the intended openSUSE:Factory package explicitly, or record devel:languages:python/foo as its devel project first"
    );
    {
        let seen = seen.lock().unwrap();
        assert!(
            seen.iter()
                .any(|r| r.contains("changestate") && r.contains("newstate=accepted")),
            "no merge changestate recorded: {seen:?}"
        );
        assert!(
            !seen.iter().any(|r| r.contains("cmd=create")),
            "a forward was filed with no hop: {seen:?}"
        );
    }
    let out = geectl_isolated(&dir)
        .args([
            "--live",
            "--format",
            "text",
            "pull-request",
            "merge",
            "obs:42",
        ])
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "s3cr3t")
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "merged obs:42 (now merged); request 42: nothing forwarded\nskipped devel:languages:python/foo: no openSUSE:Factory package records devel for devel:languages:python/foo\nremediation: name the intended openSUSE:Factory package explicitly, or record devel:languages:python/foo as its devel project first"
    );
}

/// The Factory OSRT:Config route naming devel:tools in the
/// devel-whitelist: the known-devel membership a
/// no-recorded-devel Factory filing from devel:tools requires.
fn factory_devel_tools_whitelist_route() -> (String, String) {
    (
        "/source/openSUSE:Factory/_attribute/OSRT:Config".to_string(),
        "<attributes><attribute namespace=\"OSRT\" name=\"Config\"><value>devel-whitelist = devel:tools\n</value></attribute></attributes>".to_string(),
    )
}

/// The `request file` flags for an OBS-native `foo` source to
/// openSUSE:Factory. A non-home source opts out of cleanup, as a
/// real filing from one must; a home source keeps the default.
fn factory_file_flags(source_project: &'static str) -> Vec<&'static str> {
    let mut flags = vec![
        "--source-project",
        source_project,
        "--source-package",
        "foo",
        "--target-project",
        "openSUSE:Factory",
        "--target-package",
        "foo",
        "--description",
        "Update foo to 2.0",
        "--changes-entry",
        "- Update to version 2.0.",
    ];
    if !source_project.starts_with("home:") {
        flags.push("--without-cleanup");
    }
    flags
}

/// A live `request file` to a Factory target that records no devel
/// project files and names the exact change-devel command: the
/// complete, shell-safe command with the required description and
/// `--live`.
#[test]
fn request_file_live_factory_target_without_recorded_devel_names_the_command() {
    let (obs_addr, obs_seen) = serve_routes(vec![
        factory_devel_tools_whitelist_route(),
        (
            "/source/devel:tools/foo/_meta".to_string(),
            "<package name=\"foo\" project=\"devel:tools\"></package>".to_string(),
        ),
        (
            "/source/openSUSE:Factory/foo/_meta".to_string(),
            "<package name=\"foo\" project=\"openSUSE:Factory\"></package>".to_string(),
        ),
        (
            "/source/devel:tools/foo/foo.spec".to_string(),
            "Name: foo\nVersion: 2.0\n".to_string(),
        ),
        (
            "/source/openSUSE:Factory/foo/foo.spec".to_string(),
            "Name: foo\nVersion: 1.0\n".to_string(),
        ),
        (
            "/search/request".to_string(),
            "<collection matches=\"0\"></collection>".to_string(),
        ),
        (
            "/request?cmd=create&addrevision=1".to_string(),
            "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>".to_string(),
        ),
    ]);
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["--live", "request", "file"])
        .args(factory_file_flags("devel:tools"))
        .env("GEECTL_OBS_URL", format!("http://{obs_addr}"))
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
    assert_eq!(value["id"], json!(1400001));
    assert_eq!(value["dry_run"], false);
    assert_eq!(
        value["no_recorded_devel_remediation"],
        "record the devel project: geectl request file-change-devel --source-project 'devel:tools' --source-package 'foo' --target-project 'openSUSE:Factory' --target-package 'foo' --description 'Record devel:tools as the devel project of openSUSE:Factory/foo' --live"
    );
    assert!(
        obs_seen
            .lock()
            .unwrap()
            .iter()
            .any(|t| t.contains("cmd=create")),
        "obs requests: {:?}",
        obs_seen.lock().unwrap()
    );
    // Text mode carries the same command as its own line.
    let out = geectl_isolated(&dir)
        .args(["--live", "--format", "text", "request", "file"])
        .args(factory_file_flags("devel:tools"))
        .env("GEECTL_OBS_URL", format!("http://{obs_addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "s3cr3t")
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        // The validator check runs on the live filing too: the
        // source package has no listing on this server, so the
        // check skips and the live text renders the skip.
        "filed request 1400001 for devel:tools/foo to openSUSE:Factory/foo\nwarning: open-pull-request warnings unavailable: no Gitea client: missing_credentials: no credentials are configured (no Gitea token configured (GEECTL_GITEA_TOKEN or GEECTL_GITEA_TOKEN_FILE))\nskipped: source-vs-base validators: no package devel:tools/foo\nremediation: record the devel project: geectl request file-change-devel --source-project 'devel:tools' --source-package 'foo' --target-project 'openSUSE:Factory' --target-package 'foo' --description 'Record devel:tools as the devel project of openSUSE:Factory/foo' --live"
    );
}

/// A live `request file` from a home/branch source to a Factory
/// target that records no devel project refuses: the source is not
/// a devel project, and nothing is filed.
#[test]
fn request_file_live_factory_target_without_recorded_devel_from_home_refuses() {
    let (obs_addr, obs_seen) = serve_routes(vec![
        (
            "/source/home:alice:branches:openSUSE:Factory/foo/_meta".to_string(),
            "<package name=\"foo\" project=\"home:alice:branches:openSUSE:Factory\"></package>"
                .to_string(),
        ),
        (
            "/source/openSUSE:Factory/foo/_meta".to_string(),
            "<package name=\"foo\" project=\"openSUSE:Factory\"></package>".to_string(),
        ),
        (
            "/source/home:alice:branches:openSUSE:Factory/foo/foo.spec".to_string(),
            "Name: foo\nVersion: 2.0\n".to_string(),
        ),
        (
            "/source/openSUSE:Factory/foo/foo.spec".to_string(),
            "Name: foo\nVersion: 1.0\n".to_string(),
        ),
        (
            "/search/request".to_string(),
            "<collection matches=\"0\"></collection>".to_string(),
        ),
        (
            "/request?cmd=create&addrevision=1".to_string(),
            "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>".to_string(),
        ),
    ]);
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["--live", "request", "file"])
        .args(factory_file_flags("home:alice:branches:openSUSE:Factory"))
        .env("GEECTL_OBS_URL", format!("http://{obs_addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "s3cr3t")
        .output()
        .unwrap();
    assert!(
        !out.status.success(),
        "stdout: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("records no devel project for foo"),
        "stderr: {stderr}"
    );
    assert!(
        stderr.contains("submit foo to a devel project first"),
        "stderr: {stderr}"
    );
    assert!(
        !obs_seen
            .lock()
            .unwrap()
            .iter()
            .any(|t| t.contains("cmd=create")),
        "obs requests: {:?}",
        obs_seen.lock().unwrap()
    );
}

/// A dry-run `request file` to a Factory target that records no
/// devel project files nothing: the dedicated field stays null and
/// the remedy rides the plan, in both the JSON payload and the text.
#[test]
fn request_file_dry_run_factory_target_without_recorded_devel_names_the_command_in_the_plan() {
    let (obs_addr, _) = serve_routes(vec![
        factory_devel_tools_whitelist_route(),
        (
            "/source/openSUSE:Factory/foo/_meta".to_string(),
            "<package name=\"foo\" project=\"openSUSE:Factory\"></package>".to_string(),
        ),
        (
            "/source/devel:tools/foo/_meta".to_string(),
            "<package name=\"foo\" project=\"devel:tools\"></package>".to_string(),
        ),
        (
            "/search/request".to_string(),
            "<collection matches=\"0\"></collection>".to_string(),
        ),
    ]);
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["request", "file"])
        .args(factory_file_flags("devel:tools"))
        .env("GEECTL_OBS_URL", format!("http://{obs_addr}"))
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
    assert_eq!(value["id"], serde_json::Value::Null);
    assert_eq!(value["dry_run"], true);
    assert_eq!(
        value["no_recorded_devel_remediation"],
        serde_json::Value::Null
    );
    let plan = value["plan"].as_array().expect("payload carries a plan");
    assert!(
        plan.iter().any(|line| line.as_str()
            == Some("[dry-run] openSUSE:Factory/foo records no devel project for devel:tools/foo")),
        "plan: {plan:?}"
    );
    assert!(
        plan.iter().any(|line| line.as_str()
            == Some("[dry-run] remediation: record the devel project first: geectl request file-change-devel --source-project 'devel:tools' --source-package 'foo' --target-project 'openSUSE:Factory' --target-package 'foo' --description 'Record devel:tools as the devel project of openSUSE:Factory/foo' --live")),
        "plan: {plan:?}"
    );
    // Text mode carries the same command as its own line.
    let out = geectl_isolated(&dir)
        .args(["--format", "text", "request", "file"])
        .args(factory_file_flags("devel:tools"))
        .env("GEECTL_OBS_URL", format!("http://{obs_addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "s3cr3t")
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "dry-run: would file request for devel:tools/foo to openSUSE:Factory/foo\nremediation: record the devel project first: geectl request file-change-devel --source-project 'devel:tools' --source-package 'foo' --target-project 'openSUSE:Factory' --target-package 'foo' --description 'Record devel:tools as the devel project of openSUSE:Factory/foo' --live"
    );
}

/// A dry-run `request refile` to a Factory target that records no
/// devel project carries the same null-field / plan remedy contract.
#[test]
fn request_refile_dry_run_factory_target_without_recorded_devel_names_the_command_in_the_plan() {
    let (obs_addr, _) = serve_routes(vec![
        factory_devel_tools_whitelist_route(),
        (
            "/source/openSUSE:Factory/foo/_meta".to_string(),
            "<package name=\"foo\" project=\"openSUSE:Factory\"></package>".to_string(),
        ),
        (
            "/source/devel:tools/foo/_meta".to_string(),
            "<package name=\"foo\" project=\"devel:tools\"></package>".to_string(),
        ),
        (
            "/search/request".to_string(),
            "<collection matches=\"0\"></collection>".to_string(),
        ),
    ]);
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["request", "refile", "--supersede", "42"])
        .args(factory_file_flags("devel:tools"))
        .env("GEECTL_OBS_URL", format!("http://{obs_addr}"))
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
    assert_eq!(value["id"], serde_json::Value::Null);
    assert_eq!(value["dry_run"], true);
    assert_eq!(
        value["no_recorded_devel_remediation"],
        serde_json::Value::Null
    );
    let plan = value["plan"].as_array().expect("payload carries a plan");
    assert!(
        plan.iter().any(|line| line.as_str()
            == Some("[dry-run] remediation: record the devel project first: geectl request file-change-devel --source-project 'devel:tools' --source-package 'foo' --target-project 'openSUSE:Factory' --target-package 'foo' --description 'Record devel:tools as the devel project of openSUSE:Factory/foo' --live")),
        "plan: {plan:?}"
    );
}

/// A dry-run `request file` to a Factory target that records no
/// devel project, whose source package meta 404s (absent or hidden
/// from this caller): the git-backed status is unknown, so the
/// plan and the text name neither the change-devel command — it is
/// declined for a git-backed source — nor the Factory git file.
#[test]
fn request_file_dry_run_factory_target_unknown_git_backed_names_no_command_in_the_plan() {
    let (obs_addr, _) = serve_routes(vec![
        factory_devel_tools_whitelist_route(),
        (
            "/source/openSUSE:Factory/foo/_meta".to_string(),
            "<package name=\"foo\" project=\"openSUSE:Factory\"></package>".to_string(),
        ),
        (
            "/search/request".to_string(),
            "<collection matches=\"0\"></collection>".to_string(),
        ),
    ]);
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["request", "file"])
        .args(factory_file_flags("devel:tools"))
        .env("GEECTL_OBS_URL", format!("http://{obs_addr}"))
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
    assert_eq!(value["id"], serde_json::Value::Null);
    assert_eq!(value["dry_run"], true);
    assert_eq!(
        value["no_recorded_devel_remediation"],
        serde_json::Value::Null
    );
    let plan = value["plan"].as_array().expect("payload carries a plan");
    assert!(
        plan.iter().any(|line| line.as_str()
            == Some("[dry-run] remediation: the git-backed status of devel:tools/foo could not be determined; check whether the source is git-backed before recording its devel project")),
        "plan: {plan:?}"
    );
    assert!(
        plan.iter()
            .all(|line| !line.as_str().unwrap_or("").contains("file-change-devel")),
        "plan: {plan:?}"
    );
    // Text mode carries the same unknown remediation as its own line.
    let out = geectl_isolated(&dir)
        .args(["--format", "text", "request", "file"])
        .args(factory_file_flags("devel:tools"))
        .env("GEECTL_OBS_URL", format!("http://{obs_addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "s3cr3t")
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "dry-run: would file request for devel:tools/foo to openSUSE:Factory/foo\nremediation: the git-backed status of devel:tools/foo could not be determined; check whether the source is git-backed before recording its devel project"
    );
}

#[test]
fn pull_request_merge_obs_dry_run_plans_the_forward() {
    // No server: the dry run plans the merge and the forward
    // after it, and changes nothing.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["pull-request", "merge", "obs:42"])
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
    assert_eq!(value["reference"], "obs:42");
    assert!(value["status"].is_null());
    assert_eq!(value["dry_run"], true);
    assert_plan_non_empty(&value);
    assert!(
        value["plan"].as_array().unwrap().iter().any(|line| line
            .as_str()
            .unwrap_or("")
            .contains("[dry-run] would: forward request 42 after merge")),
        "plan: {}",
        value["plan"]
    );
    let out = geectl_isolated(&dir)
        .args(["--format", "text", "pull-request", "merge", "obs:42"])
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "test-password")
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "dry-run: would merge obs:42; branch cleanup not run; would forward after merge"
    );
}

#[test]
fn request_show_without_credentials_text_error_renders_as_text() {
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["--format", "text", "request", "show", "42"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(51));
    assert!(String::from_utf8_lossy(&out.stdout).is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("error:"), "stderr: {stderr}");
    assert!(stderr.contains("remediation:"), "stderr: {stderr}");
    assert!(
        !stderr.trim_start().starts_with('{'),
        "stderr is not JSON in text mode: {stderr}"
    );
}

#[test]
fn request_show_with_half_configured_credentials_names_the_misconfiguration() {
    // Guards the premise of the dry-run test below: the username
    // really reaches the binary, so a partial credential set fails
    // resolution with the precise error instead of silently
    // resolving to no credentials.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .env("GEECTL_OBS_USERNAME", "alice")
        .args(["request", "show", "42"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(9));
    let err = error_of(&out);
    assert!(err["error"]["code"].as_str() == Some("config_error"));
    assert!(
        err["error"]["context"]
            .as_str()
            .unwrap()
            .contains("GEECTL_OBS_USERNAME is set but no SSH key (GEECTL_OBS_SSH_KEY) or password source (GEECTL_OBS_PASSWORD or GEECTL_OBS_PASSWORD_FILE) is"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn request_accept_dry_run_with_half_configured_credentials_fails_with_config_error() {
    // Credentials resolve the same in dry-run and live: a
    // half-configured set fails fast before any work.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .env("GEECTL_OBS_USERNAME", "alice")
        .args(["request", "accept", "42", "--comment", "looks good"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(9));
    let err = error_of(&out);
    assert!(err["error"]["code"].as_str() == Some("config_error"));
    assert!(
        err["error"]["context"]
            .as_str()
            .unwrap()
            .contains("GEECTL_OBS_USERNAME is set but no SSH key (GEECTL_OBS_SSH_KEY) or password source (GEECTL_OBS_PASSWORD or GEECTL_OBS_PASSWORD_FILE) is"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn request_accept_dry_run_text_echoes_the_comment() {
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "--format",
            "text",
            "request",
            "accept",
            "42",
            "--comment",
            "looks good",
        ])
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "dry-run: would change request 42 to accepted \u{2014} looks good; branch cleanup not run; would forward after accept"
    );
}

#[test]
fn request_try_change_state_dry_run_names_target_state() {
    // The dry-run reads the request back first: the stub answers
    // request 42 in review, so the change would happen.
    let (obs_addr, obs_seen) = serve_routes(vec![(
        "/request/42".to_string(),
        REQUEST_STUB_XML_REVIEW.to_string(),
    )]);
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "request",
            "try-change-state",
            "42",
            "accepted",
            "--comment",
            "looks good",
        ])
        .env("GEECTL_OBS_URL", format!("http://{obs_addr}"))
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
    assert_eq!(value["target_state"], "accepted");
    assert_eq!(value["changed"], true);
    assert_eq!(value["dry_run"], true);
    assert_plan_non_empty(&value);
    assert_eq!(value["comment"], "looks good");
    let seen = obs_seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0], "/request/42?withhistory=1");
}

#[test]
fn request_try_change_state_dry_run_text_echoes_the_comment() {
    let (obs_addr, obs_seen) = serve_routes(vec![(
        "/request/42".to_string(),
        REQUEST_STUB_XML_REVIEW.to_string(),
    )]);
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "--format",
            "text",
            "request",
            "try-change-state",
            "42",
            "accepted",
            "--comment",
            "looks good",
        ])
        .env("GEECTL_OBS_URL", format!("http://{obs_addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "s3cr3t")
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "dry-run: would try to change request 42 to accepted \u{2014} looks good"
    );
    let seen = obs_seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0], "/request/42?withhistory=1");
}

#[test]
fn request_try_change_state_dry_run_refuses_superseded_target() {
    // The target is validated before the read: superseding needs a
    // replacement id, so the dry-run refuses without credentials
    // and without a server.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["request", "try-change-state", "42", "superseded"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stdout).is_empty());
    assert_eq!(error_of(&out)["error"]["code"], "invalid_input");
}

#[test]
fn request_try_change_state_dry_run_without_credentials_fails_with_missing_credentials_error() {
    // The credential gate runs before the read, and the read needs
    // credentials: without them the preview fails closed instead of
    // claiming a change it cannot verify.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "request",
            "try-change-state",
            "42",
            "accepted",
            "--comment",
            "looks good",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(51));
    assert!(String::from_utf8_lossy(&out.stdout).is_empty());
    assert_eq!(error_of(&out)["error"]["code"], "missing_credentials");
}

#[test]
fn request_try_change_state_dry_run_false_when_already_in_the_target_state() {
    // The stub answers request 42 already accepted, so the dry-run
    // reports false and the plan carries the skip, not the change.
    let (obs_addr, obs_seen) = serve_routes(vec![(
        "/request/42".to_string(),
        REQUEST_STUB_XML.to_string(),
    )]);
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["request", "try-change-state", "42", "accepted"])
        .env("GEECTL_OBS_URL", format!("http://{obs_addr}"))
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
    assert_eq!(value["changed"], false);
    assert_eq!(value["dry_run"], true);
    let plan = value["plan"].as_array().expect("payload carries a plan");
    assert_eq!(plan.len(), 1);
    assert_eq!(
        plan[0],
        "[dry-run] request 42 already accepted; nothing to change"
    );
    let seen = obs_seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0], "/request/42?withhistory=1");
}

#[test]
fn request_try_change_state_dry_run_text_names_already_in_target_state() {
    let (obs_addr, _) = serve_routes(vec![(
        "/request/42".to_string(),
        REQUEST_STUB_XML.to_string(),
    )]);
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "--format",
            "text",
            "request",
            "try-change-state",
            "42",
            "accepted",
            "--comment",
            "looks good",
        ])
        .env("GEECTL_OBS_URL", format!("http://{obs_addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "s3cr3t")
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "dry-run: request 42 already accepted; nothing to change \u{2014} looks good"
    );
}

#[test]
fn request_try_change_state_dry_run_not_found_when_request_missing() {
    // No route matches the read, so the stub 404s and the dry-run
    // reports not_found instead of planning a change.
    let (obs_addr, _) = serve_routes(vec![]);
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["request", "try-change-state", "999999999", "declined"])
        .env("GEECTL_OBS_URL", format!("http://{obs_addr}"))
        .env("GEECTL_OBS_USERNAME", "alice")
        .env("GEECTL_OBS_PASSWORD", "s3cr3t")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&out.stdout).is_empty());
    assert_eq!(error_of(&out)["error"]["code"], "not_found");
}

#[test]
fn request_add_comment_dry_run_text_echoes_the_body() {
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "--format",
            "text",
            "request",
            "add-comment",
            "42",
            "--body",
            "please rebase",
        ])
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "dry-run: would comment on request 42: please rebase"
    );
}

#[test]
fn request_add_comment_diff_anchor_dry_run_carries_the_anchor() {
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "request",
            "add-comment",
            "42",
            "--body",
            "please fix",
            "--target-project",
            "openSUSE:Factory",
            "--target-package",
            "vim",
            "--filename",
            "vim.spec",
            "--diff-line-number",
            "42",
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
    let value: serde_json::Value =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(value["anchor"]["target_project"], "openSUSE:Factory");
    assert_eq!(value["anchor"]["target_package"], "vim");
    assert_eq!(value["anchor"]["filename"], "vim.spec");
    assert_eq!(value["anchor"]["diff_line_number"], 42);
    assert_eq!(value["anchor_verified"], false);
    assert_eq!(value["dry_run"], true);
    assert_plan_non_empty(&value);
}

#[test]
fn request_add_comment_partial_diff_anchor_fails_closed() {
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "request",
            "add-comment",
            "42",
            "--body",
            "please fix",
            "--diff-line-number",
            "42",
        ])
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(error_of(&out)["error"]["code"], "invalid_input");
}

#[test]
fn request_add_comment_target_and_action_id_together_fails_closed() {
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "request",
            "add-comment",
            "42",
            "--body",
            "please fix",
            "--target-project",
            "openSUSE:Factory",
            "--action-id",
            "7",
        ])
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(error_of(&out)["error"]["code"], "invalid_input");
}

#[test]
fn request_add_comment_bad_action_id_error_names_the_action_id() {
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "request",
            "add-comment",
            "42",
            "--body",
            "please fix",
            "--action-id",
            "x",
        ])
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let error = error_of(&out);
    assert_eq!(error["error"]["code"], "invalid_input");
    let message = error["error"]["context"].as_str().unwrap_or_default();
    assert!(
        message.contains("action id"),
        "the error labels the action id: {message}"
    );
}

#[test]
fn request_search_with_invalid_since_fails_closed_without_credentials() {
    // Auth precedes validation: the date validates while the
    // search builds after the client resolves, so a bad date
    // fails closed (51) with no credentials configured, and as
    // InvalidInput once they resolve.
    let dir = TempDir::new();
    let args = ["request", "search", "--since", "garbage"];
    let out = geectl_isolated(&dir).args(args).output().unwrap();
    assert_eq!(out.status.code(), Some(51));
    assert_eq!(error_of(&out)["error"]["code"], "missing_credentials");
    let out = geectl_isolated(&dir)
        .args(args)
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(error_of(&out)["error"]["code"], "invalid_input");
}

#[test]
fn request_search_with_zero_limit_fails_closed_without_credentials() {
    // Auth precedes validation: the limit validates while the
    // search builds after the client resolves, so a zero limit
    // fails closed (51) with no credentials configured, and as
    // InvalidInput once they resolve.
    let dir = TempDir::new();
    let args = ["request", "search", "--limit", "0"];
    let out = geectl_isolated(&dir).args(args).output().unwrap();
    assert_eq!(out.status.code(), Some(51));
    assert_eq!(error_of(&out)["error"]["code"], "missing_credentials");
    let out = geectl_isolated(&dir)
        .args(args)
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(error_of(&out)["error"]["code"], "invalid_input");
}

#[test]
fn request_search_with_since_and_limit_without_credentials_fails_with_missing_credentials_error() {
    // Valid filters pass validation, so the run reaches credential
    // resolution and fails there, with MissingCredentials (exit 51).
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["request", "search", "--since", "2026-10-01", "--limit", "5"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(51));
    assert_eq!(error_of(&out)["error"]["code"], "missing_credentials");
}

#[test]
fn request_search_with_unknown_type_fails_closed_without_credentials() {
    // Auth precedes validation: the search builds and validates
    // after the client resolves, so an invalid filter fails
    // closed (51) with no credentials configured, and as
    // InvalidInput once they resolve.
    let dir = TempDir::new();
    let args = ["request", "search", "--type", "bogus"];
    let out = geectl_isolated(&dir).args(args).output().unwrap();
    assert_eq!(out.status.code(), Some(51));
    assert_eq!(error_of(&out)["error"]["code"], "missing_credentials");
    let out = geectl_isolated(&dir)
        .args(args)
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(error_of(&out)["error"]["code"], "invalid_input");
}

#[test]
fn request_search_with_quoted_reviewer_reaches_credentials() {
    // A quoted reviewer is valid now — the filter renders the
    // quote with concat() — so the run reaches credential
    // resolution and fails there, with MissingCredentials (exit 51).
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["request", "search", "--reviewer", "o'brien"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(51));
    assert_eq!(error_of(&out)["error"]["code"], "missing_credentials");
}

#[test]
fn request_file_change_devel_dry_run_text_names_source_and_target() {
    let dir = TempDir::new();
    let (addr, _seen) = serve_routes(vec![(
        "/search/request".to_string(),
        "<collection matches=\"0\"></collection>".to_string(),
    )]);
    let out = geectl_isolated(&dir)
        .args([
            "--format",
            "text",
            "request",
            "file-change-devel",
            "--source-project",
            "devel:foo",
            "--source-package",
            "bar",
            "--target-project",
            "home:foo",
            "--target-package",
            "bar",
            "--description",
            "Move bar to devel",
        ])
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "dry-run: would file change-devel request for devel:foo/bar to home:foo/bar"
    );
}

#[test]
fn request_file_change_devel_dry_run_xml_names_new_devel_as_source() {
    // #565: the plan XML pins source (new devel) and target (package whose devel changes).
    let dir = TempDir::new();
    let (addr, _seen) = serve_routes(vec![(
        "/search/request".to_string(),
        "<collection matches=\"0\"></collection>".to_string(),
    )]);
    let out = geectl_isolated(&dir)
        .args([
            "request",
            "file-change-devel",
            "--source-project",
            "devel:foo",
            "--source-package",
            "bar",
            "--target-project",
            "home:foo",
            "--target-package",
            "baz",
            "--description",
            "Move baz to devel",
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
    assert_eq!(value["source_project"], "devel:foo");
    assert_eq!(value["source_package"], "bar");
    assert_eq!(value["target_project"], "home:foo");
    assert_eq!(value["target_package"], "baz");
    let plan = value["plan"].as_array().expect("payload carries a plan");
    let plan_text = plan
        .iter()
        .filter_map(|line| line.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        plan_text.contains("<source project=\"devel:foo\" package=\"bar\" />"),
        "plan XML names the new devel as source: {plan_text}"
    );
    assert!(
        plan_text.contains("<target project=\"home:foo\" package=\"baz\" />"),
        "plan XML names the package whose devel changes as target: {plan_text}"
    );
}

#[test]
fn request_file_add_role_dry_run_names_the_grantee() {
    let dir = TempDir::new();
    let (addr, _seen) = serve_routes(vec![(
        "/search/request".to_string(),
        "<collection matches=\"0\"></collection>".to_string(),
    )]);
    let out = geectl_isolated(&dir)
        .args([
            "request",
            "file-add-role",
            "--target-project",
            "foo",
            "--target-package",
            "bar",
            "--person",
            "alice",
            "--person-role",
            "maintainer",
            "--description",
            "Grant alice the maintainer role on bar",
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
    assert_eq!(value["id"], serde_json::Value::Null);
    assert_eq!(value["dry_run"], true);
    assert_plan_non_empty(&value);
    assert_eq!(value["target_project"], "foo");
    assert_eq!(value["target_package"], "bar");
    assert_eq!(
        value["person"],
        json!({"name": "alice", "role": "maintainer"})
    );
    assert_eq!(value["group"], serde_json::Value::Null);
    assert_eq!(
        value["description"],
        "Grant alice the maintainer role on bar"
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("[dry-run]"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn request_file_add_role_group_only_dry_run_names_the_group() {
    // Project-level grant: no package, group only.
    let dir = TempDir::new();
    let (addr, _seen) = serve_routes(vec![(
        "/search/request".to_string(),
        "<collection matches=\"0\"></collection>".to_string(),
    )]);
    let out = geectl_isolated(&dir)
        .args([
            "request",
            "file-add-role",
            "--target-project",
            "foo",
            "--group",
            "factory-maintainers",
            "--group-role",
            "reviewer",
            "--description",
            "Grant the group the reviewer role on foo",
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
    assert_eq!(value["id"], serde_json::Value::Null);
    assert_eq!(value["dry_run"], true);
    assert_plan_non_empty(&value);
    assert_eq!(value["target_project"], "foo");
    assert_eq!(value["target_package"], serde_json::Value::Null);
    assert_eq!(value["person"], serde_json::Value::Null);
    assert_eq!(
        value["group"],
        json!({"name": "factory-maintainers", "role": "reviewer"})
    );
    assert_eq!(
        value["description"],
        "Grant the group the reviewer role on foo"
    );
}

#[test]
fn request_file_add_role_person_and_group_dry_run_names_both() {
    // Person and group together carry the same role: the server
    // keeps one role per action.
    let dir = TempDir::new();
    let (addr, _seen) = serve_routes(vec![(
        "/search/request".to_string(),
        "<collection matches=\"0\"></collection>".to_string(),
    )]);
    let out = geectl_isolated(&dir)
        .args([
            "request",
            "file-add-role",
            "--target-project",
            "foo",
            "--target-package",
            "bar",
            "--person",
            "alice",
            "--person-role",
            "maintainer",
            "--group",
            "factory-maintainers",
            "--group-role",
            "maintainer",
            "--description",
            "Grant roles on bar",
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
    assert_plan_non_empty(&value);
    assert_eq!(
        value["person"],
        json!({"name": "alice", "role": "maintainer"})
    );
    assert_eq!(
        value["group"],
        json!({"name": "factory-maintainers", "role": "maintainer"})
    );
}

#[test]
fn request_file_add_role_dry_run_text_names_the_grantee_and_target() {
    let dir = TempDir::new();
    let (addr, _seen) = serve_routes(vec![(
        "/search/request".to_string(),
        "<collection matches=\"0\"></collection>".to_string(),
    )]);
    let out = geectl_isolated(&dir)
        .args([
            "--format",
            "text",
            "request",
            "file-add-role",
            "--target-project",
            "foo",
            "--target-package",
            "bar",
            "--person",
            "alice",
            "--person-role",
            "maintainer",
            "--description",
            "Grant alice the maintainer role on bar",
        ])
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "dry-run: would file add-role request for person alice as maintainer on foo/bar"
    );
}

#[test]
fn request_file_add_role_refuses_different_roles() {
    // Auth precedes validation: the payload refuses a person and
    // a group with different roles after the client resolves —
    // the server keeps one role per action — so with no
    // credentials the run fails closed (51), and as InvalidInput
    // once they resolve.
    let dir = TempDir::new();
    let args = [
        "request",
        "file-add-role",
        "--target-project",
        "foo",
        "--target-package",
        "bar",
        "--person",
        "alice",
        "--person-role",
        "maintainer",
        "--group",
        "factory-maintainers",
        "--group-role",
        "reviewer",
        "--description",
        "Grant roles on bar",
    ];
    let out = geectl_isolated(&dir).args(args).output().unwrap();
    assert_eq!(out.status.code(), Some(51));
    assert_eq!(error_of(&out)["error"]["code"], "missing_credentials");
    let out = geectl_isolated(&dir)
        .args(args)
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(error_of(&out)["error"]["code"], "invalid_input");
}

#[test]
fn request_file_add_role_refuses_no_grantee() {
    // Auth precedes validation: the payload refuses a filing
    // with no grantee after the client resolves, so with no
    // credentials the run fails closed (51), and as InvalidInput
    // once they resolve.
    let dir = TempDir::new();
    let args = [
        "request",
        "file-add-role",
        "--target-project",
        "foo",
        "--description",
        "Grant a role",
    ];
    let out = geectl_isolated(&dir).args(args).output().unwrap();
    assert_eq!(out.status.code(), Some(51));
    assert_eq!(error_of(&out)["error"]["code"], "missing_credentials");
    let out = geectl_isolated(&dir)
        .args(args)
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(error_of(&out)["error"]["code"], "invalid_input");
}

#[test]
fn request_file_add_role_live_against_closed_port_fails_with_network_error() {
    // `--live` flows through main.rs into the filing: with
    // credentials set and the base URL on a closed loopback port,
    // the dedup search fails with a network error instead of
    // silently dry-running.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args([
            "--live",
            "request",
            "file-add-role",
            "--target-project",
            "foo",
            "--person",
            "alice",
            "--person-role",
            "maintainer",
            "--description",
            "Grant a role",
        ])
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
fn request_file_add_role_live_with_half_configured_credentials_fails_fast() {
    // A live run resolves credentials up front: a username without
    // a password source fails before any filing work.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .env("GEECTL_OBS_USERNAME", "alice")
        .args([
            "--live",
            "request",
            "file-add-role",
            "--target-project",
            "foo",
            "--person",
            "alice",
            "--person-role",
            "maintainer",
            "--description",
            "Grant a role",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(9));
    let err = error_of(&out);
    assert!(err["error"]["code"].as_str() == Some("config_error"));
    assert!(
        err["error"]["context"]
            .as_str()
            .unwrap()
            .contains("GEECTL_OBS_USERNAME is set but no SSH key (GEECTL_OBS_SSH_KEY) or password source (GEECTL_OBS_PASSWORD or GEECTL_OBS_PASSWORD_FILE) is"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn request_file_add_role_dry_run_with_half_configured_credentials_fails_with_config_error() {
    // Credentials resolve the same in dry-run and live: a
    // half-configured set fails fast before any work.
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .env("GEECTL_OBS_USERNAME", "alice")
        .args([
            "request",
            "file-add-role",
            "--target-project",
            "foo",
            "--person",
            "alice",
            "--person-role",
            "maintainer",
            "--description",
            "Grant a role",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(9));
    let err = error_of(&out);
    assert!(err["error"]["code"].as_str() == Some("config_error"));
    assert!(
        err["error"]["context"]
            .as_str()
            .unwrap()
            .contains("GEECTL_OBS_USERNAME is set but no SSH key (GEECTL_OBS_SSH_KEY) or password source (GEECTL_OBS_PASSWORD or GEECTL_OBS_PASSWORD_FILE) is"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn request_file_maintenance_incident_dry_run_text_names_the_release_project() {
    let dir = TempDir::new();
    let (addr, _seen) = serve_routes(vec![(
        "/search/request".to_string(),
        "<collection matches=\"0\"></collection>".to_string(),
    )]);
    let out = geectl_isolated(&dir)
        .args([
            "--format",
            "text",
            "request",
            "file-maintenance-incident",
            "--source-project",
            "home:foo",
            "--source-package",
            "bar",
            "--target-project",
            "openSUSE:Maintenance",
            "--release-project",
            "openSUSE:Maintenance:123",
            "--description",
            "Fix bar",
        ])
        .env("GEECTL_OBS_USERNAME", "test")
        .env("GEECTL_OBS_PASSWORD", "test")
        .env("GEECTL_OBS_URL", format!("http://{addr}"))
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("releasing into openSUSE:Maintenance:123"),
        "stdout: {}",
        String::from_utf8_lossy(&out.stdout)
    );
}

#[test]
fn request_decline_dry_run_carries_a_plan() {
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["request", "decline", "42", "--comment", "not yet"])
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
    assert_eq!(value["id"], json!(42));
    assert_eq!(value["state"], "declined");
    assert_eq!(value["dry_run"], true);
    assert_plan_non_empty(&value);
}

#[test]
fn request_revoke_dry_run_carries_a_plan() {
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["request", "revoke", "42"])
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
    assert_eq!(value["id"], json!(42));
    assert_eq!(value["state"], "revoked");
    assert_eq!(value["dry_run"], true);
    assert_plan_non_empty(&value);
}

#[test]
fn request_change_state_dry_run_carries_a_plan() {
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["request", "change-state", "42", "accepted"])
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
    assert_eq!(value["id"], json!(42));
    assert_eq!(value["state"], "accepted");
    assert_eq!(value["dry_run"], true);
    assert_plan_non_empty(&value);
}

#[test]
fn request_add_comment_dry_run_carries_a_plan() {
    let dir = TempDir::new();
    let out = geectl_isolated(&dir)
        .args(["request", "add-comment", "42", "--body", "please rebase"])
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
    assert_eq!(value["id"], json!(42));
    assert_eq!(value["dry_run"], true);
    assert_plan_non_empty(&value);
}
