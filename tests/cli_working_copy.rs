//! Integration tests: the working-copy leaves as a binary.
//!
//! These run the built binary via `cargo test` (using
//! `CARGO_BIN_EXE_geectl`, set by Cargo for integration tests).
//! The live tests run against a loopback server that serves both
//! halves of the checkout — the Gitea pull-request read and the
//! git smart-HTTP clone — and enforces the alias token on both,
//! so they pin that `--instance` authenticates the clone, the
//! update fetch, and the commit push as the same alias `pr_get`
//! uses.

// Integration tests drive the binary and the process environment directly, outside the library env seam.
#![allow(clippy::disallowed_methods)]
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;

#[path = "common/mod.rs"]
mod common;

use common::geectl_isolated;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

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
            "geectl-cli-working-copy-test-{}-{nanos}-{n}",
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

/// Run git in `dir`, failing the test on a non-zero exit. Signing
/// is off: a developer's global signing config must not sign
/// fixture commits or pushes.
fn git(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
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
        .expect("run git");
    assert!(
        out.status.success(),
        "git {} failed: {}",
        args.join(" "),
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Run git in `dir` and return its trimmed stdout.
fn git_out(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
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
        .expect("run git");
    assert!(
        out.status.success(),
        "git {} failed: {}",
        args.join(" "),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn write_file(dir: &Path, name: &str, content: &str) {
    fs::write(dir.join(name), content).expect("write fixture file");
}

/// A bare origin repository with a `main` branch holding one
/// commit and a `feature` branch holding one more, at
/// `dir/bob/foo.git` — the head repo the pull-request JSON names,
/// stored with the `.git` suffix the way Gitea stores it.
/// Served over smart HTTP by [`PrOriginServer`].
struct PrOrigin {
    head: String,
}

fn git_pr_origin(dir: &Path) -> PrOrigin {
    let repo = dir.join("bob").join("foo.git");
    git(dir, &["init", "--bare", "-b", "main", "bob/foo.git"]);
    git(&repo, &["config", "http.receivepack", "true"]);
    let work = dir.join("work-origin");
    git(dir, &["clone", "--quiet", "bob/foo.git", "work-origin"]);
    git(&work, &["config", "--local", "user.name", "geectl"]);
    git(
        &work,
        &["config", "--local", "user.email", "geectl@localhost"],
    );
    write_file(&work, "foo.spec", "Name: foo\n");
    git(&work, &["add", "-A"]);
    git(
        &work,
        &["commit", "--quiet", "--no-verify", "-m", "initial"],
    );
    git(&work, &["push", "--quiet", "origin", "main"]);
    git(&work, &["checkout", "-b", "feature"]);
    write_file(&work, "feature.txt", "feature\n");
    git(&work, &["add", "-A"]);
    git(
        &work,
        &["commit", "--quiet", "--no-verify", "-m", "feature"],
    );
    git(&work, &["push", "--quiet", "origin", "feature"]);
    let head = git_out(&work, &["rev-parse", "HEAD"]);
    PrOrigin { head }
}

/// The Gitea pull-request JSON for `pr_get`: head repo `bob/foo`
/// at branch `feature`, base repo `alice/foo`.
fn pr_json(head_sha: &str) -> String {
    format!(
        r#"{{"id": 7, "number": 7, "user": {{"login": "alice"}}, "title": "trivial fix", "body": null, "labels": [], "state": "open", "draft": false, "merged": false, "mergeable": true, "head": {{"label": "bob:feature", "ref": "feature", "sha": "{head_sha}", "repo": {{"full_name": "bob/foo"}}}}, "base": {{"label": "alice:main", "ref": "main", "sha": "{head_sha}", "repo": {{"full_name": "alice/foo"}}}}, "future_field": "tolerated"}}"#
    )
}

/// One observed request: its path and the `Authorization` header
/// it carried, or `"<missing>"` when it carried none.
type AuthRecord = (String, String);

/// A `git http-backend` server rooted at `root`, serving smart
/// HTTP on 127.0.0.1 — plus the one Gitea route `checkout-pr`
/// calls before cloning. Every request must carry the alias token:
/// `Bearer <token>` on the API route (the Gitea client) and
/// `token <token>` on the git routes (the clone's extra header).
/// Anything else gets a 401, and every header seen is recorded,
/// so the test proves both halves authenticated as the same alias.
/// Each request spawns `git http-backend` with the CGI environment
/// (all request headers as `HTTP_*`, so `Git-Protocol: version=2`
/// reaches it), and the response is written back with
/// `Connection: close`.
struct PrOriginServer {
    port: u16,
    shutdown: Arc<AtomicBool>,
    records: Arc<Mutex<Vec<AuthRecord>>>,
}

impl PrOriginServer {
    fn new(root: PathBuf, pr_body: String, token: String) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind the origin server");
        let port = listener.local_addr().expect("origin address").port();
        let shutdown = Arc::new(AtomicBool::new(false));
        let flag = shutdown.clone();
        let records = Arc::new(Mutex::new(Vec::new()));
        let seen = records.clone();
        // `git --exec-path` locates `git-http-backend` for this git
        // installation.
        let exec_path = Command::new("git")
            .arg("--exec-path")
            .output()
            .map(|out| String::from_utf8_lossy(&out.stdout).trim().to_string())
            .unwrap_or_default();
        let backend = PathBuf::from(exec_path).join("git-http-backend");
        std::thread::spawn(move || {
            while !flag.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let root = root.clone();
                        let backend = backend.clone();
                        let pr_body = pr_body.clone();
                        let token = token.clone();
                        let seen = seen.clone();
                        std::thread::spawn(move || {
                            serve_origin(stream, &root, &backend, &pr_body, &token, &seen);
                        });
                    }
                    Err(_) => {
                        std::thread::sleep(std::time::Duration::from_millis(10));
                    }
                }
            }
        });
        PrOriginServer {
            port,
            shutdown,
            records,
        }
    }

    fn records(&self) -> Vec<AuthRecord> {
        self.records.lock().expect("read auth records").clone()
    }
}

impl Drop for PrOriginServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        // Wake the accept loop so the thread exits.
        let _ = TcpStream::connect(("127.0.0.1", self.port));
    }
}

fn serve_origin(
    stream: TcpStream,
    root: &Path,
    backend: &Path,
    pr_body: &str,
    token: &str,
    records: &Arc<Mutex<Vec<AuthRecord>>>,
) {
    use std::io::BufReader;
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
    let mut authorization = "<missing>".to_string();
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
        } else if name.eq_ignore_ascii_case("authorization") {
            authorization = value.clone();
        }
        let env_name = format!("HTTP_{}", name.to_ascii_uppercase().replace('-', "_"));
        header_env.push((env_name, value));
    }
    let mut body = vec![0u8; content_length];
    if reader.read_exact(&mut body).is_err() {
        return;
    }
    // The request is fully read: the reader turns back into the
    // stream for the response.
    let mut stream = reader.into_inner();
    records
        .lock()
        .expect("record the auth header")
        .push((path.clone(), authorization.clone()));

    // The pull-request read: the Gitea client authenticates with a
    // Bearer token.
    if path == "/api/v1/repos/alice/foo/pulls/7" && method == "GET" {
        if authorization == format!("Bearer {token}") {
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                pr_body.len(),
                pr_body
            );
            let _ = stream.write_all(response.as_bytes());
        } else {
            let _ = stream.write_all(
                b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
        }
        return;
    }
    // The clone: git sends the token as an extra header.
    if path.starts_with("/bob/foo.git/") {
        if authorization != format!("token {token}") {
            let _ = stream.write_all(
                b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
            return;
        }
        serve_http_backend(
            stream,
            root,
            backend,
            &method,
            &path,
            &query,
            content_length,
            &content_type,
            body,
            header_env,
        );
        return;
    }
    let _ = stream
        .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
}

#[allow(clippy::too_many_arguments)]
fn serve_http_backend(
    mut stream: TcpStream,
    root: &Path,
    backend: &Path,
    method: &str,
    path: &str,
    query: &str,
    content_length: usize,
    content_type: &str,
    body: Vec<u8>,
    header_env: Vec<(String, String)>,
) {
    let mut cmd = Command::new(backend);
    cmd.env("GIT_PROJECT_ROOT", root);
    cmd.env("GIT_HTTP_EXPORT_ALL", "1");
    cmd.env("PATH_INFO", path);
    cmd.env("QUERY_STRING", query);
    cmd.env("REQUEST_METHOD", method);
    cmd.env("REMOTE_ADDR", "127.0.0.1");
    if !content_type.is_empty() {
        cmd.env("CONTENT_TYPE", content_type);
    }
    cmd.env("CONTENT_LENGTH", content_length.to_string());
    for (name, value) in header_env {
        cmd.env(name, value);
    }
    cmd.stdin(std::process::Stdio::piped());
    cmd.stdout(std::process::Stdio::piped());
    cmd.stderr(std::process::Stdio::null());
    let mut child = match cmd.spawn() {
        Ok(child) => child,
        Err(_) => {
            let _ = stream.write_all(
                b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
            return;
        }
    };
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(&body);
    }
    let output = child.wait_with_output();
    let Ok(output) = output else {
        let _ = stream.write_all(
            b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        );
        return;
    };
    let stdout = output.stdout;
    let (headers, body) = match find_subsequence(&stdout, b"\r\n\r\n") {
        Some(pos) => (&stdout[..pos], &stdout[pos + 4..]),
        None => match find_subsequence(&stdout, b"\n\n") {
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

fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// The alias token: the only Gitea credential in the test
/// environment. The plain `GEECTL_GITEA_TOKEN` is removed, so a
/// clone that borrowed it — or ran anonymous — is visible: the
/// server 401s it, and the leaf fails.
const ALIAS_TOKEN: &str = "alias-token-foo";

/// Shared setup for the alias-token tests: an isolated home whose
/// config maps alias `foo` to a dummy OBS URL, a `PrOriginServer`
/// enforcing the alias token, and a pull-request checkout made as
/// the alias. With `plain_token` the plain `GEECTL_GITEA_TOKEN`
/// is set alongside the alias token, to prove it is never
/// borrowed; without it the alias token is the only Gitea
/// credential in the environment. The setup also pins the live
/// checkout-pr payload (`reference`, `dry_run`, `pr_head_repo`,
/// `pr_head_branch`). Returns the checkout path,
/// the server, and the number of auth records the setup itself
/// made, so the caller skips them with `skip(seen)`.
fn checkout_pr_as_alias(
    dir: &TempDir,
    plain_token: bool,
    obs_url: &str,
    obs_creds: bool,
) -> (PathBuf, PrOriginServer, usize) {
    let home = dir.0.join("home");
    let work = dir.0.join("work");
    fs::create_dir_all(home.join("geectl")).expect("create config dir");
    fs::create_dir_all(&work).expect("create checkout dir");
    // The alias maps to a dummy OBS URL: `checkout-pr` makes no
    // OBS call, the client only names the instance the record is
    // associated with.
    fs::write(
        home.join("geectl").join("config.toml"),
        format!("[instances]\nfoo = \"{obs_url}\"\n"),
    )
    .expect("write config");
    let origin = git_pr_origin(&dir.0);
    let server = PrOriginServer::new(
        dir.0.clone(),
        pr_json(&origin.head),
        ALIAS_TOKEN.to_string(),
    );
    let base = format!("http://127.0.0.1:{}", server.port);

    let mut cmd = geectl_isolated(&home);
    cmd.env("GEECTL_GITEA_URL", &base);
    if plain_token {
        cmd.env("GEECTL_GITEA_TOKEN", "plain-token");
    }
    cmd.env("GEECTL_GITEA_TOKEN_FOO", ALIAS_TOKEN);
    if obs_creds {
        cmd.env("GEECTL_OBS_USERNAME_FOO", "alice")
            .env("GEECTL_OBS_PASSWORD_FOO", "secret");
    }
    let out = cmd
        .current_dir(&work)
        .args([
            "--live",
            "--instance",
            "foo",
            "checkout-pr",
            "gitea:alice/foo#7",
        ])
        .output()
        .expect("run geectl");
    assert!(
        out.status.success(),
        "checkout-pr failed: stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    // The default format is JSON: the payload carries the
    // checkout record.
    let payload: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("parse stdout payload");
    assert_eq!(payload["reference"], "gitea:alice/foo#7");
    assert_eq!(payload["dry_run"], false);
    assert_eq!(payload["pr_head_repo"], "bob/foo");
    assert_eq!(payload["pr_head_branch"], "feature");
    let checkout = work.join("alice").join("foo");
    let seen = server.records().len();
    (checkout, server, seen)
}

#[test]
fn checkout_pr_with_instance_authenticates_the_clone_as_the_alias() {
    let dir = TempDir::new();
    let (checkout, server, _) = checkout_pr_as_alias(&dir, false, "https://api.example.org", true);
    // The head branch, not the shared `main` tip: `feature.txt`
    // exists only on it.
    assert_eq!(
        fs::read_to_string(checkout.join("feature.txt")).expect("read feature.txt"),
        "feature\n"
    );
    assert_eq!(
        fs::read_to_string(checkout.join("foo.spec")).expect("read foo.spec"),
        "Name: foo\n"
    );

    // Both halves authenticated as the alias: `pr_get` with the
    // Bearer token, the clone with the token extra header. A clone
    // that ran anonymous (or borrowed the plain token) would have
    // been 401d by the server, and the leaf would have failed
    // above — the records pin which token each half actually sent.
    let records = server.records();
    let api: Vec<&AuthRecord> = records
        .iter()
        .filter(|(path, _)| path.starts_with("/api/"))
        .collect();
    assert_eq!(api.len(), 1, "api requests: {records:?}");
    assert_eq!(
        api[0].1,
        format!("Bearer {ALIAS_TOKEN}"),
        "api auth: {records:?}"
    );
    let git: Vec<&AuthRecord> = records
        .iter()
        .filter(|(path, _)| path.starts_with("/bob/foo.git/"))
        .collect();
    assert!(
        !git.is_empty(),
        "the clone made no git request: {records:?}"
    );
    assert!(
        git.iter()
            .all(|(_, header)| header == &format!("token {ALIAS_TOKEN}")),
        "git auth: {git:?}"
    );
}

/// Under `--instance`, a checkout without an alias token
/// proceeds without one: a plain token set in the environment is
/// never borrowed, and the missing alias token is not a refusal —
/// the clone runs anonymously. With no server behind the alias
/// URL the checkout fails on the network, never on the
/// credential.
#[test]
fn checkout_with_instance_proceeds_without_the_alias_token() {
    let dir = TempDir::new();
    let home = dir.0.join("home");
    let work = dir.0.join("work");
    fs::create_dir_all(home.join("geectl")).expect("create config dir");
    fs::create_dir_all(&work).expect("create checkout dir");
    fs::write(
        home.join("geectl").join("config.toml"),
        "[instances]\nfoo = \"https://api.example.org\"\n",
    )
    .expect("write config");
    let out = geectl_isolated(&home)
        .env("GEECTL_OBS_USERNAME_FOO", "alice")
        .env("GEECTL_OBS_PASSWORD_FOO", "secret")
        .env("GEECTL_GITEA_TOKEN", "plain-token")
        .env_remove("GEECTL_GITEA_TOKEN_FOO")
        .env_remove("GEECTL_GITEA_TOKEN_FILE_FOO")
        .current_dir(&work)
        .args([
            "--live",
            "--instance",
            "foo",
            "checkout",
            "home:alice",
            "foo",
        ])
        .output()
        .expect("run geectl");
    assert!(
        !out.status.success(),
        "checkout succeeded without an alias token"
    );
    // Not a config error, and no refusal naming the alias token
    // variables: the missing token is not what fails the checkout.
    assert_ne!(
        out.status.code(),
        Some(9),
        "exit code: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_ne!(
        out.status.code(),
        Some(51),
        "exit code: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !String::from_utf8_lossy(&out.stderr).contains("GEECTL_GITEA_TOKEN_FOO"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !String::from_utf8_lossy(&out.stderr).contains("plain-token"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// `update` on a pull-request checkout fetches the upstream
/// branch with the alias token: the fetch authenticates as the
/// flagged alias, and the plain token set alongside it is never
/// borrowed — a fetch with the plain token — or with none — would be 401d by the server.
#[test]
fn checkout_pr_with_trailing_slash_instance_url_records_the_canonical_base() {
    // A Gitea-only setup: no OBS credentials, and the instance URL
    // carries a trailing slash. The checkout records the canonical
    // base, so a later operation on the checkout does not refuse
    // on the apiurl.
    let dir = TempDir::new();
    let (checkout, server, _) =
        checkout_pr_as_alias(&dir, false, "https://api.example.org/", false);
    let apiurl = Command::new("git")
        .args(["config", "--get", "geectl.apiurl"])
        .current_dir(&checkout)
        .output()
        .expect("read geectl.apiurl");
    assert!(
        apiurl.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&apiurl.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&apiurl.stdout).trim(),
        "https://api.example.org"
    );
    // A push dry-run in the checkout passes the instance check
    // against the recorded base: a record carrying the slash
    // would refuse here.
    let home = dir.0.join("home");
    let out = geectl_isolated(&home)
        .env(
            "GEECTL_GITEA_URL",
            format!("http://127.0.0.1:{}", server.port),
        )
        .env("GEECTL_GITEA_TOKEN_FOO", ALIAS_TOKEN)
        .current_dir(&checkout)
        .args(["--instance", "foo", "push"])
        .output()
        .expect("run geectl");
    assert!(
        out.status.success(),
        "push dry-run failed: stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("would push"),
        "stdout: {}",
        String::from_utf8_lossy(&out.stdout)
    );
}

#[test]
fn update_with_instance_authenticates_the_fetch_as_the_alias() {
    let dir = TempDir::new();
    let (checkout, server, seen) =
        checkout_pr_as_alias(&dir, true, "https://api.example.org", true);
    let home = dir.0.join("home");
    let base = format!("http://127.0.0.1:{}", server.port);

    // Advance the head branch on the origin.
    let origin_work = dir.0.join("work-origin");
    write_file(&origin_work, "feature2.txt", "feature2\n");
    git(&origin_work, &["add", "-A"]);
    git(
        &origin_work,
        &["commit", "--quiet", "--no-verify", "-m", "feature2"],
    );
    git(&origin_work, &["push", "--quiet", "origin", "feature"]);

    // Update as the alias: the fetch must authenticate as the
    // alias, and the rebase moves the checkout onto the new head.
    let out = geectl_isolated(&home)
        .env("GEECTL_GITEA_URL", &base)
        .env("GEECTL_GITEA_TOKEN", "plain-token")
        .env("GEECTL_GITEA_TOKEN_FOO", ALIAS_TOKEN)
        .env("GEECTL_OBS_USERNAME_FOO", "alice")
        .env("GEECTL_OBS_PASSWORD_FOO", "secret")
        .current_dir(&checkout)
        .args(["--live", "--instance", "foo", "update"])
        .output()
        .expect("run geectl");
    assert!(
        out.status.success(),
        "update failed: stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        fs::read_to_string(checkout.join("feature2.txt")).expect("read feature2.txt"),
        "feature2\n"
    );

    // Every git request authenticated as the alias: a fetch that
    // borrowed the plain token — or ran anonymous — would have
    // been 401d by the server, and the leaf would have failed
    // above.
    // Only the requests the update itself made: the setup
    // `checkout-pr` clone's requests are already recorded.
    let records = server.records();
    let git: Vec<&AuthRecord> = records
        .iter()
        .skip(seen)
        .filter(|(path, _)| path.starts_with("/bob/foo.git/"))
        .collect();
    assert!(
        !git.is_empty(),
        "the update made no git request: {records:?}"
    );
    assert!(
        git.iter()
            .all(|(_, header)| header == &format!("token {ALIAS_TOKEN}")),
        "git auth: {git:?}"
    );
}

/// A pull-request checkout on an http(s) origin with a key-only
/// Gitea credential for the `foo` alias: the loopback
/// `checkout-pr` origin, plus a fake PEM key file (0600) the gate
/// accepts as a configured key.
fn key_only_http_checkout(dir: &TempDir) -> (PathBuf, PrOriginServer, PathBuf) {
    let (checkout, server, _) = checkout_pr_as_alias(dir, false, "https://api.example.org", false);
    let key = dir.0.join("id_foo");
    fs::write(
        &key,
        "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n",
    )
    .expect("write key");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).expect("chmod key");
    }
    (checkout, server, key)
}

/// Run geectl in `checkout` with only the alias key configured:
/// no token anywhere, so the Gitea credential is key-only.
fn geectl_key_only(home: &Path, base: &str, key: &Path) -> Command {
    let mut cmd = geectl_isolated(home);
    cmd.env("GEECTL_GITEA_URL", base)
        .env("GEECTL_GITEA_SSH_KEY_FOO", key)
        .env_remove("GEECTL_GITEA_TOKEN_FOO");
    cmd
}

/// Run geectl in `checkout` with only the alias token configured:
/// the gate-clearing control for the key-only tests.
fn geectl_token_only(home: &Path, base: &str) -> Command {
    let mut cmd = geectl_isolated(home);
    cmd.env("GEECTL_GITEA_URL", base)
        .env("GEECTL_GITEA_TOKEN_FOO", ALIAS_TOKEN)
        .env_remove("GEECTL_GITEA_SSH_KEY_FOO");
    cmd
}

/// `update --rev` with an http(s) origin and only an SSH key
/// fails closed with MissingCredentials (exit 51) before the
/// revision parses, in dry-run as in live: the key is inert for
/// an http(s) origin, so the malformed revision must not fail as
/// InvalidInput. With the alias token the gate clears and the
/// same revision fails as InvalidInput (exit 2).
#[test]
fn update_with_key_only_auth_on_http_origin_fails_before_parsing() {
    let dir = TempDir::new();
    let (checkout, server, key) = key_only_http_checkout(&dir);
    let home = dir.0.join("home");
    let base = format!("http://127.0.0.1:{}", server.port);

    for live in [false, true] {
        let mut args: Vec<&str> = vec!["--instance", "foo"];
        if live {
            args.push("--live");
        }
        args.extend(["update", "--rev", "not-a-rev"]);
        let out = geectl_key_only(&home, &base, &key)
            .current_dir(&checkout)
            .args(args)
            .output()
            .expect("run geectl");
        assert_eq!(
            out.status.code(),
            Some(51),
            "live={live} update failed: stdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("needs a Gitea token"),
            "live={live} stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // Control: with the alias token the gate clears and the
    // malformed revision fails as InvalidInput.
    let out = geectl_token_only(&home, &base)
        .current_dir(&checkout)
        .args(["--instance", "foo", "update", "--rev", "not-a-rev"])
        .output()
        .expect("run geectl");
    assert_eq!(
        out.status.code(),
        Some(2),
        "update failed: stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("invalid revision specifier"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// `update --rev` with a key-only credential judges the origin
/// git resolves, not the raw configured URL: an HTTP origin
/// rewritten to SSH by `url.*.insteadOf` clears the gate (the
/// malformed revision fails as InvalidInput), while an SSH origin
/// rewritten to HTTP fails closed with MissingCredentials before
/// the revision parses — in dry-run as in live.
#[test]
fn update_with_key_only_auth_judges_the_effective_origin_url() {
    let dir = TempDir::new();
    let (checkout, server, key) = key_only_http_checkout(&dir);
    let home = dir.0.join("home");
    let base = format!("http://127.0.0.1:{}", server.port);
    // The checkout's raw origin, e.g.
    // `http://127.0.0.1:PORT/alice/foo`: the rewrite rules are built
    // from its scheme-and-host prefix.
    let origin = git_out(
        &checkout,
        &["config", "--local", "--get", "remote.origin.url"],
    );
    let scheme_end = origin
        .find("://")
        .map(|i| i + 3)
        .expect("origin has a scheme");
    let slash = origin[scheme_end..]
        .find('/')
        .map(|i| i + scheme_end)
        .unwrap_or(origin.len());
    let http_prefix = &origin[..=slash];
    let ssh_prefix = format!("ssh://git@{}", &http_prefix[scheme_end..]);

    // Raw HTTP, rewritten to SSH: the gate clears and the
    // malformed revision fails as InvalidInput.
    git(
        &checkout,
        &[
            "config",
            "--local",
            &format!("url.{ssh_prefix}.insteadOf"),
            http_prefix,
        ],
    );
    for live in [false, true] {
        let mut args: Vec<&str> = vec!["--instance", "foo"];
        if live {
            args.push("--live");
        }
        args.extend(["update", "--rev", "not-a-rev"]);
        let out = geectl_key_only(&home, &base, &key)
            .current_dir(&checkout)
            .args(args)
            .output()
            .expect("run geectl");
        assert_eq!(
            out.status.code(),
            Some(2),
            "live={live} update failed: stdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // Raw SSH, rewritten back to HTTP: the gate refuses before
    // the revision parses.
    git(
        &checkout,
        &[
            "config",
            "--local",
            "--unset",
            &format!("url.{ssh_prefix}.insteadOf"),
        ],
    );
    let ssh_origin = format!(
        "ssh://git@{}{}",
        &http_prefix[scheme_end..],
        &origin[slash + 1..]
    );
    git(
        &checkout,
        &["config", "--local", "remote.origin.url", &ssh_origin],
    );
    git(
        &checkout,
        &[
            "config",
            "--local",
            &format!("url.{http_prefix}.insteadOf"),
            &ssh_prefix,
        ],
    );
    for live in [false, true] {
        let mut args: Vec<&str> = vec!["--instance", "foo"];
        if live {
            args.push("--live");
        }
        args.extend(["update", "--rev", "not-a-rev"]);
        let out = geectl_key_only(&home, &base, &key)
            .current_dir(&checkout)
            .args(args)
            .output()
            .expect("run geectl");
        assert_eq!(
            out.status.code(),
            Some(51),
            "live={live} update failed: stdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("needs a Gitea token"),
            "live={live} stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

/// `commit` with an empty message and a key-only credential on an
/// http(s) origin fails closed with MissingCredentials (exit 51)
/// before the message validates: the same gate as `update`.
#[test]
fn commit_with_key_only_auth_on_http_origin_fails_before_validation() {
    let dir = TempDir::new();
    let (checkout, server, key) = key_only_http_checkout(&dir);
    let home = dir.0.join("home");
    let base = format!("http://127.0.0.1:{}", server.port);

    let out = geectl_key_only(&home, &base, &key)
        .current_dir(&checkout)
        .args(["--instance", "foo", "commit", "--message", ""])
        .output()
        .expect("run geectl");
    assert_eq!(
        out.status.code(),
        Some(51),
        "commit failed: stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("needs a Gitea token"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Control: with the alias token the gate clears and the empty
    // message fails as InvalidInput.
    let out = geectl_token_only(&home, &base)
        .current_dir(&checkout)
        .args(["--instance", "foo", "commit", "--message", ""])
        .output()
        .expect("run geectl");
    assert_eq!(
        out.status.code(),
        Some(2),
        "commit failed: stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("commit needs a non-empty --message"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// `push` from a detached HEAD with a key-only credential on an
/// http(s) origin fails closed with MissingCredentials (exit 51)
/// before the preflight refuses the detached HEAD: the same gate
/// as `update`.
#[test]
fn push_with_key_only_auth_on_http_origin_fails_before_preflight() {
    let dir = TempDir::new();
    let (checkout, server, key) = key_only_http_checkout(&dir);
    let home = dir.0.join("home");
    let base = format!("http://127.0.0.1:{}", server.port);
    git(&checkout, &["checkout", "--quiet", "--detach", "HEAD"]);

    let out = geectl_key_only(&home, &base, &key)
        .current_dir(&checkout)
        .args(["--instance", "foo", "push"])
        .output()
        .expect("run geectl");
    assert_eq!(
        out.status.code(),
        Some(51),
        "push failed: stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("needs a Gitea token"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Control: with the alias token the gate clears and the
    // preflight refuses the detached HEAD as InvalidInput.
    let out = geectl_token_only(&home, &base)
        .current_dir(&checkout)
        .args(["--instance", "foo", "push"])
        .output()
        .expect("run geectl");
    assert_eq!(
        out.status.code(),
        Some(2),
        "push failed: stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("detached HEAD"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// `commit` with a key-only credential on an HTTPS fetch URL and
/// an SSH push URL fails closed with MissingCredentials (exit 51)
/// before the message validates: the fetch runs first, so the
/// gate must judge it as well as the push URL — the CR3
/// regression at CLI level.
#[test]
fn commit_with_key_only_auth_on_https_fetch_and_ssh_push_fails_before_validation() {
    let dir = TempDir::new();
    let (checkout, server, key) = key_only_http_checkout(&dir);
    let home = dir.0.join("home");
    let base = format!("http://127.0.0.1:{}", server.port);
    git(
        &checkout,
        &[
            "config",
            "--local",
            "remote.origin.pushurl",
            "git@127.0.0.1:alice/foo.git",
        ],
    );

    let out = geectl_key_only(&home, &base, &key)
        .current_dir(&checkout)
        .args(["--instance", "foo", "commit", "--message", ""])
        .output()
        .expect("run geectl");
    assert_eq!(
        out.status.code(),
        Some(51),
        "commit failed: stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("needs a Gitea token"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stderr)
            .contains("the fetch authenticates with the token header"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Control: with the alias token the gate clears and the empty
    // message fails as InvalidInput.
    let out = geectl_token_only(&home, &base)
        .current_dir(&checkout)
        .args(["--instance", "foo", "commit", "--message", ""])
        .output()
        .expect("run geectl");
    assert_eq!(
        out.status.code(),
        Some(2),
        "commit failed: stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("commit needs a non-empty --message"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// `push` with a key-only credential on an HTTPS fetch URL and an
/// SSH push URL fails closed with MissingCredentials (exit 51)
/// before the preflight refuses the detached HEAD: the fetch runs
/// first, so the gate must judge it as well as the push URL —
/// the CR3 regression at CLI level.
#[test]
fn push_with_key_only_auth_on_https_fetch_and_ssh_push_fails_before_preflight() {
    let dir = TempDir::new();
    let (checkout, server, key) = key_only_http_checkout(&dir);
    let home = dir.0.join("home");
    let base = format!("http://127.0.0.1:{}", server.port);
    git(
        &checkout,
        &[
            "config",
            "--local",
            "remote.origin.pushurl",
            "git@127.0.0.1:alice/foo.git",
        ],
    );
    git(&checkout, &["checkout", "--quiet", "--detach", "HEAD"]);

    let out = geectl_key_only(&home, &base, &key)
        .current_dir(&checkout)
        .args(["--instance", "foo", "push"])
        .output()
        .expect("run geectl");
    assert_eq!(
        out.status.code(),
        Some(51),
        "push failed: stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("needs a Gitea token"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stderr)
            .contains("the fetch authenticates with the token header"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Control: with the alias token the gate clears and the
    // preflight refuses the detached HEAD as InvalidInput.
    let out = geectl_token_only(&home, &base)
        .current_dir(&checkout)
        .args(["--instance", "foo", "push"])
        .output()
        .expect("run geectl");
    assert_eq!(
        out.status.code(),
        Some(2),
        "push failed: stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("detached HEAD"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// `commit` with the alias token and a push destination whose
/// path only looks under the token scope refuses with
/// ConfigError (exit 9) before anything is planned, in dry-run
/// as in live: Git normalizes the path before matching the
/// scoped token header, so the destination would push without
/// the token. Both the literal `..` and the encoded `%2e%2e`
/// variants refuse, and the staged change stays staged with
/// HEAD unchanged.
#[test]
fn commit_with_token_on_smuggled_push_destination_refuses_before_planning() {
    let dir = TempDir::new();
    let (checkout, server, _) = key_only_http_checkout(&dir);
    let home = dir.0.join("home");
    // The token scope is the `/gitea` path on the fixture server.
    let scope = format!("http://127.0.0.1:{}/gitea", server.port);
    let normal = format!("http://127.0.0.1:{}/gitea/alice/foo.git", server.port);
    write_file(&checkout, "pending.txt", "pending\n");
    git(&checkout, &["add", "pending.txt"]);
    let head = git_out(&checkout, &["rev-parse", "HEAD"]);
    let status = git_out(&checkout, &["status", "--porcelain"]);

    for smuggled in [
        format!("http://127.0.0.1:{}/gitea/../other/repo.git", server.port),
        format!(
            "http://127.0.0.1:{}/gitea/%2e%2e/other/repo.git",
            server.port
        ),
    ] {
        git(
            &checkout,
            &[
                "config",
                "--local",
                "--add",
                "remote.origin.pushurl",
                &normal,
            ],
        );
        git(
            &checkout,
            &[
                "config",
                "--local",
                "--add",
                "remote.origin.pushurl",
                &smuggled,
            ],
        );
        for live in [false, true] {
            let mut args: Vec<&str> = vec!["--instance", "foo"];
            if live {
                args.push("--live");
            }
            args.extend(["commit", "--message", "test"]);
            let out = geectl_token_only(&home, &scope)
                .current_dir(&checkout)
                .args(&args)
                .output()
                .expect("run geectl");
            assert_eq!(
                out.status.code(),
                Some(9),
                "commit failed: stdout: {}\nstderr: {}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            assert!(
                String::from_utf8_lossy(&out.stderr).contains("token scope"),
                "stderr: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            assert_eq!(git_out(&checkout, &["rev-parse", "HEAD"]), head);
            assert_eq!(git_out(&checkout, &["status", "--porcelain"]), status);
        }
        git(
            &checkout,
            &["config", "--local", "--unset-all", "remote.origin.pushurl"],
        );
    }

    // Control: both destinations normal, so the gate clears and
    // the empty message fails as InvalidInput.
    git(
        &checkout,
        &[
            "config",
            "--local",
            "--add",
            "remote.origin.pushurl",
            &normal,
        ],
    );
    git(
        &checkout,
        &[
            "config",
            "--local",
            "--add",
            "remote.origin.pushurl",
            &format!("http://127.0.0.1:{}/gitea/alice/bar.git", server.port),
        ],
    );
    let out = geectl_token_only(&home, &scope)
        .current_dir(&checkout)
        .args(["--instance", "foo", "commit", "--message", ""])
        .output()
        .expect("run geectl");
    assert_eq!(
        out.status.code(),
        Some(2),
        "commit failed: stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("commit needs a non-empty --message"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// `push` to two destinations on different hosts refuses with
/// ConfigError (exit 9) before anything is planned, and the
/// refusal names the destinations by index in both output
/// formats: a push URL can embed credentials, and the marker in
/// the userinfo must not appear in stdout or stderr in either
/// format.
#[test]
fn push_to_two_hosts_never_names_a_push_url() {
    let dir = TempDir::new();
    let (checkout, server, _) = key_only_http_checkout(&dir);
    let home = dir.0.join("home");
    let base = format!("http://127.0.0.1:{}", server.port);
    let marker = "MARKER7Q";
    git(
        &checkout,
        &[
            "config",
            "--local",
            "--add",
            "remote.origin.pushurl",
            &format!(
                "https://{marker}-user:{marker}-pass@forge-a.example.org/scarabeus_iv/foo.git"
            ),
        ],
    );
    git(
        &checkout,
        &[
            "config",
            "--local",
            "--add",
            "remote.origin.pushurl",
            &format!(
                "https://{marker}-user:{marker}-pass@forge-b.example.org/scarabeus_iv/foo.git"
            ),
        ],
    );

    for format in ["json", "text"] {
        let out = geectl_token_only(&home, &base)
            .current_dir(&checkout)
            .args(["--format", format, "--instance", "foo", "push"])
            .output()
            .expect("run geectl");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            out.status.code(),
            Some(9),
            "format={format} push failed: stdout: {stdout}\nstderr: {stderr}"
        );
        assert!(
            !stdout.contains(marker) && !stderr.contains(marker),
            "format={format} push leaked a push URL: stdout: {stdout}\nstderr: {stderr}"
        );
        assert!(
            stderr.contains("destination 1 and destination 2"),
            "format={format} stderr: {stderr}"
        );
    }
}

/// `commit` on a pull-request checkout pushes with the alias
/// token: the fetch and the push authenticate as the flagged
/// alias, and the plain token set alongside it is never borrowed.
#[test]
fn commit_with_instance_authenticates_the_push_as_the_alias() {
    let dir = TempDir::new();
    let (checkout, server, seen) =
        checkout_pr_as_alias(&dir, true, "https://api.example.org", true);
    let home = dir.0.join("home");
    let base = format!("http://127.0.0.1:{}", server.port);

    // A local change, committed in the checkout.
    git(&checkout, &["config", "--local", "user.name", "geectl"]);
    git(
        &checkout,
        &["config", "--local", "user.email", "geectl@localhost"],
    );
    write_file(&checkout, "foo.spec", "Name: local\n");
    git(&checkout, &["add", "foo.spec"]);
    git(
        &checkout,
        &["commit", "--quiet", "--no-verify", "-m", "local change"],
    );
    let head = git_out(&checkout, &["rev-parse", "HEAD"]);

    // Commit as the alias: the fetch and the push must
    // authenticate as the alias. Live `commit` resolves the
    // OBS credentials for the flagged instance first, so the
    // alias pair is set too; the trailing open-requests report
    // then runs against the dummy instance and its failure is
    // swallowed (it costs ~7s on the retry backoff, not the
    // connect: four fast failures 1s + 2s + 4s apart, so a
    // loopback target would not help).
    let out = geectl_isolated(&home)
        .env("GEECTL_GITEA_URL", &base)
        .env("GEECTL_GITEA_TOKEN", "plain-token")
        .env("GEECTL_GITEA_TOKEN_FOO", ALIAS_TOKEN)
        .env("GEECTL_OBS_USERNAME_FOO", "alice")
        .env("GEECTL_OBS_PASSWORD_FOO", "secret")
        .current_dir(&checkout)
        .args([
            "--live",
            "--instance",
            "foo",
            "commit",
            "--message",
            "alias push",
        ])
        .output()
        .expect("run geectl");
    assert!(
        out.status.success(),
        "commit failed: stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    // The push landed on the head branch in the origin.
    let origin_head = git_out(
        &dir.0.join("bob").join("foo.git"),
        &["rev-parse", "feature"],
    );
    assert_eq!(origin_head, head);

    // Every git request authenticated as the alias.
    // Only the requests the commit itself made: the setup
    // `checkout-pr` clone's requests are already recorded.
    let records = server.records();
    let git: Vec<&AuthRecord> = records
        .iter()
        .skip(seen)
        .filter(|(path, _)| path.starts_with("/bob/foo.git/"))
        .collect();
    assert!(
        !git.is_empty(),
        "the commit made no git request: {records:?}"
    );
    assert!(
        git.iter()
            .all(|(_, header)| header == &format!("token {ALIAS_TOKEN}")),
        "git auth: {git:?}"
    );
}
