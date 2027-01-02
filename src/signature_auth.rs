//! SSH-signature authentication for OBS: the HTTP `Signature`
//! scheme as osc speaks it.
//!
//! The server answers an unauthenticated request with 401 and
//! `WWW-Authenticate: Signature realm="...",headers="(created)"`.
//! The client signs the string `(created): <unix time>` with the
//! SSH key, in the SSHSIG format (`ssh-keygen -Y sign`, namespace
//! = the realm), and retries with
//! `Authorization: Signature
//! keyId="<login>",algorithm="ssh",headers="(created)",created=<unix
//! time>,signature="<base64 SSHSIG>"`.
//! The public key must be registered server-side on an
//! instance that challenges Signature auth; no password
//! crosses the wire. This is the preferred OBS credential,
//! including against api.opensuse.org: there the public key
//! registers in SUSE ID (id.suse.com, Settings → Credentials
//! → Keys), not on the OBS profile, and the server then
//! offers the `Signature` challenge. SSH keys registered on
//! src.opensuse.org authenticate git/Gitea operations, not
//! the OBS API. Basic auth is a fallback only, and a password
//! source beside an SSH key in one scope is refused (see
//! `crate::auth`).
//!
//! Signing goes through OpenSSH's `ssh-keygen`, the same tool osc
//! uses: it covers every key type the server accepts (Ed25519,
//! RSA, ECDSA, security keys), private key files, public key
//! files whose private half an agent holds, and agent-held keys
//! selected by fingerprint (`ssh-add`, via `SSH_AUTH_SOCK`). An
//! encrypted private key file cannot be signed with: geectl never
//! prompts, so on Unix the passphrase prompt is disabled and
//! signing fails instead — load the key into an agent, or use an
//! unencrypted key file. Prompt suppression is Unix-only: on
//! Windows an encrypted key file, an agent confirm-required key,
//! or a security-key PIN prompt is not suppressed, and signing
//! fails closed at the signing timeout instead of at once.

use std::io::Read;
use std::process::Stdio;
use std::time::Duration;

use crate::auth::{SignatureKey, validate_signature_username};
use crate::error::{ErrorKind, GeectlError};

/// The longest signing (or agent listing) may take. A security
/// key waits for a touch, so the bound is generous; a hung agent
/// still cannot hang the request forever.
const SIGN_TIMEOUT: Duration = Duration::from_secs(60);

/// The realm of a `Signature` challenge in `headers`, when the
/// response offers one this client can answer: a `Signature`
/// scheme whose signed headers are exactly `(created)` (the only
/// form OBS issues) and whose realm is present and free of
/// control characters. Anything else — no Signature scheme, a
/// different header list, a malformed challenge — is `None`, and
/// the 401 stands as the authentication failure it is.
pub(crate) fn signature_challenge_realm(headers: &ureq::http::HeaderMap) -> Option<String> {
    for value in headers.get_all("www-authenticate") {
        let Ok(value) = value.to_str() else {
            continue;
        };
        if let Some(realm) = parse_signature_challenge(value) {
            return Some(realm);
        }
    }
    None
}

/// Parse one `WWW-Authenticate` field value, which may carry
/// several challenges (`Basic realm="...", Signature
/// realm="...",headers="(created)"`). Auth-params belong to the
/// scheme named most recently before them; a comma inside a
/// quoted string separates nothing.
fn parse_signature_challenge(value: &str) -> Option<String> {
    let mut in_signature = false;
    let mut realm: Option<String> = None;
    let mut signed_headers: Option<String> = None;
    for item in split_auth_items(value) {
        let item = item.trim();
        if item.is_empty() {
            continue;
        }
        // An auth-param is `token "=" (token / quoted-string)`;
        // a new challenge starts with a scheme token followed by
        // a space (or standing alone). A token immediately
        // followed by `=` is a param of the current challenge.
        let (name, param) = match item.split_once('=') {
            Some((name, _)) if !name.trim().contains(char::is_whitespace) => (None, Some(item)),
            _ => match item.split_once(char::is_whitespace) {
                Some((scheme, rest)) => (Some(scheme), Some(rest.trim())),
                None => (Some(item), None),
            },
        };
        if let Some(scheme) = name {
            in_signature = scheme.eq_ignore_ascii_case("signature");
            if in_signature {
                realm = None;
                signed_headers = None;
            }
        }
        if !in_signature {
            continue;
        }
        let Some(param) = param else {
            continue;
        };
        let (param_name, param_value) = param.split_once('=')?;
        let param_value = unquote_auth_value(param_value.trim())?;
        match param_name.trim().to_ascii_lowercase().as_str() {
            "realm" => realm = Some(param_value),
            "headers" => signed_headers = Some(param_value),
            // The only algorithm this scheme answers with; a
            // challenge naming another one is not answerable.
            "algorithm" if param_value != "ssh" => return None,
            _ => {}
        }
    }
    let realm = realm?;
    if realm.is_empty() || realm.chars().any(char::is_control) {
        return None;
    }
    // Only the `(created)` form is signed; a challenge asking
    // for other signed headers is refused, never approximated.
    if signed_headers.as_deref() != Some("(created)") {
        return None;
    }
    Some(realm)
}

/// Split a `WWW-Authenticate` value on the commas that separate
/// challenges and auth-params: commas inside a quoted string
/// (with backslash escapes) separate nothing.
fn split_auth_items(value: &str) -> Vec<&str> {
    let mut items = Vec::new();
    let mut start = 0;
    let mut in_quotes = false;
    let mut escaped = false;
    for (index, ch) in value.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_quotes => escaped = true,
            '"' => in_quotes = !in_quotes,
            ',' if !in_quotes => {
                items.push(&value[start..index]);
                start = index + 1;
            }
            _ => {}
        }
    }
    items.push(&value[start..]);
    items
}

/// One auth-param value: a quoted string with backslash escapes
/// resolved, or a bare token as written. A malformed quoted
/// string is `None`.
fn unquote_auth_value(value: &str) -> Option<String> {
    let Some(quoted) = value.strip_prefix('"') else {
        return Some(value.to_string());
    };
    let mut out = String::new();
    let mut chars = quoted.chars();
    loop {
        match chars.next()? {
            '"' => {
                // Nothing but whitespace may follow the closing
                // quote in one auth-param.
                return chars.as_str().trim().is_empty().then_some(out);
            }
            '\\' => out.push(chars.next()?),
            ch => out.push(ch),
        }
    }
}

/// The `Authorization` header value answering a Signature
/// challenge for `realm`, signed with `key` as `username`.
/// Signing failures are `AuthFailed` naming the key and the
/// tool's own diagnosis; a missing `ssh-keygen` is a
/// `ConfigError` naming the tool to install.
pub(crate) fn authorization_header(
    username: &str,
    key: &SignatureKey,
    realm: &str,
) -> Result<String, GeectlError> {
    let username = validate_signature_username(username)?;
    let created = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| {
            GeectlError::new(
                ErrorKind::InternalError,
                "the system clock is before the Unix epoch; cannot sign the OBS challenge",
            )
        })?
        .as_secs();
    let signature = sign_created(key, realm, created)?;
    Ok(format!(
        "Signature keyId=\"{username}\",algorithm=\"ssh\",headers=\"(created)\",created={created},signature=\"{signature}\""
    ))
}

/// Sign `(created): <created>` in the SSHSIG format with
/// namespace `realm`, returning the base64 of the raw SSHSIG
/// blob — the form the `signature` auth-param carries.
fn sign_created(key: &SignatureKey, realm: &str, created: u64) -> Result<String, GeectlError> {
    let dir = tempfile::Builder::new()
        .prefix("geectl-sign-")
        .tempdir_in(crate::env::temp_dir())
        .map_err(|e| {
            GeectlError::new(
                ErrorKind::InternalError,
                format!("cannot create a temporary directory for signing: {e}"),
            )
        })?;
    let key_file = match key {
        SignatureKey::File(path) => path.clone(),
        SignatureKey::Fingerprint(fingerprint) => {
            let public_key = agent_public_key(fingerprint)?;
            let path = dir.path().join("agent-key.pub");
            std::fs::write(&path, format!("{public_key}\n")).map_err(|e| {
                GeectlError::new(
                    ErrorKind::InternalError,
                    format!("cannot write the agent public key for signing: {e}"),
                )
            })?;
            path
        }
    };
    let data_path = dir.path().join("data");
    std::fs::write(&data_path, format!("(created): {created}")).map_err(|e| {
        GeectlError::new(
            ErrorKind::InternalError,
            format!("cannot write the signing data: {e}"),
        )
    })?;
    let output = run_capture(
        "ssh-keygen",
        &[
            "-Y".into(),
            "sign".into(),
            "-f".into(),
            key_file.as_os_str().to_os_string(),
            "-n".into(),
            realm.into(),
            "-q".into(),
            data_path.as_os_str().to_os_string(),
        ],
    )?;
    if !output.status.success() {
        return Err(GeectlError::new(
            ErrorKind::AuthFailed,
            format!(
                "ssh-keygen could not sign with {}: {}",
                key.describe(),
                first_line(&output.stderr)
            ),
        ));
    }
    let sig_path = dir.path().join("data.sig");
    let armored = std::fs::read_to_string(&sig_path).map_err(|e| {
        GeectlError::new(
            ErrorKind::InternalError,
            format!("ssh-keygen reported success but left no signature file: {e}"),
        )
    })?;
    dearmor_sshsig(&armored)
}

/// The public key line of the agent-held key with `fingerprint`
/// (`SHA256:...`), from `ssh-add -L` over `SSH_AUTH_SOCK`. The
/// fingerprint of each listed key is computed from its blob, so
/// selection needs one agent call and cannot race a second
/// listing. No matching key, or no reachable agent, is
/// `AuthFailed` naming the fingerprint and ssh-add's diagnosis.
fn agent_public_key(fingerprint: &str) -> Result<String, GeectlError> {
    let keys = run_capture("ssh-add", &["-L".into()])?;
    let listing = String::from_utf8_lossy(&keys.stdout);
    select_agent_key(&listing, fingerprint).ok_or_else(|| {
        GeectlError::new(
            ErrorKind::AuthFailed,
            format!(
                "no SSH agent key matches fingerprint {fingerprint} (ssh-add over SSH_AUTH_SOCK): {}",
                agent_diagnosis(&keys.stdout, &keys.stderr)
            ),
        )
    })
}

/// ssh-add's diagnosis when no agent key matches, capped like
/// every tool diagnosis: stderr's first line wins; stdout
/// surfaces only the empty-agent line ssh-add reports there
/// ("The agent has no identities.") — a key listing is not a
/// diagnosis and never surfaces.
fn agent_diagnosis(stdout: &[u8], stderr: &[u8]) -> String {
    let stderr_detail = first_line(stderr);
    if stderr_detail != "no diagnosis" {
        return stderr_detail;
    }
    let stdout_line = first_line(stdout);
    if stdout_line.starts_with("The agent has no identities") {
        stdout_line
    } else {
        "the agent lists no matching key".to_string()
    }
}

/// Pick the public key line whose computed fingerprint matches:
/// `ssh-add -L` prints `<type> <base64-blob> <comment>` per key,
/// and the fingerprint is `SHA256:` plus the unpadded base64
/// SHA-256 of the decoded blob, as `ssh-add -l` prints it.
fn select_agent_key(keys: &str, fingerprint: &str) -> Option<String> {
    use base64::Engine;
    use sha2::Digest;
    for line in keys.lines().filter(|l| !l.trim().is_empty()) {
        let Some(blob) = line.split_whitespace().nth(1) else {
            continue;
        };
        let Ok(blob) = base64::engine::general_purpose::STANDARD.decode(blob) else {
            continue;
        };
        let digest = sha2::Sha256::digest(&blob);
        let computed = format!(
            "SHA256:{}",
            base64::engine::general_purpose::STANDARD
                .encode(digest)
                .trim_end_matches('=')
        );
        if computed == fingerprint {
            return Some(line.trim().to_string());
        }
    }
    None
}

fn dearmor_sshsig(armored: &str) -> Result<String, GeectlError> {
    use base64::Engine;
    let invalid = || {
        GeectlError::new(
            ErrorKind::InternalError,
            "ssh-keygen left a signature that is not an SSH signature",
        )
    };
    let body = armored
        .trim()
        .strip_prefix("-----BEGIN SSH SIGNATURE-----")
        .and_then(|rest| rest.strip_suffix("-----END SSH SIGNATURE-----"))
        .ok_or_else(invalid)?;
    let compact: String = body.chars().filter(|c| !c.is_whitespace()).collect();
    let blob = base64::engine::general_purpose::STANDARD
        .decode(&compact)
        .map_err(|_| invalid())?;
    if !blob.starts_with(b"SSHSIG") {
        return Err(invalid());
    }
    Ok(base64::engine::general_purpose::STANDARD.encode(blob))
}

/// The first non-empty line of a tool's output, capped: the
/// tool's own diagnosis, never a secret.
fn first_line(output: &[u8]) -> String {
    let text = String::from_utf8_lossy(output);
    let line = text
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("");
    let capped: String = line.chars().take(300).collect();
    if capped.is_empty() {
        "no diagnosis".to_string()
    } else {
        capped
    }
}

struct CaptureOutput {
    status: std::process::ExitStatus,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

/// Run one OpenSSH tool with captured output, no stdin, and a
/// bounded wait. On Unix the passphrase prompt is disabled:
/// geectl never prompts, so an encrypted key fails at once
/// instead of asking on the terminal. On Windows the prompt is
/// not suppressed and the bounded wait fails closed. A missing
/// tool is a `ConfigError` naming it.
fn run_capture(program: &str, args: &[std::ffi::OsString]) -> Result<CaptureOutput, GeectlError> {
    let mut cmd = crate::env::command(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    {
        // `SSH_ASKPASS_REQUIRE=force` routes every passphrase
        // and confirmation prompt to the askpass program;
        // `/bin/false` answers nothing, so the prompt fails
        // instead of reaching the terminal.
        cmd.env("SSH_ASKPASS_REQUIRE", "force");
        cmd.env("SSH_ASKPASS", "/bin/false");
    }
    let mut child = cmd.spawn().map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            GeectlError::new(
                ErrorKind::ConfigError,
                format!(
                    "{program} is not installed or not on PATH; OBS SSH signature auth needs OpenSSH"
                ),
            )
        } else {
            GeectlError::new(
                ErrorKind::InternalError,
                format!("cannot run {program}: {e}"),
            )
        }
    })?;
    // Drain both pipes on reader threads while polling, so a
    // tool that fills a pipe cannot block on a reader.
    let stdout_thread = child.stdout.take().map(|mut out| {
        crate::env::spawn_thread(move || {
            let mut buf = Vec::new();
            let _ = out.read_to_end(&mut buf);
            buf
        })
    });
    let stderr_thread = child.stderr.take().map(|mut err| {
        crate::env::spawn_thread(move || {
            let mut buf = Vec::new();
            let _ = err.read_to_end(&mut buf);
            buf
        })
    });
    let started = std::time::Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                return Ok(CaptureOutput {
                    status,
                    stdout: stdout_thread
                        .map(|thread| thread.join().unwrap_or_default())
                        .unwrap_or_default(),
                    stderr: stderr_thread
                        .map(|thread| thread.join().unwrap_or_default())
                        .unwrap_or_default(),
                });
            }
            Ok(None) => {
                if started.elapsed() >= SIGN_TIMEOUT {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(GeectlError::new(
                        ErrorKind::Timeout,
                        format!(
                            "{program} did not finish signing within {} seconds",
                            SIGN_TIMEOUT.as_secs()
                        ),
                    ));
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => {
                return Err(GeectlError::new(
                    ErrorKind::InternalError,
                    format!("cannot wait for {program}: {e}"),
                ));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::{Path, PathBuf};

    #[test]
    fn challenge_realm_parses_the_obs_form() {
        assert_eq!(
            parse_signature_challenge(
                "Signature realm=\"Use your OBS account\",headers=\"(created)\""
            ),
            Some("Use your OBS account".to_string())
        );
        // Basic offered alongside, in either order.
        assert_eq!(
            parse_signature_challenge(
                "Basic realm=\"API login\", Signature realm=\"Use your OBS account\",headers=\"(created)\""
            ),
            Some("Use your OBS account".to_string())
        );
        assert_eq!(
            parse_signature_challenge(
                "Signature realm=\"Use your OBS account\",headers=\"(created)\", Basic realm=\"API login\""
            ),
            Some("Use your OBS account".to_string())
        );
        // A comma inside the quoted realm separates nothing.
        assert_eq!(
            parse_signature_challenge("Signature realm=\"a, b\",headers=\"(created)\""),
            Some("a, b".to_string())
        );
        // Scheme and param names are case-insensitive.
        assert_eq!(
            parse_signature_challenge("signature Realm=\"r\",Headers=\"(created)\""),
            Some("r".to_string())
        );
    }

    #[test]
    fn challenge_without_a_signable_form_is_refused() {
        // No Signature scheme.
        assert_eq!(parse_signature_challenge("Basic realm=\"API login\""), None);
        // Other signed headers are never approximated.
        assert_eq!(
            parse_signature_challenge(
                "Signature realm=\"r\",headers=\"(request-target) (created)\""
            ),
            None
        );
        // No realm, an empty realm, no headers param.
        assert_eq!(
            parse_signature_challenge("Signature headers=\"(created)\""),
            None
        );
        assert_eq!(
            parse_signature_challenge("Signature realm=\"\",headers=\"(created)\""),
            None
        );
        assert_eq!(parse_signature_challenge("Signature realm=\"r\""), None);
        // Another algorithm is not answerable.
        assert_eq!(
            parse_signature_challenge(
                "Signature realm=\"r\",headers=\"(created)\",algorithm=\"hmac-sha256\""
            ),
            None
        );
        // Malformed quoting.
        assert_eq!(
            parse_signature_challenge("Signature realm=\"r,headers=\"(created)\""),
            None
        );
    }

    #[test]
    fn agent_key_selection_matches_by_fingerprint() {
        use base64::Engine;
        use sha2::Digest;
        let blob = base64::engine::general_purpose::STANDARD.encode(b"fake-key-blob");
        let fingerprint = format!(
            "SHA256:{}",
            base64::engine::general_purpose::STANDARD
                .encode(sha2::Sha256::digest(b"fake-key-blob"))
                .trim_end_matches('=')
        );
        let keys = format!("ssh-ed25519 AAAA first\nssh-rsa {blob} second\n");
        assert_eq!(
            select_agent_key(&keys, &fingerprint),
            Some(format!("ssh-rsa {blob} second"))
        );
        assert_eq!(select_agent_key(&keys, "SHA256:ccc"), None);
        assert_eq!(select_agent_key("", &fingerprint), None);
        // A malformed blob line is skipped, not selected.
        assert_eq!(
            select_agent_key("ssh-rsa not!base64 second\n", &fingerprint),
            None
        );
    }

    /// A broken or hostile `ssh-add` whose stdout diagnosis
    /// line is enormous must not put an enormous line in the
    /// error: the diagnosis is capped like stderr's.
    #[cfg(unix)]
    #[test]
    fn agent_stdout_diagnosis_is_capped() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let shim = dir.path().join("ssh-add");
        std::fs::write(
            &shim,
            "#!/bin/sh\nprintf 'The agent has no identities.'\nhead -c 5000 /dev/zero | tr '\\0' 'x'\nprintf '\\n'\nexit 1\n",
        )
        .unwrap();
        std::fs::set_permissions(&shim, std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut paths: Vec<PathBuf> =
            std::env::split_paths(&crate::env::var_os("PATH").unwrap_or_default()).collect();
        paths.insert(0, dir.path().to_path_buf());
        let _path = crate::obs::test_support::RestoreVar::set_os(
            "PATH",
            std::env::join_paths(paths).unwrap(),
        );
        let err = agent_public_key("SHA256:ccc").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AuthFailed);
        assert!(
            err.context.contains("The agent has no identities"),
            "{}",
            err.context
        );
        assert!(
            err.context.chars().count() < 600,
            "diagnosis must be capped, got {} chars",
            err.context.chars().count()
        );
    }

    #[test]
    fn agent_diagnosis_caps_and_selects() {
        // Stderr wins and is capped.
        let long = format!("ssh-add: {}", "x".repeat(5000));
        let detail = agent_diagnosis(b"The agent has no identities.\n", long.as_bytes());
        assert_eq!(detail.chars().count(), 300);
        // The empty-agent stdout line surfaces, capped.
        let long = format!("The agent has no identities.{}", "x".repeat(5000));
        let detail = agent_diagnosis(long.as_bytes(), b"");
        assert!(detail.starts_with("The agent has no identities"));
        assert_eq!(detail.chars().count(), 300);
        // A key listing is not a diagnosis.
        assert_eq!(
            agent_diagnosis(b"ssh-ed25519 AAAA comment\n", b""),
            "the agent lists no matching key"
        );
        assert_eq!(agent_diagnosis(b"", b""), "the agent lists no matching key");
    }

    #[test]
    fn dearmor_checks_the_sshsig_magic() {
        use base64::Engine;
        let blob = base64::engine::general_purpose::STANDARD.encode(b"SSHSIGrest");
        let armored =
            format!("-----BEGIN SSH SIGNATURE-----\n{blob}\n-----END SSH SIGNATURE-----\n");
        assert_eq!(dearmor_sshsig(&armored).unwrap(), blob);
        let bogus = base64::engine::general_purpose::STANDARD.encode(b"NOTSIGrest");
        let armored =
            format!("-----BEGIN SSH SIGNATURE-----\n{bogus}\n-----END SSH SIGNATURE-----\n");
        assert!(dearmor_sshsig(&armored).is_err());
        assert!(dearmor_sshsig("garbage").is_err());
    }

    /// Generate a throwaway Ed25519 key with ssh-keygen, or
    /// `None` where OpenSSH is absent (the test then skips, as
    /// the tar tests do).
    fn generate_key(dir: &Path) -> Option<PathBuf> {
        let key = dir.join("id_ed25519");
        let status = crate::env::command("ssh-keygen")
            .args(["-t", "ed25519", "-N", "", "-C", "geectl-test", "-q", "-f"])
            .arg(&key)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .ok()?;
        status.success().then_some(key)
    }

    #[test]
    fn signed_header_verifies_with_ssh_keygen() {
        let dir = tempfile::tempdir().unwrap();
        let Some(key) = generate_key(dir.path()) else {
            return;
        };
        let header = authorization_header(
            "alice",
            &SignatureKey::File(key.clone()),
            "Use your OBS account",
        )
        .unwrap();
        // The header shape osc sends, field by field.
        let created: u64 = header
            .split("created=")
            .nth(1)
            .and_then(|rest| rest.split(',').next())
            .and_then(|value| value.parse().ok())
            .expect("created field");
        assert!(header.starts_with(
            "Signature keyId=\"alice\",algorithm=\"ssh\",headers=\"(created)\",created="
        ));
        let signature = header
            .split("signature=\"")
            .nth(1)
            .and_then(|rest| rest.strip_suffix('"'))
            .expect("signature field");
        // Re-armor the blob and verify it the way the server
        // does: namespace = realm, data = `(created): <time>`.
        use base64::Engine;
        let blob = base64::engine::general_purpose::STANDARD
            .decode(signature)
            .unwrap();
        assert!(blob.starts_with(b"SSHSIG"));
        let sig_path = dir.path().join("data.sig");
        std::fs::write(
            &sig_path,
            format!(
                "-----BEGIN SSH SIGNATURE-----\n{}\n-----END SSH SIGNATURE-----\n",
                base64::engine::general_purpose::STANDARD.encode(&blob)
            ),
        )
        .unwrap();
        let public = std::fs::read_to_string(key.with_extension("pub")).unwrap();
        let allowed = dir.path().join("allowed_signers");
        std::fs::write(&allowed, format!("alice {public}")).unwrap();
        let mut verify = crate::env::command("ssh-keygen")
            .args(["-Y", "verify", "-f"])
            .arg(&allowed)
            .args(["-I", "alice", "-n", "Use your OBS account", "-s"])
            .arg(&sig_path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        use std::io::Write;
        verify
            .stdin
            .take()
            .unwrap()
            .write_all(format!("(created): {created}").as_bytes())
            .unwrap();
        let output = verify.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "verify failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn encrypted_key_file_fails_without_prompting() {
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("id_enc");
        let made = crate::env::command("ssh-keygen")
            .args(["-t", "ed25519", "-N", "secret", "-q", "-f"])
            .arg(&key)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        if !matches!(made, Ok(status) if status.success()) {
            return;
        }
        let err = authorization_header("alice", &SignatureKey::File(key), "realm").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AuthFailed);
    }
}
