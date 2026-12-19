//! The cross-request 401 circuit breaker.
//!
//! A credential the server rejects with 401 is not presented
//! again: repeated failed logins lock the account, so the
//! first 401 trips a
//! breaker for that credential at that origin and later
//! requests carrying it are refused locally, without reaching
//! the wire. The trip persists across processes for
//! [`COOLDOWN`] in one 0600 file per credential under
//! `$XDG_STATE_HOME/geectl/auth-breaker/` (default
//! `~/.local/state/geectl/auth-breaker/`), so a caller that
//! re-invokes geectl in a loop probes at most once per
//! cooldown. Recovery needs no reset command: fixing the
//! credential changes its fingerprint and probes at once, the
//! cooldown expiring probes once, and a proven success clears
//! the persisted trip. Deleting the state file also recovers;
//! the refusal names it.
//!
//! No credential value is persisted. The file name is an
//! Argon2id fingerprint of the origin, the credential kind,
//! the login, and the secret, salted with a per-install
//! random value in the same 0700 directory, so a fingerprint
//! cannot be correlated across installs or matched against a
//! precomputed table. The KDF is deliberately slow: the salt
//! sits beside the fingerprint, so a leaked state directory
//! must not hand out a fast offline oracle for the password.
//! The envelope inside names the origin, kind, and login —
//! never the secret.
//!
//! Only a 401 on a request that presented the credential
//! (Basic or Bearer) trips. A 403 is a permission denial with
//! accepted credentials and a 407 is the proxy refusing its
//! own credentials; neither counts. A 401 on a
//! session-cookie request counts nothing either: the password
//! was not presented, and the one Basic retry decides.
//!
//! A credential that already proved itself in this process
//! (a 2xx response) does not persist a trip on a later 401:
//! that 401 is resource-specific, not a failed login — a
//! download-on-demand binary answers 401 to valid
//! credentials, and the warm listing that follows proves the
//! login again. Consecutive 401s after a proven success are
//! still bounded in-process ([`MAX_CONSECUTIVE_401_AFTER_SUCCESS`]),
//! so a loop cannot hammer a login that stopped working
//! mid-command; the bound is not persisted, and the next
//! process probes once and trips then if the credential is
//! still rejected.
//!
//! Requests already in flight when a trip lands still
//! complete; the bound is on requests started after it, so
//! parallel callers can present a rejected credential as
//! many times as they had in flight, and no more.
//!
//! Failure shape: a corrupt or unsafe persisted file (bad
//! JSON, loose permissions, a symlink, an envelope for
//! another credential) fails closed with a structured error
//! naming the path, before any request is sent. When no
//! state directory can be resolved, or the trip cannot be
//! written, the in-process breaker still applies for the
//! life of the client; persistence is what extends it across
//! processes, and its absence never masks the 401 that
//! tripped it.

use std::collections::HashMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use fs2::FileExt;
use sha2::Digest;

use crate::auth::{
    Credentials, open_file_nofollow_nonblocking, validate_basic, validate_bearer_token,
};
use crate::config::{ensure_dir_0700, home_dir, secure_write};
use crate::error::{ErrorKind, GeectlError, RetryAfterSignal};

/// How long a persisted trip refuses the credential: one
/// hour, the same cooldown the freshcrab daemon breaker uses.
/// A changed credential probes immediately regardless.
pub(crate) const COOLDOWN: Duration = Duration::from_secs(3600);

/// Consecutive 401s tolerated in-process after the credential
/// proved itself with a 2xx. The bound covers the
/// download-on-demand shape (a 401 download, a proving warm
/// listing, candidate downloads) while still stopping a loop
/// whose login stopped working mid-command.
const MAX_CONSECUTIVE_401_AFTER_SUCCESS: u32 = 3;

/// The largest persisted breaker file accepted. An envelope is
/// a handful of fields; anything larger is not a breaker file.
const MAX_BREAKER_FILE_BYTES: u64 = 64 * 1024;

/// One credential at one origin: the unit the breaker trips
/// for. The secret is held in memory only, for the life of
/// the client, so the persisted fingerprint can be derived
/// from it with the per-install salt; it is never written to
/// disk, and the manual `Debug` below redacts it — a derived
/// `Debug` would print it into any log line or error that
/// formats the key.
#[derive(Clone, PartialEq, Eq, Hash)]
pub(crate) struct BreakerKey {
    origin: String,
    kind: &'static str,
    username: Option<String>,
    secret: String,
}

impl std::fmt::Debug for BreakerKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BreakerKey")
            .field("origin", &self.origin)
            .field("kind", &self.kind)
            .field("username", &self.username)
            .field("secret", &"[redacted]")
            .finish()
    }
}

impl BreakerKey {
    /// The key for a credentialed request to `url`, or `None`
    /// when the request carries no credential to protect
    /// (none, or an SSH key the HTTP layer refuses anyway) or
    /// the URL cannot name an origin — such a request keeps
    /// its existing behaviour and the transport layer reports
    /// any URL problem as it did before. The credential is
    /// validated first, so a malformed credential fails as it
    /// did before instead of being masked by a breaker refusal.
    pub(crate) fn for_request(
        url: &str,
        credentials: &Credentials,
    ) -> Result<Option<BreakerKey>, GeectlError> {
        let (kind, username, secret) = match credentials {
            Credentials::None | Credentials::SshKey { .. } => return Ok(None),
            Credentials::Basic { username, password } => {
                let (username, password) = validate_basic(username, password)?;
                ("basic", Some(username), password)
            }
            Credentials::Bearer { token } => {
                let token = validate_bearer_token(token)?;
                ("bearer", None, token)
            }
        };
        let Ok(parsed) = url::Url::parse(url) else {
            return Ok(None);
        };
        let Some(origin) = crate::session_cookie::origin_of(&parsed) else {
            return Ok(None);
        };
        Ok(Some(BreakerKey {
            origin,
            kind,
            username,
            secret: secret.to_string(),
        }))
    }

    /// The persisted fingerprint: Argon2id over the origin,
    /// kind, login, and secret, each field length-prefixed so
    /// no field boundary can be shifted, with the per-install
    /// salt as the KDF salt. The parameters are the OWASP
    /// minimum for Argon2id (19 MiB, 2 passes, 1 lane): the
    /// salt is stored beside the fingerprint, so the cost is
    /// what stands between a leaked state directory and an
    /// offline dictionary attack on the password. A fast
    /// hash here would be a password verifier at hash speed.
    /// The secret value itself never reaches disk; only this
    /// KDF output names the file.
    fn fingerprint(&self, salt: &str) -> Result<String, GeectlError> {
        let mut input = Vec::new();
        for field in [
            "geectl-auth-breaker-v1",
            &self.origin,
            self.kind,
            self.username.as_deref().unwrap_or(""),
            &self.secret,
        ] {
            input.extend_from_slice(&(field.len() as u64).to_be_bytes());
            input.extend_from_slice(field.as_bytes());
        }
        let params =
            argon2::Params::new(19 * 1024, 2, 1, Some(32)).map_err(|_| fingerprint_error())?;
        let argon2 =
            argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
        let mut out = [0u8; 32];
        argon2
            .hash_password_into(&input, salt.as_bytes(), &mut out)
            .map_err(|_| fingerprint_error())?;
        Ok(hex(&out))
    }
}

/// The fingerprint KDF refused its fixed parameters or the
/// salt. The parameters are constants and the salt is
/// validated on read, so this is an internal failure; it
/// fails closed at check time rather than letting a request
/// past a persisted trip it could not name.
fn fingerprint_error() -> GeectlError {
    GeectlError::new(
        ErrorKind::ConfigError,
        "auth-breaker fingerprint could not be derived",
    )
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// Per-credential state for the life of one client.
#[derive(Default)]
struct KeyState {
    /// The credential answered 2xx in this process.
    proven: bool,
    /// 401s since the last 2xx.
    consecutive_401: u32,
    /// Unix time until which the credential is refused.
    tripped_until_unix: Option<u64>,
    /// The persisted fingerprint for one salt, cached so the
    /// deliberately slow KDF runs once per credential per
    /// process, not once per request. Keyed by the salt it
    /// was derived with: a recreated salt re-derives.
    fingerprint: Option<(String, String)>,
}

/// The breaker: in-process state per credential, plus the
/// persisted trip directory when one can be resolved.
pub(crate) struct AuthBreaker {
    inner: Mutex<HashMap<BreakerKey, KeyState>>,
    state_dir: Option<PathBuf>,
}

impl AuthBreaker {
    /// Build the breaker from the environment. The variables
    /// are read through `crate::env`, so a test pin reaches
    /// the breaker exactly as a process value does. No state
    /// directory is not an error: the in-process breaker
    /// still applies, and refusing every credentialed request
    /// because `HOME` is unset would break the container and
    /// agent runs that need the breaker most. Under
    /// `cfg(test)` only a pinned `XDG_STATE_HOME` persists,
    /// so unit tests never touch the developer's real state.
    pub(crate) fn from_env() -> AuthBreaker {
        let xdg_state_home = crate::env::var("XDG_STATE_HOME").ok();
        let home = crate::env::var("HOME").ok();
        let userprofile = crate::env::var("USERPROFILE").ok();
        let home = home_dir(home.as_deref(), userprofile.as_deref());
        AuthBreaker {
            inner: Mutex::new(HashMap::new()),
            state_dir: state_dir(xdg_state_home.as_deref(), home),
        }
    }

    /// The persisted fingerprint for `key` under `salt`,
    /// derived once and cached in the key's state. The KDF
    /// runs outside the lock; two concurrent first checks may
    /// both derive, which costs one extra KDF and stores the
    /// same value.
    fn fingerprint(&self, key: &BreakerKey, salt: &str) -> Result<String, GeectlError> {
        {
            let inner = self.inner.lock().expect("auth breaker lock");
            if let Some(state) = inner.get(key)
                && let Some((cached_salt, fingerprint)) = &state.fingerprint
                && cached_salt == salt
            {
                return Ok(fingerprint.clone());
            }
        }
        let fingerprint = key.fingerprint(salt)?;
        let mut inner = self.inner.lock().expect("auth breaker lock");
        inner.entry(key.clone()).or_default().fingerprint =
            Some((salt.to_string(), fingerprint.clone()));
        Ok(fingerprint)
    }

    /// Refuse a request whose credential is tripped, before
    /// anything is sent. `Ok(())` lets the request run; the
    /// caller records its outcome with [`Self::record`].
    pub(crate) fn check(&self, key: &BreakerKey) -> Result<(), GeectlError> {
        let now = now_unix();
        {
            let inner = self.inner.lock().expect("auth breaker lock");
            if let Some(state) = inner.get(key) {
                if let Some(until) = state.tripped_until_unix
                    && until > now
                {
                    return Err(blocked_error(key, until - now, None));
                }
                if state.proven && state.consecutive_401 >= MAX_CONSECUTIVE_401_AFTER_SUCCESS {
                    return Err(GeectlError::new(
                        ErrorKind::AuthFailed,
                        format!(
                            "authentication circuit breaker is open for {}: \
                             {} consecutive 401 responses after a proven success in this process; \
                             no further request with this credential will be sent",
                            key.origin, state.consecutive_401
                        ),
                    )
                    .with_remediation(
                        "fix the credential, or start a new process once the server accepts it again",
                    ));
                }
            }
        }
        // The persisted trip: another process may have tripped
        // this credential since this client last looked, so
        // the file is read on every check. A missing salt or
        // file means no trip was ever persisted for it.
        let Some(dir) = &self.state_dir else {
            return Ok(());
        };
        let Some(salt) = read_salt(dir)? else {
            return Ok(());
        };
        let path = dir.join(format!("{}.json", self.fingerprint(key, &salt)?));
        let Some(until) = read_trip_file(&path, key)? else {
            return Ok(());
        };
        if until > now {
            let mut inner = self.inner.lock().expect("auth breaker lock");
            inner.entry(key.clone()).or_default().tripped_until_unix = Some(until);
            return Err(blocked_error(key, until - now, Some(&path)));
        }
        Ok(())
    }

    /// Record the outcome of a request that presented the
    /// credential. A 2xx proves it and clears any persisted
    /// trip; a 401 trips it (persisted, unless the credential
    /// already proved itself in this process — see the module
    /// docs); every other status decides nothing. Persisting
    /// and clearing are best-effort: the request already
    /// completed, so a write failure must not fail it or mask
    /// the 401, and the in-process state applies either way.
    pub(crate) fn record(&self, key: &BreakerKey, status: u16) {
        let now = now_unix();
        let action = {
            let mut inner = self.inner.lock().expect("auth breaker lock");
            let state = inner.entry(key.clone()).or_default();
            if (200..300).contains(&status) {
                state.proven = true;
                state.consecutive_401 = 0;
                state.tripped_until_unix = None;
                RecordAction::Clear
            } else if status == 401 {
                state.consecutive_401 += 1;
                if state.proven {
                    RecordAction::None
                } else {
                    state.tripped_until_unix = Some(now + COOLDOWN.as_secs());
                    RecordAction::Trip(now)
                }
            } else {
                RecordAction::None
            }
        };
        let Some(dir) = &self.state_dir else {
            return;
        };
        match action {
            RecordAction::Clear => self.clear_persisted(dir, key),
            RecordAction::Trip(tripped_at) => self.persist_trip(dir, key, tripped_at),
            RecordAction::None => {}
        }
    }
}

enum RecordAction {
    None,
    Clear,
    Trip(u64),
}

/// The refusal for a tripped credential. The kind stays
/// `AuthFailed` — callers that skip or report auth failures
/// keep working — and the retry-after signal carries the
/// remaining cooldown, so a caller with its own cadence does
/// not re-ask sooner than the breaker allows. No HTTP status
/// rides the error: no response produced it.
fn blocked_error(key: &BreakerKey, remaining_secs: u64, path: Option<&Path>) -> GeectlError {
    let minutes = remaining_secs.div_ceil(60);
    let recovery = match path {
        Some(path) => format!(
            "fix the credential (a changed credential probes at once), wait {minutes} min, \
             or delete {}",
            path.display()
        ),
        None => format!(
            "fix the credential (a changed credential probes at once) or wait {minutes} min"
        ),
    };
    GeectlError::new(
        ErrorKind::AuthFailed,
        format!(
            "authentication circuit breaker is open for {}: the credential was rejected \
             with 401 and will not be presented again for {minutes} min",
            key.origin
        ),
    )
    .with_remediation(recovery)
    .with_retry_after_signal(RetryAfterSignal::Wait(Duration::from_secs(remaining_secs)))
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// The persisted-trip directory: `$XDG_STATE_HOME/geectl/
/// auth-breaker/` when `XDG_STATE_HOME` is set and absolute
/// (a relative value is ignored per the XDG spec), else
/// `~/.local/state/geectl/auth-breaker/` when `HOME` is
/// absolute. Under `cfg(test)` the home default is skipped:
/// only a pinned `XDG_STATE_HOME` persists, so unit tests
/// never read or write the developer's real breaker state.
fn state_dir(xdg_state_home: Option<&str>, home: Option<&str>) -> Option<PathBuf> {
    if let Some(xdg) = xdg_state_home.filter(|p| Path::new(p).is_absolute()) {
        return Some(PathBuf::from(xdg).join("geectl").join("auth-breaker"));
    }
    if cfg!(test) {
        return None;
    }
    home.filter(|p| Path::new(p).is_absolute()).map(|home| {
        PathBuf::from(home)
            .join(".local")
            .join("state")
            .join("geectl")
            .join("auth-breaker")
    })
}

/// Refuse a breaker directory that is a symlink or (unix)
/// accessible by group or others: the directory is geectl's
/// own, created 0700, so either shape means something else
/// prepared it. A missing directory is not an error — no
/// trip was ever persisted.
fn check_breaker_dir(dir: &Path) -> Result<bool, GeectlError> {
    let meta = match std::fs::symlink_metadata(dir) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(breaker_io_error(dir, &e)),
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(corrupt_breaker(
            dir,
            "auth-breaker directory is not a directory",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o077 != 0 {
            return Err(corrupt_breaker(
                dir,
                "auth-breaker directory permissions are looser than 0700",
            ));
        }
    }
    Ok(true)
}

/// Read the per-install salt, when one was persisted. A
/// missing salt means no trip was ever persisted (the trip
/// write creates it), so the check passes; a present but
/// malformed salt is corrupt state and fails closed.
fn read_salt(dir: &Path) -> Result<Option<String>, GeectlError> {
    if !check_breaker_dir(dir)? {
        return Ok(None);
    }
    let path = dir.join("salt");
    let Some(text) = read_breaker_file(&path)? else {
        return Ok(None);
    };
    let salt = text.trim();
    if salt.len() != 32 || !salt.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(corrupt_breaker(&path, "malformed salt"));
    }
    Ok(Some(salt.to_string()))
}

/// Read one persisted trip file: the unix time the trip
/// expires, or `None` when no trip was persisted. The
/// envelope must name this credential's origin, kind, and
/// login, and the window must be exactly one cooldown that
/// did not start in the future — a planted file cannot block
/// a credential forever.
fn read_trip_file(path: &Path, key: &BreakerKey) -> Result<Option<u64>, GeectlError> {
    let Some(text) = read_breaker_file(path)? else {
        return Ok(None);
    };
    let envelope: serde_json::Value =
        serde_json::from_str(&text).map_err(|_| corrupt_breaker(path, "invalid JSON"))?;
    let field = |name: &str| envelope.get(name);
    if field("version").and_then(|v| v.as_u64()) != Some(1)
        || field("origin").and_then(|v| v.as_str()) != Some(key.origin.as_str())
        || field("kind").and_then(|v| v.as_str()) != Some(key.kind)
        || field("username").is_none()
        || field("username").and_then(|v| v.as_str()) != key.username.as_deref()
    {
        return Err(corrupt_breaker(path, "belongs to another credential"));
    }
    let (Some(tripped_at), Some(tripped_until)) = (
        field("tripped_at_unix").and_then(|v| v.as_u64()),
        field("tripped_until_unix").and_then(|v| v.as_u64()),
    ) else {
        return Err(corrupt_breaker(path, "missing trip window"));
    };
    if tripped_until != tripped_at + COOLDOWN.as_secs() || tripped_at > now_unix() + 300 {
        return Err(corrupt_breaker(path, "trip window is not one cooldown"));
    }
    Ok(Some(tripped_until))
}

/// Read one breaker file with the store's safety rules: the
/// open refuses a symlink, the file must be regular, 0600 on
/// unix, and bounded. `Ok(None)` is a missing file; anything
/// present but unusable is an error naming the path.
fn read_breaker_file(path: &Path) -> Result<Option<String>, GeectlError> {
    let mut file = match open_file_nofollow_nonblocking(path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(corrupt_breaker(path, &format!("cannot open: {e}"))),
    };
    let meta = file.metadata().map_err(|e| breaker_io_error(path, &e))?;
    if !meta.is_file() {
        return Err(corrupt_breaker(path, "not a regular file"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o077 != 0 {
            return Err(corrupt_breaker(path, "permissions are looser than 0600"));
        }
    }
    if meta.len() > MAX_BREAKER_FILE_BYTES {
        return Err(corrupt_breaker(path, "larger than 64 KiB"));
    }
    let mut text = String::new();
    file.by_ref()
        .take(MAX_BREAKER_FILE_BYTES + 1)
        .read_to_string(&mut text)
        .map_err(|e| breaker_io_error(path, &e))?;
    if text.len() as u64 > MAX_BREAKER_FILE_BYTES {
        return Err(corrupt_breaker(path, "larger than 64 KiB"));
    }
    Ok(Some(text))
}

/// Run `op` under the breaker directory's exclusive flock, so
/// concurrent processes never create competing salts or
/// read-modify-write a trip at the same time. Best-effort:
/// every caller already completed its request, so a failure
/// here is reported by returning `None`, never by failing
/// the request.
fn with_breaker_lock<T>(dir: &Path, op: impl FnOnce() -> Option<T>) -> Option<T> {
    ensure_dir_0700(dir).ok()?;
    if !check_breaker_dir(dir).ok()? {
        return None;
    }
    let lock_path = dir.join("lock");
    let lock_file = open_lock_file(&lock_path)?;
    lock_file.lock_exclusive().ok()?;
    let result = op();
    let _ = lock_file.unlock();
    result
}

/// Open (creating 0600 on unix) the lock file. The lock file
/// holds no data; it exists so the flock has a stable inode.
fn open_lock_file(path: &Path) -> Option<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    options.open(path).ok()
}

/// The salt, creating and persisting one under the lock when
/// none exists. The salt is uniqueness, not secrecy: it
/// stops fingerprint correlation across installs, the KDF
/// cost is what a leaked directory cannot bypass, and the
/// 0700 directory is what protects the files.
fn load_or_create_salt(dir: &Path) -> Option<String> {
    match read_salt(dir) {
        Ok(Some(salt)) => return Some(salt),
        Ok(None) => {}
        // Corrupt state fails closed at check time; the trip
        // path must not silently replace it.
        Err(_) => return None,
    }
    let salt = new_salt();
    secure_write(&dir.join("salt"), format!("{salt}\n").as_bytes()).ok()?;
    Some(salt)
}

/// A fresh salt: 16 bytes from the operating system where
/// available, else a hash of the time, pid, and directory —
/// uniqueness is the requirement, and either source gives a
/// per-install value no other install shares.
fn new_salt() -> String {
    #[cfg(unix)]
    {
        let mut bytes = [0u8; 16];
        if let Ok(mut file) = std::fs::File::open("/dev/urandom")
            && file.read_exact(&mut bytes).is_ok()
        {
            return hex(&bytes);
        }
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut hasher = sha2::Sha256::new();
    hasher.update(nanos.to_be_bytes());
    hasher.update(std::process::id().to_be_bytes());
    hex(&hasher.finalize()[..16])
}

impl AuthBreaker {
    /// Persist one trip under the lock. Best-effort: the
    /// in-process trip already applies, and the 401 that
    /// tripped it is the error the caller sees. The
    /// fingerprint is normally already cached from the check
    /// that let the request run; on the first trip ever (the
    /// salt is created here) the KDF runs under the lock
    /// once, which only delays another process's persist or
    /// clear, never a check.
    fn persist_trip(&self, dir: &Path, key: &BreakerKey, tripped_at: u64) {
        with_breaker_lock(dir, || {
            let salt = load_or_create_salt(dir)?;
            let envelope = serde_json::json!({
                "version": 1,
                "origin": key.origin,
                "kind": key.kind,
                "username": key.username,
                "tripped_at_unix": tripped_at,
                "tripped_until_unix": tripped_at + COOLDOWN.as_secs(),
            })
            .to_string();
            let fingerprint = self.fingerprint(key, &salt).ok()?;
            let path = dir.join(format!("{fingerprint}.json"));
            secure_write(&path, envelope.as_bytes()).ok()
        });
    }

    /// Remove the persisted trip for a credential that just
    /// proved itself. Best-effort, like
    /// [`Self::persist_trip`]: a file that survives expires
    /// on its own.
    fn clear_persisted(&self, dir: &Path, key: &BreakerKey) {
        // No directory or no salt means no trip was ever
        // persisted: clearing must not create state on a
        // successful request.
        match check_breaker_dir(dir) {
            Ok(true) => {}
            _ => return,
        }
        if !matches!(read_salt(dir), Ok(Some(_))) {
            return;
        }
        with_breaker_lock(dir, || {
            // No salt means no trip was ever persisted: clearing
            // must not create state on a successful request.
            let salt = read_salt(dir).ok()??;
            let fingerprint = self.fingerprint(key, &salt).ok()?;
            let path = dir.join(format!("{fingerprint}.json"));
            match std::fs::remove_file(&path) {
                Ok(()) => Some(()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some(()),
                Err(_) => None,
            }
        });
    }
}

fn corrupt_breaker(path: &Path, reason: &str) -> GeectlError {
    GeectlError::new(
        ErrorKind::ConfigError,
        format!(
            "{}: corrupt auth-breaker state ({reason}); delete it to re-authenticate",
            path.display()
        ),
    )
}

fn breaker_io_error(path: &Path, error: &std::io::Error) -> GeectlError {
    GeectlError::new(
        ErrorKind::ConfigError,
        format!("{}: auth-breaker state: {error}", path.display()),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn basic_key(url: &str, username: &str, password: &str) -> BreakerKey {
        BreakerKey::for_request(
            url,
            &Credentials::Basic {
                username: username.to_string(),
                password: password.to_string(),
            },
        )
        .unwrap()
        .unwrap()
    }

    #[test]
    fn breaker_key_separates_origin_login_and_secret() {
        let key = basic_key("https://api.example.org/source", "alice", "one");
        assert_eq!(
            key,
            basic_key("https://API.EXAMPLE.ORG:443/other", "alice", "one")
        );
        assert_ne!(key, basic_key("https://api.example.org/", "alice", "two"));
        assert_ne!(key, basic_key("https://api.example.org/", "bob", "one"));
        assert_ne!(key, basic_key("http://api.example.org/", "alice", "one"));
        assert_ne!(key, basic_key("https://build.example.org/", "alice", "one"));
        let bearer = BreakerKey::for_request(
            "https://api.example.org/",
            &Credentials::Bearer {
                token: "one".to_string(),
            },
        )
        .unwrap()
        .unwrap();
        assert_ne!(key, bearer);
    }

    #[test]
    fn breaker_key_is_none_without_a_credential_or_origin() {
        for credentials in [
            Credentials::None,
            Credentials::SshKey {
                path: PathBuf::from("/keys/id"),
            },
        ] {
            assert_eq!(
                BreakerKey::for_request("https://api.example.org/", &credentials).unwrap(),
                None
            );
        }
        assert_eq!(
            basic_key_or_none("ftp://api.example.org/"),
            None,
            "a non-http URL names no origin"
        );
        assert_eq!(
            basic_key_or_none("https://user:secret@api.example.org/"),
            None,
            "a userinfo URL names no origin"
        );
    }

    fn basic_key_or_none(url: &str) -> Option<BreakerKey> {
        BreakerKey::for_request(
            url,
            &Credentials::Basic {
                username: "alice".to_string(),
                password: "one".to_string(),
            },
        )
        .unwrap()
    }

    #[test]
    fn fingerprint_is_salted_and_carries_no_secret() {
        let key = basic_key("https://api.example.org/", "alice", "hunter2");
        let one = key.fingerprint("0123456789abcdef0123456789abcdef").unwrap();
        let two = key.fingerprint("fedcba9876543210fedcba9876543210").unwrap();
        assert_ne!(one, two, "the salt changes the fingerprint");
        assert_eq!(one.len(), 64);
        assert!(!one.contains("hunter2"));
        assert!(!format!("{key:?}").contains("hunter2"));
    }

    /// Absolute fake state/home dirs for the path-resolution
    /// tests: unix paths on unix, drive-letter paths on
    /// Windows — a bare `/state` is not absolute on Windows.
    #[cfg(unix)]
    const TEST_STATE: &str = "/state";
    #[cfg(windows)]
    const TEST_STATE: &str = r"C:\state";
    #[cfg(unix)]
    const TEST_HOME: &str = "/home/alice";
    #[cfg(windows)]
    const TEST_HOME: &str = r"C:\Users\alice";

    #[test]
    fn fingerprint_is_an_argon2id_known_answer() {
        // The persisted fingerprint names a file in a state
        // directory that also holds the salt, so a leaked
        // directory must not hand out a fast offline oracle
        // for the password. This known answer pins the KDF
        // and its parameters (Argon2id, 19 MiB, 2 passes, 1
        // lane, length-prefixed framing): replacing it with a
        // fast hash, or weakening the parameters, changes the
        // value and fails here.
        let key = basic_key("https://api.example.org/", "alice", "hunter2");
        assert_eq!(
            key.fingerprint("0123456789abcdef0123456789abcdef").unwrap(),
            "471edae9075f1bd34cc688f14f7f975d273ceededbee9513ffbc25985ebd5628"
        );
    }

    #[test]
    fn state_dir_prefers_absolute_xdg_state_home() {
        assert_eq!(
            state_dir(Some(TEST_STATE), Some(TEST_HOME)),
            Some(
                PathBuf::from(TEST_STATE)
                    .join("geectl")
                    .join("auth-breaker")
            )
        );
        // A relative XDG_STATE_HOME is ignored per the XDG
        // spec; under cfg(test) the home default is skipped.
        assert_eq!(state_dir(Some("relative"), Some(TEST_HOME)), None);
        assert_eq!(state_dir(None, None), None);
    }
}
