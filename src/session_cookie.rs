//! Session-cookie reuse for Basic- and Signature-authenticated
//! requests.
//!
//! A Basic- or Signature-authenticated response can carry a
//! session cookie (`Set-Cookie`); sending that cookie on the next
//! request to the same origin, instead of the `Authorization`
//! header, spares the credential verification per request. The
//! store is keyed by origin (scheme, host, effective port) and
//! username, so a cookie is only ever sent to the origin that
//! issued it, for the login it was issued to, and only on a
//! request that would otherwise carry that login's Basic or
//! Signature credentials — never on an unauthenticated or Bearer
//! request.
//! Cookie parsing, domain/path matching, and expiry follow
//! RFC 6265 via the `cookie_store` crate.
//!
//! In memory, the store lives on the HTTP client and dies with
//! it. Persisting it across processes is opt-in
//! (`GEECTL_OBS_SESSION_COOKIE=1`): the persisted cookie is a
//! session token, and geectl otherwise stores no credentials.
//! The persisted form is one 0600 file per origin+login under
//! `$XDG_STATE_HOME/geectl/session-cookies/` (default
//! `~/.local/state/geectl/session-cookies/`), written atomically
//! under an flock, and a corrupt or unsafe file is a structured
//! error naming the path. A 401 on a cookie-authenticated
//! request drops the cookie (memory and file) and the caller
//! retries once with the credential.

use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use cookie_store::CookieStore;
use fs2::FileExt;
use sha2::Digest;

use crate::auth::open_file_nofollow_nonblocking;
use crate::config::{ensure_dir_0700, home_dir, secure_write};
use crate::error::{ErrorKind, GeectlError};

/// The opt-in variable for persisting the session cookie across
/// processes. Only the literal value `1` opts in, like
/// `GEECTL_DOTENV`.
pub(crate) const SESSION_COOKIE_OPT_IN_VAR: &str = "GEECTL_OBS_SESSION_COOKIE";

/// The largest persisted store file accepted. A session store is
/// a handful of cookies; anything larger is a misconfiguration,
/// not a store.
const MAX_STORE_FILE_BYTES: u64 = 64 * 1024;

/// One origin+login pair: the unit a session cookie belongs to.
/// The origin is `scheme://host:port` with the effective port
/// always explicit, so `https://host` and `https://host:443`
/// name the same key and `http://host` never shares one with
/// `https://host`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct SessionKey {
    origin: String,
    username: String,
}

impl SessionKey {
    /// The key for a request to `url` as `username`, or `None`
    /// when the URL cannot name an origin (unparsable, not
    /// http/https, no host, or carrying userinfo) — such a
    /// request keeps plain credential auth and the transport
    /// layer reports the URL problem as it did before.
    pub(crate) fn for_request(url: &url::Url, username: &str) -> Option<SessionKey> {
        Some(SessionKey {
            origin: origin_of(url)?,
            username: username.to_string(),
        })
    }
}

/// The origin of a URL — `scheme://host:port` with the
/// effective port always explicit, so `https://host` and
/// `https://host:443` name the same origin and `http://host`
/// never shares one with `https://host` — or `None` when the
/// URL cannot name one (not http/https, no host, or carrying
/// userinfo). Shared with the auth breaker, which keys its
/// trips by the same origin.
pub(crate) fn origin_of(url: &url::Url) -> Option<String> {
    if url.scheme() != "http" && url.scheme() != "https" {
        return None;
    }
    if !url.username().is_empty() || url.password().is_some() {
        return None;
    }
    let host = url.host_str()?;
    let port = url.port_or_known_default()?;
    let host = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    Some(format!("{}://{host}:{port}", url.scheme()))
}

/// The session-cookie store: one RFC 6265 cookie store per
/// origin+login, in memory, plus the opt-in persisted form.
pub(crate) struct SessionCookies {
    inner: Mutex<Inner>,
    /// The persisted-store directory, when the run opted in.
    persist_dir: Option<PathBuf>,
}

/// The most cookies kept per origin+login. A session store
/// holds a handful; the cap keeps a misconfigured origin
/// setting many distinct cookies from growing the store (and
/// the `Cookie` header) without bound.
const MAX_COOKIES_PER_KEY: usize = 64;

#[derive(Default)]
struct Inner {
    stores: HashMap<SessionKey, CookieStore>,
    /// The envelope last persisted per key, so an unchanged
    /// store is not rewritten (and fsynced) on every response
    /// that repeats the same `Set-Cookie`.
    persisted: HashMap<SessionKey, String>,
    /// Keys whose persisted form has been loaded (or found
    /// absent) in this process: the file is read once per key,
    /// not once per request.
    loaded: HashSet<SessionKey>,
    /// Per-key mutation counter, bumped whenever the key's
    /// in-memory store changes (a recorded response, a drop, a
    /// loaded persisted form). A disk operation snapshots the
    /// generation with the data it acts on and revalidates it
    /// under the file lock, so a writer paused between snapshot
    /// and lock cannot recreate a cookie a concurrent 401
    /// dropped, and a load paused the same way cannot
    /// resurrect one in memory.
    generations: HashMap<SessionKey, u64>,
}

impl Inner {
    fn generation(&self, key: &SessionKey) -> u64 {
        self.generations.get(key).copied().unwrap_or(0)
    }

    fn bump_generation(&mut self, key: &SessionKey) {
        *self.generations.entry(key.clone()).or_default() += 1;
    }
}

/// One persist operation's snapshot: the envelope to write
/// (`None` removes the file) and the key generation it was
/// taken at.
struct PersistSnapshot {
    envelope: Option<String>,
    generation: u64,
}

impl SessionCookies {
    /// Build the store from the environment: in-memory only,
    /// unless `GEECTL_OBS_SESSION_COOKIE=1` opts into the
    /// persisted form. The variables are read through
    /// `crate::env`, so a test pin reaches the store exactly as
    /// a process value does.
    pub(crate) fn from_env() -> Result<SessionCookies, GeectlError> {
        let opted_in = crate::env::var(SESSION_COOKIE_OPT_IN_VAR).is_ok_and(|value| value == "1");
        if !opted_in {
            return Ok(SessionCookies {
                inner: Mutex::new(Inner::default()),
                persist_dir: None,
            });
        }
        let xdg_state_home = crate::env::var("XDG_STATE_HOME").ok();
        let home = crate::env::var("HOME").ok();
        let userprofile = crate::env::var("USERPROFILE").ok();
        let home = home_dir(home.as_deref(), userprofile.as_deref());
        let dir = state_dir(xdg_state_home.as_deref(), home).ok_or_else(|| {
            GeectlError::new(
                ErrorKind::ConfigError,
                format!(
                    "{SESSION_COOKIE_OPT_IN_VAR}=1 needs a state directory: \
                     set XDG_STATE_HOME or HOME"
                ),
            )
        })?;
        Ok(SessionCookies {
            inner: Mutex::new(Inner::default()),
            persist_dir: Some(dir),
        })
    }

    /// The `Cookie` header value for a request to `url` as the
    /// key's login, when the store holds an unexpired cookie
    /// that matches the URL. `None` means the caller sends
    /// the credential instead. Loading the persisted form happens
    /// here, once per key; a corrupt or unsafe persisted file
    /// is an error, before any request is sent.
    pub(crate) fn cookie_header(
        &self,
        key: &SessionKey,
        url: &url::Url,
    ) -> Result<Option<String>, GeectlError> {
        self.load_persisted(key)?;
        let inner = self.inner.lock().expect("session cookie store lock");
        let Some(store) = inner.stores.get(key) else {
            return Ok(None);
        };
        let pairs: Vec<String> = store
            .get_request_values(url)
            .map(|(name, value)| format!("{name}={value}"))
            .collect();
        if pairs.is_empty() {
            return Ok(None);
        }
        let header = pairs.join("; ");
        // A stored value that cannot form a header (a control
        // character the cookie parser let through) must not
        // reach the wire: treat the store as empty for this
        // request and let credential auth run.
        if ureq::http::HeaderValue::from_str(&header).is_err() {
            return Ok(None);
        }
        Ok(Some(header))
    }

    /// Record the `Set-Cookie` headers of a response to a
    /// request authenticated as the key's login (by Basic or
    /// Signature auth, or by cookie). The caller does not call
    /// this for a 401: a cookie set on an authentication refusal
    /// is not an authenticated session, and storing it would
    /// suppress credential auth on the next request only to be
    /// dropped. Persisting is best-effort: the request already
    /// completed, so a write failure must not fail it — the
    /// next process re-authenticates with the credential
    /// instead.
    pub(crate) fn store_response(
        &self,
        key: &SessionKey,
        url: &url::Url,
        headers: &ureq::http::HeaderMap,
    ) {
        if self.record_response(key, url, headers) {
            self.persist(key);
        }
    }

    /// Record a response's `Set-Cookie` headers in memory.
    /// Returns whether the response carried any, so the caller
    /// persists only then.
    fn record_response(
        &self,
        key: &SessionKey,
        url: &url::Url,
        headers: &ureq::http::HeaderMap,
    ) -> bool {
        let values: Vec<String> = headers
            .get_all("set-cookie")
            .iter()
            .filter_map(|value| value.to_str().ok().map(str::to_string))
            .collect();
        if values.is_empty() {
            return false;
        }
        let mut inner = self.inner.lock().expect("session cookie store lock");
        let store = inner.stores.entry(key.clone()).or_default();
        for value in &values {
            // A malformed or domain-mismatched cookie is
            // ignored, per RFC 6265 storage rules.
            let _ = store.parse(value, url);
        }
        trim_store(store);
        inner.bump_generation(key);
        true
    }

    /// Drop the key's cookies, in memory and persisted: the
    /// server refused the session (401), so the next attempt
    /// carries the credential. Best-effort on disk, like
    /// [`Self::store_response`]: a file that survives is
    /// dropped again by the next process's 401.
    pub(crate) fn drop_key(&self, key: &SessionKey) {
        let generation = self.clear_key(key);
        let Some(dir) = &self.persist_dir else {
            return;
        };
        self.delete_dropped(dir, key, generation);
    }

    /// Clear the key's in-memory state, returning the
    /// generation the drop owns: a disk deletion for the drop
    /// is valid only while the key is still at it.
    fn clear_key(&self, key: &SessionKey) -> u64 {
        let mut inner = self.inner.lock().expect("session cookie store lock");
        inner.stores.remove(key);
        inner.persisted.remove(key);
        inner.bump_generation(key);
        // The persisted form is being deleted by the caller; do
        // not reload it in this process.
        inner.loaded.insert(key.clone());
        inner.generation(key)
    }

    /// Delete the key's persisted file for a drop at
    /// `generation`, unless the key changed since: a cookie
    /// recorded and persisted after the drop is newer than the
    /// refusal and its file must survive.
    fn delete_dropped(&self, dir: &Path, key: &SessionKey, generation: u64) {
        let _ = with_store_lock(dir, key, |path| {
            {
                let inner = self.inner.lock().expect("session cookie store lock");
                if inner.generation(key) != generation {
                    return Ok(());
                }
            }
            match std::fs::remove_file(path) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(store_io_error(path, &e)),
            }
        });
    }

    /// Load the persisted form for `key`, once per process.
    /// A missing file is an empty store; a corrupt, oversized,
    /// symlinked, or loosely-permissioned file is a structured
    /// error naming the path — never silently used, and never
    /// silently discarded.
    fn load_persisted(&self, key: &SessionKey) -> Result<(), GeectlError> {
        let Some(dir) = &self.persist_dir else {
            return Ok(());
        };
        let generation = {
            let inner = self.inner.lock().expect("session cookie store lock");
            if inner.loaded.contains(key) {
                return Ok(());
            }
            inner.generation(key)
        };
        let loaded = with_store_lock(dir, key, |path| read_store_file(path, key))?;
        self.apply_loaded(key, generation, loaded);
        Ok(())
    }

    /// Install a persisted form read by [`Self::load_persisted`],
    /// unless the key changed while the file was being read: a
    /// concurrent 401 drop (or a newer recorded response) wins
    /// over the file contents snapshot.
    fn apply_loaded(
        &self,
        key: &SessionKey,
        generation: u64,
        loaded: Option<(CookieStore, String)>,
    ) {
        let mut inner = self.inner.lock().expect("session cookie store lock");
        inner.loaded.insert(key.clone());
        if inner.generation(key) != generation {
            return;
        }
        if let Some((mut store, envelope)) = loaded {
            // The cap applies to a loaded store too: a planted
            // or foreign file must not grow the `Cookie`
            // header past it.
            trim_store(&mut store);
            // A cookie stored earlier in this process (a
            // credential-authenticated response raced the first
            // load) is newer than the
            // file: keep it, and leave the persisted marker to
            // its own persist.
            if !inner.stores.contains_key(key) {
                inner.persisted.insert(key.clone(), envelope);
                inner.stores.insert(key.clone(), store);
                inner.bump_generation(key);
            }
        }
    }

    /// Write the key's in-memory store to its persisted file,
    /// or remove the file when the store holds no unexpired
    /// cookie. Best-effort: see [`Self::store_response`]. A
    /// concurrent process's newer cookie can be overwritten
    /// here, and a stale process's 401 can delete a refreshed
    /// file: the consequence is one re-authentication, never a
    /// wrong login — every file is keyed by origin and login.
    /// Within this process the generation check in
    /// [`Self::write_persist_snapshot`] orders a writer against
    /// a concurrent drop or newer response for the same key.
    fn persist(&self, key: &SessionKey) {
        let Some(dir) = &self.persist_dir else {
            return;
        };
        if let Some(snapshot) = self.persist_snapshot(key) {
            self.write_persist_snapshot(dir, key, snapshot);
        }
    }

    /// The persisted form of the key's current store, with the
    /// generation it was taken at. `None` is nothing to write:
    /// no store, an unchanged store already persisted, or a
    /// store that does not serialize. A snapshot whose envelope
    /// is `None` removes the file (no unexpired cookie, or a
    /// store past the load cap).
    fn persist_snapshot(&self, key: &SessionKey) -> Option<PersistSnapshot> {
        let mut inner = self.inner.lock().expect("session cookie store lock");
        let store = inner.stores.get(key)?;
        let envelope = if store.iter_unexpired().next().is_none() {
            None
        } else {
            let mut cookies = Vec::new();
            if cookie_store::serde::json::save_incl_expired_and_nonpersistent(store, &mut cookies)
                .is_err()
            {
                return None;
            }
            let cookies = String::from_utf8(cookies).ok()?;
            let envelope = serde_json::json!({
                "origin": key.origin,
                "username": key.username,
                "cookies": cookies,
            })
            .to_string();
            // A store past the load cap would read back as
            // corrupt: keep it in memory only.
            (envelope.len() as u64 <= MAX_STORE_FILE_BYTES).then_some(envelope)
        };
        if let Some(text) = &envelope
            && inner.persisted.get(key) == Some(text)
        {
            return None;
        }
        if envelope.is_none() {
            // The file is being removed: clear the marker now,
            // not after the removal, so a cookie re-recorded
            // before the removal lands snapshots a write
            // instead of trusting a marker for a file that is
            // going away. Clearing early only under-claims: a
            // removal that never lands costs one rewrite.
            inner.persisted.remove(key);
        }
        Some(PersistSnapshot {
            envelope,
            generation: inner.generation(key),
        })
    }

    /// Write one [`PersistSnapshot`] under the file lock. The
    /// generation is revalidated under the lock before writing
    /// and again before recording success: a snapshot taken
    /// before a concurrent drop or newer response is stale and
    /// must neither recreate the file nor mark itself
    /// persisted. The newer state reaches disk through its own
    /// persist (or, for a drop, through the deletion).
    fn write_persist_snapshot(&self, dir: &Path, key: &SessionKey, snapshot: PersistSnapshot) {
        let written = with_store_lock(dir, key, |path| {
            {
                let inner = self.inner.lock().expect("session cookie store lock");
                if inner.generation(key) != snapshot.generation {
                    return Ok(false);
                }
            }
            match &snapshot.envelope {
                Some(text) => secure_write(path, text.as_bytes()),
                None => match std::fs::remove_file(path) {
                    Ok(()) => Ok(()),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                    Err(e) => Err(store_io_error(path, &e)),
                },
            }
            .map(|()| true)
        });
        if matches!(written, Ok(true)) {
            let mut inner = self.inner.lock().expect("session cookie store lock");
            if inner.generation(key) == snapshot.generation {
                match snapshot.envelope {
                    Some(text) => {
                        inner.persisted.insert(key.clone(), text);
                    }
                    None => {
                        inner.persisted.remove(key);
                    }
                }
            }
        }
    }
}

/// Evict the oldest cookies until the store is within
/// [`MAX_COOKIES_PER_KEY`].
fn trim_store(store: &mut CookieStore) {
    while store.iter_any().count() > MAX_COOKIES_PER_KEY {
        let Some(oldest) = store.iter_any().next().map(|cookie| {
            (
                cookie.domain.as_cow().unwrap_or_default().into_owned(),
                cookie.path.to_string(),
                cookie.name().to_string(),
            )
        }) else {
            break;
        };
        if store.remove(&oldest.0, &oldest.1, &oldest.2).is_none() {
            break;
        }
    }
}

/// The persisted-store directory: `$XDG_STATE_HOME/geectl/
/// session-cookies/` when `XDG_STATE_HOME` is set and absolute
/// (a relative value is ignored per the XDG spec), else
/// `~/.local/state/geectl/session-cookies/` when `HOME` is
/// absolute.
fn state_dir(xdg_state_home: Option<&str>, home: Option<&str>) -> Option<PathBuf> {
    if let Some(xdg) = xdg_state_home.filter(|p| Path::new(p).is_absolute()) {
        return Some(PathBuf::from(xdg).join("geectl").join("session-cookies"));
    }
    home.filter(|p| Path::new(p).is_absolute()).map(|home| {
        PathBuf::from(home)
            .join(".local")
            .join("state")
            .join("geectl")
            .join("session-cookies")
    })
}

/// The persisted file name for a key: the SHA-256 of
/// `origin`, a NUL, and `username`, hex-encoded. The name
/// itself carries neither the login nor the URL, and no login
/// or URL text can escape the store directory through it.
fn store_file_name(key: &SessionKey) -> String {
    let mut hasher = sha2::Sha256::new();
    hasher.update(key.origin.as_bytes());
    hasher.update([0u8]);
    hasher.update(key.username.as_bytes());
    let digest = hasher.finalize();
    let mut name = String::with_capacity(digest.len() * 2 + 5);
    for byte in digest {
        name.push_str(&format!("{byte:02x}"));
    }
    name.push_str(".json");
    name
}

/// Refuse a store directory that is a symlink or (unix)
/// accessible by group or others: the directory is geectl's
/// own, created 0700, so either shape means something else
/// prepared it. The store file inside stays 0600 regardless;
/// this keeps the lock and temp files from landing in a
/// directory another user controls.
fn check_store_dir(dir: &Path) -> Result<(), GeectlError> {
    let meta = std::fs::symlink_metadata(dir).map_err(|e| store_io_error(dir, &e))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(corrupt_store(
            dir,
            "session-cookie directory is not a directory",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o077 != 0 {
            return Err(corrupt_store(
                dir,
                "session-cookie directory permissions are looser than 0700",
            ));
        }
    }
    Ok(())
}

/// Run `op` on the key's persisted file under an exclusive
/// flock, so concurrent processes never read-modify-write the
/// store at the same time. The lock file sits beside the store
/// file; the store file itself is replaced by rename, so its
/// own inode cannot carry the lock.
fn with_store_lock<T>(
    dir: &Path,
    key: &SessionKey,
    op: impl FnOnce(&Path) -> Result<T, GeectlError>,
) -> Result<T, GeectlError> {
    ensure_dir_0700(dir)?;
    check_store_dir(dir)?;
    let path = dir.join(store_file_name(key));
    let lock_path = path.with_extension("lock");
    let lock_file = open_lock_file(&lock_path)?;
    lock_file
        .lock_exclusive()
        .map_err(|e| store_io_error(&lock_path, &e))?;
    let result = op(&path);
    let _ = lock_file.unlock();
    result
}

/// Open (creating 0600 on unix) the lock file. The lock file
/// holds no data; it exists so the flock has a stable inode.
fn open_lock_file(path: &Path) -> Result<std::fs::File, GeectlError> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    options.open(path).map_err(|e| store_io_error(path, &e))
}

/// Read and verify one persisted store file. `Ok(None)` is a
/// missing file (an empty store); anything present but
/// unusable is an error naming the path.
fn read_store_file(
    path: &Path,
    key: &SessionKey,
) -> Result<Option<(CookieStore, String)>, GeectlError> {
    // The open itself refuses a symlink (O_NOFOLLOW), so the
    // type and mode checks below judge the file that is read,
    // not a path swapped after a metadata check.
    let mut file = match open_file_nofollow_nonblocking(path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(corrupt_store(path, &format!("cannot open: {e}"))),
    };
    let meta = file.metadata().map_err(|e| store_io_error(path, &e))?;
    if !meta.is_file() {
        return Err(corrupt_store(path, "not a regular file"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o077 != 0 {
            return Err(corrupt_store(path, "permissions are looser than 0600"));
        }
    }
    if meta.len() > MAX_STORE_FILE_BYTES {
        return Err(corrupt_store(path, "larger than 64 KiB"));
    }
    let mut text = String::new();
    file.by_ref()
        .take(MAX_STORE_FILE_BYTES + 1)
        .read_to_string(&mut text)
        .map_err(|e| store_io_error(path, &e))?;
    if text.len() as u64 > MAX_STORE_FILE_BYTES {
        return Err(corrupt_store(path, "larger than 64 KiB"));
    }
    let envelope: serde_json::Value =
        serde_json::from_str(&text).map_err(|_| corrupt_store(path, "invalid JSON"))?;
    // The file is keyed by name hash; the envelope states the
    // key it belongs to, and a file that names another origin
    // or login is not this key's store.
    if envelope.get("origin").and_then(|v| v.as_str()) != Some(key.origin.as_str())
        || envelope.get("username").and_then(|v| v.as_str()) != Some(key.username.as_str())
    {
        return Err(corrupt_store(path, "belongs to another origin or login"));
    }
    let Some(cookies) = envelope.get("cookies").and_then(|v| v.as_str()) else {
        return Err(corrupt_store(path, "missing cookie data"));
    };
    let store = cookie_store::serde::json::load(cookies.as_bytes())
        .map_err(|_| corrupt_store(path, "invalid cookie data"))?;
    Ok(Some((store, text)))
}

fn corrupt_store(path: &Path, reason: &str) -> GeectlError {
    GeectlError::new(
        ErrorKind::ConfigError,
        format!(
            "{}: corrupt session-cookie store ({reason}); delete it to re-authenticate",
            path.display()
        ),
    )
}

fn store_io_error(path: &Path, error: &std::io::Error) -> GeectlError {
    GeectlError::new(
        ErrorKind::ConfigError,
        format!("{}: session-cookie store: {error}", path.display()),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(url: &str, username: &str) -> SessionKey {
        SessionKey::for_request(&url::Url::parse(url).unwrap(), username).unwrap()
    }

    #[test]
    fn session_key_normalizes_the_origin() {
        // The effective port is explicit, so spelling variants
        // of one origin share a key; scheme, host, port, and
        // login each separate keys.
        assert_eq!(
            key("https://api.example.org/source", "alice"),
            key("https://API.EXAMPLE.ORG:443/other", "alice")
        );
        assert_ne!(
            key("https://api.example.org/", "alice"),
            key("http://api.example.org/", "alice")
        );
        assert_ne!(
            key("https://api.example.org/", "alice"),
            key("https://api.example.org:8443/", "alice")
        );
        assert_ne!(
            key("https://api.example.org/", "alice"),
            key("https://build.example.org/", "alice")
        );
        assert_ne!(
            key("https://api.example.org/", "alice"),
            key("https://api.example.org/", "bob")
        );
        assert_eq!(
            key("http://[::1]:3000/", "alice").origin,
            "http://[::1]:3000"
        );
    }

    #[test]
    fn session_key_refuses_urls_that_cannot_name_an_origin() {
        for url in [
            "ftp://api.example.org/",
            "https://user:secret@api.example.org/",
        ] {
            assert!(
                SessionKey::for_request(&url::Url::parse(url).unwrap(), "alice").is_none(),
                "{url} must not name a session key"
            );
        }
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
    fn state_dir_prefers_absolute_xdg_state_home() {
        assert_eq!(
            state_dir(Some(TEST_STATE), Some(TEST_HOME)),
            Some(
                PathBuf::from(TEST_STATE)
                    .join("geectl")
                    .join("session-cookies")
            )
        );
        // A relative XDG_STATE_HOME is ignored per the XDG spec.
        assert_eq!(
            state_dir(Some("relative"), Some(TEST_HOME)),
            Some(
                PathBuf::from(TEST_HOME)
                    .join(".local")
                    .join("state")
                    .join("geectl")
                    .join("session-cookies")
            )
        );
        assert_eq!(state_dir(None, None), None);
        assert_eq!(state_dir(None, Some("relative")), None);
    }

    fn persisting_cookies(dir: &Path) -> SessionCookies {
        SessionCookies {
            inner: Mutex::new(Inner::default()),
            persist_dir: Some(dir.to_path_buf()),
        }
    }

    fn set_cookie_headers(value: &str) -> ureq::http::HeaderMap {
        let mut headers = ureq::http::HeaderMap::new();
        headers.insert(
            "set-cookie",
            ureq::http::HeaderValue::from_str(value).unwrap(),
        );
        headers
    }

    #[test]
    fn stale_persist_snapshot_cannot_recreate_a_dropped_cookie() {
        // The interleaving: a writer snapshots a changed
        // cookie, pauses before the file lock, a concurrent
        // 401 clears memory and deletes the file, then the
        // writer resumes. It must not recreate the file or
        // mark the stale snapshot persisted — a fresh client
        // must not reload the refused cookie.
        let state = crate::obs::test_support::TestTempDir::new("session-cookie-race");
        let dir = state.0.join("session-cookies");
        let url = url::Url::parse("https://api.example.org/source").unwrap();
        let key = key("https://api.example.org/source", "alice");
        let cookies = persisting_cookies(&dir);
        cookies.store_response(
            &key,
            &url,
            &set_cookie_headers("openSUSE_session=refused; Path=/; HttpOnly"),
        );
        assert_eq!(
            persisting_cookies(&dir).cookie_header(&key, &url).unwrap(),
            Some("openSUSE_session=refused".to_string()),
            "the persisted cookie loads in a fresh client"
        );
        // The writer's snapshot of a changed cookie, taken
        // before the drop and written after it.
        assert!(cookies.record_response(
            &key,
            &url,
            &set_cookie_headers("openSUSE_session=changed; Path=/; HttpOnly"),
        ));
        let snapshot = cookies
            .persist_snapshot(&key)
            .expect("changed cookie snapshots");
        cookies.drop_key(&key);
        cookies.write_persist_snapshot(&dir, &key, snapshot);
        assert_eq!(
            cookies
                .inner
                .lock()
                .expect("session cookie store lock")
                .persisted
                .get(&key),
            None,
            "the stale snapshot must not mark itself persisted"
        );
        assert!(
            !dir.join(store_file_name(&key)).exists(),
            "the stale writer must not recreate the dropped file"
        );
        assert_eq!(
            persisting_cookies(&dir).cookie_header(&key, &url).unwrap(),
            None,
            "a fresh client must not reload the refused cookie"
        );
    }

    #[test]
    fn stale_load_cannot_resurrect_a_dropped_cookie() {
        // The same interleaving on the load side: the file is
        // read, a concurrent 401 drops the key, then the load
        // applies. The dropped cookie must stay dropped.
        let state = crate::obs::test_support::TestTempDir::new("session-cookie-load-race");
        let dir = state.0.join("session-cookies");
        let url = url::Url::parse("https://api.example.org/source").unwrap();
        let key = key("https://api.example.org/source", "alice");
        persisting_cookies(&dir).store_response(
            &key,
            &url,
            &set_cookie_headers("openSUSE_session=refused; Path=/; HttpOnly"),
        );
        let cookies = persisting_cookies(&dir);
        let generation = cookies
            .inner
            .lock()
            .expect("session cookie store lock")
            .generation(&key);
        let loaded = with_store_lock(&dir, &key, |path| read_store_file(path, &key))
            .unwrap()
            .expect("persisted store reads back");
        cookies.drop_key(&key);
        cookies.apply_loaded(&key, generation, Some(loaded));
        assert_eq!(cookies.cookie_header(&key, &url).unwrap(), None);
        assert_eq!(
            persisting_cookies(&dir).cookie_header(&key, &url).unwrap(),
            None,
            "a fresh client must not reload the refused cookie"
        );
    }

    #[test]
    fn stale_drop_delete_cannot_remove_a_newer_cookie() {
        // The drop clears memory and pauses before the file
        // lock; a fresh cookie is recorded and persisted; the
        // drop resumes. Its deletion must not remove the newer
        // file or strand the persisted marker.
        let state = crate::obs::test_support::TestTempDir::new("session-cookie-drop-race");
        let dir = state.0.join("session-cookies");
        let url = url::Url::parse("https://api.example.org/source").unwrap();
        let key = key("https://api.example.org/source", "alice");
        let cookies = persisting_cookies(&dir);
        cookies.store_response(
            &key,
            &url,
            &set_cookie_headers("openSUSE_session=refused; Path=/; HttpOnly"),
        );
        let generation = cookies.clear_key(&key);
        cookies.store_response(
            &key,
            &url,
            &set_cookie_headers("openSUSE_session=fresh; Path=/; HttpOnly"),
        );
        cookies.delete_dropped(&dir, &key, generation);
        assert_eq!(
            persisting_cookies(&dir).cookie_header(&key, &url).unwrap(),
            Some("openSUSE_session=fresh".to_string()),
            "the newer cookie's file must survive the stale drop"
        );
        assert!(
            cookies.persist_snapshot(&key).is_none(),
            "the persisted marker still matches the surviving file"
        );
    }

    #[test]
    fn removal_snapshot_clears_the_persisted_marker() {
        // An expired store snapshots a file removal; before it
        // lands the same cookie is re-recorded. The marker
        // must already be clear so the re-record snapshots a
        // write instead of trusting the departing file.
        let state = crate::obs::test_support::TestTempDir::new("session-cookie-removal-race");
        let dir = state.0.join("session-cookies");
        let url = url::Url::parse("https://api.example.org/source").unwrap();
        let key = key("https://api.example.org/source", "alice");
        let cookies = persisting_cookies(&dir);
        cookies.store_response(
            &key,
            &url,
            &set_cookie_headers("openSUSE_session=abc123; Path=/; HttpOnly"),
        );
        assert!(cookies.record_response(
            &key,
            &url,
            &set_cookie_headers("openSUSE_session=; Path=/; Max-Age=0"),
        ));
        let removal = cookies
            .persist_snapshot(&key)
            .expect("expired store snapshots a removal");
        assert!(removal.envelope.is_none());
        assert_eq!(
            cookies
                .inner
                .lock()
                .expect("session cookie store lock")
                .persisted
                .get(&key),
            None,
            "the removal snapshot clears the marker immediately"
        );
        cookies.store_response(
            &key,
            &url,
            &set_cookie_headers("openSUSE_session=abc123; Path=/; HttpOnly"),
        );
        cookies.write_persist_snapshot(&dir, &key, removal);
        assert_eq!(
            persisting_cookies(&dir).cookie_header(&key, &url).unwrap(),
            Some("openSUSE_session=abc123".to_string()),
            "the re-recorded cookie persists past the stale removal"
        );
    }

    #[test]
    fn store_file_name_carries_no_login_or_url() {
        let name = store_file_name(&key("https://api.example.org/", "alice"));
        assert!(!name.contains("alice"), "{name}");
        assert!(!name.contains("example"), "{name}");
        assert!(name.ends_with(".json"), "{name}");
        assert_ne!(
            name,
            store_file_name(&key("https://api.example.org/", "bob"))
        );
    }
}
