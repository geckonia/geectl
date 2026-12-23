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
//! (Basic, Bearer, or a signed Signature header) trips. A 403
//! is a permission denial with accepted credentials and a 407
//! is the proxy refusing its own credentials; neither counts.
//! A 401 on a session-cookie request counts nothing either:
//! the credential was not presented, and the one credential
//! retry decides. The unsigned first attempt of a Signature
//! credential counts nothing for the same reason: its 401 is
//! the challenge, and the signed retry decides. A 2xx on a
//! session-cookie request proves the session for this login,
//! so it marks the credential proven like any other 2xx: a
//! download-on-demand binary that then refuses both the
//! cookie and the credential retry does not trip the breaker
//! before the warm listing can run.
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
//! still rejected. One request shape is exempt from that
//! bound: a recovery request the caller designates as the
//! proving step after a resource-specific 401, or as the
//! download completing that recovery (the warm listing
//! after an unfetched binary refuses the download, and the
//! warmed download after it).
//! Parallel workers can record the bound's worth of binary
//! 401s before any warm listing returns, so refusing the
//! listing would fail valid credentials; the listing runs,
//! its 2xx resets the bound, and a 401 on a request admitted
//! past the bound closes the exemption until the next proven
//! success, so a genuinely rejected credential still stops.
//! The exemption never bypasses a trip: a credential that
//! has not proved itself in this process, or one another
//! process tripped after the latest proven success, is
//! refused recovery requests like any other.
//!
//! Requests already in flight when a trip lands still
//! complete; the bound is on requests started after it, so
//! parallel callers can present a rejected credential as
//! many times as they had in flight, and no more. Within a
//! process, generation revalidation orders a paused trip or
//! clear writer against the later outcome that superseded
//! it. Across processes, a trip writer paused across
//! another process's success clear can still land its trip
//! after the clear deleted the file — there is no tombstone
//! to compare against, and creating state on every success
//! to leave one is worse than the bound: the proving
//! process keeps running, and its next success (or the
//! cooldown) clears the recreated trip.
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
    Credentials, MAX_SECRET_FILE_BYTES, SecretValue, open_file_nofollow_nonblocking,
    read_bounded_file_production, validate_basic, validate_bearer_token,
    validate_signature_username,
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
    secret: SecretValue,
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
    /// (none, or a git SSH key the HTTP layer refuses anyway) or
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
                let (username, password) = validate_basic(username, password.expose())?;
                ("basic", Some(username), password)
            }
            Credentials::Bearer { token } => {
                let token = validate_bearer_token(token.expose())?;
                ("bearer", None, token)
            }
            Credentials::Signature { username, key } => {
                // The key itself is the identity, hashed like a
                // password: a key regenerated in place at the
                // same path probes at once. A fingerprint names
                // the key directly. An unreadable key file falls
                // back to its description; signing then fails
                // with its own diagnosis.
                let username = validate_signature_username(username)?;
                let identity = match key {
                    crate::auth::SignatureKey::Fingerprint(fingerprint) => fingerprint.clone(),
                    crate::auth::SignatureKey::File(path) => {
                        // Bounded regular-file read, like every
                        // secret read: a FIFO, device, or oversize
                        // file at the path refuses instead of
                        // blocking or allocating without bound.
                        match read_bounded_file_production(path, MAX_SECRET_FILE_BYTES) {
                            Ok((_, content)) => hex(&sha2::Sha256::digest(&content)),
                            Err(_) => key.describe(),
                        }
                    }
                };
                ("signature", Some(username), SecretValue::from(identity))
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
            secret,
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
            self.secret.expose(),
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
    /// When the latest proven success was decided. A
    /// persisted trip decided at or before it is the old
    /// trip that success is clearing, not newer evidence:
    /// a check that reads it before the clear lands must
    /// not reinstall it.
    proven_at_nanos: Option<u64>,
    /// 401s since the last 2xx.
    consecutive_401: u32,
    /// A recovery request admitted past the consecutive-401
    /// bound was itself answered 401, with no proven success
    /// since it was admitted: the proving step rejected the
    /// credential, so no further recovery request is admitted
    /// past the bound until a 2xx proves it again.
    recovery_probe_rejected: bool,
    /// Unix time until which the credential is refused.
    tripped_until_unix: Option<u64>,
    /// Mutation counter for persisted-state decisions. A
    /// trip or clear decision snapshots it and revalidates
    /// it under the file lock, so a writer paused between
    /// decision and persist cannot recreate a trip a later
    /// success cleared (or delete a trip a later decision
    /// owns). Bumped by every decision that owns the
    /// persisted file: a trip, a credential 2xx, and a
    /// session-cookie 2xx.
    generation: u64,
    /// The persisted fingerprint for one salt, cached so the
    /// deliberately slow KDF runs once per credential per
    /// process, not once per request. Keyed by the salt it
    /// was derived with: a recreated salt re-derives.
    fingerprint: Option<(String, String)>,
}

/// One admitted request: the key its outcome is recorded
/// under, and whether it was admitted past the
/// consecutive-401 bound as a recovery probe, at which
/// generation. The generation orders the probe's outcome
/// against a proven success that lands while it is in
/// flight: a probe 401 decided after such a success is
/// stale evidence and does not close the recovery exemption
/// the success reopened.
#[derive(Debug)]
pub(crate) struct BreakerAdmission {
    pub(crate) key: BreakerKey,
    recovery_probe: bool,
    generation: u64,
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
    /// `cfg(test)` only a pinned `XDG_STATE_HOME` persists
    /// (an ambient one reads as unset through
    /// [`crate::env::var_explicit`]), so unit tests never
    /// touch the developer's real state.
    pub(crate) fn from_env() -> AuthBreaker {
        let xdg_state_home = crate::env::var_explicit("XDG_STATE_HOME");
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
    /// anything is sent. `Ok` lets the request run; the
    /// caller records its outcome with
    /// [`Self::record_admission`].
    pub(crate) fn check(&self, key: BreakerKey) -> Result<BreakerAdmission, GeectlError> {
        self.check_inner(key, false)
    }

    /// [`Self::check`] for a designated recovery request:
    /// the proving step after a resource-specific 401. It is
    /// admitted past the in-process consecutive-401 bound
    /// (see the module docs), and refused like any other
    /// request by a trip or by a recovery probe that was
    /// already rejected past the bound.
    pub(crate) fn check_recovery(&self, key: BreakerKey) -> Result<BreakerAdmission, GeectlError> {
        self.check_inner(key, true)
    }

    fn check_inner(
        &self,
        key: BreakerKey,
        recovery: bool,
    ) -> Result<BreakerAdmission, GeectlError> {
        let now = now_unix();
        let (generation, recovery_probe) = self.check_in_process(&key, now, recovery)?;
        let admission = BreakerAdmission {
            key,
            recovery_probe,
            generation,
        };
        let key = &admission.key;
        // The persisted trip: another process may have tripped
        // this credential since this client last looked, so
        // the file is read on every check. A missing salt or
        // file means no trip was ever persisted for it.
        let Some(dir) = &self.state_dir else {
            return Ok(admission);
        };
        let Some((path, until, decided_nanos)) = self.read_persisted_trip(dir, key)? else {
            return Ok(admission);
        };
        if until > now {
            self.apply_persisted_trip(key, generation, until, decided_nanos, &path, now, recovery)?;
        }
        Ok(admission)
    }

    /// The in-process half of [`Self::check`]: refuse a
    /// credential tripped or bound-exhausted in this process,
    /// and return the generation the persisted read that
    /// follows is taken at, with whether this request was
    /// admitted past the bound as a recovery probe.
    fn check_in_process(
        &self,
        key: &BreakerKey,
        now: u64,
        recovery: bool,
    ) -> Result<(u64, bool), GeectlError> {
        let inner = self.inner.lock().expect("auth breaker lock");
        let Some(state) = inner.get(key) else {
            return Ok((0, false));
        };
        if let Some(until) = state.tripped_until_unix
            && until > now
        {
            return Err(blocked_error(key, until - now, None));
        }
        if let Some(err) = bound_refusal(key, state, recovery) {
            return Err(err);
        }
        let recovery_probe =
            recovery && state.proven && state.consecutive_401 >= MAX_CONSECUTIVE_401_AFTER_SUCCESS;
        Ok((state.generation, recovery_probe))
    }

    /// Read the persisted trip for `key`, when one exists:
    /// its path and expiry.
    fn read_persisted_trip(
        &self,
        dir: &Path,
        key: &BreakerKey,
    ) -> Result<Option<(PathBuf, u64, u64)>, GeectlError> {
        let Some(salt) = read_salt(dir)? else {
            return Ok(None);
        };
        let path = dir.join(format!("{}.json", self.fingerprint(key, &salt)?));
        let Some((until, decided_nanos)) = read_trip_file(&path, key)? else {
            return Ok(None);
        };
        Ok(Some((path, until, decided_nanos)))
    }

    /// Apply a persisted trip read at `generation`. When the
    /// key changed while the file was being read — a success
    /// cleared the trip, a session proved itself, a newer
    /// trip landed — the snapshot is stale and the current
    /// in-process state decides instead: installing the
    /// snapshot would resurrect a trip the later outcome
    /// already superseded.
    #[allow(clippy::too_many_arguments)]
    fn apply_persisted_trip(
        &self,
        key: &BreakerKey,
        generation: u64,
        until: u64,
        decided_nanos: u64,
        path: &Path,
        now: u64,
        recovery: bool,
    ) -> Result<(), GeectlError> {
        let mut inner = self.inner.lock().expect("auth breaker lock");
        let state = inner.entry(key.clone()).or_default();
        if state.proven
            && state
                .proven_at_nanos
                .is_some_and(|proven_at| decided_nanos <= proven_at)
        {
            // The trip this success is clearing, read before
            // the clear landed: not newer evidence. A newer
            // trip another check already installed in-process
            // still blocks.
            if let Some(tripped_until) = state.tripped_until_unix
                && tripped_until > now
            {
                return Err(blocked_error(key, tripped_until - now, None));
            }
            if let Some(err) = bound_refusal(key, state, recovery) {
                return Err(err);
            }
            return Ok(());
        }
        if state.generation != generation {
            if let Some(tripped_until) = state.tripped_until_unix
                && tripped_until > now
            {
                return Err(blocked_error(key, tripped_until - now, None));
            }
            if let Some(err) = bound_refusal(key, state, recovery) {
                return Err(err);
            }
            if state
                .proven_at_nanos
                .is_some_and(|proven_at| decided_nanos > proven_at)
            {
                // Decided after the latest proven success:
                // newer evidence, not the stale snapshot the
                // generation change superseded.
                let until = state
                    .tripped_until_unix
                    .map_or(until, |existing| existing.max(until));
                state.tripped_until_unix = Some(until);
                return Err(blocked_error(key, until - now, Some(path)));
            }
            return Ok(());
        }
        // Never shorten a trip already installed in-process.
        let until = state
            .tripped_until_unix
            .map_or(until, |existing| existing.max(until));
        state.tripped_until_unix = Some(until);
        Err(blocked_error(key, until - now, Some(path)))
    }

    /// Record the outcome of a request that presented the
    /// credential. A 2xx proves it and clears any persisted
    /// trip; a 401 trips it (persisted, unless the credential
    /// already proved itself in this process — see the module
    /// docs); every other status decides nothing. Persisting
    /// and clearing are best-effort: the request already
    /// completed, so a write failure must not fail it or mask
    /// the 401, and the in-process state applies either way.
    #[cfg(test)]
    pub(crate) fn record(&self, key: &BreakerKey, status: u16) {
        let action = self.record_decision(key, status, now_unix_nanos(), None);
        self.apply_record_action(key, action);
    }

    /// Record the outcome of a request admitted by
    /// [`Self::check`] or [`Self::check_recovery`]: a 401 on
    /// a recovery probe admitted past the bound closes the
    /// recovery exemption (see the module docs).
    pub(crate) fn record_admission(&self, admission: &BreakerAdmission, status: u16) {
        let probe_generation = admission.recovery_probe.then_some(admission.generation);
        let action =
            self.record_decision(&admission.key, status, now_unix_nanos(), probe_generation);
        self.apply_record_action(&admission.key, action);
    }

    /// Record a 2xx on a session-cookie request: the session
    /// proved itself for this login, so the credential is
    /// proven in this process and a later Basic 401 is
    /// bounded in-process instead of persisting a trip. The
    /// persisted trip clears like any other proven success,
    /// so a trip decided before this success in this process
    /// cannot land after it and block the warm listing that
    /// follows.
    pub(crate) fn record_session_success(&self, key: &BreakerKey) {
        let action = self.record_decision(key, 200, now_unix_nanos(), None);
        self.apply_record_action(key, action);
    }

    /// Decide a credential-presenting outcome in memory,
    /// returning the persisted-file action it owns. Split
    /// from [`Self::apply_record_action`] so the interleaving
    /// of a paused writer against a later outcome is
    /// testable deterministically.
    fn record_decision(
        &self,
        key: &BreakerKey,
        status: u16,
        now: u64,
        recovery_probe_generation: Option<u64>,
    ) -> RecordAction {
        let mut inner = self.inner.lock().expect("auth breaker lock");
        let state = inner.entry(key.clone()).or_default();
        if (200..300).contains(&status) {
            state.proven = true;
            state.proven_at_nanos = Some(now);
            state.consecutive_401 = 0;
            state.recovery_probe_rejected = false;
            state.tripped_until_unix = None;
            state.generation += 1;
            RecordAction::Clear {
                generation: state.generation,
                decided_at_nanos: now,
            }
        } else if status == 401 {
            state.consecutive_401 += 1;
            if recovery_probe_generation == Some(state.generation) {
                // The proving step was rejected past the bound
                // with no proven success since it was admitted
                // (a success bumps the generation): the
                // credential is genuinely rejected, and no
                // further recovery request passes the bound
                // until a 2xx proves it again.
                state.recovery_probe_rejected = true;
            }
            if state.proven {
                RecordAction::None
            } else {
                let tripped_at = now / 1_000_000_000;
                state.tripped_until_unix = Some(tripped_at + COOLDOWN.as_secs());
                state.generation += 1;
                RecordAction::Trip {
                    tripped_at,
                    tripped_at_nanos: now,
                    generation: state.generation,
                }
            }
        } else {
            RecordAction::None
        }
    }

    /// Land one decision's persisted-file action. The action
    /// revalidates its generation under the file lock (see
    /// [`Self::persist_trip`] and [`Self::clear_persisted`]),
    /// so a decision superseded while its writer was paused
    /// does not touch the file: the newer decision owns it.
    fn apply_record_action(&self, key: &BreakerKey, action: RecordAction) {
        let Some(dir) = &self.state_dir else {
            return;
        };
        match action {
            RecordAction::Clear {
                generation,
                decided_at_nanos,
            } => self.clear_persisted(dir, key, generation, decided_at_nanos),
            RecordAction::Trip {
                tripped_at,
                tripped_at_nanos,
                generation,
            } => self.persist_trip(dir, key, tripped_at, tripped_at_nanos, generation),
            RecordAction::None => {}
        }
    }

    /// Whether `generation` is still the key's current
    /// persisted-state decision, with the state a trip
    /// decision left behind.
    fn trip_is_current(&self, key: &BreakerKey, generation: u64, tripped_at: u64) -> bool {
        let inner = self.inner.lock().expect("auth breaker lock");
        inner.get(key).is_some_and(|state| {
            state.generation == generation
                && !state.proven
                && state.tripped_until_unix == Some(tripped_at + COOLDOWN.as_secs())
        })
    }

    /// Whether `generation` is still the key's current
    /// persisted-state decision, with the state a clear
    /// decision left behind.
    fn clear_is_current(&self, key: &BreakerKey, generation: u64) -> bool {
        let inner = self.inner.lock().expect("auth breaker lock");
        inner.get(key).is_some_and(|state| {
            state.generation == generation && state.proven && state.tripped_until_unix.is_none()
        })
    }
}

enum RecordAction {
    None,
    Clear {
        generation: u64,
        decided_at_nanos: u64,
    },
    Trip {
        tripped_at: u64,
        tripped_at_nanos: u64,
        generation: u64,
    },
}

/// The refusal when the in-process bound on consecutive
/// 401s after a proven success is exhausted, or `None`
/// when the request runs: below the bound, or a recovery
/// request while no recovery probe has been rejected past
/// the bound since the latest proven success.
fn bound_refusal(key: &BreakerKey, state: &KeyState, recovery: bool) -> Option<GeectlError> {
    if state.proven
        && state.consecutive_401 >= MAX_CONSECUTIVE_401_AFTER_SUCCESS
        && !(recovery && !state.recovery_probe_rejected)
    {
        Some(bound_error(key, state.consecutive_401))
    } else {
        None
    }
}

/// The refusal when the in-process bound on consecutive
/// 401s after a proven success is exhausted.
fn bound_error(key: &BreakerKey, consecutive_401: u32) -> GeectlError {
    GeectlError::new(
        ErrorKind::AuthFailed,
        format!(
            "authentication circuit breaker is open for {}: \
             {consecutive_401} consecutive 401 responses after a proven success in this process; \
             no further request with this credential will be sent",
            key.origin
        ),
    )
    .with_remediation("fix the credential, or start a new process once the server accepts it again")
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

/// Decision time at nanosecond resolution: trip and clear
/// decisions from different processes in the same second
/// still order by when they were decided, not by which
/// writer reached the file lock last.
fn now_unix_nanos() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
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
fn read_trip_file(path: &Path, key: &BreakerKey) -> Result<Option<(u64, u64)>, GeectlError> {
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
    if tripped_at > now_unix().saturating_add(300)
        || tripped_at.checked_add(COOLDOWN.as_secs()) != Some(tripped_until)
    {
        return Err(corrupt_breaker(path, "trip window is not one cooldown"));
    }
    // The decision time at nanosecond resolution, when the
    // writer recorded it; an envelope without it orders at
    // its whole second.
    let decided_nanos = match field("tripped_at_nanos") {
        None => tripped_at * 1_000_000_000,
        Some(value) => {
            let Some(nanos) = value.as_u64() else {
                return Err(corrupt_breaker(path, "malformed trip decision time"));
            };
            if nanos / 1_000_000_000 != tripped_at {
                return Err(corrupt_breaker(path, "malformed trip decision time"));
            }
            nanos
        }
    };
    Ok(Some((tripped_until, decided_nanos)))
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
    fn persist_trip(
        &self,
        dir: &Path,
        key: &BreakerKey,
        tripped_at: u64,
        tripped_at_nanos: u64,
        generation: u64,
    ) {
        with_breaker_lock(dir, || {
            // Revalidate under the file lock: a success (or a
            // newer trip) decided after this trip supersedes
            // it, and its own clear/write owns the file. A
            // stale writer recreating the trip here would
            // block the warm listing the success proved.
            if !self.trip_is_current(key, generation, tripped_at) {
                return None;
            }
            let salt = load_or_create_salt(dir)?;
            let envelope = serde_json::json!({
                "version": 1,
                "origin": key.origin,
                "kind": key.kind,
                "username": key.username,
                "tripped_at_unix": tripped_at,
                "tripped_at_nanos": tripped_at_nanos,
                "tripped_until_unix": tripped_at + COOLDOWN.as_secs(),
            })
            .to_string();
            let fingerprint = self.fingerprint(key, &salt).ok()?;
            let path = dir.join(format!("{fingerprint}.json"));
            // A newer trip persisted by another process is
            // not shortened by this older decision.
            if let Ok(Some((_, decided_nanos))) = read_trip_file(&path, key)
                && decided_nanos > tripped_at_nanos
            {
                return Some(());
            }
            secure_write(&path, envelope.as_bytes()).ok()
        });
    }

    /// Remove the persisted trip for a credential that just
    /// proved itself. Best-effort, like
    /// [`Self::persist_trip`]: a file that survives expires
    /// on its own.
    fn clear_persisted(
        &self,
        dir: &Path,
        key: &BreakerKey,
        generation: u64,
        decided_at_nanos: u64,
    ) {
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
            // Revalidate under the file lock, like the trip
            // write: a decision newer than this clear owns
            // the file.
            if !self.clear_is_current(key, generation) {
                return None;
            }
            // No salt means no trip was ever persisted: clearing
            // must not create state on a successful request.
            let salt = read_salt(dir).ok()??;
            let fingerprint = self.fingerprint(key, &salt).ok()?;
            let path = dir.join(format!("{fingerprint}.json"));
            // A trip another process persisted after this
            // success was decided is newer evidence than the
            // success: it survives the clear.
            if let Ok(Some((_, decided_nanos))) = read_trip_file(&path, key)
                && decided_nanos > decided_at_nanos
            {
                return Some(());
            }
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
                password: password.into(),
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
                token: "one".into(),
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
                password: "one".into(),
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

    fn persisting_breaker(dir: &Path) -> AuthBreaker {
        AuthBreaker {
            inner: Mutex::new(HashMap::new()),
            state_dir: Some(dir.to_path_buf()),
        }
    }

    fn trip_files(dir: &Path) -> Vec<PathBuf> {
        std::fs::read_dir(dir)
            .map(|entries| {
                entries
                    .filter_map(|entry| entry.ok().map(|e| e.path()))
                    .filter(|path| path.extension().is_some_and(|ext| ext == "json"))
                    .collect()
            })
            .unwrap_or_default()
    }

    #[test]
    fn stale_trip_writer_cannot_recreate_a_trip_after_a_success() {
        // The interleaving: a 401 decides a trip and its
        // writer pauses before the file lock; a 2xx then
        // proves the credential and clears; the paused writer
        // resumes. It must not recreate the persisted trip.
        let state = crate::obs::test_support::TestTempDir::new("auth-breaker-stale-trip");
        let dir = state.0.join("auth-breaker");
        let key = basic_key("https://api.example.org/", "alice", "one");
        let breaker = persisting_breaker(&dir);
        let stale = breaker.record_decision(&key, 401, now_unix_nanos(), None);
        breaker.record(&key, 200);
        breaker.apply_record_action(&key, stale);
        assert!(
            trip_files(&dir).is_empty(),
            "the stale trip writer must not recreate the file: {:?}",
            trip_files(&dir)
        );
        breaker.check(key.clone()).unwrap();
        persisting_breaker(&dir).check(key.clone()).unwrap();
    }

    #[test]
    fn stale_trip_writer_cannot_recreate_a_trip_after_a_session_success() {
        // The same interleaving with the success on a session
        // cookie: the warm listing the session proved must
        // not be blocked by the paused trip writer.
        let state = crate::obs::test_support::TestTempDir::new("auth-breaker-stale-session");
        let dir = state.0.join("auth-breaker");
        let key = basic_key("https://api.example.org/", "alice", "one");
        let breaker = persisting_breaker(&dir);
        let stale = breaker.record_decision(&key, 401, now_unix_nanos(), None);
        breaker.record_session_success(&key);
        breaker.apply_record_action(&key, stale);
        assert!(trip_files(&dir).is_empty(), "{:?}", trip_files(&dir));
        breaker.check(key.clone()).unwrap();
        // And the Basic 401 that follows the session success
        // is bounded in-process, never persisted.
        breaker.record(&key, 401);
        assert!(trip_files(&dir).is_empty(), "{:?}", trip_files(&dir));
        breaker.check(key.clone()).unwrap();
    }

    #[test]
    fn stale_persisted_read_cannot_resurrect_a_cleared_trip() {
        // The read side: the persisted trip is read, a 2xx
        // then proves the credential and clears the file, and
        // the paused check applies its snapshot. The cleared
        // trip must stay cleared.
        let state = crate::obs::test_support::TestTempDir::new("auth-breaker-stale-read");
        let dir = state.0.join("auth-breaker");
        let key = basic_key("https://api.example.org/", "alice", "one");
        persisting_breaker(&dir).record(&key, 401);
        assert_eq!(trip_files(&dir).len(), 1);
        let breaker = persisting_breaker(&dir);
        let now = now_unix();
        let generation = breaker.check_in_process(&key, now, false).unwrap().0;
        let (path, until, decided_nanos) = breaker
            .read_persisted_trip(&dir, &key)
            .unwrap()
            .expect("persisted trip");
        breaker.record(&key, 200);
        breaker
            .apply_persisted_trip(&key, generation, until, decided_nanos, &path, now, false)
            .unwrap();
        breaker.check(key.clone()).unwrap();
    }

    #[test]
    fn check_reading_the_old_trip_before_the_clear_lands_does_not_reinstall_it() {
        // A success decides its clear and pauses; a check
        // then reads the old persisted trip before the clear
        // lands. The trip predates the success, so the check
        // must not reinstall it or invalidate the clear.
        let state = crate::obs::test_support::TestTempDir::new("auth-breaker-clear-pending");
        let dir = state.0.join("auth-breaker");
        let key = basic_key("https://api.example.org/", "alice", "one");
        persisting_breaker(&dir).record(&key, 401);
        assert_eq!(trip_files(&dir).len(), 1);
        let breaker = persisting_breaker(&dir);
        let clear = breaker.record_decision(&key, 200, now_unix_nanos(), None);
        breaker.check(key.clone()).unwrap();
        breaker.apply_record_action(&key, clear);
        assert!(trip_files(&dir).is_empty(), "{:?}", trip_files(&dir));
        breaker.check(key.clone()).unwrap();
    }

    #[test]
    fn stale_persisted_read_still_blocks_when_a_newer_trip_landed() {
        // The other direction: the snapshot is stale because
        // a newer 401 tripped in this process while the file
        // was being read. Revalidating must not wave the
        // request through; the current state blocks it.
        let state = crate::obs::test_support::TestTempDir::new("auth-breaker-stale-read-trip");
        let dir = state.0.join("auth-breaker");
        let key = basic_key("https://api.example.org/", "alice", "one");
        persisting_breaker(&dir).record(&key, 401);
        let breaker = persisting_breaker(&dir);
        let now = now_unix();
        let generation = breaker.check_in_process(&key, now, false).unwrap().0;
        let (path, until, decided_nanos) = breaker
            .read_persisted_trip(&dir, &key)
            .unwrap()
            .expect("persisted trip");
        breaker.record(&key, 401);
        let err = breaker
            .apply_persisted_trip(&key, generation, until, decided_nanos, &path, now, false)
            .unwrap_err();
        assert!(err.context.contains("circuit breaker"), "{}", err.context);
    }

    #[test]
    fn stale_clear_cannot_delete_a_newer_persisted_trip() {
        // A success decides a clear and pauses; another
        // process persists a trip decided after that success.
        // The paused clear must not delete the newer trip.
        let state = crate::obs::test_support::TestTempDir::new("auth-breaker-stale-clear");
        let dir = state.0.join("auth-breaker");
        let key = basic_key("https://api.example.org/", "alice", "one");
        let breaker = persisting_breaker(&dir);
        let decided_at = now_unix_nanos();
        let stale = breaker.record_decision(&key, 200, decided_at, None);
        // The other process's trip, decided after the success.
        let other = persisting_breaker(&dir);
        let action = other.record_decision(&key, 401, decided_at + 10_000_000_000, None);
        other.apply_record_action(&key, action);
        assert_eq!(trip_files(&dir).len(), 1);
        breaker.apply_record_action(&key, stale);
        assert_eq!(
            trip_files(&dir).len(),
            1,
            "the stale clear must not delete the newer trip"
        );
    }

    #[test]
    fn stale_trip_writer_cannot_shorten_a_newer_persisted_trip() {
        // An older trip decision paused while a newer trip
        // persisted: resuming must not overwrite the newer
        // window with the older one. The in-process
        // generation is still current (no success intervened
        // in this process), so the persisted window decides.
        let state = crate::obs::test_support::TestTempDir::new("auth-breaker-stale-shorten");
        let dir = state.0.join("auth-breaker");
        let key = basic_key("https://api.example.org/", "alice", "one");
        let breaker = persisting_breaker(&dir);
        let decided_at = now_unix_nanos();
        let stale = breaker.record_decision(&key, 401, decided_at, None);
        let other = persisting_breaker(&dir);
        let action = other.record_decision(&key, 401, decided_at + 10_000_000_000, None);
        other.apply_record_action(&key, action);
        breaker.apply_record_action(&key, stale);
        let (_, until, _) = breaker
            .read_persisted_trip(&dir, &key)
            .unwrap()
            .expect("persisted trip");
        assert_eq!(
            until,
            (decided_at + 10_000_000_000) / 1_000_000_000 + COOLDOWN.as_secs()
        );
    }

    #[test]
    fn old_snapshot_does_not_wave_past_an_installed_newer_trip() {
        // One check reads the old persisted trip; another
        // installs a newer trip in-process; the first check
        // then applies its old snapshot. The proven-success
        // branch must not wave it past the installed trip.
        let state = crate::obs::test_support::TestTempDir::new("auth-breaker-installed-newer");
        let dir = state.0.join("auth-breaker");
        let key = basic_key("https://api.example.org/", "alice", "one");
        let breaker = persisting_breaker(&dir);
        breaker.record(&key, 200);
        let now = now_unix();
        let generation = breaker.check_in_process(&key, now, false).unwrap().0;
        let path = dir.join("snapshot.json");
        // The newer trip installs first.
        let err = breaker
            .apply_persisted_trip(
                &key,
                generation,
                now + COOLDOWN.as_secs(),
                u64::MAX,
                &path,
                now,
                false,
            )
            .unwrap_err();
        assert!(err.context.contains("circuit breaker"), "{}", err.context);
        // The old snapshot applies second and still blocks.
        let err = breaker
            .apply_persisted_trip(
                &key,
                generation,
                now + COOLDOWN.as_secs(),
                0,
                &path,
                now,
                false,
            )
            .unwrap_err();
        assert!(err.context.contains("circuit breaker"), "{}", err.context);
    }

    #[test]
    fn same_second_decisions_order_by_decision_time_not_writer() {
        // A trip decided after a success in the same second
        // survives the success's paused clear; a success
        // decided after a trip in the same second clears it.
        // Whole-second timestamps cannot tell these apart.
        let state = crate::obs::test_support::TestTempDir::new("auth-breaker-same-second");
        let dir = state.0.join("auth-breaker");
        let key = basic_key("https://api.example.org/", "alice", "one");
        let base = now_unix() * 1_000_000_000 + 100_000_000;
        // Success first, trip 1 ms later, clear lands last.
        let breaker = persisting_breaker(&dir);
        let clear = breaker.record_decision(&key, 200, base, None);
        let other = persisting_breaker(&dir);
        let trip = other.record_decision(&key, 401, base + 1_000_000, None);
        other.apply_record_action(&key, trip);
        breaker.apply_record_action(&key, clear);
        assert_eq!(
            trip_files(&dir).len(),
            1,
            "the later same-second trip survives the clear"
        );
        // Trip first, success 1 ms later: the check reading
        // the trip before the clear lands allows, and the
        // clear then deletes it.
        let breaker = persisting_breaker(&dir);
        let clear = breaker.record_decision(&key, 200, base + 2_000_000, None);
        breaker.check(key.clone()).unwrap();
        breaker.apply_record_action(&key, clear);
        assert!(trip_files(&dir).is_empty(), "{:?}", trip_files(&dir));
    }

    fn write_envelope(dir: &Path, name: &str, envelope: serde_json::Value) -> PathBuf {
        std::fs::create_dir_all(dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let path = dir.join(name);
        std::fs::write(&path, envelope.to_string()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        path
    }

    #[test]
    fn old_envelope_without_decision_nanos_orders_at_its_second() {
        let state = crate::obs::test_support::TestTempDir::new("auth-breaker-old-envelope");
        let dir = state.0.join("auth-breaker");
        let key = basic_key("https://api.example.org/", "alice", "one");
        let tripped_at = now_unix();
        let path = write_envelope(
            &dir,
            "trip.json",
            serde_json::json!({
                "version": 1,
                "origin": key.origin,
                "kind": key.kind,
                "username": key.username,
                "tripped_at_unix": tripped_at,
                "tripped_until_unix": tripped_at + COOLDOWN.as_secs(),
            }),
        );
        let (until, decided_nanos) = read_trip_file(&path, &key).unwrap().unwrap();
        assert_eq!(until, tripped_at + COOLDOWN.as_secs());
        assert_eq!(decided_nanos, tripped_at * 1_000_000_000);
    }

    #[test]
    fn malformed_decision_nanos_and_overflowing_window_are_corrupt() {
        let state = crate::obs::test_support::TestTempDir::new("auth-breaker-malformed-nanos");
        let dir = state.0.join("auth-breaker");
        let key = basic_key("https://api.example.org/", "alice", "one");
        let tripped_at = now_unix();
        for (name, envelope) in [
            (
                "string-nanos.json",
                serde_json::json!({
                    "version": 1, "origin": key.origin, "kind": key.kind,
                    "username": key.username,
                    "tripped_at_unix": tripped_at,
                    "tripped_at_nanos": "soon",
                    "tripped_until_unix": tripped_at + COOLDOWN.as_secs(),
                }),
            ),
            (
                "mismatched-nanos.json",
                serde_json::json!({
                    "version": 1, "origin": key.origin, "kind": key.kind,
                    "username": key.username,
                    "tripped_at_unix": tripped_at,
                    "tripped_at_nanos": (tripped_at + 1) * 1_000_000_000,
                    "tripped_until_unix": tripped_at + COOLDOWN.as_secs(),
                }),
            ),
            (
                "overflow.json",
                serde_json::json!({
                    "version": 1, "origin": key.origin, "kind": key.kind,
                    "username": key.username,
                    "tripped_at_unix": u64::MAX,
                    "tripped_until_unix": u64::MAX,
                }),
            ),
        ] {
            let path = write_envelope(&dir, name, envelope);
            let err = read_trip_file(&path, &key).unwrap_err();
            assert_eq!(
                err.kind(),
                ErrorKind::ConfigError,
                "{name}: {}",
                err.context
            );
        }
    }

    #[test]
    fn newer_snapshot_after_an_intervening_success_still_blocks() {
        // The generation changed (a success intervened) but
        // the snapshot was decided after that success: it is
        // newer evidence and blocks, unlike the stale
        // snapshot the success superseded.
        let state = crate::obs::test_support::TestTempDir::new("auth-breaker-newer-snapshot");
        let dir = state.0.join("auth-breaker");
        let key = basic_key("https://api.example.org/", "alice", "one");
        let breaker = persisting_breaker(&dir);
        let now = now_unix();
        let generation = breaker.check_in_process(&key, now, false).unwrap().0;
        breaker.record(&key, 200);
        let err = breaker
            .apply_persisted_trip(
                &key,
                generation,
                now + COOLDOWN.as_secs(),
                u64::MAX,
                &dir.join("snapshot.json"),
                now,
                false,
            )
            .unwrap_err();
        assert!(err.context.contains("circuit breaker"), "{}", err.context);
    }

    #[test]
    fn cross_process_stale_trip_after_a_clear_is_bounded() {
        // The accepted cross-process bound: a trip writer in
        // one process paused across another process's success
        // clear lands its trip after the clear. The proving
        // process keeps running (its success is newer than
        // the trip decision); a fresh process is blocked
        // until the next success or the cooldown.
        let state = crate::obs::test_support::TestTempDir::new("auth-breaker-cross-process");
        let dir = state.0.join("auth-breaker");
        let key = basic_key("https://api.example.org/", "alice", "one");
        let stale_writer = persisting_breaker(&dir);
        let stale = stale_writer.record_decision(&key, 401, now_unix_nanos(), None);
        let proving = persisting_breaker(&dir);
        proving.record(&key, 200);
        stale_writer.apply_record_action(&key, stale);
        assert_eq!(trip_files(&dir).len(), 1);
        proving.check(key.clone()).unwrap();
        let err = persisting_breaker(&dir).check(key.clone()).unwrap_err();
        assert!(err.context.contains("circuit breaker"), "{}", err.context);
        proving.record(&key, 200);
        persisting_breaker(&dir).check(key.clone()).unwrap();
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

    #[test]
    fn from_env_persists_only_to_a_pinned_state_home_in_tests() {
        use crate::obs::test_support::RestoreVar;
        // Unpinned: an ambient absolute XDG_STATE_HOME is the
        // developer's real state directory and must not be
        // used, so a fixture 401 cannot write a trip there.
        assert_eq!(AuthBreaker::from_env().state_dir, None);
        // A pinned HOME alone does not persist either: only
        // a pinned XDG_STATE_HOME names the state path.
        let _home = RestoreVar::set("HOME", TEST_HOME);
        assert_eq!(AuthBreaker::from_env().state_dir, None);
        drop(_home);
        let state = crate::obs::test_support::TestTempDir::new("auth-breaker-pinned");
        let _xdg = RestoreVar::set("XDG_STATE_HOME", state.0.to_str().unwrap());
        assert_eq!(
            AuthBreaker::from_env().state_dir,
            Some(state.0.join("geectl").join("auth-breaker"))
        );
    }

    fn memory_breaker() -> AuthBreaker {
        AuthBreaker {
            inner: Mutex::new(HashMap::new()),
            state_dir: None,
        }
    }

    #[test]
    fn recovery_probe_runs_past_the_bound_and_a_rejected_probe_stops() {
        // Proven success, then the bound's worth of
        // resource-specific 401s: an ordinary request is
        // refused, the designated recovery request runs, and
        // its 401 closes the exemption — the next recovery
        // request is refused too, so a genuinely rejected
        // credential stops after the one proving step.
        let breaker = memory_breaker();
        let key = basic_key("https://api.example.org/", "alice", "one");
        breaker.record(&key, 200);
        for _ in 0..MAX_CONSECUTIVE_401_AFTER_SUCCESS {
            breaker.record(&key, 401);
        }
        assert!(breaker.check(key.clone()).is_err());
        let probe = breaker.check_recovery(key.clone()).unwrap();
        breaker.record_admission(&probe, 401);
        assert!(breaker.check_recovery(key.clone()).is_err());
        assert!(breaker.check(key.clone()).is_err());
        // A proven success reopens both.
        breaker.record(&key, 200);
        breaker.check(key.clone()).unwrap();
        breaker.check_recovery(key.clone()).unwrap();
    }

    #[test]
    fn recovery_success_resets_the_bound() {
        let breaker = memory_breaker();
        let key = basic_key("https://api.example.org/", "alice", "one");
        breaker.record(&key, 200);
        for _ in 0..MAX_CONSECUTIVE_401_AFTER_SUCCESS + 1 {
            breaker.record(&key, 401);
        }
        let probe = breaker.check_recovery(key.clone()).unwrap();
        breaker.record_admission(&probe, 200);
        breaker.check(key.clone()).unwrap();
    }

    #[test]
    fn recovery_never_bypasses_a_trip() {
        // No proven success in this process: the first 401
        // trips, and a recovery request is refused like any
        // other — the exemption is only past the in-process
        // bound after a proven success.
        let breaker = memory_breaker();
        let key = basic_key("https://api.example.org/", "alice", "one");
        breaker.record(&key, 401);
        assert!(breaker.check_recovery(key.clone()).is_err());
        assert!(breaker.check(key.clone()).is_err());
    }

    #[test]
    fn stale_rejected_probe_does_not_close_the_exemption_a_success_reopened() {
        // A recovery probe admitted past the bound is still
        // in flight when another request proves the
        // credential; the probe's 401 decided after that
        // success is stale evidence. It counts toward the
        // bound like any 401, but it must not close the
        // recovery exemption for the next bound exhaustion.
        let breaker = memory_breaker();
        let key = basic_key("https://api.example.org/", "alice", "one");
        breaker.record(&key, 200);
        for _ in 0..MAX_CONSECUTIVE_401_AFTER_SUCCESS {
            breaker.record(&key, 401);
        }
        let probe = breaker.check_recovery(key.clone()).unwrap();
        breaker.record(&key, 200);
        breaker.record_admission(&probe, 401);
        for _ in 0..MAX_CONSECUTIVE_401_AFTER_SUCCESS - 1 {
            breaker.record(&key, 401);
        }
        assert!(breaker.check(key.clone()).is_err());
        breaker.check_recovery(key.clone()).unwrap();
    }

    #[test]
    fn parallel_recovery_probes_all_run_and_rejected_probes_stop() {
        // Probes admitted while the bound is exhausted and
        // none has returned yet all run — parallel warm
        // listings held by the server. When every one is
        // rejected, the next recovery request stops.
        let breaker = memory_breaker();
        let key = basic_key("https://api.example.org/", "alice", "one");
        breaker.record(&key, 200);
        for _ in 0..MAX_CONSECUTIVE_401_AFTER_SUCCESS + 1 {
            breaker.record(&key, 401);
        }
        let probes: Vec<_> = (0..4)
            .map(|_| breaker.check_recovery(key.clone()).unwrap())
            .collect();
        for probe in &probes {
            breaker.record_admission(probe, 401);
        }
        assert!(breaker.check_recovery(key.clone()).is_err());
        assert!(breaker.check(key.clone()).is_err());
    }

    #[test]
    fn recovery_never_bypasses_a_persisted_trip_decided_after_the_success() {
        // Another process trips the credential after this
        // process proved it: the persisted trip is newer
        // evidence than the proven success, and a recovery
        // request is refused like any other.
        let state = crate::obs::test_support::TestTempDir::new("auth-breaker-recovery-trip");
        let dir = state.0.join("auth-breaker");
        let key = basic_key("https://api.example.org/", "alice", "one");
        let breaker = persisting_breaker(&dir);
        breaker.record(&key, 200);
        for _ in 0..MAX_CONSECUTIVE_401_AFTER_SUCCESS {
            breaker.record(&key, 401);
        }
        persisting_breaker(&dir).record(&key, 401);
        assert_eq!(trip_files(&dir).len(), 1);
        assert!(breaker.check_recovery(key.clone()).is_err());
        assert!(breaker.check(key.clone()).is_err());
    }
}
