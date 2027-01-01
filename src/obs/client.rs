use std::sync::Arc;
use std::sync::OnceLock;

use super::OBS_API_BASE;
use super::devel_packages::DevelPackagesIndex;
use super::validate_base;
use crate::auth::Credentials;
use crate::auth::ObsCredentials;
use crate::debug::Debug;
use crate::error::ErrorKind;
use crate::error::GeectlError;
use crate::http::HttpClient;
use crate::url::lowercase_scheme;

/// The OBS client: the devel-project lookup, the devel version, the
/// open-submit-request check, submit-request filing, branch setup,
/// and the remote reads (file and directory reads, history, meta,
/// search, owners, person, link target, project diff).
///
/// The client holds the HTTP client and validated OBS
/// credentials ([`ObsCredentials`]: a username + SSH key
/// (Signature, preferred), an API token (Bearer), or a
/// username/password pair (Basic, fallback only and
/// refused for api.opensuse.org)), resolved
/// by the caller through geectl's auth surface, e.g.
/// `EnvObsAuth`, and refused at construction when they
/// cannot authenticate OBS. There is no unauthenticated
/// client and no per-operation credential check: holding a
/// client is the proof.
///
/// Lifetime contract: a client is a snapshot of its OBS credentials —
/// the ones resolved at construction — and the HTTP client it borrows
/// froze its proxy and session-cookie configuration at its own
/// construction; the `.env` snapshot behind resolution is cached for
/// the process (see `crate::auth::load_dotenv`), while each fresh
/// resolution re-snapshots the process environment. A long-lived
/// (daemon) consumer therefore picks up rotated OBS credentials or a
/// changed proxy only by rebuilding: re-resolve, build a new HTTP
/// client, and construct a new `ObsClient`. A changed `.env` file
/// needs a restart: re-resolving in the same process still reads the
/// cached snapshot. Two devel-project paths are not frozen at
/// construction: unless injected, the devel-packages Gitea credentials
/// resolve from config and environment at the first index consult,
/// and the devel write-guard opt-in is re-read per guard call. No
/// operation silently falls back to a lower-precedence credential
/// when the snapshot's credential is refused.
pub struct ObsClient<'a> {
    pub(crate) http: &'a dyn HttpClient,
    pub(crate) base: String,
    pub(crate) credentials: ObsCredentials,
    pub(crate) debug: Debug,
    /// The clock the deadline-bounded retries read and sleep on:
    /// the system clock in production, a controllable clock in
    /// tests (see [`RetryClock`]).
    pub(crate) retry_clock: std::sync::Arc<dyn RetryClock>,
    /// The parsed Factory devel-packages index, fetched once per
    /// client and shared: the index is one file read by several
    /// consultations in a single filing, so the first read
    /// fetches it once and every consultation shares the same
    /// parsed index. Only a successful parse is memoized; a
    /// failed fetch memoizes nothing and the next consultation
    /// fetches again. A `OnceLock` holds it, so there is no lock
    /// to poison on the production path. The memo is scoped to
    /// this client: a client for another instance never reads
    /// it, and a foreign base never fetches at all.
    pub(crate) devel_packages_memo: OnceLock<Arc<DevelPackagesIndex>>,
    /// Parsed `OSRT:Config` routing configs by target project,
    /// read once per client: one filing consults the config for
    /// the required-maintainer, devel-membership, and SLE
    /// guards, and each consultation must see the same config.
    /// Only successful parses are memoized.
    pub(crate) routing_config_memo:
        std::sync::Mutex<std::collections::HashMap<String, super::SleRoutingConfig>>,
    /// Gitea credentials for the Factory devel-packages index,
    /// a Gitea API raw read on src.opensuse.org: injected by a
    /// caller that already resolved them, or `None` to resolve
    /// strictly from the environment and config file when the
    /// index is first consulted. Never the OBS credentials —
    /// those belong to the OBS host and are not forwarded.
    pub(crate) devel_packages_credentials: Option<Credentials>,
}

/// The devel-packages credentials a fresh client starts with:
/// none injected, so the index read resolves strictly at
/// consult time. Unit tests inject a test token instead, so a
/// test never reads the developer's environment or config.
fn default_devel_packages_credentials() -> Option<Credentials> {
    #[cfg(test)]
    {
        Some(Credentials::Bearer {
            token: "test-gitea-token".into(),
        })
    }
    #[cfg(not(test))]
    {
        None
    }
}

/// The clock a deadline-bounded OBS retry reads and sleeps on.
/// Production reads the system clock and really sleeps; a test
/// injects a controllable clock, so a delay admitted strictly
/// inside the budget can wake at or past the deadline
/// deterministically instead of depending on OS sleep overshoot.
/// The seam lives on the client, not at the call site, so that
/// every deadline-bounded retry on this client can read the same
/// clock.
pub(crate) trait RetryClock: Send + Sync {
    /// The current time, on this clock's scale.
    fn now(&self) -> std::time::Instant;
    /// Sleep for `duration`, advancing this clock by at least that
    /// long.
    fn sleep(&self, duration: std::time::Duration);
}

/// The production retry clock: the system clock and a real sleep.
pub(crate) struct SystemRetryClock;

impl RetryClock for SystemRetryClock {
    fn now(&self) -> std::time::Instant {
        std::time::Instant::now()
    }

    fn sleep(&self, duration: std::time::Duration) {
        std::thread::sleep(duration)
    }
}

/// The one shared production retry clock: SystemRetryClock
/// holds no state, so every client borrows this single allocation
/// instead of allocating one per client. Tests inject their own
/// clock through the test-only with_retry_clock setter.
static SYSTEM_RETRY_CLOCK: OnceLock<Arc<dyn RetryClock>> = OnceLock::new();

/// The shared production retry clock.
fn system_retry_clock() -> Arc<dyn RetryClock> {
    SYSTEM_RETRY_CLOCK
        .get_or_init(|| Arc::new(SystemRetryClock))
        .clone()
}

/// The shared deadline-bounded retry decision, used by every retry
/// that admits a fixed delay against a budget: admit the delay only
/// when it fits strictly inside the remaining budget, sleep on the
/// clock, then re-check the deadline on wake. True means the caller
/// may re-issue; false means the retry is refused — before the sleep
/// or on a wake at or past the deadline — and the caller returns the
/// original error. One decision, tested once, so no loop can drift
/// from it.
pub(crate) fn admit_retry_delay(
    clock: &dyn RetryClock,
    deadline: std::time::Instant,
    delay: std::time::Duration,
) -> bool {
    if deadline
        .checked_duration_since(clock.now())
        .is_some_and(|remaining| remaining > delay)
    {
        clock.sleep(delay);
        clock.now() < deadline
    } else {
        false
    }
}

impl<'a> ObsClient<'a> {
    /// A client with OBS credentials. Accepts SSH Signature
    /// credentials (preferred; for api.opensuse.org the public
    /// key registers in SUSE ID at id.suse.com), Basic
    /// credentials as a fallback only, and Bearer only on
    /// instances supporting it (api.opensuse.org rejects
    /// Bearer); no credentials and a git SSH key cannot
    /// authenticate OBS and are refused with
    /// `MissingCredentials`.
    pub fn with_credentials(
        http: &'a dyn HttpClient,
        credentials: Credentials,
    ) -> Result<Self, GeectlError> {
        Ok(ObsClient {
            http,
            base: OBS_API_BASE.to_string(),
            credentials: ObsCredentials::try_from(credentials)?,
            debug: Debug::disabled(),
            retry_clock: system_retry_clock(),
            devel_packages_memo: OnceLock::new(),
            routing_config_memo: std::sync::Mutex::new(std::collections::HashMap::new()),
            devel_packages_credentials: default_devel_packages_credentials(),
        })
    }

    /// The canonical OBS API base for `base`: validated like a
    /// client base, with trailing slashes stripped — the spelling
    /// a client stores, so a base written without a client (a
    /// checkout record, an instance check) compares equal to a
    /// client's base. Client-free: a caller that only names the
    /// instance canonicalizes without constructing a client or
    /// resolving credentials.
    pub fn normalize_base(base: &str) -> Result<String, GeectlError> {
        // Schemes are case-insensitive, as the alias lookup
        // already reads them: store the lowercased scheme, so
        // `HTTPS://api.opensuse.org` is the production base, not
        // a refusal or a distinct spelling.
        let base = lowercase_scheme(base.trim_end_matches('/'));
        validate_base(&base)?;
        Ok(base)
    }

    /// A client for a custom OBS API base with OBS credentials.
    /// No credentials are refused with `MissingCredentials`, like
    /// a git SSH key.
    pub fn with_base_and_credentials(
        http: &'a dyn HttpClient,
        base: &str,
        credentials: Credentials,
    ) -> Result<Self, GeectlError> {
        Ok(ObsClient {
            http,
            base: Self::normalize_base(base)?,
            credentials: ObsCredentials::try_from(credentials)?,
            debug: Debug::disabled(),
            retry_clock: system_retry_clock(),
            devel_packages_memo: OnceLock::new(),
            routing_config_memo: std::sync::Mutex::new(std::collections::HashMap::new()),
            devel_packages_credentials: default_devel_packages_credentials(),
        })
    }

    /// Inject the Gitea credentials the devel-packages index
    /// read authenticates with: a Bearer token for
    /// src.opensuse.org. Anything else cannot authenticate the
    /// Gitea API and is refused with `MissingCredentials`, like
    /// a credential-less client. Without injection the read
    /// resolves strictly from the environment and config file
    /// when the index is first consulted.
    pub fn with_gitea_credentials(mut self, credentials: Credentials) -> Result<Self, GeectlError> {
        match credentials {
            Credentials::Bearer { .. } => {
                self.devel_packages_credentials = Some(credentials);
                Ok(self)
            }
            _ => Err(GeectlError::new(
                ErrorKind::MissingCredentials,
                "the devel-packages index is a Gitea API read and needs a Gitea token (GEECTL_GITEA_TOKEN or GEECTL_GITEA_TOKEN_FILE)",
            )),
        }
    }

    /// Report the channel's decision and retry lines to
    /// `debug` instead of dropping them. The sink is off by
    /// default; the caller that owns the debug channel passes its
    /// sink here. (The HTTP attempt lines come from the HTTP client
    /// itself, which the caller configures separately.)
    pub fn with_debug(mut self, debug: Debug) -> Self {
        self.debug = debug;
        self
    }

    /// Replace the retry clock: a controllable clock makes a wake
    /// at or past the deadline deterministic (see [`RetryClock`]).
    /// Tests use this; production keeps the system clock.
    #[cfg(test)]
    pub(crate) fn with_retry_clock(mut self, clock: std::sync::Arc<dyn RetryClock>) -> Self {
        self.retry_clock = clock;
        self
    }

    /// The validated OBS credentials, as the general
    /// [`Credentials`] the HTTP seam applies: always
    /// `Basic`, `Bearer`, or `Signature`, never `None` or a
    /// git SSH key. Operations that need the acting
    /// username check [`Credentials::username`] themselves
    /// (a Bearer token names no user).
    pub fn credentials(&self) -> &Credentials {
        self.credentials.as_credentials()
    }

    /// The validated OBS credentials as [`ObsCredentials`],
    /// for a consumer that wants the type-state proof
    /// itself rather than the general form.
    pub fn obs_credentials(&self) -> &ObsCredentials {
        &self.credentials
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::Credentials;
    use crate::obs::test_support::{FakeHttp, basic_credentials};

    #[test]
    fn normalize_base_strips_trailing_slashes() {
        assert_eq!(
            ObsClient::normalize_base("https://api.opensuse.org/").unwrap(),
            "https://api.opensuse.org"
        );
        assert_eq!(
            ObsClient::normalize_base("https://api.opensuse.org").unwrap(),
            "https://api.opensuse.org"
        );
        assert!(ObsClient::normalize_base("https://api.opensuse.org/evil").is_err());
    }

    #[test]
    fn normalize_base_lowercases_the_scheme() {
        // URL schemes are case-insensitive, and the alias lookup
        // already reads them that way: a base written HTTPS://
        // names the same instance and normalizes to the
        // lowercase spelling a client stores, instead of being
        // refused. The loopback http form normalizes the same.
        assert_eq!(
            ObsClient::normalize_base("HTTPS://api.opensuse.org/").unwrap(),
            "https://api.opensuse.org"
        );
        assert_eq!(
            ObsClient::normalize_base("Http://127.0.0.1:8080").unwrap(),
            "http://127.0.0.1:8080"
        );
        assert!(ObsClient::normalize_base("HTTPS://api.opensuse.org/evil").is_err());
        assert!(ObsClient::normalize_base("HTTP://example.org").is_err());
    }

    #[test]
    fn with_credentials_rejects_ssh_key_only() {
        // A git SSH key alone cannot authenticate an HTTP request, so
        // it is refused at construction - as MissingCredentials per
        // the boundary in error.rs (a configured credential that
        // cannot authenticate this arm), not ConfigError. Basic,
        // Bearer, and Signature (username + SSH key) are accepted;
        // no credentials are refused the same way.
        let http = FakeHttp::new();
        assert!(
            ObsClient::with_credentials(
                &http,
                Credentials::Bearer {
                    token: "token".into(),
                },
            )
            .is_ok()
        );
        let client = ObsClient::with_credentials(
            &http,
            Credentials::Signature {
                username: "alice".to_string(),
                key: crate::auth::SignatureKey::File(std::path::PathBuf::from(
                    "/home/user/.ssh/id_ed25519",
                )),
            },
        )
        .expect("a Signature client is accepted");
        assert_eq!(client.credentials().username(), Some("alice"));
        let err = ObsClient::with_credentials(
            &http,
            Credentials::SshKey {
                path: std::path::PathBuf::from("/home/user/.ssh/id_ed25519"),
            },
        )
        .err()
        .expect("an SSH-key-only client must refuse");
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        let err = ObsClient::with_base_and_credentials(
            &http,
            "https://api.opensuse.org",
            Credentials::SshKey {
                path: std::path::PathBuf::from("/home/user/.ssh/id_ed25519"),
            },
        )
        .err()
        .expect("an SSH-key-only client must refuse");
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        assert!(ObsClient::with_credentials(&http, basic_credentials()).is_ok());
        let err = ObsClient::with_credentials(&http, Credentials::None)
            .err()
            .expect("a credential-less client must refuse");
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        let err = ObsClient::with_base_and_credentials(
            &http,
            "https://api.opensuse.org",
            Credentials::None,
        )
        .err()
        .expect("a credential-less client must refuse");
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
    }

    #[test]
    fn custom_base_must_be_https_or_loopback_http() {
        let http = FakeHttp::new();
        assert!(
            ObsClient::with_base_and_credentials(
                &http,
                "https://api.opensuse.org",
                basic_credentials()
            )
            .is_ok()
        );
        assert!(
            ObsClient::with_base_and_credentials(
                &http,
                "http://127.0.0.1:3000",
                basic_credentials()
            )
            .is_ok()
        );
        assert!(
            ObsClient::with_base_and_credentials(
                &http,
                "http://localhost:3000",
                basic_credentials()
            )
            .is_ok()
        );
        assert!(
            ObsClient::with_base_and_credentials(&http, "http://example.com", basic_credentials())
                .is_err()
        );
        assert!(
            ObsClient::with_base_and_credentials(
                &http,
                "http://127.0.0.1.evil.com",
                basic_credentials()
            )
            .is_err()
        );
        // A bracketed-host spoof is not loopback.
        assert!(
            ObsClient::with_base_and_credentials(
                &http,
                "http://[::1]evil.com",
                basic_credentials()
            )
            .is_err()
        );
        assert!(
            ObsClient::with_base_and_credentials(&http, "api.opensuse.org", basic_credentials())
                .is_err()
        );
    }

    #[test]
    fn custom_base_must_be_bare() {
        let http = FakeHttp::new();
        // A path, query, fragment, or userinfo after the authority
        // would be concatenated into every OBS URL.
        for base in [
            "https://api.opensuse.org/evil",
            "https://api.opensuse.org?x=1",
            "https://api.opensuse.org#frag",
            "https://user@api.opensuse.org",
            "https://user:pass@api.opensuse.org",
            "https://api.opensuse.org ",
            "https://:443",
            "http://127.0.0.1:3000/evil",
            "http://user@127.0.0.1:3000",
        ] {
            assert!(
                ObsClient::with_base_and_credentials(&http, base, basic_credentials()).is_err(),
                "{base} must be refused"
            );
        }
        // A trailing slash is stripped, not a path: the client built
        // from it points at the bare base.
        let client = ObsClient::with_base_and_credentials(
            &http,
            "https://api.opensuse.org/",
            basic_credentials(),
        )
        .unwrap();
        let url = client.search_url("foo").unwrap();
        assert!(url.starts_with("https://api.opensuse.org/search/request?match="));
        assert!(!url.contains("/evil"));
    }

    #[test]
    fn both_constructors_share_the_system_retry_clock() {
        // The system clock holds no state, so both constructors
        // borrow the one shared allocation instead of allocating
        // a clock per client.
        let http = FakeHttp::new();
        let a = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let b = ObsClient::with_base_and_credentials(
            &http,
            "https://api.opensuse.org",
            basic_credentials(),
        )
        .unwrap();
        assert!(Arc::ptr_eq(&a.retry_clock, &b.retry_clock));
    }
}
