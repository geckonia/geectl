//! The OBS/Gitea arm builders shared by the `pull-request` and
//! `person` commands: the configured base URL and environment
//! credentials for each arm, and the one reason table for an
//! unscoped search's skipped arm. The unscoped-search prelude
//! lives here too: the try-client pair, the `with_obs` /
//! `with_gitea` closure runners, and the skipped-arm reason,
//! so the two searches share one "which arm runs" rule.
//!
//! The builders above this resolver keep their own credential
//! policies — a dry-run mutation plans without credentials while
//! a plan step that needs one reports the lack, a merge's
//! forward carries the absence, an unscoped search skips the
//! arm — but they all resolve (base, credentials) the same way,
//! so a change to the resolution, or to the skipped wording,
//! lands once, not once per command.
//!
//! The absent-vs-misconfigured gate (`resolve_obs_for_plan`) lives
//! here too: every OBS client for a call that may discard its
//! credentials resolves through it, with only the call site's
//! discards predicate differing.

use crate::auth::{Credentials, EnvGiteaAuth, EnvObsAuth};
use crate::config::{self, DEFAULT_GITEA_URL, DEFAULT_OBS_URL};
use crate::debug::Debug;
use crate::error::GeectlError;
use crate::gitea::GiteaClient;
use crate::http::{Timeout, UreqClient};
use crate::obs::ObsClient;
use crate::person::PersonBackend;
use crate::pull_request::PullRequestBackend;

/// The configured base URL, the config file's `[instances]`
/// table, and the environment credentials resolution for the
/// base: the resolution itself, unjudged — the caller decides
/// what a failure means. `Ok(Credentials::None)` is "nothing
/// configured", not an error. The resolution is the one
/// mode-independent rule (see `auth::resolve_for_call`). The
/// instances ride along so a dry-run gate can tell "nothing
/// configured anywhere" from a half-set pair before running
/// the strict resolution.
pub type ArmCredentials = (
    String,
    Vec<(String, String)>,
    Result<Credentials, GeectlError>,
);

pub fn obs_base_and_credentials(instance: Option<&str>) -> Result<ArmCredentials, GeectlError> {
    let path = config::config_path()?;
    let file_config = config::load_config_at(&path)?;
    let base = config::obs_base_url(instance, &file_config)?;
    let resolve = EnvObsAuth::credentials_for_call(&base, instance, &file_config.instances);
    Ok((base, file_config.instances, resolve))
}

/// The absent-vs-misconfigured credential gate, shared by every
/// call site that builds an OBS client for a call that may discard
/// its credentials: the configured base URL and the environment
/// credentials for the instance — except that a call that discards
/// its credentials resolves none when nothing is configured for any
/// scope at all. The strict call would fail the plan on a credential
/// it throws away, so the gate resolves none before it runs. A
/// flagged instance stays strict whenever anything is configured
/// anywhere — only nothing-configured-anywhere plans without one —
/// and a half-configured, conflicting, or malformed set fails fast
/// here with a `ConfigError`, in dry-run too.
///
/// `discards` is the call site's predicate: `plan` for a dry-run
/// mutation that plans without credentials, `!live` for a dry-run
/// plan, the per-leaf formula for a working-copy leaf. The call
/// sites keep only their predicate; the gate lives here once.
pub fn resolve_obs_for_plan(
    discards: bool,
    instance: Option<&str>,
) -> Result<(String, Credentials), GeectlError> {
    let (base, instances, resolve) = obs_base_and_credentials(instance)?;
    let credentials = gate_obs_credentials(discards, &instances, resolve)?;
    Ok((base, credentials))
}

/// The production OBS base and credentials for the deletion
/// guards: the guards read production OBS state (Factory,
/// maintained instances) for a production Gitea repo, so the
/// `--instance` flag must not redirect them — it selects the
/// Gitea account only, never the host, and a staging absence
/// would read as 'not shipped' and allow destroying shipped
/// production history. The base is pinned to
/// [`DEFAULT_OBS_URL`] and the credentials resolve unflagged
/// for it (the matching alias's variables when one names the
/// production URL, else the plain variables); without them the
/// reads fail closed themselves. The absent-vs-misconfigured
/// gate is the same as [`resolve_obs_for_plan`].
pub fn resolve_production_obs_for_plan(
    discards: bool,
) -> Result<(String, Credentials), GeectlError> {
    let path = config::config_path()?;
    let file_config = config::load_config_at(&path)?;
    let resolve = EnvObsAuth::credentials_for_call(DEFAULT_OBS_URL, None, &file_config.instances);
    let credentials = gate_obs_credentials(discards, &file_config.instances, resolve)?;
    Ok((DEFAULT_OBS_URL.to_string(), credentials))
}

/// The absent-vs-misconfigured credential gate over an
/// already-resolved endpoint: the same gate as
/// [`resolve_obs_for_plan`], but the base and instances come from
/// the caller instead of a fresh config read — a caller that
/// already resolved its endpoints must not re-read the config
/// for the gate, or the gate's base and the client's base become
/// two sources of truth for one URL.
pub fn gate_obs_credentials_for_endpoint(
    discards: bool,
    base: &str,
    instance: Option<&str>,
    instances: &[(String, String)],
) -> Result<Credentials, GeectlError> {
    let resolve = EnvObsAuth::credentials_for_call(base, instance, instances);
    gate_obs_credentials(discards, instances, resolve)
}

/// Pure gate core, for tests: the absent-vs-misconfigured resolve
/// over an already-computed strict resolution. The strict
/// resolution is computed before the gate runs (see
/// [`obs_base_and_credentials`]) and discarded when the gate
/// fires — unobservable, because with nothing configured anywhere
/// the strict call reads no secret file and yields none for an
/// unflagged call, or the missing-alias error for a flagged one,
/// and the gate returns none either way.
fn gate_obs_credentials(
    discards: bool,
    instances: &[(String, String)],
    resolve: Result<Credentials, GeectlError>,
) -> Result<Credentials, GeectlError> {
    if discards && !EnvObsAuth::obs_has_any_credential(instances)? {
        Ok(Credentials::None)
    } else {
        resolve
    }
}

/// The configured Gitea base URL, the config file's `[instances]`
/// table, and the environment token resolution for it: the same
/// unjudged shape as the OBS arm — the caller decides what a
/// failure, or `Credentials::None`, means. The instances ride
/// along with the OBS builder's, for the same dry-run gate.
pub fn gitea_base_and_credentials(instance: Option<&str>) -> Result<ArmCredentials, GeectlError> {
    let path = config::config_path()?;
    let file_config = config::load_config_at(&path)?;
    let effective = config::effective_config(&file_config)?;
    // Unreachable by construction — effective_config always yields
    // Some(gitea_url) — but kept as a defensive default rather than
    // an unwrap: a config change must not turn into a panic here.
    let base = effective
        .config
        .gitea_url
        .as_deref()
        .unwrap_or(DEFAULT_GITEA_URL)
        .to_string();
    let resolve = EnvGiteaAuth::credentials_for_call(&base, instance, &file_config.instances);
    Ok((base, file_config.instances, resolve))
}

/// One arm of an unscoped search, for the shared skipped-arm
/// reason table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Arm {
    /// OBS.
    Obs,
    /// Gitea.
    Gitea,
}

impl Arm {
    /// Why an unscoped search skipped this arm, for the payload
    /// and the text note: the arm had no credentials configured.
    pub fn skipped_reason(&self) -> &'static str {
        match self {
            Arm::Obs => "no OBS credentials configured (GEECTL_OBS_APIKEY[_FILE] or GEECTL_OBS_USERNAME + GEECTL_OBS_PASSWORD[_FILE])",
            Arm::Gitea => {
                "no Gitea token configured (GEECTL_GITEA_TOKEN or GEECTL_GITEA_TOKEN_FILE)"
            }
        }
    }
}

impl From<PullRequestBackend> for Arm {
    fn from(backend: PullRequestBackend) -> Self {
        match backend {
            PullRequestBackend::Obs => Arm::Obs,
            PullRequestBackend::Gitea => Arm::Gitea,
        }
    }
}

impl From<PersonBackend> for Arm {
    fn from(backend: PersonBackend) -> Self {
        match backend {
            PersonBackend::Obs => Arm::Obs,
            PersonBackend::Gitea => Arm::Gitea,
        }
    }
}

/// Build the OBS client from the effective config and the
/// environment credentials for the configured base URL, wiring
/// the debug sink through. The client borrows the transport, so
/// both live in this scope and the caller runs inside it.
/// `plan` is the call site's predicate: true when the call
/// discards its credentials and a dry-run plan prints without
/// them, false when the call needs credentials like a live
/// filing does — the shared absent-vs-misconfigured gate
/// ([`resolve_obs_for_plan`]) decides. Half-set or malformed
/// still fails fast — only no credential configured anywhere
/// resolves to none.
pub fn obs_client_from<'a>(
    http: &'a UreqClient,
    debug: &Debug,
    plan: bool,
    instance: Option<&str>,
) -> Result<ObsClient<'a>, GeectlError> {
    let (base, credentials) = resolve_obs_for_plan(plan, instance)?;
    Ok(ObsClient::with_base_and_credentials(http, &base, credentials)?.with_debug(debug.clone()))
}

/// Run `f` with an OBS client for the configured instance. The
/// client borrows the transport, so both live in this scope and
/// the caller runs inside it. `plan` is the same predicate as
/// [`obs_client_from`].
pub fn with_obs<T>(
    debug: &Debug,
    plan: bool,
    instance: Option<&str>,
    f: impl FnOnce(&ObsClient) -> Result<T, GeectlError>,
) -> Result<T, GeectlError> {
    let http = UreqClient::new(Timeout::default())?.with_debug(debug.clone());
    let client = obs_client_from(&http, debug, plan, instance)?;
    f(&client)
}

/// Run `f` with a `GiteaClient` for the configured instance.
/// The client borrows the transport, so both live in this scope
/// and the caller runs inside it. `live` is the call site's
/// predicate: a live read fails closed without a token, a
/// dry-run plan builds without one.
pub fn with_gitea<T>(
    debug: &Debug,
    live: bool,
    instance: Option<&str>,
    f: impl FnOnce(&GiteaClient) -> Result<T, GeectlError>,
) -> Result<T, GeectlError> {
    let http = UreqClient::new(Timeout::default())?.with_debug(debug.clone());
    let client = crate::cli_gitea::gitea_client(&http, debug, instance, live)?;
    f(&client)
}

/// Build the OBS client for an unscoped search, or `None` when
/// its credentials are not configured: the arm is skipped and
/// the search runs on the other arm. A resolution failure is
/// not "not configured" and still fails the search. With an
/// explicit `--instance` the skip does not apply: the flagged
/// account is the one asked for, so its client builds as usual
/// (with `Credentials::None` when the account has none, and the
/// library fails closed on the arm). The caller records the
/// skip — the person search pushes the backend to its `skipped`
/// list, the pull-request search derives it from the search
/// result.
pub fn try_obs_client<'a>(
    http: &'a UreqClient,
    debug: &Debug,
    instance: Option<&str>,
) -> Result<Option<ObsClient<'a>>, GeectlError> {
    let (base, _instances, resolve) = obs_base_and_credentials(instance)?;
    let credentials = resolve?;
    if instance.is_none() && matches!(credentials, Credentials::None) {
        return Ok(None);
    }
    Ok(Some(
        ObsClient::with_base_and_credentials(http, &base, credentials)?.with_debug(debug.clone()),
    ))
}

/// Build the Gitea client for an unscoped search, or `None`
/// when no token is configured: the arm is skipped and the
/// search runs on the other arm. A resolution failure is not
/// "not configured" and still fails the search; with an
/// explicit `--instance` the skip does not apply. The caller
/// records the skip, as with [`try_obs_client`].
pub fn try_gitea_client<'a>(
    http: &'a UreqClient,
    debug: &Debug,
    instance: Option<&str>,
) -> Result<Option<GiteaClient<'a>>, GeectlError> {
    let (base, _instances, resolve) = gitea_base_and_credentials(instance)?;
    let credentials = resolve?;
    if instance.is_none() && matches!(credentials, Credentials::None) {
        return Ok(None);
    }
    Ok(Some(
        GiteaClient::with_base(http, &base, credentials)
            .map(|client| client.with_debug(debug.clone()))?,
    ))
}

/// Why an unscoped search skipped an arm, for the payload and
/// the text note: the arm had no credentials configured. The
/// wording lives once in [`Arm`], so the two `skipped` payloads
/// cannot drift.
pub fn skipped_arm_reason<B: Into<Arm>>(backend: B) -> &'static str {
    let arm: Arm = backend.into();
    arm.skipped_reason()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::ErrorKind;
    use crate::obs::test_support::{
        basic_credentials, RestoreVar, TestTempDir, HOME_ENV_LOCK, OBS_ENV_LOCK,
    };

    /// Clear every OBS credential variable the gate reads: the
    /// plain set and the `example` alias's set, so "nothing
    /// configured anywhere" holds regardless of the ambient
    /// environment. An ambient API key or password file would
    /// refuse a Basic pair, so those go too.
    fn clear_obs_env() -> Vec<RestoreVar> {
        vec![
            RestoreVar::remove("GEECTL_OBS_USERNAME"),
            RestoreVar::remove("GEECTL_OBS_PASSWORD"),
            RestoreVar::remove("GEECTL_OBS_PASSWORD_FILE"),
            RestoreVar::remove("GEECTL_OBS_APIKEY"),
            RestoreVar::remove("GEECTL_OBS_APIKEY_FILE"),
            RestoreVar::remove("GEECTL_OBS_USERNAME_EXAMPLE"),
            RestoreVar::remove("GEECTL_OBS_PASSWORD_EXAMPLE"),
            RestoreVar::remove("GEECTL_OBS_PASSWORD_FILE_EXAMPLE"),
            RestoreVar::remove("GEECTL_OBS_APIKEY_EXAMPLE"),
            RestoreVar::remove("GEECTL_OBS_APIKEY_FILE_EXAMPLE"),
        ]
    }

    fn strict_error() -> Result<Credentials, GeectlError> {
        Err(GeectlError::new(
            ErrorKind::ConfigError,
            "strict resolution failed".to_string(),
        ))
    }

    #[test]
    fn gate_for_endpoint_resolves_from_the_given_base() {
        // The endpoint gate takes the base and instances as given:
        // a half-set pair for the flagged alias fails here, and
        // nothing configured anywhere resolves none when the call
        // discards its credentials.
        let _lock = OBS_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _clear = clear_obs_env();
        let instances = vec![("example".to_string(), "https://api.example.org".to_string())];
        let resolved = gate_obs_credentials_for_endpoint(
            true,
            "https://api.example.org",
            Some("example"),
            &instances,
        )
        .unwrap();
        assert!(matches!(resolved, Credentials::None));
        let _plain_user = RestoreVar::set("GEECTL_OBS_USERNAME", "alice");
        let err = gate_obs_credentials_for_endpoint(
            true,
            "https://api.example.org",
            Some("example"),
            &instances,
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
    }

    #[test]
    fn gate_discards_nothing_configured_resolves_none() {
        // The gate's reason to exist: a discarding call with
        // nothing configured anywhere resolves none, and the
        // strict failure it would have thrown away never surfaces.
        let _lock = OBS_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _env = clear_obs_env();
        let instances = vec![("example".to_string(), "https://api.example.org".to_string())];
        assert!(matches!(
            gate_obs_credentials(true, &instances, strict_error()).unwrap(),
            Credentials::None
        ));
    }

    #[test]
    fn gate_discards_something_configured_is_strict() {
        // Anything set anywhere means the flagged alias's absence
        // is a misconfiguration: the strict resolution runs, and
        // its failure propagates.
        let _lock = OBS_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _env = clear_obs_env();
        let _plain_user = RestoreVar::set("GEECTL_OBS_USERNAME", "alice");
        let instances = vec![("example".to_string(), "https://api.example.org".to_string())];
        assert!(gate_obs_credentials(true, &instances, strict_error()).is_err());
        assert!(
            matches!(gate_obs_credentials(true, &instances, Ok(basic_credentials())).unwrap(), Credentials::Basic { ref username, ref password } if username == "scarabeus_iv" && password == "secret")
        );
    }

    #[test]
    fn gate_strict_never_discards() {
        // A call that keeps its credentials never takes the gate,
        // even with nothing configured anywhere: the strict
        // resolution runs as it stands.
        let _lock = OBS_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _env = clear_obs_env();
        let instances = vec![("example".to_string(), "https://api.example.org".to_string())];
        assert!(matches!(
            gate_obs_credentials(false, &instances, Ok(Credentials::None)).unwrap(),
            Credentials::None
        ));
        assert!(gate_obs_credentials(false, &instances, strict_error()).is_err());
    }

    /// Point the config lookup at a fake home holding one
    /// instance, `example` at `https://api.example.org`: the
    /// helper reads only the scratch config.
    fn guard_example_config(dir: &TestTempDir) -> (RestoreVar, RestoreVar) {
        let home = dir.0.join("home");
        let xdg = dir.0.join("xdg");
        std::fs::create_dir_all(xdg.join("geectl")).unwrap();
        std::fs::create_dir_all(&home).unwrap();
        std::fs::write(
            xdg.join("geectl").join("config.toml"),
            "[instances]\nexample = \"https://api.example.org\"\n",
        )
        .unwrap();
        (
            RestoreVar::set("XDG_CONFIG_HOME", xdg.to_str().unwrap()),
            RestoreVar::set("HOME", home.to_str().unwrap()),
        )
    }

    #[test]
    fn resolve_obs_for_plan_discards_without_any_credential() {
        // A discarding call for a flagged instance with nothing
        // configured anywhere plans without it: the base is the
        // alias's URL, the credentials none.
        let _lock = HOME_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _obs_lock = OBS_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = TestTempDir::new("discards");
        let _config = guard_example_config(&dir);
        let _env = clear_obs_env();
        let (base, credentials) = resolve_obs_for_plan(true, Some("example")).unwrap();
        assert_eq!(base, "https://api.example.org");
        assert!(matches!(credentials, Credentials::None));
    }

    #[test]
    fn resolve_obs_for_plan_strict_with_flagged_instance_and_nothing_configured_fails() {
        // The same call kept strict fails closed: the flagged
        // alias has no credentials, and nothing-configured-anywhere
        // only excuses a call that discards them.
        let _lock = HOME_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _obs_lock = OBS_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = TestTempDir::new("strict");
        let _config = guard_example_config(&dir);
        let _env = clear_obs_env();
        let err = resolve_obs_for_plan(false, Some("example")).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(
            err.context.contains("GEECTL_OBS_USERNAME_EXAMPLE"),
            "error names the alias variables: {}",
            err.context
        );
    }

    #[test]
    fn resolve_obs_for_plan_discards_with_something_configured_stays_strict() {
        // A plain variable set anywhere means the flagged alias's
        // absence is a misconfiguration, even for a discarding
        // call: the strict failure propagates.
        let _lock = HOME_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _obs_lock = OBS_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = TestTempDir::new("stays-strict");
        let _config = guard_example_config(&dir);
        let _env = clear_obs_env();
        let _plain_user = RestoreVar::set("GEECTL_OBS_USERNAME", "alice");
        let err = resolve_obs_for_plan(true, Some("example")).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(
            err.context.contains("GEECTL_OBS_USERNAME_EXAMPLE"),
            "error names the alias variables: {}",
            err.context
        );
    }

    #[test]
    fn resolve_obs_for_plan_resolves_the_flagged_alias_credentials() {
        // The flagged alias's own pair resolves, for a discarding
        // call as for a strict one.
        let _lock = HOME_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _obs_lock = OBS_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = TestTempDir::new("alias-pair");
        let _config = guard_example_config(&dir);
        let _env = clear_obs_env();
        let _user = RestoreVar::set("GEECTL_OBS_USERNAME_EXAMPLE", "alice");
        let _pass = RestoreVar::set("GEECTL_OBS_PASSWORD_EXAMPLE", "secret");
        let (base, credentials) = resolve_obs_for_plan(true, Some("example")).unwrap();
        assert_eq!(base, "https://api.example.org");
        assert!(
            matches!(credentials, Credentials::Basic { ref username, .. } if username == "alice"),
            "{credentials:?}"
        );
    }

    #[test]
    fn resolve_production_obs_for_plan_pins_the_base_and_plain_credentials() {
        // The deletion guards read production OBS state: the base
        // is pinned to the production URL even though a
        // non-production alias is configured, and the credentials
        // resolve unflagged for it (the plain pair, not the
        // alias's).
        let _lock = HOME_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _obs_lock = OBS_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = TestTempDir::new("production-pin");
        let _config = guard_example_config(&dir);
        let _env = clear_obs_env();
        let _user = RestoreVar::set("GEECTL_OBS_USERNAME", "alice");
        let _pass = RestoreVar::set("GEECTL_OBS_PASSWORD", "secret");
        let (base, credentials) = resolve_production_obs_for_plan(false).unwrap();
        assert_eq!(base, DEFAULT_OBS_URL);
        assert!(
            matches!(credentials, Credentials::Basic { ref username, .. } if username == "alice"),
            "{credentials:?}"
        );
    }

    #[test]
    fn skipped_arm_reason_is_shared_across_backends() {
        // One wording for the skipped arm, whatever the search
        // that skipped it: the person and pull-request backends
        // spell the same arms.
        assert_eq!(
            skipped_arm_reason(PersonBackend::Obs),
            skipped_arm_reason(PullRequestBackend::Obs)
        );
        assert_eq!(
            skipped_arm_reason(PersonBackend::Gitea),
            skipped_arm_reason(PullRequestBackend::Gitea)
        );
        assert!(skipped_arm_reason(Arm::Obs).contains("OBS credentials"));
        assert!(skipped_arm_reason(Arm::Gitea).contains("Gitea token"));
    }

    #[test]
    fn resolve_production_obs_for_plan_without_credentials_yields_none() {
        // Nothing configured anywhere: the base is still pinned,
        // and the credentials are none — the guard reads fail
        // closed themselves instead of erroring here.
        let _lock = HOME_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _obs_lock = OBS_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = TestTempDir::new("production-pin-none");
        let _config = guard_example_config(&dir);
        let _env = clear_obs_env();
        let (base, credentials) = resolve_production_obs_for_plan(false).unwrap();
        assert_eq!(base, DEFAULT_OBS_URL);
        assert!(matches!(credentials, Credentials::None));
    }
}
