//! The OBS/Gitea arm builders shared by the `pull-request` and
//! `person` commands: the configured base URL and environment
//! credentials for each arm, and the one reason table for an
//! unscoped search's skipped arm. The unscoped-search prelude
//! lives here too: the try-client pair, the `with_obs` /
//! `with_gitea` closure runners, and the skipped-arm reason,
//! so the two searches share one "which arm runs" rule. The
//! handle-routed pull-request leaves gate on
//! `require_any_pull_request_arm` here too, so a bad handle
//! fails only once credentials resolve.
//!
//! Every remote operation needs its credentials: the resolvers
//! below are always strict — a missing credential fails closed
//! with `MissingCredentials` at resolution, before any backend
//! is contacted, in dry-run as in live runs, reads included.
//! The only exception is an absent arm: the try-client pair
//! returns `None` when an unflagged arm has no credentials
//! configured, and the caller skips that arm instead of
//! building a client for it or reading anonymously.
//!
//! The strict resolution lives here: every OBS/Gitea client for
//! a call resolves through it, so a change to the resolution, or
//! to the skipped wording, lands once, not once per command.

use crate::auth::{url_for_alias, Credentials, EnvGiteaAuth, EnvObsAuth};
use crate::config::{self, DEFAULT_GITEA_URL, DEFAULT_OBS_URL};
use crate::debug::Debug;
use crate::error::{ErrorKind, GeectlError};
use crate::gitea::GiteaClient;
use crate::http::{Timeout, UreqClient};
use crate::obs::ObsClient;

/// Re-exported from the library layer: the backend spelling and
/// parse live in [`crate::backend`] so the library families can
/// share them without importing the CLI layer; the CLI call sites
/// keep spelling the path through here.
pub use crate::backend::{parse_backend, unknown_value, Arm};

/// The configured base URL, the config file's `[instances]`
/// table, and the environment credentials resolution for the
/// base: the resolution itself, unjudged — the caller decides
/// what a failure means. `Ok(None)` is "nothing configured" on
/// the unflagged path, not an error and never a credential-less
/// credential: the caller skips the absent arm or refuses with
/// `MissingCredentials`. A flagged alias resolves strictly, so
/// its absence is already the refusal. The instances ride along
/// so the caller can tell a flagged alias's absence from a
/// misconfiguration before running the strict resolution.
pub type ArmCredentials = (
    String,
    Vec<(String, String)>,
    Result<Option<Credentials>, GeectlError>,
);

pub fn obs_base_and_credentials(instance: Option<&str>) -> Result<ArmCredentials, GeectlError> {
    let path = config::config_path()?;
    let file_config = config::load_config_at(&path)?;
    let base = config::obs_base_url(instance, &file_config)?;
    let resolve = match instance {
        Some(_) => {
            EnvObsAuth::credentials_for_call(&base, instance, &file_config.instances).map(Some)
        }
        None => EnvObsAuth::credentials_for_url_optional(&base, &base, &file_config.instances),
    };
    Ok((base, file_config.instances, resolve))
}

/// The strict OBS resolution, shared by every call site that
/// builds an OBS client: the configured base URL and the
/// environment credentials for the instance. A missing credential
/// fails closed with `MissingCredentials` naming what to set —
/// the flagged alias's variables when an alias is flagged, the
/// plain variables otherwise — before any backend is contacted.
/// A half-configured, conflicting, or malformed set fails fast
/// here with a `ConfigError`, in dry-run too. The alias is
/// validated before the resolution: an unknown alias fails as
/// unknown-instance even when nothing is configured.
pub fn resolve_obs(instance: Option<&str>) -> Result<(String, Credentials), GeectlError> {
    let (base, _instances, resolve) = obs_base_and_credentials(instance)?;
    let credentials = require_obs_credentials(resolve)?;
    Ok((base, credentials))
}

/// Turn an unjudged OBS resolution into a strict one: a missing
/// credential is `MissingCredentials`, not an unauthenticated
/// client.
fn require_obs_credentials(
    resolve: Result<Option<Credentials>, GeectlError>,
) -> Result<Credentials, GeectlError> {
    match resolve? {
        None => Err(GeectlError::new(
            ErrorKind::MissingCredentials,
            format!(
                "no OBS credentials configured {}",
                crate::auth::OBS_CREDENTIALS_HINT
            ),
        )),
        Some(credentials) => Ok(credentials),
    }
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
/// resolution fails closed with `MissingCredentials`.
pub fn resolve_production_obs() -> Result<(String, Credentials), GeectlError> {
    let path = config::config_path()?;
    let file_config = config::load_config_at(&path)?;
    let credentials =
        EnvObsAuth::credentials_for_call(DEFAULT_OBS_URL, None, &file_config.instances)?;
    Ok((DEFAULT_OBS_URL.to_string(), credentials))
}

/// The Gitea resolution for a call: the configured base URL,
/// the config file's `[instances]` table, and the environment
/// token for the instance.
pub type GiteaResolution = (String, Vec<(String, String)>, Credentials);

/// The strict Gitea resolution, the mirror of [`resolve_obs`]:
/// the configured base URL, the config file's `[instances]`
/// table, and the environment token for the instance. A missing
/// token fails closed with `MissingCredentials` naming the
/// alias's variables when an alias is flagged, the plain
/// variables otherwise — before any backend is contacted. A
/// half-configured, conflicting, or malformed set fails fast
/// here with a `ConfigError`, in dry-run too. The alias is
/// validated before the resolution: an unknown alias must fail
/// as unknown-instance even when nothing is configured. The
/// instances ride along so the caller can name the alias's
/// variables in its own refusal.
pub fn resolve_gitea(instance: Option<&str>) -> Result<GiteaResolution, GeectlError> {
    let (base, instances, resolve) = gitea_base_and_credentials(instance)?;
    if let Some(alias) = instance {
        let _ = url_for_alias(&instances, alias)?;
    }
    let credentials = match resolve? {
        None => {
            return Err(GeectlError::new(
                ErrorKind::MissingCredentials,
                "no Gitea token configured (GEECTL_GITEA_TOKEN or GEECTL_GITEA_TOKEN_FILE)",
            ));
        }
        Some(credentials) => credentials,
    };
    Ok((base, instances, credentials))
}

/// The configured Gitea base URL, the config file's `[instances]`
/// table, and the environment token resolution for it: the same
/// unjudged shape as the OBS arm — the caller decides what a
/// failure, or `Ok(None)`, means. The instances ride along with
/// the OBS builder's, for the alias validation and the
/// optional-arm resolution.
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
    let resolve = match instance {
        Some(_) => {
            EnvGiteaAuth::credentials_for_call(&base, instance, &file_config.instances).map(Some)
        }
        None => EnvGiteaAuth::credentials_for_url_optional(&base, &base, &file_config.instances),
    };
    Ok((base, file_config.instances, resolve))
}

/// Build the OBS client from the effective config and the
/// environment credentials for the configured base URL, wiring
/// the debug sink through. The client borrows the transport, so
/// both live in this scope and the caller runs inside it. The
/// resolution is always strict ([`resolve_obs`]): a missing
/// credential fails closed before any backend is contacted.
/// Half-set or malformed still fails fast.
pub fn obs_client_from<'a>(
    http: &'a UreqClient,
    debug: &Debug,
    instance: Option<&str>,
) -> Result<ObsClient<'a>, GeectlError> {
    let (base, credentials) = resolve_obs(instance)?;
    Ok(ObsClient::with_base_and_credentials(http, &base, credentials)?.with_debug(debug.clone()))
}

/// Run `f` with an OBS client for the configured instance. The
/// client borrows the transport, so both live in this scope and
/// the caller runs inside it. The resolution is always strict
/// ([`resolve_obs`]): a missing credential fails closed before
/// any backend is contacted, in dry-run as in live runs.
pub fn with_obs<T>(
    debug: &Debug,
    instance: Option<&str>,
    f: impl FnOnce(&ObsClient) -> Result<T, GeectlError>,
) -> Result<T, GeectlError> {
    let http = UreqClient::new(Timeout::default())?.with_debug(debug.clone());
    let client = obs_client_from(&http, debug, instance)?;
    f(&client)
}

/// Run `f` with a `GiteaClient` for the configured instance.
/// The client borrows the transport, so both live in this scope
/// and the caller runs inside it. The resolution is always strict
/// ([`resolve_gitea`]): a missing token fails closed before any
/// backend is contacted, in dry-run as in live runs.
pub fn with_gitea<T>(
    debug: &Debug,
    instance: Option<&str>,
    f: impl FnOnce(&GiteaClient) -> Result<T, GeectlError>,
) -> Result<T, GeectlError> {
    let http = UreqClient::new(Timeout::default())?.with_debug(debug.clone());
    let client = crate::cli_gitea::gitea_client(&http, debug, instance)?;
    f(&client)
}

/// Build the OBS client for an unscoped search, or `None` when
/// its credentials are not configured: the arm is skipped and
/// the search runs on the other arm. A resolution failure is
/// not "not configured" and still fails the search. With an
/// explicit `--instance` the skip does not apply: the flagged
/// alias is strict, and missing credentials fail closed naming
/// the alias variables. The caller records the skip — the person
/// search pushes the backend to its `skipped` list, the
/// pull-request search derives it from the search result.
pub fn try_obs_client<'a>(
    http: &'a UreqClient,
    debug: &Debug,
    instance: Option<&str>,
) -> Result<Option<ObsClient<'a>>, GeectlError> {
    let (base, _instances, resolve) = obs_base_and_credentials(instance)?;
    let Some(credentials) = resolve? else {
        // Nothing configured on the unflagged path: the absent
        // arm, skipped — never read anonymously. A flagged alias
        // resolves strictly above, so it never reaches here.
        return Ok(None);
    };
    Ok(Some(
        ObsClient::with_base_and_credentials(http, &base, credentials)?.with_debug(debug.clone()),
    ))
}

/// Build the OBS client for a caller whose OBS arm is optional,
/// or `None` when the flagged alias carries no OBS credentials:
/// the arm is absent, not an unauthenticated client, so the
/// caller degrades instead of aborting. A set-but-malformed
/// alias still fails closed either way. Without a flagged alias
/// the behaviour matches [`try_obs_client`]: no credentials
/// configured anywhere is the absent arm.
pub fn try_obs_client_optional<'a>(
    http: &'a UreqClient,
    debug: &Debug,
    instance: Option<&str>,
) -> Result<Option<ObsClient<'a>>, GeectlError> {
    let (base, instances, resolve) = obs_base_and_credentials(instance)?;
    if let Some(alias) = instance {
        // The optional arm: a flagged alias with no OBS
        // credentials is the absent arm, not an error and
        // not an unauthenticated client. The optional
        // resolver is what tells missing from malformed:
        // nothing set resolves none, a half-set alias
        // still fails closed here.
        match EnvObsAuth::credentials_for_instance_optional(alias, &instances)? {
            None => return Ok(None),
            Some(credentials) => {
                return Ok(Some(
                    ObsClient::with_base_and_credentials(http, &base, credentials)?
                        .with_debug(debug.clone()),
                ));
            }
        }
    }
    let Some(credentials) = resolve? else {
        // Nothing configured on the unflagged path: the absent
        // arm, skipped — never read anonymously. A flagged alias
        // resolves strictly above, so it never reaches here.
        return Ok(None);
    };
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
    let Some(credentials) = resolve? else {
        // Nothing configured on the unflagged path: the absent
        // arm, skipped — never read anonymously. A flagged alias
        // resolves strictly above, so it never reaches here.
        return Ok(None);
    };
    Ok(Some(
        GiteaClient::with_base(http, &base, credentials)
            .map(|client| client.with_debug(debug.clone()))?,
    ))
}

/// Build the Gitea client for a caller whose Gitea arm is optional,
/// or `None` when the flagged alias carries no token / nothing is
/// configured: the arm is absent, not an unauthenticated client, so
/// the caller degrades instead of aborting. A set-but-malformed
/// alias still fails closed either way. Without a flagged alias
/// the behaviour matches [`try_gitea_client`]: no token configured
/// anywhere is the absent arm.
pub fn try_gitea_client_optional<'a>(
    http: &'a UreqClient,
    debug: &Debug,
    instance: Option<&str>,
) -> Result<Option<GiteaClient<'a>>, GeectlError> {
    let (base, instances, resolve) = gitea_base_and_credentials(instance)?;
    if let Some(alias) = instance {
        // The optional arm: a flagged alias with no token is the
        // absent arm, not an error and not an unauthenticated
        // client. The optional resolver is what tells missing
        // from malformed: nothing set resolves none, a half-set
        // alias still fails closed here.
        match EnvGiteaAuth::credentials_for_instance_optional(alias, &instances)? {
            None => return Ok(None),
            Some(credentials) => {
                return Ok(Some(
                    GiteaClient::with_base(http, &base, credentials)
                        .map(|client| client.with_debug(debug.clone()))?,
                ));
            }
        }
    }
    let Some(credentials) = resolve? else {
        // Nothing configured on the unflagged path: the absent
        // arm, skipped — never read anonymously. A flagged alias
        // resolves strictly above, so it never reaches here.
        return Ok(None);
    };
    Ok(Some(
        GiteaClient::with_base(http, &base, credentials)
            .map(|client| client.with_debug(debug.clone()))?,
    ))
}

/// Fail closed unless at least one pull-request arm has
/// credentials: the preliminary gate for the handle-routed leaves
/// (`show`, `diff`, `comments`, `comment`, the review actions,
/// the level acts, `merge`), which parse the handle to route to
/// the arm. With neither arm configured the call fails closed
/// with `MissingCredentials` before the handle parses — an
/// invalid handle fails as `InvalidInput` only once credentials
/// resolve. Either arm present lets the parse run; the routed arm
/// then strict-resolves, so a single-arm config still routes to
/// its arm and refuses the other. A resolution failure
/// (half-set, malformed, unknown alias) still fails fast here.
/// The tried clients are discarded: the routed arm strict-resolves
/// its own client after the parse.
pub fn require_any_pull_request_arm(
    debug: &Debug,
    instance: Option<&str>,
) -> Result<(), GeectlError> {
    let obs_http = UreqClient::new(Timeout::default())?.with_debug(debug.clone());
    let gitea_http = UreqClient::new(Timeout::default())?.with_debug(debug.clone());
    let obs = try_obs_client_optional(&obs_http, debug, instance)?;
    let gitea = try_gitea_client_optional(&gitea_http, debug, instance)?;
    if obs.is_none() && gitea.is_none() {
        return Err(GeectlError::new(
            ErrorKind::MissingCredentials,
            format!(
                "cannot run a pull-request operation without OBS or Gitea credentials: set OBS credentials {} or a Gitea token (GEECTL_GITEA_TOKEN or GEECTL_GITEA_TOKEN_FILE)",
                crate::auth::OBS_CREDENTIALS_HINT
            ),
        ));
    }
    Ok(())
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
        RestoreVar, TestTempDir, GITEA_ENV_LOCK, HOME_ENV_LOCK, OBS_ENV_LOCK,
    };
    use crate::person::PersonBackend;
    use crate::pull_request::PullRequestBackend;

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

    /// Clear every Gitea token variable the gate reads: the
    /// plain set and the `example` alias's set, so "nothing
    /// configured anywhere" holds regardless of the ambient
    /// environment.
    fn clear_gitea_env() -> Vec<RestoreVar> {
        vec![
            RestoreVar::remove("GEECTL_GITEA_URL"),
            RestoreVar::remove("GEECTL_GITEA_TOKEN"),
            RestoreVar::remove("GEECTL_GITEA_TOKEN_FILE"),
            RestoreVar::remove("GEECTL_GITEA_TOKEN_EXAMPLE"),
            RestoreVar::remove("GEECTL_GITEA_TOKEN_FILE_EXAMPLE"),
        ]
    }

    #[test]
    fn with_obs_without_credentials_fails_closed() {
        // The runner is always strict now: a call without
        // credentials fails closed before the closure runs, in
        // dry-run as in live runs. The case is a flagged instance,
        // so the failure names the alias variables.
        let _lock = HOME_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _obs_lock = OBS_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = TestTempDir::new("with-obs-strict");
        let _config = guard_example_config(&dir);
        let _env = clear_obs_env();
        let debug = Debug::new(false, false);
        let ran = std::cell::Cell::new(false);
        let err = with_obs(&debug, Some("example"), |_obs| {
            ran.set(true);
            Ok(())
        })
        .unwrap_err();
        assert!(!ran.get());
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
    }

    #[test]
    fn try_obs_client_absent_when_the_alias_has_no_credentials() {
        // The optional arm: a flagged alias with no OBS
        // credentials is the absent arm, not an unauthenticated
        // client — the Gitea-only check degrades instead of
        // aborting on the OBS arm.
        let _lock = HOME_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _obs_lock = OBS_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = TestTempDir::new("try-obs-absent");
        let _config = guard_example_config(&dir);
        let _env = clear_obs_env();
        let http = UreqClient::new(Timeout::default()).unwrap();
        let debug = Debug::new(false, false);
        let client = try_obs_client_optional(&http, &debug, Some("example")).unwrap();
        assert!(client.is_none());
    }

    #[test]
    fn try_obs_client_strict_when_the_alias_has_no_credentials() {
        // The unscoped searches keep their strictness: a
        // flagged alias with no OBS credentials fails closed,
        // naming the alias variables, instead of building an
        // unauthenticated client.
        let _lock = HOME_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _obs_lock = OBS_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = TestTempDir::new("try-obs-strict");
        let _config = guard_example_config(&dir);
        let _env = clear_obs_env();
        let http = UreqClient::new(Timeout::default()).unwrap();
        let debug = Debug::new(false, false);
        let err = try_obs_client(&http, &debug, Some("example"))
            .err()
            .expect("a flagged alias with no OBS credentials fails closed");
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        assert!(
            err.context.contains("GEECTL_OBS_USERNAME_EXAMPLE"),
            "error names the alias variables: {}",
            err.context
        );
    }

    #[test]
    fn try_obs_client_absent_still_fails_on_malformed_alias_credentials() {
        // Missing is absent, malformed is an error: a half-set
        // alias pair fails closed even for the optional arm.
        let _lock = HOME_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _obs_lock = OBS_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = TestTempDir::new("try-obs-malformed");
        let _config = guard_example_config(&dir);
        let _env = clear_obs_env();
        let _user = RestoreVar::set("GEECTL_OBS_USERNAME_EXAMPLE", "alice");
        let http = UreqClient::new(Timeout::default()).unwrap();
        let debug = Debug::new(false, false);
        let err = try_obs_client_optional(&http, &debug, Some("example"))
            .err()
            .expect("a half-set alias pair fails closed");
        assert_eq!(err.kind(), ErrorKind::ConfigError);
    }

    #[test]
    fn try_obs_client_absent_builds_when_the_alias_has_credentials() {
        // A flagged alias that does carry OBS credentials still
        // builds its client for the optional arm.
        let _lock = HOME_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _obs_lock = OBS_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = TestTempDir::new("try-obs-pair");
        let _config = guard_example_config(&dir);
        let _env = clear_obs_env();
        let _user = RestoreVar::set("GEECTL_OBS_USERNAME_EXAMPLE", "alice");
        let _pass = RestoreVar::set("GEECTL_OBS_PASSWORD_EXAMPLE", "secret");
        let http = UreqClient::new(Timeout::default()).unwrap();
        let debug = Debug::new(false, false);
        let client = try_obs_client_optional(&http, &debug, Some("example")).unwrap();
        assert!(client.is_some());
    }

    /// Point the config lookup at a fake home holding one
    /// instance, `example` at `https://api.example.org`: the
    /// helper reads only the scratch config.
    fn guard_example_config(dir: &TestTempDir) -> (RestoreVar, RestoreVar) {
        // The home subdir below is published as process HOME:
        // retain the dir so a concurrent git child never reads
        // a deleted home.
        dir.keep();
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
    fn resolve_obs_without_any_credential_fails_closed() {
        // Nothing configured anywhere: the strict resolution fails
        // closed naming the plain variables, before any backend is
        // contacted.
        let _lock = HOME_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _obs_lock = OBS_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = TestTempDir::new("discards");
        let _config = guard_example_config(&dir);
        let _env = clear_obs_env();
        let err = resolve_obs(None).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        assert!(
            err.context.contains("no OBS credentials configured"),
            "{err}"
        );
    }

    #[test]
    fn resolve_obs_with_flagged_instance_and_nothing_configured_fails() {
        // A flagged alias with no credentials fails closed:
        // the strict resolution names the alias variables.
        let _lock = HOME_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _obs_lock = OBS_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = TestTempDir::new("strict");
        let _config = guard_example_config(&dir);
        let _env = clear_obs_env();
        let err = resolve_obs(Some("example")).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        assert!(
            err.context.contains("GEECTL_OBS_USERNAME_EXAMPLE"),
            "error names the alias variables: {}",
            err.context
        );
    }

    #[test]
    fn resolve_obs_with_something_configured_fails_closed() {
        // A plain variable set anywhere means the flagged alias's
        // absence is a misconfiguration: the strict failure
        // propagates.
        let _lock = HOME_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _obs_lock = OBS_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = TestTempDir::new("stays-strict");
        let _config = guard_example_config(&dir);
        let _env = clear_obs_env();
        let _plain_user = RestoreVar::set("GEECTL_OBS_USERNAME", "alice");
        let err = resolve_obs(Some("example")).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        assert!(
            err.context.contains("GEECTL_OBS_USERNAME_EXAMPLE"),
            "error names the alias variables: {}",
            err.context
        );
    }

    #[test]
    fn resolve_obs_resolves_the_flagged_alias_credentials() {
        // The flagged alias's own pair resolves.
        let _lock = HOME_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _obs_lock = OBS_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = TestTempDir::new("alias-pair");
        let _config = guard_example_config(&dir);
        let _env = clear_obs_env();
        let _user = RestoreVar::set("GEECTL_OBS_USERNAME_EXAMPLE", "alice");
        let _pass = RestoreVar::set("GEECTL_OBS_PASSWORD_EXAMPLE", "secret");
        let (base, credentials) = resolve_obs(Some("example")).unwrap();
        assert_eq!(base, "https://api.example.org");
        assert!(
            matches!(credentials, Credentials::Basic { ref username, .. } if username == "alice"),
            "{credentials:?}"
        );
    }

    #[test]
    fn resolve_production_obs_pins_the_base_and_plain_credentials() {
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
        let (base, credentials) = resolve_production_obs().unwrap();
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
    fn parse_backend_names_the_operation() {
        // One spelling table, one error shape: the operation the
        // backend was parsed for is named in the refusal.
        assert_eq!(
            parse_backend("obs", "pull-request backend").unwrap(),
            Arm::Obs
        );
        assert_eq!(
            parse_backend("gitea", "person-search backend").unwrap(),
            Arm::Gitea
        );
        let err = parse_backend("foo", "pull-request backend").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.to_string()
                .contains("unknown pull-request backend: \"foo\""),
            "{err}"
        );
        assert_eq!(Arm::Obs.as_str(), "obs");
        assert_eq!(Arm::Gitea.as_str(), "gitea");
    }

    #[test]
    fn resolve_gitea_without_any_token_fails_closed() {
        // Nothing configured anywhere: the strict resolution fails
        // closed naming the plain variables, before any backend is
        // contacted.
        let _lock = HOME_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _gitea_lock = GITEA_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = TestTempDir::new("gitea-plan-none");
        let _config = guard_example_config(&dir);
        let _env = clear_gitea_env();
        let err = resolve_gitea(None).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        assert!(
            err.to_string().contains("no Gitea token configured"),
            "{err}"
        );
    }

    #[test]
    fn resolve_gitea_with_something_configured_fails_closed() {
        // A plain token set anywhere means the flagged alias's
        // absence is a misconfiguration: the strict failure
        // propagates.
        let _lock = HOME_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _gitea_lock = GITEA_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = TestTempDir::new("gitea-stays-strict");
        let _config = guard_example_config(&dir);
        let _env = clear_gitea_env();
        let _plain_token = RestoreVar::set("GEECTL_GITEA_TOKEN", "secret");
        let err = resolve_gitea(Some("example")).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        assert!(
            err.to_string().contains("GEECTL_GITEA_TOKEN_EXAMPLE"),
            "{err}"
        );
    }

    #[test]
    fn resolve_gitea_with_flagged_instance_and_nothing_configured_fails() {
        // A flagged alias with no token fails closed.
        let _lock = HOME_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _gitea_lock = GITEA_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = TestTempDir::new("gitea-live-strict");
        let _config = guard_example_config(&dir);
        let _env = clear_gitea_env();
        let err = resolve_gitea(Some("example")).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        assert!(
            err.to_string().contains("GEECTL_GITEA_TOKEN_EXAMPLE"),
            "{err}"
        );
    }

    #[test]
    fn resolve_gitea_resolves_the_flagged_alias_token() {
        // The flagged alias's own token resolves.
        let _lock = HOME_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _gitea_lock = GITEA_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = TestTempDir::new("gitea-alias-token");
        let _config = guard_example_config(&dir);
        let _env = clear_gitea_env();
        let _token = RestoreVar::set("GEECTL_GITEA_TOKEN_EXAMPLE", "secret");
        let (base, _, credentials) = resolve_gitea(Some("example")).unwrap();
        assert_eq!(base, DEFAULT_GITEA_URL);
        assert!(
            matches!(credentials, Credentials::Bearer { ref token } if token == "secret"),
            "{credentials:?}"
        );
    }

    #[test]
    fn resolve_gitea_unknown_alias_fails_as_unknown_instance() {
        // An unknown alias fails as unknown-instance even when
        // nothing is configured: the alias is validated before
        // the resolution runs.
        let _lock = HOME_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _gitea_lock = GITEA_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = TestTempDir::new("gitea-unknown-alias");
        let _config = guard_example_config(&dir);
        let _env = clear_gitea_env();
        let err = resolve_gitea(Some("typo")).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(
            err.to_string().contains("unknown instance \"typo\""),
            "{err}"
        );
    }

    #[test]
    fn resolve_production_obs_without_credentials_fails_closed() {
        // Nothing configured anywhere: the pinned base still
        // resolves, but the credentials fail closed — the guards
        // never read production state without them.
        let _lock = HOME_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _obs_lock = OBS_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = TestTempDir::new("production-pin-none");
        let _config = guard_example_config(&dir);
        let _env = clear_obs_env();
        let err = resolve_production_obs().unwrap_err();
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        assert!(
            err.context.contains("no OBS credentials configured"),
            "{err}"
        );
    }
}
