//! XDG config file: endpoint URLs and the output-format default,
//! never credentials.
//!
//! The config file lives at `$XDG_CONFIG_HOME/geectl/config.toml`
//! (default `~/.config/geectl/config.toml`). It holds only the two
//! endpoint URLs (`obs_url`, `gitea_url`), the output-format
//! default (`format`, `json` or `text`), the named-instance
//! table (`[instances]`, alias → URL — see [`Config::instances`]),
//! and the changelog identity (`[identity]`, `name` / `email` —
//! see [`Identity`]).
//! Credentials are never
//! stored here: a key that looks like a credential is a refusal to
//! run, naming the key, the file, and the environment variable to use
//! instead. (This is the plaintext-fallback failure the design doc's
//! risk analysis names: a config file must never become a silent
//! credential store.)
//!
//! Writes go through [`secure_write`]: the file is created 0600 from
//! the first byte (unix), via a unique temp file with `O_EXCL`, fsync,
//! rename, then a directory fsync — the secure state is reached at
//! creation, not at a later chmod. There is no option to disable
//! certificate verification, anywhere: the HTTP client always
//! verifies, and no config key can change that.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;

use crate::auth::{
    Credentials, EnvObsAuth, GITEA_SSH_KEY_VAR, GITEA_TOKEN_FILE_VAR, GITEA_TOKEN_VAR,
    OBS_PASSWORD_FILE_VAR, OBS_PASSWORD_VAR, OBS_SSH_KEY_VAR, OBS_USERNAME_VAR,
    open_file_nonblocking, same_api_url, snapshot_env, url_for_alias,
};
use crate::error::{ErrorKind, GeectlError};
use crate::http::is_loopback_url;
use crate::url::{
    UrlBuilder, authority_has_userinfo, sanitize_authority_for_error, sanitize_url_for_error,
    url_has_credential_pair, url_has_nested_credential_url, url_text_has_userinfo,
};
use std::collections::HashMap;

/// Environment variable overriding the OBS endpoint URL.
pub const OBS_URL_VAR: &str = "GEECTL_OBS_URL";
/// Environment variable overriding the Gitea endpoint URL.
pub const GITEA_URL_VAR: &str = "GEECTL_GITEA_URL";
/// Environment variable overriding the output-format default.
pub const FORMAT_VAR: &str = "GEECTL_FORMAT";
/// Environment variable carrying the changelog identity's real
/// name (see [`Identity`]): the name a `.changes` header carries
/// when the config file sets no `[identity]`.
pub const VC_REALNAME_VAR: &str = "VC_REALNAME";
/// Environment variable carrying the changelog identity's email.
pub const VC_MAILADDR_VAR: &str = "VC_MAILADDR";

/// The built-in OBS endpoint (the OBS API, not the web UI).
pub const DEFAULT_OBS_URL: &str = "https://api.opensuse.org";
/// The built-in Gitea endpoint (src.opensuse.org serves its API at
/// the same host).
pub const DEFAULT_GITEA_URL: &str = "https://src.opensuse.org";

/// The effective (non-secret) configuration: endpoint URLs, the
/// output-format default, and the changelog identity. A field is
/// `None` when neither the
/// config file nor the environment set it; [`effective_config`]
/// fills in the built-in defaults. The `[build]` table carries
/// the local-build vertical's tunables; both are `None` when the
/// table is absent.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Config {
    pub obs_url: Option<String>,
    pub gitea_url: Option<String>,
    pub format: Option<String>,
    /// The changelog identity from the config file's `[identity]`
    /// section (`name` / `email`): the author a generated
    /// `.changes` entry header carries, unless `--author` says
    /// otherwise. `None` when the section is absent; see
    /// [`Identity`].
    pub identity: Option<Identity>,
    /// Named instances from the config file's `[instances]`
    /// table, sorted by alias: `(alias, url)` pairs, e.g.
    /// `example = "https://api.opensuse.org"`. The alias
    /// names the instance's credential variables
    /// (`GEECTL_OBS_APIKEY[_FILE]_<ALIAS>` or
    /// `GEECTL_OBS_USERNAME_<ALIAS>` and friends — see
    /// [`crate::auth::resolve_obs_for_url`] — and
    /// `GEECTL_GITEA_TOKEN[_FILE]_<ALIAS>` — see
    /// [`crate::auth::resolve_gitea_bearer_for_url`]); the table
    /// itself carries no secret, only the alias → URL mapping. The
    /// shape is backend-neutral (alias → URL, not OBS- or
    /// Gitea-specific). The first alias whose URL matches a call's
    /// URL (under [`crate::auth::same_api_url`]) wins. Two aliases
    /// for the same URL are refused at load (see
    /// [`as_instances_table`]).
    pub instances: Vec<(String, String)>,
    /// The local-build cache directory (`$XDG_CACHE_HOME/geectl/`
    /// by default). A relative path resolves against the current
    /// directory at use time; an empty value is refused.
    pub build_cache_dir: Option<String>,
    /// The local-build cache cap in GiB (20 by default). Zero is
    /// refused: a zero cap would evict everything at every build.
    pub build_cache_cap_gib: Option<u64>,
    /// Relabel local-build bind mounts for SELinux (`relabel=shared`
    /// / `:z`): unset means the host enforcing state — on when the
    /// host enforces SELinux, off otherwise. An explicit value wins
    /// either way. Relabeling changes the host paths' labels.
    pub build_selinux_relabel: Option<bool>,
    /// The repository base URL the local-build container's
    /// `repo-oss` is re-pointed at when repository metadata
    /// retrieval fails. `None` uses the official openSUSE CDN
    /// base URL, from which zypp derives its mirror selection;
    /// a configured value replaces that default wholesale.
    pub build_repo_oss_fallback_url: Option<String>,
    /// The supplied buildcrab binary a local build delivers
    /// into the container where self-exec cannot run (macOS,
    /// cross-arch), built from the pinned commit (see
    /// `buildcrab::BUILDCRAB_PINNED_SHA`). `None` self-executes
    /// the linked engine on Linux matching-arch hosts and
    /// acquires the pinned release binary elsewhere.
    pub build_buildcrab_binary: Option<String>,
    /// The canonical distro id a local build
    /// names in its request (e.g. `openSUSE:Factory`). Without
    /// one the distro derives from an `openSUSE:Factory` or
    /// `openSUSE:Leap:<release>` project; a project proving
    /// neither refuses rather than guessing.
    pub build_buildcrab_distro: Option<String>,
    /// The canonical distro release (e.g. `16.0` for
    /// `openSUSE:Leap`), when the distro carries one separately.
    pub build_buildcrab_distro_release: Option<String>,
}

/// The changelog identity: the name and email a `.changes` entry
/// header carries. It lives in the config file's `[identity]`
/// section (`name` / `email`), or comes from the `VC_REALNAME` /
/// `VC_MAILADDR` environment, the OBS account, or git — in that
/// order (see `crate::cli_changelog::resolve_changelog_identity`).
/// A source yields an identity only whole: a name without an
/// email (or the reverse) is a misconfiguration, never a
/// half-identity.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Identity {
    /// The real name, e.g. `Jane Packager`.
    pub name: String,
    /// The email address, e.g. `jane@example.com`.
    pub email: String,
}

impl Identity {
    /// The `Name <email>` author line for a `.changes` header.
    pub fn format(&self) -> String {
        format!("{} <{}>", self.name, self.email)
    }
}

/// Whether `name` / `email` form a usable identity: a non-empty
/// name, and an email address (an `@`, no whitespace) — the same
/// form `validate` changes-file-format demands of a header author.
pub(crate) fn identity_shape_ok(name: &str, email: &str) -> bool {
    !name.trim().is_empty()
        && !email.is_empty()
        && email.contains('@')
        && !email.contains(char::is_whitespace)
}

/// Build an identity from parts, refusing a misshapen one. The
/// error names the source, never the value.
fn check_identity_shape(name: &str, email: &str, source: &str) -> Result<(), GeectlError> {
    if !identity_shape_ok(name, email) {
        return Err(GeectlError::new(
            ErrorKind::ConfigError,
            format!("{source}: identity needs a non-empty name and an email address"),
        ));
    }
    Ok(())
}

/// The changelog identity from the environment: `VC_REALNAME` /
/// `VC_MAILADDR`, both or neither. One without the other is a
/// misconfiguration, not a half-identity: refuse, naming the
/// missing variable. `env` is a snapshot (see [`snapshot_env`]);
/// values are trimmed, and an empty value counts as unset.
pub(crate) fn identity_from_env_map(
    env: &HashMap<String, String>,
) -> Result<Option<Identity>, GeectlError> {
    let name = env
        .get(VC_REALNAME_VAR)
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty());
    let email = env
        .get(VC_MAILADDR_VAR)
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty());
    match (name, email) {
        (Some(name), Some(email)) => {
            check_identity_shape(&name, &email, "VC_REALNAME/VC_MAILADDR")?;
            Ok(Some(Identity { name, email }))
        }
        (Some(_), None) => Err(GeectlError::new(
            ErrorKind::ConfigError,
            format!("{VC_REALNAME_VAR} is set but {VC_MAILADDR_VAR} is not"),
        )),
        (None, Some(_)) => Err(GeectlError::new(
            ErrorKind::ConfigError,
            format!("{VC_MAILADDR_VAR} is set but {VC_REALNAME_VAR} is not"),
        )),
        (None, None) => Ok(None),
    }
}

/// Validate a `build.repo_oss_fallback_url` value: the same URL
/// discipline as an endpoint (https, or http only to loopback;
/// no userinfo, query, or fragment), normalized to the trailing
/// slash a repository base URL carries. The value is a base URL,
/// never a mirrorlist document: zypp derives mirror selection
/// from an official openSUSE base URL itself.
pub(crate) fn validate_repo_oss_fallback_url(
    text: &str,
    source: &str,
) -> Result<String, GeectlError> {
    let value = validate_endpoint_url(text, source)?;
    if value.ends_with('/') {
        Ok(value)
    } else {
        Ok(format!("{value}/"))
    }
}

/// The effective endpoints and output format, plus where each
/// value came from. The source is computed once, here, with the
/// values — callers must not re-derive it by re-reading the
/// environment (a second precedence copy drifts). The `[instances]`
/// table rides through unchanged: it has no environment override
/// and no source to report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectiveConfig {
    pub config: Config,
    pub obs_url_source: &'static str,
    pub gitea_url_source: &'static str,
    pub format_source: &'static str,
}

/// Read one endpoint URL from a snapshot (see [`snapshot_env`]):
/// `None` when unset or empty (after trimming). Non-UTF-8 values
/// are already refused by the snapshot, so this cannot fail.
fn env_url(env: &HashMap<String, String>, var: &str) -> Option<String> {
    env.get(var)
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

/// Validate an endpoint URL value (from the config file or the
/// environment): require `https://` with a host, reject userinfo
/// (`@` in the authority) and a `?` or `#` in the base. A userinfo
/// URL would carry a credential into the endpoint and echo it from
/// `config show`; a `?`/`#` breaks `UrlBuilder` joining. Returns
/// the trimmed, validated URL. `source` names the value in errors
/// (a config key or an env var) — never the value itself.
fn validate_endpoint_url(text: &str, source: &str) -> Result<String, GeectlError> {
    let text = text.trim();
    // Leading/trailing whitespace is trimmed above by design, but
    // whitespace or a control character inside the URL is never
    // legitimate — reject it explicitly rather than relying on the
    // URL parser to catch every shape.
    if text.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(GeectlError::new(
            ErrorKind::ConfigError,
            format!("{source}: endpoint URL must not contain whitespace or control characters"),
        ));
    }
    // Direct userinfo refuses before the nested check below:
    // the nested detector reads the authority itself as a
    // credentialed URL (`user:` scheme plus `@`), so a directly
    // credentialed endpoint would otherwise report the nested
    // refusal instead of this one. The authority ends at the first
    // `/`, `?`, or `#`; a `@` inside it is userinfo.
    {
        let after_scheme = text.split("://").nth(1).unwrap_or("");
        let authority_end = after_scheme
            .find(['/', '?', '#'])
            .unwrap_or(after_scheme.len());
        if authority_has_userinfo(&after_scheme[..authority_end]) {
            return Err(GeectlError::new(
                ErrorKind::ConfigError,
                format!("{source}: endpoint URL must not contain userinfo ('@')"),
            ));
        }
    }
    // The nested-credential refusal runs before the scheme/host
    // validation below, for BOTH branches: it inspects the raw
    // text, so an encoded nested credential behind a malformed
    // authority (one the URL parser rejects outright) still
    // reports the credential, not a generic parse failure - and
    // a query-bearing endpoint reports the nested refusal
    // instead of the query error.
    if url_has_nested_credential_url(text) {
        return Err(GeectlError::new(
            ErrorKind::ConfigError,
            format!("{source}: endpoint URL must not contain a nested credentialed URL"),
        ));
    }
    // An http endpoint is allowed only to a loopback host — the same
    // rule the transport guard enforces before any credential is sent
    // (see require_credentials_transport): cleartext is safe only on
    // loopback, never to a remote host. Anything else must be https.
    // is_loopback_url is reused verbatim, so its bracketed-host
    // hardening applies here too: `http://[::1]evil.com` is not
    // loopback and stays rejected.
    let http_loopback = text.starts_with("http://") && is_loopback_url(text);
    if http_loopback {
        // Same host check as UrlBuilder, minus the scheme rule.
        let after_scheme = &text["http://".len()..];
        let host_end = after_scheme
            .find(['/', '?', '#'])
            .unwrap_or(after_scheme.len());
        if after_scheme[..host_end].is_empty() {
            return Err(GeectlError::new(
                ErrorKind::ConfigError,
                format!("{source}: URL base must have a host"),
            ));
        }
    } else {
        UrlBuilder::new(text).map_err(|e| {
            GeectlError::new(ErrorKind::ConfigError, format!("{source}: {}", e.context))
        })?;
    }
    if text.contains('?') || text.contains('#') {
        return Err(GeectlError::new(
            ErrorKind::ConfigError,
            format!("{source}: endpoint URL must not contain '?' or '#'"),
        ));
    }
    Ok(text.to_string())
}

/// A `[build]` string value trimmed, refusing an empty one: a
/// hand-built Config must not smuggle an empty binary path or
/// distro name past the parse path.
fn trimmed_nonempty(value: &Option<String>, key: &str) -> Result<Option<String>, GeectlError> {
    match value {
        Some(text) => {
            let text = text.trim();
            if text.is_empty() {
                return Err(GeectlError::new(
                    ErrorKind::ConfigError,
                    format!("config file: '{key}' must not be empty"),
                ));
            }
            Ok(Some(text.to_string()))
        }
        None => Ok(None),
    }
}

/// The effective endpoints, output format, and local-build
/// cache settings: env vars (`GEECTL_OBS_URL` /
/// `GEECTL_GITEA_URL` / `GEECTL_FORMAT`) win over the config file,
/// which wins over the built-in defaults — for the endpoints and
/// the format. The `[build]` values have no env vars and no
/// built-in default in the effective config: they ride through
/// from the file config, or stay unset.
/// URLs only — never a secret. Values are revalidated here, not
/// trusted from the parse path: env values and hand-built configs
/// alike arrive unvalidated.
pub fn effective_config(config: &Config) -> Result<EffectiveConfig, GeectlError> {
    // One snapshot for the URLs and the format: the resolutions see
    // the same environment.
    let env = snapshot_env(&[OBS_URL_VAR, GITEA_URL_VAR, FORMAT_VAR])?;
    let resolve = |var: &str,
                   from_file: &Option<String>,
                   default: &str|
     -> Result<(String, &str), GeectlError> {
        if let Some(value) = env_url(&env, var) {
            let value = validate_endpoint_url(&value, var)?;
            return Ok((value, "environment"));
        }
        if let Some(value) = from_file {
            // Revalidated: a Config built without the parse path
            // must not slip through.
            let value = validate_endpoint_url(value, "config file")?;
            return Ok((value, "config"));
        }
        Ok((default.to_string(), "default"))
    };
    let (obs_url, obs_url_source) = resolve(OBS_URL_VAR, &config.obs_url, DEFAULT_OBS_URL)?;
    let (gitea_url, gitea_url_source) =
        resolve(GITEA_URL_VAR, &config.gitea_url, DEFAULT_GITEA_URL)?;
    let (format, format_source) = match env_url(&env, FORMAT_VAR) {
        Some(value) => (validate_format(&value, FORMAT_VAR)?, "environment"),
        None => match &config.format {
            // Same revalidation as the URLs above.
            Some(value) => (validate_format(value, "config file")?, "config"),
            None => ("json".to_string(), "default"),
        },
    };
    // Same revalidation as the URLs above: an empty dir or a
    // zero cap would reach the local-build vertical unvalidated.
    let build_cache_dir = match &config.build_cache_dir {
        Some(dir) => {
            let dir = dir.trim();
            if dir.is_empty() {
                return Err(GeectlError::new(
                    ErrorKind::ConfigError,
                    "config file: 'build.cache_dir' must not be empty",
                ));
            }
            Some(dir.to_string())
        }
        None => None,
    };
    let build_repo_oss_fallback_url = match &config.build_repo_oss_fallback_url {
        Some(url) => Some(validate_repo_oss_fallback_url(
            url,
            "config file: 'build.repo_oss_fallback_url'",
        )?),
        None => None,
    };
    let build_cache_cap_gib = match config.build_cache_cap_gib {
        Some(0) => {
            return Err(GeectlError::new(
                ErrorKind::ConfigError,
                "config file: 'build.cache_cap_gib' must be a positive integer",
            ));
        }
        cap => cap,
    };
    Ok(EffectiveConfig {
        config: Config {
            obs_url: Some(obs_url),
            gitea_url: Some(gitea_url),
            format: Some(format),
            instances: config.instances.clone(),
            identity: config.identity.clone(),
            build_cache_dir,
            build_cache_cap_gib,
            build_selinux_relabel: config.build_selinux_relabel,
            build_repo_oss_fallback_url,
            build_buildcrab_binary: trimmed_nonempty(
                &config.build_buildcrab_binary,
                "build.buildcrab_binary",
            )?,
            build_buildcrab_distro: trimmed_nonempty(
                &config.build_buildcrab_distro,
                "build.buildcrab_distro",
            )?,
            build_buildcrab_distro_release: trimmed_nonempty(
                &config.build_buildcrab_distro_release,
                "build.buildcrab_distro_release",
            )?,
        },
        obs_url_source,
        gitea_url_source,
        format_source,
    })
}

/// The OBS base URL for one call, honouring `--instance`: the
/// alias's URL when the flag names one (an unknown alias is a
/// `ConfigError` naming the known aliases), else the effective
/// OBS URL — environment, then config file, then the built-in
/// default.
pub fn obs_base_url(instance: Option<&str>, file_config: &Config) -> Result<String, GeectlError> {
    match instance {
        Some(alias) => Ok(url_for_alias(&file_config.instances, alias)?.to_string()),
        None => {
            let effective = effective_config(file_config)?;
            Ok(effective
                .config
                .obs_url
                .unwrap_or_else(|| DEFAULT_OBS_URL.to_string()))
        }
    }
}

/// The effective Gitea URL — environment, then config file, then
/// the built-in default. It takes no instance: the flag selects the
/// account, never the host, so the alias's URL — the OBS host in
/// the dual-host world — must never become the Gitea base.
pub fn gitea_base_url(file_config: &Config) -> Result<String, GeectlError> {
    let effective = effective_config(file_config)?;
    Ok(effective
        .config
        .gitea_url
        .unwrap_or_else(|| DEFAULT_GITEA_URL.to_string()))
}

/// The OBS base URL and credentials for one call, honouring
/// `--instance`: the URL from the flag or the effective
/// config, and the credentials from the one mode-independent
/// resolver (see [`crate::auth::resolve_for_call`]).
pub fn obs_endpoint(
    instance: Option<&str>,
    file_config: &Config,
) -> Result<(String, Credentials), GeectlError> {
    let base = obs_base_url(instance, file_config)?;
    let default_url = obs_base_url(None, file_config)?;
    let credentials =
        EnvObsAuth::credentials_for_call(&base, &default_url, instance, &file_config.instances)?;
    Ok((base, credentials))
}

/// Validate an output-format value (from the config file or the
/// environment): `json` or `text`, exactly. A format value is not a
/// secret, so the error names the value — the user typed it, and the
/// fix is to spell it right. `source` names where the value came
/// from (an env var or the config file).
pub(crate) fn validate_format(value: &str, source: &str) -> Result<String, GeectlError> {
    let value = value.trim();
    match value {
        "json" | "text" => Ok(value.to_string()),
        _ => Err(GeectlError::new(
            ErrorKind::ConfigError,
            format!("{source}: invalid output format {value:?}; expected \"json\" or \"text\""),
        )),
    }
}

/// The two candidate config paths: the XDG one (only when
/// `XDG_CONFIG_HOME` is set and absolute — a relative value is
/// ignored per the XDG spec) and the `~/.config` default (only when
/// `HOME` is absolute — a relative HOME would make a CWD-relative
/// config path). On Windows, `USERPROFILE` stands in for `HOME`.
fn candidate_paths(
    xdg_config_home: Option<&str>,
    home: Option<&str>,
) -> (Option<PathBuf>, Option<PathBuf>) {
    let xdg = xdg_config_home
        .filter(|p| Path::new(p).is_absolute())
        .map(|p| PathBuf::from(p).join("geectl").join("config.toml"));
    let default = home.filter(|p| Path::new(p).is_absolute()).map(|h| {
        PathBuf::from(h)
            .join(".config")
            .join("geectl")
            .join("config.toml")
    });
    (xdg, default)
}

/// The home directory for path resolution: `HOME`, except on
/// Windows, where Git Bash sets `HOME` to a POSIX-style path
/// (`/c/Users/u`) that is not a Windows-absolute path — there
/// `HOME` counts only when absolute, and `USERPROFILE` is the
/// fallback.
pub(crate) fn home_dir<'a>(home: Option<&'a str>, userprofile: Option<&'a str>) -> Option<&'a str> {
    #[cfg(windows)]
    {
        home.filter(|h| Path::new(*h).is_absolute()).or(userprofile)
    }
    #[cfg(not(windows))]
    {
        let _ = userprofile;
        home
    }
}

/// Resolve the config file path from the environment. The XDG path
/// wins when set; if both candidates exist and differ, that is an
/// error — two live config files with one answer is a
/// misconfiguration, and silently picking one would hide it. A
/// missing file is not an error: `load_config` treats it as empty.
pub fn config_path() -> Result<PathBuf, GeectlError> {
    let env = snapshot_env(&[
        "XDG_CONFIG_HOME",
        "HOME",
        #[cfg(windows)]
        "USERPROFILE",
    ])?;
    let xdg = env.get("XDG_CONFIG_HOME").map(String::as_str);
    let home = home_dir(
        env.get("HOME").map(String::as_str),
        env.get("USERPROFILE").map(String::as_str),
    );
    let (xdg_path, default_path) = candidate_paths(xdg, home);
    let xdg_exists = xdg_path.as_ref().is_some_and(|p| p.exists());
    let default_exists = default_path.as_ref().is_some_and(|p| p.exists());
    resolve_config_path(xdg, home, xdg_exists, default_exists)
}

/// Pure path resolution, for tests: given the environment values and
/// whether each candidate file exists, pick the config path.
pub fn resolve_config_path(
    xdg_config_home: Option<&str>,
    home: Option<&str>,
    xdg_file_exists: bool,
    default_file_exists: bool,
) -> Result<PathBuf, GeectlError> {
    let (xdg_path, default_path) = candidate_paths(xdg_config_home, home);
    if let (Some(x), Some(d)) = (&xdg_path, &default_path)
        && x != d
        && xdg_file_exists
        && default_file_exists
    {
        return Err(GeectlError::new(
            ErrorKind::ConfigError,
            format!(
                "two geectl config files found ({} and {}); remove one",
                x.display(),
                d.display()
            ),
        ));
    }
    if let Some(x) = xdg_path {
        return Ok(x);
    }
    if let Some(d) = default_path {
        return Ok(d);
    }
    Err(GeectlError::new(
        ErrorKind::ConfigError,
        "cannot locate a config directory: set XDG_CONFIG_HOME or HOME",
    ))
}

/// Load the config file if it exists; a missing file is an empty
/// config, not an error.
pub fn load_config() -> Result<Config, GeectlError> {
    let path = config_path()?;
    load_config_at(&path)
}

/// Load the config for a local-only read, one candidate file at a
/// time: each existing candidate is tried on its own, so a malformed
/// file never discards a valid sibling — the valid one governs, and
/// when neither can be read the empty config governs instead (the
/// caller falls back on it). Two readable files is still the
/// two-configs error: with both live there is no single answer, and
/// silently picking one would hide it.
pub(crate) fn load_config_lenient() -> Result<Config, GeectlError> {
    let env = snapshot_env(&[
        "XDG_CONFIG_HOME",
        "HOME",
        #[cfg(windows)]
        "USERPROFILE",
    ])?;
    let xdg = env.get("XDG_CONFIG_HOME").map(String::as_str);
    let home = home_dir(
        env.get("HOME").map(String::as_str),
        env.get("USERPROFILE").map(String::as_str),
    );
    let (xdg_path, default_path) = candidate_paths(xdg, home);
    let mut candidates: Vec<PathBuf> = [xdg_path, default_path].into_iter().flatten().collect();
    candidates.dedup();
    let mut parsed = Vec::new();
    for path in &candidates {
        if path.exists()
            && let Ok(config) = load_config_at(path)
        {
            parsed.push(config);
        }
    }
    match parsed.len() {
        0 => Ok(Config::default()),
        1 => Ok(parsed.pop().unwrap()),
        _ => match resolve_config_path(xdg, home, true, true) {
            // Both files exist and differ here, so this errors with
            // the two-configs message; the Ok arm is unreachable.
            Err(error) => Err(error),
            Ok(_) => Ok(parsed.pop().unwrap()),
        },
    }
}

/// Load the config file at `path` (a missing file is an empty config).
/// The file must be a regular file: a FIFO or device at the path is
/// refused, not read. The largest config file accepted (64 KiB, the
/// same cap as secret files). A config is two URL lines; anything
/// larger is a misconfiguration, not a config.
pub const MAX_CONFIG_FILE_BYTES: usize = 64 * 1024;

pub fn load_config_at(path: &Path) -> Result<Config, GeectlError> {
    use std::io::Read;
    // The open is non-blocking on unix (see `open_file_nonblocking`
    // in auth.rs), so a FIFO at the path cannot block the open; the
    // regular-file check below refuses it before any byte is read.
    let file = match open_file_nonblocking(path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Config::default()),
        Err(e) => {
            return Err(GeectlError::new(
                ErrorKind::ConfigError,
                format!("{}: cannot read config: {e}", path.display()),
            ));
        }
    };
    match file.metadata() {
        Ok(meta) if meta.is_file() => {}
        Ok(_) => {
            return Err(GeectlError::new(
                ErrorKind::ConfigError,
                format!("{}: not a regular file", path.display()),
            ));
        }
        Err(e) => {
            return Err(GeectlError::new(
                ErrorKind::ConfigError,
                format!("{}: cannot read config: {e}", path.display()),
            ));
        }
    }
    // Read at most MAX + 1 bytes, so a file that grows while being
    // read is still capped.
    let mut bytes = Vec::new();
    if let Err(e) = file
        .take((MAX_CONFIG_FILE_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
    {
        return Err(GeectlError::new(
            ErrorKind::ConfigError,
            format!("{}: cannot read config: {e}", path.display()),
        ));
    }
    if bytes.len() > MAX_CONFIG_FILE_BYTES {
        return Err(GeectlError::new(
            ErrorKind::ConfigError,
            format!(
                "{}: config exceeds {MAX_CONFIG_FILE_BYTES} bytes",
                path.display()
            ),
        ));
    }
    let text = String::from_utf8(bytes).map_err(|_| {
        GeectlError::new(
            ErrorKind::ConfigError,
            format!("{}: config is not valid UTF-8", path.display()),
        )
    })?;
    parse_config(&text, path)
}

/// The (1-based) line and column of a byte offset in `text`, for
/// a parse error position. No content is included — only the
/// position.
fn toml_position(text: &str, offset: usize) -> String {
    let before = text.get(..offset).unwrap_or(text);
    let line = before.matches('\n').count() + 1;
    let col = before.len() - before.rfind('\n').map(|i| i + 1).unwrap_or(0) + 1;
    format!(" at line {line}, column {col}")
}

/// Parse config TOML. Only `obs_url` / `gitea_url` / `format` /
/// `instances` / `identity` / `build` are recognised; anything
/// else is an error (a typo
/// must not silently do nothing), and a credential-shaped key
/// anywhere in the file is a refusal to run. URL values must be
/// `https://` with a host — validated here, at load time, not at
/// the first request. The `format` value must be `json` or `text`.
/// The `[instances]` table maps an alias to an endpoint URL (see
/// [`as_instances_table`]).
pub fn parse_config(text: &str, path: &Path) -> Result<Config, GeectlError> {
    let table: toml::Table = text.parse().map_err(|e: toml::de::Error| {
        // The parser error embeds the offending line, which could be
        // a mistyped credential pasted into the config. Report the
        // path and the position only — never the parser snippet.
        let position = e
            .span()
            .map(|span| toml_position(text, span.start))
            .unwrap_or_default();
        GeectlError::new(
            ErrorKind::ConfigError,
            format!("{}: invalid TOML{position}", path.display()),
        )
    })?;
    check_no_credentials(&table, path)?;
    for key in table.keys() {
        if key != "obs_url"
            && key != "gitea_url"
            && key != "format"
            && key != "instances"
            && key != "identity"
            && key != "build"
        {
            return Err(GeectlError::new(
                ErrorKind::ConfigError,
                format!("{}: unknown config key '{key}'", path.display()),
            ));
        }
    }
    let mut config = Config::default();
    if let Some(value) = table.get("obs_url") {
        config.obs_url = Some(as_url_string(value, "obs_url", path)?);
    }
    if let Some(value) = table.get("gitea_url") {
        config.gitea_url = Some(as_url_string(value, "gitea_url", path)?);
    }
    if let Some(value) = table.get("format") {
        config.format = Some(as_format_string(value, "format", path)?);
    }
    if let Some(value) = table.get("instances") {
        config.instances = as_instances_table(value, path)?;
    }
    if let Some(value) = table.get("identity") {
        let identity = value.as_table().ok_or_else(|| {
            GeectlError::new(
                ErrorKind::ConfigError,
                format!("{}: 'identity' must be a table", path.display()),
            )
        })?;
        for key in identity.keys() {
            if key != "name" && key != "email" {
                return Err(GeectlError::new(
                    ErrorKind::ConfigError,
                    format!("{}: unknown config key 'identity.{key}'", path.display()),
                ));
            }
        }
        let name = match identity.get("name") {
            Some(value) => Some(as_identity_string(value, "identity.name", path)?),
            None => None,
        };
        let email = match identity.get("email") {
            Some(value) => Some(as_identity_string(value, "identity.email", path)?),
            None => None,
        };
        match (name, email) {
            (Some(name), Some(email)) => {
                check_identity_shape(&name, &email, &format!("{}: '[identity]'", path.display()))?;
                config.identity = Some(Identity { name, email });
            }
            (Some(_), None) => {
                return Err(GeectlError::new(
                    ErrorKind::ConfigError,
                    format!(
                        "{}: '[identity]' needs both 'name' and 'email' (missing 'email')",
                        path.display()
                    ),
                ));
            }
            (None, Some(_)) => {
                return Err(GeectlError::new(
                    ErrorKind::ConfigError,
                    format!(
                        "{}: '[identity]' needs both 'name' and 'email' (missing 'name')",
                        path.display()
                    ),
                ));
            }
            (None, None) => {}
        }
    }
    if let Some(value) = table.get("build") {
        let build = value.as_table().ok_or_else(|| {
            GeectlError::new(
                ErrorKind::ConfigError,
                format!("{}: 'build' must be a table", path.display()),
            )
        })?;
        for key in build.keys() {
            if key != "cache_dir"
                && key != "cache_cap_gib"
                && key != "selinux_relabel"
                && key != "repo_oss_fallback_url"
                && key != "buildcrab_binary"
                && key != "buildcrab_distro"
                && key != "buildcrab_distro_release"
            {
                return Err(GeectlError::new(
                    ErrorKind::ConfigError,
                    format!("{}: unknown config key 'build.{key}'", path.display()),
                ));
            }
        }
        if let Some(value) = build.get("cache_dir") {
            let text = value.as_str().ok_or_else(|| {
                GeectlError::new(
                    ErrorKind::ConfigError,
                    format!("{}: 'build.cache_dir' must be a string", path.display()),
                )
            })?;
            let text = text.trim();
            if text.is_empty() {
                return Err(GeectlError::new(
                    ErrorKind::ConfigError,
                    format!("{}: 'build.cache_dir' must not be empty", path.display()),
                ));
            }
            config.build_cache_dir = Some(text.to_string());
        }
        if let Some(value) = build.get("cache_cap_gib") {
            let cap = value.as_integer().ok_or_else(|| {
                GeectlError::new(
                    ErrorKind::ConfigError,
                    format!(
                        "{}: 'build.cache_cap_gib' must be a positive integer",
                        path.display()
                    ),
                )
            })?;
            if cap <= 0 {
                return Err(GeectlError::new(
                    ErrorKind::ConfigError,
                    format!(
                        "{}: 'build.cache_cap_gib' must be a positive integer",
                        path.display()
                    ),
                ));
            }
            config.build_cache_cap_gib = Some(cap as u64);
        }
        if let Some(value) = build.get("selinux_relabel") {
            let relabel = value.as_bool().ok_or_else(|| {
                GeectlError::new(
                    ErrorKind::ConfigError,
                    format!(
                        "{}: 'build.selinux_relabel' must be a boolean",
                        path.display()
                    ),
                )
            })?;
            config.build_selinux_relabel = Some(relabel);
        }
        if let Some(value) = build.get("repo_oss_fallback_url") {
            let text = value.as_str().ok_or_else(|| {
                GeectlError::new(
                    ErrorKind::ConfigError,
                    format!(
                        "{}: 'build.repo_oss_fallback_url' must be a string",
                        path.display()
                    ),
                )
            })?;
            config.build_repo_oss_fallback_url = Some(validate_repo_oss_fallback_url(
                text,
                &format!("{}: 'build.repo_oss_fallback_url'", path.display()),
            )?);
        }
        for (key, slot) in [
            ("buildcrab_binary", &mut config.build_buildcrab_binary),
            ("buildcrab_distro", &mut config.build_buildcrab_distro),
            (
                "buildcrab_distro_release",
                &mut config.build_buildcrab_distro_release,
            ),
        ] {
            if let Some(value) = build.get(key) {
                let text = value.as_str().ok_or_else(|| {
                    GeectlError::new(
                        ErrorKind::ConfigError,
                        format!("{}: 'build.{key}' must be a string", path.display()),
                    )
                })?;
                let text = text.trim();
                if text.is_empty() {
                    return Err(GeectlError::new(
                        ErrorKind::ConfigError,
                        format!("{}: 'build.{key}' must not be empty", path.display()),
                    ));
                }
                *slot = Some(text.to_string());
            }
        }
    }
    Ok(config)
}

/// A format value must be a string and a valid output format (see
/// [`validate_format`]).
fn as_format_string(value: &toml::Value, key: &str, path: &Path) -> Result<String, GeectlError> {
    let text = value.as_str().ok_or_else(|| {
        GeectlError::new(
            ErrorKind::ConfigError,
            format!("{}: '{key}' must be a string", path.display()),
        )
    })?;
    validate_format(text, &format!("{}: '{key}'", path.display()))
}

/// An identity value must be a non-empty string (trimmed): a
/// blank name or email is a misconfiguration, not an absent one.
fn as_identity_string(value: &toml::Value, key: &str, path: &Path) -> Result<String, GeectlError> {
    let text = value.as_str().ok_or_else(|| {
        GeectlError::new(
            ErrorKind::ConfigError,
            format!("{}: '{key}' must be a string", path.display()),
        )
    })?;
    let text = text.trim();
    if text.is_empty() {
        return Err(GeectlError::new(
            ErrorKind::ConfigError,
            format!("{}: '{key}' must not be empty", path.display()),
        ));
    }
    Ok(text.to_string())
}

/// A URL value must be a string and a usable `https://` endpoint
/// (see [`validate_endpoint_url`]).
fn as_url_string(value: &toml::Value, key: &str, path: &Path) -> Result<String, GeectlError> {
    let text = value.as_str().ok_or_else(|| {
        GeectlError::new(
            ErrorKind::ConfigError,
            format!("{}: '{key}' must be a string", path.display()),
        )
    })?;
    validate_endpoint_url(text, &format!("{}: '{key}'", path.display()))
}

/// The `[instances]` table: alias → endpoint URL. The value must
/// be a table of strings and each alias like an env-var segment
/// (see [`validate_alias`]) — those are load errors. The URL
/// itself is not validated here, with one exception: a URL
/// carrying userinfo (`@` in the authority — a credential in the
/// URL) is refused at load. It can never resolve, and the raw
/// string would otherwise echo in full through the merged
/// results render (see [`crate::obs::InstanceBuildResults`]),
/// leaking the credential; tolerance for genuinely malformed
/// shapes is untouched. A malformed URL loads fine and fails
/// only when that instance is read, so one bad entry never
/// blocks the other instances from loading (a malformed entry
/// matches nothing under [`crate::auth::same_api_url`], and the
/// merged results read records the failure for that instance
/// alone). Only the scheme, host and effective port identify the
/// instance — a path in the URL is ignored by matching (see
/// [`crate::auth::same_api_url`]). The pairs come back sorted by
/// alias, so alias matching (see [`crate::auth::alias_for_url`])
/// is deterministic regardless of the file's key order.
fn as_instances_table(
    value: &toml::Value,
    path: &Path,
) -> Result<Vec<(String, String)>, GeectlError> {
    let table = value.as_table().ok_or_else(|| {
        GeectlError::new(
            ErrorKind::ConfigError,
            format!("{}: 'instances' must be a table", path.display()),
        )
    })?;
    let mut seen_upper: HashMap<String, String> = HashMap::new();
    let mut instances = Vec::new();
    for (alias, url) in table {
        validate_alias(alias, &mut seen_upper, path)?;
        // The value must be a string, but the URL is not
        // validated here: a malformed URL loads fine and fails
        // only when that instance is read, so one bad entry
        // never blocks the other instances from loading.
        let text = url.as_str().ok_or_else(|| {
            GeectlError::new(
                ErrorKind::ConfigError,
                format!("{}: '[instances] {alias}' must be a string", path.display()),
            )
        })?;
        let text = text.trim().to_string();
        // One shape is refused at load, not tolerated: userinfo
        // (`@` in the authority — a credential in the URL). It
        // can never resolve, and the loaded string would echo in
        // full through the merged results render. The URL itself
        // is never echoed here: the part before the `@` is a
        // credential. The check covers every authority-like
        // position, not just `scheme://authority`: a
        // scheme-relative `//` authority, and — when the authority
        // is empty — the first path segment
        // (`https:///user:pass@host`); see
        // [`crate::url::url_text_has_userinfo`].
        if url_text_has_userinfo(&text) {
            return Err(GeectlError::new(
                ErrorKind::ConfigError,
                format!(
                    "{}: '[instances] {alias}' URL must not contain userinfo ('@')",
                    path.display()
                ),
            ));
        }
        // The same refusal for a credential in the query or
        // fragment (`?token=...`, `#token=...`): the loaded
        // string would echo in full through the merged results
        // render, the same leak class as the userinfo refusal
        // above. The name check is
        // decode-aware (`%74oken` counts); a non-credential
        // name (`?next=bar`) still loads. The URL itself is
        // never echoed here: the value after the `=` is a
        // credential. The write path already refuses any `?`
        // or `#` via `validate_endpoint_url`, so the file-load
        // path was the hole.
        if url_has_credential_pair(&text) {
            return Err(GeectlError::new(
                ErrorKind::ConfigError,
                format!(
                    "{}: '[instances] {alias}' URL must not contain a credential in its query or fragment",
                    path.display()
                ),
            ));
        }
        // The same refusal for a credentialed URL nested inside a
        // value (`?next=https%3A%2F%2Fevil%2F%3Ftoken%3DMARKER`):
        // the name check above only sees the
        // outer name, so a non-credential name still loads — and
        // the render prints the loaded string verbatim, so the
        // nested credential echoes with it. The check covers the
        // authority, every query/fragment pair value, and every
        // `/`-separated segment after the authority (see
        // [`crate::url::url_has_nested_credential_url`]); a nested
        // URL with no credential (`?next=https://example.org/x`)
        // still loads. The URL itself is never echoed here.
        if url_has_nested_credential_url(&text) {
            return Err(GeectlError::new(
                ErrorKind::ConfigError,
                format!(
                    "{}: '[instances] {alias}' URL must not contain a nested credentialed URL",
                    path.display()
                ),
            ));
        }
        instances.push((alias.clone(), text));
    }
    instances.sort();
    // Two aliases for the same URL name the same instance twice:
    // resolution could only ever use the first one's variables,
    // so the duplicate is refused at load like the case
    // collision — name each instance once. A malformed URL
    // matches nothing under `same_api_url`, so it never
    // collides: the comparison failure is a non-match, not a
    // load failure.
    for (index, (alias, url)) in instances.iter().enumerate() {
        for (other_alias, other_url) in &instances[index + 1..] {
            if same_api_url(url, other_url).unwrap_or(false) {
                return Err(GeectlError::new(
                    ErrorKind::ConfigError,
                    format!(
                        "{}: instance aliases {alias:?} and {other_alias:?} name the same URL ({url}); name each instance once",
                        path.display()
                    ),
                ));
            }
        }
    }
    Ok(instances)
}

/// Validate one instance alias: non-empty, ASCII alphanumeric plus
/// underscore only — the alias becomes an env-var segment
/// (`GEECTL_OBS_USERNAME_<ALIAS>` / `GEECTL_GITEA_TOKEN_<ALIAS>`,
/// uppercased), so anything else cannot name a variable. Two
/// aliases that differ only by case name the same variables and
/// are refused too, as is a `file_`-prefixed pair (`server` beside
/// `file_server`): one alias's `*_FILE_<ALIAS>` secret-file
/// variable is the other's secret variable. `file` is reserved:
/// it would collide with the plain `*_FILE` variables (see
/// below). `seen_upper` maps each accepted alias's uppercased
/// form to the alias as written, for the collision messages. A
/// bad alias is a `ConfigError` at load time naming the alias.
fn validate_alias(
    alias: &str,
    seen_upper: &mut HashMap<String, String>,
    path: &Path,
) -> Result<(), GeectlError> {
    if alias.is_empty() || !alias.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return Err(GeectlError::new(
            ErrorKind::ConfigError,
            format!(
                "{}: invalid instance alias {alias:?}; aliases must be ASCII alphanumeric plus underscore",
                path.display()
            ),
        ));
    }
    // `file` is reserved: `GEECTL_GITEA_TOKEN_<ALIAS>` with
    // `<ALIAS>` = `FILE` is `GEECTL_GITEA_TOKEN_FILE` — the plain
    // file variable — so one variable would mean two things
    // depending on which URL is called (the same holds for the
    // OBS password and API-key pairs). The `_FILE_<ALIAS>` form
    // can never equal a plain variable, and an empty alias is
    // refused above; the pair collision below is the other
    // shape.
    if alias.eq_ignore_ascii_case("file") {
        return Err(GeectlError::new(
            ErrorKind::ConfigError,
            format!(
                "{}: instance alias {alias:?} is reserved; 'file' would collide with the plain GEECTL_GITEA_TOKEN_FILE / GEECTL_OBS_PASSWORD_FILE variables",
                path.display()
            ),
        ));
    }
    let upper = alias.to_ascii_uppercase();
    // A `file_`-prefixed pair collides across aliases:
    // `server` reads its secret file from
    // `GEECTL_GITEA_TOKEN_FILE_SERVER`, and `file_server`
    // reads its token itself from that same variable (the OBS
    // password and API-key pairs collide the same way). One
    // variable would be both a secret and a file path, and a
    // failed file read would echo the secret as the path.
    // Either alias alone is fine; the pair is refused.
    let paired = match upper.strip_prefix("FILE_") {
        Some(base) => seen_upper.get(base),
        None => seen_upper.get(&format!("FILE_{upper}")),
    };
    if let Some(other) = paired {
        return Err(GeectlError::new(
            ErrorKind::ConfigError,
            format!(
                "{}: instance aliases {alias:?} and {other:?} collide in credential variables: one alias's secret-file variable (e.g. GEECTL_GITEA_TOKEN_FILE_<ALIAS>) is the other's secret variable; rename one alias",
                path.display()
            ),
        ));
    }
    if seen_upper.insert(upper, alias.to_string()).is_some() {
        return Err(GeectlError::new(
            ErrorKind::ConfigError,
            format!(
                "{}: instance alias {alias:?} collides with another alias after uppercasing; aliases must differ after uppercasing",
                path.display()
            ),
        ));
    }
    Ok(())
}

/// Credential-shaped keys, refused anywhere in the config file: an
/// exact match, or a key ending in `_<name>` — so `api_key`,
/// `obs_password` and `gitea_token` all match. The match is
/// case-insensitive and normalizes separators and case: `api-key`,
/// `apiKey`, `APIKey`, `TOKEN`, and plurals like `tokens` all count.
const CREDENTIAL_KEYS: &[&str] = &[
    "password",
    "passwd",
    "pass",
    "passphrase",
    "token",
    "api_key",
    "apikey",
    "secret",
    "credentials",
    "credential",
    "bearer_token",
    "access_token",
    "private_key",
    "client_secret",
];

/// Split a camelCase key into `_`-separated lowercase words:
/// a hump starts a new word when the previous character is lowercase
/// or a digit (`apiKey` -> `api_key`), or when an uppercase run is
/// followed by a lowercase letter — the last capital of the run
/// starts the next word (`APIKey` -> `api_key`). A single pass that
/// inserts `_` before every uppercase letter would mangle all-caps
/// keys (`TOKEN` -> `t_o_k_e_n`), so the flat case-insensitive
/// match in [`is_credential_key`] runs first and this is only the
/// second stage.
fn split_camel_case(key: &str) -> String {
    let chars: Vec<char> = key.chars().collect();
    let mut out = String::with_capacity(key.len());
    for (i, &c) in chars.iter().enumerate() {
        if c == '-' {
            out.push('_');
        } else if c.is_uppercase() {
            if i > 0 {
                let prev = chars[i - 1];
                let next_is_lower = chars.get(i + 1).is_some_and(|n| n.is_lowercase());
                if prev.is_lowercase()
                    || prev.is_ascii_digit()
                    || (prev.is_uppercase() && next_is_lower)
                {
                    out.push('_');
                }
            }
            out.push(c.to_ascii_lowercase());
        } else {
            out.push(c);
        }
    }
    out
}

fn matches_credential_key(normalized: &str) -> bool {
    // Also try the singular, for the plural forms (`tokens`,
    // `passwords`).
    let singular = normalized.strip_suffix('s').unwrap_or(normalized);
    CREDENTIAL_KEYS.iter().any(|name| {
        normalized == *name
            || normalized.ends_with(&format!("_{name}"))
            || singular == *name
            || singular.ends_with(&format!("_{name}"))
    })
}

fn is_credential_key(key: &str) -> bool {
    // Stage 1: case-insensitive, hyphen-insensitive — the original
    // rule (`TOKEN`, `Api_Key`), extended to hyphens (`api-key`).
    let flat = key.to_ascii_lowercase().replace('-', "_");
    if matches_credential_key(&flat) {
        return true;
    }
    // Stage 2: camelCase humps become separators (`apiKey` ->
    // `api_key`, `APIKey` -> `api_key`).
    let split = split_camel_case(key);
    split != flat && matches_credential_key(&split)
}

/// Recursively refuse credential-shaped keys anywhere in the table
/// (nested tables and tables inside arrays included). The error names
/// the key, the file, and the environment variable to use instead —
/// never the value. The `[instances]` table is exempt: its keys are
/// aliases, not config keys, so an alias like `my_token` is valid
/// there even though `token` is a credential-shaped key.
fn check_no_credentials(table: &toml::Table, path: &Path) -> Result<(), GeectlError> {
    for (key, value) in table {
        if is_credential_key(key) {
            return Err(GeectlError::new(
                ErrorKind::ConfigError,
                format!(
                    "{}: credential-shaped key '{key}' is not allowed in the config file; pass credentials via {} instead",
                    path.display(),
                    credential_env_hint(key),
                ),
            ));
        }
        match value {
            // The `[instances]` table's keys are aliases, not
            // config keys, so the refusal does not apply below it.
            toml::Value::Table(inner) if key != "instances" => check_no_credentials(inner, path)?,
            toml::Value::Table(_) => {}
            toml::Value::Array(items) => {
                for item in items {
                    if let toml::Value::Table(inner) = item {
                        check_no_credentials(inner, path)?;
                    }
                }
            }
            _ => {}
        }
    }
    Ok(())
}

/// Which environment variable to use for a refused key, by name.
/// The hint is approximate (a bare `token` is most likely Gitea's,
/// a bare `password` most likely OBS's); the exact variable is the
/// caller's to confirm.
fn credential_env_hint(key: &str) -> String {
    let key = key.to_ascii_lowercase();
    if key.contains("private_key") || key.contains("ssh") {
        if key.contains("obs") {
            return format!("{OBS_USERNAME_VAR} + {OBS_SSH_KEY_VAR}");
        }
        return GITEA_SSH_KEY_VAR.to_string();
    }
    if key.contains("gitea") {
        return format!("{GITEA_TOKEN_VAR} (or {GITEA_TOKEN_FILE_VAR})");
    }
    if key.contains("obs") {
        return format!(
            "{OBS_USERNAME_VAR} + {OBS_SSH_KEY_VAR} (preferred), or {OBS_USERNAME_VAR} + {OBS_PASSWORD_VAR} (or {OBS_PASSWORD_FILE_VAR}) as a Basic fallback only"
        );
    }
    if key.contains("token") || key.contains("api_key") || key.contains("apikey") {
        return format!("{GITEA_TOKEN_VAR} (or {GITEA_TOKEN_FILE_VAR})");
    }
    if key.contains("password") || key.contains("passwd") || key.contains("pass") {
        return format!(
            "{OBS_USERNAME_VAR} + {OBS_SSH_KEY_VAR} (preferred), or {OBS_USERNAME_VAR} + {OBS_PASSWORD_VAR} (or {OBS_PASSWORD_FILE_VAR}) as a Basic fallback only"
        );
    }
    format!("the {OBS_USERNAME_VAR} / {GITEA_TOKEN_VAR} environment variables")
}

/// The template `config init` writes: endpoints, the output-format
/// default, and named instances, with the credential rule spelled
/// out in a comment.
pub const CONFIG_TEMPLATE: &str = r#"# geectl configuration — endpoint URLs, the output-format default, named instances, and the changelog identity.
#
# Credentials are NEVER stored here. Pass them via the environment
# (or mounted secret files):
#   OBS:   GEECTL_OBS_USERNAME + GEECTL_OBS_SSH_KEY
#          (SSH Signature, preferred; for api.opensuse.org
#          register the public key in SUSE ID at id.suse.com,
#          Settings → Credentials → Keys, not on the OBS
#          profile). GEECTL_OBS_USERNAME + GEECTL_OBS_PASSWORD
#          (or GEECTL_OBS_PASSWORD_FILE) is a Basic fallback
#          only, never beside the SSH key.
#          GEECTL_OBS_APIKEY[_FILE] (Bearer) works only on
#          instances supporting it; api.opensuse.org rejects
#          Bearer (OBS tokens are trigger-scoped only).
#   Gitea: GEECTL_GITEA_TOKEN (or GEECTL_GITEA_TOKEN_FILE)
#          GEECTL_GITEA_SSH_KEY for git operations over SSH
#          (or GEECTL_GITEA_SSH_KEY_<ALIAS> for one instance)
# A credential-shaped key in this file is a refusal to run.
# A second instance gets one line in [instances] (alias → URL) and
# its own variables, with the alias uppercased:
#   [instances]
#   myinstance = "https://gitea.example.org"
#   GEECTL_GITEA_TOKEN_MYINSTANCE (or GEECTL_GITEA_TOKEN_FILE_MYINSTANCE)
# 'file' is reserved as an alias (it would collide with the plain
# GEECTL_GITEA_TOKEN_FILE variable), and a 'file_'-prefixed alias
# cannot sit beside its base alias ('server' + 'file_server'
# would share credential variables).
obs_url = "https://api.opensuse.org"
gitea_url = "https://src.opensuse.org"
# The output format default: "json" (default) or "text". The
# --format flag wins over it, and GEECTL_FORMAT wins over this key.
# format = "json"
#
# The changelog identity: the name and email `.changes` entries
# carry in their header. Without it, `changelog generate` falls
# back to VC_REALNAME/VC_MAILADDR, the OBS account, then git.
# [identity]
# name = "Jane Packager"
# email = "jane@example.com"
#
# Local builds (one podman vertical) keep their cache under
# $XDG_CACHE_HOME/geectl/ by default, capped at 20 GiB. Uncomment
# to override:
# [build]
# cache_dir = "/srv/geectl-cache"
# cache_cap_gib = 20
# repo_oss_fallback_url = "https://cdn.opensuse.org/tumbleweed/repo/oss/"
# Buildcrab is the only local-build engine; these name the
# pinned binary to deliver into the container and the canonical
# distro target its request carries:
# buildcrab_binary = "/usr/local/bin/buildcrab"
# buildcrab_distro = "openSUSE:Factory"
# buildcrab_distro_release = "16.0"
"#;

/// Refuse when anything already sits at `path`, when the path
/// cannot be stat'ed at all, or when the directory the live
/// write would create the file in is not writable. Only
/// `NotFound` means absent: a parent-as-file (`ENOTDIR`), a
/// permission wall (`EACCES`), or a symlink loop (`ELOOP`) must
/// refuse with the stat error named, never read as absent — a
/// dry-run plan built on that reading would promise a create
/// the live write cannot perform. `symlink_metadata`, not
/// `exists`, so a dangling symlink at `path` also refuses
/// instead of slipping past to the write. The writability
/// probe writes nothing: the live write creates any missing
/// parent chain, so the nearest existing ancestor of the
/// parent must be a writable, searchable directory; a missing
/// component that is really a dangling symlink refuses instead
/// of probing past it.
pub(crate) fn ensure_config_absent(path: &Path) -> Result<(), GeectlError> {
    match path.symlink_metadata() {
        Ok(_) => {
            return Err(GeectlError::new(
                ErrorKind::ConfigError,
                format!(
                    "{} already exists; refusing to overwrite it",
                    path.display()
                ),
            ));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(GeectlError::new(
                ErrorKind::ConfigError,
                format!(
                    "{}: cannot check whether the config file exists: {e}",
                    path.display()
                ),
            ));
        }
    }
    ensure_parent_writable(path)
}

/// The no-write writability probe behind
/// [`ensure_config_absent`]: walk from the parent directory up
/// to the nearest existing ancestor and require it to be a
/// directory this process can write and search. Anything the
/// probe cannot judge — a stat error other than `NotFound`, a
/// dangling symlink in the missing chain, a non-directory
/// ancestor — refuses, so the dry-run plan never promises a
/// create on an unproven parent.
pub(crate) fn ensure_parent_writable(path: &Path) -> Result<(), GeectlError> {
    let parent = parent_dir(path).ok_or_else(|| {
        GeectlError::new(
            ErrorKind::ConfigError,
            format!("{}: no parent directory", path.display()),
        )
    })?;
    for ancestor in parent.ancestors() {
        // A relative parent's chain ends at the empty path,
        // which names the current directory.
        let ancestor = if ancestor.as_os_str().is_empty() {
            Path::new(".")
        } else {
            ancestor
        };
        match fs::metadata(ancestor) {
            Ok(metadata) => {
                // A `..` in the missing suffix resolves only
                // after the live write creates the missing
                // components, and can land outside the probed
                // ancestor: the lexical walk cannot judge where
                // the create would really go, so it refuses
                // instead of promising on the wrong directory.
                // strip_prefix fails only for the relative
                // chain's '.' ancestor; a '..' anywhere in a
                // relative parent past a missing component is
                // judged the same way.
                let suffix = parent.strip_prefix(ancestor).unwrap_or(parent);
                if suffix
                    .components()
                    .any(|c| c == std::path::Component::ParentDir)
                    && parent != ancestor
                {
                    return Err(GeectlError::new(
                        ErrorKind::ConfigError,
                        format!(
                            "{}: parent path contains '..' through a missing directory; cannot judge where the config file would be created",
                            path.display()
                        ),
                    ));
                }
                if !metadata.is_dir() {
                    return Err(GeectlError::new(
                        ErrorKind::ConfigError,
                        format!(
                            "{}: {} is not a directory; cannot create the config file there",
                            path.display(),
                            ancestor.display()
                        ),
                    ));
                }
                return check_dir_writable(path, ancestor, &metadata);
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // Missing, or a dangling symlink: the link itself
                // stats fine while its target does not, and the
                // live directory creation refuses on it.
                if ancestor.symlink_metadata().is_ok() {
                    return Err(GeectlError::new(
                        ErrorKind::ConfigError,
                        format!(
                            "{}: {} is a dangling symlink; cannot create the config file there",
                            path.display(),
                            ancestor.display()
                        ),
                    ));
                }
            }
            Err(e) => {
                return Err(GeectlError::new(
                    ErrorKind::ConfigError,
                    format!(
                        "{}: cannot check whether {} is writable: {e}",
                        path.display(),
                        ancestor.display()
                    ),
                ));
            }
        }
    }
    Err(GeectlError::new(
        ErrorKind::ConfigError,
        format!(
            "{}: no existing parent directory; cannot create the config file there",
            path.display()
        ),
    ))
}

/// Require `dir` to be writable and searchable by this process
/// without writing anything. On unix that is `access(2)` with
/// `W_OK | X_OK` through `rustix` (the crate forbids
/// `unsafe_code`, so no direct libc call), which judges the
/// real credentials, ACLs, and a read-only mount — the
/// permission bits alone would promise a create on a read-only
/// filesystem. Elsewhere there is no safe probe: a Windows
/// directory's readonly attribute does not block creating a
/// file inside it, and ACLs are not judged here, so the plan
/// makes no writability promise either way and the live write
/// is the judge.
fn check_dir_writable(path: &Path, dir: &Path, metadata: &fs::Metadata) -> Result<(), GeectlError> {
    #[cfg(unix)]
    {
        let _ = metadata;
        rustix::fs::access(
            dir,
            rustix::fs::Access::WRITE_OK | rustix::fs::Access::EXEC_OK,
        )
        .map_err(|e| {
            GeectlError::new(
                ErrorKind::ConfigError,
                format!("{}: {} is not writable: {e}", path.display(), dir.display()),
            )
        })
    }
    #[cfg(not(unix))]
    {
        let _ = (path, dir, metadata);
        Ok(())
    }
}

/// Write the template to `path`, refusing if the file already exists
/// (never clobber a user's config).
pub fn write_config_template(path: &Path) -> Result<(), GeectlError> {
    ensure_config_absent(path)?;
    // The absence check is the clear error for the common case;
    // the hard link inside `secure_write_new` is the atomic guarantee
    // against a concurrent creator in between.
    secure_write_new(path, CONFIG_TEMPLATE.as_bytes())
}

/// Create a unique temp file next to `path`, write `contents`
/// into it (0600 from the first byte on unix, `O_EXCL`), and
/// fsync it. Returns the temp path; on failure the temp file is
/// removed. The caller publishes it (rename or hard link) and
/// fsyncs the directory. A killed process never leaves a
/// world-readable file behind, and a pre-planted path at a
/// guessed temp name is never followed: creation is exclusive
/// and a collision retries under a fresh name. The parent
/// directory must already exist; [`write_secure_temp`] creates
/// it for the config-shaped callers.
fn write_unique_temp(path: &Path, contents: &[u8]) -> std::io::Result<PathBuf> {
    write_unique_temp_with_candidates(contents, std::iter::repeat_with(|| unique_tmp_path(path)))
}

/// [`write_unique_temp`] over an explicit candidate source:
/// production passes fresh [`unique_tmp_path`] names, tests pass
/// a planted first candidate so the collision retry itself is
/// exercised. At most ten candidates are tried.
fn write_unique_temp_with_candidates(
    contents: &[u8],
    candidates: impl Iterator<Item = PathBuf>,
) -> std::io::Result<PathBuf> {
    let mut last_error: Option<std::io::Error> = None;
    for tmp in candidates.take(10) {
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        options.mode(0o600);
        match options.open(&tmp) {
            Ok(mut file) => {
                if let Err(e) = file.write_all(contents).and_then(|()| file.sync_all()) {
                    let _ = fs::remove_file(&tmp);
                    return Err(e);
                }
                drop(file);
                return Ok(tmp);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                last_error = Some(e);
                continue;
            }
            Err(e) => return Err(e),
        }
    }
    Err(last_error.unwrap_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "all temp file names collided",
        )
    }))
}

/// [`write_unique_temp`] for the config-shaped callers: the
/// parent directory is created 0700 (unix) when missing, and
/// failures read as config errors naming the destination.
fn write_secure_temp(path: &Path, contents: &[u8]) -> Result<PathBuf, GeectlError> {
    let parent = parent_dir(path).ok_or_else(|| {
        GeectlError::new(
            ErrorKind::ConfigError,
            format!("{}: no parent directory", path.display()),
        )
    })?;
    ensure_dir_0700(parent)?;
    write_unique_temp(path, contents).map_err(|e| {
        GeectlError::new(
            ErrorKind::ConfigError,
            format!("{}: cannot create a secure temp file: {e}", path.display()),
        )
    })
}

/// Write bytes to `path` atomically, preserving the destination's
/// permissions: a unique temp file in the same directory
/// (`O_EXCL`, 0600 from the first byte on unix), fsynced, given
/// the existing destination's mode when there is one (a fresh
/// destination keeps 0600), renamed into place, and the
/// directory fsynced so the rename itself is durable. The
/// rename replaces the destination itself — a symlink at the
/// destination is replaced, never followed — and a pre-planted
/// symlink at a guessed temp name is never written through. A
/// failed write removes the temp file. The parent directory
/// must already exist. Callers map the `io::Error` into their
/// own error kind and wording; [`secure_write`] is the
/// config-shaped form (forced 0600, parent created).
pub(crate) fn atomic_write_preserving_mode(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    atomic_write_preserving_mode_with_candidates(
        path,
        contents,
        std::iter::repeat_with(|| unique_tmp_path(path)),
    )
}

/// [`atomic_write_preserving_mode`] over an explicit temp
/// candidate source; see [`write_unique_temp_with_candidates`].
fn atomic_write_preserving_mode_with_candidates(
    path: &Path,
    contents: &[u8],
    candidates: impl Iterator<Item = PathBuf>,
) -> std::io::Result<()> {
    let existing = fs::metadata(path).ok().map(|m| m.permissions());
    let tmp = write_unique_temp_with_candidates(contents, candidates)?;
    let publish = (|| -> std::io::Result<()> {
        if let Some(permissions) = existing {
            fs::set_permissions(&tmp, permissions)?;
        }
        fs::rename(&tmp, path)
    })();
    if let Err(e) = publish {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    fsync_parent_dir(path);
    Ok(())
}

/// Fsync the directory containing `path`, so a publish into it is
/// durable. A failure to open or fsync the directory is ignored:
/// the file itself is already fsynced, and a directory fsync
/// failure must not fail the write.
fn fsync_parent_dir(path: &Path) {
    if let Some(parent) = parent_dir(path)
        && let Ok(dir) = fs::File::open(parent)
    {
        let _ = dir.sync_all();
    }
}

/// The directory containing `path`: a bare relative filename's
/// parent is the empty path, which names the current directory
/// — opening or creating `""` fails, so it reads as `"."` here
/// and the directory fsync / creation never silently skips or
/// refuses a bare relative destination. `None` only for a path
/// with no parent at all (the root).
fn parent_dir(path: &Path) -> Option<&Path> {
    match path.parent() {
        Some(parent) if parent.as_os_str().is_empty() => Some(Path::new(".")),
        parent => parent,
    }
}

/// Write bytes to a file atomically and securely: the file is created
/// 0600 from the first byte (unix), via a unique temp file in the
/// same directory (`O_EXCL`, random suffix), fsynced, renamed into
/// place, and the directory fsynced. The temp file gets the same 0600
/// mode, and a failed write removes it — a killed process never
/// leaves a world-readable file behind. A rename overwrites an
/// existing destination; for create-new semantics see
/// [`secure_write_new`].
pub fn secure_write(path: &Path, contents: &[u8]) -> Result<(), GeectlError> {
    let tmp = write_secure_temp(path, contents)?;
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(io_error(path, e));
    }
    fsync_parent_dir(path);
    Ok(())
}

/// Write bytes atomically and securely, refusing if the destination
/// already exists. Same 0600-from-first-byte, temp+fsync flow as
/// [`secure_write`], but the final publish is a hard link (which
/// fails when the destination exists) instead of a rename (which
/// would overwrite it). The link is atomic: two concurrent creators
/// cannot both succeed, so `config init` never clobbers a config
/// another process just created.
pub fn secure_write_new(path: &Path, contents: &[u8]) -> Result<(), GeectlError> {
    let tmp = write_secure_temp(path, contents)?;
    match fs::hard_link(&tmp, path) {
        Ok(()) => {
            let _ = fs::remove_file(&tmp);
            fsync_parent_dir(path);
            Ok(())
        }
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            if e.kind() == std::io::ErrorKind::AlreadyExists {
                return Err(GeectlError::new(
                    ErrorKind::ConfigError,
                    format!(
                        "{} already exists; refusing to overwrite it",
                        path.display()
                    ),
                ));
            }
            Err(io_error(path, e))
        }
    }
}

fn io_error(path: &Path, err: std::io::Error) -> GeectlError {
    GeectlError::new(ErrorKind::ConfigError, format!("{}: {err}", path.display()))
}

/// Create the directory (and parents) with 0700 on unix when it does
/// not exist. An existing directory is left alone — its mode is the
/// user's to manage, and the file inside is 0600 regardless.
pub(crate) fn ensure_dir_0700(dir: &Path) -> Result<(), GeectlError> {
    if dir.exists() {
        return Ok(());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|e| io_error(dir, e))?;
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(dir).map_err(|e| io_error(dir, e))?;
    }
    Ok(())
}

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// A unique temp path in the same directory as `path`: dot-prefixed
/// (hidden), with the pid, a nanosecond timestamp, and a counter.
/// Uniqueness is a belt-and-braces measure — `O_EXCL` in
/// [`secure_write`] is what makes a pre-existing path fail instead of
/// being followed.
fn unique_tmp_path(path: &Path) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let n = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "config".to_string());
    path.with_file_name(format!(".{name}.tmp-{pid}-{nanos}-{n}"))
}

/// The outcome of adding an instance to the config file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddInstance {
    /// A new `[instances]` entry was written.
    Added,
    /// The alias already named the same URL; the file is untouched.
    AlreadyPresent,
    /// The alias existed with a different URL and `force` replaced it.
    Replaced,
}

/// Check whether an instance can be added: the alias and URL pass the
/// same validation the loader applies (including the
/// `file_`-prefixed pair collision against the aliases already
/// configured), the alias does not already name another URL
/// (unless `force`), and no other alias already names this URL
/// (the loader refuses two aliases for one URL). Returns what a
/// write would do. No file is touched.
pub fn check_add_instance(
    path: &Path,
    alias: &str,
    url: &str,
    force: bool,
) -> Result<AddInstance, GeectlError> {
    let mut outcomes = check_add_instances(path, &[(alias, url)], force)?;
    Ok(outcomes.pop().unwrap_or(AddInstance::AlreadyPresent))
}

/// Check a whole run of instance additions before any of them is
/// written: each addition is judged against the config file plus
/// every earlier addition in the run, applied to a simulated
/// instance table. Checking each addition against the file alone
/// lets a planned-vs-planned collision through — a `server` +
/// `file_server` pair in one multi-import both plan as added, and
/// the live run writes the first before refusing the second, a
/// partial write. The batch plan refuses the pair (and every
/// other planned-vs-planned collision: same alias, same URL)
/// before the first write lands. A plan that would write also
/// probes parent writability (see [`ensure_parent_writable`]):
/// an import planned into a read-only directory refuses at
/// plan time, dry-run and live alike, while an
/// already-present-only plan writes nothing and still plans.
/// The plan also simulates each
/// splice against the file text and re-parses it: a table the
/// splice cannot edit (inline or dotted `[instances]`, an entry
/// that is not a plain line, a header-shaped line inside a
/// multiline string) refuses at plan time instead of after an
/// earlier addition in the run has already written. Returns
/// what each write would do, in order. No file is touched.
pub fn check_add_instances(
    path: &Path,
    additions: &[(&str, &str)],
    force: bool,
) -> Result<Vec<AddInstance>, GeectlError> {
    let mut simulated = load_config_at(path)?.instances;
    let mut simulated_text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(io_error(path, e)),
    };
    let mut outcomes = Vec::with_capacity(additions.len());
    for (alias, url) in additions {
        let (outcome, url) = check_add_instance_against(path, &simulated, alias, url, force)?;
        if outcome != AddInstance::AlreadyPresent {
            let new_text = splice_instance(
                &simulated_text,
                alias,
                &url,
                outcome == AddInstance::Replaced,
                path,
            )?;
            let parsed = parse_config(&new_text, path)?;
            // The splice is line-shaped: a header-shaped line
            // inside a multiline string takes the entry into the
            // string, where it parses clean and names no
            // instance. The plan only passes when the resulting
            // table actually carries this alias at this URL.
            let landed = parsed.instances.iter().any(|(a, u)| {
                a.eq_ignore_ascii_case(alias) && same_api_url(u, &url).unwrap_or(false)
            });
            if !landed {
                return Err(GeectlError::new(
                    ErrorKind::ConfigError,
                    format!(
                        "{}: cannot add '[instances] {alias}': the entry does not land in the [instances] table; rewrite the table as a plain [instances] section and retry",
                        path.display()
                    ),
                ));
            }
            simulated = parsed.instances;
            simulated_text = new_text;
        }
        outcomes.push(outcome);
    }
    if outcomes
        .iter()
        .any(|outcome| *outcome != AddInstance::AlreadyPresent)
    {
        ensure_parent_writable(path)?;
    }
    Ok(outcomes)
}

/// One addition judged against a given instance table: the file's
/// table, or the simulated table a batch plan has built up.
/// Returns the outcome and the validated URL.
fn check_add_instance_against(
    path: &Path,
    current: &[(String, String)],
    alias: &str,
    url: &str,
    force: bool,
) -> Result<(AddInstance, String), GeectlError> {
    let mut seen_upper = HashMap::new();
    validate_alias(alias, &mut seen_upper, path)?;
    let url = validate_endpoint_url(url, &format!("{}: '[instances] {alias}'", path.display()))?;
    // The pair collision is against the aliases already
    // configured: adding `file_server` beside `server` (or the
    // reverse) splices a file the loader refuses, so the plan
    // fails here. The alias itself is excluded: replacing or
    // re-adding it is judged below, not as a collision with
    // itself.
    let mut seen_upper: HashMap<String, String> = current
        .iter()
        .filter(|(a, _)| !a.eq_ignore_ascii_case(alias))
        .map(|(a, _)| (a.to_ascii_uppercase(), a.clone()))
        .collect();
    validate_alias(alias, &mut seen_upper, path)?;
    if let Some((_, existing_url)) = current.iter().find(|(a, _)| a.eq_ignore_ascii_case(alias)) {
        if same_api_url(existing_url, &url).unwrap_or(false) {
            return Ok((AddInstance::AlreadyPresent, url));
        }
        if !force {
            return Err(GeectlError::new(
                ErrorKind::ConfigError,
                format!(
                    "{}: instance alias {alias:?} already names {existing_url}; pass --force to replace it",
                    path.display()
                ),
            ));
        }
        // A forced replace still cannot take a URL another alias
        // already names: the spliced file would carry two aliases
        // for one URL, and the loader refuses that — so the plan
        // fails here, before any write in the run lands.
        if let Some((other, _)) = current
            .iter()
            .find(|(a, u)| !a.eq_ignore_ascii_case(alias) && same_api_url(u, &url).unwrap_or(false))
        {
            return Err(GeectlError::new(
                ErrorKind::ConfigError,
                format!(
                    "{}: instance alias {other:?} already names {url}; use that alias instead of replacing {alias:?}",
                    path.display()
                ),
            ));
        }
        return Ok((AddInstance::Replaced, url));
    }
    if let Some((other, _)) = current
        .iter()
        .find(|(a, u)| !a.eq_ignore_ascii_case(alias) && same_api_url(u, &url).unwrap_or(false))
    {
        return Err(GeectlError::new(
            ErrorKind::ConfigError,
            format!(
                "{}: instance alias {other:?} already names {url}; use that alias instead of adding {alias:?}",
                path.display()
            ),
        ));
    }
    Ok((AddInstance::Added, url))
}

/// Add an instance to the config file's `[instances]` table: the
/// alias to URL mapping only, never a credential. The existing file
/// is validated through the loader first, so a malformed config
/// fails closed instead of gaining a spliced entry; the spliced text
/// is validated through the loader again before the atomic write, so
/// a splice bug never lands in the file. The rest of the file is
/// preserved apart from the inserted (or replaced) line — comments
/// and key order survive. A missing file gains a minimal
/// `[instances]` section only; endpoint lines are never invented.
pub fn add_instance(
    path: &Path,
    alias: &str,
    url: &str,
    force: bool,
) -> Result<AddInstance, GeectlError> {
    let outcome = check_add_instance(path, alias, url, force)?;
    if outcome == AddInstance::AlreadyPresent {
        return Ok(outcome);
    }
    let url = validate_endpoint_url(url, &format!("{}: '[instances] {alias}'", path.display()))?;
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(io_error(path, e)),
    };
    let new_text = splice_instance(&text, alias, &url, outcome == AddInstance::Replaced, path)?;
    // Validate the spliced text before writing: a splice bug must
    // fail here, never land in the file.
    parse_config(&new_text, path)?;
    secure_write(path, new_text.as_bytes())?;
    Ok(outcome)
}

/// Sanitize a raw alias into the form [`validate_alias`]
/// accepts: lowercased, every character outside ASCII
/// alphanumerics as `_`, edge underscores trimmed. A value that
/// sanitizes to nothing (only separators) names no alias.
pub(crate) fn sanitize_alias(value: &str) -> String {
    let alias: String = value
        .to_ascii_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    alias.trim_matches('_').to_string()
}

/// Derive an instance alias from an endpoint URL: the host,
/// sanitized like [`sanitize_alias`], so the alias is valid under
/// [`validate_alias`] and names the env-var segment
/// (`GEECTL_OBS_USERNAME_<ALIAS>`). A URL with no host is an error
/// naming the URL.
pub fn alias_from_url(url: &str) -> Result<String, GeectlError> {
    let after_scheme = url.split("://").nth(1).unwrap_or(url);
    // Userinfo is not the host: a credentialed apiurl
    // (`https://user:pass@host`) must derive its alias from the
    // host alone, or the password lands in the alias — and from
    // there in the payload, the env-var names, and the config.
    // Userinfo ends at the LAST `@` (RFC 3986), as in the
    // sanitizers, so a password containing `@` strips fully.
    let authority =
        sanitize_authority_for_error(after_scheme.split(['/', '?', '#']).next().unwrap_or(""));
    let host = if let Some(rest) = authority.strip_prefix('[') {
        // Bracketed host (IPv6): up to the closing bracket.
        rest.split(']').next().unwrap_or("")
    } else {
        // Strip a trailing `:port` (a port is all digits after the
        // last colon).
        match authority.rfind(':') {
            Some(i)
                if !authority[i + 1..].is_empty()
                    && authority[i + 1..].chars().all(|c| c.is_ascii_digit()) =>
            {
                &authority[..i]
            }
            _ => authority,
        }
    };
    let alias = sanitize_alias(host);
    if alias.is_empty() {
        return Err(GeectlError::new(
            ErrorKind::ConfigError,
            format!(
                "cannot derive an instance alias from {:?}; pass --alias",
                sanitize_url_for_error(url)
            ),
        ));
    }
    Ok(alias)
}

/// Splice one `[instances]` entry into config TOML text: insert
/// `alias = "url"` after the `[instances]` header, replace the
/// alias's line when `replace`, or append a new `[instances]`
/// section when the table is absent. The entry value is TOML-escaped
/// through the `toml` crate, never interpolated raw. An `[instances]`
/// entry written inline or with dotted keys (no section header) is
/// refused with a clear error: appending a section there would
/// duplicate the table, so the file needs the section form first.
fn splice_instance(
    text: &str,
    alias: &str,
    url: &str,
    replace: bool,
    path: &Path,
) -> Result<String, GeectlError> {
    let entry = format!("{alias} = {}", toml::Value::String(url.to_string()));
    let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
    // Find the `[instances]` header: a line whose bracketed name is
    // `instances` (quotes stripped). A comment line never matches:
    // it does not start with `[`.
    let header = lines.iter().position(|line| {
        let trimmed = line.trim_start();
        if !trimmed.starts_with('[') {
            return false;
        }
        let Some(rest) = trimmed.strip_prefix('[') else {
            return false;
        };
        let Some(inner) = rest.split(']').next() else {
            return false;
        };
        let name = inner.trim().trim_matches(|c| c == '"' || c == '\'');
        name == "instances"
    });
    match header {
        Some(h) => {
            // The section runs to the next header line or EOF.
            let end = lines[h + 1..]
                .iter()
                .position(|line| line.trim_start().starts_with('['))
                .map(|i| h + 1 + i)
                .unwrap_or(lines.len());
            if replace {
                let entry_line = lines[h + 1..end].iter().position(|line| {
                    entry_key(line).is_some_and(|key| key.eq_ignore_ascii_case(alias))
                });
                let Some(i) = entry_line else {
                    return Err(GeectlError::new(
                        ErrorKind::ConfigError,
                        format!(
                            "{}: cannot replace '[instances] {alias}': the entry is not a plain line in the section",
                            path.display()
                        ),
                    ));
                };
                lines[h + 1 + i] = entry;
            } else {
                lines.insert(h + 1, entry);
            }
        }
        None => {
            // No section header: the table must be absent entirely —
            // an inline or dotted `[instances]` would duplicate the
            // table if a section were appended.
            if !text.trim().is_empty() {
                let parsed = parse_config(text, path)?;
                if !parsed.instances.is_empty() {
                    return Err(GeectlError::new(
                        ErrorKind::ConfigError,
                        format!(
                            "{}: the '[instances]' table is written inline or with dotted keys; rewrite it as an [instances] section and retry",
                            path.display()
                        ),
                    ));
                }
                if !text.ends_with('\n') {
                    lines.push(String::new());
                }
                lines.push(String::new());
            }
            lines.push("[instances]".to_string());
            lines.push(entry);
        }
    }
    let mut out = lines.join("\n");
    out.push('\n');
    Ok(out)
}

/// The key of an `[instances]` entry line (`alias = "url"`, quotes
/// stripped), or `None` for a comment, blank, or header line.
fn entry_key(line: &str) -> Option<String> {
    let trimmed = line.trim_start();
    if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('[') {
        return None;
    }
    let before_eq = trimmed.split('=').next()?;
    let key = before_eq.trim();
    if key.is_empty() {
        return None;
    }
    let key = key.trim_matches(|c| c == '"' || c == '\'');
    Some(key.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::obs::test_support::pin_effective_env_unset;

    fn config_path() -> PathBuf {
        PathBuf::from("/x/geectl/config.toml")
    }

    /// Absolute fake homes for the path-resolution tests: unix
    /// paths on unix, drive-letter paths on Windows — a bare
    /// `/home/u` is not absolute on Windows.
    #[cfg(unix)]
    const TEST_HOME: &str = "/home/u";
    #[cfg(windows)]
    const TEST_HOME: &str = r"C:\Users\u";
    #[cfg(unix)]
    const TEST_XDG: &str = "/xdg";
    #[cfg(windows)]
    const TEST_XDG: &str = r"C:\xdg";

    fn home_config_path() -> PathBuf {
        PathBuf::from(TEST_HOME)
            .join(".config")
            .join("geectl")
            .join("config.toml")
    }

    fn xdg_config_path() -> PathBuf {
        PathBuf::from(TEST_XDG).join("geectl").join("config.toml")
    }

    #[test]
    fn home_dir_selection() {
        // An absolute HOME always wins.
        #[cfg(unix)]
        {
            assert_eq!(home_dir(Some("/home/u"), Some("/other")), Some("/home/u"));
            assert_eq!(home_dir(None, Some("/other")), None);
            assert_eq!(
                home_dir(Some("relative/home"), Some("/other")),
                Some("relative/home")
            );
        }
        #[cfg(windows)]
        {
            assert_eq!(
                home_dir(Some(r"C:\Users\u"), Some(r"C:\Other")),
                Some(r"C:\Users\u")
            );
            assert_eq!(home_dir(None, Some(r"C:\Users\u")), Some(r"C:\Users\u"));
            // A POSIX-style HOME (Git Bash) is not Windows-absolute,
            // so USERPROFILE wins.
            assert_eq!(
                home_dir(Some("/c/Users/u"), Some(r"C:\Users\u")),
                Some(r"C:\Users\u")
            );
            assert_eq!(home_dir(None, None), None);
        }
    }

    #[test]
    fn xdg_path_wins_when_set() {
        assert_eq!(
            resolve_config_path(Some(TEST_XDG), Some(TEST_HOME), false, false).unwrap(),
            xdg_config_path()
        );
    }

    #[test]
    fn default_path_when_xdg_unset() {
        assert_eq!(
            resolve_config_path(None, Some(TEST_HOME), false, false).unwrap(),
            home_config_path()
        );
    }

    #[test]
    fn relative_xdg_is_ignored() {
        // A relative XDG_CONFIG_HOME is invalid per the XDG spec.
        assert_eq!(
            resolve_config_path(Some("relative/xdg"), Some(TEST_HOME), false, false).unwrap(),
            home_config_path()
        );
    }

    #[test]
    fn two_existing_files_are_an_error() {
        let err = resolve_config_path(Some(TEST_XDG), Some(TEST_HOME), true, true).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(
            err.context
                .contains(&xdg_config_path().display().to_string())
        );
        assert!(
            err.context
                .contains(&home_config_path().display().to_string())
        );
    }

    #[test]
    fn one_existing_file_is_not_ambiguous() {
        // Only the default exists: the XDG path still wins (it is the
        // location), and the default file is simply not the config.
        assert_eq!(
            resolve_config_path(Some(TEST_XDG), Some(TEST_HOME), false, true).unwrap(),
            xdg_config_path()
        );
        assert_eq!(
            resolve_config_path(Some(TEST_XDG), Some(TEST_HOME), true, false).unwrap(),
            xdg_config_path()
        );
    }

    #[test]
    fn no_home_is_an_error() {
        let err = resolve_config_path(None, None, false, false).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
    }

    #[test]
    fn valid_config_parses() {
        let config = parse_config(
            "obs_url = \"https://api.opensuse.org\"\ngitea_url = \"https://src.opensuse.org\"\n",
            &config_path(),
        )
        .unwrap();
        assert_eq!(config.obs_url.as_deref(), Some("https://api.opensuse.org"));
        assert_eq!(
            config.gitea_url.as_deref(),
            Some("https://src.opensuse.org")
        );
    }

    #[test]
    fn instances_table_parses_sorted_by_alias() {
        let config = parse_config(
            "[instances]\nexample = \"https://api.opensuse.org\"\nlocal = \"http://127.0.0.1:3001\"\n",
            &config_path(),
        )
        .unwrap();
        assert_eq!(
            config.instances,
            vec![
                (
                    "example".to_string(),
                    "https://api.opensuse.org".to_string()
                ),
                ("local".to_string(), "http://127.0.0.1:3001".to_string()),
            ]
        );
    }

    #[test]
    fn instances_alias_must_be_an_env_var_segment() {
        for alias in ["my-instance", "my instance", "example.instance"] {
            let text = format!("[instances]\n\"{alias}\" = \"https://api.opensuse.org\"\n");
            let err = parse_config(&text, &config_path()).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::ConfigError, "alias {alias:?}");
            assert!(
                err.context.contains(&format!("{alias:?}")),
                "alias {alias:?}"
            );
        }
        // An empty alias (a quoted empty key) is not a segment either.
        let err = parse_config(
            "[instances]\n\"\" = \"https://api.opensuse.org\"\n",
            &config_path(),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
    }

    #[test]
    fn instances_alias_collision_after_uppercasing_is_an_error() {
        let err = parse_config(
            "[instances]\nmyalias = \"https://api.opensuse.org\"\nMYALIAS = \"https://build.opensuse.org\"\n",
            &config_path(),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        // The message names the collision, not a specific alias:
        // which alias is reported second depends on table order.
        assert!(
            err.context
                .contains("collides with another alias after uppercasing")
        );
    }

    #[test]
    fn instances_alias_file_is_reserved() {
        // `GEECTL_GITEA_TOKEN_FILE` is the plain file variable:
        // an alias `file` would give it a second meaning.
        for alias in ["file", "FILE", "File"] {
            let text = format!("[instances]\n{alias} = \"https://gitea.example.org\"\n");
            let err = parse_config(&text, &config_path()).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::ConfigError, "alias {alias:?}");
            assert!(err.context.contains("reserved"), "alias {alias:?}");
            assert!(
                err.context.contains(&format!("{alias:?}")),
                "alias {alias:?}"
            );
        }
    }

    #[test]
    fn instances_alias_file_prefixed_pair_collides_in_credential_vars() {
        // `server` reads its secret file from
        // `GEECTL_GITEA_TOKEN_FILE_SERVER`; `file_server` reads
        // its token itself from the same variable. One variable
        // would be both a secret and a file path, and the
        // secret would echo as the path in a read error. The
        // pair is refused at load in either order and any case.
        for text in [
            "[instances]\nserver = \"https://api.example.org\"\nfile_server = \"https://gitea.example.org\"\n",
            "[instances]\nfile_server = \"https://gitea.example.org\"\nserver = \"https://api.example.org\"\n",
            "[instances]\nSERVER = \"https://api.example.org\"\nFile_Server = \"https://gitea.example.org\"\n",
        ] {
            let err = parse_config(text, &config_path()).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::ConfigError, "{text}");
            assert!(err.context.contains("collide"), "{}", err.context);
        }
        // Either alias alone, or beside an unrelated `file_`
        // alias, names no shared variable and loads.
        for text in [
            "[instances]\nfile_server = \"https://gitea.example.org\"\n",
            "[instances]\nserver = \"https://api.example.org\"\nfile_other = \"https://gitea.example.org\"\n",
        ] {
            parse_config(text, &config_path()).unwrap();
        }
    }

    #[test]
    fn add_instance_refuses_a_file_prefixed_alias_pair() {
        // The plan check refuses the pair in both directions,
        // before any write: the spliced file would not load.
        for (existing, added) in [("server", "file_server"), ("file_server", "server")] {
            let dir = TempDir::new();
            let path = dir.0.join("config.toml");
            fs::write(
                &path,
                format!("[instances]\n{existing} = \"https://api.example.org\"\n"),
            )
            .unwrap();
            let before = fs::read_to_string(&path).unwrap();
            let err =
                check_add_instance(&path, added, "https://gitea.example.org", false).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::ConfigError, "{existing} + {added}");
            assert!(err.context.contains("collide"), "{}", err.context);
            assert_eq!(fs::read_to_string(&path).unwrap(), before);
        }
    }

    #[test]
    fn check_add_instances_refuses_a_planned_file_prefixed_pair() {
        // Neither alias is in the file yet: judged one at a time
        // against the file, both plan as added. The batch plan
        // judges the second against the first, either order.
        for additions in [
            [
                ("server", "https://api.example.org"),
                ("file_server", "https://gitea.example.org"),
            ],
            [
                ("file_server", "https://gitea.example.org"),
                ("server", "https://api.example.org"),
            ],
        ] {
            let dir = TempDir::new();
            let path = dir.0.join("config.toml");
            let err = check_add_instances(&path, &additions, false).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::ConfigError);
            assert!(err.context.contains("collide"), "{}", err.context);
            assert!(!path.exists());
        }
        // A planned pair naming one URL twice is refused the same
        // way, and a forced replace that frees a URL lets a later
        // planned addition take it.
        let dir = TempDir::new();
        let path = dir.0.join("config.toml");
        let err = check_add_instances(
            &path,
            &[
                ("one", "https://api.example.org"),
                ("two", "https://api.example.org"),
            ],
            false,
        )
        .unwrap_err();
        assert!(err.context.contains("already names"), "{}", err.context);
        fs::write(&path, "[instances]\na = \"https://api.one.example\"\n").unwrap();
        let outcomes = check_add_instances(
            &path,
            &[
                ("a", "https://api.two.example"),
                ("b", "https://api.one.example"),
            ],
            true,
        )
        .unwrap();
        assert_eq!(outcomes, vec![AddInstance::Replaced, AddInstance::Added]);
    }

    #[test]
    fn check_add_instances_refuses_an_unspliceable_table_at_plan_time() {
        // The plan simulates the splice: shapes the live write
        // would refuse must refuse in the plan, before an earlier
        // addition in the run writes anything.
        for (tag, text, additions, force) in [
            (
                "inline",
                "instances = { a = \"https://api.one.example\" }\n",
                vec![("b", "https://api.two.example")],
                false,
            ),
            (
                "dotted",
                "instances.a = \"https://api.one.example\"\n",
                vec![("b", "https://api.two.example")],
                false,
            ),
            (
                "multiline-replace",
                "[instances]\na = \"\"\"\nhttps://api.one.example\n\"\"\"\n",
                vec![
                    ("b", "https://api.two.example"),
                    ("a", "https://api.three.example"),
                ],
                true,
            ),
            (
                "escaped-replace",
                "[instances]\n\"\\u0061\" = \"https://api.one.example\"\n",
                vec![
                    ("b", "https://api.two.example"),
                    ("a", "https://api.three.example"),
                ],
                true,
            ),
            (
                "header-in-string",
                "cache_dir = \"\"\"\n[instances]\n\"\"\"\n",
                vec![("b", "https://api.two.example")],
                false,
            ),
        ] {
            let dir = TempDir::new();
            let path = dir.0.join("config.toml");
            fs::write(&path, text).unwrap();
            let err = check_add_instances(&path, &additions, force).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::ConfigError, "{tag}: {}", err.context);
            assert_eq!(fs::read_to_string(&path).unwrap(), text, "{tag}");
        }
    }

    #[test]
    fn instances_alias_may_look_like_a_credential_key() {
        // An alias is any key under `[instances]`; the
        // credential-key refusal is for config keys, not aliases.
        let config = parse_config(
            "[instances]\nmy_token = \"https://api.opensuse.org\"\ntoken = \"https://build.opensuse.org\"\n",
            &config_path(),
        )
        .unwrap();
        assert_eq!(config.instances.len(), 2);
    }

    #[test]
    fn instances_duplicate_url_is_an_error() {
        // The same instance spelled twice — explicit `:443` is
        // the same URL under `same_api_url` — names one instance
        // twice and is refused at load.
        let err = parse_config(
            "[instances]\nalpha = \"https://api.example.org\"\nbeta = \"https://api.example.org:443\"\n",
            &config_path(),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.context.contains("alpha"));
        assert!(err.context.contains("beta"));
    }

    #[test]
    fn instances_malformed_url_loads_and_is_kept_trimmed() {
        // A malformed `[instances]` URL is not a load error any
        // more: the entry loads and is kept trimmed, and its
        // failure surfaces only when that instance is read.
        for bad in [
            "notaurl",
            "https://api.example.org:notaport",
            "https://api.example.org:0",
            "https://api.example.org:65536",
            "https://",
            "https://api.example.org?x=1",
        ] {
            let text = format!("[instances]\nalpha = \"{bad}\"\n");
            let config = parse_config(&text, &config_path()).unwrap();
            assert_eq!(
                config.instances,
                vec![("alpha".to_string(), bad.to_string())],
                "{bad}"
            );
        }
    }

    #[test]
    fn instances_query_credential_url_is_a_config_error() {
        // The same refusal as the userinfo one, for a credential
        // in the query or fragment: the loaded string would echo
        // in full through the merged results render. The failure
        // names the file and the alias,
        // never the URL itself. The name check is decode-aware
        // and case-insensitive; a non-credential name still loads.
        for bad in [
            "https://api.example.org?token=MARKER",
            "https://api.example.org?TOKEN=MARKER",
            "https://api.example.org?api_key=MARKER",
            "https://api.example.org?secret=MARKER",
            "https://api.example.org#token=MARKER",
            "https://api.example.org?%74oken=MARKER",
            "https://api.example.org?token=MARKER&next=bar",
        ] {
            let text = format!("[instances]\nalpha = \"{bad}\"\n");
            let err = parse_config(&text, &config_path()).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::ConfigError, "{bad}");
            assert!(err.context.contains("/x/geectl/config.toml"), "{bad}");
            assert!(err.context.contains("alpha"), "{bad}");
            assert!(err.context.contains("credential"), "{bad}");
            assert!(!err.context.contains("MARKER"), "{bad}");
        }
        // A non-credential query name still loads, with or
        // without a value.
        for ok in [
            "https://api.example.org?next=bar",
            "https://api.example.org?x=1",
            "https://api.example.org#section",
        ] {
            let text = format!("[instances]\nalpha = \"{ok}\"\n");
            let config = parse_config(&text, &config_path()).unwrap();
            assert_eq!(
                config.instances,
                vec![("alpha".to_string(), ok.to_string())],
                "{ok}"
            );
        }
    }

    #[test]
    fn instances_nested_credential_url_is_a_config_error() {
        // A credential nested in a
        // percent-encoded value under a non-credential name loads
        // and echoes verbatim through the merged results render
        // (text, JSON payload, Gitea build comment). The refusal
        // covers every position the load path accepts: query and
        // fragment pair values, literal or encoded, one layer or
        // many; `/`-separated segments after the authority; and the
        // authority itself (an encoded `?` there hides a whole
        // nested query). The failure names the file and the alias,
        // never the URL itself.
        for bad in [
            // Encoded nested credentialed URL.
            "https://api.example.org?next=https%3A%2F%2Fevil%2F%3Ftoken%3DMARKER",
            "https://api.example.org#next=https%3A%2F%2Fevil%2F%3Ftoken%3DMARKER",
            // Doubly encoded: one decode still leaves an encoded
            // credentialed URL, so a single decode misses it.
            "https://api.example.org?next=https%253A%252F%252Fevil%252F%253Ftoken%253DMARKER",
            "https://api.example.org#next=https%253A%252F%252Fevil%252F%253Ftoken%253DMARKER",
            // Literal nested credentialed URL: no `%` at all, but
            // the value stays whole as one pair value and echoes
            // verbatim the same way.
            "https://api.example.org?next=https://evil/?token=MARKER",
            "https://api.example.org#next=https://evil/?token=MARKER",
            // Nested userinfo, encoded and literal, and
            // scheme-relative.
            "https://api.example.org?next=https%3A%2F%2Fuser%3AMARKER%40evil%2Fx",
            "https://api.example.org?next=https://user:MARKER@evil/x",
            "https://api.example.org?next=%2F%2Fuser%3AMARKER%40evil%2Fx",
            // A credentialed URL in a path segment, encoded and
            // doubly encoded, and as a bare fragment.
            "https://api.example.org/r/https%3A%2F%2Fevil%2F%3Ftoken%3DMARKER",
            "https://api.example.org/r/https%253A%252F%252Fevil%252F%253Ftoken%253DMARKER",
            "https://api.example.org#https%3A%2F%2Fevil%2F%3Ftoken%3DMARKER",
            // A literal userinfo in a later path segment: path data
            // to the URL reader, but the render echoes it verbatim.
            "https://api.example.org/https://user:MARKER@evil/x",
            // Encoded credential name inside the nested URL.
            "https://api.example.org?next=https%3A%2F%2Fevil%2F%3F%74oken%3DMARKER",
            // An encoded `?` in the authority hides a whole nested
            // query where no pair or segment scan looks.
            "https://api.example.org%3Fnext%3Dhttps%253A%252F%252Fevil%252F%253Ftoken%253DMARKER",
        ] {
            let text = format!("[instances]\nalpha = \"{bad}\"\n");
            let err = parse_config(&text, &config_path()).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::ConfigError, "{bad}");
            assert!(err.context.contains("/x/geectl/config.toml"), "{bad}");
            assert!(err.context.contains("alpha"), "{bad}");
            assert!(err.context.contains("credential"), "{bad}");
            assert!(!err.context.contains("MARKER"), "{bad}");
        }
        // A nested URL with no credential still loads, literal or
        // encoded, as a pair value or a path segment.
        for ok in [
            "https://api.example.org?next=bar",
            "https://api.example.org?next=https://example.org/plain",
            "https://api.example.org?next=https%3A%2F%2Fexample.org%2Fplain",
            "https://api.example.org/r/https%3A%2F%2Fexample.org%2Fplain",
            "https://api.example.org?x=1",
            "https://api.example.org#section",
        ] {
            let text = format!("[instances]\nalpha = \"{ok}\"\n");
            let config = parse_config(&text, &config_path()).unwrap();
            assert_eq!(
                config.instances,
                vec![("alpha".to_string(), ok.to_string())],
                "{ok}"
            );
        }
    }

    #[test]
    fn endpoint_url_refuses_nested_credential_url_on_http_loopback() {
        // The nested-credential refusal runs before the loopback
        // and query checks, so a nested credential in an
        // http-loopback endpoint reports the nested refusal - the
        // http-loopback twins of the https cases.
        for bad in [
            "http://127.0.0.1/r/https%3A%2F%2Fuser%3Apass%40evil.example%2Fx",
            "http://127.0.0.1/r/https://user:pass@evil.example/x",
            "http://127.0.0.1?next=https://user:pass@evil.example/x",
        ] {
            let err = validate_endpoint_url(bad, "obs_url").unwrap_err();
            assert!(err.context.contains("nested"), "{bad}: {}", err.context);
            assert!(!err.context.contains("MARKER"), "{bad}");
        }
        // A clean loopback endpoint still loads, nested URL or not.
        assert!(validate_endpoint_url("http://127.0.0.1/owner/repo", "obs_url").is_ok());
        assert!(
            validate_endpoint_url("http://127.0.0.1/r/https://example.org/plain", "obs_url")
                .is_ok()
        );
    }

    #[test]
    fn instances_userinfo_url_is_a_config_error() {
        // One shape is refused at load, not tolerated like the
        // other malformed shapes: a userinfo-bearing URL can
        // never resolve, and the loaded string would echo in
        // full through the merged results render, leaking the
        // credential. The failure names the file and the alias,
        // never the URL itself.
        for bad in [
            "https://user:secret@api.example.org",
            "https://user@api.example.org",
            "http://user:secret@127.0.0.1:3001",
            "https://user:secret%40api.example.org",
            "https://user%3Asecret%2540api.example.org",
            // A credential outside the `scheme://` authority: a
            // scheme-relative authority, or an empty authority
            // with the credential in the first path segment.
            // Encoded separators count
            // the same way, and so does a run of extra slashes.
            "//user:MARKER@example.org",
            "https:///user:MARKER@example.org",
            "//user:MARKER%40example.org",
            "https:///user:MARKER%40example.org",
            "https:///user%3AMARKER%2540example.org",
            "https:////user:MARKER@example.org",
            "///user:MARKER@example.org",
            // A malformed single-slash scheme: the authority
            // sits after the one slash.
            "https:/user:MARKER@example.org/path",
            // A `://` in the query must not stand in for the
            // scheme.
            "https:/user:MARKER@example.org/path?next=https://other.example.org",
        ] {
            let text = format!("[instances]\nalpha = \"{bad}\"\n");
            let err = parse_config(&text, &config_path()).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::ConfigError, "{bad}");
            assert!(err.context.contains("/x/geectl/config.toml"), "{bad}");
            assert!(err.context.contains("alpha"), "{bad}");
            assert!(err.context.contains("userinfo"), "{bad}");
            assert!(!err.context.contains("secret"), "{bad}");
            assert!(!err.context.contains("MARKER"), "{bad}");
        }
        // An `@` outside the authority is data, not userinfo:
        // a path carrying one still loads.
        let config = parse_config(
            "[instances]\nalpha = \"https://api.example.org/path@x\"\n",
            &config_path(),
        )
        .unwrap();
        assert_eq!(
            config.instances,
            vec![(
                "alpha".to_string(),
                "https://api.example.org/path@x".to_string()
            )]
        );
    }

    #[test]
    fn instances_url_value_is_trimmed() {
        // The loader trims the value: surrounding whitespace in
        // the file does not become part of the URL.
        let config = parse_config(
            "[instances]\nalpha = \"  https://api.example.org  \"\n",
            &config_path(),
        )
        .unwrap();
        assert_eq!(
            config.instances,
            vec![("alpha".to_string(), "https://api.example.org".to_string())]
        );
    }

    #[test]
    fn instances_bad_port_entry_loads_and_matches_nothing() {
        // A bad port does not fail the load: the entry is kept
        // trimmed and matches nothing, so it cannot duplicate
        // the valid entry either — its failure surfaces when
        // that instance is read.
        let config = parse_config(
            "[instances]\nalpha = \"https://api.example.org:notaport\"\nbeta = \"https://api.example.org\"\n",
            &config_path(),
        )
        .unwrap();
        assert_eq!(
            config.instances,
            vec![
                (
                    "alpha".to_string(),
                    "https://api.example.org:notaport".to_string()
                ),
                ("beta".to_string(), "https://api.example.org".to_string()),
            ]
        );
        // Two aliases for the same malformed URL load too: a
        // malformed URL matches nothing, so neither entry can
        // shadow the other's variables at read time.
        let config = parse_config(
            "[instances]\nalpha = \"https://api.example.org:notaport\"\nbeta = \"https://api.example.org:notaport\"\n",
            &config_path(),
        )
        .unwrap();
        assert_eq!(config.instances.len(), 2);
    }

    #[test]
    fn instances_value_must_be_a_url_string() {
        let err = parse_config("[instances]\nexample = 42\n", &config_path()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.context.contains("example"));
    }

    #[test]
    fn instances_must_be_a_table() {
        let err =
            parse_config("instances = \"https://api.opensuse.org\"\n", &config_path()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.context.contains("instances"));
    }

    #[test]
    fn empty_config_parses_to_defaults() {
        assert_eq!(parse_config("", &config_path()).unwrap(), Config::default());
        assert_eq!(
            parse_config("# only a comment\n", &config_path()).unwrap(),
            Config::default()
        );
    }

    #[test]
    fn credential_key_is_refused() {
        let err = parse_config("password = \"s3cr3t\"\n", &config_path()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.context.contains("password"));
        assert!(err.context.contains("GEECTL_OBS_PASSWORD"));
        // The value never appears in the error.
        assert!(!err.context.contains("s3cr3t"));
    }

    #[test]
    fn credential_key_suffix_is_refused() {
        // `obs_password`, `gitea_token`, `api_key`: the `_<name>` form.
        for key in [
            "obs_password",
            "gitea_token",
            "api_key",
            "TOKEN",
            "obs_passwd",
            "passphrase",
        ] {
            let text = format!("{key} = \"x\"\n");
            let err = parse_config(&text, &config_path()).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::ConfigError, "key {key}");
            assert!(err.context.contains(key), "key {key}");
        }
    }

    #[test]
    fn credential_key_hint_names_the_matching_ssh_key_variable() {
        // An OBS SSH key key points at the OBS variable, a Gitea
        // one at the Gitea variable.
        let err = parse_config("obs_private_key = \"x\"\n", &config_path()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(
            err.context.contains("GEECTL_OBS_SSH_KEY"),
            "{}",
            err.context
        );
        assert!(
            !err.context.contains("GEECTL_GITEA_SSH_KEY"),
            "{}",
            err.context
        );
        let err = parse_config("gitea_private_key = \"x\"\n", &config_path()).unwrap_err();
        assert!(
            err.context.contains("GEECTL_GITEA_SSH_KEY"),
            "{}",
            err.context
        );
    }

    #[test]
    fn credential_key_in_nested_table_is_refused() {
        let err = parse_config("[obs]\npassword = \"x\"\n", &config_path()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.context.contains("password"));
    }

    #[test]
    fn unknown_key_is_an_error() {
        let err =
            parse_config("obz_url = \"https://api.opensuse.org\"\n", &config_path()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.context.contains("obz_url"));
    }

    #[test]
    fn build_table_parses() {
        let config = parse_config(
            "[build]\ncache_dir = \"/srv/geectl-cache\"\ncache_cap_gib = 40\n",
            &config_path(),
        )
        .unwrap();
        assert_eq!(config.build_cache_dir.as_deref(), Some("/srv/geectl-cache"));
        assert_eq!(config.build_cache_cap_gib, Some(40));
        // A padded dir is stored trimmed, not rejected.
        let config = parse_config(
            "[build]\ncache_dir = \"  /srv/geectl-cache  \"\n",
            &config_path(),
        )
        .unwrap();
        assert_eq!(config.build_cache_dir.as_deref(), Some("/srv/geectl-cache"));
        // The relabel toggle parses, and defaults to unset.
        let config = parse_config("[build]\nselinux_relabel = true\n", &config_path()).unwrap();
        assert_eq!(config.build_selinux_relabel, Some(true));
        let config = parse_config("[build]\nselinux_relabel = false\n", &config_path()).unwrap();
        assert_eq!(config.build_selinux_relabel, Some(false));
        // The repo-oss fallback URL parses and gains the trailing
        // slash a repository base URL carries.
        let config = parse_config(
            "[build]\nrepo_oss_fallback_url = \"https://mirror.example.org/tumbleweed/repo/oss\"\n",
            &config_path(),
        )
        .unwrap();
        assert_eq!(
            config.build_repo_oss_fallback_url.as_deref(),
            Some("https://mirror.example.org/tumbleweed/repo/oss/")
        );
        // The buildcrab engine keys parse trimmed.
        let config = parse_config(
            "[build]\nbuildcrab_binary = \"  /opt/buildcrab  \"\nbuildcrab_distro = \"openSUSE:Leap\"\nbuildcrab_distro_release = \"16.0\"\n",
            &config_path(),
        )
        .unwrap();
        assert_eq!(
            config.build_buildcrab_binary.as_deref(),
            Some("/opt/buildcrab")
        );
        assert_eq!(
            config.build_buildcrab_distro.as_deref(),
            Some("openSUSE:Leap")
        );
        assert_eq!(
            config.build_buildcrab_distro_release.as_deref(),
            Some("16.0")
        );
        // An empty buildcrab key refuses instead of reading unset.
        let err = parse_config("[build]\nbuildcrab_distro = \"  \"\n", &config_path()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(
            err.context.contains("build.buildcrab_distro"),
            "{}",
            err.context
        );
        // Absent table reads as defaults, like the endpoints.
        let config = parse_config("", &config_path()).unwrap();
        assert_eq!(config.build_buildcrab_binary, None);
        assert_eq!(config.build_buildcrab_distro, None);
        assert_eq!(config.build_cache_dir, None);
        assert_eq!(config.build_cache_cap_gib, None);
        assert_eq!(config.build_repo_oss_fallback_url, None);
    }

    #[test]
    fn build_table_rejects_bad_values() {
        // Unknown key inside [build].
        let err = parse_config("[build]\nccache = true\n", &config_path()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.context.contains("build.ccache"));
        // Not a table.
        let err = parse_config("build = \"/srv\"\n", &config_path()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.context.contains("'build' must be a table"));
        // A non-boolean relabel toggle.
        let err = parse_config("[build]\nselinux_relabel = \"yes\"\n", &config_path()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.context.contains("build.selinux_relabel"));
        // Empty cache dir.
        let err = parse_config("[build]\ncache_dir = \"  \"\n", &config_path()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.context.contains("build.cache_dir"));
        // Non-string cache dir.
        let err = parse_config("[build]\ncache_dir = 42\n", &config_path()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        // Zero cap: a cap that evicts everything is not a cap.
        let err = parse_config("[build]\ncache_cap_gib = 0\n", &config_path()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.context.contains("build.cache_cap_gib"));
        // Negative and non-integer caps.
        let err = parse_config("[build]\ncache_cap_gib = -1\n", &config_path()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        let err = parse_config("[build]\ncache_cap_gib = \"20\"\n", &config_path()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        // The fallback repository URL is a validated base URL:
        // non-string, cleartext-remote, userinfo, and query forms
        // all refuse, and the credential never echoes.
        for text in [
            "[build]\nrepo_oss_fallback_url = 42\n",
            "[build]\nrepo_oss_fallback_url = \"http://mirror.example.org/tumbleweed/repo/oss/\"\n",
            "[build]\nrepo_oss_fallback_url = \"https://user:secret@mirror.example.org/tumbleweed/repo/oss/\"\n",
            "[build]\nrepo_oss_fallback_url = \"https://mirror.example.org/tumbleweed/repo/oss/?mirrorlist\"\n",
        ] {
            let err = parse_config(text, &config_path()).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::ConfigError, "{text}");
            assert!(
                err.context.contains("build.repo_oss_fallback_url"),
                "{}",
                err.context
            );
            assert!(!err.context.contains("secret"), "{}", err.context);
        }
    }

    #[test]
    fn non_string_url_is_an_error() {
        let err = parse_config("obs_url = 42\n", &config_path()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.context.contains("obs_url"));
    }

    #[test]
    fn http_url_is_an_error() {
        // An http endpoint would send credentials in cleartext.
        let err =
            parse_config("obs_url = \"http://api.opensuse.org\"\n", &config_path()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.context.contains("obs_url"));
    }

    #[test]
    fn hostless_url_is_an_error() {
        let err = parse_config("obs_url = \"https://\"\n", &config_path()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
    }

    #[test]
    fn invalid_toml_is_an_error() {
        let err = parse_config("obs_url = \n", &config_path()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
    }

    /// Counter for temp dir names: the pid plus a nanosecond
    /// timestamp alone collide when two tests run in the same
    /// nanosecond, so each call also takes a distinct counter value.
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
            let path = crate::env::temp_dir().join(format!(
                "geectl-config-test-{}-{nanos}-{n}",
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

    #[test]
    #[cfg(unix)]
    fn atomic_write_preserving_mode_keeps_mode_and_fresh_destination_is_0600() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new();
        let path = dir.0.join("foo.changes");
        fs::write(&path, "original\n").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
        atomic_write_preserving_mode(&path, b"new\n").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"new\n");
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o640
        );
        // A fresh destination is 0600.
        let fresh = dir.0.join("fresh.changes");
        atomic_write_preserving_mode(&fresh, b"new\n").unwrap();
        assert_eq!(
            fs::metadata(&fresh).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[test]
    #[cfg(unix)]
    fn atomic_write_retries_past_a_planted_temp_symlink() {
        // The first temp candidate is a planted symlink at a
        // current-shape name (`.tmp-PID-nanos-counter`): exclusive
        // creation must refuse it, retry under the next candidate,
        // and never write through to the victim. Replacing
        // `create_new(true)` with `create(true)` fails this test.
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new();
        let path = dir.0.join("foo.changes");
        fs::write(&path, "original\n").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
        let victim = dir.0.join("victim");
        fs::write(&victim, "victim\n").unwrap();
        let planted = dir.0.join(".foo.changes.tmp-1-2-3");
        std::os::unix::fs::symlink(&victim, &planted).unwrap();
        let retry = dir.0.join(".foo.changes.tmp-1-2-4");
        atomic_write_preserving_mode_with_candidates(
            &path,
            b"new\n",
            [planted.clone(), retry.clone()].into_iter(),
        )
        .unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"new\n");
        assert_eq!(fs::read(&victim).unwrap(), b"victim\n");
        assert_eq!(fs::read_link(&planted).unwrap(), victim);
        assert!(!retry.exists(), "retry temp is renamed into place");
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o640
        );
    }

    #[test]
    #[cfg(unix)]
    fn atomic_write_refuses_when_every_temp_candidate_collides() {
        // Every candidate is a planted symlink: the write refuses
        // with AlreadyExists instead of following any of them, and
        // the destination keeps its original content.
        let dir = TempDir::new();
        let path = dir.0.join("foo.changes");
        fs::write(&path, "original\n").unwrap();
        let victim = dir.0.join("victim");
        fs::write(&victim, "victim\n").unwrap();
        let candidates: Vec<PathBuf> = (0..10)
            .map(|n| {
                let planted = dir.0.join(format!(".foo.changes.tmp-1-2-{n}"));
                std::os::unix::fs::symlink(&victim, &planted).unwrap();
                planted
            })
            .collect();
        let err =
            atomic_write_preserving_mode_with_candidates(&path, b"new\n", candidates.into_iter())
                .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&path).unwrap(), b"original\n");
        assert_eq!(fs::read(&victim).unwrap(), b"victim\n");
    }

    #[test]
    fn bare_relative_paths_write_and_sync_the_current_directory() {
        // A bare relative filename has an empty parent: the
        // directory fsync and the secure-temp parent creation
        // must treat it as the current directory, not skip the
        // fsync or refuse the write.
        assert_eq!(parent_dir(Path::new("foo.changes")), Some(Path::new(".")));
        assert_eq!(
            parent_dir(Path::new("sub/foo.changes")),
            Some(Path::new("sub"))
        );
        assert_eq!(parent_dir(Path::new("/")), None);
        let name = format!(".geectl-bare-relative-test-{}", std::process::id());
        let path = Path::new(&name);
        let _ = fs::remove_file(path);
        secure_write(path, b"secure\n").unwrap();
        assert_eq!(fs::read(path).unwrap(), b"secure\n");
        atomic_write_preserving_mode(path, b"atomic\n").unwrap();
        assert_eq!(fs::read(path).unwrap(), b"atomic\n");
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn secure_write_creates_0600_and_no_temp_leftovers() {
        let dir = TempDir::new();
        let path = dir.0.join("config.toml");
        secure_write(&path, b"obs_url = \"https://api.opensuse.org\"\n").unwrap();
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            "obs_url = \"https://api.opensuse.org\"\n"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "config file must be 0600 from the first byte");
        }
        // No temp file is left behind in the directory.
        let entries: Vec<_> = fs::read_dir(&dir.0).unwrap().collect();
        assert_eq!(entries.len(), 1, "only the config file should exist");
    }

    #[test]
    fn secure_write_replaces_atomically() {
        let dir = TempDir::new();
        let path = dir.0.join("config.toml");
        secure_write(&path, b"first\n").unwrap();
        secure_write(&path, b"second\n").unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "second\n");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[test]
    fn config_template_refuses_to_overwrite() {
        let dir = TempDir::new();
        let path = dir.0.join("config.toml");
        write_config_template(&path).unwrap();
        assert!(fs::read_to_string(&path).unwrap().contains("obs_url"));
        let err = write_config_template(&path).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        // The existing file is untouched.
        assert!(fs::read_to_string(&path).unwrap().contains("obs_url"));
    }

    #[test]
    fn config_template_refuses_when_the_path_cannot_be_stated() {
        // A regular file where the config directory belongs: on
        // unix stat fails ENOTDIR, not NotFound, so the refusal
        // names the stat error; on Windows stat reads NotFound
        // and the parent probe refuses the non-directory
        // ancestor instead. Either way the path is never read
        // as absent (or as already existing).
        let dir = TempDir::new();
        fs::write(dir.0.join("geectl"), "not a directory").unwrap();
        let path = dir.0.join("geectl").join("config.toml");
        let err = write_config_template(&path).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(
            err.context.contains("cannot check") || err.context.contains("is not a directory"),
            "{}",
            err.context
        );
        assert!(
            err.context.contains(&path.display().to_string()),
            "{}",
            err.context
        );
        assert!(!err.context.contains("already exists"), "{}", err.context);
    }

    #[test]
    #[cfg(unix)]
    fn config_absent_check_refuses_a_read_only_parent() {
        // The dry-run plan must not promise a create the live
        // write cannot perform: a read-only parent directory
        // refuses at plan time, and nothing is written.
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new();
        let parent = dir.0.join("geectl");
        fs::create_dir(&parent).unwrap();
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o500)).unwrap();
        let path = parent.join("config.toml");
        let err = ensure_config_absent(&path).unwrap_err();
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.context.contains("not writable"), "{}", err.context);
        assert!(
            err.context.contains(&parent.display().to_string()),
            "{}",
            err.context
        );
        assert!(!path.exists());
    }

    #[test]
    #[cfg(unix)]
    fn config_absent_check_refuses_a_missing_parent_under_a_read_only_ancestor() {
        // The live write creates the missing parent chain, so the
        // plan probes the nearest existing ancestor: read-only
        // there refuses before promising the create.
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new();
        fs::set_permissions(&dir.0, fs::Permissions::from_mode(0o500)).unwrap();
        let path = dir.0.join("geectl").join("config.toml");
        let err = ensure_config_absent(&path).unwrap_err();
        fs::set_permissions(&dir.0, fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.context.contains("not writable"), "{}", err.context);
        assert!(!dir.0.join("geectl").exists());
    }

    #[test]
    #[cfg(unix)]
    fn config_absent_check_refuses_a_dangling_symlink_parent() {
        // A dangling symlink where the parent belongs stats as
        // NotFound through the link, but the live directory
        // creation refuses on it; the plan refuses too instead
        // of probing past it to the writable ancestor.
        let dir = TempDir::new();
        let parent = dir.0.join("geectl");
        std::os::unix::fs::symlink(dir.0.join("nowhere"), &parent).unwrap();
        let path = parent.join("config.toml");
        let err = ensure_config_absent(&path).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(
            err.context.contains(&parent.display().to_string()),
            "{}",
            err.context
        );
    }

    #[test]
    fn config_absent_check_accepts_a_missing_parent_under_a_writable_ancestor() {
        let dir = TempDir::new();
        let path = dir.0.join("geectl").join("config.toml");
        ensure_config_absent(&path).unwrap();
        assert!(!dir.0.join("geectl").exists(), "probe must not write");
    }

    #[test]
    #[cfg(unix)]
    fn config_absent_check_refuses_parent_dir_through_a_missing_component() {
        // `..` past a missing component resolves only once the
        // live write creates it, landing outside the probed
        // writable ancestor: refuse instead of promising.
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new();
        let ro = dir.0.join("ro");
        let sub = ro.join("sub");
        fs::create_dir_all(&sub).unwrap();
        fs::set_permissions(&ro, fs::Permissions::from_mode(0o500)).unwrap();
        let path = sub
            .join("a")
            .join("..")
            .join("..")
            .join("geectl")
            .join("config.toml");
        let err = ensure_config_absent(&path).unwrap_err();
        fs::set_permissions(&ro, fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.context.contains("'..'"), "{}", err.context);
        assert!(!sub.join("a").exists(), "probe must not write");
    }

    #[test]
    #[cfg(unix)]
    fn check_add_instances_refuses_a_read_only_parent_when_a_write_is_planned() {
        // Same plan contract as config init: an import that
        // would write into a read-only directory refuses at
        // plan time; an already-present-only plan writes
        // nothing and still plans there.
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new();
        let parent = dir.0.join("geectl");
        fs::create_dir(&parent).unwrap();
        let path = parent.join("config.toml");
        fs::write(&path, "[instances]\na = \"https://api.one.example\"\n").unwrap();
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o500)).unwrap();
        let err =
            check_add_instances(&path, &[("b", "https://api.two.example")], false).unwrap_err();
        let present =
            check_add_instances(&path, &[("a", "https://api.one.example")], false).unwrap();
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.context.contains("not writable"), "{}", err.context);
        assert_eq!(present, vec![AddInstance::AlreadyPresent]);
        // A missing config under a read-only ancestor refuses
        // the same way.
        fs::set_permissions(&dir.0, fs::Permissions::from_mode(0o500)).unwrap();
        let missing = dir.0.join("other").join("config.toml");
        let err =
            check_add_instances(&missing, &[("b", "https://api.two.example")], false).unwrap_err();
        fs::set_permissions(&dir.0, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(err.context.contains("not writable"), "{}", err.context);
        assert!(!dir.0.join("other").exists());
    }

    #[test]
    fn load_config_at_missing_file_is_empty() {
        let dir = TempDir::new();
        assert_eq!(
            load_config_at(&dir.0.join("missing.toml")).unwrap(),
            Config::default()
        );
    }

    #[test]
    fn load_config_at_reads_a_real_file() {
        let dir = TempDir::new();
        let path = dir.0.join("config.toml");
        secure_write(&path, b"gitea_url = \"https://src.opensuse.org\"\n").unwrap();
        let config = load_config_at(&path).unwrap();
        assert_eq!(
            config.gitea_url.as_deref(),
            Some("https://src.opensuse.org")
        );
        assert_eq!(config.obs_url, None);
    }

    #[test]
    #[cfg(unix)]
    fn load_config_at_does_not_block_on_a_fifo() {
        // A FIFO with no writer blocks a plain open forever; the
        // non-blocking open returns at once, and the regular-file
        // check refuses it before reading.
        let dir = TempDir::new();
        let path = dir.0.join("config.toml");
        let status = crate::env::command("mkfifo")
            .arg(&path)
            .status()
            .expect("mkfifo must be available to create the test FIFO");
        assert!(status.success(), "mkfifo must create the test FIFO");
        let err = load_config_at(&path).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(
            err.context.contains("not a regular file"),
            "{}",
            err.context
        );
    }

    #[test]
    fn load_config_at_rejects_an_oversize_file() {
        let dir = TempDir::new();
        let path = dir.0.join("config.toml");
        secure_write(&path, &vec![b'x'; MAX_CONFIG_FILE_BYTES + 1]).unwrap();
        let err = load_config_at(&path).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.context.contains("exceeds"), "{}", err.context);
    }

    #[test]
    fn endpoint_url_validation_rejects_userinfo_and_markers() {
        // A userinfo URL would carry a credential into the endpoint.
        for bad in [
            "https://user:secret@api.opensuse.org",
            "https://user@api.opensuse.org",
            "https://user:secret%40api.opensuse.org",
            "https://user%3Asecret%2540api.opensuse.org",
            "https://api.opensuse.org?x=1",
            "https://api.opensuse.org#frag",
            "https://api.opensuse.org/path?x=1",
            // A malformed single-slash scheme carries its authority
            // after the one slash.
            "https:/user:MARKER@example.org/path",
            "https:/user@example.org/path",
        ] {
            let err = validate_endpoint_url(bad, "obs_url").unwrap_err();
            assert_eq!(err.kind(), ErrorKind::ConfigError, "url {bad}");
        }
        // http and hostless are rejected by the UrlBuilder check.
        assert!(validate_endpoint_url("http://api.opensuse.org", "obs_url").is_err());
        assert!(validate_endpoint_url("https://", "obs_url").is_err());
        // http to a loopback host is allowed — the same rule the
        // transport guard enforces (see require_credentials_transport):
        // the local Gitea instance lives at http://127.0.0.1:3001.
        for ok in [
            "http://127.0.0.1:3001",
            "http://localhost:3001",
            "http://[::1]:3001",
            "http://127.0.0.1:3001/base",
        ] {
            assert_eq!(
                validate_endpoint_url(ok, "obs_url").unwrap(),
                ok,
                "url {ok}"
            );
        }
        // ...but loopback does not excuse userinfo, and a bracketed
        // host that is not really loopback stays rejected.
        assert!(validate_endpoint_url("http://user:secret@127.0.0.1:3001", "obs_url").is_err());
        assert!(validate_endpoint_url("http://[::1]evil.com", "obs_url").is_err());
        // A bare https host (with an optional path) is fine.
        assert_eq!(
            validate_endpoint_url("https://api.opensuse.org", "obs_url").unwrap(),
            "https://api.opensuse.org"
        );
        assert_eq!(
            validate_endpoint_url("https://api.opensuse.org/base", "obs_url").unwrap(),
            "https://api.opensuse.org/base"
        );
    }

    #[test]
    fn endpoint_url_rejects_embedded_whitespace_and_control() {
        // Leading/trailing whitespace is trimmed by design (see
        // endpoint_url_is_trimmed); whitespace or control characters
        // inside the URL are rejected.
        for bad in [
            "https://api.open suse.org",
            "https://api.opensuse.org/pa th",
            "https://api.opensuse.org\u{7f}",
            "https://api.opensuse.org\u{0}",
        ] {
            let err = validate_endpoint_url(bad, "obs_url").unwrap_err();
            assert_eq!(err.kind(), ErrorKind::ConfigError, "url {bad:?}");
            assert!(err.context.contains("whitespace"), "{}", err.context);
        }
    }

    #[test]
    fn endpoint_url_refuses_nested_credential_url() {
        // The default instance's URL is the merged render's first
        // `api_url`, echoed verbatim like an `[instances]` entry, so
        // the single-endpoint path refuses the same nested shapes
        // the instances table does (F1 on #1255): an encoded
        // credentialed URL in a path segment, or an encoded `?`
        // in the authority hiding a nested query. A nested URL
        // with no credential still loads.
        for bad in [
            "https://api.example.org/r/https%3A%2F%2Fevil%2F%3Ftoken%3DMARKER",
            "https://api.example.org%3Fnext%3Dhttps%253A%252F%252Fevil%252F%253Ftoken%253DMARKER",
        ] {
            let err = validate_endpoint_url(bad, "obs_url").unwrap_err();
            assert_eq!(err.kind(), ErrorKind::ConfigError, "url {bad}");
            assert!(err.context.contains("credential"), "{}", err.context);
            assert!(!err.context.contains("MARKER"), "{}", err.context);
        }
        assert_eq!(
            validate_endpoint_url(
                "https://api.example.org/r/https%3A%2F%2Fexample.org%2Fplain",
                "obs_url"
            )
            .unwrap(),
            "https://api.example.org/r/https%3A%2F%2Fexample.org%2Fplain"
        );
    }

    #[test]
    fn identity_section_parses() {
        let config = parse_config(
            "[identity]\nname = \"Jane Packager\"\nemail = \"jane@example.com\"\n",
            &config_path(),
        )
        .unwrap();
        assert_eq!(
            config.identity,
            Some(Identity {
                name: "Jane Packager".to_string(),
                email: "jane@example.com".to_string(),
            })
        );
        assert_eq!(
            config.identity.as_ref().unwrap().format(),
            "Jane Packager <jane@example.com>"
        );
    }

    #[test]
    fn identity_section_needs_both_name_and_email() {
        for bad in [
            "[identity]\nname = \"Jane Packager\"\n",
            "[identity]\nemail = \"jane@example.com\"\n",
        ] {
            let err = parse_config(bad, &config_path()).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::ConfigError, "config {bad:?}");
            assert!(err.context.contains("[identity]"), "{}", err.context);
            assert!(err.context.contains("both"), "{}", err.context);
        }
    }

    #[test]
    fn identity_section_rejects_unknown_key() {
        let err = parse_config(
            "[identity]\nname = \"Jane Packager\"\nemail = \"jane@example.com\"\nnickname = \"jane\"\n",
            &config_path(),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.context.contains("identity.nickname"), "{}", err.context);
    }

    #[test]
    fn identity_section_rejects_misshapen_values() {
        for bad in [
            "[identity]\nname = \"\"\nemail = \"jane@example.com\"\n",
            "[identity]\nname = \"Jane Packager\"\nemail = \"not-an-email\"\n",
            "[identity]\nname = \"Jane Packager\"\nemail = \"jane @example.com\"\n",
            "[identity]\nname = 42\nemail = \"jane@example.com\"\n",
        ] {
            let err = parse_config(bad, &config_path()).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::ConfigError, "config {bad:?}");
        }
    }

    #[test]
    fn identity_section_must_be_a_table() {
        let err = parse_config("identity = \"Jane Packager\"\n", &config_path()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(
            err.context.contains("'identity' must be a table"),
            "{}",
            err.context
        );
    }

    #[test]
    fn identity_env_both_present() {
        let mut env = HashMap::new();
        env.insert(VC_REALNAME_VAR.to_string(), "Jane Packager".to_string());
        env.insert(VC_MAILADDR_VAR.to_string(), "jane@example.com".to_string());
        assert_eq!(
            identity_from_env_map(&env).unwrap(),
            Some(Identity {
                name: "Jane Packager".to_string(),
                email: "jane@example.com".to_string(),
            })
        );
    }

    #[test]
    fn identity_env_partial_is_an_error() {
        let mut only_name = HashMap::new();
        only_name.insert(VC_REALNAME_VAR.to_string(), "Jane Packager".to_string());
        let err = identity_from_env_map(&only_name).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.context.contains(VC_MAILADDR_VAR), "{}", err.context);
        let mut only_email = HashMap::new();
        only_email.insert(VC_MAILADDR_VAR.to_string(), "jane@example.com".to_string());
        let err = identity_from_env_map(&only_email).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.context.contains(VC_REALNAME_VAR), "{}", err.context);
    }

    #[test]
    fn identity_env_absent_is_none() {
        assert_eq!(identity_from_env_map(&HashMap::new()).unwrap(), None);
    }

    #[test]
    fn effective_config_carries_identity() {
        let _env = pin_effective_env_unset();
        let config = parse_config(
            "[identity]\nname = \"Jane Packager\"\nemail = \"jane@example.com\"\n",
            &config_path(),
        )
        .unwrap();
        let effective = effective_config(&config).unwrap();
        assert_eq!(
            effective.config.identity,
            Some(Identity {
                name: "Jane Packager".to_string(),
                email: "jane@example.com".to_string(),
            })
        );
    }

    #[test]
    fn effective_config_carries_build_cache_settings() {
        let _env = pin_effective_env_unset();
        let config = parse_config(
            "[build]\ncache_dir = \"/srv/geectl-cache\"\ncache_cap_gib = 40\nrepo_oss_fallback_url = \"https://mirror.example.org/tumbleweed/repo/oss\"\n",
            &config_path(),
        )
        .unwrap();
        let effective = effective_config(&config).unwrap();
        assert_eq!(
            effective.config.build_cache_dir.as_deref(),
            Some("/srv/geectl-cache")
        );
        assert_eq!(effective.config.build_cache_cap_gib, Some(40));
        assert_eq!(
            effective.config.build_repo_oss_fallback_url.as_deref(),
            Some("https://mirror.example.org/tumbleweed/repo/oss/")
        );
    }

    #[test]
    fn effective_config_leaves_build_cache_settings_unset() {
        let _env = pin_effective_env_unset();
        let config = parse_config("", &config_path()).unwrap();
        let effective = effective_config(&config).unwrap();
        assert_eq!(effective.config.build_cache_dir, None);
        assert_eq!(effective.config.build_cache_cap_gib, None);
        assert_eq!(effective.config.build_repo_oss_fallback_url, None);
    }

    #[test]
    fn effective_config_revalidates_build_cache_settings() {
        let _env = pin_effective_env_unset();
        // A Config built without going through parse_config must
        // not smuggle an empty cache dir or a zero cap past
        // effective_config: the former resolves nowhere, the
        // latter would evict everything at every build.
        for dir in ["", "   "] {
            let config = Config {
                obs_url: None,
                gitea_url: None,
                format: None,
                instances: vec![],
                identity: None,
                build_cache_dir: Some(dir.to_string()),
                build_cache_cap_gib: None,
                build_selinux_relabel: None,
                build_repo_oss_fallback_url: None,
                build_buildcrab_binary: None,
                build_buildcrab_distro: None,
                build_buildcrab_distro_release: None,
            };
            let err = effective_config(&config).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::ConfigError);
            assert!(err.context.contains("build.cache_dir"), "{}", err.context);
        }
        let config = Config {
            obs_url: None,
            gitea_url: None,
            format: None,
            instances: vec![],
            identity: None,
            build_cache_dir: None,
            build_cache_cap_gib: Some(0),
            build_selinux_relabel: None,
            build_repo_oss_fallback_url: None,
            build_buildcrab_binary: None,
            build_buildcrab_distro: None,
            build_buildcrab_distro_release: None,
        };
        let err = effective_config(&config).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(
            err.context.contains("build.cache_cap_gib"),
            "{}",
            err.context
        );
        let config = Config {
            build_repo_oss_fallback_url: Some(
                "https://user:secret@mirror.example.org/tumbleweed/repo/oss/".to_string(),
            ),
            ..Default::default()
        };
        let err = effective_config(&config).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(
            err.context.contains("build.repo_oss_fallback_url"),
            "{}",
            err.context
        );
        assert!(!err.context.contains("secret"), "{}", err.context);
    }

    #[test]
    fn endpoint_url_is_trimmed() {
        // Leading/trailing whitespace is stored trimmed, not passed
        // on to fail confusingly at request time.
        assert_eq!(
            validate_endpoint_url("  https://api.opensuse.org  \n", "obs_url").unwrap(),
            "https://api.opensuse.org"
        );
        let config = parse_config(
            "obs_url = \"  https://api.opensuse.org  \"\n",
            &config_path(),
        )
        .unwrap();
        assert_eq!(config.obs_url.as_deref(), Some("https://api.opensuse.org"));
    }

    #[test]
    fn effective_config_revalidates_file_values() {
        let _env = pin_effective_env_unset();
        // A Config built without going through parse_config must
        // not smuggle an unvalidated URL past effective_config:
        // the endpoint is validated at the point of use, not only
        // at parse time.
        let config = Config {
            obs_url: Some("https://user:secret@api.opensuse.org".to_string()),
            gitea_url: None,
            format: None,
            instances: vec![],
            identity: None,
            build_cache_dir: None,
            build_cache_cap_gib: None,
            build_selinux_relabel: None,
            build_repo_oss_fallback_url: None,
            build_buildcrab_binary: None,
            build_buildcrab_distro: None,
            build_buildcrab_distro_release: None,
        };
        let err = effective_config(&config).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(!err.context.contains("secret"));
        // A valid file value still flows through.
        let config = Config {
            obs_url: Some("https://api.opensuse.org".to_string()),
            gitea_url: None,
            format: None,
            instances: vec![],
            identity: None,
            build_cache_dir: None,
            build_cache_cap_gib: None,
            build_selinux_relabel: None,
            build_repo_oss_fallback_url: None,
            build_buildcrab_binary: None,
            build_buildcrab_distro: None,
            build_buildcrab_distro_release: None,
        };
        let effective = effective_config(&config).unwrap();
        assert_eq!(
            effective.config.obs_url.as_deref(),
            Some("https://api.opensuse.org")
        );
        assert_eq!(effective.obs_url_source, "config");
    }

    #[test]
    fn file_url_with_userinfo_is_an_error() {
        let err = parse_config(
            "obs_url = \"https://user:secret@api.opensuse.org\"\n",
            &config_path(),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.context.contains("obs_url"));
        // The credential never appears in the error.
        assert!(!err.context.contains("secret"));
    }

    #[test]
    fn toml_parse_error_names_position_not_content() {
        // A mistyped credential line must not be echoed into the error.
        let text = "obs_url = \"https://api.opensuse.org\"\nfoo = \"s3cr3t-value\"\nbar = \n";
        let err = parse_config(text, &config_path()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.context.contains("invalid TOML"), "{}", err.context);
        assert!(err.context.contains("line"), "{}", err.context);
        assert!(!err.context.contains("s3cr3t-value"), "{}", err.context);
        assert!(!err.context.contains("foo"), "{}", err.context);
    }

    #[test]
    fn credential_key_matcher_covers_hyphen_camel_and_plural() {
        for key in [
            "api-key",
            "apiKey",
            "tokens",
            "passwords",
            "obs-passwords",
            "giteaToken",
            // All-caps and acronym forms must be refused as
            // credential-shaped, not fall through to "unknown key":
            // a single-pass camelCase splitter mangles them.
            "TOKEN",
            "API_KEY",
            "APIKey",
            "Api_Key",
        ] {
            let text = format!("{key} = \"x\"\n");
            let err = parse_config(&text, &config_path()).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::ConfigError, "key {key}");
            assert!(err.context.contains(key), "key {key}");
            assert!(
                err.context.contains("credential-shaped"),
                "key {key} was not refused as credential-shaped: {}",
                err.context
            );
        }
        // Non-credential keys still fail as unknown, not as refused.
        let err = parse_config("api_version = \"1\"\n", &config_path()).unwrap_err();
        assert!(err.context.contains("unknown config key"));
    }

    #[test]
    fn relative_home_is_ignored() {
        // A relative HOME must not make a CWD-relative config path.
        assert_eq!(
            resolve_config_path(None, Some("relative/home"), false, false)
                .unwrap_err()
                .kind(),
            ErrorKind::ConfigError
        );
        // With an absolute XDG set, the relative HOME is irrelevant.
        assert_eq!(
            resolve_config_path(Some(TEST_XDG), Some("relative/home"), false, false).unwrap(),
            xdg_config_path()
        );
    }

    #[test]
    fn secure_write_new_refuses_an_existing_destination() {
        let dir = TempDir::new();
        let path = dir.0.join("config.toml");
        secure_write_new(&path, b"first\n").unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "first\n");
        let err = secure_write_new(&path, b"second\n").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.context.contains("already exists"));
        assert_eq!(fs::read_to_string(&path).unwrap(), "first\n");
    }

    #[test]
    fn format_parses_from_config_file() {
        let config = parse_config("format = \"text\"\n", Path::new("config.toml")).unwrap();
        assert_eq!(config.format.as_deref(), Some("text"));
    }

    #[test]
    fn format_rejects_unknown_values() {
        let err = parse_config("format = \"yaml\"\n", Path::new("config.toml")).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.context.contains("yaml"));
        let err = parse_config("format = 3\n", Path::new("config.toml")).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.context.contains("format"));
    }

    #[test]
    fn effective_config_resolves_format_from_file() {
        let _env = pin_effective_env_unset();
        let config = Config {
            obs_url: None,
            gitea_url: None,
            format: Some("text".to_string()),
            instances: vec![],
            identity: None,
            build_cache_dir: None,
            build_cache_cap_gib: None,
            build_selinux_relabel: None,
            build_repo_oss_fallback_url: None,
            build_buildcrab_binary: None,
            build_buildcrab_distro: None,
            build_buildcrab_distro_release: None,
        };
        let effective = effective_config(&config).unwrap();
        assert_eq!(effective.config.format.as_deref(), Some("text"));
        assert_eq!(effective.format_source, "config");
    }

    #[test]
    fn effective_config_revalidates_format() {
        let _env = pin_effective_env_unset();
        // A Config built without going through parse_config must not
        // smuggle an unvalidated format past effective_config.
        let config = Config {
            obs_url: None,
            gitea_url: None,
            format: Some("yaml".to_string()),
            instances: vec![],
            identity: None,
            build_cache_dir: None,
            build_cache_cap_gib: None,
            build_selinux_relabel: None,
            build_repo_oss_fallback_url: None,
            build_buildcrab_binary: None,
            build_buildcrab_distro: None,
            build_buildcrab_distro_release: None,
        };
        let err = effective_config(&config).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.context.contains("yaml"));
    }

    #[test]
    fn effective_config_defaults_format_to_json() {
        let _env = pin_effective_env_unset();
        let effective = effective_config(&Config::default()).unwrap();
        assert_eq!(effective.config.format.as_deref(), Some("json"));
        assert_eq!(effective.format_source, "default");
    }

    // --- add_instance / splice_instance / alias_from_url ---

    #[test]
    fn add_instance_writes_section_to_new_file() {
        let dir = TempDir::new();
        let path = dir.0.join("config.toml");
        let outcome =
            add_instance(&path, "api_opensuse_org", "https://api.opensuse.org", false).unwrap();
        assert_eq!(outcome, AddInstance::Added);
        let config = load_config_at(&path).unwrap();
        assert_eq!(
            config.instances,
            vec![(
                "api_opensuse_org".to_string(),
                "https://api.opensuse.org".to_string()
            )]
        );
        // A minimal file: only the section, no invented endpoints.
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            "[instances]\napi_opensuse_org = \"https://api.opensuse.org\"\n"
        );
    }

    #[test]
    fn add_instance_inserts_into_existing_section_preserving_rest() {
        let dir = TempDir::new();
        let path = dir.0.join("config.toml");
        fs::write(
            &path,
            "# a user comment\nobs_url = \"https://api.opensuse.org\"\n[instances]\nexample = \"https://obs.example.com\"\n",
        )
        .unwrap();
        let outcome = add_instance(&path, "local", "http://127.0.0.1:3001", false).unwrap();
        assert_eq!(outcome, AddInstance::Added);
        let text = fs::read_to_string(&path).unwrap();
        // The comment, the endpoint line and the old entry survive.
        assert!(text.contains("# a user comment\n"), "{text}");
        assert!(
            text.contains("obs_url = \"https://api.opensuse.org\"\n"),
            "{text}"
        );
        assert!(
            text.contains("example = \"https://obs.example.com\"\n"),
            "{text}"
        );
        assert!(
            text.contains("local = \"http://127.0.0.1:3001\"\n"),
            "{text}"
        );
        let config = load_config_at(&path).unwrap();
        assert_eq!(config.instances.len(), 2);
    }

    #[test]
    fn add_instance_refuses_existing_alias_without_force() {
        let dir = TempDir::new();
        let path = dir.0.join("config.toml");
        fs::write(
            &path,
            "[instances]\napi_opensuse_org = \"https://other.example.com\"\n",
        )
        .unwrap();
        let before = fs::read_to_string(&path).unwrap();
        let err =
            add_instance(&path, "api_opensuse_org", "https://api.opensuse.org", false).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.context.contains("already names"), "{}", err.context);
        assert!(err.context.contains("--force"), "{}", err.context);
        assert_eq!(fs::read_to_string(&path).unwrap(), before);
    }

    #[test]
    fn add_instance_force_replaces_alias() {
        let dir = TempDir::new();
        let path = dir.0.join("config.toml");
        fs::write(
            &path,
            "[instances]\napi_opensuse_org = \"https://other.example.com\"\nother = \"https://obs.example.com\"\n",
        )
        .unwrap();
        let outcome =
            add_instance(&path, "api_opensuse_org", "https://api.opensuse.org", true).unwrap();
        assert_eq!(outcome, AddInstance::Replaced);
        let config = load_config_at(&path).unwrap();
        assert_eq!(
            config.instances,
            vec![
                (
                    "api_opensuse_org".to_string(),
                    "https://api.opensuse.org".to_string()
                ),
                ("other".to_string(), "https://obs.example.com".to_string()),
            ]
        );
        assert!(
            !fs::read_to_string(&path)
                .unwrap()
                .contains("other.example.com"),
            "old URL must be gone"
        );
    }

    #[test]
    fn add_instance_already_present_is_noop() {
        let dir = TempDir::new();
        let path = dir.0.join("config.toml");
        fs::write(
            &path,
            "[instances]\napi_opensuse_org = \"https://api.opensuse.org\"\n",
        )
        .unwrap();
        let before = fs::read_to_string(&path).unwrap();
        let outcome =
            add_instance(&path, "api_opensuse_org", "https://api.opensuse.org", false).unwrap();
        assert_eq!(outcome, AddInstance::AlreadyPresent);
        assert_eq!(fs::read_to_string(&path).unwrap(), before);
    }

    #[test]
    fn add_instance_refuses_url_named_by_another_alias() {
        let dir = TempDir::new();
        let path = dir.0.join("config.toml");
        fs::write(
            &path,
            "[instances]\nexample = \"https://api.opensuse.org\"\n",
        )
        .unwrap();
        let before = fs::read_to_string(&path).unwrap();
        let err = add_instance(&path, "other", "https://api.opensuse.org", false).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.context.contains("example"), "{}", err.context);
        assert_eq!(fs::read_to_string(&path).unwrap(), before);
    }

    #[test]
    fn add_instance_force_replace_refuses_url_named_by_another_alias() {
        let dir = TempDir::new();
        let path = dir.0.join("config.toml");
        fs::write(
            &path,
            "[instances]\na = \"https://api.one.example\"\nb = \"https://api.two.example\"\n",
        )
        .unwrap();
        let before = fs::read_to_string(&path).unwrap();
        // A forced replace of `a` onto `b`'s URL would splice two
        // aliases for one URL, which the loader refuses — so the
        // plan fails here, before any write.
        let err = add_instance(&path, "a", "https://api.two.example", true).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.context.contains("\"b\""), "{}", err.context);
        assert_eq!(fs::read_to_string(&path).unwrap(), before);
    }

    #[test]
    fn add_instance_malformed_existing_config_fails_closed() {
        let dir = TempDir::new();
        let path = dir.0.join("config.toml");
        fs::write(
            &path,
            "obs_url = \"https://api.opensuse.org\"\n[instances\n",
        )
        .unwrap();
        let before = fs::read_to_string(&path).unwrap();
        let err =
            add_instance(&path, "api_opensuse_org", "https://api.opensuse.org", false).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert_eq!(fs::read_to_string(&path).unwrap(), before);
    }

    #[test]
    fn add_instance_inline_instances_refused() {
        let dir = TempDir::new();
        let path = dir.0.join("config.toml");
        fs::write(
            &path,
            "instances = { example = \"https://obs.example.com\" }\n",
        )
        .unwrap();
        let before = fs::read_to_string(&path).unwrap();
        let err = add_instance(&path, "local", "http://127.0.0.1:3001", false).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.context.contains("section"), "{}", err.context);
        assert_eq!(fs::read_to_string(&path).unwrap(), before);
    }

    #[test]
    fn add_instance_validates_alias_and_url() {
        let dir = TempDir::new();
        let path = dir.0.join("config.toml");
        // A bad alias and a userinfo URL are both refused, and
        // neither writes anything.
        assert!(add_instance(&path, "bad-alias", "https://api.opensuse.org", false).is_err());
        assert!(add_instance(&path, "file", "https://api.opensuse.org", false).is_err());
        assert!(add_instance(&path, "ok", "https://user:secret@api.opensuse.org", false).is_err());
        assert!(!path.exists());
    }

    #[test]
    fn alias_from_url_derives_host() {
        assert_eq!(
            alias_from_url("https://api.opensuse.org").unwrap(),
            "api_opensuse_org"
        );
        assert_eq!(
            alias_from_url("https://api.opensuse.org:443").unwrap(),
            "api_opensuse_org"
        );
        assert_eq!(
            alias_from_url("http://127.0.0.1:3001").unwrap(),
            "127_0_0_1"
        );
        assert_eq!(
            alias_from_url("https://obs.example.com/base").unwrap(),
            "obs_example_com"
        );
        assert_eq!(alias_from_url("https://[::1]:3001").unwrap(), "1");
        // Userinfo is not the host — a credentialed
        // apiurl derives its alias from the host alone, so the
        // password never lands in the alias (and from there in the
        // payload, the env-var names, and the config). A password
        // holding `@` strips fully: userinfo ends at the last `@`.
        assert_eq!(
            alias_from_url("https://user:MARKER@api.example.org").unwrap(),
            "api_example_org"
        );
        assert_eq!(
            alias_from_url("https://user:p@ss@api.example.org").unwrap(),
            "api_example_org"
        );
        // An encoded separator counts as userinfo too: the alias
        // derives from the host alone, never from the password.
        assert_eq!(
            alias_from_url("https://user:MARKER%40api.example.org").unwrap(),
            "api_example_org"
        );
        assert_eq!(
            alias_from_url("https://user%3AMARKER%2540api.example.org").unwrap(),
            "api_example_org"
        );
        assert!(alias_from_url("https://").is_err());
        assert!(alias_from_url("").is_err());
    }

    #[test]
    fn splice_instance_replaces_quoted_key() {
        let text = "[instances]\n\"api_opensuse_org\" = \"https://other.example.com\"\n";
        let out = splice_instance(
            text,
            "api_opensuse_org",
            "https://api.opensuse.org",
            true,
            &config_path(),
        )
        .unwrap();
        assert_eq!(
            out,
            "[instances]\napi_opensuse_org = \"https://api.opensuse.org\"\n"
        );
    }

    // --- `--instance` base URL ---

    fn instances_config() -> Config {
        Config {
            obs_url: Some("https://api.opensuse.org".to_string()),
            gitea_url: None,
            format: None,
            identity: None,
            instances: vec![
                ("example".to_string(), "https://api.example.org".to_string()),
                ("other".to_string(), "https://other.example.org".to_string()),
            ],
            build_cache_dir: None,
            build_cache_cap_gib: None,
            build_selinux_relabel: None,
            build_repo_oss_fallback_url: None,
            build_buildcrab_binary: None,
            build_buildcrab_distro: None,
            build_buildcrab_distro_release: None,
        }
    }

    #[test]
    fn obs_base_url_flag_returns_the_alias_url() {
        let config = instances_config();
        assert_eq!(
            obs_base_url(Some("other"), &config).unwrap(),
            "https://other.example.org"
        );
    }

    #[test]
    fn obs_base_url_flag_unknown_alias_is_a_config_error() {
        let config = instances_config();
        let err = obs_base_url(Some("missing"), &config).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.context.contains("missing"));
        assert!(err.context.contains("example"));
        assert!(err.context.contains("other"));
    }

    #[test]
    fn gitea_base_url_returns_the_effective_gitea_url() {
        // No instance parameter: the flag selects the account,
        // never the host, so the alias's URL — the OBS host — must
        // never become the Gitea base. The effective config
        // reads the environment, so the test pins those variables
        // unset: CI's provisioned instance sets them, and the
        // default must be what the test sees.
        let _env = pin_effective_env_unset();
        let config = instances_config();
        assert_eq!(gitea_base_url(&config).unwrap(), DEFAULT_GITEA_URL);
        let mut configured = instances_config();
        configured.gitea_url = Some("https://gitea.example.org".to_string());
        assert_eq!(
            gitea_base_url(&configured).unwrap(),
            "https://gitea.example.org"
        );
    }

    #[test]
    fn obs_endpoint_flag_unknown_alias_is_a_config_error() {
        // The alias lookup runs before any credential resolution:
        // an unknown alias fails without touching the environment.
        let config = instances_config();
        let err = obs_endpoint(Some("missing"), &config).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.context.contains("missing"));
    }
}
