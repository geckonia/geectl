//! The binary dispatch: parse, resolve format/debug/config, run
//! one command (or the osc shim's translated steps), and render
//! the single output/error exit path.
//!
//! Non-interactive is the only mode: no prompts, no editor, no
//! pager. Missing required input fails fast with a structured
//! error naming the missing flag. Stdout carries only the result
//! payload (JSON by default); every diagnostic, warning, and
//! error goes to stderr. There is exactly one exit path: the
//! error kind's exit code, or the outcome code a command returns
//! with its payload.
//!
//! This module and the `cli` / `cli_*` modules are the CLI
//! layer, internal to the crate: the shipped binary enters
//! through [`crate::run_cli`] and the asset generator through
//! [`crate::cli_command`], so the clap derive tree never
//! freezes into the library surface a downstream consumer
//! links. [`crate::cli_command`] is the one deliberate
//! exception: it returns a `clap::Command`.

use crate::auth::{
    AuthProvider, Credentials, EnvGiteaAuth, EnvObsAuth, GiteaSshKey, dispatch_for_call,
    load_dotenv, obs_alias_vars, obs_basic_fallback_warning, same_api_url,
};
use crate::cli::{Cli, Command, ConfigCommand, Format};
use crate::config;
use crate::debug::Debug;
use crate::error::{ErrorKind, GeectlError};
use crate::obs::OBS_API_BASE;
use crate::oscrc;
use crate::output::CommandOutput;
use clap::Parser;
use serde_json::json;
use std::ffi::OsString;
use std::io::Write;
use std::path::Path;
use std::process::ExitCode;

fn run(
    cli: Cli,
    debug: &Debug,
    format: Format,
    format_source: &'static str,
    flags: crate::cli::ParsedFlags,
) -> Result<CommandOutput, GeectlError> {
    let crate::cli::ParsedFlags {
        reviewer_group,
        expect_cve,
        expect_bug,
        allow_history_rewrite,
    } = flags;
    let instance = cli.instance.as_deref();
    let output = match cli.command {
        Some(Command::Version) | None => {
            let payload = json!({
                "name": "geectl",
                "version": env!("CARGO_PKG_VERSION"),
            });
            let text = format!("geectl {}", env!("CARGO_PKG_VERSION"));
            CommandOutput::new(payload, text)
        }
        Some(Command::Request { command }) => crate::cli_request::run_request(
            *command,
            debug,
            cli.live,
            instance,
            reviewer_group,
            allow_history_rewrite,
        )?,
        Some(Command::Build { command }) => {
            crate::cli_build::run_build(command, debug, cli.live, instance)?
        }
        Some(Command::Check { command }) => {
            crate::cli_check::run_check(command, debug, cli.live, instance)?
        }
        Some(Command::LocalBuild { command }) => crate::cli_local_build::run_local_build(
            command,
            debug,
            cli.live,
            instance,
            allow_history_rewrite,
        )?,
        Some(Command::Config { command }) => match command {
            ConfigCommand::Show { resolve_identity } => {
                let payload =
                    config_show_payload(format, format_source, instance, debug, resolve_identity)?;
                let text = render_config_show_text(&payload);
                CommandOutput::new(payload, text)
            }
            ConfigCommand::Init => {
                let payload = config_init_payload(cli.live)?;
                let text = render_config_init_text(&payload);
                CommandOutput::new(payload, text)
            }
            ConfigCommand::ImportOscrc {
                oscrc,
                apiurl,
                alias,
                force,
            } => {
                let payload = config_import_oscrc_payload(
                    oscrc.as_deref(),
                    apiurl.as_deref(),
                    alias.as_deref(),
                    force,
                    cli.live,
                    None,
                )?;
                let text = render_config_import_oscrc_text(&payload);
                CommandOutput::new(payload, text)
            }
        },
        Some(Command::Remote { command }) => {
            crate::cli_remote::run_remote(command, debug, cli.live, instance)?
        }
        Some(Command::Branch { command }) => {
            crate::cli_branch::run_branch(*command, debug, cli.live, instance)?
        }
        Some(Command::Maintenance { command }) => {
            crate::cli_maintenance::run_maintenance(command, debug, cli.live, instance)?
        }
        Some(Command::Ptf { command }) => {
            crate::cli_ptf::run_ptf(command, debug, cli.live, instance)?
        }
        Some(Command::Service { command }) => {
            crate::cli_service::run_service(command, debug, cli.live, instance)?
        }
        Some(Command::Gitea { command }) => {
            crate::cli_gitea::run_gitea(command, debug, cli.live, instance)?
        }
        Some(Command::PullRequest { command }) => crate::cli_pull_request::run_pull_request(
            command,
            debug,
            cli.live,
            instance,
            allow_history_rewrite,
        )?,
        Some(Command::Person { command }) => {
            crate::cli_person::run_person(command, debug, cli.live, instance)?
        }
        Some(Command::Meta { command }) => {
            crate::cli_meta::run_meta(command, debug, cli.live, instance)?
        }
        Some(Command::Changelog { command }) => crate::cli_changelog::run_changelog(
            command,
            debug,
            cli.live,
            instance,
            expect_cve,
            expect_bug,
            allow_history_rewrite,
        )?,
        Some(Command::Checkout {
            project,
            package,
            rev,
        }) => crate::cli_working_copy::checkout(
            &project,
            package.as_deref(),
            rev.as_deref(),
            debug,
            cli.live,
            instance,
        )?,
        Some(Command::CheckoutPr { reference }) => {
            crate::cli_working_copy::checkout_pr(&reference, debug, cli.live, instance)?
        }
        Some(Command::Adopt { dir, recursive }) => {
            crate::cli_working_copy::adopt(dir.as_deref(), recursive, debug, cli.live, instance)?
        }
        Some(Command::Update {
            rev,
            continue_,
            abort,
        }) => crate::cli_working_copy::update(
            rev.as_deref(),
            continue_,
            abort,
            debug,
            cli.live,
            instance,
        )?,
        Some(Command::Push) => crate::cli_working_copy::push(debug, cli.live, instance)?,
        Some(Command::Status) => crate::cli_working_copy::status(debug)?,
        Some(Command::Diff) => crate::cli_working_copy::diff(debug, instance)?,
        Some(Command::Add { files }) => crate::cli_working_copy::add(&files, debug, cli.live)?,
        Some(Command::Rm { files }) => crate::cli_working_copy::rm(&files, debug, cli.live)?,
        Some(Command::Addremove) => crate::cli_working_copy::addremove(debug, cli.live)?,

        Some(Command::ImportSrcpkg {
            srpm,
            project,
            name,
            title,
            description,
            delete_old_files,
            commit,
            message,
        }) => crate::cli_working_copy::import_srcpkg(
            &crate::cli_working_copy::ImportSrcpkgOptions {
                srpm: &srpm,
                project: &project,
                name: name.as_deref(),
                title: title.as_deref(),
                description: description.as_deref(),
                delete_old_files,
                commit,
                message: message.as_deref(),
            },
            debug,
            cli.live,
            instance,
        )?,
        Some(Command::Commit {
            message,
            noservice,
            no_local_services,
            no_server_services,
            no_meta_sync,
            force,
            require_clean_worktree,
        }) => crate::cli_working_copy::commit(
            &message,
            noservice,
            no_local_services,
            no_server_services,
            no_meta_sync,
            require_clean_worktree,
            debug,
            cli.live,
            instance,
            crate::obs::DevelGuardBypass::from_flag(force),
        )?,
        Some(Command::Pull) => crate::cli_working_copy::pull(debug, cli.live, instance)?,
        Some(Command::Resolve) => crate::cli_working_copy::resolve(debug, cli.live)?,
        Some(Command::Prjconf { command }) => {
            crate::cli_prjconf::run_prjconf(command, debug, cli.live, instance)?
        }
    };
    Ok(output)
}

/// Render a command output in the selected format, with its
/// outcome exit code: the one rendering every entry path
/// (geectl, osc shim steps) shares.
fn render_output(output: CommandOutput, format: Format) -> (String, u8) {
    (
        match format {
            Format::Json => output.payload.to_string(),
            Format::Text => output.text,
        },
        output.exit_code,
    )
}

/// Resolve the output format: the `--format` flag wins, then the
/// `GEECTL_FORMAT` environment variable, then the config file's
/// `format` key, then `json`. Returns the format and where it came
/// from (`"flag"` / `"environment"` / `"config"` / `"default"`) for
/// `config show`. Resolving loads the config file, so a malformed
/// config or an invalid `GEECTL_FORMAT` fails even `version` —
/// fail-fast on misconfiguration, by design — unless the flag is
/// given, which returns before the config is read.
fn resolve_format(flag: Option<Format>) -> Result<(Format, &'static str), GeectlError> {
    if let Some(format) = flag {
        return Ok((format, "flag"));
    }
    let path = config::config_path()?;
    let file_config = config::load_config_at(&path)?;
    let effective = config::effective_config(&file_config)?;
    // effective_config validates the value, so the unexpected arm
    // is unreachable by construction — but it errors like the
    // local-only resolution instead of defaulting, so the two
    // resolutions agree on an invalid value.
    let format = match effective.config.format.as_deref() {
        Some("json") => Format::Json,
        Some("text") => Format::Text,
        Some(value) => {
            return Err(GeectlError::new(
                ErrorKind::ConfigError,
                format!(
                    "config file: invalid output format {value:?}; expected \"json\" or \"text\""
                ),
            ));
        }
        None => Format::Json,
    };
    Ok((format, effective.format_source))
}

/// Resolve the output format for a local-only command: the
/// `--format` flag wins, then the `GEECTL_FORMAT` environment
/// variable (the real environment first, else the `.env` file),
/// then `json`. The config file is never read, so a malformed
/// config cannot break a read that needs nothing from it. An
/// invalid environment value still fails, like the strict path.
fn resolve_format_local_only(
    flag: Option<Format>,
    dotenv: &Option<std::collections::HashMap<String, String>>,
) -> Result<(Format, &'static str), GeectlError> {
    if let Some(format) = flag {
        return Ok((format, "flag"));
    }
    let from_env = crate::env::var(config::FORMAT_VAR).ok().or_else(|| {
        dotenv
            .as_ref()
            .and_then(|map| map.get(config::FORMAT_VAR).cloned())
    });
    format_from_env_value(from_env.as_deref())
}

/// One `GEECTL_FORMAT` value as the local-only resolution judges
/// it, with the strict path's normalization: surrounding
/// whitespace is trimmed, an empty value is unset, and the rest
/// validates through the shared [`config::validate_format`], so
/// the same value resolves the same way on every command.
fn format_from_env_value(value: Option<&str>) -> Result<(Format, &'static str), GeectlError> {
    let Some(value) = value.map(str::trim).filter(|value| !value.is_empty()) else {
        return Ok((Format::Json, "default"));
    };
    match config::validate_format(value, config::FORMAT_VAR)?.as_str() {
        "text" => Ok((Format::Text, "environment")),
        _ => Ok((Format::Json, "environment")),
    }
}

/// Resolve the debug channel from the `--debug` / `--debug-body`
/// flags and the `GEECTL_DEBUG` environment variable. The flag wins
/// over the environment; `--debug-body` implies `--debug`. Only the
/// exact value `1` enables the channel via the environment; unset,
/// empty, or anything else disables it. Returns `(enabled, bodies)`.
fn resolve_debug(debug_flag: bool, debug_body_flag: bool, env: Option<&str>) -> (bool, bool) {
    let enabled = debug_flag || debug_body_flag || env == Some("1");
    (enabled, debug_body_flag)
}

/// Collect argv without panicking on non-UTF-8 arguments:
/// `std::env::args()` panics on them, so go through `args_os()`
/// and convert lossily (an invalid sequence becomes U+FFFD rather
/// than crashing the run before it starts).
fn lossy_argv(args: impl Iterator<Item = std::ffi::OsString>) -> Vec<String> {
    args.map(|arg| arg.to_string_lossy().into_owned()).collect()
}

/// The startup line for the debug channel: `geectl <version>` plus
/// the arguments as invoked (skipping argv[0], the binary path),
/// secret-valued arguments masked ([`crate::debug::mask_argv`]):
/// a `--scm-token` value never reaches stderr.
fn startup_line(argv: &[String]) -> String {
    let mut parts = vec!["geectl".to_string(), env!("CARGO_PKG_VERSION").to_string()];
    parts.extend(crate::debug::mask_argv(
        &argv[1.min(argv.len())..],
        crate::cli::known_flags(),
    ));
    parts.join(" ")
}

/// The OBS auth kind for the debug config line: the per-URL
/// resolution (alias, else plain for the default), strictly the
/// flagged alias's variables with `--instance` — the same resolver
/// [`obs_auth_status`] uses for `config show`, so the debug line
/// reports what the commands would actually use: an alias-only
/// setup reads as its kind, an alias with no credentials reads as
/// `none`, a misconfiguration reads as `error`. `basic`, `bearer`,
/// `ssh`, `signature`, `none`, or `error`. Never a username,
/// never a value —
/// the channel is stricter than `config show`.
fn obs_auth_kind(
    url: &str,
    default_url: &str,
    instances: &[(String, String)],
    instance: Option<&str>,
) -> &'static str {
    let resolved = dispatch_for_call(
        instance,
        |alias| {
            EnvObsAuth::credentials_for_instance_optional(alias, default_url, instances)
                .map(|creds| creds.unwrap_or(Credentials::None))
        },
        || {
            EnvObsAuth::credentials_for_url_optional(url, default_url, instances)
                .map(|creds| creds.unwrap_or(Credentials::None))
        },
    );
    match resolved {
        Ok(Credentials::None) => "none",
        Ok(Credentials::Basic { .. }) => "basic",
        Ok(Credentials::Bearer { .. }) => "bearer",
        Ok(Credentials::SshKey { .. }) => "ssh",
        Ok(Credentials::Signature { .. }) => "signature",
        Err(_) => "error",
    }
}

/// The Gitea auth kind for the debug config line. Gitea has two
/// providers, so the kind prefers bearer, then ssh, then error,
/// else none: a bearer token wins over a key, and a key wins over a
/// misconfiguration in the other provider. The bearer is the one
/// the configured URL would use — the matching alias's variables
/// when `gitea_url` is named in `[instances]`, the plain variables
/// otherwise — so an alias-only setup does not read as
/// unauthenticated here. With `--instance`, strictly the flagged
/// alias's variables (see `resolve_gitea_for_instance_optional`):
/// an alias with no token reads as `none`, a misconfiguration as
/// `error`. The key follows the same instance, the alias variable
/// winning when set, else the plain key.
fn gitea_auth_kind(
    gitea_url: &str,
    instances: &[(String, String)],
    instance: Option<&str>,
) -> &'static str {
    let bearer = dispatch_for_call(
        instance,
        |alias| {
            EnvGiteaAuth::credentials_for_instance_optional(alias, instances)
                .map(|creds| creds.unwrap_or(Credentials::None))
        },
        || {
            EnvGiteaAuth::credentials_for_url_optional(gitea_url, gitea_url, instances)
                .map(|creds| creds.unwrap_or(Credentials::None))
        },
    );
    let key = dispatch_for_call(
        instance,
        |alias| GiteaSshKey::credentials_for_instance(alias, instances),
        || GiteaSshKey.credentials(),
    );
    if matches!(bearer, Ok(Credentials::Bearer { .. })) {
        "bearer"
    } else if matches!(key, Ok(Credentials::SshKey { .. })) {
        "ssh"
    } else if bearer.is_err() || key.is_err() {
        "error"
    } else {
        "none"
    }
}

/// The config line for the debug channel: the effective OBS and
/// Gitea base hosts with their auth kinds. None on any config-load
/// failure, so a debug run never fails for want of a config line —
/// including `version`, which does not otherwise touch config.
fn debug_config_line(instance: Option<&str>) -> Option<String> {
    let path = config::config_path().ok()?;
    let file_config = config::load_config_at(&path).ok()?;
    // The OBS URL honours `--instance`: the flagged alias's URL,
    // else the effective one. The Gitea URL never does: the flag
    // selects the account, never the host, so the debug line always
    // names the effective Gitea host (environment, then config file,
    // then the built-in default — `gitea_base_url(...)`
    // resolves the effective config itself).
    let obs_url = config::obs_base_url(instance, &file_config).ok()?;
    let default_obs_url = config::obs_base_url(None, &file_config).ok()?;
    let gitea_url = config::gitea_base_url(&file_config).ok()?;
    Some(format!(
        "config: obs {} (auth: {}), gitea {} (auth: {})",
        crate::debug::url_host_normalized(&obs_url),
        obs_auth_kind(&obs_url, &default_obs_url, &file_config.instances, instance),
        crate::debug::url_host_normalized(&gitea_url),
        gitea_auth_kind(&gitea_url, &file_config.instances, instance)
    ))
}

/// The `config show` payload: the effective endpoint URLs with the
/// source of each value (environment / config / default / flag),
/// the
/// effective output format with its source (flag / environment /
/// config / default), the named-instance table, and the credential
/// status for each provider. The `[build]` tunables ride along too,
/// with their source (config / default / error): the effective values
/// a local build would use, or `null` with source `error` when the
/// dir cannot be resolved. A
/// status is never a secret: Basic auth shows the username only,
/// Bearer shows "configured" only, and an SSH key shows its path.
fn config_show_payload(
    format: Format,
    format_source: &'static str,
    instance: Option<&str>,
    debug: &Debug,
    resolve_identity: bool,
) -> Result<serde_json::Value, GeectlError> {
    // The config path is resolved once and passed to the load: a
    // second `config_path()` call here could diverge from the one
    // inside `load_config()` if the environment changed in between.
    // The URL sources come from `effective_config` itself — they are
    // computed with the values, not re-derived by re-reading the
    // environment.
    let path = config::config_path()?;
    let file_config = config::load_config_at(&path)?;
    let effective = config::effective_config(&file_config)?;
    // The `[build]` tunables come from the file config through
    // `effective_config`: it carries them through, and a local
    // build reads the effective values. The payload carries the
    // effective value either way, so `config show` reports what a
    // build would actually use. A dir that cannot be resolved, or
    // is not valid UTF-8, reports `null` with source `error`
    // instead of failing the whole command. A configured relative
    // dir is absolutized the same way the build absolutizes it.
    let (build_cache_dir, build_cache_dir_source) = match &file_config.build_cache_dir {
        Some(dir) => {
            let absolute =
                std::path::absolute(dir).unwrap_or_else(|_| std::path::PathBuf::from(dir));
            match absolute.to_str() {
                Some(dir) => (json!(dir), "config"),
                None => (json!(null), "error"),
            }
        }
        None => match crate::local_build::default_cache_dir() {
            Ok(dir) => match dir.to_str() {
                Some(dir) => (json!(dir), "default"),
                None => (json!(null), "error"),
            },
            Err(_) => (json!(null), "error"),
        },
    };
    let (build_cache_cap_gib, build_cache_cap_gib_source) = match file_config.build_cache_cap_gib {
        Some(cap) => (cap, "config"),
        None => (crate::local_build::DEFAULT_CACHE_CAP_GIB, "default"),
    };
    let (build_selinux_relabel, build_selinux_relabel_source) =
        match file_config.build_selinux_relabel {
            Some(relabel) => (relabel, "config"),
            None => (crate::local_build::selinux_enforcing(), "default"),
        };
    let (build_repo_oss_fallback_url, build_repo_oss_fallback_url_source) =
        match &effective.config.build_repo_oss_fallback_url {
            Some(url) => (url.clone(), "config"),
            None => (
                crate::local_build::DEFAULT_REPO_OSS_FALLBACK_URL.to_string(),
                "default",
            ),
        };
    // The buildcrab engine keys have no default: unset reads as
    // null with source `default`, and selecting the engine
    // without them refuses at build time.
    let (build_buildcrab_binary, build_buildcrab_binary_source) =
        match &effective.config.build_buildcrab_binary {
            Some(binary) => (json!(binary), "config"),
            None => (json!(null), "default"),
        };
    let (build_buildcrab_distro, build_buildcrab_distro_source) =
        match &effective.config.build_buildcrab_distro {
            Some(distro) => (json!(distro), "config"),
            None => (json!(null), "default"),
        };
    let (build_buildcrab_distro_release, build_buildcrab_distro_release_source) =
        match &effective.config.build_buildcrab_distro_release {
            Some(release) => (json!(release), "config"),
            None => (json!(null), "default"),
        };
    // `--instance` names the OBS URL and its source: the
    // flagged alias's URL with source `flag`, else the effective
    // URL with its own source.
    let (obs_url, obs_url_source) = match instance {
        Some(alias) => (config::obs_base_url(Some(alias), &file_config)?, "flag"),
        None => (
            effective
                .config
                .obs_url
                .as_deref()
                .unwrap_or(OBS_API_BASE)
                .to_string(),
            effective.obs_url_source,
        ),
    };
    // `--instance` never names the Gitea URL: the flag selects the
    // account, never the host, so `config show --instance foo`
    // reports the effective Gitea URL with its own source — the
    // alias's token status still rides along in `gitea_auth`.
    let (gitea_url, gitea_url_source) = (
        config::gitea_base_url(&file_config)?,
        effective.gitea_url_source,
    );
    // The effective Gitea URL is the configured default for the
    // single configured URL, so `gitea_auth` reports the
    // credentials that URL would actually use — the matching
    // alias's variables when the URL is named in `[instances]`,
    // the plain variables otherwise — not the plain-only status.
    // With `--instance`, strictly the flagged alias's variables
    // (see `resolve_gitea_for_instance_optional`): an alias with
    // no token reads as not configured.
    let gitea_auth = credentials_status(dispatch_for_call(
        instance,
        |alias| {
            EnvGiteaAuth::credentials_for_instance_optional(alias, &effective.config.instances)
                .map(|creds| creds.unwrap_or(Credentials::None))
        },
        || {
            EnvGiteaAuth::credentials_for_url_optional(
                &gitea_url,
                &gitea_url,
                &effective.config.instances,
            )
            .map(|creds| creds.unwrap_or(Credentials::None))
        },
    ));
    // The resolved identity and its source, from the same funnel
    // as `changelog generate` — the local levels without the
    // network, the OBS account too with `--resolve-identity`.
    let (identity, identity_source) =
        crate::cli_changelog::show_identity(&effective.config, instance, debug, resolve_identity)?;
    let mut instances_json = serde_json::Map::new();
    for (alias, url) in &effective.config.instances {
        instances_json.insert(alias.clone(), json!(url));
    }
    Ok(json!({
        "config_file": path.to_string_lossy(),
        "obs_url": json!(obs_url),
        "obs_url_source": obs_url_source,
        "gitea_url": gitea_url,
        "gitea_url_source": gitea_url_source,
        "format": format.as_str(),
        "format_source": format_source,
        "identity": match &identity {
            Some(identity) => json!(identity),
            None => json!(null),
        },
        "identity_source": identity_source,
        "build_cache_dir": build_cache_dir,
        "build_cache_dir_source": build_cache_dir_source,
        "build_cache_cap_gib": build_cache_cap_gib,
        "build_cache_cap_gib_source": build_cache_cap_gib_source,
        "build_selinux_relabel": build_selinux_relabel,
        "build_selinux_relabel_source": build_selinux_relabel_source,
        "build_repo_oss_fallback_url": build_repo_oss_fallback_url,
        "build_repo_oss_fallback_url_source": build_repo_oss_fallback_url_source,
        "build_buildcrab_binary": build_buildcrab_binary,
        "build_buildcrab_binary_source": build_buildcrab_binary_source,
        "build_buildcrab_distro": build_buildcrab_distro,
        "build_buildcrab_distro_source": build_buildcrab_distro_source,
        "build_buildcrab_distro_release": build_buildcrab_distro_release,
        "build_buildcrab_distro_release_source": build_buildcrab_distro_release_source,
        "instances": instances_json,
        "obs_auth": obs_auth_status(
            &obs_url,
            effective.config.obs_url.as_deref().unwrap_or(OBS_API_BASE),
            &effective.config.instances,
            instance,
        ),
        "gitea_auth": gitea_auth,
        // With `--instance`, the flagged alias's key variable wins
        // when set, else the plain key — the key is a
        // git-transport credential, so the alias form overrides
        // rather than strictly replacing.
        "gitea_ssh_key": credentials_status(dispatch_for_call(
            instance,
            |alias| GiteaSshKey::credentials_for_instance(alias, &effective.config.instances),
            || GiteaSshKey.credentials(),
        )),
    }))
}

/// The OBS credential status for one URL: with `--instance`,
/// strictly the flagged alias's variables — an alias with no
/// credentials reads as not configured, a misconfiguration as
/// `error`; without it, the matching instance alias's variables
/// win, else the plain variables when it is the configured default
/// — so `config show` reports what the commands would actually
/// use, instead of the plain variables only.
fn obs_auth_status(
    url: &str,
    default_url: &str,
    instances: &[(String, String)],
    instance: Option<&str>,
) -> serde_json::Value {
    // The credential paired with its descriptor, from the one
    // resolution: the descriptor's effective scope is the
    // scope the credential resolved from, never re-derived.
    let resolved = dispatch_for_call(
        instance,
        |alias| {
            EnvObsAuth::credentials_and_descriptor_for_instance_optional(
                alias,
                default_url,
                instances,
            )
        },
        || EnvObsAuth::credentials_and_descriptor_for_url_optional(url, default_url, instances),
    );
    match resolved {
        // Basic is a fallback only: the status carries the
        // warning naming the preferred SSH form, so a
        // password-only setup is visible wherever
        // `config show` is read. The warning names the
        // descriptor's effective scope — an explicit
        // instance reads alias variables only, so
        // recommending the unsuffixed names there would
        // misdirect.
        Ok(Some((Credentials::Basic { username, .. }, descriptor))) => json!({
            "status": "configured",
            "username": username,
            "warning": obs_basic_fallback_warning(descriptor.effective_scope().alias()),
        }),
        Ok(Some((credentials, _))) => credentials_status(Ok(credentials)),
        Ok(None) => credentials_status(Ok(Credentials::None)),
        Err(err) => credentials_status(Err(err)),
    }
}

/// The credential status as JSON for an already-resolved result:
/// `{"status": "configured"}` plus, for Basic auth, the username
/// (never the password); for an SSH key, the path; for
/// Signature auth, the username and the key; for a
/// misconfiguration, `{"status": "error", "message": ...}` naming
/// the variable, never the value.
fn credentials_status(credentials: Result<Credentials, GeectlError>) -> serde_json::Value {
    match credentials {
        Ok(Credentials::None) => json!({"status": "not_configured"}),
        Ok(Credentials::Basic { username, .. }) => {
            json!({"status": "configured", "username": username})
        }
        Ok(Credentials::Bearer { .. }) => json!({"status": "configured"}),
        Ok(Credentials::SshKey { path }) => {
            json!({"status": "configured", "path": path.to_string_lossy()})
        }
        Ok(Credentials::Signature { username, key }) => {
            json!({"status": "configured", "username": username, "key": key.describe()})
        }
        Err(e) => json!({
            "status": "error",
            "code": e.kind().code(),
            "message": e.context,
            "remediation": e.remediation(),
        }),
    }
}

/// The `config init` payload: the config path and whether the
/// template was written. Dry-run is the default, like every
/// mutation: without `--live` only the plan is reported and
/// nothing is written. An existing file refuses in both modes —
/// the dry-run plan must not promise a write the live run would
/// refuse — and so do a path that cannot be stat'ed at all
/// (parent-as-file, permission wall, symlink loop; only
/// `NotFound` reads as absent) and a parent directory (or the
/// nearest existing ancestor of a missing one) that is not
/// writable. The live write itself is
/// `write_config_template`, which refuses to overwrite atomically.
fn config_init_payload(live: bool) -> Result<serde_json::Value, GeectlError> {
    let path = config::config_path()?;
    config::ensure_config_absent(&path)?;
    if live {
        config::write_config_template(&path)?;
    }
    Ok(json!({
        "config_file": path.to_string_lossy(),
        "created": live,
        "live": live,
        "written": live,
        "note": if live {
            "Edit the endpoint URLs as needed. Credentials are never stored here — use the GEECTL_* environment variables."
        } else {
            "Dry-run: pass --live to write the template. Credentials are never stored here — use the GEECTL_* environment variables."
        },
    }))
}

fn render_config_show_text(payload: &serde_json::Value) -> String {
    [
        format!(
            "config file: {}",
            payload["config_file"].as_str().unwrap_or("")
        ),
        format!(
            "obs_url: {} ({})",
            payload["obs_url"].as_str().unwrap_or(""),
            payload["obs_url_source"].as_str().unwrap_or("")
        ),
        format!(
            "gitea_url: {} ({})",
            payload["gitea_url"].as_str().unwrap_or(""),
            payload["gitea_url_source"].as_str().unwrap_or("")
        ),
        format!(
            "format: {} ({})",
            payload["format"].as_str().unwrap_or(""),
            payload["format_source"].as_str().unwrap_or("")
        ),
        format!(
            "identity: {} ({})",
            payload["identity"].as_str().unwrap_or("-"),
            payload["identity_source"].as_str().unwrap_or("")
        ),
        format!(
            "build_cache_dir: {} ({})",
            payload["build_cache_dir"].as_str().unwrap_or("-"),
            payload["build_cache_dir_source"].as_str().unwrap_or("")
        ),
        format!(
            "build_cache_cap_gib: {} GiB ({})",
            payload["build_cache_cap_gib"].as_u64().unwrap_or(0),
            payload["build_cache_cap_gib_source"].as_str().unwrap_or("")
        ),
        format!(
            "build_selinux_relabel: {} ({})",
            payload["build_selinux_relabel"].as_bool().unwrap_or(false),
            payload["build_selinux_relabel_source"]
                .as_str()
                .unwrap_or("")
        ),
        format!(
            "build_repo_oss_fallback_url: {} ({})",
            payload["build_repo_oss_fallback_url"]
                .as_str()
                .unwrap_or(""),
            payload["build_repo_oss_fallback_url_source"]
                .as_str()
                .unwrap_or("")
        ),
        format!(
            "build_buildcrab_binary: {} ({})",
            payload["build_buildcrab_binary"].as_str().unwrap_or("-"),
            payload["build_buildcrab_binary_source"]
                .as_str()
                .unwrap_or("")
        ),
        format!(
            "build_buildcrab_distro: {} ({})",
            payload["build_buildcrab_distro"].as_str().unwrap_or("-"),
            payload["build_buildcrab_distro_source"]
                .as_str()
                .unwrap_or("")
        ),
        format!(
            "build_buildcrab_distro_release: {} ({})",
            payload["build_buildcrab_distro_release"]
                .as_str()
                .unwrap_or("-"),
            payload["build_buildcrab_distro_release_source"]
                .as_str()
                .unwrap_or("")
        ),
        format!(
            "instances: {}",
            render_instances_text(&payload["instances"])
        ),
        format!("obs_auth: {}", render_auth_text(&payload["obs_auth"])),
        format!("gitea_auth: {}", render_auth_text(&payload["gitea_auth"])),
        format!(
            "gitea_ssh_key: {}",
            render_auth_text(&payload["gitea_ssh_key"])
        ),
    ]
    .join("\n")
}

/// The `[instances]` table as text: `alias -> url` pairs sorted by
/// alias, or `none` when the table is empty.
fn render_instances_text(instances: &serde_json::Value) -> String {
    match instances.as_object() {
        Some(map) if !map.is_empty() => map
            .iter()
            .map(|(alias, url)| format!("{alias} -> {}", url.as_str().unwrap_or("")))
            .collect::<Vec<_>>()
            .join(", "),
        _ => "none".to_string(),
    }
}

fn render_auth_text(auth: &serde_json::Value) -> String {
    let warning = auth["warning"]
        .as_str()
        .map(|warning| format!("; warning: {warning}"))
        .unwrap_or_default();
    match auth["status"].as_str().unwrap_or("") {
        "configured" => {
            let base = if let (Some(user), Some(key)) = (
                auth.get("username").and_then(|v| v.as_str()),
                auth.get("key").and_then(|v| v.as_str()),
            ) {
                format!("configured (username {user}, {key})")
            } else if let Some(user) = auth.get("username").and_then(|v| v.as_str()) {
                format!("configured (username {user})")
            } else if let Some(path) = auth.get("path").and_then(|v| v.as_str()) {
                format!("configured ({path})")
            } else {
                "configured".to_string()
            };
            format!("{base}{warning}")
        }
        "error" => format!("error: {}", auth["message"].as_str().unwrap_or("")),
        _ => "not_configured".to_string(),
    }
}

fn render_config_init_text(payload: &serde_json::Value) -> String {
    let path = payload["config_file"].as_str().unwrap_or("");
    if payload["written"].as_bool().unwrap_or(false) {
        format!("created {path}")
    } else {
        format!("dry-run: would create {path} (pass --live to write)")
    }
}

/// The `config import-oscrc` payload: the oscrc sections found
/// (apiurl + username, never a password), the imports (one per
/// section carrying a username — every such section when no
/// `--apiurl` is passed, just the picked one otherwise), and the env
/// lines to set per import. A single import keeps the 0.3.0 scalar
/// fields (`alias`, `apiurl`, `username`, `username_var`,
/// `password_var`, `ssh_key_var`, `set_username`, `outcome`),
/// mirroring
/// `imports[0]`; a multi-import reports only `imports`. The
/// username is reported because it is not a secret (`config show`
/// reports usernames too); the password is never stored, never
/// printed, and never read into a value — only its variable name is
/// reported.
///
/// Every import is planned before anything is written: the alias
/// for each section is derived, duplicates within the run (one alias
/// or one URL named twice) fail the run, and the whole run is
/// checked as one batch against the config file plus the earlier
/// planned imports — so a conflict, including a planned-vs-planned
/// credential-variable collision, aborts before the first write
/// lands.
fn config_import_oscrc_payload(
    oscrc: Option<&Path>,
    apiurl: Option<&str>,
    alias: Option<&str>,
    force: bool,
    live: bool,
    config_path: Option<&Path>,
) -> Result<serde_json::Value, GeectlError> {
    let oscrc_path = match oscrc {
        Some(path) => path.to_path_buf(),
        None => oscrc::locate_oscrc_path()?,
    };
    let sections = oscrc::read_oscrc_sections(&oscrc_path)?;
    let importable: Vec<oscrc::OscrcSection> = sections
        .iter()
        .filter(|s| s.username.is_some())
        .cloned()
        .collect();
    let selected: Vec<oscrc::OscrcSection> = match apiurl {
        Some(wanted) => {
            let found = sections
                .iter()
                .find(|s| same_api_url(&s.apiurl, wanted).unwrap_or(false));
            match found {
                None => {
                    return Err(GeectlError::new(
                        ErrorKind::ConfigError,
                        format!(
                            "{}: no oscrc section for {}; found: {}",
                            oscrc_path.display(),
                            crate::url::sanitize_url_for_error(wanted),
                            list_apiurls(&sections),
                        ),
                    ));
                }
                Some(section) if section.username.is_none() => {
                    return Err(GeectlError::new(
                        ErrorKind::ConfigError,
                        format!(
                            "{}: oscrc section {} has no username; add a `user` line to it or pick another section",
                            oscrc_path.display(),
                            crate::url::sanitize_url_for_error(wanted)
                        ),
                    ));
                }
                Some(section) => vec![section.clone()],
            }
        }
        None => {
            if importable.is_empty() {
                return Err(GeectlError::new(
                    ErrorKind::ConfigError,
                    format!(
                        "{}: no oscrc section carries a username; nothing to import",
                        oscrc_path.display()
                    ),
                ));
            }
            importable
        }
    };
    // `--alias` names one instance: it only applies to a single
    // import. A multi-import derives each alias from the section.
    if selected.len() > 1 && alias.is_some() {
        return Err(GeectlError::new(
            ErrorKind::ConfigError,
            format!(
                "{}: --alias names one instance; pass --apiurl to import one section with --alias, or drop --alias to import every section",
                oscrc_path.display()
            ),
        ));
    }
    // The selection guarantees a username: every path above returns
    // importable sections or errors.
    // The config path is resolved here, after the selection
    // checks, so a selection refusal surfaces before a config
    // lookup failure. Tests pass their scratch path explicitly.
    let config_path = match config_path {
        Some(path) => path.to_path_buf(),
        None => config::config_path()?,
    };
    let mut planned: Vec<(String, String, String)> = Vec::new();
    for section in &selected {
        let username = section.username.clone().unwrap_or_default();
        let section_alias = match alias {
            Some(alias) => alias.to_string(),
            None => match &section.aliases {
                Some(named) => named.clone(),
                None => config::alias_from_url(&section.apiurl)?,
            },
        };
        for (other_alias, other_url, _) in &planned {
            if other_alias.eq_ignore_ascii_case(&section_alias) {
                return Err(GeectlError::new(
                    ErrorKind::ConfigError,
                    format!(
                        "{}: oscrc sections {} and {} both derive the alias {section_alias:?}; pass --apiurl to import one with --alias",
                        oscrc_path.display(),
                        crate::url::sanitize_url_for_error(other_url),
                        crate::url::sanitize_url_for_error(&section.apiurl)
                    ),
                ));
            }
            if same_api_url(other_url, &section.apiurl).unwrap_or(false) {
                return Err(GeectlError::new(
                    ErrorKind::ConfigError,
                    format!(
                        "{}: oscrc sections {} and {} name the same instance; pass --apiurl to import one",
                        oscrc_path.display(),
                        crate::url::sanitize_url_for_error(other_url),
                        crate::url::sanitize_url_for_error(&section.apiurl)
                    ),
                ));
            }
        }
        planned.push((section_alias, section.apiurl.clone(), username));
    }
    // The whole run is checked as one batch against the config
    // file plus the earlier planned imports: checking each import
    // against the file alone lets a planned-vs-planned collision
    // through (a server/file_server pair both plan as added), and
    // the live loop below would write the first before refusing
    // the second.
    let additions: Vec<(&str, &str)> = planned
        .iter()
        .map(|(alias, apiurl, _)| (alias.as_str(), apiurl.as_str()))
        .collect();
    let outcomes = config::check_add_instances(&config_path, &additions, force)?;
    let planned: Vec<(String, String, String, config::AddInstance)> = planned
        .into_iter()
        .zip(outcomes)
        .map(|((alias, apiurl, username), outcome)| (alias, apiurl, username, outcome))
        .collect();
    let mut imports_json = Vec::new();
    for (section_alias, apiurl, username, planned_outcome) in &planned {
        let outcome = if live {
            config::add_instance(config_path.as_path(), section_alias, apiurl, force)?
        } else {
            *planned_outcome
        };
        let outcome_str = match outcome {
            config::AddInstance::Added => "added",
            config::AddInstance::Replaced => "replaced",
            config::AddInstance::AlreadyPresent => "already_present",
        };
        let (username_var, password_var, _, _, _, ssh_key_var) = obs_alias_vars(section_alias);
        imports_json.push(json!({
            "alias": section_alias,
            // The payload is diagnostics, not the import: the raw
            // apiurl still drives the import above, so a credentialed
            // apiurl redacts here and in the text rendering below,
            // which reads this payload.
            "apiurl": crate::url::sanitize_url_for_error(apiurl),
            "username": username,
            "username_var": username_var,
            "password_var": password_var,
            "ssh_key_var": ssh_key_var,
            "set_username": format!("{username_var}={username}"),
            "outcome": outcome_str,
            "written": live && outcome != config::AddInstance::AlreadyPresent,
        }));
    }
    let mut sections_json = Vec::new();
    for section in &sections {
        sections_json.push(json!({
            "apiurl": crate::url::sanitize_url_for_error(&section.apiurl),
            "username": section.username,
        }));
    }
    let written = imports_json
        .iter()
        .any(|import| import["written"].as_bool().unwrap_or(false));
    let mut payload = json!({
        "config_file": config_path.to_string_lossy(),
        "oscrc_file": oscrc_path.to_string_lossy(),
        "live": live,
        "written": written,
        "imports": imports_json,
        "sections": sections_json,
    });
    // A single import keeps the 0.3.0 scalar fields, mirroring
    // `imports[0]`; a multi-import reports only `imports`.
    if let Some(only) = payload["imports"].as_array().and_then(|imports| {
        if imports.len() == 1 {
            imports.first()
        } else {
            None
        }
    }) {
        let only = only.clone();
        if let Some(object) = payload.as_object_mut() {
            for key in [
                "alias",
                "apiurl",
                "username",
                "username_var",
                "password_var",
                "ssh_key_var",
                "set_username",
                "outcome",
            ] {
                object.insert(key.to_string(), only[key].clone());
            }
        }
    }
    Ok(payload)
}

/// The apiurls of oscrc sections, comma-separated, for error
/// messages. An apiurl can embed userinfo, so each one is
/// sanitized: the list names the instances, never a credential.
fn list_apiurls(sections: &[oscrc::OscrcSection]) -> String {
    sections
        .iter()
        .map(|s| crate::url::sanitize_url_for_error(&s.apiurl))
        .collect::<Vec<_>>()
        .join(", ")
}

fn render_config_import_oscrc_text(payload: &serde_json::Value) -> String {
    let sections = payload["sections"]
        .as_array()
        .map(|items| {
            items
                .iter()
                .map(|s| {
                    let apiurl = s["apiurl"].as_str().unwrap_or("");
                    match s["username"].as_str() {
                        Some(user) => format!("{apiurl} (username {user})"),
                        None => format!("{apiurl} (no username)"),
                    }
                })
                .collect::<Vec<_>>()
                .join(", ")
        })
        .unwrap_or_default();
    let live = payload["live"].as_bool().unwrap_or(false);
    let mut lines = vec![
        format!("oscrc: {}", payload["oscrc_file"].as_str().unwrap_or("")),
        format!("found: {sections}"),
    ];
    for import in payload["imports"].as_array().cloned().unwrap_or_default() {
        let outcome = import["outcome"].as_str().unwrap_or("");
        let action = match (live, outcome) {
            (true, "added") => "added".to_string(),
            (true, "replaced") => "replaced".to_string(),
            (true, "already_present") => "already present".to_string(),
            (false, "added") => "would add (dry run; pass --live to write)".to_string(),
            (false, "replaced") => "would replace (dry run; pass --live to write)".to_string(),
            (false, "already_present") => "already present".to_string(),
            _ => outcome.to_string(),
        };
        lines.push(format!(
            "import: {} -> {} (username {}), {action} in {}",
            import["alias"].as_str().unwrap_or(""),
            import["apiurl"].as_str().unwrap_or(""),
            import["username"].as_str().unwrap_or(""),
            payload["config_file"].as_str().unwrap_or("")
        ));
        lines.push(format!(
            "set: export {}",
            import["set_username"].as_str().unwrap_or("")
        ));
        lines.push(format!(
            "set: export {}=... (an SSH key, preferred; for api.opensuse.org register the public key in SUSE ID at id.suse.com, Settings \u{2192} Credentials \u{2192} Keys, not on the OBS profile)",
            import["ssh_key_var"].as_str().unwrap_or("")
        ));
        lines.push(format!(
            "or: export {}=... (a password as a Basic fallback only; set this yourself, geectl never stores the password, and never set it beside the SSH key)",
            import["password_var"].as_str().unwrap_or("")
        ));
    }
    lines.join("\n")
}

/// Write a payload to stdout, terminated with a trailing newline
/// (an empty payload writes nothing).
/// A closed pipe (`BrokenPipe`, e.g. the output piped to `head`) is
/// not an error — the consumer just stopped reading. Any other write
/// failure is an internal error. `println!` would panic on either;
/// this is the single stdout writer.
fn write_payload(payload: &str) -> Result<(), GeectlError> {
    let stdout = std::io::stdout();
    let mut handle = stdout.lock();
    match write!(handle, "{}", terminated(payload)) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => Ok(()),
        Err(e) => Err(GeectlError::new(ErrorKind::InternalError, e.to_string())),
    }
}

/// Terminate a payload with a trailing newline: a payload that does
/// not end with one gains one; an already-terminated payload is
/// returned untouched (so a `cat` file ending in two newlines keeps
/// both — verbatim wins over tidiness). JSON payloads never end with
/// a newline. An empty payload stays empty, so `remote cat` of an
/// empty file prints zero bytes instead of one newline.
fn terminated(payload: &str) -> String {
    if payload.is_empty() || payload.ends_with('\n') {
        payload.to_string()
    } else {
        format!("{payload}\n")
    }
}

/// Write an error to stderr, in the selected format: the JSON error
/// payload by default, `error:` + `remediation:` lines in text mode.
/// A failure to write to stderr is ignored: there is nowhere else to
/// report it, and panicking while already handling an error helps no
/// one.
fn write_error(err: &GeectlError, format: Format) {
    let stderr = std::io::stderr();
    let mut handle = stderr.lock();
    let rendered = match format {
        Format::Json => err.to_json().to_string(),
        Format::Text => render_error_text(err),
    };
    let _ = writeln!(handle, "{rendered}");
}

/// The text rendering of an error: `error: <message>` plus
/// one `remediation: <...>` line. The message is the error's
/// context when it names the failure, else the kind's one-sentence
/// message. The remediation is the error's own when one was
/// attached, else the kind's generic one — never both. The exit
/// code is unchanged.
fn render_error_text(err: &GeectlError) -> String {
    let message = if err.context.is_empty() {
        err.kind.message().to_string()
    } else {
        err.context.clone()
    };
    format!(
        "error: {message}
remediation: {}",
        err.remediation()
    )
}

pub(crate) fn real_main() -> ExitCode {
    // The osc compatibility shim: argv[0] naming `osc` parses a
    // separate tree and runs the translated geectl steps instead.
    // A non-UTF-8 argv[0] never shims (stem match fails closed).
    if std::env::args_os()
        .next()
        .is_some_and(|arg0| crate::osc_shim::is_osc_argv0(&arg0))
    {
        return real_main_osc(std::env::args_os().collect());
    }
    // Parse errors go through the single error path, not clap's
    // default (usage on stderr, exit 2, no JSON). Help and version are
    // the exception: they print clap's text to stdout and exit 0.
    // The argv is collected once, lossily, for the debug startup line
    // below. Parsing itself uses the raw `OsString` argv, so a
    // non-UTF-8 argument still gets clap's invalid-UTF-8 error instead
    // of being silently replaced by U+FFFD and sent on as a value.
    let argv = lossy_argv(std::env::args_os());
    let (cli, flags) = match crate::cli::try_parse_cli(std::env::args_os()) {
        Ok(cli) => cli,
        Err(e) => {
            use clap::error::ErrorKind as ClapErrorKind;
            match e.kind() {
                ClapErrorKind::DisplayHelp | ClapErrorKind::DisplayVersion => {
                    // Help/version text is the payload here. It already
                    // ends with a newline, so trim it before
                    // write_payload adds exactly one. A write failure
                    // is handled like the normal path (InternalError +
                    // its exit code), not swallowed: ENOSPC/EIO must
                    // not exit 0.
                    match write_payload(e.render().to_string().trim_end()) {
                        Ok(()) => return ExitCode::from(0),
                        Err(err) => {
                            // No parsed CLI here, so no selected format:
                            // parse-time errors are always JSON.
                            write_error(&err, Format::Json);
                            return ExitCode::from(err.exit_code() as u8);
                        }
                    }
                }
                _ => {
                    // No `cli` exists yet — the format flag itself may
                    // be the parse failure — so this stays JSON.
                    let err = GeectlError::new(ErrorKind::InvalidInput, e.to_string());
                    write_error(&err, Format::Json);
                    return ExitCode::from(err.exit_code() as u8);
                }
            }
        }
    };
    // The .env file loads at startup, before any command runs, and
    // only with explicit opt-in (`GEECTL_DOTENV=1` in the real
    // environment; see `load_dotenv`): without it the file is never
    // read. A missing file is fine, but a malformed, unreadable, or
    // group/other-readable file that carries `GEECTL_*` keys fails
    // fast as a config error — including for `version`, like a
    // malformed config file (see `resolve_format`). The loaded values
    // supply `GEECTL_DEBUG` below, and every later `snapshot_env`
    // call reuses the same loaded snapshot; the load itself never
    // prints a value.
    let dotenv = match load_dotenv() {
        Ok(dotenv) => dotenv,
        Err(err) => {
            write_error(&err, Format::Json);
            return ExitCode::from(err.exit_code() as u8);
        }
    };
    let dotenv_loaded = dotenv.is_some();
    // The debug channel: one backend install for the process,
    // then the startup and config lines on stderr. Off by default,
    // so without `--debug` / `GEECTL_DEBUG=1` this is a no-op.
    // Debug never fails a run: a config line that cannot be built
    // is skipped, and a stderr write failure is ignored like any
    // other diagnostic write. The backend installs only when the
    // channel is on: installing it unconditionally would raise the
    // global max level for every run, and ureq's own `debug!`
    // records would print on the first real HTTP command.
    // GEECTL_DEBUG comes from the real environment first, else the
    // .env file — the same precedence `snapshot_env` applies
    // everywhere else (main reads it before any snapshot exists).
    let debug_env = crate::env::var("GEECTL_DEBUG").ok().or_else(|| {
        dotenv
            .as_ref()
            .and_then(|map| map.get("GEECTL_DEBUG").cloned())
    });
    let (debug_enabled, debug_bodies) =
        resolve_debug(cli.debug, cli.debug_body, debug_env.as_deref());
    if debug_enabled {
        crate::debug::install();
    }
    let debug = Debug::new(debug_enabled, debug_bodies);
    if debug.enabled() {
        debug.emit(&startup_line(&argv));
        if dotenv_loaded {
            // The file name only, never a key or a value.
            debug.emit("loaded .env");
        }
        if let Some(line) = debug_config_line(cli.instance.as_deref()) {
            debug.emit(&line);
        }
    }
    // The format is resolved before `run` moves `cli`: the error
    // path needs it to render in the selected format. A resolution
    // failure (malformed config, invalid GEECTL_FORMAT) is a JSON
    // error — no format was selected yet. The local-only build
    // check-sonames read never touches the config file, so it
    // resolves leniently instead of failing on a malformed config.
    let local_only = matches!(
        cli.command,
        Some(Command::Build {
            command: crate::cli_build::BuildCommand::CheckSonames { .. }
        })
    );
    let (format, format_source) = if local_only {
        match resolve_format_local_only(cli.format, &dotenv) {
            Ok(resolved) => resolved,
            Err(err) => {
                write_error(&err, Format::Json);
                emit_metrics(&debug);
                return ExitCode::from(err.exit_code() as u8);
            }
        }
    } else {
        match resolve_format(cli.format) {
            Ok(resolved) => resolved,
            Err(err) => {
                write_error(&err, Format::Json);
                emit_metrics(&debug);
                return ExitCode::from(err.exit_code() as u8);
            }
        }
    };
    let code = match run(cli, &debug, format, format_source, flags) {
        Ok(output) => {
            let (payload, exit_code) = render_output(output, format);
            match write_payload(&payload) {
                Ok(()) => ExitCode::from(exit_code),
                Err(err) => {
                    write_error(&err, format);
                    ExitCode::from(err.exit_code() as u8)
                }
            }
        }
        Err(err) => {
            write_error(&err, format);
            ExitCode::from(err.exit_code() as u8)
        }
    };
    // The counters summary closes the debug stream: one line with
    // the run's HTTP and cache totals, on stderr only.
    emit_metrics(&debug);
    // The ssh masters a command's git operations shared are closed
    // here, after the command ran and before the process exits.
    crate::working_copy::close_ssh_control_masters();
    code
}

/// Emit the observability counters as one debug line. A no-op when
/// the channel is off, like every debug line; stdout never carries
/// the summary.
fn emit_metrics(debug: &Debug) {
    if debug.enabled() {
        debug.emit(&crate::metrics::snapshot().debug_line());
    }
}

/// The osc entry: parse the shim tree, translate to geectl steps,
/// and run each through the normal pipeline in text mode.
/// Mutations run live (osc semantics) unless `--dry-run` opted out;
/// a first failing step stops the run with its exit code.
fn real_main_osc(argv_os: Vec<OsString>) -> ExitCode {
    use crate::osc_shim::{self, OscCli, OscStep};
    // The lossy strings feed the debug startup line only; parsing
    // uses the raw argv, like the geectl path, so non-UTF-8 file
    // names survive into the leaf instead of becoming U+FFFD.
    let argv: Vec<String> = argv_os
        .iter()
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect();
    // Parse errors mirror the geectl path: help and version print
    // clap's text to stdout and exit 0, anything else is a text
    // invalid-input error (the shim has no `--format` flag, so
    // text is always the selected format).
    let osc = match OscCli::try_parse_from(&argv_os) {
        Ok(osc) => osc,
        Err(e) => {
            use clap::error::ErrorKind as ClapErrorKind;
            match e.kind() {
                ClapErrorKind::DisplayHelp | ClapErrorKind::DisplayVersion => {
                    match write_payload(e.render().to_string().trim_end()) {
                        Ok(()) => return ExitCode::from(0),
                        Err(err) => {
                            write_error(&err, Format::Text);
                            return ExitCode::from(err.exit_code() as u8);
                        }
                    }
                }
                _ => {
                    let err = GeectlError::new(ErrorKind::InvalidInput, e.to_string());
                    write_error(&err, Format::Text);
                    return ExitCode::from(err.exit_code() as u8);
                }
            }
        }
    };
    // The .env file loads like the geectl path does (opt-in via
    // `GEECTL_DOTENV=1`); a bad file fails the run the same way.
    let dotenv = match load_dotenv() {
        Ok(dotenv) => dotenv,
        Err(err) => {
            write_error(&err, Format::Text);
            return ExitCode::from(err.exit_code() as u8);
        }
    };
    let dotenv_loaded = dotenv.is_some();
    let debug_env = crate::env::var("GEECTL_DEBUG").ok().or_else(|| {
        dotenv
            .as_ref()
            .and_then(|map| map.get("GEECTL_DEBUG").cloned())
    });
    let (debug_enabled, debug_bodies) =
        resolve_debug(osc.debug || osc.verbose, false, debug_env.as_deref());
    let debug = Debug::new(debug_enabled, debug_bodies);
    if debug.enabled() {
        debug.emit(&osc_shim::startup_line_osc(&argv, osc_shim::known_flags()));
        if dotenv_loaded {
            debug.emit("loaded .env");
        }
    }
    // An alternate oscrc is never read: the one-time bridge is
    // `config import-oscrc`, and runtime reads would split the
    // credential story in two.
    if let Some(path) = &osc.config {
        let err = GeectlError::new(
            ErrorKind::InvalidInput,
            format!(
                "osc -c {path} names another oscrc; geectl never reads oscrc at runtime — bridge once with `geectl config import-oscrc`"
            ),
        );
        write_error(&err, Format::Text);
        emit_metrics(&debug);
        return ExitCode::from(err.exit_code() as u8);
    }
    // The -m/-F pair travels raw: translation resolves it after
    // every cheap refusal, so usage errors never block on `-F -`
    // stdin. One helper names the filing verbs and their message
    // flags, shared with the translator.
    let (message_opt, file_opt) = osc_shim::message_source(&osc);
    let config_path = match config::config_path() {
        Ok(path) => path,
        Err(err) => {
            write_error(&err, Format::Text);
            emit_metrics(&debug);
            return ExitCode::from(err.exit_code() as u8);
        }
    };
    let file_config = match config::load_config_at(&config_path) {
        Ok(file_config) => file_config,
        Err(err) => {
            write_error(&err, Format::Text);
            emit_metrics(&debug);
            return ExitCode::from(err.exit_code() as u8);
        }
    };
    let instances = file_config.instances;
    // The maintenance-project lookup closes over the debug channel
    // and the -A alias: it runs only for live `mr` filings that
    // name no `--incident-project` (a dry-run plan never reads).
    // Without -A the default instance resolves, like every other
    // read: only an explicit apiurl needs alias resolution first.
    let apiurl = osc.apiurl.clone();
    let instances_ref = &instances;
    let lookup = || match apiurl.as_deref() {
        Some(url) => {
            let alias = osc_shim::alias_for_apiurl(url, instances_ref)?;
            osc_shim::resolve_incident_target(&debug, Some(&alias))
        }
        None => osc_shim::resolve_incident_target(&debug, None),
    };
    // The login for the `mr` auto-cleanup match, resolved the
    // same way: it runs only for live filings from a
    // home-branches source, never on a dry-run plan.
    let login = || match apiurl.as_deref() {
        Some(url) => {
            let alias = osc_shim::alias_for_apiurl(url, instances_ref)?;
            osc_shim::resolve_authenticated_login(Some(&alias))
        }
        None => osc_shim::resolve_authenticated_login(None),
    };
    let ctx = osc_shim::OscContext {
        instances: &instances,
        working_copy: &|| osc_shim::working_copy_identity(Path::new(".")),
        message: message_opt.map(str::to_string),
        message_file: file_opt.map(str::to_string),
        read_file: &osc_shim::read_message_file,
        maintenance_project: Some(&lookup),
        authenticated_login: Some(&login),
    };
    // Translation can run HTTP lookups (the maintenance-project
    // and login closures above) before it fails, so its error
    // path closes the debug stream with the counters summary
    // like a failed step does.
    let plan = match osc_shim::translate(&osc, &ctx) {
        Ok(plan) => plan,
        Err(err) => {
            write_error(&err, Format::Text);
            emit_metrics(&debug);
            return ExitCode::from(err.exit_code() as u8);
        }
    };
    if debug.enabled() {
        // The config line names what the steps would use: the
        // translated `--instance` when `-A` resolved, else the
        // default resolution.
        if let Some(line) = debug_config_line(plan.instance.as_deref()) {
            debug.emit(&line);
        }
    }
    for step in &plan.steps {
        let code = match step {
            OscStep::Run(argv) => run_osc_step(&debug, argv),
            OscStep::BranchThenCheckout { branch, live } => {
                run_branch_checkout(&debug, branch, *live, plan.instance.as_deref())
            }
        };
        if code != ExitCode::from(0) {
            emit_metrics(&debug);
            crate::working_copy::close_ssh_control_masters();
            return code;
        }
    }
    emit_metrics(&debug);
    crate::working_copy::close_ssh_control_masters();
    ExitCode::from(0)
}

/// Parse one translated step argv into the geectl CLI. A step
/// argv that fails to parse is an internal error: the shim built
/// it, so the user cannot fix it.
fn parse_osc_step(argv: &[OsString]) -> Result<Cli, ExitCode> {
    match Cli::try_parse_from(argv.iter().map(|s| s.as_os_str())) {
        Ok(cli) => Ok(cli),
        Err(e) => {
            let err = GeectlError::new(
                ErrorKind::InternalError,
                format!("the osc shim built an unparsable geectl command: {e}"),
            );
            write_error(&err, Format::Text);
            Err(ExitCode::from(err.exit_code() as u8))
        }
    }
}

/// Run one translated step through the normal pipeline in text
/// mode: the payload prints to stdout, or the error stops the run
/// with its exit code.
fn run_osc_step(debug: &Debug, argv: &[OsString]) -> ExitCode {
    let cli = match parse_osc_step(argv) {
        Ok(cli) => cli,
        Err(code) => return code,
    };
    match run(
        cli,
        debug,
        Format::Text,
        "osc-shim",
        crate::cli::ParsedFlags::default(),
    ) {
        Ok(output) => {
            let (payload, exit_code) = render_output(output, Format::Text);
            match write_payload(&payload) {
                Ok(()) => ExitCode::from(exit_code),
                Err(err) => {
                    write_error(&err, Format::Text);
                    ExitCode::from(err.exit_code() as u8)
                }
            }
        }
        Err(err) => {
            write_error(&err, Format::Text);
            ExitCode::from(err.exit_code() as u8)
        }
    }
}

/// Run `mbranch -c`: the branch first, then a checkout of the
/// branched coordinates read back out of the live result. A dry
/// run plans only the branch (there is nothing to check out yet)
/// and says to rerun live for the checkout.
fn run_branch_checkout(
    debug: &Debug,
    branch: &[OsString],
    live: bool,
    instance: Option<&str>,
) -> ExitCode {
    let cli = match parse_osc_step(branch) {
        Ok(cli) => cli,
        Err(code) => return code,
    };
    // The branch step carries no outcome code: it is always
    // `maintenance maintenance-branch`, a leaf that exits 0 or
    // errors (outcome codes live on other leaves, e.g. the
    // request forward-check and pull-request validate), so
    // there is no code to propagate past the checkout.
    let text = match run(
        cli,
        debug,
        Format::Text,
        "osc-shim",
        crate::cli::ParsedFlags::default(),
    ) {
        Ok(output) => output.text,
        Err(err) => {
            write_error(&err, Format::Text);
            return ExitCode::from(err.exit_code() as u8);
        }
    };
    if let Err(err) = write_payload(&text) {
        // A closed pipe is not an error (see `write_payload`); any
        // other write failure reports through the text channel.
        write_error(&err, Format::Text);
        return ExitCode::from(err.exit_code() as u8);
    }
    if !live {
        // The plan above names the branch that would land; the
        // checkout waits for a live run that really branches. The
        // note write propagates failures like every other write:
        // swallowing ENOSPC here would exit 0 on a truncated run.
        match write_payload("dry run: rerun live to branch and check out the new package") {
            Ok(()) => return ExitCode::from(0),
            Err(err) => {
                write_error(&err, Format::Text);
                return ExitCode::from(err.exit_code() as u8);
            }
        }
    }
    let (project, package) = match crate::osc_shim::branch_targets(&text) {
        Ok(targets) => targets,
        Err(err) => {
            write_error(&err, Format::Text);
            return ExitCode::from(err.exit_code() as u8);
        }
    };
    let checkout = crate::osc_shim::checkout_argv(
        &project,
        Some(&package),
        None,
        true,
        instance.map(str::to_string),
    );
    run_osc_step(debug, &checkout)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commit_no_service_flag_and_legacy_alias_parse() {
        // `--no-service` is the canonical spelling; `--noservice`
        // stays as a hidden alias.
        for flag in ["--no-service", "--noservice"] {
            let cli = Cli::parse_from(["geectl", "commit", "--message", "test", flag]);
            assert!(
                matches!(
                    cli.command,
                    Some(Command::Commit {
                        noservice: true,
                        ..
                    })
                ),
                "{flag} should set noservice"
            );
        }
    }

    #[test]
    fn version_payload_is_json_with_name_and_version() {
        let cli = Cli::parse_from(["geectl", "version"]);
        let CommandOutput { payload, .. } = run(
            cli,
            &Debug::disabled(),
            Format::Json,
            "default",
            crate::cli::ParsedFlags::default(),
        )
        .unwrap();
        assert_eq!(payload["name"], "geectl");
        assert_eq!(payload["version"], env!("CARGO_PKG_VERSION"));
    }

    #[test]
    fn reviewer_group_split_across_levels_is_rejected_at_parse() {
        // The flag is not in the derive tree outside the search
        // leaf: a group given at the root, or on another leaf,
        // is a parse error, never a silent loss.
        assert!(
            crate::cli::try_parse_cli([
                "geectl",
                "--reviewer-group",
                "factory-maintainers",
                "pull-request",
                "search",
                "--reviewer-group",
                "python-maintainers",
            ])
            .is_err()
        );
        assert!(
            crate::cli::try_parse_cli([
                "geectl",
                "--reviewer-group",
                "factory-maintainers",
                "request",
                "search",
            ])
            .is_err()
        );
        assert!(
            crate::cli::try_parse_cli([
                "geectl",
                "version",
                "--reviewer-group",
                "factory-maintainers",
            ])
            .is_err()
        );
    }

    #[test]
    fn reviewer_group_repeated_on_the_request_search_leaf_parses() {
        // Repeated groups parse on the request search leaf,
        // through the actual top-level parser — extracted apart
        // from the `Search` variant, which keeps its shape.
        let (cli, flags) = crate::cli::try_parse_cli([
            "geectl",
            "request",
            "search",
            "--reviewer-group",
            "factory-maintainers",
            "--reviewer-group",
            "python-maintainers",
        ])
        .expect("repeated groups on the request search parse");
        assert_eq!(
            flags.reviewer_group,
            vec!["factory-maintainers", "python-maintainers"]
        );
        match cli.command {
            Some(Command::Request { command }) => match *command {
                crate::cli_request::RequestCommand::Search { .. } => {}
                other => panic!("unexpected command: {other:?}"),
            },
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn expect_flags_on_the_changelog_validate_leaf_parse() {
        // Repeated flags parse on the changelog validate leaf,
        // through the actual top-level parser — extracted apart
        // from the `Validate` variant, which keeps its shape.
        let (cli, flags) = crate::cli::try_parse_cli([
            "geectl",
            "changelog",
            "validate",
            "--expect-cve",
            "CVE-2026-12345",
            "--expect-cve",
            "CVE-2026-67890",
            "--expect-bug",
            "boo#1234567",
        ])
        .expect("repeated expect flags on the validate leaf parse");
        assert_eq!(flags.expect_cve, vec!["CVE-2026-12345", "CVE-2026-67890"]);
        assert_eq!(flags.expect_bug, vec!["boo#1234567"]);
        assert!(!flags.allow_history_rewrite);
        match cli.command {
            Some(Command::Changelog { command }) => match command {
                crate::cli_changelog::ChangelogCommand::Validate { .. } => {}
                other => panic!("unexpected command: {other:?}"),
            },
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn allow_history_rewrite_on_the_changelog_validate_leaf_parses() {
        // The override rides the validate leaf apart from the
        // `Validate` variant, like the expect flags, and is a
        // parse error on any other leaf.
        let (_cli, flags) = crate::cli::try_parse_cli([
            "geectl",
            "changelog",
            "validate",
            "--allow-history-rewrite",
        ])
        .expect("the override flag on the validate leaf parses");
        assert!(flags.allow_history_rewrite);
        assert!(
            crate::cli::try_parse_cli([
                "geectl",
                "changelog",
                "generate",
                "--allow-history-rewrite",
            ])
            .is_err()
        );
    }

    #[test]
    fn allow_history_rewrite_parses_on_every_submission_leaf() {
        // One flag definition, one recorded override: the
        // precommit gate, the SR filing leaves, the
        // accept-coupled forward, and the pull-request submit,
        // merge, and validate leaves carry the same flag the
        // changelog validate leaf does, and it stays a parse
        // error on leaves that judge no submission.
        for args in [
            vec![
                "geectl",
                "local-build",
                "precommit",
                ".",
                "--allow-history-rewrite",
            ],
            vec![
                "geectl",
                "request",
                "file",
                "--source-project",
                "home:alice:branches:devel:tools",
                "--source-package",
                "foo",
                "--description",
                "x",
                "--changes-entry",
                "- x",
                "--allow-history-rewrite",
            ],
            vec![
                "geectl",
                "request",
                "refile",
                "--source-project",
                "home:alice:branches:devel:tools",
                "--source-package",
                "foo",
                "--description",
                "x",
                "--changes-entry",
                "- x",
                "--supersede",
                "123",
                "--allow-history-rewrite",
            ],
            vec![
                "geectl",
                "request",
                "file-multi-action",
                "--description",
                "x",
                "--action-json",
                "{}",
                "--allow-history-rewrite",
            ],
            vec![
                "geectl",
                "request",
                "accept",
                "123",
                "--allow-history-rewrite",
            ],
            vec![
                "geectl",
                "pull-request",
                "submit",
                "--allow-history-rewrite",
            ],
            vec![
                "geectl",
                "pull-request",
                "merge",
                "obs:123",
                "--allow-history-rewrite",
            ],
            vec![
                "geectl",
                "pull-request",
                "validate",
                "gitea:openSUSE/geectl#1",
                "--allow-history-rewrite",
            ],
        ] {
            let (_cli, flags) =
                crate::cli::try_parse_cli(args.clone()).expect("the override flag parses");
            assert!(flags.allow_history_rewrite, "{args:?}");
        }
        assert!(
            crate::cli::try_parse_cli(["geectl", "version", "--allow-history-rewrite"]).is_err()
        );
    }

    #[test]
    fn augmented_leaf_flags_are_known_to_the_argv_masker() {
        // The leaf flags added by tree surgery ride the
        // augmented tree, so the masker knows their arity:
        // the boolean override does not redact the switch
        // after it, and the value flags keep their values.
        let args: Vec<String> = [
            "request",
            "accept",
            "123",
            "--allow-history-rewrite",
            "--live",
            "--expect-cve",
            "CVE-2026-12345",
            "--expect-bug",
            "boo#1234567",
            "--reviewer-group",
            "factory-reviewers",
        ]
        .iter()
        .map(|arg| arg.to_string())
        .collect();
        assert_eq!(
            crate::debug::mask_argv(&args, crate::cli::known_flags()),
            args
        );
    }

    #[test]
    fn expect_flags_split_across_levels_are_rejected_at_parse() {
        // The flags are not in the derive tree outside the validate
        // leaf: a flag given at the root, or on another leaf,
        // is a parse error, never a silent loss.
        assert!(
            crate::cli::try_parse_cli([
                "geectl",
                "--expect-cve",
                "CVE-2026-12345",
                "changelog",
                "validate",
            ])
            .is_err()
        );
        assert!(
            crate::cli::try_parse_cli([
                "geectl",
                "changelog",
                "generate",
                "--expect-cve",
                "CVE-2026-12345",
            ])
            .is_err()
        );
        assert!(
            crate::cli::try_parse_cli(["geectl", "version", "--expect-bug", "boo#1234567",])
                .is_err()
        );
    }

    #[test]
    fn no_subcommand_prints_version_payload() {
        let cli = Cli::parse_from(["geectl"]);
        assert!(
            run(
                cli,
                &Debug::disabled(),
                Format::Json,
                "default",
                crate::cli::ParsedFlags::default()
            )
            .is_ok()
        );
    }

    #[test]
    fn resolve_format_flag_wins_without_config() {
        // The flag short-circuits: no config file is read at all.
        let (format, source) = resolve_format(Some(Format::Text)).unwrap();
        assert_eq!(format, Format::Text);
        assert_eq!(source, "flag");
    }

    #[test]
    fn local_only_format_shares_the_strict_normalization() {
        // Empty and whitespace-only are unset, padded values trim,
        // and anything else fails — exactly as the strict path
        // resolves the same variable.
        assert_eq!(
            format_from_env_value(None).unwrap(),
            (Format::Json, "default")
        );
        assert_eq!(
            format_from_env_value(Some("")).unwrap(),
            (Format::Json, "default")
        );
        assert_eq!(
            format_from_env_value(Some("  ")).unwrap(),
            (Format::Json, "default")
        );
        assert_eq!(
            format_from_env_value(Some(" json ")).unwrap(),
            (Format::Json, "environment")
        );
        assert_eq!(
            format_from_env_value(Some("text")).unwrap(),
            (Format::Text, "environment")
        );
        assert!(format_from_env_value(Some("yaml")).is_err());
    }

    #[test]
    fn config_show_payload_reports_format_and_source() {
        // Without `--resolve-identity` the OBS level never
        // resolves over the network, so the source is never
        // `"obs"` — but the level depends on the machine (a git
        // identity may be configured), so the test pins the
        // shape and the text/payload agreement, not one source.
        let payload =
            config_show_payload(Format::Text, "config", None, &Debug::disabled(), false).unwrap();
        assert_eq!(payload["format"], "text");
        assert_eq!(payload["format_source"], "config");
        assert!(matches!(
            payload["identity_source"].as_str(),
            Some("config")
                | Some("env")
                | Some("git")
                | Some("obs (unresolved)")
                | Some("env (unresolved)")
                | Some("obs (error)")
                | Some("none")
        ));
        let text = render_config_show_text(&payload);
        assert!(text.contains("format: text (config)"), "{text}");
        assert!(text.contains("identity: "), "{text}");
        let source = payload["identity_source"].as_str().unwrap();
        if payload["identity"].is_null() {
            assert!(text.contains(&format!("identity: - ({source})")), "{text}");
        } else {
            assert!(
                text.contains(&format!(
                    "identity: {} ({source})",
                    payload["identity"].as_str().unwrap()
                )),
                "{text}"
            );
        }
    }

    #[test]
    fn render_auth_text_carries_the_basic_fallback_warning() {
        // `config show` warns when the resolved OBS credential
        // is Basic: a fallback only, SSH Signature preferred.
        let auth = json!({
            "status": "configured",
            "username": "alice",
            "warning": obs_basic_fallback_warning(Some("example")),
        });
        let text = render_auth_text(&auth);
        assert!(text.contains("configured (username alice)"), "{text}");
        assert!(
            text.contains("warning: Basic auth is a fallback only"),
            "{text}"
        );
        assert!(text.contains("id.suse.com"), "{text}");
        // An alias scope names the alias variables, never the
        // unsuffixed plain names the explicit instance does
        // not read.
        assert!(
            text.contains("GEECTL_OBS_USERNAME_EXAMPLE + GEECTL_OBS_SSH_KEY_EXAMPLE"),
            "{text}"
        );
        // A status without a warning renders unchanged.
        let auth = json!({"status": "configured", "username": "alice"});
        assert_eq!(render_auth_text(&auth), "configured (username alice)");
    }

    #[test]
    fn text_error_renders_message_context_and_remediation() {
        // Unified rendering (the request group owns write_error):
        // the context names the failure when present, else the kind's
        // message; there is no separate `context:` line.
        let err = GeectlError::new(ErrorKind::InvalidInput, "bad name".to_string());
        let text = render_error_text(&err);
        assert!(text.starts_with("error: bad name"));
        assert!(text.contains("remediation: fix the input and retry"));
    }

    #[test]
    fn text_error_uses_per_instance_remediation_once() {
        // A per-instance remediation replaces the kind's generic
        // line: exactly one `remediation:` line, carrying the
        // instance hint and never the generic text.
        let err = GeectlError::new(ErrorKind::InvalidInput, "refusing to forward a/b")
            .with_remediation("record the devel project first: geectl request file-change-devel");
        let text = render_error_text(&err);
        assert_eq!(
            text,
            "error: refusing to forward a/b
remediation: record the devel project first: geectl request file-change-devel"
        );
        assert_eq!(text.matches("remediation:").count(), 1);
    }

    #[test]
    fn text_error_omits_empty_context() {
        let err = GeectlError::new(ErrorKind::NotFound, String::new());
        let text = render_error_text(&err);
        assert!(!text.contains("context:"));
        assert!(text.contains("error: the requested resource does not exist"));
    }

    #[test]
    fn terminated_ensures_a_trailing_newline() {
        assert_eq!(terminated("abc"), "abc\n");
        assert_eq!(terminated("abc\n"), "abc\n");
        // Already-terminated payloads are untouched, even with more
        // than one trailing newline: verbatim wins over tidiness.
        assert_eq!(terminated("abc\n\n"), "abc\n\n");
        assert_eq!(terminated(""), "");
    }

    #[test]
    fn error_text_uses_context_when_present() {
        let with_context = GeectlError::new(ErrorKind::ConfigError, "missing credentials");
        let text = render_error_text(&with_context);
        assert!(text.starts_with("error: missing credentials"), "{text}");
        assert!(text.contains("remediation: "), "{text}");
        let bare = GeectlError::new(ErrorKind::ConfigError, "");
        assert_eq!(
            render_error_text(&bare),
            "error: the configuration is invalid\nremediation: check the configuration (flag, environment variable, or config file) and retry"
        );
    }

    #[test]
    fn build_subcommand_parses() {
        let cli = Cli::parse_from([
            "geectl",
            "build",
            "results",
            "openSUSE:Factory",
            "--code",
            "failed",
        ]);
        assert!(matches!(cli.command, Some(Command::Build { .. })));
    }

    #[test]
    fn error_text_renders_code_message_and_remediation() {
        // Unified rendering (the request group owns write_error):
        // the context names the failure in the `error:` line itself.
        let err = GeectlError::new(
            ErrorKind::ConfigError,
            "build reads need GEECTL_OBS_USERNAME + GEECTL_OBS_PASSWORD",
        );
        let text = render_error_text(&err);
        assert!(text.starts_with("error: build reads need "));
        assert!(text.contains("GEECTL_OBS_USERNAME"));
        assert!(text.contains("remediation: check the configuration"));
    }

    #[test]
    fn resolve_debug_flag_enables_without_env() {
        assert_eq!(resolve_debug(true, false, None), (true, false));
    }

    #[test]
    fn resolve_debug_env_one_enables_without_flag() {
        assert_eq!(resolve_debug(false, false, Some("1")), (true, false));
    }

    #[test]
    fn resolve_debug_env_other_values_disable_without_flag() {
        assert_eq!(resolve_debug(false, false, None), (false, false));
        assert_eq!(resolve_debug(false, false, Some("")), (false, false));
        assert_eq!(resolve_debug(false, false, Some("0")), (false, false));
        assert_eq!(resolve_debug(false, false, Some("yes")), (false, false));
    }

    #[test]
    fn resolve_debug_flag_wins_over_env() {
        assert_eq!(resolve_debug(true, false, Some("0")), (true, false));
    }

    #[test]
    fn resolve_debug_body_implies_debug() {
        assert_eq!(resolve_debug(false, true, None), (true, true));
        assert_eq!(resolve_debug(false, true, Some("0")), (true, true));
    }

    #[test]
    fn resolve_debug_flag_without_body_prints_no_bodies() {
        assert_eq!(resolve_debug(true, false, Some("1")), (true, false));
    }

    #[test]
    fn startup_line_joins_the_arguments() {
        assert_eq!(
            startup_line(&[
                "geectl".to_string(),
                "--debug".to_string(),
                "version".to_string()
            ]),
            format!("geectl {} --debug version", env!("CARGO_PKG_VERSION"))
        );
    }

    #[test]
    fn startup_line_masks_secret_flag_values() {
        let line = |args: &[&str]| {
            let owned: Vec<String> = args.iter().map(|s| s.to_string()).collect();
            startup_line(&owned)
        };
        // Separate and `=` forms of a secret-valued flag.
        let masked = line(&[
            "geectl",
            "--debug",
            "remote",
            "create-token",
            "--scm-token",
            "ghp-fake-secret",
        ]);
        assert!(!masked.contains("ghp-fake-secret"), "{masked}");
        assert!(masked.contains("--scm-token [redacted]"), "{masked}");
        let masked = line(&[
            "geectl",
            "remote",
            "create-token",
            "--scm-token=ghp-fake-secret",
        ]);
        assert!(!masked.contains("ghp-fake-secret"), "{masked}");
        assert!(masked.contains("--scm-token=[redacted]"), "{masked}");
        // A trailing secret flag with no value still masks.
        let masked = line(&["geectl", "remote", "create-token", "--scm-token"]);
        assert!(masked.ends_with("--scm-token [redacted]"), "{masked}");
        // Any credential-named flag masks by construction, not a
        // hardcoded list of today's flags.
        let masked = line(&["geectl", "x", "--api-key", "key-fake", "--password=pw-fake"]);
        assert!(!masked.contains("key-fake"), "{masked}");
        assert!(!masked.contains("pw-fake"), "{masked}");
        // A URL value carrying userinfo or a credential query pair
        // never prints its secret, whatever flag carried it.
        let masked = line(&[
            "geectl",
            "remote",
            "create-package",
            "--scmsync",
            "https://alice:pw-fake@github.com/o/r#main",
        ]);
        assert!(!masked.contains("pw-fake"), "{masked}");
        let masked = line(&["geectl", "x", "--url=https://h.example/?token=tok-fake"]);
        assert!(!masked.contains("tok-fake"), "{masked}");
        // `--apiurl` masks whole, like the osc shim.
        let masked = line(&[
            "geectl",
            "config",
            "import-oscrc",
            "--apiurl",
            "https://h.example",
        ]);
        assert!(masked.contains("--apiurl <apiurl>"), "{masked}");
        // Even after `--`, a positional spelling a secret flag
        // masks its neighbour: over-redaction is the safe side.
        let masked = line(&["geectl", "x", "--", "--scm-token", "ghp-fake-secret"]);
        assert!(!masked.contains("ghp-fake-secret"), "{masked}");
        // Non-secret arguments pass through unchanged.
        let masked = line(&["geectl", "--debug", "remote", "list-tokens"]);
        assert!(masked.ends_with("--debug remote list-tokens"), "{masked}");
    }

    #[test]
    fn startup_line_without_arguments_has_no_trailing_space() {
        assert_eq!(
            startup_line(&["geectl".to_string()]),
            format!("geectl {}", env!("CARGO_PKG_VERSION"))
        );
    }

    #[test]
    #[cfg(unix)]
    fn lossy_argv_replaces_non_utf8_arguments() {
        use std::os::unix::ffi::OsStringExt;
        let argv = lossy_argv(
            vec![
                std::ffi::OsString::from("geectl"),
                std::ffi::OsString::from_vec(vec![0xff, 0xfe]),
            ]
            .into_iter(),
        );
        assert_eq!(argv[0], "geectl");
        assert!(argv[1].contains('\u{FFFD}'), "argv[1]: {:?}", argv[1]);
    }

    /// A scratch directory under the system temp dir, removed on
    /// drop. The counter keeps parallel tests in one process apart.
    struct ImportTempDir(std::path::PathBuf);

    impl ImportTempDir {
        fn new(tag: &str) -> Self {
            use std::sync::atomic::{AtomicUsize, Ordering};
            static COUNTER: AtomicUsize = AtomicUsize::new(0);
            let dir = crate::env::temp_dir().join(format!(
                "geectl-import-oscrc-{tag}-{}-{}",
                std::process::id(),
                COUNTER.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir_all(&dir).unwrap();
            ImportTempDir(dir)
        }
    }

    impl Drop for ImportTempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// The scratch config path inside an import test's temp dir:
    /// the import reads and writes only this file, passed
    /// explicitly instead of through `HOME` / `XDG_CONFIG_HOME`.
    fn import_config_path(dir: &ImportTempDir) -> std::path::PathBuf {
        dir.0.join("geectl").join("config.toml")
    }

    const IMPORT_TWO_SECTIONS: &str = "\
[general]
apiurl = https://api.opensuse.org

[https://api.opensuse.org]
user = fakeuser@example.com
pass = fake-password-7XQ2
aliases = opensuse

[https://api.suse.de]
user = otheruser
pass = fake-password-9ZQ4
";

    fn write_import_oscrc(dir: &ImportTempDir, text: &str) -> std::path::PathBuf {
        let path = dir.0.join("oscrc");
        std::fs::write(&path, text).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        path
    }

    #[test]
    fn config_import_oscrc_payload_imports_every_section() {
        let dir = ImportTempDir::new("multi");
        let config_path = import_config_path(&dir);
        let oscrc = write_import_oscrc(&dir, IMPORT_TWO_SECTIONS);
        let payload =
            config_import_oscrc_payload(Some(&oscrc), None, None, false, false, Some(&config_path))
                .unwrap();
        let imports = payload["imports"].as_array().unwrap();
        assert_eq!(imports.len(), 2);
        assert_eq!(imports[0]["alias"], "opensuse");
        assert_eq!(imports[0]["apiurl"], "https://api.opensuse.org");
        assert_eq!(imports[0]["username"], "fakeuser@example.com");
        assert_eq!(imports[0]["outcome"], "added");
        assert_eq!(imports[0]["username_var"], "GEECTL_OBS_USERNAME_OPENSUSE");
        assert_eq!(imports[0]["password_var"], "GEECTL_OBS_PASSWORD_OPENSUSE");
        assert_eq!(imports[1]["alias"], "api_suse_de");
        assert_eq!(imports[1]["apiurl"], "https://api.suse.de");
        assert_eq!(imports[1]["username"], "otheruser");
        // A multi-import reports only `imports`: no scalar mirrors.
        assert!(payload["alias"].is_null(), "{payload}");
        assert!(payload["outcome"].is_null(), "{payload}");
        assert!(!payload["written"].as_bool().unwrap());
        // The password is never in the payload.
        assert!(
            !payload.to_string().contains("fake-password-7XQ2"),
            "{payload}"
        );
        assert!(
            !payload.to_string().contains("fake-password-9ZQ4"),
            "{payload}"
        );
        let text = render_config_import_oscrc_text(&payload);
        assert!(text.contains("import: opensuse -> https://api.opensuse.org (username fakeuser@example.com), would add (dry run; pass --live to write)"), "{text}");
        assert!(text.contains("import: api_suse_de -> https://api.suse.de (username otheruser), would add (dry run; pass --live to write)"), "{text}");
        assert!(
            text.contains("set: export GEECTL_OBS_USERNAME_OPENSUSE=fakeuser@example.com"),
            "{text}"
        );
        assert!(
            text.contains("set: export GEECTL_OBS_USERNAME_API_SUSE_DE=otheruser"),
            "{text}"
        );
        assert!(
            text.contains(
                "set: export GEECTL_OBS_SSH_KEY_OPENSUSE=... (an SSH key, preferred; \
                 for api.opensuse.org register the public key in SUSE ID at \
                 id.suse.com"
            ),
            "{text}"
        );
        assert!(
            text.contains(
                "or: export GEECTL_OBS_PASSWORD_OPENSUSE=... (a password as a Basic \
                 fallback only"
            ),
            "{text}"
        );
    }

    #[test]
    fn config_import_oscrc_credentialed_apiurl_is_refused_without_echo() {
        // A credentialed apiurl never reaches the
        // payload — check_add_instance refuses userinfo first — so
        // the refusal itself must name no credential.
        let dir = ImportTempDir::new("credentialed-refused");
        let config_path = import_config_path(&dir);
        let oscrc = write_import_oscrc(
            &dir,
            "[https://user:MARKER@api.example.org]\nuser = fakeuser@example.com\npass = fake-password-7XQ2\n",
        );
        let err =
            config_import_oscrc_payload(Some(&oscrc), None, None, false, false, Some(&config_path))
                .unwrap_err();
        assert!(!err.context.contains("MARKER"), "{}", err.context);
        assert!(
            err.context.contains("must not contain userinfo"),
            "{}",
            err.context
        );
        // The --apiurl selection refusal echoes the wanted URL too.
        let err = config_import_oscrc_payload(
            Some(&oscrc),
            Some("https://user:MARKER@api.example.org"),
            None,
            false,
            false,
            Some(&config_path),
        )
        .unwrap_err();
        assert!(!err.context.contains("MARKER"), "{}", err.context);
    }

    #[test]
    fn config_import_oscrc_duplicate_alias_never_echoes_a_credentialed_apiurl() {
        // A credentialed section refuses at parse, before alias
        // planning, and the refusal names no credential.
        let dir = ImportTempDir::new("credentialed-dup");
        let config_path = import_config_path(&dir);
        let oscrc = write_import_oscrc(
            &dir,
            "[https://api.example.org]\nuser = a@example.com\npass = fake-password-7XQ2\n\n[https://user:MARKER@api.example.org]\nuser = b@example.com\npass = fake-password-9ZQ4\n",
        );
        let err =
            config_import_oscrc_payload(Some(&oscrc), None, None, false, false, Some(&config_path))
                .unwrap_err();
        assert!(!err.context.contains("MARKER"), "{}", err.context);
        assert!(
            err.context.contains("must not contain userinfo"),
            "{}",
            err.context
        );
    }

    #[test]
    fn config_import_oscrc_same_instance_never_echoes_a_credentialed_apiurl() {
        // Same host, different alias: the same-instance check
        // fails closed on userinfo (split_api_url refuses it), so
        // the import refuses at check_add_instance instead — and
        // that refusal names no credential either. The
        // same-instance error's sanitization is defence in depth
        // for a path this function cannot reach with a credential.
        let dir = ImportTempDir::new("credentialed-same");
        let config_path = import_config_path(&dir);
        let oscrc = write_import_oscrc(
            &dir,
            "[https://api.example.org]\nuser = a@example.com\npass = fake-password-7XQ2\n\n[https://user:MARKER@api.example.org]\nuser = b@example.com\npass = fake-password-9ZQ4\naliases = other-name\n",
        );
        let err =
            config_import_oscrc_payload(Some(&oscrc), None, None, false, false, Some(&config_path))
                .unwrap_err();
        assert!(!err.context.contains("MARKER"), "{}", err.context);
        assert!(
            err.context.contains("must not contain userinfo"),
            "{}",
            err.context
        );
    }

    #[test]
    fn config_import_oscrc_payload_single_import_keeps_scalar_fields() {
        let dir = ImportTempDir::new("single");
        let config_path = import_config_path(&dir);
        let oscrc = write_import_oscrc(
            &dir,
            "[https://api.opensuse.org]\nuser = fakeuser@example.com\npass = fake-password-7XQ2\n",
        );
        let payload =
            config_import_oscrc_payload(Some(&oscrc), None, None, false, false, Some(&config_path))
                .unwrap();
        assert_eq!(payload["imports"].as_array().unwrap().len(), 1);
        assert_eq!(payload["alias"], "api_opensuse_org");
        assert_eq!(payload["apiurl"], "https://api.opensuse.org");
        assert_eq!(payload["username"], "fakeuser@example.com");
        assert_eq!(payload["outcome"], "added");
        let text = render_config_import_oscrc_text(&payload);
        assert!(text.contains("import: api_opensuse_org -> https://api.opensuse.org (username fakeuser@example.com), would add (dry run; pass --live to write)"), "{text}");
    }

    #[test]
    fn config_import_oscrc_payload_apiurl_picks_one() {
        let dir = ImportTempDir::new("apiurl");
        let config_path = import_config_path(&dir);
        let oscrc = write_import_oscrc(&dir, IMPORT_TWO_SECTIONS);
        let payload = config_import_oscrc_payload(
            Some(&oscrc),
            Some("https://api.suse.de"),
            None,
            false,
            false,
            Some(&config_path),
        )
        .unwrap();
        let imports = payload["imports"].as_array().unwrap();
        assert_eq!(imports.len(), 1);
        assert_eq!(imports[0]["alias"], "api_suse_de");
        assert_eq!(imports[0]["apiurl"], "https://api.suse.de");
    }

    #[test]
    fn config_import_oscrc_payload_alias_with_many_sections_is_an_error() {
        let dir = ImportTempDir::new("alias-many");
        let config_path = import_config_path(&dir);
        let oscrc = write_import_oscrc(&dir, IMPORT_TWO_SECTIONS);
        let err = config_import_oscrc_payload(
            Some(&oscrc),
            None,
            Some("both"),
            false,
            false,
            Some(&config_path),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.context.contains("--alias"), "{}", err.context);
        assert!(err.context.contains("--apiurl"), "{}", err.context);
    }

    #[test]
    fn config_import_oscrc_payload_live_writes_every_instance() {
        let dir = ImportTempDir::new("live");
        let config_path = import_config_path(&dir);
        let oscrc = write_import_oscrc(&dir, IMPORT_TWO_SECTIONS);
        let payload =
            config_import_oscrc_payload(Some(&oscrc), None, None, false, true, Some(&config_path))
                .unwrap();
        assert!(payload["written"].as_bool().unwrap());
        assert_eq!(payload["imports"][0]["outcome"], "added");
        assert_eq!(payload["imports"][1]["outcome"], "added");
        let config_text =
            std::fs::read_to_string(dir.0.join("geectl").join("config.toml")).unwrap();
        assert!(
            config_text.contains("opensuse = \"https://api.opensuse.org\""),
            "{config_text}"
        );
        assert!(
            config_text.contains("api_suse_de = \"https://api.suse.de\""),
            "{config_text}"
        );
        // A second live run finds both already present.
        let payload =
            config_import_oscrc_payload(Some(&oscrc), None, None, false, true, Some(&config_path))
                .unwrap();
        assert!(!payload["written"].as_bool().unwrap());
        assert_eq!(payload["imports"][0]["outcome"], "already_present");
        assert_eq!(payload["imports"][1]["outcome"], "already_present");
    }

    #[test]
    fn config_import_oscrc_payload_force_replace_colliding_with_another_alias_fails_before_writing()
    {
        let dir = ImportTempDir::new("force-collide");
        let config_path = import_config_path(&dir);
        std::fs::create_dir_all(dir.0.join("geectl")).unwrap();
        std::fs::write(
            dir.0.join("geectl").join("config.toml"),
            "[instances]\na = \"https://api.one.example\"\nb = \"https://api.two.example\"\n",
        )
        .unwrap();
        let oscrc = write_import_oscrc(
            &dir,
            "[https://api.three.example]\nuser = u3\naliases = c\n\n[https://api.two.example]\nuser = u2\naliases = a\n",
        );
        // The second import is a forced replace of `a` onto `b`'s
        // URL: the plan must fail before the first import (`c`)
        // writes anything.
        let err =
            config_import_oscrc_payload(Some(&oscrc), None, None, true, true, Some(&config_path))
                .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.context.contains("\"b\""), "{}", err.context);
        let config_text =
            std::fs::read_to_string(dir.0.join("geectl").join("config.toml")).unwrap();
        assert_eq!(
            config_text,
            "[instances]\na = \"https://api.one.example\"\nb = \"https://api.two.example\"\n",
            "{config_text}"
        );
    }

    #[test]
    fn config_import_oscrc_payload_file_prefixed_pair_fails_before_writing() {
        // A server/file_server pair planned in one multi-import:
        // neither is in the config file yet, so checking each
        // against the file alone plans both as added and the live
        // run writes the first before refusing the second. The
        // plan must refuse the pair before any write, either order,
        // dry-run and live alike.
        for (tag, oscrc_text) in [
            (
                "file-pair",
                "[https://api.one.example]
user = u1
aliases = server

[https://api.two.example]
user = u2
aliases = file_server
",
            ),
            (
                "file-pair-rev",
                "[https://api.two.example]
user = u2
aliases = file_server

[https://api.one.example]
user = u1
aliases = server
",
            ),
        ] {
            for live in [false, true] {
                let dir = ImportTempDir::new(tag);
                let config_path = import_config_path(&dir);
                let oscrc = write_import_oscrc(&dir, oscrc_text);
                let err = config_import_oscrc_payload(
                    Some(&oscrc),
                    None,
                    None,
                    false,
                    live,
                    Some(&config_path),
                )
                .unwrap_err();
                assert_eq!(err.kind(), ErrorKind::ConfigError);
                assert!(
                    err.context.contains("collide in credential variables"),
                    "{}",
                    err.context
                );
                assert!(
                    !config_path.exists(),
                    "live={live}: partial write landed: {}",
                    std::fs::read_to_string(&config_path).unwrap_or_default()
                );
            }
        }
    }

    #[test]
    fn config_import_oscrc_payload_unspliceable_table_fails_before_writing() {
        // An inline [instances] table cannot be spliced: the plan
        // must refuse before the first import writes, dry-run and
        // live alike, leaving the file byte-identical.
        for live in [false, true] {
            let dir = ImportTempDir::new("inline-table");
            let config_path = import_config_path(&dir);
            std::fs::create_dir_all(dir.0.join("geectl")).unwrap();
            let before = "instances = { a = \"https://api.one.example\" }\n";
            std::fs::write(&config_path, before).unwrap();
            let oscrc = write_import_oscrc(
                &dir,
                "[https://api.two.example]\nuser = u2\naliases = b\n\n[https://api.three.example]\nuser = u3\naliases = c\n",
            );
            let err = config_import_oscrc_payload(
                Some(&oscrc),
                None,
                None,
                false,
                live,
                Some(&config_path),
            )
            .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::ConfigError);
            assert_eq!(std::fs::read_to_string(&config_path).unwrap(), before);
        }
    }

    #[test]
    fn config_import_oscrc_payload_duplicate_derived_alias_fails_before_writing() {
        let dir = ImportTempDir::new("dup-alias");
        let config_path = import_config_path(&dir);
        let oscrc = write_import_oscrc(
            &dir,
            "[https://api.opensuse.org]\nuser = fakeuser\n\n[https://api.opensuse.org:443]\nuser = otheruser\n",
        );
        let err =
            config_import_oscrc_payload(Some(&oscrc), None, None, false, true, Some(&config_path))
                .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(
            err.context.contains("conflicting oscrc values"),
            "{}",
            err.context
        );
        // Nothing was written: the plan failed before the first write.
        assert!(!dir.0.join("geectl").join("config.toml").exists());
    }
}
