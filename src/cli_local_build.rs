//! `local-build` — the podman build vertical's command group: build
//! a package in the container, run its `_service` services, the
//! precommit gate, `spec-cleaner`, wipe a build root, prune the
//! cache, manage the daily periodic cleanup, enter the preserved
//! build root to run repro commands, and read the log of the last
//! local build.
//!
//! Thin like `service` and `build`: the flags mirror the library
//! parameters, the JSON payload carries the typed record, and the
//! text renderer prints the same values in a human-readable form.
//! The service leaves, the wipe leaf, and the log leaf make no
//! server calls, so no credentials resolve there: a half-set
//! credential env never breaks a local run. The build leaf fetches buildinfo/buildconfig
//! on a live run, so it resolves the endpoint's credentials; its
//! dry run resolves them too, and touches nothing.
//!
//! Mutations are gated on the global `--live`: without it, each
//! command prints the plan only (the library dry run) and touches
//! nothing. With it, the run executes in the container. A failing
//! service or a failing `pre_checkin.sh` fails the command with a
//! non-zero exit. One leaf takes its confirmation from its own
//! `--apply` flag as well as the global `--live`: `prune` deletes
//! with either — the plan is the default — because the scheduled
//! task runs exactly `prune --apply` and the leaf's confirmation
//! is the flag itself.
//!
//! Two mutations no flag names still go through the dry-run guard
//! (`DryRun::allow`): the first live `build` records the
//! would-install of the periodic schedule, and `prune --apply`
//! records the would-delete — a dry run prints the plan entry
//! instead of mutating.
//!
//! Coordinate header (design rule 1): every text rendering opens
//! with one header line echoing the query coordinates (`directory:
//! …`, plus `mode: …` and `service: …` when the query carries
//! them). The log leaf is a content command (design rule 4): its
//! text is the log verbatim, so no header is prepended; the
//! coordinates, log path, verdict, exit code, and truncation flag
//! ride in the JSON payload only (a DOCUMENTED omission).

use crate::auth::EnvObsAuth;
use crate::buildcrab::{BuildEngine, BuildcrabOptions};
use crate::config;
use crate::debug::Debug;
use crate::error::{ErrorKind, GeectlError};
use crate::http::{Timeout, UreqClient};
use crate::local_build::{
    BuildLog, BuildRecord, BuildRequest, ChrootRecord, EvictionReport, LocalBuild, PrecommitRecord,
    ServiceRunMode, ServiceRunRecord, ServiceRunRequest, SpecCleanerResult, WipeOutcome,
    validate_build_request,
};
use crate::obs::{DryRun, ObsClient};
use crate::output::CommandOutput;
use crate::periodic::{self, PeriodicOs, PeriodicOutcome, PeriodicStatus};
use crate::table::with_header;
use crate::validators::ValidatorRegistry;
use clap::{Args, Subcommand};
use serde_json::json;
use std::path::{Path, PathBuf};

/// The engine flags on `local-build build`. Buildcrab is the
/// default and only engine; naming another engine refuses.
#[derive(Debug, Args)]
pub struct EngineFlags {
    /// The build engine: `buildcrab`, the default and only
    /// local-build engine (linked; self-executed on Linux
    /// matching-arch hosts, a supplied pinned binary
    /// elsewhere). Any other value refuses.
    #[arg(long, default_value = "buildcrab")]
    engine: String,
    /// The pinned buildcrab binary to deliver into the
    /// container, for hosts that cannot self-execute the
    /// linked engine (macOS, cross-arch). Defaults to
    /// `build.buildcrab_binary` in the config; absent on
    /// such a host refuses.
    #[arg(long)]
    buildcrab_binary: Option<PathBuf>,
    /// The distro the buildcrab request names (e.g.
    /// `openSUSE:Factory`). Defaults to
    /// `build.buildcrab_distro` in the config.
    #[arg(long)]
    buildcrab_distro: Option<String>,
    /// The distro release the buildcrab request names.
    /// Defaults to `build.buildcrab_distro_release` in the
    /// config.
    #[arg(long)]
    buildcrab_distro_release: Option<String>,
}

/// The `local-build` subcommands. Names are the library operation
/// names in kebab-case, grouped under the top-level noun.
#[derive(Debug, Subcommand)]
pub enum LocalBuildCommand {
    /// Run the `_service` file's services in the container,
    /// filtered by the run mode.
    ServiceRun {
        /// The source directory carrying the `_service` file.
        directory: PathBuf,
        /// The run mode: run, manualrun, precommit, localrun,
        /// disabledrun. `precommit` selects the trylocal,
        /// localonly, disabled, and manual services; it is not
        /// the precommit gate and does not run `pre_checkin.sh`
        /// (use the `precommit` leaf for the gate). `localrun`
        /// selects the disabled services too, so a local run
        /// completes the tree without hand-editing `_service`;
        /// manual services never run under `localrun` - they run
        /// only under `manualrun` and `precommit`.
        #[arg(
            long,
            default_value = "run",
            value_parser = ["run", "manualrun", "precommit", "localrun", "disabledrun"]
        )]
        mode: String,
        /// Run only this service: it must be defined in the
        /// `_service` file and selected by the run mode — naming
        /// a service selects it, it does not force its mode.
        #[arg(long)]
        service: Option<String>,
        /// The OBS project the services validate against: in a
        /// git checkout it names the parent project, in an OBS
        /// checkout it defaults to the checkout's project, and a
        /// value that disagrees with the checkout refuses.
        #[arg(long)]
        project: Option<String>,
        /// Timeout in seconds for the whole run (1 to 604800).
        #[arg(long, default_value_t = 3600)]
        timeout_secs: u64,
    },
    /// The precommit gate: the `precommit`-mode service run, then
    /// `pre_checkin.sh` when the source directory carries one.
    ///
    /// The script step is part of the gate, not of the service
    /// mode: the mode filter alone runs services only.
    ///
    /// The script runs twice: a second run must change nothing,
    /// so a generated file is never hand-edited — a diff fails
    /// the gate.
    Precommit {
        /// The source directory carrying the `_service` file and
        /// optionally `pre_checkin.sh`.
        directory: PathBuf,
        /// The OBS project the services validate against: in a
        /// git checkout it names the parent project, in an OBS
        /// checkout it defaults to the checkout's project, and a
        /// value that disagrees with the checkout refuses.
        #[arg(long)]
        project: Option<String>,
        /// Timeout in seconds for the whole gate (1 to 604800).
        #[arg(long, default_value_t = 3600)]
        timeout_secs: u64,
    },
    /// Run `spec-cleaner` on a spec in the container.
    SpecCleaner {
        /// The source directory carrying the spec.
        directory: PathBuf,
        /// The spec file, inside the source directory.
        spec: PathBuf,
        /// Extra arguments for `spec-cleaner`, after `--`.
        #[arg(last = true)]
        args: Vec<String>,
        /// Timeout in seconds for the run (1 to 604800).
        #[arg(long, default_value_t = 3600)]
        timeout_secs: u64,
    },
    /// Build the package in the container: the run-mode service
    /// run, the precommit gate, then the engine build.
    ///
    /// A failing pre-step fails the command before the build runs.
    /// The build flow's gate is script-only: it runs
    /// `pre_checkin.sh` against the run-mode outputs and never
    /// runs manual or disabled services - the server build runs
    /// neither, so a local build must not either. Use the
    /// standalone `precommit` leaf to prepare a tree that needs
    /// them. The gate runs no submission validators: a build
    /// submits nothing, so a pristine checkout the server
    /// already accepted builds even when the standalone
    /// `precommit` leaf would refuse it, and no `.changes`
    /// entry is required before building. The leaf and the
    /// filing check enforce the submission validators.
    Build {
        /// The source directory (spec + sources).
        directory: PathBuf,
        /// The OBS project the package belongs to.
        #[arg(long)]
        project: String,
        /// The repository to build for (e.g. `standard`).
        #[arg(long = "repository", alias = "repo", value_name = "REPOSITORY")]
        repo: String,
        /// The architecture to build for; must equal the host arch.
        #[arg(long, default_value_t = std::env::consts::ARCH.to_string(), hide_default_value = true)]
        arch: String,
        /// The multibuild flavor; required when the source carries
        /// a `_multibuild` file. One invocation builds one flavor.
        #[arg(long)]
        flavor: Option<String>,
        /// Wipe the root before building. Forced on a rerun after a
        /// failed build in the same root, unless `--no-init` is set.
        #[arg(long)]
        clean: bool,
        /// The release number, passed through to the engine.
        #[arg(long)]
        release: Option<String>,
        /// Allow build dependencies from other users' `home:`
        /// projects (their packages run code in the build root).
        /// Without this such builds are refused.
        #[arg(long)]
        trust_all_projects: bool,
        /// Force an image pull even when the local image is fresh.
        #[arg(long)]
        refresh_image: bool,
        /// Build against another project instead of `project`:
        /// buildinfo, buildconfig, the trust check, and dep
        /// resolution use it. The root stays keyed by `project`.
        #[arg(long)]
        alternative_project: Option<String>,
        /// Build in this directory instead of the derived
        /// cache-dir root.
        #[arg(long)]
        root: Option<PathBuf>,
        /// Skip the root initialization. Refuses by name: the
        /// buildcrab request carries no reused-root form yet.
        #[arg(long = "no-init", alias = "noinit")]
        noinit: bool,
        /// Use the preinstall image when the buildinfo offers
        /// one. Refuses by name: the contract field is not wired
        /// to the offered image yet.
        #[arg(long)]
        preinstall_image: bool,
        /// Run the build container privileged. Refuses by name:
        /// the build container runs rootless.
        #[arg(long)]
        privileged: bool,
        /// Save the built RPMs into this directory (created when
        /// missing) on a green build.
        #[arg(long, short = 'k')]
        keep_rpms: Option<PathBuf>,
        /// Prefer RPMs from this directory when installing the
        /// build root: a dep whose file is there is used instead of
        /// the cached or downloaded copy.
        #[arg(long, short = 'p')]
        prefer_packages: Option<PathBuf>,
        /// Caller macro define, `name value`, repeatable.
        #[arg(long = "define")]
        defines: Vec<String>,
        /// Build-condition feature to enable, repeatable.
        #[arg(long = "with")]
        with_features: Vec<String>,
        /// Build-condition feature to disable, repeatable.
        #[arg(long = "without")]
        without_features: Vec<String>,
        /// Run `%check` (the backend default when neither
        /// `--checks` nor `--no-checks` is given).
        #[arg(long, conflicts_with = "no_checks")]
        checks: bool,
        /// Skip `%check`.
        #[arg(long = "no-checks")]
        no_checks: bool,
        /// Parallel job count for the engine; absent leaves
        /// the backend default.
        #[arg(long)]
        jobs: Option<std::num::NonZeroU32>,
        /// Timeout in seconds for the whole run (1 to 604800).
        #[arg(long, default_value_t = 3600)]
        timeout_secs: u64,
        /// The engine selection (see `EngineFlags`).
        #[command(flatten)]
        engine_flags: Box<EngineFlags>,
    },
    /// Wipe a build root: delete its contents (the lock file
    /// stays). A mutation: dry-run is the default (only the
    /// plan is printed); `--live` performs the wipe. The marker
    /// check and the in-use lock are safety invariants, never
    /// bypassed.
    Wipe {
        /// The repository the root was built for. Required
        /// unless `--root` names the root directly.
        #[arg(required_unless_present = "root")]
        repo: Option<String>,
        /// The architecture the root was built for. Required
        /// unless `--root` names the root directly.
        #[arg(required_unless_present = "root")]
        arch: Option<String>,
        /// The source directory (spec + sources); the package
        /// comes from the spec file in it, like the build.
        /// Required unless `--root` names the root directly.
        #[arg(required_unless_present = "root")]
        spec: Option<PathBuf>,
        /// The OBS project the package belongs to. Required
        /// unless `--root` names the root directly.
        #[arg(long, required_unless_present = "root")]
        project: Option<String>,
        /// The multibuild flavor; required when the source
        /// carries a `_multibuild` file.
        #[arg(long)]
        flavor: Option<String>,
        /// The root to wipe, named directly. Conflicts with
        /// the coordinates: when set, the root is wiped as named.
        #[arg(long, conflicts_with_all = ["repo", "arch", "spec", "project", "flavor"])]
        root: Option<PathBuf>,
    },
    /// Print the eviction plan (what would be evicted, in order,
    /// with bytes); delete only with `--apply` or `--live`. The plan
    /// is the default: the leaf's own `--apply` is the confirmation,
    /// so the scheduled
    /// task runs exactly `prune --apply`.
    Prune {
        /// Delete what the plan lists.
        #[arg(long)]
        apply: bool,
    },
    /// Install the daily periodic cleanup for this platform: write
    /// the scheduler entry and enable it. A mutation: dry-run is
    /// the default (only the plan is printed); `--live` performs
    /// the install.
    PeriodicInstall,
    /// Remove the daily periodic cleanup for this platform: disable
    /// the scheduler entry, then remove its files. A mutation:
    /// dry-run is the default (only the plan is printed); `--live`
    /// performs the uninstall.
    PeriodicUninstall,
    /// Show whether the daily periodic cleanup is installed and
    /// enabled on this platform. Read-only.
    PeriodicStatus,
    /// Enter the preserved build root of the last build and
    /// run the repro commands read from stdin in it.
    Chroot {
        /// The source directory (spec + sources); the package
        /// comes from the spec file in it, like the build.
        directory: PathBuf,
        /// The OBS project the package belongs to.
        #[arg(long)]
        project: String,
        /// The repository the root was built for (e.g. `standard`).
        #[arg(long = "repository", alias = "repo", value_name = "REPOSITORY")]
        repo: String,
        /// The architecture the root was built for; defaults to the host arch.
        #[arg(long, default_value_t = std::env::consts::ARCH.to_string(), hide_default_value = true)]
        arch: String,
        /// The multibuild flavor; required when the source
        /// carries a `_multibuild` file.
        #[arg(long)]
        flavor: Option<String>,
        /// Timeout in seconds for the whole run (1 to 604800).
        #[arg(long, default_value_t = 3600)]
        timeout_secs: u64,
        /// The build engine: `buildcrab`, the default and only
        /// local-build engine. Any other value refuses.
        #[arg(long, default_value = "buildcrab")]
        engine: String,
        /// The pinned buildcrab binary to deliver into the
        /// container, for hosts that cannot self-execute the
        /// linked engine (macOS, cross-arch). Defaults to
        /// `build.buildcrab_binary` in the config; absent on
        /// such a host refuses.
        #[arg(long)]
        buildcrab_binary: Option<PathBuf>,
    },
    /// Read the log of the last local build: the `<root>/.build.log`
    /// the build's coordinates name, or — with no coordinates —
    /// the newest log across the package's build roots.
    /// A read: no `--live` needed. The
    /// text is the log verbatim (design rule 4);
    /// the verdict, exit code, log path, and truncation flag ride in
    /// the JSON payload.
    Log {
        /// The source directory (spec + sources); the package comes
        /// from the spec file in it, like the build.
        spec: PathBuf,
        /// The OBS project the package belongs to.
        #[arg(long)]
        project: String,
        /// The repository the root was built for. Omit together
        /// with the architecture to read the newest log instead.
        /// The flag spelling matches the build leaf.
        #[arg(long = "repository", alias = "repo", value_name = "REPOSITORY")]
        repo: Option<String>,
        /// The architecture the root was built for. Omit together
        /// with the repository to read the newest log instead.
        #[arg(long)]
        arch: Option<String>,
        /// The multibuild flavor; required when the source carries
        /// a `_multibuild` file.
        #[arg(long)]
        flavor: Option<String>,
        /// Print only the last N lines of the log.
        #[arg(long)]
        tail: Option<usize>,
        /// Read the whole log without the 4 MiB cap.
        #[arg(long)]
        full: bool,
    },
}

/// The warning `service-run --mode precommit` carries: the mode
/// selects the precommit services only, while the `precommit` leaf
/// runs those services plus `pre_checkin.sh`. Same token, two
/// coverages — the leaf says so instead of letting the run read
/// as the gate. `None` for every other mode.
fn service_run_precommit_warning(mode: ServiceRunMode) -> Option<&'static str> {
    match mode {
        ServiceRunMode::Precommit => Some(
            "service-run --mode precommit runs only the precommit-mode services; \
            it is not the precommit gate and does not run pre_checkin.sh — \
            use `geectl local-build precommit` for the gate",
        ),
        _ => None,
    }
}

/// Resolve the buildcrab distro target as one pair. The
/// distro resolves flag over config over the project name's
/// own proof (Factory, Leap:<release>); a release only ever
/// travels with the distro it was named for: a flag distro
/// takes the flag release, a config distro takes the flag
/// release over the config release, and the derived release
/// fills in only when the resolved distro is the derived id.
/// A project that proves nothing leaves the distro empty and
/// the validator refuses naming the flag and config keys.
fn resolve_buildcrab_target(
    flag_distro: Option<&str>,
    flag_release: Option<&str>,
    config: &config::Config,
    derived: Option<(String, Option<String>)>,
) -> (Option<String>, Option<String>) {
    let derived_release_for = |distro: &str| match &derived {
        Some((id, release)) if id == distro => release.clone(),
        _ => None,
    };
    if let Some(distro) = flag_distro {
        let release = flag_release
            .map(str::to_string)
            .or_else(|| derived_release_for(distro));
        return (Some(distro.to_string()), release);
    }
    if let Some(distro) = &config.build_buildcrab_distro {
        let release = flag_release
            .map(str::to_string)
            .or_else(|| config.build_buildcrab_distro_release.clone())
            .or_else(|| derived_release_for(distro));
        return (Some(distro.clone()), release);
    }
    match derived {
        Some((distro, derived_release)) => {
            // An orphan config release (no config distro) was
            // named for no distro here and does not attach to
            // the derived one; an explicit flag release does.
            let release = flag_release.map(str::to_string).or(derived_release);
            (Some(distro), release)
        }
        None => (None, None),
    }
}

/// The `Build` request from the arm's fields, validated after
/// the client resolves: a bad coordinate (project, repo, arch,
/// timeout) fails as `InvalidInput` once credentials resolve, and
/// as `MissingCredentials` without them. The arm reuses it.
#[allow(clippy::too_many_arguments)]
fn validated_build_request(
    directory: &Path,
    project: &str,
    repo: &str,
    arch: &str,
    flavor: Option<&str>,
    clean: bool,
    release: Option<&str>,
    trust_all_projects: bool,
    refresh_image: bool,
    alternative_project: Option<&str>,
    root: Option<&PathBuf>,
    noinit: bool,
    preinstall_image: bool,
    privileged: bool,
    keep_rpms: Option<&PathBuf>,
    prefer_packages: Option<&PathBuf>,
    timeout_secs: u64,
    defines: &[String],
    with_features: &[String],
    without_features: &[String],
    checks: Option<bool>,
    jobs: Option<std::num::NonZeroU32>,
    engine: &str,
    buildcrab_binary: Option<&PathBuf>,
    buildcrab_distro: Option<&str>,
    buildcrab_distro_release: Option<&str>,
    config: &config::Config,
    live: bool,
) -> Result<BuildRequest, GeectlError> {
    let mut req = BuildRequest::new(directory.to_path_buf(), project, repo, arch);
    req.flavor = flavor.map(str::to_string);
    req.clean = clean;
    req.release = release.map(str::to_string);
    req.trust_all_projects = trust_all_projects;
    req.refresh_image = refresh_image;
    req.alternative_project = alternative_project.map(str::to_string);
    req.root = root.cloned();
    req.noinit = noinit;
    req.preinstall_image = preinstall_image;
    req.privileged = privileged;
    req.keep_rpms = keep_rpms.cloned();
    req.prefer_packages = prefer_packages.cloned();
    crate::cli::validate_timeout_secs("--timeout-secs", timeout_secs, false)?;
    req.timeout_secs = timeout_secs;
    req.defines = defines.to_vec();
    req.with_features = with_features.to_vec();
    req.without_features = without_features.to_vec();
    req.checks = checks;
    req.jobs = jobs;
    req.dry_run = !live;
    req.engine = BuildEngine::from_name(engine)?;
    // The buildcrab options resolve flag over config, always:
    // buildcrab is the only engine, so a missing binary or
    // distro refuses in the validator naming the config keys.
    let binary = buildcrab_binary
        .cloned()
        .or_else(|| config.build_buildcrab_binary.as_ref().map(PathBuf::from));
    // The distro resolves flag over config over the project
    // name's own proof (Factory, Leap:<release>); a project
    // that proves nothing leaves it empty and the validator
    // refuses naming the flag and config keys.
    let derived = crate::buildcrab::derive_distro(req.fetch_project());
    let (distro, distro_release) =
        resolve_buildcrab_target(buildcrab_distro, buildcrab_distro_release, config, derived);
    req.buildcrab = Some(BuildcrabOptions {
        binary,
        distro: distro.unwrap_or_default(),
        distro_release,
    });
    validate_build_request(&req)?;
    Ok(req)
}

/// Run a `local-build` command, returning the JSON payload and its
/// text rendering.
pub fn run_local_build(
    command: LocalBuildCommand,
    debug: &Debug,
    live: bool,
    instance: Option<&str>,
) -> Result<CommandOutput, GeectlError> {
    let path = config::config_path()?;
    let file_config = config::load_config_at(&path)?;
    let effective = config::effective_config(&file_config)?;
    let obs_url = config::obs_base_url(instance, &file_config)?;
    let default_url = config::obs_base_url(None, &file_config)?;
    // Credentials resolve strictly and eagerly for the leaves
    // that read from the server (see `auth::dispatch_for_call`):
    // a half-configured, conflicting, or malformed set fails fast
    // here, in dry-run too, and a missing credential fails closed
    // before any backend is contacted. A live build uses them for
    // its own reads (it fetches buildinfo/buildconfig then; its
    // gate runs no submission validators and reads no base).
    // The standalone precommit leaf reads the base in either
    // mode, but only for a recognized checkout whose source
    // carries a spec — and only once the services have run,
    // since a service can generate the first spec: the leaf's
    // client is resolved here, before the precommit runs, so a
    // standalone precommit with no checkout or no spec still
    // resolves credentials.
    // The service leaves make no server calls, so they never
    // build a client. With `--instance` the credentials resolve
    // strictly from the alias's own variables.
    let http = UreqClient::new(Timeout::default())?.with_debug(debug.clone());
    let client = if matches!(
        &command,
        LocalBuildCommand::Precommit { .. } | LocalBuildCommand::Build { .. }
    ) {
        Some(
            ObsClient::with_base_and_credentials(
                &http,
                &obs_url,
                EnvObsAuth::credentials_for_call(
                    &obs_url,
                    &default_url,
                    instance,
                    &file_config.instances,
                )?,
            )?
            .with_debug(debug.clone()),
        )
    } else {
        None
    };
    // Every leaf's timeout is bounded here, after the client
    // resolves (so a bad timeout fails as InvalidInput once
    // credentials resolve, like the other coordinates) and
    // before any arm mints a deadline from it: an unbounded
    // value would overflow `Instant + Duration` in the
    // vertical. The build leaf validates again in
    // `validated_build_request`, which other callers reach
    // directly.
    let timeout_secs = match &command {
        LocalBuildCommand::ServiceRun { timeout_secs, .. }
        | LocalBuildCommand::Precommit { timeout_secs, .. }
        | LocalBuildCommand::SpecCleaner { timeout_secs, .. }
        | LocalBuildCommand::Build { timeout_secs, .. }
        | LocalBuildCommand::Chroot { timeout_secs, .. } => Some(*timeout_secs),
        _ => None,
    };
    if let Some(timeout_secs) = timeout_secs {
        crate::cli::validate_timeout_secs("--timeout-secs", timeout_secs, false)?;
    }
    // A build's request is built and validated after the client
    // resolves: a bad coordinate fails as InvalidInput once
    // credentials resolve. The arm reuses the validated request
    // below.
    let build_req = if let LocalBuildCommand::Build {
        directory,
        project,
        repo,
        arch,
        flavor,
        clean,
        release,
        trust_all_projects,
        refresh_image,
        alternative_project,
        root,
        noinit,
        preinstall_image,
        privileged,
        keep_rpms,
        prefer_packages,
        defines,
        with_features,
        without_features,
        checks,
        no_checks,
        jobs,
        timeout_secs,
        engine_flags,
    } = &command
    {
        Some(validated_build_request(
            directory,
            project,
            repo,
            arch,
            flavor.as_deref(),
            *clean,
            release.as_deref(),
            *trust_all_projects,
            *refresh_image,
            alternative_project.as_deref(),
            root.as_ref(),
            *noinit,
            *preinstall_image,
            *privileged,
            keep_rpms.as_ref(),
            prefer_packages.as_ref(),
            *timeout_secs,
            defines,
            with_features,
            without_features,
            if *checks {
                Some(true)
            } else if *no_checks {
                Some(false)
            } else {
                None
            },
            *jobs,
            &engine_flags.engine,
            engine_flags.buildcrab_binary.as_ref(),
            engine_flags.buildcrab_distro.as_deref(),
            engine_flags.buildcrab_distro_release.as_deref(),
            &effective.config,
            live,
        )?)
    } else {
        None
    };
    // The source-vs-base validator registry: the built-ins run
    // in the standalone precommit leaf; the build flow's gate
    // records them skipped and builds.
    let validators = ValidatorRegistry::new();
    let mut vertical = LocalBuild::from_config(client.as_ref(), &effective.config)?
        .with_debug(debug.clone())
        .with_validators(Some(&validators));
    if let LocalBuildCommand::Chroot {
        buildcrab_binary: Some(binary),
        ..
    } = &command
    {
        vertical = vertical.with_buildcrab_binary(Some(binary.clone()));
    }
    match command {
        LocalBuildCommand::ServiceRun {
            directory,
            mode,
            service,
            project,
            timeout_secs,
        } => {
            let mode = ServiceRunMode::from_command_name(&mode)?;
            if let Some(warning) = service_run_precommit_warning(mode) {
                eprintln!("warning: {warning}");
            }
            let mut req = ServiceRunRequest::new(directory.clone(), mode);
            req.service = service.clone();
            req.project = project;
            req.timeout_secs = timeout_secs;
            req.dry_run = !live;
            let record = vertical.service_run(&req)?;
            let mut header = match &service {
                Some(service) => format!(
                    "directory: {} mode: {} service: {service}",
                    directory.display(),
                    mode.command_name()
                ),
                None => format!(
                    "directory: {} mode: {}",
                    directory.display(),
                    mode.command_name()
                ),
            };
            if let Some(project) = &record.project {
                header.push_str(&format!(" project: {project}"));
            }
            let text = with_header(&header, render_service_run(&record));
            let payload = json!({
                "directory": directory,
                "mode": mode.command_name(),
                "service": service,
                "project": record.project.clone(),
                "dry_run": !live,
                "record": record,
            });
            Ok(CommandOutput::new(payload, text))
        }
        LocalBuildCommand::Precommit {
            directory,
            project,
            timeout_secs,
        } => {
            let record = vertical.precommit(&directory, project.as_deref(), timeout_secs, !live)?;
            let mut header = format!("directory: {}", directory.display());
            if let Some(project) = &record.services.project {
                header.push_str(&format!(" project: {project}"));
            }
            let text = with_header(&header, render_precommit(&record));
            let payload = json!({
                "directory": directory,
                "project": record.services.project.clone(),
                "dry_run": !live,
                "record": record,
            });
            Ok(CommandOutput::new(payload, text))
        }
        LocalBuildCommand::SpecCleaner {
            directory,
            spec,
            args,
            timeout_secs,
        } => {
            let result = vertical.spec_cleaner(&directory, &spec, &args, timeout_secs, !live)?;
            let text = with_header(
                &format!(
                    "directory: {} spec: {}",
                    directory.display(),
                    spec.display()
                ),
                render_spec_cleaner(&result),
            );
            let payload = json!({
                "directory": directory,
                "spec": spec,
                "dry_run": !live,
                "result": result,
            });
            Ok(CommandOutput::new(payload, text))
        }
        LocalBuildCommand::Build {
            directory,
            project,
            repo,
            arch,
            flavor,
            alternative_project,
            noinit,
            privileged,
            keep_rpms,
            prefer_packages,
            timeout_secs,
            // The rest (clean, release, trust, refresh, root,
            // preinstall) lives in the pre-validated request above.
            ..
        } => {
            // One invocation does the whole loop: the run-mode
            // service run fetches the sources, the precommit gate
            // runs pre_checkin.sh, then the engine builds. A
            // failing pre-step fails the command before the build
            // runs. The run-mode step already covers
            // trylocal/localonly services, so the gate skips them
            // (the run record names them): the run-mode services
            // run once. The build flow's gate is script-only:
            // manual and disabled services are never run by it.
            // The build reproduces the server build, and the
            // server never runs either mode, so auto-running them
            // here would make local builds diverge from server
            // builds - the script in the build flow sees only the
            // run-mode outputs, unlike the standalone precommit
            // leaf, which runs the full precommit selection first.
            // A script that needs a manual or disabled service's
            // output runs that service by hand before building.
            // The gate also runs no submission validators: it
            // records them skipped, so a pristine checkout
            // builds; the standalone leaf enforces them.
            // The request is built and validated first: a bad
            // coordinate (project, repo, arch, timeout) fails
            // before any service runs or script executes — the
            // pre-steps take no project or arch, so they cannot
            // reject one themselves.
            // Built and validated after the client resolves, so
            // a bad coordinate fails as InvalidInput once
            // credentials resolve.
            let build_req = build_req.expect("Build arm builds its request above");
            // First live build installs the daily cleanup schedule,
            // so nobody has to remember `periodic-install`. Best
            // effort only: a missing scheduler never fails the
            // build, and a dry run installs nothing. The notice is
            // printed when the install happens, so it is not lost
            // when the build itself fails. The install is a
            // mutation the build does not ask for by name, so it
            // goes through the dry-run guard like every other
            // mutation: a dry run records the would-install in
            // the plan instead of installing.
            let dry_run = DryRun::new(!live);
            let auto_install_notice =
                if dry_run.allow("install the daily periodic cache cleanup on first live build") {
                    auto_install_periodic_notice()
                } else {
                    None
                };
            if let Some(notice) = &auto_install_notice {
                eprintln!("{notice}");
            }
            let mut service_req = ServiceRunRequest::new(directory.clone(), ServiceRunMode::Run);
            service_req.timeout_secs = timeout_secs;
            service_req.dry_run = !live;
            // One budget for the whole run: the service run, the
            // precommit gate, and the engine build share a single
            // deadline minted here, so a slow pre-step leaves less
            // time for the build instead of each phase taking a
            // fresh full timeout.
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(timeout_secs);
            let services = vertical.service_run_with_deadline(&service_req, deadline)?;
            let precommit = vertical.precommit_with_deadline(
                &directory,
                None,
                timeout_secs,
                deadline,
                !live,
                Some(&services),
            )?;
            let record = vertical.build_with_deadline(&build_req, deadline)?;
            let mut header = format!(
                "directory: {} project: {project} repo: {repo} arch: {arch}",
                directory.display()
            );
            if let Some(alt) = &alternative_project {
                header.push_str(&format!(" alternative-project: {alt}"));
            }
            if let Some(flavor) = &flavor {
                header.push_str(&format!(" flavor: {flavor}"));
            }
            let text = with_header(
                &header,
                format!(
                    "services:\n{}\nprecommit:\n{}\nbuild:\n{}",
                    render_service_run(&services),
                    render_precommit(&precommit),
                    render_build(&record)
                ),
            );
            let payload = json!({
                "directory": directory,
                "project": project,
                "repo": repo,
                "arch": arch,
                "flavor": flavor,
                "alternative_project": alternative_project,
                "no_init": noinit,
                "privileged": privileged,
                "keep_rpms": keep_rpms,
                "prefer_packages": prefer_packages,
                "engine": record.engine.name(),
                "dry_run": !live,
                "plan": dry_run.plan(),
                "periodic_auto_install": auto_install_notice,
                "services": services,
                "precommit": precommit,
                "record": record,
            });
            Ok(CommandOutput::new(payload, text))
        }
        LocalBuildCommand::Wipe {
            repo,
            arch,
            spec,
            project,
            flavor,
            root,
        } => {
            let outcome = match (&root, &repo, &arch, &spec, &project) {
                (Some(root), _, _, _, _) => vertical.wipe_named_root(root, !live)?,
                (None, Some(repo), Some(arch), Some(spec), Some(project)) => {
                    vertical.wipe_source_root(spec, project, repo, arch, &flavor, !live)?
                }
                // Unreachable: clap requires the coordinates
                // unless --root is set — kept as a defensive
                // error rather than an unwrap.
                (None, _, _, _, _) => {
                    return Err(GeectlError::new(
                        ErrorKind::InvalidInput,
                        "wipe needs the repository, architecture, source directory and project, or --root",
                    ));
                }
            };
            let header = match &root {
                Some(root) => format!("root: {}", root.display()),
                None => match (&spec, &project, &repo, &arch, &flavor) {
                    (Some(spec), Some(project), Some(repo), Some(arch), Some(flavor)) => format!(
                        "spec: {} project: {project} repo: {repo} arch: {arch} flavor: {flavor}",
                        spec.display()
                    ),
                    (Some(spec), Some(project), Some(repo), Some(arch), None) => format!(
                        "spec: {} project: {project} repo: {repo} arch: {arch}",
                        spec.display()
                    ),
                    // Unreachable: same clap guarantee as above.
                    _ => String::new(),
                },
            };
            let text = with_header(&header, render_wipe(&outcome));
            let payload = json!({
                "spec": spec,
                "project": project,
                "repo": repo,
                "arch": arch,
                "flavor": flavor,
                "root": root,
                "dry_run": !live,
                "outcome": outcome,
            });
            Ok(CommandOutput::new(payload, text))
        }
        LocalBuildCommand::Prune { apply } => {
            // `--apply` is the leaf's own confirmation, and `--live`
            // counts as `--apply`: the scheduled task runs exactly
            // `prune --apply`, and the plan is the default. The
            // deletion still goes through the dry-run guard, so a
            // plan run records the would-delete instead of deleting.
            let apply = apply || live;
            let dry_run = DryRun::new(!apply);
            let report = if dry_run.allow("delete the local build cache") {
                vertical.prune_apply()?
            } else {
                vertical.prune_plan()?
            };
            let header = format!("cache: {}", vertical.cache_dir().display());
            let text = with_header(&header, render_prune(&report, apply));
            let payload = json!({
                "cache_dir": vertical.cache_dir(),
                "dry_run": !apply,
                "report": report,
            });
            Ok(CommandOutput::new(payload, text))
        }
        LocalBuildCommand::PeriodicInstall => {
            let os = periodic_os()?;
            let exe = std::env::current_exe().map_err(|e| {
                GeectlError::new(
                    ErrorKind::InternalError,
                    format!("cannot resolve the geectl binary path: {e}"),
                )
            })?;
            let home = periodic::resolve_home()?;
            let xdg = crate::env::var("XDG_CONFIG_HOME").ok();
            let outcome = periodic::install(os, &exe, &home, xdg.as_deref(), !live)?;
            let header = format!("periodic: {}", os.name());
            let text = with_header(&header, render_periodic_outcome(&outcome, true));
            let payload = json!({
                "platform": os.name(),
                "dry_run": !live,
                "outcome": outcome,
            });
            Ok(CommandOutput::new(payload, text))
        }
        LocalBuildCommand::PeriodicUninstall => {
            let os = periodic_os()?;
            let home = periodic::resolve_home()?;
            let xdg = crate::env::var("XDG_CONFIG_HOME").ok();
            let outcome = periodic::uninstall(os, &home, xdg.as_deref(), !live)?;
            let header = format!("periodic: {}", os.name());
            let text = with_header(&header, render_periodic_outcome(&outcome, false));
            let payload = json!({
                "platform": os.name(),
                "dry_run": !live,
                "outcome": outcome,
            });
            Ok(CommandOutput::new(payload, text))
        }
        LocalBuildCommand::PeriodicStatus => {
            let os = periodic_os()?;
            let home = periodic::resolve_home()?;
            let xdg = crate::env::var("XDG_CONFIG_HOME").ok();
            let status = periodic::status(os, &home, xdg.as_deref())?;
            let header = format!("periodic: {}", os.name());
            let text = with_header(&header, render_periodic_status(&status));
            let payload = json!({
                "platform": os.name(),
                "status": status,
            });
            Ok(CommandOutput::new(payload, text))
        }
        LocalBuildCommand::Chroot {
            directory,
            project,
            repo,
            arch,
            flavor,
            timeout_secs,
            engine,
            buildcrab_binary: _,
        } => {
            BuildEngine::from_name(&engine)?;
            let commands = read_stdin_commands()?;
            let record = vertical.build_chroot(
                &directory,
                &project,
                &repo,
                &arch,
                &flavor,
                &commands,
                timeout_secs,
                !live,
            )?;
            let mut header = format!(
                "directory: {} project: {project} repo: {repo} arch: {arch}",
                directory.display()
            );
            if let Some(flavor) = &flavor {
                header.push_str(&format!(" flavor: {flavor}"));
            }
            let text = with_header(&header, render_chroot(&record));
            let payload = json!({
                "directory": directory,
                "project": project,
                "repo": repo,
                "arch": arch,
                "flavor": flavor,
                "dry_run": !live,
                "record": record,
            });
            Ok(CommandOutput::new(payload, text))
        }
        LocalBuildCommand::Log {
            repo,
            arch,
            spec,
            project,
            flavor,
            tail,
            full,
        } => {
            // Both coordinates or neither: one alone names no root,
            // and the newest-log read takes no coordinates at all.
            match (repo, arch) {
                (Some(repo), Some(arch)) => {
                    let log = vertical
                        .build_log_for_source(&spec, &project, &repo, &arch, &flavor, tail, full)?;
                    Ok(log_result(
                        &spec, &project, &repo, &arch, &flavor, tail, full, &log,
                    ))
                }
                (None, None) => {
                    let (log, repo, arch) = vertical
                        .build_log_newest_for_source(&spec, &project, &flavor, tail, full)?;
                    Ok(log_result(
                        &spec, &project, &repo, &arch, &flavor, tail, full, &log,
                    ))
                }
                _ => Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    "local-build log takes --repository and --arch together: pass both, or neither to read the newest log",
                )),
            }
        }
    }
}

/// The first-run auto-install, resolved and swallowed: any missing
/// piece (unsupported platform, no home, no binary path) or any
/// install failure is a quiet skip, never a build failure.
fn auto_install_periodic_notice() -> Option<String> {
    let os = periodic_os().ok()?;
    let exe = std::env::current_exe().ok()?;
    let home = periodic::resolve_home().ok()?;
    let xdg = crate::env::var("XDG_CONFIG_HOME").ok();
    periodic::maybe_auto_install(os, &exe, &home, xdg.as_deref())
}

/// The current platform's schedule, or `UnsupportedOs` where no
/// schedule ships.
fn periodic_os() -> Result<PeriodicOs, GeectlError> {
    PeriodicOs::current().ok_or_else(|| {
        GeectlError::new(
            ErrorKind::UnsupportedOs,
            format!("no periodic cleanup ships on {}", std::env::consts::OS),
        )
    })
}

/// Prepend the one-line coordinate header to a text rendering
/// (design rule 1): `header` first, then the body unchanged.
/// A service run as text: the dry-run plan (image plus one argv
/// line per planned service), or the run's per-service exit codes
/// plus the image digest. An empty run reports that no services
/// were selected.
fn render_service_run(record: &ServiceRunRecord) -> String {
    if record.dry_run {
        match &record.plan {
            Some(plan) if !plan.services.is_empty() => {
                let mut lines = vec![format!("image: {}", plan.image)];
                for service in &plan.services {
                    lines.push(format!("{}: {}", service.name, service.argv.join(" ")));
                }
                lines.join("\n")
            }
            _ => "no services selected".to_string(),
        }
    } else if record.ran.is_empty() {
        "no services selected".to_string()
    } else {
        let mut lines: Vec<String> = record
            .ran
            .iter()
            .map(|run| format!("{}: exit {}", run.name, run.exit_code))
            .collect();
        lines.push(format!(
            "image: {}",
            record.image_digest.as_deref().unwrap_or("<unknown>")
        ));
        lines.join("\n")
    }
}

/// A precommit record as text: the service run, then the
/// `pre_checkin.sh` line — ran with its exit code, not present, or
/// not evaluated on a dry run.
fn render_precommit(record: &PrecommitRecord) -> String {
    let mut text = render_service_run(&record.services);
    if !record.services_skipped.is_empty() {
        text.push('\n');
        text.push_str(&format!(
            "services skipped (already ran in the run-mode step): {}",
            record.services_skipped.join(", ")
        ));
    }
    let line = if record.dry_run {
        "pre_checkin.sh: not evaluated (dry run)".to_string()
    } else if record.pre_checkin.ran {
        format!(
            "pre_checkin.sh: ran, exit {}",
            record.pre_checkin.exit_code.unwrap_or(-1)
        )
    } else {
        "pre_checkin.sh: not present".to_string()
    };
    text.push('\n');
    text.push_str(&line);
    for warning in &record.warnings {
        text.push('\n');
        text.push_str(warning);
    }
    for skipped in &record.skipped {
        text.push('\n');
        text.push_str(skipped);
    }
    text
}

/// A `spec-cleaner` result as text: the dry-run plan argv, or the
/// exit code plus the tool's stdout and stderr when non-empty.
fn render_spec_cleaner(result: &SpecCleanerResult) -> String {
    if result.dry_run {
        match &result.plan {
            Some(argv) => format!("plan: {}", argv.join(" ")),
            None => "no plan".to_string(),
        }
    } else {
        let mut lines = vec![format!("exit: {}", result.exit_code)];
        if !result.stdout.is_empty() {
            lines.push(result.stdout.clone());
        }
        if !result.stderr.is_empty() {
            lines.push(result.stderr.clone());
        }
        lines.join("\n")
    }
}

/// A build record as text: the dry-run plan (image, root, repo,
/// arch, flavor, the new-flag fields when set, and the engine argv),
/// or the verdict with the exit code, log path, RPMs, rpmlint and
/// check summaries, image digest, engine version, root, cache
/// numbers, and eviction, plus the trusted foreign projects when
/// any were accepted.
fn render_build(record: &BuildRecord) -> String {
    if record.dry_run {
        match &record.plan {
            Some(plan) => {
                let mut lines = vec![
                    format!("plan: {}", plan.argv.join(" ")),
                    format!("image: {}", plan.image),
                    format!("root: {}", plan.root.display()),
                    format!("repo: {}", plan.repo),
                    format!("arch: {}", plan.arch),
                ];
                if let Some(flavor) = &plan.flavor {
                    lines.push(format!("flavor: {flavor}"));
                }
                if let Some(alt) = &plan.alternative_project {
                    lines.push(format!("alternative-project: {alt}"));
                }
                if plan.trust_all_projects {
                    lines.push("trust-all-projects: true".to_string());
                }
                if plan.privileged {
                    lines.push("privileged: true".to_string());
                }
                if let Some(keep) = &plan.keep_rpms {
                    lines.push(format!("keep-rpms: {}", keep.display()));
                }
                if let Some(prefer) = &plan.prefer_packages {
                    lines.push(format!("prefer-packages: {}", prefer.display()));
                }
                if let Some(buildcrab) = &plan.buildcrab {
                    lines.push(format!("engine: {}", plan.engine.name()));
                    lines.push(format!(
                        "buildcrab: {} ({:?}, pin {}, contract {})",
                        buildcrab.binary.display(),
                        buildcrab.delivery,
                        buildcrab.pin.sha,
                        buildcrab.pin.contract_version
                    ));
                    match &buildcrab.distro_release {
                        Some(release) => {
                            lines.push(format!("distro: {} {release}", buildcrab.distro))
                        }
                        None => lines.push(format!("distro: {}", buildcrab.distro)),
                    }
                }
                lines.join("\n")
            }
            None => "no plan".to_string(),
        }
    } else {
        let mut lines = vec![
            format!("verdict: {}", record.verdict),
            format!("exit: {}", record.exit_code),
            format!("log: {}", record.log_path.display()),
        ];
        if record.rpms.is_empty() {
            lines.push("rpms: none".to_string());
        } else {
            for rpm in &record.rpms {
                lines.push(format!("rpm: {}", rpm.display()));
            }
        }
        for rpm in &record.kept_rpms {
            lines.push(format!("kept-rpm: {}", rpm.display()));
        }
        for reason in &record.unjudged_rpms {
            lines.push(format!("unjudged-rpms: {reason}"));
        }
        lines.push(format!(
            "rpmlint: {} errors, {} warnings (badness {})",
            record.rpmlint.errors, record.rpmlint.warnings, record.rpmlint.badness
        ));
        if let Some(checks) = &record.checks {
            lines.push(format!(
                "check: {} passed, {} failed of {}",
                checks.passed, checks.failed, checks.total
            ));
        }
        lines.push(format!(
            "image: {}",
            record.image_digest.as_deref().unwrap_or("<unknown>")
        ));
        lines.push(format!(
            "engine: {}",
            record.engine_version.as_deref().unwrap_or("<unknown>")
        ));
        lines.push(format!("engine-kind: {}", record.engine.name()));
        if let Some(verdict) = &record.buildcrab_verdict {
            if verdict.is_success() {
                lines.push(format!(
                    "buildcrab-verdict: success ({} artifacts)",
                    verdict.manifest.artifacts.len()
                ));
            } else {
                lines.push(format!("buildcrab-verdict: {}", verdict.failure_summary()));
            }
        }
        if record.root_reused {
            lines.push(format!("root: {} (reused)", record.root_path.display()));
        } else {
            lines.push(format!("root: {}", record.root_path.display()));
        }
        if record.clean_forced {
            lines.push(
                "clean: forced (previous build in this root failed, or its record is corrupt)"
                    .to_string(),
            );
        }
        lines.push(format!(
            "container: {}",
            if record.privileged {
                "privileged"
            } else {
                "rootless"
            }
        ));
        lines.push(format!(
            "sccache: {}",
            match record.sccache {
                Some(true) => "used",
                Some(false) => "unavailable",
                None => "unresolved",
            }
        ));
        let mut cache = format!(
            "cache: pkg {} hits, {} misses",
            record.cache.pkg_hits, record.cache.pkg_misses
        );
        if record.cache.pkg_preferred > 0 {
            cache.push_str(&format!(", {} preferred", record.cache.pkg_preferred));
        }
        if let Some(hits) = record.cache.sccache_hits {
            cache.push_str(&format!(", sccache {hits} hits"));
        }
        lines.push(cache);
        if let Some(image) = &record.preinstall_image {
            lines.push(format!("preinstall-image: {image}"));
        }
        if !record.trusted_foreign_projects.is_empty() {
            lines.push(format!(
                "trusted-foreign-projects: {}",
                record.trusted_foreign_projects.join(", ")
            ));
        }
        lines.extend(render_eviction_summary(&record.eviction, true));
        lines.join("\n")
    }
}

/// A wipe as text: the dry-run plan, or the performed wipe. The
/// plan names the entry count and bytes the wipe would delete; a
/// root without the marker reports that there is nothing to wipe
/// instead of failing the plan — the live wipe refuses it, like
/// the build refuses an unknown root. A corrupt marker fails the
/// plan outright: only a missing marker reports the absence.
fn render_wipe(outcome: &WipeOutcome) -> String {
    if outcome.dry_run {
        if outcome.existed {
            format!(
                "would wipe {} entries ({} bytes) at {}",
                outcome.entries,
                outcome.bytes,
                outcome.root.display()
            )
        } else {
            format!("no geectl build root at {}", outcome.root.display())
        }
    } else {
        format!(
            "wiped {} entries ({} bytes) at {}",
            outcome.entries,
            outcome.bytes,
            outcome.root.display()
        )
    }
}

/// The eviction outcome lines the build record and the prune run
/// share: the ran/plan line, the shortfall, the failures, and the
/// notices. A shortfall only exists when the eviction ran — the
/// only writes to it are the plan and apply paths — so it sits
/// inside the ran arm; failures and notices are reported either
/// way, including the lock-skip and under-cap runs that never
/// ran. Each caller keeps only its own extra lines:
/// the build record's surrounding fields, the prune plan/item
/// lines, and the prune not-ran line, which the build record does
/// not render.
fn render_eviction_summary(report: &EvictionReport, applied: bool) -> Vec<String> {
    let mut lines = Vec::new();
    if report.ran {
        if applied {
            lines.push(format!(
                "eviction: ran, freed {} bytes ({} items)",
                report.freed_bytes,
                report.evicted.len()
            ));
        } else {
            lines.push(format!(
                "eviction: plan, would free {} bytes ({} items)",
                report.freed_bytes,
                report.evicted.len()
            ));
        }
        if report.shortfall_bytes > 0 {
            lines.push(format!(
                "eviction shortfall: {} bytes",
                report.shortfall_bytes
            ));
        }
    }
    if !report.failures.is_empty() {
        lines.push(format!("eviction failures: {}", report.failures.join("; ")));
    }
    if !report.notices.is_empty() {
        lines.push(format!("eviction notices: {}", report.notices.join("; ")));
    }
    lines
}

/// A prune run as text: the plan, or the performed eviction. The
/// plan lists what would be evicted, in order, with bytes; the
/// applied run lists what was evicted. A run that evicts nothing
/// says so, and a run skipped on the eviction lock says so — the
/// lock failure is in the report either way. A notice alone (an
/// under-cap run whose current digest could not be read) is not
/// a lock skip.
fn render_prune(report: &EvictionReport, applied: bool) -> String {
    let mut lines = Vec::new();
    if !report.ran {
        if report.failures.is_empty() {
            lines.push("eviction: nothing to evict".to_string());
        } else {
            lines.push("eviction: skipped, another eviction holds the lock".to_string());
        }
    }
    let mut summary = render_eviction_summary(report, applied);
    // The per-item lines sit between the ran/plan line and the
    // shortfall/failures lines.
    if report.ran {
        lines.push(summary.remove(0));
    }
    for item in &report.evicted {
        lines.push(format!(
            "eviction: {} {} ({} bytes, {})",
            item.kind, item.path, item.bytes, item.reason
        ));
    }
    lines.append(&mut summary);
    lines.join("\n")
}

/// An install or uninstall run as text: the plan in a dry run, the
/// performed run with `--live`. Files first, then the commands.
fn render_periodic_outcome(outcome: &PeriodicOutcome, install: bool) -> String {
    let mut lines = vec![format!("task: {}", outcome.label)];
    for file in &outcome.files {
        let verb = if outcome.dry_run {
            if install {
                "would write"
            } else {
                "would remove"
            }
        } else if install {
            "wrote"
        } else {
            "removed"
        };
        lines.push(format!("{verb}: {}", file.display()));
    }
    for command in &outcome.commands {
        if outcome.dry_run {
            lines.push(format!("would run: {}", command.join(" ")));
        } else {
            lines.push(format!("ran: {}", command.join(" ")));
        }
    }
    lines.join("\n")
}
/// The largest stdin payload `chroot` reads: 64 KiB, matching the
/// config and secret file caps, and far below the exec `ARG_MAX` the
/// joined `--shell-cmd` would otherwise die at. An unbounded read
/// lets `yes | ...` grow memory without bound.
const MAX_STDIN_COMMANDS_BYTES: usize = 64 * 1024;

/// The most repro commands one `chroot` run takes: a repro is a
/// handful of fragments, and the byte cap above bounds the total
/// size either way — the count cap bounds the join and the argv
/// handling for many tiny lines.
const MAX_STDIN_COMMANDS: usize = 1024;

/// Read the repro commands from stdin, one per line: blank lines
/// are dropped, the rest are shell fragments for the root, in
/// order. A terminal on stdin is refused instead of blocking on a
/// read that never arrives: there is no interactive shell to fall
/// back to. The read is capped at [`MAX_STDIN_COMMANDS_BYTES`]
/// bytes and [`MAX_STDIN_COMMANDS`] commands: anything larger is
/// invalid input, not a read.
fn read_stdin_commands() -> Result<Vec<String>, GeectlError> {
    use std::io::IsTerminal;
    if std::io::stdin().is_terminal() {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            "chroot reads repro commands from stdin; pipe them in (no interactive shell)",
        ));
    }
    read_commands_from(std::io::stdin())
}

/// Read repro commands from `reader`, capped: one byte past the byte
/// cap, or one command past the count cap, is invalid input. The
/// byte cap is enforced during the read, so an endless pipe stops
/// at the cap instead of growing memory without bound.
fn read_commands_from<R: std::io::Read>(reader: R) -> Result<Vec<String>, GeectlError> {
    use std::io::Read;
    let mut text = String::new();
    reader
        .take(MAX_STDIN_COMMANDS_BYTES as u64 + 1)
        .read_to_string(&mut text)
        .map_err(|e| {
            GeectlError::new(
                ErrorKind::InternalError,
                format!("cannot read repro commands from stdin: {e}"),
            )
        })?;
    if text.len() > MAX_STDIN_COMMANDS_BYTES {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!("repro commands exceed the {MAX_STDIN_COMMANDS_BYTES}-byte stdin cap"),
        ));
    }
    let commands = parse_stdin_commands(&text);
    if commands.len() > MAX_STDIN_COMMANDS {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!("repro commands exceed the {MAX_STDIN_COMMANDS}-command stdin cap"),
        ));
    }
    Ok(commands)
}

/// Split piped stdin into repro commands: one non-blank line each,
/// trimmed, in order.
fn parse_stdin_commands(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_string)
        .collect()
}

/// A chroot record as text: the root, one `run:` line per command,
/// and on a live run the exit code plus the command's stdout and
/// stderr when non-empty. The commands stay visible on a live run:
/// the payload carries them, so the text must too.
fn render_chroot(record: &ChrootRecord) -> String {
    let mut lines = vec![format!("root: {}", record.root.display())];
    for command in &record.commands {
        lines.push(format!("run: {command}"));
    }
    if !record.dry_run
        && let Some(result) = &record.result
    {
        lines.push(format!("exit: {}", result.exit_code));
        if let Some(signal) = result.signal {
            lines.push(format!("signal: {signal}"));
        }
        if !result.stdout.is_empty() {
            lines.push(result.stdout.clone());
        }
        if !result.stderr.is_empty() {
            lines.push(result.stderr.clone());
        }
    }
    lines.join("\n")
}

/// The periodic status as text: installed, enabled and active, with
/// `unknown` where the scheduler cannot be asked.
fn render_periodic_status(status: &PeriodicStatus) -> String {
    let state = |value: Option<bool>| match value {
        Some(true) => "yes",
        Some(false) => "no",
        None => "unknown",
    };
    format!(
        "task: {}\ninstalled: {}\nenabled: {}\nactive: {}",
        status.label,
        state(status.installed),
        state(status.enabled),
        state(status.active)
    )
}
/// The `log` result: the payload carries the query coordinates,
/// the read window (`tail`, `full`), and the log record (log path,
/// lines, truncation flag, verdict, exit code); the text is the log
/// lines verbatim (design rule 4 — a content command), so piping it
/// to a file keeps the log intact. The verdict, exit code, log path,
/// and truncation flag are a DOCUMENTED omission from the text: they
/// ride in the JSON payload only.
#[allow(clippy::too_many_arguments)]
fn log_result(
    spec: &PathBuf,
    project: &str,
    repo: &str,
    arch: &str,
    flavor: &Option<String>,
    tail: Option<usize>,
    full: bool,
    log: &BuildLog,
) -> CommandOutput {
    let payload = json!({
        "spec": spec,
        "project": project,
        "repo": repo,
        "arch": arch,
        "flavor": flavor,
        "tail": tail,
        "full": full,
        "log": log,
    });
    CommandOutput::new(payload, render_build_log(log))
}

/// A build log as text: the log lines verbatim.
fn render_build_log(log: &BuildLog) -> String {
    log.lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::Credentials;
    use crate::cli::{Cli, Command};
    use crate::local_build::{
        BuildLog, BuildRecord, CacheStats, CheckSummary, EnginePlan, EvictedItem, EvictedKind,
        EvictionReport, PlannedService, PrecheckinOutcome, RpmlintSummary, ServiceRunOutcome,
        ServiceRunPlan, ShellResult,
    };
    use clap::Parser;

    fn parse(args: &[&str]) -> LocalBuildCommand {
        match Cli::parse_from(args).command {
            Some(Command::LocalBuild { command }) => command,
            _ => panic!("expected a local-build command, got {:?}", args),
        }
    }

    #[test]
    fn validated_build_request_refuses_an_unbounded_timeout() {
        // A timeout near u64::MAX would overflow Instant +
        // Duration downstream; the CLI bound refuses it as
        // InvalidInput before any deadline is minted.
        let dir = tempfile::tempdir().unwrap();
        let config = config::Config::default();
        let err = validated_build_request(
            dir.path(),
            "openSUSE:Factory",
            "standard",
            std::env::consts::ARCH,
            None,
            false,
            None,
            false,
            false,
            None,
            None,
            false,
            false,
            false,
            None,
            None,
            u64::MAX,
            &[],
            &[],
            &[],
            None,
            None,
            "buildcrab",
            None,
            None,
            None,
            &config,
            false,
        )
        .expect_err("an unbounded timeout is refused");
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.context.contains("timeout"),
            "error names the timeout: {}",
            err.context
        );
    }

    #[test]
    fn distro_release_resolves_atomically_with_its_distro() {
        let dir = tempfile::tempdir().unwrap();
        let binary = std::env::current_exe().unwrap();
        let resolve = |project: &str,
                       flag_distro: Option<&str>,
                       flag_release: Option<&str>,
                       config: &config::Config| {
            validated_build_request(
                dir.path(),
                project,
                "standard",
                std::env::consts::ARCH,
                None,
                false,
                None,
                false,
                false,
                None,
                None,
                false,
                false,
                false,
                None,
                None,
                3600,
                &[],
                &[],
                &[],
                None,
                None,
                "buildcrab",
                Some(&binary),
                flag_distro,
                flag_release,
                config,
                false,
            )
            .unwrap()
            .buildcrab
            .unwrap()
        };
        // Derived pair travels together.
        let derived = resolve("openSUSE:Leap:16.0", None, None, &config::Config::default());
        assert_eq!(derived.distro, "openSUSE:Leap");
        assert_eq!(derived.distro_release.as_deref(), Some("16.0"));
        // A flag distro naming another target never inherits
        // the project's derived release.
        let flagged = resolve(
            "openSUSE:Leap:16.0",
            Some("openSUSE:Factory"),
            None,
            &config::Config::default(),
        );
        assert_eq!(flagged.distro, "openSUSE:Factory");
        assert_eq!(flagged.distro_release, None);
        // Neither does a config distro.
        let config = config::Config {
            build_buildcrab_distro: Some("openSUSE:Factory".to_string()),
            ..Default::default()
        };
        let configured = resolve("openSUSE:Leap:16.0", None, None, &config);
        assert_eq!(configured.distro, "openSUSE:Factory");
        assert_eq!(configured.distro_release, None);
        // An orphan config release (no config distro) was named
        // for no distro here: it never attaches to the derived
        // one, Leap or Factory.
        let orphan = config::Config {
            build_buildcrab_distro_release: Some("15.6".to_string()),
            ..Default::default()
        };
        let leap_orphan = resolve("openSUSE:Leap:16.0", None, None, &orphan);
        assert_eq!(leap_orphan.distro, "openSUSE:Leap");
        assert_eq!(leap_orphan.distro_release.as_deref(), Some("16.0"));
        let factory_orphan = resolve("openSUSE:Factory", None, None, &orphan);
        assert_eq!(factory_orphan.distro, "openSUSE:Factory");
        assert_eq!(factory_orphan.distro_release, None);
        // An explicit flag release does attach to the derived
        // distro, overriding the derived release.
        let leap_flagged = resolve(
            "openSUSE:Leap:16.0",
            None,
            Some("15.6"),
            &config::Config::default(),
        );
        assert_eq!(leap_flagged.distro, "openSUSE:Leap");
        assert_eq!(leap_flagged.distro_release.as_deref(), Some("15.6"));
        let factory_flagged = resolve(
            "openSUSE:Factory",
            None,
            Some("15.6"),
            &config::Config::default(),
        );
        assert_eq!(factory_flagged.distro, "openSUSE:Factory");
        assert_eq!(factory_flagged.distro_release.as_deref(), Some("15.6"));
    }

    #[test]
    fn service_run_parses_defaults_and_flags() {
        assert!(matches!(
            parse(&["geectl", "local-build", "service-run", "/tmp/pkg"]),
            LocalBuildCommand::ServiceRun { .. }
        ));
        match parse(&[
            "geectl",
            "local-build",
            "service-run",
            "/tmp/pkg",
            "--mode",
            "manualrun",
            "--service",
            "tar_scm",
            "--project",
            "home:alice",
            "--timeout-secs",
            "60",
        ]) {
            LocalBuildCommand::ServiceRun {
                directory,
                mode,
                service,
                project,
                timeout_secs,
                ..
            } => {
                assert_eq!(directory, PathBuf::from("/tmp/pkg"));
                assert_eq!(mode, "manualrun");
                assert_eq!(service.as_deref(), Some("tar_scm"));
                assert_eq!(project.as_deref(), Some("home:alice"));
                assert_eq!(timeout_secs, 60);
            }
            _ => panic!("wrong variant"),
        }
        match parse(&["geectl", "local-build", "service-run", "/tmp/pkg"]) {
            LocalBuildCommand::ServiceRun {
                mode,
                service,
                project,
                timeout_secs,
                ..
            } => {
                assert_eq!(mode, "run");
                assert_eq!(service, None);
                assert_eq!(project, None);
                assert_eq!(timeout_secs, 3600);
            }
            _ => panic!("wrong variant"),
        }
    }

    #[test]
    fn service_run_precommit_mode_warns_and_other_modes_do_not() {
        let warning = service_run_precommit_warning(ServiceRunMode::Precommit).unwrap();
        assert!(
            warning.contains("pre_checkin.sh"),
            "the precommit warning names the missing script step"
        );
        // One clean line: no doubled spaces from a wrapped
        // literal, no newline.
        assert!(
            !warning.contains("  "),
            "warning carries doubled spaces: {warning:?}"
        );
        assert!(!warning.contains('\n'), "warning spans lines: {warning:?}");
        assert!(
            warning.starts_with(
                "service-run --mode precommit runs only the precommit-mode services; it is not"
            ),
            "got: {warning:?}"
        );
        assert!(warning.ends_with("for the gate"), "got: {warning:?}");
        for mode in [
            ServiceRunMode::Run,
            ServiceRunMode::ManualRun,
            ServiceRunMode::LocalRun,
            ServiceRunMode::DisabledRun,
        ] {
            assert_eq!(service_run_precommit_warning(mode), None, "{mode:?} warns");
        }
    }

    #[test]
    fn service_run_mode_rejects_runall_at_parse_time() {
        let err = Cli::try_parse_from([
            "geectl",
            "local-build",
            "service-run",
            "/tmp/pkg",
            "--mode",
            "runall",
        ])
        .expect_err("runall is not a service-run mode");
        let message = err.to_string();
        assert!(message.contains("invalid value 'runall'"), "{message}");
        for value in ["run", "manualrun", "precommit", "localrun", "disabledrun"] {
            assert!(message.contains(value), "{message}");
        }
    }

    #[test]
    fn precommit_and_spec_cleaner_parse() {
        assert!(matches!(
            parse(&["geectl", "local-build", "precommit", "/tmp/pkg"]),
            LocalBuildCommand::Precommit { .. }
        ));
        match parse(&[
            "geectl",
            "local-build",
            "precommit",
            "/tmp/pkg",
            "--project",
            "home:alice",
        ]) {
            LocalBuildCommand::Precommit {
                directory,
                project,
                timeout_secs,
            } => {
                assert_eq!(directory, PathBuf::from("/tmp/pkg"));
                assert_eq!(project.as_deref(), Some("home:alice"));
                assert_eq!(timeout_secs, 3600);
            }
            _ => panic!("wrong variant"),
        }
        match parse(&[
            "geectl",
            "local-build",
            "spec-cleaner",
            "/tmp/pkg",
            "foo.spec",
            "--",
            "-i",
            "--remove-groups",
        ]) {
            LocalBuildCommand::SpecCleaner {
                directory,
                spec,
                args,
                timeout_secs,
            } => {
                assert_eq!(directory, PathBuf::from("/tmp/pkg"));
                assert_eq!(spec, PathBuf::from("foo.spec"));
                assert_eq!(args, vec!["-i", "--remove-groups"]);
                assert_eq!(timeout_secs, 3600);
            }
            _ => panic!("wrong variant"),
        }
        assert!(Cli::try_parse_from(["geectl", "local-build", "frobnicate"]).is_err());
        assert!(Cli::try_parse_from(["geectl", "local-build", "service-run"]).is_err());
    }

    #[test]
    fn build_parses_defaults_and_flags() {
        match parse(&[
            "geectl",
            "local-build",
            "build",
            "/tmp/pkg",
            "--project",
            "home:foo",
            "--repository",
            "standard",
        ]) {
            LocalBuildCommand::Build {
                directory,
                project,
                repo,
                arch,
                flavor,
                clean,
                release,
                trust_all_projects,
                refresh_image,
                timeout_secs,
                ..
            } => {
                assert_eq!(directory, PathBuf::from("/tmp/pkg"));
                assert_eq!(project, "home:foo");
                assert_eq!(repo, "standard");
                assert_eq!(arch, std::env::consts::ARCH);
                assert_eq!(flavor, None);
                assert!(!clean);
                assert_eq!(release, None);
                assert!(!trust_all_projects);
                assert!(!refresh_image);
                assert_eq!(timeout_secs, 3600);
            }
            _ => panic!("wrong variant"),
        }
        // The engine flags parse; buildcrab is the default when
        // they are absent.
        match parse(&[
            "geectl",
            "local-build",
            "build",
            "/tmp/pkg",
            "--project",
            "home:foo",
            "--repository",
            "standard",
            "--engine",
            "buildcrab",
            "--buildcrab-binary",
            "/opt/buildcrab",
            "--buildcrab-distro",
            "openSUSE:Factory",
        ]) {
            LocalBuildCommand::Build { engine_flags, .. } => {
                assert_eq!(engine_flags.engine, "buildcrab");
                assert_eq!(
                    engine_flags.buildcrab_binary,
                    Some(PathBuf::from("/opt/buildcrab"))
                );
                assert_eq!(
                    engine_flags.buildcrab_distro.as_deref(),
                    Some("openSUSE:Factory")
                );
                assert_eq!(engine_flags.buildcrab_distro_release, None);
            }
            _ => panic!("wrong variant"),
        }
        match parse(&[
            "geectl",
            "local-build",
            "build",
            "/tmp/pkg",
            "--project",
            "home:foo",
            "--repository",
            "standard",
            "--arch",
            "x86_64",
            "--flavor",
            "lib",
            "--clean",
            "--release",
            "2",
            "--trust-all-projects",
            "--refresh-image",
            "--timeout-secs",
            "60",
        ]) {
            LocalBuildCommand::Build {
                arch,
                flavor,
                clean,
                release,
                trust_all_projects,
                refresh_image,
                timeout_secs,
                ..
            } => {
                assert_eq!(arch, "x86_64");
                assert_eq!(flavor.as_deref(), Some("lib"));
                assert!(clean);
                assert_eq!(release.as_deref(), Some("2"));
                assert!(trust_all_projects);
                assert!(refresh_image);
                assert_eq!(timeout_secs, 60);
            }
            _ => panic!("wrong variant"),
        }
        match parse(&[
            "geectl",
            "local-build",
            "build",
            "/tmp/pkg",
            "--project",
            "home:foo",
            "--repository",
            "standard",
            "--alternative-project",
            "openSUSE:Factory",
            "--root",
            "/tmp/custom-root",
            "--no-init",
            "--preinstall-image",
            "--keep-rpms",
            "/tmp/keep",
            "--prefer-packages",
            "/tmp/prefer",
        ]) {
            LocalBuildCommand::Build {
                alternative_project,
                root,
                noinit,
                preinstall_image,
                keep_rpms,
                prefer_packages,
                ..
            } => {
                assert_eq!(alternative_project.as_deref(), Some("openSUSE:Factory"));
                assert_eq!(root, Some(PathBuf::from("/tmp/custom-root")));
                assert!(noinit);
                assert!(preinstall_image);
                assert_eq!(keep_rpms, Some(PathBuf::from("/tmp/keep")));
                assert_eq!(prefer_packages, Some(PathBuf::from("/tmp/prefer")));
            }
            _ => panic!("wrong variant"),
        }
        match parse(&[
            "geectl",
            "local-build",
            "build",
            "/tmp/pkg",
            "--project",
            "home:foo",
            "--repository",
            "standard",
            "-k",
            "/tmp/keep",
            "-p",
            "/tmp/prefer",
        ]) {
            LocalBuildCommand::Build {
                keep_rpms,
                prefer_packages,
                ..
            } => {
                assert_eq!(keep_rpms, Some(PathBuf::from("/tmp/keep")));
                assert_eq!(prefer_packages, Some(PathBuf::from("/tmp/prefer")));
            }
            _ => panic!("wrong variant"),
        }
        assert!(Cli::try_parse_from(["geectl", "local-build", "build", "/tmp/pkg"]).is_err());
        assert!(
            Cli::try_parse_from([
                "geectl",
                "local-build",
                "build",
                "/tmp/pkg",
                "--project",
                "home:foo",
            ])
            .is_err()
        );
    }

    #[test]
    fn wipe_parses_coordinates_and_root() {
        match parse(&[
            "geectl",
            "local-build",
            "wipe",
            "standard",
            "x86_64",
            "/tmp/pkg",
            "--project",
            "home:foo",
            "--flavor",
            "lib",
        ]) {
            LocalBuildCommand::Wipe {
                repo,
                arch,
                spec,
                project,
                flavor,
                root,
            } => {
                assert_eq!(repo.as_deref(), Some("standard"));
                assert_eq!(arch.as_deref(), Some("x86_64"));
                assert_eq!(spec, Some(PathBuf::from("/tmp/pkg")));
                assert_eq!(project.as_deref(), Some("home:foo"));
                assert_eq!(flavor.as_deref(), Some("lib"));
                assert_eq!(root, None);
            }
            _ => panic!("wrong variant"),
        }
        match parse(&["geectl", "local-build", "wipe", "--root", "/tmp/root"]) {
            LocalBuildCommand::Wipe {
                root,
                repo,
                arch,
                spec,
                project,
                flavor,
            } => {
                assert_eq!(root, Some(PathBuf::from("/tmp/root")));
                assert_eq!(repo, None);
                assert_eq!(arch, None);
                assert_eq!(spec, None);
                assert_eq!(project, None);
                assert_eq!(flavor, None);
            }
            _ => panic!("wrong variant"),
        }
        // --root conflicts with the coordinates.
        assert!(
            Cli::try_parse_from([
                "geectl",
                "local-build",
                "wipe",
                "standard",
                "x86_64",
                "/tmp/pkg",
                "--project",
                "home:foo",
                "--root",
                "/tmp/root",
            ])
            .is_err()
        );
        // Without --root the coordinates are required.
        assert!(Cli::try_parse_from(["geectl", "local-build", "wipe"]).is_err());
    }

    #[test]
    fn render_wipe_reports_plan_and_outcome() {
        let planned = WipeOutcome {
            root: PathBuf::from("/tmp/root"),
            existed: true,
            dry_run: true,
            entries: 3,
            bytes: 42,
        };
        assert_eq!(
            render_wipe(&planned),
            "would wipe 3 entries (42 bytes) at /tmp/root"
        );
        let missing = WipeOutcome {
            root: PathBuf::from("/tmp/root"),
            existed: false,
            dry_run: true,
            entries: 0,
            bytes: 0,
        };
        assert_eq!(render_wipe(&missing), "no geectl build root at /tmp/root");
        let wiped = WipeOutcome {
            root: PathBuf::from("/tmp/root"),
            existed: true,
            dry_run: false,
            entries: 3,
            bytes: 42,
        };
        assert_eq!(
            render_wipe(&wiped),
            "wiped 3 entries (42 bytes) at /tmp/root"
        );
    }

    #[test]
    fn chroot_parses_defaults_and_flags() {
        match parse(&[
            "geectl",
            "local-build",
            "chroot",
            "/tmp/pkg",
            "--project",
            "home:foo",
            "--repository",
            "standard",
        ]) {
            LocalBuildCommand::Chroot {
                directory,
                project,
                repo,
                arch,
                flavor,
                timeout_secs,
                ..
            } => {
                assert_eq!(directory, PathBuf::from("/tmp/pkg"));
                assert_eq!(project, "home:foo");
                assert_eq!(repo, "standard");
                assert_eq!(arch, std::env::consts::ARCH);
                assert_eq!(flavor, None);
                assert_eq!(timeout_secs, 3600);
            }
            _ => panic!("wrong variant"),
        }
        match parse(&[
            "geectl",
            "local-build",
            "chroot",
            "/tmp/pkg",
            "--project",
            "home:foo",
            "--repository",
            "standard",
            "--arch",
            "x86_64",
            "--flavor",
            "lib",
            "--timeout-secs",
            "60",
        ]) {
            LocalBuildCommand::Chroot {
                arch,
                flavor,
                timeout_secs,
                ..
            } => {
                assert_eq!(arch, "x86_64");
                assert_eq!(flavor.as_deref(), Some("lib"));
                assert_eq!(timeout_secs, 60);
            }
            _ => panic!("wrong variant"),
        }
        assert!(Cli::try_parse_from(["geectl", "local-build", "chroot", "/tmp/pkg"]).is_err());
        assert!(
            Cli::try_parse_from([
                "geectl",
                "local-build",
                "chroot",
                "/tmp/pkg",
                "--project",
                "home:foo",
            ])
            .is_err()
        );
    }

    #[test]
    fn parse_stdin_commands_splits_lines_and_drops_blanks() {
        assert_eq!(
            parse_stdin_commands("echo hi\n\n  rpm -qa \n"),
            vec!["echo hi".to_string(), "rpm -qa".to_string()]
        );
        assert!(parse_stdin_commands("").is_empty());
        assert!(parse_stdin_commands("\n  \n").is_empty());
        assert_eq!(
            parse_stdin_commands("a\r\nb\r\n"),
            vec!["a".to_string(), "b".to_string()]
        );
    }

    #[test]
    fn stdin_commands_cap_bytes() {
        // One byte past the cap is invalid input, not a read: the
        // cap is enforced during the read, so an endless pipe
        // stops at the cap.
        let over = "x".repeat(MAX_STDIN_COMMANDS_BYTES + 1);
        let err = read_commands_from(std::io::Cursor::new(over)).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        // Exactly at the cap reads fine.
        let at = "x".repeat(MAX_STDIN_COMMANDS_BYTES);
        let commands = read_commands_from(std::io::Cursor::new(at)).unwrap();
        assert_eq!(commands.len(), 1);
    }

    #[test]
    fn stdin_commands_cap_count() {
        // One command past the count cap is invalid input.
        let over = "x\n".repeat(MAX_STDIN_COMMANDS + 1);
        let err = read_commands_from(std::io::Cursor::new(over)).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        // Exactly at the cap reads fine.
        let at = "x\n".repeat(MAX_STDIN_COMMANDS);
        let commands = read_commands_from(std::io::Cursor::new(at)).unwrap();
        assert_eq!(commands.len(), MAX_STDIN_COMMANDS);
    }

    fn chroot_record() -> ChrootRecord {
        ChrootRecord {
            root: PathBuf::from("/tmp/root"),
            commands: vec!["echo hi".to_string(), "rpm -qa".to_string()],
            dry_run: false,
            result: Some(ShellResult {
                exit_code: 0,
                signal: None,
                stdout: "shell output: echo hi\n".to_string(),
                stderr: String::new(),
            }),
        }
    }

    fn dry_run_chroot_record() -> ChrootRecord {
        ChrootRecord {
            root: PathBuf::from("/tmp/root"),
            commands: vec!["echo hi".to_string(), "rpm -qa".to_string()],
            dry_run: true,
            result: None,
        }
    }

    #[test]
    fn chroot_renders_plan_and_result() {
        let text = render_chroot(&dry_run_chroot_record());
        assert!(text.contains("root: /tmp/root"));
        assert!(text.contains("run: echo hi"));
        assert!(text.contains("run: rpm -qa"));
        assert!(!text.contains("exit:"));
        let text = render_chroot(&chroot_record());
        assert!(text.contains("root: /tmp/root"));
        assert!(text.contains("run: echo hi"));
        assert!(text.contains("run: rpm -qa"));
        assert!(text.contains("exit: 0"));
        assert!(text.contains("shell output: echo hi"));
        let mut failed = chroot_record();
        failed.result.as_mut().unwrap().exit_code = 1;
        failed.result.as_mut().unwrap().stdout = String::new();
        failed.result.as_mut().unwrap().stderr = "rpm: no such package\n".to_string();
        let text = render_chroot(&failed);
        assert!(text.contains("exit: 1"));
        assert!(text.contains("rpm: no such package"));
    }

    /// The agreement test: every identifying field the JSON payload
    /// carries for the chroot — the root, the commands, the exit
    /// code, and the captured stdout and stderr — appears in the
    /// text rendering. The expected fields come from the payload
    /// itself, not from literals repeated from the rendering
    /// tests, so a payload field the text drops fails here.
    #[test]
    fn chroot_text_carries_every_identifying_field() {
        let record = chroot_record();
        let payload = serde_json::to_value(&record).expect("record serializes");
        let text = render_chroot(&record);
        let root = payload["root"].as_str().expect("root is a string");
        assert!(
            text.contains(root),
            "chroot text misses root {root}:\n{text}"
        );
        for command in payload["commands"]
            .as_array()
            .expect("commands is an array")
        {
            let command = command.as_str().expect("command is a string");
            assert!(
                text.contains(command),
                "chroot text misses command {command}:\n{text}"
            );
        }
        let result = &payload["result"];
        assert!(text.contains(&format!("exit: {}", result["exit_code"])));
        assert!(text.contains(result["stdout"].as_str().expect("stdout is a string")));
        let mut failed = chroot_record();
        failed.result.as_mut().unwrap().stdout = String::new();
        failed.result.as_mut().unwrap().stderr = "rpm: no such package\n".to_string();
        let payload = serde_json::to_value(&failed).expect("record serializes");
        let text = render_chroot(&failed);
        assert!(
            text.contains(
                payload["result"]["stderr"]
                    .as_str()
                    .expect("stderr is a string")
            )
        );
    }

    #[test]
    fn prune_parses_defaults_and_apply() {
        match parse(&["geectl", "local-build", "prune"]) {
            LocalBuildCommand::Prune { apply } => assert!(!apply),
            _ => panic!("wrong variant"),
        }
        match parse(&["geectl", "local-build", "prune", "--apply"]) {
            LocalBuildCommand::Prune { apply } => assert!(apply),
            _ => panic!("wrong variant"),
        }
    }

    #[test]
    fn periodic_leaves_parse() {
        assert!(matches!(
            parse(&["geectl", "local-build", "periodic-install"]),
            LocalBuildCommand::PeriodicInstall
        ));
        assert!(matches!(
            parse(&["geectl", "local-build", "periodic-uninstall"]),
            LocalBuildCommand::PeriodicUninstall
        ));
        assert!(matches!(
            parse(&["geectl", "local-build", "periodic-status"]),
            LocalBuildCommand::PeriodicStatus
        ));
    }

    fn eviction_report(
        ran: bool,
        freed: u64,
        items: Vec<EvictedItem>,
        shortfall: u64,
        failures: Vec<String>,
    ) -> EvictionReport {
        EvictionReport {
            ran,
            cap_bytes: 20 * 1024 * 1024 * 1024,
            low_water_bytes: 16 * 1024 * 1024 * 1024,
            bytes_before: 21 * 1024 * 1024 * 1024,
            bytes_after: 21 * 1024 * 1024 * 1024 - freed,
            freed_bytes: freed,
            evicted: items,
            failures,
            notices: Vec::new(),
            protected_bytes: 0,
            shortfall_bytes: shortfall,
        }
    }

    #[test]
    fn render_prune_reports_plan_applied_and_nothing() {
        let empty = eviction_report(false, 0, vec![], 0, vec![]);
        assert_eq!(render_prune(&empty, false), "eviction: nothing to evict");
        let plan = eviction_report(
            true,
            4096,
            vec![
                EvictedItem {
                    kind: EvictedKind::Pkg,
                    path: "/cache/pkg/foo.rpm".to_string(),
                    bytes: 1024,
                    reason: "lru".to_string(),
                },
                EvictedItem {
                    kind: EvictedKind::Sccache,
                    path: "/cache/sccache/bar".to_string(),
                    bytes: 3072,
                    reason: "lru".to_string(),
                },
            ],
            512,
            vec![],
        );
        assert_eq!(
            render_prune(&plan, false),
            "eviction: plan, would free 4096 bytes (2 items)\n\
             eviction: pkg /cache/pkg/foo.rpm (1024 bytes, lru)\n\
             eviction: sccache /cache/sccache/bar (3072 bytes, lru)\n\
             eviction shortfall: 512 bytes"
        );
        assert_eq!(
            render_prune(&plan, true),
            "eviction: ran, freed 4096 bytes (2 items)\n\
             eviction: pkg /cache/pkg/foo.rpm (1024 bytes, lru)\n\
             eviction: sccache /cache/sccache/bar (3072 bytes, lru)\n\
             eviction shortfall: 512 bytes"
        );
    }

    #[test]
    fn eviction_summary_shares_the_ran_shortfall_and_failure_lines() {
        let report = eviction_report(
            true,
            4096,
            vec![EvictedItem {
                kind: EvictedKind::Pkg,
                path: "/cache/pkg/foo.rpm".to_string(),
                bytes: 1024,
                reason: "lru".to_string(),
            }],
            512,
            vec!["cannot remove /tmp/stuck: permission denied".to_string()],
        );
        assert_eq!(
            render_eviction_summary(&report, true),
            vec![
                "eviction: ran, freed 4096 bytes (1 items)".to_string(),
                "eviction shortfall: 512 bytes".to_string(),
                "eviction failures: cannot remove /tmp/stuck: permission denied".to_string(),
            ]
        );
        assert_eq!(
            render_eviction_summary(&report, false),
            vec![
                "eviction: plan, would free 4096 bytes (1 items)".to_string(),
                "eviction shortfall: 512 bytes".to_string(),
                "eviction failures: cannot remove /tmp/stuck: permission denied".to_string(),
            ]
        );
        assert!(render_eviction_summary(&EvictionReport::default(), true).is_empty());
    }

    #[test]
    fn render_prune_reports_a_lock_skip() {
        let skipped = eviction_report(
            false,
            0,
            vec![],
            0,
            vec!["eviction lock held by another build; eviction skipped".to_string()],
        );
        assert_eq!(
            render_prune(&skipped, true),
            "eviction: skipped, another eviction holds the lock\n\
             eviction failures: eviction lock held by another build; eviction skipped"
        );
    }

    #[test]
    fn render_prune_reports_an_under_cap_notice_without_a_lock_skip() {
        let mut under_cap = eviction_report(false, 0, vec![], 0, vec![]);
        under_cap.notices.push(
            "the current image digest could not be read: podman image inspect registry.opensuse.org/opensuse/tumbleweed:latest failed: Error: Cannot connect to Podman; every image is protected"
                .to_string(),
        );
        assert_eq!(
            render_prune(&under_cap, false),
            "eviction: nothing to evict\n\
             eviction notices: the current image digest could not be read: podman image inspect \
             registry.opensuse.org/opensuse/tumbleweed:latest failed: Error: Cannot connect to Podman; \
             every image is protected"
        );
        assert_eq!(
            render_prune(&under_cap, true),
            "eviction: nothing to evict\n\
             eviction notices: the current image digest could not be read: podman image inspect \
             registry.opensuse.org/opensuse/tumbleweed:latest failed: Error: Cannot connect to Podman; \
             every image is protected"
        );
    }

    #[test]
    fn render_periodic_outcome_reports_plan_and_run() {
        let planned = PeriodicOutcome {
            platform: PeriodicOs::Linux,
            label: "geectl-prune.timer".to_string(),
            dry_run: true,
            files: vec![PathBuf::from(
                "/home/tester/.config/systemd/user/geectl-prune.timer",
            )],
            commands: vec![vec![
                "systemctl".to_string(),
                "--user".to_string(),
                "enable".to_string(),
                "--now".to_string(),
                "geectl-prune.timer".to_string(),
            ]],
        };
        assert_eq!(
            render_periodic_outcome(&planned, true),
            "task: geectl-prune.timer\n\
             would write: /home/tester/.config/systemd/user/geectl-prune.timer\n\
             would run: systemctl --user enable --now geectl-prune.timer"
        );
        let removed = PeriodicOutcome {
            platform: PeriodicOs::Linux,
            label: "geectl-prune.timer".to_string(),
            dry_run: false,
            files: vec![PathBuf::from(
                "/home/tester/.config/systemd/user/geectl-prune.timer",
            )],
            commands: vec![vec![
                "systemctl".to_string(),
                "--user".to_string(),
                "disable".to_string(),
                "--now".to_string(),
                "geectl-prune.timer".to_string(),
            ]],
        };
        assert_eq!(
            render_periodic_outcome(&removed, false),
            "task: geectl-prune.timer\n\
             removed: /home/tester/.config/systemd/user/geectl-prune.timer\n\
             ran: systemctl --user disable --now geectl-prune.timer"
        );
    }

    #[test]
    fn render_periodic_status_reports_states() {
        let status = PeriodicStatus {
            platform: PeriodicOs::Linux,
            label: "geectl-prune.timer".to_string(),
            installed: Some(true),
            enabled: Some(true),
            active: None,
            files: vec![],
        };
        assert_eq!(
            render_periodic_status(&status),
            "task: geectl-prune.timer\ninstalled: yes\nenabled: yes\nactive: unknown"
        );
    }

    #[test]
    fn render_periodic_status_reports_unknown_installed() {
        let status = PeriodicStatus {
            platform: PeriodicOs::Linux,
            label: "geectl-prune.timer".to_string(),
            installed: None,
            enabled: None,
            active: None,
            files: vec![],
        };
        assert_eq!(
            render_periodic_status(&status),
            "task: geectl-prune.timer\ninstalled: unknown\nenabled: unknown\nactive: unknown"
        );
    }

    fn dry_run_record() -> ServiceRunRecord {
        ServiceRunRecord {
            mode: "run".to_string(),
            project: None,
            ran: vec![],
            image_digest: None,
            dry_run: true,
            plan: Some(ServiceRunPlan {
                image: "registry.opensuse.org/opensuse/tumbleweed".to_string(),
                services: vec![PlannedService {
                    name: "alpha".to_string(),
                    mode: String::new(),
                    argv: vec![
                        "/usr/lib/obs/service/alpha".to_string(),
                        "--outdir".to_string(),
                        "/work/.geectl-service-alpha-1-0".to_string(),
                    ],
                }],
            }),
        }
    }

    #[test]
    fn service_run_renders_plan_and_outcomes() {
        let text = render_service_run(&dry_run_record());
        assert!(text.contains("image: registry.opensuse.org/opensuse/tumbleweed"));
        assert!(text.contains("alpha: /usr/lib/obs/service/alpha --outdir"));
        let record = ServiceRunRecord {
            mode: "run".to_string(),
            project: None,
            ran: vec![
                ServiceRunOutcome {
                    name: "alpha".to_string(),
                    exit_code: 0,
                    stdout: String::new(),
                    stderr: String::new(),
                },
                ServiceRunOutcome {
                    name: "beta".to_string(),
                    exit_code: 0,
                    stdout: String::new(),
                    stderr: String::new(),
                },
            ],
            image_digest: Some("sha256:abc".to_string()),
            dry_run: false,
            plan: None,
        };
        let text = render_service_run(&record);
        assert!(text.contains("alpha: exit 0"));
        assert!(text.contains("beta: exit 0"));
        assert!(text.contains("image: sha256:abc"));
        let empty = ServiceRunRecord {
            mode: "run".to_string(),
            project: None,
            ran: vec![],
            image_digest: None,
            dry_run: false,
            plan: None,
        };
        assert_eq!(render_service_run(&empty), "no services selected");
    }

    #[test]
    fn precommit_renders_the_script_line() {
        let record = PrecommitRecord {
            services: dry_run_record(),
            pre_checkin: PrecheckinOutcome {
                ran: false,
                exit_code: None,
                stdout: String::new(),
                stderr: String::new(),
            },
            services_skipped: vec![],
            warnings: vec![],
            skipped: vec![],
            dry_run: true,
        };
        let text = render_precommit(&record);
        assert!(text.contains("alpha: /usr/lib/obs/service/alpha"));
        assert!(text.contains("pre_checkin.sh: not evaluated (dry run)"));
        let record = PrecommitRecord {
            services: ServiceRunRecord {
                mode: "precommit".to_string(),
                project: None,
                ran: vec![],
                image_digest: None,
                dry_run: false,
                plan: None,
            },
            pre_checkin: PrecheckinOutcome {
                ran: true,
                exit_code: Some(0),
                stdout: String::new(),
                stderr: String::new(),
            },
            services_skipped: vec![],
            warnings: vec![],
            skipped: vec![],
            dry_run: false,
        };
        let text = render_precommit(&record);
        assert!(text.contains("no services selected"));
        assert!(text.contains("pre_checkin.sh: ran, exit 0"));
        let record = PrecommitRecord {
            services: ServiceRunRecord {
                mode: "precommit".to_string(),
                project: None,
                ran: vec![],
                image_digest: None,
                dry_run: false,
                plan: None,
            },
            pre_checkin: PrecheckinOutcome {
                ran: true,
                exit_code: Some(0),
                stdout: String::new(),
                stderr: String::new(),
            },
            services_skipped: vec!["beta".to_string()],
            warnings: vec![],
            skipped: vec![],
            dry_run: false,
        };
        assert!(
            render_precommit(&record)
                .contains("services skipped (already ran in the run-mode step): beta")
        );
        let record = PrecommitRecord {
            services: ServiceRunRecord {
                mode: "precommit".to_string(),
                project: None,
                ran: vec![],
                image_digest: None,
                dry_run: false,
                plan: None,
            },
            pre_checkin: PrecheckinOutcome {
                ran: false,
                exit_code: None,
                stdout: String::new(),
                stderr: String::new(),
            },
            services_skipped: vec![],
            warnings: vec![
                "warning: copyright-holder-removed: foo.spec: base copyright holder \"# Copyright (c) 2016 Ioda-Net Sàrl\" has no line in the new spec".to_string(),
            ],
            skipped: vec![
                "skipped: entry-author-matches-submitter: no submitter identity resolved — the entry author was not compared".to_string(),
            ],
            dry_run: false,
        };
        assert!(render_precommit(&record).contains("pre_checkin.sh: not present"));
        assert!(
            render_precommit(&record)
                .contains("warning: copyright-holder-removed: foo.spec: base copyright holder")
        );
        assert!(
            render_precommit(&record).contains(
                "skipped: entry-author-matches-submitter: no submitter identity resolved"
            )
        );
    }

    #[test]
    fn precommit_credentials_resolve_when_configured_and_refuse_at_resolution_when_absent() {
        // The precommit gate reads the base revision, so it needs
        // the call's credentials when any are configured — a hidden
        // package takes the authed route, not the public one — and
        // when nothing is configured anywhere the resolution
        // itself refuses with MissingCredentials before any
        // backend is contacted: no credential-less read.
        use crate::obs::test_support::{FakeHttp, RestoreVar};
        let _plain_user = RestoreVar::remove("GEECTL_OBS_USERNAME");
        let _plain_pass = RestoreVar::remove("GEECTL_OBS_PASSWORD");
        let _plain_pass_file = RestoreVar::remove("GEECTL_OBS_PASSWORD_FILE");
        let _plain_key = RestoreVar::remove("GEECTL_OBS_APIKEY");
        let _plain_key_file = RestoreVar::remove("GEECTL_OBS_APIKEY_FILE");
        let _plain_ssh_key = RestoreVar::remove("GEECTL_OBS_SSH_KEY");
        let instances: Vec<(String, String)> = vec![];
        let err = EnvObsAuth::credentials_for_call(
            "https://api.opensuse.org",
            "https://api.opensuse.org",
            None,
            &instances,
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        let http = FakeHttp::new();
        assert!(http.get_calls().is_empty());
        let _plain_user = RestoreVar::set("GEECTL_OBS_USERNAME", "alice");
        let _plain_pass = RestoreVar::set("GEECTL_OBS_PASSWORD", "secret");
        match EnvObsAuth::credentials_for_call(
            "https://api.opensuse.org",
            "https://api.opensuse.org",
            None,
            &instances,
        )
        .unwrap()
        {
            Credentials::Basic { .. } => {}
            other => panic!("configured credentials resolve to basic auth, got {other:?}"),
        }
    }

    #[test]
    fn spec_cleaner_renders_plan_and_exit() {
        let result = SpecCleanerResult {
            exit_code: 0,
            stdout: String::new(),
            stderr: String::new(),
            image_digest: None,
            dry_run: true,
            plan: Some(vec!["spec-cleaner".to_string(), "foo.spec".to_string()]),
        };
        assert_eq!(render_spec_cleaner(&result), "plan: spec-cleaner foo.spec");
        let result = SpecCleanerResult {
            exit_code: 0,
            stdout: "cleaned foo.spec\n".to_string(),
            stderr: String::new(),
            image_digest: Some("sha256:abc".to_string()),
            dry_run: false,
            plan: None,
        };
        let text = render_spec_cleaner(&result);
        assert!(text.contains("exit: 0"));
        assert!(text.contains("cleaned foo.spec"));
    }

    fn build_record() -> BuildRecord {
        BuildRecord {
            verdict: "green".to_string(),
            exit_code: 0,
            log_path: PathBuf::from("/tmp/root/.build.log"),
            rpms: vec![PathBuf::from("/tmp/root/RPMS/foo-1.0-1.x86_64.rpm")],
            kept_rpms: vec![PathBuf::from("/tmp/keep/foo-1.0-1.x86_64.rpm")],
            unjudged_rpms: vec![],
            rpmlint: RpmlintSummary {
                errors: 0,
                warnings: 1,
                badness: 10,
            },
            checks: Some(CheckSummary {
                passed: 12,
                failed: 0,
                total: 12,
            }),
            image_digest: Some("sha256:abc".to_string()),
            engine_version: Some("0.1.1".to_string()),
            root_path: PathBuf::from("/tmp/root"),
            root_reused: true,
            clean_forced: false,
            privileged: false,
            preserved_root_bytes: Some(1_000_000),
            sccache: Some(true),
            cache: CacheStats {
                pkg_hits: 3,
                pkg_misses: 0,
                pkg_preferred: 1,
                sccache_hits: Some(5),
            },
            eviction: EvictionReport::default(),
            preinstall_image: Some("preinstallimage.x86_64.rpm".to_string()),
            trusted_foreign_projects: Vec::new(),
            dry_run: false,
            plan: None,
            engine: BuildEngine::Buildcrab,
            buildcrab_verdict: None,
        }
    }

    fn dry_run_build_record() -> BuildRecord {
        BuildRecord {
            verdict: "dry-run".to_string(),
            exit_code: 0,
            log_path: PathBuf::from("/tmp/root/.build.log"),
            rpms: vec![],
            kept_rpms: vec![],
            unjudged_rpms: vec![],
            rpmlint: RpmlintSummary::default(),
            checks: None,
            image_digest: None,
            engine_version: Some("0.1.1".to_string()),
            root_path: PathBuf::from("/tmp/root"),
            root_reused: false,
            clean_forced: false,
            privileged: false,
            preserved_root_bytes: None,
            sccache: None,
            cache: CacheStats::default(),
            eviction: EvictionReport::default(),
            preinstall_image: None,
            trusted_foreign_projects: Vec::new(),
            dry_run: true,
            plan: Some(EnginePlan {
                image: "registry.opensuse.org/opensuse/tumbleweed".to_string(),
                root: PathBuf::from("/tmp/root"),
                repo: "standard".to_string(),
                arch: "x86_64".to_string(),
                flavor: None,
                alternative_project: None,
                trust_all_projects: false,
                privileged: false,
                keep_rpms: None,
                prefer_packages: None,
                argv: vec![
                    "/usr/local/bin/buildcrab".to_string(),
                    "run".to_string(),
                    "/tmp/root/.buildcrab-request.json".to_string(),
                    "/tmp/root/.buildcrab-verdict.json".to_string(),
                ],
                engine: BuildEngine::Buildcrab,
                buildcrab: None,
            }),
            engine: BuildEngine::Buildcrab,
            buildcrab_verdict: None,
        }
    }

    #[test]
    fn build_renders_an_unjudged_listing_as_failed() {
        // A partial built-RPM listing never renders green: the
        // verdict line says failed and each unjudged reason is
        // named, so the readable subset cannot pass as the whole.
        let mut record = build_record();
        record.verdict = "failed".to_string();
        record.kept_rpms = vec![];
        record.unjudged_rpms = vec![
            "/tmp/root/.mount/.build.packages/RPMS/linked: symlinked directory is not followed; the built RPM listing is unjudged"
                .to_string(),
        ];
        let text = render_build(&record);
        assert!(text.contains("verdict: failed"), "{text}");
        assert!(!text.contains("verdict: green"), "{text}");
        assert!(text.contains("unjudged-rpms: "), "{text}");
        assert!(text.contains("RPMS/linked"), "{text}");
        assert!(!text.contains("kept-rpm:"), "{text}");
    }

    #[test]
    fn build_renders_plan_and_record() {
        let text = render_build(&dry_run_build_record());
        assert!(text.contains("plan: /usr/local/bin/buildcrab run /tmp/root/.buildcrab-request.json /tmp/root/.buildcrab-verdict.json"));
        assert!(text.contains("image: registry.opensuse.org/opensuse/tumbleweed"));
        assert!(text.contains("root: /tmp/root"));
        assert!(text.contains("repo: standard"));
        assert!(text.contains("arch: x86_64"));
        let mut flagged = dry_run_build_record();
        let plan = flagged.plan.as_mut().unwrap();
        plan.alternative_project = Some("openSUSE:Factory".to_string());
        plan.keep_rpms = Some(PathBuf::from("/tmp/keep"));
        plan.prefer_packages = Some(PathBuf::from("/tmp/prefer"));
        plan.trust_all_projects = true;
        plan.privileged = true;
        let text = render_build(&flagged);
        assert!(text.contains("alternative-project: openSUSE:Factory"));
        assert!(text.contains("trust-all-projects: true"));
        assert!(text.contains("privileged: true"));
        assert!(text.contains("keep-rpms: /tmp/keep"));
        assert!(text.contains("prefer-packages: /tmp/prefer"));
        let mut record = dry_run_build_record();
        record.plan = None;
        assert_eq!(render_build(&record), "no plan");
        let text = render_build(&build_record());
        assert!(text.contains("verdict: green"));
        let mut mismatched = build_record();
        mismatched.verdict = "failed".to_string();
        mismatched.engine = BuildEngine::Buildcrab;
        mismatched.buildcrab_verdict = Some(crate::buildcrab::synthesized_failure_verdict(
            "the buildcrab success verdict manifest does not reconcile with the delivered artifacts: manifest artifact foo.rpm did not arrive as recorded"
                .to_string(),
        ));
        let text = render_build(&mismatched);
        assert!(text.contains("buildcrab-verdict:"), "{text}");
        assert!(text.contains("did not arrive as recorded"), "{text}");
        assert!(!text.contains("buildcrab-verdict: success"), "{text}");
        assert!(text.contains("sccache: used"));
        let mut unavailable = build_record();
        unavailable.sccache = Some(false);
        assert!(render_build(&unavailable).contains("sccache: unavailable"));
        assert!(text.contains("kept-rpm: /tmp/keep/foo-1.0-1.x86_64.rpm"));
        assert!(text.contains("cache: pkg 3 hits, 0 misses, 1 preferred, sccache 5 hits"));
        assert!(text.contains("exit: 0"));
        assert!(text.contains("log: /tmp/root/.build.log"));
        assert!(text.contains("rpm: /tmp/root/RPMS/foo-1.0-1.x86_64.rpm"));
        assert!(text.contains("rpmlint: 0 errors, 1 warnings (badness 10)"));
        assert!(text.contains("check: 12 passed, 0 failed of 12"));
        assert!(text.contains("image: sha256:abc"));
        assert!(text.contains("engine: 0.1.1"));
        assert!(text.contains("root: /tmp/root (reused)"));
        assert!(text.contains("preinstall-image: preinstallimage.x86_64.rpm"));
        assert!(!text.contains("eviction:"));
        let mut record = build_record();
        record.verdict = "failed".to_string();
        record.exit_code = 1;
        record.rpms = vec![];
        record.checks = None;
        record.preinstall_image = None;
        let text = render_build(&record);
        assert!(text.contains("verdict: failed"));
        assert!(text.contains("exit: 1"));
        assert!(text.contains("rpms: none"));
        assert!(!text.contains("check:"));
        assert!(!text.contains("preinstall-image:"));
        let mut record = build_record();
        record.eviction = EvictionReport {
            ran: true,
            freed_bytes: 4096,
            evicted: vec![
                EvictedItem {
                    kind: EvictedKind::Root,
                    path: "/tmp/old-root".to_string(),
                    bytes: 3072,
                    reason: "lru".to_string(),
                },
                EvictedItem {
                    kind: EvictedKind::Pkg,
                    path: "/tmp/old.rpm".to_string(),
                    bytes: 1024,
                    reason: "lru".to_string(),
                },
            ],
            failures: vec!["cannot remove /tmp/stuck: permission denied".to_string()],
            shortfall_bytes: 512,
            ..EvictionReport::default()
        };
        let text = render_build(&record);
        assert!(text.contains("eviction: ran, freed 4096 bytes (2 items)"));
        assert!(text.contains("eviction shortfall: 512 bytes"));
        assert!(text.contains("eviction failures: cannot remove /tmp/stuck: permission denied"));
        let mut record = build_record();
        record.image_digest = None;
        record.engine_version = None;
        record.root_reused = false;
        record.cache.sccache_hits = None;
        let text = render_build(&record);
        assert!(text.contains("image: <unknown>"));
        assert!(text.contains("engine: <unknown>"));
        assert!(text.contains("root: /tmp/root"));
        assert!(!text.contains("(reused)"));
        assert!(text.contains("cache: pkg 3 hits, 0 misses"));
        // No sccache hits: the cache line carries no sccache
        // part, but the build still records sccache as used.
        assert!(!text.contains(", sccache "));
        assert!(text.contains("sccache: used"));
    }

    /// The agreement test: every identifying field the JSON payload
    /// carries for the build — the verdict, exit code, log path,
    /// RPMs, rpmlint and check summaries, image digest, engine
    /// version, root, cache and eviction summaries, and the plan
    /// argv, repo, and arch — appears in the text rendering.
    /// The expected fields come from the payload itself, not from
    /// literals repeated from the rendering tests, so a payload
    /// field the text drops fails here.
    #[test]
    fn build_text_carries_every_identifying_field() {
        let mut record = build_record();
        record.eviction = EvictionReport {
            ran: true,
            freed_bytes: 4096,
            evicted: vec![EvictedItem {
                kind: EvictedKind::Root,
                path: "/tmp/old-root".to_string(),
                bytes: 4096,
                reason: "lru".to_string(),
            }],
            failures: vec!["cannot remove /tmp/stuck: permission denied".to_string()],
            ..EvictionReport::default()
        };
        let payload = serde_json::to_value(&record).expect("record serializes");
        let text = render_build(&record);
        for field in ["verdict", "log_path", "root_path"] {
            let value = payload[field].as_str().expect("field is a string");
            assert!(
                text.contains(value),
                "build text misses {field}: {value}:\n{text}"
            );
        }
        assert!(text.contains(&format!("exit: {}", payload["exit_code"])));
        for rpm in payload["rpms"].as_array().expect("rpms is an array") {
            let rpm = rpm.as_str().expect("rpm is a string");
            assert!(text.contains(rpm), "build text misses rpm {rpm}:\n{text}");
        }
        let rpmlint = &payload["rpmlint"];
        assert!(text.contains(&format!(
            "{} errors, {} warnings (badness {})",
            rpmlint["errors"], rpmlint["warnings"], rpmlint["badness"]
        )));
        let checks = &payload["checks"];
        assert!(text.contains(&format!(
            "{} passed, {} failed of {}",
            checks["passed"], checks["failed"], checks["total"]
        )));
        assert!(
            text.contains(
                payload["image_digest"]
                    .as_str()
                    .expect("digest is a string")
            )
        );
        assert!(
            text.contains(
                payload["engine_version"]
                    .as_str()
                    .expect("version is a string")
            )
        );
        assert!(
            text.contains(
                payload["preinstall_image"]
                    .as_str()
                    .expect("image is a string")
            )
        );
        let eviction = &payload["eviction"];
        assert!(text.contains(&format!("freed {} bytes", eviction["freed_bytes"])));
        assert!(text.contains(&format!(
            "({} items)",
            eviction["evicted"]
                .as_array()
                .expect("evicted is an array")
                .len()
        )));
        for failure in eviction["failures"]
            .as_array()
            .expect("failures is an array")
        {
            let failure = failure.as_str().expect("failure is a string");
            assert!(
                text.contains(failure),
                "build text misses eviction failure {failure}:\n{text}"
            );
        }
        let cache = &payload["cache"];
        assert!(text.contains(&format!(
            "pkg {} hits, {} misses",
            cache["pkg_hits"], cache["pkg_misses"]
        )));
        if let Some(hits) = cache["sccache_hits"].as_u64() {
            assert!(text.contains(&format!("sccache {hits} hits")));
        }
        // The dry-run plan: the argv carries the invocation.
        let plan_record = dry_run_build_record();
        let plan_payload = serde_json::to_value(&plan_record).expect("record serializes");
        let plan_text = render_build(&plan_record);
        for arg in plan_payload["plan"]["argv"]
            .as_array()
            .expect("argv is an array")
        {
            let arg = arg.as_str().expect("argv element is a string");
            assert!(
                plan_text.contains(arg),
                "plan text misses argv {arg}:\n{plan_text}"
            );
        }
        assert!(
            plan_text.contains(
                plan_payload["plan"]["repo"]
                    .as_str()
                    .expect("repo is a string")
            )
        );
        assert!(
            plan_text.contains(
                plan_payload["plan"]["arch"]
                    .as_str()
                    .expect("arch is a string")
            )
        );
    }

    #[test]
    fn log_parses_coordinates_and_flags() {
        match parse(&[
            "geectl",
            "local-build",
            "log",
            "/tmp/pkg",
            "--project",
            "home:foo",
            "--repository",
            "standard",
            "--arch",
            "x86_64",
        ]) {
            LocalBuildCommand::Log {
                repo,
                arch,
                spec,
                project,
                flavor,
                tail,
                full,
            } => {
                assert_eq!(repo.as_deref(), Some("standard"));
                assert_eq!(arch.as_deref(), Some("x86_64"));
                assert_eq!(spec, PathBuf::from("/tmp/pkg"));
                assert_eq!(project, "home:foo");
                assert_eq!(flavor, None);
                assert_eq!(tail, None);
                assert!(!full);
            }
            _ => panic!("wrong variant"),
        }
        // No coordinates reads the newest log; the `--repo` alias
        // spells the repository flag.
        match parse(&[
            "geectl",
            "local-build",
            "log",
            "/tmp/pkg",
            "--project",
            "home:foo",
        ]) {
            LocalBuildCommand::Log {
                repo,
                arch,
                spec,
                project,
                ..
            } => {
                assert_eq!(repo, None);
                assert_eq!(arch, None);
                assert_eq!(spec, PathBuf::from("/tmp/pkg"));
                assert_eq!(project, "home:foo");
            }
            _ => panic!("wrong variant"),
        }
        match parse(&[
            "geectl",
            "local-build",
            "log",
            "/tmp/pkg",
            "--project",
            "home:foo",
            "--repo",
            "standard",
            "--arch",
            "x86_64",
            "--flavor",
            "lib",
            "--tail",
            "50",
            "--full",
        ]) {
            LocalBuildCommand::Log {
                flavor, tail, full, ..
            } => {
                assert_eq!(flavor.as_deref(), Some("lib"));
                assert_eq!(tail, Some(50));
                assert!(full);
            }
            _ => panic!("wrong variant"),
        }
        // The exact argv the osc shim emits for `osc lbl REPO ARCH`
        // parses: spec `.`, project, and the long flag spellings.
        match parse(&[
            "geectl",
            "local-build",
            "log",
            ".",
            "--project",
            "home:foo",
            "--repository",
            "standard",
            "--arch",
            "x86_64",
        ]) {
            LocalBuildCommand::Log {
                spec,
                project,
                repo,
                arch,
                ..
            } => {
                assert_eq!(spec, PathBuf::from("."));
                assert_eq!(project, "home:foo");
                assert_eq!(repo.as_deref(), Some("standard"));
                assert_eq!(arch.as_deref(), Some("x86_64"));
            }
            _ => panic!("wrong variant"),
        }
        // The source directory and the project are required.
        assert!(Cli::try_parse_from(["geectl", "local-build", "log"]).is_err());
        assert!(Cli::try_parse_from(["geectl", "local-build", "log", "/tmp/pkg"]).is_err());
        // The old positional shape — `log REPO ARCH SPEC` — is refused:
        // the coordinates moved to --repository/--arch flags.
        assert!(
            Cli::try_parse_from([
                "geectl",
                "local-build",
                "log",
                "standard",
                "x86_64",
                "/tmp/pkg",
                "--project",
                "home:foo",
            ])
            .is_err()
        );
        // A negative tail is not a line count: usize rejects it at parse.
        assert!(
            Cli::try_parse_from([
                "geectl",
                "local-build",
                "log",
                "/tmp/pkg",
                "--project",
                "home:foo",
                "--tail",
                "-1",
            ])
            .is_err()
        );
    }

    fn build_log_fixture() -> BuildLog {
        BuildLog {
            log_path: PathBuf::from("/tmp/root/.build.log"),
            lines: vec![
                "first line".to_string(),
                "finished \"build foo.spec\"".to_string(),
            ],
            truncated: false,
            verdict: Some("green".to_string()),
            exit_code: Some(0),
        }
    }

    #[test]
    fn log_renders_the_lines_verbatim() {
        let CommandOutput { text, .. } = log_result(
            &PathBuf::from("/tmp/pkg"),
            "home:foo",
            "standard",
            "x86_64",
            &None,
            None,
            false,
            &build_log_fixture(),
        );
        assert_eq!(text, "first line\nfinished \"build foo.spec\"");
        let empty = BuildLog {
            lines: vec![],
            ..build_log_fixture()
        };
        let CommandOutput { text, .. } = log_result(
            &PathBuf::from("/tmp/pkg"),
            "home:foo",
            "standard",
            "x86_64",
            &None,
            None,
            false,
            &empty,
        );
        assert_eq!(text, "");
    }

    /// The agreement test: the text is the log lines verbatim, so
    /// every payload line appears in the text in order; the verdict,
    /// exit code, log path, and truncation flag are a DOCUMENTED
    /// rule-4 omission — they ride in the JSON payload only, never
    /// in the text.
    #[test]
    fn log_text_carries_every_line_and_the_payload_carries_the_rest() {
        let log = build_log_fixture();
        let CommandOutput { payload, text, .. } = log_result(
            &PathBuf::from("/tmp/pkg"),
            "home:foo",
            "standard",
            "x86_64",
            &None,
            None,
            false,
            &log,
        );
        assert_eq!(payload["spec"], "/tmp/pkg");
        assert_eq!(payload["project"], "home:foo");
        assert_eq!(payload["repo"], "standard");
        assert_eq!(payload["arch"], "x86_64");
        assert_eq!(payload["flavor"], serde_json::Value::Null);
        assert_eq!(payload["tail"], serde_json::Value::Null);
        assert_eq!(payload["full"], false);
        assert_eq!(payload["log"]["log_path"], "/tmp/root/.build.log");
        assert_eq!(payload["log"]["verdict"], "green");
        assert_eq!(payload["log"]["exit_code"], 0);
        assert_eq!(payload["log"]["truncated"], false);
        let lines = payload["log"]["lines"]
            .as_array()
            .expect("lines is an array");
        assert_eq!(
            text,
            lines
                .iter()
                .map(|l| l.as_str().expect("line is a string"))
                .collect::<Vec<_>>()
                .join("\n"),
            "log text is not the payload lines verbatim"
        );
        // The truncated case: the flag is set in the payload, and
        // the text stays verbatim (no truncation notice is prepended).
        let mut truncated = build_log_fixture();
        truncated.truncated = true;
        let CommandOutput { payload, text, .. } = log_result(
            &PathBuf::from("/tmp/pkg"),
            "home:foo",
            "standard",
            "x86_64",
            &Some("lib".to_string()),
            Some(50),
            true,
            &truncated,
        );
        assert_eq!(payload["log"]["truncated"], true);
        assert_eq!(payload["flavor"], "lib");
        assert_eq!(payload["tail"], 50);
        assert_eq!(payload["full"], true);
        assert!(!text.contains("truncated"));
    }

    #[test]
    fn old_flag_spellings_still_parse() {
        match parse(&[
            "geectl",
            "local-build",
            "build",
            "/tmp/pkg",
            "--project",
            "home:foo",
            "--repo",
            "standard",
            "--noinit",
        ]) {
            LocalBuildCommand::Build {
                project,
                repo,
                noinit,
                ..
            } => {
                assert_eq!(project, "home:foo");
                assert_eq!(repo, "standard");
                assert!(noinit);
            }
            other => panic!("unexpected: {other:?}"),
        }
        match parse(&[
            "geectl",
            "local-build",
            "chroot",
            "/tmp/pkg",
            "--project",
            "home:foo",
            "--repo",
            "standard",
        ]) {
            LocalBuildCommand::Chroot { repo, .. } => assert_eq!(repo, "standard"),
            other => panic!("unexpected: {other:?}"),
        }
    }
}
