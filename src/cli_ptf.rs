//! PTF command arguments and output.

use crate::debug::{Debug, flatten_one_line};
use crate::error::{ErrorKind, GeectlError};
use crate::output::CommandOutput;
use crate::{cli_arms, config, plan, ptf, working_copy};
use clap::{Args, Subcommand};
use serde_json::json;
use std::path::PathBuf;

#[derive(Debug, Subcommand)]
pub enum PtfCommand {
    /// Create a PTF from a pinned maintenance release and a source patch.
    Create(Box<CreateArgs>),
    /// Set the spec Release tag to <CI_CNT>.<base-build>.PTF.<bug>.<seq>.
    ///
    /// Preview by default; pass --live to write the spec.
    SetRelease {
        /// Package directory.
        #[arg(default_value = ".")]
        dir: PathBuf,
        /// Bug number.
        #[arg(long)]
        bug: String,
        /// Override the original build number without reading OBS.
        #[arg(long)]
        base_build: Option<String>,
        /// Released source RPM repository (required for detection).
        #[arg(long)]
        repository: Option<String>,
        /// Released source RPM architecture (required for detection).
        #[arg(long)]
        arch: Option<String>,
        /// Release project, if different from the checkout project.
        #[arg(long)]
        release_project: Option<String>,
        /// Released package name, if different from the checkout package.
        #[arg(long)]
        release_package: Option<String>,
        /// PTF sequence number.
        #[arg(long, default_value_t = 0)]
        seq: u32,
    },
}

#[derive(Debug, Args)]
pub struct CreateArgs {
    /// OBS maintenance release project.
    pub source_project: String,
    /// Released package.
    pub package: String,
    /// OBS revision number or source digest to pin.
    #[arg(long)]
    pub revision: String,
    /// Released source RPM repository and PTF build path.
    #[arg(long)]
    pub repository: String,
    /// Released source RPM architecture and PTF build architecture.
    #[arg(long)]
    pub arch: String,
    /// Bug number.
    #[arg(long)]
    pub bug: String,
    /// Override auto-detection of the original build counter.
    #[arg(long)]
    pub base_build: Option<String>,
    /// PTF sequence number.
    #[arg(long, default_value_t = 0)]
    pub seq: u32,
    /// Unified source patch to add under %autosetup.
    #[arg(long)]
    pub patch: PathBuf,
    /// Changelog and commit message.
    #[arg(short, long)]
    pub message: String,
    /// Changelog author as Name <email>.
    #[arg(long)]
    pub author: String,
    /// Seconds to wait for the verdict (at most 604800); 0 judges once.
    #[arg(long, default_value_t = 0)]
    pub wait_secs: u64,
}

pub fn run_ptf(
    command: PtfCommand,
    debug: &Debug,
    live: bool,
    instance: Option<&str>,
) -> Result<CommandOutput, GeectlError> {
    let (dir, bug, base_build, repository, arch, release_project, release_package, seq) =
        match command {
            PtfCommand::Create(args) => return run_create(*args, debug, live, instance),
            PtfCommand::SetRelease {
                dir,
                bug,
                base_build,
                repository,
                arch,
                release_project,
                release_package,
                seq,
            } => (
                dir,
                bug,
                base_build,
                repository,
                arch,
                release_project,
                release_package,
                seq,
            ),
        };
    // The flag combination decides whether the gate resolves
    // a client: base-build detection needs OBS, a given
    // --base-build needs none and never touches OBS, so the bug
    // validates with no gate on that path. In the detection path
    // the bug validates after the gate, before the checkout
    // opens and the server is read, so a bad --bug fails fast
    // without detection; the spec lookup runs after the match.
    let base_build = match (base_build, repository, arch) {
        (Some(counter), _, _) => {
            ptf::validate_bug(&bug)?;
            counter
        }
        (None, Some(repository), Some(arch)) => cli_arms::with_obs(debug, instance, |client| {
            ptf::validate_bug(&bug)?;
            let checkout = working_copy::open_read_for(client, &dir)?;
            if checkout.base.is_obs_empty() {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    "base-build detection needs a checkout with a revision: this checkout has no revision yet",
                ));
            }
            let pinned = working_copy::obs_base_manifest(&checkout)?;
            let released = ptf::ReleasedBuild {
                project: release_project.as_deref().unwrap_or(&checkout.project),
                package: release_package.as_deref().unwrap_or(&checkout.package),
                repository: &repository,
                arch: &arch,
            };
            ptf::detect_base_build(client, &released, &pinned).map(|counter| counter.to_string())
        })
        .map_err(|err| err.with_remediation("pass --base-build with the original build counter"))?,
        _ => {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "pass --repository and --arch to detect the original build counter, or pass --base-build",
            ));
        }
    };
    let spec = ptf::find_single_spec(&dir)?;
    let mode = plan::dry_run_for(live, debug);
    let change = ptf::set_release(&spec, &bug, &base_build, seq, &mode)?;
    let name = spec.file_name().unwrap_or_default().to_string_lossy();
    let dir = dir.display().to_string();
    let name_text = flatten_one_line(&name);
    let old_text = flatten_one_line(&change.old);
    let result = match (change.changed, live) {
        (false, _) => format!("{name_text}: Release is already `{}`", change.new),
        (true, false) => format!(
            "{name_text}: would set Release `{old_text}` to `{}`",
            change.new
        ),
        (true, true) => format!("{name_text}: set Release `{old_text}` to `{}`", change.new),
    };
    Ok(plan::mutation_result(
        json!({
            "dir": dir,
            "spec": name,
            "old_release": change.old,
            "new_release": change.new,
            "changed": change.changed,
        }),
        format!("dir: {}", flatten_one_line(&dir)),
        result,
        !live,
        mode.enabled().then(|| mode.plan()),
    ))
}

fn run_create(
    args: CreateArgs,
    debug: &Debug,
    live: bool,
    instance: Option<&str>,
) -> Result<CommandOutput, GeectlError> {
    let file_config = config::load_config_at(&config::config_path()?)?;
    let effective = config::effective_config(&file_config)?;
    let mode = plan::dry_run_for(live, debug);
    let created = cli_arms::with_obs(debug, instance, |client| {
        // The wait bound and the revision parse run after the
        // gate: both fail as InvalidInput once credentials
        // resolve (auth precedes validation), before any wait
        // is minted from --wait-secs.
        crate::cli::validate_timeout_secs("--wait-secs", args.wait_secs, true)?;
        let revision = crate::obs::RevisionSpec::parse(&args.revision)?;
        ptf::create(
            client,
            &ptf::CreatePtf {
                source: ptf::ReleasedBuild {
                    project: &args.source_project,
                    package: &args.package,
                    repository: &args.repository,
                    arch: &args.arch,
                },
                revision: &revision,
                bug: &args.bug,
                base_build: args.base_build.as_deref(),
                seq: args.seq,
                patch: &args.patch,
                message: &args.message,
                author: &args.author,
                wait_secs: args.wait_secs,
            },
            &effective.config,
            debug,
            &mode,
        )
    })?;
    let result = created
        .verdict
        .as_ref()
        .map(|verdict| verdict.line.clone())
        .unwrap_or_else(|| format!("would prepare PTF with Release `{}`", created.release));
    Ok(plan::mutation_result(
        json!({
            "project": created.project,
            "package": args.package,
            "source_revision": created.revision,
            "release": created.release,
            "build": created.verdict.as_ref().map(|verdict| {
                crate::cli_build::verdict_payload(&created.project, &args.package, verdict)
            }),
        }),
        format!(
            "project: {} package: {}",
            created.project,
            flatten_one_line(&args.package)
        ),
        result,
        !live,
        mode.enabled().then(|| mode.plan()),
    ))
}
