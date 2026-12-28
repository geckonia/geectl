//! `build` commands: the CLI surface for the build-status library
//! batch (`ObsClient` methods in `src/obs/build.rs`).
//!
//! One thin subcommand per library operation, under the `build`
//! noun. Required coordinates are positionals, in the order project,
//! package, repository, arch; optional query fields are flags
//! mirroring the library parameters. Every command returns
//! the `CommandOutput` the #52 design requires: the JSON
//! payload and a human rendering of the same data.
//!
//! `check-sonames` is the exception: it reads local RPM files,
//! not the OBS API — the soname audit needs built RPMs, and a
//! local read is what the skill's script did.
//!
//! Two shape notes. `download-binary` returns raw bytes, which cannot
//! ride the JSON payload: it writes them to the `--output` path and
//! the payload names the written file; with `--all` it writes every
//! listed file into the `--output` directory and the payload names
//! each one. `check-constraints` takes the
//! constraints document inline (`--constraints`) and parses it into
//! the typed constraints model before any request. `buildconfig`
//! returns raw text: the payload carries it as
//! one string and the text renders it verbatim, like `build-log`.
//!
//! Coordinate header (design rule 1):
//! every command's text starts with one header line echoing the query
//! coordinates — the required positionals, in the order project,
//! package, repository, arch (`project: p package: k repository: r
//! arch: a`), plus `package:` when the query is package-scoped. Tables stay as the design's
//! worked examples pin them; the header is the only addition. The
//! exceptions are `build-log` and `buildconfig`: their text *is* the
//! content, verbatim (design rule 4), so no header is prepended to
//! the content itself — the coordinates live in the JSON payload, and
//! the synthetic `no log` line (build-log only) does carry the header.
//!
//! Documented omissions (not gaps — see the renderers):
//! job-history text carries 11 of 16 fields (worker and verification
//! detail is payload-only); `fileinfo` resolved sections drop
//! epoch/arch/project/repository per package; a results cell with
//! statuses shows no row for the cell-level code/state (the
//! per-package rows carry the codes, the cell detail rides a note
//! line).
//!
//! Mutations (`rebuild-package`, `restart-build`, `abort-build`,
//! `wipe-binaries`)
//! follow the CLI-wide rule: dry-run by default, the global `--live`
//! performs them, and the text opens with the coordinate header, then
//! `dry_run:`, then the result line and the plan.

use crate::auth::{EnvObsAuth, alias_for_url, dispatch_for_call, same_api_url};
use crate::config;
use crate::debug::{
    Debug, flatten_one_line, strip_terminal_controls, strip_terminal_controls_marked,
};
use crate::download::{contained_dest, is_safe_download_name};
use crate::error::{ErrorKind, GeectlError};
use crate::http::{Timeout, UreqClient};
use crate::local_build::default_cache_dir;
use crate::obs::build::wipe_binaries_scope_suffix;
use crate::obs::{
    BinaryFile, BuildDisplay, BuildHistoryEntry, BuildInfo, BuildLogQuery, BuildLogSummary,
    BuildLogVerdict, BuildResults, DryRun, ExtDependency, FileInfo, InstanceBuildResults,
    JobHistoryEntry, JobStatus, ObsClient, PackageDeps, ProjectHealth, ProjectHealthQuery,
    ProvidedBy, Repository, ResultsQuery, VerdictOutcome, VerdictScope, WipeBinariesOptions,
    WipeCode, parse_build_log_url, results_across_instances, summarize_build_log,
};
use crate::obs_name::valid_obs_name;
use crate::output::CommandOutput;
use crate::plan::mutation_result;
use crate::rpm;
use crate::table::{render_table_array, with_header};
use clap::{Args, Subcommand};
use fs2::FileExt;
use regex::Regex;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// The `build` subcommands: one per build-status library operation.
#[derive(Debug, Subcommand)]
pub enum BuildCommand {
    /// Read the build-results matrix for a project.
    Results {
        /// The project to read.
        project: String,
        /// The build-results query filters.
        #[command(flatten)]
        query: ResultsQueryArgs,
        /// Poll for changes since this state hash — a polling
        /// token from a previous `results` run's payload. Only
        /// `results` takes it: `wait-for-results` polls plainly.
        #[arg(long)]
        oldstate: Option<String>,
        /// Merge the results from every configured instance into
        /// one view, instead of only the instance currently pointed
        /// at. Cannot combine with `--oldstate`: a state hash is
        /// per instance. A partially-failing read still exits 0:
        /// per-instance errors render in the view and payload, and
        /// only an every-instance failure is an error.
        #[arg(long, conflicts_with = "oldstate")]
        all_instances: bool,
    },
    /// Poll the build results until they settle, or the deadline passes.
    WaitForResults {
        /// The project to poll.
        project: String,
        /// The build-results query filters.
        #[command(flatten)]
        query: ResultsQueryArgs,
        /// Deadline in seconds (at most 604800): the wait fails
        /// with a timeout past it.
        #[arg(long)]
        deadline_secs: u64,
    },
    /// Read the project health aging report: the broken and
    /// unresolvable package cells of a project, each with its age
    /// inputs (latest completed job, latest source revision).
    /// Read-only; rebuild triggers and aging thresholds are the
    /// caller's policy. Any unread input fails the whole read.
    ProjectHealth {
        /// The project to read.
        project: String,
        /// Only these repositories (repeatable).
        #[arg(long)]
        repository: Vec<String>,
        /// Only these architectures (repeatable).
        #[arg(long)]
        arch: Vec<String>,
        /// Page size (1..=500, default 100): rows are in
        /// (package, repository, arch) order and age inputs are
        /// read for the page only.
        #[arg(long)]
        limit: Option<usize>,
        /// Rows to skip before the page; walk `next_offset` in the
        /// payload until it is null.
        #[arg(long, default_value_t = 0)]
        offset: usize,
    },
    /// Judge one package's build verdict over the judged scope:
    /// the plain build and each multibuild flavour on Tumbleweed
    /// and Leap 16 by default, x86_64 and aarch64. GREEN needs a
    /// green build from the current sources, or every judged cell
    /// pre-existing, and no red that is this change's failure;
    /// with `--require-all` every judged cell must be green from
    /// the current sources, or a judged pre-existing, before the
    /// verdict is GREEN. Polls while the verdict is PENDING until
    /// the deadline passes. The verdict
    /// is in the JSON payload's `verdict` field; the process exits
    /// 0 for any verdict. A deadline timeout exits 5 and means
    /// the verdict is still PENDING, never BLOCKED-UPSTREAM.
    Verdict {
        /// The project the package is in.
        project: String,
        /// The package to judge.
        package: String,
        /// Judge only this repository, unscoped (no link-origin
        /// comparison). Cannot combine with `--repos`, `--arches`,
        /// or `--all`: one repository judges that repository on every
        /// architecture, and a widening regex would silently not apply to it.
        #[arg(long, conflicts_with_all = ["repos", "arches", "all"])]
        repo: Option<String>,
        /// Judge only this architecture, unscoped (no link-origin
        /// comparison). Cannot combine with `--arches`, `--repos`,
        /// or `--all`: one architecture judges that architecture in
        /// every repository, and a widening regex would silently not apply to it.
        #[arg(long, conflicts_with_all = ["arches", "repos", "all"])]
        arch: Option<String>,
        /// Widen the judged repositories with this regex. Cannot
        /// combine with `--repo`, `--arch`, or `--all`.
        #[arg(long, conflicts_with_all = ["repo", "all"])]
        repos: Option<String>,
        /// Widen the judged architectures with this regex. Cannot
        /// combine with `--arch`, `--repo`, or `--all`.
        #[arg(long, conflicts_with_all = ["arch", "all"])]
        arches: Option<String>,
        /// Judge every repository/architecture cell, unscoped (no
        /// link-origin comparison).
        #[arg(long)]
        all: bool,
        /// Return GREEN only when every judged cell is green from
        /// the current sources, or a judged pre-existing: while
        /// any judged cell is still in flight, the verdict stays
        /// PENDING and the wait keeps polling until the deadline,
        /// except QUEUED-STUCK (only scheduled cells left, 30+
        /// minutes idle) and BLOCKED-UPSTREAM (every pending cell
        /// blocked in the link origin too), which are terminal.
        #[arg(long)]
        require_all: bool,
        /// The submit target, PROJECT[/PACKAGE]: when it is
        /// openSUSE:Factory or a Factory staging target, Leap 16
        /// repositories drop out of the judged scope. When the
        /// package has no link origin, the target is also the
        /// comparison reference: reds the target has too read as
        /// pre-existing, under the same rules as the origin. The
        /// package defaults to the judged package. Cannot combine
        /// with `--repo`, `--arch`, or `--all`: those judge one
        /// repository on every architecture, one architecture in
        /// every repository, or every cell, where the Leap drop-out
        /// never applies.
        #[arg(long, conflicts_with_all = ["repo", "arch", "all"])]
        target: Option<String>,
        /// Deadline in seconds (at most 604800): the wait fails
        /// with a timeout past it while the verdict is PENDING.
        /// Zero judges once and returns the outcome even when it
        /// is PENDING.
        #[arg(long, default_value_t = 80)]
        deadline_secs: u64,
        /// Wake the wait on the OBS event bus between polls.
        #[arg(long)]
        event_bus: bool,
    },
    /// Read the revision-bound build display for a package at
    /// one unexpanded source revision: one row per
    /// repository/architecture/flavor cell, each state proven
    /// for the revision or reported unbound/`unknown`. A
    /// credential failure stops the read and exits non-zero.
    Display {
        /// The project the package is in.
        project: String,
        /// The package to read the display for.
        package: String,
        /// The unexpanded source srcmd5 to bind rows to.
        #[arg(long)]
        revision: String,
    },
    /// Read the build log for a package.
    BuildLog {
        /// The project the package is in — or a build-log URL, in
        /// which case the other coordinates are omitted. The URL
        /// form takes an API log URL
        /// (`http(s)://<api-host>/build/<project>/<repository>/<arch>/<package>/_log`)
        /// or a web-UI live-build-log URL
        /// (`http(s)://build.opensuse.org/package/live_build_log/<project>/<package>/<repository>/<arch>`),
        /// which is accepted only when the configured API host is `api.opensuse.org`.
        project: String,
        /// The package to read the log for. Omit with a URL.
        package: Option<String>,
        /// The repository the package builds in. Omit with a URL.
        repository: Option<String>,
        /// The architecture the package builds for. Omit with a URL.
        arch: Option<String>,
        /// Start reading at this byte offset; a negative offset reads
        /// from the end of the log.
        #[arg(long, allow_hyphen_values = true)]
        start: Option<i64>,
        /// The last build's log instead of the current one. Cannot
        /// combine with `--last-succeeded`.
        #[arg(long, conflicts_with = "lastsucceeded")]
        last: bool,
        /// The last succeeded build's log. Cannot combine with `--last`.
        #[arg(long = "last-succeeded", alias = "lastsucceeded")]
        lastsucceeded: bool,
        /// Print only the last N lines of the log.
        #[arg(long)]
        tail: Option<usize>,
        /// Read the whole log without the 4 MiB cap. Still subject
        /// to the transport body limit: a log longer than that fails
        /// the read. Cannot combine with `--start`.
        #[arg(long, conflicts_with = "start")]
        full: bool,
        /// Only this multibuild flavor's log: appends `:FLAVOR` to
        /// the package. Refused when the package already carries a
        /// flavor.
        #[arg(long, value_name = "FLAVOR")]
        multibuild: Option<String>,
        /// Strip the leading `[timestamp] ` from each log line.
        #[arg(long)]
        strip_time: bool,
        /// Summarize the fetched log instead of printing it: the
        /// verdict over the build, the RPMLINT section, and the
        /// post-build check findings. The verdict is data in the
        /// payload (`summary.verdict`: green, failed, no-verdict,
        /// no-log); the exit code stays 0 whenever the summary was
        /// produced — gate on the verdict, not the exit code.
        /// Refuses `--tail` and `--start`: a summary over an
        /// arbitrary window can miss the verdict line itself and
        /// misreport the build as never concluded.
        #[arg(long, conflicts_with_all = ["tail", "start"])]
        summarize: bool,
    },
    /// Read the build status code for a package.
    BuildStatus {
        /// The project the package is in.
        project: String,
        /// The package to read the status for.
        package: String,
        /// The repository the package builds in.
        repository: String,
        /// The architecture the package builds for.
        arch: String,
    },
    /// Read the running build job for a package, if any.
    JobStatus {
        /// The project the package is in.
        project: String,
        /// The package to read the job for.
        package: String,
        /// The repository the package builds in.
        repository: String,
        /// The architecture the package builds for.
        arch: String,
    },
    /// Rebuild a package: rerun a build without touching the
    /// sources. A mutation: dry-run is the default (only the plan
    /// is printed); `--live` performs the rebuild.
    RebuildPackage {
        /// The project the package is in.
        project: String,
        /// The package to rebuild.
        package: String,
        /// The repository the package builds in.
        repository: String,
        /// The architecture the package builds for.
        arch: String,
    },
    /// Restart the running build of a package, without touching
    /// the sources. A mutation: dry-run is the default (only the
    /// plan is printed); `--live` performs the restart.
    RestartBuild {
        /// The project the package is in.
        project: String,
        /// The package to restart the build for.
        package: String,
        /// The repository the package builds in.
        repository: String,
        /// The architecture the package builds for.
        arch: String,
    },
    /// Abort the running build of a package. A mutation: dry-run
    /// is the default (only the plan is printed); `--live`
    /// performs the abort.
    AbortBuild {
        /// The project the package is in.
        project: String,
        /// The package to abort the build for.
        package: String,
        /// The repository the package builds in.
        repository: String,
        /// The architecture the package builds for.
        arch: String,
    },
    /// Wipe the binary packages of a project or a package. A
    /// mutation: dry-run is the default (only the plan is printed);
    /// `--live` performs the wipe. At least one scope selector is
    /// required: `--all`, `--arch`, `--repository`, or a status
    /// filter.
    WipeBinaries {
        /// The project to wipe binaries in.
        project: String,
        /// The package to wipe binaries for. Omit to wipe the whole
        /// project.
        package: Option<String>,
        /// Wipe only binaries for this architecture.
        #[arg(long)]
        arch: Option<String>,
        /// Wipe only binaries for this repository.
        #[arg(long)]
        repository: Option<String>,
        /// Wipe all binaries regardless of package status. Combines
        /// with no status filter.
        #[arg(long)]
        all: bool,
        /// Wipe only binaries of packages whose build is disabled.
        #[arg(long)]
        build_disabled: bool,
        /// Wipe only binaries of packages whose build failed.
        #[arg(long)]
        build_failed: bool,
        /// Wipe only binaries of packages whose sources are bad.
        #[arg(long)]
        broken: bool,
        /// Wipe only binaries of packages with dependency errors.
        #[arg(long)]
        unresolvable: bool,
    },
    /// Read the buildinfo for a package: the blocking error, if any,
    /// and the dependencies the build pulls in.
    Buildinfo {
        /// The project the package is in.
        project: String,
        /// The package to read the buildinfo for.
        package: String,
        /// The repository the package builds in.
        repository: String,
        /// The architecture the package builds for.
        arch: String,
        /// Read the buildinfo for another project instead of
        /// `project`: the dep set the package would build against
        /// there.
        #[arg(long)]
        alternative_project: Option<String>,
    },
    /// Read the build configuration for a project/repository: the
    /// expanded `_buildconfig` text the engine takes as `--dist`.
    Buildconfig {
        /// The project to read the build configuration for.
        project: String,
        /// The repository to read the build configuration for.
        repository: String,
        /// Read the build configuration for another project instead
        /// of `project`: the expanded `_buildconfig` text the engine
        /// takes as `--dist` there.
        #[arg(long)]
        alternative_project: Option<String>,
    },
    /// List the completed builds for a package, newest first.
    BuildHistory {
        /// The project the package is in.
        project: String,
        /// The package to list the history for.
        package: String,
        /// The repository the package builds in.
        repository: String,
        /// The architecture the package builds for.
        arch: String,
        /// At most this many entries.
        #[arg(long)]
        limit: Option<u32>,
    },
    /// List the build jobs that ran in a repository, newest first.
    JobHistory {
        /// The project the repository is in.
        project: String,
        /// The repository the jobs ran in.
        repository: String,
        /// The architecture the jobs ran on.
        arch: String,
        /// Only jobs for this package.
        #[arg(long)]
        package: Option<String>,
        /// At most this many entries.
        #[arg(long)]
        limit: Option<u32>,
        /// Only jobs with this result code (e.g. `failed`).
        #[arg(long)]
        code: Option<String>,
    },
    /// List the built files for a package (or the whole repository).
    ListBinaries {
        /// The project the package is in.
        project: String,
        /// The repository the files were built in.
        repository: String,
        /// The architecture the files were built for.
        arch: String,
        /// Only this package's files; without it, the whole
        /// repository's files.
        #[arg(long)]
        package: Option<String>,
    },
    /// Download one built file by name. With `--all`, every built
    /// file.
    DownloadBinary {
        /// The project the package is in.
        project: String,
        /// The package the file belongs to.
        package: String,
        /// The repository the file was built in.
        repository: String,
        /// The architecture the file was built for.
        arch: String,
        /// The file to download (e.g. `foo-1.0-1.x86_64.rpm`).
        /// Required unless `--all` downloads every built file.
        #[arg(required_unless_present = "all")]
        filename: Option<String>,
        /// Where to write the downloaded bytes: the file path (it
        /// must not already exist), or the directory every built
        /// file goes into with `--all`.
        #[arg(long)]
        output: PathBuf,
        /// Download every built file into the `--output` directory;
        /// a file already there is skipped and reported, never
        /// re-downloaded and never deleted. The downloads are
        /// sequential, not atomic: if one fails, the files already
        /// downloaded stay.
        #[arg(long, conflicts_with = "filename")]
        all: bool,
    },
    /// Read the metadata of a built file: RPM header fields plus
    /// dependency lists.
    Fileinfo {
        /// The project the package is in.
        project: String,
        /// The package the file belongs to.
        package: String,
        /// The repository the file was built in.
        repository: String,
        /// The architecture the file was built for.
        arch: String,
        /// The file to read the metadata for.
        filename: String,
        /// The `fileinfo_ext` view: each dependency names the
        /// packages providing or requiring it.
        #[arg(long)]
        ext: bool,
    },
    /// List which packages each package depends on for its build.
    Dependson {
        /// The project the repository is in.
        project: String,
        /// The repository to read.
        repository: String,
        /// The architecture to read.
        arch: String,
        /// Only this package's dependencies.
        #[arg(long)]
        package: Option<String>,
    },
    /// List the packages that depend on a package for their build.
    Whatdependson {
        /// The project the repository is in.
        project: String,
        /// The package to find the dependents of.
        package: String,
        /// The repository to read.
        repository: String,
        /// The architecture to read.
        arch: String,
    },
    /// List the packages whose build dependencies contain a
    /// substring: the rebuild scope of a soname bump. The typed form
    /// of the packaging skill's `rdeps.sh` substring pass.
    WhatdependsonSubstring {
        /// The project the repository is in.
        project: String,
        /// The substring to match against build dependency names.
        needle: String,
        /// The repository to read.
        repository: String,
        /// The architecture to read.
        arch: String,
    },
    /// List the worker ids satisfying a `_constraints` document.
    CheckConstraints {
        /// The project the package is in.
        project: String,
        /// The package to check the constraints for.
        package: String,
        /// The repository the package builds in.
        repository: String,
        /// The architecture the package builds for.
        arch: String,
        /// The constraints document, parsed into the typed model
        /// before any request. Without it, an empty body is
        /// posted, which the server accepts.
        #[arg(long)]
        constraints: Option<String>,
    },
    /// List the repositories of a project.
    ListRepositories {
        /// The project to read.
        project: String,
    },
    /// Audit built RPMs for the cross-version soname trap: a
    /// versioned symlink whose name is not the SONAME. With
    /// `--against`, also report paths owned by packages in both
    /// sets: the actual install conflict. An input that cannot be
    /// read, or a directory listing that cannot be read whole, is
    /// unjudged and fails the audit: a partial set never passes
    /// clean.
    CheckSonames {
        /// RPM files to audit. Without `--build-root`, the newest
        /// local-build root's built RPMs are audited instead.
        rpms: Vec<PathBuf>,
        /// Audit the built RPMs of this build root instead of
        /// explicit files.
        #[arg(long, conflicts_with = "rpms")]
        build_root: Option<PathBuf>,
        /// A second RPM set to compare file lists against: files
        /// or directories (a directory is scanned like a build
        /// root). Paths owned by packages in both sets conflict.
        #[arg(long)]
        against: Vec<PathBuf>,
    },
}

/// The build-results query filters, shared by `results` and
/// `wait-for-results`. Every field is an optional filter, mirroring
/// [`ResultsQuery`].
#[derive(Debug, Clone, Args)]
pub struct ResultsQueryArgs {
    /// Only this package's statuses (the repository/architecture
    /// cells still come back whole).
    #[arg(long)]
    package: Option<String>,
    /// Only these repositories (repeatable).
    #[arg(long)]
    repository: Vec<String>,
    /// Only these architectures (repeatable).
    #[arg(long)]
    arch: Vec<String>,
    /// Only packages with this build code (e.g. `failed`).
    #[arg(long)]
    code: Option<String>,
    /// Expand multibuild flavors into their own statuses.
    #[arg(long)]
    multibuild: bool,
    /// Follow local links when expanding multibuild flavors.
    #[arg(long = "local-link", alias = "locallink")]
    locallink: bool,
    /// The last build's results instead of the current state.
    #[arg(long = "last-build", alias = "lastbuild")]
    lastbuild: bool,
}

impl ResultsQueryArgs {
    /// Build the library query. `oldstate` travels separately: only
    /// `results` accepts it (see the `Results` variant).
    fn into_query(self, oldstate: Option<String>) -> ResultsQuery {
        ResultsQuery {
            package: self.package,
            repositories: self.repository,
            arches: self.arch,
            code: self.code,
            multibuild: self.multibuild,
            locallink: self.locallink,
            lastbuild: self.lastbuild,
            oldstate,
        }
    }
}

/// Resolve the `build-log` coordinates: either all four
/// positionals, or a single build-log URL in the first positional.
/// A URL takes no other coordinates, and `--multibuild` appends
/// `:FLAVOR` to the resolved package (refused when the package
/// already carries a flavor, or when the flavor is not a valid
/// OBS name fragment).
fn resolve_build_log_coordinates(
    project: &str,
    package: Option<&str>,
    repository: Option<&str>,
    arch: Option<&str>,
    multibuild: Option<&str>,
    api_base: &str,
) -> Result<(String, String, String, String), GeectlError> {
    let (project, mut package, repository, arch) = match (package, repository, arch) {
        (Some(package), Some(repository), Some(arch)) => {
            if is_build_log_url(project) {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    "a build-log URL takes no other coordinates: pass the URL alone",
                ));
            }
            (
                project.to_string(),
                package.to_string(),
                repository.to_string(),
                arch.to_string(),
            )
        }
        (None, None, None) => {
            let coords = parse_build_log_url(project, api_base)?;
            (
                coords.project,
                coords.package,
                coords.repository,
                coords.arch,
            )
        }
        _ => {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "pass all four coordinates (PROJECT PACKAGE REPOSITORY ARCH) or a single build-log URL",
            ));
        }
    };
    if let Some(flavor) = multibuild {
        if flavor.contains(':') || !valid_obs_name(flavor) {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("--multibuild needs a flavor name, not {flavor:?}"),
            ));
        }
        if package.contains(':') {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("package {package:?} already carries a flavor; --multibuild adds another"),
            ));
        }
        package = format!("{package}:{flavor}");
    }
    Ok((project, package, repository, arch))
}

/// True when the first positional is a pasted build-log URL rather
/// than a project name: project names never carry `://`.
fn is_build_log_url(value: &str) -> bool {
    value.starts_with("http://") || value.starts_with("https://")
}

/// The coordinate header for a resolved `build-log`: the four
/// coordinates, in order. It echoes resolved coordinates, never a
/// pasted URL (the helper's arm below can only echo what was given,
/// so `run_build` does not use it for `build-log`).
fn build_log_header(project: &str, package: &str, repository: &str, arch: &str) -> String {
    format!("project: {project} package: {package} repository: {repository} arch: {arch}")
}

/// Refuse an existing single-file download destination: the
/// streamed download's exclusive create would refuse it anyway,
/// and the download is wasted work. The exclusive create is
/// still the enforcement.
fn refuse_existing_download_output(output: &Path) -> Result<(), GeectlError> {
    if output.exists() {
        return Err(GeectlError::new(
            ErrorKind::AlreadyExists,
            format!(
                "cannot create download file {}: already exists",
                output.display()
            ),
        ));
    }
    Ok(())
}

/// Run one `build` subcommand: build the OBS client from the
/// effective config and credentials, call the library operation, and
/// return the `CommandOutput`. Every build command except
/// `check-sonames` requires OBS credentials and fails loudly
/// without them at resolution/client construction; a dry-run
/// control preview fails closed without them, like a live run.
/// Credentials resolve once, the same in dry-run and live (see
/// `auth::dispatch_for_call`); the command decides only whether
/// the resolved credentials are used. `list-repositories` is an
/// authenticated read of the project meta, not a public one; every
/// credential-requiring command except `results --all-instances`
/// fails fast on a half-set pair up front — `results
/// --all-instances` reports a half-set pair per instance inside
/// the merged read.
/// How the other groups handle a half-configured pair is stated
/// in `docs/cli.md`.
pub fn run_build(
    command: BuildCommand,
    debug: &Debug,
    live: bool,
    instance: Option<&str>,
) -> Result<CommandOutput, GeectlError> {
    let http = UreqClient::new(Timeout::default())?.with_debug(debug.clone());
    // `check-sonames` is a local read: it never loads the endpoint
    // or any credentials, and auto-detect falls back to the default
    // cache dir when the config cannot be loaded, so a malformed
    // config or a half-set pair cannot break it. The deliberate
    // two-configs guard is the exception: it stays loud. Every
    // other command resolves the endpoint up front.
    let local_only = matches!(command, BuildCommand::CheckSonames { .. });
    let (base, default_url, instances) = if local_only {
        (String::new(), String::new(), Vec::new())
    } else {
        crate::cli_arms::obs_endpoint(instance)?
    };
    // The coordinate header (design rule 1) is computed from the
    // command: `check-sonames` and `results --all-instances` run
    // before any client is built and use this header. The
    // `build-log` header comes from the resolved coordinates
    // instead, so a pasted URL never echoes as a project — those
    // resolve after the client below, and the header is rebuilt
    // there. Every arm prepends it — except the `BuildLog` and
    // `Buildconfig` content itself, whose text is the content
    // verbatim (rule 4); the `BuildLog` synthetic `no log` line
    // still carries the header.
    let header = coordinates_header(&command);
    // `check-sonames` is a local read and `results --all-instances`
    // resolves per instance inside the merged read, so both run
    // before any client is built: the local read needs no
    // credentials at all, and a half-set pair for one instance
    // surfaces as that instance's error instead of failing the run
    // before the other instances are read.
    if let BuildCommand::CheckSonames {
        rpms,
        build_root,
        against,
    } = &command
    {
        return check_sonames(rpms.clone(), build_root.clone(), against.clone(), &header);
    }
    if let BuildCommand::Results {
        project,
        query,
        oldstate,
        all_instances: true,
    } = &command
    {
        let query = query.clone().into_query(oldstate.clone());
        return results_all_instances(
            &http,
            debug,
            &base,
            &default_url,
            &instances,
            project,
            &query,
            &header,
            instance,
        );
    }
    // Credentials resolve once, before the command runs (see
    // `auth::dispatch_for_call`): a half-configured, conflicting, or
    // malformed set fails fast here, and a missing credential fails
    // closed before any backend is contacted — in dry-run as in
    // live runs.
    let credentials = EnvObsAuth::credentials_for_call(&base, &default_url, instance, &instances)?;
    let client =
        ObsClient::with_base_and_credentials(&http, &base, credentials)?.with_debug(debug.clone());
    // The build-log coordinates resolve after the client: a pasted
    // URL or a half-given coordinate set fails with its own typed
    // error once credentials resolve, and the header below echoes
    // resolved coordinates, never a pasted URL.
    let resolved_log = match &command {
        BuildCommand::BuildLog {
            project,
            package,
            repository,
            arch,
            multibuild,
            ..
        } => Some(resolve_build_log_coordinates(
            project,
            package.as_deref(),
            repository.as_deref(),
            arch.as_deref(),
            multibuild.as_deref(),
            &base,
        )?),
        _ => None,
    };
    let header = match &resolved_log {
        Some((project, package, repository, arch)) => {
            build_log_header(project, package, repository, arch)
        }
        None => header,
    };
    // A single-file download refuses an existing destination
    // after the client resolves: the destination is local, and
    // the streamed download's exclusive create would refuse it
    // anyway.
    // The --all branch keeps its own handling: files already in
    // the output directory are skipped, never refused.
    if let BuildCommand::DownloadBinary { output, all, .. } = &command
        && !all
    {
        refuse_existing_download_output(output)?;
    }
    // The verdict scope validates after the client resolves:
    // a bad --repos/--arches regex or --target fails as InvalidInput
    // once credentials resolve. The arm reuses the scope.
    let verdict_scope_hoisted = if let BuildCommand::Verdict {
        repo,
        arch,
        repos,
        arches,
        all,
        target,
        package,
        ..
    } = &command
    {
        Some(verdict_scope(
            repo.clone(),
            arch.clone(),
            repos.clone(),
            arches.clone(),
            *all,
            target.clone(),
            package.as_str(),
        )?)
    } else {
        None
    };
    // The build-control plans validate and note the plan after
    // the client resolves: a dry-run plan requires credentials,
    // and a live run reports bad coordinates as InvalidInput. The
    // plan functions validate and note the plan; the live arms
    // below only run the command.
    if let BuildCommand::RebuildPackage {
        project,
        package,
        repository,
        arch,
    } = &command
    {
        let dry_run = DryRun::new(!live).with_debug(debug.clone());
        ObsClient::rebuild_package_plan(project, repository, arch, package, &dry_run)?;
        if !live {
            return Ok(build_control_result(
                BuildControlAction::Rebuild,
                project,
                package,
                repository,
                arch,
                dry_run.enabled(),
                Some(dry_run.plan()),
            ));
        }
    }
    if let BuildCommand::RestartBuild {
        project,
        package,
        repository,
        arch,
    } = &command
    {
        let dry_run = DryRun::new(!live).with_debug(debug.clone());
        ObsClient::restart_build_plan(project, repository, arch, package, &dry_run)?;
        if !live {
            return Ok(build_control_result(
                BuildControlAction::Restart,
                project,
                package,
                repository,
                arch,
                dry_run.enabled(),
                Some(dry_run.plan()),
            ));
        }
    }
    if let BuildCommand::AbortBuild {
        project,
        package,
        repository,
        arch,
    } = &command
    {
        let dry_run = DryRun::new(!live).with_debug(debug.clone());
        ObsClient::abort_build_plan(project, repository, arch, package, &dry_run)?;
        if !live {
            return Ok(build_control_result(
                BuildControlAction::Abort,
                project,
                package,
                repository,
                arch,
                dry_run.enabled(),
                Some(dry_run.plan()),
            ));
        }
    }
    if let BuildCommand::WipeBinaries {
        project,
        package,
        arch,
        repository,
        all,
        build_disabled,
        build_failed,
        broken,
        unresolvable,
    } = &command
    {
        let options = wipe_binaries_options(
            package.clone(),
            arch.clone(),
            repository.clone(),
            *all,
            *build_disabled,
            *build_failed,
            *broken,
            *unresolvable,
        );
        let dry_run = DryRun::new(!live).with_debug(debug.clone());
        ObsClient::wipe_binaries_plan(project, &options, &dry_run)?;
        if !live {
            return Ok(wipe_binaries_result(
                project,
                &options,
                dry_run.enabled(),
                Some(dry_run.plan()),
            ));
        }
    }
    match command {
        // Unreachable: check-sonames returns before dispatch.
        BuildCommand::CheckSonames { .. } => {
            unreachable!("check-sonames returns before dispatch")
        }
        BuildCommand::Display {
            project,
            package,
            revision,
        } => {
            let display = client.build_display(&project, &package, &revision)?;
            Ok(CommandOutput::new(
                display_payload(&display),
                with_header(&header, render_display_text(&display)),
            ))
        }
        BuildCommand::Results {
            project,
            query,
            oldstate,
            ..
        } => {
            let query = query.into_query(oldstate);
            let results = client.results(&project, &query)?;
            Ok(CommandOutput::new(
                results_payload(&results),
                with_header(&header, render_results_text(&results)?),
            ))
        }
        BuildCommand::ProjectHealth {
            project,
            repository,
            arch,
            limit,
            offset,
        } => {
            let health = client.project_health(
                &project,
                &ProjectHealthQuery {
                    repositories: repository,
                    arches: arch,
                    limit,
                    offset,
                    now_unix: None,
                },
            )?;
            Ok(CommandOutput::new(
                project_health_payload(&health),
                with_header(&header, render_project_health_text(&health)?),
            ))
        }
        BuildCommand::WaitForResults {
            project,
            query,
            deadline_secs,
        } => {
            crate::cli::validate_timeout_secs("--deadline-secs", deadline_secs, true)?;
            let query = query.into_query(None);
            let results = client.wait_for_results(
                &project,
                &query,
                Duration::from_secs(deadline_secs),
                None,
                &[],
            )?;
            Ok(CommandOutput::new(
                results_payload(&results),
                with_header(&header, render_results_text(&results)?),
            ))
        }
        BuildCommand::Verdict {
            project,
            package,
            require_all,
            deadline_secs,
            event_bus,
            ..
        } => {
            crate::cli::validate_timeout_secs("--deadline-secs", deadline_secs, true)?;
            let mut scope = verdict_scope_hoisted.expect("verdict scope validates before dispatch");
            scope.require_all = require_all;
            let outcome =
                client.build_verdict(&project, &package, &scope, deadline_secs, event_bus)?;
            Ok(CommandOutput::new(
                verdict_payload(&project, &package, &outcome),
                with_header(&header, render_verdict_text(&outcome)),
            ))
        }
        BuildCommand::BuildLog {
            start,
            last,
            lastsucceeded,
            strip_time,
            tail,
            full,
            summarize,
            ..
        } => {
            let (project, package, repository, arch) =
                resolved_log.expect("build-log coordinates resolve before dispatch");
            let query = BuildLogQuery {
                start,
                last,
                lastsucceeded,
                strip_time,
                tail,
                full,
            };
            let log = client.build_log(&project, &package, &repository, &arch, &query)?;
            // `--summarize` renders the verdict over the fetched log
            // instead of the log itself: the verdict is data in the
            // payload, and the exit code stays 0 whenever the
            // summary was produced — gate on `summary.verdict`.
            let output = if summarize {
                let summary = summarize_build_log(
                    log.as_ref().map(|log| log.text.as_str()),
                    log.as_ref().is_some_and(|log| log.truncated),
                );
                let text = render_build_log_summary(&header, &summary);
                let payload = json!({
                    "project": project,
                    "package": package,
                    "repository": repository,
                    "arch": arch,
                    "tail": tail,
                    "full": full,
                    "log": log.as_ref().map(|log| log.text.clone()),
                    "truncated": log.as_ref().map(|log| log.truncated),
                    "summary": summary,
                });
                CommandOutput::new(payload, text)
            } else {
                // No coordinate header on the log itself: the text *is*
                // the log content, verbatim (design rule 4) — prepending
                // a header would corrupt piping the log to a file. The
                // synthetic `no log` line is not content, so it carries
                // the header; the coordinates and the truncation flag
                // live in the JSON payload.
                let text = match &log {
                    Some(log) => log.text.clone(),
                    None => with_header(&header, "no log".to_string()),
                };
                let payload = json!({
                    "project": project,
                    "package": package,
                    "repository": repository,
                    "arch": arch,
                    "tail": tail,
                    "full": full,
                    "log": log.as_ref().map(|log| log.text.clone()),
                    "truncated": log.as_ref().map(|log| log.truncated),
                });
                CommandOutput::new(payload, text)
            };
            Ok(output)
        }
        BuildCommand::BuildStatus {
            project,
            package,
            repository,
            arch,
        } => {
            let code = client.build_status(&project, &package, &repository, &arch)?;
            let text = match &code {
                Some(code) => format!("code: {code}"),
                None => "no status".to_string(),
            };
            let payload = json!({
                "project": project,
                "package": package,
                "repository": repository,
                "arch": arch,
                "code": code,
            });
            Ok(CommandOutput::new(payload, with_header(&header, text)))
        }
        BuildCommand::JobStatus {
            project,
            package,
            repository,
            arch,
        } => {
            let job = client.job_status(&project, &package, &repository, &arch)?;
            Ok(CommandOutput::new(
                job_status_payload(&project, &package, &repository, &arch, &job),
                with_header(&header, render_job_status_text(&job)),
            ))
        }
        BuildCommand::RebuildPackage {
            project,
            package,
            repository,
            arch,
        } => {
            let dry_run = DryRun::new(!live).with_debug(debug.clone());
            client.rebuild_package(&project, &repository, &arch, &package, &dry_run)?;
            let plan = if dry_run.enabled() {
                Some(dry_run.plan())
            } else {
                None
            };
            Ok(build_control_result(
                BuildControlAction::Rebuild,
                &project,
                &package,
                &repository,
                &arch,
                dry_run.enabled(),
                plan,
            ))
        }
        BuildCommand::RestartBuild {
            project,
            package,
            repository,
            arch,
        } => {
            let dry_run = DryRun::new(!live).with_debug(debug.clone());
            client.restart_build(&project, &repository, &arch, &package, &dry_run)?;
            let plan = if dry_run.enabled() {
                Some(dry_run.plan())
            } else {
                None
            };
            Ok(build_control_result(
                BuildControlAction::Restart,
                &project,
                &package,
                &repository,
                &arch,
                dry_run.enabled(),
                plan,
            ))
        }
        BuildCommand::AbortBuild {
            project,
            package,
            repository,
            arch,
        } => {
            let dry_run = DryRun::new(!live).with_debug(debug.clone());
            client.abort_build(&project, &repository, &arch, &package, &dry_run)?;
            let plan = if dry_run.enabled() {
                Some(dry_run.plan())
            } else {
                None
            };
            Ok(build_control_result(
                BuildControlAction::Abort,
                &project,
                &package,
                &repository,
                &arch,
                dry_run.enabled(),
                plan,
            ))
        }
        BuildCommand::WipeBinaries {
            project,
            package,
            arch,
            repository,
            all,
            build_disabled,
            build_failed,
            broken,
            unresolvable,
        } => {
            let options = wipe_binaries_options(
                package,
                arch,
                repository,
                all,
                build_disabled,
                build_failed,
                broken,
                unresolvable,
            );
            let dry_run = DryRun::new(!live).with_debug(debug.clone());
            client.wipe_binaries(&project, &options, &dry_run)?;
            let plan = if dry_run.enabled() {
                Some(dry_run.plan())
            } else {
                None
            };
            Ok(wipe_binaries_result(
                &project,
                &options,
                dry_run.enabled(),
                plan,
            ))
        }
        BuildCommand::Buildinfo {
            project,
            package,
            repository,
            arch,
            alternative_project,
        } => {
            let fetch = alternative_project.as_deref().unwrap_or(&project);
            let info = client.buildinfo(fetch, &package, &repository, &arch)?;
            Ok(CommandOutput::new(
                buildinfo_payload(
                    &project,
                    &package,
                    &repository,
                    &arch,
                    alternative_project.as_deref(),
                    &info,
                ),
                with_header(&header, render_buildinfo_text(&info)),
            ))
        }
        BuildCommand::Buildconfig {
            project,
            repository,
            alternative_project,
        } => {
            let fetch = alternative_project.as_deref().unwrap_or(&project);
            let config = client.buildconfig(fetch, &repository)?;
            // No coordinate header on the config itself: the text *is*
            // the build configuration, verbatim (design rule 4) — the
            // coordinates live in the JSON payload.
            Ok(buildconfig_result(
                &project,
                &repository,
                alternative_project.as_deref(),
                config,
            ))
        }
        BuildCommand::BuildHistory {
            project,
            package,
            repository,
            arch,
            limit,
        } => {
            let entries = client.build_history(&project, &package, &repository, &arch, limit)?;
            Ok(CommandOutput::new(
                history_payload(&project, &package, &repository, &arch, &entries),
                with_header(&header, render_build_history_text(&entries)?),
            ))
        }
        BuildCommand::JobHistory {
            project,
            repository,
            arch,
            package,
            limit,
            code,
        } => {
            let entries = client.job_history(
                &project,
                &repository,
                &arch,
                package.as_deref(),
                limit,
                code.as_deref(),
            )?;
            Ok(CommandOutput::new(
                job_history_payload(&project, &repository, &arch, &entries),
                with_header(&header, render_job_history_text(&entries)?),
            ))
        }
        BuildCommand::ListBinaries {
            project,
            repository,
            arch,
            package,
        } => {
            let files = client.list_binaries(&project, package.as_deref(), &repository, &arch)?;
            Ok(CommandOutput::new(
                binaries_payload(&project, &repository, &arch, &files),
                with_header(&header, render_binaries_text(&files)?),
            ))
        }
        BuildCommand::DownloadBinary {
            project,
            package,
            repository,
            arch,
            filename,
            output,
            all,
        } => {
            if all {
                // One list call plus one streaming download per
                // file: the streamed download has no 100 MiB cap,
                // and each file streams capped at its listed
                // size when the listing carries one, so a body
                // larger than its listing cannot defeat the
                // disk-space check below; a size-less listing
                // streams whole.
                // A file already in the output directory is
                // skipped and reported, never re-downloaded and
                // never deleted — a second run into the same
                // directory downloads only what is missing, so a
                // retry is not refused by the files the earlier
                // run left. A skipped file deleted after the
                // partition is downloaded in a second pass, not
                // reported as present (see `recheck_skipped`). The names
                // are validated up front,
                // before anything downloads, so a bad server name
                // fails the run with nothing downloaded; the size
                // of what this run downloads is checked against
                // the output filesystem before the first
                // download, so a disk that cannot hold the run
                // fails fast instead of mid-run. A failure aborts
                // the run; the files already downloaded stay, and
                // the failed file's partial download is removed
                // only when this run created it — a file that
                // pre-existed or was never created (a failure
                // before the first byte) is never deleted.
                let files = client.list_binaries(&project, Some(&package), &repository, &arch)?;
                validate_download_names(&files)?;
                std::fs::create_dir_all(&output).map_err(|e| {
                    GeectlError::new(
                        ErrorKind::InternalError,
                        format!("cannot create output directory {}: {e}", output.display()),
                    )
                })?;
                let output_canonical = std::fs::canonicalize(&output).map_err(|e| {
                    GeectlError::new(
                        ErrorKind::InternalError,
                        format!("cannot resolve output directory {}: {e}", output.display()),
                    )
                })?;
                let (to_download, mut skipped) =
                    partition_downloads(&files, &output, &output_canonical)?;
                let pending: Vec<BinaryFile> =
                    to_download.iter().map(|(file, _)| file.clone()).collect();
                check_disk_space(&output, total_download_size(&pending)?)?;
                let mut downloaded: Vec<(String, u64, PathBuf)> = Vec::new();
                // At most two passes: what was missing at partition,
                // then anything a skipped entry lost since (see
                // `recheck_skipped`) — a file deleted mid-run is
                // downloaded, not reported as present.
                let mut pending = to_download;
                let mut rechecked = false;
                loop {
                    for (file, dest) in pending {
                        match download_one_file(
                            |dest| {
                                client.download_listed_binary_to_file(
                                    &project,
                                    &package,
                                    &repository,
                                    &arch,
                                    &file,
                                    dest,
                                )
                            },
                            &dest,
                        ) {
                            Ok(size) => downloaded.push((file.name.clone(), size, dest)),
                            // A file that appeared between the
                            // partition and the download is a skip, not
                            // a failure: the run still proceeds for the
                            // remaining files.
                            Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                                skipped.push((file.name.clone(), dest));
                            }
                            Err(e) => return Err(e),
                        }
                    }
                    if rechecked {
                        break;
                    }
                    rechecked = true;
                    pending = recheck_skipped(&files, &mut skipped);
                    if pending.is_empty() {
                        break;
                    }
                }
                let payload = json!({
                    "project": project,
                    "package": package,
                    "repository": repository,
                    "arch": arch,
                    "output": output.to_string_lossy(),
                    "files": downloaded
                        .iter()
                        .map(|(filename, size, dest)| {
                            json!({
                                "filename": filename,
                                "path": dest.to_string_lossy(),
                                "size_bytes": size,
                            })
                        })
                        .collect::<Vec<_>>(),
                    "skipped": skipped
                        .iter()
                        .map(|(filename, dest)| {
                            json!({
                                "filename": filename,
                                "path": dest.to_string_lossy(),
                            })
                        })
                        .collect::<Vec<_>>(),
                });
                let text = download_all_text(&downloaded, &skipped);
                Ok(CommandOutput::new(payload, with_header(&header, text)))
            } else {
                let filename = match filename {
                    Some(filename) => filename,
                    // Unreachable: clap requires the filename
                    // unless --all is set — kept as a defensive
                    // error rather than an unwrap.
                    None => {
                        return Err(GeectlError::new(
                            ErrorKind::InvalidInput,
                            "download-binary needs a file name, or --all",
                        ));
                    }
                };
                refuse_existing_download_output(&output)?;
                // Streamed like `--all`, not buffered: a single
                // file past the transport's 100 MiB in-memory
                // limit downloads whole instead of failing. No
                // listing was read, so no listed size bounds it
                // — the destination is the caller's own path.
                // The partial-cleanup shape is `--all`'s: a
                // failure removes only what this run created.
                let size = download_one_file(
                    |dest| {
                        client.download_binary_to_file(
                            &project,
                            &package,
                            &repository,
                            &arch,
                            &filename,
                            dest,
                        )
                    },
                    &output,
                )?;
                let payload = json!({
                    "project": project,
                    "package": package,
                    "repository": repository,
                    "arch": arch,
                    "filename": filename,
                    "path": output.to_string_lossy(),
                    "size_bytes": size,
                });
                let text = download_text(&filename, size, &output);
                Ok(CommandOutput::new(payload, with_header(&header, text)))
            }
        }
        BuildCommand::Fileinfo {
            project,
            package,
            repository,
            arch,
            filename,
            ext,
        } => {
            let info = client.fileinfo(&project, &package, &repository, &arch, &filename, ext)?;
            Ok(CommandOutput::new(
                fileinfo_payload(&project, &package, &repository, &arch, &info),
                with_header(&header, render_fileinfo_text(&info)),
            ))
        }
        BuildCommand::Dependson {
            project,
            repository,
            arch,
            package,
        } => {
            let packages = client.dependson(&project, &repository, &arch, package.as_deref())?;
            Ok(CommandOutput::new(
                deps_payload(&project, &repository, &arch, &packages),
                with_header(&header, render_deps_text(&packages, false)),
            ))
        }
        BuildCommand::Whatdependson {
            project,
            repository,
            arch,
            package,
        } => {
            let packages = client.whatdependson(&project, &repository, &arch, &package)?;
            Ok(CommandOutput::new(
                deps_payload(&project, &repository, &arch, &packages),
                with_header(&header, render_deps_text(&packages, true)),
            ))
        }
        BuildCommand::WhatdependsonSubstring {
            project,
            needle,
            repository,
            arch,
        } => {
            let packages = client.whatdependson_substring(&project, &repository, &arch, &needle)?;
            let mut payload = deps_payload(&project, &repository, &arch, &packages);
            payload["needle"] = json!(needle);
            Ok(CommandOutput::new(
                payload,
                with_header(&header, render_whatdependson_substring_text(&packages)),
            ))
        }
        BuildCommand::CheckConstraints {
            project,
            package,
            repository,
            arch,
            constraints,
        } => {
            let parsed = constraints
                .as_deref()
                .map(crate::obs::BuildConstraints::parse)
                .transpose()?;
            let workers = client.check_constraints(
                &project,
                &package,
                &repository,
                &arch,
                parsed.as_ref(),
            )?;
            let payload = json!({
                "project": project,
                "package": package,
                "repository": repository,
                "arch": arch,
                "workers": workers,
            });
            let text = render_workers_text(&workers)?;
            Ok(CommandOutput::new(payload, with_header(&header, text)))
        }
        BuildCommand::ListRepositories { project } => {
            let repositories = client.list_repositories(&project)?;
            Ok(CommandOutput::new(
                repositories_payload(&project, &repositories),
                with_header(&header, render_repositories_text(&repositories)),
            ))
        }
    }
}

/// Audit built RPMs for the cross-version soname trap, without
/// talking to OBS: the `check-sonames` leaf, extracted so
/// `run_build` can run it before any client is built.
fn check_sonames(
    rpms: Vec<PathBuf>,
    build_root: Option<PathBuf>,
    against: Vec<PathBuf>,
    header: &str,
) -> Result<CommandOutput, GeectlError> {
    let (candidate_paths, source) = resolve_soname_inputs(&rpms, build_root.as_deref())?;
    let against_paths = resolve_soname_against(&against)?;
    if !against.is_empty() && against_paths.is_empty() {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            "nothing to compare against (no RPMs under --against)",
        ));
    }
    let against_display = if against.is_empty() {
        None
    } else {
        Some(
            against
                .iter()
                .map(|path| path.display().to_string())
                .collect::<Vec<_>>()
                .join(" "),
        )
    };
    let audit = rpm::audit_rpm_sets(&candidate_paths, &against_paths);
    if audit.checked() == 0 {
        // An empty resolved set is not unreadable input: the
        // root held no RPMs at all, as the script says.
        let mut message = if candidate_paths.is_empty() {
            format!("no RPMs to check under {source}")
        } else {
            "nothing could be checked (unreadable or non-RPM inputs)".to_string()
        };
        let detail = skipped_reasons(&audit.skipped, &candidate_paths);
        if !detail.is_empty() {
            message.push_str(":\n");
            message.push_str(&detail);
        }
        return Err(GeectlError::new(ErrorKind::InvalidInput, message));
    }
    if !against.is_empty() && audit.against.is_empty() {
        let mut message =
            "nothing could be compared against (unreadable or non-RPM --against inputs)"
                .to_string();
        let detail = skipped_reasons(&audit.skipped, &against_paths);
        if !detail.is_empty() {
            message.push_str(":\n");
            message.push_str(&detail);
        }
        return Err(GeectlError::new(ErrorKind::InvalidInput, message));
    }
    if audit.has_findings() {
        let lines: Vec<String> = audit
            .findings
            .iter()
            .map(|finding| finding.line())
            .collect();
        let mut message = format!("{} finding(s):\n{}", lines.len(), lines.join("\n"));
        // Skipped inputs are part of the failure, not just
        // the success output: a skipped RPM may have held
        // further findings, and a skipped --against input
        // leaves the comparison partial.
        let detail = skipped_detail(&audit, &candidate_paths, &against_paths);
        if !detail.is_empty() {
            message.push_str("\nskipped inputs:\n");
            message.push_str(&detail);
        }
        return Err(GeectlError::new(ErrorKind::ValidationFailed, message));
    }
    if audit.has_unjudged() {
        // No findings over the readable subset is not a clean
        // verdict: the skipped inputs are unjudged, and one of
        // them may hold the defect the audit exists to find.
        let detail = skipped_detail(&audit, &candidate_paths, &against_paths);
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!(
                "soname audit unjudged: {} skipped input(s); the {} checked package(s) are a partial set, not a clean verdict:\nskipped inputs:\n{detail}",
                audit.skipped.len(),
                audit.checked()
            ),
        ));
    }
    let payload = check_sonames_payload(&audit, &source, against_display.as_deref());
    let text = check_sonames_text(&audit, &source);
    Ok(CommandOutput::new(payload, with_header(header, text)))
}

/// Resolve the candidate RPM set for `check-sonames`: explicit
/// files, a build root, or — with neither — the newest local-build
/// root's built RPMs. The display names the directory or files
/// actually scanned, not the query form.
fn resolve_soname_inputs(
    rpms: &[PathBuf],
    build_root: Option<&Path>,
) -> Result<(Vec<PathBuf>, String), GeectlError> {
    if let Some(root) = build_root {
        let dir = if rpm::is_build_root(root)? {
            rpm::rpmdir_of_or_root(root)?
        } else {
            root.to_path_buf()
        };
        return Ok((rpm::rpms_in_dir(&dir)?, dir.display().to_string()));
    }
    if !rpms.is_empty() {
        return Ok((
            rpms.to_vec(),
            rpms.iter()
                .map(|path| path.display().to_string())
                .collect::<Vec<_>>()
                .join(" "),
        ));
    }
    // Auto-detect reads the config only for `build_cache_dir`, and
    // a config that cannot be loaded must not break this local-only
    // read: each candidate file is tried on its own, so a malformed
    // file never discards a valid sibling, and when neither can be
    // read the default cache dir governs instead. Two readable
    // files is still the two-configs error, which stays loud.
    let config = config::load_config_lenient()?;
    let cache_dir = match &config.build_cache_dir {
        Some(dir) => PathBuf::from(dir),
        None => default_cache_dir()?,
    };
    match rpm::newest_build_root(&cache_dir)? {
        Some(dir) => {
            let display = dir.display().to_string();
            Ok((rpm::rpms_in_dir(&dir)?, display))
        }
        None => Err(GeectlError::new(
            ErrorKind::InvalidInput,
            "no build root found; pass RPMs explicitly",
        )),
    }
}

/// Resolve the compared-against set: each entry is an RPM file or a
/// directory scanned like a build root. A directory listing that
/// cannot be read whole is an error: comparing against the subset
/// that could be listed would leave the comparison partial. An
/// entry that is not a judged directory — a dangling symlink, a
/// stat failure — is pushed as a file input, so the audit reads
/// it as a skipped input and fails unjudged, never as an absent
/// comparison set.
fn resolve_soname_against(against: &[PathBuf]) -> Result<Vec<PathBuf>, GeectlError> {
    let mut out = Vec::new();
    for entry in against {
        if entry.is_dir() {
            out.extend(rpm::rpms_in_build_root(entry)?);
        } else {
            out.push(entry.clone());
        }
    }
    Ok(out)
}

/// The `check-sonames` payload: the checked packages with their
/// recorded SONAMEs, the advisories, and the skipped inputs. The
/// findings are never in the payload: any finding fails the run
/// with `ValidationFailed` instead.
fn check_sonames_payload(audit: &rpm::SonameAudit, source: &str, against: Option<&str>) -> Value {
    json!({
        "source": source,
        "against": against,
        "checked": audit.checked(),
        "against_checked": audit.against.len(),
        "packages": audit
            .packages
            .iter()
            .map(|package| json!({
                "name": package.name,
                "path": package.path.to_string_lossy(),
                "sonames": package.sonames,
            }))
            .collect::<Vec<_>>(),
        "advisories": audit
            .advisories
            .iter()
            .map(|advisory| json!({
                "package": advisory.package,
                "message": advisory.message,
            }))
            .collect::<Vec<_>>(),
        "skipped": audit
            .skipped
            .iter()
            .map(|skipped| json!({
                "path": skipped.path.to_string_lossy(),
                "reason": skipped.reason,
            }))
            .collect::<Vec<_>>(),
    })
}

/// The skip reasons for the inputs under `paths`, one per line:
/// the reason already names the path. Used by the refusal errors so
/// a refused run says why each input was skipped.
fn skipped_reasons(skipped: &[rpm::SkippedInput], paths: &[PathBuf]) -> String {
    skipped
        .iter()
        .filter(|entry| paths.contains(&entry.path))
        .map(|entry| entry.reason.clone())
        .collect::<Vec<_>>()
        .join("\n")
}

/// The skipped reasons for both sets, candidate first: the detail
/// a failed or unjudged audit names its skipped inputs with.
fn skipped_detail(
    audit: &rpm::SonameAudit,
    candidate_paths: &[PathBuf],
    against_paths: &[PathBuf],
) -> String {
    let mut parts = Vec::new();
    let detail = skipped_reasons(&audit.skipped, candidate_paths);
    if !detail.is_empty() {
        parts.push(detail);
    }
    let against_detail = skipped_reasons(&audit.skipped, against_paths);
    if !against_detail.is_empty() {
        parts.push(against_detail);
    }
    parts.join("\n")
}

/// The `check-sonames` text: the resolved source, the advisories and
/// the skipped inputs, then the checked/finding counts.
fn check_sonames_text(audit: &rpm::SonameAudit, source: &str) -> String {
    let mut lines = vec![format!("source: {source}")];
    for advisory in &audit.advisories {
        lines.push(format!("ADVISORY {}", advisory.message));
    }
    for skipped in &audit.skipped {
        lines.push(format!("SKIP {}", skipped.reason));
    }
    if !audit.against.is_empty() {
        lines.push(format!(
            "against: {} package(s) compared",
            audit.against.len()
        ));
    }
    lines.push(format!(
        "# checked {} package(s); 0 finding(s)",
        audit.checked()
    ));
    lines.join("\n")
}

/// The `display` payload: rows carry `flavor` only for flavor
/// builds, so a row copies into a display file as-is.
fn display_payload(display: &BuildDisplay) -> Value {
    json!({
        "project": display.project,
        "package": display.package,
        "revision": display.revision,
        "expanded_srcmd5": display.expanded_srcmd5,
        "rows": display.rows.iter().map(|row| {
            let mut row_json = json!({
                "repository": row.repository,
                "arch": row.arch,
                "package": row.package,
                "state": row.state,
                "revision_bound": row.revision_bound,
            });
            if let Some(flavor) = &row.flavor {
                row_json["flavor"] = json!(flavor);
            }
            row_json
        }).collect::<Vec<_>>(),
        "incomplete": display.incomplete,
    })
}

fn render_display_text(display: &BuildDisplay) -> String {
    let mut lines = vec![format!("revision: {}", display.revision)];
    if let Some(expanded) = &display.expanded_srcmd5 {
        lines.push(format!("expanded_srcmd5: {expanded}"));
    }
    for row in &display.rows {
        lines.push(format!(
            "{} {} {} {} revision_bound={}",
            row.repository, row.arch, row.package, row.state, row.revision_bound
        ));
    }
    if display.incomplete {
        lines.push("incomplete: true".to_string());
    }
    lines.join("\n")
}

/// One header line echoing the query coordinates (design rule 1):
/// the required positionals, in the order
/// project, package, repository, arch — `project: p package: k
/// repository: r arch: a` — plus `package:` when the query is
/// package-scoped (results, wait-for-results, job-history,
/// list-binaries, dependson). The filename is never part of the
/// header: it is already the first body line of the `fileinfo` text
/// and of the `download-binary` confirmation (the header line sits
/// above it).
fn coordinates_header(command: &BuildCommand) -> String {
    let mut coords: Vec<String> = Vec::new();
    match command {
        BuildCommand::Results { project, query, .. }
        | BuildCommand::WaitForResults { project, query, .. } => {
            coords.push(format!("project: {project}"));
            if let Some(package) = &query.package {
                coords.push(format!("package: {package}"));
            }
        }
        BuildCommand::Verdict {
            project, package, ..
        }
        | BuildCommand::Display {
            project, package, ..
        } => {
            coords.push(format!("project: {project}"));
            coords.push(format!("package: {package}"));
        }
        BuildCommand::Buildinfo {
            project,
            package,
            repository,
            arch,
            alternative_project,
        } => {
            coords.push(format!("project: {project}"));
            coords.push(format!("package: {package}"));
            coords.push(format!("repository: {repository}"));
            coords.push(format!("arch: {arch}"));
            if let Some(alt) = alternative_project {
                coords.push(format!("alternative-project: {alt}"));
            }
        }
        BuildCommand::BuildLog {
            project,
            package,
            repository,
            arch,
            ..
        } => {
            // Only the unresolved form reaches here: run_build
            // resolves build-log coordinates before dispatch and
            // headers the resolved form, so this echoes what was
            // given (a URL form echoes the URL as the project).
            coords.push(format!("project: {project}"));
            if let Some(package) = package {
                coords.push(format!("package: {package}"));
            }
            if let Some(repository) = repository {
                coords.push(format!("repository: {repository}"));
            }
            if let Some(arch) = arch {
                coords.push(format!("arch: {arch}"));
            }
        }
        BuildCommand::BuildStatus {
            project,
            package,
            repository,
            arch,
        }
        | BuildCommand::JobStatus {
            project,
            package,
            repository,
            arch,
        }
        | BuildCommand::RebuildPackage {
            project,
            package,
            repository,
            arch,
        }
        | BuildCommand::RestartBuild {
            project,
            package,
            repository,
            arch,
        }
        | BuildCommand::AbortBuild {
            project,
            package,
            repository,
            arch,
        }
        | BuildCommand::BuildHistory {
            project,
            package,
            repository,
            arch,
            ..
        }
        | BuildCommand::Fileinfo {
            project,
            package,
            repository,
            arch,
            ..
        }
        | BuildCommand::DownloadBinary {
            project,
            package,
            repository,
            arch,
            ..
        }
        | BuildCommand::CheckConstraints {
            project,
            package,
            repository,
            arch,
            ..
        } => {
            coords.push(format!("project: {project}"));
            coords.push(format!("package: {package}"));
            coords.push(format!("repository: {repository}"));
            coords.push(format!("arch: {arch}"));
        }
        BuildCommand::JobHistory {
            project,
            repository,
            arch,
            package,
            ..
        }
        | BuildCommand::ListBinaries {
            project,
            repository,
            arch,
            package,
        }
        | BuildCommand::Dependson {
            project,
            repository,
            arch,
            package,
        } => {
            coords.push(format!("project: {project}"));
            if let Some(package) = package {
                coords.push(format!("package: {package}"));
            }
            coords.push(format!("repository: {repository}"));
            coords.push(format!("arch: {arch}"));
        }
        BuildCommand::Whatdependson {
            project,
            package,
            repository,
            arch,
        } => {
            coords.push(format!("project: {project}"));
            coords.push(format!("package: {package}"));
            coords.push(format!("repository: {repository}"));
            coords.push(format!("arch: {arch}"));
        }
        BuildCommand::WhatdependsonSubstring {
            project,
            needle,
            repository,
            arch,
        } => {
            coords.push(format!("project: {project}"));
            coords.push(format!("needle: {needle}"));
            coords.push(format!("repository: {repository}"));
            coords.push(format!("arch: {arch}"));
        }
        BuildCommand::Buildconfig {
            project,
            repository,
            alternative_project,
        } => {
            coords.push(format!("project: {project}"));
            coords.push(format!("repository: {repository}"));
            if let Some(alt) = alternative_project {
                coords.push(format!("alternative-project: {alt}"));
            }
        }
        BuildCommand::WipeBinaries {
            project,
            package,
            repository,
            arch,
            ..
        } => {
            coords.push(format!("project: {project}"));
            if let Some(package) = package {
                coords.push(format!("package: {package}"));
            }
            if let Some(repository) = repository {
                coords.push(format!("repository: {repository}"));
            }
            if let Some(arch) = arch {
                coords.push(format!("arch: {arch}"));
            }
        }
        BuildCommand::CheckSonames {
            rpms,
            build_root,
            against,
        } => {
            match build_root {
                Some(root) => coords.push(format!("build-root: {}", root.display())),
                None if rpms.is_empty() => coords.push("build-root: auto-detect".to_string()),
                None => coords.push(format!(
                    "rpms: {}",
                    rpms.iter()
                        .map(|path| path.display().to_string())
                        .collect::<Vec<_>>()
                        .join(" ")
                )),
            }
            if !against.is_empty() {
                coords.push(format!(
                    "against: {}",
                    against
                        .iter()
                        .map(|path| path.display().to_string())
                        .collect::<Vec<_>>()
                        .join(" ")
                ));
            }
        }
        BuildCommand::ListRepositories { project }
        | BuildCommand::ProjectHealth { project, .. } => {
            coords.push(format!("project: {project}"));
        }
    }
    coords.join(" ")
}

/// Prepend the coordinate header line to a renderer's text.
/// The build-control action a `rebuild-package`, `restart-build` or
/// `abort-build` call performs.
#[derive(Debug, Clone, Copy)]
enum BuildControlAction {
    Rebuild,
    Restart,
    Abort,
}

/// The `rebuild-package` / `restart-build` / `abort-build` result:
/// the payload carries the coordinates; the text states the performed
/// action, or the dry-run plan.
/// The wipe-binaries options for a command: the scope selectors
/// plus the wipe codes the flags name. Shared by the client-free
/// dry-run plan and the live arm, so both wipe the same set.
// Eight arguments: the command's own fields, passed through — a
// struct would only rename the command.
#[allow(clippy::too_many_arguments)]
fn wipe_binaries_options(
    package: Option<String>,
    arch: Option<String>,
    repository: Option<String>,
    all: bool,
    build_disabled: bool,
    build_failed: bool,
    broken: bool,
    unresolvable: bool,
) -> WipeBinariesOptions {
    let mut codes = Vec::new();
    if build_disabled {
        codes.push(WipeCode::Disabled);
    }
    if build_failed {
        codes.push(WipeCode::Failed);
    }
    if broken {
        codes.push(WipeCode::Broken);
    }
    if unresolvable {
        codes.push(WipeCode::Unresolvable);
    }
    WipeBinariesOptions {
        package,
        arch,
        repository,
        all,
        codes,
    }
}

fn build_control_result(
    action: BuildControlAction,
    project: &str,
    package: &str,
    repository: &str,
    arch: &str,
    dry_run: bool,
    plan: Option<Vec<String>>,
) -> CommandOutput {
    let header =
        format!("project: {project} package: {package} repository: {repository} arch: {arch}");
    let result_line = match action {
        BuildControlAction::Rebuild => {
            if dry_run {
                format!("dry-run: would rebuild package {project}/{package} ({repository}/{arch})")
            } else {
                format!("rebuilt package {project}/{package} ({repository}/{arch})")
            }
        }
        BuildControlAction::Restart => {
            if dry_run {
                format!(
                    "dry-run: would restart the build of {project}/{package} ({repository}/{arch})"
                )
            } else {
                format!("restarted the build of {project}/{package} ({repository}/{arch})")
            }
        }
        BuildControlAction::Abort => {
            if dry_run {
                format!(
                    "dry-run: would abort the build of {project}/{package} ({repository}/{arch})"
                )
            } else {
                format!("aborted the build of {project}/{package} ({repository}/{arch})")
            }
        }
    };
    mutation_result(
        json!({
            "project": project,
            "package": package,
            "repository": repository,
            "arch": arch,
        }),
        header,
        result_line,
        dry_run,
        plan,
    )
}

/// The `wipe-binaries` result: the payload carries the scope;
/// the text states the wipe, or the dry-run plan.
fn wipe_binaries_result(
    project: &str,
    options: &WipeBinariesOptions,
    dry_run: bool,
    plan: Option<Vec<String>>,
) -> CommandOutput {
    let mut header_parts = vec![format!("project: {project}")];
    if let Some(package) = &options.package {
        header_parts.push(format!("package: {package}"));
    }
    if let Some(repository) = &options.repository {
        header_parts.push(format!("repository: {repository}"));
    }
    if let Some(arch) = &options.arch {
        header_parts.push(format!("arch: {arch}"));
    }
    let header = header_parts.join(" ");
    let scope = match &options.package {
        Some(package) => format!("package {package} in project {project}"),
        None => format!("project {project}"),
    };
    let suffix = wipe_binaries_scope_suffix(options);
    let result_line = if dry_run {
        format!("dry-run: would wipe binaries in {scope}{suffix}")
    } else {
        format!("wiped binaries in {scope}{suffix}")
    };
    mutation_result(
        json!({
            "project": project,
            "package": options.package,
            "arch": options.arch,
            "repository": options.repository,
            "all": options.all,
            "codes": options.codes.iter().map(|code| code.as_str()).collect::<Vec<_>>(),
        }),
        header,
        result_line,
        dry_run,
        plan,
    )
}

/// Fail fast on the names a `--all` run would download: every name
/// must be safe to join onto the output directory (see
/// [`is_safe_download_name`]). A bad server name fails the run
/// before anything downloads, instead of hard-failing mid-run after
/// earlier files landed.
fn validate_download_names(files: &[BinaryFile]) -> Result<(), GeectlError> {
    for file in files {
        let name = &file.name;
        if !is_safe_download_name(name) {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("invalid OBS binary filename: {name:?}"),
            ));
        }
    }
    Ok(())
}

/// The total bytes a `--all` run expects, summed from the sizes the
/// server reported. A file without a reported size contributes zero,
/// so the total is a lower bound when any size is unknown.
fn total_download_size(files: &[BinaryFile]) -> Result<u64, GeectlError> {
    let mut total: u64 = 0;
    for file in files {
        if let Some(size) = file.size {
            total = total.checked_add(size).ok_or_else(|| {
                GeectlError::new(
                    ErrorKind::ServerError,
                    "binary list sizes overflow: the server reported sizes that do not fit",
                )
            })?;
        }
    }
    Ok(total)
}

/// What a `--all` run downloads, and what it skips as already
/// present: the files to download (with their destinations), and
/// the files already in the output directory (with their paths).
type DownloadPlan = (Vec<(BinaryFile, PathBuf)>, Vec<(String, PathBuf)>);

/// Split a `--all` file list into the files to download and the
/// files already in the output directory: a destination that
/// exists (file, directory, or symlink) is skipped, never
/// re-downloaded and never deleted. The split happens before the
/// disk-space check, so the probe covers only what this run
/// downloads.
fn partition_downloads(
    files: &[BinaryFile],
    output: &Path,
    output_canonical: &Path,
) -> Result<DownloadPlan, GeectlError> {
    let mut to_download = Vec::new();
    let mut skipped = Vec::new();
    for file in files {
        let dest = contained_dest(output, output_canonical, &file.name)?;
        if dest.symlink_metadata().is_ok() {
            skipped.push((file.name.clone(), dest));
        } else {
            to_download.push((file.clone(), dest));
        }
    }
    Ok((to_download, skipped))
}

/// Re-check the skipped entries after the download loop: a file
/// present at partition may have been deleted since, and reporting
/// it as skipped would claim a file that no longer exists. Entries
/// that still exist stay skipped; the vanished ones come back, with
/// their server entries, for one download pass instead of a false
/// skip line.
fn recheck_skipped(
    files: &[BinaryFile],
    skipped: &mut Vec<(String, PathBuf)>,
) -> Vec<(BinaryFile, PathBuf)> {
    let mut missing = Vec::new();
    skipped.retain(|(name, dest)| {
        if dest.symlink_metadata().is_ok() {
            true
        } else {
            if let Some(file) = files.iter().find(|f| &f.name == name) {
                missing.push((file.clone(), dest.clone()));
            }
            false
        }
    });
    missing
}

/// Download one file, cleaning up only what this run created: the
/// destination is recorded before the download starts, and a failure
/// removes it only when it did not exist before — a file that
/// pre-existed (refused by exclusive create) or was never created (a
/// failure before the first byte) is never removed. An existence
/// check that itself errors assumes the file existed: fail closed,
/// never delete. The check does not follow links, so a dangling
/// symlink counts as pre-existing and is never removed. The
/// existence check races a concurrent run: a file that appeared
/// after the check is refused by the exclusive create with
/// `AlreadyExists`, and that failure never removes either — this
/// run created nothing, and the file is the other run's. A connect
/// failure reports `NetworkError` before anything is created, and a
/// mid-stream write failure reports `InternalError` after this run
/// created the file.
fn download_one_file(
    download: impl FnOnce(&Path) -> Result<u64, GeectlError>,
    dest: &Path,
) -> Result<u64, GeectlError> {
    let existed_before = match dest.symlink_metadata() {
        Ok(_) => true,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(_) => true,
    };
    match download(dest) {
        Ok(size) => Ok(size),
        Err(e) => {
            if !existed_before && e.kind() != ErrorKind::AlreadyExists {
                let _ = std::fs::remove_file(dest);
            }
            Err(e)
        }
    }
}

/// Create the disk-space probe, removing a leftover probe from a
/// crashed run (same pid, recycled) once before giving up.
/// Best-effort: any failure returns `None` and the run proceeds.
fn create_probe_file(probe: &Path) -> Option<std::fs::File> {
    match std::fs::File::options()
        .write(true)
        .create_new(true)
        .open(probe)
    {
        Ok(file) => Some(file),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let _ = std::fs::remove_file(probe);
            std::fs::File::options()
                .write(true)
                .create_new(true)
                .open(probe)
                .ok()
        }
        Err(_) => None,
    }
}

/// Fail fast when the output filesystem cannot hold a `--all` run:
/// allocate the run's total size in a probe file, then remove it. The
/// probe is best-effort — only running out of space fails the run;
/// any other allocation failure is ignored and the per-file writes
/// stay the backstop. A zero total needs no probe.
fn check_disk_space(dir: &Path, total_bytes: u64) -> Result<(), GeectlError> {
    if total_bytes == 0 {
        return Ok(());
    }
    let probe = dir.join(format!(".geectl-disk-probe-{}", std::process::id()));
    let Some(file) = create_probe_file(&probe) else {
        return Ok(());
    };
    let result = file.allocate(total_bytes);
    let _ = std::fs::remove_file(&probe);
    match result {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::StorageFull => Err(GeectlError::new(
            ErrorKind::InternalError,
            format!(
                "not enough disk space in {}: the download needs {total_bytes} bytes",
                dir.display()
            ),
        )),
        Err(_) => Ok(()),
    }
}

/// The `download-binary` confirmation line: the file, its size, and
/// where the bytes were written. The bytes themselves never ride the
/// text rendering. The name is server-provided, so it is stripped of
/// terminal controls before printing.
fn download_text(filename: &str, size: u64, output: &Path) -> String {
    format!(
        "downloaded {} ({size} bytes) to {}",
        strip_terminal_controls(filename),
        output.display()
    )
}

/// The `--all` download as text: one confirmation line per
/// downloaded file, then one line per file skipped as already
/// present, or that there is nothing to download.
fn download_all_text(
    downloaded: &[(String, u64, PathBuf)],
    skipped: &[(String, PathBuf)],
) -> String {
    let mut lines: Vec<String> = downloaded
        .iter()
        .map(|(filename, size, dest)| download_text(filename, *size, dest))
        .collect();
    lines.extend(
        skipped
            .iter()
            .map(|(filename, dest)| skipped_text(filename, dest)),
    );
    if lines.is_empty() {
        "no binaries".to_string()
    } else {
        lines.join("\n")
    }
}

/// The `--all` skip line: the file, and where the existing copy
/// sits. The existing file is never read or written. The name is
/// server-provided, so it is stripped of terminal controls before
/// printing.
fn skipped_text(filename: &str, output: &Path) -> String {
    format!(
        "skipped {} (already exists) to {}",
        strip_terminal_controls(filename),
        output.display()
    )
}

/// One `label: value` line for a present option, nothing when absent.
fn opt_line(label: &str, value: &Option<String>) -> Option<String> {
    value.as_ref().map(|v| format!("{label}: {v}"))
}

/// One `label: value` line for a present numeric option.
fn opt_num_line(label: &str, value: &Option<u64>) -> Option<String> {
    value.map(|v| format!("{label}: {v}"))
}

/// The project health page as JSON: paging facts plus one object
/// per broken/unresolvable row with its age inputs (null when
/// unknown, never zero).
pub(crate) fn project_health_payload(health: &ProjectHealth) -> Value {
    json!({
        "project": health.project,
        "state": health.state,
        "total": health.total,
        "offset": health.offset,
        "limit": health.limit,
        "next_offset": health.next_offset,
        "now_unix": health.now_unix,
        "rows": health.rows.iter().map(|row| json!({
            "package": row.package,
            "repository": row.repository,
            "arch": row.arch,
            "code": row.code,
            "details": row.details,
            "cell_code": row.cell_code,
            "cell_dirty": row.cell_dirty,
            "last_job_code": row.last_job_code,
            "last_job_endtime": row.last_job_endtime,
            "last_job_age_secs": row.last_job_age_secs,
            "source_rev": row.source_rev,
            "source_time": row.source_time,
            "source_age_secs": row.source_age_secs,
        })).collect::<Vec<_>>(),
    })
}

/// The project health page as text: one row per
/// broken/unresolvable cell with its ages in seconds (`-` when
/// unknown), then the paging summary. Detail text rides the code
/// cell like the results render; a dirty cell is marked on it.
pub(crate) fn render_project_health_text(health: &ProjectHealth) -> Result<String, GeectlError> {
    if health.rows.is_empty() {
        // Only a true total 0 reads healthy: an empty page past
        // the end still has rows behind it.
        if health.total == 0 {
            return Ok(format!(
                "no broken or unresolvable packages ({} total)",
                health.total
            ));
        }
        return Ok(format!(
            "0 of {} broken/unresolvable rows (offset {})",
            health.total, health.offset
        ));
    }
    let age = |value: Option<u64>| {
        value
            .map(|secs| secs.to_string())
            .unwrap_or_else(|| "-".to_string())
    };
    let rows: Vec<[String; 6]> = health
        .rows
        .iter()
        .map(|row| {
            let dirty = if row.cell_dirty { " (dirty)" } else { "" };
            [
                row.repository.clone(),
                row.arch.clone(),
                row.package.clone(),
                format!("{}{dirty}", code_with_details(&row.code, &row.details)),
                age(row.last_job_age_secs),
                age(row.source_age_secs),
            ]
        })
        .collect();
    let mut text = render_table_array(
        [
            "REPOSITORY",
            "ARCH",
            "PACKAGE",
            "CODE",
            "JOB-AGE-S",
            "SOURCE-AGE-S",
        ],
        &rows,
    )?;
    text.push_str(&format!(
        "\n{} of {} broken/unresolvable rows (offset {})",
        health.rows.len(),
        health.total,
        health.offset
    ));
    if let Some(next) = health.next_offset {
        text.push_str(&format!("\nnext_offset: {next}"));
    }
    if let Some(state) = &health.state {
        text.push_str(&format!("\nstate: {}", flatten_one_line(state)));
    }
    Ok(text)
}

/// The results matrix as JSON: the state hash plus one object per
/// repository/architecture cell, each with its per-package codes.
pub(crate) fn results_payload(results: &BuildResults) -> Value {
    json!({
        "state": results.state,
        "results": results.results.iter().map(|cell| json!({
            "project": cell.project,
            "repository": cell.repository,
            "arch": cell.arch,
            "code": cell.code,
            "state": cell.state,
            "dirty": cell.dirty,
            "details": cell.details,
            "statuses": cell.statuses.iter().map(|status| json!({
                "package": status.package,
                "code": status.code,
                "details": status.details,
            })).collect::<Vec<_>>(),
        })).collect::<Vec<_>>(),
    })
}

/// The `verdict` JSON payload: the verdict, its human line, and
/// the classified cells.
pub(crate) fn verdict_payload(project: &str, package: &str, outcome: &VerdictOutcome) -> Value {
    json!({
        "project": project,
        "package": package,
        "verdict": outcome.verdict.code(),
        "line": outcome.line,
        "green": outcome.green,
        "red": outcome
            .red
            .iter()
            .map(|(code, label, detail)| {
                json!({"code": code, "label": label, "detail": detail})
            })
            .collect::<Vec<_>>(),
        "pending": outcome
            .pending
            .iter()
            .map(|(state, label, detail)| {
                json!({"state": state, "label": label, "detail": detail})
            })
            .collect::<Vec<_>>(),
        "pre_existing": outcome
            .pre_existing
            .iter()
            .map(|entry| {
                json!({
                    "code": entry.code,
                    "label": entry.label,
                    "detail": entry.detail,
                    "origin_code": entry.origin_code,
                    "origin_detail": entry.origin_detail,
                })
            })
            .collect::<Vec<_>>(),
        "not_judged": outcome
            .not_judged
            .iter()
            .map(|(code, label)| json!({"code": code, "label": label}))
            .collect::<Vec<_>>(),
        "reference": outcome.reference.as_ref().map(|reference| {
            json!({
                "project": reference.project,
                "package": reference.package,
                "kind": reference.kind.code(),
            })
        }),
    })
}

/// The `verdict` text: the verdict line.
pub(crate) fn render_verdict_text(outcome: &VerdictOutcome) -> String {
    format!("VERDICT: {}", outcome.line)
}

/// Build the judged scope from the `verdict` flags: the `--repos`
/// / `--arches` regexes are compiled here, so a bad regex is an
/// input error before any read.
fn verdict_scope(
    repo: Option<String>,
    arch: Option<String>,
    repos: Option<String>,
    arches: Option<String>,
    all: bool,
    target: Option<String>,
    package: &str,
) -> Result<VerdictScope, GeectlError> {
    let repos = match repos {
        Some(pattern) => Some(Regex::new(&pattern).map_err(|err| {
            GeectlError::new(
                ErrorKind::InvalidInput,
                format!("invalid --repos regex {pattern:?}: {err}"),
            )
        })?),
        None => None,
    };
    let arches = match arches {
        Some(pattern) => Some(Regex::new(&pattern).map_err(|err| {
            GeectlError::new(
                ErrorKind::InvalidInput,
                format!("invalid --arches regex {pattern:?}: {err}"),
            )
        })?),
        None => None,
    };
    // The submit target as PROJECT[/PACKAGE]: the package
    // defaults to the judged package, and both names must be
    // valid OBS names. A second `/` lands in the package
    // and fails the validation, so `PROJECT/A/B` is rejected.
    let target = match target {
        Some(target) => {
            let (project, target_package) = match target.split_once('/') {
                Some((project, package)) => (project, package),
                None => (target.as_str(), package),
            };
            for (label, value) in [("project", project), ("package", target_package)] {
                if !valid_obs_name(value) {
                    return Err(GeectlError::new(
                        ErrorKind::InvalidInput,
                        format!("invalid --target {target:?}: invalid OBS {label} name: {value:?}"),
                    ));
                }
            }
            Some((project.to_string(), target_package.to_string()))
        }
        None => None,
    };
    Ok(VerdictScope {
        repos,
        arches,
        all,
        repo,
        arch,
        require_all: false,
        target: target.clone(),
        leap: {
            // A Factory target, or a Factory staging target,
            // drops Leap from the scope.
            let target_project = target
                .as_ref()
                .map(|(project, _)| project.as_str())
                .unwrap_or("");
            !(target_project == "openSUSE:Factory"
                || target_project.starts_with("openSUSE:Factory:"))
        },
    })
}

/// The results matrix as text: one row per package code (cells with
/// no packages get one row for the cell itself), then a summary line
/// counting package codes, then one note line per cell carrying a
/// server detail text, then the state hash for polling.
///
/// Documented omission: a cell with statuses shows no
/// row for the cell-level code/state — the per-package rows carry the
/// codes, and the cell detail rides a note line. The cell-level
/// code/state stay in the JSON payload.
pub(crate) fn render_results_text(results: &BuildResults) -> Result<String, GeectlError> {
    if results.results.is_empty() {
        return Ok("no results".to_string());
    }
    let mut rows: Vec<[String; 4]> = Vec::new();
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    // Cell-level detail text (e.g. why a repository is `broken`) has
    // no column in the design's four-column table. Cells without
    // statuses render it in the code cell; cells with statuses carry
    // it as a note line after the summary, so it never vanishes.
    let mut cell_notes: Vec<String> = Vec::new();
    for cell in &results.results {
        // `dirty` is a state fact (rule 1): a dirty cell is marked for
        // re-scheduling, so its rows may already be stale. It rides on
        // the code cell — the table keeps the design's four columns.
        let dirty = if cell.dirty { " (dirty)" } else { "" };
        if cell.statuses.is_empty() {
            rows.push([
                cell.repository.clone(),
                cell.arch.clone(),
                "-".to_string(),
                format!("{}{dirty}", code_with_details(&cell.code, &cell.details)),
            ]);
            *counts.entry(flatten_one_line(&cell.code)).or_insert(0) += 1;
        } else {
            if let Some(details) = &cell.details {
                // The note is one line: coordinates and detail
                // flatten like the table cells, so server text
                // cannot inject escapes or forge a line.
                cell_notes.push(format!(
                    "{} {}: {}",
                    flatten_one_line(&cell.repository),
                    flatten_one_line(&cell.arch),
                    flatten_one_line(details)
                ));
            }
            for status in &cell.statuses {
                rows.push([
                    cell.repository.clone(),
                    cell.arch.clone(),
                    status.package.clone(),
                    format!(
                        "{}{dirty}",
                        code_with_details(&status.code, &status.details)
                    ),
                ]);
                *counts.entry(flatten_one_line(&status.code)).or_insert(0) += 1;
            }
        }
    }
    let mut text = render_table_array(["REPOSITORY", "ARCH", "PACKAGE", "CODE"], &rows)?;
    let summary = counts
        .iter()
        .map(|(code, n)| format!("{n} {code}"))
        .collect::<Vec<_>>()
        .join(", ");
    text.push_str(&format!("\n{summary}"));
    for note in cell_notes {
        text.push_str(&format!("\n{note}"));
    }
    if let Some(state) = &results.state {
        text.push_str(&format!("\nstate: {}", flatten_one_line(state)));
    }
    Ok(text)
}

/// A code with its server detail text in parentheses, when present.
fn code_with_details(code: &str, details: &Option<String>) -> String {
    let code = flatten_one_line(code);
    match details {
        Some(details) => format!("{code} ({})", strip_terminal_controls_marked(details)),
        None => code,
    }
}

/// The configured instances for a merged results read, in view
/// order: the configured (default) instance first, then the
/// `[instances]` table in alias order. An `[instances]` entry whose
/// URL matches the default instance's URL names the same instance,
/// so it is skipped, not read twice. The default instance is
/// labelled with its alias when the `[instances]` table names it,
/// else `default`. An entry whose URL fails to parse matches
/// nothing, so it is listed as its own endpoint and its read fails
/// for that instance alone instead of aborting the whole read.
fn merged_endpoints(
    base: &str,
    instances: &[(String, String)],
) -> Result<Vec<(String, String)>, GeectlError> {
    let label = alias_for_url(base, instances)?.unwrap_or("default");
    let mut endpoints = vec![(label.to_string(), base.to_string())];
    for (alias, url) in instances {
        let mut seen = false;
        for (_, seen_url) in &endpoints {
            if same_api_url(seen_url, url).unwrap_or(false) {
                seen = true;
                break;
            }
        }
        if seen {
            continue;
        }
        endpoints.push((alias.clone(), url.clone()));
    }
    Ok(endpoints)
}

/// Read the build results for `project` from every configured
/// instance, in view order: the configured (default) instance
/// first, then the `[instances]` table. One read per endpoint,
/// each with that instance's own credentials; a per-instance
/// failure is recorded for that instance and returned with the
/// others, never dropped. Every instance failing is an error:
/// there is no view to show — a single configured instance
/// reports its own failure unchanged. Shared by `results
/// --all-instances` and the build-link comment, so the two reads
/// never drift apart.
#[allow(clippy::too_many_arguments)]
pub(crate) fn read_results_across_instances(
    http: &UreqClient,
    debug: &Debug,
    base: &str,
    default_url: &str,
    instances: &[(String, String)],
    project: &str,
    query: &ResultsQuery,
    instance: Option<&str>,
) -> Result<Vec<InstanceBuildResults>, GeectlError> {
    let endpoints = merged_endpoints(base, instances)?;
    let refs: Vec<(&str, &str)> = endpoints
        .iter()
        .map(|(alias, url)| (alias.as_str(), url.as_str()))
        .collect();
    let outcomes = results_across_instances(&refs, project, query, |url, project, query| {
        // The flagged endpoint resolves strictly from the alias's
        // own variables: the plain variables must not apply to it
        // just because it is the call's base. The other endpoints
        // resolve per URL as before. No absent-alias gate here:
        // resolution and client construction require OBS
        // credentials, so an absent alias fails closed either
        // way — and the strict resolve fails with the
        // alias-specific guidance.
        // Only the flagged endpoint resolves strictly from the
        // alias's own variables: the filter keeps the per-endpoint
        // guard — any other endpoint resolves per URL as before.
        let credentials = dispatch_for_call(
            instance.filter(|_| same_api_url(url, base).unwrap_or(false)),
            |alias| EnvObsAuth::credentials_for_instance(alias, default_url, instances),
            || EnvObsAuth::credentials_for_url(url, default_url, instances),
        )?;
        let client =
            ObsClient::with_base_and_credentials(http, url, credentials)?.with_debug(debug.clone());
        client.results(project, query)
    });
    if outcomes.iter().all(|outcome| outcome.outcome.is_err()) {
        if let [only] = outcomes.as_slice() {
            return Err(only.outcome.as_ref().unwrap_err().clone());
        }
        let kind = all_failed_kind(&outcomes);
        let detail = outcomes
            .iter()
            .map(|outcome| {
                format!(
                    "{}: {}",
                    outcome.alias,
                    outcome.outcome.as_ref().unwrap_err()
                )
            })
            .collect::<Vec<_>>()
            .join("; ");
        return Err(GeectlError::new(
            kind,
            format!("build results failed on every configured instance: {detail}"),
        ));
    }
    Ok(outcomes)
}

/// The merged build-results view for `results --all-instances`:
/// one read per configured instance, each with that instance's own
/// credentials, merged into one view. A per-instance failure is
/// recorded for that instance and rendered next to the other
/// instances' results, never dropped silently. Every instance
/// failing is an error: there is no view to show — a single
/// configured instance reports its own failure unchanged. A single
/// configured instance that succeeds still renders the merged
/// shape (one `instance:` section in text, one entry in the
/// payload's `instances` array), so the flag changes the view even
/// then; only the failure is identical to the plain read.
#[allow(clippy::too_many_arguments)]
fn results_all_instances(
    http: &UreqClient,
    debug: &Debug,
    base: &str,
    default_url: &str,
    instances: &[(String, String)],
    project: &str,
    query: &ResultsQuery,
    header: &str,
    instance: Option<&str>,
) -> Result<CommandOutput, GeectlError> {
    let outcomes = read_results_across_instances(
        http,
        debug,
        base,
        default_url,
        instances,
        project,
        query,
        instance,
    )?;
    Ok(CommandOutput::new(
        merged_results_payload(project, &outcomes),
        with_header(header, render_merged_results_text(&outcomes)?),
    ))
}

/// The error kind for an every-instance failure: the kind most
/// instances failed with, ties broken by the smallest kind code —
/// deterministic regardless of instance order, so the same
/// configuration reports the same kind however the `[instances]`
/// table is ordered.
fn all_failed_kind(outcomes: &[InstanceBuildResults]) -> ErrorKind {
    let mut counts: BTreeMap<&str, (usize, ErrorKind)> = BTreeMap::new();
    for outcome in outcomes {
        let err = outcome.outcome.as_ref().unwrap_err();
        let entry = counts.entry(err.kind().code()).or_insert((0, err.kind()));
        entry.0 += 1;
    }
    let mut kinds: Vec<(usize, &str, ErrorKind)> = counts
        .into_iter()
        .map(|(code, (count, kind))| (count, code, kind))
        .collect();
    // Most failures first; ties broken by the smallest kind code.
    kinds.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(b.1)));
    kinds
        .first()
        .map(|(_, _, kind)| *kind)
        // An every-instance failure always carries at least one
        // outcome: `merged_endpoints` pushes the default endpoint
        // first, so the outcomes list is never empty. The fallback
        // is unreachable; it keeps a violated invariant an error
        // instead of a panic.
        .unwrap_or(ErrorKind::InternalError)
}

/// The merged results as JSON: the project plus one object per
/// configured instance, in view order. A read instance carries its
/// state hash and matrix (the `results_payload` shape, plus its
/// alias and API URL); a failed instance carries its error instead
/// of a matrix, so the failure stays in the payload.
fn merged_results_payload(project: &str, outcomes: &[InstanceBuildResults]) -> Value {
    json!({
        "project": project,
        "instances": outcomes
            .iter()
            .map(|outcome| {
                let mut entry = match &outcome.outcome {
                    Ok(results) => results_payload(results),
                    Err(err) => json!({ "error": err.to_json()["error"].clone() }),
                };
                entry["alias"] = json!(outcome.alias);
                entry["api_url"] = json!(outcome.api_url);
                entry
            })
            .collect::<Vec<_>>(),
    })
}

/// Render a build-log summary as text: the coordinate header, the
/// verdict, the rpmlint section, the post-build check findings, and
/// the user()/group() note. Mirrors the sections of the skill's
/// `build-summary.sh`, minus the `%check` section, the "RPMs
/// produced" section, and the `'Architecture is not included'`
/// and `timeout`-killed trap hints — the verdict surface of this
/// leaf is the build, rpmlint, and the post-build checks. The
/// `timeout` hint's verdict fact is carried by the "build never
/// concluded" note.
fn render_build_log_summary(header: &str, summary: &BuildLogSummary) -> String {
    let mut lines = vec![header.to_string()];
    let verdict = match summary.verdict {
        BuildLogVerdict::Green => "GREEN",
        BuildLogVerdict::Failed => "FAILED",
        BuildLogVerdict::NoVerdict => "NO VERDICT",
        BuildLogVerdict::NoLog => "NO LOG",
    };
    lines.push(format!("VERDICT: {verdict}"));
    // Quoted log lines are third-party text: sanitize each one
    // with a marker per removed run, like the job details — the
    // payload keeps the raw lines, the text never hands the
    // reader's terminal a raw control character.
    if let Some(line) = &summary.verdict_line {
        lines.push(strip_terminal_controls_marked(line));
    }
    if let Some(line) = &summary.badness_abort {
        lines.push(strip_terminal_controls_marked(line));
    }
    if let Some(line) = &summary.rpm_errors {
        lines.push(strip_terminal_controls_marked(line));
    }
    for note in &summary.notes {
        lines.push(format!("note: {note}"));
    }
    lines.push(String::new());
    lines.push("### rpmlint".to_string());
    match &summary.rpmlint_summary {
        Some(line) => lines.push(strip_terminal_controls_marked(line)),
        None => lines.push("(no rpmlint summary line)".to_string()),
    }
    if summary.rpmlint_errors.is_empty() && summary.rpmlint_warnings.is_empty() {
        lines.push("(no E:/W: lines)".to_string());
    } else {
        // The script caps displayed issues at 40 with `sort -u |
        // head -40`: one sorted union of errors and warnings, not
        // errors first. The payload keeps every line, only the
        // text render is capped.
        let total = summary.rpmlint_errors.len() + summary.rpmlint_warnings.len();
        let mut shown: Vec<&String> = summary
            .rpmlint_errors
            .iter()
            .chain(summary.rpmlint_warnings.iter())
            .collect();
        shown.sort();
        shown.truncate(40);
        lines.extend(
            shown
                .into_iter()
                .map(|line| strip_terminal_controls_marked(line)),
        );
        if total > 40 {
            lines.push(format!(
                "(... {} more E:/W: lines in the payload)",
                total - 40
            ));
        }
    }
    lines.push(String::new());
    lines.push("### post-build checks".to_string());
    if summary.post_build.is_empty() {
        lines.push("(no post-build check findings)".to_string());
    } else {
        lines.extend(
            summary
                .post_build
                .iter()
                .map(|line| strip_terminal_controls_marked(line)),
        );
    }
    lines.push(String::new());
    lines.push("### user()/group() dependencies".to_string());
    lines.push(format!(
        "(not checked: {})",
        summary
            .user_group
            .reason
            .as_deref()
            .unwrap_or("no built RPMs to query")
    ));
    lines.join("\n")
}

/// The merged results as text: one section per configured instance,
/// in view order, each headed `instance: <alias> (<url>)` and
/// carrying that instance's own table, summary, and state hash —
/// or, for a failed instance, an `error:` line in place of its
/// table, so the failure is visible, never dropped.
fn render_merged_results_text(outcomes: &[InstanceBuildResults]) -> Result<String, GeectlError> {
    let parts = outcomes
        .iter()
        .map(|outcome| match &outcome.outcome {
            Ok(results) => Ok(format!(
                "instance: {} ({})\n{}",
                outcome.alias,
                outcome.api_url,
                render_results_text(results)?
            )),
            Err(err) => Ok(format!(
                "instance: {} ({}): error: {err}",
                outcome.alias, outcome.api_url
            )),
        })
        .collect::<Result<Vec<_>, GeectlError>>()?;
    Ok(parts.join("\n"))
}

/// A running job (or the absence of one) as JSON.
fn job_status_payload(
    project: &str,
    package: &str,
    repository: &str,
    arch: &str,
    job: &Option<JobStatus>,
) -> Value {
    json!({
        "project": project,
        "package": package,
        "repository": repository,
        "arch": arch,
        "job": job.as_ref().map(|job| json!({
            "code": job.code,
            "result": job.result,
            "details": job.details,
            "starttime": job.starttime,
            "endtime": job.endtime,
            "lastduration": job.lastduration,
            "workerid": job.workerid,
            "hostarch": job.hostarch,
            "uri": job.uri,
            "arch": job.arch,
            "job": job.job,
            "jobid": job.jobid,
            "attempt": job.attempt,
        })),
    })
}

/// A running job as text: one `key: value` line per known field.
fn render_job_status_text(job: &Option<JobStatus>) -> String {
    let Some(job) = job else {
        return "no job running".to_string();
    };
    let mut lines = vec![format!("code: {}", job.code)];
    lines.extend(opt_line("result", &job.result));
    lines.extend(opt_line(
        "details",
        &job.details.as_deref().map(strip_terminal_controls_marked),
    ));
    lines.extend(opt_num_line("starttime", &job.starttime));
    lines.extend(opt_num_line("endtime", &job.endtime));
    lines.extend(opt_num_line("lastduration", &job.lastduration));
    lines.extend(opt_line("workerid", &job.workerid));
    lines.extend(opt_line("hostarch", &job.hostarch));
    lines.extend(opt_line("uri", &job.uri));
    lines.extend(opt_line("arch", &job.arch));
    lines.extend(opt_line("job", &job.job));
    lines.extend(opt_line("jobid", &job.jobid));
    lines.extend(opt_num_line("attempt", &job.attempt));
    lines.join("\n")
}

/// The `buildconfig` result: the payload carries the coordinates and
/// the config text; the text is the config verbatim.
fn buildconfig_result(
    project: &str,
    repository: &str,
    alternative_project: Option<&str>,
    config: String,
) -> CommandOutput {
    let payload = json!({
        "project": project,
        "repository": repository,
        "alternative_project": alternative_project,
        "buildconfig": config,
    });
    CommandOutput::new(payload, config)
}

/// Buildinfo as JSON: the blocking error plus the dependency names
/// (`bdeps`, strings, so existing consumers keep reading names)
/// and the project each resolves from in the parallel
/// `bdep_projects` array, aligned by index (`null` when the server
/// did not say — a virtual provide or a not-installed flag).
fn buildinfo_payload(
    project: &str,
    package: &str,
    repository: &str,
    arch: &str,
    alternative_project: Option<&str>,
    info: &BuildInfo,
) -> Value {
    json!({
        "project": project,
        "package": package,
        "repository": repository,
        "arch": arch,
        "alternative_project": alternative_project,
        "error": info.error,
        "bdeps": info
            .bdeps
            .iter()
            .map(|dep| dep.name.clone())
            .collect::<Vec<_>>(),
        "bdep_projects": info
            .bdeps
            .iter()
            .map(|dep| dep.project.clone())
            .collect::<Vec<_>>(),
    })
}

/// Buildinfo as text: the blocking error, then the dependencies, each
/// with the project it resolves from when the server said one.
fn render_buildinfo_text(info: &BuildInfo) -> String {
    let mut lines = Vec::new();
    match &info.error {
        Some(error) => lines.push(format!("error: {}", strip_terminal_controls_marked(error))),
        None => lines.push("no blocking error".to_string()),
    }
    if info.bdeps.is_empty() {
        lines.push("no dependencies".to_string());
    } else {
        lines.push("dependencies:".to_string());
        lines.extend(info.bdeps.iter().map(|dep| match &dep.project {
            Some(project) => format!("{} ({project})", dep.name),
            None => dep.name.clone(),
        }));
    }
    lines.join("\n")
}

/// A build history as JSON: one object per completed build.
fn history_payload(
    project: &str,
    package: &str,
    repository: &str,
    arch: &str,
    entries: &[BuildHistoryEntry],
) -> Value {
    json!({
        "project": project,
        "package": package,
        "repository": repository,
        "arch": arch,
        "entries": entries.iter().map(|entry| json!({
            "rev": entry.rev,
            "srcmd5": entry.srcmd5,
            "versrel": entry.versrel,
            "bcnt": entry.bcnt,
            "time": entry.time,
            "duration": entry.duration,
        })).collect::<Vec<_>>(),
    })
}

/// A build history as text: one row per completed build.
fn render_build_history_text(entries: &[BuildHistoryEntry]) -> Result<String, GeectlError> {
    if entries.is_empty() {
        return Ok("no builds".to_string());
    }
    let mut rows: Vec<[String; 6]> = Vec::new();
    for entry in entries {
        rows.push([
            entry.rev.clone(),
            entry.srcmd5.clone(),
            entry.versrel.clone(),
            entry.bcnt.to_string(),
            entry.time.to_string(),
            entry
                .duration
                .map(|d| d.to_string())
                .unwrap_or_else(|| "-".to_string()),
        ]);
    }
    render_table_array(
        ["REV", "SRCMD5", "VERSREL", "BCNT", "TIME", "DURATION"],
        &rows,
    )
}

/// A job history as JSON: one object per job that ran.
fn job_history_payload(
    project: &str,
    repository: &str,
    arch: &str,
    entries: &[JobHistoryEntry],
) -> Value {
    json!({
        "project": project,
        "repository": repository,
        "arch": arch,
        "entries": entries.iter().map(|entry| json!({
            "repository": entry.repository,
            "arch": entry.arch,
            "package": entry.package,
            "rev": entry.rev,
            "srcmd5": entry.srcmd5,
            "versrel": entry.versrel,
            "bcnt": entry.bcnt,
            "readytime": entry.readytime,
            "starttime": entry.starttime,
            "endtime": entry.endtime,
            "code": entry.code,
            "uri": entry.uri,
            "workerid": entry.workerid,
            "hostarch": entry.hostarch,
            "reason": entry.reason,
            "verifymd5": entry.verifymd5,
        })).collect::<Vec<_>>(),
    })
}

/// A job history as text: one row per job that ran. The table carries
/// the full revision identity (versrel, rev, srcmd5, bcnt) per design
/// rule 1; the worker and verification detail (starttime, uri,
/// workerid, hostarch, verifymd5) is payload-only — a documented
/// omission, not a gap.
fn render_job_history_text(entries: &[JobHistoryEntry]) -> Result<String, GeectlError> {
    if entries.is_empty() {
        return Ok("no jobs".to_string());
    }
    let mut rows: Vec<[String; 11]> = Vec::new();
    for entry in entries {
        rows.push([
            entry.package.clone(),
            entry.code.clone(),
            entry.repository.clone().unwrap_or_else(|| "-".to_string()),
            entry.arch.clone().unwrap_or_else(|| "-".to_string()),
            entry.versrel.clone().unwrap_or_else(|| "-".to_string()),
            entry.rev.clone().unwrap_or_else(|| "-".to_string()),
            entry.srcmd5.clone().unwrap_or_else(|| "-".to_string()),
            entry
                .bcnt
                .map(|n| n.to_string())
                .unwrap_or_else(|| "-".to_string()),
            entry
                .readytime
                .map(|t| t.to_string())
                .unwrap_or_else(|| "-".to_string()),
            entry
                .endtime
                .map(|t| t.to_string())
                .unwrap_or_else(|| "-".to_string()),
            entry.reason.clone().unwrap_or_else(|| "-".to_string()),
        ]);
    }
    render_table_array(
        [
            "PACKAGE",
            "CODE",
            "REPOSITORY",
            "ARCH",
            "VERSREL",
            "REV",
            "SRCMD5",
            "BCNT",
            "READYTIME",
            "ENDTIME",
            "REASON",
        ],
        &rows,
    )
}

/// Built files as JSON: one object per file.
fn binaries_payload(project: &str, repository: &str, arch: &str, files: &[BinaryFile]) -> Value {
    json!({
        "project": project,
        "repository": repository,
        "arch": arch,
        "files": files.iter().map(|file| json!({
            "name": file.name,
            "size": file.size,
            "mtime": file.mtime,
        })).collect::<Vec<_>>(),
    })
}

/// Worker ids satisfying a constraints document as text: a `WORKER`
/// table, one row per worker id (rule 3: lists render as tables).
fn render_workers_text(workers: &[String]) -> Result<String, GeectlError> {
    if workers.is_empty() {
        return Ok("no workers".to_string());
    }
    let rows: Vec<[String; 1]> = workers.iter().map(|worker| [worker.clone()]).collect();
    render_table_array(["WORKER"], &rows)
}

/// Built files as text: the design's pinned `list_files` shape — a
/// `NAME SIZE MTIME` table, `-` for an unknown size or mtime.
fn render_binaries_text(files: &[BinaryFile]) -> Result<String, GeectlError> {
    if files.is_empty() {
        return Ok("no binaries".to_string());
    }
    let mut rows: Vec<[String; 3]> = Vec::new();
    for file in files {
        rows.push([
            file.name.clone(),
            file.size
                .map(|size| size.to_string())
                .unwrap_or_else(|| "-".to_string()),
            file.mtime
                .map(|mtime| mtime.to_string())
                .unwrap_or_else(|| "-".to_string()),
        ]);
    }
    render_table_array(["NAME", "SIZE", "MTIME"], &rows)
}

/// One `fileinfo_ext` dependency with its resolution as JSON.
fn ext_dependency_json(dep: &ExtDependency) -> Value {
    json!({
        "dep": dep.dep,
        "provided_by": dep.provided_by.iter().map(provided_by_json).collect::<Vec<_>>(),
        "required_by": dep.required_by.iter().map(provided_by_json).collect::<Vec<_>>(),
    })
}

/// One package named by a `fileinfo_ext` resolution as JSON.
fn provided_by_json(pkg: &ProvidedBy) -> Value {
    json!({
        "name": pkg.name,
        "epoch": pkg.epoch,
        "version": pkg.version,
        "release": pkg.release,
        "arch": pkg.arch,
        "project": pkg.project,
        "repository": pkg.repository,
    })
}

/// File metadata as JSON: the RPM header fields plus the dependency
/// lists, plain and resolved.
fn fileinfo_payload(
    project: &str,
    package: &str,
    repository: &str,
    arch: &str,
    info: &FileInfo,
) -> Value {
    json!({
        "project": project,
        "package": package,
        "repository": repository,
        "arch": arch,
        "filename": info.filename,
        "name": info.name,
        "epoch": info.epoch,
        "version": info.version,
        "release": info.release,
        "arch": info.arch,
        "source": info.source,
        "summary": info.summary,
        "description": info.description,
        "disturl": info.disturl,
        "size": info.size,
        "mtime": info.mtime,
        "provides": info.provides,
        "requires": info.requires,
        "prerequires": info.prerequires,
        "conflicts": info.conflicts,
        "obsoletes": info.obsoletes,
        "recommends": info.recommends,
        "supplements": info.supplements,
        "suggests": info.suggests,
        "enhances": info.enhances,
        "provides_ext": info.provides_ext.iter().map(ext_dependency_json).collect::<Vec<_>>(),
        "requires_ext": info.requires_ext.iter().map(ext_dependency_json).collect::<Vec<_>>(),
        "recommends_ext": info.recommends_ext.iter().map(ext_dependency_json).collect::<Vec<_>>(),
        "supplements_ext": info.supplements_ext.iter().map(ext_dependency_json).collect::<Vec<_>>(),
    })
}

/// File metadata as text: header fields, then one section per
/// non-empty dependency list; resolved lists name the providing or
/// requiring packages.
fn render_fileinfo_text(info: &FileInfo) -> String {
    let mut lines = vec![format!("file: {}", info.filename)];
    lines.extend(opt_line("name", &info.name));
    lines.extend(opt_num_line("epoch", &info.epoch));
    lines.extend(opt_line("version", &info.version));
    lines.extend(opt_line("release", &info.release));
    lines.extend(opt_line("arch", &info.arch));
    lines.extend(opt_line("source", &info.source));
    lines.extend(opt_line(
        "summary",
        &info.summary.as_deref().map(strip_terminal_controls_marked),
    ));
    lines.extend(opt_line(
        "description",
        &info
            .description
            .as_deref()
            .map(strip_terminal_controls_marked),
    ));
    lines.extend(opt_line("disturl", &info.disturl));
    lines.extend(opt_num_line("size", &info.size));
    lines.extend(opt_num_line("mtime", &info.mtime));
    render_dep_section(&mut lines, "provides", &info.provides);
    render_dep_section(&mut lines, "requires", &info.requires);
    render_dep_section(&mut lines, "prerequires", &info.prerequires);
    render_dep_section(&mut lines, "conflicts", &info.conflicts);
    render_dep_section(&mut lines, "obsoletes", &info.obsoletes);
    render_dep_section(&mut lines, "recommends", &info.recommends);
    render_dep_section(&mut lines, "supplements", &info.supplements);
    render_dep_section(&mut lines, "suggests", &info.suggests);
    render_dep_section(&mut lines, "enhances", &info.enhances);
    render_ext_section(&mut lines, "provides (resolved)", &info.provides_ext);
    render_ext_section(&mut lines, "requires (resolved)", &info.requires_ext);
    render_ext_section(&mut lines, "recommends (resolved)", &info.recommends_ext);
    render_ext_section(&mut lines, "supplements (resolved)", &info.supplements_ext);
    lines.join("\n")
}

/// One `label:` section plus one line per dependency, when the list
/// is non-empty.
fn render_dep_section(lines: &mut Vec<String>, label: &str, deps: &[String]) {
    if !deps.is_empty() {
        lines.push(format!("{label}:"));
        lines.extend(deps.iter().cloned());
    }
}

/// One resolved-dependency section: each dependency names the
/// packages on either side of it, with their version-release when
/// known (a revision fact per design rule 1). Both sides render when
/// present: the library's own parse fixture shows `supplements_ext`
/// resolved via `requiredby`, while its struct doc says `provided_by`
/// — the text does not depend on which side the server populates.
/// Epoch, arch, project, and repository are payload-only — a
/// documented omission, not a gap.
fn render_ext_section(lines: &mut Vec<String>, label: &str, deps: &[ExtDependency]) {
    if deps.is_empty() {
        return;
    }
    lines.push(format!("{label}:"));
    for dep in deps {
        let mut parts = Vec::new();
        if !dep.provided_by.is_empty() {
            parts.push(format!(
                "provided by: {}",
                dep.provided_by
                    .iter()
                    .map(provided_by_text)
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        if !dep.required_by.is_empty() {
            parts.push(format!(
                "required by: {}",
                dep.required_by
                    .iter()
                    .map(provided_by_text)
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        if parts.is_empty() {
            lines.push(dep.dep.clone());
        } else {
            lines.push(format!("{} ({})", dep.dep, parts.join("; ")));
        }
    }
}

/// A resolved package as text: name plus version-release when known.
fn provided_by_text(pkg: &ProvidedBy) -> String {
    match (&pkg.version, &pkg.release) {
        (Some(version), Some(release)) => format!("{} {version}-{release}", pkg.name),
        (Some(version), None) => format!("{} {version}", pkg.name),
        (None, _) => pkg.name.clone(),
    }
}

/// Per-package build dependencies as JSON.
fn deps_payload(project: &str, repository: &str, arch: &str, packages: &[PackageDeps]) -> Value {
    json!({
        "project": project,
        "repository": repository,
        "arch": arch,
        "packages": packages.iter().map(|pkg| json!({
            "name": pkg.name,
            "source": pkg.source,
            "dependencies": pkg.dependencies,
            "subpackages": pkg.subpackages,
        })).collect::<Vec<_>>(),
    })
}

/// Substring dependents as text: one entry per consumer, each with
/// the matching dependency tokens. An empty result is a noted empty
/// result ("no consumers"), never an error.
fn render_whatdependson_substring_text(packages: &[PackageDeps]) -> String {
    if packages.is_empty() {
        return "no consumers".to_string();
    }
    render_deps_text(packages, false)
}

/// Per-package build dependencies as text. In the reverse view
/// (`whatdependson`) the dependency list names the packages depending
/// on the queried package, not its own dependencies.
fn render_deps_text(packages: &[PackageDeps], reverse: bool) -> String {
    if packages.is_empty() {
        return if reverse {
            "no dependents".to_string()
        } else {
            "no dependencies".to_string()
        };
    }
    let mut lines = Vec::new();
    for pkg in packages {
        lines.push(pkg.name.clone());
        if let Some(source) = &pkg.source {
            lines.push(format!("  source: {source}"));
        }
        if !pkg.dependencies.is_empty() {
            let label = if reverse {
                "depended on by"
            } else {
                "depends on"
            };
            lines.push(format!("  {label}: {}", pkg.dependencies.join(", ")));
        }
        if !pkg.subpackages.is_empty() {
            lines.push(format!("  subpackages: {}", pkg.subpackages.join(", ")));
        }
    }
    lines.join("\n")
}

/// Project repositories as JSON.
fn repositories_payload(project: &str, repositories: &[Repository]) -> Value {
    json!({
        "project": project,
        "repositories": repositories.iter().map(|repo| json!({
            "name": repo.name,
            "arch": repo.arch,
            "paths": repo.paths.iter().map(|(project, repository)| json!([project, repository])).collect::<Vec<_>>(),
        })).collect::<Vec<_>>(),
    })
}

/// Project repositories as text: one line per repository with its
/// architectures, plus its rebuild-source paths.
fn render_repositories_text(repositories: &[Repository]) -> String {
    if repositories.is_empty() {
        return "no repositories".to_string();
    }
    let mut lines = Vec::new();
    for repo in repositories {
        lines.push(format!("{} ({})", repo.name, repo.arch.join(", ")));
        for (project, repository) in &repo.paths {
            lines.push(format!("  path: {project}/{repository}"));
        }
    }
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::obs::{
        BuildDep, BuildResult, InstanceBuildResults, PackageBuildStatus, PreExistingCell,
    };
    use clap::FromArgMatches;

    /// The clap `Command` for the `build` group, built from the
    /// `Subcommand` derive: there is no `CommandFactory` for a
    /// subcommand enum, `augment_subcommands` is the constructor.
    fn build_command() -> clap::Command {
        BuildCommand::augment_subcommands(clap::Command::new("build"))
    }

    fn results_fixture() -> BuildResults {
        BuildResults {
            state: Some("abc123".to_string()),
            results: vec![BuildResult {
                project: "openSUSE:Factory".to_string(),
                repository: "standard".to_string(),
                arch: "x86_64".to_string(),
                code: "published".to_string(),
                state: "published".to_string(),
                dirty: false,
                details: None,
                statuses: vec![
                    PackageBuildStatus {
                        package: "foo".to_string(),
                        code: "succeeded".to_string(),
                        details: None,
                    },
                    PackageBuildStatus {
                        package: "bar".to_string(),
                        code: "failed".to_string(),
                        details: Some("missing foo".to_string()),
                    },
                ],
            }],
        }
    }

    #[test]
    fn build_control_result_states_each_action_live_and_dry() {
        let header = "project: P package: k repository: standard arch: x86_64";
        for (action, live, planned) in [
            (
                BuildControlAction::Rebuild,
                "rebuilt package P/k (standard/x86_64)",
                "dry-run: would rebuild package P/k (standard/x86_64)",
            ),
            (
                BuildControlAction::Restart,
                "restarted the build of P/k (standard/x86_64)",
                "dry-run: would restart the build of P/k (standard/x86_64)",
            ),
            (
                BuildControlAction::Abort,
                "aborted the build of P/k (standard/x86_64)",
                "dry-run: would abort the build of P/k (standard/x86_64)",
            ),
        ] {
            let CommandOutput { payload, text, .. } =
                build_control_result(action, "P", "k", "standard", "x86_64", false, None);
            assert_eq!(payload["dry_run"], false);
            assert_eq!(text, format!("{header}\ndry_run: false\n{live}"));
            let CommandOutput {
                payload: dry_payload,
                text,
                ..
            } = build_control_result(action, "P", "k", "standard", "x86_64", true, None);
            assert_eq!(dry_payload["dry_run"], true);
            assert_eq!(text, format!("{header}\ndry_run: true\n{planned}"));
        }
    }

    #[test]
    fn clap_wipe_binaries_with_filters() {
        match parse_build(&[
            "wipe-binaries",
            "openSUSE:Factory",
            "foo",
            "--arch",
            "x86_64",
            "--repository",
            "standard",
            "--build-failed",
            "--broken",
        ]) {
            BuildCommand::WipeBinaries {
                project,
                package,
                arch,
                repository,
                all,
                build_disabled,
                build_failed,
                broken,
                unresolvable,
            } => {
                assert_eq!(project, "openSUSE:Factory");
                assert_eq!(package.as_deref(), Some("foo"));
                assert_eq!(arch.as_deref(), Some("x86_64"));
                assert_eq!(repository.as_deref(), Some("standard"));
                assert!(!all);
                assert!(!build_disabled);
                assert!(build_failed);
                assert!(broken);
                assert!(!unresolvable);
            }
            other => panic!("unexpected: {other:?}"),
        }
        // The project alone parses: the scope check is the
        // library's, so the leaf refuses an unscoped wipe at the
        // call, not at parse time.
        match parse_build(&["wipe-binaries", "openSUSE:Factory"]) {
            BuildCommand::WipeBinaries {
                package: None,
                all: false,
                ..
            } => {}
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn wipe_binaries_result_carries_scope_in_both_formats() {
        let options = WipeBinariesOptions {
            package: Some("k".to_string()),
            arch: Some("x86_64".to_string()),
            repository: Some("standard".to_string()),
            codes: vec![WipeCode::Failed, WipeCode::Broken],
            ..WipeBinariesOptions::default()
        };
        let CommandOutput { payload, text, .. } = wipe_binaries_result("P", &options, false, None);
        assert_eq!(payload["project"], "P");
        assert_eq!(payload["package"], "k");
        assert_eq!(payload["arch"], "x86_64");
        assert_eq!(payload["repository"], "standard");
        assert_eq!(payload["all"], false);
        assert_eq!(payload["codes"][0], "failed");
        assert_eq!(payload["codes"][1], "broken");
        assert_eq!(payload["dry_run"], false);
        assert_eq!(
            text,
            "project: P package: k repository: standard arch: x86_64\ndry_run: false\nwiped binaries in package k in project P (arch x86_64, repository standard, codes failed, broken)"
        );
        let CommandOutput { payload, text, .. } = wipe_binaries_result(
            "P",
            &WipeBinariesOptions {
                all: true,
                ..WipeBinariesOptions::default()
            },
            true,
            Some(vec![
                "[dry-run] would: wipe binaries in project P (all)".to_string(),
            ]),
        );
        assert_eq!(payload["package"], Value::Null);
        assert_eq!(payload["all"], true);
        assert_eq!(payload["dry_run"], true);
        assert_eq!(
            payload["plan"][0],
            "[dry-run] would: wipe binaries in project P (all)"
        );
        assert_eq!(
            text,
            "project: P\ndry_run: true\ndry-run: would wipe binaries in project P (all)\n[dry-run] would: wipe binaries in project P (all)"
        );
    }

    #[test]
    fn build_tables_sanitize_server_fields() {
        // Every build table routes through the shared renderer:
        // server text cannot carry terminal escapes or break the
        // row layout with embedded newlines/tabs.
        let mut results = results_fixture();
        results.state = Some("abc\u{1b}[31m\ndef".to_string());
        results.results[0].repository = "stan\u{1b}[31mdard".to_string();
        results.results[0].arch = "x86\n_64\u{1b}[2J".to_string();
        results.results[0].details = Some("repo\u{1b}[2J broken\nnote".to_string());
        results.results[0].statuses[0].package = "fo\no\tbar".to_string();
        results.results[0].statuses[0].code = "brok\u{1b}[31men\nx".to_string();
        let text = render_results_text(&results).expect("table renders");
        assert!(!text.contains('\u{1b}'), "results text: {text:?}");
        assert!(text.contains("fo o bar"), "results text: {text:?}");
        // The non-table lines carry server text too: the summary
        // counts by code, the cell note coordinates and detail,
        // and the state hash are flattened like the table cells,
        // so no line is forged and no escape survives.
        assert!(text.contains("1 brok…en x"), "results text: {text:?}");
        assert!(
            text.contains("stan…dard x86 _64…: repo… broken note"),
            "results text: {text:?}"
        );
        assert!(text.contains("state: abc… def"), "results text: {text:?}");
        assert_eq!(text.lines().count(), 6, "results text: {text:?}");
        let history = render_build_history_text(&[BuildHistoryEntry {
            rev: "1\u{1b}[2J".to_string(),
            srcmd5: "dead\nbeef".to_string(),
            versrel: "1.0-1".to_string(),
            bcnt: 2,
            time: 1_700_000_000,
            duration: Some(120),
        }])
        .expect("table renders");
        assert!(!history.contains('\u{1b}'), "history text: {history:?}");
        assert_eq!(history.lines().count(), 2, "history text: {history:?}");
        let jobs = render_job_history_text(&[JobHistoryEntry {
            repository: Some("standard".to_string()),
            arch: Some("x86_64".to_string()),
            package: "fo\u{1b}[31mo".to_string(),
            rev: Some("42".to_string()),
            srcmd5: Some("deadbeef".to_string()),
            versrel: Some("1.0-1".to_string()),
            bcnt: Some(1),
            readytime: Some(1_700_000_000),
            starttime: None,
            endtime: Some(1_700_000_100),
            code: "succeeded".to_string(),
            uri: None,
            workerid: None,
            hostarch: None,
            reason: Some("source\nchange".to_string()),
            verifymd5: None,
        }])
        .expect("table renders");
        assert!(!jobs.contains('\u{1b}'), "job text: {jobs:?}");
        assert_eq!(jobs.lines().count(), 2, "job text: {jobs:?}");
        let workers = render_workers_text(&["worker\u{1b}[31m:1\nworker:2".to_string()])
            .expect("table renders");
        assert!(!workers.contains('\u{1b}'), "workers text: {workers:?}");
        assert_eq!(workers.lines().count(), 2, "workers text: {workers:?}");
        let binaries = render_binaries_text(&[BinaryFile {
            name: "foo\u{1b}[31m.rpm\nbar.rpm".to_string(),
            size: Some(1),
            mtime: Some(2),
        }])
        .expect("table renders");
        assert!(!binaries.contains('\u{1b}'), "binaries text: {binaries:?}");
        assert_eq!(binaries.lines().count(), 2, "binaries text: {binaries:?}");
    }

    #[test]
    fn header_prepends_one_line() {
        assert_eq!(
            with_header("project: p", "no results".to_string()),
            "project: p\nno results"
        );
    }

    #[test]
    fn coordinate_header_echoes_positionals_in_order() {
        // Design rule 1: one header line,
        // the required positionals in the order project, package,
        // repository, arch, plus `package:` when the query is
        // package-scoped.
        assert_eq!(
            coordinates_header(&parse_build(&["build-status", "p", "k", "r", "a"])),
            "project: p package: k repository: r arch: a"
        );
        assert_eq!(
            coordinates_header(&parse_build(&["list-repositories", "p"])),
            "project: p"
        );
        assert_eq!(
            coordinates_header(&parse_build(&["results", "p"])),
            "project: p"
        );
        assert_eq!(
            coordinates_header(&parse_build(&["results", "p", "--package", "foo"])),
            "project: p package: foo"
        );
        assert_eq!(
            coordinates_header(&parse_build(&["job-history", "p", "r", "a"])),
            "project: p repository: r arch: a"
        );
        assert_eq!(
            coordinates_header(&parse_build(&[
                "job-history",
                "p",
                "r",
                "a",
                "--package",
                "foo"
            ])),
            "project: p package: foo repository: r arch: a"
        );
        assert_eq!(
            coordinates_header(&parse_build(&["whatdependson", "p", "k", "r", "a"])),
            "project: p package: k repository: r arch: a"
        );
        assert_eq!(
            coordinates_header(&parse_build(&[
                "whatdependson-substring",
                "p",
                "mbed",
                "r",
                "a"
            ])),
            "project: p needle: mbed repository: r arch: a"
        );
        assert_eq!(
            coordinates_header(&parse_build(&["list-binaries", "p", "r", "a"])),
            "project: p repository: r arch: a"
        );
        // `build-log` has an arm in the helper for the unresolved
        // form, but `run_build` headers the resolved coordinates
        // (`build_log_header`), so a pasted URL never echoes as a
        // project. The run_build arm deliberately does not prepend
        // it to the log content (rule 4: the log is verbatim
        // content).
        assert_eq!(
            coordinates_header(&parse_build(&["build-log", "p", "k", "r", "a"])),
            "project: p package: k repository: r arch: a"
        );
        assert_eq!(
            build_log_header("p", "k", "r", "a"),
            "project: p package: k repository: r arch: a"
        );
        assert_eq!(
            coordinates_header(&parse_build(&[
                "wait-for-results",
                "p",
                "--deadline-secs",
                "30"
            ])),
            "project: p"
        );
        assert_eq!(
            coordinates_header(&parse_build(&["job-status", "p", "k", "r", "a"])),
            "project: p package: k repository: r arch: a"
        );
        assert_eq!(
            coordinates_header(&parse_build(&["buildinfo", "p", "k", "r", "a"])),
            "project: p package: k repository: r arch: a"
        );
        assert_eq!(
            coordinates_header(&parse_build(&[
                "buildinfo",
                "p",
                "k",
                "r",
                "a",
                "--alternative-project",
                "openSUSE:Factory"
            ])),
            "project: p package: k repository: r arch: a alternative-project: openSUSE:Factory"
        );
        assert_eq!(
            coordinates_header(&parse_build(&["buildconfig", "p", "r"])),
            "project: p repository: r"
        );
        assert_eq!(
            coordinates_header(&parse_build(&[
                "buildconfig",
                "p",
                "r",
                "--alternative-project",
                "openSUSE:Factory"
            ])),
            "project: p repository: r alternative-project: openSUSE:Factory"
        );
        assert_eq!(
            coordinates_header(&parse_build(&["build-history", "p", "k", "r", "a"])),
            "project: p package: k repository: r arch: a"
        );
        let fileinfo_header =
            coordinates_header(&parse_build(&["fileinfo", "p", "k", "r", "a", "foo.rpm"]));
        assert_eq!(
            fileinfo_header,
            "project: p package: k repository: r arch: a"
        );
        assert!(
            !fileinfo_header.contains("foo.rpm"),
            "filename is not a coordinate"
        );
        let download_header = coordinates_header(&parse_build(&[
            "download-binary",
            "p",
            "k",
            "r",
            "a",
            "foo.rpm",
            "--output",
            "/tmp/x",
        ]));
        assert_eq!(
            download_header,
            "project: p package: k repository: r arch: a"
        );
        assert!(
            !download_header.contains("foo.rpm"),
            "filename is not a coordinate"
        );
        assert_eq!(
            coordinates_header(&parse_build(&["dependson", "p", "r", "a"])),
            "project: p repository: r arch: a"
        );
        assert_eq!(
            coordinates_header(&parse_build(&[
                "dependson",
                "p",
                "r",
                "a",
                "--package",
                "foo"
            ])),
            "project: p package: foo repository: r arch: a"
        );
        assert_eq!(
            coordinates_header(&parse_build(&["check-constraints", "p", "k", "r", "a"])),
            "project: p package: k repository: r arch: a"
        );
        assert_eq!(
            coordinates_header(&parse_build(&["wipe-binaries", "p"])),
            "project: p"
        );
        assert_eq!(
            coordinates_header(&parse_build(&[
                "wipe-binaries",
                "p",
                "k",
                "--repository",
                "r",
                "--arch",
                "a",
            ])),
            "project: p package: k repository: r arch: a"
        );
    }

    #[test]
    fn results_cell_level_code_is_payload_only_with_statuses() {
        // Documented omission: a cell with statuses
        // shows no row for the cell-level code/state — the fixture
        // cell's code/state are both `published`, and neither may
        // appear in the text.
        let text = render_results_text(&results_fixture()).expect("table renders");
        assert!(!text.contains("published"));
    }

    #[test]
    fn results_payload_shape() {
        let payload = results_payload(&results_fixture());
        assert_eq!(payload["state"], "abc123");
        assert_eq!(payload["results"][0]["repository"], "standard");
        assert_eq!(payload["results"][0]["statuses"][0]["package"], "foo");
        assert_eq!(payload["results"][0]["statuses"][1]["code"], "failed");
        assert_eq!(
            payload["results"][0]["statuses"][1]["details"],
            "missing foo"
        );
    }

    #[test]
    fn results_text_has_table_and_summary() {
        let text = render_results_text(&results_fixture()).expect("table renders");
        assert!(text.contains("REPOSITORY ARCH   PACKAGE CODE"));
        assert!(text.contains("foo"));
        assert!(text.contains("bar"));
        assert!(text.contains("failed (missing foo)"));
        assert!(text.contains("1 failed, 1 succeeded"));
        assert!(text.contains("state: abc123"));
    }

    #[test]
    fn results_text_and_payload_agree() {
        let results = results_fixture();
        let payload = results_payload(&results);
        let text = render_results_text(&results).expect("table renders");
        for status in payload["results"][0]["statuses"].as_array().unwrap() {
            let package = status["package"].as_str().unwrap();
            let code = status["code"].as_str().unwrap();
            assert!(text.contains(package), "text misses {package}");
            assert!(text.contains(code), "text misses {code}");
        }
    }

    /// The design doc's worked example for `build results`, pinned
    /// literally: the `project:` header, the `REPOSITORY ARCH
    /// PACKAGE CODE` table, and the alphabetical summary line
    /// (`1 failed, 3 succeeded`).
    #[test]
    fn results_text_matches_the_design_example() {
        let results = BuildResults {
            state: None,
            results: vec![BuildResult {
                project: "openSUSE:Factory".to_string(),
                repository: "standard".to_string(),
                arch: "x86_64".to_string(),
                code: "published".to_string(),
                state: "published".to_string(),
                dirty: false,
                details: None,
                statuses: vec![
                    PackageBuildStatus {
                        package: "foo".to_string(),
                        code: "succeeded".to_string(),
                        details: None,
                    },
                    PackageBuildStatus {
                        package: "bar".to_string(),
                        code: "succeeded".to_string(),
                        details: None,
                    },
                    PackageBuildStatus {
                        package: "baz".to_string(),
                        code: "succeeded".to_string(),
                        details: None,
                    },
                    PackageBuildStatus {
                        package: "qux".to_string(),
                        code: "failed".to_string(),
                        details: None,
                    },
                ],
            }],
        };
        let text = with_header(
            "project: openSUSE:Factory",
            render_results_text(&results).expect("table renders"),
        );
        assert_eq!(
            text,
            "project: openSUSE:Factory\nREPOSITORY ARCH   PACKAGE CODE\nstandard   x86_64 foo     succeeded\nstandard   x86_64 bar     succeeded\nstandard   x86_64 baz     succeeded\nstandard   x86_64 qux     failed\n1 failed, 3 succeeded"
        );
    }

    /// Two faked instances for the merged view: the configured
    /// instance (`factory`) and a named one (`local`), each with
    /// its own state hash and matrix.
    fn merged_outcomes() -> Vec<InstanceBuildResults> {
        vec![
            InstanceBuildResults {
                alias: "factory".to_string(),
                api_url: "https://api.example.org".to_string(),
                outcome: Ok(results_fixture()),
            },
            InstanceBuildResults {
                alias: "local".to_string(),
                api_url: "http://127.0.0.1:3001".to_string(),
                outcome: Ok(BuildResults {
                    state: Some("def456".to_string()),
                    results: vec![BuildResult {
                        project: "openSUSE:Factory".to_string(),
                        repository: "standard".to_string(),
                        arch: "x86_64".to_string(),
                        code: "published".to_string(),
                        state: "published".to_string(),
                        dirty: false,
                        details: None,
                        statuses: vec![PackageBuildStatus {
                            package: "foo".to_string(),
                            code: "failed".to_string(),
                            details: Some("missing foo".to_string()),
                        }],
                    }],
                }),
            },
        ]
    }

    /// The merged view, pinned literally: one `instance:` section
    /// per configured instance, each with its own table, summary,
    /// and state hash — the shape the design doc's `build results`
    /// example cites.
    #[test]
    fn merged_results_text_sections_per_instance() {
        let text = with_header(
            "project: openSUSE:Factory package: foo",
            render_merged_results_text(&merged_outcomes()).expect("table renders"),
        );
        assert_eq!(
            text,
            "project: openSUSE:Factory package: foo\ninstance: factory (https://api.example.org)\nREPOSITORY ARCH   PACKAGE CODE\nstandard   x86_64 foo     succeeded\nstandard   x86_64 bar     failed (missing foo)\n1 failed, 1 succeeded\nstate: abc123\ninstance: local (http://127.0.0.1:3001)\nREPOSITORY ARCH   PACKAGE CODE\nstandard   x86_64 foo     failed (missing foo)\n1 failed\nstate: def456"
        );
    }

    #[test]
    fn merged_results_text_surfaces_a_failed_instance() {
        let mut outcomes = merged_outcomes();
        outcomes[1].outcome = Err(GeectlError::new(
            ErrorKind::NetworkError,
            "connection refused",
        ));
        let text = render_merged_results_text(&outcomes).expect("table renders");
        assert!(text.contains("instance: factory (https://api.example.org)"));
        assert!(text.contains("1 failed, 1 succeeded"));
        assert!(text.contains(
            "instance: local (http://127.0.0.1:3001): error: network_error: a network error occurred (connection refused)"
        ));
    }

    #[test]
    fn merged_results_payload_shape() {
        let mut outcomes = merged_outcomes();
        outcomes[1].outcome = Err(GeectlError::new(ErrorKind::NotFound, "no such project"));
        let payload = merged_results_payload("openSUSE:Factory", &outcomes);
        assert_eq!(payload["project"], "openSUSE:Factory");
        assert_eq!(payload["instances"][0]["alias"], "factory");
        assert_eq!(
            payload["instances"][0]["api_url"],
            "https://api.example.org"
        );
        assert_eq!(payload["instances"][0]["state"], "abc123");
        assert_eq!(
            payload["instances"][0]["results"][0]["statuses"][1]["code"],
            "failed"
        );
        assert_eq!(payload["instances"][1]["alias"], "local");
        assert_eq!(payload["instances"][1]["error"]["code"], "not_found");
        assert_eq!(
            payload["instances"][1]["error"]["context"],
            "no such project"
        );
    }

    #[test]
    fn merged_endpoints_puts_the_default_first_and_dedupes() {
        let instances = vec![
            ("factory".to_string(), "https://api.example.org".to_string()),
            ("local".to_string(), "http://127.0.0.1:3001".to_string()),
        ];
        // The default URL matches the `factory` entry: it labels
        // the default instance and the entry itself is skipped, not
        // read twice.
        assert_eq!(
            merged_endpoints("https://api.example.org", &instances).unwrap(),
            vec![
                ("factory".to_string(), "https://api.example.org".to_string()),
                ("local".to_string(), "http://127.0.0.1:3001".to_string()),
            ]
        );
        // A default URL the table does not name is labelled
        // `default` and reads first, then the table in alias order.
        assert_eq!(
            merged_endpoints("https://api.other.example", &instances).unwrap(),
            vec![
                (
                    "default".to_string(),
                    "https://api.other.example".to_string()
                ),
                ("factory".to_string(), "https://api.example.org".to_string()),
                ("local".to_string(), "http://127.0.0.1:3001".to_string()),
            ]
        );
    }

    #[test]
    fn merged_endpoints_keeps_a_malformed_entry_as_its_own_endpoint() {
        // One malformed `[instances]` URL never aborts the merged
        // read: it matches nothing, so it is listed as its own
        // endpoint, and its read fails for that instance alone.
        let instances = vec![
            ("broken".to_string(), "notaurl".to_string()),
            ("local".to_string(), "http://127.0.0.1:3001".to_string()),
        ];
        assert_eq!(
            merged_endpoints("https://api.example.org", &instances).unwrap(),
            vec![
                ("default".to_string(), "https://api.example.org".to_string()),
                ("broken".to_string(), "notaurl".to_string()),
                ("local".to_string(), "http://127.0.0.1:3001".to_string()),
            ]
        );
    }

    #[test]
    fn all_failed_kind_is_deterministic_regardless_of_instance_order() {
        // The same failures in the opposite order report the same
        // kind: the kind is a property of the failure set, not of
        // the `[instances]` order.
        let failed = |kind: ErrorKind| InstanceBuildResults {
            alias: "x".to_string(),
            api_url: "https://api.example.org".to_string(),
            outcome: Err(GeectlError::new(kind, "failed")),
        };
        let forward = vec![failed(ErrorKind::NotFound), failed(ErrorKind::NetworkError)];
        let backward = vec![failed(ErrorKind::NetworkError), failed(ErrorKind::NotFound)];
        assert_eq!(all_failed_kind(&forward), all_failed_kind(&backward));
        // A tie breaks by the smallest kind code.
        assert_eq!(all_failed_kind(&forward), ErrorKind::NetworkError);
        // A majority wins regardless of order.
        let majority_first = vec![
            failed(ErrorKind::NotFound),
            failed(ErrorKind::NotFound),
            failed(ErrorKind::NetworkError),
        ];
        let majority_last = vec![
            failed(ErrorKind::NetworkError),
            failed(ErrorKind::NotFound),
            failed(ErrorKind::NotFound),
        ];
        assert_eq!(all_failed_kind(&majority_first), ErrorKind::NotFound);
        assert_eq!(all_failed_kind(&majority_last), ErrorKind::NotFound);
    }

    #[test]
    fn download_text_names_file_size_and_path() {
        assert_eq!(
            download_text("foo-1.0-1.x86_64.rpm", 1234, &PathBuf::from("/tmp/foo.rpm")),
            "downloaded foo-1.0-1.x86_64.rpm (1234 bytes) to /tmp/foo.rpm"
        );
    }

    #[test]
    fn download_binary_parses_all_and_single_forms() {
        match parse_build(&[
            "download-binary",
            "p",
            "k",
            "r",
            "a",
            "--all",
            "--output",
            "/tmp/dir",
        ]) {
            BuildCommand::DownloadBinary {
                filename,
                output,
                all,
                ..
            } => {
                assert_eq!(filename, None);
                assert_eq!(output, PathBuf::from("/tmp/dir"));
                assert!(all);
            }
            _ => panic!("wrong variant"),
        }
        match parse_build(&[
            "download-binary",
            "p",
            "k",
            "r",
            "a",
            "foo.rpm",
            "--output",
            "/tmp/foo.rpm",
        ]) {
            BuildCommand::DownloadBinary {
                filename,
                output,
                all,
                ..
            } => {
                assert_eq!(filename.as_deref(), Some("foo.rpm"));
                assert_eq!(output, PathBuf::from("/tmp/foo.rpm"));
                assert!(!all);
            }
            _ => panic!("wrong variant"),
        }
        // --all conflicts with the filename.
        assert!(
            build_command()
                .try_get_matches_from([
                    "build",
                    "download-binary",
                    "p",
                    "k",
                    "r",
                    "a",
                    "foo.rpm",
                    "--all",
                    "--output",
                    "/tmp/dir",
                ])
                .is_err()
        );
        // Without --all the filename is required.
        assert!(
            build_command()
                .try_get_matches_from([
                    "build",
                    "download-binary",
                    "p",
                    "k",
                    "r",
                    "a",
                    "--output",
                    "/tmp/dir",
                ])
                .is_err()
        );
    }

    #[test]
    fn check_sonames_parses_rpm_build_root_and_against_forms() {
        match parse_build(&["check-sonames", "a.rpm", "b.rpm"]) {
            BuildCommand::CheckSonames {
                rpms,
                build_root,
                against,
            } => {
                assert_eq!(rpms, vec![PathBuf::from("a.rpm"), PathBuf::from("b.rpm")]);
                assert_eq!(build_root, None);
                assert!(against.is_empty());
            }
            _ => panic!("wrong variant"),
        }
        match parse_build(&[
            "check-sonames",
            "--build-root",
            "/tmp/root",
            "--against",
            "old.rpm",
        ]) {
            BuildCommand::CheckSonames {
                rpms,
                build_root,
                against,
            } => {
                assert!(rpms.is_empty());
                assert_eq!(build_root, Some(PathBuf::from("/tmp/root")));
                assert_eq!(against, vec![PathBuf::from("old.rpm")]);
            }
            _ => panic!("wrong variant"),
        }
        // --build-root conflicts with explicit RPMs.
        assert!(
            build_command()
                .try_get_matches_from([
                    "build",
                    "check-sonames",
                    "a.rpm",
                    "--build-root",
                    "/tmp/root",
                ])
                .is_err()
        );
    }

    /// Write one fixture RPM: the mupdf shape, a real SONAME file
    /// plus the truncated `libmupdf.so.28` symlink beside it.
    fn write_mupdf_rpm(dir: &Path, name: &str, version: &str) -> PathBuf {
        let path = dir.join(format!("{name}.rpm"));
        let soname = format!("libmupdf.so.{version}");
        let provide = format!("{soname}()(64bit)");
        std::fs::write(
            &path,
            crate::rpm::build_rpm(
                name,
                &[&provide],
                &[
                    (&format!("/usr/lib64/libmupdf.so.{version}"), 0o100755, ""),
                    (
                        "/usr/lib64/libmupdf.so.28",
                        0o120777,
                        &format!("libmupdf.so.{version}"),
                    ),
                ],
            ),
        )
        .unwrap();
        path
    }

    #[test]
    fn check_sonames_run_passes_a_clean_rpm() {
        let dir = crate::env::temp_dir()
            .join(format!("geectl-check-sonames-clean-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let clean = dir.join("libmupdf28_1.rpm");
        std::fs::write(
            &clean,
            crate::rpm::build_rpm(
                "libmupdf28_1",
                &["libmupdf.so.28.1()(64bit)"],
                &[
                    ("/usr/lib64/libmupdf.so.28.1.0", 0o100755, ""),
                    (
                        "/usr/lib64/libmupdf.so.28.1",
                        0o120777,
                        "libmupdf.so.28.1.0",
                    ),
                ],
            ),
        )
        .unwrap();
        let CommandOutput { payload, text, .. } = run_build(
            BuildCommand::CheckSonames {
                rpms: vec![clean],
                build_root: None,
                against: vec![],
            },
            &Debug::disabled(),
            false,
            None,
        )
        .unwrap();
        assert_eq!(payload["checked"], 1);
        assert_eq!(payload["packages"][0]["name"], "libmupdf28_1");
        assert!(text.contains("# checked 1 package(s); 0 finding(s)"));
    }

    #[test]
    fn check_sonames_run_fails_a_hazard_and_proves_the_conflict() {
        let dir = crate::env::temp_dir().join(format!(
            "geectl-check-sonames-hazard-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let old = write_mupdf_rpm(&dir, "libmupdf28_0", "28.0");
        let new = write_mupdf_rpm(&dir, "libmupdf28_1", "28.1");
        let error = run_build(
            BuildCommand::CheckSonames {
                rpms: vec![new],
                build_root: None,
                against: vec![old],
            },
            &Debug::disabled(),
            false,
            None,
        )
        .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::ValidationFailed);
        let message = error.to_string();
        assert!(
            message.contains(
                "CONFLICT-HAZARD libmupdf28_1: /usr/lib64/libmupdf.so.28 -> libmupdf.so.28.1"
            ),
            "hazard line missing: {message}"
        );
        assert!(
            message.contains(
                "CONFLICT /usr/lib64/libmupdf.so.28 owned by libmupdf28_0 and libmupdf28_1"
            ),
            "cross-conflict line missing: {message}"
        );
    }

    #[test]
    fn check_sonames_run_refuses_nothing_to_check() {
        let dir = crate::env::temp_dir().join(format!(
            "geectl-check-sonames-refuse-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let plain = dir.join("plain.txt");
        std::fs::write(&plain, b"not an rpm").unwrap();
        let error = run_build(
            BuildCommand::CheckSonames {
                rpms: vec![plain],
                build_root: None,
                against: vec![],
            },
            &Debug::disabled(),
            false,
            None,
        )
        .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
    }

    #[test]
    fn check_sonames_run_refuses_an_unreadable_against_path() {
        let dir = crate::env::temp_dir().join(format!(
            "geectl-check-sonames-against-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let clean = dir.join("libmupdf28_1.rpm");
        std::fs::write(
            &clean,
            crate::rpm::build_rpm(
                "libmupdf28_1",
                &["libmupdf.so.28.1()(64bit)"],
                &[
                    ("/usr/lib64/libmupdf.so.28.1.0", 0o100755, ""),
                    (
                        "/usr/lib64/libmupdf.so.28.1",
                        0o120777,
                        "libmupdf.so.28.1.0",
                    ),
                ],
            ),
        )
        .unwrap();
        let error = run_build(
            BuildCommand::CheckSonames {
                rpms: vec![clean],
                build_root: None,
                against: vec![dir.join("does-not-exist.rpm")],
            },
            &Debug::disabled(),
            false,
            None,
        )
        .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
        let message = error.to_string();
        assert!(message.contains("compared against"), "{message}");
        assert!(message.contains("does-not-exist.rpm"), "{message}");
        // The OS reason for the missing file differs per platform
        // (Unix "No such file or directory", Windows "The system
        // cannot find the file specified"), so derive it from the OS
        // instead of pinning one platform's text. Raw code 2 is the
        // not-found error on both (ENOENT / ERROR_FILE_NOT_FOUND).
        let not_found = std::io::Error::from_raw_os_error(2).to_string();
        assert!(message.contains(&not_found), "{message}");
    }

    #[test]
    fn check_sonames_run_reports_skipped_inputs_with_findings() {
        let dir = crate::env::temp_dir().join(format!(
            "geectl-check-sonames-skipped-findings-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let hazard = write_mupdf_rpm(&dir, "libmupdf28_1", "28.1");
        let bad = dir.join("bad.rpm");
        std::fs::write(&bad, [0u8; 100]).unwrap();
        let error = run_build(
            BuildCommand::CheckSonames {
                rpms: vec![hazard, bad],
                build_root: None,
                against: vec![],
            },
            &Debug::disabled(),
            false,
            None,
        )
        .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::ValidationFailed);
        let message = error.to_string();
        assert!(message.contains("CONFLICT-HAZARD"), "{message}");
        assert!(message.contains("not an RPM file"), "{message}");
    }

    #[test]
    fn check_sonames_run_refuses_a_skipped_input_without_findings() {
        // A clean readable subset beside a skipped input is
        // unjudged, never a clean verdict over the subset.
        let dir = crate::env::temp_dir().join(format!(
            "geectl-check-sonames-skipped-clean-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let clean = dir.join("libmupdf28_1.rpm");
        std::fs::write(
            &clean,
            crate::rpm::build_rpm(
                "libmupdf28_1",
                &["libmupdf.so.28.1()(64bit)"],
                &[(
                    "/usr/lib64/libmupdf.so.28.1",
                    0o120777,
                    "libmupdf.so.28.1.0",
                )],
            ),
        )
        .unwrap();
        let bad = dir.join("bad.rpm");
        std::fs::write(&bad, [0u8; 100]).unwrap();
        let error = run_build(
            BuildCommand::CheckSonames {
                rpms: vec![clean.clone()],
                build_root: None,
                against: vec![],
            },
            &Debug::disabled(),
            false,
            None,
        );
        assert!(error.is_ok(), "the clean RPM alone passes: {error:?}");
        let error = run_build(
            BuildCommand::CheckSonames {
                rpms: vec![clean.clone(), bad],
                build_root: None,
                against: vec![],
            },
            &Debug::disabled(),
            false,
            None,
        )
        .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
        let message = error.to_string();
        assert!(message.contains("unjudged"), "{message}");
        assert!(message.contains("bad.rpm"), "{message}");
        // The same partial evidence on the --against side: one
        // readable comparison package beside a skipped one leaves
        // the comparison partial, not clean.
        let bad_against = dir.join("bad-against.rpm");
        std::fs::write(&bad_against, [0u8; 100]).unwrap();
        let error = run_build(
            BuildCommand::CheckSonames {
                rpms: vec![clean.clone()],
                build_root: None,
                against: vec![clean, bad_against],
            },
            &Debug::disabled(),
            false,
            None,
        )
        .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
        let message = error.to_string();
        assert!(message.contains("unjudged"), "{message}");
        assert!(message.contains("bad-against.rpm"), "{message}");
    }

    #[test]
    #[cfg(unix)]
    fn check_sonames_run_refuses_a_partial_build_root_listing() {
        // An unreadable subdirectory of the build root may hold
        // RPMs the audit never sees: the run is unjudged, never a
        // clean verdict over the readable subset.
        use std::os::unix::fs::PermissionsExt;
        let dir = crate::env::temp_dir().join(format!(
            "geectl-check-sonames-partial-root-{}",
            std::process::id()
        ));
        let hidden = dir.join("hidden");
        std::fs::create_dir_all(&hidden).unwrap();
        std::fs::write(
            dir.join("libmupdf28_1.rpm"),
            crate::rpm::build_rpm(
                "libmupdf28_1",
                &["libmupdf.so.28.1()(64bit)"],
                &[(
                    "/usr/lib64/libmupdf.so.28.1",
                    0o120777,
                    "libmupdf.so.28.1.0",
                )],
            ),
        )
        .unwrap();
        std::fs::write(hidden.join("libfoo1.rpm"), b"x").unwrap();
        std::fs::set_permissions(&hidden, std::fs::Permissions::from_mode(0o000)).unwrap();
        // Root bypasses the mode: only assert the refusal when the
        // fixture is actually denied.
        let denied = std::fs::read_dir(&hidden).is_err();
        let result = run_build(
            BuildCommand::CheckSonames {
                rpms: vec![],
                build_root: Some(dir.clone()),
                against: vec![],
            },
            &Debug::disabled(),
            false,
            None,
        );
        std::fs::set_permissions(&hidden, std::fs::Permissions::from_mode(0o755)).unwrap();
        if denied {
            let error = result.unwrap_err();
            let message = error.to_string();
            assert!(message.contains("cannot list RPMs"), "{message}");
            assert!(message.contains("hidden"), "{message}");
        }
    }

    #[test]
    fn check_sonames_run_names_an_empty_build_root() {
        let dir = crate::env::temp_dir().join(format!(
            "geectl-check-sonames-empty-root-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let error = run_build(
            BuildCommand::CheckSonames {
                rpms: vec![],
                build_root: Some(dir.clone()),
                against: vec![],
            },
            &Debug::disabled(),
            false,
            None,
        )
        .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
        let message = error.to_string();
        assert!(message.contains("no RPMs to check"), "{message}");
    }

    #[test]
    fn check_sonames_run_names_a_positional_directory() {
        let dir = crate::env::temp_dir().join(format!(
            "geectl-check-sonames-positional-dir-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let error = run_build(
            BuildCommand::CheckSonames {
                rpms: vec![dir.clone()],
                build_root: None,
                against: vec![],
            },
            &Debug::disabled(),
            false,
            None,
        )
        .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
        let message = error.to_string();
        assert!(message.contains("is a directory"), "{message}");
    }

    #[test]
    fn check_sonames_auto_detect_falls_back_to_the_default_cache_dir_on_a_malformed_config() {
        use crate::obs::test_support::RestoreVar;
        let dir = crate::env::temp_dir().join(format!(
            "geectl-check-sonames-malformed-config-{}",
            std::process::id()
        ));
        let config_home = dir.join("config");
        let cache_home = dir.join("cache");
        let home = dir.join("home");
        std::fs::create_dir_all(config_home.join("geectl")).unwrap();
        std::fs::create_dir_all(&home).unwrap();
        std::fs::write(config_home.join("geectl").join("config.toml"), "[broken").unwrap();
        let _config_home = RestoreVar::set("XDG_CONFIG_HOME", config_home.to_str().unwrap());
        let _cache_home = RestoreVar::set("XDG_CACHE_HOME", cache_home.to_str().unwrap());
        // Pin HOME too: the machine running the suite may hold a
        // real config under `~/.config`, which would make the load
        // fail on the two-configs guard instead of the malformed
        // parse this test is about.
        let _home = RestoreVar::set("HOME", home.to_str().unwrap());
        let rpms = cache_home
            .join("geectl")
            .join("build-roots")
            .join("proj")
            .join("pkg")
            .join("root")
            .join(".build.packages")
            .join("RPMS");
        std::fs::create_dir_all(&rpms).unwrap();
        let rpm = rpms.join("libmupdf28_1.rpm");
        std::fs::write(
            &rpm,
            crate::rpm::build_rpm(
                "libmupdf28_1",
                &["libmupdf.so.28.1()(64bit)"],
                &[
                    ("/usr/lib64/libmupdf.so.28.1.0", 0o100755, ""),
                    (
                        "/usr/lib64/libmupdf.so.28.1",
                        0o120777,
                        "libmupdf.so.28.1.0",
                    ),
                ],
            ),
        )
        .unwrap();
        let (paths, source) = resolve_soname_inputs(&[], None).unwrap();
        assert_eq!(paths, vec![rpm]);
        assert_eq!(source, rpms.display().to_string());
    }

    #[test]
    fn check_sonames_auto_detect_keeps_the_two_configs_guard_loud() {
        use crate::obs::test_support::RestoreVar;
        let dir = crate::env::temp_dir().join(format!(
            "geectl-check-sonames-two-configs-{}",
            std::process::id()
        ));
        let config_home = dir.join("config");
        let home = dir.join("home");
        std::fs::create_dir_all(config_home.join("geectl")).unwrap();
        std::fs::write(
            config_home.join("geectl").join("config.toml"),
            "[build]\ncache_dir = \"/nonexistent-xdg\"\n",
        )
        .unwrap();
        std::fs::create_dir_all(home.join(".config").join("geectl")).unwrap();
        std::fs::write(
            home.join(".config").join("geectl").join("config.toml"),
            "[build]\ncache_dir = \"/nonexistent-home\"\n",
        )
        .unwrap();
        let _config_home = RestoreVar::set("XDG_CONFIG_HOME", config_home.to_str().unwrap());
        let _home = RestoreVar::set("HOME", home.to_str().unwrap());
        let err = resolve_soname_inputs(&[], None).unwrap_err();
        assert!(
            err.context.contains("two geectl config files found"),
            "got: {}",
            err.context
        );
    }

    /// A clean RPM under `<cache>/build-roots/proj/pkg/root`, the
    /// shape auto-detect resolves: returns the RPM path and its
    /// RPMS dir.
    fn write_soname_fixture_rpm(cache_dir: &Path) -> (PathBuf, PathBuf) {
        let rpms = cache_dir
            .join("build-roots")
            .join("proj")
            .join("pkg")
            .join("root")
            .join(".build.packages")
            .join("RPMS");
        std::fs::create_dir_all(&rpms).unwrap();
        let rpm = rpms.join("libmupdf28_1.rpm");
        std::fs::write(
            &rpm,
            crate::rpm::build_rpm(
                "libmupdf28_1",
                &["libmupdf.so.28.1()(64bit)"],
                &[
                    ("/usr/lib64/libmupdf.so.28.1.0", 0o100755, ""),
                    (
                        "/usr/lib64/libmupdf.so.28.1",
                        0o120777,
                        "libmupdf.so.28.1.0",
                    ),
                ],
            ),
        )
        .unwrap();
        (rpm, rpms)
    }

    #[test]
    fn check_sonames_auto_detect_uses_the_valid_sibling_config() {
        // XDG malformed, HOME valid: the valid sibling governs.
        use crate::obs::test_support::RestoreVar;
        let dir = crate::env::temp_dir().join(format!(
            "geectl-check-sonames-valid-sibling-{}",
            std::process::id()
        ));
        let config_home = dir.join("config");
        let home = dir.join("home");
        let custom_cache = dir.join("custom-cache");
        std::fs::create_dir_all(config_home.join("geectl")).unwrap();
        std::fs::write(config_home.join("geectl").join("config.toml"), "[broken").unwrap();
        std::fs::create_dir_all(home.join(".config").join("geectl")).unwrap();
        std::fs::write(
            home.join(".config").join("geectl").join("config.toml"),
            format!(
                "[build]\ncache_dir = {:?}\n",
                custom_cache.to_str().unwrap()
            ),
        )
        .unwrap();
        let (rpm, rpms) = write_soname_fixture_rpm(&custom_cache);
        let _config_home = RestoreVar::set("XDG_CONFIG_HOME", config_home.to_str().unwrap());
        let _home = RestoreVar::set("HOME", home.to_str().unwrap());
        let (paths, source) = resolve_soname_inputs(&[], None).unwrap();
        assert_eq!(paths, vec![rpm]);
        assert_eq!(source, rpms.display().to_string());
    }

    #[test]
    fn check_sonames_auto_detect_uses_the_xdg_config_when_home_is_malformed() {
        use crate::obs::test_support::RestoreVar;
        let dir = crate::env::temp_dir().join(format!(
            "geectl-check-sonames-xdg-sibling-{}",
            std::process::id()
        ));
        let config_home = dir.join("config");
        let home = dir.join("home");
        let custom_cache = dir.join("custom-cache");
        std::fs::create_dir_all(config_home.join("geectl")).unwrap();
        std::fs::write(
            config_home.join("geectl").join("config.toml"),
            format!(
                "[build]\ncache_dir = {:?}\n",
                custom_cache.to_str().unwrap()
            ),
        )
        .unwrap();
        std::fs::create_dir_all(home.join(".config").join("geectl")).unwrap();
        std::fs::write(
            home.join(".config").join("geectl").join("config.toml"),
            "[broken",
        )
        .unwrap();
        let (rpm, rpms) = write_soname_fixture_rpm(&custom_cache);
        let _config_home = RestoreVar::set("XDG_CONFIG_HOME", config_home.to_str().unwrap());
        let _home = RestoreVar::set("HOME", home.to_str().unwrap());
        let (paths, source) = resolve_soname_inputs(&[], None).unwrap();
        assert_eq!(paths, vec![rpm]);
        assert_eq!(source, rpms.display().to_string());
    }

    #[test]
    fn check_sonames_auto_detect_falls_back_when_both_configs_are_malformed() {
        use crate::obs::test_support::RestoreVar;
        let dir = crate::env::temp_dir().join(format!(
            "geectl-check-sonames-both-malformed-{}",
            std::process::id()
        ));
        let config_home = dir.join("config");
        let cache_home = dir.join("cache");
        let home = dir.join("home");
        std::fs::create_dir_all(config_home.join("geectl")).unwrap();
        std::fs::write(config_home.join("geectl").join("config.toml"), "[broken").unwrap();
        std::fs::create_dir_all(home.join(".config").join("geectl")).unwrap();
        std::fs::write(
            home.join(".config").join("geectl").join("config.toml"),
            "[broken",
        )
        .unwrap();
        let (rpm, rpms) = write_soname_fixture_rpm(&cache_home.join("geectl"));
        let _config_home = RestoreVar::set("XDG_CONFIG_HOME", config_home.to_str().unwrap());
        let _cache_home = RestoreVar::set("XDG_CACHE_HOME", cache_home.to_str().unwrap());
        let _home = RestoreVar::set("HOME", home.to_str().unwrap());
        let (paths, source) = resolve_soname_inputs(&[], None).unwrap();
        assert_eq!(paths, vec![rpm]);
        assert_eq!(source, rpms.display().to_string());
    }

    #[test]
    fn check_sonames_run_scans_an_osc_chroot_root() {
        // An osc chroot root: a build log, RPMs under
        // home/abuild/rpmbuild/RPMS, no .build.packages tree.
        // The replaced script's `find` covered this; the port
        // must not answer "nothing could be checked".
        let dir = crate::env::temp_dir().join(format!(
            "geectl-check-sonames-osc-root-{}",
            std::process::id()
        ));
        let root = dir.join("root");
        let rpms = root
            .join("home")
            .join("abuild")
            .join("rpmbuild")
            .join("RPMS");
        std::fs::create_dir_all(&rpms).unwrap();
        std::fs::write(root.join(".build.log"), "building\n").unwrap();
        std::fs::write(
            rpms.join("libmupdf28_1.rpm"),
            crate::rpm::build_rpm(
                "libmupdf28_1",
                &["libmupdf.so.28.1()(64bit)"],
                &[
                    ("/usr/lib64/libmupdf.so.28.1.0", 0o100755, ""),
                    (
                        "/usr/lib64/libmupdf.so.28.1",
                        0o120777,
                        "libmupdf.so.28.1.0",
                    ),
                ],
            ),
        )
        .unwrap();
        let CommandOutput { payload, .. } = run_build(
            BuildCommand::CheckSonames {
                rpms: vec![],
                build_root: Some(root),
                against: vec![],
            },
            &Debug::disabled(),
            false,
            None,
        )
        .unwrap();
        assert_eq!(payload["checked"], 1);
        assert_eq!(payload["packages"][0]["name"], "libmupdf28_1");
    }

    #[test]
    fn download_all_text_names_each_file_or_nothing() {
        assert_eq!(download_all_text(&[], &[]), "no binaries");
        assert_eq!(
            download_all_text(
                &[
                    ("a.rpm".to_string(), 10, PathBuf::from("/tmp/d/a.rpm")),
                    ("b.rpm".to_string(), 20, PathBuf::from("/tmp/d/b.rpm")),
                ],
                &[]
            ),
            "downloaded a.rpm (10 bytes) to /tmp/d/a.rpm\n".to_string()
                + "downloaded b.rpm (20 bytes) to /tmp/d/b.rpm"
        );
        assert_eq!(
            download_all_text(
                &[],
                &[
                    ("a.rpm".to_string(), PathBuf::from("/tmp/d/a.rpm")),
                    ("b.rpm".to_string(), PathBuf::from("/tmp/d/b.rpm")),
                ]
            ),
            "skipped a.rpm (already exists) to /tmp/d/a.rpm\n".to_string()
                + "skipped b.rpm (already exists) to /tmp/d/b.rpm"
        );
        assert_eq!(
            download_all_text(
                &[("a.rpm".to_string(), 10, PathBuf::from("/tmp/d/a.rpm"))],
                &[("b.rpm".to_string(), PathBuf::from("/tmp/d/b.rpm"))]
            ),
            "downloaded a.rpm (10 bytes) to /tmp/d/a.rpm\n".to_string()
                + "skipped b.rpm (already exists) to /tmp/d/b.rpm"
        );
    }

    #[test]
    fn download_texts_strip_terminal_controls_from_server_names() {
        let text = download_all_text(
            &[(
                "a\u{202e}rpm".to_string(),
                10,
                PathBuf::from("/tmp/d/a.rpm"),
            )],
            &[("b\x1b[31mrpm".to_string(), PathBuf::from("/tmp/d/b.rpm"))],
        );
        assert!(!text.contains('\u{202e}'));
        assert!(!text.contains('\x1b'));
        assert!(text.contains("downloaded arpm (10 bytes)"));
        assert!(text.contains("skipped brpm (already exists)"));
    }

    #[test]
    fn validate_download_names_fails_fast_naming_the_bad_name() {
        let files = vec![
            BinaryFile {
                name: "good-1.0-1.x86_64.rpm".to_string(),
                size: Some(10),
                mtime: None,
            },
            BinaryFile {
                name: "../bad.rpm".to_string(),
                size: Some(10),
                mtime: None,
            },
        ];
        let err = validate_download_names(&files).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.context.contains("../bad.rpm"));
        assert!(validate_download_names(&files[..1]).is_ok());
    }

    #[test]
    fn total_download_size_sums_known_sizes_and_ignores_unknown() {
        let files = vec![
            BinaryFile {
                name: "a.rpm".to_string(),
                size: Some(10),
                mtime: None,
            },
            BinaryFile {
                name: "b.rpm".to_string(),
                size: None,
                mtime: None,
            },
            BinaryFile {
                name: "c.rpm".to_string(),
                size: Some(20),
                mtime: None,
            },
        ];
        assert_eq!(total_download_size(&files).unwrap(), 30);
        let overflowing = vec![
            BinaryFile {
                name: "a.rpm".to_string(),
                size: Some(u64::MAX),
                mtime: None,
            },
            BinaryFile {
                name: "b.rpm".to_string(),
                size: Some(1),
                mtime: None,
            },
        ];
        assert!(total_download_size(&overflowing).is_err());
    }

    #[test]
    fn partition_downloads_skips_what_exists_and_keeps_the_rest() {
        let dir = crate::env::temp_dir().join(format!(
            "geectl-cli-build-test-{}-partition",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let canonical = std::fs::canonicalize(&dir).unwrap();
        std::fs::write(dir.join("_buildenv"), b"planted").unwrap();
        let files = vec![
            BinaryFile {
                name: "_buildenv".to_string(),
                size: Some(9),
                mtime: None,
            },
            BinaryFile {
                name: "a-1.0-1.x86_64.rpm".to_string(),
                size: Some(10),
                mtime: None,
            },
        ];
        let (to_download, skipped) = partition_downloads(&files, &dir, &canonical).unwrap();
        assert_eq!(skipped.len(), 1);
        assert_eq!(skipped[0].0, "_buildenv");
        assert_eq!(to_download.len(), 1);
        assert_eq!(to_download[0].0.name, "a-1.0-1.x86_64.rpm");
        // A dangling symlink counts as existing: it is skipped,
        // never followed and never deleted.
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("/nonexistent-target-xyz", dir.join("link.rpm")).unwrap();
            let files = vec![BinaryFile {
                name: "link.rpm".to_string(),
                size: Some(10),
                mtime: None,
            }];
            let (to_download, skipped) = partition_downloads(&files, &dir, &canonical).unwrap();
            assert!(to_download.is_empty());
            assert_eq!(skipped.len(), 1);
            assert_eq!(skipped[0].0, "link.rpm");
        }
        // An unsafe name fails the partition with nothing split.
        let bad = vec![BinaryFile {
            name: "../bad.rpm".to_string(),
            size: Some(10),
            mtime: None,
        }];
        assert!(partition_downloads(&bad, &dir, &canonical).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn recheck_skipped_returns_what_vanished_since_partition() {
        let dir = crate::env::temp_dir().join(format!(
            "geectl-cli-build-test-{}-recheck",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let canonical = std::fs::canonicalize(&dir).unwrap();
        std::fs::write(dir.join("kept.rpm"), b"kept").unwrap();
        std::fs::write(dir.join("gone.rpm"), b"gone").unwrap();
        let files = vec![
            BinaryFile {
                name: "kept.rpm".to_string(),
                size: Some(4),
                mtime: None,
            },
            BinaryFile {
                name: "gone.rpm".to_string(),
                size: Some(4),
                mtime: None,
            },
        ];
        let (_, mut skipped) = partition_downloads(&files, &dir, &canonical).unwrap();
        assert_eq!(skipped.len(), 2);
        std::fs::remove_file(dir.join("gone.rpm")).unwrap();
        let missing = recheck_skipped(&files, &mut skipped);
        assert_eq!(skipped.len(), 1);
        assert_eq!(skipped[0].0, "kept.rpm");
        assert_eq!(missing.len(), 1);
        assert_eq!(missing[0].0.name, "gone.rpm");
        assert_eq!(missing[0].1, dir.join("gone.rpm"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn download_one_file_removes_only_what_this_run_created() {
        let dir = crate::env::temp_dir().join(format!(
            "geectl-cli-build-test-{}-one-file",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        // A successful download keeps its file.
        let dest = dir.join("ok.rpm");
        let size = download_one_file(
            |d| {
                std::fs::write(d, b"bytes").unwrap();
                Ok(5)
            },
            &dest,
        )
        .unwrap();
        assert_eq!(size, 5);
        assert!(dest.exists());
        // A failure after this run created the file removes it.
        let dest = dir.join("partial.rpm");
        let err = download_one_file(
            |d| {
                std::fs::write(d, b"part").unwrap();
                Err(GeectlError::new(ErrorKind::NetworkError, "down"))
            },
            &dest,
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NetworkError);
        assert!(!dest.exists());
        // A failure with a pre-existing file keeps it.
        let dest = dir.join("kept.rpm");
        std::fs::write(&dest, b"good").unwrap();
        let err = download_one_file(
            |_| Err(GeectlError::new(ErrorKind::NetworkError, "down")),
            &dest,
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NetworkError);
        assert_eq!(std::fs::read(&dest).unwrap(), b"good");
        // A failure with no file at all is an error, not a panic.
        let dest = dir.join("absent.rpm");
        assert!(
            download_one_file(|_| Err(GeectlError::new(ErrorKind::Timeout, "slow")), &dest)
                .is_err()
        );
        assert!(!dest.exists());
        // A failure with a dangling pre-planted symlink keeps the
        // link: it pre-existed, even though its target never did.
        #[cfg(unix)]
        {
            let dest = dir.join("dangling.rpm");
            std::os::unix::fs::symlink("/nonexistent-target-xyz", &dest).unwrap();
            let err = download_one_file(
                |_| Err(GeectlError::new(ErrorKind::NetworkError, "down")),
                &dest,
            )
            .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::NetworkError);
            assert!(dest.symlink_metadata().is_ok());
        }
        // An AlreadyExists failure never removes: the exclusive
        // create refused, so this run created nothing — a file a
        // concurrent run created after the existence check is the
        // other run's, and deleting it would turn its win into a
        // false skip.
        let dest = dir.join("winner.rpm");
        let err = download_one_file(
            |d| {
                std::fs::write(d, b"winner").unwrap();
                Err(GeectlError::new(ErrorKind::AlreadyExists, "exists"))
            },
            &dest,
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read(&dest).unwrap(), b"winner");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn download_all_text_keeps_u64_sizes() {
        assert_eq!(
            download_all_text(
                &[(
                    "big.rpm".to_string(),
                    5_000_000_000,
                    PathBuf::from("/tmp/d/big.rpm")
                )],
                &[]
            ),
            "downloaded big.rpm (5000000000 bytes) to /tmp/d/big.rpm"
        );
    }

    /// The agreement test for the single-object renderers: every id,
    /// name, and revision the JSON payload carries appears in the
    /// text rendering.
    #[test]
    fn single_object_texts_carry_every_field() {
        let job = Some(JobStatus {
            code: "building".to_string(),
            result: Some("succeeded".to_string()),
            details: Some("compiling foo".to_string()),
            starttime: Some(1_700_000_000),
            endtime: Some(1_700_000_120),
            lastduration: Some(42),
            workerid: Some("worker:1".to_string()),
            hostarch: Some("aarch64".to_string()),
            uri: Some("https://api.example/build/jobs/1".to_string()),
            arch: Some("x86_64".to_string()),
            job: Some("job-1".to_string()),
            jobid: Some("jobid-1".to_string()),
            attempt: Some(1),
        });
        let text = render_job_status_text(&job);
        // The expected lines come from the payload itself, not from
        // literals repeated from the rendering code, so a payload
        // field the text drops fails here. Host arch and arch differ,
        // so a label swap fails too.
        let job_payload = job_status_payload("p", "k", "r", "a", &job)["job"].clone();
        for field in [
            "code", "result", "details", "workerid", "hostarch", "uri", "arch", "job", "jobid",
        ] {
            let value = job_payload[field].as_str().expect("field is a string");
            assert!(
                text.contains(&format!("{field}: {value}")),
                "job status text misses {field}: {value}:\n{text}"
            );
        }
        for field in ["starttime", "endtime", "lastduration", "attempt"] {
            let value = job_payload[field].as_u64().expect("field is a number");
            assert!(
                text.contains(&format!("{field}: {value}")),
                "job status text misses {field}: {value}:\n{text}"
            );
        }

        let info = BuildInfo {
            error: Some("unresolvable: DOES-NOT-EXIST".to_string()),
            bdeps: vec![
                BuildDep {
                    name: "gcc".to_string(),
                    project: Some("openSUSE:Factory".to_string()),
                    repository: None,
                    package: None,
                    binary: None,
                    version: None,
                    release: None,
                    arch: None,
                    epoch: None,
                    hdrmd5: None,
                    preinstall: false,
                    vminstall: false,
                    runscripts: false,
                    noinstall: false,
                    repoarch: None,
                    installonly: false,
                    sysroot: false,
                },
                BuildDep {
                    name: "make".to_string(),
                    project: None,
                    repository: None,
                    package: None,
                    binary: None,
                    version: None,
                    release: None,
                    arch: None,
                    epoch: None,
                    hdrmd5: None,
                    preinstall: false,
                    vminstall: false,
                    runscripts: false,
                    noinstall: false,
                    repoarch: None,
                    installonly: false,
                    sysroot: false,
                },
            ],
            preinstall_image: None,
            urls: std::collections::HashMap::new(),
            skipped_paths: 0,
        };
        let text = render_buildinfo_text(&info);
        let info_payload = buildinfo_payload("p", "k", "r", "a", None, &info);
        assert!(
            text.contains(&format!(
                "error: {}",
                info_payload["error"].as_str().expect("error is a string")
            )),
            "buildinfo text misses the error:\n{text}"
        );
        let bdeps = info_payload["bdeps"].as_array().expect("bdeps is an array");
        let projects = info_payload["bdep_projects"]
            .as_array()
            .expect("bdep_projects is an array");
        assert_eq!(
            bdeps.len(),
            projects.len(),
            "bdeps and bdep_projects stay aligned by index"
        );
        for (dep, project) in bdeps.iter().zip(projects) {
            let name = dep.as_str().expect("dep name is a string");
            assert!(
                text.contains(name),
                "buildinfo text misses dep {name}:\n{text}"
            );
            if let Some(project) = project.as_str() {
                assert!(
                    text.contains(project),
                    "buildinfo text misses dep project {project}:\n{text}"
                );
            }
        }

        let entries = vec![BuildHistoryEntry {
            rev: "1".to_string(),
            srcmd5: "deadbeef".to_string(),
            versrel: "1.0-1".to_string(),
            bcnt: 2,
            time: 1_700_000_000,
            duration: Some(120),
        }];
        assert_eq!(
            render_build_history_text(&entries).expect("table renders"),
            "REV SRCMD5   VERSREL BCNT TIME       DURATION\n1   deadbeef 1.0-1   2    1700000000 120"
        );
    }

    #[test]
    fn project_health_payload_and_text_carry_unknown_ages() {
        use crate::obs::ProjectHealthRow;
        let health = ProjectHealth {
            project: "home:test".to_string(),
            state: Some("abc".to_string()),
            total: 3,
            offset: 0,
            limit: 1,
            next_offset: Some(1),
            now_unix: 1_700_100_000,
            rows: vec![ProjectHealthRow {
                package: "zeta".to_string(),
                repository: "standard".to_string(),
                arch: "x86_64".to_string(),
                code: "unresolvable".to_string(),
                details: Some("nothing provides libnope".to_string()),
                cell_code: "published".to_string(),
                cell_dirty: true,
                last_job_code: None,
                last_job_endtime: None,
                last_job_age_secs: None,
                source_rev: Some(7),
                source_time: Some(1_700_050_000),
                source_age_secs: Some(50_000),
            }],
        };
        let payload = project_health_payload(&health);
        assert_eq!(payload["total"], json!(3));
        assert_eq!(payload["next_offset"], json!(1));
        assert_eq!(payload["rows"][0]["last_job_age_secs"], Value::Null);
        assert_eq!(payload["rows"][0]["source_age_secs"], json!(50_000));
        let text = render_project_health_text(&health).expect("table renders");
        assert!(
            text.contains("unresolvable (nothing provides libnope) (dirty)"),
            "{text}"
        );
        assert!(
            text.contains("1 of 3 broken/unresolvable rows (offset 0)"),
            "{text}"
        );
        assert!(text.contains("next_offset: 1"), "{text}");
    }

    #[test]
    fn project_health_empty_page_text_does_not_claim_healthy() {
        // An empty page past the end (offset > total) still has
        // broken/unresolvable rows behind it: the text must not
        // say there are none. Only a true total 0 reads healthy.
        let page = |total: usize, offset: usize| ProjectHealth {
            project: "home:test".to_string(),
            state: None,
            total,
            offset,
            limit: 100,
            next_offset: None,
            now_unix: 1_700_100_000,
            rows: vec![],
        };
        assert_eq!(
            render_project_health_text(&page(3, 5)).expect("renders"),
            "0 of 3 broken/unresolvable rows (offset 5)"
        );
        assert_eq!(
            render_project_health_text(&page(0, 0)).expect("renders"),
            "no broken or unresolvable packages (0 total)"
        );
    }

    #[test]
    fn results_empty() {
        let empty = BuildResults {
            state: None,
            results: vec![],
        };
        assert_eq!(
            render_results_text(&empty).expect("table renders"),
            "no results"
        );
        assert_eq!(results_payload(&empty)["results"], json!([]));
    }

    #[test]
    fn results_cell_without_packages() {
        let results = BuildResults {
            state: None,
            results: vec![BuildResult {
                project: "openSUSE:Factory".to_string(),
                repository: "standard".to_string(),
                arch: "x86_64".to_string(),
                code: "broken".to_string(),
                state: "broken".to_string(),
                dirty: false,
                details: Some("no such repository".to_string()),
                statuses: vec![],
            }],
        };
        let text = render_results_text(&results).expect("table renders");
        assert!(text.contains("broken (no such repository)"));
        assert!(text.contains("1 broken"));
    }

    #[test]
    fn results_dirty_cell_marks_its_rows() {
        let mut results = results_fixture();
        results.results[0].dirty = true;
        let text = render_results_text(&results).expect("table renders");
        assert!(text.contains("succeeded (dirty)"));
        assert!(text.contains("failed (missing foo) (dirty)"));
    }

    #[test]
    fn results_cell_details_render_with_statuses() {
        let mut results = results_fixture();
        results.results[0].details = Some("repository is broken".to_string());
        let text = render_results_text(&results).expect("table renders");
        assert!(text.contains("standard x86_64: repository is broken"));
    }

    #[test]
    fn results_text_marks_stripped_terminal_controls_in_details() {
        // Cell-level detail text (in the code cell and in the note
        // line) and package-level detail text reach the terminal
        // through the results render: escape sequences, bells, and
        // bidirectional marks are stripped, leaving a marker where
        // characters were removed.
        let mut results = results_fixture();
        results.results[0].details = Some("repo\u{1b}[2J broken".to_string());
        results.results[0].statuses[0].details = Some("miss\u{7}ing foo\u{202e}".to_string());
        let text = render_results_text(&results).expect("table renders");
        assert!(!text.contains('\u{1b}'), "text: {text}");
        assert!(!text.contains('\u{7}'), "text: {text}");
        assert!(!text.contains('\u{202e}'), "text: {text}");
        assert!(
            text.contains("standard x86_64: repo… broken"),
            "text: {text}"
        );
        assert!(text.contains("succeeded (miss…ing foo…)"), "text: {text}");
    }

    #[test]
    fn workers_empty_and_list() {
        assert_eq!(
            render_workers_text(&[]).expect("table renders"),
            "no workers"
        );
        let text = render_workers_text(&["worker:1".to_string(), "worker:2".to_string()])
            .expect("table renders");
        assert!(text.contains("WORKER"));
        assert!(text.contains("worker:1"));
        assert!(text.contains("worker:2"));
    }

    #[test]
    fn job_status_none() {
        assert_eq!(render_job_status_text(&None), "no job running");
        let payload = job_status_payload("p", "k", "r", "a", &None);
        assert!(payload["job"].is_null());
    }

    #[test]
    fn job_status_some() {
        let job = Some(JobStatus {
            code: "building".to_string(),
            result: None,
            details: None,
            starttime: Some(1_700_000_000),
            endtime: None,
            lastduration: Some(42),
            workerid: Some("worker:1".to_string()),
            hostarch: Some("x86_64".to_string()),
            uri: None,
            arch: Some("x86_64".to_string()),
            job: Some("job-1".to_string()),
            jobid: None,
            attempt: Some(1),
        });
        let text = render_job_status_text(&job);
        assert!(text.contains("code: building"));
        assert!(text.contains("workerid: worker:1"));
        assert!(text.contains("starttime: 1700000000"));
        assert!(!text.contains("endtime"));
        assert_eq!(
            job_status_payload("p", "k", "r", "a", &job)["job"]["code"],
            "building"
        );
    }

    #[test]
    fn job_status_text_marks_stripped_terminal_controls_in_details() {
        // Job detail text is server-authored free text and reaches
        // the terminal through the job status render: escape
        // sequences, bells, and bidirectional marks are stripped,
        // leaving a marker where characters were removed.
        let job = Some(JobStatus {
            code: "building".to_string(),
            result: None,
            details: Some("build\u{1b}[2Jing\u{7}".to_string()),
            starttime: None,
            endtime: None,
            lastduration: None,
            workerid: None,
            hostarch: None,
            uri: None,
            arch: None,
            job: None,
            jobid: None,
            attempt: None,
        });
        let text = render_job_status_text(&job);
        assert!(!text.contains('\u{1b}'), "text: {text}");
        assert!(!text.contains('\u{7}'), "text: {text}");
        assert!(text.contains("details: build…ing…"), "text: {text}");
    }

    #[test]
    fn buildinfo_error_and_clean() {
        let blocked = BuildInfo {
            error: Some("unresolvable: DOES-NOT-EXIST".to_string()),
            bdeps: vec![],
            preinstall_image: None,
            urls: std::collections::HashMap::new(),
            skipped_paths: 0,
        };
        assert!(render_buildinfo_text(&blocked).contains("error: unresolvable: DOES-NOT-EXIST"));
        assert_eq!(
            buildinfo_payload("p", "k", "r", "a", None, &blocked)["error"],
            "unresolvable: DOES-NOT-EXIST"
        );
        let clean = BuildInfo {
            error: None,
            bdeps: vec![
                BuildDep {
                    name: "gcc".to_string(),
                    project: Some("openSUSE:Factory".to_string()),
                    repository: None,
                    package: None,
                    binary: None,
                    version: None,
                    release: None,
                    arch: None,
                    epoch: None,
                    hdrmd5: None,
                    preinstall: false,
                    vminstall: false,
                    runscripts: false,
                    noinstall: false,
                    repoarch: None,
                    installonly: false,
                    sysroot: false,
                },
                BuildDep {
                    name: "make".to_string(),
                    project: None,
                    repository: None,
                    package: None,
                    binary: None,
                    version: None,
                    release: None,
                    arch: None,
                    epoch: None,
                    hdrmd5: None,
                    preinstall: false,
                    vminstall: false,
                    runscripts: false,
                    noinstall: false,
                    repoarch: None,
                    installonly: false,
                    sysroot: false,
                },
            ],
            preinstall_image: None,
            urls: std::collections::HashMap::new(),
            skipped_paths: 0,
        };
        let text = render_buildinfo_text(&clean);
        assert!(text.contains("no blocking error"));
        assert!(text.contains("gcc (openSUSE:Factory)"));
        assert!(text.contains("make"));
        // A dep without a project renders bare, and its payload
        // project is null: the server did not resolve it to a binary.
        // `bdeps` stays strings; the projects ride the parallel
        // `bdep_projects` array, aligned by index.
        let payload = buildinfo_payload("p", "k", "r", "a", None, &clean);
        assert_eq!(payload["bdeps"][0], "gcc");
        assert_eq!(payload["bdeps"][1], "make");
        assert_eq!(payload["bdep_projects"][0], "openSUSE:Factory");
        assert!(payload["bdep_projects"][1].is_null());
    }

    #[test]
    fn buildinfo_renders_error_with_stripped_terminal_controls_marked() {
        // The error is server text, and the render is the terminal
        // boundary: escape sequences, carriage returns, bells, and
        // bidirectional marks are stripped, leaving a marker where
        // characters were removed, while the error's own newlines
        // survive.
        let blocked = BuildInfo {
            error: Some("bad\u{1b}[2Jline\rwith\u{7}bell\nand\u{202e}bidi".to_string()),
            bdeps: vec![],
            preinstall_image: None,
            urls: std::collections::HashMap::new(),
            skipped_paths: 0,
        };
        assert_eq!(
            render_buildinfo_text(&blocked),
            "error: bad…line…with…bell\nand…bidi\nno dependencies"
        );
    }

    #[test]
    fn build_history_empty_and_entry() {
        assert_eq!(
            render_build_history_text(&[]).expect("table renders"),
            "no builds"
        );
        let entries = vec![BuildHistoryEntry {
            rev: "1".to_string(),
            srcmd5: "deadbeef".to_string(),
            versrel: "1.0-1".to_string(),
            bcnt: 2,
            time: 1_700_000_000,
            duration: Some(120),
        }];
        let text = render_build_history_text(&entries).expect("table renders");
        assert!(text.contains("1.0-1"));
        assert!(text.contains("deadbeef"));
        assert_eq!(
            history_payload("p", "k", "r", "a", &entries)["entries"][0]["bcnt"],
            2
        );
    }

    #[test]
    fn job_history_empty_and_entry() {
        assert_eq!(
            render_job_history_text(&[]).expect("table renders"),
            "no jobs"
        );
        let entries = vec![JobHistoryEntry {
            repository: Some("standard".to_string()),
            arch: Some("x86_64".to_string()),
            package: "foo".to_string(),
            rev: Some("42".to_string()),
            srcmd5: Some("deadbeef".to_string()),
            versrel: Some("1.0-1".to_string()),
            bcnt: Some(1),
            readytime: Some(1_700_000_000),
            starttime: Some(1_700_000_050),
            endtime: Some(1_700_000_100),
            code: "succeeded".to_string(),
            uri: Some("https://worker.example/job-1".to_string()),
            workerid: Some("worker:1".to_string()),
            hostarch: Some("aarch64".to_string()),
            reason: Some("source change".to_string()),
            verifymd5: Some("abcdef".to_string()),
        }];
        let text = render_job_history_text(&entries).expect("table renders");
        let header = text.lines().next().unwrap();
        assert!(header.contains("REV"));
        assert!(header.contains("SRCMD5"));
        assert!(header.contains("BCNT"));
        // Documented omission: the worker and
        // verification detail is payload-only — the fixture entry
        // carries all five dropped fields.
        assert!(!text.contains("worker:1"));
        assert!(!text.contains("1700000050"));
        assert!(!text.contains("https://worker.example/job-1"));
        assert!(!text.contains("aarch64"));
        assert!(!text.contains("abcdef"));
        let row = text.lines().find(|line| line.contains("foo")).unwrap();
        assert!(row.contains("succeeded"));
        assert!(row.contains("source change"));
        assert!(row.contains("42"));
        assert!(row.contains("deadbeef"));
        assert!(row.contains("1.0-1"));
        assert_eq!(
            job_history_payload("p", "r", "a", &entries)["entries"][0]["package"],
            "foo"
        );
        assert_eq!(
            job_history_payload("p", "r", "a", &entries)["entries"][0]["reason"],
            "source change"
        );
        assert_eq!(
            job_history_payload("p", "r", "a", &entries)["entries"][0]["bcnt"],
            1
        );
    }

    #[test]
    fn binaries_empty_and_sized() {
        assert_eq!(
            render_binaries_text(&[]).expect("table renders"),
            "no binaries"
        );
        let files = vec![
            BinaryFile {
                name: "foo-1.0-1.x86_64.rpm".to_string(),
                size: Some(1234),
                mtime: Some(1_700_000_000),
            },
            BinaryFile {
                name: "size-only.rpm".to_string(),
                size: Some(99),
                mtime: None,
            },
            BinaryFile {
                name: "mtime-only.rpm".to_string(),
                size: None,
                mtime: Some(1_700_000_001),
            },
            BinaryFile {
                name: "_buildenv".to_string(),
                size: None,
                mtime: None,
            },
        ];
        let text = render_binaries_text(&files).expect("table renders");
        let header = text.lines().next().unwrap();
        assert!(header.contains("NAME"));
        assert!(header.contains("SIZE"));
        assert!(header.contains("MTIME"));
        let fields = |name: &str| -> Vec<&str> {
            text.lines()
                .find(|line| line.contains(name))
                .unwrap()
                .split_whitespace()
                .collect()
        };
        assert_eq!(
            fields("foo-1.0-1.x86_64.rpm"),
            ["foo-1.0-1.x86_64.rpm", "1234", "1700000000"]
        );
        assert_eq!(fields("size-only.rpm"), ["size-only.rpm", "99", "-"]);
        assert_eq!(
            fields("mtime-only.rpm"),
            ["mtime-only.rpm", "-", "1700000001"]
        );
        assert_eq!(fields("_buildenv"), ["_buildenv", "-", "-"]);
        assert_eq!(
            binaries_payload("p", "r", "a", &files)["files"][0]["size"],
            1234
        );
        assert_eq!(
            binaries_payload("p", "r", "a", &files)["files"][0]["mtime"],
            1_700_000_000
        );
    }

    #[test]
    fn check_disk_space_probes_and_leaves_nothing_behind() {
        let dir = crate::env::temp_dir()
            .join(format!("geectl-cli-build-test-{}-disk", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        assert!(check_disk_space(&dir, 0).is_ok());
        assert!(check_disk_space(&dir, 1024).is_ok());
        assert_eq!(
            std::fs::read_dir(&dir).unwrap().count(),
            0,
            "the probe file is removed after the check"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn check_disk_space_removes_a_stale_probe_and_still_checks() {
        let dir = crate::env::temp_dir().join(format!(
            "geectl-cli-build-test-{}-disk-stale",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let probe = dir.join(format!(".geectl-disk-probe-{}", std::process::id()));
        std::fs::write(&probe, b"leftover").unwrap();
        assert!(check_disk_space(&dir, 1024).is_ok());
        assert_eq!(
            std::fs::read_dir(&dir).unwrap().count(),
            0,
            "the stale probe is removed and the new probe after the check"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn check_disk_space_ignores_an_unusable_directory() {
        let dir = crate::env::temp_dir().join(format!(
            "geectl-cli-build-test-{}-disk-ro",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o555)).unwrap();
        }
        assert!(check_disk_space(&dir, 1024).is_ok());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    fn fileinfo_fixture() -> FileInfo {
        FileInfo {
            filename: "foo-1.0-1.x86_64.rpm".to_string(),
            name: Some("foo".to_string()),
            epoch: None,
            version: Some("1.0".to_string()),
            release: Some("1".to_string()),
            arch: Some("x86_64".to_string()),
            source: None,
            summary: Some("A foo".to_string()),
            description: None,
            disturl: None,
            size: Some(1234),
            mtime: None,
            provides: vec!["foo = 1.0".to_string()],
            requires: vec!["libc.so.6()(64bit)".to_string()],
            prerequires: vec![],
            conflicts: vec![],
            obsoletes: vec![],
            recommends: vec![],
            supplements: vec![],
            suggests: vec![],
            enhances: vec![],
            provides_ext: vec![ExtDependency {
                dep: "foo = 1.0".to_string(),
                provided_by: vec![],
                required_by: vec![ProvidedBy {
                    name: "bar".to_string(),
                    epoch: None,
                    version: Some("2.0".to_string()),
                    release: None,
                    arch: None,
                    project: None,
                    repository: None,
                }],
            }],
            requires_ext: vec![ExtDependency {
                dep: "libc.so.6()(64bit)".to_string(),
                provided_by: vec![ProvidedBy {
                    name: "glibc".to_string(),
                    epoch: None,
                    version: None,
                    release: None,
                    arch: None,
                    project: None,
                    repository: None,
                }],
                required_by: vec![],
            }],
            recommends_ext: vec![],
            filelist: vec![],
            supplements_ext: vec![ExtDependency {
                dep: "foo-base".to_string(),
                provided_by: vec![],
                required_by: vec![ProvidedBy {
                    name: "bar".to_string(),
                    epoch: Some(1),
                    version: Some("2.0".to_string()),
                    release: Some("1".to_string()),
                    arch: Some("aarch64".to_string()),
                    project: Some("home:alice".to_string()),
                    repository: Some("myrepo".to_string()),
                }],
            }],
        }
    }

    #[test]
    fn fileinfo_text_and_payload() {
        let info = fileinfo_fixture();
        let text = render_fileinfo_text(&info);
        assert!(text.contains("file: foo-1.0-1.x86_64.rpm"));
        assert!(text.contains("summary: A foo"));
        assert!(text.contains("provides:"));
        assert!(text.contains("foo = 1.0 (required by: bar 2.0)"));
        assert!(text.contains("libc.so.6()(64bit) (provided by: glibc)"));
        assert!(text.contains("foo-base (required by: bar 2.0-1)"));
        // Documented omission: a resolved package's
        // epoch, arch, project, and repository are payload-only —
        // the fixture's supplements_ext bar carries epoch 1, arch
        // aarch64, project home:alice, repository myrepo, and none
        // of those values may appear in the text.
        assert!(!text.contains("epoch"));
        assert!(!text.contains("aarch64"));
        assert!(!text.contains("home:alice"));
        assert!(!text.contains("myrepo"));
        let payload = fileinfo_payload("p", "k", "r", "a", &info);
        assert_eq!(payload["name"], "foo");
        assert_eq!(payload["provides_ext"][0]["required_by"][0]["name"], "bar");
        assert_eq!(
            payload["requires_ext"][0]["provided_by"][0]["name"],
            "glibc"
        );
        assert_eq!(
            payload["supplements_ext"][0]["required_by"][0]["release"],
            "1"
        );
    }

    #[test]
    fn fileinfo_text_marks_stripped_terminal_controls_in_summary_and_description() {
        // The summary and description are RPM author text and reach
        // the terminal through the fileinfo render: escape sequences,
        // carriage returns, bells, and bidirectional marks are
        // stripped, leaving a marker where characters were removed,
        // while newlines survive.
        let mut info = fileinfo_fixture();
        info.summary = Some("A\u{1b}[2J foo".to_string());
        info.description = Some("Does\rfoo\u{7}.\nMore\u{202e} text".to_string());
        let text = render_fileinfo_text(&info);
        assert!(!text.contains('\u{1b}'), "text: {text}");
        assert!(!text.contains('\r'), "text: {text}");
        assert!(!text.contains('\u{7}'), "text: {text}");
        assert!(!text.contains('\u{202e}'), "text: {text}");
        assert!(text.contains("summary: A… foo"), "text: {text}");
        assert!(
            text.contains("description: Does…foo….\nMore… text"),
            "text: {text}"
        );
    }

    #[test]
    fn deps_forward_reverse_and_empty() {
        let packages = vec![PackageDeps {
            name: "foo".to_string(),
            source: Some("foo".to_string()),
            dependencies: vec!["bar".to_string(), "baz".to_string()],
            subpackages: vec!["foo-devel".to_string()],
        }];
        let text = render_deps_text(&packages, false);
        assert!(text.contains("foo"));
        assert!(text.contains("depends on: bar, baz"));
        assert!(text.contains("subpackages: foo-devel"));
        let reverse = render_deps_text(&packages, true);
        assert!(reverse.contains("depended on by: bar, baz"));
        assert_eq!(render_deps_text(&[], false), "no dependencies");
        assert_eq!(render_deps_text(&[], true), "no dependents");
        let substring = render_whatdependson_substring_text(&packages);
        assert!(substring.contains("depends on: bar, baz"));
        assert_eq!(render_whatdependson_substring_text(&[]), "no consumers");
        assert_eq!(
            deps_payload("p", "r", "a", &packages)["packages"][0]["name"],
            "foo"
        );
    }

    #[test]
    fn repositories_empty_and_entry() {
        assert_eq!(render_repositories_text(&[]), "no repositories");
        let repos = vec![Repository {
            name: "standard".to_string(),
            arch: vec!["x86_64".to_string(), "aarch64".to_string()],
            paths: vec![("openSUSE:Factory".to_string(), "standard".to_string())],
            rebuild: None,
            block: None,
            linkedbuild: None,
            downloads: vec![],
            release_targets: vec![],
            hostsystem: vec![],
        }];
        let text = render_repositories_text(&repos);
        assert!(text.contains("standard (x86_64, aarch64)"));
        assert!(text.contains("path: openSUSE:Factory/standard"));
        assert_eq!(
            repositories_payload("p", &repos)["repositories"][0]["name"],
            "standard"
        );
    }

    fn parse_build(args: &[&str]) -> BuildCommand {
        let mut full = vec!["build"];
        full.extend_from_slice(args);
        let matches = build_command().try_get_matches_from(full).unwrap();
        BuildCommand::from_arg_matches(&matches).unwrap()
    }

    #[test]
    fn clap_results_with_filters() {
        match parse_build(&[
            "results",
            "openSUSE:Factory",
            "--package",
            "foo",
            "--code",
            "failed",
            "--oldstate",
            "abc123",
        ]) {
            BuildCommand::Results {
                project,
                query,
                oldstate,
                all_instances,
            } => {
                assert_eq!(project, "openSUSE:Factory");
                assert_eq!(query.package.as_deref(), Some("foo"));
                assert_eq!(query.code.as_deref(), Some("failed"));
                assert_eq!(oldstate.as_deref(), Some("abc123"));
                assert!(!all_instances);
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn clap_results_all_instances() {
        match parse_build(&["results", "openSUSE:Factory", "--all-instances"]) {
            BuildCommand::Results {
                project,
                all_instances,
                ..
            } => {
                assert_eq!(project, "openSUSE:Factory");
                assert!(all_instances);
            }
            other => panic!("unexpected: {other:?}"),
        }
        // `--oldstate` is per instance, so the merged read refuses
        // it as a parse error, not a silent ignore.
        let matches = build_command().try_get_matches_from([
            "build",
            "results",
            "openSUSE:Factory",
            "--all-instances",
            "--oldstate",
            "abc123",
        ]);
        assert!(matches.is_err());
    }

    #[test]
    fn clap_wait_for_results_rejects_oldstate() {
        // `wait-for-results` polls plainly; the library strips a
        // caller-set `oldstate` there, so the flag is not offered and
        // clap rejects it instead of silently ignoring it.
        let matches = build_command().try_get_matches_from([
            "build",
            "wait-for-results",
            "openSUSE:Factory",
            "--deadline-secs",
            "30",
            "--oldstate",
            "abc123",
        ]);
        assert!(matches.is_err());
    }

    #[test]
    fn clap_verdict_defaults() {
        match parse_build(&["verdict", "home:foo", "testpkg"]) {
            BuildCommand::Verdict {
                project,
                package,
                repo,
                arch,
                repos,
                arches,
                all,
                require_all,
                target,
                deadline_secs,
                event_bus,
            } => {
                assert_eq!(project, "home:foo");
                assert_eq!(package, "testpkg");
                assert_eq!(repo, None);
                assert_eq!(arch, None);
                assert_eq!(repos, None);
                assert_eq!(arches, None);
                assert!(!all);
                assert!(!require_all);
                assert_eq!(target, None);
                assert_eq!(deadline_secs, 80);
                assert!(!event_bus);
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn clap_verdict_require_all() {
        match parse_build(&["verdict", "home:foo", "testpkg", "--require-all"]) {
            BuildCommand::Verdict { require_all, .. } => {
                assert!(require_all);
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn clap_verdict_with_scope_flags() {
        match parse_build(&[
            "verdict",
            "home:foo",
            "testpkg",
            "--repo",
            "openSUSE_Factory",
            "--arch",
            "x86_64",
            "--deadline-secs",
            "30",
            "--event-bus",
        ]) {
            BuildCommand::Verdict {
                repo,
                arch,
                deadline_secs,
                event_bus,
                ..
            } => {
                assert_eq!(repo.as_deref(), Some("openSUSE_Factory"));
                assert_eq!(arch.as_deref(), Some("x86_64"));
                assert_eq!(deadline_secs, 30);
                assert!(event_bus);
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn clap_verdict_rejects_conflicting_scope() {
        for args in [
            vec!["verdict", "p", "k", "--repo", "r", "--repos", ".*"],
            vec!["verdict", "p", "k", "--all", "--repo", "r"],
            vec!["verdict", "p", "k", "--arch", "a", "--arches", ".*"],
        ] {
            let matches =
                build_command().try_get_matches_from(std::iter::once("build").chain(args));
            assert!(matches.is_err());
        }
    }

    #[test]
    fn verdict_scope_rejects_a_bad_regex() {
        let err = verdict_scope(
            None,
            None,
            Some("[".to_string()),
            None,
            false,
            None,
            "testpkg",
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
    }

    #[test]
    fn verdict_scope_target_factory_drops_leap() {
        let scope = verdict_scope(
            None,
            None,
            None,
            None,
            false,
            Some("openSUSE:Factory".to_string()),
            "testpkg",
        )
        .unwrap();
        assert!(!scope.leap);
        // A Factory staging target drops Leap too: only its first
        // segment names the target project.
        let scope = verdict_scope(
            None,
            None,
            None,
            None,
            false,
            Some("openSUSE:Factory:Staging:A".to_string()),
            "testpkg",
        )
        .unwrap();
        assert!(!scope.leap);
        let scope = verdict_scope(
            None,
            None,
            None,
            None,
            false,
            Some("openSUSE:Leap:16.0".to_string()),
            "testpkg",
        )
        .unwrap();
        assert!(scope.leap);
    }

    #[test]
    fn verdict_scope_target_parses_project_and_package() {
        // PROJECT alone defaults the package to the judged one.
        let scope = verdict_scope(
            None,
            None,
            None,
            None,
            false,
            Some("openSUSE:Factory".to_string()),
            "testpkg",
        )
        .unwrap();
        assert_eq!(
            scope.target,
            Some(("openSUSE:Factory".to_string(), "testpkg".to_string()))
        );
        // PROJECT/PACKAGE names the package explicitly.
        let scope = verdict_scope(
            None,
            None,
            None,
            None,
            false,
            Some("openSUSE:Factory/otherpkg".to_string()),
            "testpkg",
        )
        .unwrap();
        assert_eq!(
            scope.target,
            Some(("openSUSE:Factory".to_string(), "otherpkg".to_string()))
        );
        // No target: no reference.
        let scope = verdict_scope(None, None, None, None, false, None, "testpkg").unwrap();
        assert_eq!(scope.target, None);
    }

    #[test]
    fn verdict_scope_target_rejects_bad_names() {
        // An empty project, an empty package, and a second `/`
        // are all invalid target shapes.
        for target in [
            "/testpkg",
            "openSUSE:Factory/",
            "openSUSE:Factory/a/b",
            "openSUSE:Factory/a?b",
        ] {
            let err = verdict_scope(
                None,
                None,
                None,
                None,
                false,
                Some(target.to_string()),
                "testpkg",
            )
            .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidInput, "target: {target}");
        }
    }

    #[test]
    fn verdict_payload_carries_the_verdict_and_cells() {
        let outcome = VerdictOutcome::green(
            "home:foo/testpkg sources 0123456789ab",
            vec!["openSUSE_Factory/x86_64".to_string()],
            vec![(
                "building".to_string(),
                "openSUSE_Leap_16.0/x86_64".to_string(),
                String::new(),
            )],
            vec![
                PreExistingCell {
                    code: "unresolvable".to_string(),
                    label: "openSUSE_Factory/aarch64".to_string(),
                    detail: "nothing provides libfoo".to_string(),
                    origin_code: Some("unresolvable".to_string()),
                    origin_detail: Some("nothing provides libfoo".to_string()),
                },
                PreExistingCell {
                    code: "broken".to_string(),
                    label: "openSUSE_Factory/ppc64le".to_string(),
                    detail: String::new(),
                    origin_code: None,
                    origin_detail: None,
                },
            ],
            vec![],
        );
        let payload = verdict_payload("home:foo", "testpkg", &outcome);
        assert_eq!(payload["project"], "home:foo");
        assert_eq!(payload["package"], "testpkg");
        assert_eq!(payload["verdict"], "GREEN");
        assert!(payload["line"].as_str().unwrap().starts_with("GREEN — "));
        assert_eq!(payload["green"][0], "openSUSE_Factory/x86_64");
        assert_eq!(payload["pending"][0]["state"], "building",);
        assert!(payload["red"].as_array().unwrap().is_empty());
        assert_eq!(payload["pre_existing"][0]["code"], "unresolvable");
        assert_eq!(payload["pre_existing"][0]["origin_code"], "unresolvable");
        assert_eq!(
            payload["pre_existing"][0]["origin_detail"],
            "nothing provides libfoo"
        );
        assert_eq!(payload["pre_existing"][1]["code"], "broken");
        assert!(payload["pre_existing"][1]["origin_code"].is_null());
        assert!(payload["pre_existing"][1]["origin_detail"].is_null());
    }

    #[test]
    fn render_verdict_text_prefixes_the_line() {
        let outcome = VerdictOutcome::pending_message(
            "home:foo/testpkg",
            "no status yet (repository dirty)",
            vec![],
        );
        assert_eq!(
            render_verdict_text(&outcome),
            "VERDICT: PENDING — home:foo/testpkg: no status yet (repository dirty)"
        );
    }

    #[test]
    fn coordinates_header_verdict() {
        assert_eq!(
            coordinates_header(&parse_build(&["verdict", "p", "k"])),
            "project: p package: k"
        );
    }

    #[test]
    fn clap_build_log_negative_start() {
        match parse_build(&[
            "build-log",
            "p",
            "k",
            "r",
            "a",
            "--start",
            "-5",
            "--last-succeeded",
        ]) {
            BuildCommand::BuildLog {
                start,
                lastsucceeded,
                ..
            } => {
                assert_eq!(start, Some(-5));
                assert!(lastsucceeded);
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn clap_build_log_tail_and_full() {
        match parse_build(&["build-log", "p", "k", "r", "a", "--tail", "10", "--full"]) {
            BuildCommand::BuildLog { tail, full, .. } => {
                assert_eq!(tail, Some(10));
                assert!(full);
            }
            other => panic!("unexpected: {other:?}"),
        }
        // --full names the whole log; --start already names the
        // window, so the two refuse each other.
        assert!(
            build_command()
                .try_get_matches_from(vec![
                    "build",
                    "build-log",
                    "p",
                    "k",
                    "r",
                    "a",
                    "--start",
                    "100",
                    "--full",
                ])
                .is_err()
        );
    }

    #[test]
    fn clap_build_log_summarize() {
        match parse_build(&["build-log", "p", "k", "r", "a", "--summarize"]) {
            BuildCommand::BuildLog { summarize, .. } => assert!(summarize),
            other => panic!("unexpected: {other:?}"),
        }
        // Without the flag the leaf still prints the log itself.
        match parse_build(&["build-log", "p", "k", "r", "a"]) {
            BuildCommand::BuildLog { summarize, .. } => assert!(!summarize),
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn clap_build_log_summarize_refuses_tail_and_start() {
        // A windowed summary can miss the verdict line itself, so
        // the flag refuses both window flags.
        for args in [
            vec![
                "build-log",
                "p",
                "k",
                "r",
                "a",
                "--summarize",
                "--tail",
                "10",
            ],
            vec![
                "build-log",
                "p",
                "k",
                "r",
                "a",
                "--summarize",
                "--start",
                "100",
            ],
        ] {
            let mut argv = vec!["build"];
            argv.extend(args);
            assert!(build_command().try_get_matches_from(argv).is_err());
        }
    }

    #[test]
    fn render_build_log_summary_green() {
        let summary = summarize_build_log(
            Some(
                "[  12s] 2 packages and 0 specfiles checked; 0 errors, 1 warnings.\n[  13s] foo.x86_64: W: spurious-executable-perm /usr/bin/foo\n[  14s] buildhost finished \"build foo.spec\" at Thu Nov 30 12:00:00 UTC 2026\n",
            ),
            false,
        );
        let text =
            render_build_log_summary("project: p package: k repository: r arch: a", &summary);
        assert!(text.starts_with("project: p package: k repository: r arch: a\nVERDICT: GREEN\n"));
        assert!(text.contains(
            "### rpmlint\n2 packages and 0 specfiles checked; 0 errors, 1 warnings.\nfoo.x86_64: W: spurious-executable-perm /usr/bin/foo"
        ));
        assert!(text.contains("### post-build checks\n(no post-build check findings)"));
        assert!(
            text.contains("### user()/group() dependencies\n(not checked: no built RPMs to query)")
        );
    }

    #[test]
    fn render_build_log_summary_caps_rpmlint_lines_at_forty() {
        let mut log =
            String::from("[  10s] 2 packages and 0 specfiles checked; 0 errors, 41 warnings.\n");
        for i in 0..41 {
            log.push_str(&format!(
                "[  11s] foo.x86_64: W: warning-{i:02} /usr/bin/foo\n"
            ));
        }
        log.push_str(
            "[  12s] buildhost finished \"build foo.spec\" at Thu Nov 30 12:00:00 UTC 2026\n",
        );
        let summary = summarize_build_log(Some(&log), false);
        assert_eq!(summary.rpmlint_warnings.len(), 41);
        let text =
            render_build_log_summary("project: p package: k repository: r arch: a", &summary);
        assert!(text.contains("(... 1 more E:/W: lines in the payload)"));
        assert!(!text.contains("warning-40"));
    }

    #[test]
    fn render_build_log_summary_cap_takes_the_sorted_union() {
        // Errors and warnings interleave by line, as the script's
        // `sort -u | head -40` does: warnings from aaa sort before
        // errors from zzz, so the cap cuts errors, not warnings.
        let mut log =
            String::from("[  10s] 2 packages and 0 specfiles checked; 20 errors, 25 warnings.\n");
        for i in 0..20 {
            log.push_str(&format!(
                "[  11s] zzz.x86_64: E: error-{i:02} /usr/bin/zzz\n"
            ));
        }
        for i in 0..25 {
            log.push_str(&format!(
                "[  11s] aaa.x86_64: W: warning-{i:02} /usr/bin/aaa\n"
            ));
        }
        log.push_str(
            "[  12s] buildhost finished \"build foo.spec\" at Thu Nov 30 12:00:00 UTC 2026\n",
        );
        let summary = summarize_build_log(Some(&log), false);
        assert_eq!(summary.rpmlint_errors.len(), 20);
        assert_eq!(summary.rpmlint_warnings.len(), 25);
        let text =
            render_build_log_summary("project: p package: k repository: r arch: a", &summary);
        assert!(text.contains("(... 5 more E:/W: lines in the payload)"));
        assert!(text.contains("warning-24"));
        assert!(text.contains("error-14"));
        assert!(!text.contains("error-19"));
    }

    #[test]
    fn render_build_log_summary_failed_names_the_finding() {
        let summary = summarize_build_log(
            Some(
                "[  10s] libfoo is not allowed as Requires.\n[  11s] buildhost finished \"build foo.spec\" at Thu Nov 30 12:00:00 UTC 2026\n",
            ),
            false,
        );
        assert_eq!(summary.verdict, BuildLogVerdict::Failed);
        let text =
            render_build_log_summary("project: p package: k repository: r arch: a", &summary);
        assert!(text.contains("VERDICT: FAILED"));
        assert!(text.contains("libfoo is not allowed as Requires."));
    }

    #[test]
    fn render_build_log_summary_sanitizes_quoted_log_lines() {
        // Quoted log lines are third-party text — a control
        // character in one must not reach the reader's terminal raw.
        // The text render marks each removed run; the payload keeps
        // the raw lines. Every quoted site is poisoned here: the
        // verdict line, the badness abort, the RPM errors line, the
        // rpmlint summary and E: lines, and a post-build finding.
        // Our own text — the notes and the user()/group() reason —
        // is never quoted from the log and renders as-is.
        let summary = BuildLogSummary {
            verdict: BuildLogVerdict::Failed,
            verdict_line: Some("failed \"build foo.spec\" \u{1b}[2J".to_string()),
            badness_abort: Some("badness 10000 \u{7}".to_string()),
            rpm_errors: Some("RPM build errors:\u{1b}".to_string()),
            rpmlint_summary: Some("2 packages checked; 0 errors, 1 warnings. \u{202e}".to_string()),
            rpmlint_errors: vec!["foo.x86_64: E: bad-thing \u{1b}[31m".to_string()],
            rpmlint_warnings: vec![],
            post_build: vec!["libfoo \u{1b}[2J is not allowed as Requires.".to_string()],
            user_group: crate::obs::UserGroupCheck {
                checked: false,
                reason: Some("no built RPMs to query".to_string()),
            },
            notes: vec!["a truncated log window".to_string()],
        };
        let text =
            render_build_log_summary("project: p package: k repository: r arch: a", &summary);
        for raw in ['\u{1b}', '\u{7}', '\u{202e}'] {
            assert!(
                !text.contains(raw),
                "a raw control character must not reach the text render: {text:?}"
            );
        }
        assert!(text.contains("failed \"build foo.spec\" …"));
        assert!(text.contains("badness 10000 …"));
        assert!(text.contains("RPM build errors:…"));
        assert!(text.contains("2 packages checked; 0 errors, 1 warnings. …"));
        assert!(text.contains("foo.x86_64: E: bad-thing …"));
        assert!(text.contains("libfoo … is not allowed as Requires."));
        assert!(text.contains("note: a truncated log window"));
        assert!(text.contains("(not checked: no built RPMs to query)"));
    }

    #[test]
    fn clap_old_flag_spellings_still_parse() {
        match parse_build(&["build-log", "p", "k", "r", "a", "--lastsucceeded"]) {
            BuildCommand::BuildLog { lastsucceeded, .. } => assert!(lastsucceeded),
            other => panic!("unexpected: {other:?}"),
        }
        match parse_build(&["results", "openSUSE:Factory", "--lastbuild", "--locallink"]) {
            BuildCommand::Results { query, .. } => {
                assert!(query.lastbuild);
                assert!(query.locallink);
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn clap_build_log_multibuild_and_strip_time() {
        match parse_build(&[
            "build-log",
            "p",
            "k",
            "r",
            "a",
            "--multibuild",
            "flavor1",
            "--strip-time",
        ]) {
            BuildCommand::BuildLog {
                project,
                package,
                repository,
                arch,
                multibuild,
                strip_time,
                ..
            } => {
                assert_eq!(project, "p");
                assert_eq!(package.as_deref(), Some("k"));
                assert_eq!(repository.as_deref(), Some("r"));
                assert_eq!(arch.as_deref(), Some("a"));
                assert_eq!(multibuild.as_deref(), Some("flavor1"));
                assert!(strip_time);
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn clap_build_log_url_form_parses_as_one_positional() {
        match parse_build(&["build-log", "https://api.opensuse.org/build/p/r/a/k/_log"]) {
            BuildCommand::BuildLog {
                project,
                package,
                repository,
                arch,
                ..
            } => {
                assert_eq!(project, "https://api.opensuse.org/build/p/r/a/k/_log");
                assert_eq!(package, None);
                assert_eq!(repository, None);
                assert_eq!(arch, None);
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn resolve_build_log_coordinates_four_positionals() {
        assert_eq!(
            resolve_build_log_coordinates(
                "p",
                Some("k"),
                Some("r"),
                Some("a"),
                None,
                "https://api.opensuse.org"
            )
            .unwrap(),
            (
                "p".to_string(),
                "k".to_string(),
                "r".to_string(),
                "a".to_string()
            )
        );
    }

    #[test]
    fn resolve_build_log_coordinates_url_forms() {
        assert_eq!(
            resolve_build_log_coordinates(
                "https://api.opensuse.org/build/p/r/a/k/_log",
                None,
                None,
                None,
                None,
                "https://api.opensuse.org"
            )
            .unwrap(),
            (
                "p".to_string(),
                "k".to_string(),
                "r".to_string(),
                "a".to_string()
            )
        );
        assert_eq!(
            resolve_build_log_coordinates(
                "https://build.opensuse.org/package/live_build_log/p/k/r/a",
                None,
                None,
                None,
                None,
                "https://api.opensuse.org"
            )
            .unwrap(),
            (
                "p".to_string(),
                "k".to_string(),
                "r".to_string(),
                "a".to_string()
            )
        );
    }

    #[test]
    fn resolve_build_log_coordinates_multibuild_appends_the_flavor() {
        assert_eq!(
            resolve_build_log_coordinates(
                "p",
                Some("k"),
                Some("r"),
                Some("a"),
                Some("flavor1"),
                "https://api.opensuse.org"
            )
            .unwrap()
            .1,
            "k:flavor1"
        );
        // A URL form with a flavored package plus --multibuild is
        // the same append, on the resolved package.
        assert_eq!(
            resolve_build_log_coordinates(
                "https://api.opensuse.org/build/p/r/a/k/_log",
                None,
                None,
                None,
                Some("flavor1"),
                "https://api.opensuse.org"
            )
            .unwrap()
            .1,
            "k:flavor1"
        );
    }

    #[test]
    fn resolve_build_log_coordinates_fails_closed() {
        let api = "https://api.opensuse.org";
        // A half-given coordinate set names neither form.
        for (project, package, repository, arch) in [
            ("p", Some("k"), None, None),
            ("p", Some("k"), Some("r"), None),
            ("p", None, Some("r"), Some("a")),
        ] {
            let err = resolve_build_log_coordinates(project, package, repository, arch, None, api)
                .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidInput);
            assert!(
                err.context.contains("all four coordinates"),
                "{}",
                err.context
            );
        }
        // A URL with other coordinates is not a coordinate set.
        let err = resolve_build_log_coordinates(
            "https://api.opensuse.org/build/p/r/a/k/_log",
            Some("k"),
            Some("r"),
            Some("a"),
            None,
            api,
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.context.contains("no other coordinates"),
            "{}",
            err.context
        );
        // A single positional that is not a URL.
        let err = resolve_build_log_coordinates("p", None, None, None, None, api).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        // --multibuild on a package that already carries a flavor.
        let err = resolve_build_log_coordinates(
            "p",
            Some("k:flavor1"),
            Some("r"),
            Some("a"),
            Some("flavor2"),
            api,
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.context.contains("already carries a flavor"),
            "{}",
            err.context
        );
        // --multibuild with no flavor, or a flavor that is not a
        // name fragment.
        for flavor in ["", "a/b", "a:b"] {
            let err = resolve_build_log_coordinates(
                "p",
                Some("k"),
                Some("r"),
                Some("a"),
                Some(flavor),
                api,
            )
            .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidInput, "{flavor:?}");
        }
    }

    #[test]
    fn clap_buildconfig_parses_positionals() {
        match parse_build(&["buildconfig", "p", "r"]) {
            BuildCommand::Buildconfig {
                project,
                repository,
                alternative_project,
            } => {
                assert_eq!(project, "p");
                assert_eq!(repository, "r");
                assert_eq!(alternative_project, None);
            }
            other => panic!("unexpected: {other:?}"),
        }
        match parse_build(&[
            "buildconfig",
            "p",
            "r",
            "--alternative-project",
            "openSUSE:Factory",
        ]) {
            BuildCommand::Buildconfig {
                alternative_project,
                ..
            } => {
                assert_eq!(alternative_project.as_deref(), Some("openSUSE:Factory"));
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn buildconfig_result_is_verbatim() {
        let CommandOutput { payload, text, .. } =
            buildconfig_result("p", "r", None, "Macro: foo\n".to_string());
        assert_eq!(payload["project"], "p");
        assert_eq!(payload["repository"], "r");
        assert_eq!(payload["alternative_project"], serde_json::Value::Null);
        assert_eq!(payload["buildconfig"], "Macro: foo\n");
        assert_eq!(text, "Macro: foo\n");
        // With an alternative project the payload names it; the text
        // stays the config verbatim (design rule 4).
        let CommandOutput { payload, text, .. } = buildconfig_result(
            "p",
            "r",
            Some("openSUSE:Factory"),
            "Macro: foo\n".to_string(),
        );
        assert_eq!(payload["alternative_project"], "openSUSE:Factory");
        assert_eq!(payload["buildconfig"], "Macro: foo\n");
        assert_eq!(text, "Macro: foo\n");
    }

    #[test]
    fn clap_kebab_names() {
        assert!(matches!(
            parse_build(&["wait-for-results", "p", "--deadline-secs", "30"]),
            BuildCommand::WaitForResults { .. }
        ));
        assert!(matches!(
            parse_build(&["build-status", "p", "k", "r", "a"]),
            BuildCommand::BuildStatus { .. }
        ));
        assert!(matches!(
            parse_build(&["job-status", "p", "k", "r", "a"]),
            BuildCommand::JobStatus { .. }
        ));
        assert!(matches!(
            parse_build(&["build-history", "p", "k", "r", "a"]),
            BuildCommand::BuildHistory { .. }
        ));
        assert!(matches!(
            parse_build(&["job-history", "p", "r", "a"]),
            BuildCommand::JobHistory { .. }
        ));
        assert!(matches!(
            parse_build(&["list-binaries", "p", "r", "a"]),
            BuildCommand::ListBinaries { .. }
        ));
        assert!(matches!(
            parse_build(&["list-repositories", "p"]),
            BuildCommand::ListRepositories { .. }
        ));
        assert!(matches!(
            parse_build(&["check-constraints", "p", "k", "r", "a"]),
            BuildCommand::CheckConstraints { .. }
        ));
    }

    #[test]
    fn clap_missing_project_fails() {
        let matches = build_command().try_get_matches_from(["build", "results"]);
        assert!(matches.is_err());
    }

    #[test]
    fn verdict_repo_and_arches_conflict() {
        // `--repo` judges one cell; `--arches` would widen it and
        // silently not apply — and the same for `--arch`/`--repos`.
        let err = build_command()
            .try_get_matches_from([
                "build",
                "verdict",
                "testproject",
                "testpkg",
                "--repo",
                "openSUSE_Factory",
                "--arches",
                "x86_64",
            ])
            .unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::ArgumentConflict);
        let err = build_command()
            .try_get_matches_from([
                "build",
                "verdict",
                "testproject",
                "testpkg",
                "--arch",
                "x86_64",
                "--repos",
                "openSUSE_Factory",
            ])
            .unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::ArgumentConflict);
        // `--target` only drops Leap from the default scope; the
        // single-cell and every-cell scopes never consult it.
        for extra in [
            vec!["--repo", "openSUSE_Factory"],
            vec!["--arch", "x86_64"],
            vec!["--all"],
        ] {
            let mut args = vec![
                "build",
                "verdict",
                "testproject",
                "testpkg",
                "--target",
                "openSUSE:Factory",
            ];
            args.extend(extra);
            let err = build_command().try_get_matches_from(args).unwrap_err();
            assert_eq!(err.kind(), clap::error::ErrorKind::ArgumentConflict);
        }
    }
}
