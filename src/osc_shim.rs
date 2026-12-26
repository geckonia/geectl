//! The `osc` compatibility shim: a compact translation of the
//! daily-driver osc surface into geectl calls.
//!
//! Entered when argv[0] names `osc` (the `geectl` package itself ships
//! no file named `osc` — it would conflict with the `osc` package; the
//! `geectl-osc-compat` subpackage ships the `/usr/bin/osc` symlink
//! instead). The shim parses its own [`OscCli`] tree and
//! rewrites each invocation into one geectl argv per step, which the
//! binary then parses and runs through the normal pipeline. Unknown
//! verbs and unmapped flags fail as invalid input naming the geectl
//! equivalent (or the reason there is none), never silently.
//!
//! Pinned semantics (deliberate, documented in `docs/cli.md`):
//! mutations run live like osc does, with `--dry-run` opting out;
//! output is always text; translated checkouts are geectl working
//! copies (real osc cannot read them back); oscrc is never read at
//! runtime (bridge once with `config import-oscrc`).
//!
//! Verb table (v1): `co up st diff log add ci sr` map to the
//! working-copy and filing leaves; `lbl` reads a local build log;
//! `rbl` reads a remote build log; `mbranch` branches a maintained
//! package (with `-c` composing the checkout); `maintained`/`sm`
//! list maintained instances; `mr` files a maintenance incident;
//! `request`/`rq` maps the prioritize, wipe, setincident, clone,
//! checkout, and approvenew actions onto the matching
//! `geectl request` leaves.

use std::ffi::{OsStr, OsString};
use std::path::Path;

use clap::{CommandFactory, Parser, Subcommand};

use crate::auth::{EnvObsAuth, same_api_url, split_api_url};
use crate::checkout_record;
use crate::config;
use crate::debug::Debug;
use crate::error::{ErrorKind, GeectlError};
use crate::http::{Timeout, UreqClient};
use crate::obs::ObsClient;

/// True when the binary was invoked as `osc`: the file stem of
/// argv[0] names `osc` (`osc.exe` counts; anything else does not).
/// The default is geectl mode, so an odd argv[0] never shims.
pub fn is_osc_argv0(argv0: &OsStr) -> bool {
    Path::new(argv0)
        .file_stem()
        .is_some_and(|stem| stem == "osc")
}

/// Read the branched coordinates back out of a live branch
/// result's text rendering (`target_project:` / `target_package:`
/// lines). A result without both is an internal error: the text is
/// geectl's own rendering, so a missing pair means the shim
/// misread its own pipeline — never user input. The message still
/// names the manual recovery.
pub fn branch_targets(text: &str) -> Result<(String, String), GeectlError> {
    let mut project = None;
    let mut package = None;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("target_project: ") {
            project = Some(rest.trim().to_string());
        }
        if let Some(rest) = line.strip_prefix("target_package: ") {
            package = Some(rest.trim().to_string());
        }
    }
    match (project, package) {
        (Some(project), Some(package)) if !project.is_empty() && !package.is_empty() => {
            Ok((project, package))
        }
        // A live multi-package branch reports only the project: a
        // legitimate server shape, not a shim misread. The user
        // names each package when checking out.
        (Some(project), _) if !project.is_empty() => Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!(
                "the branch landed several packages in {project}; check out each one by hand (`geectl checkout PROJECT PACKAGE`)"
            ),
        )),
        _ => Err(GeectlError::new(
            ErrorKind::InternalError,
            "the branch result names no target project; check out the branched package by hand (`geectl checkout PROJECT PACKAGE`)",
        )),
    }
}

/// Every flag the osc surface defines, for the startup
/// line's argv allowlist: osc argv is judged by the osc
/// flag tree, not the geectl one.
pub fn known_flags() -> &'static crate::debug::KnownFlags {
    static FLAGS: std::sync::OnceLock<crate::debug::KnownFlags> = std::sync::OnceLock::new();
    FLAGS.get_or_init(|| crate::debug::KnownFlags::collect(&OscCli::command()))
}

/// The startup line for the debug channel in osc mode: the shim
/// name and version plus the arguments as invoked (skipping
/// argv[0]), secret-valued arguments masked
/// ([`crate::debug::mask_argv`]): `-A` / `--apiurl` values, any
/// credential-named flag value, and any flag the osc surface
/// does not define never reach stderr.
pub fn startup_line_osc(argv: &[String], known: &crate::debug::KnownFlags) -> String {
    let mut parts = vec!["osc".to_string(), env!("CARGO_PKG_VERSION").to_string()];
    parts.extend(crate::debug::mask_argv(&argv[1.min(argv.len())..], known));
    parts.join(" ")
}

/// One translated step: the geectl argv to parse and run (argv[0]
/// is `geectl`). Most verbs translate to one step; `mbranch -c`
/// translates to two, and the second needs the first one's result.
#[derive(Debug, PartialEq, Eq)]
pub enum OscStep {
    /// Parse and run this geectl argv.
    Run(Vec<OsString>),
    /// Run the branch argv, then check out the branched package
    /// from the branch result's target coordinates. `live` is the
    /// branch step's own mode (a `--dryrun` branch plans even in a
    /// live invocation), carried explicitly so the runner never
    /// re-derives it from the argv text.
    BranchThenCheckout { branch: Vec<OsString>, live: bool },
}

/// The translated plan: the steps plus the run-wide globals the
/// steps share (every step carries `--live` / `--instance` already,
/// so these are only reported back for the debug line and tests).
#[derive(Debug, PartialEq, Eq)]
pub struct OscPlan {
    pub steps: Vec<OscStep>,
    pub live: bool,
    pub instance: Option<String>,
}

/// The context translation reads around the parsed args: the
/// configured instance table (for `-A`, never oscrc itself), a
/// working-copy resolver for omitted coordinates (called only on
/// paths that need one, so verbs that never read the checkout work
/// from anywhere), the literal `-m`/`-F` message, and the
/// maintenance project resolver (for `mr` without
/// `--incident-project`).
pub struct OscContext<'a> {
    /// The configured `[instances]` table: `(alias, apiurl)` pairs.
    pub instances: &'a [(String, String)],
    /// The working copy at the invocation directory, resolved
    /// lazily: `None` outside a checkout, an error only for a truly
    /// broken record.
    pub working_copy: &'a dyn Fn() -> Result<Option<WorkingCopyIdentity>, GeectlError>,
    /// The `-m` text, exactly as passed (possibly empty or
    /// missing: validated at translation time, after the cheap
    /// semantic refusals, so a bad flag never blocks on `-F`
    /// input first).
    pub message: Option<String>,
    /// The `-F` path (`-` is stdin), read lazily at translation
    /// time for the same reason: no blocking read before the
    /// argument errors.
    pub message_file: Option<String>,
    /// Read a `-F` file. Injected so tests pin the table without
    /// filesystem access; the production reader caps the read.
    pub read_file: &'a dyn Fn(&str) -> Result<String, GeectlError>,
    /// The maintenance project lookup, injected so tests pin the
    /// table without network. Called only for live `mr` filings
    /// that name no `--incident-project`: a dry-run plan never
    /// reads, so those must pass `--incident-project` instead.
    pub maintenance_project: Option<&'a dyn Fn() -> Result<String, GeectlError>>,
    /// The authenticated OBS login, injected so tests pin it
    /// without credentials. Called only for live `mr` filings
    /// from a `home:<user>:branches:` source with neither
    /// `--cleanup` nor `--no-cleanup`: the auto-cleanup matches
    /// only the current user's own tree, and a dry-run plan
    /// never reads, so it never shows the auto-cleanup.
    pub authenticated_login: Option<&'a dyn Fn() -> Result<Option<String>, GeectlError>>,
}

/// The working-copy coordinates translation needs: the project and
/// package the checkout stands on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkingCopyIdentity {
    pub project: String,
    pub package: String,
}

/// Read the working-copy identity at `dir` without touching local
/// state (the read path, never the healing one: a plan must not
/// rewrite anything). Not-a-working-copy reads as `None`; any other
/// failure propagates.
pub fn working_copy_identity(dir: &Path) -> Result<Option<WorkingCopyIdentity>, GeectlError> {
    match checkout_record::open_read(dir) {
        Ok(wc) => Ok(Some(WorkingCopyIdentity {
            project: wc.project,
            package: wc.package,
        })),
        Err(err) if err.kind() == ErrorKind::WorkingCopyNotFound => Ok(None),
        Err(err) => Err(err),
    }
}

/// Read a `-F` message file: `-` reads stdin, anything else reads
/// the file. The read is capped (a message is short text): more
/// than that is invalid input, never an allocation. Empty content
/// is an error too (every consumer requires a non-empty message).
pub fn read_message_file(path: &str) -> Result<String, GeectlError> {
    const MESSAGE_MAX_BYTES: u64 = 64 * 1024;
    use std::io::Read;
    let truncated = |hint: &str| {
        GeectlError::new(
            ErrorKind::InvalidInput,
            format!("message file {path:?} {hint}"),
        )
    };
    let mut bytes = Vec::new();
    if path == "-" {
        std::io::stdin()
            .take(MESSAGE_MAX_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| truncated(&format!("cannot be read: {e}")))?;
    } else {
        let file =
            std::fs::File::open(path).map_err(|e| truncated(&format!("cannot be opened: {e}")))?;
        file.take(MESSAGE_MAX_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| truncated(&format!("cannot be read: {e}")))?;
    }
    if bytes.len() as u64 > MESSAGE_MAX_BYTES {
        return Err(truncated("is larger than 64 KiB of message text"));
    }
    let text = String::from_utf8(bytes).map_err(|_| truncated("is not UTF-8 text"))?;
    if text.trim().is_empty() {
        return Err(truncated("is empty; pass a non-empty -m or -F file"));
    }
    Ok(text)
}

/// Resolve an `-A` apiurl to its instance alias: the configured
/// alias whose URL is the same API (host comparison, like the
/// import). No match (or several) is an error naming what exists,
/// never a silent default: the wrong instance files elsewhere.
pub fn alias_for_apiurl(
    apiurl: &str,
    instances: &[(String, String)],
) -> Result<String, GeectlError> {
    // A malformed URL is invalid input now, not a no-match: the
    // caller typed it, and the import hint would send them to add
    // garbage to the config.
    split_api_url(apiurl)?;
    let mut hits = Vec::new();
    for (alias, url) in instances {
        if same_api_url(url, apiurl).unwrap_or(false) {
            hits.push(alias.clone());
        }
    }
    match hits.as_slice() {
        [only] => Ok(only.clone()),
        [] => Err(GeectlError::new(
            ErrorKind::ConfigError,
            format!(
                "no configured instance matches apiurl {apiurl:?}; add it once with `geectl config import-oscrc --apiurl {apiurl}`"
            ),
        )),
        _ => Err(GeectlError::new(
            ErrorKind::ConfigError,
            format!(
                "apiurl {apiurl:?} matches several instances ({}); keep one alias for it or run `geectl --instance <alias> ...` directly",
                hits.join(", ")
            ),
        )),
    }
}

/// The osc command surface v1 shims. Only mapped flags exist: any
/// other flag fails at parse with clap's usage, and [`translate`]
/// turns the remaining semantic gaps into errors with pointers.
/// Global `--dry-run` opts every step out of live mode; `-d` on
/// `sr` does the same for that filing.
#[derive(Debug, Parser)]
#[command(
    name = "osc",
    bin_name = "osc",
    version,
    about = "osc-compatible frontend to geectl (compact subset)"
)]
pub struct OscCli {
    /// Dry-run mode for every mutation in this invocation: with
    /// it, only the plan is printed. Without it mutations run live
    /// (unlike plain geectl, where the plan is the default): osc
    /// mutates unless told otherwise, and the shim matches that.
    #[arg(long, global = true)]
    pub dry_run: bool,

    /// The OBS API URL to run against, resolved to a configured
    /// instance alias. Needs `config import-oscrc` first; oscrc is
    /// never read at runtime.
    #[arg(short = 'A', long = "apiurl", global = true, value_name = "URL")]
    pub apiurl: Option<String>,

    /// Quiet mode. Accepted for script compatibility; geectl output
    /// is already minimal (result on stdout, diagnostics on stderr),
    /// so this changes nothing.
    #[arg(short, long, global = true)]
    pub quiet: bool,

    /// Enable the debug channel (like geectl `--debug`).
    #[arg(long, global = true)]
    pub debug: bool,

    /// Verbose run (maps to `--debug`; accepted for script
    /// compatibility).
    #[arg(short, long, global = true, hide = true)]
    pub verbose: bool,

    /// Hidden unmapped global: an alternate config file is never
    /// read — bridge once with `config import-oscrc` instead.
    #[arg(short, long, hide = true)]
    pub config: Option<String>,

    #[command(subcommand)]
    pub command: Option<OscCommand>,
}

/// The shimmed verbs. Positional shapes mirror osc; each variant
/// holds only the flags v1 maps.
#[derive(Debug, Subcommand)]
pub enum OscCommand {
    /// Check out a project or package (alias: co).
    #[command(alias = "co")]
    Checkout {
        /// The OBS project.
        project: String,
        /// The OBS package. The whole project when omitted.
        package: Option<String>,
        /// The revision to check out (needs a package).
        #[arg(short, long)]
        revision: Option<String>,
        /// Expand source links (the default; accepted and ignored).
        #[arg(short, long)]
        expand_link: bool,
        /// Hidden unmapped flags: each fails with the geectl
        /// pointer instead of a bare parse error.
        #[arg(short = 'u', long = "unexpand-link", hide = true)]
        unexpand_link: bool,
        #[arg(short = 'c', long = "current-dir", hide = true)]
        current_dir: bool,
        #[arg(short = 'o', long = "output-dir", hide = true)]
        output_dir: Option<String>,
        #[arg(short = 'D', long = "deleted", hide = true)]
        deleted: bool,
        #[arg(short = 'M', long = "meta", hide = true)]
        meta: bool,
        #[arg(short = 's', long = "source-service-files", hide = true)]
        source_service_files: bool,
        #[arg(short = 'S', long = "server-side-source-service-files", hide = true)]
        server_side_source_service_files: bool,
        #[arg(short = 'l', long = "limit-size", hide = true)]
        limit_size: Option<String>,
        #[arg(long = "native-obs-package", hide = true)]
        native_obs_package: bool,
    },
    /// Update the working copy in the current directory (alias: up).
    #[command(alias = "up")]
    Update {
        /// The revision to update to.
        #[arg(short, long)]
        revision: Option<String>,
        /// Hidden unmapped flags: an update preserves the
        /// checkout's link mode, which is set at checkout time.
        #[arg(short = 'u', long = "unexpand-link", hide = true)]
        unexpand_link: bool,
        #[arg(short = 'e', long = "expand-link", hide = true)]
        expand_link: bool,
        #[arg(long = "linkrev", hide = true)]
        linkrev: Option<String>,
        #[arg(short = 's', long = "source-service-files", hide = true)]
        source_service_files: bool,
        #[arg(short = 'S', long = "server-side-source-service-files", hide = true)]
        server_side_source_service_files: bool,
        #[arg(short = 'l', long = "limit-size", hide = true)]
        limit_size: Option<String>,
    },
    /// Show the working copy's state (alias: st).
    #[command(alias = "st")]
    Status {
        /// Hidden unmapped flag: geectl has no excluded-files
        /// concept; status shows the worktree state.
        #[arg(short = 'e', long = "show-excluded", hide = true)]
        show_excluded: bool,
    },
    /// Show the worktree diff against the base. Bare only:
    /// revisions are not addressable.
    Diff {
        /// Hidden unmapped flags: geectl diff shows the worktree
        /// against the base, nothing else.
        #[arg(short = 'c', long = "change", hide = true)]
        change: Option<String>,
        #[arg(short, long, hide = true)]
        revision: Option<String>,
        #[arg(short = 'M', long = "meta", hide = true)]
        meta: bool,
        #[arg(short = 'p', long = "plain", hide = true)]
        plain: bool,
        #[arg(short = 'l', long = "link", hide = true)]
        link: bool,
        #[arg(long = "missingok", hide = true)]
        missingok: bool,
        #[arg(short, long = "unexpand", hide = true)]
        unexpand: bool,
    },
    /// Show the commit log of a package.
    Log {
        /// The project (default: the working copy's).
        project: Option<String>,
        /// The package (default: the working copy's).
        package: Option<String>,
        /// Only this revision's entry (a revision number or srcmd5).
        #[arg(short, long)]
        revision: Option<String>,
        /// At most this many entries.
        #[arg(short, long)]
        limit: Option<u32>,
        /// Hidden unmapped flags: per-revision patches, machine
        /// formats, and deleted/meta reads are not shimmed.
        #[arg(short = 'p', long = "patch", hide = true)]
        patch: bool,
        #[arg(long = "csv", hide = true)]
        csv: bool,
        #[arg(long = "xml", hide = true)]
        xml: bool,
        #[arg(short = 'M', long = "meta", hide = true)]
        meta: bool,
        #[arg(short = 'D', long = "deleted", hide = true)]
        deleted: bool,
    },
    /// Stage files for commit.
    Add {
        /// The files to stage, relative to the checkout root.
        #[arg(required = true)]
        files: Vec<String>,
        /// Hidden unmapped flag: force-adding ignored files is not
        /// covered.
        #[arg(short, long, hide = true)]
        force: bool,
    },
    /// Commit the staged changes (aliases: ci, checkin).
    #[command(alias = "ci", alias = "checkin")]
    Commit {
        /// The commit message (required: geectl never files empty).
        /// Values starting with `-` are taken literally.
        #[arg(short, long, allow_hyphen_values = true)]
        message: Option<String>,
        /// Read the message from FILE (`-` is stdin).
        #[arg(short = 'F', long)]
        file: Option<String>,
        /// Skip the local service gate only (also skips
        /// `pre_checkin.sh`, which osc does not run at all).
        #[arg(
            long = "skip-local-service-run",
            alias = "noservice",
            alias = "no-service"
        )]
        no_service: bool,
        /// Hidden unmapped flags: geectl always files with a
        /// message and never files an empty commit.
        #[arg(short = 'n', long = "no-message", hide = true)]
        no_message: bool,
        #[arg(short, long, hide = true)]
        force: bool,
    },
    /// File a submit request (aliases: sr, submitreq).
    #[command(alias = "sr", alias = "submitreq")]
    SubmitRequest {
        /// The target project. Omit it to file the checkout
        /// source along its recorded devel linkage (the
        /// `request file` leaf resolves the record: to the
        /// recorded devel project and package, or to
        /// openSUSE:Factory when the source is the recorded
        /// devel pair; no recorded devel refuses naming
        /// `sr DESTPRJ [DESTPKG]`). With four positionals the
        /// first two are the source project and package instead.
        #[arg(value_name = "PROJECT-OR-SOURCE")]
        positional: Vec<String>,
        /// The request description (also used as the `.changes`
        /// entry: geectl requires one and osc has no such flag).
        /// Values starting with `-` are taken literally, like the
        /// geectl leaves accept.
        #[arg(short, long, allow_hyphen_values = true)]
        message: Option<String>,
        /// Read the description from FILE (`-` is stdin).
        #[arg(short = 'F', long)]
        file: Option<String>,
        /// Never delete the source on accept (maps to
        /// `--without-cleanup`, i.e. update instead).
        #[arg(long)]
        no_cleanup: bool,
        /// Delete the source on accept. The geectl default; accepted
        /// for compatibility (except together with `--no-cleanup`).
        #[arg(long)]
        cleanup: bool,
        /// Proceed without asking. Accepted for compatibility:
        /// geectl is non-interactive by design, so there is nothing
        /// to confirm.
        #[arg(long)]
        yes: bool,
        /// Show the plan only instead of filing (like geectl's
        /// default; `--dry-run` does the same).
        #[arg(short, long)]
        diff: bool,
        /// Hidden unmapped flags: each names the gap instead of a
        /// bare parse error.
        #[arg(short, long, hide = true)]
        revision: Option<String>,
        #[arg(short, long, hide = true)]
        supersede: Option<String>,
        #[arg(long, hide = true)]
        nodevelproject: bool,
        #[arg(long = "separate-requests", hide = true)]
        separate_requests: bool,
        #[arg(long, hide = true)]
        no_update: bool,
        #[arg(long = "update-link", hide = true)]
        update_link: bool,
    },
    /// Show the build log of a local build root (alias: lbl).
    #[command(alias = "lbl")]
    LocalBuildLog {
        /// The repository the root was built for. Omit together
        /// with the architecture to read the newest log across
        /// the package's build roots.
        repository: Option<String>,
        /// The architecture the root was built for. Omit together
        /// with the repository to read the newest log instead.
        arch: Option<String>,
        /// Hidden unmapped flags: local log reads take no window
        /// or strip options (read the root's `.build.log` directly
        /// for those).
        #[arg(short, long, hide = true)]
        offset: Option<String>,
        #[arg(short, long = "strip-time", hide = true)]
        strip_time: bool,
    },
    /// Show a remote build log (aliases: rbl, rbuildlog,
    /// remotebuildlog — like osc).
    #[command(alias = "rbl", alias = "rbuildlog", alias = "remotebuildlog")]
    RemoteBuildLog {
        /// Coordinates: PROJECT PACKAGE REPOSITORY ARCH, or just
        /// REPOSITORY ARCH (project/package come from the working
        /// copy), or a single build-log URL.
        #[arg(value_name = "COORD")]
        positional: Vec<String>,
        /// Only this multibuild flavor's log.
        #[arg(short = 'M', long)]
        multibuild_package: Option<String>,
        /// Start reading at this byte offset.
        #[arg(short, long, allow_hyphen_values = true)]
        offset: Option<i64>,
        /// Strip the leading build time from each log line.
        #[arg(short, long)]
        strip_time: bool,
        /// The last finished log instead of the current one.
        #[arg(short, long)]
        last: bool,
        /// The last succeeded log instead of the current one (also
        /// spelled `--lastsucceeded`, like osc).
        #[arg(long = "last-succeeded", alias = "lastsucceeded")]
        lastsucceeded: bool,
    },
    /// Branch a maintained package (dry-run plans by default like
    /// every geectl mutation; `--dryrun` is the osc spelling).
    #[command(name = "mbranch")]
    MaintenanceBranch {
        /// The maintained package to branch (required: bare
        /// `mbranch` lists nothing, like osc).
        #[arg(value_name = "PACKAGE")]
        package: Option<String>,
        /// The target project, positionally (osc's
        /// `mbranch PACKAGE TARGET` form; conflicts with
        /// `--target-project`).
        #[arg(value_name = "TARGET")]
        target_positional: Option<String>,
        /// The target project (default: the server-derived branch
        /// project).
        #[arg(long)]
        target_project: Option<String>,
        /// The attribute marking a project as maintaining the
        /// package (default `OBS:Maintained`).
        #[arg(short, long)]
        attribute: Option<String>,
        /// The attribute pointing a project at its update project
        /// (default `OBS:UpdateProject`).
        #[arg(short = 'u', long)]
        update_project_attribute: Option<String>,
        /// Check out the branched package afterwards (two steps:
        /// branch, then checkout of the new coordinates).
        #[arg(short, long)]
        checkout: bool,
        /// Print what the branch would do without branching (the
        /// plan instead of the mutation).
        #[arg(long)]
        dryrun: bool,
        /// Print the version of the maintained package (a
        /// read-only form: never branches).
        #[arg(long)]
        version: bool,
        /// Hidden unmapped flags.
        #[arg(long, hide = true)]
        noaccess: bool,
        #[arg(long, hide = true)]
        nodevelproject: bool,
    },
    /// List the maintained instances of a package (osc's list-only
    /// `maintained` subcommand: never branches).
    #[command(name = "maintained")]
    Maintained {
        /// The package to list (default: the working copy's).
        package: Option<String>,
        /// The attribute marking a project as maintaining the
        /// package (default `OBS:Maintained`).
        #[arg(short, long)]
        attribute: Option<String>,
    },
    /// List the maintained instances of a package (osc's list-only
    /// `sm` subcommand: never branches).
    #[command(name = "sm")]
    Sm {
        /// The package to list (default: the working copy's).
        package: Option<String>,
        /// The attribute marking a project as maintaining the
        /// package (default `OBS:Maintained`).
        #[arg(short, long)]
        attribute: Option<String>,
    },

    /// Import a local source RPM into a project.
    #[command(name = "importsrcpkg")]
    ImportSrcpkg {
        /// The local source RPM path.
        srpm: String,
        /// The project to import into (osc's `-p` is a project
        /// directory; the shim takes the project name).
        #[arg(short = 'p', long = "project")]
        project: Option<String>,
        /// The package name.
        #[arg(short = 'n', long)]
        name: Option<String>,
        /// The package title.
        #[arg(short = 't', long)]
        title: Option<String>,
        /// The package description.
        #[arg(short = 'd', long)]
        description: Option<String>,
        /// Replace differing files and delete tracked files
        /// the SRPM does not carry.
        #[arg(long = "delete-old-files")]
        delete_old_files: bool,
        /// Commit the staged import.
        #[arg(short = 'c', long)]
        commit: bool,
    },
    /// File a maintenance incident request (alias: mr).
    #[command(alias = "mr")]
    MaintenanceRequest {
        /// Source coordinates: `[SOURCEPROJECT [SOURCEPACKAGES...]
        /// [RELEASEPROJECT]]` (the last of several is the release
        /// project); the working copy's package when omitted.
        #[arg(value_name = "COORD")]
        positional: Vec<String>,
        /// The request description. Values starting with `-` are
        /// taken literally.
        #[arg(short, long, allow_hyphen_values = true)]
        message: Option<String>,
        /// Read the description from FILE (`-` is stdin).
        #[arg(short = 'F', long)]
        file: Option<String>,
        /// The incident project to file into (resolves the usual
        /// attribute lookup).
        #[arg(long)]
        incident_project: Option<String>,
        /// Merge into this incident number of the resolved
        /// maintenance project.
        #[arg(long)]
        incident: Option<String>,
        /// The release project the update releases into.
        #[arg(long)]
        release_project: Option<String>,
        /// Supersede this open request with the new one.
        #[arg(short, long)]
        supersede: Option<String>,
        /// Delete the source branch when the incident is accepted
        /// (off by default, like osc).
        #[arg(long)]
        cleanup: bool,
        /// Keep the source branch (the default; accepted for
        /// compatibility).
        #[arg(long)]
        no_cleanup: bool,
        /// Hidden unmapped flags.
        #[arg(long = "enforce-branching", hide = true)]
        enforce_branching: bool,
        #[arg(short, long, hide = true)]
        attribute: Option<String>,
    },
    /// Act on a submit request (alias: rq). Only the actions the
    /// matching `geectl request` leaves cover are shimmed; the
    /// rest fail naming that leaf.
    #[command(alias = "rq")]
    Request {
        /// The message left with the action (the leaf's
        /// `--comment`). Optional: no editor opens without it.
        /// Values starting with `-` are taken literally. Global
        /// within `request`, so it parses before the action
        /// (`osc rq -m TEXT wipe ID`) and after it
        /// (`osc rq wipe ID -m TEXT`), like osc.
        #[arg(
            short,
            long,
            alias = "comment",
            global = true,
            allow_hyphen_values = true
        )]
        message: Option<String>,
        /// Hidden unmapped flag: osc's `--force` enforces a wipe
        /// or an approvenew accept past the server checks; the
        /// geectl leaves have no equivalent, so those actions
        /// refuse it instead of dropping it. Actions osc ignores
        /// it on keep ignoring it.
        #[arg(short, long, hide = true, global = true)]
        force: bool,
        #[command(subcommand)]
        action: Option<OscRequestCommand>,
    },
}

/// The shimmed `osc request` actions. Positional shapes and
/// spellings mirror osc; the kebab-case geectl spellings
/// (`set-incident`, `approve-new`) parse as aliases too.
#[derive(Debug, Subcommand)]
pub enum OscRequestCommand {
    /// Set a request's priority (alias: priorize, osc's spelling).
    #[command(alias = "priorize")]
    Prioritize {
        /// The request id.
        id: String,
        /// The priority to set.
        #[arg(value_parser = ["critical", "important", "moderate", "low"])]
        priority: String,
    },
    /// Wipe a request: change its state to deleted.
    Wipe {
        /// The request id.
        id: String,
        /// Hidden unmapped flag: revoking a declined request
        /// instead of wiping it has no geectl equivalent.
        #[arg(long = "or-revoke", hide = true)]
        or_revoke: bool,
    },
    /// Direct a maintenance request into an incident (alias:
    /// set-incident).
    #[command(name = "setincident", alias = "set-incident")]
    SetIncident {
        /// The request id.
        id: String,
        /// The incident number to direct the request into.
        incident: u64,
    },
    /// Clone a request's packages into a branch project.
    Clone {
        /// The request id.
        id: String,
    },
    /// Check out a request's source packages (alias: co).
    #[command(alias = "co")]
    Checkout {
        /// The request id.
        id: String,
    },
    /// Accept every request in `new` state targeting a project
    /// (alias: approve-new). No confirmation prompt: the
    /// invocation is the confirmation, `--dry-run` previews.
    #[command(name = "approvenew", alias = "approve-new")]
    ApproveNew {
        /// The project the new requests target (or `-P`).
        project: Option<String>,
        /// The project the new requests target, by flag.
        #[arg(short = 'P', long = "project")]
        project_flag: Option<String>,
        /// Only requests targeting this package in the project.
        #[arg(short, long)]
        package: Option<String>,
    },
    /// Hidden unshimmed actions: each fails naming the geectl
    /// leaf that covers it instead of a bare parse error. The
    /// trailing words are swallowed so flags osc accepts there
    /// still reach the pointer.
    #[command(name = "list", alias = "ls", hide = true)]
    List {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    #[command(hide = true)]
    Log {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    #[command(hide = true)]
    Show {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    #[command(hide = true)]
    Accept {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    #[command(hide = true)]
    Decline {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    #[command(hide = true)]
    Revoke {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    #[command(hide = true)]
    Reopen {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    #[command(hide = true)]
    Supersede {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    #[command(hide = true)]
    Approve {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    #[command(hide = true)]
    Cancelapproval {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Hidden catch-all: a bare numeric id (osc shows the
    /// request) and any other word reach the pointer error
    /// instead of a bare parse error.
    #[command(external_subcommand, hide = true)]
    Other(Vec<String>),
}

/// Translate parsed osc args into geectl steps. Pure except for the
/// caller-supplied context (instance table, working-copy identity,
/// `-F` text): no config, network, or filesystem reads here, so
/// unit tests pin the whole verb table.
pub fn translate(cli: &OscCli, ctx: &OscContext<'_>) -> Result<OscPlan, GeectlError> {
    let Some(command) = &cli.command else {
        return Err(shim_commands_error());
    };
    let live_default = !cli.dry_run;
    let mut instance = None;
    if let Some(apiurl) = &cli.apiurl {
        instance = Some(alias_for_apiurl(apiurl, ctx.instances)?);
    }
    let live = live_default;
    let mut steps = Vec::new();
    match command {
        OscCommand::Checkout {
            project,
            package,
            revision,
            expand_link: _,
            unexpand_link,
            current_dir,
            output_dir,
            deleted,
            meta,
            source_service_files,
            server_side_source_service_files,
            limit_size,
            native_obs_package,
        } => {
            reject_obs_url(project)?;
            refuse_if(
                *unexpand_link,
                "osc co -u checks out the raw _link; geectl always checks out expanded",
            )?;
            refuse_if(
                *current_dir,
                "checking out into the current directory is not shimmed; run `geectl checkout PROJECT [PACKAGE]` in the parent",
            )?;
            refuse_if(
                output_dir.is_some(),
                "checking out into another directory is not shimmed; run `geectl checkout PROJECT [PACKAGE]` where the copy should live",
            )?;
            refuse_if(
                *deleted,
                "checking out deleted packages is not shimmed; restore the package first",
            )?;
            refuse_if(
                *meta,
                "meta-only checkouts are not shimmed; `geectl remote` reads meta without a checkout",
            )?;
            refuse_if(
                *source_service_files || *server_side_source_service_files,
                "service-file modes are not shimmed; geectl runs services through the precommit gate instead",
            )?;
            refuse_if(
                limit_size.is_some(),
                "limiting the checkout size is not shimmed",
            )?;
            refuse_if(
                *native_obs_package,
                "native-package checkouts are not shimmed",
            )?;
            steps.push(OscStep::Run(checkout_argv(
                project,
                package.as_deref(),
                revision.as_deref(),
                live,
                instance.clone(),
            )));
        }
        OscCommand::Update {
            revision,
            unexpand_link,
            expand_link,
            linkrev,
            source_service_files,
            server_side_source_service_files,
            limit_size,
        } => {
            refuse_if(
                *unexpand_link || *expand_link,
                "an update preserves the checkout's link mode, which is set at checkout time",
            )?;
            refuse_if(linkrev.is_some(), "link revisions are not shimmed")?;
            refuse_if(
                *source_service_files || *server_side_source_service_files,
                "service-file modes are not shimmed",
            )?;
            refuse_if(
                limit_size.is_some(),
                "limiting the update size is not shimmed",
            )?;
            let mut argv = vec!["update".to_string()];
            if let Some(revision) = revision {
                argv.push(flag_value("--rev", revision));
            }
            steps.push(OscStep::Run(geectl_argv(argv, live, instance.clone())));
        }
        OscCommand::Status { show_excluded } => {
            refuse_if(
                *show_excluded,
                "geectl has no excluded-files concept; status shows the worktree state",
            )?;
            steps.push(OscStep::Run(geectl_argv(
                vec!["status".to_string()],
                live,
                instance.clone(),
            )));
        }
        OscCommand::Diff {
            change,
            revision,
            meta,
            plain,
            link,
            missingok,
            unexpand,
        } => {
            refuse_if(
                change.is_some() || revision.is_some(),
                "geectl diff shows the worktree against the base; revisions are not addressable",
            )?;
            refuse_if(
                *meta,
                "geectl diff does not cover meta; `geectl remote` reads meta without a checkout",
            )?;
            refuse_if(
                *plain || *missingok || *unexpand,
                "link and plain diff modes are not shimmed; upstream `osc diff` covers those",
            )?;
            refuse_if(
                *link,
                "link-base diffs are not shimmed; upstream `osc diff --link` covers those",
            )?;
            steps.push(OscStep::Run(geectl_argv(
                vec!["diff".to_string()],
                live,
                instance.clone(),
            )));
        }
        OscCommand::Log {
            project,
            package,
            revision,
            limit,
            patch,
            csv,
            xml,
            meta,
            deleted,
        } => {
            refuse_if(
                *patch,
                "per-revision patches are `geectl remote revision-patch`, which needs a numeric revision",
            )?;
            refuse_if(
                *csv || *xml,
                "machine-readable log formats are not shimmed; geectl log renders text (JSON comes from `remote package-log`)",
            )?;
            refuse_if(
                *meta || *deleted,
                "meta and deleted log reads are not shimmed",
            )?;
            let (project, package) = wc_or_explicit(project, package, ctx, "log")?;
            let mut argv = vec!["remote".to_string(), "package-log".to_string()];
            if let Some(revision) = revision {
                argv.push(flag_value("--range", revision));
            }
            if let Some(limit) = limit {
                argv.push(flag_value("--limit", &limit.to_string()));
            }
            steps.push(OscStep::Run(geectl_argv_positionals(
                argv,
                vec![project, package],
                live,
                instance.clone(),
            )));
        }
        OscCommand::Add { files, force } => {
            refuse_if(*force, "force-adding ignored files is not shimmed")?;
            steps.push(OscStep::Run(geectl_argv_positionals(
                vec!["add".to_string()],
                files.clone(),
                live,
                instance.clone(),
            )));
        }
        OscCommand::Commit {
            message,
            file,
            no_service,
            no_message,
            force,
        } => {
            let _ = (message, file);
            refuse_if(
                *no_message,
                "osc -n files without a message; geectl never files an empty commit — pass -m with the change summary",
            )?;
            refuse_if(
                *force,
                "osc -f allows an empty commit; geectl refuses a clean tree — stage a change first",
            )?;
            // Empty text fails like an empty file does.
            let msg = resolve_message_ctx(ctx)?;
            let mut argv = vec!["commit".to_string(), flag_value("--message", &msg)];
            if *no_service {
                // osc skips the local source services; geectl's
                // closest switch also skips `pre_checkin.sh`, which
                // osc never runs at all (named in docs).
                argv.push("--no-local-services".to_string());
            }
            steps.push(OscStep::Run(geectl_argv(argv, live, instance.clone())));
        }
        OscCommand::SubmitRequest {
            positional,
            message,
            file,
            no_cleanup,
            cleanup,
            yes,
            diff,
            revision,
            supersede,
            nodevelproject,
            separate_requests,
            no_update,
            update_link,
        } => {
            let _ = (message, file);
            if *cleanup && *no_cleanup {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    "`--cleanup` and `--no-cleanup` are mutually exclusive",
                ));
            }
            refuse_if(
                revision.is_some(),
                "sr -r pins the source revision; geectl files the checkout state — update first, then file",
            )?;
            refuse_if(
                supersede.is_some(),
                "sr -s supersedes implicitly while geectl refile also closes same-hop opens; use `geectl request refile --supersede` for that explicit scope",
            )?;
            refuse_if(
                *nodevelproject,
                "sr --nodevelproject skips devel following; pass the target explicitly (`sr DESTPRJ [DESTPKG]`)",
            )?;
            refuse_if(
                *separate_requests,
                "one request per package is not shimmed; file each package separately",
            )?;
            refuse_if(
                *no_update,
                "leaving the source untouched on accept has no geectl equivalent on this leaf",
            )?;
            refuse_if(
                *update_link,
                "transferring the _link file on submit is not shimmed",
            )?;
            let _ = yes;
            let (source_project, source_package, target) = sr_coords(positional, ctx)?;
            // Resolved last: the `-F` read waits for every error above.
            let msg = resolve_message_ctx(ctx)?;
            let mut argv = vec![
                "request".to_string(),
                "file".to_string(),
                flag_value("--source-project", &source_project),
                flag_value("--source-package", &source_package),
            ];
            // Bare `sr` emits no target flags: the leaf resolves
            // the recorded devel linkage for the source (the
            // recorded devel pair, or openSUSE:Factory when the
            // source is that pair), so the plan shows the derived
            // target; the hidden form flag makes the
            // no-recorded-devel refusal name `sr DESTPRJ
            // [DESTPKG]`, the form this surface takes.
            if target.is_none() {
                argv.push("--explicit-target-form=osc-sr".to_string());
            }
            if let Some((target_project, target_package)) = &target {
                argv.push(flag_value("--target-project", target_project));
                argv.push(flag_value("--target-package", target_package));
            }
            argv.push(flag_value("--description", &msg));
            argv.push(flag_value("--changes-entry", &msg));
            if !cleanup {
                // Plain `osc sr` sends no sourceupdate at all: the
                // branch survives accept unless the caller opts into
                // cleanup. Geectl's default is the opposite (delete
                // on accept), so the shim selects update unless
                // `--cleanup` was passed — otherwise a plain submit
                // from a home branch would delete it, and one from a
                // non-home source would be refused outright by the
                // home-only cleanup rule instead of filing.
                argv.push("--without-cleanup".to_string());
            }
            let step_live = live && !diff;
            steps.push(OscStep::Run(geectl_argv(argv, step_live, instance.clone())));
        }
        OscCommand::LocalBuildLog {
            repository,
            arch,
            offset,
            strip_time,
        } => {
            refuse_if(
                offset.is_some(),
                "local log reads take no offset window; read the root's `.build.log` directly for slices",
            )?;
            refuse_if(
                *strip_time,
                "local log reads do not strip time; read the root's `.build.log` directly",
            )?;
            let project = wc_required(ctx, "lbl")?;
            // The leaf takes the coordinates as flags
            // (`log SPEC [--repository --arch]`); the spec
            // directory is the positional. Bare `lbl` emits
            // neither flag: the leaf reads the newest log across
            // the package's build roots. One coordinate alone
            // names no root.
            let mut argv = vec![
                "local-build".to_string(),
                "log".to_string(),
                flag_value("--project", &project),
            ];
            match (repository, arch) {
                (Some(repository), Some(arch)) => {
                    argv.push(flag_value("--repository", repository));
                    argv.push(flag_value("--arch", arch));
                }
                (None, None) => {}
                _ => {
                    return Err(GeectlError::new(
                        ErrorKind::InvalidInput,
                        "osc lbl takes REPOSITORY ARCH together, or neither to read the newest local build log",
                    ));
                }
            }
            steps.push(OscStep::Run(geectl_argv_positionals(
                argv,
                vec![".".to_string()],
                live,
                instance.clone(),
            )));
        }
        OscCommand::RemoteBuildLog {
            positional,
            multibuild_package,
            offset,
            strip_time,
            last,
            lastsucceeded,
        } => {
            refuse_if(
                *last && *lastsucceeded,
                "osc rbl takes --last or --last-succeeded, not both",
            )?;
            let (project, package, repository, arch) = rbl_coords(positional, ctx)?;
            // The single-positional URL form travels verbatim. The
            // check is arity-shaped (everything else empty), not a
            // second URL sniff: a four-coordinate call whose project
            // merely looks like a URL keeps its coordinates and
            // fails at the leaf instead of silently dropping three
            // of them.
            let positionals = if package.is_empty() && repository.is_empty() && arch.is_empty() {
                vec![project]
            } else {
                vec![project, package, repository, arch]
            };
            let mut argv = vec!["build".to_string(), "build-log".to_string()];
            if let Some(flavor) = multibuild_package {
                argv.push(flag_value("--multibuild", flavor));
            }
            if let Some(offset) = offset {
                argv.push(flag_value("--start", &offset.to_string()));
            }
            if *strip_time {
                argv.push("--strip-time".to_string());
            }
            if *last {
                argv.push("--last".to_string());
            }
            if *lastsucceeded {
                argv.push("--last-succeeded".to_string());
            }
            steps.push(OscStep::Run(geectl_argv_positionals(
                argv,
                positionals,
                live,
                instance.clone(),
            )));
        }
        OscCommand::MaintenanceBranch {
            package,
            target_positional,
            target_project,
            attribute,
            update_project_attribute,
            checkout,
            dryrun,
            version,
            noaccess,
            nodevelproject,
        } => {
            refuse_if(*noaccess, "hidden maintenance projects are not shimmed")?;
            refuse_if(
                *nodevelproject,
                "the shim always follows the recorded devel linkage",
            )?;
            if target_positional.is_some() && target_project.is_some() {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    "pass the target project positionally (`mbranch PACKAGE TARGET`) or with --target-project, not both",
                ));
            }
            let target_project = target_positional.as_ref().or(target_project.as_ref());
            let package = match package {
                Some(package) => package.clone(),
                None => {
                    return Err(GeectlError::new(
                        ErrorKind::InvalidInput,
                        "osc mbranch needs the maintained package (`mbranch PACKAGE [TARGET]`); bare `mbranch` lists nothing",
                    ));
                }
            };
            let mut argv = vec![
                "maintenance".to_string(),
                "maintenance-branch".to_string(),
                flag_value("--package", &package),
            ];
            if let Some(target) = target_project {
                argv.push(flag_value("--target-project", target));
            }
            if let Some(attribute) = attribute {
                argv.push(flag_value("--attribute", attribute));
            }
            if let Some(update) = update_project_attribute {
                argv.push(flag_value("--update-project-attribute", update));
            }
            if *version {
                argv.push("--version".to_string());
            }
            // `--version` is a read-only form: it prints the
            // version and never branches, so it forces the dry-run
            // path, and the checkout composition never applies —
            // like osc, where the version only prints in the
            // dry-run listing.
            let branch = geectl_argv(argv, live && !dryrun && !version, instance.clone());
            if *checkout && !version {
                steps.push(OscStep::BranchThenCheckout {
                    branch,
                    live: live && !dryrun,
                });
            } else {
                steps.push(OscStep::Run(branch));
            }
        }
        OscCommand::Maintained { package, attribute } => {
            let package = match package {
                Some(package) => package.clone(),
                None => wc_required_package(ctx, "maintained")?,
            };
            steps.push(OscStep::Run(maintained_argv(
                &package,
                attribute,
                live,
                instance.clone(),
            )));
        }
        OscCommand::Sm { package, attribute } => {
            // `sm` is osc's list-only alias: same leaf as
            // `maintained`, never a branch.
            let package = match package {
                Some(package) => package.clone(),
                None => wc_required_package(ctx, "sm")?,
            };
            steps.push(OscStep::Run(maintained_argv(
                &package,
                attribute,
                live,
                instance.clone(),
            )));
        }

        OscCommand::ImportSrcpkg {
            srpm,
            project,
            name,
            title,
            description,
            delete_old_files,
            commit,
        } => {
            if looks_like_url(srpm) {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    "osc importsrcpkg from a URL is not shimmed; download the SRPM and import the local file",
                ));
            }
            let project = match project {
                Some(project) => {
                    if project.contains('/')
                        || project.contains('\\')
                        || project == "."
                        || project == ".."
                        || project.starts_with('~')
                    {
                        return Err(GeectlError::new(
                            ErrorKind::InvalidInput,
                            "osc importsrcpkg -p takes a project directory in osc; the shim takes the project name: pass -p PROJECT",
                        ));
                    }
                    project.clone()
                }
                None => wc_required(ctx, "importsrcpkg")?,
            };
            let mut argv = vec![
                "import-srcpkg".to_string(),
                flag_value("--project", &project),
            ];
            if let Some(name) = name {
                argv.push(flag_value("--name", name));
            }
            if let Some(title) = title {
                argv.push(flag_value("--title", title));
            }
            if let Some(description) = description {
                argv.push(flag_value("--description", description));
            }
            if *delete_old_files {
                argv.push("--delete-old-files".to_string());
            }
            if *commit {
                argv.push("--commit".to_string());
            }
            steps.push(OscStep::Run(geectl_argv_positionals(
                argv,
                vec![srpm.clone()],
                live,
                instance.clone(),
            )));
        }
        OscCommand::MaintenanceRequest {
            positional,
            message,
            file,
            incident_project,
            incident,
            release_project,
            supersede,
            cleanup,
            no_cleanup,
            enforce_branching,
            attribute,
        } => {
            let _ = (message, file);
            refuse_if(
                *enforce_branching,
                "mr --enforce-branching branches first; branch explicitly, then file the incident",
            )?;
            if attribute.is_some() {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    "mr -a names a custom maintenance attribute; the shim finds the project by the default attribute only — pass --incident-project instead",
                ));
            }
            if *cleanup && *no_cleanup {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    "`--cleanup` and `--no-cleanup` are mutually exclusive",
                ));
            }
            if incident.is_some() && incident_project.is_some() {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    "pass --incident-project or --incident, not both: --incident numbers within the looked-up project, --incident-project names the project outright",
                ));
            }
            if let Some(number) = incident
                && (number.is_empty() || !number.bytes().all(|b| b.is_ascii_digit()))
            {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!("--incident takes the incident number, not {number:?}"),
                ));
            }
            let (source_project, source_packages, release) =
                mr_coords(positional, ctx, release_project.is_some())?;
            // Resolved before the target lookup: a missing message
            // is a usage error, and it must win over a network or
            // credential failure. (`-F -` stdin still blocks here,
            // but only after every other usage check above passed.)
            let description = resolve_message_ctx(ctx)?;
            let target_project = match (incident_project, incident) {
                (Some(explicit), _) => explicit.clone(),
                (None, _) => match &ctx.maintenance_project {
                    Some(lookup) if live => {
                        let base = lookup()?;
                        match incident {
                            Some(number) => format!("{base}:{number}"),
                            None => base,
                        }
                    }
                    _ => {
                        return Err(GeectlError::new(
                            ErrorKind::InvalidInput,
                            "osc mr needs --incident-project here: the maintenance-project lookup reads the server, which a dry-run plan never does",
                        ));
                    }
                },
            };
            let release_project = release_project.clone().or(release);
            let mut argv = if supersede.is_some() {
                vec![
                    "request".to_string(),
                    "refile-maintenance-incident".to_string(),
                ]
            } else {
                vec![
                    "request".to_string(),
                    "file-maintenance-incident".to_string(),
                ]
            };
            argv.push(flag_value("--source-project", &source_project));
            for package in &source_packages {
                argv.push(flag_value("--source-package", package));
            }
            argv.push(flag_value("--target-project", &target_project));
            if let Some(release) = release_project {
                argv.push(flag_value("--release-project", &release));
            }
            argv.push(flag_value("--description", &description));
            if let Some(old) = supersede {
                argv.push(flag_value("--supersede", old));
            }
            // Auto-cleanup matches only the current user's own
            // tree: the login resolves from the authenticated
            // credentials, live only — a dry-run plan never reads,
            // so it never shows the auto-cleanup — and only when
            // the source has the home-branches shape with neither
            // flag passed, so an unrelated filing never pays for
            // (or fails on) the lookup.
            let login = if live
                && !*cleanup
                && !*no_cleanup
                && home_branches_user(&source_project).is_some()
            {
                match &ctx.authenticated_login {
                    Some(lookup) => lookup()?,
                    None => None,
                }
            } else {
                None
            };
            if *cleanup
                || home_branches_default(&source_project, *cleanup, *no_cleanup, login.as_deref())
            {
                argv.push("--with-cleanup".to_string());
            }
            steps.push(OscStep::Run(geectl_argv(argv, live, instance.clone())));
        }
        OscCommand::Request {
            message,
            force,
            action,
        } => {
            let argv = request_argv(message, *force, action)?;
            steps.push(OscStep::Run(geectl_argv(argv, live, instance.clone())));
        }
    }
    Ok(OscPlan {
        steps,
        live,
        instance,
    })
}

/// Translate one `osc request` action into its `geectl request`
/// argv (without `--live`/`--instance`, which the caller adds).
/// The `-m` message is the leaf's `--comment`, optional on every
/// action: osc opens an editor or a confirmation prompt where
/// geectl is non-interactive, so no message means an empty
/// comment and no prompt ever runs. A wipe supplies
/// `--confirm-wipe`: naming the action is the confirmation, in
/// dry-run as in live, where the leaf requires the flag.
fn request_argv(
    message: &Option<String>,
    force: bool,
    action: &Option<OscRequestCommand>,
) -> Result<Vec<String>, GeectlError> {
    let Some(action) = action else {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            "osc request needs an action; shimmed actions: prioritize (priorize), wipe, setincident (set-incident), clone, checkout (co), approvenew (approve-new); the rest run as `geectl request` itself (search, show, log, accept, decline, revoke, supersede)",
        ));
    };
    // The comment every action but checkout leaves; checkout
    // ignores `-m`, like osc, empty or not.
    let comment = |argv: &mut Vec<String>| -> Result<(), GeectlError> {
        if let Some(text) = message {
            if text.trim().is_empty() {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    "the -m message is empty; pass a non-empty message or none",
                ));
            }
            // `=` form: a comment may open with `- `.
            argv.push(format!("--comment={text}"));
        }
        Ok(())
    };
    let force_refusal = |action: &str| -> Result<(), GeectlError> {
        refuse_if(
            force,
            &format!(
                "osc request {action} --force enforces the change past the server checks; the geectl leaf has no equivalent — run it without --force and answer the refusal it reports"
            ),
        )
    };
    let unshimmed = |action: &str, leaf: &str| -> GeectlError {
        GeectlError::new(
            ErrorKind::InvalidInput,
            format!("osc request {action} is not shimmed; run `geectl request {leaf}` instead"),
        )
    };
    let mut argv = vec!["request".to_string()];
    match action {
        OscRequestCommand::Prioritize { id, priority } => {
            argv.push("prioritize".to_string());
            argv.push(id.clone());
            argv.push(priority.clone());
            comment(&mut argv)?;
        }
        OscRequestCommand::Wipe { id, or_revoke } => {
            refuse_if(
                *or_revoke,
                "osc request wipe --or-revoke revokes a declined request instead of wiping it; no geectl equivalent — check the state with `geectl request show` and run `geectl request revoke` or `geectl request wipe` explicitly",
            )?;
            force_refusal("wipe")?;
            argv.push("wipe".to_string());
            argv.push(id.clone());
            argv.push("--confirm-wipe".to_string());
            comment(&mut argv)?;
        }
        OscRequestCommand::SetIncident { id, incident } => {
            argv.push("set-incident".to_string());
            argv.push(id.clone());
            argv.push(incident.to_string());
            comment(&mut argv)?;
        }
        OscRequestCommand::Clone { id } => {
            argv.push("clone".to_string());
            argv.push(id.clone());
            comment(&mut argv)?;
        }
        OscRequestCommand::Checkout { id } => {
            argv.push("checkout".to_string());
            argv.push(id.clone());
        }
        OscRequestCommand::ApproveNew {
            project,
            project_flag,
            package,
        } => {
            force_refusal("approvenew")?;
            let project = match (project, project_flag) {
                (Some(positional), Some(flagged)) if positional != flagged => {
                    return Err(GeectlError::new(
                        ErrorKind::InvalidInput,
                        format!(
                            "osc request approvenew names two projects ({positional} and -P {flagged}); pass one"
                        ),
                    ));
                }
                (Some(positional), _) => positional.clone(),
                (None, Some(flagged)) => flagged.clone(),
                (None, None) => {
                    return Err(GeectlError::new(
                        ErrorKind::InvalidInput,
                        "osc request approvenew needs PROJECT (or -P PROJECT)",
                    ));
                }
            };
            argv.push("approve-new".to_string());
            argv.push(project);
            if let Some(package) = package {
                argv.push("--package".to_string());
                argv.push(package.clone());
            }
            comment(&mut argv)?;
        }
        OscRequestCommand::List { .. } => return Err(unshimmed("list", "search")),
        OscRequestCommand::Log { .. } => return Err(unshimmed("log", "log ID")),
        OscRequestCommand::Show { .. } => return Err(unshimmed("show", "show ID")),
        OscRequestCommand::Accept { .. } => {
            return Err(unshimmed("accept", "accept ID --comment TEXT"));
        }
        OscRequestCommand::Decline { .. } => {
            return Err(unshimmed("decline", "decline ID --comment TEXT"));
        }
        OscRequestCommand::Revoke { .. } => {
            return Err(unshimmed("revoke", "revoke ID --comment TEXT"));
        }
        OscRequestCommand::Reopen { .. } => {
            return Err(unshimmed("reopen", "change-state ID new --comment TEXT"));
        }
        OscRequestCommand::Supersede { .. } => {
            return Err(unshimmed("supersede", "supersede OLD_ID NEW_ID"));
        }
        OscRequestCommand::Approve { .. } => {
            return Err(unshimmed(
                "approve",
                "change-review-state ID accepted --user/--group/--project/--package",
            ));
        }
        OscRequestCommand::Cancelapproval { .. } => {
            return Err(unshimmed(
                "cancelapproval",
                "change-review-state ID new --user/--group/--project/--package",
            ));
        }
        OscRequestCommand::Other(words) => {
            let first = words.first().cloned().unwrap_or_default();
            if !first.is_empty() && first.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(unshimmed(&first, &format!("show {first}")));
            }
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!(
                    "osc request {first} is not a shimmed action; shimmed actions: prioritize (priorize), wipe, setincident (set-incident), clone, checkout (co), approvenew (approve-new); the rest run as `geectl request` itself (search, show, log, accept, decline, revoke, supersede)"
                ),
            ));
        }
    }
    Ok(argv)
}

/// The `-m`/`-F` flags of a filing verb, if it is one: the single
/// place mapping verbs to their message flags, so the caller and
/// the translator cannot disagree about which verbs file.
pub fn message_source(cli: &OscCli) -> (Option<&str>, Option<&str>) {
    match &cli.command {
        Some(OscCommand::Commit { message, file, .. })
        | Some(OscCommand::SubmitRequest { message, file, .. })
        | Some(OscCommand::MaintenanceRequest { message, file, .. }) => {
            (message.as_deref(), file.as_deref())
        }
        _ => (None, None),
    }
}

/// The `-m`/`-F` message every filing needs: `-m` and `-F`
/// together is an error (one message, one source); neither is an
/// error too (geectl never files an empty description). Empty or
/// whitespace-only text fails either way, so a custom reader
/// cannot smuggle in a blank description.
pub fn resolve_message(
    message: Option<&str>,
    file_text: Option<&str>,
) -> Result<String, GeectlError> {
    match (message, file_text) {
        (Some(_), Some(_)) => Err(GeectlError::new(
            ErrorKind::InvalidInput,
            "pass -m or -F, not both",
        )),
        (Some(text), None) if text.trim().is_empty() => Err(GeectlError::new(
            ErrorKind::InvalidInput,
            "the -m message is empty; pass a non-empty message",
        )),
        (Some(text), None) => Ok(text.to_string()),
        (None, Some(text)) if text.trim().is_empty() => Err(GeectlError::new(
            ErrorKind::InvalidInput,
            "the -F message is empty; pass a non-empty file",
        )),
        (None, Some(text)) => Ok(text.to_string()),
        (None, None) => Err(GeectlError::new(
            ErrorKind::InvalidInput,
            "a message is required (-m/--message or -F/--file); geectl never files an empty description",
        )),
    }
}

/// The combined message for a filing verb: the mutual exclusion
/// checks first, so `osc ci -m x -F -` fails fast instead of
/// blocking on stdin, and a missing file never masks it. The `-F`
/// read itself stays last among these, after every usage error in
/// the calling arm.
fn resolve_message_ctx(ctx: &OscContext<'_>) -> Result<String, GeectlError> {
    if ctx.message.is_some() && ctx.message_file.is_some() {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            "pass -m or -F, not both",
        ));
    }
    let file_text = match &ctx.message_file {
        Some(path) => Some((ctx.read_file)(path)?),
        None => None,
    };
    resolve_message(ctx.message.as_deref(), file_text.as_deref())
}

/// Resolve the working copy through the context's lazy
/// resolver: `None` outside a checkout, an error only for a truly
/// broken record.
fn wc_identity(ctx: &OscContext<'_>) -> Result<Option<WorkingCopyIdentity>, GeectlError> {
    (ctx.working_copy)()
}

/// The working-copy project, or an error naming the fix (run
/// inside a checkout or pass explicit coordinates).
fn wc_required(ctx: &OscContext<'_>, verb: &str) -> Result<String, GeectlError> {
    match wc_identity(ctx)? {
        Some(wc) => Ok(wc.project.clone()),
        None => Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!(
                "osc {verb} needs a project here: run inside a geectl working copy or pass explicit coordinates"
            ),
        )),
    }
}

/// The working-copy package, or the same error for package-shaped verbs.
fn wc_required_package(ctx: &OscContext<'_>, verb: &str) -> Result<String, GeectlError> {
    match wc_identity(ctx)? {
        Some(wc) => Ok(wc.package.clone()),
        None => Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!(
                "osc {verb} needs a package here: run inside a geectl checkout or pass one explicitly"
            ),
        )),
    }
}

/// True for the single-positional build-log URL form (API or web-UI
/// shape): it travels verbatim as geectl's URL coordinate.
fn looks_like_url(positional: &str) -> bool {
    positional.starts_with("http://") || positional.starts_with("https://")
}

/// Resolve `sr` positionals: none (source from the working copy,
/// target from the source's recorded devel linkage — the recorded
/// devel pair, or openSUSE:Factory when the source is that pair —
/// resolved by the `request file` leaf), `[DESTPRJ [DESTPKG]]`
/// (source from the working copy), or
/// `[SOURCEPRJ SOURCEPKG DESTPRJ [DESTPKG]]`.
/// The two-positional split is osc's: with two, both name the
/// target. The source resolves lazily so fully explicit filings
/// never touch the working copy.
#[allow(clippy::type_complexity)]
fn sr_coords(
    positional: &[String],
    ctx: &OscContext<'_>,
) -> Result<(String, String, Option<(String, String)>), GeectlError> {
    fn sr_source(ctx: &OscContext<'_>) -> Result<(String, String), GeectlError> {
        match wc_identity(ctx)? {
            Some(wc) => Ok((wc.project, wc.package)),
            None => Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "osc sr needs a source here: run inside a geectl checkout or pass SOURCEPRJ SOURCEPKG DESTPRJ [DESTPKG]",
            )),
        }
    }
    match positional {
        [] => {
            let (source_project, source_package) = sr_source(ctx)?;
            Ok((source_project, source_package, None))
        }
        [dest] => {
            let (source_project, source_package) = sr_source(ctx)?;
            Ok((
                source_project,
                source_package.clone(),
                Some((dest.clone(), source_package)),
            ))
        }
        [dest_project, dest_package] => {
            let (source_project, source_package) = sr_source(ctx)?;
            Ok((
                source_project,
                source_package,
                Some((dest_project.clone(), dest_package.clone())),
            ))
        }
        [src_project, src_package, dest_project] => Ok((
            src_project.clone(),
            src_package.clone(),
            Some((dest_project.clone(), src_package.clone())),
        )),
        [src_project, src_package, dest_project, dest_package] => Ok((
            src_project.clone(),
            src_package.clone(),
            Some((dest_project.clone(), dest_package.clone())),
        )),
        _ => Err(GeectlError::new(
            ErrorKind::InvalidInput,
            "osc sr takes DESTPRJ [DESTPKG] or SOURCEPRJ SOURCEPKG DESTPRJ [DESTPKG]",
        )),
    }
}

/// Resolve `rbl` positionals: four coordinates, or two (repository
/// and arch with the rest from the working copy), or one build-log
/// URL. Anything else names the shapes instead of guessing.
fn rbl_coords(
    positional: &[String],
    ctx: &OscContext<'_>,
) -> Result<(String, String, String, String), GeectlError> {
    match positional {
        [url] if looks_like_url(url) => {
            Ok((url.clone(), String::new(), String::new(), String::new()))
        }
        [project, package, repository, arch] => Ok((
            project.clone(),
            package.clone(),
            repository.clone(),
            arch.clone(),
        )),
        [repository, arch] => match wc_identity(ctx)? {
            Some(wc) => Ok((wc.project, wc.package, repository.clone(), arch.clone())),
            None => Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "osc rbl with REPOSITORY ARCH needs a working copy (run inside a geectl checkout or pass PROJECT PACKAGE REPOSITORY ARCH)",
            )),
        },
        _ => Err(GeectlError::new(
            ErrorKind::InvalidInput,
            "osc rbl takes PROJECT PACKAGE REPOSITORY ARCH, REPOSITORY ARCH (in a checkout), or one build-log URL",
        )),
    }
}

/// Resolve `mr` positionals: none or `.` (the working copy),
/// `[SOURCEPROJECT]` (an error: with no packages there is nothing
/// to file, like osc's failure), or `[SOURCEPROJECT PACKAGES...
/// [RELEASEPROJECT]]` where the last of several is the release
/// project (osc errors on exactly two, same as here). With an
/// explicit `--release-project` every trailing positional is a
/// package instead: the flag already names the release, so nothing
/// is silently dropped.
#[allow(clippy::type_complexity)]
fn mr_coords(
    positional: &[String],
    ctx: &OscContext<'_>,
    release_flag: bool,
) -> Result<(String, Vec<String>, Option<String>), GeectlError> {
    if positional.is_empty() || positional == [".".to_string()] {
        return match wc_identity(ctx)? {
            Some(wc) => Ok((wc.project, vec![wc.package], None)),
            None => Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "osc mr needs source coordinates here: run inside a geectl checkout or pass SOURCEPROJECT PACKAGES [RELEASEPROJECT]",
            )),
        };
    }
    if release_flag {
        // The flag names the release: every trailing positional is
        // a package, and the two-positional ambiguity is gone.
        if positional.len() < 2 {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "osc mr with only a source project files zero packages; pass PACKAGES too",
            ));
        }
        return Ok((positional[0].clone(), positional[1..].to_vec(), None));
    }
    if positional.len() == 1 {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            "osc mr with only a source project files zero packages; pass PACKAGES [RELEASEPROJECT] too",
        ));
    }
    if positional.len() == 2 {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            "source package defined, but no release project: pass PACKAGES RELEASEPROJECT (`mr SOURCEPROJECT PACKAGES RELEASEPROJECT`)",
        ));
    }
    // Three or more: the source project first, the release project
    // last, the packages between (osc removes the release from the
    // package list the same way).
    let source_project = positional[0].clone();
    let release = positional[positional.len() - 1].clone();
    let packages = positional[1..positional.len() - 1].to_vec();
    Ok((source_project, packages, Some(release)))
}

/// The user segment of a `home:<user>:branches:<...>` source,
/// when the source has that shape: the project must be exactly
/// `home:<user>:branches:<...>` — deeper nesting under another
/// user's tree is not a branch source.
fn home_branches_user(source_project: &str) -> Option<&str> {
    let mut parts = source_project.split(':');
    match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some("home"), Some(user), Some("branches"), Some(_)) if !user.is_empty() => Some(user),
        _ => None,
    }
}

/// Whether a maintenance filing auto-deletes its source on accept:
/// osc deletes only from the current user's own
/// `home:<login>:branches:` tree (or with `--cleanup`); geectl
/// defaults the incident to survive, so the shim opts in exactly
/// on that rule. `login` is the authenticated login, or `None`
/// when it is not known — a foreign tree never matches, and
/// neither does a token-only credential, which carries no login.
fn home_branches_default(
    source_project: &str,
    cleanup: bool,
    no_cleanup: bool,
    login: Option<&str>,
) -> bool {
    if cleanup || no_cleanup {
        return false;
    }
    match (home_branches_user(source_project), login) {
        (Some(user), Some(login)) => user == login,
        _ => false,
    }
}

/// Resolve the maintenance project for an `mr` filing that names
/// no `--incident-project`: the project carrying the
/// `OBS:MaintenanceProject` attribute, like osc's own lookup.
/// Live only (main never calls this on a dry-run plan); requires
/// OBS credentials.
pub fn resolve_incident_target(
    debug: &Debug,
    instance: Option<&str>,
) -> Result<String, GeectlError> {
    let http = UreqClient::new(Timeout::default())?.with_debug(debug.clone());
    let path = config::config_path()?;
    let file_config = config::load_config_at(&path)?;
    let base = config::obs_base_url(instance, &file_config)?;
    let default_url = config::obs_base_url(None, &file_config)?;
    let credentials =
        EnvObsAuth::credentials_for_call(&base, &default_url, instance, &file_config.instances)?;
    let client =
        ObsClient::with_base_and_credentials(&http, &base, credentials)?.with_debug(debug.clone());
    client.maintenance_project(None)
}

/// Resolve the authenticated OBS login for an `mr` filing's
/// auto-cleanup match: the username the configured
/// credentials carry (Basic or Signature), or `None` when
/// they carry none (no credentials, a token). Live only (main never calls
/// this on a dry-run plan); it reads the config and the
/// credentials, like the maintenance-project lookup, but makes
/// no network call.
pub fn resolve_authenticated_login(instance: Option<&str>) -> Result<Option<String>, GeectlError> {
    let path = config::config_path()?;
    let file_config = config::load_config_at(&path)?;
    let base = config::obs_base_url(instance, &file_config)?;
    let default_url = config::obs_base_url(None, &file_config)?;
    // No network call: an unflagged absence reads as no login,
    // while a flagged alias with no credentials still fails
    // closed naming its variables.
    let credentials = match instance {
        Some(_) => {
            EnvObsAuth::credentials_for_call(&base, &default_url, instance, &file_config.instances)
                .map(Some)?
        }
        None => {
            EnvObsAuth::credentials_for_url_optional(&base, &default_url, &file_config.instances)?
        }
    };
    Ok(credentials
        .as_ref()
        .and_then(|credentials| credentials.username())
        .map(str::to_string))
}

/// Fail when an unmapped flag was passed, naming the gap
/// instead of leaving clap's bare usage. The message always says
/// what to do instead (or that nothing covers it).
fn refuse_if(present: bool, message: &str) -> Result<(), GeectlError> {
    if present {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            message.to_string(),
        ));
    }
    Ok(())
}

/// The shared `maintained-instances` argv behind `maintained`
/// and `sm`: the verbs differ only in name, never in behavior.
fn maintained_argv(
    package: &str,
    attribute: &Option<String>,
    live: bool,
    instance: Option<String>,
) -> Vec<OsString> {
    let mut argv = vec![
        "maintenance".to_string(),
        "maintained-instances".to_string(),
        flag_value("--package", package),
    ];
    if let Some(attribute) = attribute {
        argv.push(flag_value("--attribute", attribute));
    }
    geectl_argv(argv, live, instance)
}

/// The verbs osc documents: anything else fails naming them, with
/// the pointer to geectl for the rest.
fn shim_commands_error() -> GeectlError {
    GeectlError::new(
        ErrorKind::InvalidInput,
        "no osc command given; shimmed verbs: checkout (co), update (up), status (st), diff, log, add, commit (ci, checkin), submit-request (sr, submitreq), local-build-log (lbl), remote-build-log (rbl, rbuildlog, remotebuildlog), mbranch, maintained, sm, importsrcpkg, maintenance-request (mr), request (rq); everything else runs as geectl itself",
    )
}

/// Reject the `obs://` DISTURL checkout form: geectl checks out by
/// project and package, not by build-result URL.
fn reject_obs_url(project: &str) -> Result<(), GeectlError> {
    if project.starts_with("obs://") {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            "obs:// DISTURL checkouts are not shimmed; pass PROJECT [PACKAGE] (`geectl checkout`) instead",
        ));
    }
    Ok(())
}

/// Resolve log-style coordinates: both explicit, or both from the
/// working copy. Mixed forms name the gap instead of guessing.
fn wc_or_explicit(
    project: &Option<String>,
    package: &Option<String>,
    ctx: &OscContext<'_>,
    verb: &str,
) -> Result<(String, String), GeectlError> {
    match (project, package) {
        (Some(project), Some(package)) => Ok((project.clone(), package.clone())),
        (None, None) => match wc_identity(ctx)? {
            Some(wc) => Ok((wc.project, wc.package)),
            None => Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!(
                    "osc {verb} needs PROJECT PACKAGE outside a working copy (run inside a geectl checkout or pass both)"
                ),
            )),
        },
        _ => Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!(
                "osc {verb} takes PROJECT PACKAGE together, or neither (the working copy supplies both)"
            ),
        )),
    }
}

/// One `--flag=value` token. The `=` binds the value even when
/// it starts with `-`, so a value the osc parse accepted (glued
/// or after `--`) cannot re-read as a flag on the second parse.
fn flag_value(flag: &str, value: &str) -> String {
    format!("{flag}={value}")
}

/// Build a geectl argv: `geectl` first (clap parses argv[0] as the
/// program), then the leaf args, then `--live` / `--instance` when
/// set. Dry-run is the absence of `--live`, like plain geectl.
fn geectl_argv(argv: Vec<String>, live: bool, instance: Option<String>) -> Vec<OsString> {
    geectl_argv_positionals(argv, Vec::new(), live, instance)
}

/// Build a geectl argv for a leaf that takes positionals: leaf
/// flags first, then the globals, then `--`, then the
/// positionals. The separator preserves the positional boundary
/// the osc parse accepted, so a dash-leading positional (an SRPM
/// named `-foo.src.rpm`, a file named `-foo`) binds as a
/// positional on the second parse instead of reading as a flag,
/// and the appended globals still bind as globals.
fn geectl_argv_positionals(
    argv: Vec<String>,
    positionals: Vec<String>,
    live: bool,
    instance: Option<String>,
) -> Vec<OsString> {
    let mut full = vec![OsString::from("geectl")];
    full.extend(argv.into_iter().map(OsString::from));
    if live {
        full.push(OsString::from("--live"));
    }
    if let Some(alias) = instance {
        full.push(OsString::from(flag_value("--instance", &alias)));
    }
    if !positionals.is_empty() {
        full.push(OsString::from("--"));
        full.extend(positionals.into_iter().map(OsString::from));
    }
    full
}

/// The `checkout` step argv, shared by the `co` translation and
/// the `mbranch -c` composition in the binary: one construction,
/// so the positional binding cannot drift between them.
pub fn checkout_argv(
    project: &str,
    package: Option<&str>,
    revision: Option<&str>,
    live: bool,
    instance: Option<String>,
) -> Vec<OsString> {
    let mut argv = vec!["checkout".to_string()];
    if let Some(revision) = revision {
        argv.push(flag_value("--rev", revision));
    }
    let mut positionals = vec![project.to_string()];
    if let Some(package) = package {
        positionals.push(package.to_string());
    }
    geectl_argv_positionals(argv, positionals, live, instance)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn no_wc() -> Result<Option<WorkingCopyIdentity>, GeectlError> {
        Ok(None)
    }

    fn some_wc() -> Result<Option<WorkingCopyIdentity>, GeectlError> {
        Ok(Some(WorkingCopyIdentity {
            project: "WP".to_string(),
            package: "WQ".to_string(),
        }))
    }

    fn no_read(_path: &str) -> Result<String, GeectlError> {
        panic!("must not read files for this translation");
    }

    fn canned_read(_path: &str) -> Result<String, GeectlError> {
        Ok("canned".to_string())
    }

    fn ctx<'a>(
        instances: &'a [(String, String)],
        working_copy: &'a dyn Fn() -> Result<Option<WorkingCopyIdentity>, GeectlError>,
    ) -> OscContext<'a> {
        OscContext {
            instances,
            working_copy,
            message: None,
            message_file: None,
            read_file: &no_read,
            maintenance_project: None,
            authenticated_login: None,
        }
    }

    fn ctx_msg<'a>(
        instances: &'a [(String, String)],
        working_copy: &'a dyn Fn() -> Result<Option<WorkingCopyIdentity>, GeectlError>,
        message: &str,
    ) -> OscContext<'a> {
        OscContext {
            instances,
            working_copy,
            message: Some(message.to_string()),
            message_file: None,
            read_file: &no_read,
            maintenance_project: None,
            authenticated_login: None,
        }
    }

    fn maintenance_stub() -> Result<String, GeectlError> {
        Ok("M".to_string())
    }

    fn mr_ctx() -> OscContext<'static> {
        OscContext {
            instances: &[],
            working_copy: &no_wc,
            message: Some("fix".to_string()),
            message_file: None,
            read_file: &no_read,
            maintenance_project: Some(&maintenance_stub),
            authenticated_login: None,
        }
    }

    fn parse(args: &[&str]) -> OscCli {
        OscCli::try_parse_from(args).unwrap_or_else(|e| panic!("parse {args:?}: {e}"))
    }

    fn run_step(plan: &OscPlan) -> &[OsString] {
        let [OscStep::Run(argv)] = plan.steps.as_slice() else {
            panic!("expected one Run step: {:?}", plan.steps);
        };
        argv
    }

    fn to_std(argv: &[OsString]) -> Vec<String> {
        argv.iter()
            .map(|s| s.to_string_lossy().into_owned())
            .collect()
    }

    fn second_parse(argv: &[OsString]) -> crate::cli::Cli {
        crate::cli::Cli::try_parse_from(argv.iter().map(|s| s.as_os_str()))
            .unwrap_or_else(|e| panic!("second parse {argv:?}: {e}"))
    }

    #[test]
    fn detects_the_osc_argv0() {
        assert!(is_osc_argv0(OsStr::new("osc")));
        assert!(is_osc_argv0(OsStr::new("/usr/local/bin/osc")));
        assert!(is_osc_argv0(OsStr::new("osc.exe")));
        assert!(!is_osc_argv0(OsStr::new("geectl")));
        assert!(!is_osc_argv0(OsStr::new("osc-5.5")));
        assert!(!is_osc_argv0(OsStr::new("")));
    }

    #[test]
    fn bare_osc_names_the_verbs() {
        let cli = parse(&["osc"]);
        let err = translate(&cli, &ctx(&[], &no_wc)).unwrap_err();
        assert!(err.context.contains("checkout (co)"));
        assert!(err.context.contains("maintenance-request (mr)"));
        assert!(err.context.contains("request (rq)"));
    }

    #[test]
    fn unknown_verb_fails_at_parse() {
        let err = OscCli::try_parse_from(["osc", "build"]).unwrap_err();
        assert!(err.to_string().contains("unrecognized subcommand"));
    }

    #[test]
    fn checkout_maps_project_package_rev() {
        let cli = parse(&["osc", "co", "openSUSE:Factory", "foo", "-r", "42"]);
        let plan = translate(&cli, &ctx(&[], &no_wc)).unwrap();
        assert!(plan.live);
        assert_eq!(
            to_std(run_step(&plan)),
            [
                "geectl",
                "checkout",
                "--rev=42",
                "--live",
                "--",
                "openSUSE:Factory",
                "foo"
            ]
        );
    }

    #[test]
    fn checkout_project_only_and_expand_link_noop() {
        let cli = parse(&["osc", "checkout", "openSUSE:Factory", "-e"]);
        let plan = translate(&cli, &ctx(&[], &no_wc)).unwrap();
        assert_eq!(
            to_std(run_step(&plan)),
            ["geectl", "checkout", "--live", "--", "openSUSE:Factory"]
        );
    }

    #[test]
    fn checkout_rejects_obs_url() {
        let cli = parse(&["osc", "co", "obs://build.opensuse.org/x/y"]);
        let err = translate(&cli, &ctx(&[], &no_wc)).unwrap_err();
        assert!(err.context.contains("DISTURL"));
    }

    #[test]
    fn update_is_bare_with_optional_rev() {
        let cli = parse(&["osc", "up"]);
        let plan = translate(&cli, &ctx(&[], &no_wc)).unwrap();
        assert_eq!(to_std(run_step(&plan)), ["geectl", "update", "--live"]);
        let cli = parse(&["osc", "update", "-r", "7"]);
        let plan = translate(&cli, &ctx(&[], &no_wc)).unwrap();
        assert_eq!(
            to_std(run_step(&plan)),
            ["geectl", "update", "--rev=7", "--live"]
        );
    }

    #[test]
    fn status_and_diff_are_bare() {
        for verb in ["st", "status", "diff"] {
            let cli = parse(&["osc", verb]);
            let plan = translate(&cli, &ctx(&[], &no_wc)).unwrap();
            let want = if verb == "diff" { "diff" } else { "status" };
            assert_eq!(to_std(run_step(&plan)), ["geectl", want, "--live"]);
        }
    }

    #[test]
    fn log_takes_explicit_or_working_copy_coords() {
        let cli = parse(&["osc", "log", "P", "Q", "-r", "3", "-l", "10"]);
        let plan = translate(&cli, &ctx(&[], &no_wc)).unwrap();
        assert_eq!(
            to_std(run_step(&plan)),
            [
                "geectl",
                "remote",
                "package-log",
                "--range=3",
                "--limit=10",
                "--live",
                "--",
                "P",
                "Q"
            ]
        );
        let cli = parse(&["osc", "log"]);
        let plan = translate(&cli, &ctx(&[], &some_wc)).unwrap();
        assert!(to_std(run_step(&plan)).iter().any(|i| i == "WP"));
    }

    #[test]
    fn log_mixed_coords_fail() {
        let cli = parse(&["osc", "log", "P"]);
        let err = translate(&cli, &ctx(&[], &no_wc)).unwrap_err();
        assert!(err.context.contains("together, or neither"));
    }

    #[test]
    fn commit_needs_a_message() {
        let cli = parse(&["osc", "ci"]);
        let err = translate(&cli, &ctx_msg(&[], &no_wc, "")).unwrap_err();
        assert!(err.context.contains("-m"));
        let cli = parse(&["osc", "commit", "-m", "fix it"]);
        let plan = translate(&cli, &ctx_msg(&[], &no_wc, "fix it")).unwrap();
        assert_eq!(
            to_std(run_step(&plan)),
            ["geectl", "commit", "--message=fix it", "--live"]
        );
    }

    #[test]
    fn commit_no_service_maps_to_no_local_services() {
        let cli = parse(&["osc", "ci", "-m", "x", "--noservice"]);
        let plan = translate(&cli, &ctx_msg(&[], &no_wc, "x")).unwrap();
        assert_eq!(
            to_std(run_step(&plan)),
            [
                "geectl",
                "commit",
                "--message=x",
                "--no-local-services",
                "--live"
            ]
        );
    }

    #[test]
    fn commit_refuses_empty_and_missing_messages() {
        let cli = parse(&["osc", "ci", "-m", ""]);
        let err = translate(&cli, &ctx_msg(&[], &no_wc, "")).unwrap_err();
        assert!(err.context.contains("-m"));
        // `-n` parses but is refused with the pointer: geectl never
        // files an empty commit.
        let cli = parse(&["osc", "ci", "-n"]);
        let err = translate(&cli, &ctx_msg(&[], &no_wc, "x")).unwrap_err();
        assert!(err.context.contains("-m"));
        let cli = parse(&["osc", "ci", "-f", "-m", "x"]);
        let err = translate(&cli, &ctx_msg(&[], &no_wc, "x")).unwrap_err();
        assert!(err.context.contains("clean tree"));
    }

    #[test]
    fn resolve_message_picks_one_source() {
        assert_eq!(resolve_message(Some("a"), None).unwrap(), "a");
        assert_eq!(resolve_message(None, Some("b")).unwrap(), "b");
        assert!(resolve_message(Some("a"), Some("b")).is_err());
        assert!(resolve_message(None, None).is_err());
        assert!(resolve_message(Some("  "), None).is_err());
    }

    #[test]
    fn sr_full_coords() {
        let cli = parse(&["osc", "sr", "SP", "SPKG", "TP", "TPKG", "-m", "msg"]);
        let plan = translate(&cli, &ctx_msg(&[], &no_wc, "msg")).unwrap();
        assert_eq!(
            to_std(run_step(&plan)),
            [
                "geectl",
                "request",
                "file",
                "--source-project=SP",
                "--source-package=SPKG",
                "--target-project=TP",
                "--target-package=TPKG",
                "--description=msg",
                "--changes-entry=msg",
                "--without-cleanup",
                "--live",
            ]
        );
    }

    #[test]
    fn sr_cleanup_flag_keeps_the_delete_default() {
        let cli = parse(&[
            "osc",
            "sr",
            "SP",
            "SPKG",
            "TP",
            "TPKG",
            "-m",
            "msg",
            "--cleanup",
        ]);
        let plan = translate(&cli, &ctx_msg(&[], &no_wc, "msg")).unwrap();
        let argv = to_std(run_step(&plan));
        assert!(!argv.iter().any(|i| i == "--without-cleanup"));
        assert!(argv.iter().any(|i| i == "--live"));
    }

    #[test]
    fn sr_dest_only_uses_the_working_copy_source() {
        let cli = parse(&["osc", "sr", "TP", "-m", "msg"]);
        let plan = translate(&cli, &ctx_msg(&[], &some_wc, "msg")).unwrap();
        let argv = to_std(run_step(&plan));
        assert!(argv.iter().any(|i| i == "--source-project=WP"));
        assert!(argv.iter().any(|i| i == "--target-project=TP"));
        // The destination package defaults to the source package.
        assert!(argv.iter().any(|i| i == "--target-package=WQ"));
    }

    #[test]
    fn sr_three_positionals_default_the_dest_package() {
        let cli = parse(&["osc", "sr", "SP", "SPKG", "TP", "-m", "msg"]);
        let plan = translate(&cli, &ctx_msg(&[], &no_wc, "msg")).unwrap();
        let argv = to_std(run_step(&plan));
        assert!(argv.iter().any(|i| i == "--target-package=SPKG"));
    }

    #[test]
    fn sr_bare_omits_the_target_for_the_recorded_devel_linkage() {
        // Bare `sr` in a checkout files the checkout source with
        // no target flags: the `request file` leaf resolves the
        // recorded devel linkage (the recorded devel pair, or
        // openSUSE:Factory when the source is that pair) and
        // refuses naming `sr DESTPRJ [DESTPKG]` when none is
        // recorded — the hidden form flag carries that naming.
        let cli = parse(&["osc", "sr", "-m", "msg"]);
        let plan = translate(&cli, &ctx_msg(&[], &some_wc, "msg")).unwrap();
        assert_eq!(
            to_std(run_step(&plan)),
            [
                "geectl",
                "request",
                "file",
                "--source-project=WP",
                "--source-package=WQ",
                "--explicit-target-form=osc-sr",
                "--description=msg",
                "--changes-entry=msg",
                "--without-cleanup",
                "--live",
            ]
        );
        // Bare `sr` still needs the checkout source.
        let cli = parse(&["osc", "sr", "-m", "msg"]);
        let err = translate(&cli, &ctx_msg(&[], &no_wc, "msg")).unwrap_err();
        assert!(err.context.contains("source"), "{}", err.context);
        // Two positionals name the target; the source is missing.
        let cli = parse(&["osc", "sr", "A", "B", "-m", "msg"]);
        let err = translate(&cli, &ctx_msg(&[], &no_wc, "msg")).unwrap_err();
        assert!(err.context.contains("source"));
    }

    #[test]
    fn sr_cleanup_flags() {
        // --cleanup keeps geectl's delete-on-accept default: no flag emitted.
        let cli = parse(&["osc", "sr", "TP", "-m", "msg", "--cleanup"]);
        let plan = translate(&cli, &ctx_msg(&[], &some_wc, "msg")).unwrap();
        assert!(
            !to_std(run_step(&plan))
                .iter()
                .any(|i| i == "--without-cleanup")
        );
        // Plain `sr` sends no sourceupdate in osc (the branch
        // survives); geectl defaults the other way, so the shim
        // selects update explicitly.
        let cli = parse(&["osc", "sr", "TP", "-m", "msg"]);
        let plan = translate(&cli, &ctx_msg(&[], &some_wc, "msg")).unwrap();
        assert!(
            to_std(run_step(&plan))
                .iter()
                .any(|i| i == "--without-cleanup")
        );
        let cli = parse(&["osc", "sr", "TP", "-m", "msg", "--no-cleanup"]);
        let plan = translate(&cli, &ctx_msg(&[], &some_wc, "msg")).unwrap();
        assert!(
            to_std(run_step(&plan))
                .iter()
                .any(|i| i == "--without-cleanup")
        );
        let cli = parse(&["osc", "sr", "TP", "-m", "msg", "--cleanup", "--no-cleanup"]);
        let err = translate(&cli, &ctx_msg(&[], &some_wc, "msg")).unwrap_err();
        assert!(err.context.contains("mutually exclusive"));
    }

    #[test]
    fn sr_diff_is_a_dry_run() {
        let cli = parse(&["osc", "sr", "TP", "-m", "msg", "-d"]);
        let plan = translate(&cli, &ctx_msg(&[], &some_wc, "msg")).unwrap();
        assert!(!to_std(run_step(&plan)).iter().any(|i| i == "--live"));
    }

    #[test]
    fn lbl_bare_reads_the_newest_log() {
        // Bare `lbl` in a checkout omits the coordinates: the
        // `local-build log` leaf reads the newest log across the
        // package's build roots.
        let cli = parse(&["osc", "lbl"]);
        let plan = translate(&cli, &ctx(&[], &some_wc)).unwrap();
        assert_eq!(
            to_std(run_step(&plan)),
            [
                "geectl",
                "local-build",
                "log",
                "--project=WP",
                "--live",
                "--",
                ".",
            ]
        );
        // One coordinate alone names no root.
        let cli = parse(&["osc", "lbl", "standard"]);
        let err = translate(&cli, &ctx(&[], &some_wc)).unwrap_err();
        assert!(err.context.contains("together"), "{}", err.context);
        // Bare `lbl` still needs the checkout project.
        let cli = parse(&["osc", "lbl"]);
        let err = translate(&cli, &ctx(&[], &no_wc)).unwrap_err();
        assert!(err.context.contains("working copy"), "{}", err.context);
    }

    #[test]
    fn lbl_needs_repo_arch_and_a_checkout() {
        let cli = parse(&["osc", "lbl", "standard", "x86_64"]);
        let plan = translate(&cli, &ctx(&[], &some_wc)).unwrap();
        assert_eq!(
            to_std(run_step(&plan)),
            [
                "geectl",
                "local-build",
                "log",
                "--project=WP",
                "--repository=standard",
                "--arch=x86_64",
                "--live",
                "--",
                ".",
            ]
        );
        let cli = parse(&["osc", "lbl", "standard", "x86_64"]);
        let err = translate(&cli, &ctx(&[], &no_wc)).unwrap_err();
        assert!(err.context.contains("working copy"));
    }

    #[test]
    fn rbl_four_coords() {
        let cli = parse(&["osc", "rbl", "P", "Q", "R", "A", "-o", "-100", "-s"]);
        let plan = translate(&cli, &ctx(&[], &no_wc)).unwrap();
        assert_eq!(
            to_std(run_step(&plan)),
            [
                "geectl",
                "build",
                "build-log",
                "--start=-100",
                "--strip-time",
                "--live",
                "--",
                "P",
                "Q",
                "R",
                "A",
            ]
        );
    }

    #[test]
    fn message_source_names_the_filing_verbs() {
        for argv in [
            vec!["osc", "ci", "-m", "x"],
            vec!["osc", "sr", "TP", "-m", "x"],
            vec!["osc", "mr", "SP", "a", "REL", "-m", "x"],
        ] {
            let cli = parse(&argv);
            let (message, file) = message_source(&cli);
            assert_eq!((message, file), (Some("x"), None));
        }
        let cli = parse(&["osc", "st"]);
        assert_eq!(message_source(&cli), (None, None));
        let cli = parse(&["osc", "ci", "-F", "f"]);
        assert_eq!(message_source(&cli), (None, Some("f")));
    }

    #[test]
    fn rbl_two_coords_use_the_checkout() {
        let cli = parse(&["osc", "rbl", "R", "A", "-M", "flav", "--last"]);
        let plan = translate(&cli, &ctx(&[], &some_wc)).unwrap();
        assert_eq!(
            to_std(run_step(&plan)),
            [
                "geectl",
                "build",
                "build-log",
                "--multibuild=flav",
                "--last",
                "--live",
                "--",
                "WP",
                "WQ",
                "R",
                "A",
            ]
        );
        let cli = parse(&["osc", "rbl", "R", "A", "--lastsucceeded"]);
        let plan = translate(&cli, &ctx(&[], &some_wc)).unwrap();
        assert!(
            to_std(run_step(&plan))
                .iter()
                .any(|i| i == "--last-succeeded")
        );
        let cli = parse(&["osc", "rbl", "R", "A", "--last", "--lastsucceeded"]);
        let err = translate(&cli, &ctx(&[], &some_wc)).unwrap_err();
        assert!(err.context.contains("not both"));
    }

    #[test]
    fn rbl_url_travels_verbatim() {
        let cli = parse(&["osc", "rbl", "https://api.opensuse.org/build/P/R/A/Q/_log"]);
        let plan = translate(&cli, &ctx(&[], &no_wc)).unwrap();
        assert_eq!(
            to_std(run_step(&plan)),
            [
                "geectl",
                "build",
                "build-log",
                "--live",
                "--",
                "https://api.opensuse.org/build/P/R/A/Q/_log",
            ]
        );
    }

    #[test]
    fn rbl_url_like_first_coord_stays_positional() {
        // A URL-looking first coordinate among four is not a URL
        // form: it travels as the project and fails at the leaf
        // instead of silently dropping the other three.
        let cli = parse(&["osc", "rbl", "https://x", "Q", "R", "A"]);
        let plan = translate(&cli, &ctx(&[], &no_wc)).unwrap();
        let argv = to_std(run_step(&plan));
        let sep = argv.iter().position(|a| a == "--").unwrap();
        assert_eq!(argv[sep + 1], "https://x");
        assert_eq!(argv[sep + 2], "Q");
    }

    #[test]
    fn rbl_rejects_other_arities() {
        for args in [
            vec!["osc", "rbl"],
            vec!["osc", "rbl", "only"],
            vec!["osc", "rbl", "a", "b", "c"],
        ] {
            let cli = parse(&args);
            assert!(translate(&cli, &ctx(&[], &some_wc)).is_err(), "{args:?}");
        }
    }

    #[test]
    fn mbranch_maps_package_and_flags() {
        let cli = parse(&[
            "osc",
            "mbranch",
            "foo",
            "--target-project",
            "T",
            "-a",
            "A",
            "-u",
            "U",
        ]);
        let plan = translate(&cli, &ctx(&[], &no_wc)).unwrap();
        assert_eq!(
            to_std(run_step(&plan)),
            [
                "geectl",
                "maintenance",
                "maintenance-branch",
                "--package=foo",
                "--target-project=T",
                "--attribute=A",
                "--update-project-attribute=U",
                "--live",
            ]
        );
    }

    #[test]
    fn mbranch_positional_target_maps() {
        let cli = parse(&["osc", "mbranch", "foo", "TGT"]);
        let plan = translate(&cli, &ctx(&[], &no_wc)).unwrap();
        let argv = to_std(run_step(&plan));
        assert!(argv.iter().any(|i| i == "--target-project=TGT"));
        // Both forms at once is ambiguous: pick one.
        let cli = parse(&["osc", "mbranch", "foo", "TGT", "--target-project", "U"]);
        let err = translate(&cli, &ctx(&[], &no_wc)).unwrap_err();
        assert!(err.context.contains("not both"));
    }

    #[test]
    fn mbranch_bare_is_an_error_like_osc() {
        let cli = parse(&["osc", "mbranch"]);
        let err = translate(&cli, &ctx(&[], &some_wc)).unwrap_err();
        assert!(err.context.contains("mbranch PACKAGE"));
    }

    #[test]
    fn mbranch_checkout_composes_two_steps() {
        let cli = parse(&["osc", "mbranch", "foo", "-c"]);
        let plan = translate(&cli, &ctx(&[], &no_wc)).unwrap();
        let [OscStep::BranchThenCheckout { branch, live }] = plan.steps.as_slice() else {
            panic!("expected BranchThenCheckout: {:?}", plan.steps);
        };
        assert!(*live);
        assert_eq!(
            to_std(branch),
            [
                "geectl",
                "maintenance",
                "maintenance-branch",
                "--package=foo",
                "--live",
            ]
        );
    }

    #[test]
    fn mbranch_version_maps_to_the_read_form() {
        let cli = parse(&["osc", "mbranch", "foo", "--version"]);
        let plan = translate(&cli, &ctx(&[], &no_wc)).unwrap();
        // No `--live`: the version form is a read-only print,
        // never a branch.
        assert_eq!(
            to_std(run_step(&plan)),
            [
                "geectl",
                "maintenance",
                "maintenance-branch",
                "--package=foo",
                "--version",
            ]
        );
    }

    #[test]
    fn mbranch_version_ignores_checkout() {
        let cli = parse(&["osc", "mbranch", "foo", "--version", "-c"]);
        let plan = translate(&cli, &ctx(&[], &no_wc)).unwrap();
        // A plain run step, never the branch-then-checkout
        // composition: the version only prints, nothing branches.
        assert_eq!(
            to_std(run_step(&plan)),
            [
                "geectl",
                "maintenance",
                "maintenance-branch",
                "--package=foo",
                "--version",
            ]
        );
    }

    #[test]
    fn maintained_and_sm_list() {
        for verb in ["maintained", "sm"] {
            let cli = parse(&["osc", verb, "foo"]);
            let plan = translate(&cli, &ctx(&[], &no_wc)).unwrap();
            assert_eq!(
                to_std(run_step(&plan)),
                [
                    "geectl",
                    "maintenance",
                    "maintained-instances",
                    "--package=foo",
                    "--live",
                ]
            );
            let cli = parse(&["osc", verb]);
            let plan = translate(&cli, &ctx(&[], &some_wc)).unwrap();
            assert!(to_std(run_step(&plan)).iter().any(|i| i == "--package=WQ"));
        }
    }

    #[test]
    fn mr_full_form() {
        let mr_ctx = mr_ctx();
        let cli = parse(&[
            "osc",
            "mr",
            "SP",
            "a",
            "b",
            "-m",
            "fix",
            "--release-project",
            "RP",
            "--cleanup",
        ]);
        let plan = translate(&cli, &mr_ctx).unwrap();
        assert_eq!(
            to_std(run_step(&plan)),
            [
                "geectl",
                "request",
                "file-maintenance-incident",
                "--source-project=SP",
                "--source-package=a",
                "--source-package=b",
                "--target-project=M",
                "--release-project=RP",
                "--description=fix",
                "--with-cleanup",
                "--live",
            ]
        );
    }

    #[test]
    fn mr_single_package_release_and_incident() {
        let mr_ctx = mr_ctx();
        // Three positionals: one package, positional release.
        let cli = parse(&["osc", "mr", "SP", "a", "REL", "-m", "fix"]);
        let plan = translate(&cli, &mr_ctx).unwrap();
        let argv = to_std(run_step(&plan));
        assert!(argv.iter().any(|i| i == "--release-project=REL"));
        // --incident suffixes the looked-up project.
        let cli = parse(&[
            "osc",
            "mr",
            "SP",
            "a",
            "REL",
            "--incident",
            "7",
            "-m",
            "fix",
        ]);
        let plan = translate(&cli, &mr_ctx).unwrap();
        let argv = to_std(run_step(&plan));
        assert!(argv.iter().any(|i| i == "--target-project=M:7"));
        // --incident-project wins outright.
        let cli = parse(&[
            "osc",
            "mr",
            "SP",
            "a",
            "REL",
            "--incident-project",
            "IP",
            "-m",
            "fix",
        ]);
        let plan = translate(&cli, &mr_ctx).unwrap();
        let argv = to_std(run_step(&plan));
        assert!(argv.iter().any(|i| i == "--target-project=IP"));
    }

    #[test]
    fn mr_rejects_single_and_double_positionals_like_osc() {
        let mr_ctx = mr_ctx();
        for args in [
            vec!["osc", "mr", "SP", "-m", "fix"],
            vec!["osc", "mr", "SP", "a", "-m", "fix"],
        ] {
            let cli = parse(&args);
            assert!(translate(&cli, &mr_ctx).is_err(), "{args:?}");
        }
    }

    #[test]
    fn mr_supersede_maps_to_refile() {
        let mr_ctx = mr_ctx();
        let cli = parse(&["osc", "mr", "SP", "a", "REL", "-s", "42", "-m", "fix"]);
        let plan = translate(&cli, &mr_ctx).unwrap();
        let argv = to_std(run_step(&plan));
        assert!(argv.iter().any(|i| i == "refile-maintenance-incident"));
        assert!(argv.iter().any(|i| i == "--supersede=42"));
    }

    #[test]
    fn mr_incident_and_incident_project_conflict() {
        let mr_ctx = mr_ctx();
        let cli = parse(&[
            "osc",
            "mr",
            "SP",
            "a",
            "REL",
            "--incident",
            "7",
            "--incident-project",
            "IP",
            "-m",
            "fix",
        ]);
        let err = translate(&cli, &mr_ctx).unwrap_err();
        assert!(err.context.contains("not both"));
    }

    #[test]
    fn mr_incident_needs_digits() {
        let mr_ctx = mr_ctx();
        let cli = parse(&[
            "osc",
            "mr",
            "SP",
            "a",
            "REL",
            "--incident",
            "7x",
            "-m",
            "fix",
        ]);
        let err = translate(&cli, &mr_ctx).unwrap_err();
        assert!(err.context.contains("incident number"));
        // Empty is not a number either.
        let cli = parse(&["osc", "mr", "SP", "a", "REL", "--incident", "", "-m", "fix"]);
        assert!(translate(&cli, &mr_ctx).is_err());
    }

    #[test]
    fn mr_release_flag_takes_all_trailing_positionals() {
        // With --release-project every trailing positional is a
        // package: nothing is silently dropped.
        let mr_ctx = mr_ctx();
        let cli = parse(&[
            "osc",
            "mr",
            "SP",
            "a",
            "b",
            "--release-project",
            "RP",
            "-m",
            "fix",
        ]);
        let plan = translate(&cli, &mr_ctx).unwrap();
        let argv = to_std(run_step(&plan));
        assert_eq!(
            argv.iter()
                .filter(|a| a.starts_with("--source-package="))
                .count(),
            2
        );
        assert!(argv.iter().any(|i| i == "--release-project=RP"));
    }

    #[test]
    fn message_flags_accept_leading_bullets() {
        // geectl descriptions may open with `- `; the shim's -m
        // passes those through instead of parsing a flag, and the
        // `=` form survives the second parse.
        let cli = parse(&["osc", "sr", "TP", "-m", "- fix it"]);
        let plan = translate(&cli, &ctx_msg(&[], &some_wc, "- fix it")).unwrap();
        assert!(
            to_std(run_step(&plan))
                .iter()
                .any(|i| i == "--description=- fix it")
        );
    }

    #[test]
    fn message_file_feeds_the_description() {
        fn file_ctx<'a>() -> OscContext<'a> {
            OscContext {
                instances: &[],
                working_copy: &no_wc,
                message: None,
                message_file: Some("msg.txt".to_string()),
                read_file: &canned_read,
                maintenance_project: None,
                authenticated_login: None,
            }
        }
        let cli = parse(&["osc", "sr", "SP", "SQ", "TP", "TQ", "-F", "msg.txt"]);
        let plan = translate(&cli, &file_ctx()).unwrap();
        assert!(
            to_std(run_step(&plan))
                .iter()
                .any(|i| i == "--description=canned")
        );
        // -F and -m together is an error, not a merge.
        let cli = parse(&[
            "osc", "sr", "SP", "SQ", "TP", "TQ", "-F", "msg.txt", "-m", "x",
        ]);
        let mut both = file_ctx();
        both.message = Some("x".to_string());
        let err = translate(&cli, &both).unwrap_err();
        assert!(err.context.contains("not both"));
        // A read failure surfaces as invalid input, naming the file.
        fn failing_read(_path: &str) -> Result<String, GeectlError> {
            Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "message file \"gone.txt\" cannot be opened: gone".to_string(),
            ))
        }
        let cli = parse(&["osc", "sr", "SP", "SQ", "TP", "TQ", "-F", "gone.txt"]);
        let bad = OscContext {
            instances: &[],
            working_copy: &no_wc,
            message: None,
            message_file: Some("gone.txt".to_string()),
            read_file: &failing_read,
            maintenance_project: None,
            authenticated_login: None,
        };
        let err = translate(&cli, &bad).unwrap_err();
        assert!(err.context.contains("gone.txt"));
        // Both present fails before any read: a panicking reader
        // proves `-F -` never blocks on the mutual-exclusion path.
        let cli = parse(&["osc", "sr", "SP", "SQ", "TP", "TQ", "-F", "-", "-m", "x"]);
        let mut both = file_ctx();
        both.message = Some("x".to_string());
        both.message_file = Some("-".to_string());
        both.read_file = &no_read;
        let err = translate(&cli, &both).unwrap_err();
        assert!(err.context.contains("not both"));
    }

    #[test]
    fn mr_two_positionals_with_release_flag_file_both() {
        // With --release-project the two-positional form is
        // unambiguous: source plus one package.
        let mr_ctx = mr_ctx();
        let cli = parse(&[
            "osc",
            "mr",
            "SP",
            "a",
            "--release-project",
            "RP",
            "-m",
            "fix",
        ]);
        let plan = translate(&cli, &mr_ctx).unwrap();
        let argv = to_std(run_step(&plan));
        let count = argv
            .iter()
            .filter(|a| a.starts_with("--source-package="))
            .count();
        assert_eq!(count, 1);
        assert!(argv.iter().any(|i| i == "--release-project=RP"));
    }

    #[test]
    fn branch_targets_without_targets_is_internal() {
        // The text is geectl's own rendering: a missing pair is a
        // shim-side misread, reported as internal, with the manual
        // recovery intact.
        let err = branch_targets("package: foo\ndry_run: true\n").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InternalError);
        assert!(err.context.contains("by hand"));
    }

    #[test]
    fn branch_targets_without_package_is_a_user_error() {
        // A live multi-package branch legitimately reports only the
        // project: name the ambiguity, not a bug.
        let err = branch_targets("target_project: P\n").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.context.contains("several packages"));
    }

    #[test]
    fn mr_dry_run_needs_an_explicit_incident_project() {
        let cli = parse(&["osc", "--dry-run", "mr", "SP", "a", "b", "-m", "fix"]);
        let no_lookup = OscContext {
            instances: &[],
            working_copy: &no_wc,
            message: Some("fix".to_string()),
            message_file: None,
            read_file: &no_read,
            maintenance_project: None,
            authenticated_login: None,
        };
        let err = translate(&cli, &no_lookup).unwrap_err();
        assert!(err.context.contains("--incident-project"));
    }

    #[test]
    fn unmapped_flags_fail_naming_the_gap() {
        // (argv, expected pointer fragment). Every hidden flag on
        // the tree resolves to guidance, never a bare usage error.
        let cases: &[(&[&str], &str)] = &[
            (&["osc", "co", "P", "-u"], "always checks out expanded"),
            (&["osc", "co", "P", "-c"], "current directory"),
            (&["osc", "co", "P", "-o", "d"], "another directory"),
            (&["osc", "up", "-u"], "preserves the checkout's link mode"),
            (&["osc", "up", "-e"], "preserves the checkout's link mode"),
            (&["osc", "st", "-e"], "no excluded-files concept"),
            (&["osc", "diff", "-r", "3"], "not addressable"),
            (&["osc", "diff", "-c", "3"], "not addressable"),
            (&["osc", "log", "P", "Q", "-p"], "revision-patch"),
            (&["osc", "log", "P", "Q", "--csv"], "not shimmed"),
            (&["osc", "add", "a", "-f"], "not shimmed"),
            (&["osc", "ci", "-n"], "never files an empty commit"),
            (&["osc", "ci", "-f"], "clean tree"),
            (
                &["osc", "sr", "TP", "-r", "abc", "-m", "x"],
                "checkout state",
            ),
            (&["osc", "sr", "TP", "-s", "1", "-m", "x"], "refile"),
            (
                &["osc", "sr", "TP", "--no-update", "-m", "x"],
                "no geectl equivalent",
            ),
            (
                &["osc", "sr", "TP", "--update-link", "-m", "x"],
                "not shimmed",
            ),
            (&["osc", "lbl", "R", "A", "-s"], "directly"),
            (&["osc", "mbranch", "foo", "--noaccess"], "not shimmed"),
            (
                &[
                    "osc",
                    "mr",
                    "SP",
                    "a",
                    "REL",
                    "--enforce-branching",
                    "-m",
                    "x",
                ],
                "branch explicitly",
            ),
            (
                &["osc", "mr", "SP", "a", "REL", "-a", "A", "-m", "x"],
                "--incident-project",
            ),
        ];
        for (argv, want) in cases {
            let cli = parse(argv);
            let err = translate(&cli, &ctx_msg(&[], &no_wc, "x")).unwrap_err();
            assert!(
                err.context.contains(want),
                "{argv:?} should name {want:?}, got: {}",
                err.context
            );
        }
    }

    #[test]
    fn add_separates_files_with_double_dash() {
        // Globals first, then `--`, then paths: a dash-leading
        // file survives the second parse instead of reading as a
        // flag.
        let cli = parse(&["osc", "add", "a", "b"]);
        let plan = translate(&cli, &ctx(&[], &no_wc)).unwrap();
        assert_eq!(
            to_std(run_step(&plan)),
            ["geectl", "add", "--live", "--", "a", "b"]
        );
        let cli = parse(&["osc", "add", "--", "-foo"]);
        let plan = translate(&cli, &ctx(&[], &no_wc)).unwrap();
        assert_eq!(
            to_std(run_step(&plan)),
            ["geectl", "add", "--live", "--", "-foo"]
        );
    }

    #[test]
    fn importsrcpkg_translate() {
        let cli = parse(&[
            "osc",
            "importsrcpkg",
            "-p",
            "P",
            "-n",
            "foo",
            "-c",
            "--delete-old-files",
            "foo.src.rpm",
        ]);
        let plan = translate(&cli, &ctx(&[], &no_wc)).unwrap();
        assert_eq!(
            to_std(run_step(&plan)),
            [
                "geectl",
                "import-srcpkg",
                "--project=P",
                "--name=foo",
                "--delete-old-files",
                "--commit",
                "--live",
                "--",
                "foo.src.rpm"
            ]
        );
        let cli = parse(&[
            "osc",
            "importsrcpkg",
            "-p",
            "~/obs/home:user",
            "foo.src.rpm",
        ]);
        let err = translate(&cli, &ctx(&[], &no_wc)).unwrap_err();
        assert!(
            err.context.contains("pass -p PROJECT"),
            "got: {}",
            err.context
        );
        let cli = parse(&["osc", "importsrcpkg", "https://example.org/foo.src.rpm"]);
        let err = translate(&cli, &ctx(&[], &some_wc)).unwrap_err();
        assert!(err.context.contains("local file"), "got: {}", err.context);
    }

    #[test]
    fn importsrcpkg_dash_leading_srpm_survives_the_second_parse() {
        // The positional boundary the osc parse accepted after
        // `--` must survive translation, with the appended
        // `--live` and `--instance` globals still binding as
        // globals, not as positionals.
        let instances = vec![(
            "factory".to_string(),
            "https://api.opensuse.org".to_string(),
        )];
        let cli = parse(&[
            "osc",
            "-A",
            "https://api.opensuse.org",
            "importsrcpkg",
            "-p",
            "PROJECT",
            "--",
            "-foo.src.rpm",
        ]);
        let plan = translate(&cli, &ctx(&instances, &no_wc)).unwrap();
        let parsed = second_parse(run_step(&plan));
        assert!(parsed.live);
        assert_eq!(parsed.instance.as_deref(), Some("factory"));
        match parsed.command {
            Some(crate::cli::Command::ImportSrcpkg { srpm, project, .. }) => {
                assert_eq!(srpm, std::path::PathBuf::from("-foo.src.rpm"));
                assert_eq!(project, "PROJECT");
            }
            other => panic!("expected import-srcpkg, got {other:?}"),
        }
        // A path that is exactly `--` binds the same way.
        let cli = parse(&["osc", "importsrcpkg", "-p", "PROJECT", "--", "--"]);
        let plan = translate(&cli, &ctx(&[], &no_wc)).unwrap();
        let parsed = second_parse(run_step(&plan));
        match parsed.command {
            Some(crate::cli::Command::ImportSrcpkg { srpm, .. }) => {
                assert_eq!(srpm, std::path::PathBuf::from("--"));
            }
            other => panic!("expected import-srcpkg, got {other:?}"),
        }
    }

    #[test]
    fn dash_leading_values_survive_the_second_parse() {
        // Every value the osc parse accepted (after `--` or in
        // `--flag=value` form) keeps its binding in the emitted
        // geectl argv: positionals travel after `--`, flag values
        // in `--flag=value` form. A dash-leading value re-read as
        // a flag would fail the second parse or, worse, bind as
        // a different flag (`co -- --live P` checking out `P`
        // live instead of naming project `--live`).
        let cli = parse(&["osc", "--dry-run", "co", "--", "--live", "P"]);
        let plan = translate(&cli, &ctx(&[], &no_wc)).unwrap();
        let parsed = second_parse(run_step(&plan));
        assert!(!parsed.live);
        match parsed.command {
            Some(crate::cli::Command::Checkout {
                project, package, ..
            }) => {
                assert_eq!(project, "--live");
                assert_eq!(package.as_deref(), Some("P"));
            }
            other => panic!("expected checkout, got {other:?}"),
        }

        let cli = parse(&["osc", "log", "--", "-P", "-Q"]);
        let plan = translate(&cli, &ctx(&[], &no_wc)).unwrap();
        let parsed = second_parse(run_step(&plan));
        match parsed.command {
            Some(crate::cli::Command::Remote {
                command:
                    crate::cli_remote::RemoteCommand::PackageLog {
                        project, package, ..
                    },
            }) => {
                assert_eq!(project, "-P");
                assert_eq!(package, "-Q");
            }
            other => panic!("expected package-log, got {other:?}"),
        }

        let cli = parse(&["osc", "rbl", "--", "-P", "-Q", "-R", "-A"]);
        let plan = translate(&cli, &ctx(&[], &no_wc)).unwrap();
        let parsed = second_parse(run_step(&plan));
        match parsed.command {
            Some(crate::cli::Command::Build {
                command:
                    crate::cli_build::BuildCommand::BuildLog {
                        project,
                        package,
                        repository,
                        arch,
                        ..
                    },
            }) => {
                assert_eq!(project, "-P");
                assert_eq!(package.as_deref(), Some("-Q"));
                assert_eq!(repository.as_deref(), Some("-R"));
                assert_eq!(arch.as_deref(), Some("-A"));
            }
            other => panic!("expected build-log, got {other:?}"),
        }

        // Flag values: each emitted token binds its value, and
        // the whole argv still parses as geectl.
        let cases: &[(&[&str], &[&str])] = &[
            (&["osc", "up", "--revision=-7"], &["--rev=-7"]),
            (
                &["osc", "sr", "-m", "x", "--", "-SP", "-SQ", "-TP", "-TQ"],
                &[
                    "--source-project=-SP",
                    "--source-package=-SQ",
                    "--target-project=-TP",
                    "--target-package=-TQ",
                ],
            ),
            (
                &["osc", "lbl", "--", "-R", "-A"],
                &["--repository=-R", "--arch=-A"],
            ),
            (
                &["osc", "mbranch", "--attribute=-A", "--", "-foo", "-TGT"],
                &["--package=-foo", "--target-project=-TGT", "--attribute=-A"],
            ),
            (
                &["osc", "maintained", "--attribute=-A", "--", "-foo"],
                &["--package=-foo", "--attribute=-A"],
            ),
            (
                &[
                    "osc",
                    "importsrcpkg",
                    "--project=-P",
                    "--name=-n",
                    "foo.src.rpm",
                ],
                &["--project=-P", "--name=-n"],
            ),
        ];
        for (args, tokens) in cases {
            let cli = parse(args);
            let plan = translate(&cli, &ctx_msg(&[], &some_wc, "x")).unwrap();
            let argv = to_std(run_step(&plan));
            for token in *tokens {
                assert!(argv.iter().any(|i| i == *token), "{args:?}: {argv:?}");
            }
            second_parse(run_step(&plan));
        }

        let mr_ctx = mr_ctx();
        let cli = parse(&[
            "osc",
            "mr",
            "-m",
            "fix",
            "--release-project=-RP",
            "--",
            "-SP",
            "-a",
        ]);
        let plan = translate(&cli, &mr_ctx).unwrap();
        let argv = to_std(run_step(&plan));
        for token in [
            "--source-project=-SP",
            "--source-package=-a",
            "--release-project=-RP",
        ] {
            assert!(argv.iter().any(|i| i == token), "{argv:?}");
        }
        second_parse(run_step(&plan));

        // The instance alias is a flag value too.
        let instances = vec![(
            "-factory".to_string(),
            "https://api.opensuse.org".to_string(),
        )];
        let cli = parse(&["osc", "-A", "https://api.opensuse.org", "st"]);
        let plan = translate(&cli, &ctx(&instances, &no_wc)).unwrap();
        let parsed = second_parse(run_step(&plan));
        assert_eq!(parsed.instance.as_deref(), Some("-factory"));
    }

    #[test]
    fn verbs_that_need_no_checkout_never_resolve_one() {
        // A panicking resolver proves `co`/`up`/`st`/`diff`/`add`
        // and fully explicit filings never touch the working copy:
        // they work from a subdirectory, where the record read
        // refuses.
        fn boom() -> Result<Option<WorkingCopyIdentity>, GeectlError> {
            panic!("must not resolve the working copy");
        }
        let ctx = OscContext {
            instances: &[],
            working_copy: &boom,
            message: Some("x".to_string()),
            message_file: None,
            read_file: &no_read,
            maintenance_project: None,
            authenticated_login: None,
        };
        for args in [
            vec!["osc", "co", "P", "Q"],
            vec!["osc", "up"],
            vec!["osc", "st"],
            vec!["osc", "diff"],
            vec!["osc", "add", "a"],
            vec!["osc", "ci", "-m", "x"],
            vec!["osc", "sr", "SP", "SQ", "TP", "TQ"],
            vec!["osc", "rbl", "P", "Q", "R", "A"],
            vec!["osc", "log", "P", "Q"],
            vec!["osc", "rq", "prioritize", "42", "low"],
            vec!["osc", "rq", "wipe", "42"],
            vec!["osc", "rq", "approvenew", "P"],
        ] {
            let cli = parse(&args);
            assert!(translate(&cli, &ctx).is_ok(), "{args:?}");
        }
    }

    #[test]
    fn startup_line_redacts_apiurl_values() {
        let line = |args: &[&str]| {
            let owned: Vec<String> = args.iter().map(|s| s.to_string()).collect();
            startup_line_osc(&owned, known_flags())
        };
        let plain = line(&["osc", "st"]);
        assert!(plain.starts_with("osc ") && plain.ends_with(" st"));
        let masked = line(&["osc", "-A", "https://user:pass@host", "st"]);
        assert!(masked.contains("-A <apiurl>"), "{masked}");
        assert!(!masked.contains("user"));
        let masked = line(&["osc", "--apiurl=https://user:pass@host", "st"]);
        assert!(masked.contains("--apiurl=<apiurl>"), "{masked}");
        assert!(!masked.contains("pass"));
        // An encoded separator counts as userinfo too: a bare URL
        // value carrying one must redact, not print with the
        // password in it.
        let masked = line(&["osc", "https://user:pass%40host", "st"]);
        assert!(masked.contains("<url>"), "{masked}");
        assert!(!masked.contains("pass"), "{masked}");
        // A `://` in the query must not stand in for the scheme:
        // the query supplies the delimiter, so the check looks at
        // the nested host instead of the original userinfo.
        let masked = line(&[
            "osc",
            "--other=https:/user:MARKER@example.org/path?next=https://other.example.org",
            "st",
        ]);
        // An undefined flag is no flag the CLI defines: the argv
        // allowlist masks its value whole.
        assert!(masked.contains("--other=[redacted]"), "{masked}");
        assert!(!masked.contains("MARKER"), "{masked}");
        let masked = line(&[
            "osc",
            "https:/user:MARKER@example.org/path?next=https://other.example.org",
            "st",
        ]);
        assert!(masked.contains("<url>"), "{masked}");
        assert!(!masked.contains("MARKER"), "{masked}");
        // A trailing -A with no value still masks, never leaks.
        let masked = line(&["osc", "-A"]);
        assert!(masked.ends_with("-A <apiurl>"), "{masked}");
    }

    #[test]
    fn home_branches_sources_default_cleanup_on_mr() {
        // Only the current user's own tree matches: the login
        // must equal the user segment.
        assert!(home_branches_default(
            "home:alice:branches:foo",
            false,
            false,
            Some("alice")
        ));
        assert!(!home_branches_default(
            "home:alice:branches:foo",
            false,
            false,
            Some("bob")
        ));
        assert!(!home_branches_default(
            "home:alice:branches:foo",
            false,
            false,
            None
        ));
        assert!(!home_branches_default(
            "home:alice:branches:foo",
            false,
            true,
            Some("alice")
        ));
        assert!(!home_branches_default(
            "home:alice:branches:foo",
            true,
            false,
            Some("alice")
        ));
        assert!(!home_branches_default(
            "devel:tools",
            false,
            false,
            Some("alice")
        ));
        assert!(!home_branches_default(
            "home:alice",
            false,
            false,
            Some("alice")
        ));
        // Not a branch source: the user segment is not a single
        // name, is empty, or the branches tail is missing.
        assert!(!home_branches_default(
            "home:a:b:branches:c",
            false,
            false,
            Some("a")
        ));
        assert!(!home_branches_default(
            "home::branches:foo",
            false,
            false,
            Some("")
        ));
        assert!(!home_branches_default(
            "home:alice:branches",
            false,
            false,
            Some("alice")
        ));
    }

    fn login_ctx(login: Option<&'static str>) -> OscContext<'static> {
        fn alice() -> Result<Option<String>, GeectlError> {
            Ok(Some("alice".to_string()))
        }
        fn bob() -> Result<Option<String>, GeectlError> {
            Ok(Some("bob".to_string()))
        }
        let login_fn: &'static dyn Fn() -> Result<Option<String>, GeectlError> = match login {
            Some("alice") => &alice,
            Some("bob") => &bob,
            _ => &|| Ok(None),
        };
        OscContext {
            instances: &[],
            working_copy: &no_wc,
            message: Some("fix".to_string()),
            message_file: None,
            read_file: &no_read,
            maintenance_project: Some(&maintenance_stub),
            authenticated_login: Some(login_fn),
        }
    }

    #[test]
    fn mr_auto_cleanup_matches_only_the_current_users_tree() {
        // Own tree, live: the plan carries --with-cleanup.
        let cli = parse(&[
            "osc",
            "mr",
            "home:alice:branches:foo",
            "a",
            "REL",
            "-m",
            "fix",
            "--incident-project",
            "IP",
        ]);
        let plan = translate(&cli, &login_ctx(Some("alice"))).unwrap();
        assert!(
            to_std(run_step(&plan))
                .iter()
                .any(|i| i == "--with-cleanup")
        );
        // Another user's tree, same login: no auto-cleanup.
        let cli = parse(&[
            "osc",
            "mr",
            "home:bob:branches:foo",
            "a",
            "REL",
            "-m",
            "fix",
            "--incident-project",
            "IP",
        ]);
        let plan = translate(&cli, &login_ctx(Some("alice"))).unwrap();
        assert!(
            !to_std(run_step(&plan))
                .iter()
                .any(|i| i == "--with-cleanup")
        );
        // No login known (a token carries none): no auto-cleanup.
        let plan = translate(&cli, &login_ctx(None)).unwrap();
        assert!(
            !to_std(run_step(&plan))
                .iter()
                .any(|i| i == "--with-cleanup")
        );
        // Explicit --cleanup still opts in on a foreign tree.
        let cli = parse(&[
            "osc",
            "mr",
            "home:bob:branches:foo",
            "a",
            "REL",
            "-m",
            "fix",
            "--incident-project",
            "IP",
            "--cleanup",
        ]);
        let plan = translate(&cli, &login_ctx(Some("alice"))).unwrap();
        assert!(
            to_std(run_step(&plan))
                .iter()
                .any(|i| i == "--with-cleanup")
        );
    }

    #[test]
    fn mr_dry_run_never_reads_the_login() {
        fn boom() -> Result<Option<String>, GeectlError> {
            panic!("a dry-run plan never reads the login");
        }
        let ctx = OscContext {
            instances: &[],
            working_copy: &no_wc,
            message: Some("fix".to_string()),
            message_file: None,
            read_file: &no_read,
            maintenance_project: None,
            authenticated_login: Some(&boom),
        };
        let cli = parse(&[
            "osc",
            "--dry-run",
            "mr",
            "home:alice:branches:foo",
            "a",
            "REL",
            "-m",
            "fix",
            "--incident-project",
            "IP",
        ]);
        let plan = translate(&cli, &ctx).unwrap();
        assert!(
            !to_std(run_step(&plan))
                .iter()
                .any(|i| i == "--with-cleanup")
        );
    }

    #[test]
    fn branch_targets_reads_the_rendered_lines() {
        let text = "package: foo\ndry_run: false\ntarget_project: home:alice:branches:foo\ntarget_package: foo\nsource_project: devel:tools\n";
        assert_eq!(
            branch_targets(text).unwrap(),
            ("home:alice:branches:foo".to_string(), "foo".to_string())
        );
    }

    #[test]
    fn startup_line_names_the_shim() {
        assert_eq!(
            startup_line_osc(&["osc".to_string(), "st".to_string()], known_flags()),
            format!("osc {} st", env!("CARGO_PKG_VERSION"))
        );
    }

    #[test]
    fn dry_run_drops_live() {
        let cli = parse(&["osc", "--dry-run", "st"]);
        let plan = translate(&cli, &ctx(&[], &no_wc)).unwrap();
        assert!(!plan.live);
        assert_eq!(to_std(run_step(&plan)), ["geectl", "status"]);
    }

    #[test]
    fn apiurl_resolves_to_the_alias() {
        let instances = vec![(
            "factory".to_string(),
            "https://api.opensuse.org".to_string(),
        )];
        let cli = parse(&["osc", "-A", "https://api.opensuse.org", "st"]);
        let plan = translate(&cli, &ctx(&instances, &no_wc)).unwrap();
        assert_eq!(
            to_std(run_step(&plan)),
            ["geectl", "status", "--live", "--instance=factory"]
        );
    }

    #[test]
    fn request_actions_map_to_the_request_leaves() {
        // (argv, translated argv). Live by default, like every
        // shim mutation; `-m` is the leaf's `--comment`.
        let cases: &[(&[&str], &[&str])] = &[
            (
                &[
                    "osc",
                    "request",
                    "prioritize",
                    "42",
                    "critical",
                    "-m",
                    "now",
                ],
                &[
                    "geectl",
                    "request",
                    "prioritize",
                    "42",
                    "critical",
                    "--comment=now",
                    "--live",
                ],
            ),
            (
                &["osc", "rq", "priorize", "42", "low"],
                &["geectl", "request", "prioritize", "42", "low", "--live"],
            ),
            (
                &["osc", "rq", "wipe", "42", "-m", "gone"],
                &[
                    "geectl",
                    "request",
                    "wipe",
                    "42",
                    "--confirm-wipe",
                    "--comment=gone",
                    "--live",
                ],
            ),
            (
                &["osc", "rq", "setincident", "42", "7"],
                &["geectl", "request", "set-incident", "42", "7", "--live"],
            ),
            (
                &["osc", "rq", "set-incident", "42", "7", "--comment", "in"],
                &[
                    "geectl",
                    "request",
                    "set-incident",
                    "42",
                    "7",
                    "--comment=in",
                    "--live",
                ],
            ),
            (
                &["osc", "rq", "clone", "42", "-m", "branch it"],
                &[
                    "geectl",
                    "request",
                    "clone",
                    "42",
                    "--comment=branch it",
                    "--live",
                ],
            ),
            (
                &["osc", "rq", "checkout", "42"],
                &["geectl", "request", "checkout", "42", "--live"],
            ),
            (
                &["osc", "rq", "co", "42"],
                &["geectl", "request", "checkout", "42", "--live"],
            ),
            (
                &["osc", "rq", "approvenew", "P", "-m", "ok"],
                &[
                    "geectl",
                    "request",
                    "approve-new",
                    "P",
                    "--comment=ok",
                    "--live",
                ],
            ),
            (
                &["osc", "rq", "approve-new", "P", "-p", "Q"],
                &[
                    "geectl",
                    "request",
                    "approve-new",
                    "P",
                    "--package",
                    "Q",
                    "--live",
                ],
            ),
            (
                &["osc", "rq", "approvenew", "-P", "P", "--package", "Q"],
                &[
                    "geectl",
                    "request",
                    "approve-new",
                    "P",
                    "--package",
                    "Q",
                    "--live",
                ],
            ),
        ];
        for (argv, want) in cases {
            let cli = parse(argv);
            let plan = translate(&cli, &ctx(&[], &no_wc)).unwrap();
            assert!(plan.live, "{argv:?}");
            assert_eq!(to_std(run_step(&plan)), *want, "{argv:?}");
        }
    }

    #[test]
    fn request_message_parses_before_and_after_the_action() {
        // osc's `-m` is a request-level option: both placements
        // parse, and a hyphen-leading message survives verbatim.
        for argv in [
            &["osc", "rq", "-m", "- bullet", "wipe", "42"][..],
            &["osc", "rq", "wipe", "-m", "- bullet", "42"][..],
            &["osc", "rq", "wipe", "42", "--message=- bullet"][..],
        ] {
            let cli = parse(argv);
            let plan = translate(&cli, &ctx(&[], &no_wc)).unwrap();
            assert!(
                to_std(run_step(&plan))
                    .iter()
                    .any(|i| i == "--comment=- bullet"),
                "{argv:?}"
            );
        }
        // Checkout ignores `-m`, like osc, even an empty one.
        let cli = parse(&["osc", "rq", "checkout", "42", "-m", ""]);
        let plan = translate(&cli, &ctx(&[], &no_wc)).unwrap();
        assert_eq!(
            to_std(run_step(&plan)),
            ["geectl", "request", "checkout", "42", "--live"]
        );
        // An explicit empty message elsewhere is a usage error,
        // never an empty comment filed silently.
        let cli = parse(&["osc", "rq", "wipe", "42", "-m", "  "]);
        let err = translate(&cli, &ctx(&[], &no_wc)).unwrap_err();
        assert!(err.context.contains("-m message is empty"));
    }

    #[test]
    fn request_wipe_dry_run_still_confirms() {
        // The leaf requires `--confirm-wipe` in both modes; the
        // dry-run plan carries it and drops `--live`.
        let cli = parse(&["osc", "--dry-run", "rq", "wipe", "42"]);
        let plan = translate(&cli, &ctx(&[], &no_wc)).unwrap();
        assert!(!plan.live);
        assert_eq!(
            to_std(run_step(&plan)),
            ["geectl", "request", "wipe", "42", "--confirm-wipe"]
        );
    }

    #[test]
    fn request_approvenew_project_forms() {
        // Positional and `-P` naming the same project agree.
        let cli = parse(&["osc", "rq", "approvenew", "P", "-P", "P"]);
        let plan = translate(&cli, &ctx(&[], &no_wc)).unwrap();
        assert!(to_std(run_step(&plan)).iter().any(|i| i == "P"));
        // Two different projects refuse instead of picking one.
        let cli = parse(&["osc", "rq", "approvenew", "P", "-P", "Q"]);
        let err = translate(&cli, &ctx(&[], &no_wc)).unwrap_err();
        assert!(err.context.contains("two projects"));
        // No project at all names what is missing.
        let cli = parse(&["osc", "rq", "approvenew"]);
        let err = translate(&cli, &ctx(&[], &no_wc)).unwrap_err();
        assert!(err.context.contains("needs PROJECT"));
    }

    #[test]
    fn request_unmapped_flags_and_actions_name_the_leaf() {
        let cases: &[(&[&str], &str)] = &[
            (&["osc", "rq", "wipe", "42", "--force"], "no equivalent"),
            (&["osc", "rq", "wipe", "42", "-f"], "no equivalent"),
            (&["osc", "rq", "-f", "approvenew", "P"], "no equivalent"),
            (
                &["osc", "rq", "wipe", "42", "--or-revoke"],
                "no geectl equivalent",
            ),
            (&["osc", "rq"], "shimmed actions"),
            (&["osc", "request"], "shimmed actions"),
            (&["osc", "rq", "list"], "geectl request search"),
            (&["osc", "rq", "ls", "-M"], "geectl request search"),
            (&["osc", "rq", "log", "42"], "geectl request log"),
            (&["osc", "rq", "show", "42"], "geectl request show"),
            (&["osc", "rq", "accept", "42"], "geectl request accept"),
            (&["osc", "rq", "decline", "42"], "geectl request decline"),
            (&["osc", "rq", "revoke", "42"], "geectl request revoke"),
            (&["osc", "rq", "reopen", "42"], "change-state"),
            (
                &["osc", "rq", "supersede", "1", "2"],
                "geectl request supersede",
            ),
            (&["osc", "rq", "approve", "42"], "change-review-state"),
            (
                &["osc", "rq", "cancelapproval", "42"],
                "change-review-state",
            ),
        ];
        for (argv, want) in cases {
            let cli = parse(argv);
            let err = translate(&cli, &ctx(&[], &no_wc)).unwrap_err();
            assert!(
                err.context.contains(want),
                "{argv:?} should name {want:?}, got: {}",
                err.context
            );
        }
        // `--force` on an action osc ignores it on stays ignored.
        let cli = parse(&["osc", "rq", "prioritize", "42", "low", "-f"]);
        assert!(translate(&cli, &ctx(&[], &no_wc)).is_ok());
    }

    #[test]
    fn request_bad_values_fail_at_parse() {
        // The priority set and the incident number are typed at
        // parse, like the leaves type them.
        assert!(OscCli::try_parse_from(["osc", "rq", "prioritize", "42", "urgent"]).is_err());
        assert!(OscCli::try_parse_from(["osc", "rq", "setincident", "42", "x"]).is_err());
        assert!(OscCli::try_parse_from(["osc", "rq", "wipe"]).is_err());
        // Unknown words and a bare numeric id parse into the
        // catch-all and fail in translate with the pointer.
        let cli = parse(&["osc", "rq", "frobnicate", "42"]);
        let err = translate(&cli, &ctx(&[], &no_wc)).unwrap_err();
        assert!(
            err.context.contains("not a shimmed action"),
            "{}",
            err.context
        );
        let cli = parse(&["osc", "rq", "42"]);
        let err = translate(&cli, &ctx(&[], &no_wc)).unwrap_err();
        assert!(
            err.context.contains("geectl request show 42"),
            "{}",
            err.context
        );
    }

    #[test]
    fn apiurl_without_match_names_import() {
        let cli = parse(&["osc", "-A", "https://example.invalid", "st"]);
        let err = translate(&cli, &ctx(&[], &no_wc)).unwrap_err();
        assert!(err.context.contains("import-oscrc"));
    }
}
