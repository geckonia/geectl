//! The clap CLI definition: the argument types for every command group.
//!
//! The shipped binary parses these types; the `geectl-gen` generator builds
//! the same `Command` from them, so the generated man pages and shell
//! completions can never drift from the CLI.

use crate::error::{ErrorKind, GeectlError};
use crate::{
    cli_branch, cli_build, cli_changelog, cli_check, cli_gitea, cli_local_build, cli_maintenance,
    cli_meta, cli_person, cli_prjconf, cli_ptf, cli_pull_request, cli_remote, cli_request,
    cli_service,
};
use clap::{Arg, ArgAction, CommandFactory, FromArgMatches, Parser, Subcommand, ValueEnum};
use std::path::PathBuf;

/// The largest timeout/deadline a CLI flag may name, in seconds
/// (seven days). Every `--timeout-secs` / `--deadline-secs` value
/// is bounded by it before it reaches an `Instant + Duration`
/// deadline: an unbounded `u64` overflows that addition and
/// panics, and no local run or build wait legitimately budgets
/// more than a week.
pub(crate) const MAX_TIMEOUT_SECS: u64 = 7 * 24 * 60 * 60;

/// Bound one CLI timeout/deadline flag value: at most
/// [`MAX_TIMEOUT_SECS`], and non-zero unless the leaf documents
/// zero as a meaning of its own (judge once, skip the wait).
/// Refused as `InvalidInput` naming the flag, before any
/// deadline is minted from it.
pub(crate) fn validate_timeout_secs(
    flag: &str,
    secs: u64,
    allow_zero: bool,
) -> Result<(), GeectlError> {
    let min = u64::from(!allow_zero);
    if secs < min || secs > MAX_TIMEOUT_SECS {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!("{flag} must be between {min} and {MAX_TIMEOUT_SECS} seconds (got {secs})"),
        ));
    }
    Ok(())
}

/// The output format. JSON is the default; it is the only format an agent
/// should parse. `text` is a human-readable rendering of the same data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Format {
    Json,
    Text,
}

impl Format {
    /// The config-file / environment spelling of this format
    /// (`"json"` / `"text"`).
    pub fn as_str(self) -> &'static str {
        match self {
            Format::Json => "json",
            Format::Text => "text",
        }
    }
}

// The binary name is pinned so --help reads the same on every
// platform: without it clap prints argv[0], `geectl.exe` on Windows.
/// Every flag this CLI defines, for the debug startup line's
/// argv allowlist ([`crate::debug::mask_argv`]): collected
/// once from the augmented command tree ([`cli_command`]),
/// not the derive tree alone, so the leaf flags added by
/// tree surgery (`--reviewer-group`, `--expect-cve`,
/// `--expect-bug`, `--allow-history-rewrite`) are known to
/// the masker with their real arity — a boolean the masker
/// does not know would redact the switch after it.
pub fn known_flags() -> &'static crate::debug::KnownFlags {
    static FLAGS: std::sync::OnceLock<crate::debug::KnownFlags> = std::sync::OnceLock::new();
    FLAGS.get_or_init(|| crate::debug::KnownFlags::collect(&cli_command()))
}

#[derive(Debug, Parser)]
#[command(
    name = "geectl",
    bin_name = "geectl",
    version,
    about = "Geeko Controller — a CLI for openSUSE packaging workflows",
    long_about = None
)]
pub struct Cli {
    /// Output format for the result payload. Applies to every command.
    /// Default: the `GEECTL_FORMAT` environment variable, else the
    /// `format` key in the config file, else `json`.
    #[arg(long, global = true, value_enum)]
    pub format: Option<Format>,

    /// Enable the debug channel: human-readable diagnostic lines on
    /// stderr (HTTP attempts, retries, library decisions). Off by
    /// default; `GEECTL_DEBUG=1` enables it without the flag.
    #[arg(long, global = true)]
    pub debug: bool,

    /// Also print request and response bodies on the debug channel
    /// (capped at 2048 bytes, redacted, never headers). Implies
    /// `--debug`.
    #[arg(long, global = true)]
    pub debug_body: bool,

    /// Actually perform mutations. Without it, only the plan is
    /// printed: dry-run is the default for mutations. A leaf's
    /// own confirmation flag performs that leaf's mutation
    /// without `--live` where its help says so (for example
    /// `local-build prune --apply`).
    #[arg(long, global = true)]
    pub live: bool,

    /// Select the instance for this call, by its alias in the
    /// config file's `[instances]` table. The flag is authoritative:
    /// it beats the `GEECTL_OBS_URL` environment variable, the
    /// configured URL, and any working-copy state. For OBS, the
    /// flagged alias's URL replaces the configured URL and
    /// credentials resolve only from the flagged instance's own
    /// variables (`GEECTL_OBS_USERNAME_<ALIAS>` /
    /// `GEECTL_OBS_SSH_KEY_<ALIAS>`, SSH Signature, preferred —
    /// for api.opensuse.org register the public key in SUSE ID
    /// at id.suse.com, not on the OBS profile; or
    /// `GEECTL_OBS_PASSWORD[_FILE]_<ALIAS>` as a Basic fallback
    /// only, never beside the SSH key; the
    /// `GEECTL_OBS_APIKEY[_FILE]_<ALIAS>` Bearer form only on
    /// instances supporting it — api.opensuse.org rejects
    /// Bearer); another instance's
    /// variables are never borrowed, and a missing credential for
    /// the flagged instance fails the call. For Gitea, the host is
    /// unaffected, but every Gitea call authenticates with the
    /// flagged alias's `GEECTL_GITEA_TOKEN[_FILE]_<ALIAS>` only.
    #[arg(long, global = true, value_name = "ALIAS")]
    pub instance: Option<String>,

    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Print version information as the result payload.
    Version,
    /// Inspect or initialise the config file.
    Config {
        #[command(subcommand)]
        command: ConfigCommand,
    },
    /// OBS only. Remote reads and mutations: inspect what the
    /// distribution holds, and change it.
    Remote {
        #[command(subcommand)]
        command: cli_remote::RemoteCommand,
    },
    /// Read and act on OBS submit requests, and file new ones.
    Request {
        #[command(subcommand)]
        command: Box<cli_request::RequestCommand>,
    },
    /// OBS only. Branch, copy, and link packages.
    Branch {
        #[command(subcommand)]
        // Boxed: the eleven branch subcommands make BranchCommand far
        // larger than the other variants (clippy::large_enum_variant).
        command: Box<cli_branch::BranchCommand>,
    },
    /// OBS only. Build-status commands: results, logs, histories, binaries, buildconfig.
    Build {
        #[command(subcommand)]
        command: cli_build::BuildCommand,
    },
    /// OBS only. Pre-submit checks: the install-conflict file-list
    /// diff over built packages, the Source:/Patch: cross-check
    /// against committed files, and the URL Source:
    /// download-and-compare check.
    Check {
        #[command(subcommand)]
        command: cli_check::CheckCommand,
    },
    /// Local builds in the podman build vertical: build a package,
    /// run its `_service` services, the precommit gate,
    /// `spec-cleaner`, wipe a build root, prune the cache, manage
    /// the daily periodic cleanup, enter the preserved build root,
    /// and read the log of the last local build.
    LocalBuild {
        #[command(subcommand)]
        command: cli_local_build::LocalBuildCommand,
    },
    /// Maintenance operations: maintained-instances listing and
    /// maintenance branching (OBS only), and maintenance submission
    /// (one operation for both forges: an OBS maintenance incident
    /// or a Gitea pull request against a maintained branch).
    Maintenance {
        #[command(subcommand)]
        command: cli_maintenance::MaintenanceCommand,
    },
    /// Program Temporary Fix operations.
    Ptf {
        #[command(subcommand)]
        command: cli_ptf::PtfCommand,
    },
    /// OBS only. Service reads and trigger: list a package's services, their
    /// run state, and trigger a server-side run.
    Service {
        #[command(subcommand)]
        command: cli_service::ServiceCommand,
    },
    /// Gitea operations: repository and branch reads and mutations
    /// on the configured instance.
    Gitea {
        #[command(subcommand)]
        command: cli_gitea::GiteaCommand,
    },
    /// Read and act on pull requests: OBS submit requests and
    /// Gitea pull requests as one surface.
    PullRequest {
        #[command(subcommand)]
        command: cli_pull_request::PullRequestCommand,
    },
    /// Search for a person: the OBS projects naming the login
    /// and the Gitea users matching the keyword, as one operation.
    Person {
        #[command(subcommand)]
        command: cli_person::PersonCommand,
    },
    /// Set the meta of an OBS project, an OBS package, or a Gitea
    /// repository as one operation: the target selects the backend.
    Meta {
        #[command(subcommand)]
        command: cli_meta::MetaCommand,
    },
    /// Validate and generate `.changes` entries in a package
    /// directory, pre-file.
    Changelog {
        #[command(subcommand)]
        command: cli_changelog::ChangelogCommand,
    },
    /// Check out a package into a git working copy, under the
    /// current directory. Without a package, every package in the
    /// project, one working copy each.
    Checkout {
        /// The OBS project.
        project: String,
        /// The OBS package. The whole project when omitted.
        package: Option<String>,
        /// The revision to check out: an OBS revision number or
        /// source md5 for an OBS-native package, a git SHA for a
        /// git-backed package. The latest when omitted. Needs a package.
        #[arg(long)]
        rev: Option<String>,
    },
    /// Check out a Gitea pull request into a git working copy,
    /// under the current directory: the pull request's head repo
    /// at its head branch, into `<owner>/<repo>/`.
    CheckoutPr {
        /// The pull-request handle:
        /// `gitea:<owner>/<repo>#<number>`.
        reference: String,
    },
    /// Adopt an existing osc working copy (`.osc/`) as a geectl
    /// working copy, in place, at the same base revision. With
    /// `--recursive`, report over the tree of osc checkouts under
    /// the directory instead, converting only with `--live`.
    Adopt {
        /// The directory holding the osc checkout. The current
        /// directory when omitted.
        dir: Option<PathBuf>,
        /// Report over the tree of osc checkouts under the
        /// directory; convert the clean and changed ones when live.
        #[arg(long)]
        recursive: bool,
    },
    /// Update the working copy in the current directory to the
    /// latest base.
    Update {
        /// The revision to update to: an OBS revision number or
        /// source md5 for an OBS-native package, a git SHA for a
        /// git-backed package. The latest when omitted.
        #[arg(long)]
        rev: Option<String>,
        /// Continue a stopped rebase: stage the resolved files and
        /// finish the rebase.
        #[arg(long = "continue", conflicts_with_all = ["rev", "abort"])]
        continue_: bool,
        /// Abandon a stopped rebase: restore the pre-rebase tree.
        #[arg(long, conflicts_with_all = ["rev", "continue_"])]
        abort: bool,
    },
    /// Show the working copy's state against the base.
    Status,
    /// Show the diff of the worktree and the index against the base,
    /// plus the link diff on a linked checkout.
    Diff,
    /// Stage files for commit.
    Add {
        /// The files to stage, relative to the checkout root.
        #[arg(required = true)]
        files: Vec<String>,
    },
    /// Remove files from the working copy.
    Rm {
        /// The files to remove, relative to the checkout root.
        #[arg(required = true)]
        files: Vec<String>,
    },
    /// Stage new files and worktree deletions.
    Addremove,

    /// Import a local source RPM into a project: create the
    /// package when absent, check it out under the current
    /// directory, extract the payload, and stage it.
    ImportSrcpkg {
        /// The local source RPM path.
        srpm: PathBuf,
        /// The project to import into.
        #[arg(long)]
        project: String,
        /// The package name. The SRPM name when omitted.
        #[arg(long)]
        name: Option<String>,
        /// The package title. The SRPM summary when omitted.
        #[arg(long)]
        title: Option<String>,
        /// The package description. The SRPM description when
        /// omitted.
        #[arg(long)]
        description: Option<String>,
        /// Replace differing files and stage deletions of
        /// tracked files the SRPM does not carry.
        #[arg(long)]
        delete_old_files: bool,
        /// Commit the staged import.
        #[arg(long)]
        commit: bool,
        /// The commit message. Needs `--commit`.
        #[arg(long, short)]
        message: Option<String>,
    },
    /// Commit the staged changes.
    Commit {
        /// The commit message.
        #[arg(long, short)]
        message: String,
        /// Skip the local service gate and the server-side
        /// services: the combined shorthand for
        /// `--no-local-services` and `--no-server-services`.
        #[arg(long = "no-service", alias = "noservice")]
        noservice: bool,
        /// Skip the local service gate (source services and
        /// `pre_checkin.sh`) only; the server still runs its
        /// services for the commit.
        #[arg(long)]
        no_local_services: bool,
        /// Skip the server-side services for the commit only
        /// (`noservice=1` on the commit); the local service gate
        /// still runs. OBS-native commits only: a git-backed
        /// commit has no server-side services switch, so the
        /// flag has no effect there.
        #[arg(long)]
        no_server_services: bool,
        /// Skip the package-meta sync after the commit lands
        /// (Summary to title, Url to URL, %description to
        /// description). On by default: pass this to leave a
        /// hand-curated meta alone.
        #[arg(long)]
        no_meta_sync: bool,
        /// Bypass the opt-in devel-project write guard
        /// (`GEECTL_GUARD_DEVEL_WRITES=1`): write into the
        /// package's devel project directly. Without it, an
        /// opted-in guard refuses the commit.
        #[arg(long)]
        force: bool,
        /// Refuse the commit when the worktree holds unstaged
        /// changes or index-flagged files (assume-unchanged /
        /// skip-worktree): without it, the commit sends the index
        /// and leaves those edits behind. Untracked files are not
        /// covered: the flag checks tracked worktree state only.
        /// The plan and the report list them either way.
        #[arg(long)]
        require_clean_worktree: bool,
    },
    /// Pull a linked package to the link target's latest revision.
    Pull,
    /// Stage the resolved files and continue a stopped rebase.
    Resolve,
    /// Push the working copy's branch to its origin: the leaf
    /// that completes a rebase (`update`, then `update
    /// --continue`, then `push`). Lease-guarded: a rebase rewrites commits the
    /// remote already has, so the push forces with a lease.
    Push,
    /// OBS only. Read, validate and clean a project's prjconf.
    Prjconf {
        #[command(subcommand)]
        command: cli_prjconf::PrjconfCommand,
    },
}

/// The `config` subcommands.
#[derive(Debug, Subcommand)]
pub enum ConfigCommand {
    /// Show the effective config: endpoint URLs with their source,
    /// and credential status (never a secret value).
    Show {
        /// Resolve the OBS identity over the network too, like
        /// `changelog generate` does. Without it, `config show`
        /// reports the local levels and `obs (unresolved)` when
        /// the OBS account might still identify the author; a
        /// misconfigured level reports `env (unresolved)` or
        /// `obs (error)` instead of failing the show.
        #[arg(long)]
        resolve_identity: bool,
    },
    /// Write the config template (endpoint URLs, the output-format
    /// default, named instances, the changelog identity, and
    /// local-build settings; never credentials). Refuses if the
    /// file already exists. Dry-run is the default (only the plan
    /// is printed); `--live` writes the config.
    Init,
    /// Import instance mappings from an oscrc file (one-time
    /// migration). Reads the oscrc file once, on explicit request —
    /// geectl never reads it at runtime — and writes only the alias
    /// to apiurl mappings into the config `[instances]` table: every
    /// section carrying a username, one named instance each. The
    /// password is never stored and never printed: set the
    /// printed `GEECTL_OBS_SSH_KEY_<ALIAS>` variable yourself
    /// (SSH Signature, preferred; for api.opensuse.org register
    /// the public key in SUSE ID at id.suse.com, Settings →
    /// Credentials → Keys, not on the OBS profile), or the
    /// printed `GEECTL_OBS_PASSWORD_<ALIAS>` variable as a Basic
    /// fallback only, never beside the SSH key. The
    /// username is not written into the config either: it stays in
    /// the environment as `GEECTL_OBS_USERNAME_<ALIAS>`.
    /// Dry-run is the default (only the plan is printed); `--live`
    /// writes the config.
    ImportOscrc {
        /// The oscrc file to read (default
        /// `$XDG_CONFIG_HOME/osc/oscrc`, else `~/.config/osc/oscrc`,
        /// else the legacy `~/.oscrc`).
        #[arg(long)]
        oscrc: Option<PathBuf>,
        /// The apiurl section to import. Without it, every section
        /// with a username is imported; with it, only that section.
        #[arg(long)]
        apiurl: Option<String>,
        /// The instance alias to write. Names one instance: only
        /// with `--apiurl` or a single importable section. Defaults
        /// to the section's `aliases` entry, else the apiurl host
        /// with non-alphanumerics as `_`.
        #[arg(long)]
        alias: Option<String>,
        /// Replace the alias when it already names another URL.
        #[arg(long)]
        force: bool,
    },
}

/// The clap `Command` for the shipped binary, shared with the `geectl-gen`
/// generator: the derive tree plus leaf-scoped flags parsed apart from the
/// variants, so the variants keep their exact shape: `--reviewer-group`
/// on `request search`, `--expect-cve` / `--expect-bug` on
/// `changelog validate`, and `--allow-history-rewrite` on every leaf
/// that judges a submission against its target (`changelog validate`,
/// `local-build precommit`, `request file` / `refile` /
/// `file-multi-action` / `accept`, `pull-request submit` /
/// `merge` / `validate`): one flag definition, one recorded
/// override, whichever leaf carries it. Each rides the
/// parse layer instead: [`try_parse_cli`] reads
/// them back out of the matches for dispatch. The expect flags are leaf-scoped
/// (not group globals) so the generator's leaf man page for `changelog
/// validate` lists them: clap propagates globals only at parse/help time.
pub fn cli_command() -> clap::Command {
    // `mut_subcommand` removes and re-pushes the subcommand, which
    // would move `request` and `search` to the end of their lists in
    // help and completions. The order is captured first and restored
    // after the mutation, so the tree keeps its declaration order.
    let cmd = Cli::command();
    let top_order = subcommand_names(&cmd);
    let cmd = cmd.mut_subcommand("request", |request| {
        let request_order = subcommand_names(&request);
        let request = request.mut_subcommand("search", |search| {
            search.arg(
                Arg::new("reviewer-group")
                    .long("reviewer-group")
                    .help("Only requests with an open review addressed to one of these groups. With no `--state`, only new and review requests are listed")
                    .action(ArgAction::Append)
                    .value_name("REVIEWER_GROUP"),
            )
        });
        restore_subcommand_order(request, &request_order)
    });
    let cmd = cmd.mut_subcommand("changelog", |changelog| {
        let changelog_order = subcommand_names(&changelog);
        let changelog = changelog.mut_subcommand("validate", |validate| {
            validate
                .arg(
                    Arg::new("expect-cve")
                        .long("expect-cve")
                        .help("CVE ids the new entries must mention (`CVE-YYYY-NNNNN`): one `--expect-cve` per id. Repeatable. Without any `--expect-cve` / `--expect-bug` the completeness half of bug-references does not run; the format half still does")
                        .action(ArgAction::Append)
                        .value_name("EXPECT_CVE"),
                )
                .arg(
                    Arg::new("expect-bug")
                        .long("expect-bug")
                        .help("Bug references the new entries must mention (`boo#N`, `bsc#N`, `gh#N`): one `--expect-bug` per reference. Repeatable")
                        .action(ArgAction::Append)
                        .value_name("EXPECT_BUG"),
                )
                .arg(allow_history_rewrite_arg())
        });
        restore_subcommand_order(changelog, &changelog_order)
    });
    // The same recorded override on the other leaves that judge
    // a submission: the precommit gate, the SR filing leaves,
    // the accept-coupled forward, and the pull-request submit,
    // merge-forward, and tree-validate leaves.
    let cmd = cmd.mut_subcommand("local-build", |local_build| {
        let order = subcommand_names(&local_build);
        let local_build = local_build.mut_subcommand("precommit", |precommit| {
            precommit.arg(allow_history_rewrite_arg())
        });
        restore_subcommand_order(local_build, &order)
    });
    let cmd = cmd.mut_subcommand("request", |request| {
        let order = subcommand_names(&request);
        let mut request = request;
        for leaf in ["file", "refile"] {
            request = request.mut_subcommand(leaf, |leaf| leaf.arg(allow_history_rewrite_arg()));
        }
        // The conditional leaves name their scope in the help:
        // a filing with no submit action and an accept with no
        // forward judge no tree, so both refuse the flag.
        request = request.mut_subcommand("file-multi-action", |leaf| {
            leaf.arg(allow_history_rewrite_arg_scoped(
                "Submit actions only: a filing with no submit action refuses this flag, since nothing then judges the tree. ",
            ))
        });
        request = request.mut_subcommand("accept", |leaf| {
            leaf.arg(allow_history_rewrite_arg_scoped(
                "With the forward only: --no-forward refuses this flag, since no forward then judges the tree. ",
            ))
        });
        restore_subcommand_order(request, &order)
    });
    let cmd = cmd.mut_subcommand("pull-request", |pull_request| {
        let order = subcommand_names(&pull_request);
        let mut pull_request = pull_request;
        // Submit is OBS-only and merge is forward-only, for
        // the same reason: the Gitea submit and the
        // --no-forward merge judge no tree and refuse the flag.
        pull_request = pull_request.mut_subcommand("submit", |leaf| {
            leaf.arg(allow_history_rewrite_arg_scoped(
                "OBS only: a Gitea submit refuses this flag, since filing a pull request judges no tree — record it on pull-request validate or merge. ",
            ))
        });
        pull_request = pull_request.mut_subcommand("merge", |leaf| {
            leaf.arg(allow_history_rewrite_arg_scoped(
                "With the forward only: a Gitea merge with --no-forward refuses this flag, since no forward then judges the tree. ",
            ))
        });
        pull_request =
            pull_request.mut_subcommand("validate", |leaf| leaf.arg(allow_history_rewrite_arg()));
        restore_subcommand_order(pull_request, &order)
    });
    restore_subcommand_order(cmd, &top_order)
}

/// The one `--allow-history-rewrite` flag definition every
/// submission-judging leaf carries: a recorded deliberate
/// rewrite of changelog history, skipped with a reason by the
/// history-preservation check instead of refusing.
fn allow_history_rewrite_arg() -> Arg {
    allow_history_rewrite_arg_scoped("")
}

/// The same flag with a leaf's scope named first in the help,
/// for a leaf where one arm or combination judges no tree and
/// refuses the flag instead of recording it.
fn allow_history_rewrite_arg_scoped(scope: &str) -> Arg {
    Arg::new("allow-history-rewrite")
        .long("allow-history-rewrite")
        .help(format!(
            "{scope}Allow a deliberate rewrite of changelog history vs the target: previous entries normally survive byte-identical up to the whole-file normalization, closing blank line included, and a difference is a changes-file-format finding. With this flag the finding is skipped with a reason instead — for a typo fix, an added bug reference, a header the source validator itself rejects, or a pruned tail"
        ))
        .action(ArgAction::SetTrue)
}

/// The subcommand names of `cmd`, in declaration order.
fn subcommand_names(cmd: &clap::Command) -> Vec<String> {
    cmd.get_subcommands()
        .map(|sub| sub.get_name().to_owned())
        .collect()
}

/// Move each named subcommand to the end in turn. Applied in
/// declaration order, the moves restore the list a `mut_subcommand`
/// call disturbed: each move appends to the end, so replaying them
/// in order puts every subcommand back where it was.
fn restore_subcommand_order(mut cmd: clap::Command, order: &[String]) -> clap::Command {
    for name in order {
        cmd = cmd.mut_subcommand(name, |sub| sub);
    }
    cmd
}

/// Flags parsed apart from the derive tree, returned alongside the
/// parsed [`Cli`] for dispatch: `--reviewer-group` for `request search`
/// and `--expect-cve` / `--expect-bug` / `--allow-history-rewrite`
/// for `changelog validate`. Each
/// lives in the tree, not on the command variant, so the variant
/// keeps its exact shape. Each list is empty unless its leaf carries
/// the flag.
#[derive(Debug, Default)]
pub struct ParsedFlags {
    /// Groups for `request search`.
    pub reviewer_group: Vec<String>,
    /// CVE ids the new entries must mention, for `changelog validate`.
    pub expect_cve: Vec<String>,
    /// Bug references the new entries must mention, for `changelog validate`.
    pub expect_bug: Vec<String>,
    /// A deliberate changelog-history rewrite is allowed, from
    /// whichever submission-judging leaf carried the flag.
    pub allow_history_rewrite: bool,
}

/// Parse the CLI the way the shipped binary does: the shared
/// command tree ([`cli_command`]) plus the separately-parsed leaf
/// flags — the `--reviewer-group` filter for `request search` and
/// `--expect-cve` / `--expect-bug` / `--allow-history-rewrite` for
/// `changelog validate`. The
/// flags live in the tree, not on the command variants, so
/// they are returned apart from the parsed [`Cli`] for dispatch;
/// each is empty unless its leaf carries the flag.
pub fn try_parse_cli<I, T>(args: I) -> Result<(Cli, ParsedFlags), clap::Error>
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString> + Clone,
{
    parse_cli(args)
}

fn parse_cli<I, T>(args: I) -> Result<(Cli, ParsedFlags), clap::Error>
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString> + Clone,
{
    let matches = cli_command().try_get_matches_from(args)?;
    let cli = Cli::from_arg_matches(&matches)?;
    let reviewer_group = matches
        .subcommand_matches("request")
        .and_then(|request| request.subcommand_matches("search"))
        .and_then(|search| search.get_many::<String>("reviewer-group"))
        .map(|groups| groups.cloned().collect())
        .unwrap_or_default();
    let (expect_cve, expect_bug) = matches
        .subcommand_matches("changelog")
        .and_then(|changelog| changelog.subcommand_matches("validate"))
        .map(|validate| {
            (
                validate
                    .get_many::<String>("expect-cve")
                    .map(|ids| ids.cloned().collect())
                    .unwrap_or_default(),
                validate
                    .get_many::<String>("expect-bug")
                    .map(|ids| ids.cloned().collect())
                    .unwrap_or_default(),
            )
        })
        .unwrap_or_default();
    // One recorded override, read from whichever leaf carried
    // it: every submission-judging leaf defines the same flag.
    let allow_history_rewrite = [
        matches
            .subcommand_matches("changelog")
            .and_then(|changelog| changelog.subcommand_matches("validate")),
        matches
            .subcommand_matches("local-build")
            .and_then(|local_build| local_build.subcommand_matches("precommit")),
        matches
            .subcommand_matches("request")
            .and_then(|request| request.subcommand_matches("file")),
        matches
            .subcommand_matches("request")
            .and_then(|request| request.subcommand_matches("refile")),
        matches
            .subcommand_matches("request")
            .and_then(|request| request.subcommand_matches("file-multi-action")),
        matches
            .subcommand_matches("request")
            .and_then(|request| request.subcommand_matches("accept")),
        matches
            .subcommand_matches("pull-request")
            .and_then(|pull_request| pull_request.subcommand_matches("submit")),
        matches
            .subcommand_matches("pull-request")
            .and_then(|pull_request| pull_request.subcommand_matches("merge")),
        matches
            .subcommand_matches("pull-request")
            .and_then(|pull_request| pull_request.subcommand_matches("validate")),
    ]
    .into_iter()
    .flatten()
    .any(|leaf| leaf.get_flag("allow-history-rewrite"));
    Ok((
        cli,
        ParsedFlags {
            reviewer_group,
            expect_cve,
            expect_bug,
            allow_history_rewrite,
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_timeout_secs_bounds_the_flag() {
        assert!(validate_timeout_secs("--timeout-secs", 1, false).is_ok());
        assert!(validate_timeout_secs("--timeout-secs", MAX_TIMEOUT_SECS, false).is_ok());
        for secs in [0, MAX_TIMEOUT_SECS + 1, u64::MAX] {
            let err = validate_timeout_secs("--timeout-secs", secs, false).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidInput);
            assert!(err.context.contains("--timeout-secs"), "{}", err.context);
        }
        // Zero keeps its documented meaning where a leaf has one.
        assert!(validate_timeout_secs("--deadline-secs", 0, true).is_ok());
        assert!(validate_timeout_secs("--deadline-secs", u64::MAX, true).is_err());
    }

    #[test]
    fn commit_accepts_no_meta_sync() {
        let cli = Cli::parse_from(["geectl", "commit", "--message", "x", "--no-meta-sync"]);
        assert!(matches!(
            cli.command,
            Some(Command::Commit {
                no_meta_sync: true,
                ..
            })
        ));
    }

    #[test]
    fn commit_accepts_the_old_no_service_spelling() {
        let cli = Cli::parse_from(["geectl", "commit", "--message", "x", "--noservice"]);
        assert!(matches!(
            cli.command,
            Some(Command::Commit {
                noservice: true,
                ..
            })
        ));
    }

    #[test]
    fn commit_accepts_require_clean_worktree() {
        let cli = Cli::parse_from(["geectl", "commit", "--message", "x"]);
        assert!(matches!(
            cli.command,
            Some(Command::Commit {
                require_clean_worktree: false,
                ..
            })
        ));
        let cli = Cli::parse_from([
            "geectl",
            "commit",
            "--message",
            "x",
            "--require-clean-worktree",
        ]);
        assert!(matches!(
            cli.command,
            Some(Command::Commit {
                require_clean_worktree: true,
                ..
            })
        ));
    }

    #[test]
    fn commit_accepts_force() {
        let cli = Cli::parse_from(["geectl", "commit", "--message", "x"]);
        assert!(matches!(
            cli.command,
            Some(Command::Commit { force: false, .. })
        ));
        let cli = Cli::parse_from(["geectl", "commit", "--message", "x", "--force"]);
        assert!(matches!(
            cli.command,
            Some(Command::Commit { force: true, .. })
        ));
    }
}
