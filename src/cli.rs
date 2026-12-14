//! The clap CLI definition: the argument types for every command group.
//!
//! The shipped binary parses these types; the `geectl-gen` generator builds
//! the same `Command` from them, so the generated man pages and shell
//! completions can never drift from the CLI.

use crate::{
    cli_branch, cli_build, cli_changelog, cli_check, cli_gitea, cli_local_build, cli_maintenance,
    cli_meta, cli_person, cli_prjconf, cli_ptf, cli_pull_request, cli_remote, cli_request,
    cli_service,
};
use clap::{CommandFactory, Parser, Subcommand, ValueEnum};
use serde_json::Value;
use std::path::PathBuf;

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

/// A leaf command's output: the JSON payload, the text rendering of
/// the same data, and the process exit code the outcome asks for.
///
/// Every leaf command returns the (payload, text) pair; the pair
/// converts here with exit code 0. A command whose outcome is not
/// clean — `request forward-check` with an UNKNOWN verdict, a cut-off
/// run, or something needing action — sets a non-zero code instead.
/// Error exits still come only from the error store (`error.rs`);
/// the binary stays the single place that turns a code into a
/// process exit, so the one-exit-path rule holds: this carries an
/// outcome code, never an error identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutput {
    /// The JSON payload.
    pub payload: Value,
    /// The text rendering of the same data.
    pub text: String,
    /// The process exit code for this outcome: 0 when the run is
    /// clean, a non-zero outcome code otherwise.
    pub exit_code: u8,
}

impl From<(Value, String)> for CommandOutput {
    fn from((payload, text): (Value, String)) -> Self {
        CommandOutput {
            payload,
            text,
            exit_code: 0,
        }
    }
}

// The binary name is pinned so --help reads the same on every
// platform: without it clap prints argv[0], `geectl.exe` on Windows.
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
    /// printed: dry-run is the default for mutations.
    #[arg(long, global = true)]
    pub live: bool,

    /// Select the instance for this call, by its alias in the
    /// config file's `[instances]` table. The flag is authoritative:
    /// it beats the `GEECTL_OBS_URL` environment variable, the
    /// configured URL, and any working-copy state. For OBS, the
    /// flagged alias's URL replaces the configured URL and
    /// credentials resolve only from the flagged instance's own
    /// variables (`GEECTL_OBS_USERNAME_<ALIAS>` /
    /// `GEECTL_OBS_PASSWORD[_FILE]_<ALIAS>` /
    /// `GEECTL_OBS_APIKEY[_FILE]_<ALIAS>`); another instance's
    /// variables are never borrowed, and a missing credential for
    /// the flagged instance fails the call. For Gitea, the host is
    /// unaffected, but every Gitea call authenticates with the
    /// flagged alias's `GEECTL_GITEA_TOKEN[_FILE]_<ALIAS>` only.
    #[arg(long, global = true, value_name = "ALIAS")]
    pub instance: Option<String>,

    /// Only requests with an open review addressed to these groups.
    /// With no `--state`, only new and review requests are listed.
    /// A search filter, not a global option: it goes with
    /// `request search` and `pull-request search` only, and any
    /// other command carrying it is refused in `main`.
    #[arg(long, global = true)]
    pub reviewer_group: Vec<String>,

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
    /// Write the config template (endpoints only). Refuses if the
    /// file already exists.
    Init,
    /// Import instance mappings from an oscrc file (one-time
    /// migration). Reads the oscrc file once, on explicit request —
    /// geectl never reads it at runtime — and writes only the alias
    /// to apiurl mappings into the config `[instances]` table: every
    /// section carrying a username, one named instance each. The
    /// password is never stored and never printed: set it with the
    /// printed `GEECTL_OBS_PASSWORD_<ALIAS>` variable yourself. The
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
/// generator.
pub fn cli_command() -> clap::Command {
    Cli::command()
}

#[cfg(test)]
mod tests {
    use super::*;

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
