//! `check` CLI commands (`geectl check ...`).
//!
//! Local checks on a package directory: `source-binaries` scans
//! the directory's files for prebuilt binaries, inside archives
//! and one level into nested ones, and judges them against the
//! `# Source-Binary-Exception:` lines in its specs. With `--rpms`
//! it also reads the built RPMs for shipped ones. `commit` runs
//! the same scan as a gate on the staged files, before anything
//! is filed.

use crate::debug::Debug;
use crate::error::{ErrorKind, GeectlError};
use crate::source_binaries::{check_directory, ExternalTools, Verdict};
use clap::Subcommand;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

/// The `check` command group: local checks on a package directory.
#[derive(Debug, Subcommand)]
pub enum CheckCommand {
    /// Scan a package directory for prebuilt binaries in its
    /// sources, inside archives and one level into nested ones.
    /// A hit is allowed only when a spec comment names it:
    /// `# Source-Binary-Exception: <glob> -- <kind>: <why>`.
    /// With `--rpms`, a payload file of a built RPM that is, or
    /// carries verbatim, a prebuilt binary from the sources is
    /// SHIPPED, red whatever its exception says, firmware alone
    /// excepted. Exits 24 naming the hits when the verdict is red
    /// or unknown.
    SourceBinaries {
        /// The package directory (default: the current directory).
        #[arg(default_value = ".")]
        dir: PathBuf,
        /// The directory of built binary RPMs to read for shipped
        /// prebuilt binaries.
        #[arg(long)]
        rpms: Option<PathBuf>,
        /// List every hit and unknown instead of the first 20.
        #[arg(long)]
        all: bool,
    },
}

pub fn run_check(
    command: CheckCommand,
    _debug: &Debug,
    _live: bool,
    _instance: Option<&str>,
) -> Result<(Value, String), GeectlError> {
    match command {
        CheckCommand::SourceBinaries { dir, rpms, all } => {
            run_source_binaries(&dir, rpms.as_deref(), all)
        }
    }
}

fn run_source_binaries(
    dir: &Path,
    rpms: Option<&Path>,
    all: bool,
) -> Result<(Value, String), GeectlError> {
    let (outcome, lines) = check_directory(dir, rpms, &ExternalTools::from_path(), all)
        .map_err(|e| GeectlError::new(ErrorKind::InvalidInput, e))?;
    let payload = json!({
        "dir": dir.display().to_string(),
        "rpms": rpms.map(|r| r.display().to_string()),
        "scanned": outcome.scanned,
        "members": outcome.members,
        "uncovered": outcome.uncovered.iter().map(|(path, kind)| json!({
            "path": path,
            "kind": kind,
        })).collect::<Vec<_>>(),
        "unknown": outcome.unknown.iter().map(|(path, why)| json!({
            "path": path,
            "why": why,
        })).collect::<Vec<_>>(),
        "malformed": outcome.malformed,
        "shipped": outcome.shipped.iter().map(|(where_, how, src)| json!({
            "path": where_,
            "how": how,
            "source": src,
        })).collect::<Vec<_>>(),
        "review": outcome.review.iter().map(|(where_, how, src)| json!({
            "path": where_,
            "how": how,
            "source": src,
        })).collect::<Vec<_>>(),
        "verdict": match outcome.verdict {
            Verdict::Ok => "ok",
            Verdict::Unknown => "unknown",
            Verdict::Red => "red",
        },
    });
    let text = lines.join("\n");
    match outcome.verdict {
        Verdict::Ok => Ok((payload, text)),
        _ => Err(GeectlError::new(ErrorKind::ValidationFailed, text)),
    }
}
