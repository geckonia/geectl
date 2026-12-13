//! PTF command arguments and output.

use crate::debug::{flatten_one_line, Debug};
use crate::error::GeectlError;
use crate::{plan, ptf};
use clap::Subcommand;
use serde_json::{json, Value};
use std::path::PathBuf;

#[derive(Debug, Subcommand)]
pub enum PtfCommand {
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
        /// Original build number.
        #[arg(long)]
        base_build: String,
        /// PTF sequence number.
        #[arg(long, default_value_t = 0)]
        seq: u32,
    },
}

pub fn run_ptf(
    command: PtfCommand,
    debug: &Debug,
    live: bool,
) -> Result<(Value, String), GeectlError> {
    let PtfCommand::SetRelease {
        dir,
        bug,
        base_build,
        seq,
    } = command;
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
