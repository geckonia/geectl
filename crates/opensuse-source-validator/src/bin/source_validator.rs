//! OBS source service entry: `source_validator`.
//!
//! The successor to the shell `obs-service-source_validator`
//! service, the way spec-cleaner's `format_spec_file` wrapper
//! succeeded the perl service of that name: a thin service entry
//! over the library, installed as
//! `/usr/lib/obs/service/source_validator` beside
//! `source_validator.service`, so existing `_service` entries
//! naming `source_validator` keep working unchanged.
//!
//! The service contract, matching the predecessor where it is
//! sensible and failing closed where it is not:
//!
//! - The working directory is the package sources; the registry
//!   runs over it in place. Nothing is written: a validator
//!   produces no service output files, so `--outdir` is accepted
//!   (the runner always passes it) and otherwise ignored, as
//!   the predecessor ignored it — except that a given outdir
//!   must exist as a directory, since the runner creates it and
//!   its absence means the invocation is not the runner's.
//! - No parameters are declared in `source_validator.service`,
//!   so the runner passes nothing else. Any other argument is
//!   refused, as the predecessor refused it: a parameter this
//!   service does not understand must not pass as a clean
//!   validation.
//! - Exit status is 0 when no error finding fires and 1 on
//!   error findings, an unreadable or spec-less package
//!   directory, or a refused argument. Findings and the
//!   `skipped:` lines for rules that could not run print one per
//!   line on stdout, into the service log.
//! - No network, no auth, no base directory: URL sources are
//!   not downloaded and referenced archives are not read or
//!   digest-checked, so a clean pass does not establish that
//!   they can be read or match upstream. For downloadable
//!   HTTP(S) sources this is reported as skipped; a plain local
//!   archive source emits no such notice. Base-comparison
//!   checks report as skipped.

use std::env;
use std::ffi::OsString;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use opensuse_source_validator::check::{CheckError, CheckOptions, run_check};
use opensuse_source_validator::support::flatten_one_line;

fn parse_args<I: Iterator<Item = OsString>>(mut args: I) -> Result<Option<PathBuf>, String> {
    let mut outdir = None;
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--outdir") => {
                if outdir.is_some() {
                    return Err("--outdir given twice".to_string());
                }
                let value = args.next().ok_or("--outdir needs a directory")?;
                outdir = Some(PathBuf::from(value));
            }
            _ => {
                return Err(format!(
                    "Unknown parameter {}. Usage: this service does not expect parameters",
                    arg.to_string_lossy()
                ));
            }
        }
    }
    Ok(outdir)
}

fn main() -> ExitCode {
    let outdir = match parse_args(env::args_os().skip(1)) {
        Ok(outdir) => outdir,
        Err(message) => {
            let _ = writeln!(io::stderr(), "{}", flatten_one_line(&message));
            return ExitCode::from(1);
        }
    };
    if let Some(outdir) = &outdir
        && !outdir.is_dir()
    {
        let _ = writeln!(
            io::stderr(),
            "source_validator: --outdir {} is not an existing directory",
            flatten_one_line(&outdir.display().to_string())
        );
        return ExitCode::from(1);
    }
    let dir = match env::current_dir() {
        Ok(dir) => dir,
        Err(err) => {
            let _ = writeln!(io::stderr(), "source_validator: {err}");
            return ExitCode::from(1);
        }
    };
    let mut out = io::stdout().lock();
    match run_check(&dir, &CheckOptions::default(), &mut out) {
        Ok(true) => ExitCode::from(1),
        Ok(false) => ExitCode::SUCCESS,
        // A closed pipe is the reader's choice, not a check
        // failure; the verdict already reached still stands.
        Err(CheckError::Write(err, failed)) if err.kind() == io::ErrorKind::BrokenPipe => {
            if failed {
                ExitCode::from(1)
            } else {
                ExitCode::SUCCESS
            }
        }
        Err(CheckError::Write(err, _)) => {
            let _ = writeln!(io::stderr(), "source_validator: {err}");
            ExitCode::from(1)
        }
        Err(CheckError::Message(message)) => {
            let _ = writeln!(
                io::stderr(),
                "source_validator: {}",
                flatten_one_line(&message)
            );
            ExitCode::from(1)
        }
    }
}
