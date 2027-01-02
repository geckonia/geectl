//! Standalone packager-facing source check.
//!
//! Runs the validator registry over a local package directory
//! before submission: the same typed checks geectl and freshcrab
//! run, without geectl, the OBS client, or auth. This is the
//! packager-facing pre-submission check; the OBS source service
//! entry over the same registry is the sibling source_validator
//! binary. It reads one directory (and optionally a base
//! directory to compare against),
//! prints one finding per line, and exits non-zero when an error
//! finding fires. Fetching checks never run here: no downloader
//! and no committed side are injected, so URL sources are not
//! downloaded and the local readability/digest scan of referenced
//! archives does not run either. A clean pass therefore does not
//! establish that referenced archives can be read or match
//! upstream. For downloadable HTTP(S) sources the source-url
//! validator reports this as skipped; a plain local archive
//! source emits no such notice.

use std::env;
use std::ffi::{OsStr, OsString};
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use opensuse_source_validator::check::{CheckError, CheckOptions, run_check};
use opensuse_source_validator::support::flatten_one_line;
use opensuse_source_validator::validators::{TargetKind, ValidationOverrides};

const USAGE: &str = "\
usage: opensuse-source-check [--base DIR] [--entries N] [--force]
                             [--allow-history-rewrite]
                             [--target tumbleweed|release] DIR
       opensuse-source-check -h|--help
       opensuse-source-check -V|--version

Run the openSUSE source validators over the package directory DIR
before submission. Findings print one per line as
`severity: rule: message`; rules that could not run print as
`skipped: ...` so a clean pass never hides them.

  --base DIR     base package directory to compare against
                 (copyright-holder, version-downgrade, changelog)
  --entries N    newest N .changes entries to lint
  --force        downgrade error findings to warnings
  --allow-history-rewrite
                 allow a deliberate rewrite of changelog history
                 vs --base: the history-preservation finding is
                 skipped with a reason instead of refusing
  --target KIND  submission target kind: tumbleweed or release
                 (default: none). Accepted for compatibility;
                 the version-downgrade guard judges the full EVR
                 against --base on every target kind
  -h, --help     this text
  -V, --version  print version

Exit status: 0 no error findings, 1 error findings, 2 usage or
read failure. No network, no auth: URL sources are not
downloaded, and referenced archives are not read or
digest-checked, so a clean pass does not establish that they
can be read or match upstream. For downloadable HTTP(S)
sources this is reported as skipped; a plain local archive
source emits no such notice.
";

struct Args {
    dir: PathBuf,
    base: Option<PathBuf>,
    entries: Option<usize>,
    force: bool,
    allow_history_rewrite: bool,
    target: Option<TargetKind>,
}

fn parse_args<I: Iterator<Item = OsString>>(mut args: I) -> Result<Args, String> {
    let mut dir = None;
    let mut base = None;
    let mut entries = None;
    let mut force = false;
    let mut allow_history_rewrite = false;
    let mut target = None;
    while let Some(arg) = args.next() {
        // Match the ASCII options without requiring a positional
        // directory to decode: a non-UTF-8 path is a valid DIR on
        // Unix, exactly as it already is for --base.
        match arg.to_str() {
            Some("--force") => {
                if force {
                    return Err("--force given twice".to_string());
                }
                force = true;
            }
            Some("--allow-history-rewrite") => {
                if allow_history_rewrite {
                    return Err("--allow-history-rewrite given twice".to_string());
                }
                allow_history_rewrite = true;
            }
            Some("--base") => {
                if base.is_some() {
                    return Err("--base given twice".to_string());
                }
                let value = args.next().ok_or("--base needs a directory")?;
                base = Some(PathBuf::from(value));
            }
            Some("--entries") => {
                if entries.is_some() {
                    return Err("--entries given twice".to_string());
                }
                let value = args.next().ok_or("--entries needs a count")?;
                let value = value.to_str().ok_or("--entries is not valid UTF-8")?;
                let count: usize = value
                    .parse()
                    .map_err(|_| format!("--entries {value:?} is not a count"))?;
                if count == 0 {
                    return Err("--entries must be at least 1".to_string());
                }
                entries = Some(count);
            }
            Some("--target") => {
                if target.is_some() {
                    return Err("--target given twice".to_string());
                }
                let value = args.next().ok_or("--target needs a kind")?;
                target = Some(match value.to_str() {
                    Some("tumbleweed") => TargetKind::Tumbleweed,
                    Some("release") => TargetKind::Release,
                    _ => return Err("--target must be tumbleweed or release".to_string()),
                });
            }
            Some(text) if text.starts_with('-') => {
                return Err(format!("unknown option {text:?}\n{USAGE}"));
            }
            _ if is_option_like(&arg) => {
                return Err(format!("unknown option {arg:?}\n{USAGE}"));
            }
            _ => {
                if dir.is_some() {
                    return Err(format!("exactly one package directory\n{USAGE}"));
                }
                dir = Some(PathBuf::from(arg));
            }
        }
    }
    let dir = dir.ok_or_else(|| format!("no package directory given\n{USAGE}"))?;
    Ok(Args {
        dir,
        base,
        entries,
        force,
        allow_history_rewrite,
        target,
    })
}

/// Whether an argument that did not decode as a known ASCII
/// option still looks like an option (leading `-`), so it fails
/// closed as unknown instead of being taken as a directory.
#[cfg(unix)]
fn is_option_like(arg: &OsStr) -> bool {
    use std::os::unix::ffi::OsStrExt;
    arg.as_bytes().first() == Some(&b'-')
}

#[cfg(windows)]
fn is_option_like(arg: &OsStr) -> bool {
    use std::os::windows::ffi::OsStrExt;
    arg.encode_wide().next() == Some(u16::from(b'-'))
}

#[cfg(not(any(unix, windows)))]
fn is_option_like(arg: &OsStr) -> bool {
    arg.to_str().is_some_and(|text| text.starts_with('-'))
}

fn main() -> ExitCode {
    let argv: Vec<OsString> = env::args_os().skip(1).collect();
    if argv.len() == 1 && (argv[0] == "-h" || argv[0] == "--help") {
        let _ = io::stdout().write_all(USAGE.as_bytes());
        return ExitCode::SUCCESS;
    }
    // Solo like --help: combined with anything else, -V/--version
    // falls through to the parser and fails as an unknown option,
    // so it never masks an invalid argument beside it.
    if argv.len() == 1 && (argv[0] == "-V" || argv[0] == "--version") {
        let _ = writeln!(
            io::stdout(),
            "opensuse-source-check {}",
            env!("CARGO_PKG_VERSION")
        );
        return ExitCode::SUCCESS;
    }
    let args = match parse_args(argv.into_iter()) {
        Ok(args) => args,
        Err(message) => {
            // The usage text is ours and stays verbatim; only the
            // line naming the bad argument is flattened.
            match message.strip_suffix(USAGE) {
                Some(head) => {
                    let _ = writeln!(io::stderr(), "{}", flatten_one_line(head.trim_end()));
                    let _ = io::stderr().write_all(USAGE.as_bytes());
                }
                None => {
                    let _ = writeln!(io::stderr(), "{}", flatten_one_line(&message));
                }
            }
            return ExitCode::from(2);
        }
    };
    let options = CheckOptions {
        base: args.base,
        entries: args.entries,
        overrides: ValidationOverrides {
            force: args.force,
            history_rewrite_allowed: args.allow_history_rewrite,
            ..ValidationOverrides::default()
        },
        target: args.target,
        // The directory alone names no filing package, so
        // the name-target rule reports skipped.
        target_package: None,
    };
    let mut out = io::stdout().lock();
    match run_check(&args.dir, &options, &mut out) {
        Ok(true) => ExitCode::from(1),
        Ok(false) => ExitCode::SUCCESS,
        // A closed pipe (head, grep -q) is the reader's choice,
        // not a check failure.
        Err(CheckError::Write(err, failed)) if err.kind() == io::ErrorKind::BrokenPipe => {
            if failed {
                ExitCode::from(1)
            } else {
                ExitCode::SUCCESS
            }
        }
        Err(CheckError::Write(err, _)) => {
            let _ = writeln!(io::stderr(), "opensuse-source-check: {err}");
            ExitCode::from(2)
        }
        Err(CheckError::Message(message)) => {
            let _ = writeln!(
                io::stderr(),
                "opensuse-source-check: {}",
                flatten_one_line(&message)
            );
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(argv: &[&str]) -> Result<Args, String> {
        parse_args(argv.iter().map(OsString::from))
    }

    #[test]
    fn allow_history_rewrite_parses_and_refuses_a_repeat() {
        // The recorded override rides this leaf like every
        // other submission-judging leaf, beside --force in
        // the one overrides struct.
        let args = parse(&["--base", "base", "--allow-history-rewrite", "pkg"])
            .expect("the override flag parses");
        assert!(args.allow_history_rewrite);
        assert!(!args.force);
        let args = parse(&["pkg"]).expect("a plain directory parses");
        assert!(!args.allow_history_rewrite);
        let err = parse(&["--allow-history-rewrite", "--allow-history-rewrite", "pkg"])
            .err()
            .expect("a repeated override flag refuses");
        assert_eq!(err, "--allow-history-rewrite given twice");
    }
}
