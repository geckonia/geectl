//! Standalone packager-facing source check.
//!
//! Runs the validator registry over a local package directory
//! before submission: the same typed checks geectl and freshcrab
//! run, without geectl, the OBS client, or auth. This is a
//! pre-submission check, not a server-side service: it reads one
//! directory (and optionally a base directory to compare against),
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
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use opensuse_source_validator::changelog::validate::PackageSnapshot;
use opensuse_source_validator::support::flatten_one_line;
use opensuse_source_validator::validators::{
    EffectivePackage, Severity, TargetKind, ValidationCtx, ValidatorRegistry,
};

const USAGE: &str = "\
usage: opensuse-source-check [--base DIR] [--entries N] [--force]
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
  --target KIND  submission target kind for the version-downgrade
                 guard: tumbleweed or release (default: none)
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
    target: Option<TargetKind>,
}

fn parse_args<I: Iterator<Item = OsString>>(mut args: I) -> Result<Args, String> {
    let mut dir = None;
    let mut base = None;
    let mut entries = None;
    let mut force = false;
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

/// Read one package directory into the effective-package view via
/// the crate's hardened snapshot load: bounded, symlink-safe
/// `.spec`/`.changes` content reads with the shared decode policy
/// (`.changes` normalized, `.spec` UTF-8-lossy), every other file
/// present by name only. How the listing binds to the reads is
/// the loader's platform guarantee (see
/// `PackageSnapshot::from_dir`): only Linux binds both to the
/// opened handle; elsewhere an identity re-check leaves a
/// check/use window.
fn read_package(dir: &Path) -> Result<EffectivePackage, String> {
    let snapshot = PackageSnapshot::from_dir(dir)
        .map_err(|err| format!("cannot read package directory {}: {err}", dir.display()))?;
    Ok(EffectivePackage::new(snapshot.files.into_iter().collect()))
}

enum RunError {
    Message(String),
    Write(io::Error, bool),
}

impl From<String> for RunError {
    fn from(message: String) -> Self {
        RunError::Message(message)
    }
}

fn run(args: Args, out: &mut impl Write) -> Result<bool, RunError> {
    let package = read_package(&args.dir)?;
    // The no-spec gate is head-only, as in the geectl
    // comparison: a head with no `.spec` is not a package (a
    // `_link`-only or stray directory must not pass as clean),
    // but a spec-less base still compares — a submission adding
    // the first spec compares against the existing `.changes`.
    if !package.has_spec() {
        return Err(format!("{} holds no .spec file", args.dir.display()).into());
    }
    let base = args
        .base
        .as_deref()
        .map(read_package)
        .transpose()?
        // An empty base directory is a first submission: there
        // is no base to compare against.
        .filter(|base| !base.files().is_empty());
    let mut registry = ValidatorRegistry::new().with_force(args.force);
    if let Some(entries) = args.entries {
        registry = registry.with_entries(entries);
    }
    let ctx = ValidationCtx {
        target_kind: args.target,
        ..ValidationCtx::default()
    };
    let findings = registry.run(&package, base.as_ref(), ctx);
    let failed = findings
        .iter()
        .any(|finding| finding.severity == Severity::Error);
    for finding in &findings {
        writeln!(out, "{}", flatten_one_line(&finding.render()))
            .map_err(|err| RunError::Write(err, failed))?;
    }
    for skipped in registry.skipped(&package, base.as_ref(), ctx) {
        writeln!(out, "{}", flatten_one_line(&skipped))
            .map_err(|err| RunError::Write(err, failed))?;
    }
    Ok(failed)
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
    let mut out = io::stdout().lock();
    match run(args, &mut out) {
        Ok(true) => ExitCode::from(1),
        Ok(false) => ExitCode::SUCCESS,
        // A closed pipe (head, grep -q) is the reader's choice,
        // not a check failure.
        Err(RunError::Write(err, failed)) if err.kind() == io::ErrorKind::BrokenPipe => {
            if failed {
                ExitCode::from(1)
            } else {
                ExitCode::SUCCESS
            }
        }
        Err(RunError::Write(err, _)) => {
            let _ = writeln!(io::stderr(), "opensuse-source-check: {err}");
            ExitCode::from(2)
        }
        Err(RunError::Message(message)) => {
            let _ = writeln!(
                io::stderr(),
                "opensuse-source-check: {}",
                flatten_one_line(&message)
            );
            ExitCode::from(2)
        }
    }
}
