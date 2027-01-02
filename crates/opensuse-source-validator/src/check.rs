//! The package-directory check both shipped binaries run:
//! `opensuse-source-check` (packager-facing, explicit directory
//! and options) and `source_validator` (the OBS source service
//! entry, package directory as the working directory, no
//! parameters). Doc-hidden seam, not stable API: the registry
//! in [`crate::validators`] is the typed surface; this module
//! only binds it to a directory on disk the same way for both
//! binaries, so the service and the standalone check can never
//! drift apart.
//!
//! No fetching is injected: no downloader and no committed side,
//! so URL sources are not downloaded and the local
//! readability/digest scan of referenced archives does not run
//! either. A clean pass therefore does not establish that
//! referenced archives can be read or match upstream. For
//! downloadable HTTP(S) sources the source-url validator reports
//! this as skipped; a plain local archive source emits no such
//! notice.

use std::io::{self, Write};
use std::path::{Path, PathBuf};

use crate::changelog::validate::PackageSnapshot;
use crate::support::flatten_one_line;
use crate::validators::{
    EffectivePackage, ServiceListingKind, ServicePolicy, Severity, TargetKind, ValidationCtx,
    ValidationOverrides, ValidatorRegistry,
};

/// The options one check run carries. The service entry runs
/// with the default: no base to compare against, no entry cap,
/// errors stay errors, no submission target kind.
#[derive(Default)]
pub struct CheckOptions {
    pub base: Option<PathBuf>,
    pub entries: Option<usize>,
    /// The recorded overrides for the run: the one bypass
    /// mechanism, carrying `--force` and
    /// `--allow-history-rewrite` alike.
    pub overrides: ValidationOverrides,
    pub target: Option<TargetKind>,
    /// The package the directory files as, when the caller
    /// knows it; `None` leaves the name-target rule skipped,
    /// recorded in the run's skipped lines.
    pub target_package: Option<String>,
}

/// Why a check run produced no verdict.
pub enum CheckError {
    /// The directory could not be read as a package.
    Message(String),
    /// Writing findings failed; carries whether error findings
    /// had already fired, so a closed pipe still reports the
    /// verdict the reader cut off.
    Write(io::Error, bool),
}

impl From<String> for CheckError {
    fn from(message: String) -> Self {
        CheckError::Message(message)
    }
}

/// Read the head package directory into the effective-package
/// view via the crate's hardened snapshot load: bounded,
/// symlink-safe `.spec`/`.changes` content reads with the shared decode policy
/// (`.changes` normalized, `.spec` UTF-8-lossy), the byte-judged
/// files' and signed payloads' raw bytes beside them
/// (`baselibs.conf` and `_service` included, so their checks
/// judge content, not presence), every other file present by
/// name only. How the listing binds to the reads is the
/// loader's platform guarantee (see
/// `PackageSnapshot::from_dir`): only Linux binds both to the
/// opened handle; elsewhere an identity re-check leaves a
/// check/use window.
fn read_package(dir: &Path) -> Result<EffectivePackage, String> {
    let (snapshot, bytes) = PackageSnapshot::from_dir_with_bytes(dir)
        .map_err(|err| format!("cannot read package directory {}: {err}", dir.display()))?;
    Ok(EffectivePackage::new(snapshot.files.into_iter().collect()).with_file_bytes(bytes))
}

/// Read the base package directory the plain way, without the
/// byte-judged files' raw bytes: the byte-content validator
/// judges the head only, and the base-relative rules compare
/// `.spec`/`.changes` content and file names, so base bytes
/// nobody judges must not fail the load — an oversized or
/// symlinked patch, zip, signature, or keyring that exists only
/// in the base is present by name, never read. The
/// `.spec`/`.changes` reads keep the plain loader's bound and
/// symlink refusal, and the head keeps the byte-carrying load,
/// so a byte-judged head file still refuses oversized or
/// linked.
fn read_base_package(dir: &Path) -> Result<EffectivePackage, String> {
    let snapshot = PackageSnapshot::from_dir(dir)
        .map_err(|err| format!("cannot read package directory {}: {err}", dir.display()))?;
    Ok(EffectivePackage::new(snapshot.files.into_iter().collect()))
}

/// Run the registry over the package directory `dir`, printing
/// one finding per line plus the `skipped:` lines for rules that
/// could not run. Returns whether any error finding fired.
pub fn run_check(
    dir: &Path,
    options: &CheckOptions,
    out: &mut impl Write,
) -> Result<bool, CheckError> {
    let package = read_package(dir)?;
    // The no-spec gate is head-only, as in the geectl
    // comparison: a head with no `.spec` is not a package (a
    // `_link`-only or stray directory must not pass as clean),
    // but a spec-less base still compares — a submission adding
    // the first spec compares against the existing `.changes`.
    if !package.has_spec() {
        return Err(format!("{} holds no .spec file", dir.display()).into());
    }
    let base = options
        .base
        .as_deref()
        .map(read_base_package)
        .transpose()?
        // An empty base directory is a first submission: there
        // is no base to compare against.
        .filter(|base| !base.files().is_empty());
    let mut registry = ValidatorRegistry::new().with_overrides(options.overrides);
    if let Some(entries) = options.entries {
        registry = registry.with_entries(entries);
    }
    let ctx = ValidationCtx {
        target_kind: options.target,
        // A local package directory stands as the OBS listing
        // it submits to: generated entries are stored service
        // output, judged against the defined services. The
        // submission allowlist judges only a named Factory
        // target.
        service_policy: Some(if options.target == Some(TargetKind::Tumbleweed) {
            ServicePolicy::submission(ServiceListingKind::Obs)
        } else {
            ServicePolicy::listing_only(ServiceListingKind::Obs)
        }),
        target_package: options.target_package.as_deref(),
        ..ValidationCtx::default()
    };
    let findings = registry.run(&package, base.as_ref(), ctx);
    let failed = findings
        .iter()
        .any(|finding| finding.severity == Severity::Error);
    for finding in &findings {
        writeln!(out, "{}", flatten_one_line(&finding.render()))
            .map_err(|err| CheckError::Write(err, failed))?;
    }
    for skipped in registry.skipped(&package, base.as_ref(), ctx) {
        writeln!(out, "{}", flatten_one_line(&skipped))
            .map_err(|err| CheckError::Write(err, failed))?;
    }
    Ok(failed)
}
