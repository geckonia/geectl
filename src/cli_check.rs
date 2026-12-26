//! Pre-submit checks: the install-conflict file-list diff over built
//! packages, and the `Source:`/`Patch:` cross-check against
//! committed files.
//!
//! `check install-conflicts` downloads the built RPMs of two
//! packages in one project, repository and architecture, and joins
//! their sorted file lists the way Factory installcheck does.
//!
//! The check is a pre-check only: Factory installcheck already does
//! this server-side when the packages land, so this leaf answers
//! the question before the submission, not instead of it.
//!
//! The verdict follows `changelog validate`: clean exits 0 with
//! `verdict: "pass"`; a conflict fails the run with
//! `ValidationFailed` (exit 24) and the conflict list in
//! installcheck's own rendering. Known gaps against installcheck:
//! directory/file overlaps are not reported; `/bin`, `/sbin`,
//! `/lib`, `/lib64` are not merged into `/usr` on usrmerged
//! systems; and pairs where one package Conflicts with or
//! Obsoletes the other and `-32bit` pairs are not suppressed.
//! Comparing a package with itself is rejected: the same package
//! on both sides always conflicts by design.
//!
//! `check source-files` cross-checks a package's spec `Source:` and
//! `Patch:` entries against the files actually committed, in both
//! directions: every entry must resolve to a committed file, and every
//! committed source file must be referenced by an entry. A committed
//! file name the shared invalid-name judgement refuses (shell
//! metacharacters, whitespace, a leading `-`) fails the run too,
//! naming the file, whether or not an entry references it — the same
//! refusal the validator registry makes. `Source:`
//! values are usually bare filenames, sometimes URLs — only the
//! basename is matched — and `%{name}`/`%{version}` pin to the spec's
//! own tags, so a Source: naming one version while another is
//! committed fails instead of passing on the glob. Other macros stay
//! wildcards, as in changelog validation's files-referenced-in-spec rule, which this leaf
//! mirrors for the committed package. Which files need no entry is the
//! shared exemption set in `crate::changelog::files`: the package
//! itself (`.spec`, `.changes`), OBS state (`_`-prefixed files),
//! hidden files, and the build-side files no spec ever names. Links
//! are expanded, so a linked package is checked against the files the
//! build sees. Service and backend outputs (`.obscpio` archives — the
//! `obs_scm` intermediate and the backend's `build.specials` dotfile
//! pack — and the `.obsinfo` metadata `obs_scm` writes beside the
//! archive) and spec templates (`.spec.in`, consumed by check-in-time
//! generation) are exempt too: the archives are regenerated on every
//! run, no spec can name the metadata file, and a spec cannot
//! meaningfully name the template it was generated from. A `Source:`
//! naming the tarball the buildtime
//! `tar`/`recompress` services generate from a committed `.obscpio`
//! resolves against that archive: the tarball is generated during
//! the build and never committed, so the entry's stem is matched
//! against the archive's stem instead of a committed file.

use crate::auth::EnvObsAuth;
use crate::changelog::files::needs_no_source_line;
use crate::changelog::spec::{parse_spec, resolves_via_obscpio, source_value_matches_expanded};
use crate::cli_arms::obs_endpoint;
use crate::debug::Debug;
use crate::download::contained_dest;
use crate::error::{ErrorKind, GeectlError};
use crate::http::{Timeout, UreqClient};
use crate::local_build::{UrlDownloader, local_build_for_check};
use crate::obs::ObsClient;
use crate::obs::RevisionSpec;
use crate::output::CommandOutput;
use crate::rpm::{
    InstallConflict, RpmFile, count_shared_paths, find_install_conflicts, read_rpm, render_conflict,
};
use crate::text::has_suffix_ci;
use crate::validators::{
    DirCommitted, ListingCommitted, SourceEntry, UrlSourceReport, UrlSourceStatus,
    check_url_sources, invalid_filename,
};
use clap::Subcommand;
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;

/// The `check` subcommands.
#[derive(Debug, Subcommand)]
pub enum CheckCommand {
    /// Compare the built file lists of two packages in a project,
    /// the way Factory installcheck does: a shared path conflicts
    /// unless both sides ship it as the same directory, symlink,
    /// or ghost. A conflict fails the run (exit 24); clean exits 0
    /// with `verdict: "pass"`. Directory/file overlaps, usrmerge
    /// merging, and Conflicts/Obsoletes/`-32bit` suppression are not
    /// covered; comparing a package with itself is rejected.
    InstallConflicts {
        /// The project both packages are in.
        project: String,
        /// The package to check.
        package: String,
        /// The other package to compare against.
        other_package: String,
        /// The repository the packages were built in.
        repository: String,
        /// The architecture the packages were built for.
        arch: String,
    },
    /// Cross-check a package's spec `Source:`/`Patch:` entries
    /// against the files actually committed: every entry must resolve
    /// to a committed file, and every committed source file must be
    /// referenced by an entry. A committed file with an invalid name
    /// (shell metacharacters, whitespace, a leading `-`) fails too.
    /// A mismatch fails the run (exit 24);
    /// clean exits 0 with `verdict: "pass"`. Links are expanded, so a
    /// linked package is checked against the files the build sees.
    SourceFiles {
        /// The project the package is in.
        project: String,
        /// The package to check.
        package: String,
    },
    /// Download every URL `Source:` in the package's specs inside
    /// the local-build service container and compare each download
    /// with the committed file: a download whose md5 differs from
    /// the committed file fails the run (exit 24), as does a URL
    /// that cannot be downloaded at all. A tarball a buildtime
    /// service generates from a committed `.obscpio` is `skipped
    /// (service-generated)`. With one argument the target is a
    /// source directory on disk; with two it is a project and a
    /// package on the server.
    SourceUrls {
        /// The source directory to check, or the project the package
        /// is in (with PACKAGE).
        target: String,
        /// The package to check, when TARGET is a project.
        package: Option<String>,
    },
}

/// Run a `check` command, returning the JSON payload and its text
/// rendering. The group has no mutations, so `live` is ignored:
/// the reads are the whole command.
///
/// Credentials resolve once (see `auth::dispatch_for_call`); the
/// read uses them — listing and downloading built binaries require
/// build credentials, and the library fails closed without them.
pub fn run_check(
    command: CheckCommand,
    debug: &Debug,
    _live: bool,
    instance: Option<&str>,
) -> Result<CommandOutput, GeectlError> {
    let http = UreqClient::new(Timeout::default())?.with_debug(debug.clone());
    let (base, default_url, instances) = obs_endpoint(instance)?;
    match command {
        CheckCommand::InstallConflicts {
            project,
            package,
            other_package,
            repository,
            arch,
        } => {
            let credentials =
                EnvObsAuth::credentials_for_call(&base, &default_url, instance, &instances)?;
            let client = ObsClient::with_base_and_credentials(&http, &base, credentials)?
                .with_debug(debug.clone());
            // The same-package refusal runs after the gate: it
            // fails as InvalidInput once credentials resolve.
            reject_same_package(&package, &other_package)?;
            install_conflicts(
                &client,
                &project,
                &package,
                &other_package,
                &repository,
                &arch,
            )
        }
        CheckCommand::SourceFiles { project, package } => {
            let credentials =
                EnvObsAuth::credentials_for_call(&base, &default_url, instance, &instances)?;
            let client = ObsClient::with_base_and_credentials(&http, &base, credentials)?
                .with_debug(debug.clone());
            source_files(&client, &project, &package)
        }
        CheckCommand::SourceUrls { target, package } => match package {
            Some(package) => {
                let credentials =
                    EnvObsAuth::credentials_for_call(&base, &default_url, instance, &instances)?;
                let client = ObsClient::with_base_and_credentials(&http, &base, credentials)?
                    .with_debug(debug.clone());
                let vertical = local_build_for_check(debug, Some(&client))?;
                source_urls_remote(&client, &vertical, &target, &package)
            }
            None => {
                // No server call: the directory check reads local
                // files and downloads in the container, so it
                // builds no client at all — the vertical runs
                // client-less, as the service leaves do.
                let vertical = local_build_for_check(debug, None)?;
                source_urls_dir(&vertical, Path::new(&target))
            }
        },
    }
}

/// One header line echoing the query coordinates (design rule 1):
/// the required positionals, in the order project, package,
/// other-package, repository, arch.
fn check_header(
    project: &str,
    package: &str,
    other_package: &str,
    repository: &str,
    arch: &str,
) -> String {
    format!(
        "project: {project} package: {package} other-package: {other_package} repository: {repository} arch: {arch}"
    )
}

/// The five query coordinates of an install-conflict check, in
/// the order project, package, other-package, repository, arch.
struct InstallConflictCoords<'a> {
    project: &'a str,
    package: &'a str,
    other_package: &'a str,
    repository: &'a str,
    arch: &'a str,
}

/// The clean-run payload: the coordinates, the RPMs compared, the
/// file counts, and the empty conflict list.
fn clean_payload(
    coords: &InstallConflictCoords<'_>,
    a: &PackageFileList,
    b: &PackageFileList,
    shared: usize,
) -> Value {
    json!({
        "project": coords.project,
        "package": coords.package,
        "other_package": coords.other_package,
        "repository": coords.repository,
        "arch": coords.arch,
        "package_rpms": a.rpms,
        "other_package_rpms": b.rpms,
        "package_files": a.entries.len(),
        "other_package_files": b.entries.len(),
        "shared_paths": shared,
        "conflicts": [],
        "verdict": "pass",
    })
}

/// The clean-run text: the coordinate header, then the verdict.
fn clean_text(header: &str, shared: usize) -> String {
    format!("{header}\nOK: clean — {shared} shared path(s), no conflicts")
}

/// The conflict error message, in Factory installcheck's own
/// rendering: the two packages, then one line per differing shared
/// path.
fn conflict_message(package: &str, other_package: &str, conflicts: &[InstallConflict]) -> String {
    let mut text = format!("found conflict of {package} with {other_package}");
    for conflict in conflicts {
        text.push('\n');
        text.push_str(&render_conflict(conflict));
    }
    text
}

/// The same package on both sides always conflicts by design,
/// so it is rejected before any download — after the gate, so it
/// fails as InvalidInput once credentials resolve (and as
/// MissingCredentials without them).
fn reject_same_package(package: &str, other_package: &str) -> Result<(), GeectlError> {
    if package == other_package {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!("package and other-package are the same package ({package})"),
        ));
    }
    Ok(())
}

/// Compare the built file lists of two packages: download each
/// side's RPMs, parse their file lists, and join them.
fn install_conflicts(
    client: &ObsClient,
    project: &str,
    package: &str,
    other_package: &str,
    repository: &str,
    arch: &str,
) -> Result<CommandOutput, GeectlError> {
    reject_same_package(package, other_package)?;
    let header = check_header(project, package, other_package, repository, arch);
    let temp = crate::env::scratch_dir().map_err(|e| {
        GeectlError::new(
            ErrorKind::InternalError,
            format!("cannot create scratch directory: {e}"),
        )
    })?;
    let a = package_file_list(client, &temp, "a", project, package, repository, arch)?;
    let b = package_file_list(client, &temp, "b", project, other_package, repository, arch)?;
    let shared = count_shared_paths(&a.entries, &b.entries);
    let conflicts = find_install_conflicts(&a.entries, &b.entries);
    if conflicts.is_empty() {
        Ok(CommandOutput::new(
            clean_payload(
                &InstallConflictCoords {
                    project,
                    package,
                    other_package,
                    repository,
                    arch,
                },
                &a,
                &b,
                shared,
            ),
            clean_text(&header, shared),
        ))
    } else {
        Err(GeectlError::new(
            ErrorKind::ValidationFailed,
            conflict_message(package, other_package, &conflicts),
        ))
    }
}

/// A `Source:`/`Patch:` entry with no committed file behind it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct MissingSource {
    spec: String,
    kind: &'static str,
    value: String,
}

/// The revision pin for a spec read off an expanded listing: the
/// listing's revision, when it parses as an OBS revision number or
/// srcmd5. A git SHA, an unparsable value, or no revision reads
/// latest instead — the pin only guards the listing-to-read race, and
/// an unpinnable listing never fails the check.
fn expanded_rev_pin(rev: Option<&str>) -> Option<RevisionSpec> {
    match rev.map(RevisionSpec::parse) {
        Some(Ok(RevisionSpec::Sha(_))) | Some(Err(_)) | None => None,
        Some(Ok(spec)) => Some(spec),
    }
}

/// Read a spec from the effective file set: the expanded read, pinned
/// to the listing's revision — a linked package's spec lives in its
/// link target, and the plain file routes 404 on the link path.
fn cat_spec(
    client: &ObsClient,
    project: &str,
    package: &str,
    file: &str,
    rev: Option<RevisionSpec>,
) -> Result<String, GeectlError> {
    client.cat_expanded(project, package, file, rev)
}

/// The clean-run payload: the coordinates, the specs checked, the
/// committed file count, the entry count, and the empty mismatch
/// lists.
fn source_files_clean_payload(
    project: &str,
    package: &str,
    specs: &[String],
    files: usize,
    entries: usize,
) -> Value {
    json!({
        "project": project,
        "package": package,
        "specs": specs,
        "files": files,
        "entries": entries,
        "missing": [],
        "unreferenced": [],
        "invalid": [],
        "verdict": "pass",
    })
}

/// The clean-run text: the coordinate header, then the verdict.
fn source_files_clean_text(header: &str, files: usize, entries: usize) -> String {
    format!(
        "{header}\nOK: clean — {entries} Source:/Patch: entries resolve to {files} committed file(s), no mismatches"
    )
}

/// The mismatch message: one summary line, then one line per
/// committed file with an invalid name, per `Source:`/`Patch:`
/// entry with no committed file, and per committed file with no
/// entry. An invalid name renders debug-quoted, like the
/// registry finding: a name carrying a newline must not break
/// the diagnostic line.
fn source_mismatch_message(
    project: &str,
    package: &str,
    invalid: &[String],
    missing: &[MissingSource],
    unreferenced: &[String],
) -> String {
    let mut text = format!(
        "Source:/Patch: entries do not match the committed files of {package} in {project}"
    );
    for file in invalid {
        text.push('\n');
        text.push_str(&format!("{file:?} is not a valid package file name"));
    }
    for entry in missing {
        text.push('\n');
        text.push_str(&format!(
            "{}: {} in {} matches no committed file",
            entry.kind, entry.value, entry.spec
        ));
    }
    for file in unreferenced {
        text.push('\n');
        text.push_str(&format!(
            "{file} is in the package but referenced by no Source: or Patch: in the spec"
        ));
    }
    text
}

/// Cross-check a package's spec `Source:`/`Patch:` entries against
/// the files actually committed, in both directions. Every `.spec`
/// file in the listing is checked; the entry counts carry every
/// spec's entries, so a second spec's stray file is still flagged.
fn source_files(
    client: &ObsClient,
    project: &str,
    package: &str,
) -> Result<CommandOutput, GeectlError> {
    let header = format!("project: {project} package: {package}");
    // Links expanded: a linked package is checked against the files
    // the build sees, not the lone `_link` the plain listing carries.
    let (listing, expanded_rev) = client.directory_listing_expanded(project, package)?;
    let pin = expanded_rev_pin(expanded_rev.0.as_deref());
    let files: Vec<String> = listing
        .entries
        .iter()
        .map(|entry| entry.name.clone())
        .collect();
    // An invalid committed name refuses regardless of the spec,
    // like the registry rule: the name alone is the problem, so
    // a spec-less package carrying one fails validation (exit
    // 24) naming it instead of reading as a plain no-spec input.
    let invalid: Vec<String> = files
        .iter()
        .filter(|name| invalid_filename(name))
        .cloned()
        .collect();
    let spec_names: Vec<String> = files
        .iter()
        .filter(|name| has_suffix_ci(name, ".spec"))
        .cloned()
        .collect();
    if spec_names.is_empty() {
        if !invalid.is_empty() {
            return Err(GeectlError::new(
                ErrorKind::ValidationFailed,
                source_mismatch_message(project, package, &invalid, &[], &[]),
            ));
        }
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!("no .spec file in {project}/{package}"),
        ));
    }
    let mut entries: Vec<SourceEntry> = Vec::new();
    for spec_name in &spec_names {
        let text = cat_spec(client, project, package, spec_name, pin.clone())?;
        let parsed = parse_spec(&text);
        for value in parsed.sources {
            entries.push(SourceEntry {
                spec: spec_name.clone(),
                kind: "Source",
                value,
                name: parsed.name.clone(),
                version: parsed.version.clone(),
            });
        }
        for value in parsed.patches {
            entries.push(SourceEntry {
                spec: spec_name.clone(),
                kind: "Patch",
                value,
                name: parsed.name.clone(),
                version: parsed.version.clone(),
            });
        }
    }
    // Every entry resolves to a committed file: the value's
    // `%{name}`/`%{version}` pin to its own spec's tags, so a Source:
    // naming one version while another is committed fails. A Source:
    // naming the tarball a buildtime service generates from a
    // committed `.obscpio` resolves against that archive instead.
    let mut missing: Vec<MissingSource> = Vec::new();
    for entry in &entries {
        let resolves = files.iter().any(|file| {
            source_value_matches_expanded(
                &entry.value,
                file,
                entry.name.as_deref(),
                entry.version.as_deref(),
            )
        }) || resolves_via_obscpio(
            &entry.value,
            entry.name.as_deref(),
            entry.version.as_deref(),
            &files,
        );
        if !resolves {
            missing.push(MissingSource {
                spec: entry.spec.clone(),
                kind: entry.kind,
                value: entry.value.clone(),
            });
        }
    }
    // Every committed source file is referenced by an entry, with
    // the same pinning: a file carrying another version than the spec
    // names is unreferenced, and its Source: is missing — the two
    // findings describe one drift from both sides.
    let mut unreferenced: Vec<String> = Vec::new();
    for file in &files {
        if needs_no_source_line(file) || invalid_filename(file) {
            // An invalid name already refused above; the
            // unreferenced voice would only repeat it.
            continue;
        }
        let named = entries.iter().any(|entry| {
            source_value_matches_expanded(
                &entry.value,
                file,
                entry.name.as_deref(),
                entry.version.as_deref(),
            )
        });
        if !named {
            unreferenced.push(file.clone());
        }
    }
    if invalid.is_empty() && missing.is_empty() && unreferenced.is_empty() {
        Ok(CommandOutput::new(
            source_files_clean_payload(project, package, &spec_names, files.len(), entries.len()),
            source_files_clean_text(&header, files.len(), entries.len()),
        ))
    } else {
        Err(GeectlError::new(
            ErrorKind::ValidationFailed,
            source_mismatch_message(project, package, &invalid, &missing, &unreferenced),
        ))
    }
}

/// One URL source's JSON object: the coordinates, the outcome, and
/// the reason or detail when the outcome carries one.
fn url_source_json(report: &UrlSourceReport) -> Value {
    // Sanitized at the render boundary, not at construction:
    // `url` is also the download URL, so the report keeps the
    // original and only the diagnostics redact — a credentialed
    // Source: URL must never reach stdout, JSON, or an error.
    let source = crate::url::sanitize_url_for_error(&report.source);
    let url = crate::url::sanitize_url_for_error(&report.url);
    let mut object = json!({
        "source": source,
        "url": url,
        "file": report.display_file(),
        "status": report.status.as_str(),
    });
    if let Some(reason) = &report.reason {
        object["reason"] = json!(reason);
    }
    if let Some(detail) = &report.detail {
        object["detail"] = json!(detail);
    }
    object
}

/// The mismatch message: one summary line, then one line per source
/// that differs or could not be downloaded.
fn url_mismatch_message(target: &str, reports: &[UrlSourceReport]) -> String {
    let mut text = format!("URL Source(s) do not match the committed files of {target}");
    for report in reports {
        match report.status {
            UrlSourceStatus::Differs => {
                text.push('\n');
                text.push_str(&format!(
                    "{}: differs — {}",
                    crate::url::sanitize_url_for_error(&report.source),
                    report.detail.as_deref().unwrap_or("")
                ));
            }
            UrlSourceStatus::Unreachable => {
                text.push('\n');
                text.push_str(&format!(
                    "{}: unreachable",
                    crate::url::sanitize_url_for_error(&report.source)
                ));
            }
            _ => {}
        }
    }
    text
}

/// The clean-run text: the coordinate header, one line per URL
/// source, then the verdict.
fn url_sources_text(header: &str, reports: &[UrlSourceReport]) -> String {
    let matched = reports
        .iter()
        .filter(|r| r.status == UrlSourceStatus::Match)
        .count();
    let skipped = reports
        .iter()
        .filter(|r| r.status == UrlSourceStatus::Skipped)
        .count();
    let mut text = header.to_string();
    for report in reports {
        text.push('\n');
        text.push_str(&format!(
            "{}: {}",
            crate::url::sanitize_url_for_error(&report.source),
            report.status.as_str()
        ));
        if let Some(reason) = &report.reason {
            text.push_str(&format!(" ({reason})"));
        }
    }
    text.push('\n');
    text.push_str(&format!(
        "OK: clean — {matched} URL Source(s) match their committed files, {skipped} skipped"
    ));
    text
}

/// Finish a URL-source check: the verdict is `pass` unless a source
/// differs or is unreachable — a dead URL is declined like a
/// mismatch, as factory-auto declines it; skipped sources never
/// fail the run.
fn finish_url_sources(
    header: &str,
    target: &str,
    coords: Value,
    specs: &[String],
    reports: Vec<UrlSourceReport>,
) -> Result<CommandOutput, GeectlError> {
    let failed = reports
        .iter()
        .any(|r| r.status == UrlSourceStatus::Differs || r.status == UrlSourceStatus::Unreachable);
    if failed {
        return Err(GeectlError::new(
            ErrorKind::ValidationFailed,
            url_mismatch_message(target, &reports),
        ));
    }
    let mut payload = coords;
    payload["specs"] = json!(specs);
    payload["sources"] = json!(reports.iter().map(url_source_json).collect::<Vec<_>>());
    payload["verdict"] = json!("pass");
    Ok(CommandOutput::new(
        payload,
        url_sources_text(header, &reports),
    ))
}

/// Check a remote package's URL `Source:`s: the expanded listing
/// and the spec reads, the committed md5s from the listing.
fn source_urls_remote(
    client: &ObsClient,
    downloader: &dyn UrlDownloader,
    project: &str,
    package: &str,
) -> Result<CommandOutput, GeectlError> {
    let header = format!("project: {project} package: {package}");
    let (listing, expanded_rev) = client.directory_listing_expanded(project, package)?;
    let pin = expanded_rev_pin(expanded_rev.0.as_deref());
    let committed: HashMap<String, String> = listing
        .entries
        .iter()
        .filter_map(|entry| entry.md5.clone().map(|md5| (entry.name.clone(), md5)))
        .collect();
    let names: HashSet<String> = listing
        .entries
        .iter()
        .map(|entry| entry.name.clone())
        .collect();
    let spec_names: Vec<String> = listing
        .entries
        .iter()
        .map(|entry| entry.name.clone())
        .filter(|name| has_suffix_ci(name, ".spec"))
        .collect();
    if spec_names.is_empty() {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!("no .spec file in {project}/{package}"),
        ));
    }
    let mut entries: Vec<SourceEntry> = Vec::new();
    for spec_name in &spec_names {
        let text = cat_spec(client, project, package, spec_name, pin.clone())?;
        let parsed = parse_spec(&text);
        for value in parsed.sources {
            entries.push(SourceEntry {
                spec: spec_name.clone(),
                kind: "Source",
                value,
                name: parsed.name.clone(),
                version: parsed.version.clone(),
            });
        }
        for value in parsed.patches {
            entries.push(SourceEntry {
                spec: spec_name.clone(),
                kind: "Patch",
                value,
                name: parsed.name.clone(),
                version: parsed.version.clone(),
            });
        }
    }
    let committed = ListingCommitted::new(&committed, &names);
    let reports = check_url_sources(downloader, &entries, &committed)?;
    finish_url_sources(
        &header,
        &format!("{package} in {project}"),
        json!({"project": project, "package": package}),
        &spec_names,
        reports,
    )
}

/// Check a source directory's URL `Source:`s: the spec files and
/// committed files on disk, the committed md5s read from the files.
fn source_urls_dir(
    downloader: &dyn UrlDownloader,
    dir: &Path,
) -> Result<CommandOutput, GeectlError> {
    let header = format!("directory: {}", dir.display());
    let read = fs::read_dir(dir).map_err(|e| {
        GeectlError::new(
            ErrorKind::InvalidInput,
            format!("cannot read source directory {}: {e}", dir.display()),
        )
    })?;
    let mut names: Vec<String> = Vec::new();
    for entry in read {
        let entry = entry.map_err(|e| {
            GeectlError::new(
                ErrorKind::InternalError,
                format!("cannot read source directory {}: {e}", dir.display()),
            )
        })?;
        let file_type = entry.file_type().map_err(|e| {
            GeectlError::new(
                ErrorKind::InternalError,
                format!("cannot stat {}: {e}", entry.path().display()),
            )
        })?;
        // file_type() does not follow symlinks, so a symlinked .spec
        // was ignored entirely; follow the link and count it when it
        // lands on a file.
        if file_type.is_file() || (file_type.is_symlink() && entry.path().is_file()) {
            names.push(entry.file_name().to_string_lossy().into_owned());
        }
    }
    let mut spec_names: Vec<String> = names
        .iter()
        .filter(|name| has_suffix_ci(name, ".spec"))
        .cloned()
        .collect();
    // `read_dir` order is filesystem-dependent: sort so the
    // output reads the same on every run.
    spec_names.sort();
    if spec_names.is_empty() {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!("no .spec file in {}", dir.display()),
        ));
    }
    // The committed md5s are hashed lazily, at the check:
    // hashing every file up front fails the whole check on one
    // unreadable irrelevant file, and only the files a `Source:`
    // references are ever hashed. Presence is the directory
    // listing, which never reads a file.
    let names_set: HashSet<String> = names.iter().cloned().collect();
    let committed = DirCommitted::new(dir, &names_set);
    let mut entries: Vec<SourceEntry> = Vec::new();
    for spec_name in &spec_names {
        // The spec reads lossy, like the gate's
        // PackageSnapshot: one non-UTF8 byte must not fail the
        // whole check with an InternalError.
        let bytes = fs::read(dir.join(spec_name)).map_err(|e| {
            GeectlError::new(
                ErrorKind::InternalError,
                format!("cannot read {}: {e}", dir.join(spec_name).display()),
            )
        })?;
        let text = String::from_utf8_lossy(&bytes).into_owned();
        let parsed = parse_spec(&text);
        for value in parsed.sources {
            entries.push(SourceEntry {
                spec: spec_name.clone(),
                kind: "Source",
                value,
                name: parsed.name.clone(),
                version: parsed.version.clone(),
            });
        }
        for value in parsed.patches {
            entries.push(SourceEntry {
                spec: spec_name.clone(),
                kind: "Patch",
                value,
                name: parsed.name.clone(),
                version: parsed.version.clone(),
            });
        }
    }
    let reports = check_url_sources(downloader, &entries, &committed)?;
    finish_url_sources(
        &header,
        &dir.display().to_string(),
        json!({"directory": dir.display().to_string()}),
        &spec_names,
        reports,
    )
}

/// The built RPMs of one package and their combined file list.
#[derive(Debug)]
struct PackageFileList {
    /// The RPM filenames compared, in server order.
    rpms: Vec<String>,
    /// Every file the RPMs ship.
    entries: Vec<RpmFile>,
}

/// Download one package's built RPMs into the scratch directory and
/// read their file lists. Only installable RPMs are compared: source
/// RPMs carry sources, not installed paths. A package with no built
/// RPMs is not found.
fn package_file_list(
    client: &ObsClient,
    temp: &tempfile::TempDir,
    side: &str,
    project: &str,
    package: &str,
    repository: &str,
    arch: &str,
) -> Result<PackageFileList, GeectlError> {
    let files = client.list_binaries(project, Some(package), repository, arch)?;
    let rpms: Vec<&crate::obs::BinaryFile> = files
        .iter()
        .filter(|file| {
            file.name.ends_with(".rpm")
                && !file.name.ends_with(".src.rpm")
                && !file.name.ends_with(".nosrc.rpm")
        })
        .collect();
    if rpms.is_empty() {
        return Err(GeectlError::new(
            ErrorKind::NotFound,
            format!("no built RPMs for {package} in {project}/{repository}/{arch}"),
        ));
    }
    let side_dir = temp.path().join(side);
    std::fs::create_dir(&side_dir).map_err(|e| {
        GeectlError::new(
            ErrorKind::InternalError,
            format!(
                "cannot create scratch directory {}: {e}",
                side_dir.display()
            ),
        )
    })?;
    let side_canonical = std::fs::canonicalize(&side_dir).map_err(|e| {
        GeectlError::new(
            ErrorKind::InternalError,
            format!(
                "cannot resolve scratch directory {}: {e}",
                side_dir.display()
            ),
        )
    })?;
    // Every downloaded name is validated before the first download
    // for this side: the name comes from the server, and a name that
    // escapes the side directory must fail the run before anything
    // downloads, not mid-run after earlier files landed.
    let mut dests = Vec::with_capacity(rpms.len());
    for file in &rpms {
        dests.push(contained_dest(&side_dir, &side_canonical, &file.name)?);
    }
    let mut names = Vec::with_capacity(rpms.len());
    let mut entries = Vec::new();
    for (file, dest) in rpms.iter().zip(dests.iter()) {
        let name = &file.name;
        // The download streams to disk instead of buffering: a
        // single RPM can pass the transport's 100 MiB body cap, and
        // the scratch directory is removed on drop, partial
        // downloads included. The stream is capped at the
        // listed size when the listing carries one, so a body
        // larger than its listing cannot fill the scratch
        // volume; a size-less listing streams whole.
        client.download_listed_binary_to_file(project, package, repository, arch, file, dest)?;
        let package = read_rpm(dest).map_err(|err| {
            if err.kind == ErrorKind::InternalError {
                err
            } else {
                // Re-wrap with the RPM's name and as a server
                // error: a downloaded RPM is the server's output,
                // not the caller's input, so a malformed one is
                // the server's fault (exit 6), not an invalid
                // input (exit 2) — and the remediation changes
                // with the kind, from "fix the input" to "retry
                // later". The name says which file failed.
                GeectlError::new(ErrorKind::ServerError, format!("{name}: {}", err.context))
            }
        })?;
        entries.extend(package.files);
        // Parse-then-delete: the file is no longer needed once
        // parsed, so it goes now instead of lingering until the
        // scratch directory is dropped — the peak disk for a side
        // is one RPM, not every RPM of both sides. A delete
        // failure is an internal error: the scratch directory is
        // removed on drop either way, but a file just created in
        // our own scratch refusing deletion means the disk is
        // failing under us, and the run must say so.
        std::fs::remove_file(dest).map_err(|e| {
            GeectlError::new(
                ErrorKind::InternalError,
                format!("cannot delete parsed RPM {}: {e}", dest.display()),
            )
        })?;
        names.push(name.to_string());
    }
    Ok(PackageFileList {
        rpms: names,
        entries,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::local_build::ServiceUrlOutcome;
    use crate::obs::ObsClient;
    use crate::obs::test_support::{FakeHttp, basic_credentials};
    use crate::rpm::RpmFile;
    use crate::rpm::build_rpm_with_flags;
    use crate::validators::{resolves_via_obscpio_for_name, split_url_rename};
    use clap::{FromArgMatches, Subcommand};

    /// The clap `Command` for the `check` group, built from the
    /// `Subcommand` derive: there is no `CommandFactory` for a
    /// subcommand enum, `augment_subcommands` is the constructor.
    fn check_command() -> clap::Command {
        CheckCommand::augment_subcommands(clap::Command::new("check"))
    }

    fn parse_check(args: &[&str]) -> CheckCommand {
        let mut full = vec!["check"];
        full.extend_from_slice(args);
        let matches = check_command().try_get_matches_from(full).unwrap();
        CheckCommand::from_arg_matches(&matches).unwrap()
    }

    fn entry(path: &str, mode: u16, flags: u32) -> RpmFile {
        entry_full(path, mode, flags, "root", "root", "")
    }

    fn entry_full(
        path: &str,
        mode: u16,
        flags: u32,
        owner: &str,
        group: &str,
        link: &str,
    ) -> RpmFile {
        RpmFile {
            path: path.to_string(),
            mode,
            flags,
            owner: owner.to_string(),
            group: group.to_string(),
            digest: None,
            is_dir: (mode as u32 & 0o170000) == 0o040000,
            is_symlink: (mode as u32 & 0o170000) == 0o120000,
            link_target: link.to_string(),
        }
    }

    #[test]
    fn install_conflicts_parses_the_full_form() {
        match parse_check(&[
            "install-conflicts",
            "openSUSE:Factory",
            "foo",
            "bar",
            "standard",
            "x86_64",
        ]) {
            CheckCommand::InstallConflicts {
                project,
                package,
                other_package,
                repository,
                arch,
            } => {
                assert_eq!(project, "openSUSE:Factory");
                assert_eq!(package, "foo");
                assert_eq!(other_package, "bar");
                assert_eq!(repository, "standard");
                assert_eq!(arch, "x86_64");
            }
            _ => panic!("parsed as another leaf"),
        }
    }

    #[test]
    fn install_conflicts_needs_all_five_coordinates() {
        assert!(
            check_command()
                .try_get_matches_from([
                    "check",
                    "install-conflicts",
                    "openSUSE:Factory",
                    "foo",
                    "bar",
                    "standard",
                ])
                .is_err()
        );
    }

    #[test]
    fn header_echoes_the_coordinates_in_order() {
        assert_eq!(
            check_header("p", "a", "b", "r", "x"),
            "project: p package: a other-package: b repository: r arch: x"
        );
    }

    #[test]
    fn clean_text_carries_the_verdict_and_shared_count() {
        assert_eq!(
            clean_text(
                "project: p package: a other-package: b repository: r arch: x",
                3
            ),
            "project: p package: a other-package: b repository: r arch: x\nOK: clean — 3 shared path(s), no conflicts"
        );
    }

    #[test]
    fn conflict_message_renders_like_installcheck() {
        let conflicts = find_install_conflicts(
            &[entry_full(
                "/usr/bin/rexx",
                0o120777,
                0,
                "root",
                "root",
                "/etc/alternatives/rexx",
            )],
            // A parsed ghost carries no link target: the parse
            // drops it, so the hand-built entry does too.
            &[entry("/usr/bin/rexx", 0o120777, 64)],
        );
        assert_eq!(
            conflict_message("foo", "bar", &conflicts),
            "found conflict of foo with bar\n  /usr/bin/rexx [mode mismatch: l777 root:root -> /etc/alternatives/rexx, g l777 root:root]"
        );
    }

    #[test]
    fn clean_payload_carries_the_compared_rpms_and_counts() {
        let a = PackageFileList {
            rpms: vec!["foo-1.0-1.x86_64.rpm".to_string()],
            entries: vec![entry("/usr/bin/x", 0o100755, 0)],
        };
        let b = PackageFileList {
            rpms: vec!["bar-1.0-1.x86_64.rpm".to_string()],
            entries: vec![entry("/usr/bin/x", 0o100755, 0)],
        };
        let payload = clean_payload(
            &InstallConflictCoords {
                project: "p",
                package: "foo",
                other_package: "bar",
                repository: "r",
                arch: "x",
            },
            &a,
            &b,
            1,
        );
        assert_eq!(payload["verdict"], "pass");
        assert_eq!(payload["conflicts"], json!([]));
        assert_eq!(payload["package_files"], 1);
        assert_eq!(payload["other_package_files"], 1);
        assert_eq!(payload["shared_paths"], 1);
        assert_eq!(payload["package_rpms"][0], "foo-1.0-1.x86_64.rpm");
    }

    #[test]
    fn temp_dir_is_removed_on_drop() {
        let path = {
            let temp = tempfile::tempdir().unwrap();
            let path = temp.path().to_path_buf();
            assert!(path.is_dir());
            path
        };
        assert!(!path.exists());
    }

    /// The binary list is filtered to installable RPMs and the
    /// kept RPMs aggregate in server order: binary RPMs are
    /// downloaded and parsed, a source RPM and a non-RPM are never
    /// fetched.
    #[test]
    fn package_file_list_keeps_binary_rpms_and_skips_sources() {
        let rpm = build_rpm_with_flags("foo", &[], &[("/usr/bin/x", 0o100755, 0, "")]);
        let noarch = build_rpm_with_flags(
            "foo",
            &[],
            &[("/usr/share/doc/foo/README", 0o100644, 0, "")],
        );
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/build/testproject/standard/x86_64/foo",
                &format!(
                    "<binarylist><binary filename=\"foo-1.0-1.x86_64.rpm\" size=\"{}\" mtime=\"1\"/><binary filename=\"foo-1.0-1.src.rpm\" size=\"10\" mtime=\"1\"/><binary filename=\"foo-1.0-1.nosrc.rpm\" size=\"10\" mtime=\"1\"/><binary filename=\"foo-1.0-1.noarch.rpm\" size=\"{}\" mtime=\"1\"/><binary filename=\"_buildenv\" size=\"10\" mtime=\"1\"/></binarylist>",
                    rpm.len(),
                    noarch.len()
                ),
            )
            .with_get_to_file(
                "https://api.opensuse.org/build/testproject/standard/x86_64/foo/foo-1.0-1.x86_64.rpm",
                &rpm,
            )
            .with_get_to_file(
                "https://api.opensuse.org/build/testproject/standard/x86_64/foo/foo-1.0-1.noarch.rpm",
                &noarch,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let temp = tempfile::tempdir().unwrap();
        let list = package_file_list(
            &client,
            &temp,
            "a",
            "testproject",
            "foo",
            "standard",
            "x86_64",
        )
        .unwrap();
        assert_eq!(
            list.rpms,
            vec![
                "foo-1.0-1.x86_64.rpm".to_string(),
                "foo-1.0-1.noarch.rpm".to_string()
            ]
        );
        assert_eq!(
            list.entries
                .iter()
                .map(|entry| entry.path.as_str())
                .collect::<Vec<_>>(),
            vec!["/usr/bin/x", "/usr/share/doc/foo/README"]
        );
        // Only the binary RPMs were downloaded, in server order:
        // the source RPM and the build env never reached the
        // streaming download.
        assert_eq!(
            http.get_to_file_calls(),
            vec![
                (
                    "https://api.opensuse.org/build/testproject/standard/x86_64/foo/foo-1.0-1.x86_64.rpm"
                        .to_string(),
                    true
                ),
                (
                    "https://api.opensuse.org/build/testproject/standard/x86_64/foo/foo-1.0-1.noarch.rpm"
                        .to_string(),
                    true
                ),
            ]
        );
    }

    /// A parsed RPM is deleted at once: the side directory holds
    /// no RPM after the call, so the peak disk for a side is one
    /// RPM, not every RPM of both sides.
    #[test]
    fn package_file_list_deletes_each_rpm_after_parsing() {
        let rpm = build_rpm_with_flags("foo", &[], &[("/usr/bin/x", 0o100755, 0, "")]);
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/build/testproject/standard/x86_64/foo",
                &format!(
                    "<binarylist><binary filename=\"foo-1.0-1.x86_64.rpm\" size=\"{}\" mtime=\"1\"/></binarylist>",
                    rpm.len()
                ),
            )
            .with_get_to_file(
                "https://api.opensuse.org/build/testproject/standard/x86_64/foo/foo-1.0-1.x86_64.rpm",
                &rpm,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let temp = tempfile::tempdir().unwrap();
        let list = package_file_list(
            &client,
            &temp,
            "a",
            "testproject",
            "foo",
            "standard",
            "x86_64",
        )
        .unwrap();
        assert_eq!(list.rpms, vec!["foo-1.0-1.x86_64.rpm".to_string()]);
        assert_eq!(
            list.entries
                .iter()
                .map(|entry| entry.path.as_str())
                .collect::<Vec<_>>(),
            vec!["/usr/bin/x"]
        );
        let left: Vec<_> = std::fs::read_dir(temp.path().join("a"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert!(left.is_empty(), "parsed RPMs must not linger: {left:?}");
    }

    /// A package whose binary list holds no installable RPM is not
    /// found: the filter, not the download, decides that.
    #[test]
    fn package_file_list_with_no_built_rpms_is_not_found() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/build/testproject/standard/x86_64/foo",
            "<binarylist><binary filename=\"foo-1.0-1.src.rpm\" size=\"10\" mtime=\"1\"/><binary filename=\"_buildenv\" size=\"10\" mtime=\"1\"/></binarylist>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let temp = tempfile::tempdir().unwrap();
        let err = package_file_list(
            &client,
            &temp,
            "a",
            "testproject",
            "foo",
            "standard",
            "x86_64",
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
        assert_eq!(
            err.context,
            "no built RPMs for foo in testproject/standard/x86_64"
        );
        assert!(http.get_to_file_calls().is_empty());
    }

    /// A downloaded RPM that is not an RPM fails as a server error
    /// naming the file: the parse defect is rewrapped with the
    /// RPM's name, not passed through bare.
    #[test]
    fn package_file_list_rewraps_a_malformed_rpm_with_its_name() {
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/build/testproject/standard/x86_64/foo",
                "<binarylist><binary filename=\"foo-1.0-1.x86_64.rpm\" size=\"10\" mtime=\"1\"/></binarylist>",
            )
            .with_get_to_file(
                "https://api.opensuse.org/build/testproject/standard/x86_64/foo/foo-1.0-1.x86_64.rpm",
                b"not an rpm",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let temp = tempfile::tempdir().unwrap();
        let err = package_file_list(
            &client,
            &temp,
            "a",
            "testproject",
            "foo",
            "standard",
            "x86_64",
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.context.starts_with("foo-1.0-1.x86_64.rpm: "),
            "{}",
            err.context
        );
        assert!(
            err.context.contains("truncated RPM lead"),
            "{}",
            err.context
        );
    }

    #[test]
    fn package_file_list_refuses_a_body_over_its_listed_size() {
        // The listed size caps the stream into scratch: a body
        // larger than its listing fails with the typed kind
        // during the download, before any parse, instead of
        // filling the scratch volume.
        let rpm = build_rpm_with_flags("foo", &[], &[("/usr/bin/x", 0o100755, 0, "")]);
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/build/testproject/standard/x86_64/foo",
                "<binarylist><binary filename=\"foo-1.0-1.x86_64.rpm\" size=\"10\" mtime=\"1\"/></binarylist>",
            )
            .with_get_to_file(
                "https://api.opensuse.org/build/testproject/standard/x86_64/foo/foo-1.0-1.x86_64.rpm",
                &rpm,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let temp = tempfile::tempdir().unwrap();
        let err = package_file_list(
            &client,
            &temp,
            "a",
            "testproject",
            "foo",
            "standard",
            "x86_64",
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ContentTooLarge);
    }

    /// A download failure propagates bare: the error is the
    /// download's own, with no filename rewrap, no parse attempted
    /// after it, and the loop stops: the RPM after the failing one
    /// is never fetched.
    #[test]
    fn package_file_list_propagates_a_download_error_bare() {
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/build/testproject/standard/x86_64/foo",
                "<binarylist><binary filename=\"foo-1.0-1.x86_64.rpm\" size=\"10\" mtime=\"1\"/><binary filename=\"foo-1.0-1.noarch.rpm\" size=\"10\" mtime=\"1\"/></binarylist>",
            )
            .with_get_to_file_error_sequence(
                "https://api.opensuse.org/build/testproject/standard/x86_64/foo/foo-1.0-1.x86_64.rpm",
                &[ErrorKind::NotFound],
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let temp = tempfile::tempdir().unwrap();
        let err = package_file_list(
            &client,
            &temp,
            "a",
            "testproject",
            "foo",
            "standard",
            "x86_64",
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
        assert_eq!(
            err.context,
            "canned GET error for https://api.opensuse.org/build/testproject/standard/x86_64/foo/foo-1.0-1.x86_64.rpm"
        );
        assert_eq!(http.get_to_file_calls().len(), 1);
    }

    /// A binary list with the given filenames, in server order.
    /// No size attribute: a size-less listing streams whole, so
    /// the canned RPM bodies need no listed size to match.
    fn binary_list(names: &[&str]) -> String {
        let mut xml = String::from("<binarylist>");
        for name in names {
            xml.push_str(&format!("<binary filename=\"{name}\" mtime=\"1\"/>"));
        }
        xml.push_str("</binarylist>");
        xml
    }

    /// The two-sided run, clean: both sides list and download, the
    /// shared directory is no conflict, and the payload carries the
    /// verdict, the compared RPMs, and the shared-path count.
    #[test]
    fn install_conflicts_clean_when_only_a_directory_is_shared() {
        let a_rpm = build_rpm_with_flags("foo", &[], &[("/usr/share/doc", 0o040755, 0, "")]);
        let b_rpm = build_rpm_with_flags("foo", &[], &[("/usr/share/doc", 0o040755, 0, "")]);
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/build/testproject/standard/x86_64/foo",
                &binary_list(&["foo-1.0-1.x86_64.rpm"]),
            )
            .with_get(
                "https://api.opensuse.org/build/testproject/standard/x86_64/bar",
                &binary_list(&["bar-1.0-1.x86_64.rpm"]),
            )
            .with_get_to_file(
                "https://api.opensuse.org/build/testproject/standard/x86_64/foo/foo-1.0-1.x86_64.rpm",
                &a_rpm,
            )
            .with_get_to_file(
                "https://api.opensuse.org/build/testproject/standard/x86_64/bar/bar-1.0-1.x86_64.rpm",
                &b_rpm,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let CommandOutput { payload, text, .. } =
            install_conflicts(&client, "testproject", "foo", "bar", "standard", "x86_64").unwrap();
        assert_eq!(payload["verdict"], "pass");
        assert_eq!(payload["conflicts"], json!([]));
        assert_eq!(payload["shared_paths"], 1);
        assert_eq!(payload["package_files"], 1);
        assert_eq!(payload["other_package_files"], 1);
        assert_eq!(payload["package_rpms"][0], "foo-1.0-1.x86_64.rpm");
        assert_eq!(payload["other_package_rpms"][0], "bar-1.0-1.x86_64.rpm");
        assert!(text.ends_with("OK: clean — 1 shared path(s), no conflicts"));
        // Both sides were listed and downloaded, each once.
        assert_eq!(http.get_calls().len(), 2);
        assert_eq!(http.get_to_file_calls().len(), 2);
    }

    /// The two-sided run, conflicting: a shared regular file with
    /// different modes fails with `ValidationFailed` (exit 24) and
    /// the conflict list in installcheck's rendering.
    #[test]
    fn install_conflicts_fails_when_a_shared_file_differs() {
        let a_rpm = build_rpm_with_flags("foo", &[], &[("/usr/bin/x", 0o100755, 0, "")]);
        let b_rpm = build_rpm_with_flags("foo", &[], &[("/usr/bin/x", 0o100644, 0, "")]);
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/build/testproject/standard/x86_64/foo",
                &binary_list(&["foo-1.0-1.x86_64.rpm"]),
            )
            .with_get(
                "https://api.opensuse.org/build/testproject/standard/x86_64/bar",
                &binary_list(&["bar-1.0-1.x86_64.rpm"]),
            )
            .with_get_to_file(
                "https://api.opensuse.org/build/testproject/standard/x86_64/foo/foo-1.0-1.x86_64.rpm",
                &a_rpm,
            )
            .with_get_to_file(
                "https://api.opensuse.org/build/testproject/standard/x86_64/bar/bar-1.0-1.x86_64.rpm",
                &b_rpm,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = install_conflicts(&client, "testproject", "foo", "bar", "standard", "x86_64")
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ValidationFailed);
        assert_eq!(err.exit_code(), 24);
        assert_eq!(err.context, "found conflict of foo with bar\n  /usr/bin/x");
    }

    /// A failing second side propagates: the first side downloads,
    /// the second side's empty binary list is not found, and no
    /// second-side RPM is fetched.
    #[test]
    fn install_conflicts_propagates_a_second_side_error() {
        let a_rpm = build_rpm_with_flags("foo", &[], &[("/usr/bin/x", 0o100755, 0, "")]);
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/build/testproject/standard/x86_64/foo",
                &binary_list(&["foo-1.0-1.x86_64.rpm"]),
            )
            .with_get(
                "https://api.opensuse.org/build/testproject/standard/x86_64/bar",
                &binary_list(&["bar-1.0-1.src.rpm"]),
            )
            .with_get_to_file(
                "https://api.opensuse.org/build/testproject/standard/x86_64/foo/foo-1.0-1.x86_64.rpm",
                &a_rpm,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = install_conflicts(&client, "testproject", "foo", "bar", "standard", "x86_64")
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
        assert_eq!(
            err.context,
            "no built RPMs for bar in testproject/standard/x86_64"
        );
        // The first side downloaded; the second side never did.
        assert_eq!(http.get_to_file_calls().len(), 1);
    }

    /// A malformed RPM on the second side fails as a server error
    /// naming the file: the first side already parsed, so the
    /// failure is the second side's.
    #[test]
    fn install_conflicts_rewraps_a_malformed_second_side_rpm() {
        let a_rpm = build_rpm_with_flags("foo", &[], &[("/usr/bin/x", 0o100755, 0, "")]);
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/build/testproject/standard/x86_64/foo",
                &binary_list(&["foo-1.0-1.x86_64.rpm"]),
            )
            .with_get(
                "https://api.opensuse.org/build/testproject/standard/x86_64/bar",
                &binary_list(&["bar-1.0-1.x86_64.rpm"]),
            )
            .with_get_to_file(
                "https://api.opensuse.org/build/testproject/standard/x86_64/foo/foo-1.0-1.x86_64.rpm",
                &a_rpm,
            )
            .with_get_to_file(
                "https://api.opensuse.org/build/testproject/standard/x86_64/bar/bar-1.0-1.x86_64.rpm",
                b"not an rpm",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = install_conflicts(&client, "testproject", "foo", "bar", "standard", "x86_64")
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.context.starts_with("bar-1.0-1.x86_64.rpm: "),
            "{}",
            err.context
        );
        assert!(
            err.context.contains("truncated RPM lead"),
            "{}",
            err.context
        );
        assert_eq!(http.get_to_file_calls().len(), 2);
    }

    /// Comparing a package with itself is rejected before any
    /// download: no binary list is fetched and no RPM is downloaded.
    #[test]
    fn install_conflicts_rejects_a_package_compared_with_itself() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = install_conflicts(&client, "testproject", "foo", "foo", "standard", "x86_64")
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert_eq!(
            err.context,
            "package and other-package are the same package (foo)"
        );
        assert!(http.get_calls().is_empty());
        assert!(http.get_to_file_calls().is_empty());
    }

    /// A server-reported name that escapes the side directory is
    /// rejected before any download: the run fails on the name, not
    /// on the file it would have written.
    #[test]
    fn package_file_list_rejects_a_name_that_escapes_the_side_directory() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/build/testproject/standard/x86_64/foo",
            &binary_list(&["../evil.rpm"]),
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let temp = tempfile::tempdir().unwrap();
        let err = package_file_list(
            &client,
            &temp,
            "a",
            "testproject",
            "foo",
            "standard",
            "x86_64",
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.context.contains("../evil.rpm"), "{}", err.context);
        assert!(http.get_to_file_calls().is_empty());
    }

    /// A directory listing carrying exactly `names`, in server order.
    fn directory_xml(names: &[&str]) -> String {
        let mut xml = String::from(
            "<directory name=\"foo\" rev=\"7\" srcmd5=\"dddddddddddddddddddddddddddddddd\" vrev=\"1\">",
        );
        for name in names {
            xml.push_str(&format!(
                "<entry md5=\"0d62ceea6020d75154078a20d8c9f9ba\" mtime=\"1282047302\" name=\"{name}\" size=\"23\" />"
            ));
        }
        xml.push_str("</directory>");
        xml
    }

    const CLEAN_SPEC: &str = "Name: foo\nVersion: 2.0\nSource0: https://example.com/foo-2.0.tar.gz\nPatch0: fix-crash.patch\n";

    fn source_files_client(http: &FakeHttp) -> ObsClient<'_> {
        ObsClient::with_credentials(http, basic_credentials()).unwrap()
    }

    #[test]
    fn source_files_parses_the_form() {
        match parse_check(&["source-files", "openSUSE:Factory", "foo"]) {
            CheckCommand::SourceFiles { project, package } => {
                assert_eq!(project, "openSUSE:Factory");
                assert_eq!(package, "foo");
            }
            _ => panic!("parsed as another leaf"),
        }
    }

    #[test]
    fn source_files_needs_both_coordinates() {
        assert!(
            check_command()
                .try_get_matches_from(["check", "source-files", "openSUSE:Factory"])
                .is_err()
        );
    }

    #[test]
    fn source_urls_parses_the_forms() {
        match parse_check(&["source-urls", "/tmp/pkg"]) {
            CheckCommand::SourceUrls { target, package } => {
                assert_eq!(target, "/tmp/pkg");
                assert_eq!(package, None);
            }
            _ => panic!("parsed as another leaf"),
        }
        match parse_check(&["source-urls", "home:alice", "foo"]) {
            CheckCommand::SourceUrls { target, package } => {
                assert_eq!(target, "home:alice");
                assert_eq!(package.as_deref(), Some("foo"));
            }
            _ => panic!("parsed as another leaf"),
        }
        assert!(
            check_command()
                .try_get_matches_from(["check", "source-urls"])
                .is_err()
        );
    }

    /// A `UrlDownloader` returning canned outcomes and recording
    /// the URLs it was asked for.
    struct FakeDownloader {
        outcomes: Vec<ServiceUrlOutcome>,
        seen: std::cell::RefCell<Vec<String>>,
    }

    impl FakeDownloader {
        fn with(outcomes: Vec<ServiceUrlOutcome>) -> Self {
            FakeDownloader {
                outcomes,
                seen: std::cell::RefCell::new(Vec::new()),
            }
        }
    }

    impl UrlDownloader for FakeDownloader {
        fn download_urls(
            &self,
            _workdir: &Path,
            urls: &[String],
        ) -> Result<Vec<ServiceUrlOutcome>, opensuse_source_validator::error::Error> {
            self.seen.borrow_mut().extend(urls.iter().cloned());
            Ok(self.outcomes.clone())
        }
    }

    const URL_SPEC: &str = "Name: foo\nVersion: 2.0\nSource0: https://example.com/foo-2.0.tar.gz\nPatch0: fix-crash.patch\n";
    const URL_PATCH_SPEC: &str = "Name: foo\nVersion: 2.0\nSource0: https://example.com/foo-2.0.tar.gz\nPatch0: https://example.com/fix-crash.patch\n";
    const URL_RENAME_SPEC: &str = "Name: foo\nVersion: 2.0\nSource0: https://example.com/extra-1.0.tar.gz#/renamed-1.0.tar.gz\n";
    const URL_MACRO_SPEC: &str =
        "Name: foo\nVersion: 2.0\nSource0: https://example.com/%{name}-%{version}.tar.gz\n";
    const URL_UNRESOLVED_SPEC: &str =
        "Name: foo\nVersion: 2.0\nSource0: https://example.com/%{upstream}.tar.gz\n";
    const URL_ESCAPED_SPEC: &str =
        "Name: foo\nVersion: 2.0\nSource0: https://example.com/foo-%%{version}.tar.gz\n";
    const FTP_URL_SPEC: &str = "Name: foo\nVersion: 2.0\nSource0: ftp://example.com/foo-2.0.tar.gz\nSource1: foo-2.0.tar.gz\n";
    const HTTP_URL_SPEC: &str =
        "Name: foo\nVersion: 2.0\nSource0: HTTP://example.com/foo-2.0.tar.gz\n";
    const URL_FRAGMENT_SPEC: &str =
        "Name: foo\nVersion: 2.0\nSource0: https://example.com/foo-2.0.tar.gz#sha256=deadbeef\n";
    const URL_SHARED_SPEC: &str = "Name: foo\nVersion: 2.0\nSource0: https://example.com/foo-2.0.tar.gz\nSource1: https://example.com/foo-2.0.tar.gz\n";
    const URL_MISSING_SPEC: &str =
        "Name: foo\nVersion: 2.0\nSource0: https://example.com/missing-1.0.tar.gz\n";
    const NON_URL_SPEC: &str =
        "Name: foo\nVersion: 2.0\nSource0: foo-2.0.tar.gz\nPatch0: fix-crash.patch\n";

    /// The listing md5 every `directory_xml` entry carries.
    const LISTING_MD5: &str = "0d62ceea6020d75154078a20d8c9f9ba";

    #[test]
    fn check_url_sources_errors_when_the_downloader_returns_too_few_outcomes() {
        // A downloader that returns fewer outcomes than URLs is a
        // clean internal error naming both counts, never a panic.
        let downloader = FakeDownloader::with(vec![ServiceUrlOutcome::Downloaded {
            md5: LISTING_MD5.to_string(),
            size: 23,
        }]);
        let entries = vec![
            SourceEntry {
                spec: "foo.spec".to_string(),
                kind: "Source",
                value: "https://example.com/a.tar.gz".to_string(),
                name: Some("foo".to_string()),
                version: Some("2.0".to_string()),
            },
            SourceEntry {
                spec: "foo.spec".to_string(),
                kind: "Source",
                value: "https://example.com/b.tar.gz".to_string(),
                name: Some("foo".to_string()),
                version: Some("2.0".to_string()),
            },
        ];
        let committed: HashMap<String, String> = [
            ("a.tar.gz".to_string(), LISTING_MD5.to_string()),
            ("b.tar.gz".to_string(), LISTING_MD5.to_string()),
        ]
        .into_iter()
        .collect();
        let names: std::collections::HashSet<String> = committed.keys().cloned().collect();
        let listing = ListingCommitted::new(&committed, &names);
        let err = check_url_sources(&downloader, &entries, &listing).unwrap_err();
        assert_eq!(
            err.kind(),
            opensuse_source_validator::error::ErrorKind::InternalError
        );
        assert!(
            err.to_string().contains("1 outcome(s) for 2 URL(s)"),
            "error names both counts: {err}"
        );
    }

    #[test]
    fn url_source_json_derives_the_displayed_file_from_the_sanitized_url() {
        // A pathless credentialed Source: URL derives its file name
        // from the authority (`user:MARKER@example.org`): the JSON
        // must carry the fallback derived from the sanitized URL
        // (`example.org`), never the credential — while an explicit
        // `#/` rename is a packager-chosen plain name and stays
        // verbatim. The whole payload and text are asserted, not
        // one field: the leak is the complete output reaching
        // stdout.
        let downloader = FakeDownloader::with(vec![]);
        let entries = vec![
            SourceEntry {
                spec: "foo.spec".to_string(),
                kind: "Source",
                value: "https://user:MARKER@example.org".to_string(),
                name: None,
                version: None,
            },
            SourceEntry {
                spec: "foo.spec".to_string(),
                kind: "Source",
                value: "https://example.org/foo-2.0.tar.gz#/renamed-2.0.tar.gz".to_string(),
                name: None,
                version: None,
            },
            SourceEntry {
                spec: "foo.spec".to_string(),
                kind: "Source",
                value: "https://example.org/bar-2.0.tar.gz".to_string(),
                name: None,
                version: None,
            },
            // Siblings of the pathless case: the non-http(s)
            // construction branch, and the encoded separators —
            // the macro-expansion fix keeps `%40` literal, so the
            // sanitizer sees the `@` and the fallback is the host.
            SourceEntry {
                spec: "foo.spec".to_string(),
                kind: "Source",
                value: "https://user:MARKER%40example.org".to_string(),
                name: None,
                version: None,
            },
            SourceEntry {
                spec: "foo.spec".to_string(),
                kind: "Source",
                value: "https://user:MARKER%2540example.org".to_string(),
                name: None,
                version: None,
            },
            SourceEntry {
                spec: "foo.spec".to_string(),
                kind: "Source",
                value: "ftp://user:MARKER@example.org".to_string(),
                name: None,
                version: None,
            },
        ];
        let committed: HashMap<String, String> = HashMap::new();
        let names: HashSet<String> = HashSet::new();
        let listing = ListingCommitted::new(&committed, &names);
        let reports = check_url_sources(&downloader, &entries, &listing).unwrap();
        assert_eq!(reports.len(), 6);
        let CommandOutput { payload, text, .. } = finish_url_sources(
            "project: home:alice package: foo",
            "home:alice/foo",
            json!({"project": "home:alice", "package": "foo"}),
            &["foo.spec".to_string()],
            reports,
        )
        .unwrap();
        let rendered = serde_json::to_string(&payload).unwrap();
        assert!(
            !rendered.contains("MARKER"),
            "complete JSON leaks the credential: {rendered}"
        );
        assert!(
            !text.contains("MARKER"),
            "complete text leaks the credential: {text}"
        );
        assert_eq!(payload["sources"][0]["file"], "example.org");
        assert_eq!(payload["sources"][1]["file"], "renamed-2.0.tar.gz");
        assert_eq!(payload["sources"][2]["file"], "bar-2.0.tar.gz");
        assert_eq!(payload["sources"][3]["file"], "example.org");
        assert_eq!(payload["sources"][4]["file"], "example.org");
        assert_eq!(payload["sources"][5]["file"], "example.org");
    }

    #[test]
    fn resolves_via_obscpio_for_name_matches_the_tarball_suffix_case_insensitively() {
        let mut committed = HashMap::new();
        committed.insert("_service".to_string(), "x".to_string());
        committed.insert("foo-2.0.obscpio".to_string(), "y".to_string());
        let names: std::collections::HashSet<String> = committed.keys().cloned().collect();
        let listing = ListingCommitted::new(&committed, &names);
        assert!(resolves_via_obscpio_for_name("foo-2.0.TAR.GZ", &listing));
        assert!(resolves_via_obscpio_for_name("foo-2.0.tar.gz", &listing));
    }

    #[test]
    fn split_url_rename_strips_a_fragment() {
        assert_eq!(
            split_url_rename("https://example.com/foo-2.0.tar.gz#sha256=abc"),
            (
                "https://example.com/foo-2.0.tar.gz#sha256=abc",
                "foo-2.0.tar.gz"
            )
        );
        assert_eq!(
            split_url_rename("https://example.com/foo-2.0.tar.gz?x=1#frag"),
            (
                "https://example.com/foo-2.0.tar.gz?x=1#frag",
                "foo-2.0.tar.gz"
            )
        );
        // A `#/` rename still wins over the fragment rule.
        assert_eq!(
            split_url_rename("https://example.com/extra-1.0.tar.gz#/renamed-1.0.tar.gz"),
            ("https://example.com/extra-1.0.tar.gz", "renamed-1.0.tar.gz")
        );
    }

    #[test]
    fn source_urls_remote_matches_a_downloaded_url() {
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo?expand=1",
                &directory_xml(&["foo.spec", "foo-2.0.tar.gz", "fix-crash.patch"]),
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo/foo.spec?expand=1&rev=7",
                URL_SPEC,
            );
        let client = source_files_client(&http);
        let downloader = FakeDownloader::with(vec![ServiceUrlOutcome::Downloaded {
            md5: LISTING_MD5.to_string(),
            size: 23,
        }]);
        let CommandOutput {
            payload,
            text: rendered,
            ..
        } = source_urls_remote(&client, &downloader, "home:alice", "foo").unwrap();
        assert_eq!(payload["verdict"], "pass");
        assert_eq!(payload["project"], "home:alice");
        assert_eq!(payload["package"], "foo");
        assert_eq!(payload["specs"], json!(["foo.spec"]));
        assert_eq!(payload["sources"][0]["status"], "match");
        assert_eq!(
            payload["sources"][0]["url"],
            "https://example.com/foo-2.0.tar.gz"
        );
        assert_eq!(payload["sources"][0]["file"], "foo-2.0.tar.gz");
        assert_eq!(
            rendered,
            "project: home:alice package: foo\nhttps://example.com/foo-2.0.tar.gz: match\nOK: clean — 1 URL Source(s) match their committed files, 0 skipped"
        );
        assert_eq!(
            downloader.seen.borrow().as_slice(),
            ["https://example.com/foo-2.0.tar.gz".to_string()]
        );
        // The spec read rides `get_bytes`, not `get`: it is
        // canned with `with_get`, which answers either route, so
        // only the call log pins it.
        let spec_url = "https://api.opensuse.org/source/home:alice/foo/foo.spec?expand=1&rev=7";
        assert!(
            http.get_bytes_calls()
                .iter()
                .any(|(called, _)| called == spec_url),
            "the spec read rides get_bytes: {:?}",
            http.get_bytes_calls()
        );
        assert!(
            !http
                .get_calls()
                .iter()
                .any(|(called, _)| called == spec_url),
            "the spec read must not ride get: {:?}",
            http.get_calls()
        );
    }

    #[test]
    fn source_urls_remote_never_echoes_a_credentialed_source_url() {
        // A Source: URL carrying userinfo for a
        // private download host reached the JSON payload, the text
        // rendering, and the mismatch error verbatim. The report
        // keeps the original — the downloader fetches it — and only
        // the diagnostics redact.
        const CREDENTIALED_SPEC: &str = "Name: foo\nVersion: 2.0\nSource0: https://user:MARKER@files.example.com/foo-2.0.tar.gz\nPatch0: fix-crash.patch\n";
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo?expand=1",
                &directory_xml(&["foo.spec", "foo-2.0.tar.gz", "fix-crash.patch"]),
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo/foo.spec?expand=1&rev=7",
                CREDENTIALED_SPEC,
            );
        let client = source_files_client(&http);
        let downloader = FakeDownloader::with(vec![ServiceUrlOutcome::Downloaded {
            md5: LISTING_MD5.to_string(),
            size: 23,
        }]);
        let CommandOutput {
            payload,
            text: rendered,
            ..
        } = source_urls_remote(&client, &downloader, "home:alice", "foo").unwrap();
        assert_eq!(payload["verdict"], "pass");
        assert_eq!(
            payload["sources"][0]["url"],
            "https://files.example.com/foo-2.0.tar.gz"
        );
        assert_eq!(
            payload["sources"][0]["source"],
            "https://files.example.com/foo-2.0.tar.gz"
        );
        assert!(!payload.to_string().contains("MARKER"), "{payload}");
        assert!(!rendered.contains("MARKER"), "{rendered}");
        assert!(rendered.contains("https://files.example.com/foo-2.0.tar.gz: match"));
        // The download itself keeps the credential: only the
        // diagnostics redact.
        assert_eq!(
            downloader.seen.borrow().as_slice(),
            ["https://user:MARKER@files.example.com/foo-2.0.tar.gz".to_string()]
        );
        // The differs path renders through the mismatch message,
        // not the clean text: same redaction there.
        let downloader = FakeDownloader::with(vec![ServiceUrlOutcome::Downloaded {
            md5: "00000000000000000000000000000000".to_string(),
            size: 23,
        }]);
        let err = source_urls_remote(&client, &downloader, "home:alice", "foo").unwrap_err();
        assert!(!err.context.contains("MARKER"), "{}", err.context);
        assert!(err.context.contains("differs"), "{}", err.context);
        assert!(
            err.context
                .contains("https://files.example.com/foo-2.0.tar.gz"),
            "{}",
            err.context
        );
    }

    #[test]
    fn source_urls_remote_checks_a_url_patch() {
        // A URL Patch: entry is download-checked like a URL
        // Source:: the patch is fetched and its md5 compared
        // against the committed file.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo?expand=1",
                &directory_xml(&["foo.spec", "foo-2.0.tar.gz", "fix-crash.patch"]),
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo/foo.spec?expand=1&rev=7",
                URL_PATCH_SPEC,
            );
        let client = source_files_client(&http);
        let downloader = FakeDownloader::with(vec![
            ServiceUrlOutcome::Downloaded {
                md5: LISTING_MD5.to_string(),
                size: 23,
            },
            ServiceUrlOutcome::Downloaded {
                md5: LISTING_MD5.to_string(),
                size: 23,
            },
        ]);
        let CommandOutput { payload, .. } =
            source_urls_remote(&client, &downloader, "home:alice", "foo").unwrap();
        assert_eq!(payload["verdict"], "pass");
        assert_eq!(payload["sources"].as_array().unwrap().len(), 2);
        assert_eq!(payload["sources"][0]["status"], "match");
        assert_eq!(payload["sources"][1]["status"], "match");
        assert_eq!(
            payload["sources"][1]["url"],
            "https://example.com/fix-crash.patch"
        );
        assert_eq!(payload["sources"][1]["file"], "fix-crash.patch");
        assert_eq!(
            downloader.seen.borrow().as_slice(),
            [
                "https://example.com/foo-2.0.tar.gz".to_string(),
                "https://example.com/fix-crash.patch".to_string(),
            ]
        );
    }

    #[test]
    fn source_urls_remote_reports_a_non_http_url_as_skipped() {
        // An ftp:// Source: is a URL source the downloader cannot
        // fetch: it is reported as skipped with the reason, not
        // silently dropped — a package whose only URL source is
        // ftp:// says so. The plain file name beside it is not a
        // URL source and stays unreported, and nothing is downloaded.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo?expand=1",
                &directory_xml(&["foo.spec", "foo-2.0.tar.gz"]),
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo/foo.spec?expand=1&rev=7",
                FTP_URL_SPEC,
            );
        let client = source_files_client(&http);
        let downloader = FakeDownloader::with(vec![]);
        let CommandOutput {
            payload,
            text: rendered,
            ..
        } = source_urls_remote(&client, &downloader, "home:alice", "foo").unwrap();
        assert_eq!(payload["verdict"], "pass");
        assert_eq!(payload["sources"].as_array().unwrap().len(), 1);
        assert_eq!(
            payload["sources"][0]["source"],
            "ftp://example.com/foo-2.0.tar.gz"
        );
        assert_eq!(payload["sources"][0]["status"], "skipped");
        assert_eq!(payload["sources"][0]["reason"], "non-http(s) URL");
        assert_eq!(
            rendered,
            "project: home:alice package: foo\nftp://example.com/foo-2.0.tar.gz: skipped (non-http(s) URL)\nOK: clean — 0 URL Source(s) match their committed files, 1 skipped"
        );
        assert!(downloader.seen.borrow().is_empty());
    }

    #[test]
    fn source_urls_remote_downloads_an_uppercase_http_url() {
        // An `HTTP://` Source: URL downloads like an `http://`
        // one: the scheme check is case-insensitive, so the URL
        // is fetched and compared, not reported as a skipped
        // non-http(s) URL.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo?expand=1",
                &directory_xml(&["foo.spec", "foo-2.0.tar.gz"]),
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo/foo.spec?expand=1&rev=7",
                HTTP_URL_SPEC,
            );
        let client = source_files_client(&http);
        let downloader = FakeDownloader::with(vec![ServiceUrlOutcome::Downloaded {
            md5: LISTING_MD5.to_string(),
            size: 23,
        }]);
        let CommandOutput { payload, .. } =
            source_urls_remote(&client, &downloader, "home:alice", "foo").unwrap();
        assert_eq!(payload["verdict"], "pass");
        assert_eq!(payload["sources"][0]["status"], "match");
        assert_eq!(
            downloader.seen.borrow().as_slice(),
            ["HTTP://example.com/foo-2.0.tar.gz".to_string()]
        );
    }

    #[test]
    fn source_urls_remote_strips_a_fragment_from_the_local_name() {
        // A `#fragment` is metadata, not part of the file name: the
        // URL downloads, and the download is compared with the
        // committed file the path names.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo?expand=1",
                &directory_xml(&["foo.spec", "foo-2.0.tar.gz"]),
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo/foo.spec?expand=1&rev=7",
                URL_FRAGMENT_SPEC,
            );
        let client = source_files_client(&http);
        let downloader = FakeDownloader::with(vec![ServiceUrlOutcome::Downloaded {
            md5: LISTING_MD5.to_string(),
            size: 23,
        }]);
        let CommandOutput { payload, .. } =
            source_urls_remote(&client, &downloader, "home:alice", "foo").unwrap();
        assert_eq!(payload["verdict"], "pass");
        assert_eq!(payload["sources"][0]["status"], "match");
        assert_eq!(payload["sources"][0]["file"], "foo-2.0.tar.gz");
    }

    #[test]
    fn source_urls_remote_applies_the_rename_before_downloading() {
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo?expand=1",
                &directory_xml(&["foo.spec", "renamed-1.0.tar.gz"]),
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo/foo.spec?expand=1&rev=7",
                URL_RENAME_SPEC,
            );
        let client = source_files_client(&http);
        let downloader = FakeDownloader::with(vec![ServiceUrlOutcome::Downloaded {
            md5: LISTING_MD5.to_string(),
            size: 23,
        }]);
        let CommandOutput { payload, .. } =
            source_urls_remote(&client, &downloader, "home:alice", "foo").unwrap();
        assert_eq!(payload["sources"][0]["status"], "match");
        assert_eq!(payload["sources"][0]["file"], "renamed-1.0.tar.gz");
        // The download URL is the pre-rename URL; the rename names
        // the committed file only.
        assert_eq!(
            downloader.seen.borrow().as_slice(),
            ["https://example.com/extra-1.0.tar.gz".to_string()]
        );
    }

    #[test]
    fn source_urls_remote_expands_name_and_version_before_downloading() {
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo?expand=1",
                &directory_xml(&["foo.spec", "foo-2.0.tar.gz"]),
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo/foo.spec?expand=1&rev=7",
                URL_MACRO_SPEC,
            );
        let client = source_files_client(&http);
        let downloader = FakeDownloader::with(vec![ServiceUrlOutcome::Downloaded {
            md5: LISTING_MD5.to_string(),
            size: 23,
        }]);
        let CommandOutput { payload, .. } =
            source_urls_remote(&client, &downloader, "home:alice", "foo").unwrap();
        assert_eq!(payload["sources"][0]["status"], "match");
        assert_eq!(
            downloader.seen.borrow().as_slice(),
            ["https://example.com/foo-2.0.tar.gz".to_string()]
        );
    }

    #[test]
    fn source_urls_remote_flags_a_differing_download() {
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo?expand=1",
                &directory_xml(&["foo.spec", "foo-2.0.tar.gz"]),
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo/foo.spec?expand=1&rev=7",
                URL_SPEC,
            );
        let client = source_files_client(&http);
        let downloader = FakeDownloader::with(vec![ServiceUrlOutcome::Downloaded {
            md5: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
            size: 23,
        }]);
        let err = source_urls_remote(&client, &downloader, "home:alice", "foo").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ValidationFailed);
        assert_eq!(err.exit_code(), 24);
        assert_eq!(
            err.context,
            format!(
                "URL Source(s) do not match the committed files of foo in home:alice\nhttps://example.com/foo-2.0.tar.gz: differs — downloaded md5 aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa, committed md5 {LISTING_MD5}"
            )
        );
    }

    #[test]
    fn source_urls_remote_flags_an_unreachable_url() {
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo?expand=1",
                &directory_xml(&["foo.spec", "foo-2.0.tar.gz"]),
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo/foo.spec?expand=1&rev=7",
                URL_SPEC,
            );
        let client = source_files_client(&http);
        let downloader = FakeDownloader::with(vec![ServiceUrlOutcome::Unreachable]);
        let err = source_urls_remote(&client, &downloader, "home:alice", "foo").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ValidationFailed);
        assert_eq!(err.exit_code(), 24);
        assert_eq!(
            err.context,
            "URL Source(s) do not match the committed files of foo in home:alice\nhttps://example.com/foo-2.0.tar.gz: unreachable"
        );
    }

    #[test]
    fn source_urls_remote_skips_a_service_generated_tarball() {
        // The service-generated skip needs the `_service` file:
        // the committed `.obscpio` alone proves nothing runs to
        // generate the tarball.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo?expand=1",
                &directory_xml(&["foo.spec", "foo-2.0.obscpio", "_service"]),
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo/foo.spec?expand=1&rev=7",
                URL_SPEC,
            );
        let client = source_files_client(&http);
        let downloader = FakeDownloader::with(vec![]);
        let CommandOutput {
            payload,
            text: rendered,
            ..
        } = source_urls_remote(&client, &downloader, "home:alice", "foo").unwrap();
        assert_eq!(payload["verdict"], "pass");
        assert_eq!(payload["sources"][0]["status"], "skipped");
        assert_eq!(payload["sources"][0]["reason"], "service-generated");
        assert!(downloader.seen.borrow().is_empty());
        assert!(rendered.contains(" (service-generated)"));
    }

    #[test]
    fn source_urls_remote_verifies_an_obscpio_without_a_service() {
        // A committed `.obscpio` with no `_service` file is no
        // service-generated tarball: no service runs, so the URL
        // is not skipped as generated — it reports no committed
        // file instead of silently passing unverified.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo?expand=1",
                &directory_xml(&["foo.spec", "foo-2.0.obscpio"]),
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo/foo.spec?expand=1&rev=7",
                URL_SPEC,
            );
        let client = source_files_client(&http);
        let downloader = FakeDownloader::with(vec![]);
        let CommandOutput {
            payload,
            text: rendered,
            ..
        } = source_urls_remote(&client, &downloader, "home:alice", "foo").unwrap();
        assert_eq!(payload["verdict"], "pass");
        assert_eq!(payload["sources"][0]["status"], "skipped");
        assert_eq!(payload["sources"][0]["reason"], "no committed file");
        assert!(downloader.seen.borrow().is_empty());
        assert!(rendered.contains(" (no committed file)"));
    }

    #[test]
    fn source_urls_remote_skips_an_unresolved_macro() {
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo?expand=1",
                &directory_xml(&["foo.spec", "foo-2.0.tar.gz"]),
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo/foo.spec?expand=1&rev=7",
                URL_UNRESOLVED_SPEC,
            );
        let client = source_files_client(&http);
        let downloader = FakeDownloader::with(vec![]);
        let CommandOutput { payload, .. } =
            source_urls_remote(&client, &downloader, "home:alice", "foo").unwrap();
        assert_eq!(payload["verdict"], "pass");
        assert_eq!(payload["sources"][0]["status"], "skipped");
        assert_eq!(payload["sources"][0]["reason"], "unresolved macro");
        assert!(downloader.seen.borrow().is_empty());
    }

    #[test]
    fn source_urls_remote_matches_an_escaped_macro_literally() {
        // `%%{version}` is a literal `%{version}` in the file name,
        // not an unresolved macro: the download is attempted and the
        // committed file matches.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo?expand=1",
                &directory_xml(&["foo.spec", "foo-%{version}.tar.gz"]),
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo/foo.spec?expand=1&rev=7",
                URL_ESCAPED_SPEC,
            );
        let client = source_files_client(&http);
        let downloader = FakeDownloader::with(vec![ServiceUrlOutcome::Downloaded {
            md5: LISTING_MD5.to_string(),
            size: 23,
        }]);
        let CommandOutput { payload, .. } =
            source_urls_remote(&client, &downloader, "home:alice", "foo").unwrap();
        assert_eq!(payload["verdict"], "pass");
        assert_eq!(payload["sources"][0]["status"], "match");
        assert_eq!(
            payload["sources"][0]["url"],
            "https://example.com/foo-%{version}.tar.gz"
        );
        assert_eq!(payload["sources"][0]["file"], "foo-%{version}.tar.gz");
        assert_eq!(
            downloader.seen.borrow().as_slice(),
            ["https://example.com/foo-%{version}.tar.gz".to_string()]
        );
    }

    #[test]
    fn source_urls_remote_skips_a_source_with_no_committed_file() {
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo?expand=1",
                &directory_xml(&["foo.spec"]),
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo/foo.spec?expand=1&rev=7",
                URL_MISSING_SPEC,
            );
        let client = source_files_client(&http);
        let downloader = FakeDownloader::with(vec![]);
        let CommandOutput { payload, .. } =
            source_urls_remote(&client, &downloader, "home:alice", "foo").unwrap();
        assert_eq!(payload["verdict"], "pass");
        assert_eq!(payload["sources"][0]["status"], "skipped");
        assert_eq!(payload["sources"][0]["reason"], "no committed file");
        assert!(downloader.seen.borrow().is_empty());
    }

    #[test]
    fn source_urls_remote_skips_a_download_past_the_size_cap() {
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo?expand=1",
                &directory_xml(&["foo.spec", "foo-2.0.tar.gz"]),
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo/foo.spec?expand=1&rev=7",
                URL_SPEC,
            );
        let client = source_files_client(&http);
        let downloader = FakeDownloader::with(vec![ServiceUrlOutcome::TooLarge]);
        let CommandOutput { payload, .. } =
            source_urls_remote(&client, &downloader, "home:alice", "foo").unwrap();
        assert_eq!(payload["verdict"], "pass");
        assert_eq!(payload["sources"][0]["status"], "skipped");
        assert_eq!(payload["sources"][0]["reason"], "exceeds size cap");
    }

    #[test]
    fn source_urls_remote_ignores_non_url_sources() {
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo?expand=1",
                &directory_xml(&["foo.spec", "foo-2.0.tar.gz", "fix-crash.patch"]),
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo/foo.spec?expand=1&rev=7",
                NON_URL_SPEC,
            );
        let client = source_files_client(&http);
        let downloader = FakeDownloader::with(vec![]);
        let CommandOutput {
            payload,
            text: rendered,
            ..
        } = source_urls_remote(&client, &downloader, "home:alice", "foo").unwrap();
        assert_eq!(payload["verdict"], "pass");
        assert_eq!(payload["sources"], json!([]));
        assert!(downloader.seen.borrow().is_empty());
        assert!(rendered.contains("0 URL Source(s) match"));
    }

    #[test]
    fn source_urls_dir_matches_a_downloaded_url() {
        let temp = tempfile::tempdir().unwrap();
        std::fs::write(temp.path().join("foo.spec"), URL_SPEC).unwrap();
        std::fs::write(temp.path().join("foo-2.0.tar.gz"), b"tarball-bytes").unwrap();
        let downloader = FakeDownloader::with(vec![ServiceUrlOutcome::Downloaded {
            md5: format!("{:x}", md5::compute(b"tarball-bytes")),
            size: 13,
        }]);
        let CommandOutput {
            payload,
            text: rendered,
            ..
        } = source_urls_dir(&downloader, temp.path()).unwrap();
        assert_eq!(payload["verdict"], "pass");
        assert_eq!(
            payload["directory"],
            json!(temp.path().display().to_string())
        );
        assert_eq!(payload["sources"][0]["status"], "match");
        assert!(rendered.starts_with(&format!("directory: {}", temp.path().display())));
        assert_eq!(
            downloader.seen.borrow().as_slice(),
            ["https://example.com/foo-2.0.tar.gz".to_string()]
        );
    }

    #[test]
    fn source_urls_dir_checks_a_url_patch() {
        let temp = tempfile::tempdir().unwrap();
        std::fs::write(temp.path().join("foo.spec"), URL_PATCH_SPEC).unwrap();
        std::fs::write(temp.path().join("foo-2.0.tar.gz"), b"tarball-bytes").unwrap();
        std::fs::write(temp.path().join("fix-crash.patch"), b"patch-bytes").unwrap();
        let downloader = FakeDownloader::with(vec![
            ServiceUrlOutcome::Downloaded {
                md5: format!("{:x}", md5::compute(b"tarball-bytes")),
                size: 13,
            },
            ServiceUrlOutcome::Downloaded {
                md5: format!("{:x}", md5::compute(b"patch-bytes")),
                size: 11,
            },
        ]);
        let CommandOutput { payload, .. } = source_urls_dir(&downloader, temp.path()).unwrap();
        assert_eq!(payload["verdict"], "pass");
        assert_eq!(payload["sources"].as_array().unwrap().len(), 2);
        assert_eq!(payload["sources"][0]["status"], "match");
        assert_eq!(payload["sources"][1]["status"], "match");
        assert_eq!(
            downloader.seen.borrow().as_slice(),
            [
                "https://example.com/foo-2.0.tar.gz".to_string(),
                "https://example.com/fix-crash.patch".to_string(),
            ]
        );
    }

    #[test]
    fn source_urls_dir_reads_a_non_utf8_spec_lossily() {
        // One non-UTF8 byte in a spec must not fail the whole
        // check: the spec reads lossy, like the gate's
        // PackageSnapshot, and the URL source is still checked.
        let temp = tempfile::tempdir().unwrap();
        let spec = b"Name: foo\nVersion: 2.0\n# bar\xff comment\nSource0: https://example.com/foo-2.0.tar.gz\n".to_vec();
        std::fs::write(temp.path().join("foo.spec"), &spec).unwrap();
        std::fs::write(temp.path().join("foo-2.0.tar.gz"), b"tarball-bytes").unwrap();
        let downloader = FakeDownloader::with(vec![ServiceUrlOutcome::Downloaded {
            md5: format!("{:x}", md5::compute(b"tarball-bytes")),
            size: 13,
        }]);
        let CommandOutput { payload, .. } = source_urls_dir(&downloader, temp.path()).unwrap();
        assert_eq!(payload["verdict"], "pass");
        assert_eq!(payload["sources"][0]["status"], "match");
    }

    #[test]
    fn source_urls_dir_reports_specs_in_sorted_order() {
        // `read_dir` order is filesystem-dependent: the check sorts
        // the spec names, so the output reads the same on every run
        // — the later-created spec never leads.
        let temp = tempfile::tempdir().unwrap();
        std::fs::write(
            temp.path().join("zebra.spec"),
            "Name: zebra\nVersion: 1.0\nSource0: https://example.com/zebra-1.0.tar.gz\n",
        )
        .unwrap();
        std::fs::write(
            temp.path().join("apple.spec"),
            "Name: apple\nVersion: 1.0\nSource0: https://example.com/apple-1.0.tar.gz\n",
        )
        .unwrap();
        std::fs::write(temp.path().join("zebra-1.0.tar.gz"), b"zebra-bytes").unwrap();
        std::fs::write(temp.path().join("apple-1.0.tar.gz"), b"apple-bytes").unwrap();
        let downloader = FakeDownloader::with(vec![
            ServiceUrlOutcome::Downloaded {
                md5: format!("{:x}", md5::compute(b"apple-bytes")),
                size: 11,
            },
            ServiceUrlOutcome::Downloaded {
                md5: format!("{:x}", md5::compute(b"zebra-bytes")),
                size: 11,
            },
        ]);
        let CommandOutput { payload, .. } = source_urls_dir(&downloader, temp.path()).unwrap();
        assert_eq!(payload["verdict"], "pass");
        assert_eq!(payload["specs"], json!(["apple.spec", "zebra.spec"]));
    }

    #[test]
    fn source_urls_dir_downloads_a_shared_url_once() {
        // The same URL named by two specs costs one download: the
        // downloader sees the URL once, and both reports still
        // compare against their own committed file.
        let temp = tempfile::tempdir().unwrap();
        std::fs::write(temp.path().join("foo.spec"), URL_SHARED_SPEC).unwrap();
        std::fs::write(temp.path().join("foo-2.0.tar.gz"), b"tarball-bytes").unwrap();
        let downloader = FakeDownloader::with(vec![ServiceUrlOutcome::Downloaded {
            md5: format!("{:x}", md5::compute(b"tarball-bytes")),
            size: 13,
        }]);
        let CommandOutput { payload, .. } = source_urls_dir(&downloader, temp.path()).unwrap();
        assert_eq!(payload["verdict"], "pass");
        assert_eq!(payload["sources"][0]["status"], "match");
        assert_eq!(payload["sources"][1]["status"], "match");
        assert_eq!(
            downloader.seen.borrow().as_slice(),
            ["https://example.com/foo-2.0.tar.gz".to_string()]
        );
    }

    #[test]
    #[cfg(unix)]
    fn source_urls_dir_follows_a_symlinked_spec() {
        let temp = tempfile::tempdir().unwrap();
        let real = temp.path().join("real.txt");
        std::fs::write(&real, URL_SPEC).unwrap();
        std::os::unix::fs::symlink(&real, temp.path().join("foo.spec")).unwrap();
        std::fs::write(temp.path().join("foo-2.0.tar.gz"), b"tarball-bytes").unwrap();
        let downloader = FakeDownloader::with(vec![ServiceUrlOutcome::Downloaded {
            md5: format!("{:x}", md5::compute(b"tarball-bytes")),
            size: 13,
        }]);
        let CommandOutput { payload, .. } = source_urls_dir(&downloader, temp.path()).unwrap();
        assert_eq!(payload["verdict"], "pass");
        assert_eq!(payload["sources"][0]["status"], "match");
        assert_eq!(
            downloader.seen.borrow().as_slice(),
            ["https://example.com/foo-2.0.tar.gz".to_string()]
        );
    }

    #[test]
    #[cfg(unix)]
    fn source_urls_dir_ignores_an_unreadable_irrelevant_file() {
        // One unreadable file the spec never references must not
        // fail the whole check: the committed md5s are hashed
        // lazily, only for files a `Source:` references.
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        std::fs::write(temp.path().join("foo.spec"), URL_SPEC).unwrap();
        std::fs::write(temp.path().join("foo-2.0.tar.gz"), b"tarball-bytes").unwrap();
        let unreadable = temp.path().join("unrelated.bin");
        std::fs::write(&unreadable, b"unreadable-bytes").unwrap();
        std::fs::set_permissions(&unreadable, std::fs::Permissions::from_mode(0o000)).unwrap();
        let downloader = FakeDownloader::with(vec![ServiceUrlOutcome::Downloaded {
            md5: format!("{:x}", md5::compute(b"tarball-bytes")),
            size: 13,
        }]);
        let CommandOutput { payload, .. } = source_urls_dir(&downloader, temp.path()).unwrap();
        assert_eq!(payload["verdict"], "pass");
        assert_eq!(payload["sources"][0]["status"], "match");
    }

    #[test]
    fn source_urls_dir_matches_a_large_downloaded_file() {
        // A tarball larger than any single read chunk: the streamed
        // hash must match the one-shot digest.
        let temp = tempfile::tempdir().unwrap();
        std::fs::write(temp.path().join("foo.spec"), URL_SPEC).unwrap();
        let big = vec![b'x'; 1024 * 1024];
        std::fs::write(temp.path().join("foo-2.0.tar.gz"), &big).unwrap();
        let downloader = FakeDownloader::with(vec![ServiceUrlOutcome::Downloaded {
            md5: format!("{:x}", md5::compute(&big)),
            size: big.len() as u64,
        }]);
        let CommandOutput { payload, .. } = source_urls_dir(&downloader, temp.path()).unwrap();
        assert_eq!(payload["verdict"], "pass");
        assert_eq!(payload["sources"][0]["status"], "match");
    }

    #[test]
    fn source_urls_dir_refuses_a_directory_with_no_spec() {
        let temp = tempfile::tempdir().unwrap();
        std::fs::write(temp.path().join("foo-2.0.tar.gz"), b"tarball-bytes").unwrap();
        let downloader = FakeDownloader::with(vec![]);
        let err = source_urls_dir(&downloader, temp.path()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.context.contains("no .spec file"), "{}", err.context);
        assert!(downloader.seen.borrow().is_empty());
    }

    /// Every entry resolves and every file is referenced: the URL
    /// source, the patch, the changes file and the service state all
    /// pass, and the reads carry the credentials.
    #[test]
    fn source_files_clean_when_everything_matches() {
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo?expand=1",
                &directory_xml(&[
                    "foo.spec",
                    "foo.changes",
                    "foo-2.0.tar.gz",
                    "fix-crash.patch",
                    "_service",
                ]),
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo/foo.spec?expand=1&rev=7",
                CLEAN_SPEC,
            );
        let client = source_files_client(&http);
        let CommandOutput {
            payload,
            text: rendered,
            ..
        } = source_files(&client, "home:alice", "foo").unwrap();
        assert_eq!(payload["verdict"], "pass");
        assert_eq!(payload["specs"], json!(["foo.spec"]));
        assert_eq!(payload["files"], 5);
        assert_eq!(payload["entries"], 2);
        assert_eq!(payload["missing"], json!([]));
        assert_eq!(payload["unreferenced"], json!([]));
        assert_eq!(
            rendered,
            "project: home:alice package: foo\nOK: clean — 2 Source:/Patch: entries resolve to 5 committed file(s), no mismatches"
        );
        // The expanded listing first, then the spec pinned to its revision — both authed.
        // The listing reads as text, the spec through the byte route.
        assert_eq!(
            http.get_calls(),
            vec![(
                "https://api.opensuse.org/source/home:alice/foo?expand=1".to_string(),
                true
            ),]
        );
        assert_eq!(
            http.get_bytes_calls(),
            vec![(
                "https://api.opensuse.org/source/home:alice/foo/foo.spec?expand=1&rev=7"
                    .to_string(),
                true
            ),]
        );
    }

    /// A Source: URL naming one version while another is committed
    /// fails on both sides at once: the entry is missing, and the
    /// committed file is unreferenced.
    #[test]
    fn source_files_flags_a_source_with_no_file() {
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo?expand=1",
                &directory_xml(&["foo.spec", "foo-1.0.tar.gz", "fix-crash.patch"]),
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo/foo.spec?expand=1&rev=7",
                CLEAN_SPEC,
            );
        let client = source_files_client(&http);
        let err = source_files(&client, "home:alice", "foo").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ValidationFailed);
        assert_eq!(err.exit_code(), 24);
        assert_eq!(
            err.context,
            "Source:/Patch: entries do not match the committed files of foo in home:alice\nSource: https://example.com/foo-2.0.tar.gz in foo.spec matches no committed file\nfoo-1.0.tar.gz is in the package but referenced by no Source: or Patch: in the spec"
        );
    }

    /// The drift the plain glob would miss: `%{version}` pins to the
    /// spec's Version:, so the committed 1.0 tarball matches neither
    /// direction.
    #[test]
    fn source_files_flags_a_version_drift_behind_a_macro() {
        let spec = "Name: foo\nVersion: 2.0\nSource0: %{name}-%{version}.tar.gz\n";
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo?expand=1",
                &directory_xml(&["foo.spec", "foo-1.0.tar.gz"]),
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo/foo.spec?expand=1&rev=7",
                spec,
            );
        let client = source_files_client(&http);
        let err = source_files(&client, "home:alice", "foo").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ValidationFailed);
        assert_eq!(
            err.context,
            "Source:/Patch: entries do not match the committed files of foo in home:alice\nSource: %{name}-%{version}.tar.gz in foo.spec matches no committed file\nfoo-1.0.tar.gz is in the package but referenced by no Source: or Patch: in the spec"
        );
    }

    /// A Source: inside a conditional still names a file the
    /// package must carry: the check has no conditional evaluation,
    /// so the %ifarch-wrapped entry is missing, not skipped.
    #[test]
    fn source_files_flags_a_conditional_source_with_no_file() {
        let spec = "Name: foo\nVersion: 2.0\n%ifarch x86_64\nSource0: foo-2.0.tar.gz\n%endif\n";
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo?expand=1",
                &directory_xml(&["foo.spec"]),
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo/foo.spec?expand=1&rev=7",
                spec,
            );
        let client = source_files_client(&http);
        let err = source_files(&client, "home:alice", "foo").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ValidationFailed);
        assert_eq!(
            err.context,
            "Source:/Patch: entries do not match the committed files of foo in home:alice\nSource: foo-2.0.tar.gz in foo.spec matches no committed file"
        );
    }

    /// A committed file no entry names fails on its own: the missing
    /// list stays empty.
    #[test]
    fn source_files_flags_an_unreferenced_file() {
        let spec = "Name: foo\nVersion: 2.0\nSource0: https://example.com/foo-2.0.tar.gz\n";
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo?expand=1",
                &directory_xml(&["foo.spec", "foo-2.0.tar.gz", "stray.txt"]),
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo/foo.spec?expand=1&rev=7",
                spec,
            );
        let client = source_files_client(&http);
        let err = source_files(&client, "home:alice", "foo").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ValidationFailed);
        assert_eq!(
            err.context,
            "Source:/Patch: entries do not match the committed files of foo in home:alice\nstray.txt is in the package but referenced by no Source: or Patch: in the spec"
        );
    }

    /// A committed file with an invalid name fails even when an
    /// entry references it, and an invalid unreferenced file is
    /// named once as invalid, not again as unreferenced: the
    /// registry's invalid-filename refusal, in the leaf.
    #[test]
    fn source_files_flags_invalid_file_names() {
        let spec = "Name: foo\nVersion: 2.0\nSource0: foo-2.0.tar.gz\nSource1: evil;rm.txt\n";
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo?expand=1",
                &directory_xml(&["foo.spec", "foo-2.0.tar.gz", "evil;rm.txt", "-rf.txt"]),
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo/foo.spec?expand=1&rev=7",
                spec,
            );
        let client = source_files_client(&http);
        let err = source_files(&client, "home:alice", "foo").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ValidationFailed);
        assert_eq!(err.exit_code(), 24);
        assert_eq!(
            err.context,
            "Source:/Patch: entries do not match the committed files of foo in home:alice\n\"evil;rm.txt\" is not a valid package file name\n\"-rf.txt\" is not a valid package file name"
        );
    }

    /// An invalid name refuses even with no spec to cross-check:
    /// the name alone is the problem, so the run fails validation
    /// naming it instead of reading as a no-spec input error.
    #[test]
    fn source_files_flags_invalid_names_without_a_spec() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:alice/foo?expand=1",
            &directory_xml(&["foo-2.0.tar.gz", "bad name.txt"]),
        );
        let client = source_files_client(&http);
        let err = source_files(&client, "home:alice", "foo").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ValidationFailed);
        assert_eq!(err.exit_code(), 24);
        assert!(err.context.contains("\"bad name.txt\""), "{}", err.context);
    }

    /// The build-side files no spec ever names are exempt: the
    /// baselibs config, the check-in hook, the keyring, the rpmlintrc,
    /// the obscpio archive and its obsinfo metadata, the link and
    /// service state, and hidden files.
    #[test]
    fn source_files_exempts_package_infrastructure() {
        let spec = "Name: foo\nVersion: 2.0\nSource0: https://example.com/foo-2.0.tar.gz\n";
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo?expand=1",
                &directory_xml(&[
                    "foo.spec",
                    "foo-2.0.tar.gz",
                    "baselibs.conf",
                    "pre_checkin.sh",
                    "foo.keyring",
                    "foo-rpmlintrc",
                    "build.specials.obscpio",
                    "foo.obsinfo",
                    "gcc.spec.in",
                    "_service",
                    "_multibuild",
                    ".gitignore",
                ]),
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo/foo.spec?expand=1&rev=7",
                spec,
            );
        let client = source_files_client(&http);
        let CommandOutput { payload, .. } = source_files(&client, "home:alice", "foo").unwrap();
        assert_eq!(payload["verdict"], "pass");
        assert_eq!(payload["files"], 12);
    }

    /// The `obs_scm` + buildtime `tar`/`recompress` shape (live:
    /// `openSUSE:Factory/openmoji-fonts`): the `Source:` names the
    /// tarball the build generates from the committed `.obscpio`,
    /// and the `.obsinfo` metadata beside it needs no entry either —
    /// the package passes.
    #[test]
    fn source_files_resolves_a_buildtime_tarball_via_its_obscpio() {
        let spec = "Name: openmoji-fonts\nVersion: 13.1.0+git.1605265744.4a80b536e\n%define fontname openmoji\nSource0: %{fontname}-%{version}.tar.xz\n";
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo?expand=1",
                &directory_xml(&[
                    "openmoji-fonts.spec",
                    "openmoji-fonts.changes",
                    "openmoji-13.1.0+git.1605265744.4a80b536e.obscpio",
                    "openmoji.obsinfo",
                    "_service",
                ]),
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo/openmoji-fonts.spec?expand=1&rev=7",
                spec,
            );
        let client = source_files_client(&http);
        let CommandOutput { payload, .. } = source_files(&client, "home:alice", "foo").unwrap();
        assert_eq!(payload["verdict"], "pass");
        assert_eq!(payload["files"], 5);
        assert_eq!(payload["entries"], 1);
    }

    /// The probe does not look at the entry kind: a `Patch:`
    /// naming a tarball the build generates from the committed
    /// `.obscpio` resolves against the archive like a `Source:`.
    #[test]
    fn source_files_resolves_a_patch_tarball_via_its_obscpio() {
        let spec = "Name: foo\nVersion: 2.0\nSource0: foo-2.0.tar.gz\nPatch0: foo-2.0.tar.xz\n";
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo?expand=1",
                &directory_xml(&[
                    "foo.spec",
                    "foo-2.0.tar.gz",
                    "foo-2.0.obscpio",
                    "foo.obsinfo",
                    "_service",
                ]),
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo/foo.spec?expand=1&rev=7",
                spec,
            );
        let client = source_files_client(&http);
        let CommandOutput { payload, .. } = source_files(&client, "home:alice", "foo").unwrap();
        assert_eq!(payload["verdict"], "pass");
        assert_eq!(payload["files"], 5);
        assert_eq!(payload["entries"], 2);
    }

    /// The shared suffix list covers the short forms too: a
    /// `Source:` naming a `.tar.z` the build generates from the
    /// committed `.obscpio` resolves against the archive.
    #[test]
    fn source_files_resolves_a_short_suffix_tarball_via_its_obscpio() {
        let spec = "Name: foo\nVersion: 2.0\nSource0: foo-%{version}.tar.z\n";
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo?expand=1",
                &directory_xml(&["foo.spec", "foo-2.0.obscpio", "foo.obsinfo", "_service"]),
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo/foo.spec?expand=1&rev=7",
                spec,
            );
        let client = source_files_client(&http);
        let CommandOutput { payload, .. } = source_files(&client, "home:alice", "foo").unwrap();
        assert_eq!(payload["verdict"], "pass");
        assert_eq!(payload["files"], 4);
        assert_eq!(payload["entries"], 1);
    }

    /// The version pin still applies through the archive: an
    /// `.obscpio` carrying another version than the spec names does
    /// not resolve the entry, and the archive itself stays exempt —
    /// only the missing entry is reported.
    #[test]
    fn source_files_flags_a_drifted_buildtime_tarball() {
        let spec = "Name: foo\nVersion: 2.0\nSource0: foo-%{version}.tar.xz\n";
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo?expand=1",
                &directory_xml(&["foo.spec", "foo-1.0.obscpio", "foo.obsinfo", "_service"]),
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo/foo.spec?expand=1&rev=7",
                spec,
            );
        let client = source_files_client(&http);
        let err = source_files(&client, "home:alice", "foo").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ValidationFailed);
        assert_eq!(
            err.context,
            "Source:/Patch: entries do not match the committed files of foo in home:alice\nSource: foo-%{version}.tar.xz in foo.spec matches no committed file"
        );
    }

    /// A package with no spec cannot be checked: the listing alone
    /// carries nothing to cross-check against.
    #[test]
    fn source_files_with_no_spec_is_invalid_input() {
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:alice/foo?expand=1",
            &directory_xml(&["README"]),
        );
        let client = source_files_client(&http);
        let err = source_files(&client, "home:alice", "foo").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert_eq!(err.context, "no .spec file in home:alice/foo");
        // No spec, so no spec read was attempted.
        assert_eq!(http.get_calls().len(), 1);
    }

    /// The spec reads on the authenticated route.
    #[test]
    fn source_files_reads_the_spec_on_the_authenticated_route() {
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo?expand=1",
                &directory_xml(&["foo.spec", "foo-2.0.tar.gz"]),
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo/foo.spec?expand=1&rev=7",
                "Name: foo\nVersion: 2.0\nSource0: https://example.com/foo-2.0.tar.gz\n",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let CommandOutput { payload, .. } = source_files(&client, "home:alice", "foo").unwrap();
        assert_eq!(payload["verdict"], "pass");
        // The listing reads as text, the spec through the byte route.
        assert_eq!(
            http.get_calls(),
            vec![(
                "https://api.opensuse.org/source/home:alice/foo?expand=1".to_string(),
                true
            ),]
        );
        assert_eq!(
            http.get_bytes_calls(),
            vec![(
                "https://api.opensuse.org/source/home:alice/foo/foo.spec?expand=1&rev=7"
                    .to_string(),
                true
            ),]
        );
    }

    #[test]
    fn source_files_clean_text_carries_the_counts() {
        assert_eq!(
            source_files_clean_text("project: p package: foo", 5, 2),
            "project: p package: foo\nOK: clean — 2 Source:/Patch: entries resolve to 5 committed file(s), no mismatches"
        );
    }

    #[test]
    fn source_mismatch_message_renders_both_directions() {
        assert_eq!(
            source_mismatch_message(
                "p",
                "foo",
                &["bad name.txt".to_string()],
                &[MissingSource {
                    spec: "foo.spec".to_string(),
                    kind: "Patch",
                    value: "gone.patch".to_string(),
                }],
                &["stray.txt".to_string()],
            ),
            "Source:/Patch: entries do not match the committed files of foo in p\n\"bad name.txt\" is not a valid package file name\nPatch: gone.patch in foo.spec matches no committed file\nstray.txt is in the package but referenced by no Source: or Patch: in the spec"
        );
    }

    /// A listing with no revision reads the spec latest: the pin only
    /// guards the listing-to-read race, and an unpinnable listing
    /// never fails the check.
    #[test]
    fn source_files_without_a_listing_revision_reads_latest() {
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo?expand=1",
                "<directory name=\"foo\"><entry md5=\"0d62ceea6020d75154078a20d8c9f9ba\" mtime=\"1282047302\" name=\"foo.spec\" size=\"23\" /><entry md5=\"0d62ceea6020d75154078a20d8c9f9ba\" mtime=\"1282047302\" name=\"foo-2.0.tar.gz\" size=\"23\" /></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo/foo.spec?expand=1",
                "Name: foo\nVersion: 2.0\nSource0: https://example.com/foo-2.0.tar.gz\n",
            );
        let client = source_files_client(&http);
        let CommandOutput { payload, .. } = source_files(&client, "home:alice", "foo").unwrap();
        assert_eq!(payload["verdict"], "pass");
        // The listing reads as text, the spec through the byte route.
        assert_eq!(
            http.get_calls(),
            vec![(
                "https://api.opensuse.org/source/home:alice/foo?expand=1".to_string(),
                true
            ),]
        );
        assert_eq!(
            http.get_bytes_calls(),
            vec![(
                "https://api.opensuse.org/source/home:alice/foo/foo.spec?expand=1".to_string(),
                true
            ),]
        );
    }

    #[test]
    fn expanded_rev_pin_pins_numbers_and_md5s_only() {
        assert_eq!(expanded_rev_pin(Some("7")), Some(RevisionSpec::Rev(7)));
        assert_eq!(
            expanded_rev_pin(Some("dddddddddddddddddddddddddddddddd")),
            Some(RevisionSpec::Md5(
                "dddddddddddddddddddddddddddddddd".to_string()
            ))
        );
        // A git SHA, an unparsable value, or no revision: latest.
        assert_eq!(expanded_rev_pin(Some(&"a".repeat(40))), None);
        assert_eq!(expanded_rev_pin(Some("not-a-revision")), None);
        assert_eq!(expanded_rev_pin(None), None);
    }
}
