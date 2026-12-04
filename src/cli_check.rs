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
//! committed source file must be referenced by an entry. `Source:`
//! values are usually bare filenames, sometimes URLs — only the
//! basename is matched — and `%{name}`/`%{version}` pin to the spec's
//! own tags, so a Source: naming one version while another is
//! committed fails instead of passing on the glob. Other macros stay
//! wildcards, as in changelog validation's FilesReferencedInSpec rule, which this leaf
//! mirrors for the committed package. The package itself (`.spec`, `.changes`), OBS state
//! (`_`-prefixed files), hidden files, and the build-side files no
//! spec ever names (`baselibs.conf`, `pre_checkin.sh`, `*.keyring`,
//! `*-rpmlintrc`) need no entry. Links are expanded, so a linked
//! package is checked against the files the build sees. Service and
//! backend outputs (`.obscpio` archives — the `obs_scm` intermediate
//! and the backend's `build.specials` dotfile pack — and the `.obsinfo`
//! metadata `obs_scm` writes beside the archive) and spec templates
//! (`.spec.in`, consumed by check-in-time generation) are exempt too:
//! the archives are regenerated on every run, no spec can name the
//! metadata file, and a spec cannot meaningfully name the template it
//! was generated from. A `Source:` naming the tarball the buildtime
//! `tar`/`recompress` services generate from a committed `.obscpio`
//! resolves against that archive: the tarball is generated during
//! the build and never committed, so the entry's stem is matched
//! against the archive's stem instead of a committed file.

use crate::auth::EnvObsAuth;
use crate::changelog::spec::{parse_spec, source_value_matches_expanded};
use crate::cli_remote::obs_endpoint;
use crate::debug::Debug;
use crate::download::contained_dest;
use crate::error::{ErrorKind, GeectlError};
use crate::http::{Timeout, UreqClient};
use crate::local_build::TARBALL_SUFFIXES;
use crate::obs::ObsClient;
use crate::obs::RevisionSpec;
use crate::rpm::{
    count_shared_paths, find_install_conflicts, read_rpm, render_conflict, InstallConflict, RpmFile,
};
use clap::Subcommand;
use serde_json::{json, Value};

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
    /// referenced by an entry. A mismatch fails the run (exit 24);
    /// clean exits 0 with `verdict: "pass"`. Links are expanded, so a
    /// linked package is checked against the files the build sees.
    SourceFiles {
        /// The project the package is in.
        project: String,
        /// The package to check.
        package: String,
    },
}

/// Run a `check` command, returning the JSON payload and its text
/// rendering. The group has no mutations, so `live` is ignored:
/// the reads are the whole command.
///
/// Credentials resolve once (see `auth::resolve_for_call`); the
/// read uses them — listing and downloading built binaries require
/// build credentials, and the library fails closed without them.
pub fn run_check(
    debug: &Debug,
    command: CheckCommand,
    _live: bool,
    instance: Option<&str>,
) -> Result<(Value, String), GeectlError> {
    let http = UreqClient::new(Timeout::default())?.with_debug(debug.clone());
    let (base, instances) = obs_endpoint(instance)?;
    let credentials = EnvObsAuth::credentials_for_call(&base, instance, &instances)?;
    let client =
        ObsClient::with_base_and_credentials(&http, &base, credentials)?.with_debug(debug.clone());
    match command {
        CheckCommand::InstallConflicts {
            project,
            package,
            other_package,
            repository,
            arch,
        } => install_conflicts(
            &client,
            &project,
            &package,
            &other_package,
            &repository,
            &arch,
        ),
        CheckCommand::SourceFiles { project, package } => source_files(&client, &project, &package),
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

/// Compare the built file lists of two packages: download each
/// side's RPMs, parse their file lists, and join them.
fn install_conflicts(
    client: &ObsClient,
    project: &str,
    package: &str,
    other_package: &str,
    repository: &str,
    arch: &str,
) -> Result<(Value, String), GeectlError> {
    // The same package on both sides always conflicts by design,
    // so it is rejected before any download.
    if package == other_package {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!("package and other-package are the same package ({package})"),
        ));
    }
    let header = check_header(project, package, other_package, repository, arch);
    let temp = tempfile::tempdir().map_err(|e| {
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
        Ok((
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

/// One `Source:`/`Patch:` entry of one spec: the spec file, the
/// tag, the value as written, and the spec's own `Name:`/`Version:`
/// for pinning the value's macros.
#[derive(Debug, Clone, PartialEq, Eq)]
struct SourceEntry {
    spec: String,
    kind: &'static str,
    value: String,
    name: Option<String>,
    version: Option<String>,
}

/// A `Source:`/`Patch:` entry with no committed file behind it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct MissingSource {
    spec: String,
    kind: &'static str,
    value: String,
}

/// Whether a committed file needs no `Source:`/`Patch:` line:
/// the exempt set the module doc lists. Everything else
/// unreferenced is a stray file.
fn needs_no_source_line(file: &str) -> bool {
    file.ends_with(".spec")
        || file.ends_with(".changes")
        || file.starts_with('_')
        || file.starts_with('.')
        || file == "baselibs.conf"
        || file == "pre_checkin.sh"
        || file.ends_with(".keyring")
        || file.ends_with("-rpmlintrc")
        || file.ends_with(".obscpio")
        || file.ends_with(".obsinfo")
        || file.ends_with(".spec.in")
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
/// `Source:`/`Patch:` entry with no committed file and per committed
/// file with no entry.
fn source_mismatch_message(
    project: &str,
    package: &str,
    missing: &[MissingSource],
    unreferenced: &[String],
) -> String {
    let mut text = format!(
        "Source:/Patch: entries do not match the committed files of {package} in {project}"
    );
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

/// Whether a `Source:`/`Patch:` entry resolves to a committed
/// `.obscpio` archive instead of a committed file: with `obs_scm` in
/// `disabled` mode plus `tar`/`recompress` in `buildtime` mode, the
/// tarball the entry names is generated from the committed archive
/// during the build and never committed (OBS user guide §16.1.1), so
/// the entry's stem is matched against the archive's stem under the
/// same macro rules — the version pin still applies, so a drifted
/// archive does not resolve. The generated tarball carries one of
/// the shared [`TARBALL_SUFFIXES`], so every suffix a buildtime
/// service can produce resolves.
fn resolves_via_obscpio(
    value: &str,
    name: Option<&str>,
    version: Option<&str>,
    files: &[String],
) -> bool {
    let base = value.rsplit('/').next().unwrap_or(value);
    let Some(suffix) = TARBALL_SUFFIXES
        .iter()
        .find(|suffix| base.ends_with(*suffix))
    else {
        return false;
    };
    let stem = &base[..base.len() - suffix.len()];
    let probe = format!("{stem}.obscpio");
    files
        .iter()
        .filter(|file| file.ends_with(".obscpio"))
        .any(|file| source_value_matches_expanded(&probe, file, name, version))
}

/// Cross-check a package's spec `Source:`/`Patch:` entries against
/// the files actually committed, in both directions. Every `.spec`
/// file in the listing is checked; the entry counts carry every
/// spec's entries, so a second spec's stray file is still flagged.
fn source_files(
    client: &ObsClient,
    project: &str,
    package: &str,
) -> Result<(Value, String), GeectlError> {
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
    let spec_names: Vec<String> = files
        .iter()
        .filter(|name| name.ends_with(".spec"))
        .cloned()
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
        if needs_no_source_line(file) {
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
    if missing.is_empty() && unreferenced.is_empty() {
        Ok((
            source_files_clean_payload(project, package, &spec_names, files.len(), entries.len()),
            source_files_clean_text(&header, files.len(), entries.len()),
        ))
    } else {
        Err(GeectlError::new(
            ErrorKind::ValidationFailed,
            source_mismatch_message(project, package, &missing, &unreferenced),
        ))
    }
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
    let rpms: Vec<&str> = files
        .iter()
        .map(|file| file.name.as_str())
        .filter(|name| name.ends_with(".rpm") && !name.ends_with(".src.rpm"))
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
    for name in &rpms {
        dests.push(contained_dest(&side_dir, &side_canonical, name)?);
    }
    let mut names = Vec::with_capacity(rpms.len());
    let mut entries = Vec::new();
    for (name, dest) in rpms.iter().zip(dests.iter()) {
        // The download streams to disk instead of buffering: a
        // single RPM can pass the transport's 100 MiB body cap, and
        // the scratch directory is removed on drop, partial
        // downloads included.
        client.download_binary_to_file(project, package, repository, arch, name, dest)?;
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
    use crate::obs::test_support::{basic_credentials, FakeHttp};
    use crate::obs::ObsClient;
    use crate::rpm::build_rpm_with_flags;
    use crate::rpm::RpmFile;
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
        assert!(check_command()
            .try_get_matches_from([
                "check",
                "install-conflicts",
                "openSUSE:Factory",
                "foo",
                "bar",
                "standard",
            ])
            .is_err());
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
            clean_text("project: p package: a other-package: b repository: r arch: x", 3),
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
                "<binarylist><binary filename=\"foo-1.0-1.x86_64.rpm\" size=\"10\" mtime=\"1\"/><binary filename=\"foo-1.0-1.src.rpm\" size=\"10\" mtime=\"1\"/><binary filename=\"foo-1.0-1.noarch.rpm\" size=\"10\" mtime=\"1\"/><binary filename=\"_buildenv\" size=\"10\" mtime=\"1\"/></binarylist>",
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
                "<binarylist><binary filename=\"foo-1.0-1.x86_64.rpm\" size=\"10\" mtime=\"1\"/></binarylist>",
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
    fn binary_list(names: &[&str]) -> String {
        let mut xml = String::from("<binarylist>");
        for name in names {
            xml.push_str(&format!(
                "<binary filename=\"{name}\" size=\"10\" mtime=\"1\"/>"
            ));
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
        let (payload, text) =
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
        assert!(check_command()
            .try_get_matches_from(["check", "source-files", "openSUSE:Factory"])
            .is_err());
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
        let (payload, rendered) = source_files(&client, "home:alice", "foo").unwrap();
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
        assert_eq!(
            http.get_calls(),
            vec![
                (
                    "https://api.opensuse.org/source/home:alice/foo?expand=1".to_string(),
                    true
                ),
                (
                    "https://api.opensuse.org/source/home:alice/foo/foo.spec?expand=1&rev=7"
                        .to_string(),
                    true
                ),
            ]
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
                    "_link",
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
        let (payload, _) = source_files(&client, "home:alice", "foo").unwrap();
        assert_eq!(payload["verdict"], "pass");
        assert_eq!(payload["files"], 13);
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
        let (payload, _) = source_files(&client, "home:alice", "foo").unwrap();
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
        let (payload, _) = source_files(&client, "home:alice", "foo").unwrap();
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
                &directory_xml(&["foo.spec", "foo-2.0.obscpio", "foo.obsinfo"]),
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo/foo.spec?expand=1&rev=7",
                spec,
            );
        let client = source_files_client(&http);
        let (payload, _) = source_files(&client, "home:alice", "foo").unwrap();
        assert_eq!(payload["verdict"], "pass");
        assert_eq!(payload["files"], 3);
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
                &directory_xml(&["foo.spec", "foo-1.0.obscpio", "foo.obsinfo"]),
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
            &directory_xml(&["_link"]),
        );
        let client = source_files_client(&http);
        let err = source_files(&client, "home:alice", "foo").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert_eq!(err.context, "no .spec file in home:alice/foo");
        // No spec, so no spec read was attempted.
        assert_eq!(http.get_calls().len(), 1);
    }

    /// Without credentials the spec reads on the public route: a
    /// public package stays checkable with no login.
    #[test]
    fn source_files_without_credentials_reads_the_spec_publicly() {
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo?expand=1",
                &directory_xml(&["foo.spec", "foo-2.0.tar.gz"]),
            )
            .with_get(
                "https://api.opensuse.org/public/source/home:alice/foo/foo.spec?expand=1&rev=7",
                "Name: foo\nVersion: 2.0\nSource0: https://example.com/foo-2.0.tar.gz\n",
            );
        let client = ObsClient::new(&http);
        let (payload, _) = source_files(&client, "home:alice", "foo").unwrap();
        assert_eq!(payload["verdict"], "pass");
        assert_eq!(
            http.get_calls(),
            vec![
                (
                    "https://api.opensuse.org/source/home:alice/foo?expand=1".to_string(),
                    false
                ),
                (
                    "https://api.opensuse.org/public/source/home:alice/foo/foo.spec?expand=1&rev=7"
                        .to_string(),
                    false
                ),
            ]
        );
    }

    #[test]
    fn needs_no_source_line_exempts_infrastructure_only() {
        for exempt in [
            "foo.spec",
            "foo.changes",
            "_link",
            "_service",
            "_service:download_files:foo.tar.gz",
            "_constraints",
            "_multibuild",
            ".gitignore",
            "baselibs.conf",
            "pre_checkin.sh",
            "foo.keyring",
            "foo-rpmlintrc",
            "build.specials.obscpio",
            "foo-1.0.obscpio",
            "foo.obsinfo",
            "openmoji.obsinfo",
            "gcc.spec.in",
        ] {
            assert!(needs_no_source_line(exempt), "{exempt}");
        }
        for needed in ["foo-2.0.tar.gz", "fix-crash.patch", "stray.txt", "README"] {
            assert!(!needs_no_source_line(needed), "{needed}");
        }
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
                &[MissingSource {
                    spec: "foo.spec".to_string(),
                    kind: "Patch",
                    value: "gone.patch".to_string(),
                }],
                &["stray.txt".to_string()],
            ),
            "Source:/Patch: entries do not match the committed files of foo in p\nPatch: gone.patch in foo.spec matches no committed file\nstray.txt is in the package but referenced by no Source: or Patch: in the spec"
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
        let (payload, _) = source_files(&client, "home:alice", "foo").unwrap();
        assert_eq!(payload["verdict"], "pass");
        assert_eq!(
            http.get_calls(),
            vec![
                (
                    "https://api.opensuse.org/source/home:alice/foo?expand=1".to_string(),
                    true
                ),
                (
                    "https://api.opensuse.org/source/home:alice/foo/foo.spec?expand=1".to_string(),
                    true
                ),
            ]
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
