//! Pre-submit checks over built packages: the install-conflict
//! file-list diff.
//!
//! `check install-conflicts` downloads the built RPMs of two
//! packages in one project, repository and architecture, and joins
//! their sorted file lists the way Factory installcheck does: a
//! shared path conflicts unless both sides ship it as the same
//! directory, the same symlink, or the same ghost — two regular
//! files with identical mode and flags still conflict, because no
//! checksums are compared. A path only one side ships is not a
//! conflict.
//!
//! The check is a pre-check only: Factory installcheck already does
//! this server-side when the packages land, so this leaf answers
//! the question before the submission, not instead of it. It
//! replaces the manual `download-binary` + `rpm -qp` + `join`
//! recipe in the skill's `shlib-alternatives.md`.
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

use crate::auth::EnvObsAuth;
use crate::cli_remote::obs_endpoint;
use crate::debug::Debug;
use crate::download::contained_dest;
use crate::error::{ErrorKind, GeectlError};
use crate::http::{Timeout, UreqClient};
use crate::obs::ObsClient;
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
        // is one RPM, not every RPM of both sides (#744). A delete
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
    /// RPM, not every RPM of both sides (#744).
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
}
