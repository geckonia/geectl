use super::{detect_base_build, format_release, manifest, release_value_range};
use crate::changelog::changes::{parse_header, separator_line};
use crate::changelog::generate::{message_bullets, now_header, prepend_entry};
use crate::config::Config;
use crate::debug::{Debug, flatten_one_line};
use crate::error::{ErrorKind, GeectlError};
use crate::local_build::LocalBuild;
use crate::obs::{
    DevelGuardBypass, DirectoryListing, DryRun, ExpandedPin, LinkOptions, ObsClient, Repository,
    RevisionSpec, VerdictOutcome, VerdictScope,
};
use crate::validators::ValidatorRegistry;
use crate::working_copy::{self, ServiceSkips};
use crate::xml::XmlDoc;
use std::io::Read;
use std::path::Path;

use super::ReleasedBuild;

/// Inputs for building one patch against a pinned maintenance release.
pub struct CreatePtf<'a> {
    pub source: ReleasedBuild<'a>,
    pub revision: &'a RevisionSpec,
    pub bug: &'a str,
    pub base_build: Option<&'a str>,
    pub seq: u32,
    pub patch: &'a Path,
    pub message: &'a str,
    pub author: &'a str,
    pub wait_secs: u64,
}

/// The PTF coordinates, pinned input, and verdict when started.
pub struct CreatedPtf {
    pub project: String,
    pub revision: String,
    pub release: String,
    pub verdict: Option<VerdictOutcome>,
}

/// Prepare, verify, and upload the PTF. An existing target is reused only
/// when its link and effective sources agree with this request.
pub fn create(
    client: &ObsClient,
    opts: &CreatePtf<'_>,
    config: &Config,
    debug: &Debug,
    mode: &DryRun,
) -> Result<CreatedPtf, GeectlError> {
    format_release(opts.bug, opts.base_build.unwrap_or("0"), opts.seq)?;
    let project = format!("PTF:{}", opts.bug);
    if opts.source.project == project || matches!(opts.revision, RevisionSpec::Sha(_)) {
        return Err(invalid(
            "PTF source must be a different OBS project and a pinned OBS revision",
        ));
    }
    let package = opts.source.package;
    if !client
        .project_meta(opts.source.project)?
        .repositories
        .iter()
        .any(|repo| {
            repo.name == opts.source.repository
                && repo.arch.iter().any(|arch| arch == opts.source.arch)
        })
    {
        return Err(invalid(
            "the released repository does not build the requested architecture",
        ));
    }
    let patch = read_patch(opts.patch)?;
    let patch_name = opts
        .patch
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default();
    let mut bullets = message_bullets(opts.message);
    if bullets.is_empty() || opts.author.chars().any(char::is_control) {
        return Err(invalid(
            "PTF needs a changelog message and a single-line author",
        ));
    }
    if !opts.message.contains(patch_name) {
        bullets.extend(message_bullets(&format!("Add {patch_name}.")));
    }
    let requested = opts.revision.to_string();
    let raw =
        client.authed_directory_listing(opts.source.project, package, &[("rev", &requested)])?;
    let pin = raw
        .srcmd5
        .as_deref()
        .filter(|_| raw.link_error.is_none())
        .map(str::to_ascii_lowercase)
        .ok_or_else(|| invalid("OBS did not resolve the pinned PTF source"))?;
    let pin = pin.as_str();
    if matches!(opts.revision, RevisionSpec::Md5(_)) && requested != pin {
        return Err(invalid(
            "OBS returned a different source digest than requested",
        ));
    }
    let pin_rev = RevisionSpec::parse(pin)?;
    // The pin is the raw revision the unexpanded listing
    // reported: the expanded listing binds to it as its
    // unexpanded revision, on the link or service binding
    // evidence, before any manifest is built from it.
    let source = client.list_files_expanded_pinned(
        opts.source.project,
        package,
        ExpandedPin::Unexpanded(pin),
    )?;
    if source.srcmd5.is_none() {
        return Err(invalid("the pinned PTF source could not be expanded"));
    }
    if raw.link_present || raw.entries.iter().any(|entry| entry.name == "_link") {
        let link = client.expand_link(opts.source.project, package, Some(&pin_rev))?;
        if link.levels.len() < 2 || link.levels.iter().any(|level| level.rev.is_none()) {
            return Err(invalid("the pinned PTF source contains a moving link"));
        }
    }
    let source_files = manifest(&source)?;
    if source_files.contains_key(patch_name) {
        return Err(invalid(
            "a file with the patch name already exists in the pinned source",
        ));
    }
    let spec_name = single_file(&source, ".spec")?;
    let changes_name = single_file(&source, ".changes")?;
    let base_build = match opts.base_build {
        Some(value) => value.to_owned(),
        None => detect_base_build(client, &opts.source, &source_files)?.to_string(),
    };
    let release = format_release(opts.bug, &base_build, opts.seq)?;
    let read =
        |file| client.cat_expanded(opts.source.project, package, file, Some(pin_rev.clone()));
    let spec = read(spec_name)?;
    let prepared_spec = patch_spec(&spec, patch_name, &release)?;
    let old_changes = read(changes_name)?;
    let header = now_header(opts.author);
    if !header.author_is_full_form() {
        return Err(invalid("PTF author must be in 'Name <email>' form"));
    }
    let header = header
        .render()
        .ok_or_else(|| invalid("cannot render PTF changelog header"))?;
    let entry = format!(
        "{}\n{}\n\n{}\n\n",
        separator_line(),
        header,
        bullets.join("\n")
    );
    let prepared_changes =
        prepend_entry(old_changes.as_bytes(), &entry).map_err(|why| invalid(&why))?;
    let mut report = CreatedPtf {
        project: project.clone(),
        revision: pin.to_owned(),
        release,
        verdict: None,
    };
    let repository = Repository {
        name: "standard".into(),
        arch: vec![opts.source.arch.into()],
        paths: vec![(opts.source.project.into(), opts.source.repository.into())],
        rebuild: None,
        block: None,
        linkedbuild: None,
        downloads: Vec::new(),
        release_targets: Vec::new(),
        hostsystem: Vec::new(),
    };
    if !mode.allow(&format!(
        "create or verify {project}/{package} with repository standard"
    )) {
        for action in [
            format!("link {} at {pin} with cicount=copy", opts.source.project),
            format!("checkout {project}/{package}"),
            format!("set Release in {spec_name} to {}", report.release),
            format!("add {patch_name} and update {changes_name}"),
            "run precommit and upload".into(),
            "judge the OBS build".into(),
        ] {
            mode.note(&format!("would: {}", flatten_one_line(&action)));
        }
        return Ok(report);
    }

    let run = || -> Result<VerdictOutcome, GeectlError> {
        ensure_project(client, &project, &repository, mode)
            .map_err(|err| at_step(err, "prepare PTF project and repository"))?;
        ensure_link(client, &project, &opts.source, pin, mode)
            .map_err(|err| at_step(err, "prepare PTF package and source link"))?;
        if client.package_meta(&project, package)?.scmsync.is_some() {
            return Err(invalid("existing PTF package is managed in git"));
        }
        let scratch_parent = crate::env::temp_dir();
        let scratch = tempfile::tempdir_in(&scratch_parent)
            .map_err(|err| super::spec_io("create temporary checkout in", &scratch_parent, err))?;
        let mut checkout =
            working_copy::checkout(client, &project, package, None, scratch.path(), None, mode)
                .map_err(|err| at_step(err, "check out the PTF package"))?
                .ok_or_else(|| invalid("PTF checkout produced no working copy"))?;
        // The target can lose its revision between ensure_link
        // and checkout: the fresh scratch tree is then an empty
        // checkout with no _link to read. Refuse on the empty
        // base before the manifest and _link reads turn it into
        // an I/O error.
        if checkout.base.is_obs_empty() {
            return Err(invalid(&format!(
                "PTF target {project}/{package} lost its revision after link preparation; check the target"
            )));
        }
        let target_files = working_copy::obs_base_manifest(&checkout)?;
        let checkout_link = checkout.root.join("_link");
        let link = std::fs::read_to_string(&checkout_link)
            .map_err(|err| super::spec_io("read", &checkout_link, err))?;
        check_link(&link, &opts.source, pin)?;
        let spec_path = checkout.root.join(spec_name);
        let changes_path = checkout.root.join(changes_name);
        let patch_path = checkout.root.join(patch_name);
        if target_files == source_files {
            write(&spec_path, prepared_spec.as_bytes())?;
            write(&changes_path, prepared_changes.content.as_bytes())?;
            write(&patch_path, &patch)?;
            let validators = ValidatorRegistry::new();
            LocalBuild::from_config(Some(client), config)?
                .with_debug(debug.clone())
                .with_validators(Some(&validators))
                .precommit(&checkout.root, Some(&project), 300, false)
                .map_err(|err| at_step(err, "run PTF precommit before upload"))?;
            verify_prepared_files(
                &spec_path,
                &changes_path,
                &patch_path,
                &prepared_spec,
                &prepared_changes.content,
                &patch,
            )?;
            let changed = [
                spec_name.to_owned(),
                changes_name.to_owned(),
                patch_name.to_owned(),
            ];
            if let Some(extra) = working_copy::status(&checkout)?
                .into_iter()
                .find(|entry| !changed.contains(&entry.path))
            {
                return Err(invalid(&format!(
                    "precommit changed an unrelated file: {}",
                    flatten_one_line(&extra.path)
                )));
            }
            working_copy::add(&checkout, &changed, mode)?;
            working_copy::commit(
                &mut checkout,
                Some(client),
                &client.base,
                config,
                opts.message,
                ServiceSkips {
                    local: true,
                    server: false,
                },
                false,
                false,
                None,
                mode,
                DevelGuardBypass::Enforce,
            )
            .map_err(|err| at_step(err, "commit and upload PTF sources"))?;
        } else {
            let mut unmodified = target_files;
            for name in [spec_name, changes_name, patch_name] {
                unmodified.remove(name);
            }
            let mut original = source_files.clone();
            original.remove(spec_name);
            original.remove(changes_name);
            let existing_changes = std::fs::read_to_string(&changes_path)
                .map_err(|err| super::spec_io("read", &changes_path, err))?;
            let existing_spec =
                std::fs::read(&spec_path).map_err(|err| super::spec_io("read", &spec_path, err))?;
            let existing_patch = std::fs::read(&patch_path)
                .map_err(|err| super::spec_io("read", &patch_path, err))?;
            // Timestamps differ across retries; the author, entry body, and
            // complete previous changelog must still match.
            if unmodified != original
                || !same_changelog(&existing_changes, &prepared_changes.content)
                || existing_spec != prepared_spec.as_bytes()
                || existing_patch != patch.as_slice()
            {
                return Err(invalid(
                    "existing PTF sources differ from the requested patch; refusing to overwrite them",
                ));
            }
        }
        let verdict = client
            .build_verdict(
                &project,
                package,
                &VerdictScope {
                    repo: Some(repository.name.clone()),
                    arch: Some(opts.source.arch.into()),
                    require_all: true,
                    ..VerdictScope::default()
                },
                opts.wait_secs,
                false,
            )
            .map_err(|err| at_step(err, "judge the uploaded PTF build"))?;
        // Read after the upload: the committed base, never the
        // empty base refused above.
        let (_, expected) = checkout
            .base
            .as_obs()
            .ok_or_else(|| invalid("PTF target is not an OBS working copy"))?;
        let current = client.authed_directory_listing(&project, package, &[])?;
        if !current
            .srcmd5
            .as_deref()
            .is_some_and(|actual| actual.eq_ignore_ascii_case(expected))
        {
            return Err(invalid("PTF sources changed while judging the build"));
        }
        Ok(verdict)
    };
    report.verdict = Some(run().map_err(|err| {
        err.with_remediation(format!(
            "check {project}/{package} for completed steps; retry with the same source pin, patch and message"
        ))
    })?);
    Ok(report)
}

fn ensure_project(
    client: &ObsClient,
    project: &str,
    repository: &Repository,
    mode: &DryRun,
) -> Result<(), GeectlError> {
    let current = match client.project_meta(project) {
        Ok(meta) if meta.scmsync.is_none() => meta.repositories,
        Ok(_) => return Err(invalid("existing PTF project is managed in git")),
        Err(err) if err.status() == Some(404) => {
            client.create_project(project, project, "Program Temporary Fix", mode)?;
            Vec::new()
        }
        Err(err) => return Err(err),
    };
    match current.iter().find(|repo| repo.name == repository.name) {
        Some(repo) if repo == repository => Ok(()),
        Some(_) => Err(invalid(
            "existing PTF build repository has a different definition",
        )),
        None => client
            .add_repository(project, repository, false, mode)
            .map(|_| ()),
    }
}

fn ensure_link(
    client: &ObsClient,
    project: &str,
    source: &ReleasedBuild<'_>,
    pin: &str,
    mode: &DryRun,
) -> Result<(), GeectlError> {
    let package = source.package;
    match client.authed_cat(project, package, "_link") {
        Ok(xml) => check_link(&xml, source, pin),
        Err(err) if err.status() == Some(404) => {
            match client.authed_directory_listing(project, package, &[]) {
                Ok(listing) if listing.entries.is_empty() => {}
                Ok(_) => {
                    return Err(invalid(
                        "existing PTF package contains files without the requested link",
                    ));
                }
                Err(err) if err.status() == Some(404) => {}
                Err(err) => return Err(err),
            }
            client.link_package(
                source.project,
                package,
                project,
                package,
                &LinkOptions {
                    revision: Some(pin.into()),
                    cicount: Some("copy".into()),
                    ..LinkOptions::default()
                },
                mode,
                DevelGuardBypass::Enforce,
            )
        }
        Err(err) => Err(err),
    }
}

fn check_link(xml: &str, source: &ReleasedBuild<'_>, pin: &str) -> Result<(), GeectlError> {
    let expected = format!(
        "<link project=\"{}\" package=\"{}\" rev=\"{}\" cicount=\"copy\"/>",
        crate::xml::xml_escape(source.project),
        crate::xml::xml_escape(source.package),
        pin,
    );
    if XmlDoc::parse(xml)? == XmlDoc::parse(&expected)? {
        Ok(())
    } else {
        Err(invalid(
            "existing PTF link does not match the requested source and pin",
        ))
    }
}

fn single_file<'a>(listing: &'a DirectoryListing, extension: &str) -> Result<&'a str, GeectlError> {
    let mut names = listing
        .entries
        .iter()
        .filter(|file| file.name.ends_with(extension));
    match (names.next(), names.next()) {
        (Some(file), None) => Ok(&file.name),
        _ => Err(invalid(&format!(
            "expected one {extension} file in the pinned source"
        ))),
    }
}

fn read_patch(path: &Path) -> Result<Vec<u8>, GeectlError> {
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default();
    if !name.ends_with(".patch")
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._+-".contains(&byte))
    {
        return Err(invalid("PTF patch needs a plain .patch filename"));
    }
    let metadata =
        std::fs::symlink_metadata(path).map_err(|err| super::spec_io("inspect", path, err))?;
    if !metadata.is_file() {
        return Err(invalid("PTF patch must be a regular file"));
    }
    let file = std::fs::File::open(path).map_err(|err| super::spec_io("open", path, err))?;
    let mut bytes = Vec::new();
    let limit = crate::http::MAX_BODY_BYTES;
    file.take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|err| super::spec_io("read", path, err))?;
    let has_file_pair = bytes
        .split(|&byte| byte == b'\n')
        .zip(bytes.split(|&byte| byte == b'\n').skip(1))
        .any(|(old, new)| old.starts_with(b"--- ") && new.starts_with(b"+++ "));
    let has_hunk = bytes
        .split(|&byte| byte == b'\n')
        .any(|line| line.starts_with(b"@@ "));
    if bytes.len() > limit || !has_file_pair || !has_hunk {
        return Err(invalid(
            "PTF patch must be a unified diff within the transport size limit",
        ));
    }
    Ok(bytes)
}

fn patch_spec(spec: &str, name: &str, release: &str) -> Result<String, GeectlError> {
    let range = release_value_range(spec.as_bytes())?;
    let mut max_patch = 0u32;
    let mut prep = false;
    let mut in_preamble = true;
    let mut autosetup = false;
    let mut insertion = None;
    if spec.contains('\u{fffd}') {
        return Err(invalid("cannot place a PTF patch in a non-UTF-8 spec"));
    }
    // The shared preamble scan classifies every line (continuation
    // and macro nesting, literal directive, conditional depth);
    // the policy below is patch placement's own. Inactive
    // (`%if 0`) lines still count here, unlike the Release scan:
    // a dead Patch tag reserves its number and a dead section or
    // `%autosetup` refuses, so placement never trusts a branch
    // the scanner cannot prove rpm takes. Directive case is
    // judged as rpm and the spec model judge it: sections
    // (`%package`, `%prep`, `%patchlist`) case-insensitively,
    // the parser directive `%include` and the relied-on
    // `%autosetup` exact-case, so `%Include` refuses nothing
    // and `%AutoSetup` applies nothing. The `%prep` /
    // `%autosetup` the patch relies on must still be the
    // exact token, with no macro suffix to expand into
    // arguments that skip the patch.
    for scanned in super::PreambleScanner::new(spec.as_bytes()) {
        let line = std::str::from_utf8(scanned.line).unwrap_or_default();
        let trimmed = line.trim_ascii();
        // Until an exact `%autosetup` proves the patch applies,
        // a comment ending in a backslash may swallow the next
        // boundary or tag: refuse rather than guess which
        // reading rpm takes.
        if scanned.comment_continuation && !autosetup {
            return Err(invalid(
                "a comment ending in a backslash makes patch placement ambiguous",
            ));
        }
        if scanned.skipped || trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let directive = scanned.directive;
        let conditional_depth = scanned.conditional_depth;
        if directive == b"%include" || directive.eq_ignore_ascii_case(b"%patchlist") {
            return Err(invalid(
                "cannot place a PTF patch in a spec with %include or %patchlist",
            ));
        }
        let section = super::is_spec_section(directive);
        if section && insertion.is_none() {
            if conditional_depth != 0 || range.end > scanned.start {
                return Err(invalid(
                    "the spec has no unconditional patch declaration boundary",
                ));
            }
            insertion = Some(scanned.start);
        }
        if directive.eq_ignore_ascii_case(b"%prep") {
            if scanned.truncated
                || !scanned.raw_directive.eq_ignore_ascii_case(b"%prep")
                || prep
                || autosetup
                || conditional_depth != 0
            {
                return Err(invalid(
                    "conditional or multiple %prep sections make patch placement ambiguous",
                ));
            }
            prep = true;
            in_preamble = false;
        } else if section {
            if prep && !autosetup {
                return Err(invalid("no unconditional %autosetup applies the PTF patch"));
            }
            prep = false;
            in_preamble = directive.eq_ignore_ascii_case(b"%package");
        } else if prep {
            if directive != b"%autosetup"
                || scanned.truncated
                || scanned.raw_directive != b"%autosetup"
                || autosetup
                || conditional_depth != 0
                || line
                    .split_ascii_whitespace()
                    .skip(1)
                    .any(|word| !matches!(word, "-p0" | "-p1" | "-q"))
            {
                return Err(invalid(
                    "PTF patch requires a simple %autosetup prep without manual patch commands",
                ));
            }
            autosetup = true;
        } else if in_preamble && let Some((key, value)) = line.split_once(':') {
            let key = key.trim().to_ascii_lowercase();
            if let Some(number) = key.strip_prefix("patch") {
                if value.trim() == name {
                    return Err(invalid("the spec already names the PTF patch file"));
                }
                let number = if number.is_empty() {
                    0
                } else {
                    number
                        .parse::<u32>()
                        .map_err(|_| invalid("cannot assign a PTF patch number"))?
                };
                max_patch = max_patch.max(number);
            }
        }
    }
    if !autosetup {
        return Err(invalid("no unconditional %autosetup applies the PTF patch"));
    }
    let patch = max_patch
        .checked_add(1)
        .ok_or_else(|| invalid("no unused PTF patch number"))?;
    let insertion =
        insertion.ok_or_else(|| invalid("the spec has no patch declaration boundary"))?;
    let ending = if spec.contains("\r\n") { "\r\n" } else { "\n" };
    Ok(format!(
        "{}{release}{}Patch{patch}: {name}{ending}{}",
        &spec[..range.start],
        &spec[range.end..insertion],
        &spec[insertion..]
    ))
}

fn same_changelog(current: &str, prepared: &str) -> bool {
    let header = |text: &str| text.lines().nth(1).and_then(parse_header);
    current.lines().next() == prepared.lines().next()
        && header(current).is_some_and(|current| {
            header(prepared).is_some_and(|prepared| current.author == prepared.author)
        })
        && current.lines().skip(2).eq(prepared.lines().skip(2))
}

fn verify_prepared_files(
    spec: &Path,
    changes: &Path,
    patch: &Path,
    spec_text: &str,
    changes_text: &str,
    patch_bytes: &[u8],
) -> Result<(), GeectlError> {
    for (path, expected) in [
        (spec, spec_text.as_bytes()),
        (changes, changes_text.as_bytes()),
        (patch, patch_bytes),
    ] {
        let actual = std::fs::read(path).map_err(|err| super::spec_io("read", path, err))?;
        if actual != expected {
            return Err(invalid(&format!(
                "precommit changed the prepared PTF file {}",
                super::path_text(path)
            )));
        }
    }
    Ok(())
}

fn write(path: &Path, bytes: &[u8]) -> Result<(), GeectlError> {
    std::fs::write(path, bytes).map_err(|err| super::spec_io("write", path, err))
}

fn invalid(message: &str) -> GeectlError {
    GeectlError::new(ErrorKind::InvalidInput, message)
}

fn at_step(err: GeectlError, step: &str) -> GeectlError {
    let context = format!("{step}: {}", err.context);
    err.with_context(context)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::obs::test_support::{FakeHttp, basic_credentials};

    const SPEC: &str = "Name: example\nVersion: 1.0\nRelease: 0\nPatch4: existing.patch\n%description\nExample.\n%prep\n%autosetup -p1\n%build\n%ifarch x86_64\nmake\n%endif\n";

    #[test]
    fn declares_patch_and_rewrites_release_for_autosetup() {
        let updated = patch_spec(SPEC, "fix.patch", "<CI_CNT>.4.PTF.100.0").unwrap();
        assert!(updated.contains("Release: <CI_CNT>.4.PTF.100.0\nPatch4: existing.patch\nPatch5: fix.patch\n%description\n"));
        assert!(updated.ends_with("%prep\n%autosetup -p1\n%build\n%ifarch x86_64\nmake\n%endif\n"));
        for ambiguous in [
            SPEC.replace("%autosetup -p1", "%autosetup -N"),
            SPEC.replace("%autosetup -p1", "%setup\n%patch -P 4"),
            SPEC.replace("%autosetup -p1", "%if 0\n%autosetup -p1\n%endif"),
            SPEC.replace("existing.patch", "fix.patch"),
        ] {
            assert!(patch_spec(&ambiguous, "fix.patch", "1").is_err());
        }
    }

    #[test]
    fn patch_placement_shares_the_release_preamble_scan() {
        // A backslash-continued tag value swallows the next physical
        // line: the `%prep` below is Summary text, not a section.
        let continued = "Name: example\nVersion: 1.0\nRelease: 0\nSummary: example \\\n%prep\n%description\nExample.\n%prep\n%autosetup -p1\n%build\nmake\n";
        let updated = patch_spec(continued, "fix.patch", "1").unwrap();
        assert!(
            updated.contains("Patch1: fix.patch\n%description\n"),
            "{updated}"
        );
        // A section directive carrying a macro suffix is still the
        // section boundary, as the Release scan reads it: the patch
        // declaration lands before it, not inside the description.
        let suffixed = SPEC.replace("%description\n", "%description%{?foo}\n");
        let updated = patch_spec(&suffixed, "fix.patch", "1").unwrap();
        assert!(
            updated.contains("Patch5: fix.patch\n%description%{?foo}\n"),
            "{updated}"
        );
        // Macro nesting counts on comment lines too, as in the
        // Release scan: an unclosed macro in a comment leaves the
        // rest of the spec nested, so placement refuses.
        let commented = format!("# %{{unclosed\n{SPEC}");
        assert!(patch_spec(&commented, "fix.patch", "1").is_err());
        // A Patch tag inside `%if 0` still reserves its number:
        // placement stays conservative over dead declarations.
        let dead = SPEC.replace(
            "%description\n",
            "%if 0\nPatch99: dead.patch\n%endif\n%description\n",
        );
        let updated = patch_spec(&dead, "fix.patch", "1").unwrap();
        assert!(updated.contains("Patch100: fix.patch\n"), "{updated}");
    }

    #[test]
    fn patch_placement_refuses_macro_suffixed_prep_and_autosetup() {
        // The scanner truncates a directive at a second `%` so a
        // section boundary still reads as the section, but prep
        // and autosetup are relied on to apply the patch: a macro
        // suffix can expand to arguments that skip it, so only
        // the exact token counts.
        for ambiguous in [
            SPEC.replace("%autosetup -p1", "%autosetup%{?foo:-N} -p1"),
            SPEC.replace("%prep\n", "%prep%{?foo}\n"),
        ] {
            assert!(patch_spec(&ambiguous, "fix.patch", "1").is_err());
        }
    }

    #[test]
    fn patch_placement_refuses_comment_continuation_before_autosetup() {
        // A comment ending in a backslash may swallow the next
        // physical line; placement refuses rather than guess
        // whether the section boundary after it is real.
        for ambiguous in [
            SPEC.replace("%description\n", "# comment \\\n%description\n"),
            SPEC.replace("%prep\n", "# comment \\\n%prep\n"),
        ] {
            assert!(patch_spec(&ambiguous, "fix.patch", "1").is_err());
        }
    }

    #[test]
    fn patch_placement_directive_case_matches_rpm() {
        // One classification rules every consumer, the spec
        // model's: sections are case-insensitive, conditional
        // and parser directives and the relied-on %autosetup
        // are exact-case.
        // Exact %include and a %patchlist section (any case:
        // it is a section) refuse; %Include is no include in
        // rpm, so it does not refuse on that ground.
        for ambiguous in [
            SPEC.replace("%description\n", "%include other.inc\n%description\n"),
            SPEC.replace("%description\n", "%PatchList\n%description\n"),
        ] {
            assert!(patch_spec(&ambiguous, "fix.patch", "1").is_err());
        }
        let not_include = SPEC.replace("%description\n", "%Include other.inc\n%description\n");
        let updated = patch_spec(&not_include, "fix.patch", "1").unwrap();
        assert!(updated.contains("Patch5: fix.patch\n"), "{updated}");
        // A subpackage Patch tag reserves its number whatever
        // case %package carries: no duplicate Patch5.
        let subpackage = SPEC.replace(
            "%description\n",
            "%PACKAGE foo\nPatch5: sub.patch\n%description\n",
        );
        let updated = patch_spec(&subpackage, "fix.patch", "1").unwrap();
        assert!(updated.contains("Patch6: fix.patch\n"), "{updated}");
        // %PREP is the prep section (sections ignore case);
        // %AutoSetup is an undefined macro in rpm, not the
        // autosetup applying the patch, so it refuses.
        let upper_prep = SPEC.replace("%prep\n", "%PREP\n");
        let updated = patch_spec(&upper_prep, "fix.patch", "1").unwrap();
        assert!(updated.contains("Patch5: fix.patch\n"), "{updated}");
        for ambiguous in [
            SPEC.replace("%autosetup -p1", "%AutoSetup -p1"),
            SPEC.replace("%autosetup -p1", "%AUTOSETUP -p1"),
        ] {
            assert!(patch_spec(&ambiguous, "fix.patch", "1").is_err());
        }
        // %ENDIF closes nothing: the conditional stays open
        // over the section boundary, so placement refuses
        // rather than trusting the upper-case spelling.
        let unclosed = SPEC.replace(
            "%description\n",
            "%if 0\nPatch99: dead.patch\n%ENDIF\n%description\n",
        );
        assert!(patch_spec(&unclosed, "fix.patch", "1").is_err());
    }

    #[test]
    fn previews_pinned_workflow_without_remote_mutations() {
        let pin = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let md5 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let base = "https://api.opensuse.org/source/Updates/example";
        let listing = format!(
            "<directory srcmd5=\"{pin}\"><entry name=\"example.spec\" md5=\"{md5}\"/><entry name=\"example.changes\" md5=\"{md5}\"/></directory>"
        );
        let http = FakeHttp::new()
            .with_get("https://api.opensuse.org/source/Updates/_meta", "<project name=\"Updates\"><repository name=\"product\"><arch>x86_64</arch></repository></project>")
            .with_get(&format!("{base}?rev={pin}"), &listing.replace(pin, &pin.to_ascii_uppercase()))
            .with_get(&format!("{base}?expand=1&rev={pin}"), &listing)
            .with_get_bytes(
                &format!("{base}/example.spec?expand=1&rev={pin}"),
                SPEC.as_bytes(),
            )
            .with_get_bytes(&format!("{base}/example.changes?expand=1&rev={pin}"), b"");
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let patch = dir.path().join("fix.patch");
        std::fs::write(&patch, b"--- a/file\n+++ b/file\n@@ -1 +1 @@\n-old\n+new\n").unwrap();
        let debug = Debug::disabled();
        let mode = crate::plan::dry_run_for(false, &debug);
        let out = create(
            &client,
            &CreatePtf {
                source: ReleasedBuild {
                    project: "Updates",
                    package: "example",
                    repository: "product",
                    arch: "x86_64",
                },
                revision: &RevisionSpec::parse(pin).unwrap(),
                bug: "100",
                base_build: Some("4"),
                seq: 0,
                patch: &patch,
                message: "Fix the problem (bsc#100)",
                author: "Example Author <author@example.com>",
                wait_secs: 0,
            },
            &Config::default(),
            &debug,
            &mode,
        )
        .unwrap();
        assert_eq!(out.project, "PTF:100");
        assert_eq!(out.revision, pin);
        assert_eq!(out.release, "<CI_CNT>.4.PTF.100.0");
        assert!(out.verdict.is_none());
        let plan = mode.plan().join("\n");
        for step in [
            "cicount=copy",
            "checkout",
            "fix.patch",
            "precommit and upload",
            "judge",
        ] {
            assert!(plan.contains(step), "{plan}");
        }
        assert!(http.mutation_calls().is_empty());
    }

    #[test]
    fn rejects_an_expanded_source_bound_to_another_revision() {
        // The expanded listing names the pinned package and its
        // expanded srcmd5 may legitimately differ from the pin,
        // but its link binding names a different unexpanded
        // revision: the manifest must not be built from it.
        let pin = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let md5 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let other = "cccccccccccccccccccccccccccccccc";
        let base = "https://api.opensuse.org/source/Updates/example";
        let raw = format!(
            "<directory name=\"example\" srcmd5=\"{pin}\"><entry name=\"example.spec\" md5=\"{md5}\"/></directory>"
        );
        let expanded = format!(
            "<directory name=\"example\" srcmd5=\"{md5}\"><linkinfo project=\"Devel\" package=\"example\" xsrcmd5=\"{md5}\" lsrcmd5=\"{other}\" /><entry name=\"example.spec\" md5=\"{md5}\"/><entry name=\"example.changes\" md5=\"{md5}\"/></directory>"
        );
        let http = FakeHttp::new()
            .with_get("https://api.opensuse.org/source/Updates/_meta", "<project name=\"Updates\"><repository name=\"product\"><arch>x86_64</arch></repository></project>")
            .with_get(&format!("{base}?rev={pin}"), &raw)
            .with_get(&format!("{base}?expand=1&rev={pin}"), &expanded);
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let patch = dir.path().join("fix.patch");
        std::fs::write(&patch, b"--- a/file\n+++ b/file\n@@ -1 +1 @@\n-old\n+new\n").unwrap();
        let debug = Debug::disabled();
        let mode = crate::plan::dry_run_for(false, &debug);
        let err = match create(
            &client,
            &CreatePtf {
                source: ReleasedBuild {
                    project: "Updates",
                    package: "example",
                    repository: "product",
                    arch: "x86_64",
                },
                revision: &RevisionSpec::parse(pin).unwrap(),
                bug: "100",
                base_build: Some("4"),
                seq: 0,
                patch: &patch,
                message: "Fix the problem (bsc#100)",
                author: "Example Author <author@example.com>",
                wait_secs: 0,
            },
            &Config::default(),
            &debug,
            &mode,
        ) {
            Ok(_) => panic!("a conflicting link binding must not build the manifest"),
            Err(err) => err,
        };
        assert_eq!(err.kind(), ErrorKind::ServerError, "{}", err.context);
        assert!(http.mutation_calls().is_empty());
    }

    #[test]
    fn rejects_an_expanded_source_without_unexpanded_evidence() {
        // Creation pins the raw revision: a linked expanded
        // listing carrying no lsrcmd5 evidences no raw revision,
        // and one whose expanded srcmd5 alone equals the pin
        // binds to a different raw revision. Neither builds the
        // manifest.
        let pin = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let md5 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let other = "cccccccccccccccccccccccccccccccc";
        let base = "https://api.opensuse.org/source/Updates/example";
        let raw = format!(
            "<directory name=\"example\" srcmd5=\"{pin}\"><entry name=\"example.spec\" md5=\"{md5}\"/></directory>"
        );
        for expanded in [
            format!(
                "<directory name=\"example\" srcmd5=\"{md5}\"><linkinfo project=\"Devel\" package=\"example\" xsrcmd5=\"{md5}\" /><entry name=\"example.spec\" md5=\"{md5}\"/><entry name=\"example.changes\" md5=\"{md5}\"/></directory>"
            ),
            format!(
                "<directory name=\"example\" srcmd5=\"{pin}\"><linkinfo project=\"Devel\" package=\"example\" xsrcmd5=\"{pin}\" lsrcmd5=\"{other}\" /><entry name=\"example.spec\" md5=\"{md5}\"/><entry name=\"example.changes\" md5=\"{md5}\"/></directory>"
            ),
        ] {
            let http = FakeHttp::new()
                .with_get("https://api.opensuse.org/source/Updates/_meta", "<project name=\"Updates\"><repository name=\"product\"><arch>x86_64</arch></repository></project>")
                .with_get(&format!("{base}?rev={pin}"), &raw)
                .with_get(&format!("{base}?expand=1&rev={pin}"), &expanded)
                .with_get_bytes(
                    &format!("{base}/example.spec?expand=1&rev={pin}"),
                    SPEC.as_bytes(),
                )
                .with_get_bytes(&format!("{base}/example.changes?expand=1&rev={pin}"), b"");
            let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
            let dir = tempfile::tempdir().unwrap();
            let patch = dir.path().join("fix.patch");
            std::fs::write(&patch, b"--- a/file\n+++ b/file\n@@ -1 +1 @@\n-old\n+new\n").unwrap();
            let debug = Debug::disabled();
            let mode = crate::plan::dry_run_for(false, &debug);
            let err = match create(
                &client,
                &CreatePtf {
                    source: ReleasedBuild {
                        project: "Updates",
                        package: "example",
                        repository: "product",
                        arch: "x86_64",
                    },
                    revision: &RevisionSpec::parse(pin).unwrap(),
                    bug: "100",
                    base_build: Some("4"),
                    seq: 0,
                    patch: &patch,
                    message: "Fix the problem (bsc#100)",
                    author: "Example Author <author@example.com>",
                    wait_secs: 0,
                },
                &Config::default(),
                &debug,
                &mode,
            ) {
                Ok(_) => panic!("an expanded source without raw evidence must not build"),
                Err(err) => err,
            };
            assert_eq!(err.kind(), ErrorKind::ServerError, "{}", err.context);
            assert!(http.mutation_calls().is_empty());
        }
    }

    #[test]
    fn gone_project_meta_is_an_error_not_a_create() {
        // A 410 PTF project meta is gone for good, not "no project
        // yet": creating over it would PUT a fresh bare meta over
        // the gone target.
        let http = FakeHttp::new()
            .with_get_error_status(
                "https://api.opensuse.org/source/PTF:100/_meta",
                ErrorKind::NotFound,
                410,
            )
            .with_put(
                "https://api.opensuse.org/source/PTF:100/_meta",
                "<status code=\"ok\" />",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let repository = Repository {
            name: "standard".into(),
            arch: vec!["x86_64".into()],
            paths: vec![("Updates".into(), "product".into())],
            rebuild: None,
            block: None,
            linkedbuild: None,
            downloads: Vec::new(),
            release_targets: Vec::new(),
            hostsystem: Vec::new(),
        };
        let mode = crate::plan::dry_run_for(false, &Debug::disabled());
        let err = ensure_project(&client, "PTF:100", &repository, &mode).unwrap_err();
        assert_eq!(err.status(), Some(410));
        assert!(http.mutation_calls().is_empty());
    }

    #[test]
    fn gone_link_is_an_error_not_a_create() {
        // A 410 _link is gone for good, not "no link yet": linking
        // over it would write over the gone package.
        let pin = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let source = ReleasedBuild {
            project: "Updates",
            package: "example",
            repository: "product",
            arch: "x86_64",
        };
        let http = FakeHttp::new().with_get_error_status(
            "https://api.opensuse.org/source/PTF:100/example/_link",
            ErrorKind::NotFound,
            410,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let mode = crate::plan::dry_run_for(false, &Debug::disabled());
        let err = ensure_link(&client, "PTF:100", &source, pin, &mode).unwrap_err();
        assert_eq!(err.status(), Some(410));
        assert!(http.mutation_calls().is_empty());
    }

    #[test]
    fn empty_ptf_target_refuses_before_reading_checkout_files() {
        // The target loses its revision between ensure_link and
        // checkout: the fresh scratch tree is an empty checkout
        // with no _link file. The diagnostic must name the empty
        // target, not surface as an I/O error reading _link.
        let pin = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let md5 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let base = "https://api.opensuse.org/source/Updates/example";
        let listing = format!(
            "<directory srcmd5=\"{pin}\"><entry name=\"example.spec\" md5=\"{md5}\"/><entry name=\"example.changes\" md5=\"{md5}\"/></directory>"
        );
        let http = FakeHttp::new()
            .with_get("https://api.opensuse.org/source/Updates/_meta", "<project name=\"Updates\"><repository name=\"product\"><arch>x86_64</arch></repository></project>")
            .with_get(&format!("{base}?rev={pin}"), &listing)
            .with_get(&format!("{base}?expand=1&rev={pin}"), &listing)
            .with_get_bytes(
                &format!("{base}/example.spec?expand=1&rev={pin}"),
                SPEC.as_bytes(),
            )
            .with_get_bytes(&format!("{base}/example.changes?expand=1&rev={pin}"), b"")
            .with_get(
                "https://api.opensuse.org/source/PTF:100/_meta",
                "<project name=\"PTF:100\"><repository name=\"standard\"><path project=\"Updates\" repository=\"product\"/><arch>x86_64</arch></repository></project>",
            )
            .with_get(
                "https://api.opensuse.org/source/PTF:100/example/_link",
                &format!(
                    "<link project=\"Updates\" package=\"example\" rev=\"{pin}\" cicount=\"copy\"/>"
                ),
            )
            .with_get(
                "https://api.opensuse.org/source/PTF:100/example/_meta",
                "<package name=\"example\" project=\"PTF:100\"></package>",
            )
            .with_get_error(
                "https://api.opensuse.org/source/PTF:100/example/_scmsync.obsinfo",
                ErrorKind::NotFound,
            )
            .with_get(
                "https://api.opensuse.org/source/PTF:100/example",
                "<directory name=\"example\" count=\"0\"></directory>",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let patch = dir.path().join("fix.patch");
        std::fs::write(&patch, b"--- a/file\n+++ b/file\n@@ -1 +1 @@\n-old\n+new\n").unwrap();
        let debug = Debug::disabled();
        let mode = crate::plan::dry_run_for(true, &debug);
        let err = match create(
            &client,
            &CreatePtf {
                source: ReleasedBuild {
                    project: "Updates",
                    package: "example",
                    repository: "product",
                    arch: "x86_64",
                },
                revision: &RevisionSpec::parse(pin).unwrap(),
                bug: "100",
                base_build: Some("4"),
                seq: 0,
                patch: &patch,
                message: "Fix the problem (bsc#100)",
                author: "Example Author <author@example.com>",
                wait_secs: 0,
            },
            &Config::default(),
            &debug,
            &mode,
        ) {
            Ok(_) => panic!("an empty PTF target must refuse"),
            Err(err) => err,
        };
        assert!(
            err.context
                .contains("lost its revision after link preparation"),
            "{}",
            err.context
        );
        assert!(
            !err.context.contains("commit it"),
            "the empty scratch checkout has nothing to commit: {}",
            err.context
        );
        assert!(
            err.remediation().contains("retry with the same source pin"),
            "{}",
            err.remediation()
        );
        assert!(http.mutation_calls().is_empty());
    }

    #[test]
    fn reuses_only_the_requested_copy_link() {
        let pin = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let source = ReleasedBuild {
            project: "Updates",
            package: "example",
            repository: "product",
            arch: "x86_64",
        };
        let link = format!(
            "<link project=\"Updates\" package=\"example\" rev=\"{pin}\" cicount=\"copy\"/>"
        );
        for (body, matches) in [
            (link.clone(), true),
            (link.replace("cicount=\"copy\"", "cicount=\"add\""), false),
        ] {
            let http = FakeHttp::new().with_get(
                "https://api.opensuse.org/source/PTF:100/example/_link",
                &body,
            );
            let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
            let mode = crate::plan::dry_run_for(true, &Debug::disabled());
            assert_eq!(
                ensure_link(&client, "PTF:100", &source, pin, &mode).is_ok(),
                matches
            );
            assert!(http.mutation_calls().is_empty());
        }
    }
}
