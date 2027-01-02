use super::BranchOptions;
use super::BranchResult;
use super::CommitFileEntry;
use super::CommitFilelistOptions;
use super::CopyOptions;
use super::CopyProjectOptions;
use super::CrossInstanceCopyResult;
use super::DevelGuardBypass;
use super::DirectoryListing;
use super::DryRun;
use super::ExpandedPin;
use super::FACTORY_PROJECT;
use super::LinkOptions;
use super::LinkRevision;
use super::MaintenanceBranchOptions;
use super::ObsClient;
use super::RevisionSpec;
use super::SourceFile;
use super::common::map_maintenance_permission_denied;
use super::common::refuse_duplicate_meta_flag_elements;
use super::is_md5;
use super::maintenance::{
    devel_write_guard_enabled, refuse_devel_project_target, refuse_maintained_product_target,
};
use super::parse_directory;
use super::parse_directory_named;
use super::parse_directory_rev;
use super::parse_linkinfo;
use super::parse_package_names;
use super::parse_revision;
use super::parse_status_code;
use super::parse_status_invoked;
use super::parse_status_ok;
use super::prjconf::rpmcrab_stanza_present;
use super::single_element_text;
use super::status_data;
use super::valid_entity_refs;
use super::valid_obs_filename;
use crate::auth::OBS_BEARER_USERNAME_GUIDANCE;
use crate::error::ErrorKind;
use crate::error::GeectlError;
use crate::obs_name::{is_plausible_devel_target, valid_obs_name};
use crate::plan::{plan_bypass_suffix, truncate_plan_text};
use crate::url::build_url;
use crate::xml::XmlDoc;
use crate::xml::find_attr;
use crate::xml::xml_escape;
use crate::xml::xml_unescape;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Read;
use std::path::{Path, PathBuf};

/// Parse the revision number out of a backend `<revision>` document
/// (the response to a file upload). Returns the revision number, or
/// None when the body is not a revision document. The backend returns
/// the new revision after storing a file (`bs_srcserver::putfile`
/// returns `($rev, $BSXML::revision)`); the API streams it back
/// through `pass_to_backend`, so the upload response is a revision
/// document, not a `<status code="ok"/>` — `parse_status_ok` would
/// read every successful upload as a failure.
/// The option suffix for a branch plan line: the set options, in the
/// order they appear in [`BranchOptions`], so a dry-run plan reads
/// what the branch would have done. The target project and package
/// are not listed: the plan line already names the resolved target.
fn branch_option_suffix(options: &BranchOptions) -> String {
    let mut parts: Vec<String> = Vec::new();
    if options.no_devel_project {
        parts.push("no devel project".to_string());
    }
    if options.new_package {
        parts.push("new package".to_string());
    }
    if options.force {
        parts.push("force".to_string());
    }
    if let Some(revision) = &options.revision {
        parts.push(format!("revision {revision}"));
    }
    if let Some(linkrev) = &options.linkrev {
        parts.push(format!("link revision {linkrev}"));
    }
    if let Some(comment) = &options.comment {
        parts.push(format!("comment {}", truncate_plan_text(comment)));
    }
    if options.noaccess {
        parts.push("no access".to_string());
    }
    if options.add_repositories {
        parts.push("add repositories".to_string());
        // Block/rebuild ride the query only with add_repositories,
        // so the plan names them only then too.
        if let Some(block) = &options.add_repositories_block {
            parts.push(format!("add repositories block {block}"));
        }
        if let Some(rebuild) = &options.add_repositories_rebuild {
            parts.push(format!("add repositories rebuild {rebuild}"));
        }
    }
    if options.extend_package_names {
        parts.push("extend package names".to_string());
    }
    if options.maintenance {
        parts.push("maintenance".to_string());
    }
    if options.with_rpmcrab {
        parts.push("with rpmcrab".to_string());
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!(" ({})", parts.join(", "))
    }
}

/// A server-returned project/package name from a status
/// document, judged before any caller writes into it: trimmed,
/// entity-unescaped once, and a valid OBS name. Anything else
/// is no name at all.
pub(crate) fn clean_result_name(raw: String) -> Option<String> {
    if !valid_entity_refs(&raw) {
        return None;
    }
    let name = xml_unescape(&raw).trim().to_string();
    valid_obs_name(&name).then_some(name)
}

/// Parse the branch target out of the server's `cmd=branch`
/// response: a `<status code="ok"/>` carrying the source and the
/// target as `<data>` elements. Returns None when the body is not
/// one (a non-ok status, a missing element, an empty or invalid
/// value).
///
/// The server renders the names two ways: the current
/// `target_project`, `target_package`, `project`, `package`, and the
/// deprecated `targetproject`, `targetpackage`, `sourceproject`,
/// `sourcepackage`. The current names win when both are present; the
/// deprecated ones are the fallback for an older server.
pub(crate) fn parse_branch_result(body: &str) -> Option<BranchResult> {
    if !parse_status_ok(body) {
        return None;
    }
    let target_project = status_data(body, "target_project")
        .or_else(|| status_data(body, "targetproject"))
        .and_then(clean_result_name)?;
    let target_package = status_data(body, "target_package")
        .or_else(|| status_data(body, "targetpackage"))
        .and_then(clean_result_name)?;
    let source_project = status_data(body, "project")
        .or_else(|| status_data(body, "sourceproject"))
        .and_then(clean_result_name)?;
    let source_package = status_data(body, "package")
        .or_else(|| status_data(body, "sourcepackage"))
        .and_then(clean_result_name)?;
    Some(BranchResult {
        source_project,
        source_package,
        target_project,
        target_package,
        rpmcrab: None,
    })
}

/// Parse the `<status code="ok">` answer to a `cmd=fork` POST into a
/// [`BranchResult`]. Like [`parse_branch_result`], except a project
/// fork (package `"_project"`) answers only `targetproject` /
/// `sourceproject` — the server's `create_fork` returns no package
/// names for it — so the package fields default to `"_project"`
/// there, while a package fork without them is malformed and
/// returns `None`.
pub(crate) fn parse_fork_result(body: &str, package: &str) -> Option<BranchResult> {
    if !parse_status_ok(body) {
        return None;
    }
    let target_project = status_data(body, "target_project")
        .or_else(|| status_data(body, "targetproject"))
        .and_then(clean_result_name)?;
    let source_project = status_data(body, "project")
        .or_else(|| status_data(body, "sourceproject"))
        .and_then(clean_result_name)?;
    let is_project_fork = package == "_project";
    let target_package =
        match status_data(body, "target_package").or_else(|| status_data(body, "targetpackage")) {
            Some(name) => clean_result_name(name)?,
            None if is_project_fork => "_project".to_string(),
            None => return None,
        };
    let source_package =
        match status_data(body, "package").or_else(|| status_data(body, "sourcepackage")) {
            Some(name) => clean_result_name(name)?,
            None if is_project_fork => "_project".to_string(),
            None => return None,
        };
    Some(BranchResult {
        source_project,
        source_package,
        target_project,
        target_package,
        rpmcrab: None,
    })
}

/// Refuse a fork whose `_project` sentinel disagrees between
/// source and explicit target package: a project fork lands
/// as the target project's scmsync and a package fork as a
/// package meta, so a mismatched pair probes the wrong meta
/// arm — a landed fork reads absent, the 5xx retry re-POSTs
/// into it, and the composite's orphan cleanup can delete a
/// landed fork's just-created project. Both entry points
/// (the composite and `fork_package`) refuse it before any
/// HTTP; an omitted target package defaults to the source
/// name and always agrees.
pub(crate) fn validate_fork_target_package(
    source_package: &str,
    target_package: Option<&str>,
) -> Result<(), GeectlError> {
    if let Some(target) = target_package
        && (source_package == "_project") != (target == "_project")
    {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!(
                "invalid OBS target package name: {target:?} for a fork of package {source_package:?}: \"_project\" must name both the source and the target of a project fork, or neither"
            ),
        ));
    }
    Ok(())
}

/// The option suffix for a copy plan line: the set options, in the
/// order they appear in [`CopyOptions`], so a dry-run plan reads what
/// the copy would have done.
fn copy_option_suffix(options: &CopyOptions) -> String {
    let mut parts: Vec<String> = Vec::new();
    if let Some(revision) = &options.revision {
        parts.push(format!("revision {revision}"));
    }
    if options.keep_link {
        parts.push("keep link".to_string());
    }
    if options.expand {
        parts.push("expand".to_string());
    }
    if let Some(comment) = &options.comment {
        parts.push(format!("comment {}", truncate_plan_text(comment)));
    }
    if options.noservice {
        parts.push("no service".to_string());
    }
    if options.dont_update_source {
        parts.push("do not update source".to_string());
    }
    if options.with_vrev {
        parts.push("with vrev".to_string());
    }
    if options.force.bypasses() {
        parts.push("bypass-devel-guard".to_string());
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!(" ({})", parts.join(", "))
    }
}

/// The option suffix for a project-copy plan line: the set options, in
/// the order they appear in [`CopyProjectOptions`].
fn copy_project_option_suffix(options: &CopyProjectOptions) -> String {
    let mut parts: Vec<String> = Vec::new();
    if options.with_binaries {
        parts.push("with binaries".to_string());
    }
    if options.with_history {
        parts.push("with history".to_string());
    }
    if options.make_older {
        parts.push("make older".to_string());
    }
    if options.make_origin_older {
        parts.push("make origin older".to_string());
    }
    if options.noservice {
        parts.push("no service".to_string());
    }
    if options.resign {
        parts.push("resign".to_string());
    }
    if let Some(comment) = &options.comment {
        parts.push(format!("comment {}", truncate_plan_text(comment)));
    }
    if options.no_delay {
        parts.push("no delay".to_string());
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!(" ({})", parts.join(", "))
    }
}

/// Build the target meta for a fresh link from the source meta: the
/// source meta with the project and name set to the target, and the
/// entries a link never inherits stripped (devel, person, group,
/// lock, release name, scmsync). The title and description carry
/// over; anything else in the source meta survives untouched.
pub(crate) fn build_link_meta(
    source_meta: &str,
    target_project: &str,
    target_package: &str,
) -> Result<XmlDoc, GeectlError> {
    let mut doc = XmlDoc::parse(source_meta)?;
    doc.set_root_attr("project", target_project);
    doc.set_root_attr("name", target_package);
    for name in ["devel", "person", "group", "lock", "releasename", "scmsync"] {
        doc.remove_elements(name);
    }
    Ok(doc)
}

/// The option suffix for a link plan line: the set options, in the
/// order they appear in [`LinkOptions`], so a dry-run plan reads what
/// the link would have done.
fn link_option_suffix(options: &LinkOptions) -> String {
    let mut parts: Vec<String> = Vec::new();
    if options.force {
        parts.push("force".to_string());
    }
    if let Some(revision) = &options.revision {
        parts.push(format!("revision {revision}"));
    }
    if let Some(vrev) = &options.vrev {
        parts.push(format!("vrev {vrev}"));
    }
    if let Some(cicount) = &options.cicount {
        parts.push(format!("cicount {cicount}"));
    }
    if options.missing_target {
        parts.push("missing target".to_string());
    }
    if options.disable_build {
        parts.push("disable build".to_string());
    }
    if options.disable_publish {
        parts.push("disable publish".to_string());
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!(" ({})", parts.join(", "))
    }
}

/// Strip the apply/delete patches from a parsed `_link` document,
/// mirroring what the server's repair does to the link: the first
/// apply or delete entry and everything after it is dropped — later
/// entries are based on the broken state — while entries before it
/// (add, topadd) survive. Sets `baserev` when `new_baserev` is
/// given. Returns true when a patch was stripped; false when the
/// link has no apply/delete patch at all, which means the breakage
/// is not a patch failure and this repair cannot fix it.
fn repair_link_doc(doc: &mut XmlDoc, new_baserev: Option<&str>) -> Result<bool, GeectlError> {
    let Some(patches) = doc.child("patches") else {
        return Ok(false);
    };
    let mut inner = XmlDoc::parse(&patches)?;
    if !inner.truncate_at_element(&["apply", "delete"]) {
        return Ok(false);
    }
    if inner.has_elements() {
        doc.replace_or_insert_element("patches", &inner.render())?;
    } else {
        doc.remove_elements("patches");
    }
    if let Some(baserev) = new_baserev {
        doc.set_root_attr("baserev", baserev);
    }
    Ok(true)
}

/// The identity of a target listing a commented cross-instance
/// copy built its commit list from: the listing's `rev` and
/// `srcmd5`, each absent when the listing carries none (a package
/// with no revision yet). Compared after staging, before the
/// commit: a moved target refuses instead of being overwritten
/// by the stale list, mirroring the working-copy commit's
/// outdated-base refusal.
type TargetListingIdentity = (Option<String>, Option<String>);

/// The cross-instance copy's download pin: the listing's
/// `srcmd5` when it carries one — the pin reads exactly the
/// files listed — else the requested revision, else the
/// latest. Parsed once, before the target is touched: a
/// malformed listing srcmd5 is the server's fault
/// (`ServerError`), a malformed requested revision is the
/// caller's (`InvalidInput`), and a git SHA is refused like
/// every OBS revision position.
fn copied_file_pin(
    srcmd5: Option<&str>,
    revision: &Option<String>,
) -> Result<Option<RevisionSpec>, GeectlError> {
    if let Some(srcmd5) = srcmd5 {
        return match RevisionSpec::parse(srcmd5) {
            Ok(pin @ RevisionSpec::Md5(_)) => Ok(Some(pin)),
            _ => Err(GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "the source listing carries a malformed srcmd5 {srcmd5:?}; refusing to copy from it"
                ),
            )),
        };
    }
    match revision {
        // `latest` is the caller's spelling of no pin: the
        // listing read accepts it, and a download without a
        // `rev` reads the latest revision the same way.
        Some(revision) if revision == "latest" => Ok(None),
        Some(revision) => match RevisionSpec::parse(revision)? {
            RevisionSpec::Sha(_) => Err(RevisionSpec::sha_not_obs_revision(
                "a copy revision must be a revision number or md5",
            )),
            pin => Ok(Some(pin)),
        },
        None => Ok(None),
    }
}

/// The md5 and sha256 of the file at `path`, computed in one
/// streamed pass: the commented copy's commit list and hash
/// challenge, without buffering the file. A read failure is
/// the local disk's, not the server's (`InternalError`).
fn hash_copied_file(path: &Path) -> Result<(String, String), GeectlError> {
    let mut file = std::fs::File::open(path).map_err(|e| {
        GeectlError::new(
            ErrorKind::InternalError,
            format!(
                "cannot read the downloaded temp file {}: {e}",
                path.display()
            ),
        )
    })?;
    let mut md5 = md5::Context::new();
    let mut sha256 = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = match file.read(&mut buf) {
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                return Err(GeectlError::new(
                    ErrorKind::InternalError,
                    format!(
                        "cannot read the downloaded temp file {}: {e}",
                        path.display()
                    ),
                ));
            }
        };
        if n == 0 {
            break;
        }
        md5.consume(&buf[..n]);
        sha256.update(&buf[..n]);
    }
    let mut sha256_hex = String::with_capacity(64);
    for byte in sha256.finalize() {
        sha256_hex.push_str(&format!("{byte:02x}"));
    }
    Ok((format!("{:x}", md5.finalize()), sha256_hex))
}

/// Classify the source files of a cross-instance copy:
/// identical files are skipped without a download, the rest are
/// copied. A duplicate name or a malformed listing md5 is
/// malformed server data, refused before the target package is
/// created — the copy is keyed by name and judged by the md5,
/// so neither can be carried into it, and both are knowable
/// from the listing before any write. With no download pin, an
/// entry carrying no md5 refuses the same way: nothing would
/// bind the downloaded bytes to the listing.
fn classify_copy_source<'a>(
    listing: &'a DirectoryListing,
    target_files: &[SourceFile],
    source_project: &str,
    source_package: &str,
    download_pin: Option<&RevisionSpec>,
) -> Result<(Vec<&'a SourceFile>, usize), GeectlError> {
    let mut seen: HashSet<&str> = HashSet::new();
    let mut to_copy: Vec<&SourceFile> = Vec::new();
    let mut skipped = 0usize;
    for entry in &listing.entries {
        if entry.name.starts_with("_service:") {
            continue;
        }
        if !seen.insert(entry.name.as_str()) {
            return Err(GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "the source listing of {source_project}/{source_package} names {} twice; refusing to copy it",
                    entry.name
                ),
            ));
        }
        if let Some(md5) = &entry.md5
            && !is_md5(md5)
        {
            return Err(GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "the source listing of {source_project}/{source_package} carries a malformed md5 for {}: {md5:?}",
                    entry.name
                ),
            ));
        }
        if download_pin.is_none() && entry.md5.is_none() {
            return Err(GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "the source listing of {source_project}/{source_package} carries no md5 for {} and no revision pin binds the download; refusing to copy unbound bytes",
                    entry.name
                ),
            ));
        }
        let identical = entry.md5.as_ref().is_some_and(|md5| {
            target_files
                .iter()
                .any(|file| file.name == entry.name && file.md5.as_ref() == Some(md5))
        });
        if identical {
            skipped += 1;
        } else {
            to_copy.push(entry);
        }
    }
    Ok((to_copy, skipped))
}

/// The refusal for a commented-copy target that moved after its
/// listing was read: committing the list built from that listing
/// would delete, revert, or resurrect the concurrent change.
fn commented_copy_target_moved_error(target_project: &str, target_package: &str) -> GeectlError {
    GeectlError::new(
        ErrorKind::ServerError,
        format!(
            "the target {target_project}/{target_package} changed while the commented copy was staging its files; refusing to commit over the change — re-run the copy"
        ),
    )
}

/// Read the commented-copy target's listing and its identity, on
/// the authenticated route like the first target read.
fn read_commented_copy_target(
    target: &ObsClient,
    target_project: &str,
    target_package: &str,
) -> Result<(Vec<SourceFile>, TargetListingIdentity), GeectlError> {
    let url = build_url(
        &target.base,
        &["source", target_project, target_package],
        &[],
    );
    let body = target.http.get_with(&url, &target.credentials)?;
    let (rev, _vrev, srcmd5) = parse_directory_rev(&body)?;
    Ok((parse_directory(&body)?.entries, (rev, srcmd5)))
}

/// Refuse when the commented-copy target listing identity
/// differs from the identity captured for the commit list.
/// A missing target also refuses.
fn refuse_if_commented_copy_target_moved(
    target: &ObsClient,
    target_project: &str,
    target_package: &str,
    identity: &TargetListingIdentity,
) -> Result<(), GeectlError> {
    let url = build_url(
        &target.base,
        &["source", target_project, target_package],
        &[],
    );
    let body = match target.http.get_with(&url, &target.credentials) {
        Ok(body) => body,
        Err(err) if err.status() == Some(404) => {
            return Err(commented_copy_target_moved_error(
                target_project,
                target_package,
            ));
        }
        Err(err) => return Err(err),
    };
    let (rev, _vrev, srcmd5) = parse_directory_rev(&body)?;
    if (rev, srcmd5) != *identity {
        return Err(commented_copy_target_moved_error(
            target_project,
            target_package,
        ));
    }
    Ok(())
}

/// What a branch-target probe found: the target is proven
/// absent (a 404, or a listing without it), proven present
/// and verified as this branch's landing, partially landed
/// (some but not all of what the branch creates stands, or
/// the target stands without verifying as this branch's), or
/// unknown (the probe read itself failed another way, or its
/// body did not verify). The failing probe carries its own
/// error, so a caller stopping on it reports the server's
/// actual answer — a 403 permission denial stays a 403 with
/// its summary, never a synthetic 401. Only a proven-absent
/// target makes a branch POST eligible for the 5xx retry: a target that
/// already exists, or whose existence cannot be proven either
/// way, keeps today's behaviour — one POST, its error
/// propagated as-is. A partial landing is terminal: the
/// branch is neither re-POSTed into it nor reported as a
/// success it did not prove.
#[derive(Debug, Clone)]
pub(crate) enum BranchTargetProbe {
    Absent,
    Present,
    Partial,
    /// The probe could not prove the target either way,
    /// carrying the read's error when the read itself failed
    /// (`None` when a body did not verify, or the landing
    /// shape is not determinable here).
    Unknown(Option<GeectlError>),
    /// Probe answered 401/403 or another auth failure,
    /// carrying that error: stop, never POST/probe again.
    AuthFailed(GeectlError),
}

/// The outcome of a branch POST under the 5xx retry: the
/// server's answer body to parse as usual, or the branch
/// proven landed by a target probe after a 5xx, with the
/// result synthesized from the probed target.
pub(crate) enum BranchPostOutcome<T> {
    Body(String),
    Landed(T),
}

/// A devel package's scmsync source and the lookup failure
/// that left it unverified, when the read failed.
type DevelScmsyncLookup = (Option<(String, String, String)>, Option<GeectlError>);

/// What a branch source resolution found: the scmsync-managed
/// resolved source `(project, package, url)` when it is one,
/// and every source the branch link may legitimately name,
/// for verifying a landed target's linkinfo.
struct BranchSourceResolution {
    scmsync_source: Option<(String, String, String)>,
    expected_sources: Vec<(String, String)>,
    /// The recorded devel pair the resolution read, when
    /// `no_devel_project` did not suppress the follow.
    recorded_devel: Option<(String, String)>,
    /// The named source package exists (its meta read
    /// answered, rather than 404).
    source_exists: bool,
    /// A non-404 failure reading the recorded external
    /// devel package's meta or obsinfo, captured for the
    /// Factory guard's advice: branching Factory refuses
    /// either way, but a failed lookup must not read as a
    /// confirmed non-SCM devel. Other shapes propagate the
    /// failure from the resolution instead.
    devel_scmsync_lookup_error: Option<GeectlError>,
}

/// Disable a package-meta flag element (`build`/`publish`)
/// without dropping its existing arch/repository flags: the
/// bare `<disable/>` is appended after them, so it wins over
/// every earlier enable while the flags survive. An element
/// already carrying a bare disable with no later enable is
/// left as it is. A duplicated flag element — the one being
/// disabled or the other — is malformed server data and
/// refuses, rather than dropping one copy.
fn disable_meta_element(doc: &mut XmlDoc, element: &str) -> Result<(), GeectlError> {
    refuse_duplicate_meta_flag_elements(doc)?;
    let Some(existing) = doc.child(element) else {
        return doc
            .replace_or_insert_element(element, &format!("<{element}><disable/></{element}>"));
    };
    let mut flags = XmlDoc::parse(&existing)?;
    // Only a bare disable (no arch/repository qualifier)
    // disables the whole element; it stands unless an enable
    // follows it.
    // The open tag ends at the first unquoted `>`: a quoted
    // attribute value may carry one of its own.
    let inner = match crate::xml::find_tag_end(&existing) {
        Some(open_end) if existing[..open_end].ends_with('/') => "",
        Some(open_end) => existing[open_end + 1..]
            .rsplit_once('<')
            .map(|(inner, _)| inner)
            .unwrap_or(""),
        None => "",
    };
    let disables = crate::xml::xml_child_elements(inner, "disable")?;
    let mut disable_iter = disables.iter();
    let mut bare_disable = false;
    let mut enable_after = false;
    for name in flags.child_names() {
        match name {
            "disable" => {
                if let Some(raw) = disable_iter.next()
                    && crate::xml::xml_attr_names(raw).is_empty()
                {
                    bare_disable = true;
                    enable_after = false;
                }
            }
            "enable" if bare_disable => {
                enable_after = true;
            }
            _ => {}
        }
    }
    if bare_disable && !enable_after {
        return Ok(());
    }
    flags.append_element("<disable/>")?;
    doc.replace_or_insert_element(element, &flags.render())
}

/// The stopped-at context for a project link-revision set:
/// earlier packages keep the set revision only when at least
/// one was set, and an ambiguous `_link` PUT on the package
/// it stopped at may have set that package too — only a
/// failure before that PUT, or a definitive refusal of it,
/// set nothing on the first package.
fn set_link_rev_project_stopped_context(
    project: &str,
    package: &str,
    set_count: usize,
    may_have_been_set: bool,
) -> String {
    match (set_count, may_have_been_set) {
        (0, false) => format!("stopped at {project}/{package}; no packages were set"),
        (0, true) => {
            format!("stopped at {project}/{package}; its link revision may have been set")
        }
        (_, false) => {
            format!("stopped at {project}/{package}; earlier packages keep the set revision")
        }
        (_, true) => format!(
            "stopped at {project}/{package}; earlier packages keep the set revision, \
             and its link revision may have been set"
        ),
    }
}

impl<'a> ObsClient<'a> {
    /// The query parameters for the branch command
    /// (`POST /source?cmd=branch`), shared by the dry-run listing
    /// and the live branch: the attribute, the update project
    /// attribute, the package, and the target project override when
    /// set. The dry-run flag is added only for the listing.
    pub(crate) fn branch_query<'b>(
        &self,
        package: &'b str,
        options: &'b MaintenanceBranchOptions,
        dry_run: bool,
    ) -> Vec<(&'b str, &'b str)> {
        let mut query: Vec<(&str, &str)> = vec![
            ("cmd", "branch"),
            ("attribute", &options.attribute),
            (
                "update_project_attribute",
                &options.update_project_attribute,
            ),
            ("package", package),
        ];
        if let Some(target_project) = &options.target_project {
            query.push(("target_project", target_project));
        }
        if dry_run {
            query.push(("dryrun", "1"));
        }
        query
    }

    /// Probe the branch target package: `GET
    /// /source/<target project>/<target package>` authenticated.
    /// A 404 proves the target absent; a directory listing
    /// naming the target package (or naming nothing — the
    /// listing's `name` is optional) proves it present; any
    /// other failure, a body that is not a directory listing,
    /// or a listing naming another package is unknown — an
    /// unverified 200 proves nothing. An auth failure (401/403)
    /// is its own verdict carrying the probe's error: the
    /// caller stops on it instead of POSTing.
    pub(crate) fn branch_target_probe(
        &self,
        target_project: &str,
        target_package: &str,
    ) -> BranchTargetProbe {
        self.branch_target_listing(target_project, target_package).0
    }

    /// The branch target's listing, classified like
    /// [`ObsClient::branch_target_probe`]: the listing rides
    /// along only on a verified-present answer, for the
    /// landed-branch verification below.
    fn branch_target_listing(
        &self,
        target_project: &str,
        target_package: &str,
    ) -> (BranchTargetProbe, Option<DirectoryListing>) {
        let url = build_url(&self.base, &["source", target_project, target_package], &[]);
        match self.http.get_with(&url, &self.credentials) {
            Ok(body) => match parse_directory_named(&body) {
                Ok((listing, name))
                    if name.as_deref().is_none_or(|name| {
                        name == target_package
                            || name == format!("{target_project}/{target_package}")
                    }) =>
                {
                    (BranchTargetProbe::Present, Some(listing))
                }
                _ => (BranchTargetProbe::Unknown(None), None),
            },
            Err(err) if err.status() == Some(404) => (BranchTargetProbe::Absent, None),
            Err(err) if err.status() == Some(401) || err.kind() == ErrorKind::AuthFailed => {
                (BranchTargetProbe::AuthFailed(err), None)
            }
            Err(err) => (BranchTargetProbe::Unknown(Some(err)), None),
        }
    }

    /// Probe whether a branch landed in the target: present
    /// only when the target listing's linkinfo names one of
    /// `expected_sources` (the source package, its devel
    /// package, or the project either is inherited from — the
    /// shapes the server resolves the branch link through).
    /// A target that stands but links elsewhere, or carries
    /// no linkinfo at all, is a partial/unverified landing:
    /// existence alone does not prove this branch landed, so
    /// it must not synthesize a success.
    pub(crate) fn branch_landed_probe(
        &self,
        target_project: &str,
        target_package: &str,
        expected_sources: &[(String, String)],
    ) -> BranchTargetProbe {
        match self.branch_target_listing(target_project, target_package) {
            (BranchTargetProbe::Present, Some(listing)) => match &listing.linkinfo {
                Some(source)
                    if expected_sources.contains(source) && listing.link_error.is_none() =>
                {
                    BranchTargetProbe::Present
                }
                _ => BranchTargetProbe::Partial,
            },
            (probe, _) => probe,
        }
    }

    /// Probe whether a fork landed in the target: present
    /// only when the target meta's scmsync is exactly the
    /// fork's. The arm is keyed on the source package, never
    /// the target name: a project fork (source `_project`)
    /// lands as the target project's own scmsync whatever
    /// target package was named, and probing the package arm
    /// for it would read a landed fork absent. A package
    /// target standing with another (or no) scmsync is
    /// partial — a concurrent package the fork must not
    /// claim or rewire by re-POSTing. For a project fork the
    /// composite creates the target project before forking,
    /// so that project carrying no scmsync is the fork proven
    /// absent, not partial; carrying another scmsync, or
    /// naming another project, is a standing foreign fork —
    /// partial, never absent, so neither the retry nor the
    /// composite's orphan cleanup touches it. A 404 is
    /// absent; any other read failure is unknown.
    pub(crate) fn fork_target_probe(
        &self,
        source_package: &str,
        target_project: &str,
        target_package: &str,
        scmsync: &str,
    ) -> BranchTargetProbe {
        if source_package == "_project" {
            return match self.project_meta(target_project) {
                Ok(meta)
                    if meta.name == target_project && meta.scmsync.as_deref() == Some(scmsync) =>
                {
                    BranchTargetProbe::Present
                }
                Ok(meta) if meta.name == target_project && meta.scmsync.is_none() => {
                    BranchTargetProbe::Absent
                }
                Ok(_) => BranchTargetProbe::Partial,
                Err(err) if err.status() == Some(404) => BranchTargetProbe::Absent,
                Err(err) if err.status() == Some(401) || err.kind() == ErrorKind::AuthFailed => {
                    BranchTargetProbe::AuthFailed(err)
                }
                Err(err) => BranchTargetProbe::Unknown(Some(err)),
            };
        }
        if target_package == "_project" {
            // A package fork naming the project sentinel is
            // refused at entry (`validate_fork_target_package`);
            // if one reaches the probe anyway, its landing
            // shape is not determinable here — unknown, never
            // absent, so nothing retries into or deletes it.
            return BranchTargetProbe::Unknown(None);
        }
        match self.package_meta(target_project, target_package) {
            // A meta naming another project is the package
            // only inherited through a project link: the fork
            // target does not exist here yet.
            Ok(meta) if meta.project != target_project => BranchTargetProbe::Absent,
            // Same project, another package name: the target
            // stands in some shape this fork cannot claim —
            // partial, never absent (fail closed).
            Ok(meta) if meta.name != target_package => BranchTargetProbe::Partial,
            Ok(meta) if meta.scmsync.as_deref() == Some(scmsync) => BranchTargetProbe::Present,
            Ok(_) => BranchTargetProbe::Partial,
            Err(err) if err.status() == Some(404) => BranchTargetProbe::Absent,
            Err(err) if err.status() == Some(401) || err.kind() == ErrorKind::AuthFailed => {
                BranchTargetProbe::AuthFailed(err)
            }
            Err(err) => BranchTargetProbe::Unknown(Some(err)),
        }
    }

    /// POST a branch command, retrying a server 5xx — or an
    /// ambiguous error carrying may-have-applied — for a
    /// bounded 30 s when `eligible`: the caller probed the
    /// branch target absent before the first POST, so an
    /// error that landed the branch anyway is told apart
    /// from one that did not by probing the target again —
    /// verified-present synthesizes the landed result
    /// instead of re-POSTing into an existing target, absent
    /// or unknown re-POSTs on a 5 s cadence, and partial
    /// stops: neither a re-POST into a half-landed branch
    /// nor a synthesized success. Branching a just-created
    /// package can answer a transient 500 while the backend
    /// catches up, and the transport never retries a POST
    /// mutation, so the retry lives here, in production,
    /// where the target is known. A definitive non-5xx first
    /// error propagates unchanged; any error after a
    /// retryable one probes once before propagating, so a
    /// branch that landed behind the error is reported, not
    /// lost. A `Retry-After` past the cap, or an unusable
    /// one, returns the error instead of re-POSTing sooner
    /// than asked (the shared cadence admission); a
    /// deterministic failure exhausts the budget and
    /// propagates the last error, the most recent diagnosis.
    /// `map_err` shapes every propagated error (the
    /// maintenance permission-denied fallback); `what` names
    /// the branch in the debug retry lines.
    pub(crate) fn post_branch_with_5xx_retry<T>(
        &self,
        url: &str,
        eligible: bool,
        probe: &dyn Fn(&Self) -> BranchTargetProbe,
        landed: &dyn Fn() -> T,
        map_err: &dyn Fn(GeectlError) -> GeectlError,
        what: &str,
    ) -> Result<BranchPostOutcome<T>, GeectlError> {
        const BUDGET: std::time::Duration = std::time::Duration::from_secs(30);
        const CADENCE: std::time::Duration = std::time::Duration::from_secs(5);
        // The partial-landing error: the mapped error, naming
        // that the target stands half-landed or unverified,
        // carrying may-have-applied so a caller cleaning up
        // after the failure leaves the target in place.
        let partial_err = |err: GeectlError| {
            // May-have-applied rides in before mapping, so a
            // permission-denied remap never names a fallback
            // route for a branch that partially landed.
            let mapped = map_err(err.with_may_have_applied());
            let context = format!(
                "{}; the branch target partially landed or stands unverified, so the branch was neither retried nor reported as success",
                mapped.context
            );
            mapped.with_context(context).with_may_have_applied()
        };
        // The verification-refused error: the probe's own
        // refusal (a 403 stays a 403, with the server's
        // summary) is the diagnosis, the POST failure rides
        // in its context, and may-have-applied is set before
        // mapping so no fallback route is named for a branch
        // that may already stand.
        let verification_refused = |post_err: GeectlError, probe_err: GeectlError| {
            let context = format!(
                "{}; verification of the branch landing was refused after the branch POST failed ({}), so the branch may have applied and stands unverified",
                probe_err.context, post_err.context
            );
            map_err(probe_err.with_context(context).with_may_have_applied())
        };
        let deadline = self.retry_clock.now() + BUDGET;
        let mut saw_retryable = false;
        let mut probes = 0;
        loop {
            match self.http.post(url, "", &self.credentials) {
                Ok(body) => return Ok(BranchPostOutcome::Body(body)),
                Err(err) => {
                    // Ambiguous transport failures (lost
                    // response) carry no status/flag: the
                    // shared classification reads status and
                    // kind, like the changestate sibling.
                    let retryable = err.is_ambiguous_mutation_failure();
                    // Auth failure stops everything: no probe
                    // (another credential presentation), no
                    // re-POST. Uncertainty from an earlier
                    // retryable POST is preserved.
                    if matches!(err.status(), Some(401 | 403))
                        || (err.kind() == ErrorKind::AuthFailed && !err.may_have_applied())
                    {
                        let err = if saw_retryable {
                            err.with_may_have_applied()
                        } else {
                            err
                        };
                        return Err(map_err(err));
                    }
                    if !eligible || (!retryable && !saw_retryable) {
                        // An ineligible ambiguous POST may still
                        // have landed: flag the uncertainty even
                        // though no probe can verify it.
                        let err = if retryable {
                            err.with_may_have_applied()
                        } else {
                            err
                        };
                        return Err(map_err(err));
                    }
                    if retryable {
                        saw_retryable = true;
                        // The shared cadence admission: an
                        // unusable `Retry-After` or a past-cap
                        // wait returns the error instead of
                        // re-POSTing sooner than asked; the
                        // shared deadline admission only sleeps
                        // when the full delay fits inside the
                        // budget and re-checks on wake.
                        let answered = match err.status() {
                            Some(status) => format!("answered {status}"),
                            None => "failed ambiguously (may have applied)".to_string(),
                        };
                        let admitted = crate::http::cadence_retry_delay(
                            err.retry_after_signal(),
                            err.kind(),
                            CADENCE,
                        )
                        .is_some_and(|delay| {
                            crate::obs::client::admit_retry_delay(
                                self.retry_clock.as_ref(),
                                deadline,
                                delay,
                            )
                        });
                        if admitted {
                            probes += 1;
                            let verdict = match probe(self) {
                                BranchTargetProbe::Present => {
                                    self.debug.emit(&format!(
                                        "retry: branch {what} {answered}, probe {probes} within {} budget: target landed",
                                        Self::format_budget(BUDGET)
                                    ));
                                    return Ok(BranchPostOutcome::Landed(landed()));
                                }
                                BranchTargetProbe::Partial => {
                                    self.debug.emit(&format!(
                                        "retry: branch {what} {answered}, probe {probes} within {} budget: target partially landed, not retrying",
                                        Self::format_budget(BUDGET)
                                    ));
                                    return Err(partial_err(err));
                                }
                                BranchTargetProbe::Absent => "target absent, re-posting",
                                BranchTargetProbe::Unknown(_) => "target unknown, re-posting",
                                BranchTargetProbe::AuthFailed(probe_err) => {
                                    return Err(verification_refused(err, probe_err));
                                }
                            };
                            self.debug.emit(&format!(
                                "retry: branch {what} {answered}, probe {probes} within {} budget: {verdict}",
                                Self::format_budget(BUDGET)
                            ));
                            continue;
                        }
                    }
                    // No retry is admitted, or the error is
                    // definitive after a retryable one: probe
                    // once before propagating, so a branch
                    // that landed behind the error is the
                    // result, not a failure the caller retries
                    // into an existing target.
                    match probe(self) {
                        BranchTargetProbe::Present => {
                            return Ok(BranchPostOutcome::Landed(landed()));
                        }
                        BranchTargetProbe::Partial => return Err(partial_err(err)),
                        BranchTargetProbe::Absent => {}
                        BranchTargetProbe::AuthFailed(probe_err) => {
                            return Err(verification_refused(err, probe_err));
                        }
                        // Unknown final probe: an earlier POST
                        // may have landed — flag uncertainty,
                        // naming the probe failure when the
                        // read itself failed.
                        BranchTargetProbe::Unknown(probe_err) => {
                            let err = match probe_err {
                                Some(probe_err) => {
                                    let context = format!(
                                        "{}; the verification probe failed ({}), so the branch landing stands unverified",
                                        err.context, probe_err.context
                                    );
                                    err.with_context(context)
                                }
                                None => err,
                            };
                            return Err(map_err(err.with_may_have_applied()));
                        }
                    }
                    return Err(map_err(err));
                }
            }
        }
    }

    /// Resolve the source a branch of `package` in `project`
    /// would link, once: the recorded devel package when one
    /// is registered and `no_devel_project` is false, else
    /// the named package itself. The Factory guard and the
    /// live branch judge this same resolution, so a route
    /// the guard would refuse can never be observed by a
    /// second, independent meta read and still POST to
    /// Factory, and no meta or obsinfo GET repeats.
    ///
    /// The scmsync URL is the resolved source meta's
    /// `<scmsync>` text, or its `_scmsync.obsinfo` `url` +
    /// `revision` when the meta carries none — Factory
    /// packages carry no `<scmsync>` in meta; a blank value
    /// counts as none. Both metas are read authenticated: a
    /// package that exists but is hidden from the public
    /// read is still refused here, where a public read would
    /// have answered NotFound and let the branch freeze a
    /// snapshot. No scmsync source when neither the meta nor
    /// the `_scmsync.obsinfo` carries one, and none when an
    /// authenticated read answers 404 — a genuinely missing
    /// source is not refused here; the branch POST produces
    /// the authoritative error. A 410 is gone for good, not
    /// missing, and propagates like any other meta-read
    /// error. A project-level scmsync with no per-package
    /// `<scmsync>` marker is deliberately not detected: only
    /// the resolved source's own meta or its
    /// `_scmsync.obsinfo` decides.
    ///
    /// A missing Factory package can still carry a
    /// devel-packages index entry naming its devel: the
    /// index is consulted on a meta 404 too, so a dropped
    /// package steers like a present one. No meta and no
    /// index entry is the new-package shape.
    ///
    /// The resolution also carries every source the branch
    /// link may legitimately name — the package itself, the
    /// project its meta lives in when inherited through a
    /// project link, its devel package, and the project that
    /// devel package's meta lives in when it is inherited —
    /// for verifying a landed branch target's linkinfo after
    /// a 5xx.
    fn resolve_branch_source(
        &self,
        project: &str,
        package: &str,
        no_devel_project: bool,
    ) -> Result<BranchSourceResolution, GeectlError> {
        let mut expected_sources = vec![(project.to_string(), package.to_string())];
        // Only a 404 is an absent source: a 410 is gone for
        // good, and reading it as absent would let the branch
        // proceed past the scmsync guard on a dead source.
        let meta = match self.package_meta(project, package) {
            Ok(meta) => Some(meta),
            Err(err) if err.status() == Some(404) => None,
            Err(err) => return Err(err),
        };
        let Some(meta) = meta else {
            // Missing source. Only Factory consults the index
            // here (and only without the override): a recorded
            // devel still steers the guard, and its scmsync
            // state decides the advice.
            if project != FACTORY_PROJECT || no_devel_project {
                return Ok(BranchSourceResolution {
                    scmsync_source: None,
                    expected_sources,
                    recorded_devel: None,
                    source_exists: false,
                    devel_scmsync_lookup_error: None,
                });
            }
            let recorded_devel = self.devel_packages_lookup(package)?;
            let Some((devel_project, devel_package)) = &recorded_devel else {
                return Ok(BranchSourceResolution {
                    scmsync_source: None,
                    expected_sources,
                    recorded_devel: None,
                    source_exists: false,
                    devel_scmsync_lookup_error: None,
                });
            };
            if !expected_sources.contains(&(devel_project.clone(), devel_package.clone())) {
                expected_sources.push((devel_project.clone(), devel_package.clone()));
            }
            // A recorded devel naming the missing package
            // itself needs no second meta read: the 404
            // above already answered it.
            let (scmsync_source, devel_scmsync_lookup_error) =
                if devel_project == project && devel_package == package {
                    (None, None)
                } else {
                    self.devel_scmsync_source(devel_project, devel_package, &mut expected_sources)
                };
            return Ok(BranchSourceResolution {
                scmsync_source,
                expected_sources,
                recorded_devel,
                source_exists: false,
                devel_scmsync_lookup_error,
            });
        };
        if meta.project != project || meta.name != package {
            expected_sources.push((meta.project.clone(), meta.name.clone()));
        }
        // The recorded devel: the meta's `<devel>`, or, for a
        // Factory package whose meta records none, the
        // devel-packages index. A failed index read propagates:
        // the route is unknown, never silently the named source.
        let recorded_devel = if no_devel_project {
            None
        } else {
            self.recorded_devel(project, package, meta.devel.as_ref())?
        };
        if let Some(devel) = &recorded_devel
            && !expected_sources.contains(devel)
        {
            expected_sources.push(devel.clone());
        }
        let (source_project, source_package) = match &recorded_devel {
            Some((devel_project, devel_package)) => (devel_project.clone(), devel_package.clone()),
            None => (project.to_string(), package.to_string()),
        };
        let (scmsync_source, devel_scmsync_lookup_error) = if source_project == project
            && source_package == package
        {
            let scmsync = self.package_scmsync(meta.scmsync, &source_project, &source_package)?;
            let source = scmsync
                .filter(|url| !url.trim().is_empty())
                .map(|url| (source_project, source_package, url));
            (source, None)
        } else if project == FACTORY_PROJECT && source_project != FACTORY_PROJECT {
            // The guard refuses Factory either way; capture
            // a lookup failure for its advice instead of
            // masking it as a confirmed non-SCM devel.
            self.devel_scmsync_source(&source_project, &source_package, &mut expected_sources)
        } else {
            // The devel package is the branch source: its
            // meta and obsinfo reads propagate, like the
            // named source's.
            let (source, lookup_error) =
                self.devel_scmsync_source(&source_project, &source_package, &mut expected_sources);
            if let Some(err) = lookup_error {
                return Err(err);
            }
            (source, None)
        };
        Ok(BranchSourceResolution {
            scmsync_source,
            expected_sources,
            recorded_devel,
            source_exists: true,
            devel_scmsync_lookup_error,
        })
    }

    /// The scmsync source of a recorded devel package, read
    /// once: its meta, then its obsinfo when the meta
    /// carries no `<scmsync>`. A missing devel package
    /// (404) is no scmsync source and no lookup error — the
    /// missing-package fallback. Any other failure (403,
    /// 5xx, a malformed obsinfo) returns as the lookup
    /// error beside no source, for the caller to propagate
    /// or surface in its refusal. The devel package may
    /// itself be inherited through a project link: its meta
    /// then names the owning project, and a landed branch's
    /// linkinfo names that pair, not the registered devel
    /// pair — both join `expected_sources`.
    fn devel_scmsync_source(
        &self,
        devel_project: &str,
        devel_package: &str,
        expected_sources: &mut Vec<(String, String)>,
    ) -> DevelScmsyncLookup {
        let devel_meta = match self.package_meta(devel_project, devel_package) {
            Ok(meta) => meta,
            Err(err) if err.status() == Some(404) => return (None, None),
            Err(err) => return (None, Some(err)),
        };
        let resolved = (devel_meta.project.clone(), devel_meta.name.clone());
        if !expected_sources.contains(&resolved) {
            expected_sources.push(resolved);
        }
        match self.package_scmsync(devel_meta.scmsync, devel_project, devel_package) {
            Ok(scmsync) => (
                scmsync
                    .filter(|url| !url.trim().is_empty())
                    .map(|url| (devel_project.to_string(), devel_package.to_string(), url)),
                None,
            ),
            Err(err) => (None, Some(err)),
        }
    }

    /// The refusal for branching a scmsync-managed Factory
    /// package directly: its sources live in git, so the route
    /// is a fork plus a scmsync branch package, never a plain
    /// OBS branch freezing a snapshot.
    fn scmsync_factory_refusal(project: &str, package: &str, url: &str) -> GeectlError {
        GeectlError::new(
            ErrorKind::InvalidInput,
            format!(
                "refusing to branch {project}/{package} directly: it is scmsync-managed (syncs from {}); branch the git repository instead: fork it with gitea repo-fork and create the branch package from the fork with remote create-package --scmsync <fork-url>#<branch>",
                crate::url::sanitize_url_for_error(url),
            ),
        )
    }

    /// Refuse branching `openSUSE:Factory` directly, judged
    /// on the one resolution the live branch also uses: the
    /// branch belongs on the devel package, and a Factory
    /// branch links the wrong source. The recorded devel is
    /// the Factory meta's `<devel>` or the devel-packages
    /// index entry; a failed lookup propagates, so an unknown
    /// route never branches Factory silently. An existing
    /// Factory package with no recorded devel also refuses:
    /// the registration may simply be missing or broken, so
    /// forcing Factory is an explicit decision, never the
    /// silent default. `--no-devel-project` is that explicit
    /// override, but a scmsync-managed Factory source still
    /// refuses, override or not. A package that does not
    /// exist in Factory yet and carries no index entry
    /// proceeds, which is the `--new-package` shape, as does
    /// a recorded devel of Factory itself (unless that
    /// source is scmsync-managed). A scmsync-managed devel
    /// steers to the git route instead of an OBS branch of
    /// the devel project; a failed devel scmsync lookup
    /// refuses with the SCM route unverified, never as a
    /// confirmed non-SCM package. Runs before the dry-run
    /// plan, so a plan never promises a refused branch.
    fn refuse_factory_direct_branch(
        project: &str,
        package: &str,
        options: &BranchOptions,
        resolution: &BranchSourceResolution,
    ) -> Result<(), GeectlError> {
        if project != FACTORY_PROJECT {
            return Ok(());
        }
        if options.no_devel_project {
            // The override forces the Factory source without
            // consulting the index, but a scmsync-managed
            // Factory package still cannot be branched.
            if let Some((_, _, url)) = &resolution.scmsync_source {
                return Err(Self::scmsync_factory_refusal(project, package, url));
            }
            return Ok(());
        }
        let Some((devel_project, devel_package)) = &resolution.recorded_devel else {
            // No recorded devel. A package that does not exist
            // in Factory yet is the new-package shape and
            // proceeds; an existing one refuses, and a
            // scmsync-managed one steers to git first.
            if !resolution.source_exists {
                return Ok(());
            }
            if let Some((_, _, url)) = &resolution.scmsync_source {
                return Err(Self::scmsync_factory_refusal(project, package, url));
            }
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!(
                    "refusing to branch {project}/{package} directly: it has no recorded devel project (neither its package meta nor the devel-packages index records one); check the devel registration, or pass --no-devel-project to force the Factory source"
                ),
            ));
        };
        if devel_project == FACTORY_PROJECT {
            // Factory is the recorded route, but a
            // scmsync-managed source still cannot be branched.
            // Name the requested package and the resolved
            // devel source, which may carry a different name.
            if let Some((_, _, url)) = &resolution.scmsync_source {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!(
                        "refusing to branch {project}/{package} directly: its recorded devel source {devel_project}/{devel_package} is scmsync-managed (syncs from {}); branch the git repository instead: fork it with gitea repo-fork and create the branch package from the fork with remote create-package --scmsync <fork-url>#<branch>",
                        crate::url::sanitize_url_for_error(url),
                    ),
                ));
            }
            return Ok(());
        }
        if let Some((_, _, url)) = &resolution.scmsync_source {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!(
                    "refusing to branch {project}/{package} directly: its devel package {devel_project}/{devel_package} is scmsync-managed (syncs from {}); branch the git repository instead with branch create --project {devel_project} --package {devel_package}, or pass --no-devel-project to force the Factory source",
                    crate::url::sanitize_url_for_error(url),
                ),
            ));
        }
        if let Some(err) = &resolution.devel_scmsync_lookup_error {
            // The devel meta or obsinfo read failed (not a
            // 404): keep refusing Factory, but the SCM route
            // is unverified, not confirmed non-SCM.
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!(
                    "refusing to branch {project}/{package} directly: its devel package is {devel_project}/{devel_package}, but the SCM route could not be verified (devel lookup failed: {err}); branch that instead (--project {devel_project} --package {devel_package}), or pass --no-devel-project to force the Factory source"
                ),
            ));
        }
        Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!(
                "refusing to branch {project}/{package} directly: its devel package is {devel_project}/{devel_package}; branch that instead (--project {devel_project} --package {devel_package}), or pass --no-devel-project to force the Factory source"
            ),
        ))
    }

    /// Branch package `package` in project `project` on OBS (`POST
    /// /source/<project>/<package>?cmd=branch`) and return where the
    /// branch landed. Requires credentials (validated at client
    /// construction). In dry-run the branch is recorded in the plan and
    /// nothing is branched — the guard refuses up front, before the
    /// plan (see [`refuse_maintained_product_target`]) — and the result
    /// is `None`, like `upload_file` in dry-run.
    ///
    /// An agent branches the package it is about to change, so that
    /// the change is a package like any other: the branch is where the
    /// spec and `.changes` edits land before a submit request is
    /// filed from it. The link source resolves through the package's
    /// devel project when one is registered, unless
    /// `no_devel_project` is set; a package inherited through a
    /// project link branches from the project it is inherited from.
    ///
    /// `new_package` is the server's two-step for a package that does
    /// not exist yet (or only exists through a project link): when the
    /// source does not exist yet the call sends `missingok`, when it
    /// already exists it sends `newinstance`. A `newinstance` branch
    /// also copies the source's devel package sources in when the
    /// source has a devel project. The two cases are told
    /// apart by reading the source first, because the transport
    /// reports a failed call by status only and the server's
    /// `not_missing` error code does not survive it.
    ///
    /// A scmsync-managed source is refused before any POST: the
    /// source meta is read authenticated first (and the devel source's
    /// meta when a devel project is registered and `no_devel_project`
    /// is not set), and a non-empty scmsync on the resolved source —
    /// its `<scmsync>`, or its `_scmsync.obsinfo` when the meta
    /// carries none — fails with `InvalidInput` naming the source,
    /// the scmsync URL, and the fork route. The obsinfo fallback
    /// reads only the resolved source, not both source and devel.
    /// A source whose authenticated meta read answers NotFound
    /// proceeds to the branch POST, which produces the authoritative
    /// error. A plain branch of a non-SCM source is one meta GET,
    /// one obsinfo GET, one branch-target probe GET, and one POST;
    /// a devel branch adds the devel source's meta read (and its
    /// obsinfo read when its meta carries no scmsync). The
    /// Factory guard reads the same resolution, so a Factory
    /// branch — override included — adds no second meta or
    /// obsinfo GET; a Factory package whose meta records no
    /// devel adds the one devel-packages index GET.
    ///
    /// A server 5xx (or an ambiguous may-have-applied error)
    /// from the branch POST retries for a bounded 30 s when
    /// the target is determinable and proven absent first:
    /// the explicit target, or the server default
    /// `home:<user>:branches:<project>` when the credentials
    /// name a user. The pre-probe is the extra target GET
    /// above; a target already present, a probe that cannot
    /// prove absence, and `force` all keep the single-POST
    /// behaviour — as do `extend_package_names` (the server
    /// renames the target package with the source project, so
    /// the unextended name is the wrong probe target),
    /// `maintenance` (the server names per-instance target
    /// packages, or creates the incident project), and
    /// `new_package` (the landed shape is not a plain link
    /// to verify). After each retryable error the target is
    /// probed again: a listing whose linkinfo names the
    /// resolved source synthesizes the result (the rpmcrab
    /// inject still runs), a target standing without that
    /// link stops as partially landed, and absent or unknown
    /// re-POSTs on a 5 s cadence honouring `Retry-After`.
    ///
    /// With `with_rpmcrab`, the rpmcrab stanza is injected into the
    /// branch project's prjconf after the branch lands, so rpmcrab
    /// is the default linter for every package build in it. The
    /// target is the server-resolved one: a fresh branch project
    /// gets the stanza added, an existing project gets it only when
    /// it is missing, and a partially-present stanza is completed
    /// rather than duplicated. The branch stands even when the
    /// inject fails — the error names the target and the failure.
    ///
    /// Success is the server's `<status code="ok"/>` carrying the
    /// branch target as `<data>` elements; any other body is a server
    /// error, never success.
    /// Branching `openSUSE:Factory` directly is refused when
    /// the package has a recorded devel project (meta or
    /// devel-packages index) and when an existing package has
    /// no recorded devel at all, in dry-run and live, unless
    /// `no_devel_project` forces the Factory source; see
    /// [`Self::refuse_factory_direct_branch`].
    ///
    /// `bypass` bypasses the opt-in devel-project write guard
    /// (`GEECTL_GUARD_DEVEL_WRITES=1`): without it, an opted-in
    /// guard refuses branching into the package's devel project
    /// — with an explicit target only; the server default is a
    /// home branch project, never a devel project.
    /// `options.force` only overwrites an existing target package
    /// on the server; it never bypasses the guard.
    ///
    pub fn branch_package(
        &self,
        project: &str,
        package: &str,
        options: &BranchOptions,
        dry_run: &DryRun,
        bypass: DevelGuardBypass,
    ) -> Result<Option<BranchResult>, GeectlError> {
        for (label, value) in [("project", project), ("package", package)] {
            if !valid_obs_name(value) {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!("invalid OBS {label} name: {value:?}"),
                ));
            }
        }
        if let Some(target) = &options.target_project
            && !valid_obs_name(target)
        {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("invalid OBS project name: {target:?}"),
            ));
        }
        if let Some(target) = &options.target_package
            && !valid_obs_name(target)
        {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("invalid OBS package name: {target:?}"),
            ));
        }
        for value in [
            &options.add_repositories_block,
            &options.add_repositories_rebuild,
        ]
        .into_iter()
        .flatten()
        {
            if !valid_obs_name(value) {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!("invalid OBS repository name: {value:?}"),
                ));
            }
        }
        // A maintained product is never branched into directly:
        // the route is `maintenance maintenance-branch` plus a
        // maintenance incident request. The `--maintenance` flag
        // names that route: with no explicit target the server
        // creates the incident project as the target, so it is
        // exempt; with an explicit target the request carries both
        // `target_project` and `maintenance=1`, so a maintained
        // target is refused either way. Without `--maintenance`
        // and no explicit target the server default is a `home:`
        // branch project, which is never a maintained product.
        if let Some(target) = &options.target_project {
            refuse_maintained_product_target(self, target, "branch-package", dry_run)?;
            // The opt-in devel-project guard, like the refusal
            // above: off by default, `--bypass-devel-guard`
            // bypasses it. Only an explicit target can be a devel
            // project — the server default is a home branch
            // project. It runs before the dry-run plan, so the plan
            // refuses a branch the live path would refuse.
            refuse_devel_project_target(
                self,
                target,
                options.target_package.as_deref().unwrap_or(package),
                "branch-package",
                bypass,
            )?;
        }
        // The Factory guard judges the same single resolution
        // the live branch uses, before the dry-run plan. Other
        // projects resolve after the plan, as before: a dry
        // run there reads no source meta.
        let factory_resolution = if project == FACTORY_PROJECT {
            let resolution =
                self.resolve_branch_source(project, package, options.no_devel_project)?;
            Self::refuse_factory_direct_branch(project, package, options, &resolution)?;
            Some(resolution)
        } else {
            None
        };
        // The dry-run guard: in dry-run the branch is recorded in the
        // plan and nothing is branched — The target is named when it is
        // known: the explicit target, or the server default when the
        // username is available from the credentials. The dry-run plan
        // names the target only when the caller gave one: otherwise it
        // says the server default instead of guessing it, and the
        // request omits the keys below so the server applies its own
        // default.
        let target_project = options
            .target_project
            .as_deref()
            .unwrap_or("the server default branch project");
        let target_package = options.target_package.as_deref().unwrap_or(package);
        // Detection (dry-run only): with an explicit target the
        // dry run reads the target's prjconf and says whether the
        // stanza is already there — a stanza the live inject would
        // skip plans as already present instead of a write. A
        // target that does not exist yet answers NotFound, so the
        // stanza is absent. With no explicit target the server
        // creates a fresh branch project, so there is no prjconf
        // to read and the stanza is absent by construction. The
        // option list already names "(with rpmcrab)", so this
        // suffix only adds the detection qualifier.
        let rpmcrab = if !options.with_rpmcrab || !dry_run.enabled() {
            ""
        } else {
            match &options.target_project {
                Some(target) => match self.project_config(target) {
                    Ok(config) if rpmcrab_stanza_present(&config) => " (stanza already present)",
                    // Best effort only: the qualifier says whether
                    // the stanza is already there, so any read
                    // failure plans without it instead of failing
                    // a dry run that needs no qualifier.
                    Ok(_) | Err(_) => "",
                },
                None => "",
            }
        };
        if !dry_run.allow(&format!(
            "branch package {project}/{package} to {target_project}/{target_package}{}{}{}",
            branch_option_suffix(options),
            plan_bypass_suffix(bypass),
            rpmcrab,
        )) {
            return Ok(None);
        }
        // An scmsync-managed source cannot be branched: its sources
        // live in git, so a plain branch would freeze a snapshot the
        // target can never refresh — osc refuses the same case
        // (`branch_pkg` in osc/core.py). The resolved source is the
        // devel package when one is registered and `no_devel_project`
        // is not set, mirroring the link source the branch itself
        // resolves through. The refusal names that source and its
        // scmsync URL, and the route: fork the git repository
        // (gitea repo-fork) and create the branch package from the
        // fork (remote create-package --scmsync <fork-url>#<branch>).
        // A source whose authenticated meta read answers 404
        // proceeds to the branch below: the POST produces the
        // authoritative error, as before. The check runs only live —
        // the dry-run guard above already returned.
        let BranchSourceResolution {
            scmsync_source,
            expected_sources,
            ..
        } = match factory_resolution {
            Some(resolution) => resolution,
            None => self.resolve_branch_source(project, package, options.no_devel_project)?,
        };
        if let Some((source_project, source_package, scmsync)) = scmsync_source {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!(
                    "cannot branch {source_project}/{source_package}: it is scmsync-managed (syncs from {}); branch the git repository instead: fork it with gitea repo-fork and create the branch package from the fork with remote create-package --scmsync <fork-url>#<branch>",
                    crate::url::sanitize_url_for_error(&scmsync)
                ),
            ));
        }
        let mut query: Vec<(&str, &str)> = vec![("cmd", "branch")];
        if let Some(target_project) = &options.target_project {
            query.push(("target_project", target_project));
        }
        if let Some(target_package) = &options.target_package {
            query.push(("target_package", target_package));
        }
        if options.no_devel_project {
            query.push(("ignoredevel", "1"));
        }
        if options.new_package {
            // The source's existence decides the flag: `missingok`
            // when the source does not exist yet, `newinstance`
            // when it already does (the server answers
            // `not_missing` to a `missingok` branch of an existing
            // source, and the transport does not carry the error
            // code back). A source inherited through a project link
            // reads as existing — the branch creates a new instance
            // of it.
            let source_url = build_url(&self.base, &["source", project, package], &[]);
            match self.http.get_with(&source_url, &self.credentials) {
                Ok(_) => query.push(("newinstance", "1")),
                Err(err) if err.status() == Some(404) => {
                    query.push(("missingok", "1"));
                }
                Err(err) => return Err(err),
            }
        }
        if options.force {
            query.push(("force", "1"));
        }
        if let Some(rev) = &options.revision {
            query.push(("rev", rev));
        }
        if let Some(linkrev) = &options.linkrev {
            query.push(("linkrev", linkrev));
        }
        if let Some(comment) = &options.comment {
            query.push(("comment", comment));
        }
        if options.noaccess {
            query.push(("noaccess", "1"));
        }
        if options.add_repositories {
            query.push(("add_repositories", "1"));
            if let Some(block) = &options.add_repositories_block {
                query.push(("add_repositories_block", block));
            }
            if let Some(rebuild) = &options.add_repositories_rebuild {
                query.push(("add_repositories_rebuild", rebuild));
            }
        }
        if options.extend_package_names {
            query.push(("extend_package_names", "1"));
        }
        if options.maintenance {
            query.push(("maintenance", "1"));
        }
        let url = build_url(&self.base, &["source", project, package], &query);
        // The 5xx retry target: determinable only from an
        // explicit target, or from the server default when the
        // credentials name a user. `force` overwrites an
        // existing target, so existence proves nothing;
        // `extend_package_names` renames the target package
        // with the source project, so the name at hand is the
        // wrong probe target; a maintenance branch names
        // per-instance packages (or a server-created incident
        // project no probe can name); and a `new_package`
        // branch does not land as a plain link the probe can
        // verify — all four keep the single-POST behaviour.
        // The pre-probe runs only for a determinable,
        // eligible-shaped target, and only a proven absence
        // makes the POST eligible: a present target or an
        // unknown probe keeps the single-POST behaviour.
        // Options the landed probe cannot verify (link only):
        // add_repositories/noaccess/revision/linkrev/comment
        // could be unapplied behind a landed link, so those
        // shapes keep single-POST, never synthesized success.
        let retry_target: Option<(String, String)> = if options.force
            || options.extend_package_names
            || options.maintenance
            || options.new_package
            || options.add_repositories
            || options.noaccess
            || options.revision.is_some()
            || options.linkrev.is_some()
            || options.comment.is_some()
        {
            None
        } else if let Some(target) = &options.target_project {
            Some((target.clone(), target_package.to_string()))
        } else {
            self.credentials.username().map(|user| {
                (
                    format!("home:{user}:branches:{project}"),
                    target_package.to_string(),
                )
            })
        };
        let eligible = match &retry_target {
            Some((target_project, target_package)) => {
                match self.branch_target_probe(target_project, target_package) {
                    BranchTargetProbe::Absent => true,
                    BranchTargetProbe::AuthFailed(err) => {
                        // The probe's own error propagates — a
                        // 403 stays a 403 with the server's
                        // summary. (A maintenance branch never
                        // pre-probes: its target is not
                        // determinable here, so no `:Update`
                        // fallback mapping applies at this site.)
                        let context =
                            format!("branch target probe failed, not posting: {}", err.context);
                        return Err(err.with_context(context));
                    }
                    _ => false,
                }
            }
            None => false,
        };
        // A permission denial on a maintenance branch names the
        // `:Update` fallback: branch the package from the `:Update`
        // project instead. A plain branch has no such route, so its
        // denial propagates as-is.
        let outcome = self.post_branch_with_5xx_retry(
            &url,
            eligible,
            &|client: &Self| match &retry_target {
                Some((target_project, target_package)) => {
                    client.branch_landed_probe(target_project, target_package, &expected_sources)
                }
                None => BranchTargetProbe::Unknown(None),
            },
            &|| {
                let (target_project, target_package) = retry_target
                    .clone()
                    .expect("a landed probe implies a determinable target");
                BranchResult {
                    source_project: project.to_string(),
                    source_package: package.to_string(),
                    target_project,
                    target_package,
                    rpmcrab: None,
                }
            },
            &|err| {
                if options.maintenance {
                    map_maintenance_permission_denied(
                        err,
                        &format!("branching {project}/{package} as a maintenance incident"),
                    )
                } else {
                    err
                }
            },
            &format!("{project}/{package}"),
        )?;
        let parsed = match outcome {
            BranchPostOutcome::Body(body) => parse_branch_result(&body),
            BranchPostOutcome::Landed(result) => Some(result),
        };
        match parsed {
            Some(mut result) => {
                if options.with_rpmcrab {
                    // The branch already landed: the inject runs
                    // after it, on the server-resolved target
                    // project — a fresh branch project or an
                    // existing one the branch was aimed at. When the
                    // stanza is already there, nothing is written.
                    // An inject failure fails the command, but the
                    // branch stands: the error says so, naming the
                    // target, so the branch is never silently lost.
                    let inject = self
                        .inject_rpmcrab_into_project_config(&result.target_project, dry_run)
                        .map_err(|err| {
                            GeectlError::new(
                                err.kind(),
                                format!(
                                    "branched {project}/{package} to {target_project}/{target_package}, but injecting the rpmcrab stanza into {target_project} failed: {err}",
                                    target_project = result.target_project,
                                    target_package = result.target_package,
                                ),
                            )
                            .with_status_opt(err.status())
.with_retry_after_signal(err.retry_after_signal())
                        })?;
                    result.rpmcrab = Some(inject);
                }
                Ok(Some(result))
            }
            None => Err(GeectlError::new(
                ErrorKind::ServerError,
                format!("unexpected OBS branch response for package {project}/{package}"),
            )),
        }
    }

    /// Fork a git-backed package on OBS (`POST
    /// /source/<project>/<package>?cmd=fork&scmsync=<url>`): the server
    /// creates the target package (or project, for package
    /// `"_project"`) wired to the fork's scmsync URL, with no source
    /// copy — the sync backend clones the URL. Requires OBS credentials
    /// (validated at client construction). This is the OBS half of the
    /// `branch` composite (`GiteaClient::branch`); it is not a
    /// standalone operation: the composite calls this only live. The
    /// composite guards the target once before calling this (see
    /// [`refuse_maintained_product_target`]), so this function guards
    /// nothing itself. `target_project` / `target_package` are omitted
    /// when `None`, so the server applies its defaults
    /// (`home:<user>:branches:<project>` and the package name); the
    /// answer names the actual targets.
    ///
    /// A server 5xx (or an ambiguous may-have-applied error)
    /// retries on the branch terms when the target is
    /// determinable — explicit, or the server default when
    /// the credentials name a user — and first proven absent
    /// as this fork: no target package, or (project fork) a
    /// target project not yet carrying the fork's scmsync.
    /// A landed fork is verified by the target meta's
    /// scmsync naming this fork exactly; a target standing
    /// with another scmsync stops as partially landed. An
    /// existing target (the re-fork that rewires it), an
    /// unknown probe, and username-less credentials with no
    /// explicit target keep the single-POST behaviour. The
    /// probe is the only read this adds: the maintained-
    /// product guard still runs once, in the composite.
    pub(crate) fn fork_package(
        &self,
        project: &str,
        package: &str,
        scmsync: &str,
        target_project: Option<&str>,
        target_package: Option<&str>,
    ) -> Result<BranchResult, GeectlError> {
        for (label, value) in [("project", project), ("package", package)] {
            if !valid_obs_name(value) {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!("invalid OBS {label} name: {value:?}"),
                ));
            }
        }
        if let Some(target) = target_project
            && !valid_obs_name(target)
        {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("invalid OBS target project name: {target:?}"),
            ));
        }
        if let Some(target) = target_package
            && !valid_obs_name(target)
        {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("invalid OBS target package name: {target:?}"),
            ));
        }
        validate_fork_target_package(package, target_package)?;
        let mut query: Vec<(&str, &str)> = vec![("cmd", "fork"), ("scmsync", scmsync)];
        if let Some(target_project) = target_project {
            query.push(("target_project", target_project));
        }
        if let Some(target_package) = target_package {
            query.push(("target_package", target_package));
        }
        let url = build_url(&self.base, &["source", project, package], &query);
        // The 5xx retry target, on the branch terms: the
        // explicit target, or the server default when the
        // credentials name a user; only a target proven
        // absent as this fork makes the POST eligible.
        let retry_target: Option<(String, String)> = match target_project {
            Some(target) => Some((
                target.to_string(),
                target_package.unwrap_or(package).to_string(),
            )),
            None => self.credentials.username().map(|user| {
                (
                    format!("home:{user}:branches:{project}"),
                    target_package.unwrap_or(package).to_string(),
                )
            }),
        };
        let eligible = match &retry_target {
            Some((target_project, target_package)) => {
                match self.fork_target_probe(package, target_project, target_package, scmsync) {
                    BranchTargetProbe::Absent => true,
                    BranchTargetProbe::AuthFailed(err) => {
                        // The probe's own error propagates — a
                        // 403 stays a 403 with the server's
                        // summary.
                        let context =
                            format!("fork target probe failed, not posting: {}", err.context);
                        return Err(err.with_context(context));
                    }
                    _ => false,
                }
            }
            None => false,
        };
        let outcome = self.post_branch_with_5xx_retry(
            &url,
            eligible,
            &|client: &Self| match &retry_target {
                Some((target_project, target_package)) => {
                    client.fork_target_probe(package, target_project, target_package, scmsync)
                }
                None => BranchTargetProbe::Unknown(None),
            },
            &|| {
                let (target_project, target_package) = retry_target
                    .clone()
                    .expect("a landed probe implies a determinable target");
                BranchResult {
                    source_project: project.to_string(),
                    source_package: package.to_string(),
                    target_project,
                    target_package,
                    rpmcrab: None,
                }
            },
            &|err| err,
            &format!("fork {project}/{package}"),
        )?;
        let parsed = match outcome {
            BranchPostOutcome::Body(body) => parse_fork_result(&body, package),
            BranchPostOutcome::Landed(result) => Some(result),
        };
        match parsed {
            Some(result) => Ok(result),
            None => Err(GeectlError::new(
                ErrorKind::ServerError,
                format!("unexpected OBS fork response for package {project}/{package}"),
            )),
        }
    }

    /// Copy package `source_package` in project `source_project` to
    /// `target_package` in project `target_project` on OBS (`POST
    /// /source/<target>/<target package>?cmd=copy`) and return the new
    /// revision number. Requires credentials (validated at client
    /// construction). In dry-run the copy is recorded in the plan and
    /// nothing is copied — the guard refuses up front, before the plan
    /// (see [`refuse_maintained_product_target`]) — and the result is
    /// `None`, like `upload_file` in dry-run.
    ///
    /// An agent copies a package to fork its content into another
    /// project (or under another name) without the link a branch
    /// carries: the copy is a standalone package, and the server
    /// builds the target meta from the source meta itself, so the
    /// caller never writes one. Copying a package onto itself needs
    /// `expand` or a revision — without either the server has nothing
    /// to copy, and the call is refused client-side with that reason
    /// instead of failing on the server.
    ///
    /// Success is the backend's `<revision>` document carrying the
    /// new revision number, not a `<status code="ok"/>`: the
    /// controller passes the backend's answer back, so a status check
    /// would read every successful copy as a failure (the same shape
    /// as `upload_file`).
    pub fn copy_package(
        &self,
        source_project: &str,
        source_package: &str,
        target_project: &str,
        target_package: &str,
        options: &CopyOptions,
        dry_run: &DryRun,
    ) -> Result<Option<u64>, GeectlError> {
        for (label, value) in [
            ("project", source_project),
            ("package", source_package),
            ("project", target_project),
            ("package", target_package),
        ] {
            if !valid_obs_name(value) {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!("invalid OBS {label} name: {value:?}"),
                ));
            }
        }
        // A self-copy with nothing to copy from: the server dies
        // with "need a revision to copy", so refuse it here with the
        // reason instead of failing on the server. Pure validation
        // runs before the guards below: an invalid request must
        // not cost an authenticated lookup, and a transient guard
        // failure must not shadow the actionable InvalidInput.
        if source_project == target_project
            && source_package == target_package
            && !options.expand
            && options.revision.is_none()
        {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "copying a package onto itself needs expand or a revision",
            ));
        }
        // A maintained product is never written into directly:
        // the route is `maintenance maintenance-branch` plus a
        // maintenance incident request.
        refuse_maintained_product_target(self, target_project, "copy-package", dry_run)?;
        // The opt-in devel-project guard, like the refusal above:
        // off by default (`GEECTL_GUARD_DEVEL_WRITES=1` opts in),
        // `--force` bypasses it. It runs before the dry-run plan
        // in `copy_to`, so the plan refuses a copy the live path
        // would refuse.
        refuse_devel_project_target(
            self,
            target_project,
            target_package,
            "copy-package",
            options.force,
        )?;
        let mut query: Vec<(&str, &str)> = vec![
            ("cmd", "copy"),
            ("oproject", source_project),
            ("opackage", source_package),
        ];
        if let Some(rev) = &options.revision {
            query.push(("orev", rev));
        }
        if options.keep_link {
            query.push(("keeplink", "1"));
        }
        if options.expand {
            query.push(("expand", "1"));
        }
        if let Some(comment) = &options.comment {
            query.push(("comment", comment));
        }
        if options.noservice {
            query.push(("noservice", "1"));
        }
        if options.dont_update_source {
            query.push(("dontupdatesource", "1"));
        }
        if options.with_vrev {
            query.push(("withvrev", "1"));
        }
        self.copy_to(
            target_project,
            target_package,
            &query,
            &format!(
                "copy package {source_project}/{source_package} to {target_project}/{target_package}{}",
                copy_option_suffix(options),
            ),
            dry_run,
        )
    }

    /// Copy package `source_package` in project `source_project` to
    /// package `target_package` in project `target_project` on
    /// ANOTHER OBS instance (`target`): the cross-instance copy
    /// (`osc copypac --to-apiurl`). A server-side copy cannot span
    /// instances, so the transfer is client-side: the source's
    /// expanded file listing is read, each file is streamed
    /// through a temp file from the source and uploaded to the
    /// target from that file, so no file is buffered in memory
    /// and a source tarball past the transport's in-memory body
    /// cap copies whole. The copy is
    /// always expanded: a link package copies as its resolved
    /// files, never as a link — a kept link would point at the
    /// source instance. The source is read through the authenticated
    /// client, so a source the credentials cannot see fails closed
    /// here.
    ///
    /// The target client is built by the caller with the target
    /// instance's base URL and its own credentials: the CLI
    /// resolves the matching instance alias's credentials and
    /// never forwards the source instance's to the target; a
    /// failure on the target names the target instance.
    ///
    /// Server-side copy options have no meaning here and are refused
    /// with the reason instead of silently dropped: `keep_link`,
    /// `noservice`, `dont_update_source`, and `with_vrev`.
    /// `expand` is accepted and ignored: the copy is always
    /// expanded. `revision` pins the source revision copied.
    ///
    /// A `comment` is recorded on the target instance: the copied
    /// files are staged without a revision (`rev=repository`) and
    /// committed as ONE revision carrying the comment
    /// (`commitfilelist`), instead of one revision per uploaded
    /// file. The commit's file list is the target's existing files
    /// overridden by the copied ones, so a target-only file is
    /// preserved, never dropped by the commit; a target `_link` is
    /// kept (`keeplink`), and `_service:` files are omitted from
    /// the list, as in every commit. The target listing's identity
    /// (`rev`/`srcmd5`) is re-read after staging, before the
    /// commit: a target that changed while the files staged
    /// refuses the copy instead of being overwritten by the stale
    /// list, and the caller re-runs it. The commit records a
    /// username, so target credentials carrying none (a Bearer
    /// token) refuse a commented copy before any read. When
    /// nothing is copied — every file already identical, or an
    /// empty source — no revision is created and the comment
    /// is not recorded, exactly as an uncommented copy creates no
    /// revision then. A failure before the commit lands leaves no
    /// partial revision behind (the created package and the staged
    /// files may remain); the caller re-runs the copy to finish it.
    ///
    /// Files already identical on the target (same name and md5)
    /// are skipped without a download, so a retry after a partial
    /// copy is cheap — but a failure mid-copy still leaves a
    /// partial target behind, exactly like osc: the caller re-runs
    /// the copy to finish it. `_service:` files are never copied;
    /// the `_service` definition itself is, so the target's
    /// services regenerate them. A link that did not resolve
    /// fails the expanded listing read, before the target package
    /// is created.
    ///
    /// Downloads are pinned to the listing's `srcmd5`, so a file
    /// that changes on the source between the listing and the
    /// download cannot slip into the copy, and capped at the
    /// listing's size when it carries one: a body larger than
    /// its listing fails with `ContentTooLarge` during the
    /// streamed read, leaving at most the listed size on disk.
    /// A size-less listing has no trustworthy bound and streams
    /// whole to the temp file. The temp file is removed when
    /// the file's transfer finishes, on failure too.
    ///
    /// Returns the target revision after the copy, and how many
    /// files were copied and skipped. The revision is None when
    /// nothing was uploaded: in dry-run, or when every file was
    /// already identical on the target. With a comment it is the
    /// single commit's revision. The target package is
    /// created (with the source's title and description) only when
    /// it does not exist yet; an existing target's meta is never
    /// overwritten. The target project must already exist.
    // Eight arguments: `copy_package`'s seven, plus the target
    // client. A coordinates struct would break the library's
    // positional convention for exactly this one op.
    #[allow(clippy::too_many_arguments)]
    pub fn copy_package_to_instance(
        &self,
        target: &ObsClient,
        source_project: &str,
        source_package: &str,
        target_project: &str,
        target_package: &str,
        options: &CopyOptions,
        dry_run: &DryRun,
    ) -> Result<CrossInstanceCopyResult, GeectlError> {
        for (label, value) in [
            ("project", source_project),
            ("package", source_package),
            ("project", target_project),
            ("package", target_package),
        ] {
            if !valid_obs_name(value) {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!("invalid OBS {label} name: {value:?}"),
                ));
            }
        }
        // The server-side copy options have no meaning for a
        // client-side copy: refuse them with the reason instead of
        // silently dropping a flag the caller explicitly set. Pure
        // validation runs before the guards below: an invalid
        // request must not cost an authenticated lookup, and a
        // transient guard failure must not shadow the actionable
        // InvalidInput.
        if options.keep_link {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "keeping the link across instances would point the target's link at the source instance; copy without --keep-link to copy the expanded files",
            ));
        }
        if options.comment.is_some() && target.credentials.username().is_none() {
            // The comment is recorded by a commit on the target,
            // and the commit records a username: credentials
            // carrying none cannot record it. Refuse here, before
            // the guards and any write, instead of staging the
            // files and failing at the commit.
            return Err(GeectlError::new(
                ErrorKind::ConfigError,
                format!(
                    "a comment on a cross-instance copy is recorded by a commit on the target instance, and the commit records a username the target credentials do not carry — {OBS_BEARER_USERNAME_GUIDANCE}"
                ),
            ));
        }
        if options.noservice {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "noservice is a server-side copy option and has no meaning for a client-side copy; the copied _service file runs on the target",
            ));
        }
        if options.dont_update_source {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "dont-update-source is meaningful only when copying a link onto its target on the same instance",
            ));
        }
        if options.with_vrev {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "with-vrev is a server-side copy option and has no meaning for a client-side copy",
            ));
        }
        // A maintained product is never written into directly:
        // the route is `maintenance maintenance-branch` plus a
        // maintenance incident request. The lookup runs on the
        // target client, like the devel mapping below: the write
        // lands on the target instance, so the target's
        // maintenance attribute decides.
        refuse_maintained_product_target(target, target_project, "copy-package", dry_run)?;
        // The opt-in devel-project guard, like the refusal above:
        // it runs before the target package is created, so a
        // refused copy leaves nothing behind. The mapping is
        // resolved on the target client: the write lands on the
        // target instance, so the target's devel mapping decides
        // — the source instance's mapping may name a different
        // devel project. The per-file uploads below run unchecked:
        // the guards above already cleared this target with the
        // same force, so re-running them per file would read the
        // same attribute N+1 times for one copy.
        refuse_devel_project_target(
            target,
            target_project,
            target_package,
            "copy-package",
            options.force,
        )?;
        // Dry-run plans before any server read of the copy itself: it
        // needs no server. The maintained-product guard above already
        // ran its attribute read, recording an unverified marker in the
        // plan when it failed. The plan names the pinned revision and
        // the devel-guard bypass, like the same-instance copy: both
        // change what live copies and where it may write.
        let mut suffix_parts: Vec<String> = Vec::new();
        if let Some(revision) = &options.revision {
            suffix_parts.push(format!("revision {revision}"));
        }
        if let Some(comment) = &options.comment {
            suffix_parts.push(format!("comment {}", truncate_plan_text(comment)));
        }
        if options.force.bypasses() {
            suffix_parts.push("bypass-devel-guard".to_string());
        }
        let suffix = if suffix_parts.is_empty() {
            String::new()
        } else {
            format!(" ({})", suffix_parts.join(", "))
        };
        if !dry_run.allow(&format!(
            "copy package {source_project}/{source_package} to {target_project}/{target_package} on {}{suffix}",
            target.base,
        )) {
            return Ok(CrossInstanceCopyResult {
                revision: None,
                copied_files: 0,
                skipped_files: 0,
            });
        }
        let source_meta = self.package_meta(source_project, source_package)?;
        let listing =
            self.expanded_source_listing(source_project, source_package, &options.revision)?;
        // The download pin, parsed once before the target is
        // touched: the listing's srcmd5, else the requested
        // revision. A malformed pin refuses here instead of
        // after the target package is created.
        let download_pin = copied_file_pin(listing.srcmd5.as_deref(), &options.revision)?;
        // The target's files, read on the authenticated route: the
        // public route cannot see a private target package, and a
        // package the public route cannot see must not read as
        // missing — `create_package` would then overwrite its meta.
        // Only a 404 means "no target package yet": a 410 is
        // gone for good, and creating the package over it would
        // overwrite the gone target's meta. Any other read error
        // propagates too.
        let target_url = build_url(
            &target.base,
            &["source", target_project, target_package],
            &[],
        );
        // A commented copy also captures the target listing's
        // identity (rev/srcmd5): the commit list is built from
        // this listing, so the identity is re-read after staging
        // and a target that moved refuses the commit instead of
        // being overwritten by the stale list. None when the
        // target does not exist yet: the identity is captured
        // from the created package before staging.
        let (target_files, target_identity, target_exists) =
            match target.http.get_with(&target_url, &target.credentials) {
                Ok(body) => {
                    let identity = if options.comment.is_some() {
                        let (rev, _vrev, srcmd5) = parse_directory_rev(&body)?;
                        Some((rev, srcmd5))
                    } else {
                        None
                    };
                    (parse_directory(&body)?.entries, identity, true)
                }
                Err(err) if err.status() == Some(404) => (Vec::new(), None, false),
                Err(err) => return Err(err),
            };
        // Every copied name is validated before the target package
        // is created or a file is transferred: an invalid name
        // mid-copy would leave a partial target (and, uncommented,
        // partial revisions) behind a failure the listing already
        // showed.
        for entry in &listing.entries {
            if !entry.name.starts_with("_service:") && !valid_obs_filename(&entry.name) {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!("invalid OBS filename: {:?}", entry.name),
                ));
            }
        }
        // The copy classifies the source listing before the
        // target package is created, like the name validation
        // above: a duplicate name, a malformed md5, or an
        // unpinned entry with no md5 is knowable from the
        // listing, and refusing after creation would leave a
        // partial target behind.
        let (to_copy, skipped) = classify_copy_source(
            &listing,
            &target_files,
            source_project,
            source_package,
            download_pin.as_ref(),
        )?;
        if !target_exists {
            target.create_package(
                target_project,
                target_package,
                source_meta.title.as_deref().unwrap_or(""),
                source_meta.description.as_deref().unwrap_or(""),
                dry_run,
            )?;
        }
        if let Some(comment) = &options.comment {
            return self.copy_package_to_instance_with_comment(
                target,
                source_project,
                source_package,
                target_project,
                target_package,
                download_pin.as_ref(),
                &target_files,
                target_identity,
                &to_copy,
                skipped,
                comment,
                dry_run,
            );
        }
        let mut copied = 0usize;
        let mut last_revision: Option<u64> = None;
        for entry in &to_copy {
            let (_temp_dir, temp_file) = self.download_copied_file(
                source_project,
                source_package,
                entry,
                download_pin.as_ref(),
            )?;
            // The downloaded bytes are judged against the listing
            // md5 before they upload, like the commented copy's
            // staging: a file that changed between listing and
            // download is refused, never copied silently.
            if let Some(listed_md5) = &entry.md5 {
                let (downloaded_md5, _sha256) = hash_copied_file(&temp_file)?;
                if &downloaded_md5 != listed_md5 {
                    return Err(GeectlError::new(
                        ErrorKind::ServerError,
                        format!(
                            "the downloaded {} from {source_project}/{source_package} has md5 {downloaded_md5}, not the listing md5 {listed_md5}; refusing to copy changed bytes",
                            entry.name
                        ),
                    ));
                }
            }
            let revision = target.upload_file_from_path_unchecked(
                target_project,
                target_package,
                &entry.name,
                &temp_file,
                dry_run,
                options.force,
            )?;
            if let Some(revision) = revision {
                last_revision = Some(revision);
            }
            copied += 1;
        }
        Ok(CrossInstanceCopyResult {
            revision: last_revision,
            copied_files: copied,
            skipped_files: skipped,
        })
    }

    /// The commented cross-instance copy: stage the copied files
    /// on the target and commit them as one revision carrying
    /// `comment`. The caller has run the guards, the dry-run plan,
    /// the source-name validation, the source classification, and
    /// the target package creation. `target_identity` is the
    /// identity of the listing `target_files` came from, or None
    /// when this copy created the target package.
    /// See [`ObsClient::copy_package_to_instance`] for the contract.
    #[allow(clippy::too_many_arguments)]
    fn copy_package_to_instance_with_comment(
        &self,
        target: &ObsClient,
        source_project: &str,
        source_package: &str,
        target_project: &str,
        target_package: &str,
        download_pin: Option<&RevisionSpec>,
        target_files: &[SourceFile],
        target_identity: Option<TargetListingIdentity>,
        to_copy: &[&SourceFile],
        skipped: usize,
        comment: &str,
        dry_run: &DryRun,
    ) -> Result<CrossInstanceCopyResult, GeectlError> {
        if to_copy.is_empty() {
            // Nothing to commit: no revision, and the comment is
            // not recorded — the uncommented copy's no-op, kept.
            return Ok(CrossInstanceCopyResult {
                revision: None,
                copied_files: 0,
                skipped_files: skipped,
            });
        }
        // The commit's file list: the target's existing files, so
        // the commit preserves them instead of dropping every file
        // the source does not name. A target file the list cannot
        // carry — an invalid name, a missing or malformed md5 —
        // refuses the copy before staging: omitting it would
        // delete it in the committed revision. Service-generated
        // files are omitted, as in every commit: the target's
        // services regenerate them.
        let mut entries: BTreeMap<String, CommitFileEntry> = BTreeMap::new();
        for file in target_files {
            if file.name.starts_with("_service:") {
                continue;
            }
            if !valid_obs_filename(&file.name) {
                return Err(GeectlError::new(
                    ErrorKind::ServerError,
                    format!(
                        "the target file {:?} cannot be recorded in a commit file list, so a commented copy would drop it; refusing",
                        file.name
                    ),
                ));
            }
            let Some(md5) = file.md5.as_ref().filter(|md5| is_md5(md5)) else {
                return Err(GeectlError::new(
                    ErrorKind::ServerError,
                    format!(
                        "the target listing of {target_project}/{target_package} carries no usable md5 for {}, so a commented copy cannot preserve it in the commit file list; refusing",
                        file.name
                    ),
                ));
            };
            if let Some(existing) =
                entries.insert(file.name.clone(), CommitFileEntry::new(&file.name, md5))
                && existing.md5 != *md5
            {
                return Err(GeectlError::new(
                    ErrorKind::ServerError,
                    format!(
                        "the target listing of {target_project}/{target_package} names {} twice with different md5s; refusing to copy it with a comment",
                        file.name
                    ),
                ));
            }
        }
        // The identity the commit list was built from: captured
        // with the target listing, or — a target this copy just
        // created — read now, before staging. A created package
        // that already carries files was written by another
        // writer after the missing read; its files are not in
        // the commit list, so refuse instead of dropping them.
        let target_identity = match target_identity {
            Some(identity) => identity,
            None => {
                let (files, identity) =
                    read_commented_copy_target(target, target_project, target_package)?;
                if files.iter().any(|file| !file.name.starts_with("_service:")) {
                    return Err(commented_copy_target_moved_error(
                        target_project,
                        target_package,
                    ));
                }
                identity
            }
        };
        // Stage every copied file: no revision is created until
        // the commit below. The sha256 of each is kept for the
        // server's hash challenge; each temp file is dropped
        // once its stage lands.
        let mut sha256s: HashMap<String, String> = HashMap::new();
        for entry in to_copy {
            let (md5, sha256) = self.stage_copied_file(
                target,
                source_project,
                source_package,
                target_project,
                target_package,
                entry,
                download_pin,
                dry_run,
            )?;
            sha256s.insert(entry.name.clone(), sha256);
            entries.insert(entry.name.clone(), CommitFileEntry::new(&entry.name, &md5));
        }
        let copied = to_copy.len();
        // A target link stays a link: the copied files land as its
        // local files, like the per-file uploads of an uncommented
        // copy. The source never contributes a `_link` — the
        // expanded listing refuses one — so a listed `_link` is
        // the target's own.
        let keeplink = entries.contains_key("_link");
        let mut entries: Vec<CommitFileEntry> = entries.into_values().collect();
        // One validate pass: a complete file list commits there,
        // carrying the comment. Otherwise the answer names the
        // files still missing (a stage that raced, a hash
        // challenge): answer the challenge from the kept sha256s,
        // restage the missing, and run the final pass, bounded
        // like the working-copy commit.
        // The commit list was built from the target listing read
        // before staging: refuse if the target moved since, so a
        // concurrent target-only change is not deleted, reverted,
        // or resurrected by the stale list.
        refuse_if_commented_copy_target_moved(
            target,
            target_project,
            target_package,
            &target_identity,
        )?;
        let mut commit_options = CommitFilelistOptions::new(comment);
        commit_options.validate = true;
        commit_options.keeplink = keeplink;
        let answer = target
            .commit_filelist(
                target_project,
                target_package,
                &entries,
                &commit_options,
                dry_run,
            )?
            .ok_or_else(|| {
                GeectlError::new(
                    ErrorKind::InternalError,
                    "the commit file list returned no answer in live mode",
                )
            })?;
        if let Some(rev) = answer.rev {
            return Ok(CrossInstanceCopyResult {
                revision: Some(rev),
                copied_files: copied,
                skipped_files: skipped,
            });
        }
        let mut missing = answer.missing;
        let mut challenged = answer.hash_challenge;
        let mut attempts = 0;
        loop {
            for name in &challenged {
                let Some(sha256) = sha256s.get(name) else {
                    return Err(GeectlError::new(
                        ErrorKind::ServerError,
                        format!(
                            "the target challenged {name} for a sha256 the copy does not hold; refusing to commit the commented copy"
                        ),
                    ));
                };
                if let Some(entry) = entries.iter_mut().find(|entry| &entry.name == name) {
                    entry.sha256 = Some(sha256.clone());
                }
            }
            for name in &missing {
                // Only a copied file can be restaged: it is the
                // one whose bytes the source holds. A target-only
                // or identical file the server reports missing is
                // in the target's current revision, so the report
                // is malformed server data, not a stage to redo.
                let Some(entry) = to_copy.iter().find(|entry| &entry.name == name) else {
                    return Err(GeectlError::new(
                        ErrorKind::ServerError,
                        format!(
                            "the target reports {name} missing from the commented copy, but it was not a copied file; refusing to commit"
                        ),
                    ));
                };
                let (_, sha256) = self.stage_copied_file(
                    target,
                    source_project,
                    source_package,
                    target_project,
                    target_package,
                    entry,
                    download_pin,
                    dry_run,
                )?;
                sha256s.insert(name.clone(), sha256);
            }
            attempts += 1;
            refuse_if_commented_copy_target_moved(
                target,
                target_project,
                target_package,
                &target_identity,
            )?;
            let mut commit_options = CommitFilelistOptions::new(comment);
            commit_options.keeplink = keeplink;
            let answer = target
                .commit_filelist(
                    target_project,
                    target_package,
                    &entries,
                    &commit_options,
                    dry_run,
                )?
                .ok_or_else(|| {
                    GeectlError::new(
                        ErrorKind::InternalError,
                        "the commit file list returned no answer in live mode",
                    )
                })?;
            if answer.missing.is_empty() {
                let rev = answer.rev.ok_or_else(|| {
                    GeectlError::new(
                        ErrorKind::ServerError,
                        "the commented copy commit did not return a new revision",
                    )
                })?;
                return Ok(CrossInstanceCopyResult {
                    revision: Some(rev),
                    copied_files: copied,
                    skipped_files: skipped,
                });
            }
            if attempts >= 3 {
                return Err(GeectlError::new(
                    ErrorKind::ServerError,
                    format!(
                        "the target still reports files missing after staging them: {}",
                        answer.missing.join(", ")
                    ),
                ));
            }
            missing = answer.missing;
            challenged = answer.hash_challenge;
        }
    }

    /// Download one copied file from the source into a temp
    /// file, verify it against the listing's md5, and stage
    /// it on the target without a revision, streaming from
    /// the temp file. Returns the file's md5 and sha256,
    /// computed from the temp file in one pass: the md5 goes
    /// into the commit file list, the sha256 answers a hash
    /// challenge. A download whose md5 is not the listing's is
    /// refused before staging: the commit list would otherwise
    /// describe bytes the listing never named.
    #[allow(clippy::too_many_arguments)]
    fn stage_copied_file(
        &self,
        target: &ObsClient,
        source_project: &str,
        source_package: &str,
        target_project: &str,
        target_package: &str,
        entry: &SourceFile,
        download_pin: Option<&RevisionSpec>,
        dry_run: &DryRun,
    ) -> Result<(String, String), GeectlError> {
        let (_temp_dir, temp_file) =
            self.download_copied_file(source_project, source_package, entry, download_pin)?;
        let (md5, sha256) = hash_copied_file(&temp_file)?;
        if let Some(listed) = &entry.md5
            && *listed != md5
        {
            return Err(GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "the downloaded {} from {source_project}/{source_package} has md5 {md5}, not the listing's {listed}; refusing to stage it",
                    entry.name
                ),
            ));
        }
        target.put_file_staged_from_path(
            target_project,
            target_package,
            &entry.name,
            &temp_file,
            dry_run,
        )?;
        Ok((md5, sha256))
    }

    /// Read the source package's EXPANDED file listing (`?expand=1`):
    /// a link package lists as its resolved files, never as a
    /// `_link` entry. The requested revision pins the listing when
    /// set. An authenticated read of the source package.
    fn expanded_source_listing(
        &self,
        project: &str,
        package: &str,
        revision: &Option<String>,
    ) -> Result<DirectoryListing, GeectlError> {
        self.expanded_directory_listing(project, package, revision.as_deref())
    }

    /// Download one copied file into a fresh temp file,
    /// pinned to `download_pin` (the listing's `srcmd5`, else
    /// the requested revision): the pin reads exactly the
    /// files listed, never a newer revision that landed
    /// between the listing and the download. The streamed
    /// read is capped at the listing's `size` when it carries
    /// one, so a body larger than its listing refuses with
    /// `ContentTooLarge` during the read and at most the
    /// listed size reaches disk; a size-less listing streams
    /// whole. Either way nothing is buffered, so a file past
    /// the transport's in-memory body cap downloads whole.
    /// Returns the temp directory (kept alive by the caller
    /// until the upload lands; dropping it removes the file,
    /// on failure too) and the file's path inside it. An
    /// authenticated read, like the listing.
    fn download_copied_file(
        &self,
        project: &str,
        package: &str,
        entry: &SourceFile,
        download_pin: Option<&RevisionSpec>,
    ) -> Result<(tempfile::TempDir, PathBuf), GeectlError> {
        let temp_dir = tempfile::tempdir().map_err(|e| {
            GeectlError::new(
                ErrorKind::InternalError,
                format!("cannot create a temp directory for the cross-instance copy: {e}"),
            )
        })?;
        let temp_file = temp_dir.path().join("file");
        match entry.size {
            Some(size) => {
                self.download_source_to_file_capped(
                    project,
                    package,
                    &entry.name,
                    download_pin,
                    &temp_file,
                    size,
                )?;
            }
            None => {
                self.download_source_to_file(
                    project,
                    package,
                    &entry.name,
                    download_pin,
                    &temp_file,
                )?;
            }
        }
        Ok((temp_dir, temp_file))
    }

    /// Copy project `source_project` to project `target_project` on OBS
    /// (`POST /source/<target>?cmd=copy`). Requires credentials
    /// (validated at client construction). In dry-run the copy is
    /// recorded in the plan and nothing is copied.
    ///
    /// An agent copies a project to fork a whole project (its
    /// packages, flags, links, and repositories — the server copies
    /// them from the source project itself) under another name. The
    /// server runs the copy as a background job by default and
    /// answers `invoked`; with `no_delay` it runs synchronously and
    /// answers `ok`. Both are success here — the copy is accepted
    /// either way, and a queued copy lands asynchronously, so the
    /// caller polls for the target project when it needs it. A
    /// maintained-product target is refused before the plan
    /// (see [`refuse_maintained_product_target`]).
    pub fn copy_project(
        &self,
        source_project: &str,
        target_project: &str,
        options: &CopyProjectOptions,
        dry_run: &DryRun,
    ) -> Result<(), GeectlError> {
        for (label, value) in [("project", source_project), ("project", target_project)] {
            if !valid_obs_name(value) {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!("invalid OBS {label} name: {value:?}"),
                ));
            }
        }
        // A maintained product is never written into directly,
        // and a whole-project copy is a write into the target:
        // refused before the dry-run plan.
        refuse_maintained_product_target(self, target_project, "copy-project", dry_run)?;
        // The dry-run guard: in dry-run the copy is recorded in the
        // plan and nothing is copied —
        if !dry_run.allow(&format!(
            "copy project {source_project} to {target_project}{}",
            copy_project_option_suffix(options),
        )) {
            return Ok(());
        }
        let mut query: Vec<(&str, &str)> = vec![("cmd", "copy"), ("oproject", source_project)];
        if options.with_binaries {
            query.push(("withbinaries", "1"));
        }
        if options.with_history {
            query.push(("withhistory", "1"));
        }
        if options.make_older {
            query.push(("makeolder", "1"));
        }
        if options.make_origin_older {
            query.push(("makeoriginolder", "1"));
        }
        if options.noservice {
            query.push(("noservice", "1"));
        }
        if options.resign {
            query.push(("resign", "1"));
        }
        if let Some(comment) = &options.comment {
            query.push(("comment", comment));
        }
        if options.no_delay {
            query.push(("nodelay", "1"));
        }
        let url = build_url(&self.base, &["source", target_project], &query);
        let body = self.http.post(&url, "", &self.credentials)?;
        if parse_status_ok(&body) || parse_status_invoked(&body) {
            Ok(())
        } else {
            Err(GeectlError::new(
                ErrorKind::ServerError,
                format!("unexpected OBS copy-project response for project {target_project}"),
            ))
        }
    }

    /// POST a `cmd=copy` to the target package and return the new
    /// revision number. Shared by [`ObsClient::copy_package`] and the
    /// repair path, which copies with its own flags. The dry-run guard
    /// lives here, so both callers get it: in dry-run the copy is
    /// recorded in the plan and nothing is copied, and the result is
    /// `None`.
    fn copy_to(
        &self,
        target_project: &str,
        target_package: &str,
        query: &[(&str, &str)],
        plan_action: &str,
        dry_run: &DryRun,
    ) -> Result<Option<u64>, GeectlError> {
        if !dry_run.allow(plan_action) {
            return Ok(None);
        }
        let url = build_url(
            &self.base,
            &["source", target_project, target_package],
            query,
        );
        let body = self.http.post(&url, "", &self.credentials)?;
        match parse_revision(&body) {
            Some(rev) => Ok(Some(rev)),
            None => Err(GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "unexpected OBS copy response for package {target_project}/{target_package}"
                ),
            )),
        }
    }

    /// Set the devel project of package `package` in project `project`
    /// on OBS (`GET` then `PUT /source/<project>/<package>/_meta`), or
    /// remove it when `devel_project` is None. `devel_package` names a
    /// different package in the devel project (a cross-package
    /// mapping); it is ignored when `devel_project` is None. Requires
    /// credentials (validated at client construction). In dry-run the
    /// change is recorded in the plan and nothing is changed.
    ///
    /// An agent sets the devel project so the package resolves its
    /// branch source (and its submit target) through the right
    /// project: branching follows the devel project, so a package
    /// whose devel is wrong branches from the wrong place. The meta is
    /// PUT back only when the edit changes it — setting the devel that
    /// is already there makes no request.
    ///
    /// Success is the `<status code="ok"/>` body on the PUT; any
    /// other body is a server error, never success. A missing package
    /// reads as `NotFound` from the GET, before anything is written.
    /// The server refuses a devel whose package does not exist in
    /// the devel project, so the devel package must be created
    /// there first.
    /// `bypass` bypasses the opt-in devel-project write guard
    /// (`GEECTL_GUARD_DEVEL_WRITES=1`): without it, an opted-in
    /// guard refuses setting the devel project of a package in the
    /// package's devel project. A maintained-product project is
    /// refused before the plan.
    ///
    pub fn set_devel_project(
        &self,
        project: &str,
        package: &str,
        devel_project: Option<&str>,
        devel_package: Option<&str>,
        dry_run: &DryRun,
        bypass: DevelGuardBypass,
    ) -> Result<(), GeectlError> {
        for (label, value) in [("project", project), ("package", package)] {
            if !valid_obs_name(value) {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!("invalid OBS {label} name: {value:?}"),
                ));
            }
        }
        if let Some(devel) = devel_project
            && !valid_obs_name(devel)
        {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("invalid OBS project name: {devel:?}"),
            ));
        }
        if let Some(devel) = devel_package
            && !valid_obs_name(devel)
        {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("invalid OBS package name: {devel:?}"),
            ));
        }
        // The opt-in devel-project guard runs before the dry-run
        // plan, so the plan refuses a change the live path would refuse.
        refuse_maintained_product_target(self, project, "set-devel-project", dry_run)?;
        refuse_devel_project_target(self, project, package, "set-devel-project", bypass)?;
        // The read is authenticated with the client's validated
        // credentials, like the live path's read: the plan prints only
        // what it verified. Detection: a dry run reads the current meta
        // and runs the same document edit the live write runs, planning
        // the change only when the edit changes the document — setting
        // the devel that is already there (or unsetting one that is
        // not) plans as a skip instead, so the plan says what the dry
        // run in fact does. The comparison is the write's own, so a
        // redundant `package` attribute equal to the package's own name
        // reads as a change exactly when the live write would drop it.
        if dry_run.enabled() {
            let url = build_url(&self.base, &["source", project, package, "_meta"], &[]);
            let body = self.http.get_with(&url, &self.credentials)?;
            let (_, changed) = Self::edit_devel_doc(&body, devel_project, devel_package)?;
            if !changed {
                let state = match devel_project {
                    Some(devel) => format!("already {devel}"),
                    None => "already unset".to_string(),
                };
                dry_run.note(&format!(
                    "would skip: devel project of {project}/{package} {state}"
                ));
                return Ok(());
            }
        }
        let action = match devel_project {
            Some(devel) => match devel_package {
                Some(pkg) => format!("set devel project of {project}/{package} to {devel}/{pkg}"),
                None => format!("set devel project of {project}/{package} to {devel}"),
            },
            None => format!("unset devel project of {project}/{package}"),
        };
        let action = format!("{action}{}", plan_bypass_suffix(bypass));
        if !dry_run.allow(&action) {
            return Ok(());
        }
        let url = build_url(&self.base, &["source", project, package, "_meta"], &[]);
        let meta = self.http.get_with(&url, &self.credentials)?;
        let (doc, changed) = Self::edit_devel_doc(&meta, devel_project, devel_package)?;
        // No change, no PUT: setting the devel that is already there
        // (or unsetting one that is not) writes nothing.
        if !changed {
            return Ok(());
        }
        // The meta PUT is guarded against concurrent edits
        // on the typed meta write's terms, as a document
        // edit: a concurrent disjoint change survives, a
        // concurrent devel change conflicts as
        // `PackageMetaChanged` with nothing PUT.
        self.guarded_package_meta_doc_write(
            project,
            package,
            Some(&meta),
            &doc,
            &format!("set-devel-project meta for package {project}/{package}"),
        )?;
        Ok(())
    }

    /// Apply the desired devel to a fetched package meta document
    /// and say whether anything changed: the pure edit step the
    /// live write and the dry-run detection share, so the plan's
    /// would-change answer is the same comparison the write uses.
    /// The comparison is on the parsed documents, so a prolog in
    /// the fetched meta does not read as a change, and a redundant
    /// `package` attribute equal to the package's own name reads
    /// as a change when the write drops it — or as no change when
    /// the requested attribute is the same one.
    fn edit_devel_doc(
        body: &str,
        devel_project: Option<&str>,
        devel_package: Option<&str>,
    ) -> Result<(XmlDoc, bool), GeectlError> {
        let mut doc = XmlDoc::parse(body)?;
        // The document as fetched, for the no-change check below:
        // comparing parsed documents (not rendered text) means a
        // prolog in the fetched meta, or a reorder from an edit that
        // changes nothing, does not read as a change.
        let before = doc.clone();
        match devel_project {
            Some(devel) => {
                let element = match devel_package {
                    Some(pkg) => format!(
                        "<devel project=\"{}\" package=\"{}\"/>",
                        xml_escape(devel),
                        xml_escape(pkg),
                    ),
                    None => format!("<devel project=\"{}\"/>", xml_escape(devel)),
                };
                doc.replace_or_insert_element("devel", &element)?;
            }
            None => doc.remove_elements("devel"),
        }
        let changed = doc != before;
        if changed {
            refuse_duplicate_meta_flag_elements(&doc)?;
        }
        Ok((doc, changed))
    }

    /// PUT a `_link` document and judge the answer: success
    /// is the backend's `<revision>` document. The outcome
    /// rides as data: an ambiguous transport failure and a
    /// body that is not a revision or status document may
    /// have landed, a non-ok status document is the server
    /// refusing and definitively did not, and a definitive
    /// transport refusal carries no signal. Callers name
    /// the partial apply around it; the signal is what
    /// tells them whether the link may stand.
    fn put_link_doc(
        &self,
        link_url: &str,
        rendered: &str,
        project: &str,
        package: &str,
    ) -> Result<(), GeectlError> {
        let body = self
            .http
            .put_file(link_url, rendered, &self.credentials)
            .map_err(|err| {
                if err.is_ambiguous_mutation_failure() {
                    err.with_may_have_applied()
                } else {
                    err
                }
            })?;
        if parse_revision(&body).is_some() {
            return Ok(());
        }
        let preview = crate::debug::format_body_preview(&body);
        let received = if preview.is_empty() {
            "<empty response>"
        } else {
            preview.as_str()
        };
        let err = GeectlError::new(
            ErrorKind::ServerError,
            format!(
                "unexpected OBS link response for package {project}/{package}; received: {received}"
            ),
        );
        Err(if parse_status_code(&body).is_some() {
            err.with_definitively_not_applied()
        } else {
            err.with_may_have_applied()
        })
    }

    /// Link package `source_package` in project `source_project` into
    /// `target_package` in project `target_project` on OBS: the target
    /// package becomes a link at the source (a `PUT` of its `_meta` and
    /// its `_link`). Requires credentials (validated at client
    /// construction). In dry-run the link is recorded in the plan and
    /// nothing is linked.
    ///
    /// An agent links a package when it wants the target to track the
    /// source (the link expands to the source's files on read) without
    /// copying the content: a devel package linked into a test
    /// project, a package linked under another name. The target meta
    /// is built from the source meta when the target does not exist
    /// yet (with the devel, person, group, lock, release name,
    /// and scmsync entries stripped — a link never inherits those),
    /// and edited in place when it does — the target keeps its own
    /// scmsync there, so linking onto a git-backed package does not
    /// drop its sync config. The `_link` always names
    /// the source package explicitly, with the project attribute
    /// omitted when the link stays in the same project.
    ///
    /// The meta is PUT back only when the edit changes it, and the
    /// link is refused when the target already has one unless `force`
    /// is set — the refusal happens before anything is written, so a
    /// refused link leaves no half-done meta behind. A scmsync-managed
    /// source is refused the same way, before anything is written: the
    /// server rejects the client-side link flow from such a source, so
    /// the refusal names the source and its scmsync URL instead of
    /// letting the meta PUT fail. The refusal is live-only: in dry-run
    /// the link is recorded in the plan without reading the source,
    /// like `copy_package_to_instance`. A target package
    /// that only exists through a project link does not count as
    /// having a link: the shadowed meta's project differs from the
    /// target project, so the link is created explicitly (and the
    /// meta is built from the source, not from the shadow).
    ///
    /// Success is the `<status code="ok"/>` body on the meta PUT and
    /// the backend's `<revision>` document on the `_link` PUT; any
    /// other body is a server error, never success. A missing source
    /// package reads as `NotFound` from the source meta GET, before
    /// anything is written.
    /// `bypass` bypasses the opt-in devel-project write guard
    /// (`GEECTL_GUARD_DEVEL_WRITES=1`): without it, an opted-in
    /// guard refuses linking into the package's devel project.
    /// `options.force` only replaces an existing link in the
    /// target package; it never bypasses the guard. A
    /// maintained-product target is refused before the plan.
    /// The disable options append a bare `<disable/>` after any
    /// existing arch/repository flags, preserving them. The meta
    /// PUT lands before the `_link` PUT, so a link failure after
    /// a meta this call wrote reports the meta already created
    /// or changed; an ambiguous link failure reports that the
    /// link may have been established instead of claiming it
    /// was not.
    ///
    // Eight arguments with the separate bypass: the source and
    // target coordinates plus the options are the call's shape,
    // and the bypass must stay a separate value (it is not the
    // link replacement), so the count is allowed, as elsewhere.
    #[allow(clippy::too_many_arguments)]
    pub fn link_package(
        &self,
        source_project: &str,
        source_package: &str,
        target_project: &str,
        target_package: &str,
        options: &LinkOptions,
        dry_run: &DryRun,
        bypass: DevelGuardBypass,
    ) -> Result<(), GeectlError> {
        for (label, value) in [
            ("project", source_project),
            ("package", source_package),
            ("project", target_project),
            ("package", target_package),
        ] {
            if !valid_obs_name(value) {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!("invalid OBS {label} name: {value:?}"),
                ));
            }
        }
        // The opt-in devel-project guard runs before the dry-run
        // plan, so the plan refuses a link the live path would refuse.
        refuse_maintained_product_target(self, target_project, "link-package", dry_run)?;
        refuse_devel_project_target(self, target_project, target_package, "link-package", bypass)?;
        // The dry-run guard: in dry-run the link is recorded in the
        // plan and nothing is linked —
        if !dry_run.allow(&format!(
            "link package {source_project}/{source_package} to {target_project}/{target_package}{}{}",
            link_option_suffix(options),
            plan_bypass_suffix(bypass),
        )) {
            return Ok(());
        }
        let source_url = build_url(
            &self.base,
            &["source", source_project, source_package, "_meta"],
            &[],
        );
        let source_meta = self.http.get_with(&source_url, &self.credentials)?;
        // A scmsync-managed source is generated from git, and the
        // server rejects the client-side link flow from such a
        // source ("Can not change files in SCM bridged packages and
        // projects") — so refuse it upfront with the reason
        // instead of letting the meta PUT fail. The refusal is
        // about the source only: the target keeps its own scmsync
        // on the edit-in-place path below. The element carries the
        // URL as text content or as a url attribute; either shape
        // refuses. A blank url attribute is not a URL: the first
        // non-empty of the two shapes is reported.
        let source_doc = XmlDoc::parse(&source_meta)?;
        if let Some(scmsync) = source_doc.child("scmsync") {
            // A duplicated <scmsync> is a malformed server response: first-wins would silently pick one URL.
            if source_doc
                .child_names()
                .iter()
                .filter(|name| **name == "scmsync")
                .count()
                > 1
            {
                return Err(GeectlError::new(
                    ErrorKind::ServerError,
                    "unexpected OBS package meta response: duplicate <scmsync> in <package>",
                ));
            }
            // A duplicate <scmsync> is a malformed server response, not an absent URL: the read error propagates instead of degrading the refusal to an empty URL.
            let url = match find_attr(&scmsync, "url").filter(|url| !url.trim().is_empty()) {
                Some(url) => url,
                None => single_element_text(
                    &scmsync,
                    "scmsync",
                    "package",
                    "OBS package meta response",
                )?
                .filter(|url| !url.trim().is_empty())
                .unwrap_or_default(),
            };
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!(
                    "cannot link {source_project}/{source_package} to {target_project}/{target_package}: it is scmsync-managed (syncs from {})",
                    crate::url::sanitize_url_for_error(&url)
                ),
            ));
        }
        let target_url = build_url(
            &self.base,
            &["source", target_project, target_package, "_meta"],
            &[],
        );
        // Only a 404 means no target package yet: a 410 is gone
        // for good, and PUTting a meta built from the source over
        // it would overwrite the gone target.
        let target_meta = match self.http.get_with(&target_url, &self.credentials) {
            Ok(meta) => Some(meta),
            Err(err) if err.status() == Some(404) => None,
            Err(err) => return Err(err),
        };
        // The target meta is built from the source meta when the
        // target does not exist yet, or when the target only exists
        // through a project link (its meta names another project):
        // the shadow must not supply the target's meta.
        let (mut doc, put_meta, target_exists_here, before) = match &target_meta {
            Some(meta) => {
                let doc = XmlDoc::parse(meta)?;
                if doc.root_attr("project").as_deref() == Some(target_project) {
                    // The document as fetched, for the no-change
                    // check below: comparing parsed documents (not
                    // rendered text) means a prolog in the fetched
                    // meta, or a reorder from an edit that changes
                    // nothing, does not read as a change.
                    let before = doc.clone();
                    (doc, false, true, Some(before))
                } else {
                    (
                        build_link_meta(&source_meta, target_project, target_package)?,
                        true,
                        false,
                        None,
                    )
                }
            }
            None => (
                build_link_meta(&source_meta, target_project, target_package)?,
                true,
                false,
                None,
            ),
        };
        // A link never inherits the source's scmsync — but only the
        // meta built from the source is stripped (build_link_meta
        // already does that). On the edit-in-place path the target
        // keeps its own sync config: dropping it would silently
        // un-sync a git-backed package. The disable flags are applied
        // to the target meta either way.
        if put_meta {
            doc.remove_elements("scmsync");
        }
        if options.disable_build {
            disable_meta_element(&mut doc, "build")?;
        }
        if options.disable_publish {
            disable_meta_element(&mut doc, "publish")?;
        }
        // Refuse an existing link before writing anything, unless
        // forced — but only when the target package really lives in
        // the target project (see above): a shadowed package has no
        // explicit link to refuse.
        if target_exists_here && !options.force {
            let link_url = build_url(
                &self.base,
                &["source", target_project, target_package, "_link"],
                &[],
            );
            match self.http.get_with(&link_url, &self.credentials) {
                Ok(_) => {
                    return Err(GeectlError::new(
                        ErrorKind::InvalidInput,
                        format!(
                            "package {target_project}/{target_package} already has a link; pass force to replace it"
                        ),
                    ));
                }
                Err(err) if err.status() == Some(404) => {}
                Err(err) => return Err(err),
            }
        }
        // A meta built from the source is always PUT; an edited
        // target meta only when the edit changed it — compared on the
        // parsed documents, so a prolog in the fetched meta does not
        // read as a change. Either PUT is guarded against
        // concurrent edits on the typed meta write's terms, as
        // a document edit: an existing target's concurrent
        // disjoint change survives and a same-element change
        // conflicts, and a target created meanwhile is never
        // overwritten by the source-built meta — both fail as
        // `PackageMetaChanged` before the `_link` is written.
        let changed = before.as_ref().is_some_and(|orig| *orig != doc);
        let meta_landed = put_meta || changed;
        // Whether this call actually PUT the meta: the guarded
        // write writes nothing when the desired meta already
        // stands, and a later link failure must not name a meta
        // this call did not write.
        let meta_written = if meta_landed {
            refuse_duplicate_meta_flag_elements(&doc)?;
            self.guarded_package_meta_doc_write(
                target_project,
                target_package,
                if target_exists_here {
                    target_meta.as_deref()
                } else {
                    None
                },
                &doc,
                &format!("link meta for package {target_project}/{target_package}"),
            )?
        } else {
            false
        };
        let mut link = String::from("<link");
        if source_project != target_project {
            link.push_str(&format!(" project=\"{}\"", xml_escape(source_project)));
        }
        link.push_str(&format!(" package=\"{}\"", xml_escape(source_package)));
        if let Some(rev) = &options.revision {
            link.push_str(&format!(" rev=\"{}\"", xml_escape(rev)));
        }
        if let Some(vrev) = &options.vrev {
            link.push_str(&format!(" vrev=\"{}\"", xml_escape(vrev)));
        }
        if let Some(cicount) = &options.cicount {
            link.push_str(&format!(" cicount=\"{}\"", xml_escape(cicount)));
        }
        if options.missing_target {
            link.push_str(" missingok=\"1\"");
        }
        link.push_str("/>");
        let link_url = build_url(
            &self.base,
            &["source", target_project, target_package, "_link"],
            &[],
        );
        // The meta PUT lands first, so a link failure after a
        // meta this call wrote is a partial apply: the error
        // names the meta already created or changed. An
        // ambiguous link failure (a 5xx, a lost response, a
        // malformed success body) may have established the
        // link, so it is named as may-have-applied, never as
        // not established; only a definitive refusal proves
        // the link was not established.
        let link_result = self.put_link_doc(&link_url, &link, target_project, target_package);
        match link_result {
            Ok(()) => Ok(()),
            Err(err) => {
                let ambiguous = err.may_have_applied();
                let detail = match (meta_written, ambiguous) {
                    (true, true) => format!(
                        "the meta of {target_project}/{target_package} was already created or changed, and its link may have been established"
                    ),
                    (true, false) => format!(
                        "the meta of {target_project}/{target_package} was already created or changed, but its link was not established"
                    ),
                    (false, true) => format!(
                        "the link of {target_project}/{target_package} may have been established"
                    ),
                    (false, false) => return Err(err),
                };
                let context = if err.context.is_empty() {
                    detail
                } else {
                    format!("{}; {detail}", err.context)
                };
                let err = err.with_context(context);
                Err(if ambiguous {
                    err.with_may_have_applied()
                } else {
                    err
                })
            }
        }
    }

    /// The `srcmd5` the link in `project`/`package` last expanded
    /// at, from its own previous revisions: the first revision
    /// before the current one whose directory listing expands
    /// without an error. Up to five revisions back; a revision
    /// that cannot be read stops the walk. None when no previous
    /// revision expands, or when the current revision cannot be
    /// read from the directory.
    fn last_working_baserev(
        &self,
        project: &str,
        package: &str,
        directory: &str,
    ) -> Result<Option<String>, GeectlError> {
        let Some(current) = XmlDoc::parse(directory)
            .ok()
            .and_then(|doc| doc.root_attr("rev"))
            .and_then(|rev| rev.parse::<u64>().ok())
        else {
            return Ok(None);
        };
        for rev in (1..current).rev().take(5) {
            let rev_text = rev.to_string();
            let url = build_url(
                &self.base,
                &["source", project, package],
                &[("rev", rev_text.as_str())],
            );
            let Ok(prior_directory) = self.http.get_with(&url, &self.credentials) else {
                break;
            };
            let Ok(prior_info) = parse_linkinfo(&prior_directory) else {
                break;
            };
            let Some(prior_info) = prior_info else {
                continue;
            };
            if prior_info.error.is_some() {
                continue;
            }
            if let Some(srcmd5) = prior_info.srcmd5 {
                return Ok(Some(srcmd5));
            }
        }
        Ok(None)
    }

    /// Repair a broken source link in `project`/`package` on OBS: strip
    /// the apply/delete patches that fail to apply and pin the link at
    /// a revision where it expands, by editing its `_link` and PUTting
    /// it back. Requires credentials (validated at client
    /// construction). In dry-run the repair is recorded in the plan and
    /// nothing is repaired.
    ///
    /// An agent repairs a link when a linked package stops
    /// expanding — usually because the link target moved on and a
    /// patch no longer applies — and the package must work again
    /// without a merge: the patch is dropped rather than fixed,
    /// and the link is pinned at the last revision where it
    /// expanded. The patch files themselves stay in the package
    /// as inert files; deleting them is a separate step.
    ///
    /// The breakage is confirmed first from the directory
    /// listing: its `<linkinfo>` carries the expansion error, and
    /// a package that is not a link, or whose link is not broken,
    /// is refused without writing anything. The pin revision is
    /// then resolved the way the server's own repair does: when
    /// the link still expands at its base, the existing baserev
    /// stands — it already names the target revision the link was
    /// based at. Otherwise the last revision where the link
    /// worked supplies it, through the target revision that
    /// expansion resolved to (the `srcmd5` of the linkinfo at the
    /// last-working revision — a target revision, not the linked
    /// package's expanded one). When the server records no
    /// last-working revision — the breakage came from the link
    /// itself, and the server only records workings of the
    /// current `_link` — the link's own previous revisions are
    /// walked back instead, and the first that still expands
    /// supplies the pin. A link with no apply/delete patch
    /// is not a patch failure and is refused: stripping cannot
    /// fix it, and the server's error is reported instead.
    ///
    /// Success is the backend's `<revision>` document on the
    /// `_link` PUT; any other body is a server error, never
    /// success. A missing package reads as `NotFound` from the
    /// directory GET, before anything is written.
    /// `bypass` bypasses the opt-in devel-project write guard
    /// (`GEECTL_GUARD_DEVEL_WRITES=1`): without it, an opted-in
    /// guard refuses repairing the link of a package in the
    /// package's devel project. A maintained-product project is
    /// refused before the plan.
    ///
    pub fn repair_link(
        &self,
        project: &str,
        package: &str,
        dry_run: &DryRun,
        bypass: DevelGuardBypass,
    ) -> Result<(), GeectlError> {
        for (label, value) in [("project", project), ("package", package)] {
            if !valid_obs_name(value) {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!("invalid OBS {label} name: {value:?}"),
                ));
            }
        }
        // The opt-in devel-project guard runs before the dry-run
        // plan, so the plan refuses a repair the live path would refuse.
        refuse_maintained_product_target(self, project, "repair-link", dry_run)?;
        refuse_devel_project_target(self, project, package, "repair-link", bypass)?;
        // The dry-run guard: in dry-run the repair is recorded in the
        // plan and nothing is repaired —
        if !dry_run.allow(&format!(
            "repair link {project}/{package}{}",
            plan_bypass_suffix(bypass)
        )) {
            return Ok(());
        }
        let directory_url = build_url(
            &self.base,
            &["source", project, package],
            &[("rev", "latest")],
        );
        let directory = self.http.get_with(&directory_url, &self.credentials)?;
        let linkinfo = parse_linkinfo(&directory)?.ok_or_else(|| {
            GeectlError::new(
                ErrorKind::InvalidInput,
                format!("package {project}/{package} is not a source link"),
            )
        })?;
        let Some(server_error) = linkinfo.error.clone() else {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("source link {project}/{package} is not broken"),
            ));
        };
        // The baserev the repaired link is pinned at, when it
        // changes: None keeps the link's existing baserev.
        let mut new_baserev: Option<String> = None;
        let mut base_ok = false;
        if linkinfo.baserev.is_some() {
            let base_url = build_url(
                &self.base,
                &["source", project, package],
                &[("rev", "latest"), ("linkrev", "base")],
            );
            let base_directory = self.http.get_with(&base_url, &self.credentials)?;
            if let Some(base_info) = parse_linkinfo(&base_directory)? {
                base_ok = base_info.error.is_none();
            }
        }
        if !base_ok {
            let lastworking_url = build_url(
                &self.base,
                &["source", project, package],
                &[("lastworking", "1")],
            );
            let lastworking_directory = self.http.get_with(&lastworking_url, &self.credentials)?;
            let lastworking_info = parse_linkinfo(&lastworking_directory)?.ok_or_else(|| {
                GeectlError::new(
                    ErrorKind::ServerError,
                    format!("unexpected OBS directory response for package {project}/{package}"),
                )
            })?;
            if lastworking_info.error.is_none() {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!("source link {project}/{package} is not broken"),
                ));
            }
            new_baserev = Some(match lastworking_info.lastworking {
                Some(lastworking) => {
                    let working_url = build_url(
                        &self.base,
                        &["source", project, package],
                        &[("rev", lastworking.as_str())],
                    );
                    let working_directory = self.http.get_with(&working_url, &self.credentials)?;
                    let working_info = parse_linkinfo(&working_directory)?.ok_or_else(|| {
                        GeectlError::new(
                            ErrorKind::ServerError,
                            format!(
                                "unexpected OBS directory response for package {project}/{package}"
                            ),
                        )
                    })?;
                    if working_info.error.is_some() {
                        return Err(GeectlError::new(
                            ErrorKind::ServerError,
                            format!(
                                "working revision of source link {project}/{package} is not working"
                            ),
                        ));
                    }
                    working_info.srcmd5.ok_or_else(|| {
                        GeectlError::new(
                            ErrorKind::ServerError,
                            format!(
                                "unexpected OBS directory response for package {project}/{package}"
                            ),
                        )
                    })?
                }
                None => {
                    // No last-working revision is recorded: the
                    // breakage came from the link itself. Walk back
                    // through the link's own revisions and take the
                    // first that still expands.
                    let Some(pin) = self.last_working_baserev(project, package, &directory)? else {
                        return Err(GeectlError::new(
                            ErrorKind::InvalidInput,
                            format!("source link {project}/{package} never worked"),
                        ));
                    };
                    pin
                }
            });
        }
        let link_url = build_url(&self.base, &["source", project, package, "_link"], &[]);
        let link_body = self.http.get_with(&link_url, &self.credentials)?;
        let mut doc = XmlDoc::parse(&link_body)?;
        if !repair_link_doc(&mut doc, new_baserev.as_deref())? {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!(
                    "source link {project}/{package} has no apply/delete patch to repair (server error: {server_error})"
                ),
            ));
        }
        self.put_link_doc(&link_url, &doc.render(), project, package)
    }

    /// Set the revision of the source link in `project`/`package` on
    /// OBS: write the `rev` (and, for an md5 revision, the `vrev`) onto
    /// its `_link` and PUT it back. Requires credentials (validated at
    /// client construction). In dry-run the revision is recorded in the
    /// plan and nothing is set.
    ///
    /// An agent sets a link revision when a linked package must
    /// stop following its target: pinning it at the revision that
    /// was reviewed, or unsetting it so it follows again. `Latest`
    /// resolves the target's current revision, `Expanded` the
    /// target's current expanded revision (the expanded srcmd5,
    /// with its `vrev`), `Pinned` sets exactly the revision
    /// given without fetching anything, and `Unset` strips the
    /// revision (and the `vrev`) so the link follows its target.
    /// The revision is always PUT back, even when it is unchanged:
    /// the link revision is re-asserted, not deduplicated.
    ///
    /// The `vrev` counts versions within an md5 revision, so it
    /// is only ever set from a directory fetch, and only when the
    /// new revision is an md5; a `vrev` left from another revision
    /// is stale and is dropped. The PUT carries a comment
    /// ("Set link revision to {rev}" / "Unset link revision") so
    /// the package history says what changed.
    ///
    /// Returns the revision now on the link, or None when it was
    /// unset — and None in dry-run, where nothing is set. Success is
    /// the backend's `<revision>` document on
    /// the `_link` PUT; any other body is a server error, never
    /// success — an ambiguous PUT failure may have set the
    /// revision and carries that signal, a non-ok status
    /// document definitively did not. A missing link reads
    /// as `NotFound` from the
    /// `_link` GET, before anything is written; expanding a
    /// broken link reads as the server's 400, propagated.
    /// `bypass` bypasses the opt-in devel-project write guard
    /// (`GEECTL_GUARD_DEVEL_WRITES=1`): without it, an opted-in
    /// guard refuses setting the link revision of a package in
    /// the package's devel project. A maintained-product project
    /// is refused before the plan.
    ///
    pub fn set_link_rev(
        &self,
        project: &str,
        package: &str,
        revision: &LinkRevision,
        dry_run: &DryRun,
        bypass: DevelGuardBypass,
    ) -> Result<Option<String>, GeectlError> {
        for (label, value) in [("project", project), ("package", package)] {
            if !valid_obs_name(value) {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!("invalid OBS {label} name: {value:?}"),
                ));
            }
        }
        // The opt-in devel-project guard runs before the dry-run
        // plan, so the plan refuses a change the live path would refuse.
        refuse_maintained_product_target(self, project, "set-link-rev", dry_run)?;
        refuse_devel_project_target(self, project, package, "set-link-rev", bypass)?;
        let plan = match revision {
            LinkRevision::Unset => format!("unset link revision of {project}/{package}"),
            LinkRevision::Latest => {
                format!("set link revision of {project}/{package} to latest")
            }
            LinkRevision::Pinned(rev) => {
                format!("set link revision of {project}/{package} to {rev}")
            }
            LinkRevision::Expanded => {
                format!("set link revision of {project}/{package} to expanded")
            }
            LinkRevision::PinnedExpanded(rev) => {
                format!("set link revision of {project}/{package} to expanded {rev}")
            }
        };
        // The dry-run guard: in dry-run the revision is recorded in the
        // plan and nothing is set —
        let plan = format!("{plan}{}", plan_bypass_suffix(bypass));
        if !dry_run.allow(&plan) {
            return Ok(None);
        }
        let link_url = build_url(&self.base, &["source", project, package, "_link"], &[]);
        let link_body = self.http.get_with(&link_url, &self.credentials)?;
        self.set_link_rev_with_link(project, package, revision, &link_body)
    }

    /// Set the link revision of every linked package in `project` on
    /// OBS, with the same modes as [`ObsClient::set_link_rev`] except a
    /// pinned revision: pinning every link in a project to one revision
    /// is almost certainly a mistake, so a pinned revision needs a
    /// package (use `set_link_rev` for one package at a time). Packages
    /// without a link are skipped. Requires credentials (validated at
    /// client construction). In dry-run the revision is recorded in the
    /// plan and nothing is set.
    ///
    /// An agent sets a project's link revisions when a whole
    /// project of links must stop following its targets — a test
    /// project frozen at the revisions that were reviewed. The
    /// operation applies per package and may partially apply: a
    /// failure leaves the earlier packages set and is reported
    /// with the package it stopped at; an ambiguous `_link`
    /// PUT on that package may have set it too, and the
    /// report says so instead of claiming nothing was set.
    ///
    /// Returns the packages whose links were set, in project
    /// order, with the revision now on each link (or None when
    /// unset). In dry-run the returned list is empty: nothing is
    /// set. Success is the backend's `<revision>` document
    /// on each `_link` PUT.
    ///
    /// `bypass` bypasses the opt-in devel-project write guard
    /// (`GEECTL_GUARD_DEVEL_WRITES=1`): without it, an opted-in
    /// guard refuses setting a package in the package's devel
    /// project — checked per linked package before the dry-run
    /// plan when the guard is on, so a dry-run refuses what live
    /// would refuse, naming every blocking package. Packages
    /// without a link are skipped, as the set below skips them.
    /// The project listing is read once and reused for the set.
    /// A maintained-product project is refused before the plan.
    pub fn set_link_rev_project(
        &self,
        project: &str,
        revision: &LinkRevision,
        dry_run: &DryRun,
        bypass: DevelGuardBypass,
    ) -> Result<Vec<(String, Option<String>)>, GeectlError> {
        if !valid_obs_name(project) {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("invalid OBS project name: {project:?}"),
            ));
        }
        if matches!(
            revision,
            LinkRevision::Pinned(_) | LinkRevision::PinnedExpanded(_)
        ) {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "setting a pinned link revision needs a package: use set_link_rev for one package at a time",
            ));
        }
        refuse_maintained_product_target(self, project, "set-link-rev-project", dry_run)?;
        // The opt-in devel-project guard, per linked package: when it
        // can refuse (on, not bypassed), the project listing is read
        // and every package WITH a link is guarded before the dry-run
        // plan, so a dry-run refuses what live would refuse. A package
        // without a link is skipped, as the set below skips it —
        // guarding it would refuse a bulk op no write to it could
        // justify. Every blocking package is named, not just the first.
        // The link bodies are read once here and reused below. The
        // cheap checks run first, like `refuse_devel_project_target`:
        // an implausible target never reads the environment or the
        // listing, so a malformed `.env` cannot turn a dry-run plan
        // into a config error.
        let mut prelinked: Option<Vec<(String, String)>> = None;
        if !bypass.bypasses() && is_plausible_devel_target(project) && devel_write_guard_enabled()?
        {
            let url = build_url(&self.base, &["source", project], &[]);
            let directory = self.http.get_with(&url, &self.credentials)?;
            let packages = parse_package_names(&directory)?;
            let mut blockers: Vec<String> = Vec::new();
            let mut linked: Vec<(String, String)> = Vec::new();
            for package in packages {
                let link_url = build_url(
                    &self.base,
                    &["source", project, package.as_str(), "_link"],
                    &[],
                );
                let link_body = match self.http.get_with(&link_url, &self.credentials) {
                    Ok(body) => body,
                    Err(err) if err.status() == Some(404) => continue,
                    Err(err) => {
                        return Err(err.with_context(format!(
                            "stopped at {project}/{package} while reading its link; \
                             no packages were set"
                        )));
                    }
                };
                match refuse_devel_project_target(
                    self,
                    project,
                    &package,
                    "set-link-rev-project",
                    bypass,
                ) {
                    Ok(()) => linked.push((package, link_body)),
                    Err(err) if err.kind() == ErrorKind::DevelProjectWrite => {
                        blockers.push(package);
                    }
                    Err(err) => {
                        return Err(err.with_context(format!(
                            "stopped at {project}/{package} while checking its \
                             devel project; no packages were set"
                        )));
                    }
                }
            }
            if !blockers.is_empty() {
                blockers.sort();
                blockers.dedup();
                let (noun, pronoun) = if blockers.len() == 1 {
                    ("package", "the package")
                } else {
                    ("packages", "the packages")
                };
                return Err(GeectlError::new(
                    ErrorKind::DevelProjectWrite,
                    format!(
                        "refusing to set-link-rev-project into devel project {project} for {noun} {}: branch {pronoun} into your home project first, or pass --force",
                        blockers.join(", ")
                    ),
                ));
            }
            prelinked = Some(linked);
        }
        let plan = match revision {
            LinkRevision::Unset => {
                format!("unset link revision of every linked package in project {project}")
            }
            LinkRevision::Latest => {
                format!("set link revision of every linked package in project {project} to latest")
            }
            LinkRevision::Expanded => format!(
                "set link revision of every linked package in project {project} to expanded"
            ),
            LinkRevision::Pinned(_) | LinkRevision::PinnedExpanded(_) => {
                unreachable!("pinned revisions are refused above")
            }
        };
        let plan = format!("{plan}{}", plan_bypass_suffix(bypass));
        if !dry_run.allow(&plan) {
            return Ok(Vec::new());
        }
        let mut set = Vec::new();
        if let Some(linked) = prelinked {
            // The guarded path read the link bodies once before
            // the plan; the set reuses them, so no link is read
            // twice.
            for (package, link_body) in linked {
                let rev = self
                    .set_link_rev_with_link(project, &package, revision, &link_body)
                    .map_err(|err| {
                        let may_have_been_set = err.may_have_applied();
                        err.with_context(set_link_rev_project_stopped_context(
                            project,
                            &package,
                            set.len(),
                            may_have_been_set,
                        ))
                    })?;
                set.push((package, rev));
            }
        } else {
            let url = build_url(&self.base, &["source", project], &[]);
            let directory = self.http.get_with(&url, &self.credentials)?;
            let packages = parse_package_names(&directory)?;
            for package in packages {
                let link_url = build_url(
                    &self.base,
                    &["source", project, package.as_str(), "_link"],
                    &[],
                );
                let link_body = match self.http.get_with(&link_url, &self.credentials) {
                    Ok(body) => body,
                    Err(err) if err.status() == Some(404) => continue,
                    Err(err) => {
                        return Err(err.with_context(set_link_rev_project_stopped_context(
                            project,
                            &package,
                            set.len(),
                            false,
                        )));
                    }
                };
                let rev = self
                    .set_link_rev_with_link(project, &package, revision, &link_body)
                    .map_err(|err| {
                        let may_have_been_set = err.may_have_applied();
                        err.with_context(set_link_rev_project_stopped_context(
                            project,
                            &package,
                            set.len(),
                            may_have_been_set,
                        ))
                    })?;
                set.push((package, rev));
            }
        }
        Ok(set)
    }

    /// Set the link of `project`/`package` to point inside
    /// its own project at `target_package`, pinned at
    /// `revision` (a revision number or an md5): the repair
    /// end state for a staging link that points outside its
    /// staging project or follows its target unpinned.
    /// `target_project` must be `project` itself — a local
    /// link pointing elsewhere is a contradiction this leaf
    /// refuses rather than writes. An existing `_link` is
    /// edited in place: its patches and `baserev` stand,
    /// only the target and pin move, and a `vrev` left from
    /// another revision is dropped. A package with no link
    /// yet is linked through [`ObsClient::link_package`],
    /// meta included. Whether the repair is due is the
    /// caller's gate judgement; this leaf only writes the
    /// end state the caller decided. Requires credentials;
    /// dry-run records the plan and writes nothing. Success
    /// is the backend's `<revision>` document on the
    /// `_link` PUT; any other body is a server error, never
    /// success. `bypass` bypasses the opt-in devel-project
    /// write guard; a maintained-product project is refused
    /// before the plan.
    #[allow(clippy::too_many_arguments)]
    pub fn set_local_link(
        &self,
        project: &str,
        package: &str,
        target_project: &str,
        target_package: &str,
        revision: &str,
        dry_run: &DryRun,
        bypass: DevelGuardBypass,
    ) -> Result<(), GeectlError> {
        for (label, value) in [
            ("project", project),
            ("package", package),
            ("project", target_project),
            ("package", target_package),
        ] {
            if !valid_obs_name(value) {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!("invalid OBS {label} name: {value:?}"),
                ));
            }
        }
        if target_project != project {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!(
                    "a local link of {project}/{package} must point inside {project}, not {target_project}"
                ),
            ));
        }
        let pinned = (!revision.is_empty() && revision.bytes().all(|b| b.is_ascii_digit()))
            || (revision.len() == 32 && revision.bytes().all(|b| b.is_ascii_hexdigit()));
        if !pinned {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!(
                    "invalid pinned link revision for {project}/{package}: {revision:?} (a revision number or md5)"
                ),
            ));
        }
        refuse_maintained_product_target(self, project, "set-local-link", dry_run)?;
        refuse_devel_project_target(self, project, package, "set-local-link", bypass)?;
        if !dry_run.allow(&format!(
            "set local link {project}/{package} to {target_package} at {revision}{}",
            plan_bypass_suffix(bypass)
        )) {
            return Ok(());
        }
        let link_url = build_url(&self.base, &["source", project, package, "_link"], &[]);
        match self.http.get_with(&link_url, &self.credentials) {
            Ok(link_body) => {
                let mut doc = XmlDoc::parse(&link_body)?;
                doc.remove_root_attr("project");
                doc.set_root_attr("package", target_package);
                doc.set_root_attr("rev", revision);
                doc.remove_root_attr("vrev");
                let put_url = build_url(
                    &self.base,
                    &["source", project, package, "_link"],
                    &[(
                        "comment",
                        format!("Set local link to {target_package} at {revision}").as_str(),
                    )],
                );
                self.put_link_doc(&put_url, &doc.render(), project, package)
            }
            Err(err) if err.status() == Some(404) => self.link_package(
                target_project,
                target_package,
                project,
                package,
                &LinkOptions {
                    revision: Some(revision.to_string()),
                    ..LinkOptions::default()
                },
                &DryRun::new(false),
                bypass,
            ),
            Err(err) => Err(err),
        }
    }

    /// Set the link revision on an already-fetched `_link` document:
    /// resolve the revision when the mode needs it, apply the
    /// `rev`/`vrev` attributes, and PUT the link back. The `_link`
    /// fetch lives in the callers, so the project form can skip
    /// packages without a link instead of failing on them.
    fn set_link_rev_with_link(
        &self,
        project: &str,
        package: &str,
        revision: &LinkRevision,
        link_body: &str,
    ) -> Result<Option<String>, GeectlError> {
        let mut doc = XmlDoc::parse(link_body)?;
        // The link target: the link's own project/package
        // attributes, defaulting to the package the link lives in.
        let target_project = doc
            .root_attr("project")
            .unwrap_or_else(|| project.to_string());
        let target_package = doc
            .root_attr("package")
            .unwrap_or_else(|| package.to_string());
        let (new_rev, new_vrev): (Option<String>, Option<String>) = match revision {
            LinkRevision::Unset => (None, None),
            LinkRevision::Pinned(rev) => (Some(rev.clone()), None),
            LinkRevision::Latest => {
                let (rev, vrev) =
                    self.resolve_link_rev(&target_project, &target_package, None, false)?;
                (Some(rev), vrev)
            }
            LinkRevision::Expanded => {
                let (rev, vrev) =
                    self.resolve_link_rev(&target_project, &target_package, None, true)?;
                (Some(rev), vrev)
            }
            LinkRevision::PinnedExpanded(rev) => {
                let (resolved, vrev) =
                    self.resolve_link_rev(&target_project, &target_package, Some(rev), true)?;
                (Some(resolved), vrev)
            }
        };
        match &new_rev {
            Some(rev) => doc.set_root_attr("rev", rev),
            None => doc.remove_root_attr("rev"),
        }
        // A vrev counts versions within an md5 revision: it is
        // only ever set from a directory fetch, and only when the
        // new revision is an md5. Any vrev left from another
        // revision is stale and is dropped.
        match &new_vrev {
            Some(vrev) => doc.set_root_attr("vrev", vrev),
            None => doc.remove_root_attr("vrev"),
        }
        let comment = match &new_rev {
            Some(rev) => format!("Set link revision to {rev}"),
            None => "Unset link revision".to_string(),
        };
        let link_url = build_url(
            &self.base,
            &["source", project, package, "_link"],
            &[("comment", comment.as_str())],
        );
        self.put_link_doc(&link_url, &doc.render(), project, package)?;
        Ok(new_rev)
    }

    /// Resolve the revision a link is set to from the link
    /// target's directory: the directory's `rev` attribute, with
    /// its `vrev` when the revision is an md5 (exactly 32 hex
    /// characters — a vrev counts versions within an md5 revision, so
    /// a numeric revision has none). `at` pins the directory
    /// revision; `expand` asks for the expanded source. A failed
    /// directory read (expanding a broken link reads as a 400)
    /// propagates: there is no revision to set. An expanded
    /// directory that answers without resolving its link — a link
    /// error or a residual `_link` entry — propagates too: its
    /// srcmd5 is not an expanded revision to pin.
    fn resolve_link_rev(
        &self,
        target_project: &str,
        target_package: &str,
        at: Option<&str>,
        expand: bool,
    ) -> Result<(String, Option<String>), GeectlError> {
        let directory = if expand {
            // The pinned revision's kind is the caller's: it
            // binds to either digest the listing evidences. The
            // read is the shared expanded-listing read; the body
            // rides along for the revision triple.
            let pin = at.filter(|at| is_md5(at)).map(ExpandedPin::Revision);
            self.expanded_listing_body(
                target_project,
                target_package,
                Some(at.unwrap_or("latest")),
                pin,
            )?
            .1
        } else {
            let url = build_url(
                &self.base,
                &["source", target_project, target_package],
                &[("rev", at.unwrap_or("latest"))],
            );
            self.http.get_with(&url, &self.credentials)?
        };
        let (rev, vrev, srcmd5) = parse_directory_rev(&directory)?;
        // An expanded directory reports the revision number in
        // `rev` and the expanded content's md5 in `srcmd5`; the
        // link revision is the md5. (The server rewrites `rev` to
        // the srcmd5 only when the listed package itself is a link
        // being expanded, which the target here is not.)
        let rev = if expand { srcmd5 } else { rev };
        let Some(rev) = rev else {
            let preview = crate::debug::format_body_preview(&directory);
            let received = if preview.is_empty() {
                "<empty response>"
            } else {
                preview.as_str()
            };
            return Err(GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "unexpected OBS directory response for package {target_project}/{target_package}; received: {received}"
                ),
            ));
        };
        // A vrev counts versions within an md5 revision: it is only
        // kept when the revision is exactly 32 hex characters. A
        // longer hex string is not an md5, and a numeric revision has
        // no vrev.
        let vrev = if rev.len() == 32 && rev.chars().all(|c| c.is_ascii_hexdigit()) {
            vrev
        } else {
            None
        };
        Ok((rev, vrev))
    }

    /// Convert a package holding a classic source link into a branch on
    /// OBS (`POST /source/<project>/<package>?cmd=linktobranch`).
    /// Requires credentials (validated at client construction). In
    /// dry-run the conversion is recorded in the plan and nothing is
    /// converted.
    ///
    /// An agent converts a link to a branch when it wants to work on
    /// the linked sources as its own package while keeping the
    /// connection to the link target: the server expands the link into
    /// the package's own files, sets the link's baserev to the target
    /// revision it expanded at, and replaces the link's patches with a
    /// single `<branch/>` entry — the package keeps pointing at its
    /// target, so a later submit diffs against it. The link target
    /// itself is unchanged.
    ///
    /// The server refuses a package that is not a link ("package is
    /// not a link") and a link that is already a branch ("package is
    /// already a branch"); both surface as server errors, so no
    /// client-side pre-check is needed. The route also takes `rev`,
    /// `user`, `comment`, `linkrev`, and `noservice`, but they are not
    /// exposed here: the conversion uses the current revision and the
    /// server's defaults.
    ///
    /// Success is the `<status code="ok"/>` body; any other body is a
    /// server error, never success.
    /// `bypass` bypasses the opt-in devel-project write guard
    /// (`GEECTL_GUARD_DEVEL_WRITES=1`): without it, an opted-in
    /// guard refuses converting the link of a package in the
    /// package's devel project into a branch. A
    /// maintained-product project is refused before the plan.
    ///
    pub fn link_to_branch(
        &self,
        project: &str,
        package: &str,
        dry_run: &DryRun,
        bypass: DevelGuardBypass,
    ) -> Result<(), GeectlError> {
        for (label, value) in [("project", project), ("package", package)] {
            if !valid_obs_name(value) {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!("invalid OBS {label} name: {value:?}"),
                ));
            }
        }
        // The opt-in devel-project guard runs before the dry-run
        // plan, so the plan refuses a conversion the live path would refuse.
        refuse_maintained_product_target(self, project, "link-to-branch", dry_run)?;
        refuse_devel_project_target(self, project, package, "link-to-branch", bypass)?;
        // The dry-run guard: in dry-run the conversion is recorded in
        // the plan and nothing is converted —
        if !dry_run.allow(&format!(
            "convert link {project}/{package} to a branch{}",
            plan_bypass_suffix(bypass)
        )) {
            return Ok(());
        }
        let url = build_url(
            &self.base,
            &["source", project, package],
            &[("cmd", "linktobranch")],
        );
        let body = self.http.post(&url, "", &self.credentials)?;
        if parse_status_ok(&body) {
            Ok(())
        } else {
            Err(GeectlError::new(
                ErrorKind::ServerError,
                format!("unexpected OBS linktobranch response for package {project}/{package}"),
            ))
        }
    }

    /// Replace a link with its expanded sources on OBS: copy the
    /// package onto itself with the link expanded, so the link is gone
    /// and the package holds the sources as its own files (`POST
    /// /source/<project>/<package>?cmd=copy&...&expand=1`). Requires
    /// credentials (validated at client construction). In dry-run the
    /// detach is recorded in the plan and nothing is detached — the
    /// guard refuses up front, before the plan (see
    /// [`refuse_maintained_product_target`]). A project naming a
    /// maintained product is refused up front. Returns the new
    /// revision, or None in dry-run — and None when the link is dropped
    /// instead of copied, because the file delete reports only
    /// status-ok and no revision.
    ///
    /// An agent detaches a branch when it no longer wants the package
    /// tied to its link target: after the detach the package builds
    /// from its own files and there is no target left to submit
    /// against. The package meta is untouched.
    ///
    /// When the copy fails, the failure is triaged from the package's
    /// link state, because the common cause is a broken link: when
    /// the link is broken and its target is proven gone, the link is
    /// dropped instead (the expanded sources are already lost with
    /// the target, so there is nothing to keep) and the detach still
    /// succeeds. A target that may only be hidden from this caller
    /// is not shown gone, so its link is never dropped on that
    /// reading. A package that is not a link at all is refused —
    /// there is nothing to detach — and any other copy failure
    /// propagates unchanged.
    pub fn detach_branch(
        &self,
        project: &str,
        package: &str,
        dry_run: &DryRun,
        bypass: DevelGuardBypass,
    ) -> Result<Option<u64>, GeectlError> {
        for (label, value) in [("project", project), ("package", package)] {
            if !valid_obs_name(value) {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!("invalid OBS {label} name: {value:?}"),
                ));
            }
        }
        // A branch inside a maintained product is never detached: the detach
        // copies the package inside the project, and the
        // copy-failure triage must never run for it — one of its
        // arms deletes a file.
        refuse_maintained_product_target(self, project, "detach-branch", dry_run)?;
        // The opt-in devel-project guard, like the refusal above:
        // the detach copies the package inside its own project,
        // so a devel-project branch detaches into its devel
        // project. It runs before the dry-run plan, and the copy
        // below runs unchecked: the guards above already cleared
        // this (project, package) with the same force.
        refuse_devel_project_target(self, project, package, "detach-branch", bypass)?;
        // The dry-run guard: in dry-run the detach is recorded in the
        // plan and nothing is detached —
        if !dry_run.allow(&format!(
            "detach branch {project}/{package} (replace the link with its expanded sources){}",
            plan_bypass_suffix(bypass)
        )) {
            return Ok(None);
        }
        // The copy underneath is the plain server copy, not the
        // guarded leaf: the guards above already cleared this
        // (project, package) with the same force, and the
        // self-copy check is moot with expand set — calling
        // `copy_package` here would run both guards a second
        // time for the same target.
        let query: Vec<(&str, &str)> = vec![
            ("cmd", "copy"),
            ("oproject", project),
            ("opackage", package),
            ("expand", "1"),
        ];
        match self.copy_to(
            project,
            package,
            &query,
            &format!("copy package {project}/{package} to {project}/{package} (expand)"),
            dry_run,
        ) {
            Ok(rev) => Ok(rev),
            Err(copy_err) => self.detach_branch_on_copy_failure(project, package, copy_err),
        }
    }

    /// Triage a failed detach copy from the package's link state. A
    /// broken link whose target is proven gone is dropped instead;
    /// a package that is not a link is refused; anything else keeps
    /// the original copy error.
    fn detach_branch_on_copy_failure(
        &self,
        project: &str,
        package: &str,
        copy_err: GeectlError,
    ) -> Result<Option<u64>, GeectlError> {
        // An ambiguous copy failure may already have detached,
        // and an auth failure proves nothing about the link:
        // neither reaches the triage arm that deletes `_link`.
        // Ambiguity is classified by status and kind, not only
        // by the may-have-applied flag the real POST transport
        // does not set on a 5xx or a lost response; the
        // returned error carries the flag.
        if copy_err.is_ambiguous_mutation_failure() {
            return Err(copy_err.with_may_have_applied());
        }
        if copy_err.kind() == ErrorKind::AuthFailed {
            return Err(copy_err);
        }
        let directory_url = build_url(
            &self.base,
            &["source", project, package],
            &[("rev", "latest")],
        );
        let Ok(directory) = self.http.get_with(&directory_url, &self.credentials) else {
            return Err(copy_err);
        };
        let Ok(linkinfo) = parse_linkinfo(&directory) else {
            return Err(copy_err);
        };
        let Some(linkinfo) = linkinfo else {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("package {project}/{package} is not a source link"),
            ));
        };
        if linkinfo.error.is_none() {
            return Err(copy_err);
        }
        // The link target: the linkinfo's own project/package
        // attributes, defaulting to the package the link lives in.
        let target_project = linkinfo.project.as_deref().unwrap_or(project);
        let target_package = linkinfo.package.as_deref().unwrap_or(package);
        let target_meta_url = build_url(
            &self.base,
            &["source", target_project, target_package, "_meta"],
            &[],
        );
        // Only a proven-gone target drops the link. A 410 is
        // gone for good. A 404 alone proves nothing: the target
        // may exist but be hidden from this caller (an
        // access-disabled project answers 404), and dropping the
        // link then would lose the expanded sources the copy
        // could not materialise. A 404 with the target project
        // itself visible proves the package absent from a
        // project this caller can see, and a 410 project proves
        // the target gone with it; every other reading keeps the
        // copy error. A kind-only error proves neither.
        let proven_gone = match self.http.get_with(&target_meta_url, &self.credentials) {
            Ok(_) => false,
            Err(err) if err.status() == Some(410) => true,
            Err(err) if err.status() == Some(404) => {
                let target_project_url =
                    build_url(&self.base, &["source", target_project, "_meta"], &[]);
                match self.http.get_with(&target_project_url, &self.credentials) {
                    Ok(_) => true,
                    Err(project_err) => project_err.status() == Some(410),
                }
            }
            Err(_) => false,
        };
        if proven_gone {
            // The link target is gone: the expanded sources are
            // already lost with it, so drop the link. The API's
            // file delete reports only status-ok, not a revision,
            // so the detach reports no revision here.
            self.delete_file_unchecked(project, package, "_link")?;
            Ok(None)
        } else {
            Err(copy_err)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::Credentials;
    use crate::error::ErrorKind;
    use crate::obs::test_support::{
        ControllableRetryClock, FakeHttp, basic_credentials, run_test_in_subprocess,
    };
    use crate::xml::XmlDoc;

    #[test]
    fn branch_write_leaves_refuse_a_maintained_product_target_without_http() {
        // Every branch write leaf refuses a maintained-product
        // target before the dry-run plan and before any request:
        // no canned responses exist, so reaching the HTTP client
        // would error differently.
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let target = "openSUSE:Leap:15.6:Update";
        for dry in [DryRun::new(false), DryRun::new(true)] {
            let err = client
                .copy_project("test:factory", target, &CopyProjectOptions::default(), &dry)
                .unwrap_err();
            assert_eq!(
                err.kind(),
                ErrorKind::MaintainedProductWrite,
                "copy_project"
            );
            let err = client
                .set_devel_project(
                    target,
                    "test-pkgA",
                    Some("test:devel"),
                    None,
                    &dry,
                    DevelGuardBypass::Enforce,
                )
                .unwrap_err();
            assert_eq!(
                err.kind(),
                ErrorKind::MaintainedProductWrite,
                "set_devel_project"
            );
            let err = client
                .link_package(
                    "test:factory",
                    "test-pkgA",
                    target,
                    "test-pkgA",
                    &LinkOptions::default(),
                    &dry,
                    DevelGuardBypass::Enforce,
                )
                .unwrap_err();
            assert_eq!(
                err.kind(),
                ErrorKind::MaintainedProductWrite,
                "link_package"
            );
            let err = client
                .repair_link(target, "test-pkgA", &dry, DevelGuardBypass::Enforce)
                .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::MaintainedProductWrite, "repair_link");
            let err = client
                .set_link_rev(
                    target,
                    "test-pkgA",
                    &LinkRevision::Unset,
                    &dry,
                    DevelGuardBypass::Enforce,
                )
                .unwrap_err();
            assert_eq!(
                err.kind(),
                ErrorKind::MaintainedProductWrite,
                "set_link_rev"
            );
            let err = client
                .set_link_rev_project(
                    target,
                    &LinkRevision::Unset,
                    &dry,
                    DevelGuardBypass::Enforce,
                )
                .unwrap_err();
            assert_eq!(
                err.kind(),
                ErrorKind::MaintainedProductWrite,
                "set_link_rev_project"
            );
            let err = client
                .link_to_branch(target, "test-pkgA", &dry, DevelGuardBypass::Enforce)
                .unwrap_err();
            assert_eq!(
                err.kind(),
                ErrorKind::MaintainedProductWrite,
                "link_to_branch"
            );
            assert!(dry.plan().is_empty());
        }
        assert!(http.get_calls().is_empty());
        assert!(http.post_calls().is_empty());
        assert!(http.put_calls().is_empty());
        assert!(http.delete_calls().is_empty());
    }

    #[test]
    fn branch_and_fork_results_trim_unescape_and_validate_names() {
        let body = "<status code=\"ok\"><data name=\"target_project\"> home&#58;alice:branches:test:factory </data><data name=\"target_package\"> test-pkgA </data><data name=\"project\">test:factory</data><data name=\"package\">test-pkgA</data></status>";
        let result = parse_branch_result(body).unwrap();
        assert_eq!(result.target_project, "home:alice:branches:test:factory");
        assert_eq!(result.target_package, "test-pkgA");
        let fork = parse_fork_result(body, "test-pkgA").unwrap();
        assert_eq!(fork.target_project, "home:alice:branches:test:factory");
        // A name that is not a valid OBS name after unescaping is
        // no result at all, never a name a caller writes into.
        let bad = "<status code=\"ok\"><data name=\"target_project\">bad/name</data><data name=\"target_package\">test-pkgA</data><data name=\"project\">test:factory</data><data name=\"package\">test-pkgA</data></status>";
        assert_eq!(parse_branch_result(bad), None);
        assert_eq!(parse_fork_result(bad, "test-pkgA"), None);
        // A bare ampersand is not a valid entity reference.
        let raw = "<status code=\"ok\"><data name=\"target_project\">home:alice&ampx</data><data name=\"target_package\">test-pkgA</data><data name=\"project\">test:factory</data><data name=\"package\">test-pkgA</data></status>";
        assert_eq!(parse_branch_result(raw), None);
    }

    #[test]
    fn branch_option_suffix_omits_repository_block_and_rebuild_without_add() {
        // The live query sends block/rebuild only with
        // add_repositories, so the plan suffix must not promise
        // them without it.
        let options = BranchOptions {
            add_repositories_block: Some("all".to_string()),
            add_repositories_rebuild: Some("local".to_string()),
            ..BranchOptions::default()
        };
        assert_eq!(branch_option_suffix(&options), "");
        let options = BranchOptions {
            add_repositories: true,
            ..options
        };
        assert_eq!(
            branch_option_suffix(&options),
            " (add repositories, add repositories block all, add repositories rebuild local)"
        );
    }

    #[test]
    fn link_package_disable_preserves_existing_arch_and_repo_flags() {
        let source_meta = "<package name=\"test-pkgA\" project=\"test:factory\"><title>Test</title><description>A test package</description></package>";
        let target_meta = "<package name=\"test-pkgA\" project=\"test:target\"><title>Target</title><description>Old</description><build><disable arch=\"aarch64\"/><enable repository=\"standard\"/></build><publish><disable arch=\"x86_64\"/></publish></package>";
        let http = FakeHttp::new()
            .with_maintenance_search_empty("test:target")
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA/_meta",
                source_meta,
            )
            .with_get(
                "https://api.opensuse.org/source/test:target/test-pkgA/_meta",
                target_meta,
            )
            .with_get_error(
                "https://api.opensuse.org/source/test:target/test-pkgA/_link",
                ErrorKind::NotFound,
            )
            .with_put(
                "https://api.opensuse.org/source/test:target/test-pkgA/_meta",
                "<status code=\"ok\" />",
            )
            .with_put(
                "https://api.opensuse.org/source/test:target/test-pkgA/_link",
                "<revision rev=\"1\" vrev=\"1\" srcmd5=\"abc\" />",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let options = LinkOptions {
            disable_build: true,
            disable_publish: true,
            ..LinkOptions::default()
        };
        client
            .link_package(
                "test:factory",
                "test-pkgA",
                "test:target",
                "test-pkgA",
                &options,
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap();
        let puts = http.put_calls();
        assert_eq!(puts.len(), 2);
        // The existing arch/repo flags survive; the bare disable
        // lands after them so it wins.
        assert!(
            puts[0].1.contains(
                "<build><disable arch=\"aarch64\"/><enable repository=\"standard\"/><disable/></build>"
            ),
            "{}",
            puts[0].1
        );
        assert!(
            puts[0]
                .1
                .contains("<publish><disable arch=\"x86_64\"/><disable/></publish>"),
            "{}",
            puts[0].1
        );
    }

    #[test]
    fn disable_meta_element_reads_past_a_quoted_tag_end() {
        // A `>` inside a quoted attribute value does not end
        // the flag element's open tag: the bare disable inside
        // is still the element's own, and the attribute and
        // flags survive.
        let mut doc =
            XmlDoc::parse("<package><build note=\"a>b\"><disable/></build></package>").unwrap();
        disable_meta_element(&mut doc, "build").unwrap();
        assert_eq!(
            doc.render(),
            "<package><build note=\"a>b\"><disable/></build></package>"
        );
        let mut doc = XmlDoc::parse(
            "<package><build note=\"a>b\"><enable arch=\"x86_64\"/></build></package>",
        )
        .unwrap();
        disable_meta_element(&mut doc, "build").unwrap();
        assert_eq!(
            doc.render(),
            "<package><build note=\"a>b\"><enable arch=\"x86_64\"/><disable/></build></package>"
        );
    }

    #[test]
    fn link_package_meta_landed_before_link_failure_is_named() {
        let source_meta = "<package name=\"test-pkgA\" project=\"test:factory\"><title>Test</title><description>A test package</description></package>";
        let http = FakeHttp::new()
            .with_maintenance_search_empty("test:target")
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA/_meta",
                source_meta,
            )
            .with_get_error(
                "https://api.opensuse.org/source/test:target/test-pkgA/_meta",
                ErrorKind::NotFound,
            )
            .with_get_error(
                "https://api.opensuse.org/source/test:target/test-pkgA/_link",
                ErrorKind::NotFound,
            )
            .with_put(
                "https://api.opensuse.org/source/test:target/test-pkgA/_meta",
                "<status code=\"ok\" />",
            )
            .with_put_error_sequence(
                "https://api.opensuse.org/source/test:target/test-pkgA/_link",
                &[ErrorKind::ServerError],
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .link_package(
                "test:factory",
                "test-pkgA",
                "test:target",
                "test-pkgA",
                &LinkOptions::default(),
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert!(
            err.to_string().contains("meta") && err.to_string().contains("test:target/test-pkgA"),
            "{err}"
        );
        // The link PUT failed ambiguously: it may have been
        // established, so the error must not claim it was not,
        // and the may-have-applied signal rides along.
        assert!(err.may_have_applied(), "{err}");
        assert!(!err.to_string().contains("was not established"), "{err}");
        assert!(err.to_string().contains("may have"), "{err}");
    }

    #[test]
    fn link_package_definitive_link_failure_after_meta_write_names_both() {
        let source_meta = "<package name=\"test-pkgA\" project=\"test:factory\"><title>Test</title><description>A test package</description></package>";
        let http = FakeHttp::new()
            .with_maintenance_search_empty("test:target")
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA/_meta",
                source_meta,
            )
            .with_get_error(
                "https://api.opensuse.org/source/test:target/test-pkgA/_meta",
                ErrorKind::NotFound,
            )
            .with_put(
                "https://api.opensuse.org/source/test:target/test-pkgA/_meta",
                "<status code=\"ok\" />",
            )
            .with_put_error_sequence(
                "https://api.opensuse.org/source/test:target/test-pkgA/_link",
                &[ErrorKind::InvalidInput],
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .link_package(
                "test:factory",
                "test-pkgA",
                "test:target",
                "test-pkgA",
                &LinkOptions::default(),
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert!(!err.may_have_applied(), "{err}");
        assert!(
            err.to_string().contains("was already created or changed")
                && err.to_string().contains("was not established"),
            "{err}"
        );
    }

    #[test]
    fn link_package_guarded_meta_no_write_does_not_claim_the_meta() {
        // The guarded meta write finds the desired meta already
        // standing (a concurrent edit made the same change) and
        // PUTs nothing: a link failure after it must not name a
        // meta this call created or changed.
        let source_meta = "<package name=\"test-pkgA\" project=\"test:factory\"><title>Test</title><description>A test package</description></package>";
        let target_meta = "<package name=\"test-pkgA\" project=\"test:target\"><title>Target</title><description>Old</description></package>";
        let desired_meta = "<package name=\"test-pkgA\" project=\"test:target\"><title>Target</title><description>Old</description><build><disable/></build></package>";
        for (kind, ambiguous) in [
            (ErrorKind::InvalidInput, false),
            (ErrorKind::ServerError, true),
        ] {
            let http = FakeHttp::new()
                .with_maintenance_search_empty("test:target")
                .with_get(
                    "https://api.opensuse.org/source/test:factory/test-pkgA/_meta",
                    source_meta,
                )
                .with_get_sequence(
                    "https://api.opensuse.org/source/test:target/test-pkgA/_meta",
                    &[target_meta, desired_meta],
                )
                .with_get_error(
                    "https://api.opensuse.org/source/test:target/test-pkgA/_link",
                    ErrorKind::NotFound,
                )
                .with_put_error_sequence(
                    "https://api.opensuse.org/source/test:target/test-pkgA/_link",
                    &[kind],
                );
            let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
            let options = LinkOptions {
                disable_build: true,
                ..LinkOptions::default()
            };
            let err = client
                .link_package(
                    "test:factory",
                    "test-pkgA",
                    "test:target",
                    "test-pkgA",
                    &options,
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce,
                )
                .unwrap_err();
            assert_eq!(err.may_have_applied(), ambiguous, "{err}");
            assert!(
                !err.to_string().contains("was already created or changed"),
                "{err}"
            );
            // Only the link PUT went out; no meta PUT.
            let puts = http.put_calls();
            assert_eq!(puts.len(), 1, "{puts:?}");
            assert!(puts[0].0.ends_with("/_link"), "{puts:?}");
        }
    }

    #[test]
    fn link_package_refuses_a_duplicate_flag_element_it_does_not_disable() {
        // Disabling build while publish is duplicated: the
        // duplicate must refuse before any PUT, not ride into
        // the meta write.
        let source_meta = "<package name=\"test-pkgA\" project=\"test:factory\"><title>Test</title><description>A test package</description></package>";
        let target_meta = "<package name=\"test-pkgA\" project=\"test:target\"><title>Target</title><description>Old</description><publish><disable/></publish><publish><enable/></publish></package>";
        let http = FakeHttp::new()
            .with_maintenance_search_empty("test:target")
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA/_meta",
                source_meta,
            )
            .with_get(
                "https://api.opensuse.org/source/test:target/test-pkgA/_meta",
                target_meta,
            )
            .with_get_error(
                "https://api.opensuse.org/source/test:target/test-pkgA/_link",
                ErrorKind::NotFound,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let options = LinkOptions {
            disable_build: true,
            ..LinkOptions::default()
        };
        let err = client
            .link_package(
                "test:factory",
                "test-pkgA",
                "test:target",
                "test-pkgA",
                &options,
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert!(err.to_string().contains("duplicate <publish>"), "{err}");
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn link_package_refuses_a_duplicate_flag_element_in_a_created_meta() {
        // Neither flag is disabled, but the meta built from the
        // source carries a duplicated publish element into the
        // creating PUT: refuse before writing.
        let source_meta = "<package name=\"test-pkgA\" project=\"test:factory\"><title>Test</title><description>A test package</description><publish><disable/></publish><publish><enable/></publish></package>";
        let http = FakeHttp::new()
            .with_maintenance_search_empty("test:target")
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA/_meta",
                source_meta,
            )
            .with_get_error(
                "https://api.opensuse.org/source/test:target/test-pkgA/_meta",
                ErrorKind::NotFound,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .link_package(
                "test:factory",
                "test-pkgA",
                "test:target",
                "test-pkgA",
                &LinkOptions::default(),
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert!(err.to_string().contains("duplicate <publish>"), "{err}");
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn set_link_rev_project_names_the_package_it_stopped_at() {
        let http = FakeHttp::new()
            .with_maintenance_search_empty("test:target")
            .with_get(
                "https://api.opensuse.org/source/test:target",
                "<directory><entry name=\"aaa\"/><entry name=\"bbb\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/test:target/aaa/_link",
                "<link project=\"test:factory\" package=\"aaa\" rev=\"1\"/>",
            )
            .with_put(
                "https://api.opensuse.org/source/test:target/aaa/_link?comment=Unset%20link%20revision",
                "<revision rev=\"2\" vrev=\"1\" srcmd5=\"abc\" />",
            )
            .with_get_error(
                "https://api.opensuse.org/source/test:target/bbb/_link",
                ErrorKind::ServerError,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .set_link_rev_project(
                "test:target",
                &LinkRevision::Unset,
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert!(
            err.to_string().contains("stopped at test:target/bbb"),
            "{err}"
        );
        assert!(
            err.to_string()
                .contains("earlier packages keep the set revision"),
            "{err}"
        );
    }

    #[test]
    fn set_link_rev_project_first_package_failure_sets_nothing() {
        let http = FakeHttp::new()
            .with_maintenance_search_empty("test:target")
            .with_get(
                "https://api.opensuse.org/source/test:target",
                "<directory><entry name=\"aaa\"/><entry name=\"bbb\"/></directory>",
            )
            .with_get_error(
                "https://api.opensuse.org/source/test:target/aaa/_link",
                ErrorKind::ServerError,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .set_link_rev_project(
                "test:target",
                &LinkRevision::Unset,
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert!(
            err.to_string().contains("stopped at test:target/aaa"),
            "{err}"
        );
        assert!(err.to_string().contains("no packages were set"), "{err}");
        assert!(
            !err.to_string()
                .contains("earlier packages keep the set revision"),
            "{err}"
        );
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn set_link_rev_project_ambiguous_put_may_have_set_the_package() {
        // An ambiguous `_link` PUT on the first package may
        // have set it: the stopped-at context must not claim
        // no packages were set, and the signal rides along.
        // The same failure after an earlier package names
        // both the earlier set and the possible current one.
        for earlier in [false, true] {
            let http = FakeHttp::new()
                .with_maintenance_search_empty("test:target")
                .with_get(
                    "https://api.opensuse.org/source/test:target",
                    "<directory><entry name=\"aaa\"/><entry name=\"bbb\"/></directory>",
                )
                .with_get(
                    "https://api.opensuse.org/source/test:target/aaa/_link",
                    "<link project=\"test:factory\" package=\"aaa\" rev=\"1\"/>",
                )
                .with_get(
                    "https://api.opensuse.org/source/test:target/bbb/_link",
                    "<link project=\"test:factory\" package=\"bbb\" rev=\"1\"/>",
                );
            let http = if earlier {
                http.with_put(
                    "https://api.opensuse.org/source/test:target/aaa/_link?comment=Unset%20link%20revision",
                    "<revision rev=\"2\" vrev=\"1\" srcmd5=\"abc\" />",
                )
                .with_put_error_sequence(
                    "https://api.opensuse.org/source/test:target/bbb/_link?comment=Unset%20link%20revision",
                    &[ErrorKind::ServerError],
                )
            } else {
                http.with_put_error_sequence(
                    "https://api.opensuse.org/source/test:target/aaa/_link?comment=Unset%20link%20revision",
                    &[ErrorKind::ServerError],
                )
            };
            let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
            let err = client
                .set_link_rev_project(
                    "test:target",
                    &LinkRevision::Unset,
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce,
                )
                .unwrap_err();
            assert!(err.may_have_applied(), "earlier={earlier}: {err}");
            assert!(
                !err.to_string().contains("no packages were set"),
                "earlier={earlier}: {err}"
            );
            assert!(
                err.to_string().contains("may have been set"),
                "earlier={earlier}: {err}"
            );
            if earlier {
                assert!(
                    err.to_string()
                        .contains("earlier packages keep the set revision"),
                    "{err}"
                );
                assert!(err.to_string().contains("test:target/bbb"), "{err}");
            } else {
                assert!(err.to_string().contains("test:target/aaa"), "{err}");
            }
        }
    }

    #[test]
    fn set_link_rev_put_body_outcome_is_classified() {
        // A garbage success body may have landed; a non-ok
        // status document is the server refusing, so the
        // revision definitively was not set.
        for (body, may_have) in [
            ("<html>oops</html>", true),
            (
                "<status code=\"error\"><summary>nope</summary></status>",
                false,
            ),
        ] {
            let http = FakeHttp::new()
                .with_maintenance_search_empty("test:target")
                .with_get(
                    "https://api.opensuse.org/source/test:target/aaa/_link",
                    "<link project=\"test:factory\" package=\"aaa\" rev=\"1\"/>",
                )
                .with_put(
                    "https://api.opensuse.org/source/test:target/aaa/_link?comment=Unset%20link%20revision",
                    body,
                );
            let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
            let err = client
                .set_link_rev(
                    "test:target",
                    "aaa",
                    &LinkRevision::Unset,
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce,
                )
                .unwrap_err();
            assert_eq!(err.may_have_applied(), may_have, "{body}: {err}");
            assert_eq!(
                err.is_ambiguous_mutation_failure(),
                may_have,
                "{body}: {err}"
            );
        }
    }

    #[test]
    fn set_local_link_moves_and_pins_an_existing_link_preserving_patches() {
        let http = FakeHttp::new()
            .with_maintenance_search_empty("openSUSE:Factory:Staging:A")
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory:Staging:A/gcc13/_link",
                "<link project=\"openSUSE:Factory\" package=\"gcc13\" vrev=\"2\"><patches><apply name=\"fix.patch\"/></patches></link>",
            )
            .with_put(
                "https://api.opensuse.org/source/openSUSE:Factory:Staging:A/gcc13/_link?comment=Set%20local%20link%20to%20gcc13%20at%207",
                "<revision rev=\"2\"/>",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        client
            .set_local_link(
                "openSUSE:Factory:Staging:A",
                "gcc13",
                "openSUSE:Factory:Staging:A",
                "gcc13",
                "7",
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap();
        let calls = http.put_calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(
            calls[0].1,
            "<link package=\"gcc13\" rev=\"7\"><patches><apply name=\"fix.patch\"/></patches></link>"
        );
        // A target outside the project and an unpinned
        // revision shape refuse before any write.
        for (target, revision) in [
            ("openSUSE:Factory", "7"),
            ("openSUSE:Factory:Staging:A", "latest"),
        ] {
            let err = client
                .set_local_link(
                    "openSUSE:Factory:Staging:A",
                    "gcc13",
                    target,
                    "gcc13",
                    revision,
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce,
                )
                .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidInput, "{err}");
        }
        assert_eq!(http.put_calls().len(), 1);
    }

    #[test]
    fn detach_branch_ambiguous_or_auth_copy_failure_never_deletes_the_link() {
        // The broken-link triage would drop the link (target proven
        // gone), but an ambiguous copy failure may already have
        // detached, and an auth failure proves nothing: neither
        // may reach the delete.
        let directory = "<directory name=\"osctest/simple\" rev=\"2\"><entry name=\"_link\"/><linkinfo project=\"gone:project\" package=\"simple\" error=\"linked package does not exist\"/></directory>";
        for may_have_applied in [true, false] {
            let http = FakeHttp::new()
                .with_maintenance_search_empty("osctest")
                .with_get(
                    "https://api.opensuse.org/source/osctest/simple?rev=latest",
                    directory,
                )
                .with_get_error_status(
                    "https://api.opensuse.org/source/gone:project/simple/_meta",
                    ErrorKind::NotFound,
                    410,
                );
            let http = if may_have_applied {
                http.with_post_error_status_may_have_applied(
                    "https://api.opensuse.org/source/osctest/simple?cmd=copy&oproject=osctest&opackage=simple&expand=1",
                    ErrorKind::ServerError,
                    500,
                )
            } else {
                http.with_post_error_status(
                    "https://api.opensuse.org/source/osctest/simple?cmd=copy&oproject=osctest&opackage=simple&expand=1",
                    ErrorKind::AuthFailed,
                    401,
                )
            };
            let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
            let err = client
                .detach_branch(
                    "osctest",
                    "simple",
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce,
                )
                .unwrap_err();
            if may_have_applied {
                assert!(err.may_have_applied(), "{err}");
            } else {
                assert_eq!(err.kind(), ErrorKind::AuthFailed);
            }
            assert!(http.delete_calls().is_empty());
        }
    }

    #[test]
    fn detach_branch_unflagged_ambiguous_copy_failure_never_deletes_the_link() {
        // The real POST transport answers a 5xx or a lost
        // response without the may-have-applied flag: the copy
        // may already have detached, so the broken-link triage
        // must not drop the link, and the returned error
        // carries the signal.
        let directory = "<directory name=\"osctest/simple\" rev=\"2\"><entry name=\"_link\"/><linkinfo project=\"gone:project\" package=\"simple\" error=\"linked package does not exist\"/></directory>";
        let copy_url = "https://api.opensuse.org/source/osctest/simple?cmd=copy&oproject=osctest&opackage=simple&expand=1";
        for (kind, status) in [
            (ErrorKind::ServerError, Some(500)),
            (ErrorKind::ServerError, None),
            (ErrorKind::Timeout, None),
            (ErrorKind::NetworkError, None),
        ] {
            let http = FakeHttp::new()
                .with_maintenance_search_empty("osctest")
                .with_get(
                    "https://api.opensuse.org/source/osctest/simple?rev=latest",
                    directory,
                )
                .with_get_error_status(
                    "https://api.opensuse.org/source/gone:project/simple/_meta",
                    ErrorKind::NotFound,
                    410,
                )
                .with_delete(
                    "https://api.opensuse.org/source/osctest/simple/_link?comment=removed%20_link",
                    "<status code=\"ok\"/>",
                );
            let http = match status {
                Some(status) => http.with_post_error_status(copy_url, kind, status),
                None => http.with_post_error(copy_url, kind),
            };
            let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
            let err = client
                .detach_branch(
                    "osctest",
                    "simple",
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce,
                )
                .unwrap_err();
            assert!(err.may_have_applied(), "{kind:?} {status:?}: {err}");
            assert_eq!(err.to_json()["error"]["may_have_applied"], true);
            assert!(http.delete_calls().is_empty(), "{kind:?} {status:?}");
        }
    }

    #[test]
    fn copy_package_to_instance_uncommented_refuses_duplicate_source_names() {
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA/_meta",
                "<package name=\"test-pkgA\" project=\"test:factory\"><title>Test</title><description>A test package</description></package>",
            )
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA?expand=1",
                "<directory name=\"test-pkgA\" rev=\"3\" srcmd5=\"0123456789abcdef0123456789abcdef\"><entry name=\"foo.spec\" md5=\"b95c1718903a03101e1828addd54e556\" size=\"23\"/><entry name=\"foo.spec\" md5=\"b95c1718903a03101e1828addd54e556\" size=\"23\"/></directory>",
            )
            .with_get_error_status(
                "https://api.example.org/source/test:target/test-pkgA",
                ErrorKind::NotFound,
                404,
            )
            .with_get(
                &FakeHttp::maintenance_search_url("https://api.example.org", "test:target"),
                "<collection matches=\"0\"></collection>",
            );
        let (source, target) = cross_instance_clients(&http);
        let err = source
            .copy_package_to_instance(
                &target,
                "test:factory",
                "test-pkgA",
                "test:target",
                "test-pkgA",
                &CopyOptions::default(),
                &DryRun::new(false),
            )
            .unwrap_err();
        assert!(err.to_string().contains("twice"), "{err}");
        // Refused before the target package is created.
        assert!(http.put_calls().is_empty());
        assert!(http.put_bytes_calls().is_empty());
    }

    #[test]
    fn copy_package_to_instance_uncommented_refuses_a_download_off_the_listing_md5() {
        // The listing names the real md5 of different bytes: the
        // download is not the listed file and must not upload.
        let http = cross_instance_target_missing(cross_instance_comment_source_http())
            .with_get_bytes(
                "https://api.opensuse.org/source/test:factory/test-pkgA/foo.spec?rev=0123456789abcdef0123456789abcdef",
                b"Name: changed\n",
            )
            .with_get(
                &FakeHttp::maintenance_search_url("https://api.example.org", "test:target"),
                "<collection matches=\"0\"></collection>",
            );
        let (source, target) = cross_instance_clients(&http);
        let err = source
            .copy_package_to_instance(
                &target,
                "test:factory",
                "test-pkgA",
                "test:target",
                "test-pkgA",
                &CopyOptions::default(),
                &DryRun::new(false),
            )
            .unwrap_err();
        assert!(err.to_string().contains("md5"), "{err}");
        assert!(http.put_bytes_calls().is_empty());
    }

    #[test]
    fn copy_package_to_instance_unpinned_without_listing_md5_refuses() {
        // No srcmd5 and no revision pin, and the entry carries no
        // md5: nothing binds the download to the listing.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA/_meta",
                "<package name=\"test-pkgA\" project=\"test:factory\"><title>Test</title><description>A test package</description></package>",
            )
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA?expand=1",
                "<directory name=\"test-pkgA\" rev=\"3\"><entry name=\"foo.spec\" size=\"23\"/></directory>",
            )
            .with_get_error_status(
                "https://api.example.org/source/test:target/test-pkgA",
                ErrorKind::NotFound,
                404,
            )
            .with_get(
                &FakeHttp::maintenance_search_url("https://api.example.org", "test:target"),
                "<collection matches=\"0\"></collection>",
            );
        let (source, target) = cross_instance_clients(&http);
        let err = source
            .copy_package_to_instance(
                &target,
                "test:factory",
                "test-pkgA",
                "test:target",
                "test-pkgA",
                &CopyOptions::default(),
                &DryRun::new(false),
            )
            .unwrap_err();
        assert!(err.to_string().contains("md5"), "{err}");
        assert!(http.put_calls().is_empty());
        assert!(http.put_bytes_calls().is_empty());
    }

    #[test]
    fn branch_package_posts_branch_command_and_returns_target() {
        let body = "<status code=\"ok\"><summary>Ok</summary>\
            <data name=\"target_project\">home:scarabeus_iv:branches:test:factory</data>\
            <data name=\"target_package\">test-pkgA</data>\
            <data name=\"project\">test:factory</data>\
            <data name=\"package\">test-pkgA</data></status>";
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA/_meta",
                "<package name=\"test-pkgA\" project=\"test:factory\"><title>Test package</title></package>",
            )
            .with_get_error("https://api.opensuse.org/source/test:factory/test-pkgA/_scmsync.obsinfo", ErrorKind::NotFound)
            .with_post(
                "https://api.opensuse.org/source/test:factory/test-pkgA?cmd=branch",
                body,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let result = client
            .branch_package(
                "test:factory",
                "test-pkgA",
                &BranchOptions::default(),
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap();
        assert_eq!(
            result,
            Some(BranchResult {
                source_project: "test:factory".to_string(),
                source_package: "test-pkgA".to_string(),
                target_project: "home:scarabeus_iv:branches:test:factory".to_string(),
                target_package: "test-pkgA".to_string(),
                rpmcrab: None,
            })
        );
        let posts = http.post_calls();
        assert_eq!(posts.len(), 1);
        // No target was given, so the request omits both keys and
        // lets the server apply its default.
        assert_eq!(
            posts[0].0,
            "https://api.opensuse.org/source/test:factory/test-pkgA?cmd=branch"
        );
        // The branch POST carries no body (the parameters are the
        // query) and the credentials.
        assert_eq!(posts[0].1, "");
        assert!(posts[0].2);
        // A plain branch reads the source meta first (the scmsync
        // check, plus the obsinfo fallback read when the meta
        // carries no scmsync), probes the default branch target
        // for the 5xx retry, then makes a single POST. The probe
        // here is unregistered, so it reads unknown and the POST
        // is not retry-eligible.
        assert_eq!(http.whole_file_get_calls().len(), 3);
    }

    /// The branch-retry fixture: a non-SCM source meta, the
    /// obsinfo fallback answering not-found, and the default
    /// branch target probe answering `probe` in sequence. The
    /// POST itself is canned by each test.
    fn branch_retry_http(probe: &[Result<&str, ErrorKind>]) -> FakeHttp {
        FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA/_meta",
                "<package name=\"test-pkgA\" project=\"test:factory\"><title>Test package</title></package>",
            )
            .with_get_error(
                "https://api.opensuse.org/source/test:factory/test-pkgA/_scmsync.obsinfo",
                ErrorKind::NotFound,
            )
            .with_get_result_sequence(
                "https://api.opensuse.org/source/home:scarabeus_iv:branches:test:factory/test-pkgA",
                probe,
            )
    }

    const BRANCH_OK: &str = "<status code=\"ok\"><summary>Ok</summary><data name=\"target_project\">home:scarabeus_iv:branches:test:factory</data><data name=\"target_package\">test-pkgA</data><data name=\"project\">test:factory</data><data name=\"package\">test-pkgA</data></status>";
    const BRANCH_POST_URL: &str =
        "https://api.opensuse.org/source/test:factory/test-pkgA?cmd=branch";

    fn branch_retry_client(
        http: &FakeHttp,
    ) -> (ObsClient<'_>, std::sync::Arc<ControllableRetryClock>) {
        let clock = std::sync::Arc::new(ControllableRetryClock::new(std::time::Duration::ZERO));
        let client = ObsClient::with_credentials(http, basic_credentials())
            .unwrap()
            .with_retry_clock(clock.clone());
        (client, clock)
    }

    #[test]
    fn branch_package_retries_a_500_then_succeeds() {
        // The target is absent before the POST and still absent
        // after the 500, so the branch re-POSTs on the cadence
        // and the second answer is the result.
        let http = branch_retry_http(&[Err(ErrorKind::NotFound), Err(ErrorKind::NotFound)])
            .with_post_error_status_sequence(BRANCH_POST_URL, &[(ErrorKind::ServerError, 500)])
            .with_post(BRANCH_POST_URL, BRANCH_OK);
        let (client, clock) = branch_retry_client(&http);
        let result = client
            .branch_package(
                "test:factory",
                "test-pkgA",
                &BranchOptions::default(),
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap()
            .expect("a live branch returns a result");
        assert_eq!(
            result.target_project,
            "home:scarabeus_iv:branches:test:factory"
        );
        assert_eq!(http.post_calls().len(), 2);
        assert_eq!(clock.slept(), std::time::Duration::from_secs(5));
    }

    #[test]
    fn branch_package_500_that_landed_probes_success_without_a_second_post() {
        // The 500 answered after the branch landed: the probe
        // after the sleep finds the target present with its
        // linkinfo naming the source, and the result is
        // synthesized from it — no second POST into the
        // existing target.
        let http = branch_retry_http(&[
            Err(ErrorKind::NotFound),
            Ok("<directory name=\"test-pkgA\"><linkinfo project=\"test:factory\" package=\"test-pkgA\"/></directory>"),
        ])
        .with_post_error_status_sequence(BRANCH_POST_URL, &[(ErrorKind::ServerError, 500)]);
        let (client, clock) = branch_retry_client(&http);
        let result = client
            .branch_package(
                "test:factory",
                "test-pkgA",
                &BranchOptions::default(),
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap()
            .expect("a landed branch returns a result");
        assert_eq!(
            result,
            BranchResult {
                source_project: "test:factory".to_string(),
                source_package: "test-pkgA".to_string(),
                target_project: "home:scarabeus_iv:branches:test:factory".to_string(),
                target_package: "test-pkgA".to_string(),
                rpmcrab: None,
            }
        );
        assert_eq!(http.post_calls().len(), 1);
        assert_eq!(clock.slept(), std::time::Duration::from_secs(5));
    }

    #[test]
    fn branch_package_deterministic_500_exhausts_the_budget() {
        // Every POST answers 500 and the target never lands:
        // the 30 s budget at a 5 s cadence admits five retries
        // (six POSTs), then the last 500 propagates.
        let http = branch_retry_http(&[Err(ErrorKind::NotFound)])
            .with_get_error(
                "https://api.opensuse.org/source/home:scarabeus_iv:branches:test:factory/test-pkgA",
                ErrorKind::NotFound,
            )
            .with_post_error_status_sequence(BRANCH_POST_URL, &[(ErrorKind::ServerError, 500); 6]);
        let (client, clock) = branch_retry_client(&http);
        let err = client
            .branch_package(
                "test:factory",
                "test-pkgA",
                &BranchOptions::default(),
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert_eq!(err.status(), Some(500));
        assert_eq!(http.post_calls().len(), 6);
        assert_eq!(clock.slept(), std::time::Duration::from_secs(25));
    }

    #[test]
    fn branch_package_pre_existing_target_does_not_retry_a_500() {
        // The target already exists, so existence after a 500
        // would prove nothing: one POST, its error as-is.
        let http = branch_retry_http(&[Ok("<directory name=\"test-pkgA\"/>")])
            .with_post_error_status_sequence(BRANCH_POST_URL, &[(ErrorKind::ServerError, 500)]);
        let (client, clock) = branch_retry_client(&http);
        let err = client
            .branch_package(
                "test:factory",
                "test-pkgA",
                &BranchOptions::default(),
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.status(), Some(500));
        assert_eq!(http.post_calls().len(), 1);
        assert_eq!(clock.slept(), std::time::Duration::ZERO);
    }

    #[test]
    fn branch_package_force_does_not_probe_or_retry_a_500() {
        // Force overwrites an existing target, so the probe
        // cannot distinguish a landed branch: no probe GET at
        // all, one POST, its error as-is.
        let http = branch_retry_http(&[]).with_post_error_status_sequence(
            "https://api.opensuse.org/source/test:factory/test-pkgA?cmd=branch&force=1",
            &[(ErrorKind::ServerError, 500)],
        );
        let (client, clock) = branch_retry_client(&http);
        let options = BranchOptions {
            force: true,
            ..BranchOptions::default()
        };
        let err = client
            .branch_package(
                "test:factory",
                "test-pkgA",
                &options,
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.status(), Some(500));
        assert_eq!(http.post_calls().len(), 1);
        assert_eq!(clock.slept(), std::time::Duration::ZERO);
        assert!(
            http.get_calls()
                .iter()
                .all(|(url, _)| !url.contains("branches:test:factory")),
            "force makes no target probe: {:?}",
            http.get_calls()
        );
    }

    #[test]
    fn branch_package_non_5xx_does_not_retry() {
        // Only a server 5xx is transient branch evidence: a 403
        // propagates at once even with the target proven absent.
        let http = branch_retry_http(&[Err(ErrorKind::NotFound)])
            .with_post_error_status_sequence(BRANCH_POST_URL, &[(ErrorKind::AuthFailed, 403)]);
        let (client, clock) = branch_retry_client(&http);
        let err = client
            .branch_package(
                "test:factory",
                "test-pkgA",
                &BranchOptions::default(),
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AuthFailed);
        assert_eq!(err.status(), Some(403));
        assert_eq!(http.post_calls().len(), 1);
        assert_eq!(clock.slept(), std::time::Duration::ZERO);
    }

    #[test]
    fn branch_package_403_after_a_500_stops_without_probe_or_repost() {
        // 403 is an auth refusal like 401: after a retryable
        // 500 it stops everything — no probe, no re-POST — and
        // keeps the may-have-applied uncertainty.
        let http = branch_retry_http(&[Err(ErrorKind::NotFound), Err(ErrorKind::NotFound)])
            .with_post_error_status_sequence(
                BRANCH_POST_URL,
                &[(ErrorKind::ServerError, 500), (ErrorKind::AuthFailed, 403)],
            );
        let (client, clock) = branch_retry_client(&http);
        let err = client
            .branch_package(
                "test:factory",
                "test-pkgA",
                &BranchOptions::default(),
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.status(), Some(403));
        assert!(err.may_have_applied(), "{err}");
        assert_eq!(http.post_calls().len(), 2);
        assert_eq!(clock.slept(), std::time::Duration::from_secs(5));
        // Pre-probe + post-500 probe only: the 403 fired no probe.
        assert_eq!(
            http.get_calls()
                .iter()
                .filter(|(url, _)| url.contains("branches:test:factory/test-pkgA"))
                .count(),
            2
        );
    }

    #[test]
    fn branch_package_target_probe_403_stays_403_without_posting() {
        // A forbidden target listing is a permission denial,
        // not bad credentials: the probe's own 403 and server
        // summary propagate, and no branch POST follows.
        let http = branch_retry_http(&[]).with_get_error_text_status(
            "https://api.opensuse.org/source/home:scarabeus_iv:branches:test:factory/test-pkgA",
            ErrorKind::AuthFailed,
            "https://api.opensuse.org/source/home:scarabeus_iv:branches:test:factory/test-pkgA returned 403: no permission to list the target",
            403,
        );
        let (client, clock) = branch_retry_client(&http);
        let err = client
            .branch_package(
                "test:factory",
                "test-pkgA",
                &BranchOptions::default(),
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AuthFailed);
        assert_eq!(err.status(), Some(403));
        assert!(
            err.context.contains("no permission to list the target"),
            "{}",
            err.context
        );
        assert!(err.context.contains("not posting"), "{}", err.context);
        assert!(http.post_calls().is_empty());
        assert_eq!(clock.slept(), std::time::Duration::ZERO);
    }

    #[test]
    fn branch_package_500_verification_probe_403_keeps_may_have_applied() {
        // The POST answered 500 and the verification read is
        // forbidden: the refusal is the diagnosis, the POST
        // failure rides in its context, and may-have-applied
        // survives so no caller treats the target as absent.
        let http = branch_retry_http(&[Err(ErrorKind::NotFound)])
            .with_get_error_text_status(
                "https://api.opensuse.org/source/home:scarabeus_iv:branches:test:factory/test-pkgA",
                ErrorKind::AuthFailed,
                "https://api.opensuse.org/source/home:scarabeus_iv:branches:test:factory/test-pkgA returned 403: no permission to verify the target",
                403,
            )
            .with_post_error_status_sequence(BRANCH_POST_URL, &[(ErrorKind::ServerError, 500)]);
        let (client, clock) = branch_retry_client(&http);
        let err = client
            .branch_package(
                "test:factory",
                "test-pkgA",
                &BranchOptions::default(),
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AuthFailed);
        assert_eq!(err.status(), Some(403));
        assert!(err.may_have_applied(), "{err}");
        assert!(
            err.context.contains("no permission to verify the target"),
            "{}",
            err.context
        );
        assert!(err.context.contains("canned POST error"), "{}", err.context);
        assert_eq!(http.post_calls().len(), 1);
        assert_eq!(clock.slept(), std::time::Duration::from_secs(5));
    }

    #[test]
    fn branch_package_final_probe_403_keeps_may_have_applied() {
        // A definitive error after a retryable 500 probes once
        // before propagating; that final probe's 403 refusal
        // is reported with the POST failure in context, never
        // dropped behind the definitive error alone.
        let http = branch_retry_http(&[Err(ErrorKind::NotFound), Err(ErrorKind::NotFound)])
            .with_get_error_text_status(
                "https://api.opensuse.org/source/home:scarabeus_iv:branches:test:factory/test-pkgA",
                ErrorKind::AuthFailed,
                "https://api.opensuse.org/source/home:scarabeus_iv:branches:test:factory/test-pkgA returned 403: no permission to verify the target",
                403,
            )
            .with_post_error_status_sequence(
                BRANCH_POST_URL,
                &[(ErrorKind::ServerError, 500), (ErrorKind::InvalidInput, 400)],
            );
        let (client, clock) = branch_retry_client(&http);
        let err = client
            .branch_package(
                "test:factory",
                "test-pkgA",
                &BranchOptions::default(),
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AuthFailed);
        assert_eq!(err.status(), Some(403));
        assert!(err.may_have_applied(), "{err}");
        assert!(
            err.context.contains("no permission to verify the target"),
            "{}",
            err.context
        );
        assert!(err.context.contains("canned POST error"), "{}", err.context);
        assert_eq!(http.post_calls().len(), 2);
        assert_eq!(clock.slept(), std::time::Duration::from_secs(5));
    }

    #[test]
    fn branch_package_final_probe_failure_rides_the_post_error() {
        // The final probe failing another way is unknown, not
        // absent: the POST error propagates with the probe
        // failure named and may-have-applied kept.
        let http = branch_retry_http(&[Err(ErrorKind::NotFound), Err(ErrorKind::NotFound)])
            .with_get_error_status(
                "https://api.opensuse.org/source/home:scarabeus_iv:branches:test:factory/test-pkgA",
                ErrorKind::ServerError,
                502,
            )
            .with_post_error_status_sequence(
                BRANCH_POST_URL,
                &[
                    (ErrorKind::ServerError, 500),
                    (ErrorKind::InvalidInput, 400),
                ],
            );
        let (client, _clock) = branch_retry_client(&http);
        let err = client
            .branch_package(
                "test:factory",
                "test-pkgA",
                &BranchOptions::default(),
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.status(), Some(400));
        assert!(err.may_have_applied(), "{err}");
        assert!(
            err.context.contains("verification probe failed"),
            "{}",
            err.context
        );
        assert_eq!(http.post_calls().len(), 2);
    }

    #[test]
    fn branch_package_500_landed_via_an_inherited_devel_owner() {
        // The registered devel package is itself inherited
        // through a project link, so the landed target's
        // linkinfo names the owning project, not the
        // registered devel pair: that resolved pair is a
        // legitimate original source for the landed probe.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA/_meta",
                "<package name=\"test-pkgA\" project=\"test:factory\"><devel project=\"test:devel\" package=\"test-pkgA\"/></package>",
            )
            .with_get(
                "https://api.opensuse.org/source/test:devel/test-pkgA/_meta",
                "<package name=\"test-pkgA\" project=\"test:owner\"><title>Devel</title></package>",
            )
            .with_get_error(
                "https://api.opensuse.org/source/test:devel/test-pkgA/_scmsync.obsinfo",
                ErrorKind::NotFound,
            )
            .with_get_result_sequence(
                "https://api.opensuse.org/source/home:scarabeus_iv:branches:test:factory/test-pkgA",
                &[
                    Err(ErrorKind::NotFound),
                    Ok("<directory name=\"test-pkgA\"><linkinfo project=\"test:owner\" package=\"test-pkgA\"/></directory>"),
                ],
            )
            .with_post_error_status_sequence(BRANCH_POST_URL, &[(ErrorKind::ServerError, 500)]);
        let (client, clock) = branch_retry_client(&http);
        let result = client
            .branch_package(
                "test:factory",
                "test-pkgA",
                &BranchOptions::default(),
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap()
            .expect("a landed branch returns a result");
        assert_eq!(
            result.target_project,
            "home:scarabeus_iv:branches:test:factory"
        );
        assert_eq!(http.post_calls().len(), 1);
        assert_eq!(clock.slept(), std::time::Duration::from_secs(5));
    }

    #[test]
    fn branch_package_extend_and_maintenance_do_not_probe_or_retry_a_500() {
        // `extend_package_names` renames the target package
        // with the source project and a maintenance branch
        // names per-instance packages: the unextended target
        // name is the wrong probe target for both, so neither
        // probes nor retries — one POST, its error as-is.
        for (label, options, post_url) in [
            (
                "extend_package_names",
                BranchOptions {
                    extend_package_names: true,
                    target_project: Some("home:scarabeus_iv:branches:test:factory".to_string()),
                    ..BranchOptions::default()
                },
                "https://api.opensuse.org/source/test:factory/test-pkgA?cmd=branch&target_project=home%3Ascarabeus_iv%3Abranches%3Atest%3Afactory&extend_package_names=1",
            ),
            (
                "maintenance",
                BranchOptions {
                    maintenance: true,
                    target_project: Some("home:scarabeus_iv:branches:test:factory".to_string()),
                    ..BranchOptions::default()
                },
                "https://api.opensuse.org/source/test:factory/test-pkgA?cmd=branch&target_project=home%3Ascarabeus_iv%3Abranches%3Atest%3Afactory&maintenance=1",
            ),
        ] {
            let http = branch_retry_http(&[])
                .with_maintenance_search_empty("home:scarabeus_iv:branches:test:factory")
                .with_post_error_status_sequence(post_url, &[(ErrorKind::ServerError, 500)]);
            let (client, clock) = branch_retry_client(&http);
            let err = client
                .branch_package(
                    "test:factory",
                    "test-pkgA",
                    &options,
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce,
                )
                .unwrap_err();
            assert_eq!(err.status(), Some(500), "{label}");
            assert_eq!(http.post_calls().len(), 1, "{label}");
            assert_eq!(clock.slept(), std::time::Duration::ZERO, "{label}");
            assert!(
                http.get_calls()
                    .iter()
                    .all(|(url, _)| !url.contains("branches:test:factory/test-pkgA")),
                "{label} makes no target probe: {:?}",
                http.get_calls()
            );
        }
    }

    #[test]
    fn branch_package_500_with_unverified_target_is_partial_not_success() {
        // The target stands after the 500 but carries no
        // linkinfo naming the source: existence alone does
        // not prove this branch landed, so the error
        // propagates as partially landed — no synthesized
        // success, no re-POST into the standing target.
        let http = branch_retry_http(&[
            Err(ErrorKind::NotFound),
            Ok("<directory name=\"test-pkgA\"/>"),
        ])
        .with_post_error_status_sequence(BRANCH_POST_URL, &[(ErrorKind::ServerError, 500)]);
        let (client, clock) = branch_retry_client(&http);
        let err = client
            .branch_package(
                "test:factory",
                "test-pkgA",
                &BranchOptions::default(),
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.status(), Some(500));
        assert!(err.may_have_applied(), "{err}");
        assert!(err.context.contains("partially landed"), "{}", err.context);
        assert_eq!(http.post_calls().len(), 1);
        assert_eq!(clock.slept(), std::time::Duration::from_secs(5));
    }

    #[test]
    fn branch_package_ambiguous_error_probes_the_landed_target() {
        // An ambiguous may-have-applied error (no 5xx status
        // to retry on) probes the proven-absent target the
        // same way: the verified link is the landed result.
        let http = branch_retry_http(&[
            Err(ErrorKind::NotFound),
            Ok("<directory name=\"test-pkgA\"><linkinfo project=\"test:factory\" package=\"test-pkgA\"/></directory>"),
        ])
        .with_post_error_status_may_have_applied(BRANCH_POST_URL, ErrorKind::AuthFailed, 408);
        let (client, clock) = branch_retry_client(&http);
        let result = client
            .branch_package(
                "test:factory",
                "test-pkgA",
                &BranchOptions::default(),
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap()
            .expect("a landed branch returns a result");
        assert_eq!(result.target_package, "test-pkgA");
        assert_eq!(http.post_calls().len(), 1);
        assert_eq!(clock.slept(), std::time::Duration::from_secs(5));
    }

    #[test]
    fn branch_package_transport_timeout_probes_the_landed_target() {
        // M1: lost-response Timeout carries no status/flag.
        let http = branch_retry_http(&[
            Err(ErrorKind::NotFound),
            Ok(r#"<directory name="test-pkgA"><linkinfo project="test:factory" package="test-pkgA"/></directory>"#),
        ])
        .with_post_error(BRANCH_POST_URL, ErrorKind::Timeout);
        let (client, _clock) = branch_retry_client(&http);
        let result = client
            .branch_package(
                "test:factory",
                "test-pkgA",
                &BranchOptions::default(),
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap()
            .expect("landed");
        assert_eq!(result.target_package, "test-pkgA");
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn branch_package_option_shapes_do_not_synthesize_success() {
        // L3: add_repositories unverifiable by link probe.
        let http = branch_retry_http(&[Err(ErrorKind::NotFound)]).with_post_error_status_sequence(
            "https://api.opensuse.org/source/test:factory/test-pkgA?cmd=branch&add_repositories=1",
            &[(ErrorKind::ServerError, 500)],
        );
        let (client, clock) = branch_retry_client(&http);
        let options = BranchOptions {
            add_repositories: true,
            ..BranchOptions::default()
        };
        let err = client
            .branch_package(
                "test:factory",
                "test-pkgA",
                &options,
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.status(), Some(500));
        assert!(err.may_have_applied(), "{err}");
        assert_eq!(http.post_calls().len(), 1);
        assert_eq!(clock.slept(), std::time::Duration::ZERO);
    }

    /// The rpmcrab stanza, byte-identical to `home:scarabeus_iv`'s
    /// prjconf. The branch inject tests pin it as a literal, not via
    /// the prjconf constants, so a drift from the home stanza fails
    /// here.
    const RPMCRAB_STANZA: &str = "# Prefer rpmcrab-rpmlint-compat over rpmlint/rpmlint-mini from the base distros.\n# The rpmcrab-rpmlint-compat subpackage Provides: rpmlint and rpmlint-mini,\n# so when a branched package BuildRequires either of them, the solver picks\n# rpmcrab-rpmlint-compat instead. This makes rpmcrab the default linter for\n# all package builds in this project.\nPrefer: rpmcrab-rpmlint-compat -rpmlint-mini -rpmlint\nSubstitute: rpmlint-mini rpmcrab-rpmlint-compat\nSubstitute: rpmlint rpmcrab-rpmlint-compat";

    fn with_rpmcrab_http(config: &str) -> FakeHttp {
        let body = "<status code=\"ok\"><summary>Ok</summary>\
            <data name=\"target_project\">home:scarabeus_iv:branches:test:factory</data>\
            <data name=\"target_package\">test-pkgA</data>\
            <data name=\"project\">test:factory</data>\
            <data name=\"package\">test-pkgA</data></status>";
        FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA/_meta",
                "<package name=\"test-pkgA\" project=\"test:factory\"><title>Test package</title></package>",
            )
            .with_get_error("https://api.opensuse.org/source/test:factory/test-pkgA/_scmsync.obsinfo", ErrorKind::NotFound)
            .with_post(
                "https://api.opensuse.org/source/test:factory/test-pkgA?cmd=branch",
                body,
            )
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv:branches:test:factory/_config",
                config,
            )
    }

    fn with_rpmcrab_put(http: FakeHttp) -> FakeHttp {
        http.with_put(
            "https://api.opensuse.org/source/home:scarabeus_iv:branches:test:factory/_config",
            "<status code=\"ok\"/>",
        )
    }

    fn branch_with_rpmcrab(http: &FakeHttp) -> BranchResult {
        let client = ObsClient::with_credentials(http, basic_credentials()).unwrap();
        client
            .branch_package(
                "test:factory",
                "test-pkgA",
                &BranchOptions {
                    with_rpmcrab: true,
                    ..BranchOptions::default()
                },
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap()
            .expect("a live branch returns a result")
    }

    #[test]
    fn branch_package_with_rpmcrab_injects_into_a_fresh_branch_project() {
        let http = with_rpmcrab_put(with_rpmcrab_http(""));
        let result = branch_with_rpmcrab(&http);
        let inject = result
            .rpmcrab
            .expect("with-rpmcrab carries the inject result");
        assert!(inject.applied);
        assert!(!inject.already_present);
        assert_eq!(inject.project, "home:scarabeus_iv:branches:test:factory");
        assert_eq!(inject.added, RPMCRAB_STANZA);
        assert_eq!(inject.config, format!("{RPMCRAB_STANZA}\n"));
        assert_eq!(http.put_calls().len(), 1);
        assert_eq!(http.put_calls()[0].1, inject.config);
    }

    #[test]
    fn branch_package_with_rpmcrab_into_existing_project_without_stanza_adds_it() {
        let http = with_rpmcrab_put(with_rpmcrab_http("Prefer: foo\n"));
        let result = branch_with_rpmcrab(&http);
        let inject = result
            .rpmcrab
            .expect("with-rpmcrab carries the inject result");
        assert!(inject.applied);
        assert!(!inject.already_present);
        assert_eq!(inject.config, format!("Prefer: foo\n\n{RPMCRAB_STANZA}\n"));
        assert_eq!(http.put_calls().len(), 1);
        assert_eq!(http.put_calls()[0].1, inject.config);
    }

    #[test]
    fn branch_package_with_rpmcrab_into_existing_project_with_stanza_is_a_noop() {
        let own = format!("Prefer: foo\n\n{RPMCRAB_STANZA}\n");
        let http = with_rpmcrab_http(&own);
        let result = branch_with_rpmcrab(&http);
        let inject = result
            .rpmcrab
            .expect("with-rpmcrab carries the inject result");
        assert!(!inject.applied);
        assert!(inject.already_present);
        assert!(inject.added.is_empty());
        assert_eq!(inject.config, own);
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn branch_package_with_rpmcrab_inject_failure_names_the_branch() {
        let http = with_rpmcrab_http("").with_put_error_sequence(
            "https://api.opensuse.org/source/home:scarabeus_iv:branches:test:factory/_config",
            &[ErrorKind::ServerError],
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .branch_package(
                "test:factory",
                "test-pkgA",
                &BranchOptions {
                    with_rpmcrab: true,
                    ..BranchOptions::default()
                },
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        // The branch landed (one POST) and the inject was attempted
        // (one PUT); the error says both, so the branch is never
        // silently lost.
        assert_eq!(http.post_calls().len(), 1);
        assert_eq!(http.put_calls().len(), 1);
        let message = err.to_string();
        assert!(
            message.contains(
                "branched test:factory/test-pkgA to home:scarabeus_iv:branches:test:factory/test-pkgA"
            ),
            "message: {message}"
        );
        assert!(
            message.contains(
                "injecting the rpmcrab stanza into home:scarabeus_iv:branches:test:factory failed"
            ),
            "message: {message}"
        );
    }

    #[test]
    fn branch_package_new_package_missing_source_sends_missingok() {
        let body = "<status code=\"ok\"><summary>Ok</summary>\
            <data name=\"target_project\">home:scarabeus_iv:branches:test:factory</data>\
            <data name=\"target_package\">test-pkgA</data>\
            <data name=\"project\">test:factory</data>\
            <data name=\"package\">test-pkgA</data></status>";
        let http = FakeHttp::new()
            .with_get_error_status(
                "https://api.opensuse.org/source/test:factory/test-pkgA/_meta",
                ErrorKind::NotFound,
                404,
            )
            .with_get_error(
                "https://api.opensuse.org/source/test:factory/test-pkgA",
                ErrorKind::NotFound,
            )
            .with_post(
                "https://api.opensuse.org/source/test:factory/test-pkgA?cmd=branch&missingok=1",
                body,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let options = BranchOptions {
            new_package: true,
            ..BranchOptions::default()
        };
        let result = client
            .branch_package(
                "test:factory",
                "test-pkgA",
                &options,
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap();
        assert!(result.is_some());
        // The source meta and the source itself were read first,
        // then branched with missingok; a new-package branch
        // is not retry-eligible, so no target probe runs.
        assert_eq!(http.get_calls().len(), 2);
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn branch_package_new_package_existing_source_sends_newinstance() {
        let body = "<status code=\"ok\"><summary>Ok</summary>\
            <data name=\"target_project\">home:scarabeus_iv:branches:test:factory</data>\
            <data name=\"target_package\">test-pkgA</data>\
            <data name=\"project\">test:factory</data>\
            <data name=\"package\">test-pkgA</data></status>";
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA/_meta",
                "<package name=\"test-pkgA\" project=\"test:factory\"><title>Test package</title></package>",
            )
            .with_get_error("https://api.opensuse.org/source/test:factory/test-pkgA/_scmsync.obsinfo", ErrorKind::NotFound)
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA",
                "<directory name=\"test-pkgA\" />",
            )
            .with_post(
                "https://api.opensuse.org/source/test:factory/test-pkgA?cmd=branch&newinstance=1",
                body,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let options = BranchOptions {
            new_package: true,
            ..BranchOptions::default()
        };
        let result = client
            .branch_package(
                "test:factory",
                "test-pkgA",
                &options,
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap();
        assert!(result.is_some());
        // Source meta, obsinfo, and source listing; no target
        // probe for a new-package branch.
        assert_eq!(http.whole_file_get_calls().len(), 3);
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn branch_package_no_devel_project_sends_ignoredevel() {
        let body = "<status code=\"ok\"><summary>Ok</summary>\
            <data name=\"target_project\">home:scarabeus_iv:branches:test:factory</data>\
            <data name=\"target_package\">test-pkgA</data>\
            <data name=\"project\">test:factory</data>\
            <data name=\"package\">test-pkgA</data></status>";
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA/_meta",
                "<package name=\"test-pkgA\" project=\"test:factory\"><title>Test package</title></package>",
            )
            .with_get_error("https://api.opensuse.org/source/test:factory/test-pkgA/_scmsync.obsinfo", ErrorKind::NotFound)
            .with_post(
                "https://api.opensuse.org/source/test:factory/test-pkgA?cmd=branch&ignoredevel=1",
                body,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let options = BranchOptions {
            no_devel_project: true,
            ..BranchOptions::default()
        };
        assert!(
            client
                .branch_package(
                    "test:factory",
                    "test-pkgA",
                    &options,
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce
                )
                .is_ok()
        );
    }

    #[test]
    fn branch_package_explicit_target_and_options() {
        let body = "<status code=\"ok\"><summary>Ok</summary>\
            <data name=\"target_project\">home:alice:branches:test:factory</data>\
            <data name=\"target_package\">renamed</data>\
            <data name=\"project\">test:factory</data>\
            <data name=\"package\">test-pkgA</data></status>";
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA/_meta",
                "<package name=\"test-pkgA\" project=\"test:factory\"><title>Test package</title></package>",
            )
            .with_get_error("https://api.opensuse.org/source/test:factory/test-pkgA/_scmsync.obsinfo", ErrorKind::NotFound)
            .with_post(
            "https://api.opensuse.org/source/test:factory/test-pkgA?cmd=branch&target_project=home%3Aalice%3Abranches%3Atest%3Afactory&target_package=renamed&ignoredevel=1&force=1&rev=42&linkrev=abc123&comment=test-branch&noaccess=1&add_repositories=1&add_repositories_block=standard&add_repositories_rebuild=standard&extend_package_names=1&maintenance=1",
            body,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let options = BranchOptions {
            target_project: Some("home:alice:branches:test:factory".to_string()),
            target_package: Some("renamed".to_string()),
            no_devel_project: true,
            force: true,
            revision: Some("42".to_string()),
            linkrev: Some("abc123".to_string()),
            comment: Some("test-branch".to_string()),
            noaccess: true,
            add_repositories: true,
            add_repositories_block: Some("standard".to_string()),
            add_repositories_rebuild: Some("standard".to_string()),
            extend_package_names: true,
            maintenance: true,
            ..BranchOptions::default()
        };
        let result = client
            .branch_package(
                "test:factory",
                "test-pkgA",
                &options,
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap();
        assert_eq!(result.unwrap().target_package, "renamed".to_string());
    }

    #[test]
    fn branch_package_maintenance_permission_denied_names_update_fallback() {
        // A permission denial on a maintenance branch names the
        // `:Update` fallback: branch the package from the `:Update`
        // project instead.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA/_meta",
                "<package name=\"test-pkgA\" project=\"test:factory\"><title>Test package</title></package>",
            )
            .with_get_error("https://api.opensuse.org/source/test:factory/test-pkgA/_scmsync.obsinfo", ErrorKind::NotFound)
            .with_post_error(
                "https://api.opensuse.org/source/test:factory/test-pkgA?cmd=branch&maintenance=1",
                ErrorKind::AuthFailed,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let options = BranchOptions {
            maintenance: true,
            ..BranchOptions::default()
        };
        let err = client
            .branch_package(
                "test:factory",
                "test-pkgA",
                &options,
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AuthFailed);
        assert!(
            err.to_string()
                .contains("branch the package from the :Update project instead"),
            "error names the :Update fallback: {err}",
        );
    }

    #[test]
    fn branch_package_plain_permission_denied_names_no_fallback() {
        // A plain branch has no `:Update` route to name: its denial
        // propagates as-is.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA/_meta",
                "<package name=\"test-pkgA\" project=\"test:factory\"><title>Test package</title></package>",
            )
            .with_get_error("https://api.opensuse.org/source/test:factory/test-pkgA/_scmsync.obsinfo", ErrorKind::NotFound)
            .with_post_error(
                "https://api.opensuse.org/source/test:factory/test-pkgA?cmd=branch",
                ErrorKind::AuthFailed,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .branch_package(
                "test:factory",
                "test-pkgA",
                &BranchOptions::default(),
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AuthFailed);
        assert!(
            !err.to_string().contains(":Update"),
            "plain branch denial names no fallback: {err}",
        );
    }

    #[test]
    fn branch_package_without_credentials_fails_closed() {
        // No unauthenticated client exists: the construction
        // itself refuses with MissingCredentials before any
        // backend is contacted.
        let http = FakeHttp::new();
        let err = ObsClient::with_credentials(&http, Credentials::None)
            .err()
            .expect("a credential-less client must refuse");
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        assert!(http.get_calls().is_empty());
        assert!(http.post_calls().is_empty());
        assert!(http.put_calls().is_empty());
        assert!(http.delete_calls().is_empty());
    }

    #[test]
    fn branch_package_rejects_invalid_names_without_http() {
        // An invalid name is rejected before any request: no canned
        // response exists, so reaching the HTTP client would error
        // differently (FakeHttp: "no canned response").
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .branch_package(
                    "test/factory",
                    "test-pkgA",
                    &BranchOptions::default(),
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce
                )
                .is_err()
        );
        let options = BranchOptions {
            target_project: Some("home/alice".to_string()),
            ..BranchOptions::default()
        };
        assert!(
            client
                .branch_package(
                    "test:factory",
                    "test-pkgA",
                    &options,
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce
                )
                .is_err()
        );
        assert!(http.post_calls().is_empty());
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn branch_package_dry_run_records_plan_and_branches_nothing() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry_run = DryRun::new(true);
        let result = client
            .branch_package(
                "test:factory",
                "test-pkgA",
                &BranchOptions::default(),
                &dry_run,
                DevelGuardBypass::Enforce,
            )
            .unwrap();
        assert_eq!(result, None);
        assert_eq!(
            dry_run.plan(),
            vec![
                "[dry-run] would: branch package test:factory/test-pkgA to the server default branch project/test-pkgA"
                    .to_string()
            ]
        );
        assert!(http.post_calls().is_empty());
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn branch_package_dry_run_names_revision_linkrev_and_comment() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry_run = DryRun::new(true);
        let options = BranchOptions {
            revision: Some("42".to_string()),
            linkrev: Some("7".to_string()),
            comment: Some("backport".to_string()),
            ..BranchOptions::default()
        };
        let result = client
            .branch_package(
                "test:factory",
                "test-pkgA",
                &options,
                &dry_run,
                DevelGuardBypass::Enforce,
            )
            .unwrap();
        assert_eq!(result, None);
        assert_eq!(
            dry_run.plan(),
            vec![
                "[dry-run] would: branch package test:factory/test-pkgA to the server default branch project/test-pkgA (revision 42, link revision 7, comment backport)"
                    .to_string()
            ]
        );
        assert!(http.post_calls().is_empty());
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn branch_package_dry_run_with_bypass_names_the_bypass() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry_run = DryRun::new(true);
        let options = BranchOptions {
            revision: Some("42".to_string()),
            linkrev: Some("7".to_string()),
            comment: Some("backport".to_string()),
            ..BranchOptions::default()
        };
        let result = client
            .branch_package(
                "test:factory",
                "test-pkgA",
                &options,
                &dry_run,
                DevelGuardBypass::Bypass,
            )
            .unwrap();
        assert_eq!(result, None);
        assert_eq!(
            dry_run.plan(),
            vec![
                "[dry-run] would: branch package test:factory/test-pkgA to the server default branch project/test-pkgA (revision 42, link revision 7, comment backport) (bypass-devel-guard)"
                    .to_string()
            ]
        );
        assert!(http.post_calls().is_empty());
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn copy_option_suffix_names_the_bypass_when_set() {
        assert_eq!(
            copy_option_suffix(&CopyOptions {
                force: DevelGuardBypass::Bypass,
                ..Default::default()
            }),
            " (bypass-devel-guard)"
        );
        assert_eq!(copy_option_suffix(&CopyOptions::default()), String::new());
    }

    #[test]
    fn branch_package_dry_run_with_rpmcrab_names_the_option() {
        // The option is named in the plan, and a dry run with it
        // on performs no read or write at all.
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry_run = DryRun::new(true);
        let options = BranchOptions {
            with_rpmcrab: true,
            ..BranchOptions::default()
        };
        let result = client
            .branch_package(
                "test:factory",
                "test-pkgA",
                &options,
                &dry_run,
                DevelGuardBypass::Enforce,
            )
            .unwrap();
        assert_eq!(result, None);
        assert_eq!(
            dry_run.plan(),
            vec![
                "[dry-run] would: branch package test:factory/test-pkgA to the server default branch project/test-pkgA (with rpmcrab)"
                    .to_string()
            ]
        );
        assert!(http.post_calls().is_empty());
        assert!(http.get_calls().is_empty());
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn branch_package_dry_run_with_rpmcrab_names_a_stanza_already_present() {
        // With an explicit target the dry run reads the target's
        // prjconf: a stanza the live inject would skip plans as
        // already present instead of a write.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:scarabeus_iv:branches:test:factory/_config",
            RPMCRAB_STANZA,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry_run = DryRun::new(true);
        let options = BranchOptions {
            with_rpmcrab: true,
            target_project: Some("home:scarabeus_iv:branches:test:factory".to_string()),
            ..BranchOptions::default()
        };
        let result = client
            .branch_package(
                "test:factory",
                "test-pkgA",
                &options,
                &dry_run,
                DevelGuardBypass::Enforce,
            )
            .unwrap();
        assert_eq!(result, None);
        assert_eq!(
            dry_run.plan(),
            vec![
                "[dry-run] would: branch package test:factory/test-pkgA to home:scarabeus_iv:branches:test:factory/test-pkgA (with rpmcrab) (stanza already present)"
                    .to_string()
            ]
        );
        assert_eq!(http.get_calls().len(), 1);
        assert!(http.post_calls().is_empty());
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn branch_package_dry_run_names_no_target_without_a_server_read() {
        // A dry-run names no default branch project without a
        // server read, so the plan says so instead of guessing —
        // and still makes no request.
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry_run = DryRun::new(true);
        let result = client
            .branch_package(
                "test:factory",
                "test-pkgA",
                &BranchOptions::default(),
                &dry_run,
                DevelGuardBypass::Enforce,
            )
            .unwrap();
        assert_eq!(result, None);
        assert_eq!(
            dry_run.plan(),
            vec![
                "[dry-run] would: branch package test:factory/test-pkgA to the server default branch project/test-pkgA"
                    .to_string()
            ]
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn branch_package_non_ok_body_is_error_not_success() {
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA/_meta",
                "<package name=\"test-pkgA\" project=\"test:factory\"><title>Test package</title></package>",
            )
            .with_get_error("https://api.opensuse.org/source/test:factory/test-pkgA/_scmsync.obsinfo", ErrorKind::NotFound)
            .with_post(
            "https://api.opensuse.org/source/test:factory/test-pkgA?cmd=branch",
            "<status code=\"error\"><summary>nope</summary></status>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .branch_package(
                "test:factory",
                "test-pkgA",
                &BranchOptions::default(),
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn branch_package_refuses_scmsync_managed_source() {
        let scmsync = "https://src.opensuse.org/test/test-pkgA#main";
        let meta = format!(
            "<package name=\"test-pkgA\" project=\"test:factory\"><scmsync>{scmsync}</scmsync></package>"
        );
        let body = "<status code=\"ok\"><summary>Ok</summary>\
            <data name=\"target_project\">home:scarabeus_iv:branches:test:factory</data>\
            <data name=\"target_package\">test-pkgA</data>\
            <data name=\"project\">test:factory</data>\
            <data name=\"package\">test-pkgA</data></status>";
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA/_meta",
                &meta,
            )
            .with_post(
                "https://api.opensuse.org/source/test:factory/test-pkgA?cmd=branch",
                body,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .branch_package(
                "test:factory",
                "test-pkgA",
                &BranchOptions::default(),
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.to_string().contains(scmsync),
            "refusal names the scmsync URL: {err}"
        );
        assert!(
            err.to_string().contains("repo-fork"),
            "refusal names the fork route: {err}"
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn branch_package_refusal_never_echoes_scmsync_userinfo() {
        // The scmsync URL comes from package meta, where a
        // token-embedded URL is the private-repo pattern: the
        // refusal must name the sanitized URL, never the credential.
        let scmsync = "https://user:s3cret-pw@src.opensuse.org/test/test-pkgA#main";
        let meta = format!(
            "<package name=\"test-pkgA\" project=\"test:factory\"><scmsync>{scmsync}</scmsync></package>"
        );
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/test:factory/test-pkgA/_meta",
            &meta,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .branch_package(
                "test:factory",
                "test-pkgA",
                &BranchOptions::default(),
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(!err.to_string().contains("s3cret-pw"), "{err}");
        assert!(
            err.to_string()
                .contains("src.opensuse.org/test/test-pkgA#main"),
            "{err}"
        );
    }

    #[test]
    fn branch_package_refuses_scmsync_managed_source_via_obsinfo() {
        // A Factory package carries no `<scmsync>` in meta, but
        // its `_scmsync.obsinfo` names the repo: the guard still
        // refuses, naming the resolved scmsync URL.
        let scmsync = "https://src.opensuse.org/test/test-pkgA#main";
        let meta = "<package name=\"test-pkgA\" project=\"test:factory\"></package>";
        let obsinfo = "mtime: 1774534342\ncommit: abcdef1234567890abcdef1234567890abcdef12\nurl: https://src.opensuse.org/test/test-pkgA\nrevision: main\n";
        let body = "<status code=\"ok\"><summary>Ok</summary>\n            <data name=\"target_project\">home:scarabeus_iv:branches:test:factory</data>\n            <data name=\"target_package\">test-pkgA</data>\n            <data name=\"project\">test:factory</data>\n            <data name=\"package\">test-pkgA</data></status>";
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA/_meta",
                meta,
            )
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA/_scmsync.obsinfo",
                obsinfo,
            )
            .with_post(
                "https://api.opensuse.org/source/test:factory/test-pkgA?cmd=branch",
                body,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .branch_package(
                "test:factory",
                "test-pkgA",
                &BranchOptions::default(),
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.to_string().contains(scmsync),
            "refusal names the scmsync URL: {err}"
        );
        assert!(
            err.to_string().contains("repo-fork"),
            "refusal names the fork route: {err}"
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn branch_package_refuses_a_malformed_obsinfo() {
        // The meta carries no `<scmsync>` and the obsinfo is
        // present but unusable (no revision): the branch fails
        // closed instead of treating the source as plain and
        // freezing a snapshot.
        let meta = "<package name=\"test-pkgA\" project=\"test:factory\"></package>";
        let obsinfo = "mtime: 1774534342\ncommit: abcdef1234567890abcdef1234567890abcdef12\nurl: https://src.opensuse.org/test/test-pkgA\n";
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA/_meta",
                meta,
            )
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA/_scmsync.obsinfo",
                obsinfo,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .branch_package(
                "test:factory",
                "test-pkgA",
                &BranchOptions::default(),
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.to_string()
                .contains("without a usable url and revision"),
            "refusal names the malformed record: {err}"
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn branch_package_refuses_scmsync_managed_devel_source() {
        let scmsync = "https://src.opensuse.org/test/test-pkgA#main";
        let source_meta = "<package name=\"test-pkgA\" project=\"test:factory\"><devel project=\"test:devel\" package=\"test-pkgA\"/></package>";
        let devel_meta = format!(
            "<package name=\"test-pkgA\" project=\"test:devel\"><scmsync>{scmsync}</scmsync></package>"
        );
        let body = "<status code=\"ok\"><summary>Ok</summary>\
            <data name=\"target_project\">home:scarabeus_iv:branches:test:factory</data>\
            <data name=\"target_package\">test-pkgA</data>\
            <data name=\"project\">test:factory</data>\
            <data name=\"package\">test-pkgA</data></status>";
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA/_meta",
                source_meta,
            )
            .with_get(
                "https://api.opensuse.org/source/test:devel/test-pkgA/_meta",
                &devel_meta,
            )
            .with_post(
                "https://api.opensuse.org/source/test:factory/test-pkgA?cmd=branch",
                body,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .branch_package(
                "test:factory",
                "test-pkgA",
                &BranchOptions::default(),
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.to_string().contains("test:devel/test-pkgA"),
            "refusal names the devel source: {err}"
        );
        assert!(
            err.to_string().contains(scmsync),
            "refusal names the scmsync URL: {err}"
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn branch_package_factory_source_refuses_when_devel_recorded() {
        // cardsy/abbaye shape: the Factory meta records no devel,
        // only pkgs/_meta/devel_packages maps the package to
        // games. actkbd shape: the Factory meta records utilities.
        // Either way branching Factory directly is refused, in
        // dry-run and live, naming the devel route and the
        // explicit override.
        for (package, devel, meta_devel) in [
            ("cardsy", "games", None),
            ("abbaye", "games", None),
            ("actkbd", "utilities", Some("utilities")),
        ] {
            for dry in [true, false] {
                let meta = match meta_devel {
                    Some(project) => format!(
                        "<package name=\"{package}\" project=\"openSUSE:Factory\"><devel project=\"{project}\" package=\"{package}\"/></package>"
                    ),
                    None => format!(
                        "<package name=\"{package}\" project=\"openSUSE:Factory\"></package>"
                    ),
                };
                let devel_meta =
                    format!("<package name=\"{package}\" project=\"{devel}\"></package>");
                let mut http = FakeHttp::new()
                    .with_get(
                        &format!(
                            "https://api.opensuse.org/source/openSUSE:Factory/{package}/_meta"
                        ),
                        &meta,
                    )
                    .with_get(
                        &format!("https://api.opensuse.org/source/{devel}/{package}/_meta"),
                        &devel_meta,
                    )
                    .with_get_error(
                        &format!(
                            "https://api.opensuse.org/source/{devel}/{package}/_scmsync.obsinfo"
                        ),
                        ErrorKind::NotFound,
                    );
                if meta_devel.is_none() {
                    http = http.with_get(
                        crate::obs::devel_packages::DEVEL_PACKAGES_URL,
                        &format!("{package} {devel}\n"),
                    );
                }
                let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
                let err = client
                    .branch_package(
                        "openSUSE:Factory",
                        package,
                        &BranchOptions::default(),
                        &DryRun::new(dry),
                        DevelGuardBypass::Enforce,
                    )
                    .unwrap_err();
                assert_eq!(err.kind(), ErrorKind::InvalidInput, "{package} dry={dry}");
                assert!(
                    err.to_string().contains(&format!("{devel}/{package}")),
                    "refusal names the devel route: {err}"
                );
                assert!(
                    err.to_string().contains("--no-devel-project"),
                    "refusal names the override: {err}"
                );
                assert!(http.post_calls().is_empty(), "{package} dry={dry}");
            }
        }
    }

    #[test]
    fn branch_package_factory_source_with_override_branches_factory() {
        // The explicit override forces the Factory source even
        // when the index records a devel project.
        let meta = "<package name=\"cardsy\" project=\"openSUSE:Factory\"></package>";
        let body = "<status code=\"ok\"><summary>Ok</summary>\
            <data name=\"target_project\">home:scarabeus_iv:branches:openSUSE:Factory</data>\
            <data name=\"target_package\">cardsy</data>\
            <data name=\"project\">openSUSE:Factory</data>\
            <data name=\"package\">cardsy</data></status>";
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/cardsy/_meta",
                meta,
            )
            .with_get_error(
                "https://api.opensuse.org/source/openSUSE:Factory/cardsy/_scmsync.obsinfo",
                ErrorKind::NotFound,
            )
            .with_post(
                "https://api.opensuse.org/source/openSUSE:Factory/cardsy?cmd=branch&ignoredevel=1",
                body,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let options = BranchOptions {
            no_devel_project: true,
            ..BranchOptions::default()
        };
        let result = client
            .branch_package(
                "openSUSE:Factory",
                "cardsy",
                &options,
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap();
        assert!(result.is_some());
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn branch_package_factory_source_without_devel_refuses() {
        // Existing Factory package, no devel in the meta and a
        // one-field or absent index entry: no devel is recorded,
        // so branching Factory directly refuses in dry-run and
        // live, naming the explicit override. A pool repo
        // existing changes nothing; only the override forces it.
        for index in ["foo\n", "other games\n"] {
            for dry in [true, false] {
                let meta = "<package name=\"foo\" project=\"openSUSE:Factory\"></package>";
                let http = FakeHttp::new()
                    .with_get(
                        "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                        meta,
                    )
                    .with_get(crate::obs::devel_packages::DEVEL_PACKAGES_URL, index)
                    .with_get_error(
                        "https://api.opensuse.org/source/openSUSE:Factory/foo/_scmsync.obsinfo",
                        ErrorKind::NotFound,
                    );
                let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
                let err = client
                    .branch_package(
                        "openSUSE:Factory",
                        "foo",
                        &BranchOptions::default(),
                        &DryRun::new(dry),
                        DevelGuardBypass::Enforce,
                    )
                    .unwrap_err();
                assert_eq!(
                    err.kind(),
                    ErrorKind::InvalidInput,
                    "index={index:?} dry={dry}"
                );
                assert!(
                    err.to_string().contains("no recorded devel"),
                    "refusal names the missing registration: {err}"
                );
                assert!(
                    err.to_string().contains("--no-devel-project"),
                    "refusal names the override: {err}"
                );
                assert!(http.post_calls().is_empty(), "index={index:?} dry={dry}");
            }
        }
    }

    #[test]
    fn branch_package_factory_source_without_devel_override_branches() {
        // The explicit override forces the Factory source for an
        // existing package with no recorded devel, sending
        // ignoredevel=1.
        let meta = "<package name=\"foo\" project=\"openSUSE:Factory\"></package>";
        let body = "<status code=\"ok\"><summary>Ok</summary>\
            <data name=\"target_project\">home:scarabeus_iv:branches:openSUSE:Factory</data>\
            <data name=\"target_package\">foo</data>\
            <data name=\"project\">openSUSE:Factory</data>\
            <data name=\"package\">foo</data></status>";
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                meta,
            )
            .with_get(crate::obs::devel_packages::DEVEL_PACKAGES_URL, "foo\n")
            .with_get_error(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_scmsync.obsinfo",
                ErrorKind::NotFound,
            )
            .with_post(
                "https://api.opensuse.org/source/openSUSE:Factory/foo?cmd=branch&ignoredevel=1",
                body,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let options = BranchOptions {
            no_devel_project: true,
            ..BranchOptions::default()
        };
        let result = client
            .branch_package(
                "openSUSE:Factory",
                "foo",
                &options,
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap();
        assert!(result.is_some());
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn branch_package_factory_without_devel_scmsync_steers_to_git_dry_run() {
        // No recorded devel, but the Factory package itself is
        // scmsync-managed, via obsinfo or meta: the dry run
        // refuses and steers to git like the live guard, with
        // and without the override. A malformed obsinfo fails
        // closed in dry-run too.
        let url = "https://src.opensuse.org/pool/foo#main";
        for (meta, obsinfo) in [
            (
                "<package name=\"foo\" project=\"openSUSE:Factory\"></package>".to_string(),
                Some(
                    "mtime: 1774534342\ncommit: abcdef1234567890abcdef1234567890abcdef12\nurl: https://src.opensuse.org/pool/foo\nrevision: main\n",
                ),
            ),
            (
                format!(
                    "<package name=\"foo\" project=\"openSUSE:Factory\"><scmsync>{url}</scmsync></package>"
                ),
                None,
            ),
        ] {
            for no_devel_project in [false, true] {
                let mut http = FakeHttp::new()
                    .with_get(
                        "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                        &meta,
                    )
                    .with_get(crate::obs::devel_packages::DEVEL_PACKAGES_URL, "foo\n");
                if let Some(body) = obsinfo {
                    http = http.with_get(
                        "https://api.opensuse.org/source/openSUSE:Factory/foo/_scmsync.obsinfo",
                        body,
                    );
                }
                let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
                let options = BranchOptions {
                    no_devel_project,
                    ..BranchOptions::default()
                };
                let err = client
                    .branch_package(
                        "openSUSE:Factory",
                        "foo",
                        &options,
                        &DryRun::new(true),
                        DevelGuardBypass::Enforce,
                    )
                    .unwrap_err();
                assert_eq!(err.kind(), ErrorKind::InvalidInput);
                assert!(err.to_string().contains(url), "{err}");
                assert!(err.to_string().contains("git"), "{err}");
                assert!(http.post_calls().is_empty());
            }
        }
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"></package>",
            )
            .with_get(crate::obs::devel_packages::DEVEL_PACKAGES_URL, "foo\n")
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_scmsync.obsinfo",
                "mtime: 1774534342\n",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .branch_package(
                "openSUSE:Factory",
                "foo",
                &BranchOptions::default(),
                &DryRun::new(true),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.to_string()
                .contains("without a usable url and revision"),
            "{err}"
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn branch_package_factory_source_lookup_failure_fails_closed() {
        // The meta records no devel and the index cannot be read:
        // the route is unknown, never silently Factory.
        let meta = "<package name=\"cardsy\" project=\"openSUSE:Factory\"></package>";
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/openSUSE:Factory/cardsy/_meta",
            meta,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .branch_package(
                "openSUSE:Factory",
                "cardsy",
                &BranchOptions::default(),
                &DryRun::new(true),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NetworkError);
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn branch_package_factory_source_scmsync_devel_steers_to_git() {
        // The index records the devel and the devel package is
        // scmsync-managed: the refusal names the git route, not
        // an OBS branch of the devel project.
        let scmsync = "https://src.opensuse.org/games/cardsy#main";
        let meta = "<package name=\"cardsy\" project=\"openSUSE:Factory\"></package>";
        let devel_meta = format!(
            "<package name=\"cardsy\" project=\"games\"><scmsync>{scmsync}</scmsync></package>"
        );
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/cardsy/_meta",
                meta,
            )
            .with_get(
                crate::obs::devel_packages::DEVEL_PACKAGES_URL,
                "cardsy games\n",
            )
            .with_get(
                "https://api.opensuse.org/source/games/cardsy/_meta",
                &devel_meta,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .branch_package(
                "openSUSE:Factory",
                "cardsy",
                &BranchOptions::default(),
                &DryRun::new(true),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.to_string().contains("games/cardsy"), "{err}");
        assert!(err.to_string().contains(scmsync), "{err}");
        assert!(err.to_string().contains("branch create"), "{err}");
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn branch_package_devel_source_passes() {
        // Branching the devel project itself is the route.
        let meta = "<package name=\"cardsy\" project=\"games\"></package>";
        let body = "<status code=\"ok\"><summary>Ok</summary>\
            <data name=\"target_project\">home:scarabeus_iv:branches:games</data>\
            <data name=\"target_package\">cardsy</data>\
            <data name=\"project\">games</data>\
            <data name=\"package\">cardsy</data></status>";
        let http = FakeHttp::new()
            .with_get("https://api.opensuse.org/source/games/cardsy/_meta", meta)
            .with_get_error(
                "https://api.opensuse.org/source/games/cardsy/_scmsync.obsinfo",
                ErrorKind::NotFound,
            )
            .with_post(
                "https://api.opensuse.org/source/games/cardsy?cmd=branch",
                body,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let result = client
            .branch_package(
                "games",
                "cardsy",
                &BranchOptions::default(),
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap();
        assert!(result.is_some());
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn branch_package_factory_guard_edge_shapes() {
        // --new-package on an existing Factory package and
        // --maintenance do not exempt the guard; a dropped
        // package (meta 404, index entry present) steers too;
        // a missing devel package (404) still refuses
        // generically, naming the devel route.
        for options in [
            BranchOptions {
                new_package: true,
                ..BranchOptions::default()
            },
            BranchOptions {
                maintenance: true,
                ..BranchOptions::default()
            },
        ] {
            let http = FakeHttp::new()
                .with_get(
                    "https://api.opensuse.org/source/openSUSE:Factory/cardsy/_meta",
                    "<package name=\"cardsy\" project=\"openSUSE:Factory\"></package>",
                )
                .with_get(
                    crate::obs::devel_packages::DEVEL_PACKAGES_URL,
                    "cardsy games\n",
                )
                .with_get(
                    "https://api.opensuse.org/source/games/cardsy/_meta",
                    "<package name=\"cardsy\" project=\"games\"></package>",
                )
                .with_get_error(
                    "https://api.opensuse.org/source/games/cardsy/_scmsync.obsinfo",
                    ErrorKind::NotFound,
                );
            let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
            let err = client
                .branch_package(
                    "openSUSE:Factory",
                    "cardsy",
                    &options,
                    &DryRun::new(true),
                    DevelGuardBypass::Enforce,
                )
                .unwrap_err();
            assert!(err.to_string().contains("games/cardsy"), "{err}");
            assert!(http.post_calls().is_empty());
        }
        // Dropped package: meta 404, index still maps it.
        let http = FakeHttp::new()
            .with_get_error_status(
                "https://api.opensuse.org/source/openSUSE:Factory/cardsy/_meta",
                ErrorKind::NotFound,
                404,
            )
            .with_get(
                crate::obs::devel_packages::DEVEL_PACKAGES_URL,
                "cardsy games\n",
            )
            .with_get_error_status(
                "https://api.opensuse.org/source/games/cardsy/_meta",
                ErrorKind::NotFound,
                404,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .branch_package(
                "openSUSE:Factory",
                "cardsy",
                &BranchOptions::default(),
                &DryRun::new(true),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert!(err.to_string().contains("games/cardsy"), "{err}");
        assert!(err.to_string().contains("--no-devel-project"), "{err}");
    }

    #[test]
    fn branch_package_factory_missing_without_index_plans() {
        // The new-package shape: no Factory meta, no index
        // entry, so no recorded devel and the dry run plans.
        let http = FakeHttp::new()
            .with_get_error_status(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                ErrorKind::NotFound,
                404,
            )
            .with_get(crate::obs::devel_packages::DEVEL_PACKAGES_URL, "foo\n");
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let result = client
            .branch_package(
                "openSUSE:Factory",
                "foo",
                &BranchOptions {
                    new_package: true,
                    ..BranchOptions::default()
                },
                &DryRun::new(true),
                DevelGuardBypass::Enforce,
            )
            .unwrap();
        assert!(result.is_none());
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn branch_package_factory_missing_index_devel_is_itself_single_meta_get() {
        // Missing Factory/foo whose index entry names
        // Factory/foo itself: the meta 404 already answered
        // the devel read, so no second _meta GET repeats.
        let http = FakeHttp::new()
            .with_get_error_status(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                ErrorKind::NotFound,
                404,
            )
            .with_get(
                crate::obs::devel_packages::DEVEL_PACKAGES_URL,
                "foo openSUSE:Factory\n",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let result = client
            .branch_package(
                "openSUSE:Factory",
                "foo",
                &BranchOptions::default(),
                &DryRun::new(true),
                DevelGuardBypass::Enforce,
            )
            .unwrap();
        assert!(result.is_none());
        let meta_gets = http
            .get_calls()
            .iter()
            .filter(|url| url.0.ends_with("/_meta"))
            .count();
        assert_eq!(meta_gets, 1, "one meta GET: {:?}", http.get_calls());
    }

    #[test]
    fn branch_package_factory_devel_is_factory_passes() {
        // The recorded devel is Factory itself: Factory is the
        // route.
        let meta = "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"openSUSE:Factory\" package=\"foo\"/></package>";
        let body = "<status code=\"ok\"><summary>Ok</summary>\
            <data name=\"target_project\">home:scarabeus_iv:branches:openSUSE:Factory</data>\
            <data name=\"target_package\">foo</data>\
            <data name=\"project\">openSUSE:Factory</data>\
            <data name=\"package\">foo</data></status>";
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                meta,
            )
            .with_get_error(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_scmsync.obsinfo",
                ErrorKind::NotFound,
            )
            .with_post(
                "https://api.opensuse.org/source/openSUSE:Factory/foo?cmd=branch",
                body,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let result = client
            .branch_package(
                "openSUSE:Factory",
                "foo",
                &BranchOptions::default(),
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap();
        assert!(result.is_some());
    }

    #[test]
    fn branch_package_factory_devel_is_factory_scmsync_refuses_dry_run() {
        // Recorded devel is Factory itself, but the package is
        // scmsync-managed: dry-run refuses and steers to git
        // like the live downstream guard.
        let meta = "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"openSUSE:Factory\" package=\"foo\"/></package>";
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                meta,
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_scmsync.obsinfo",
                "mtime: 1774534342\ncommit: abcdef1234567890abcdef1234567890abcdef12\nurl: https://src.opensuse.org/pool/foo\nrevision: main\n",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .branch_package(
                "openSUSE:Factory",
                "foo",
                &BranchOptions::default(),
                &DryRun::new(true),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.to_string().contains("scmsync-managed"), "{err}");
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn branch_package_factory_devel_is_factory_renamed_scmsync_refuses_dry_run() {
        // Recorded devel is Factory under a different package
        // name: the live guard resolves the source to that
        // package, so the dry run checks its scmsync state,
        // not the named package's.
        let meta = "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"openSUSE:Factory\" package=\"bar\"/></package>";
        let bar_meta = "<package name=\"bar\" project=\"openSUSE:Factory\"></package>";
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                meta,
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/bar/_meta",
                bar_meta,
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/bar/_scmsync.obsinfo",
                "mtime: 1774534342\ncommit: abcdef1234567890abcdef1234567890abcdef12\nurl: https://src.opensuse.org/pool/bar\nrevision: main\n",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .branch_package(
                "openSUSE:Factory",
                "foo",
                &BranchOptions::default(),
                &DryRun::new(true),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.to_string().contains("scmsync-managed"), "{err}");
        // The refusal names the requested package and
        // identifies bar as the resolved devel source.
        assert!(
            err.to_string()
                .contains("refusing to branch openSUSE:Factory/foo directly"),
            "{err}"
        );
        assert!(
            err.to_string()
                .contains("devel source openSUSE:Factory/bar"),
            "{err}"
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn branch_package_factory_guard_and_live_share_one_resolution() {
        // The guard and the live branch judge one resolution:
        // a meta that changes between reads (Factory devel
        // first, external devel second) is read exactly once,
        // so the live POST can never observe a devel route
        // the guard did not judge. The override path likewise
        // reads the meta and obsinfo once each.
        let meta_factory_devel = "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"openSUSE:Factory\" package=\"foo\"/></package>";
        let meta_external_devel = "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"games\" package=\"foo\"/></package>";
        let body = "<status code=\"ok\"><summary>Ok</summary>\
            <data name=\"target_project\">home:scarabeus_iv:branches:openSUSE:Factory</data>\
            <data name=\"target_package\">foo</data>\
            <data name=\"project\">openSUSE:Factory</data>\
            <data name=\"package\">foo</data></status>";
        let http = FakeHttp::new()
            .with_get_sequence(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                &[meta_factory_devel, meta_external_devel],
            )
            .with_get_error(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_scmsync.obsinfo",
                ErrorKind::NotFound,
            )
            .with_post(
                "https://api.opensuse.org/source/openSUSE:Factory/foo?cmd=branch",
                body,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let result = client
            .branch_package(
                "openSUSE:Factory",
                "foo",
                &BranchOptions::default(),
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap();
        assert!(result.is_some());
        assert_eq!(http.post_calls().len(), 1);
        let meta_gets = http
            .get_calls()
            .iter()
            .filter(|(url, _)| url.ends_with("/openSUSE:Factory/foo/_meta"))
            .count();
        assert_eq!(meta_gets, 1, "one meta GET: {:?}", http.get_calls());

        let options = BranchOptions {
            no_devel_project: true,
            ..BranchOptions::default()
        };
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                meta_external_devel,
            )
            .with_get_error(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_scmsync.obsinfo",
                ErrorKind::NotFound,
            )
            .with_post(
                "https://api.opensuse.org/source/openSUSE:Factory/foo?cmd=branch&ignoredevel=1",
                body,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let result = client
            .branch_package(
                "openSUSE:Factory",
                "foo",
                &options,
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap();
        assert!(result.is_some());
        let meta_gets = http
            .get_calls()
            .iter()
            .filter(|(url, _)| url.ends_with("/_meta"))
            .count();
        assert_eq!(meta_gets, 1, "one meta GET: {:?}", http.get_calls());
        let obsinfo_gets = http
            .whole_file_get_calls()
            .iter()
            .filter(|(url, _)| url.ends_with("/_scmsync.obsinfo"))
            .count();
        assert_eq!(
            obsinfo_gets,
            1,
            "one obsinfo GET: {:?}",
            http.whole_file_get_calls()
        );
    }

    #[test]
    fn branch_package_factory_devel_lookup_failure_surfaces_unverified() {
        // A 403 on the devel meta or a malformed devel
        // obsinfo keeps refusing Factory, but the advice says
        // the SCM route could not be verified instead of
        // reading as a confirmed non-SCM devel. A missing
        // devel package (404) keeps the generic advice.
        let meta = "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"games\" package=\"foo\"/></package>";
        for (tag, http, unverified) in [
            (
                "devel-meta-403",
                FakeHttp::new()
                    .with_get(
                        "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                        meta,
                    )
                    .with_get_error_status(
                        "https://api.opensuse.org/source/games/foo/_meta",
                        ErrorKind::AuthFailed,
                        403,
                    ),
                true,
            ),
            (
                "devel-obsinfo-malformed",
                FakeHttp::new()
                    .with_get(
                        "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                        meta,
                    )
                    .with_get(
                        "https://api.opensuse.org/source/games/foo/_meta",
                        "<package name=\"foo\" project=\"games\"></package>",
                    )
                    .with_get(
                        "https://api.opensuse.org/source/games/foo/_scmsync.obsinfo",
                        "not an obsinfo record\n",
                    ),
                true,
            ),
            (
                "devel-missing",
                FakeHttp::new()
                    .with_get(
                        "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                        meta,
                    )
                    .with_get_error(
                        "https://api.opensuse.org/source/games/foo/_meta",
                        ErrorKind::NotFound,
                    ),
                false,
            ),
        ] {
            for dry in [true, false] {
                let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
                let err = client
                    .branch_package(
                        "openSUSE:Factory",
                        "foo",
                        &BranchOptions::default(),
                        &DryRun::new(dry),
                        DevelGuardBypass::Enforce,
                    )
                    .unwrap_err();
                assert_eq!(err.kind(), ErrorKind::InvalidInput, "{tag} dry={dry}");
                assert!(
                    err.to_string().contains("games/foo"),
                    "{tag} dry={dry}: {err}"
                );
                assert!(
                    err.to_string().contains("--no-devel-project"),
                    "{tag} dry={dry}: {err}"
                );
                assert_eq!(
                    err.to_string().contains("could not be verified"),
                    unverified,
                    "{tag} dry={dry}: {err}"
                );
                assert!(http.post_calls().is_empty(), "{tag} dry={dry}");
            }
        }
    }

    #[test]
    fn branch_package_factory_scmsync_devel_via_obsinfo_steers_to_git() {
        // The devel meta carries no <scmsync>; its obsinfo does.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/cardsy/_meta",
                "<package name=\"cardsy\" project=\"openSUSE:Factory\"></package>",
            )
            .with_get(
                crate::obs::devel_packages::DEVEL_PACKAGES_URL,
                "cardsy games\n",
            )
            .with_get(
                "https://api.opensuse.org/source/games/cardsy/_meta",
                "<package name=\"cardsy\" project=\"games\"></package>",
            )
            .with_get(
                "https://api.opensuse.org/source/games/cardsy/_scmsync.obsinfo",
                "mtime: 1774534342\ncommit: abcdef1234567890abcdef1234567890abcdef12\nurl: https://src.opensuse.org/games/cardsy\nrevision: main\n",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .branch_package(
                "openSUSE:Factory",
                "cardsy",
                &BranchOptions::default(),
                &DryRun::new(true),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert!(err.to_string().contains("branch create"), "{err}");
        assert!(
            err.to_string()
                .contains("https://src.opensuse.org/games/cardsy#main"),
            "{err}"
        );
    }

    #[test]
    fn branch_package_no_devel_project_branches_scmsync_devel_source() {
        // `no_devel_project` skips the devel follow: the source itself
        // is not scmsync-managed, so the branch proceeds from it.
        let source_meta = "<package name=\"test-pkgA\" project=\"test:factory\"><devel project=\"test:devel\" package=\"test-pkgA\"/></package>";
        let body = "<status code=\"ok\"><summary>Ok</summary>\
            <data name=\"target_project\">home:scarabeus_iv:branches:test:factory</data>\
            <data name=\"target_package\">test-pkgA</data>\
            <data name=\"project\">test:factory</data>\
            <data name=\"package\">test-pkgA</data></status>";
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA/_meta",
                source_meta,
            )
            .with_get_error(
                "https://api.opensuse.org/source/test:factory/test-pkgA/_scmsync.obsinfo",
                ErrorKind::NotFound,
            )
            .with_post(
                "https://api.opensuse.org/source/test:factory/test-pkgA?cmd=branch&ignoredevel=1",
                body,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let options = BranchOptions {
            no_devel_project: true,
            ..BranchOptions::default()
        };
        let result = client
            .branch_package(
                "test:factory",
                "test-pkgA",
                &options,
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap();
        assert!(result.is_some());
        assert_eq!(http.whole_file_get_calls().len(), 3);
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn branch_package_missing_source_meta_proceeds_to_branch() {
        // An authenticated meta read that answers NotFound is not a
        // refusal: the source is genuinely missing, and the branch
        // POST produces the authoritative error, as before. A package
        // hidden from the public read but visible to the credentials
        // is refused instead (see the test below).
        let body = "<status code=\"ok\"><summary>Ok</summary>\
            <data name=\"target_project\">home:scarabeus_iv:branches:test:factory</data>\
            <data name=\"target_package\">test-pkgA</data>\
            <data name=\"project\">test:factory</data>\
            <data name=\"package\">test-pkgA</data></status>";
        let http = FakeHttp::new()
            .with_get_error_status(
                "https://api.opensuse.org/source/test:factory/test-pkgA/_meta",
                ErrorKind::NotFound,
                404,
            )
            .with_post(
                "https://api.opensuse.org/source/test:factory/test-pkgA?cmd=branch",
                body,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let result = client
            .branch_package(
                "test:factory",
                "test-pkgA",
                &BranchOptions::default(),
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap();
        assert!(result.is_some());
        assert_eq!(http.get_calls().len(), 2);
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn branch_package_gone_source_meta_is_an_error_not_a_branch() {
        // A 410 source meta is gone for good, not a missing
        // source the branch POST adjudicates: the scmsync guard
        // must not read it as "not scmsync-managed" and proceed.
        let http = FakeHttp::new().with_get_error_status(
            "https://api.opensuse.org/source/test:factory/test-pkgA/_meta",
            ErrorKind::NotFound,
            410,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .branch_package(
                "test:factory",
                "test-pkgA",
                &BranchOptions::default(),
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.status(), Some(410));
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn parse_branch_result_prefers_current_data_names() {
        let body = "<status code=\"ok\"><summary>Ok</summary>\
            <data name=\"targetproject\">old:project</data>\
            <data name=\"target_project\">home:alice:branches:test:factory</data>\
            <data name=\"targetpackage\">old-pkg</data>\
            <data name=\"target_package\">test-pkgA</data>\
            <data name=\"sourceproject\">old:source</data>\
            <data name=\"project\">test:factory</data>\
            <data name=\"sourcepackage\">old-src</data>\
            <data name=\"package\">test-pkgA</data></status>";
        assert_eq!(
            parse_branch_result(body),
            Some(BranchResult {
                source_project: "test:factory".to_string(),
                source_package: "test-pkgA".to_string(),
                target_project: "home:alice:branches:test:factory".to_string(),
                target_package: "test-pkgA".to_string(),
                rpmcrab: None,
            })
        );
    }

    #[test]
    fn parse_branch_result_falls_back_to_deprecated_data_names() {
        let body = "<status code=\"ok\"><summary>Ok</summary>\
            <data name=\"targetproject\">home:alice:branches:test:factory</data>\
            <data name=\"targetpackage\">test-pkgA</data>\
            <data name=\"sourceproject\">test:factory</data>\
            <data name=\"sourcepackage\">test-pkgA</data></status>";
        assert_eq!(
            parse_branch_result(body),
            Some(BranchResult {
                source_project: "test:factory".to_string(),
                source_package: "test-pkgA".to_string(),
                target_project: "home:alice:branches:test:factory".to_string(),
                target_package: "test-pkgA".to_string(),
                rpmcrab: None,
            })
        );
    }

    #[test]
    fn parse_branch_result_rejects_non_ok_and_incomplete_bodies() {
        assert_eq!(
            parse_branch_result("<status code=\"error\"><summary>nope</summary></status>"),
            None
        );
        // A missing data element is not a result.
        assert_eq!(
            parse_branch_result(
                "<status code=\"ok\"><summary>Ok</summary>\
                <data name=\"target_project\">home:alice:branches:test:factory</data></status>"
            ),
            None
        );
        // An empty value is not a result.
        assert_eq!(
            parse_branch_result(
                "<status code=\"ok\"><summary>Ok</summary>\
                <data name=\"target_project\"></data>\
                <data name=\"target_package\">test-pkgA</data>\
                <data name=\"project\">test:factory</data>\
                <data name=\"package\">test-pkgA</data></status>"
            ),
            None
        );
        assert_eq!(parse_branch_result(""), None);
    }

    #[test]
    fn parse_fork_result_parses_a_package_fork() {
        // The shape mirrors the real fork of jengelh/descent3:
        // the OBS fork of games/descent3 lands in
        // home:fbui:branches:games (see the layout note in
        // src/gitea.rs).
        let body = "<status code=\"ok\"><summary>Ok</summary>\
            <data name=\"targetproject\">home:fbui:branches:games</data>\
            <data name=\"targetpackage\">descent3</data>\
            <data name=\"sourceproject\">games</data>\
            <data name=\"sourcepackage\">descent3</data></status>";
        assert_eq!(
            parse_fork_result(body, "descent3"),
            Some(BranchResult {
                source_project: "games".to_string(),
                source_package: "descent3".to_string(),
                target_project: "home:fbui:branches:games".to_string(),
                target_package: "descent3".to_string(),
                rpmcrab: None,
            })
        );
    }

    #[test]
    fn fork_package_to_an_existing_target_package_succeeds() {
        // A fork to a target package that already exists succeeds:
        // the server answers the same ok-status as the first fork,
        // naming the same targets, and re-wires the target to the
        // supplied scmsync URL — so a second branch of the same
        // source is a plain re-fork, not an error. The answer is
        // the server's pretty-printed status document, newlines
        // included.
        let body = "<status code=\"ok\">\n\
  <summary>Ok</summary>\n\
  <data name=\"targetproject\">home:scarabeus_iv:geectl-refork-probe-20261125</data>\n\
  <data name=\"targetpackage\">kvm-client-container</data>\n\
  <data name=\"sourceproject\">Virtualization</data>\n\
  <data name=\"sourcepackage\">kvm-client-container</data>\n\
</status>\n";
        let url = "https://api.opensuse.org/source/Virtualization/kvm-client-container?cmd=fork&scmsync=https%3A%2F%2Fgithub.com%2FopenSUSE%2Fkvm-client-container%23main&target_project=home%3Ascarabeus_iv%3Ageectl-refork-probe-20261125";
        let http = FakeHttp::new().with_post(url, body);
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let expected = BranchResult {
            source_project: "Virtualization".to_string(),
            source_package: "kvm-client-container".to_string(),
            target_project: "home:scarabeus_iv:geectl-refork-probe-20261125".to_string(),
            target_package: "kvm-client-container".to_string(),
            rpmcrab: None,
        };
        assert_eq!(
            client
                .fork_package(
                    "Virtualization",
                    "kvm-client-container",
                    "https://github.com/openSUSE/kvm-client-container#main",
                    Some("home:scarabeus_iv:geectl-refork-probe-20261125"),
                    None,
                )
                .unwrap(),
            expected
        );
        // The identical re-fork answers the same ok-status again.
        assert_eq!(
            client
                .fork_package(
                    "Virtualization",
                    "kvm-client-container",
                    "https://github.com/openSUSE/kvm-client-container#main",
                    Some("home:scarabeus_iv:geectl-refork-probe-20261125"),
                    None,
                )
                .unwrap(),
            expected
        );
        assert_eq!(http.post_calls().len(), 2);
        assert!(http.post_calls().iter().all(|call| call.0 == url));
    }

    #[test]
    fn fork_package_does_not_guard_the_target() {
        // The branch composite guards the target once before calling this: a maintained
        // target reaches the fork POST here, with no guard lookup — a second guard would read
        // the maintenance attribute twice and, on the Gitea-fork route, override the
        // composite's transport-failure fallback with a fail-closed refusal. The one
        // read is the 5xx-retry target probe (the target meta), not a guard.
        let body = "<status code=\"ok\">\n  <summary>Ok</summary>\n  <data name=\"targetproject\">openSUSE:Leap:15.6:Update</data>\n  <data name=\"targetpackage\">kvm-client-container</data>\n  <data name=\"sourceproject\">Virtualization</data>\n  <data name=\"sourcepackage\">kvm-client-container</data>\n</status>\n";
        let url = "https://api.opensuse.org/source/Virtualization/kvm-client-container?cmd=fork&scmsync=https%3A%2F%2Fgithub.com%2FopenSUSE%2Fkvm-client-container%23main&target_project=openSUSE%3ALeap%3A15.6%3AUpdate";
        let http = FakeHttp::new().with_post(url, body);
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let result = client
            .fork_package(
                "Virtualization",
                "kvm-client-container",
                "https://github.com/openSUSE/kvm-client-container#main",
                Some("openSUSE:Leap:15.6:Update"),
                None,
            )
            .unwrap();
        assert_eq!(result.target_project, "openSUSE:Leap:15.6:Update");
        assert_eq!(http.post_calls().len(), 1);
        assert_eq!(
            http.get_calls(),
            vec![(
                "https://api.opensuse.org/source/openSUSE:Leap:15.6:Update/kvm-client-container/_meta"
                    .to_string(),
                true
            )]
        );
    }

    #[test]
    fn fork_package_target_probe_403_stays_403_without_posting() {
        // A forbidden fork-target meta read is a permission
        // denial, not bad credentials: the probe's own 403
        // and server summary propagate, and no fork POST
        // follows.
        let scmsync = "https://src.opensuse.org/alice/foo#main";
        let http = FakeHttp::new().with_get_error_text_status(
            "https://api.opensuse.org/source/home:alice:branches:test:factory/foo/_meta",
            ErrorKind::AuthFailed,
            "https://api.opensuse.org/source/home:alice:branches:test:factory/foo/_meta returned 403: no permission to read the target",
            403,
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .fork_package(
                "test:factory",
                "foo",
                scmsync,
                Some("home:alice:branches:test:factory"),
                None,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AuthFailed);
        assert_eq!(err.status(), Some(403));
        assert!(
            err.context.contains("no permission to read the target"),
            "{}",
            err.context
        );
        assert!(err.context.contains("not posting"), "{}", err.context);
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn fork_package_500_that_landed_probes_success_without_a_second_post() {
        // The fork target is proven absent first; the 500
        // answered after the fork landed, and the target
        // meta's scmsync naming this fork verifies it — no
        // second POST, and the composite never sees a failure
        // to clean the target project up over.
        let scmsync = "https://src.opensuse.org/alice/foo#main";
        let url = "https://api.opensuse.org/source/test:factory/foo?cmd=fork&scmsync=https%3A%2F%2Fsrc.opensuse.org%2Falice%2Ffoo%23main&target_project=home%3Aalice%3Abranches%3Atest%3Afactory";
        let http = FakeHttp::new()
            .with_get_result_sequence(
                "https://api.opensuse.org/source/home:alice:branches:test:factory/foo/_meta",
                &[
                    Err(ErrorKind::NotFound),
                    Ok("<package name=\"foo\" project=\"home:alice:branches:test:factory\"><scmsync>https://src.opensuse.org/alice/foo#main</scmsync></package>"),
                ],
            )
            .with_post_error_status_sequence(url, &[(ErrorKind::ServerError, 500)]);
        let clock = std::sync::Arc::new(ControllableRetryClock::new(std::time::Duration::ZERO));
        let client = ObsClient::with_credentials(&http, basic_credentials())
            .unwrap()
            .with_retry_clock(clock.clone());
        let result = client
            .fork_package(
                "test:factory",
                "foo",
                scmsync,
                Some("home:alice:branches:test:factory"),
                None,
            )
            .unwrap();
        assert_eq!(result.target_project, "home:alice:branches:test:factory");
        assert_eq!(result.target_package, "foo");
        assert_eq!(http.post_calls().len(), 1);
        assert_eq!(clock.slept(), std::time::Duration::from_secs(5));
    }

    #[test]
    fn fork_package_500_with_a_foreign_target_is_partial_not_success() {
        // A target standing with another scmsync after the
        // 500 is not this fork: partially landed, carrying
        // may-have-applied, with no re-POST rewiring it.
        let scmsync = "https://src.opensuse.org/alice/foo#main";
        let url = "https://api.opensuse.org/source/test:factory/foo?cmd=fork&scmsync=https%3A%2F%2Fsrc.opensuse.org%2Falice%2Ffoo%23main&target_project=home%3Aalice%3Abranches%3Atest%3Afactory";
        let http = FakeHttp::new()
            .with_get_result_sequence(
                "https://api.opensuse.org/source/home:alice:branches:test:factory/foo/_meta",
                &[
                    Err(ErrorKind::NotFound),
                    Ok("<package name=\"foo\" project=\"home:alice:branches:test:factory\"><scmsync>https://src.opensuse.org/bob/foo#main</scmsync></package>"),
                ],
            )
            .with_post_error_status_sequence(url, &[(ErrorKind::ServerError, 500)]);
        let clock = std::sync::Arc::new(ControllableRetryClock::new(std::time::Duration::ZERO));
        let client = ObsClient::with_credentials(&http, basic_credentials())
            .unwrap()
            .with_retry_clock(clock.clone());
        let err = client
            .fork_package(
                "test:factory",
                "foo",
                scmsync,
                Some("home:alice:branches:test:factory"),
                None,
            )
            .unwrap_err();
        assert_eq!(err.status(), Some(500));
        assert!(err.may_have_applied(), "{err}");
        assert!(err.context.contains("partially landed"), "{}", err.context);
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn fork_package_refuses_a_mismatched_project_sentinel_target() {
        // The `_project` sentinel must agree on both sides: a
        // project fork naming an explicit package target (or a
        // package fork naming `_project`) would probe the wrong
        // meta arm — the landed fork reads absent, so the retry
        // re-POSTs and the composite's orphan cleanup can delete
        // a landed fork's project. Refused before any HTTP.
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let scmsync = "https://src.opensuse.org/alice/foo#main";
        for (package, target_package) in [("_project", "foo"), ("foo", "_project")] {
            let err = client
                .fork_package(
                    "test:factory",
                    package,
                    scmsync,
                    Some("home:alice:branches:test:factory"),
                    Some(target_package),
                )
                .unwrap_err();
            assert_eq!(
                err.kind(),
                ErrorKind::InvalidInput,
                "{package} -> {target_package}"
            );
            assert!(err.context.contains("_project"), "{}", err.context);
        }
        assert!(http.get_calls().is_empty());
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn fork_package_project_fork_500_that_landed_probes_project_meta() {
        // A project fork lands as the target project's own
        // scmsync: proven absent first (the pre-created project
        // carries none), the 500 answered after it landed, and
        // the project meta naming this fork verifies it — no
        // second POST.
        let scmsync = "https://src.opensuse.org/alice/foo#main";
        let url = "https://api.opensuse.org/source/test:factory/_project?cmd=fork&scmsync=https%3A%2F%2Fsrc.opensuse.org%2Falice%2Ffoo%23main&target_project=home%3Aalice%3Abranches%3Atest%3Afactory";
        let http = FakeHttp::new()
            .with_get_result_sequence(
                "https://api.opensuse.org/source/home:alice:branches:test:factory/_meta",
                &[
                    Ok("<project name=\"home:alice:branches:test:factory\"></project>"),
                    Ok("<project name=\"home:alice:branches:test:factory\"><scmsync>https://src.opensuse.org/alice/foo#main</scmsync></project>"),
                ],
            )
            .with_post_error_status_sequence(url, &[(ErrorKind::ServerError, 500)]);
        let clock = std::sync::Arc::new(ControllableRetryClock::new(std::time::Duration::ZERO));
        let client = ObsClient::with_credentials(&http, basic_credentials())
            .unwrap()
            .with_retry_clock(clock.clone());
        let result = client
            .fork_package(
                "test:factory",
                "_project",
                scmsync,
                Some("home:alice:branches:test:factory"),
                None,
            )
            .unwrap();
        assert_eq!(result.target_package, "_project");
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn fork_package_project_fork_foreign_scmsync_is_not_retried_into() {
        // A target project already carrying another scmsync is
        // a standing foreign fork, not this fork proven absent:
        // the POST keeps single-POST behaviour, so a 500 never
        // retries into rewiring it.
        let scmsync = "https://src.opensuse.org/alice/foo#main";
        let url = "https://api.opensuse.org/source/test:factory/_project?cmd=fork&scmsync=https%3A%2F%2Fsrc.opensuse.org%2Falice%2Ffoo%23main&target_project=home%3Aalice%3Abranches%3Atest%3Afactory";
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice:branches:test:factory/_meta",
                "<project name=\"home:alice:branches:test:factory\"><scmsync>https://src.opensuse.org/bob/foo#main</scmsync></project>",
            )
            .with_post_error_status_sequence(url, &[(ErrorKind::ServerError, 500)]);
        let clock = std::sync::Arc::new(ControllableRetryClock::new(std::time::Duration::ZERO));
        let client = ObsClient::with_credentials(&http, basic_credentials())
            .unwrap()
            .with_retry_clock(clock.clone());
        let err = client
            .fork_package(
                "test:factory",
                "_project",
                scmsync,
                Some("home:alice:branches:test:factory"),
                None,
            )
            .unwrap_err();
        assert_eq!(err.status(), Some(500));
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn parse_fork_result_defaults_a_project_fork_to_project() {
        // A project fork answers only targetproject /
        // sourceproject — no package names at all. The shape
        // mirrors the real fork of the network:messaging:xmpp
        // project.
        let body = "<status code=\"ok\"><summary>Ok</summary>\
            <data name=\"targetproject\">home:fbui:branches:network:messaging:xmpp</data>\
            <data name=\"sourceproject\">network:messaging:xmpp</data></status>";
        assert_eq!(
            parse_fork_result(body, "_project"),
            Some(BranchResult {
                source_project: "network:messaging:xmpp".to_string(),
                source_package: "_project".to_string(),
                target_project: "home:fbui:branches:network:messaging:xmpp".to_string(),
                target_package: "_project".to_string(),
                rpmcrab: None,
            })
        );
        // The same answer for a package fork is malformed: the
        // package names are missing, not defaulted.
        assert_eq!(parse_fork_result(body, "test-pkgA"), None);
        assert_eq!(
            parse_fork_result(
                "<status code=\"error\"><summary>nope</summary></status>",
                "_project"
            ),
            None
        );
    }

    #[test]
    fn copy_package_posts_copy_command_and_returns_revision() {
        // The copy response is the backend's revision document, not
        // a status: the revision number is the result.
        let http = FakeHttp::new().with_maintenance_search_empty("test:target").with_post(
            "https://api.opensuse.org/source/test:target/test-pkgA?cmd=copy&oproject=test%3Afactory&opackage=test-pkgA",
            "<revision rev=\"3\" vrev=\"1\" srcmd5=\"abc\" />",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let result = client
            .copy_package(
                "test:factory",
                "test-pkgA",
                "test:target",
                "test-pkgA",
                &CopyOptions::default(),
                &DryRun::new(false),
            )
            .unwrap();
        assert_eq!(result, Some(3));
        let posts = http.post_calls();
        assert_eq!(posts.len(), 1);
        assert_eq!(posts[0].1, "");
        assert!(posts[0].2);
    }

    #[test]
    fn copy_package_with_rename_and_options() {
        let http = FakeHttp::new().with_maintenance_search_empty("test:target").with_post(
            "https://api.opensuse.org/source/test:target/renamed?cmd=copy&oproject=test%3Afactory&opackage=test-pkgA&orev=42&keeplink=1&expand=1&comment=copy-for-test&noservice=1&dontupdatesource=1&withvrev=1",
            "<revision rev=\"5\" vrev=\"2\" srcmd5=\"def\" />",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let options = CopyOptions {
            revision: Some("42".to_string()),
            keep_link: true,
            expand: true,
            comment: Some("copy-for-test".to_string()),
            noservice: true,
            dont_update_source: true,
            with_vrev: true,
            force: DevelGuardBypass::Enforce,
        };
        let result = client
            .copy_package(
                "test:factory",
                "test-pkgA",
                "test:target",
                "renamed",
                &options,
                &DryRun::new(false),
            )
            .unwrap();
        assert_eq!(result, Some(5));
    }

    #[test]
    fn copy_package_self_copy_without_flags_is_refused() {
        // A self-copy with nothing to copy from is refused
        // client-side, before the guards: pure validation runs
        // first, so no attribute lookup is spent on an invalid
        // request — no canned responses exist, and reaching the
        // HTTP client would error differently.
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .copy_package(
                "test:factory",
                "test-pkgA",
                "test:factory",
                "test-pkgA",
                &CopyOptions::default(),
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.post_calls().is_empty());
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn copy_package_refuses_a_maintained_product_target_without_http() {
        // The refusal runs before any request, live and dry-run: no
        // canned responses exist, so reaching the HTTP client would
        // error differently.
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let live = DryRun::new(false);
        let dry = DryRun::default();
        for target in ["openSUSE:Leap:15.6:Update", "openSUSE:Maintenance"] {
            let err = client
                .copy_package(
                    "test:factory",
                    "test-pkgA",
                    target,
                    "test-pkgA",
                    &CopyOptions::default(),
                    &live,
                )
                .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::MaintainedProductWrite);
            let err = client
                .copy_package(
                    "test:factory",
                    "test-pkgA",
                    target,
                    "test-pkgA",
                    &CopyOptions::default(),
                    &dry,
                )
                .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::MaintainedProductWrite);
        }
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn copy_package_to_instance_refuses_a_maintained_product_target() {
        // No unauthenticated client exists: the target
        // construction itself refuses with MissingCredentials
        // before the guard or any backend is contacted.
        let http = FakeHttp::new();
        let err = ObsClient::with_base_and_credentials(
            &http,
            "https://api.example.org",
            Credentials::None,
        )
        .err()
        .expect("a credential-less client must refuse");
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        assert!(http.get_calls().is_empty());
        assert!(http.post_calls().is_empty());
        assert!(http.put_calls().is_empty());
        assert!(http.delete_calls().is_empty());
    }

    #[test]
    fn copy_package_to_instance_refuses_a_maintained_product_target_in_dry_run() {
        // No unauthenticated client exists: the target
        // construction itself refuses with MissingCredentials
        // before the guard or any backend is contacted.
        let http = FakeHttp::new();
        let err = ObsClient::with_base_and_credentials(
            &http,
            "https://api.example.org",
            Credentials::None,
        )
        .err()
        .expect("a credential-less client must refuse");
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        assert!(http.get_calls().is_empty());
        assert!(http.post_calls().is_empty());
        assert!(http.put_calls().is_empty());
        assert!(http.delete_calls().is_empty());
    }

    /// Helper run only as a subprocess by `branch_package_guard_refuses_devel_project_target`: the guard
    /// reads its opt-in from the process environment, which cannot
    /// be set in-process without changing what other tests in the
    /// shared process read. Run directly it does nothing.
    #[test]
    fn branch_package_guard_refuses_devel_project_target_subprocess_helper() {
        if crate::env::var("GEectl_GUARD_SUBPROCESS").as_deref() != Ok("1") {
            return;
        }
        // The package's Factory mapping names the target project
        // as its devel, so the guard refuses the write.
        let http = FakeHttp::new()
            .with_maintenance_search_empty("devel:tools")
            .with_get(
            "https://api.opensuse.org/source/openSUSE:Factory/test-pkgA/_meta",
                "<package name=\"test-pkgA\" project=\"openSUSE:Factory\"><devel project=\"devel:tools\" package=\"test-pkgA\"/></package>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .branch_package(
                "test:factory",
                "test-pkgA",
                &BranchOptions {
                    target_project: Some("devel:tools".to_string()),
                    ..BranchOptions::default()
                },
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::DevelProjectWrite);
        assert!(err.to_string().contains("branch-package"));
        assert!(err.to_string().contains("--bypass-devel-guard"));
        // The guard's target lookups are the only requests:
        // the maintained-product search, then the Factory
        // meta the devel guard reads. The refusal runs
        // before the dry-run plan, so nothing is read or
        // written past it.
        assert_eq!(
            http.get_calls(),
            vec![
                (
                    FakeHttp::maintenance_search_url("https://api.opensuse.org", "devel:tools"),
                    true,
                ),
                (
                    "https://api.opensuse.org/source/openSUSE:Factory/test-pkgA/_meta".to_string(),
                    true,
                ),
            ]
        );
        assert!(http.post_calls().is_empty());
    }
    #[test]
    fn branch_package_guard_refuses_devel_project_target() {
        run_test_in_subprocess(
            "obs::branch::tests::branch_package_guard_refuses_devel_project_target_subprocess_helper",
            &[
                ("GEECTL_GUARD_DEVEL_WRITES", "1"),
                ("GEectl_GUARD_SUBPROCESS", "1"),
            ],
        );
    }

    /// Helper run only as a subprocess by
    /// `branch_package_force_without_bypass_still_refuses_devel_project_target`: the guard
    /// reads its opt-in from the process environment, which cannot
    /// be set in-process without changing what other tests in the
    /// shared process read. Run directly it does nothing.
    #[test]
    fn branch_package_force_without_bypass_still_refuses_devel_project_target_subprocess_helper() {
        if crate::env::var("GEectl_GUARD_SUBPROCESS").as_deref() != Ok("1") {
            return;
        }
        // `force` is the server overwrite now: with `bypass` held
        // at `Enforce` it must not open the guard.
        let http = FakeHttp::new()
            .with_maintenance_search_empty("devel:tools")
            .with_get(
            "https://api.opensuse.org/source/openSUSE:Factory/test-pkgA/_meta",
                "<package name=\"test-pkgA\" project=\"openSUSE:Factory\"><devel project=\"devel:tools\" package=\"test-pkgA\"/></package>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .branch_package(
                "test:factory",
                "test-pkgA",
                &BranchOptions {
                    target_project: Some("devel:tools".to_string()),
                    force: true,
                    ..BranchOptions::default()
                },
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::DevelProjectWrite);
        assert!(err.to_string().contains("branch-package"));
        // The guard's target lookups are the only requests:
        // the maintained-product search, then the Factory
        // meta the devel guard reads. The refusal runs
        // before the dry-run plan, so nothing is read or
        // written past it.
        assert_eq!(
            http.get_calls(),
            vec![
                (
                    FakeHttp::maintenance_search_url("https://api.opensuse.org", "devel:tools"),
                    true,
                ),
                (
                    "https://api.opensuse.org/source/openSUSE:Factory/test-pkgA/_meta".to_string(),
                    true,
                ),
            ]
        );
        assert!(http.post_calls().is_empty());
    }
    #[test]
    fn branch_package_force_without_bypass_still_refuses_devel_project_target() {
        run_test_in_subprocess(
            "obs::branch::tests::branch_package_force_without_bypass_still_refuses_devel_project_target_subprocess_helper",
            &[
                ("GEECTL_GUARD_DEVEL_WRITES", "1"),
                ("GEectl_GUARD_SUBPROCESS", "1"),
            ],
        );
    }

    /// Helper run only as a subprocess by
    /// `branch_package_bypass_without_overwrite_passes_guard`: the guard
    /// reads its opt-in from the process environment, which cannot
    /// be set in-process without changing what other tests in the
    /// shared process read. Run directly it does nothing.
    #[test]
    fn branch_package_bypass_without_overwrite_passes_guard_subprocess_helper() {
        if crate::env::var("GEectl_GUARD_SUBPROCESS").as_deref() != Ok("1") {
            return;
        }
        // The target is the package's devel project, but the
        // bypass is threaded separately from the server
        // overwrite: `force` stays off, the guard passes, and
        // the branch lands without `force=1` on the wire.
        let body = "<status code=\"ok\"><summary>Ok</summary>
            <data name=\"target_project\">devel:tools</data>
            <data name=\"target_package\">test-pkgA</data>
            <data name=\"project\">test:factory</data>
            <data name=\"package\">test-pkgA</data></status>";
        let http = FakeHttp::new().with_maintenance_search_empty("devel:tools")
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/test-pkgA/_meta",
                "<package name=\"test-pkgA\" project=\"openSUSE:Factory\"><devel project=\"devel:tools\" package=\"test-pkgA\"/></package>",
            )
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA/_meta",
                "<package name=\"test-pkgA\" project=\"test:factory\"><title>Test package</title></package>",
            )
            .with_get_error("https://api.opensuse.org/source/test:factory/test-pkgA/_scmsync.obsinfo", ErrorKind::NotFound)
            .with_post(
                "https://api.opensuse.org/source/test:factory/test-pkgA?cmd=branch&target_project=devel%3Atools",
                body,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let result = client
            .branch_package(
                "test:factory",
                "test-pkgA",
                &BranchOptions {
                    target_project: Some("devel:tools".to_string()),
                    ..BranchOptions::default()
                },
                &DryRun::new(false),
                DevelGuardBypass::Bypass,
            )
            .unwrap()
            .unwrap();
        assert_eq!(result.target_project, "devel:tools");
        // Source meta and obsinfo, the maintained-product
        // lookup, and the branch-target probe: the bypass skips
        // the devel guard lookup, and the branch POST is the
        // only write.
        assert_eq!(http.whole_file_get_calls().len(), 4);
        assert_eq!(http.post_calls().len(), 1);
    }
    #[test]
    fn branch_package_bypass_without_overwrite_passes_guard() {
        run_test_in_subprocess(
            "obs::branch::tests::branch_package_bypass_without_overwrite_passes_guard_subprocess_helper",
            &[
                ("GEECTL_GUARD_DEVEL_WRITES", "1"),
                ("GEectl_GUARD_SUBPROCESS", "1"),
            ],
        );
    }

    #[test]
    fn branch_package_refuses_an_explicit_maintained_product_target_without_http() {
        // The refusal runs before any request: no canned responses
        // exist, so reaching the HTTP client would error
        // differently.
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let options = BranchOptions {
            target_project: Some("openSUSE:Maintenance:1234".to_string()),
            ..BranchOptions::default()
        };
        let err = client
            .branch_package(
                "test:factory",
                "test-pkgA",
                &options,
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::MaintainedProductWrite);
        assert!(http.post_calls().is_empty());
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn branch_package_maintenance_flag_exempts_the_incident_route() {
        // `--maintenance` IS the incident route: the server creates
        // the incident in openSUSE:Maintenance, so the guard must
        // not refuse it — the branch lands with the incident as its
        // target.
        let body = r#"<status code="ok"><summary>Ok</summary>
            <data name="target_project">openSUSE:Maintenance:1234</data>
            <data name="target_package">test-pkgA</data>
            <data name="project">test:factory</data>
            <data name="package">test-pkgA</data></status>"#;
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA/_meta",
                r#"<package name="test-pkgA" project="test:factory"><title>Test package</title></package>"#,
            )
            .with_get_error("https://api.opensuse.org/source/test:factory/test-pkgA/_scmsync.obsinfo", ErrorKind::NotFound)
            .with_post(
                "https://api.opensuse.org/source/test:factory/test-pkgA?cmd=branch&maintenance=1",
                body,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let options = BranchOptions {
            maintenance: true,
            ..BranchOptions::default()
        };
        let result = client
            .branch_package(
                "test:factory",
                "test-pkgA",
                &options,
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap();
        assert_eq!(
            result,
            Some(BranchResult {
                source_project: "test:factory".to_string(),
                source_package: "test-pkgA".to_string(),
                target_project: "openSUSE:Maintenance:1234".to_string(),
                target_package: "test-pkgA".to_string(),
                rpmcrab: None,
            })
        );
    }

    #[test]
    fn branch_package_maintenance_flag_with_maintained_target_is_still_refused() {
        // `--maintenance` is the incident route only when no
        // explicit target is given: with one, the request carries
        // both `target_project` and `maintenance=1`, so a
        // maintained target is refused either way.
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let options = BranchOptions {
            maintenance: true,
            target_project: Some("openSUSE:Maintenance:1234".to_string()),
            ..BranchOptions::default()
        };
        let err = client
            .branch_package(
                "test:factory",
                "test-pkgA",
                &options,
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::MaintainedProductWrite);
        assert!(http.post_calls().is_empty());
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn branch_package_refuses_an_explicit_maintained_product_target_in_dry_run() {
        // The refusal runs before the dry-run plan: dry-run refuses
        // what live refuses.
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let options = BranchOptions {
            target_project: Some("openSUSE:Maintenance:1234".to_string()),
            ..BranchOptions::default()
        };
        let dry = DryRun::new(true);
        let err = client
            .branch_package(
                "test:factory",
                "test-pkgA",
                &options,
                &dry,
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::MaintainedProductWrite);
        assert!(http.post_calls().is_empty());
        assert!(http.get_calls().is_empty());
        assert!(dry.plan().is_empty());
    }

    #[test]
    fn copy_package_self_copy_with_expand_is_allowed() {
        let http = FakeHttp::new().with_maintenance_search_empty("test:factory").with_post(
            "https://api.opensuse.org/source/test:factory/test-pkgA?cmd=copy&oproject=test%3Afactory&opackage=test-pkgA&expand=1",
            "<revision rev=\"2\" vrev=\"1\" srcmd5=\"abc\" />",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let options = CopyOptions {
            expand: true,
            ..CopyOptions::default()
        };
        assert!(
            client
                .copy_package(
                    "test:factory",
                    "test-pkgA",
                    "test:factory",
                    "test-pkgA",
                    &options,
                    &DryRun::new(false),
                )
                .is_ok()
        );
    }

    #[test]
    fn copy_package_self_copy_with_revision_is_allowed() {
        let http = FakeHttp::new().with_maintenance_search_empty("test:factory").with_post(
            "https://api.opensuse.org/source/test:factory/test-pkgA?cmd=copy&oproject=test%3Afactory&opackage=test-pkgA&orev=1",
            "<revision rev=\"2\" vrev=\"1\" srcmd5=\"abc\" />",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let options = CopyOptions {
            revision: Some("1".to_string()),
            ..CopyOptions::default()
        };
        assert!(
            client
                .copy_package(
                    "test:factory",
                    "test-pkgA",
                    "test:factory",
                    "test-pkgA",
                    &options,
                    &DryRun::new(false),
                )
                .is_ok()
        );
    }

    fn cross_instance_source_http() -> FakeHttp {
        cross_instance_source_http_with_meta(
            "<package name=\"test-pkgA\" project=\"test:factory\"><title>Test</title><description>A test package</description></package>",
        )
    }

    fn cross_instance_source_http_with_meta(meta: &str) -> FakeHttp {
        FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA/_meta",
                meta,
            )
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA?expand=1",
                "<directory name=\"test-pkgA\" rev=\"3\" vrev=\"1\" srcmd5=\"0123456789abcdef0123456789abcdef\"><entry name=\"foo.spec\" md5=\"b95c1718903a03101e1828addd54e556\" size=\"1234\" mtime=\"1700000000\"/><entry name=\"foo.tar.gz\" md5=\"b7b6f55519586f8bad7f64e3d5188b0d\" size=\"99\" mtime=\"1700000001\"/><entry name=\"_service:foo.tar.gz\" md5=\"cccccccccccccccccccccccccccccccc\" size=\"99\" mtime=\"1700000002\"/></directory>",
            )
            .with_get_bytes(
                "https://api.opensuse.org/source/test:factory/test-pkgA/foo.spec?rev=0123456789abcdef0123456789abcdef",
                b"Name: foo\nVersion: 1.0\n",
            )
            .with_get_bytes(
                "https://api.opensuse.org/source/test:factory/test-pkgA/foo.tar.gz?rev=0123456789abcdef0123456789abcdef",
                &[0xED, 0xAB, 0xEE, 0xDB, 0x00, 0x50, 0x4B],
            )
    }

    fn cross_instance_target_missing(http: FakeHttp) -> FakeHttp {
        http.with_get_error_status(
            "https://api.example.org/source/test:target/test-pkgA",
            ErrorKind::NotFound,
            404,
        )
        .with_put(
            "https://api.example.org/source/test:target/test-pkgA/_meta",
            "<status code=\"ok\" />",
        )
        .with_put_bytes(
            "https://api.example.org/source/test:target/test-pkgA/foo.spec",
            "<revision rev=\"4\" vrev=\"1\" srcmd5=\"aaaa\" />",
        )
        .with_put_bytes(
            "https://api.example.org/source/test:target/test-pkgA/foo.tar.gz",
            "<revision rev=\"5\" vrev=\"1\" srcmd5=\"bbbb\" />",
        )
    }

    /// Source listing whose entry md5s are the real md5s of the
    /// downloaded bytes: the commented copy verifies them before
    /// staging, unlike the per-file upload path.
    fn cross_instance_comment_source_http() -> FakeHttp {
        FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA/_meta",
                "<package name=\"test-pkgA\" project=\"test:factory\"><title>Test</title><description>A test package</description></package>",
            )
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA?expand=1",
                "<directory name=\"test-pkgA\" rev=\"3\" vrev=\"1\" srcmd5=\"0123456789abcdef0123456789abcdef\"><entry name=\"foo.spec\" md5=\"b95c1718903a03101e1828addd54e556\" size=\"23\" mtime=\"1700000000\"/><entry name=\"foo.tar.gz\" md5=\"b7b6f55519586f8bad7f64e3d5188b0d\" size=\"7\" mtime=\"1700000001\"/><entry name=\"_service:foo.tar.gz\" md5=\"cccccccccccccccccccccccccccccccc\" size=\"99\" mtime=\"1700000002\"/></directory>",
            )
            .with_get_bytes(
                "https://api.opensuse.org/source/test:factory/test-pkgA/foo.spec?rev=0123456789abcdef0123456789abcdef",
                b"Name: foo\nVersion: 1.0\n",
            )
            .with_get_bytes(
                "https://api.opensuse.org/source/test:factory/test-pkgA/foo.tar.gz?rev=0123456789abcdef0123456789abcdef",
                &[0xED, 0xAB, 0xEE, 0xDB, 0x00, 0x50, 0x4B],
            )
    }

    fn cross_instance_clients(http: &FakeHttp) -> (ObsClient<'_>, ObsClient<'_>) {
        let source = ObsClient::with_credentials(http, basic_credentials()).unwrap();
        let target = ObsClient::with_base_and_credentials(
            http,
            "https://api.example.org",
            basic_credentials(),
        )
        .unwrap();
        (source, target)
    }

    #[test]
    fn copy_package_to_instance_without_target_credentials_names_the_alias_setup() {
        // No unauthenticated client exists: the target
        // construction itself refuses with MissingCredentials
        // before the guard or any backend is contacted.
        let http = FakeHttp::new();
        let err = ObsClient::with_base_and_credentials(
            &http,
            "https://api.example.org",
            Credentials::None,
        )
        .err()
        .expect("a credential-less client must refuse");
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        assert!(http.get_calls().is_empty());
        assert!(http.post_calls().is_empty());
        assert!(http.put_calls().is_empty());
        assert!(http.delete_calls().is_empty());
    }

    #[test]
    fn copy_package_to_instance_copies_text_and_binary_files() {
        let http = cross_instance_target_missing(cross_instance_source_http()).with_get(
            &FakeHttp::maintenance_search_url("https://api.example.org", "test:target"),
            "<collection matches=\"0\"></collection>",
        );
        let (source, target) = cross_instance_clients(&http);
        let result = source
            .copy_package_to_instance(
                &target,
                "test:factory",
                "test-pkgA",
                "test:target",
                "test-pkgA",
                &CopyOptions::default(),
                &DryRun::new(false),
            )
            .unwrap();
        assert_eq!(
            result,
            CrossInstanceCopyResult {
                revision: Some(5),
                copied_files: 2,
                skipped_files: 0,
            }
        );
        // The target package is created with the source's title and
        // description before any file lands.
        let puts = http.put_calls();
        assert_eq!(puts.len(), 1);
        assert_eq!(
            puts[0].1,
            "<package name=\"test-pkgA\" project=\"test:target\"><title>Test</title><description>A test package</description></package>"
        );
        // Both files are downloaded pinned to the listing's srcmd5 —
        // and the service-generated file is never downloaded.
        assert_eq!(
            http.get_to_file_calls(),
            vec![
                (
                    "https://api.opensuse.org/source/test:factory/test-pkgA/foo.spec?rev=0123456789abcdef0123456789abcdef"
                        .to_string(),
                    true
                ),
                (
                    "https://api.opensuse.org/source/test:factory/test-pkgA/foo.tar.gz?rev=0123456789abcdef0123456789abcdef"
                        .to_string(),
                    true
                ),
            ]
        );
        // Each download is capped at its listed size.
        assert_eq!(
            http.get_to_file_capped_calls(),
            vec![
                (
                    "https://api.opensuse.org/source/test:factory/test-pkgA/foo.spec?rev=0123456789abcdef0123456789abcdef"
                        .to_string(),
                    1234,
                    true
                ),
                (
                    "https://api.opensuse.org/source/test:factory/test-pkgA/foo.tar.gz?rev=0123456789abcdef0123456789abcdef"
                        .to_string(),
                    99,
                    true
                ),
            ]
        );
        // The bytes arrive verbatim, including the non-UTF-8 tarball.
        assert_eq!(
            http.put_bytes_calls(),
            vec![
                (
                    "https://api.example.org/source/test:target/test-pkgA/foo.spec".to_string(),
                    b"Name: foo\nVersion: 1.0\n".to_vec(),
                    true
                ),
                (
                    "https://api.example.org/source/test:target/test-pkgA/foo.tar.gz".to_string(),
                    vec![0xED, 0xAB, 0xEE, 0xDB, 0x00, 0x50, 0x4B],
                    true
                ),
            ]
        );
    }

    #[test]
    fn copy_package_to_instance_with_comment_commits_one_revision() {
        // The comment rides a single commitfilelist revision: the
        // copied files are staged (rev=repository, no revision per
        // file) and one validate pass commits the file list with
        // the comment. The service-generated file is never staged
        // or listed.
        let http = cross_instance_comment_source_http()
            // Missing at the first read, then the created empty
            // package: its identity is captured before staging
            // and re-read before the commit.
            .with_get_result_sequence(
                "https://api.example.org/source/test:target/test-pkgA",
                &[
                    Err(ErrorKind::NotFound),
                    Ok("<directory name=\"test-pkgA\" />"),
                    Ok("<directory name=\"test-pkgA\" />"),
                ],
            )
            .with_put(
                "https://api.example.org/source/test:target/test-pkgA/_meta",
                "<status code=\"ok\" />",
            )
            .with_put_bytes(
                "https://api.example.org/source/test:target/test-pkgA/foo.spec?rev=repository",
                "<revision rev=\"repository\" />",
            )
            .with_put_bytes(
                "https://api.example.org/source/test:target/test-pkgA/foo.tar.gz?rev=repository",
                "<revision rev=\"repository\" />",
            )
            .with_post(
                "https://api.example.org/source/test:target/test-pkgA?cmd=commitfilelist&comment=copy-for-test&user=scarabeus_iv&withvalidate=1",
                "<directory name=\"test-pkgA\" rev=\"1\" vrev=\"1\" srcmd5=\"dddddddddddddddddddddddddddddddd\" />",
            )
            .with_get(
                &FakeHttp::maintenance_search_url("https://api.example.org", "test:target"),
                "<collection matches=\"0\"></collection>",
            );
        let (source, target) = cross_instance_clients(&http);
        let options = CopyOptions {
            comment: Some("copy-for-test".to_string()),
            ..CopyOptions::default()
        };
        let result = source
            .copy_package_to_instance(
                &target,
                "test:factory",
                "test-pkgA",
                "test:target",
                "test-pkgA",
                &options,
                &DryRun::new(false),
            )
            .unwrap();
        assert_eq!(
            result,
            CrossInstanceCopyResult {
                revision: Some(1),
                copied_files: 2,
                skipped_files: 0,
            }
        );
        assert_eq!(
            http.put_bytes_calls()
                .iter()
                .map(|(url, _, _)| url.as_str())
                .collect::<Vec<_>>(),
            vec![
                "https://api.example.org/source/test:target/test-pkgA/foo.spec?rev=repository",
                "https://api.example.org/source/test:target/test-pkgA/foo.tar.gz?rev=repository",
            ]
        );
        // The staged downloads are capped at their listed
        // sizes, like the uncommented copy's.
        assert_eq!(
            http.get_to_file_capped_calls()
                .iter()
                .map(|(_, cap, _)| *cap)
                .collect::<Vec<_>>(),
            vec![23, 7]
        );
        let posts = http.post_calls();
        assert_eq!(posts.len(), 1);
        assert_eq!(
            posts[0].1,
            "<directory><entry name=\"foo.spec\" md5=\"b95c1718903a03101e1828addd54e556\" /><entry name=\"foo.tar.gz\" md5=\"b7b6f55519586f8bad7f64e3d5188b0d\" /></directory>"
        );
    }

    #[test]
    fn copy_package_to_instance_refuses_a_body_over_its_listed_size() {
        // A body larger than its listing refuses during the
        // download with the typed kind, before anything is
        // uploaded: the listing size is the bound the copy
        // budgets the temp file by.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA/_meta",
                "<package name=\"test-pkgA\" project=\"test:factory\"><title>Test</title><description>A test package</description></package>",
            )
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA?expand=1",
                "<directory name=\"test-pkgA\" rev=\"3\" vrev=\"1\" srcmd5=\"0123456789abcdef0123456789abcdef\"><entry name=\"foo.spec\" md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" size=\"2\" mtime=\"1700000000\"/></directory>",
            )
            .with_get_bytes(
                "https://api.opensuse.org/source/test:factory/test-pkgA/foo.spec?rev=0123456789abcdef0123456789abcdef",
                b"Name: foo\nVersion: 1.0\n",
            );
        let http = cross_instance_target_missing(http).with_get(
            &FakeHttp::maintenance_search_url("https://api.example.org", "test:target"),
            "<collection matches=\"0\"></collection>",
        );
        let (source, target) = cross_instance_clients(&http);
        let err = source
            .copy_package_to_instance(
                &target,
                "test:factory",
                "test-pkgA",
                "test:target",
                "test-pkgA",
                &CopyOptions::default(),
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ContentTooLarge);
        assert!(http.put_bytes_calls().is_empty());
    }

    #[test]
    fn copy_package_to_instance_caps_the_stream_at_a_listed_size_past_the_body_cap() {
        // A listed size past the transport's in-memory body
        // cap caps the streamed download at the listed size,
        // never clamped to the cap: clamping was the ceiling
        // that failed large-source copies.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA/_meta",
                "<package name=\"test-pkgA\" project=\"test:factory\"><title>Test</title><description>A test package</description></package>",
            )
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA?expand=1",
                "<directory name=\"test-pkgA\" rev=\"3\" vrev=\"1\" srcmd5=\"0123456789abcdef0123456789abcdef\"><entry name=\"foo.tar.gz\" md5=\"45dd73d95d12d7328920b40e210a2f90\" size=\"200000000\" mtime=\"1700000001\"/></directory>",
            )
            .with_get_bytes(
                "https://api.opensuse.org/source/test:factory/test-pkgA/foo.tar.gz?rev=0123456789abcdef0123456789abcdef",
                &[0xED, 0xAB, 0xEE, 0xDB],
            );
        let http = cross_instance_target_missing(http).with_get(
            &FakeHttp::maintenance_search_url("https://api.example.org", "test:target"),
            "<collection matches=\"0\"></collection>",
        );
        let (source, target) = cross_instance_clients(&http);
        let result = source
            .copy_package_to_instance(
                &target,
                "test:factory",
                "test-pkgA",
                "test:target",
                "test-pkgA",
                &CopyOptions::default(),
                &DryRun::new(false),
            )
            .unwrap();
        assert_eq!(result.copied_files, 1);
        assert_eq!(
            http.get_to_file_capped_calls(),
            vec![(
                "https://api.opensuse.org/source/test:factory/test-pkgA/foo.tar.gz?rev=0123456789abcdef0123456789abcdef"
                    .to_string(),
                200_000_000,
                true
            )]
        );
        assert_eq!(http.put_bytes_calls()[0].1, vec![0xED, 0xAB, 0xEE, 0xDB]);
    }

    #[test]
    fn copy_package_to_instance_streams_a_size_less_listing_whole() {
        // No listed size, no trustworthy bound: the download
        // streams whole to the temp file instead of buffering
        // under the transport cap.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA/_meta",
                "<package name=\"test-pkgA\" project=\"test:factory\"><title>Test</title><description>A test package</description></package>",
            )
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA?expand=1",
                "<directory name=\"test-pkgA\" rev=\"3\" vrev=\"1\" srcmd5=\"0123456789abcdef0123456789abcdef\"><entry name=\"foo.spec\" md5=\"b95c1718903a03101e1828addd54e556\" mtime=\"1700000000\"/></directory>",
            )
            .with_get_bytes(
                "https://api.opensuse.org/source/test:factory/test-pkgA/foo.spec?rev=0123456789abcdef0123456789abcdef",
                b"Name: foo\nVersion: 1.0\n",
            );
        let http = cross_instance_target_missing(http).with_get(
            &FakeHttp::maintenance_search_url("https://api.example.org", "test:target"),
            "<collection matches=\"0\"></collection>",
        );
        let (source, target) = cross_instance_clients(&http);
        let result = source
            .copy_package_to_instance(
                &target,
                "test:factory",
                "test-pkgA",
                "test:target",
                "test-pkgA",
                &CopyOptions::default(),
                &DryRun::new(false),
            )
            .unwrap();
        assert_eq!(result.copied_files, 1);
        assert_eq!(http.get_to_file_calls().len(), 1);
        assert!(http.get_to_file_capped_calls().is_empty());
        assert_eq!(
            http.put_bytes_calls()[0].1,
            b"Name: foo\nVersion: 1.0\n".to_vec()
        );
    }

    #[test]
    fn copy_package_to_instance_refuses_a_malformed_listing_srcmd5_before_creating() {
        // The download pin is parsed before the target is
        // touched: a malformed listing srcmd5 refuses with
        // nothing created and nothing downloaded.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA/_meta",
                "<package name=\"test-pkgA\" project=\"test:factory\"><title>Test</title><description>A test package</description></package>",
            )
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA?expand=1",
                "<directory name=\"test-pkgA\" rev=\"3\" vrev=\"1\" srcmd5=\"not-an-md5\"><entry name=\"foo.spec\" md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" size=\"1234\" mtime=\"1700000000\"/></directory>",
            )
            .with_get(
                &FakeHttp::maintenance_search_url("https://api.example.org", "test:target"),
                "<collection matches=\"0\"></collection>",
            );
        let (source, target) = cross_instance_clients(&http);
        let err = source
            .copy_package_to_instance(
                &target,
                "test:factory",
                "test-pkgA",
                "test:target",
                "test-pkgA",
                &CopyOptions::default(),
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(http.put_calls().is_empty());
        assert!(http.get_to_file_calls().is_empty());
    }

    #[test]
    fn copy_package_to_instance_gone_target_is_an_error_not_a_create() {
        // A 410 target listing is gone for good, not "no target
        // package yet": creating the package over it would
        // overwrite the gone target's meta.
        let http = cross_instance_source_http()
            .with_get_error_status(
                "https://api.example.org/source/test:target/test-pkgA",
                ErrorKind::NotFound,
                410,
            )
            .with_get(
                &FakeHttp::maintenance_search_url("https://api.example.org", "test:target"),
                "<collection matches=\"0\"></collection>",
            );
        let (source, target) = cross_instance_clients(&http);
        let err = source
            .copy_package_to_instance(
                &target,
                "test:factory",
                "test-pkgA",
                "test:target",
                "test-pkgA",
                &CopyOptions::default(),
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.status(), Some(410));
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn copy_package_to_instance_skips_files_already_identical_on_target() {
        let http = cross_instance_source_http().with_get(
            "https://api.example.org/source/test:target/test-pkgA",
            "<directory name=\"test-pkgA\" rev=\"2\" vrev=\"1\" srcmd5=\"dddddddddddddddddddddddddddddddd\"><entry name=\"foo.spec\" md5=\"b95c1718903a03101e1828addd54e556\" size=\"1234\" mtime=\"1700000000\"/><entry name=\"foo.tar.gz\" md5=\"dddddddddddddddddddddddddddddddd\" size=\"88\" mtime=\"1700000000\"/></directory>",
        ).with_put_bytes(
            "https://api.example.org/source/test:target/test-pkgA/foo.tar.gz",
            "<revision rev=\"5\" vrev=\"1\" srcmd5=\"bbbb\" />",
        ).with_get(&FakeHttp::maintenance_search_url("https://api.example.org", "test:target"), "<collection matches=\"0\"></collection>");
        let (source, target) = cross_instance_clients(&http);
        let result = source
            .copy_package_to_instance(
                &target,
                "test:factory",
                "test-pkgA",
                "test:target",
                "test-pkgA",
                &CopyOptions::default(),
                &DryRun::new(false),
            )
            .unwrap();
        assert_eq!(
            result,
            CrossInstanceCopyResult {
                revision: Some(5),
                copied_files: 1,
                skipped_files: 1,
            }
        );
        // The target exists, so no package is created; the identical
        // spec is neither downloaded nor uploaded.
        assert!(http.put_calls().is_empty());
        assert_eq!(
            http.get_to_file_calls(),
            vec![(
                "https://api.opensuse.org/source/test:factory/test-pkgA/foo.tar.gz?rev=0123456789abcdef0123456789abcdef"
                    .to_string(),
                true
            )]
        );
        assert_eq!(http.put_bytes_calls().len(), 1);
    }

    #[test]
    fn copy_package_to_instance_dry_run_records_plan_and_reads_only_the_guard() {
        let http = FakeHttp::new().with_get(
            &FakeHttp::maintenance_search_url("https://api.example.org", "test:target"),
            "<collection matches=\"0\"></collection>",
        );
        let (source, target) = cross_instance_clients(&http);
        let dry_run = DryRun::new(true);
        let result = source
            .copy_package_to_instance(
                &target,
                "test:factory",
                "test-pkgA",
                "test:target",
                "test-pkgA",
                &CopyOptions::default(),
                &dry_run,
            )
            .unwrap();
        assert_eq!(
            result,
            CrossInstanceCopyResult {
                revision: None,
                copied_files: 0,
                skipped_files: 0,
            }
        );
        assert_eq!(
            dry_run.plan(),
            vec!["[dry-run] would: copy package test:factory/test-pkgA to test:target/test-pkgA on https://api.example.org".to_string()]
        );
        // The guard's attribute lookup is the only read: the
        // copy itself reads nothing in dry-run.
        assert_eq!(
            http.get_calls(),
            vec![(
                FakeHttp::maintenance_search_url("https://api.example.org", "test:target"),
                true
            )]
        );
        assert!(http.get_to_file_calls().is_empty());
        assert!(http.put_calls().is_empty());
        assert!(http.put_bytes_calls().is_empty());
    }

    #[test]
    fn copy_package_to_instance_dry_run_names_revision_and_bypass() {
        let http = FakeHttp::new().with_get(
            &FakeHttp::maintenance_search_url("https://api.example.org", "test:target"),
            "<collection matches=\"0\"></collection>",
        );
        let (source, target) = cross_instance_clients(&http);
        let dry_run = DryRun::new(true);
        let options = CopyOptions {
            revision: Some("abc123".to_string()),
            force: DevelGuardBypass::Bypass,
            ..Default::default()
        };
        let result = source
            .copy_package_to_instance(
                &target,
                "test:factory",
                "test-pkgA",
                "test:target",
                "test-pkgA",
                &options,
                &dry_run,
            )
            .unwrap();
        assert_eq!(
            result,
            CrossInstanceCopyResult {
                revision: None,
                copied_files: 0,
                skipped_files: 0,
            }
        );
        assert_eq!(
            dry_run.plan(),
            vec!["[dry-run] would: copy package test:factory/test-pkgA to test:target/test-pkgA on https://api.example.org (revision abc123, bypass-devel-guard)".to_string()]
        );
    }

    #[test]
    fn copy_package_to_instance_refuses_an_unexpanded_listing() {
        // A listing that still carries `_link` means `?expand=1`
        // did not expand: copying on would create an empty target
        // package and report success with nothing copied.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA/_meta",
                "<package name=\"test-pkgA\" project=\"test:factory\"><title>Test</title><description>A test package</description></package>",
            )
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA?expand=1",
                "<directory name=\"test-pkgA\" rev=\"3\" vrev=\"1\" srcmd5=\"0123456789abcdef0123456789abcdef\"><entry name=\"_link\" md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" size=\"123\" mtime=\"1700000000\"/></directory>",
            ).with_get(&FakeHttp::maintenance_search_url("https://api.example.org", "test:target"), "<collection matches=\"0\"></collection>");
        let (source, target) = cross_instance_clients(&http);
        let err = source
            .copy_package_to_instance(
                &target,
                "test:factory",
                "test-pkgA",
                "test:target",
                "test-pkgA",
                &CopyOptions::default(),
                &DryRun::new(false),
            )
            .expect_err("an unexpanded listing must fail the copy");
        assert!(err.to_string().contains("_link"), "{err}");
        // Refused before the target package is created: no PUT at
        // all, so no empty package is left behind.
        assert!(http.put_calls().is_empty());
        assert!(http.put_bytes_calls().is_empty());
        assert!(http.get_to_file_calls().is_empty());
    }

    #[test]
    fn copy_package_to_instance_with_comment_preserves_target_only_files() {
        // The commit list is the union: the identical spec is
        // skipped, the target-only file is carried into the list
        // (omitting it would delete it), and the differing tarball
        // is staged. The validate pass challenges the tarball for
        // its sha256 and reports it missing; the final pass
        // answers the challenge and commits.
        let http = cross_instance_comment_source_http()
            .with_get(
                "https://api.example.org/source/test:target/test-pkgA",
                "<directory name=\"test-pkgA\" rev=\"2\" vrev=\"1\" srcmd5=\"dddddddddddddddddddddddddddddddd\"><entry name=\"extra.txt\" md5=\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\" size=\"4\" mtime=\"1700000000\"/><entry name=\"foo.spec\" md5=\"b95c1718903a03101e1828addd54e556\" size=\"23\" mtime=\"1700000000\"/></directory>",
            )
            .with_put_bytes(
                "https://api.example.org/source/test:target/test-pkgA/foo.tar.gz?rev=repository",
                "<revision rev=\"repository\" />",
            )
            .with_post(
                "https://api.example.org/source/test:target/test-pkgA?cmd=commitfilelist&comment=copy-for-test&user=scarabeus_iv&withvalidate=1",
                "<directory error=\"missing\" name=\"test-pkgA\"><entry name=\"foo.tar.gz\" md5=\"b7b6f55519586f8bad7f64e3d5188b0d\" hash=\"new\" /></directory>",
            )
            .with_post(
                "https://api.example.org/source/test:target/test-pkgA?cmd=commitfilelist&comment=copy-for-test&user=scarabeus_iv",
                "<directory name=\"test-pkgA\" rev=\"7\" vrev=\"2\" srcmd5=\"ffffffffffffffffffffffffffffffff\" />",
            )
            .with_get(
                &FakeHttp::maintenance_search_url("https://api.example.org", "test:target"),
                "<collection matches=\"0\"></collection>",
            );
        let (source, target) = cross_instance_clients(&http);
        let options = CopyOptions {
            comment: Some("copy-for-test".to_string()),
            ..CopyOptions::default()
        };
        let result = source
            .copy_package_to_instance(
                &target,
                "test:factory",
                "test-pkgA",
                "test:target",
                "test-pkgA",
                &options,
                &DryRun::new(false),
            )
            .unwrap();
        assert_eq!(
            result,
            CrossInstanceCopyResult {
                revision: Some(7),
                copied_files: 1,
                skipped_files: 1,
            }
        );
        // Only the tarball is downloaded and staged; the identical
        // spec is neither.
        assert_eq!(http.get_to_file_calls().len(), 2);
        let posts = http.post_calls();
        assert_eq!(posts.len(), 2);
        assert_eq!(
            posts[0].1,
            "<directory><entry name=\"extra.txt\" md5=\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\" /><entry name=\"foo.spec\" md5=\"b95c1718903a03101e1828addd54e556\" /><entry name=\"foo.tar.gz\" md5=\"b7b6f55519586f8bad7f64e3d5188b0d\" /></directory>"
        );
        // The final pass carries the challenged sha256.
        assert_eq!(
            posts[1].1,
            "<directory><entry name=\"extra.txt\" md5=\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\" /><entry name=\"foo.spec\" md5=\"b95c1718903a03101e1828addd54e556\" /><entry name=\"foo.tar.gz\" md5=\"b7b6f55519586f8bad7f64e3d5188b0d\" hash=\"sha256:88c8a27a1bb955249a88138e8562b276a121494c99a8b40ed7a0bcb686dac874\" /></directory>"
        );
    }

    #[test]
    fn copy_package_to_instance_with_comment_refuses_a_target_that_moved_while_staging() {
        // The commit list is built from the target listing read
        // before staging: a target-only file another writer adds
        // or changes while the copied files download and stage
        // would be deleted or reverted by that stale list. The
        // target identity is re-read after staging and the copy
        // refuses instead of committing over the move.
        let http = cross_instance_comment_source_http()
            .with_get_sequence(
                "https://api.example.org/source/test:target/test-pkgA",
                &[
                    "<directory name=\"test-pkgA\" rev=\"2\" vrev=\"1\" srcmd5=\"dddddddddddddddddddddddddddddddd\"><entry name=\"extra.txt\" md5=\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\" size=\"4\" mtime=\"1700000000\"/><entry name=\"foo.spec\" md5=\"b95c1718903a03101e1828addd54e556\" size=\"23\" mtime=\"1700000000\"/></directory>",
                    "<directory name=\"test-pkgA\" rev=\"3\" vrev=\"1\" srcmd5=\"99999999999999999999999999999999\"><entry name=\"extra.txt\" md5=\"11111111111111111111111111111111\" size=\"5\" mtime=\"1700000001\"/><entry name=\"foo.spec\" md5=\"b95c1718903a03101e1828addd54e556\" size=\"23\" mtime=\"1700000000\"/><entry name=\"new.txt\" md5=\"22222222222222222222222222222222\" size=\"3\" mtime=\"1700000001\"/></directory>",
                ],
            )
            .with_put_bytes(
                "https://api.example.org/source/test:target/test-pkgA/foo.tar.gz?rev=repository",
                "<revision rev=\"repository\" />",
            )
            .with_post(
                "https://api.example.org/source/test:target/test-pkgA?cmd=commitfilelist&comment=copy-for-test&user=scarabeus_iv&withvalidate=1",
                "<directory name=\"test-pkgA\" rev=\"7\" vrev=\"2\" srcmd5=\"ffffffffffffffffffffffffffffffff\" />",
            )
            .with_get(
                &FakeHttp::maintenance_search_url("https://api.example.org", "test:target"),
                "<collection matches=\"0\"></collection>",
            );
        let (source, target) = cross_instance_clients(&http);
        let options = CopyOptions {
            comment: Some("copy-for-test".to_string()),
            ..CopyOptions::default()
        };
        let err = source
            .copy_package_to_instance(
                &target,
                "test:factory",
                "test-pkgA",
                "test:target",
                "test-pkgA",
                &options,
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(err.to_string().contains("changed"), "{err}");
        // Staged, but never committed over the concurrent change.
        assert_eq!(http.put_bytes_calls().len(), 1);
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn copy_package_to_instance_with_comment_refuses_a_malformed_source_before_creating_the_target()
    {
        // A duplicate name or a malformed md5 in the source
        // listing is knowable from the listing: the commented
        // copy refuses before the missing target package is
        // created, leaving no partial target behind.
        for (label, listing) in [
            (
                "duplicate",
                "<directory name=\"test-pkgA\" rev=\"3\" vrev=\"1\" srcmd5=\"0123456789abcdef0123456789abcdef\"><entry name=\"foo.spec\" md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" size=\"23\" mtime=\"1700000000\"/><entry name=\"foo.spec\" md5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" size=\"24\" mtime=\"1700000001\"/></directory>",
            ),
            (
                "malformed md5",
                "<directory name=\"test-pkgA\" rev=\"3\" vrev=\"1\" srcmd5=\"0123456789abcdef0123456789abcdef\"><entry name=\"foo.spec\" md5=\"not-an-md5\" size=\"23\" mtime=\"1700000000\"/></directory>",
            ),
        ] {
            let http = FakeHttp::new()
                .with_get(
                    "https://api.opensuse.org/source/test:factory/test-pkgA/_meta",
                    "<package name=\"test-pkgA\" project=\"test:factory\"><title>Test</title><description>A test package</description></package>",
                )
                .with_get(
                    "https://api.opensuse.org/source/test:factory/test-pkgA?expand=1",
                    listing,
                )
                .with_get_error_status(
                    "https://api.example.org/source/test:target/test-pkgA",
                    ErrorKind::NotFound,
                    404,
                )
                .with_put(
                    "https://api.example.org/source/test:target/test-pkgA/_meta",
                    "<status code=\"ok\" />",
                )
                .with_get(
                    &FakeHttp::maintenance_search_url("https://api.example.org", "test:target"),
                    "<collection matches=\"0\"></collection>",
                );
            let (source, target) = cross_instance_clients(&http);
            let options = CopyOptions {
                comment: Some("copy-for-test".to_string()),
                ..CopyOptions::default()
            };
            let err = source
                .copy_package_to_instance(
                    &target,
                    "test:factory",
                    "test-pkgA",
                    "test:target",
                    "test-pkgA",
                    &options,
                    &DryRun::new(false),
                )
                .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::ServerError, "case {label}");
            assert!(http.put_calls().is_empty(), "case {label}");
            assert!(http.put_bytes_calls().is_empty(), "case {label}");
            assert!(http.post_calls().is_empty(), "case {label}");
        }
    }

    #[test]
    fn copy_package_to_instance_with_comment_keeps_a_target_link_and_omits_service_output() {
        // A target `_link` rides the commit list with keeplink on
        // both passes, the target `_service` definition is
        // preserved, and the service-generated `_service:` file
        // is omitted, as in every commit.
        let http = cross_instance_comment_source_http()
            .with_get(
                "https://api.example.org/source/test:target/test-pkgA",
                "<directory name=\"test-pkgA\" rev=\"2\" vrev=\"1\" srcmd5=\"dddddddddddddddddddddddddddddddd\"><entry name=\"_link\" md5=\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\" size=\"40\" mtime=\"1700000000\"/><entry name=\"_service\" md5=\"ffffffffffffffffffffffffffffffff\" size=\"60\" mtime=\"1700000000\"/><entry name=\"_service:generated\" md5=\"11111111111111111111111111111111\" size=\"9\" mtime=\"1700000000\"/><entry name=\"foo.spec\" md5=\"b95c1718903a03101e1828addd54e556\" size=\"23\" mtime=\"1700000000\"/></directory>",
            )
            .with_put_bytes(
                "https://api.example.org/source/test:target/test-pkgA/foo.tar.gz?rev=repository",
                "<revision rev=\"repository\" />",
            )
            .with_post(
                "https://api.example.org/source/test:target/test-pkgA?cmd=commitfilelist&comment=copy-for-test&user=scarabeus_iv&withvalidate=1&keeplink=1",
                "<directory error=\"missing\" name=\"test-pkgA\"><entry name=\"foo.tar.gz\" md5=\"b7b6f55519586f8bad7f64e3d5188b0d\" hash=\"new\" /></directory>",
            )
            .with_post(
                "https://api.example.org/source/test:target/test-pkgA?cmd=commitfilelist&comment=copy-for-test&user=scarabeus_iv&keeplink=1",
                "<directory name=\"test-pkgA\" rev=\"7\" vrev=\"2\" srcmd5=\"ffffffffffffffffffffffffffffffff\" />",
            )
            .with_get(
                &FakeHttp::maintenance_search_url("https://api.example.org", "test:target"),
                "<collection matches=\"0\"></collection>",
            );
        let (source, target) = cross_instance_clients(&http);
        let options = CopyOptions {
            comment: Some("copy-for-test".to_string()),
            ..CopyOptions::default()
        };
        let result = source
            .copy_package_to_instance(
                &target,
                "test:factory",
                "test-pkgA",
                "test:target",
                "test-pkgA",
                &options,
                &DryRun::new(false),
            )
            .unwrap();
        assert_eq!(
            result,
            CrossInstanceCopyResult {
                revision: Some(7),
                copied_files: 1,
                skipped_files: 1,
            }
        );
        let posts = http.post_calls();
        assert_eq!(posts.len(), 2);
        assert!(posts[0].0.contains("keeplink=1"), "{}", posts[0].0);
        assert!(posts[1].0.contains("keeplink=1"), "{}", posts[1].0);
        assert_eq!(
            posts[0].1,
            "<directory><entry name=\"_link\" md5=\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\" /><entry name=\"_service\" md5=\"ffffffffffffffffffffffffffffffff\" /><entry name=\"foo.spec\" md5=\"b95c1718903a03101e1828addd54e556\" /><entry name=\"foo.tar.gz\" md5=\"b7b6f55519586f8bad7f64e3d5188b0d\" /></directory>"
        );
        assert_eq!(
            posts[1].1,
            "<directory><entry name=\"_link\" md5=\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\" /><entry name=\"_service\" md5=\"ffffffffffffffffffffffffffffffff\" /><entry name=\"foo.spec\" md5=\"b95c1718903a03101e1828addd54e556\" /><entry name=\"foo.tar.gz\" md5=\"b7b6f55519586f8bad7f64e3d5188b0d\" hash=\"sha256:88c8a27a1bb955249a88138e8562b276a121494c99a8b40ed7a0bcb686dac874\" /></directory>"
        );
        assert!(!posts[0].1.contains("_service:"));
        assert!(!posts[1].1.contains("_service:"));
    }

    #[test]
    fn copy_package_to_instance_with_comment_and_nothing_to_copy_creates_no_revision() {
        // Every file already identical: no commit, no revision,
        // the comment is not recorded — the uncommented copy's
        // no-op.
        let http = cross_instance_comment_source_http()
            .with_get(
                "https://api.example.org/source/test:target/test-pkgA",
                "<directory name=\"test-pkgA\" rev=\"2\" vrev=\"1\" srcmd5=\"dddddddddddddddddddddddddddddddd\"><entry name=\"foo.spec\" md5=\"b95c1718903a03101e1828addd54e556\" size=\"23\" mtime=\"1700000000\"/><entry name=\"foo.tar.gz\" md5=\"b7b6f55519586f8bad7f64e3d5188b0d\" size=\"7\" mtime=\"1700000001\"/></directory>",
            )
            .with_get(
                &FakeHttp::maintenance_search_url("https://api.example.org", "test:target"),
                "<collection matches=\"0\"></collection>",
            );
        let (source, target) = cross_instance_clients(&http);
        let options = CopyOptions {
            comment: Some("copy-for-test".to_string()),
            ..CopyOptions::default()
        };
        let result = source
            .copy_package_to_instance(
                &target,
                "test:factory",
                "test-pkgA",
                "test:target",
                "test-pkgA",
                &options,
                &DryRun::new(false),
            )
            .unwrap();
        assert_eq!(
            result,
            CrossInstanceCopyResult {
                revision: None,
                copied_files: 0,
                skipped_files: 2,
            }
        );
        assert!(http.post_calls().is_empty());
        assert!(http.put_bytes_calls().is_empty());
        assert!(http.get_to_file_calls().is_empty());
    }

    #[test]
    fn copy_package_to_instance_with_comment_refuses_a_username_less_target() {
        // The commit records a username; a Bearer target carries
        // none. The refusal runs before any read or write.
        let http = FakeHttp::new();
        let source = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let target = ObsClient::with_base_and_credentials(
            &http,
            "https://api.example.org",
            Credentials::Bearer {
                token: "api-key".into(),
            },
        )
        .unwrap();
        let options = CopyOptions {
            comment: Some("copy-for-test".to_string()),
            ..CopyOptions::default()
        };
        let err = source
            .copy_package_to_instance(
                &target,
                "test:factory",
                "test-pkgA",
                "test:target",
                "test-pkgA",
                &options,
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.to_string().contains("username"), "{err}");
        assert!(http.get_calls().is_empty());
        assert!(http.post_calls().is_empty());
        assert!(http.put_calls().is_empty());
        assert!(http.put_bytes_calls().is_empty());
    }

    #[test]
    fn copy_package_to_instance_dry_run_names_the_comment() {
        let http = FakeHttp::new().with_get(
            &FakeHttp::maintenance_search_url("https://api.example.org", "test:target"),
            "<collection matches=\"0\"></collection>",
        );
        let (source, target) = cross_instance_clients(&http);
        let dry_run = DryRun::new(true);
        let options = CopyOptions {
            comment: Some("copy for test".to_string()),
            ..CopyOptions::default()
        };
        let result = source
            .copy_package_to_instance(
                &target,
                "test:factory",
                "test-pkgA",
                "test:target",
                "test-pkgA",
                &options,
                &dry_run,
            )
            .unwrap();
        assert_eq!(result.revision, None);
        assert_eq!(
            dry_run.plan(),
            vec!["[dry-run] would: copy package test:factory/test-pkgA to test:target/test-pkgA on https://api.example.org (comment copy for test)".to_string()]
        );
        assert!(http.post_calls().is_empty());
        assert!(http.put_bytes_calls().is_empty());
    }

    #[test]
    fn copy_package_to_instance_with_comment_refuses_a_download_off_the_listing_md5() {
        // The downloaded bytes are not the listing's file: staging
        // them would commit content the listing never named.
        let http = cross_instance_comment_source_http()
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA?expand=1",
                "<directory name=\"test-pkgA\" rev=\"3\" vrev=\"1\" srcmd5=\"0123456789abcdef0123456789abcdef\"><entry name=\"foo.spec\" md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" size=\"23\" mtime=\"1700000000\"/></directory>",
            )
            // Missing at the first read, then the created empty
            // package: its identity is captured before staging
            // and re-read before the commit.
            .with_get_result_sequence(
                "https://api.example.org/source/test:target/test-pkgA",
                &[
                    Err(ErrorKind::NotFound),
                    Ok("<directory name=\"test-pkgA\" />"),
                    Ok("<directory name=\"test-pkgA\" />"),
                ],
            )
            .with_put(
                "https://api.example.org/source/test:target/test-pkgA/_meta",
                "<status code=\"ok\" />",
            )
            .with_get(
                &FakeHttp::maintenance_search_url("https://api.example.org", "test:target"),
                "<collection matches=\"0\"></collection>",
            );
        let (source, target) = cross_instance_clients(&http);
        let options = CopyOptions {
            comment: Some("copy-for-test".to_string()),
            ..CopyOptions::default()
        };
        let err = source
            .copy_package_to_instance(
                &target,
                "test:factory",
                "test-pkgA",
                "test:target",
                "test-pkgA",
                &options,
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(err.to_string().contains("foo.spec"), "{err}");
        assert!(http.put_bytes_calls().is_empty());
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn copy_package_to_instance_with_comment_refuses_an_unpreservable_target_file() {
        // A target-only file without a usable md5 cannot ride the
        // commit list; omitting it would delete it, so the copy
        // refuses before staging anything.
        let http = cross_instance_comment_source_http()
            .with_get(
                "https://api.example.org/source/test:target/test-pkgA",
                "<directory name=\"test-pkgA\" rev=\"2\" vrev=\"1\" srcmd5=\"dddddddddddddddddddddddddddddddd\"><entry name=\"extra.txt\" size=\"4\" mtime=\"1700000000\"/></directory>",
            )
            .with_get(
                &FakeHttp::maintenance_search_url("https://api.example.org", "test:target"),
                "<collection matches=\"0\"></collection>",
            );
        let (source, target) = cross_instance_clients(&http);
        let options = CopyOptions {
            comment: Some("copy-for-test".to_string()),
            ..CopyOptions::default()
        };
        let err = source
            .copy_package_to_instance(
                &target,
                "test:factory",
                "test-pkgA",
                "test:target",
                "test-pkgA",
                &options,
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(err.to_string().contains("extra.txt"), "{err}");
        assert!(http.put_bytes_calls().is_empty());
        assert!(http.post_calls().is_empty());
        assert!(http.get_to_file_calls().is_empty());
    }

    #[test]
    fn copy_package_to_instance_with_comment_bounds_the_missing_retries() {
        // The target keeps reporting a staged file missing: three
        // final passes, then the copy fails instead of looping.
        let missing = "<directory error=\"missing\" name=\"test-pkgA\"><entry name=\"foo.tar.gz\" md5=\"b7b6f55519586f8bad7f64e3d5188b0d\" /></directory>";
        let http = cross_instance_comment_source_http()
            .with_get(
                "https://api.example.org/source/test:target/test-pkgA",
                "<directory name=\"test-pkgA\" rev=\"2\" vrev=\"1\" srcmd5=\"dddddddddddddddddddddddddddddddd\"><entry name=\"foo.spec\" md5=\"b95c1718903a03101e1828addd54e556\" size=\"23\" mtime=\"1700000000\"/></directory>",
            )
            .with_put_bytes(
                "https://api.example.org/source/test:target/test-pkgA/foo.tar.gz?rev=repository",
                "<revision rev=\"repository\" />",
            )
            .with_post(
                "https://api.example.org/source/test:target/test-pkgA?cmd=commitfilelist&comment=copy-for-test&user=scarabeus_iv&withvalidate=1",
                missing,
            )
            .with_post(
                "https://api.example.org/source/test:target/test-pkgA?cmd=commitfilelist&comment=copy-for-test&user=scarabeus_iv",
                missing,
            )
            .with_get(
                &FakeHttp::maintenance_search_url("https://api.example.org", "test:target"),
                "<collection matches=\"0\"></collection>",
            );
        let (source, target) = cross_instance_clients(&http);
        let options = CopyOptions {
            comment: Some("copy-for-test".to_string()),
            ..CopyOptions::default()
        };
        let err = source
            .copy_package_to_instance(
                &target,
                "test:factory",
                "test-pkgA",
                "test:target",
                "test-pkgA",
                &options,
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(err.to_string().contains("foo.tar.gz"), "{err}");
        // One validate pass plus three final passes.
        assert_eq!(http.post_calls().len(), 4);
    }

    #[test]
    fn copy_package_to_instance_refuses_server_side_only_options() {
        // Each flag is a server-side copy parameter with no meaning
        // for a client-side copy: refused with the reason, never
        // silently dropped. A fresh fixture per case proves no read
        // happens before the refusal: pure validation runs first.
        let cases: Vec<(&str, CopyOptions)> = vec![
            (
                "keep_link",
                CopyOptions {
                    keep_link: true,
                    ..CopyOptions::default()
                },
            ),
            (
                "noservice",
                CopyOptions {
                    noservice: true,
                    ..CopyOptions::default()
                },
            ),
            (
                "dont_update_source",
                CopyOptions {
                    dont_update_source: true,
                    ..CopyOptions::default()
                },
            ),
            (
                "with_vrev",
                CopyOptions {
                    with_vrev: true,
                    ..CopyOptions::default()
                },
            ),
        ];
        for (label, options) in cases {
            // No canned responses: the refusal runs before any
            // read, so reaching the HTTP client would error.
            let http = FakeHttp::new();
            let (source, target) = cross_instance_clients(&http);
            let err = source
                .copy_package_to_instance(
                    &target,
                    "test:factory",
                    "test-pkgA",
                    "test:target",
                    "test-pkgA",
                    &options,
                    &DryRun::new(false),
                )
                .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidInput, "case {label}");
            assert!(http.get_calls().is_empty(), "case {label}");
            assert!(http.get_to_file_calls().is_empty(), "case {label}");
            assert!(http.put_calls().is_empty(), "case {label}");
            assert!(http.put_bytes_calls().is_empty(), "case {label}");
        }
    }

    #[test]
    fn copy_package_to_instance_copies_scmsync_source() {
        let http = cross_instance_target_missing(cross_instance_source_http_with_meta(
            "<package name=\"test-pkgA\" project=\"test:factory\"><title>Test</title><description>A test package</description><scmsync>https://example.com#main</scmsync></package>",
        )).with_get(&FakeHttp::maintenance_search_url("https://api.example.org", "test:target"), "<collection matches=\"0\"></collection>");
        let (source, target) = cross_instance_clients(&http);
        let result = source
            .copy_package_to_instance(
                &target,
                "test:factory",
                "test-pkgA",
                "test:target",
                "test-pkgA",
                &CopyOptions::default(),
                &DryRun::new(false),
            )
            .unwrap();
        assert_eq!(
            result,
            CrossInstanceCopyResult {
                revision: Some(5),
                copied_files: 2,
                skipped_files: 0,
            }
        );
        // The expanded listing is read and both files copy: the
        // scmsync marker changes nothing about the transfer.
        // Three reads plus the one guard lookup: the per-file
        // uploads run unchecked, so the guard reads once per copy.
        assert_eq!(http.get_calls().len(), 4);
        assert_eq!(http.get_to_file_calls().len(), 2);
        // The target package is created with title and description
        // only: no scmsync marker is carried over, so the target
        // never syncs from git.
        let puts = http.put_calls();
        assert_eq!(puts.len(), 1);
        assert_eq!(
            puts[0].1,
            "<package name=\"test-pkgA\" project=\"test:target\"><title>Test</title><description>A test package</description></package>"
        );
    }

    #[test]
    fn copy_package_to_instance_refuses_a_residual_link_entry() {
        // A listing that still carries a `_link` entry alongside
        // real files — expansion did not resolve — fails the copy
        // before anything is created or copied.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA/_meta",
                "<package name=\"test-pkgA\" project=\"test:factory\"><title>Test</title><description>A test package</description></package>",
            )
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA?expand=1",
                "<directory name=\"test-pkgA\" rev=\"3\" vrev=\"1\"><entry name=\"_link\"/><entry name=\"foo.spec\" md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" size=\"1234\" mtime=\"1700000000\"/></directory>",
            )
            .with_get_bytes(
                "https://api.opensuse.org/source/test:factory/test-pkgA/foo.spec",
                b"Name: foo\n",
            ).with_get(&FakeHttp::maintenance_search_url("https://api.example.org", "test:target"), "<collection matches=\"0\"></collection>");
        let (source, target) = cross_instance_clients(&http);
        let err = source
            .copy_package_to_instance(
                &target,
                "test:factory",
                "test-pkgA",
                "test:target",
                "test-pkgA",
                &CopyOptions::default(),
                &DryRun::new(false),
            )
            .expect_err("a residual `_link` entry must fail the copy");
        assert!(err.to_string().contains("_link"), "{err}");
        assert!(http.put_calls().is_empty());
        assert!(http.put_bytes_calls().is_empty());
        assert!(http.get_to_file_calls().is_empty());
    }
    #[test]
    fn copy_package_to_instance_pins_download_to_the_requested_revision_without_a_srcmd5() {
        // No srcmd5 on the listing: the requested revision pins the
        // download instead of the latest.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA/_meta",
                "<package name=\"test-pkgA\" project=\"test:factory\"><title>Test</title><description>A test package</description></package>",
            )
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA?expand=1&rev=2",
                "<directory name=\"test-pkgA\" rev=\"2\" vrev=\"1\"><entry name=\"foo.spec\" md5=\"9444ad22a238286bca9bf649b2aef01d\" size=\"1234\" mtime=\"1700000000\"/></directory>",
            )
            .with_get_bytes(
                "https://api.opensuse.org/source/test:factory/test-pkgA/foo.spec?rev=2",
                b"Name: foo\n",
            ).with_get(&FakeHttp::maintenance_search_url("https://api.example.org", "test:target"), "<collection matches=\"0\"></collection>");
        let http = cross_instance_target_missing(http);
        let (source, target) = cross_instance_clients(&http);
        let options = CopyOptions {
            revision: Some("2".to_string()),
            ..CopyOptions::default()
        };
        let result = source
            .copy_package_to_instance(
                &target,
                "test:factory",
                "test-pkgA",
                "test:target",
                "test-pkgA",
                &options,
                &DryRun::new(false),
            )
            .unwrap();
        assert_eq!(result.copied_files, 1);
        assert_eq!(
            http.get_to_file_calls(),
            vec![(
                "https://api.opensuse.org/source/test:factory/test-pkgA/foo.spec?rev=2".to_string(),
                true
            )]
        );
    }

    #[test]
    fn copy_package_to_instance_latest_revision_downloads_unpinned_without_a_srcmd5() {
        // `latest` is the caller's spelling of no pin: the
        // listing read carries it, the download reads the
        // latest revision without a `rev`.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA/_meta",
                "<package name=\"test-pkgA\" project=\"test:factory\"><title>Test</title><description>A test package</description></package>",
            )
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA?expand=1&rev=latest",
                "<directory name=\"test-pkgA\" rev=\"2\" vrev=\"1\"><entry name=\"foo.spec\" md5=\"9444ad22a238286bca9bf649b2aef01d\" size=\"1234\" mtime=\"1700000000\"/></directory>",
            )
            .with_get_bytes(
                "https://api.opensuse.org/source/test:factory/test-pkgA/foo.spec",
                b"Name: foo\n",
            )
            .with_get(
                &FakeHttp::maintenance_search_url("https://api.example.org", "test:target"),
                "<collection matches=\"0\"></collection>",
            );
        let http = cross_instance_target_missing(http);
        let (source, target) = cross_instance_clients(&http);
        let options = CopyOptions {
            revision: Some("latest".to_string()),
            ..CopyOptions::default()
        };
        let result = source
            .copy_package_to_instance(
                &target,
                "test:factory",
                "test-pkgA",
                "test:target",
                "test-pkgA",
                &options,
                &DryRun::new(false),
            )
            .unwrap();
        assert_eq!(result.copied_files, 1);
        assert_eq!(
            http.get_to_file_calls(),
            vec![(
                "https://api.opensuse.org/source/test:factory/test-pkgA/foo.spec".to_string(),
                true
            )]
        );
    }

    /// Helper run only as a subprocess by `copy_package_to_instance_guard_reads_the_devel_mapping_from_the_target`: the guard
    /// reads its opt-in from the process environment, which cannot
    /// be set in-process without changing what other tests in the
    /// shared process read. Run directly it does nothing.
    #[test]
    fn copy_package_to_instance_guard_reads_the_devel_mapping_from_the_target_subprocess_helper() {
        // The target's Factory mapping names the target project
        // as the package's devel; the source's names another
        // project. The copy is refused: the target's mapping
        // decides, not the source's.
        if crate::env::var("GEectl_GUARD_SUBPROCESS").as_deref() != Ok("1") {
            return;
        }
        let http = cross_instance_source_http()
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/test-pkgA/_meta",
                "<package name=\"test-pkgA\" project=\"openSUSE:Factory\"><devel project=\"devel:tools\" package=\"test-pkgA\"/></package>",
            )
            .with_get(
                "https://api.example.org/source/openSUSE:Factory/test-pkgA/_meta",
                "<package name=\"test-pkgA\" project=\"openSUSE:Factory\"><devel project=\"test:target\" package=\"test-pkgA\"/></package>",
            ).with_get(&FakeHttp::maintenance_search_url("https://api.example.org", "test:target"), "<collection matches=\"0\"></collection>");
        let (source, target) = cross_instance_clients(&http);
        let err = source
            .copy_package_to_instance(
                &target,
                "test:factory",
                "test-pkgA",
                "test:target",
                "test-pkgA",
                &CopyOptions::default(),
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::DevelProjectWrite);
        assert!(err.to_string().contains("copy-package"));
        // The maintained-product lookup runs first, then the
        // devel guard's target lookup: the refusal runs before
        // the dry-run plan, so no file is read or written past it.
        assert_eq!(
            http.get_calls(),
            vec![
                (
                    FakeHttp::maintenance_search_url("https://api.example.org", "test:target"),
                    true
                ),
                (
                    "https://api.example.org/source/openSUSE:Factory/test-pkgA/_meta".to_string(),
                    true
                )
            ]
        );
        assert!(http.put_calls().is_empty());
        assert!(http.put_bytes_calls().is_empty());
    }
    #[test]
    fn copy_package_to_instance_guard_reads_the_devel_mapping_from_the_target() {
        run_test_in_subprocess(
            "obs::branch::tests::copy_package_to_instance_guard_reads_the_devel_mapping_from_the_target_subprocess_helper",
            &[
                ("GEECTL_GUARD_DEVEL_WRITES", "1"),
                ("GEectl_GUARD_SUBPROCESS", "1"),
            ],
        );
    }

    /// Helper run only as a subprocess by `copy_package_to_instance_guard_ignores_the_source_devel_mapping`: the guard
    /// reads its opt-in from the process environment, which cannot
    /// be set in-process without changing what other tests in the
    /// shared process read. Run directly it does nothing.
    #[test]
    fn copy_package_to_instance_guard_ignores_the_source_devel_mapping_subprocess_helper() {
        // The source's Factory mapping names the target project
        // as the package's devel; the target's names another
        // project. The copy proceeds: the source's mapping is
        // never consulted.
        if crate::env::var("GEectl_GUARD_SUBPROCESS").as_deref() != Ok("1") {
            return;
        }
        let http = cross_instance_target_missing(cross_instance_source_http())
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/test-pkgA/_meta",
                "<package name=\"test-pkgA\" project=\"openSUSE:Factory\"><devel project=\"test:target\" package=\"test-pkgA\"/></package>",
            )
            .with_get(
                "https://api.example.org/source/openSUSE:Factory/test-pkgA/_meta",
                "<package name=\"test-pkgA\" project=\"openSUSE:Factory\"><devel project=\"devel:tools\" package=\"test-pkgA\"/></package>",
            ).with_get(&FakeHttp::maintenance_search_url("https://api.example.org", "test:target"), "<collection matches=\"0\"></collection>")
            .with_get(
                &FakeHttp::devel_package_search_url(
                    "https://api.example.org",
                    "test:target",
                    "test-pkgA",
                ),
                "<collection matches=\"0\"></collection>",
            );
        let (source, target) = cross_instance_clients(&http);
        let result = source
            .copy_package_to_instance(
                &target,
                "test:factory",
                "test-pkgA",
                "test:target",
                "test-pkgA",
                &CopyOptions::default(),
                &DryRun::new(false),
            )
            .unwrap();
        assert_eq!(result.copied_files, 2);
    }
    #[test]
    fn copy_package_to_instance_guard_ignores_the_source_devel_mapping() {
        run_test_in_subprocess(
            "obs::branch::tests::copy_package_to_instance_guard_ignores_the_source_devel_mapping_subprocess_helper",
            &[
                ("GEECTL_GUARD_DEVEL_WRITES", "1"),
                ("GEectl_GUARD_SUBPROCESS", "1"),
            ],
        );
    }

    #[test]
    fn copy_package_without_credentials_fails_closed() {
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/source/test:target/test-pkgA?cmd=copy&oproject=test%3Afactory&opackage=test-pkgA",
            "<revision rev=\"3\" vrev=\"1\" srcmd5=\"abc\" />",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .copy_package(
                    "test:factory",
                    "test-pkgA",
                    "test:target",
                    "test-pkgA",
                    &CopyOptions::default(),
                    &DryRun::new(false),
                )
                .is_err()
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn copy_package_rejects_invalid_names_without_http() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .copy_package(
                    "test/factory",
                    "test-pkgA",
                    "test:target",
                    "test-pkgA",
                    &CopyOptions::default(),
                    &DryRun::new(false),
                )
                .is_err()
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn copy_package_dry_run_records_plan_and_copies_nothing() {
        let http = FakeHttp::new().with_maintenance_search_empty("test:target");
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry_run = DryRun::new(true);
        let result = client
            .copy_package(
                "test:factory",
                "test-pkgA",
                "test:target",
                "test-pkgA",
                &CopyOptions::default(),
                &dry_run,
            )
            .unwrap();
        assert_eq!(result, None);
        assert_eq!(
            dry_run.plan(),
            vec![
                "[dry-run] would: copy package test:factory/test-pkgA to test:target/test-pkgA"
                    .to_string()
            ]
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn copy_package_dry_run_names_revision_and_comment() {
        let http = FakeHttp::new().with_maintenance_search_empty("test:target");
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry_run = DryRun::new(true);
        let options = CopyOptions {
            revision: Some("1".to_string()),
            comment: Some("pick".to_string()),
            ..CopyOptions::default()
        };
        let result = client
            .copy_package(
                "test:factory",
                "test-pkgA",
                "test:target",
                "test-pkgA",
                &options,
                &dry_run,
            )
            .unwrap();
        assert_eq!(result, None);
        assert_eq!(
            dry_run.plan(),
            vec![
                "[dry-run] would: copy package test:factory/test-pkgA to test:target/test-pkgA (revision 1, comment pick)"
                    .to_string()
            ]
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn copy_package_non_revision_body_is_error_not_success() {
        // A status-ok body is not a copy result: the copy response
        // must be a revision document.
        let http = FakeHttp::new().with_maintenance_search_empty("test:target").with_post(
            "https://api.opensuse.org/source/test:target/test-pkgA?cmd=copy&oproject=test%3Afactory&opackage=test-pkgA",
            "<status code=\"ok\" />",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .copy_package(
                "test:factory",
                "test-pkgA",
                "test:target",
                "test-pkgA",
                &CopyOptions::default(),
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn copy_project_posts_copy_command_and_returns_ok() {
        let http = FakeHttp::new()
            .with_maintenance_search_empty("test:target")
            .with_post(
                "https://api.opensuse.org/source/test:target?cmd=copy&oproject=test%3Afactory",
                "<status code=\"ok\" />",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .copy_project(
                    "test:factory",
                    "test:target",
                    &CopyProjectOptions::default(),
                    &DryRun::new(false),
                )
                .is_ok()
        );
        let posts = http.post_calls();
        assert_eq!(posts.len(), 1);
        assert_eq!(posts[0].1, "");
        assert!(posts[0].2);
    }

    #[test]
    fn copy_project_invoked_is_success() {
        // The default (queued) copy answers invoked, not ok: both
        // are acceptance.
        let http = FakeHttp::new()
            .with_maintenance_search_empty("test:target")
            .with_post(
                "https://api.opensuse.org/source/test:target?cmd=copy&oproject=test%3Afactory",
                "<status code=\"invoked\"><summary>Job invoked</summary></status>",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .copy_project(
                    "test:factory",
                    "test:target",
                    &CopyProjectOptions::default(),
                    &DryRun::new(false),
                )
                .is_ok()
        );
    }

    #[test]
    fn copy_project_no_delay_and_options() {
        let http = FakeHttp::new()
            .with_maintenance_search_empty("test:target").with_post(
            "https://api.opensuse.org/source/test:target?cmd=copy&oproject=test%3Afactory&withbinaries=1&withhistory=1&makeolder=1&makeoriginolder=1&noservice=1&resign=1&comment=project-copy&nodelay=1",
            "<status code=\"ok\" />",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let options = CopyProjectOptions {
            with_binaries: true,
            with_history: true,
            make_older: true,
            make_origin_older: true,
            noservice: true,
            resign: true,
            comment: Some("project-copy".to_string()),
            no_delay: true,
        };
        assert!(
            client
                .copy_project("test:factory", "test:target", &options, &DryRun::new(false))
                .is_ok()
        );
    }

    #[test]
    fn copy_project_without_credentials_fails_closed() {
        // No unauthenticated client exists: the construction
        // itself refuses with MissingCredentials before any
        // backend is contacted.
        let http = FakeHttp::new();
        let err = ObsClient::with_credentials(&http, Credentials::None)
            .err()
            .expect("a credential-less client must refuse");
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        assert!(http.get_calls().is_empty());
        assert!(http.post_calls().is_empty());
        assert!(http.put_calls().is_empty());
        assert!(http.delete_calls().is_empty());
    }

    #[test]
    fn copy_project_rejects_invalid_names_without_http() {
        let http = FakeHttp::new().with_maintenance_search_empty("test:target");
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .copy_project(
                    "test/factory",
                    "test:target",
                    &CopyProjectOptions::default(),
                    &DryRun::new(false),
                )
                .is_err()
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn copy_project_dry_run_records_plan_and_copies_nothing() {
        let http = FakeHttp::new().with_maintenance_search_empty("test:target");
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry_run = DryRun::new(true);
        assert!(
            client
                .copy_project(
                    "test:factory",
                    "test:target",
                    &CopyProjectOptions::default(),
                    &dry_run
                )
                .is_ok()
        );
        assert_eq!(
            dry_run.plan(),
            vec!["[dry-run] would: copy project test:factory to test:target".to_string()]
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn copy_project_dry_run_names_comment() {
        let http = FakeHttp::new().with_maintenance_search_empty("test:target");
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry_run = DryRun::new(true);
        let options = CopyProjectOptions {
            comment: Some("move".to_string()),
            ..CopyProjectOptions::default()
        };
        assert!(
            client
                .copy_project("test:factory", "test:target", &options, &dry_run)
                .is_ok()
        );
        assert_eq!(
            dry_run.plan(),
            vec![
                "[dry-run] would: copy project test:factory to test:target (comment move)"
                    .to_string()
            ]
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn copy_project_non_ok_body_is_error_not_success() {
        let http = FakeHttp::new()
            .with_maintenance_search_empty("test:target")
            .with_post(
                "https://api.opensuse.org/source/test:target?cmd=copy&oproject=test%3Afactory",
                "<status code=\"error\"><summary>nope</summary></status>",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .copy_project(
                "test:factory",
                "test:target",
                &CopyProjectOptions::default(),
                &DryRun::new(false),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn link_package_creates_link_from_source_meta() {
        let source_meta = "<package name=\"test-pkgA\" project=\"test:factory\"><title>Test</title><description>A test package</description><devel project=\"test:devel\"/><person userid=\"alice\" role=\"maintainer\"/><lock><enable/></lock></package>";
        let http = FakeHttp::new()
            .with_maintenance_search_empty("test:target")
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA/_meta",
                source_meta,
            )
            .with_get_error(
                "https://api.opensuse.org/source/test:target/test-pkgA/_meta",
                ErrorKind::NotFound,
            )
            .with_put(
                "https://api.opensuse.org/source/test:target/test-pkgA/_meta",
                "<status code=\"ok\" />",
            )
            .with_put(
                "https://api.opensuse.org/source/test:target/test-pkgA/_link",
                "<revision rev=\"1\" vrev=\"1\" srcmd5=\"abc\" />",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .link_package(
                    "test:factory",
                    "test-pkgA",
                    "test:target",
                    "test-pkgA",
                    &LinkOptions::default(),
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce,
                )
                .is_ok()
        );
        // The meta PUT comes first (built from the source meta, with
        // the devel, person, and lock entries stripped),
        // then the _link PUT.
        let puts = http.put_calls();
        assert_eq!(puts.len(), 2);
        assert_eq!(
            puts[0].1,
            "<package name=\"test-pkgA\" project=\"test:target\"><title>Test</title><description>A test package</description></package>"
        );
        assert_eq!(
            puts[1].1,
            "<link project=\"test:factory\" package=\"test-pkgA\"/>"
        );
        assert!(puts[0].2 && puts[1].2);
        // Maintained-product lookup, source meta, target
        // meta, and the guard re-read of the target meta
        // immediately before its PUT.
        assert_eq!(http.get_calls().len(), 4);
    }

    #[test]
    fn link_package_guard_refuses_a_target_created_meanwhile() {
        // The target is absent at the first read and created
        // by someone else before the meta PUT: the guard
        // re-read refuses with PackageMetaChanged instead of
        // overwriting the concurrent package's meta, and the
        // _link is never written.
        let source_meta =
            "<package name=\"test-pkgA\" project=\"test:factory\"><title>Test</title></package>";
        let http = FakeHttp::new()
            .with_maintenance_search_empty("test:target")
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA/_meta",
                source_meta,
            )
            .with_get_result_sequence(
                "https://api.opensuse.org/source/test:target/test-pkgA/_meta",
                &[
                    Err(ErrorKind::NotFound),
                    Ok("<package name=\"test-pkgA\" project=\"test:target\"><title>Concurrent</title></package>"),
                ],
            )
            .with_put(
                "https://api.opensuse.org/source/test:target/test-pkgA/_meta",
                "<status code=\"ok\" />",
            )
            .with_put(
                "https://api.opensuse.org/source/test:target/test-pkgA/_link",
                "<revision rev=\"1\" vrev=\"1\" srcmd5=\"abc\" />",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .link_package(
                "test:factory",
                "test-pkgA",
                "test:target",
                "test-pkgA",
                &LinkOptions::default(),
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::PackageMetaChanged);
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn link_package_guard_refuses_a_target_meta_without_project_attr() {
        // The creating guard re-read finds a target meta with
        // no `project` attribute: that is not the inherited
        // shape (an inherited meta names its own project), so
        // it fails closed as PackageMetaChanged instead of
        // PUTting over a standing unverified target.
        let source_meta =
            "<package name=\"test-pkgA\" project=\"test:factory\"><title>Test</title></package>";
        let http = FakeHttp::new()
            .with_maintenance_search_empty("test:target")
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA/_meta",
                source_meta,
            )
            .with_get_result_sequence(
                "https://api.opensuse.org/source/test:target/test-pkgA/_meta",
                &[
                    Err(ErrorKind::NotFound),
                    Ok("<package name=\"test-pkgA\"><title>Concurrent</title></package>"),
                ],
            )
            .with_put(
                "https://api.opensuse.org/source/test:target/test-pkgA/_meta",
                "<status code=\"ok\" />",
            )
            .with_put(
                "https://api.opensuse.org/source/test:target/test-pkgA/_link",
                "<revision rev=\"1\" vrev=\"1\" srcmd5=\"abc\" />",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .link_package(
                "test:factory",
                "test-pkgA",
                "test:target",
                "test-pkgA",
                &LinkOptions::default(),
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::PackageMetaChanged);
        assert!(http.put_calls().is_empty());
    }

    /// Helper run only as a subprocess by `link_package_guard_refuses_devel_project_target`: the guard
    /// reads its opt-in from the process environment, which cannot
    /// be set in-process without changing what other tests in the
    /// shared process read. Run directly it does nothing.
    #[test]
    fn link_package_guard_refuses_devel_project_target_subprocess_helper() {
        if crate::env::var("GEectl_GUARD_SUBPROCESS").as_deref() != Ok("1") {
            return;
        }
        // The package's Factory mapping names the target project
        // as its devel, so the guard refuses the write.
        let http = FakeHttp::new()
            .with_maintenance_search_empty("devel:tools").with_get(
            "https://api.opensuse.org/source/openSUSE:Factory/test-pkgA/_meta",
                "<package name=\"test-pkgA\" project=\"openSUSE:Factory\"><devel project=\"devel:tools\" package=\"test-pkgA\"/></package>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .link_package(
                "test:factory",
                "test-pkgA",
                "devel:tools",
                "test-pkgA",
                &LinkOptions::default(),
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::DevelProjectWrite);
        assert!(err.to_string().contains("link-package"));
        assert!(err.to_string().contains("--bypass-devel-guard"));
        // The guard's target lookup is the only request: the
        // refusal runs before the dry-run plan, so nothing is
        // read or written past it.
        assert_eq!(
            http.get_calls(),
            vec![("https://api.opensuse.org/search/project/id?match=maintenance%2Fmaintains%2F%40project%3D%27devel%3Atools%27".to_string(), true), (
                "https://api.opensuse.org/source/openSUSE:Factory/test-pkgA/_meta".to_string(),
                true
            )]
        );
        assert!(http.put_calls().is_empty());
    }
    #[test]
    fn link_package_guard_refuses_devel_project_target() {
        run_test_in_subprocess(
            "obs::branch::tests::link_package_guard_refuses_devel_project_target_subprocess_helper",
            &[
                ("GEECTL_GUARD_DEVEL_WRITES", "1"),
                ("GEectl_GUARD_SUBPROCESS", "1"),
            ],
        );
    }

    /// Helper run only as a subprocess by
    /// `link_package_force_without_bypass_still_refuses_devel_project_target`: the guard
    /// reads its opt-in from the process environment, which cannot
    /// be set in-process without changing what other tests in the
    /// shared process read. Run directly it does nothing.
    #[test]
    fn link_package_force_without_bypass_still_refuses_devel_project_target_subprocess_helper() {
        if crate::env::var("GEectl_GUARD_SUBPROCESS").as_deref() != Ok("1") {
            return;
        }
        // `force` is the link replacement now: with `bypass` held
        // at `Enforce` it must not open the guard.
        let http = FakeHttp::new()
            .with_maintenance_search_empty("devel:tools").with_get(
            "https://api.opensuse.org/source/openSUSE:Factory/test-pkgA/_meta",
                "<package name=\"test-pkgA\" project=\"openSUSE:Factory\"><devel project=\"devel:tools\" package=\"test-pkgA\"/></package>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .link_package(
                "test:factory",
                "test-pkgA",
                "devel:tools",
                "test-pkgA",
                &LinkOptions {
                    force: true,
                    ..LinkOptions::default()
                },
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::DevelProjectWrite);
        assert!(err.to_string().contains("link-package"));
        // The guard's target lookup is the only request: the
        // refusal runs before the dry-run plan, so nothing is
        // read or written past it.
        assert_eq!(
            http.get_calls(),
            vec![("https://api.opensuse.org/search/project/id?match=maintenance%2Fmaintains%2F%40project%3D%27devel%3Atools%27".to_string(), true), (
                "https://api.opensuse.org/source/openSUSE:Factory/test-pkgA/_meta".to_string(),
                true
            )]
        );
        assert!(http.put_calls().is_empty());
    }
    #[test]
    fn link_package_force_without_bypass_still_refuses_devel_project_target() {
        run_test_in_subprocess(
            "obs::branch::tests::link_package_force_without_bypass_still_refuses_devel_project_target_subprocess_helper",
            &[
                ("GEECTL_GUARD_DEVEL_WRITES", "1"),
                ("GEectl_GUARD_SUBPROCESS", "1"),
            ],
        );
    }

    /// Helper run only as a subprocess by
    /// `link_package_bypass_without_replace_passes_guard`: the guard
    /// reads its opt-in from the process environment, which cannot
    /// be set in-process without changing what other tests in the
    /// shared process read. Run directly it does nothing.
    #[test]
    fn link_package_bypass_without_replace_passes_guard_subprocess_helper() {
        if crate::env::var("GEectl_GUARD_SUBPROCESS").as_deref() != Ok("1") {
            return;
        }
        // The target is the package's devel project, but the
        // bypass is threaded separately from the link
        // replacement: `force` stays off, the guard passes, and
        // the link is created without replacing anything.
        let source_meta = "<package name=\"test-pkgA\" project=\"test:factory\"><title>Test</title><description>A test package</description><devel project=\"test:devel\"/><person userid=\"alice\" role=\"maintainer\"/><lock><enable/></lock></package>";
        let http = FakeHttp::new()
            .with_maintenance_search_empty("devel:tools")
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/test-pkgA/_meta",
                "<package name=\"test-pkgA\" project=\"openSUSE:Factory\"><devel project=\"devel:tools\" package=\"test-pkgA\"/></package>",
            )
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA/_meta",
                source_meta,
            )
            .with_get_error(
                "https://api.opensuse.org/source/devel:tools/test-pkgA/_meta",
                ErrorKind::NotFound,
            )
            .with_put(
                "https://api.opensuse.org/source/devel:tools/test-pkgA/_meta",
                "<status code=\"ok\" />",
            )
            .with_put(
                "https://api.opensuse.org/source/devel:tools/test-pkgA/_link",
                "<revision rev=\"1\" vrev=\"1\" srcmd5=\"abc\" />",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .link_package(
                    "test:factory",
                    "test-pkgA",
                    "devel:tools",
                    "test-pkgA",
                    &LinkOptions::default(),
                    &DryRun::new(false),
                    DevelGuardBypass::Bypass,
                )
                .is_ok()
        );
        // The meta PUT comes first (built from the source meta, with
        // the devel, person, and lock entries stripped),
        // then the _link PUT.
        let puts = http.put_calls();
        assert_eq!(puts.len(), 2);
        assert_eq!(
            puts[0].1,
            "<package name=\"test-pkgA\" project=\"devel:tools\"><title>Test</title><description>A test package</description></package>"
        );
        assert_eq!(
            puts[1].1,
            "<link project=\"test:factory\" package=\"test-pkgA\"/>"
        );
        assert!(puts[0].2 && puts[1].2);
        // Maintained-product lookup, source meta, target
        // meta, and the guard re-read of the target meta:
        // the bypass skips the devel-guard lookup, and the
        // two PUTs are the only writes.
        assert_eq!(http.get_calls().len(), 4);
    }
    #[test]
    fn link_package_bypass_without_replace_passes_guard() {
        run_test_in_subprocess(
            "obs::branch::tests::link_package_bypass_without_replace_passes_guard_subprocess_helper",
            &[
                ("GEECTL_GUARD_DEVEL_WRITES", "1"),
                ("GEectl_GUARD_SUBPROCESS", "1"),
            ],
        );
    }

    #[test]
    fn link_package_refuses_scmsync_source() {
        // A scmsync-managed source is refused in both shapes the
        // element carries the URL in: as text content, and as a url
        // attribute. Only the source meta is read: the target is
        // never touched and nothing is PUT.
        for (label, source_meta) in [
            (
                "text",
                "<package name=\"test-pkgA\" project=\"test:factory\"><title>Test</title><scmsync>https://example.com#main</scmsync></package>",
            ),
            (
                "attribute",
                "<package name=\"test-pkgA\" project=\"test:factory\"><title>Test</title><scmsync url=\"https://example.com#main\"/></package>",
            ),
            (
                "blank attribute falls back to the text",
                "<package name=\"test-pkgA\" project=\"test:factory\"><title>Test</title><scmsync url=\"\">https://example.com#main</scmsync></package>",
            ),
        ] {
            let http = FakeHttp::new()
                .with_maintenance_search_empty("test:target")
                .with_get(
                    "https://api.opensuse.org/source/test:factory/test-pkgA/_meta",
                    source_meta,
                );
            let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
            let err = client
                .link_package(
                    "test:factory",
                    "test-pkgA",
                    "test:target",
                    "test-pkgA",
                    &LinkOptions::default(),
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce,
                )
                .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidInput, "case {label}");
            assert!(
                err.to_string().contains("test:factory/test-pkgA"),
                "case {label}: {err}"
            );
            assert!(
                err.to_string().contains("https://example.com#main"),
                "case {label}: {err}"
            );
            assert_eq!(http.get_calls().len(), 2, "case {label}");
            assert!(http.put_calls().is_empty(), "case {label}");
        }
    }

    #[test]
    fn link_package_refusal_never_echoes_scmsync_userinfo() {
        let source_meta = "<package name=\"test-pkgA\" project=\"test:factory\"><title>Test</title><scmsync>https://user:s3cret-pw@example.com#main</scmsync></package>";
        let http = FakeHttp::new()
            .with_maintenance_search_empty("test:target")
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA/_meta",
                source_meta,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .link_package(
                "test:factory",
                "test-pkgA",
                "test:target",
                "test-pkgA",
                &LinkOptions::default(),
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(!err.to_string().contains("s3cret-pw"), "{err}");
        assert!(
            err.to_string().contains("https://example.com#main"),
            "{err}"
        );
    }

    #[test]
    fn link_package_reports_a_duplicate_scmsync() {
        // A duplicated <scmsync> is a malformed server response: the read error propagates instead of degrading the refusal to an empty URL.
        let source_meta = "<package name=\"test-pkgA\" project=\"test:factory\"><title>Test</title><scmsync>https://example.com#main</scmsync><scmsync>https://example.com#other</scmsync></package>";
        let http = FakeHttp::new()
            .with_maintenance_search_empty("test:target")
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA/_meta",
                source_meta,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .link_package(
                "test:factory",
                "test-pkgA",
                "test:target",
                "test-pkgA",
                &LinkOptions::default(),
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(err.to_string().contains("duplicate <scmsync>"), "{err}");
    }

    #[test]
    fn link_package_dry_run_does_not_read_scmsync_source() {
        // The refusal is live-only: the dry-run guard runs before
        // the source meta is read, like copy_package_to_instance and
        // the existing-link refusal. Even with a scmsync source
        // stubbed, the dry-run records the plan and reads nothing.
        let http = FakeHttp::new()
            .with_maintenance_search_empty("test:target").with_get(
            "https://api.opensuse.org/source/test:factory/test-pkgA/_meta",
            "<package name=\"test-pkgA\" project=\"test:factory\"><title>Test</title><scmsync>https://example.com#main</scmsync></package>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry_run = DryRun::new(true);
        assert!(
            client
                .link_package(
                    "test:factory",
                    "test-pkgA",
                    "test:target",
                    "test-pkgA",
                    &LinkOptions::default(),
                    &dry_run,
                    DevelGuardBypass::Enforce,
                )
                .is_ok()
        );
        assert_eq!(
            dry_run.plan(),
            vec![
                "[dry-run] would: link package test:factory/test-pkgA to test:target/test-pkgA"
                    .to_string()
            ]
        );
        // Only the maintained-product guard lookup reads.
        assert_eq!(http.get_calls().len(), 1);
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn link_package_existing_target_meta_is_edited() {
        let source_meta = "<package name=\"test-pkgA\" project=\"test:factory\"><title>Test</title><description>A test package</description></package>";
        let target_meta = "<package name=\"test-pkgA\" project=\"test:target\"><title>Target</title><description>Old</description><scmsync url=\"https://example.com#main\"/></package>";
        let http = FakeHttp::new()
            .with_maintenance_search_empty("test:target")
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA/_meta",
                source_meta,
            )
            .with_get(
                "https://api.opensuse.org/source/test:target/test-pkgA/_meta",
                target_meta,
            )
            .with_get_error(
                "https://api.opensuse.org/source/test:target/test-pkgA/_link",
                ErrorKind::NotFound,
            )
            .with_put(
                "https://api.opensuse.org/source/test:target/test-pkgA/_meta",
                "<status code=\"ok\" />",
            )
            .with_put(
                "https://api.opensuse.org/source/test:target/test-pkgA/_link",
                "<revision rev=\"1\" vrev=\"1\" srcmd5=\"abc\" />",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let options = LinkOptions {
            disable_build: true,
            ..LinkOptions::default()
        };
        assert!(
            client
                .link_package(
                    "test:factory",
                    "test-pkgA",
                    "test:target",
                    "test-pkgA",
                    &options,
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce,
                )
                .is_ok()
        );
        let puts = http.put_calls();
        assert_eq!(puts.len(), 2);
        // The target keeps its own scmsync and the build disable is
        // added; the target's own title and description survive.
        assert_eq!(
            puts[0].1,
            "<package name=\"test-pkgA\" project=\"test:target\"><title>Target</title><description>Old</description><scmsync url=\"https://example.com#main\"/><build><disable/></build></package>"
        );
    }

    #[test]
    fn link_package_disable_publish_adds_publish_disable() {
        let source_meta = "<package name=\"test-pkgA\" project=\"test:factory\"><title>Test</title><description>A test package</description></package>";
        let http = FakeHttp::new()
            .with_maintenance_search_empty("test:target")
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA/_meta",
                source_meta,
            )
            .with_get_error(
                "https://api.opensuse.org/source/test:target/test-pkgA/_meta",
                ErrorKind::NotFound,
            )
            .with_put(
                "https://api.opensuse.org/source/test:target/test-pkgA/_meta",
                "<status code=\"ok\" />",
            )
            .with_put(
                "https://api.opensuse.org/source/test:target/test-pkgA/_link",
                "<revision rev=\"1\" vrev=\"1\" srcmd5=\"abc\" />",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let options = LinkOptions {
            disable_publish: true,
            ..LinkOptions::default()
        };
        assert!(
            client
                .link_package(
                    "test:factory",
                    "test-pkgA",
                    "test:target",
                    "test-pkgA",
                    &options,
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce,
                )
                .is_ok()
        );
        assert!(
            http.put_calls()[0]
                .1
                .contains("<publish><disable/></publish>")
        );
    }

    #[test]
    fn link_package_refuses_existing_link_without_force() {
        let source_meta = "<package name=\"test-pkgA\" project=\"test:factory\"><title>Test</title><description>A test package</description></package>";
        let target_meta = "<package name=\"test-pkgA\" project=\"test:target\"><title>Target</title><description>Old</description></package>";
        let http = FakeHttp::new()
            .with_maintenance_search_empty("test:target")
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA/_meta",
                source_meta,
            )
            .with_get(
                "https://api.opensuse.org/source/test:target/test-pkgA/_meta",
                target_meta,
            )
            .with_get(
                "https://api.opensuse.org/source/test:target/test-pkgA/_link",
                "<link project=\"test:factory\" package=\"test-pkgA\"/>",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .link_package(
                "test:factory",
                "test-pkgA",
                "test:target",
                "test-pkgA",
                &LinkOptions::default(),
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        // The refusal happens before anything is written: no PUT at
        // all, not even the meta.
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn link_package_gone_target_meta_is_an_error_not_a_create() {
        // A 410 target meta is gone for good, not "no target
        // package yet": building a meta from the source and PUTting
        // it would overwrite the gone target, like the cross-instance
        // copy target the typed-status fix already covers.
        let source_meta = "<package name=\"test-pkgA\" project=\"test:factory\"><title>Test</title><description>A test package</description></package>";
        let http = FakeHttp::new()
            .with_maintenance_search_empty("test:target")
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA/_meta",
                source_meta,
            )
            .with_get_error_status(
                "https://api.opensuse.org/source/test:target/test-pkgA/_meta",
                ErrorKind::NotFound,
                410,
            )
            .with_put(
                "https://api.opensuse.org/source/test:target/test-pkgA/_meta",
                "<status code=\"ok\" />",
            )
            .with_put(
                "https://api.opensuse.org/source/test:target/test-pkgA/_link",
                "<revision rev=\"1\" vrev=\"1\" srcmd5=\"abc\" />",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .link_package(
                "test:factory",
                "test-pkgA",
                "test:target",
                "test-pkgA",
                &LinkOptions::default(),
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.status(), Some(410));
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn link_package_gone_existing_link_is_an_error_without_force() {
        // The target exists but its _link read answers 410: gone is
        // not "no link", so the link must not be written over it
        // without force.
        let source_meta = "<package name=\"test-pkgA\" project=\"test:factory\"><title>Test</title><description>A test package</description></package>";
        let target_meta = "<package name=\"test-pkgA\" project=\"test:target\"><title>Target</title><description>Old</description></package>";
        let http = FakeHttp::new()
            .with_maintenance_search_empty("test:target")
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA/_meta",
                source_meta,
            )
            .with_get(
                "https://api.opensuse.org/source/test:target/test-pkgA/_meta",
                target_meta,
            )
            .with_get_error_status(
                "https://api.opensuse.org/source/test:target/test-pkgA/_link",
                ErrorKind::NotFound,
                410,
            )
            .with_put(
                "https://api.opensuse.org/source/test:target/test-pkgA/_link",
                "<revision rev=\"1\" vrev=\"1\" srcmd5=\"abc\" />",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .link_package(
                "test:factory",
                "test-pkgA",
                "test:target",
                "test-pkgA",
                &LinkOptions::default(),
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.status(), Some(410));
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn link_package_force_overwrites_existing_link() {
        let source_meta = "<package name=\"test-pkgA\" project=\"test:factory\"><title>Test</title><description>A test package</description></package>";
        let target_meta = "<package name=\"test-pkgA\" project=\"test:target\"><title>Target</title><description>Old</description></package>";
        let http = FakeHttp::new()
            .with_maintenance_search_empty("test:target")
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA/_meta",
                source_meta,
            )
            .with_get(
                "https://api.opensuse.org/source/test:target/test-pkgA/_meta",
                target_meta,
            )
            .with_get(
                "https://api.opensuse.org/source/test:target/test-pkgA/_link",
                "<link project=\"test:factory\" package=\"test-pkgA\"/>",
            )
            .with_put(
                "https://api.opensuse.org/source/test:target/test-pkgA/_link",
                "<revision rev=\"2\" vrev=\"1\" srcmd5=\"def\" />",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let options = LinkOptions {
            force: true,
            ..LinkOptions::default()
        };
        assert!(
            client
                .link_package(
                    "test:factory",
                    "test-pkgA",
                    "test:target",
                    "test-pkgA",
                    &options,
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce,
                )
                .is_ok()
        );
        // No meta PUT (nothing changed there); the _link PUT happened.
        assert_eq!(http.put_calls().len(), 1);
        assert_eq!(
            http.put_calls()[0].0,
            "https://api.opensuse.org/source/test:target/test-pkgA/_link"
        );
    }

    #[test]
    fn link_package_same_project_omits_project_attr() {
        let source_meta = "<package name=\"test-pkgA\" project=\"test:factory\"><title>Test</title><description>A test package</description></package>";
        let http = FakeHttp::new()
            .with_maintenance_search_empty("test:factory")
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA/_meta",
                source_meta,
            )
            .with_get_error(
                "https://api.opensuse.org/source/test:factory/test-pkgB/_meta",
                ErrorKind::NotFound,
            )
            .with_put(
                "https://api.opensuse.org/source/test:factory/test-pkgB/_meta",
                "<status code=\"ok\" />",
            )
            .with_put(
                "https://api.opensuse.org/source/test:factory/test-pkgB/_link",
                "<revision rev=\"1\" vrev=\"1\" srcmd5=\"abc\" />",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .link_package(
                    "test:factory",
                    "test-pkgA",
                    "test:factory",
                    "test-pkgB",
                    &LinkOptions::default(),
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce,
                )
                .is_ok()
        );
        assert_eq!(http.put_calls()[1].1, "<link package=\"test-pkgA\"/>");
    }

    #[test]
    fn link_package_project_link_shadowing_builds_from_source() {
        // The target meta names another project: the package only
        // exists through a project link, so the meta is built from
        // the source (not from the shadow) and no _link check runs.
        let source_meta = "<package name=\"test-pkgA\" project=\"test:factory\"><title>Test</title><description>A test package</description></package>";
        let shadow_meta = "<package name=\"test-pkgA\" project=\"test:factory\"><title>Shadow</title><description>Shadowed</description></package>";
        let http = FakeHttp::new()
            .with_maintenance_search_empty("test:target")
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA/_meta",
                source_meta,
            )
            .with_get(
                "https://api.opensuse.org/source/test:target/test-pkgA/_meta",
                shadow_meta,
            )
            .with_put(
                "https://api.opensuse.org/source/test:target/test-pkgA/_meta",
                "<status code=\"ok\" />",
            )
            .with_put(
                "https://api.opensuse.org/source/test:target/test-pkgA/_link",
                "<revision rev=\"1\" vrev=\"1\" srcmd5=\"abc\" />",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .link_package(
                    "test:factory",
                    "test-pkgA",
                    "test:target",
                    "test-pkgA",
                    &LinkOptions::default(),
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce,
                )
                .is_ok()
        );
        // The maintained-product lookup, the two meta GETs,
        // and the guard re-read of the target meta: no _link
        // existence check for a shadowed package.
        assert_eq!(http.get_calls().len(), 4);
        assert_eq!(
            http.put_calls()[0].1,
            "<package name=\"test-pkgA\" project=\"test:target\"><title>Test</title><description>A test package</description></package>"
        );
    }

    #[test]
    fn link_package_no_change_to_existing_meta_skips_put() {
        let source_meta = "<package name=\"test-pkgA\" project=\"test:factory\"><title>Test</title><description>A test package</description></package>";
        let target_meta = "<package name=\"test-pkgA\" project=\"test:target\"><title>Test</title><description>A test package</description></package>";
        let http = FakeHttp::new()
            .with_maintenance_search_empty("test:target")
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA/_meta",
                source_meta,
            )
            .with_get(
                "https://api.opensuse.org/source/test:target/test-pkgA/_meta",
                target_meta,
            )
            .with_get_error(
                "https://api.opensuse.org/source/test:target/test-pkgA/_link",
                ErrorKind::NotFound,
            )
            .with_put(
                "https://api.opensuse.org/source/test:target/test-pkgA/_link",
                "<revision rev=\"1\" vrev=\"1\" srcmd5=\"abc\" />",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .link_package(
                    "test:factory",
                    "test-pkgA",
                    "test:target",
                    "test-pkgA",
                    &LinkOptions::default(),
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce,
                )
                .is_ok()
        );
        // Only the _link PUT: the meta needed no change.
        assert_eq!(http.put_calls().len(), 1);
        assert_eq!(
            http.put_calls()[0].0,
            "https://api.opensuse.org/source/test:target/test-pkgA/_link"
        );
    }

    #[test]
    fn link_package_no_change_with_prolog_skips_meta_put() {
        // The fetched target meta may carry an XML prolog, which the
        // rendered document never does: a string comparison would
        // read a change where there is none. The no-change check
        // compares parsed documents, so only the _link is PUT.
        let source_meta = "<package name=\"test-pkgA\" project=\"test:factory\"><title>Test</title><description>A test package</description></package>";
        let target_meta = "<?xml version=\"1.0\"?><package name=\"test-pkgA\" project=\"test:target\"><title>Test</title><description>A test package</description></package>";
        let http = FakeHttp::new()
            .with_maintenance_search_empty("test:target")
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA/_meta",
                source_meta,
            )
            .with_get(
                "https://api.opensuse.org/source/test:target/test-pkgA/_meta",
                target_meta,
            )
            .with_get_error(
                "https://api.opensuse.org/source/test:target/test-pkgA/_link",
                ErrorKind::NotFound,
            )
            .with_put(
                "https://api.opensuse.org/source/test:target/test-pkgA/_link",
                "<revision rev=\"1\" vrev=\"1\" srcmd5=\"abc\" />",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .link_package(
                    "test:factory",
                    "test-pkgA",
                    "test:target",
                    "test-pkgA",
                    &LinkOptions::default(),
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce,
                )
                .is_ok()
        );
        // Only the _link PUT: the meta needed no change.
        assert_eq!(http.put_calls().len(), 1);
        assert_eq!(
            http.put_calls()[0].0,
            "https://api.opensuse.org/source/test:target/test-pkgA/_link"
        );
    }

    #[test]
    fn link_package_missing_source_is_not_found() {
        let http = FakeHttp::new()
            .with_maintenance_search_empty("test:target")
            .with_get_error(
                "https://api.opensuse.org/source/test:factory/test-pkgA/_meta",
                ErrorKind::NotFound,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .link_package(
                "test:factory",
                "test-pkgA",
                "test:target",
                "test-pkgA",
                &LinkOptions::default(),
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn link_package_without_credentials_fails_closed() {
        // No unauthenticated client exists: the construction
        // itself refuses with MissingCredentials before any
        // backend is contacted.
        let http = FakeHttp::new();
        let err = ObsClient::with_credentials(&http, Credentials::None)
            .err()
            .expect("a credential-less client must refuse");
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        assert!(http.get_calls().is_empty());
        assert!(http.post_calls().is_empty());
        assert!(http.put_calls().is_empty());
        assert!(http.delete_calls().is_empty());
    }

    #[test]
    fn link_package_rejects_invalid_names_without_http() {
        let http = FakeHttp::new().with_maintenance_search_empty("test:target");
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .link_package(
                    "test/factory",
                    "test-pkgA",
                    "test:target",
                    "test-pkgA",
                    &LinkOptions::default(),
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce,
                )
                .is_err()
        );
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn link_package_dry_run_records_plan_and_links_nothing() {
        let http = FakeHttp::new().with_maintenance_search_empty("test:target");
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry_run = DryRun::new(true);
        assert!(
            client
                .link_package(
                    "test:factory",
                    "test-pkgA",
                    "test:target",
                    "test-pkgA",
                    &LinkOptions::default(),
                    &dry_run,
                    DevelGuardBypass::Enforce,
                )
                .is_ok()
        );
        assert_eq!(
            dry_run.plan(),
            vec![
                "[dry-run] would: link package test:factory/test-pkgA to test:target/test-pkgA"
                    .to_string()
            ]
        );
        // Only the maintained-product guard lookup reads.
        assert_eq!(http.get_calls().len(), 1);
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn link_package_dry_run_names_revision_vrev_and_cicount() {
        let http = FakeHttp::new().with_maintenance_search_empty("test:target");
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry_run = DryRun::new(true);
        let options = LinkOptions {
            revision: Some("abc123".to_string()),
            vrev: Some("2".to_string()),
            cicount: Some("3".to_string()),
            ..LinkOptions::default()
        };
        assert!(
            client
                .link_package(
                    "test:factory",
                    "test-pkgA",
                    "test:target",
                    "test-pkgA",
                    &options,
                    &dry_run,
                    DevelGuardBypass::Enforce,
                )
                .is_ok()
        );
        assert_eq!(
            dry_run.plan(),
            vec![
                "[dry-run] would: link package test:factory/test-pkgA to test:target/test-pkgA (revision abc123, vrev 2, cicount 3)"
                    .to_string()
            ]
        );
        // Only the maintained-product guard lookup reads.
        assert_eq!(http.get_calls().len(), 1);
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn link_package_with_revision_and_vrev_and_cicount() {
        let source_meta = "<package name=\"test-pkgA\" project=\"test:factory\"><title>Test</title><description>A test package</description></package>";
        let http = FakeHttp::new()
            .with_maintenance_search_empty("test:target")
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA/_meta",
                source_meta,
            )
            .with_get_error(
                "https://api.opensuse.org/source/test:target/test-pkgA/_meta",
                ErrorKind::NotFound,
            )
            .with_put(
                "https://api.opensuse.org/source/test:target/test-pkgA/_meta",
                "<status code=\"ok\" />",
            )
            .with_put(
                "https://api.opensuse.org/source/test:target/test-pkgA/_link",
                "<revision rev=\"1\" vrev=\"1\" srcmd5=\"abc\" />",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let options = LinkOptions {
            revision: Some("abc123".to_string()),
            vrev: Some("2".to_string()),
            cicount: Some("3".to_string()),
            missing_target: true,
            ..LinkOptions::default()
        };
        assert!(
            client
                .link_package(
                    "test:factory",
                    "test-pkgA",
                    "test:target",
                    "test-pkgA",
                    &options,
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce,
                )
                .is_ok()
        );
        assert_eq!(
            http.put_calls()[1].1,
            "<link project=\"test:factory\" package=\"test-pkgA\" rev=\"abc123\" vrev=\"2\" cicount=\"3\" missingok=\"1\"/>"
        );
    }

    #[test]
    fn repair_link_repairs_broken_link_at_base() {
        let broken = "<directory name=\"test:factory/test-pkgA\" rev=\"2\" vrev=\"2\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"><entry name=\"_link\" md5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" size=\"120\" mtime=\"1700000000\"/><entry name=\"bad.patch\" md5=\"cccccccccccccccccccccccccccccccc\" size=\"40\" mtime=\"1700000001\"/><linkinfo project=\"test:factory\" package=\"test-pkgA\" srcmd5=\"dddddddddddddddddddddddddddddddd\" baserev=\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\" xsrcmd5=\"ffffffffffffffffffffffffffffffff\" error=\"patch bad.patch failed to apply\"/></directory>";
        let base_ok = "<directory name=\"test:factory/test-pkgA\" rev=\"2\" vrev=\"2\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"><entry name=\"_link\" md5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" size=\"120\" mtime=\"1700000000\"/><linkinfo project=\"test:factory\" package=\"test-pkgA\" srcmd5=\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\" baserev=\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\" xsrcmd5=\"11111111111111111111111111111111\"/></directory>";
        let link = "<link project=\"test:factory\" package=\"test-pkgA\" baserev=\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\"><patches><apply name=\"bad.patch\"/></patches></link>";
        let http = FakeHttp::new()
            .with_maintenance_search_empty("test:factory")
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA?rev=latest",
                broken,
            )
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA?rev=latest&linkrev=base",
                base_ok,
            )
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA/_link",
                link,
            )
            .with_put(
                "https://api.opensuse.org/source/test:factory/test-pkgA/_link",
                "<revision rev=\"3\" vrev=\"1\" srcmd5=\"22222222222222222222222222222222\" />",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .repair_link(
                    "test:factory",
                    "test-pkgA",
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce
                )
                .is_ok()
        );
        // The patches are stripped; the existing baserev stands.
        let puts = http.put_calls();
        assert_eq!(puts.len(), 1);
        assert_eq!(
            puts[0].1,
            "<link project=\"test:factory\" package=\"test-pkgA\" baserev=\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\"></link>"
        );
    }

    #[test]
    fn repair_link_repairs_via_lastworking_without_baserev() {
        let broken = "<directory name=\"test:factory/test-pkgA\" rev=\"2\" vrev=\"2\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"><entry name=\"_link\" md5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" size=\"120\" mtime=\"1700000000\"/><linkinfo project=\"test:factory\" package=\"test-pkgA\" srcmd5=\"dddddddddddddddddddddddddddddddd\" xsrcmd5=\"ffffffffffffffffffffffffffffffff\" error=\"patch bad.patch failed to apply\"/></directory>";
        let lastworking = "<directory name=\"test:factory/test-pkgA\" rev=\"2\" vrev=\"2\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"><entry name=\"_link\" md5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" size=\"120\" mtime=\"1700000000\"/><linkinfo project=\"test:factory\" package=\"test-pkgA\" srcmd5=\"dddddddddddddddddddddddddddddddd\" xsrcmd5=\"ffffffffffffffffffffffffffffffff\" error=\"patch bad.patch failed to apply\" lastworking=\"33333333333333333333333333333333\"/></directory>";
        let working = "<directory name=\"test:factory/test-pkgA\" rev=\"1\" vrev=\"1\" srcmd5=\"33333333333333333333333333333333\"><entry name=\"_link\" md5=\"44444444444444444444444444444444\" size=\"100\" mtime=\"1700000000\"/><linkinfo project=\"test:factory\" package=\"test-pkgA\" srcmd5=\"55555555555555555555555555555555\" xsrcmd5=\"33333333333333333333333333333333\"/></directory>";
        let link = "<link project=\"test:factory\" package=\"test-pkgA\"><patches><apply name=\"bad.patch\"/></patches></link>";
        let http = FakeHttp::new()
            .with_maintenance_search_empty("test:factory")
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA?rev=latest",
                broken,
            )
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA?lastworking=1",
                lastworking,
            )
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA?rev=33333333333333333333333333333333",
                working,
            )
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA/_link",
                link,
            )
            .with_put(
                "https://api.opensuse.org/source/test:factory/test-pkgA/_link",
                "<revision rev=\"3\" vrev=\"1\" srcmd5=\"22222222222222222222222222222222\" />",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .repair_link(
                    "test:factory",
                    "test-pkgA",
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce
                )
                .is_ok()
        );
        // The repaired link is pinned at the target revision the
        // last working expansion resolved to.
        assert_eq!(
            http.put_calls()[0].1,
            "<link project=\"test:factory\" package=\"test-pkgA\" baserev=\"55555555555555555555555555555555\"></link>"
        );
    }

    #[test]
    fn resolve_link_rev_rejects_garbage_expanded_srcmd5() {
        // A garbage expanded srcmd5 must never become the link's
        // rev: the directory read fails closed instead.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/test:factory/test-pkgA?expand=1&rev=latest",
            "<directory name=\"test:factory/test-pkgA\" rev=\"2\" vrev=\"1\" srcmd5=\"abc\" />",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .resolve_link_rev("test:factory", "test-pkgA", None, true)
                .is_err()
        );
    }

    #[test]
    fn resolve_link_rev_rejects_an_unresolved_expanded_directory() {
        // An expanded directory carrying a link error or a
        // residual `_link` entry is not an expanded revision to
        // pin, whatever srcmd5 it reports.
        for body in [
            "<directory name=\"test:factory/test-pkgA\" rev=\"2\" vrev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"><linkinfo project=\"test:factory\" package=\"test-pkgA\" error=\"expansion failed\" /><entry name=\"foo.spec\" /></directory>",
            "<directory name=\"test:factory/test-pkgA\" rev=\"2\" vrev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"><entry name=\"_link\" /><entry name=\"foo.spec\" /></directory>",
        ] {
            let http = FakeHttp::new().with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA?expand=1&rev=latest",
                body,
            );
            let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
            let err = client
                .resolve_link_rev("test:factory", "test-pkgA", None, true)
                .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::ServerError, "{body}");
        }
    }

    #[test]
    fn repair_link_repairs_via_previous_revision_without_lastworking() {
        let broken = "<directory name=\"test:factory/test-pkgA\" rev=\"2\" vrev=\"2\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"><entry name=\"_link\" md5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" size=\"120\" mtime=\"1700000000\"/><linkinfo project=\"test:factory\" package=\"test-pkgA\" srcmd5=\"dddddddddddddddddddddddddddddddd\" xsrcmd5=\"ffffffffffffffffffffffffffffffff\" error=\"patch bad.patch failed to apply\"/></directory>";
        let prior = "<directory name=\"test:factory/test-pkgA\" rev=\"1\" vrev=\"1\" srcmd5=\"33333333333333333333333333333333\"><entry name=\"_link\" md5=\"44444444444444444444444444444444\" size=\"100\" mtime=\"1700000000\"/><linkinfo project=\"test:factory\" package=\"test-pkgA\" srcmd5=\"55555555555555555555555555555555\" xsrcmd5=\"33333333333333333333333333333333\"/></directory>";
        let link = "<link project=\"test:factory\" package=\"test-pkgA\"><patches><apply name=\"bad.patch\"/></patches></link>";
        let http = FakeHttp::new()
            .with_maintenance_search_empty("test:factory")
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA?rev=latest",
                broken,
            )
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA?lastworking=1",
                broken,
            )
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA?rev=1",
                prior,
            )
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA/_link",
                link,
            )
            .with_put(
                "https://api.opensuse.org/source/test:factory/test-pkgA/_link",
                "<revision rev=\"3\" vrev=\"1\" srcmd5=\"22222222222222222222222222222222\" />",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .repair_link(
                    "test:factory",
                    "test-pkgA",
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce
                )
                .is_ok()
        );
        // No last-working revision is recorded (the breakage came
        // from the link itself), so the pin comes from the link's
        // previous revision, which still expands.
        assert_eq!(
            http.put_calls()[0].1,
            "<link project=\"test:factory\" package=\"test-pkgA\" baserev=\"55555555555555555555555555555555\"></link>"
        );
    }

    #[test]
    fn repair_link_broken_base_falls_back_to_lastworking() {
        let broken = "<directory name=\"test:factory/test-pkgA\" rev=\"2\" vrev=\"2\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"><entry name=\"_link\" md5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" size=\"120\" mtime=\"1700000000\"/><linkinfo project=\"test:factory\" package=\"test-pkgA\" srcmd5=\"dddddddddddddddddddddddddddddddd\" baserev=\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\" xsrcmd5=\"ffffffffffffffffffffffffffffffff\" error=\"patch bad.patch failed to apply\"/></directory>";
        let base_broken = "<directory name=\"test:factory/test-pkgA\" rev=\"2\" vrev=\"2\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"><entry name=\"_link\" md5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" size=\"120\" mtime=\"1700000000\"/><linkinfo project=\"test:factory\" package=\"test-pkgA\" srcmd5=\"dddddddddddddddddddddddddddddddd\" baserev=\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\" error=\"patch bad.patch failed to apply\"/></directory>";
        let lastworking = "<directory name=\"test:factory/test-pkgA\" rev=\"2\" vrev=\"2\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"><entry name=\"_link\" md5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" size=\"120\" mtime=\"1700000000\"/><linkinfo project=\"test:factory\" package=\"test-pkgA\" srcmd5=\"dddddddddddddddddddddddddddddddd\" error=\"patch bad.patch failed to apply\" lastworking=\"33333333333333333333333333333333\"/></directory>";
        let working = "<directory name=\"test:factory/test-pkgA\" rev=\"1\" vrev=\"1\" srcmd5=\"33333333333333333333333333333333\"><entry name=\"_link\" md5=\"44444444444444444444444444444444\" size=\"100\" mtime=\"1700000000\"/><linkinfo project=\"test:factory\" package=\"test-pkgA\" srcmd5=\"55555555555555555555555555555555\" xsrcmd5=\"33333333333333333333333333333333\"/></directory>";
        let link = "<link project=\"test:factory\" package=\"test-pkgA\" baserev=\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\"><patches><apply name=\"bad.patch\"/></patches></link>";
        let http = FakeHttp::new()
            .with_maintenance_search_empty("test:factory")
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA?rev=latest",
                broken,
            )
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA?rev=latest&linkrev=base",
                base_broken,
            )
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA?lastworking=1",
                lastworking,
            )
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA?rev=33333333333333333333333333333333",
                working,
            )
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA/_link",
                link,
            )
            .with_put(
                "https://api.opensuse.org/source/test:factory/test-pkgA/_link",
                "<revision rev=\"3\" vrev=\"1\" srcmd5=\"22222222222222222222222222222222\" />",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .repair_link(
                    "test:factory",
                    "test-pkgA",
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce
                )
                .is_ok()
        );
        // The base was broken too, so the pin comes from the last
        // working expansion, replacing the old baserev.
        assert_eq!(
            http.put_calls()[0].1,
            "<link project=\"test:factory\" package=\"test-pkgA\" baserev=\"55555555555555555555555555555555\"></link>"
        );
    }

    /// Helper run only as a subprocess by `repair_link_guard_refuses_devel_project_target`: the guard
    /// reads its opt-in from the process environment, which cannot
    /// be set in-process without changing what other tests in the
    /// shared process read. Run directly it does nothing.
    #[test]
    fn repair_link_guard_refuses_devel_project_target_subprocess_helper() {
        if crate::env::var("GEectl_GUARD_SUBPROCESS").as_deref() != Ok("1") {
            return;
        }
        // The package's Factory mapping names the target project
        // as its devel, so the guard refuses the write.
        let http = FakeHttp::new()
            .with_maintenance_search_empty("devel:tools").with_get(
            "https://api.opensuse.org/source/openSUSE:Factory/test-pkgA/_meta",
                "<package name=\"test-pkgA\" project=\"openSUSE:Factory\"><devel project=\"devel:tools\" package=\"test-pkgA\"/></package>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .repair_link(
                "devel:tools",
                "test-pkgA",
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::DevelProjectWrite);
        assert!(err.to_string().contains("repair-link"));
        // The guard's target lookup is the only request: the
        // refusal runs before the dry-run plan, so nothing is
        // read or written past it.
        assert_eq!(
            http.get_calls(),
            vec![("https://api.opensuse.org/search/project/id?match=maintenance%2Fmaintains%2F%40project%3D%27devel%3Atools%27".to_string(), true), (
                "https://api.opensuse.org/source/openSUSE:Factory/test-pkgA/_meta".to_string(),
                true
            )]
        );
        assert!(http.put_calls().is_empty());
    }
    #[test]
    fn repair_link_guard_refuses_devel_project_target() {
        run_test_in_subprocess(
            "obs::branch::tests::repair_link_guard_refuses_devel_project_target_subprocess_helper",
            &[
                ("GEECTL_GUARD_DEVEL_WRITES", "1"),
                ("GEectl_GUARD_SUBPROCESS", "1"),
            ],
        );
    }

    #[test]
    fn repair_link_not_a_link_is_refused() {
        let directory = "<directory name=\"test:factory/test-pkgA\" rev=\"1\" vrev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"><entry name=\"test-pkgA.spec\" md5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" size=\"100\" mtime=\"1700000000\"/></directory>";
        let http = FakeHttp::new()
            .with_maintenance_search_empty("test:factory")
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA?rev=latest",
                directory,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .repair_link(
                "test:factory",
                "test-pkgA",
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn repair_link_unbroken_link_is_refused() {
        let directory = "<directory name=\"test:factory/test-pkgA\" rev=\"1\" vrev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"><entry name=\"_link\" md5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" size=\"100\" mtime=\"1700000000\"/><linkinfo project=\"test:factory\" package=\"test-pkgA\" srcmd5=\"dddddddddddddddddddddddddddddddd\" xsrcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"/></directory>";
        let http = FakeHttp::new()
            .with_maintenance_search_empty("test:factory")
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA?rev=latest",
                directory,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .repair_link(
                "test:factory",
                "test-pkgA",
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn repair_link_without_patches_is_not_a_patch_failure() {
        let broken = "<directory name=\"test:factory/test-pkgA\" rev=\"2\" vrev=\"2\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"><entry name=\"_link\" md5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" size=\"120\" mtime=\"1700000000\"/><linkinfo project=\"test:factory\" package=\"test-pkgA\" srcmd5=\"dddddddddddddddddddddddddddddddd\" baserev=\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\" error=\"linked package does not exist\"/></directory>";
        let base_ok = "<directory name=\"test:factory/test-pkgA\" rev=\"2\" vrev=\"2\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"><entry name=\"_link\" md5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" size=\"120\" mtime=\"1700000000\"/><linkinfo project=\"test:factory\" package=\"test-pkgA\" srcmd5=\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\" baserev=\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\" xsrcmd5=\"11111111111111111111111111111111\"/></directory>";
        let link = "<link project=\"test:factory\" package=\"test-pkgA\" baserev=\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\"/>";
        let http = FakeHttp::new()
            .with_maintenance_search_empty("test:factory")
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA?rev=latest",
                broken,
            )
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA?rev=latest&linkrev=base",
                base_ok,
            )
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA/_link",
                link,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .repair_link(
                "test:factory",
                "test-pkgA",
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn repair_link_never_worked_is_refused() {
        let broken = "<directory name=\"test:factory/test-pkgA\" rev=\"1\" vrev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"><entry name=\"_link\" md5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" size=\"120\" mtime=\"1700000000\"/><linkinfo project=\"test:factory\" package=\"test-pkgA\" srcmd5=\"dddddddddddddddddddddddddddddddd\" error=\"patch bad.patch failed to apply\"/></directory>";
        let lastworking = "<directory name=\"test:factory/test-pkgA\" rev=\"1\" vrev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"><entry name=\"_link\" md5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" size=\"120\" mtime=\"1700000000\"/><linkinfo project=\"test:factory\" package=\"test-pkgA\" srcmd5=\"dddddddddddddddddddddddddddddddd\" error=\"patch bad.patch failed to apply\"/></directory>";
        let http = FakeHttp::new()
            .with_maintenance_search_empty("test:factory")
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA?rev=latest",
                broken,
            )
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA?lastworking=1",
                lastworking,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .repair_link(
                "test:factory",
                "test-pkgA",
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn repair_link_working_revision_broken_is_error() {
        let broken = "<directory name=\"test:factory/test-pkgA\" rev=\"2\" vrev=\"2\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"><entry name=\"_link\" md5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" size=\"120\" mtime=\"1700000000\"/><linkinfo project=\"test:factory\" package=\"test-pkgA\" srcmd5=\"dddddddddddddddddddddddddddddddd\" error=\"patch bad.patch failed to apply\"/></directory>";
        let lastworking = "<directory name=\"test:factory/test-pkgA\" rev=\"2\" vrev=\"2\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"><entry name=\"_link\" md5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" size=\"120\" mtime=\"1700000000\"/><linkinfo project=\"test:factory\" package=\"test-pkgA\" srcmd5=\"dddddddddddddddddddddddddddddddd\" error=\"patch bad.patch failed to apply\" lastworking=\"33333333333333333333333333333333\"/></directory>";
        let working_broken = "<directory name=\"test:factory/test-pkgA\" rev=\"1\" vrev=\"1\" srcmd5=\"33333333333333333333333333333333\"><entry name=\"_link\" md5=\"44444444444444444444444444444444\" size=\"100\" mtime=\"1700000000\"/><linkinfo project=\"test:factory\" package=\"test-pkgA\" srcmd5=\"55555555555555555555555555555555\" error=\"patch bad.patch failed to apply\"/></directory>";
        let http = FakeHttp::new()
            .with_maintenance_search_empty("test:factory")
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA?rev=latest",
                broken,
            )
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA?lastworking=1",
                lastworking,
            )
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA?rev=33333333333333333333333333333333",
                working_broken,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .repair_link(
                "test:factory",
                "test-pkgA",
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn repair_link_topadd_before_apply_survives() {
        let broken = "<directory name=\"test:factory/test-pkgA\" rev=\"2\" vrev=\"2\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"><entry name=\"_link\" md5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" size=\"120\" mtime=\"1700000000\"/><linkinfo project=\"test:factory\" package=\"test-pkgA\" srcmd5=\"dddddddddddddddddddddddddddddddd\" baserev=\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\" error=\"patch bad.patch failed to apply\"/></directory>";
        let base_ok = "<directory name=\"test:factory/test-pkgA\" rev=\"2\" vrev=\"2\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"><entry name=\"_link\" md5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" size=\"120\" mtime=\"1700000000\"/><linkinfo project=\"test:factory\" package=\"test-pkgA\" srcmd5=\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\" baserev=\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\" xsrcmd5=\"11111111111111111111111111111111\"/></directory>";
        let link = "<link project=\"test:factory\" package=\"test-pkgA\" baserev=\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\"><patches><topadd name=\"top.patch\"/><apply name=\"bad.patch\"/><delete name=\"gone\"/></patches></link>";
        let http = FakeHttp::new()
            .with_maintenance_search_empty("test:factory")
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA?rev=latest",
                broken,
            )
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA?rev=latest&linkrev=base",
                base_ok,
            )
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA/_link",
                link,
            )
            .with_put(
                "https://api.opensuse.org/source/test:factory/test-pkgA/_link",
                "<revision rev=\"3\" vrev=\"1\" srcmd5=\"22222222222222222222222222222222\" />",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .repair_link(
                    "test:factory",
                    "test-pkgA",
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce
                )
                .is_ok()
        );
        assert_eq!(
            http.put_calls()[0].1,
            "<link project=\"test:factory\" package=\"test-pkgA\" baserev=\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\"><patches><topadd name=\"top.patch\"/></patches></link>"
        );
    }

    #[test]
    fn repair_link_dry_run_records_plan_and_repairs_nothing() {
        let http = FakeHttp::new().with_maintenance_search_empty("test:factory");
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry_run = DryRun::new(true);
        assert!(
            client
                .repair_link(
                    "test:factory",
                    "test-pkgA",
                    &dry_run,
                    DevelGuardBypass::Enforce
                )
                .is_ok()
        );
        assert_eq!(
            dry_run.plan(),
            vec!["[dry-run] would: repair link test:factory/test-pkgA".to_string()]
        );
        // Only the maintained-product guard lookup reads.
        assert_eq!(http.get_calls().len(), 1);
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn repair_link_without_credentials_fails_closed() {
        // No unauthenticated client exists: the construction
        // itself refuses with MissingCredentials before any
        // backend is contacted.
        let http = FakeHttp::new();
        let err = ObsClient::with_credentials(&http, Credentials::None)
            .err()
            .expect("a credential-less client must refuse");
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        assert!(http.get_calls().is_empty());
        assert!(http.post_calls().is_empty());
        assert!(http.put_calls().is_empty());
        assert!(http.delete_calls().is_empty());
    }

    #[test]
    fn repair_link_rejects_invalid_names_without_http() {
        let http = FakeHttp::new().with_maintenance_search_empty("test/factory");
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .repair_link(
                    "test/factory",
                    "test-pkgA",
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce
                )
                .is_err()
        );
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn repair_link_missing_package_is_not_found() {
        let http = FakeHttp::new()
            .with_maintenance_search_empty("test:factory")
            .with_get_error(
                "https://api.opensuse.org/source/test:factory/test-pkgA?rev=latest",
                ErrorKind::NotFound,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .repair_link(
                "test:factory",
                "test-pkgA",
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn repair_link_non_revision_body_is_error_not_success() {
        let broken = "<directory name=\"test:factory/test-pkgA\" rev=\"2\" vrev=\"2\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"><entry name=\"_link\" md5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" size=\"120\" mtime=\"1700000000\"/><linkinfo project=\"test:factory\" package=\"test-pkgA\" srcmd5=\"dddddddddddddddddddddddddddddddd\" baserev=\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\" error=\"patch bad.patch failed to apply\"/></directory>";
        let base_ok = "<directory name=\"test:factory/test-pkgA\" rev=\"2\" vrev=\"2\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"><entry name=\"_link\" md5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" size=\"120\" mtime=\"1700000000\"/><linkinfo project=\"test:factory\" package=\"test-pkgA\" srcmd5=\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\" baserev=\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\" xsrcmd5=\"11111111111111111111111111111111\"/></directory>";
        let link = "<link project=\"test:factory\" package=\"test-pkgA\" baserev=\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\"><patches><apply name=\"bad.patch\"/></patches></link>";
        let http = FakeHttp::new()
            .with_maintenance_search_empty("test:factory")
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA?rev=latest",
                broken,
            )
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA?rev=latest&linkrev=base",
                base_ok,
            )
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA/_link",
                link,
            )
            .with_put(
                "https://api.opensuse.org/source/test:factory/test-pkgA/_link",
                "<status code=\"ok\" />",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .repair_link(
                "test:factory",
                "test-pkgA",
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn repair_link_doc_strips_patches_and_sets_baserev() {
        let mut doc = XmlDoc::parse("<link project=\"test:factory\" package=\"test-pkgA\"><patches><apply name=\"bad.patch\"/><delete name=\"gone\"/></patches></link>").unwrap();
        assert!(repair_link_doc(&mut doc, Some("55555555555555555555555555555555")).unwrap());
        assert_eq!(
            doc.render(),
            "<link project=\"test:factory\" package=\"test-pkgA\" baserev=\"55555555555555555555555555555555\"></link>"
        );
    }

    #[test]
    fn repair_link_doc_false_without_apply_or_delete() {
        let mut doc = XmlDoc::parse("<link project=\"test:factory\" package=\"test-pkgA\"><patches><topadd name=\"top.patch\"/></patches></link>").unwrap();
        assert!(!repair_link_doc(&mut doc, None).unwrap());
        assert_eq!(
            doc.render(),
            "<link project=\"test:factory\" package=\"test-pkgA\"><patches><topadd name=\"top.patch\"/></patches></link>"
        );
        let mut doc =
            XmlDoc::parse("<link project=\"test:factory\" package=\"test-pkgA\"/>").unwrap();
        assert!(!repair_link_doc(&mut doc, None).unwrap());
    }

    #[test]
    fn set_link_rev_latest_resolves_target_revision() {
        let link = "<link package=\"srcpkg\" project=\"srcprj\" />";
        let directory = "<directory name=\"srcpkg\" rev=\"42\" srcmd5=\"ffffffffffffffffffffffffffffffff\" vrev=\"1\"><entry md5=\"0d62ceea6020d75154078a20d8c9f9ba\" mtime=\"1282047302\" name=\"foo\" size=\"23\" /></directory>";
        let http = FakeHttp::new()
            .with_maintenance_search_empty("osctest")
            .with_get(
                "https://api.opensuse.org/source/osctest/simple/_link",
                link,
            )
            .with_get(
                "https://api.opensuse.org/source/srcprj/srcpkg?rev=latest",
                directory,
            )
            .with_put(
                "https://api.opensuse.org/source/osctest/simple/_link?comment=Set%20link%20revision%20to%2042",
                "<revision rev=\"2\" vrev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" />",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client
                .set_link_rev(
                    "osctest",
                    "simple",
                    &LinkRevision::Latest,
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce,
                )
                .unwrap(),
            Some("42".to_string())
        );
        let puts = http.put_calls();
        assert_eq!(puts.len(), 1);
        assert_eq!(
            puts[0].1,
            "<link package=\"srcpkg\" project=\"srcprj\" rev=\"42\"/>"
        );
    }

    #[test]
    fn set_link_rev_latest_keeps_vrev_for_an_md5_revision() {
        let link = "<link package=\"srcpkg\" project=\"srcprj\" />";
        let md5 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let directory = format!(
            "<directory name=\"srcpkg\" rev=\"{md5}\" srcmd5=\"{md5}\" vrev=\"3\"><entry md5=\"0d62ceea6020d75154078a20d8c9f9ba\" mtime=\"1282047302\" name=\"foo\" size=\"23\" /></directory>"
        );
        let http = FakeHttp::new()
            .with_maintenance_search_empty("osctest")
            .with_get(
                "https://api.opensuse.org/source/osctest/simple/_link",
                link,
            )
            .with_get(
                "https://api.opensuse.org/source/srcprj/srcpkg?rev=latest",
                &directory,
            )
            .with_put(
                &format!(
                    "https://api.opensuse.org/source/osctest/simple/_link?comment=Set%20link%20revision%20to%20{md5}"
                ),
                "<revision rev=\"2\" vrev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" />",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client
                .set_link_rev(
                    "osctest",
                    "simple",
                    &LinkRevision::Latest,
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce,
                )
                .unwrap(),
            Some(md5.to_string())
        );
        let puts = http.put_calls();
        assert_eq!(puts.len(), 1);
        assert_eq!(
            puts[0].1,
            format!("<link package=\"srcpkg\" project=\"srcprj\" rev=\"{md5}\" vrev=\"3\"/>")
        );
    }

    #[test]
    fn set_link_rev_latest_drops_vrev_for_a_longer_hex_revision() {
        // A 40-hex revision is not an md5: the directory's vrev must
        // not survive onto the link. The old `rev.len() >= 32` kept
        // it.
        let link = "<link package=\"srcpkg\" project=\"srcprj\" />";
        let rev = "a".repeat(40);
        let directory = format!(
            "<directory name=\"srcpkg\" rev=\"{rev}\" srcmd5=\"ffffffffffffffffffffffffffffffff\" vrev=\"3\"><entry md5=\"0d62ceea6020d75154078a20d8c9f9ba\" mtime=\"1282047302\" name=\"foo\" size=\"23\" /></directory>"
        );
        let http = FakeHttp::new()
            .with_maintenance_search_empty("osctest")
            .with_get(
                "https://api.opensuse.org/source/osctest/simple/_link",
                link,
            )
            .with_get(
                "https://api.opensuse.org/source/srcprj/srcpkg?rev=latest",
                &directory,
            )
            .with_put(
                &format!(
                    "https://api.opensuse.org/source/osctest/simple/_link?comment=Set%20link%20revision%20to%20{rev}"
                ),
                "<revision rev=\"2\" vrev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" />",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client
                .set_link_rev(
                    "osctest",
                    "simple",
                    &LinkRevision::Latest,
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce,
                )
                .unwrap(),
            Some(rev.clone())
        );
        let puts = http.put_calls();
        assert_eq!(puts.len(), 1);
        assert_eq!(
            puts[0].1,
            format!("<link package=\"srcpkg\" project=\"srcprj\" rev=\"{rev}\"/>")
        );
    }

    #[test]
    fn set_link_rev_missing_revision_error_carries_response_preview() {
        // A directory with no revision is a server error, and the
        // error names what was received, so the caller can diagnose
        // it.
        let link = "<link package=\"srcpkg\" project=\"srcprj\" />";
        let directory = "<directory name=\"srcpkg\" srcmd5=\"ffffffffffffffffffffffffffffffff\"><entry md5=\"0d62ceea6020d75154078a20d8c9f9ba\" mtime=\"1282047302\" name=\"foo\" size=\"23\" /></directory>";
        let http = FakeHttp::new()
            .with_maintenance_search_empty("osctest")
            .with_get("https://api.opensuse.org/source/osctest/simple/_link", link)
            .with_get(
                "https://api.opensuse.org/source/srcprj/srcpkg?rev=latest",
                directory,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .set_link_rev(
                "osctest",
                "simple",
                &LinkRevision::Latest,
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.context.contains("received: <directory"),
            "{}",
            err.context
        );
    }

    #[test]
    fn set_link_rev_pinned_puts_without_fetching() {
        let link = "<link package=\"srcpkg\" project=\"srcprj\" />";
        let http = FakeHttp::new()
            .with_maintenance_search_empty("osctest")
            .with_get(
                "https://api.opensuse.org/source/osctest/simple/_link",
                link,
            )
            .with_put(
                "https://api.opensuse.org/source/osctest/simple/_link?comment=Set%20link%20revision%20to%2042",
                "<revision rev=\"2\" vrev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" />",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client
                .set_link_rev(
                    "osctest",
                    "simple",
                    &LinkRevision::Pinned("42".to_string()),
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce,
                )
                .unwrap(),
            Some("42".to_string())
        );
        // Only the _link GET: no directory fetch for a pinned rev.
        assert_eq!(http.get_calls().len(), 2);
        assert_eq!(http.put_calls().len(), 1);
    }

    #[test]
    fn set_link_rev_expanded_resolves_expanded_revision() {
        let link = "<link package=\"srcpkg\" />";
        let directory = "<directory name=\"srcpkg\" rev=\"1\" srcmd5=\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\" vrev=\"1\"><linkinfo project=\"srcsrcprj\" package=\"srcsrcpkg\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" baserev=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" xsrcmd5=\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\" lsrcmd5=\"cccccccccccccccccccccccccccccccc\" /><entry md5=\"0d62ceea6020d75154078a20d8c9f9ba\" mtime=\"1282047302\" name=\"srcpkg.spec\" size=\"23\" /></directory>";
        let http = FakeHttp::new()
            .with_maintenance_search_empty("osctest")
            .with_get(
                "https://api.opensuse.org/source/osctest/simple/_link",
                link,
            )
            .with_get(
                "https://api.opensuse.org/source/osctest/srcpkg?expand=1&rev=latest",
                directory,
            )
            .with_put(
                "https://api.opensuse.org/source/osctest/simple/_link?comment=Set%20link%20revision%20to%20eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
                "<revision rev=\"2\" vrev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" />",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client
                .set_link_rev(
                    "osctest",
                    "simple",
                    &LinkRevision::Expanded,
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce,
                )
                .unwrap(),
            Some("eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee".to_string())
        );
        assert_eq!(
            http.put_calls()[0].1,
            "<link package=\"srcpkg\" rev=\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\" vrev=\"1\"/>"
        );
    }

    #[test]
    fn set_link_rev_latest_updates_existing_revision() {
        let link = "<link package=\"srcpkg\" project=\"srcprj\" rev=\"7\" />";
        let directory = "<directory name=\"srcpkg\" rev=\"42\" srcmd5=\"ffffffffffffffffffffffffffffffff\" vrev=\"1\"><entry md5=\"0d62ceea6020d75154078a20d8c9f9ba\" mtime=\"1282047302\" name=\"foo\" size=\"23\" /></directory>";
        let http = FakeHttp::new()
            .with_maintenance_search_empty("osctest")
            .with_get(
                "https://api.opensuse.org/source/osctest/simple/_link",
                link,
            )
            .with_get(
                "https://api.opensuse.org/source/srcprj/srcpkg?rev=latest",
                directory,
            )
            .with_put(
                "https://api.opensuse.org/source/osctest/simple/_link?comment=Set%20link%20revision%20to%2042",
                "<revision rev=\"2\" vrev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" />",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .set_link_rev(
                    "osctest",
                    "simple",
                    &LinkRevision::Latest,
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce,
                )
                .is_ok()
        );
        assert_eq!(
            http.put_calls()[0].1,
            "<link package=\"srcpkg\" project=\"srcprj\" rev=\"42\"/>"
        );
    }

    #[test]
    fn set_link_rev_expanded_updates_existing_revision() {
        let link = "<link package=\"srcpkg\" project=\"srcprj\" rev=\"7\" />";
        let directory = "<directory name=\"srcpkg\" rev=\"1\" srcmd5=\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\" vrev=\"1\"><linkinfo project=\"srcsrcprj\" package=\"srcsrcpkg\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" baserev=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" xsrcmd5=\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\" lsrcmd5=\"cccccccccccccccccccccccccccccccc\" /><entry md5=\"0d62ceea6020d75154078a20d8c9f9ba\" mtime=\"1282047302\" name=\"srcpkg.spec\" size=\"23\" /></directory>";
        let http = FakeHttp::new()
            .with_maintenance_search_empty("osctest")
            .with_get(
                "https://api.opensuse.org/source/osctest/simple/_link",
                link,
            )
            .with_get(
                "https://api.opensuse.org/source/srcprj/srcpkg?expand=1&rev=latest",
                directory,
            )
            .with_put(
                "https://api.opensuse.org/source/osctest/simple/_link?comment=Set%20link%20revision%20to%20eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
                "<revision rev=\"2\" vrev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" />",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .set_link_rev(
                    "osctest",
                    "simple",
                    &LinkRevision::Expanded,
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce,
                )
                .is_ok()
        );
        assert_eq!(
            http.put_calls()[0].1,
            "<link package=\"srcpkg\" project=\"srcprj\" rev=\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\" vrev=\"1\"/>"
        );
    }

    #[test]
    fn set_link_rev_expanding_broken_link_propagates_the_error() {
        let link = "<link package=\"srcpkg\" project=\"srcprj\" />";
        let http = FakeHttp::new()
            .with_maintenance_search_empty("osctest")
            .with_get("https://api.opensuse.org/source/osctest/simple/_link", link)
            .with_get_error(
                "https://api.opensuse.org/source/srcprj/srcpkg?expand=1&rev=latest",
                ErrorKind::ServerError,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .set_link_rev(
                "osctest",
                "simple",
                &LinkRevision::Expanded,
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn set_link_rev_unset_strips_the_revision() {
        let link = "<link package=\"srcpkg\" project=\"srcprj\" rev=\"42\" />";
        let http = FakeHttp::new()
            .with_maintenance_search_empty("osctest")
            .with_get(
                "https://api.opensuse.org/source/osctest/simple/_link",
                link,
            )
            .with_put(
                "https://api.opensuse.org/source/osctest/simple/_link?comment=Unset%20link%20revision",
                "<revision rev=\"2\" vrev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" />",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client
                .set_link_rev(
                    "osctest",
                    "simple",
                    &LinkRevision::Unset,
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce,
                )
                .unwrap(),
            None
        );
        assert_eq!(
            http.put_calls()[0].1,
            "<link package=\"srcpkg\" project=\"srcprj\"/>"
        );
    }

    #[test]
    fn set_link_rev_unset_strips_revision_and_vrev() {
        let link = "<link package=\"srcpkg\" project=\"srcprj\" rev=\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\" vrev=\"1\" />";
        let http = FakeHttp::new()
            .with_maintenance_search_empty("osctest")
            .with_get(
                "https://api.opensuse.org/source/osctest/simple/_link",
                link,
            )
            .with_put(
                "https://api.opensuse.org/source/osctest/simple/_link?comment=Unset%20link%20revision",
                "<revision rev=\"2\" vrev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" />",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .set_link_rev(
                    "osctest",
                    "simple",
                    &LinkRevision::Unset,
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce,
                )
                .is_ok()
        );
        assert_eq!(
            http.put_calls()[0].1,
            "<link package=\"srcpkg\" project=\"srcprj\"/>"
        );
    }

    #[test]
    fn set_link_rev_unset_puts_even_without_a_revision() {
        let link = "<link package=\"srcpkg\" project=\"srcprj\" />";
        let http = FakeHttp::new()
            .with_maintenance_search_empty("osctest")
            .with_get(
                "https://api.opensuse.org/source/osctest/simple/_link",
                link,
            )
            .with_put(
                "https://api.opensuse.org/source/osctest/simple/_link?comment=Unset%20link%20revision",
                "<revision rev=\"2\" vrev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" />",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .set_link_rev(
                    "osctest",
                    "simple",
                    &LinkRevision::Unset,
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce,
                )
                .is_ok()
        );
        // Unsetting a missing revision still PUTs the unchanged link.
        assert_eq!(http.put_calls().len(), 1);
        assert_eq!(
            http.put_calls()[0].1,
            "<link package=\"srcpkg\" project=\"srcprj\"/>"
        );
    }

    #[test]
    fn set_link_rev_pinned_expanded_resolves_the_pinned_revision() {
        let link = "<link package=\"srcpkg\" project=\"srcprj\" />";
        let directory = "<directory name=\"srcpkg\" rev=\"2\" srcmd5=\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\" vrev=\"1\"><entry md5=\"0d62ceea6020d75154078a20d8c9f9ba\" mtime=\"1282047302\" name=\"foo\" size=\"23\" /></directory>";
        let http = FakeHttp::new()
            .with_maintenance_search_empty("osctest")
            .with_get(
                "https://api.opensuse.org/source/osctest/simple/_link",
                link,
            )
            .with_get(
                "https://api.opensuse.org/source/srcprj/srcpkg?expand=1&rev=2",
                directory,
            )
            .with_put(
                "https://api.opensuse.org/source/osctest/simple/_link?comment=Set%20link%20revision%20to%20eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
                "<revision rev=\"2\" vrev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" />",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client
                .set_link_rev(
                    "osctest",
                    "simple",
                    &LinkRevision::PinnedExpanded("2".to_string()),
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce,
                )
                .unwrap(),
            Some("eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee".to_string())
        );
        assert_eq!(
            http.put_calls()[0].1,
            "<link package=\"srcpkg\" project=\"srcprj\" rev=\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\" vrev=\"1\"/>"
        );
    }

    #[test]
    fn set_link_rev_latest_short_revision_drops_stale_vrev() {
        let link = "<link package=\"srcpkg\" project=\"srcprj\" rev=\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\" vrev=\"1\" />";
        let directory = "<directory name=\"srcpkg\" rev=\"42\" srcmd5=\"ffffffffffffffffffffffffffffffff\" vrev=\"1\"><entry md5=\"0d62ceea6020d75154078a20d8c9f9ba\" mtime=\"1282047302\" name=\"foo\" size=\"23\" /></directory>";
        let http = FakeHttp::new()
            .with_maintenance_search_empty("osctest")
            .with_get(
                "https://api.opensuse.org/source/osctest/simple/_link",
                link,
            )
            .with_get(
                "https://api.opensuse.org/source/srcprj/srcpkg?rev=latest",
                directory,
            )
            .with_put(
                "https://api.opensuse.org/source/osctest/simple/_link?comment=Set%20link%20revision%20to%2042",
                "<revision rev=\"2\" vrev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" />",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .set_link_rev(
                    "osctest",
                    "simple",
                    &LinkRevision::Latest,
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce,
                )
                .is_ok()
        );
        // The numeric revision has no versions within it: the vrev
        // from the old md5 revision is stale and is dropped.
        assert_eq!(
            http.put_calls()[0].1,
            "<link package=\"srcpkg\" project=\"srcprj\" rev=\"42\"/>"
        );
    }

    #[test]
    fn set_link_rev_pinned_md5_drops_stale_vrev() {
        let link = "<link package=\"srcpkg\" project=\"srcprj\" rev=\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\" vrev=\"1\" />";
        let http = FakeHttp::new()
            .with_maintenance_search_empty("osctest")
            .with_get(
                "https://api.opensuse.org/source/osctest/simple/_link",
                link,
            )
            .with_put(
                "https://api.opensuse.org/source/osctest/simple/_link?comment=Set%20link%20revision%20to%20aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "<revision rev=\"2\" vrev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" />",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .set_link_rev(
                    "osctest",
                    "simple",
                    &LinkRevision::Pinned("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string()),
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce,
                )
                .is_ok()
        );
        // Pinning resolves nothing, so there is no vrev to set — and
        // the vrev from the old revision is stale.
        assert_eq!(
            http.put_calls()[0].1,
            "<link package=\"srcpkg\" project=\"srcprj\" rev=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"/>"
        );
    }

    #[test]
    fn set_link_rev_latest_without_directory_revision_is_error() {
        let link = "<link package=\"srcpkg\" project=\"srcprj\" />";
        let directory = "<directory name=\"srcpkg\" srcmd5=\"ffffffffffffffffffffffffffffffff\"><entry md5=\"0d62ceea6020d75154078a20d8c9f9ba\" mtime=\"1282047302\" name=\"foo\" size=\"23\" /></directory>";
        let http = FakeHttp::new()
            .with_maintenance_search_empty("osctest")
            .with_get("https://api.opensuse.org/source/osctest/simple/_link", link)
            .with_get(
                "https://api.opensuse.org/source/srcprj/srcpkg?rev=latest",
                directory,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .set_link_rev(
                "osctest",
                "simple",
                &LinkRevision::Latest,
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn set_link_rev_missing_link_is_not_found() {
        let http = FakeHttp::new()
            .with_maintenance_search_empty("osctest")
            .with_get_error(
                "https://api.opensuse.org/source/osctest/simple/_link",
                ErrorKind::NotFound,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .set_link_rev(
                "osctest",
                "simple",
                &LinkRevision::Latest,
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
        assert!(http.put_calls().is_empty());
    }

    /// Helper run only as a subprocess by `set_link_rev_guard_refuses_devel_project_target`: the guard
    /// reads its opt-in from the process environment, which cannot
    /// be set in-process without changing what other tests in the
    /// shared process read. Run directly it does nothing.
    #[test]
    fn set_link_rev_guard_refuses_devel_project_target_subprocess_helper() {
        if crate::env::var("GEectl_GUARD_SUBPROCESS").as_deref() != Ok("1") {
            return;
        }
        // The package's Factory mapping names the target project
        // as its devel, so the guard refuses the write.
        let http = FakeHttp::new()
            .with_maintenance_search_empty("devel:tools").with_get(
            "https://api.opensuse.org/source/openSUSE:Factory/test-pkgA/_meta",
                "<package name=\"test-pkgA\" project=\"openSUSE:Factory\"><devel project=\"devel:tools\" package=\"test-pkgA\"/></package>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .set_link_rev(
                "devel:tools",
                "test-pkgA",
                &LinkRevision::Latest,
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::DevelProjectWrite);
        assert!(err.to_string().contains("set-link-rev"));
        // The guard's target lookup is the only request: the
        // refusal runs before the dry-run plan, so nothing is
        // read or written past it.
        assert_eq!(
            http.get_calls(),
            vec![("https://api.opensuse.org/search/project/id?match=maintenance%2Fmaintains%2F%40project%3D%27devel%3Atools%27".to_string(), true), (
                "https://api.opensuse.org/source/openSUSE:Factory/test-pkgA/_meta".to_string(),
                true
            )]
        );
        assert!(http.put_calls().is_empty());
    }
    #[test]
    fn set_link_rev_guard_refuses_devel_project_target() {
        run_test_in_subprocess(
            "obs::branch::tests::set_link_rev_guard_refuses_devel_project_target_subprocess_helper",
            &[
                ("GEECTL_GUARD_DEVEL_WRITES", "1"),
                ("GEectl_GUARD_SUBPROCESS", "1"),
            ],
        );
    }

    #[test]
    fn set_link_rev_dry_run_records_plan_and_sets_nothing() {
        let http = FakeHttp::new().with_maintenance_search_empty("osctest");
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry_run = DryRun::new(true);
        assert_eq!(
            client
                .set_link_rev(
                    "osctest",
                    "simple",
                    &LinkRevision::Latest,
                    &dry_run,
                    DevelGuardBypass::Enforce,
                )
                .unwrap(),
            None
        );
        assert_eq!(
            dry_run.plan(),
            vec!["[dry-run] would: set link revision of osctest/simple to latest".to_string()]
        );
        // Only the maintained-product guard lookup reads.
        assert_eq!(http.get_calls().len(), 1);
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn set_link_rev_without_credentials_fails_closed() {
        // No unauthenticated client exists: the construction
        // itself refuses with MissingCredentials before any
        // backend is contacted.
        let http = FakeHttp::new();
        let err = ObsClient::with_credentials(&http, Credentials::None)
            .err()
            .expect("a credential-less client must refuse");
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        assert!(http.get_calls().is_empty());
        assert!(http.post_calls().is_empty());
        assert!(http.put_calls().is_empty());
        assert!(http.delete_calls().is_empty());
    }

    #[test]
    fn set_link_rev_rejects_invalid_names_without_http() {
        let http = FakeHttp::new().with_maintenance_search_empty("osctest");
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .set_link_rev(
                    "osctest",
                    "simple/pkg",
                    &LinkRevision::Latest,
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce,
                )
                .is_err()
        );
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn set_link_rev_project_sets_every_linked_package() {
        let project = "<directory name=\"test:factory\"><entry name=\"pkgA\"/><entry name=\"pkgB\"/><entry name=\"pkgC\"/></directory>";
        let link = "<link package=\"srcpkg\" project=\"srcprj\" />";
        let directory = "<directory name=\"srcpkg\" rev=\"42\" srcmd5=\"ffffffffffffffffffffffffffffffff\" vrev=\"1\"><entry md5=\"0d62ceea6020d75154078a20d8c9f9ba\" mtime=\"1282047302\" name=\"foo\" size=\"23\" /></directory>";
        let http = FakeHttp::new()
            .with_maintenance_search_empty("test:factory")
            .with_get(
                "https://api.opensuse.org/source/test:factory",
                project,
            )
            .with_get(
                "https://api.opensuse.org/source/test:factory/pkgA/_link",
                link,
            )
            .with_get_error(
                "https://api.opensuse.org/source/test:factory/pkgB/_link",
                ErrorKind::NotFound,
            )
            .with_get(
                "https://api.opensuse.org/source/test:factory/pkgC/_link",
                link,
            )
            .with_get(
                "https://api.opensuse.org/source/srcprj/srcpkg?rev=latest",
                directory,
            )
            .with_put(
                "https://api.opensuse.org/source/test:factory/pkgA/_link?comment=Set%20link%20revision%20to%2042",
                "<revision rev=\"2\" vrev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" />",
            )
            .with_put(
                "https://api.opensuse.org/source/test:factory/pkgC/_link?comment=Set%20link%20revision%20to%2042",
                "<revision rev=\"2\" vrev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" />",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client
                .set_link_rev_project(
                    "test:factory",
                    &LinkRevision::Latest,
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce,
                )
                .unwrap(),
            vec![
                ("pkgA".to_string(), Some("42".to_string())),
                ("pkgC".to_string(), Some("42".to_string())),
            ]
        );
        // pkgB has no link and is skipped; pkgA and pkgC are set.
        assert_eq!(http.put_calls().len(), 2);
    }

    #[test]
    fn set_link_rev_project_gone_link_is_an_error_not_a_skip() {
        // A 410 _link is gone for good, not a link-less package to
        // skip silently in the bulk set.
        let project = "<directory name=\"test:factory\"><entry name=\"pkgA\"/></directory>";
        let http = FakeHttp::new()
            .with_maintenance_search_empty("test:factory")
            .with_get("https://api.opensuse.org/source/test:factory", project)
            .with_get_error_status(
                "https://api.opensuse.org/source/test:factory/pkgA/_link",
                ErrorKind::NotFound,
                410,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .set_link_rev_project(
                "test:factory",
                &LinkRevision::Latest,
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.status(), Some(410));
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn set_link_rev_project_pinned_is_refused() {
        let http = FakeHttp::new().with_maintenance_search_empty("test:factory");
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .set_link_rev_project(
                "test:factory",
                &LinkRevision::Pinned("42".to_string()),
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn set_link_rev_project_dry_run_records_plan_and_sets_nothing() {
        let http = FakeHttp::new().with_maintenance_search_empty("test:factory");
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry_run = DryRun::new(true);
        assert_eq!(
            client
                .set_link_rev_project(
                    "test:factory",
                    &LinkRevision::Latest,
                    &dry_run,
                    DevelGuardBypass::Enforce
                )
                .unwrap(),
            Vec::<(String, Option<String>)>::new()
        );
        assert_eq!(
            dry_run.plan(),
            vec!["[dry-run] would: set link revision of every linked package in project test:factory to latest".to_string()]
        );
        // Only the maintained-product guard lookup reads.
        assert_eq!(http.get_calls().len(), 1);
        assert!(http.put_calls().is_empty());
    }

    /// Helper run only as a subprocess by
    /// `set_link_rev_project_guard_refuses_devel_project_target`: the guard
    /// reads its opt-in from the process environment, which cannot
    /// be set in-process without changing what other tests in the
    /// shared process read. Run directly it does nothing.
    #[test]
    fn set_link_rev_project_guard_refuses_devel_project_target_subprocess_helper() {
        if crate::env::var("GEectl_GUARD_SUBPROCESS").as_deref() != Ok("1") {
            return;
        }
        // The bulk guard needs the project listing before the plan,
        // so this helper carries credentials like the other
        // dry-run tests (the sibling single-package helpers read
        // only the public Factory meta and need none). pkgA and
        // pkgC are linked and blocking; pkgB has no link, so the
        // guard never looks it up — a link-less package must not
        // refuse the bulk op.
        let project = "<directory name=\"test:factory\"><entry name=\"pkgA\"/><entry name=\"pkgB\"/><entry name=\"pkgC\"/></directory>";
        let link = "<link package=\"srcpkg\" project=\"srcprj\" />";
        let http = FakeHttp::new()
            .with_maintenance_search_empty("test:factory")
            .with_get("https://api.opensuse.org/source/test:factory", project)
            .with_get(
                "https://api.opensuse.org/source/test:factory/pkgA/_link",
                link,
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/pkgA/_meta",
                "<package name=\"pkgA\" project=\"openSUSE:Factory\"><devel project=\"test:factory\" package=\"pkgA\"/></package>",
            )
            .with_get_error(
                "https://api.opensuse.org/source/test:factory/pkgB/_link",
                ErrorKind::NotFound,
            )
            .with_get(
                "https://api.opensuse.org/source/test:factory/pkgC/_link",
                link,
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/pkgC/_meta",
                "<package name=\"pkgC\" project=\"openSUSE:Factory\"><devel project=\"test:factory\" package=\"pkgC\"/></package>",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .set_link_rev_project(
                "test:factory",
                &LinkRevision::Latest,
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::DevelProjectWrite);
        let message = err.to_string();
        assert!(message.contains("set-link-rev-project"));
        assert!(message.contains("pkgA"));
        assert!(message.contains("pkgC"));
        assert!(!message.contains("pkgB"));
        // The listing, the two link reads and the two guard
        // lookups are the only requests, in project order: pkgB
        // has no link, so no Factory lookup runs for it, and the
        // refusal runs before the plan, so nothing is written.
        let gets = http.get_calls();
        assert_eq!(gets.len(), 7);
        assert_eq!(
            gets[0].0,
            "https://api.opensuse.org/search/project/id?match=maintenance%2Fmaintains%2F%40project%3D%27test%3Afactory%27"
        );
        assert_eq!(gets[1].0, "https://api.opensuse.org/source/test:factory");
        assert_eq!(
            gets[2].0,
            "https://api.opensuse.org/source/test:factory/pkgA/_link"
        );
        assert_eq!(
            gets[3].0,
            "https://api.opensuse.org/source/openSUSE:Factory/pkgA/_meta"
        );
        assert_eq!(
            gets[4].0,
            "https://api.opensuse.org/source/test:factory/pkgB/_link"
        );
        assert_eq!(
            gets[5].0,
            "https://api.opensuse.org/source/test:factory/pkgC/_link"
        );
        assert_eq!(
            gets[6].0,
            "https://api.opensuse.org/source/openSUSE:Factory/pkgC/_meta"
        );
        assert!(http.put_calls().is_empty());
    }
    #[test]
    fn set_link_rev_project_guard_refuses_devel_project_target() {
        run_test_in_subprocess(
            "obs::branch::tests::set_link_rev_project_guard_refuses_devel_project_target_subprocess_helper",
            &[
                ("GEECTL_GUARD_DEVEL_WRITES", "1"),
                ("GEectl_GUARD_SUBPROCESS", "1"),
            ],
        );
    }

    /// Helper run only as a subprocess by
    /// `set_link_rev_project_guard_refuses_in_dry_run`: the guard
    /// reads its opt-in from the process environment, which cannot
    /// be set in-process without changing what other tests in the
    /// shared process read. Run directly it does nothing.
    #[test]
    fn set_link_rev_project_guard_refuses_in_dry_run_subprocess_helper() {
        if crate::env::var("GEectl_GUARD_SUBPROCESS").as_deref() != Ok("1") {
            return;
        }
        // The dry-run plan must refuse what live would refuse:
        // the guard runs before the plan is recorded. pkgA and
        // pkgC are linked and blocking; pkgB has no link, so the
        // guard never looks it up.
        let project = "<directory name=\"test:factory\"><entry name=\"pkgA\"/><entry name=\"pkgB\"/><entry name=\"pkgC\"/></directory>";
        let link = "<link package=\"srcpkg\" project=\"srcprj\" />";
        let http = FakeHttp::new()
            .with_maintenance_search_empty("test:factory")
            .with_get("https://api.opensuse.org/source/test:factory", project)
            .with_get(
                "https://api.opensuse.org/source/test:factory/pkgA/_link",
                link,
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/pkgA/_meta",
                "<package name=\"pkgA\" project=\"openSUSE:Factory\"><devel project=\"test:factory\" package=\"pkgA\"/></package>",
            )
            .with_get_error(
                "https://api.opensuse.org/source/test:factory/pkgB/_link",
                ErrorKind::NotFound,
            )
            .with_get(
                "https://api.opensuse.org/source/test:factory/pkgC/_link",
                link,
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/pkgC/_meta",
                "<package name=\"pkgC\" project=\"openSUSE:Factory\"><devel project=\"test:factory\" package=\"pkgC\"/></package>",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry_run = DryRun::new(true);
        let err = client
            .set_link_rev_project(
                "test:factory",
                &LinkRevision::Latest,
                &dry_run,
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::DevelProjectWrite);
        let message = err.to_string();
        assert!(message.contains("set-link-rev-project"));
        assert!(message.contains("pkgA"));
        assert!(message.contains("pkgC"));
        assert!(!message.contains("pkgB"));
        assert!(dry_run.plan().is_empty());
        let gets = http.get_calls();
        assert_eq!(gets.len(), 7);
        assert_eq!(
            gets[0].0,
            "https://api.opensuse.org/search/project/id?match=maintenance%2Fmaintains%2F%40project%3D%27test%3Afactory%27"
        );
        assert_eq!(gets[1].0, "https://api.opensuse.org/source/test:factory");
        assert_eq!(
            gets[2].0,
            "https://api.opensuse.org/source/test:factory/pkgA/_link"
        );
        assert_eq!(
            gets[3].0,
            "https://api.opensuse.org/source/openSUSE:Factory/pkgA/_meta"
        );
        assert_eq!(
            gets[4].0,
            "https://api.opensuse.org/source/test:factory/pkgB/_link"
        );
        assert_eq!(
            gets[5].0,
            "https://api.opensuse.org/source/test:factory/pkgC/_link"
        );
        assert_eq!(
            gets[6].0,
            "https://api.opensuse.org/source/openSUSE:Factory/pkgC/_meta"
        );
        assert!(http.put_calls().is_empty());
    }
    #[test]
    fn set_link_rev_project_guard_refuses_in_dry_run() {
        run_test_in_subprocess(
            "obs::branch::tests::set_link_rev_project_guard_refuses_in_dry_run_subprocess_helper",
            &[
                ("GEECTL_GUARD_DEVEL_WRITES", "1"),
                ("GEectl_GUARD_SUBPROCESS", "1"),
            ],
        );
    }

    /// Helper run only as a subprocess by
    /// `set_link_rev_project_guard_skips_link_less_packages`: the
    /// guard reads its opt-in from the process environment, which
    /// cannot be set in-process without changing what other tests
    /// in the shared process read. Run directly it does nothing.
    #[test]
    fn set_link_rev_project_guard_skips_link_less_packages_subprocess_helper() {
        if crate::env::var("GEectl_GUARD_SUBPROCESS").as_deref() != Ok("1") {
            return;
        }
        // pkgB has no link: the guard never looks it up, so the
        // bulk op sets pkgA even though pkgB's Factory record
        // would name the project as its devel. pkgA's Factory
        // record names another devel project, so the guard passes
        // it too.
        let project = "<directory name=\"test:factory\"><entry name=\"pkgA\"/><entry name=\"pkgB\"/></directory>";
        let link = "<link package=\"srcpkg\" project=\"srcprj\" />";
        let directory = "<directory name=\"srcpkg\" rev=\"42\" srcmd5=\"ffffffffffffffffffffffffffffffff\" vrev=\"1\"><entry md5=\"0d62ceea6020d75154078a20d8c9f9ba\" mtime=\"1282047302\" name=\"foo\" size=\"23\" /></directory>";
        let http = FakeHttp::new()
            .with_maintenance_search_empty("test:factory")
            .with_get("https://api.opensuse.org/source/test:factory", project)
            .with_get(
                "https://api.opensuse.org/source/test:factory/pkgA/_link",
                link,
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/pkgA/_meta",
                "<package name=\"pkgA\" project=\"openSUSE:Factory\"><devel project=\"devel:other\" package=\"pkgA\"/></package>",
            )
            .with_get(
                &FakeHttp::devel_package_search_url(
                    "https://api.opensuse.org",
                    "test:factory",
                    "pkgA",
                ),
                "<collection matches=\"0\"></collection>",
            )
            .with_get(
                crate::obs::devel_packages::DEVEL_PACKAGES_URL,
                "bar devel:tools\n",
            )
            .with_get_error(
                "https://api.opensuse.org/source/test:factory/pkgB/_link",
                ErrorKind::NotFound,
            )
            .with_get(
                "https://api.opensuse.org/source/srcprj/srcpkg?rev=latest",
                directory,
            )
            .with_put(
                "https://api.opensuse.org/source/test:factory/pkgA/_link?comment=Set%20link%20revision%20to%2042",
                "<revision rev=\"2\" vrev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" />",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client
                .set_link_rev_project(
                    "test:factory",
                    &LinkRevision::Latest,
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce,
                )
                .unwrap(),
            vec![("pkgA".to_string(), Some("42".to_string())),]
        );
        assert_eq!(http.put_calls().len(), 1);
        // The exact read sequence: the listing, pkgA's link and
        // its Factory lookup, pkgB's link — and then the target
        // directory for the set. No Factory lookup runs for pkgB
        // (it has no link, so the guard never looks it up) and
        // no link is read twice: a second pkgA `_link` read
        // would show up here.
        let gets = http.get_calls();
        assert_eq!(gets.len(), 8);
        assert_eq!(
            gets[0].0,
            "https://api.opensuse.org/search/project/id?match=maintenance%2Fmaintains%2F%40project%3D%27test%3Afactory%27"
        );
        assert_eq!(gets[1].0, "https://api.opensuse.org/source/test:factory");
        assert_eq!(
            gets[2].0,
            "https://api.opensuse.org/source/test:factory/pkgA/_link"
        );
        assert_eq!(
            gets[3].0,
            "https://api.opensuse.org/source/openSUSE:Factory/pkgA/_meta"
        );
        assert_eq!(
            gets[4].0,
            FakeHttp::devel_package_search_url("https://api.opensuse.org", "test:factory", "pkgA")
        );
        assert_eq!(gets[5].0, crate::obs::devel_packages::DEVEL_PACKAGES_URL);
        assert_eq!(
            gets[6].0,
            "https://api.opensuse.org/source/test:factory/pkgB/_link"
        );
        assert_eq!(
            gets[7].0,
            "https://api.opensuse.org/source/srcprj/srcpkg?rev=latest"
        );
    }
    #[test]
    fn set_link_rev_project_guard_skips_link_less_packages() {
        run_test_in_subprocess(
            "obs::branch::tests::set_link_rev_project_guard_skips_link_less_packages_subprocess_helper",
            &[
                ("GEECTL_GUARD_DEVEL_WRITES", "1"),
                ("GEectl_GUARD_SUBPROCESS", "1"),
            ],
        );
    }

    /// Helper run only as a subprocess by
    /// `set_link_rev_project_bypass_sets_without_guard_lookup`: the guard
    /// reads its opt-in from the process environment, which cannot
    /// be set in-process without changing what other tests in the
    /// shared process read. Run directly it does nothing.
    #[test]
    fn set_link_rev_project_bypass_sets_without_guard_lookup_subprocess_helper() {
        if crate::env::var("GEectl_GUARD_SUBPROCESS").as_deref() != Ok("1") {
            return;
        }
        // With the bypass set, the bulk path skips the guard
        // entirely: no Factory lookup runs, and the set proceeds
        // exactly like the guard-off case.
        let project = "<directory name=\"test:factory\"><entry name=\"pkgA\"/><entry name=\"pkgB\"/><entry name=\"pkgC\"/></directory>";
        let link = "<link package=\"srcpkg\" project=\"srcprj\" />";
        let directory = "<directory name=\"srcpkg\" rev=\"42\" srcmd5=\"ffffffffffffffffffffffffffffffff\" vrev=\"1\"><entry md5=\"0d62ceea6020d75154078a20d8c9f9ba\" mtime=\"1282047302\" name=\"foo\" size=\"23\" /></directory>";
        let http = FakeHttp::new()
            .with_maintenance_search_empty("test:factory")
            .with_get(
                "https://api.opensuse.org/source/test:factory",
                project,
            )
            .with_get(
                "https://api.opensuse.org/source/test:factory/pkgA/_link",
                link,
            )
            .with_get_error(
                "https://api.opensuse.org/source/test:factory/pkgB/_link",
                ErrorKind::NotFound,
            )
            .with_get(
                "https://api.opensuse.org/source/test:factory/pkgC/_link",
                link,
            )
            .with_get(
                "https://api.opensuse.org/source/srcprj/srcpkg?rev=latest",
                directory,
            )
            .with_put(
                "https://api.opensuse.org/source/test:factory/pkgA/_link?comment=Set%20link%20revision%20to%2042",
                "<revision rev=\"2\" vrev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" />",
            )
            .with_put(
                "https://api.opensuse.org/source/test:factory/pkgC/_link?comment=Set%20link%20revision%20to%2042",
                "<revision rev=\"2\" vrev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" />",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client
                .set_link_rev_project(
                    "test:factory",
                    &LinkRevision::Latest,
                    &DryRun::new(false),
                    DevelGuardBypass::Bypass,
                )
                .unwrap(),
            vec![
                ("pkgA".to_string(), Some("42".to_string())),
                ("pkgC".to_string(), Some("42".to_string())),
            ]
        );
        // pkgB has no link and is skipped; pkgA and pkgC are set.
        assert_eq!(http.put_calls().len(), 2);
        // No Factory lookup: the bypass skips the guard entirely.
        assert!(
            !http
                .get_calls()
                .iter()
                .any(|(url, _)| url.contains("openSUSE:Factory"))
        );
    }
    #[test]
    fn set_link_rev_project_bypass_sets_without_guard_lookup() {
        run_test_in_subprocess(
            "obs::branch::tests::set_link_rev_project_bypass_sets_without_guard_lookup_subprocess_helper",
            &[
                ("GEECTL_GUARD_DEVEL_WRITES", "1"),
                ("GEectl_GUARD_SUBPROCESS", "1"),
            ],
        );
    }

    /// Helper run only as a subprocess by `link_to_branch_guard_refuses_devel_project_target`: the guard
    /// reads its opt-in from the process environment, which cannot
    /// be set in-process without changing what other tests in the
    /// shared process read. Run directly it does nothing.
    #[test]
    fn link_to_branch_guard_refuses_devel_project_target_subprocess_helper() {
        if crate::env::var("GEectl_GUARD_SUBPROCESS").as_deref() != Ok("1") {
            return;
        }
        // The package's Factory mapping names the target project
        // as its devel, so the guard refuses the write.
        let http = FakeHttp::new()
            .with_maintenance_search_empty("devel:tools").with_get(
            "https://api.opensuse.org/source/openSUSE:Factory/test-pkgA/_meta",
                "<package name=\"test-pkgA\" project=\"openSUSE:Factory\"><devel project=\"devel:tools\" package=\"test-pkgA\"/></package>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .link_to_branch(
                "devel:tools",
                "test-pkgA",
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::DevelProjectWrite);
        assert!(err.to_string().contains("link-to-branch"));
        // The guard's target lookup is the only request: the
        // refusal runs before the dry-run plan, so nothing is
        // read or written past it.
        assert_eq!(
            http.get_calls(),
            vec![("https://api.opensuse.org/search/project/id?match=maintenance%2Fmaintains%2F%40project%3D%27devel%3Atools%27".to_string(), true), (
                "https://api.opensuse.org/source/openSUSE:Factory/test-pkgA/_meta".to_string(),
                true
            )]
        );
        assert!(http.post_calls().is_empty());
    }
    #[test]
    fn link_to_branch_guard_refuses_devel_project_target() {
        run_test_in_subprocess(
            "obs::branch::tests::link_to_branch_guard_refuses_devel_project_target_subprocess_helper",
            &[
                ("GEECTL_GUARD_DEVEL_WRITES", "1"),
                ("GEectl_GUARD_SUBPROCESS", "1"),
            ],
        );
    }

    #[test]
    fn link_to_branch_posts_the_command_and_succeeds() {
        let http = FakeHttp::new()
            .with_maintenance_search_empty("osctest")
            .with_post(
                "https://api.opensuse.org/source/osctest/simple?cmd=linktobranch",
                "<status code=\"ok\"/>",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .link_to_branch(
                    "osctest",
                    "simple",
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce
                )
                .is_ok()
        );
        let posts = http.post_calls();
        assert_eq!(posts.len(), 1);
        // The linktobranch POST carries no body (the command is the
        // query) and the credentials.
        assert_eq!(posts[0].1, "");
        assert!(posts[0].2);
    }

    #[test]
    fn link_to_branch_non_ok_body_is_error_not_success() {
        let http = FakeHttp::new()
            .with_maintenance_search_empty("osctest")
            .with_post(
                "https://api.opensuse.org/source/osctest/simple?cmd=linktobranch",
                "<revision rev=\"2\" vrev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" />",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .link_to_branch(
                "osctest",
                "simple",
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn link_to_branch_dry_run_records_plan_and_converts_nothing() {
        let http = FakeHttp::new().with_maintenance_search_empty("osctest");
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry_run = DryRun::new(true);
        assert!(
            client
                .link_to_branch("osctest", "simple", &dry_run, DevelGuardBypass::Enforce)
                .is_ok()
        );
        assert_eq!(
            dry_run.plan(),
            vec!["[dry-run] would: convert link osctest/simple to a branch".to_string()]
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn link_to_branch_without_credentials_fails_closed() {
        // No unauthenticated client exists: the construction
        // itself refuses with MissingCredentials before any
        // backend is contacted.
        let http = FakeHttp::new();
        let err = ObsClient::with_credentials(&http, Credentials::None)
            .err()
            .expect("a credential-less client must refuse");
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        assert!(http.get_calls().is_empty());
        assert!(http.post_calls().is_empty());
        assert!(http.put_calls().is_empty());
        assert!(http.delete_calls().is_empty());
    }

    #[test]
    fn link_to_branch_rejects_invalid_names_without_http() {
        let http = FakeHttp::new().with_maintenance_search_empty("osctest");
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .link_to_branch(
                    "osctest",
                    "simple/pkg",
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce
                )
                .is_err()
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn detach_branch_self_copy_with_expand_succeeds() {
        let http = FakeHttp::new().with_maintenance_search_empty("osctest").with_post(
            "https://api.opensuse.org/source/osctest/simple?cmd=copy&oproject=osctest&opackage=simple&expand=1",
            "<revision rev=\"2\" vrev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" />",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client
                .detach_branch(
                    "osctest",
                    "simple",
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce
                )
                .unwrap(),
            Some(2)
        );
        let posts = http.post_calls();
        assert_eq!(posts.len(), 1);
        assert_eq!(posts[0].1, "");
        assert!(posts[0].2);
        // The guard runs once: the copy underneath runs
        // unchecked, and no triage read happens, since the copy
        // succeeded.
        assert_eq!(
            http.get_calls(),
            vec![(
                FakeHttp::maintenance_search_url("https://api.opensuse.org", "osctest"),
                true
            )]
        );
        assert!(http.delete_calls().is_empty());
    }

    #[test]
    fn detach_branch_copy_failure_on_plain_package_is_refused() {
        let directory =
            "<directory name=\"osctest/simple\" rev=\"2\"><entry name=\"foo.spec\"/></directory>";
        let http = FakeHttp::new().with_maintenance_search_empty("osctest")
            .with_post_error_status(
                "https://api.opensuse.org/source/osctest/simple?cmd=copy&oproject=osctest&opackage=simple&expand=1",
                ErrorKind::InvalidInput,
                400,
            )
            .with_get(
                "https://api.opensuse.org/source/osctest/simple?rev=latest",
                directory,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .detach_branch(
                "osctest",
                "simple",
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.delete_calls().is_empty());
    }

    #[test]
    fn detach_branch_copy_failure_on_unbroken_link_propagates() {
        let directory = "<directory name=\"osctest/simple\" rev=\"2\"><entry name=\"_link\"/><linkinfo project=\"srcprj\" package=\"srcpkg\" srcmd5=\"dddddddddddddddddddddddddddddddd\"/></directory>";
        let http = FakeHttp::new().with_maintenance_search_empty("osctest")
            .with_post_error_status(
                "https://api.opensuse.org/source/osctest/simple?cmd=copy&oproject=osctest&opackage=simple&expand=1",
                ErrorKind::InvalidInput,
                400,
            )
            .with_get(
                "https://api.opensuse.org/source/osctest/simple?rev=latest",
                directory,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .detach_branch(
                "osctest",
                "simple",
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        // The link expands, so the copy failed for another reason:
        // the original copy error propagates.
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.delete_calls().is_empty());
    }

    #[test]
    fn detach_branch_copy_failure_broken_link_target_exists_propagates() {
        let directory = "<directory name=\"osctest/simple\" rev=\"2\"><entry name=\"_link\"/><linkinfo project=\"srcprj\" package=\"srcpkg\" srcmd5=\"dddddddddddddddddddddddddddddddd\" error=\"404 package 'srcprj/srcpkg' does not exist\"/></directory>";
        let target_meta = "<package name=\"srcpkg\" project=\"srcprj\"><title>Source</title><description>Source package</description></package>";
        let http = FakeHttp::new().with_maintenance_search_empty("osctest")
            .with_post_error_status(
                "https://api.opensuse.org/source/osctest/simple?cmd=copy&oproject=osctest&opackage=simple&expand=1",
                ErrorKind::InvalidInput,
                400,
            )
            .with_get(
                "https://api.opensuse.org/source/osctest/simple?rev=latest",
                directory,
            )
            .with_get(
                "https://api.opensuse.org/source/srcprj/srcpkg/_meta",
                target_meta,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .detach_branch(
                "osctest",
                "simple",
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        // The target still exists, so the broken link is not the
        // target-gone case: the original copy error propagates.
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.delete_calls().is_empty());
    }

    #[test]
    fn detach_branch_copy_failure_broken_link_target_gone_drops_the_link() {
        let directory = "<directory name=\"osctest/simple\" rev=\"2\"><entry name=\"_link\"/><linkinfo project=\"srcprj\" package=\"srcpkg\" srcmd5=\"dddddddddddddddddddddddddddddddd\" error=\"404 package 'srcprj/srcpkg' does not exist\"/></directory>";
        let http = FakeHttp::new().with_maintenance_search_empty("osctest")
            .with_post_error_status(
                "https://api.opensuse.org/source/osctest/simple?cmd=copy&oproject=osctest&opackage=simple&expand=1",
                ErrorKind::InvalidInput,
                400,
            )
            .with_get(
                "https://api.opensuse.org/source/osctest/simple?rev=latest",
                directory,
            )
            .with_get_error(
                "https://api.opensuse.org/source/srcprj/srcpkg/_meta",
                ErrorKind::NotFound,
            )
            .with_get(
                "https://api.opensuse.org/source/srcprj/_meta",
                "<project name=\"srcprj\"><title>Source</title></project>",
            )
            .with_delete(
                "https://api.opensuse.org/source/osctest/simple/_link?comment=removed%20_link",
                "<status code=\"ok\"/>",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        // The file delete reports only status-ok, so the detach
        // reports no revision for the dropped link.
        assert_eq!(
            client
                .detach_branch(
                    "osctest",
                    "simple",
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce
                )
                .unwrap(),
            None
        );
        let deletes = http.delete_calls();
        assert_eq!(deletes.len(), 1);
        assert_eq!(
            deletes[0].0,
            "https://api.opensuse.org/source/osctest/simple/_link?comment=removed%20_link"
        );
        assert!(deletes[0].1);
    }

    #[test]
    fn detach_branch_copy_failure_broken_link_hidden_target_propagates() {
        // The target package meta 404s and its project meta 404s
        // too: the target may exist but be hidden from this
        // caller, so its absence is unproven and the link is
        // never dropped on that reading.
        let directory = "<directory name=\"osctest/simple\" rev=\"2\"><entry name=\"_link\"/><linkinfo project=\"srcprj\" package=\"srcpkg\" srcmd5=\"dddddddddddddddddddddddddddddddd\" error=\"404 package 'srcprj/srcpkg' does not exist\"/></directory>";
        let http = FakeHttp::new().with_maintenance_search_empty("osctest")
            .with_post_error_status(
                "https://api.opensuse.org/source/osctest/simple?cmd=copy&oproject=osctest&opackage=simple&expand=1",
                ErrorKind::InvalidInput,
                400,
            )
            .with_get(
                "https://api.opensuse.org/source/osctest/simple?rev=latest",
                directory,
            )
            .with_get_error(
                "https://api.opensuse.org/source/srcprj/srcpkg/_meta",
                ErrorKind::NotFound,
            )
            .with_get_error(
                "https://api.opensuse.org/source/srcprj/_meta",
                ErrorKind::NotFound,
            )
            .with_delete(
                "https://api.opensuse.org/source/osctest/simple/_link?comment=removed%20_link",
                "<status code=\"ok\"/>",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .detach_branch(
                "osctest",
                "simple",
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.delete_calls().is_empty());
    }

    #[test]
    fn detach_branch_copy_failure_broken_link_gone_target_drops_the_link() {
        // A 410 proves the target is gone for good: the link is
        // dropped without a project-visibility read.
        let directory = "<directory name=\"osctest/simple\" rev=\"2\"><entry name=\"_link\"/><linkinfo project=\"srcprj\" package=\"srcpkg\" srcmd5=\"dddddddddddddddddddddddddddddddd\" error=\"410 package 'srcprj/srcpkg' is gone\"/></directory>";
        let http = FakeHttp::new().with_maintenance_search_empty("osctest")
            .with_post_error_status(
                "https://api.opensuse.org/source/osctest/simple?cmd=copy&oproject=osctest&opackage=simple&expand=1",
                ErrorKind::InvalidInput,
                400,
            )
            .with_get(
                "https://api.opensuse.org/source/osctest/simple?rev=latest",
                directory,
            )
            .with_get_error_status(
                "https://api.opensuse.org/source/srcprj/srcpkg/_meta",
                ErrorKind::NotFound,
                410,
            )
            .with_delete(
                "https://api.opensuse.org/source/osctest/simple/_link?comment=removed%20_link",
                "<status code=\"ok\"/>",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client
                .detach_branch(
                    "osctest",
                    "simple",
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce
                )
                .unwrap(),
            None
        );
        assert_eq!(http.delete_calls().len(), 1);
    }

    #[test]
    fn detach_branch_copy_failure_broken_link_gone_target_project_drops_the_link() {
        // The target package meta 404s and its project meta
        // 410s: the project is gone for good, so the target is
        // proven gone with it and the link is dropped, unlike
        // the hidden-target reading where both 404.
        let directory = "<directory name=\"osctest/simple\" rev=\"2\"><entry name=\"_link\"/><linkinfo project=\"srcprj\" package=\"srcpkg\" srcmd5=\"dddddddddddddddddddddddddddddddd\" error=\"404 package 'srcprj/srcpkg' does not exist\"/></directory>";
        let http = FakeHttp::new().with_maintenance_search_empty("osctest")
            .with_post_error_status(
                "https://api.opensuse.org/source/osctest/simple?cmd=copy&oproject=osctest&opackage=simple&expand=1",
                ErrorKind::InvalidInput,
                400,
            )
            .with_get(
                "https://api.opensuse.org/source/osctest/simple?rev=latest",
                directory,
            )
            .with_get_error(
                "https://api.opensuse.org/source/srcprj/srcpkg/_meta",
                ErrorKind::NotFound,
            )
            .with_get_error_status(
                "https://api.opensuse.org/source/srcprj/_meta",
                ErrorKind::NotFound,
                410,
            )
            .with_delete(
                "https://api.opensuse.org/source/osctest/simple/_link?comment=removed%20_link",
                "<status code=\"ok\"/>",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert_eq!(
            client
                .detach_branch(
                    "osctest",
                    "simple",
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce
                )
                .unwrap(),
            None
        );
        let deletes = http.delete_calls();
        assert_eq!(deletes.len(), 1);
        assert_eq!(
            deletes[0].0,
            "https://api.opensuse.org/source/osctest/simple/_link?comment=removed%20_link"
        );
        assert!(deletes[0].1);
    }

    #[test]
    fn detach_branch_copy_failure_directory_read_failure_propagates() {
        let http = FakeHttp::new().with_maintenance_search_empty("osctest")
            .with_post_error_status(
                "https://api.opensuse.org/source/osctest/simple?cmd=copy&oproject=osctest&opackage=simple&expand=1",
                ErrorKind::InvalidInput,
                400,
            )
            .with_get_error(
                "https://api.opensuse.org/source/osctest/simple?rev=latest",
                ErrorKind::ServerError,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .detach_branch(
                "osctest",
                "simple",
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.delete_calls().is_empty());
    }

    #[test]
    fn detach_branch_dry_run_records_plan_and_detaches_nothing() {
        let http = FakeHttp::new().with_maintenance_search_empty("osctest");
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry_run = DryRun::new(true);
        assert_eq!(
            client
                .detach_branch("osctest", "simple", &dry_run, DevelGuardBypass::Enforce)
                .unwrap(),
            None
        );
        assert_eq!(
            dry_run.plan(),
            vec!["[dry-run] would: detach branch osctest/simple (replace the link with its expanded sources)".to_string()]
        );
        assert!(http.post_calls().is_empty());
        // The guard's attribute lookup is the only read: the
        // detach itself reads nothing in dry-run.
        assert_eq!(
            http.get_calls(),
            vec![(
                FakeHttp::maintenance_search_url("https://api.opensuse.org", "osctest"),
                true
            )]
        );
        assert!(http.delete_calls().is_empty());
    }

    #[test]
    fn detach_branch_refuses_a_maintained_product_project_without_http() {
        // Detaching copies inside the project, so a maintained
        // product is refused up front — before the dry-run plan
        // and before the copy-failure triage, whose broken-link
        // arm deletes a file.
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .detach_branch(
                "openSUSE:Leap:15.6:Update",
                "foo",
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::MaintainedProductWrite);
        let dry = DryRun::new(true);
        let err = client
            .detach_branch(
                "openSUSE:Leap:15.6:Update",
                "foo",
                &dry,
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::MaintainedProductWrite);
        assert!(http.post_calls().is_empty());
        assert!(http.get_calls().is_empty());
        assert!(http.delete_calls().is_empty());
        assert!(dry.plan().is_empty());
    }

    #[test]
    fn detach_branch_without_credentials_fails_closed() {
        let http = FakeHttp::new().with_post(
            "https://api.opensuse.org/source/osctest/simple?cmd=copy&oproject=osctest&opackage=simple&expand=1",
            "<revision rev=\"2\" vrev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" />",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .detach_branch(
                    "osctest",
                    "simple",
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce
                )
                .is_err()
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn detach_branch_rejects_invalid_names_without_http() {
        let http = FakeHttp::new();
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .detach_branch(
                    "osctest",
                    "simple/pkg",
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce
                )
                .is_err()
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn set_devel_project_sets_devel_in_meta() {
        let meta = "<package name=\"test-pkgA\" project=\"test:factory\"><title>Test</title><description>A test package</description></package>";
        let http = FakeHttp::new()
            .with_maintenance_search_empty("test:factory")
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA/_meta",
                meta,
            )
            .with_put(
                "https://api.opensuse.org/source/test:factory/test-pkgA/_meta",
                "<status code=\"ok\" />",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .set_devel_project(
                    "test:factory",
                    "test-pkgA",
                    Some("test:devel"),
                    None,
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce,
                )
                .is_ok()
        );
        let puts = http.put_calls();
        assert_eq!(puts.len(), 1);
        assert_eq!(
            puts[0].1,
            "<package name=\"test-pkgA\" project=\"test:factory\"><title>Test</title><description>A test package</description><devel project=\"test:devel\"/></package>"
        );
        assert!(puts[0].2);
    }

    #[test]
    fn set_devel_project_guard_merges_a_concurrent_disjoint_edit() {
        // A concurrent title edit lands between the snapshot
        // read and the guard re-read: the document merge
        // keeps it and applies the devel change, instead of
        // PUTting the stale snapshot over it.
        let meta = "<package name=\"test-pkgA\" project=\"test:factory\"><title>Test</title><description>A test package</description></package>";
        let fresh = "<package name=\"test-pkgA\" project=\"test:factory\"><title>Concurrent</title><description>A test package</description></package>";
        let http = FakeHttp::new()
            .with_maintenance_search_empty("test:factory")
            .with_get_sequence(
                "https://api.opensuse.org/source/test:factory/test-pkgA/_meta",
                &[meta, fresh, fresh],
            )
            .with_put(
                "https://api.opensuse.org/source/test:factory/test-pkgA/_meta",
                "<status code=\"ok\" />",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        client
            .set_devel_project(
                "test:factory",
                "test-pkgA",
                Some("test:devel"),
                None,
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap();
        let puts = http.put_calls();
        assert_eq!(puts.len(), 1);
        assert!(
            puts[0].1.contains("<title>Concurrent</title>"),
            "{}",
            puts[0].1
        );
        assert!(
            puts[0].1.contains("<devel project=\"test:devel\"/>"),
            "{}",
            puts[0].1
        );
    }

    #[test]
    fn set_devel_project_guard_conflicts_on_a_concurrent_devel_edit() {
        // Both sides changed the devel differently: the guard
        // refuses with PackageMetaChanged naming the element,
        // and nothing is PUT over the concurrent edit.
        let meta =
            "<package name=\"test-pkgA\" project=\"test:factory\"><title>Test</title></package>";
        let fresh = "<package name=\"test-pkgA\" project=\"test:factory\"><title>Test</title><devel project=\"other:devel\"/></package>";
        let http = FakeHttp::new()
            .with_maintenance_search_empty("test:factory")
            .with_get_sequence(
                "https://api.opensuse.org/source/test:factory/test-pkgA/_meta",
                &[meta, fresh],
            )
            .with_put(
                "https://api.opensuse.org/source/test:factory/test-pkgA/_meta",
                "<status code=\"ok\" />",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .set_devel_project(
                "test:factory",
                "test-pkgA",
                Some("test:devel"),
                None,
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::PackageMetaChanged);
        assert!(err.context.contains("devel"), "{}", err.context);
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn set_devel_project_sets_cross_package_devel() {
        let meta = "<package name=\"test-pkgB\" project=\"test:factory\"><title>Test</title><description>A test package</description></package>";
        let http = FakeHttp::new()
            .with_maintenance_search_empty("test:factory")
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgB/_meta",
                meta,
            )
            .with_put(
                "https://api.opensuse.org/source/test:factory/test-pkgB/_meta",
                "<status code=\"ok\" />",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .set_devel_project(
                    "test:factory",
                    "test-pkgB",
                    Some("test:devel"),
                    Some("test-pkgA"),
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce,
                )
                .is_ok()
        );
        assert_eq!(http.put_calls().len(), 1);
        assert!(
            http.put_calls()[0]
                .1
                .contains("<devel project=\"test:devel\" package=\"test-pkgA\"/>")
        );
    }

    /// Helper run only as a subprocess by `set_devel_project_guard_refuses_devel_project_target`: the guard
    /// reads its opt-in from the process environment, which cannot
    /// be set in-process without changing what other tests in the
    /// shared process read. Run directly it does nothing.
    #[test]
    fn set_devel_project_guard_refuses_devel_project_target_subprocess_helper() {
        if crate::env::var("GEectl_GUARD_SUBPROCESS").as_deref() != Ok("1") {
            return;
        }
        // The package's Factory mapping names the target project
        // as its devel, so the guard refuses the write.
        let http = FakeHttp::new()
            .with_maintenance_search_empty("devel:tools").with_get(
            "https://api.opensuse.org/source/openSUSE:Factory/test-pkgA/_meta",
                "<package name=\"test-pkgA\" project=\"openSUSE:Factory\"><devel project=\"devel:tools\" package=\"test-pkgA\"/></package>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .set_devel_project(
                "devel:tools",
                "test-pkgA",
                Some("devel:languages:python"),
                None,
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::DevelProjectWrite);
        assert!(err.to_string().contains("set-devel-project"));
        // The guard's target lookup is the only request: the
        // refusal runs before the dry-run plan, so nothing is
        // read or written past it.
        assert_eq!(
            http.get_calls(),
            vec![("https://api.opensuse.org/search/project/id?match=maintenance%2Fmaintains%2F%40project%3D%27devel%3Atools%27".to_string(), true), (
                "https://api.opensuse.org/source/openSUSE:Factory/test-pkgA/_meta".to_string(),
                true
            )]
        );
        assert!(http.put_calls().is_empty());
    }
    #[test]
    fn set_devel_project_guard_refuses_devel_project_target() {
        run_test_in_subprocess(
            "obs::branch::tests::set_devel_project_guard_refuses_devel_project_target_subprocess_helper",
            &[
                ("GEECTL_GUARD_DEVEL_WRITES", "1"),
                ("GEectl_GUARD_SUBPROCESS", "1"),
            ],
        );
    }

    #[test]
    fn set_devel_project_unsets_devel() {
        let meta = "<package name=\"test-pkgA\" project=\"test:factory\"><title>Test</title><description>A test package</description><devel project=\"test:devel\"/></package>";
        let http = FakeHttp::new()
            .with_maintenance_search_empty("test:factory")
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA/_meta",
                meta,
            )
            .with_put(
                "https://api.opensuse.org/source/test:factory/test-pkgA/_meta",
                "<status code=\"ok\" />",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .set_devel_project(
                    "test:factory",
                    "test-pkgA",
                    None,
                    None,
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce
                )
                .is_ok()
        );
        assert_eq!(http.put_calls().len(), 1);
        assert!(!http.put_calls()[0].1.contains("<devel"));
    }

    #[test]
    fn set_devel_project_no_change_makes_no_put() {
        // The devel is already what was asked: nothing is written.
        let meta = "<package name=\"test-pkgA\" project=\"test:factory\"><title>Test</title><description>A test package</description><devel project=\"test:devel\"/></package>";
        let http = FakeHttp::new()
            .with_maintenance_search_empty("test:factory")
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA/_meta",
                meta,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .set_devel_project(
                    "test:factory",
                    "test-pkgA",
                    Some("test:devel"),
                    None,
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce,
                )
                .is_ok()
        );
        assert_eq!(http.get_calls().len(), 2);
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn set_devel_project_no_change_with_prolog_makes_no_put() {
        // The fetched meta may carry an XML prolog, which the
        // rendered document never does: a string comparison would
        // read a change where there is none. The no-change check
        // compares parsed documents, so nothing is written.
        let meta = "<?xml version=\"1.0\"?><package name=\"test-pkgA\" project=\"test:factory\"><title>Test</title><description>A test package</description><devel project=\"test:devel\"/></package>";
        let http = FakeHttp::new()
            .with_maintenance_search_empty("test:factory")
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA/_meta",
                meta,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .set_devel_project(
                    "test:factory",
                    "test-pkgA",
                    Some("test:devel"),
                    None,
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce,
                )
                .is_ok()
        );
        assert_eq!(http.get_calls().len(), 2);
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn set_devel_project_missing_package_is_not_found() {
        let http = FakeHttp::new()
            .with_maintenance_search_empty("test:factory")
            .with_get_error(
                "https://api.opensuse.org/source/test:factory/test-pkgA/_meta",
                ErrorKind::NotFound,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .set_devel_project(
                "test:factory",
                "test-pkgA",
                Some("test:devel"),
                None,
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn set_devel_project_without_credentials_fails_closed() {
        // No unauthenticated client exists: the construction
        // itself refuses with MissingCredentials before any
        // backend is contacted.
        let http = FakeHttp::new();
        let err = ObsClient::with_credentials(&http, Credentials::None)
            .err()
            .expect("a credential-less client must refuse");
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        assert!(http.get_calls().is_empty());
        assert!(http.post_calls().is_empty());
        assert!(http.put_calls().is_empty());
        assert!(http.delete_calls().is_empty());
    }

    #[test]
    fn set_devel_project_rejects_invalid_names_without_http() {
        let http = FakeHttp::new()
            .with_maintenance_search_empty("test/factory")
            .with_maintenance_search_empty("test:factory");
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .set_devel_project(
                    "test/factory",
                    "test-pkgA",
                    Some("test:devel"),
                    None,
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce,
                )
                .is_err()
        );
        assert!(
            client
                .set_devel_project(
                    "test:factory",
                    "test-pkgA",
                    Some("test/devel"),
                    None,
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce,
                )
                .is_err()
        );
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn set_devel_project_dry_run_records_plan_and_changes_nothing() {
        let meta = "<package name=\"test-pkgA\" project=\"test:factory\"><title>Test</title><description>A test package</description></package>";
        let http = FakeHttp::new()
            .with_maintenance_search_empty("test:factory")
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA/_meta",
                meta,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry_run = DryRun::new(true);
        assert!(
            client
                .set_devel_project(
                    "test:factory",
                    "test-pkgA",
                    Some("test:devel"),
                    None,
                    &dry_run,
                    DevelGuardBypass::Enforce,
                )
                .is_ok()
        );
        assert_eq!(
            dry_run.plan(),
            vec![
                "[dry-run] would: set devel project of test:factory/test-pkgA to test:devel"
                    .to_string()
            ]
        );
        assert_eq!(http.get_calls().len(), 2);
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn set_devel_project_dry_run_skips_a_devel_already_set() {
        let meta = "<package name=\"test-pkgA\" project=\"test:factory\"><title>Test</title><description>A test package</description><devel project=\"test:devel\"/></package>";
        let http = FakeHttp::new()
            .with_maintenance_search_empty("test:factory")
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA/_meta",
                meta,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry_run = DryRun::new(true);
        assert!(
            client
                .set_devel_project(
                    "test:factory",
                    "test-pkgA",
                    Some("test:devel"),
                    None,
                    &dry_run,
                    DevelGuardBypass::Enforce,
                )
                .is_ok()
        );
        assert_eq!(
            dry_run.plan(),
            vec![
                "[dry-run] would skip: devel project of test:factory/test-pkgA already test:devel"
                    .to_string()
            ]
        );
        assert_eq!(http.get_calls().len(), 2);
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn set_devel_project_redundant_package_attribute_writes_live() {
        // The server meta carries the redundant package attribute
        // (equal to the package's own name) and the call omits it:
        // the write drops the attribute, so the live path PUTs a
        // normalization-only write.
        let meta = "<package name=\"test-pkgA\" project=\"test:factory\"><title>Test</title><description>A test package</description><devel project=\"test:devel\" package=\"test-pkgA\"/></package>";
        let http = FakeHttp::new()
            .with_maintenance_search_empty("test:factory")
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA/_meta",
                meta,
            )
            .with_put(
                "https://api.opensuse.org/source/test:factory/test-pkgA/_meta",
                "<status code=\"ok\" />",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .set_devel_project(
                    "test:factory",
                    "test-pkgA",
                    Some("test:devel"),
                    None,
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce,
                )
                .is_ok()
        );
        let puts = http.put_calls();
        assert_eq!(puts.len(), 1);
        assert!(puts[0].1.contains("<devel project=\"test:devel\"/>"));
        assert!(!puts[0].1.contains("package="));
        assert!(puts[0].2);
    }

    #[test]
    fn set_devel_project_redundant_package_attribute_dry_run_plans_the_write() {
        // Same setup in dry-run: the plan is a would-do, not a
        // skip — the live path would write, so the plan must say so.
        let meta = "<package name=\"test-pkgA\" project=\"test:factory\"><title>Test</title><description>A test package</description><devel project=\"test:devel\" package=\"test-pkgA\"/></package>";
        let http = FakeHttp::new()
            .with_maintenance_search_empty("test:factory")
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA/_meta",
                meta,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry_run = DryRun::new(true);
        assert!(
            client
                .set_devel_project(
                    "test:factory",
                    "test-pkgA",
                    Some("test:devel"),
                    None,
                    &dry_run,
                    DevelGuardBypass::Enforce,
                )
                .is_ok()
        );
        assert_eq!(
            dry_run.plan(),
            vec![
                "[dry-run] would: set devel project of test:factory/test-pkgA to test:devel"
                    .to_string()
            ]
        );
        assert_eq!(http.get_calls().len(), 2);
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn set_devel_project_explicit_own_package_attribute_writes_live() {
        // The mirror case: the server meta omits the package
        // attribute and the call names the package's own name —
        // the write adds the redundant attribute, so the live path
        // PUTs.
        let meta = "<package name=\"test-pkgA\" project=\"test:factory\"><title>Test</title><description>A test package</description><devel project=\"test:devel\"/></package>";
        let http = FakeHttp::new()
            .with_maintenance_search_empty("test:factory")
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA/_meta",
                meta,
            )
            .with_put(
                "https://api.opensuse.org/source/test:factory/test-pkgA/_meta",
                "<status code=\"ok\" />",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .set_devel_project(
                    "test:factory",
                    "test-pkgA",
                    Some("test:devel"),
                    Some("test-pkgA"),
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce,
                )
                .is_ok()
        );
        let puts = http.put_calls();
        assert_eq!(puts.len(), 1);
        assert!(
            puts[0]
                .1
                .contains("<devel project=\"test:devel\" package=\"test-pkgA\"/>")
        );
        assert!(puts[0].2);
    }

    #[test]
    fn set_devel_project_explicit_own_package_attribute_dry_run_plans_the_write() {
        // Same mirror case in dry-run: the plan is a would-do, not
        // a skip — the live path would write, so the plan must say so.
        let meta = "<package name=\"test-pkgA\" project=\"test:factory\"><title>Test</title><description>A test package</description><devel project=\"test:devel\"/></package>";
        let http = FakeHttp::new()
            .with_maintenance_search_empty("test:factory")
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA/_meta",
                meta,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry_run = DryRun::new(true);
        assert!(
            client
                .set_devel_project(
                    "test:factory",
                    "test-pkgA",
                    Some("test:devel"),
                    Some("test-pkgA"),
                    &dry_run,
                    DevelGuardBypass::Enforce,
                )
                .is_ok()
        );
        assert_eq!(
            dry_run.plan(),
            vec![
                "[dry-run] would: set devel project of test:factory/test-pkgA to test:devel/test-pkgA"
                    .to_string()
            ]
        );
        assert_eq!(http.get_calls().len(), 2);
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn set_devel_project_redundant_attribute_on_both_sides_is_no_change_live() {
        // The attribute is redundant on both sides: the requested
        // element is the one already there, so the live path writes
        // nothing.
        let meta = "<package name=\"test-pkgA\" project=\"test:factory\"><title>Test</title><description>A test package</description><devel project=\"test:devel\" package=\"test-pkgA\"/></package>";
        let http = FakeHttp::new()
            .with_maintenance_search_empty("test:factory")
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA/_meta",
                meta,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        assert!(
            client
                .set_devel_project(
                    "test:factory",
                    "test-pkgA",
                    Some("test:devel"),
                    Some("test-pkgA"),
                    &DryRun::new(false),
                    DevelGuardBypass::Enforce,
                )
                .is_ok()
        );
        assert_eq!(http.get_calls().len(), 2);
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn set_devel_project_redundant_attribute_on_both_sides_dry_run_skips() {
        // Same setup in dry-run: the skip holds when the live path
        // would also skip.
        let meta = "<package name=\"test-pkgA\" project=\"test:factory\"><title>Test</title><description>A test package</description><devel project=\"test:devel\" package=\"test-pkgA\"/></package>";
        let http = FakeHttp::new()
            .with_maintenance_search_empty("test:factory")
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA/_meta",
                meta,
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry_run = DryRun::new(true);
        assert!(
            client
                .set_devel_project(
                    "test:factory",
                    "test-pkgA",
                    Some("test:devel"),
                    Some("test-pkgA"),
                    &dry_run,
                    DevelGuardBypass::Enforce,
                )
                .is_ok()
        );
        assert_eq!(
            dry_run.plan(),
            vec![
                "[dry-run] would skip: devel project of test:factory/test-pkgA already test:devel"
                    .to_string()
            ]
        );
        assert_eq!(http.get_calls().len(), 2);
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn set_devel_project_refuses_a_duplicate_flag_element() {
        // A meta carrying duplicated publish elements must
        // not ride into the devel PUT, in dry-run detection
        // or live, and the pre-write refusal is definitive.
        let meta = "<package name=\"test-pkgA\" project=\"test:factory\"><title>Test</title><publish><disable/></publish><publish><enable/></publish></package>";
        for dry in [false, true] {
            let http = FakeHttp::new()
                .with_maintenance_search_empty("test:factory")
                .with_get(
                    "https://api.opensuse.org/source/test:factory/test-pkgA/_meta",
                    meta,
                )
                .with_put(
                    "https://api.opensuse.org/source/test:factory/test-pkgA/_meta",
                    "<status code=\"ok\" />",
                );
            let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
            let err = client
                .set_devel_project(
                    "test:factory",
                    "test-pkgA",
                    Some("test:devel"),
                    None,
                    &DryRun::new(dry),
                    DevelGuardBypass::Enforce,
                )
                .unwrap_err();
            assert!(
                err.to_string().contains("duplicate <publish>"),
                "dry={dry}: {err}"
            );
            assert!(!err.may_have_applied(), "dry={dry}: {err}");
            assert!(!err.is_ambiguous_mutation_failure(), "dry={dry}: {err}");
            assert!(http.put_calls().is_empty(), "dry={dry}");
        }
    }

    #[test]
    fn set_devel_project_non_ok_body_is_error_not_success() {
        let meta = "<package name=\"test-pkgA\" project=\"test:factory\"><title>Test</title><description>A test package</description></package>";
        let http = FakeHttp::new()
            .with_maintenance_search_empty("test:factory")
            .with_get(
                "https://api.opensuse.org/source/test:factory/test-pkgA/_meta",
                meta,
            )
            .with_put(
                "https://api.opensuse.org/source/test:factory/test-pkgA/_meta",
                "<status code=\"error\"><summary>nope</summary></status>",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = client
            .set_devel_project(
                "test:factory",
                "test-pkgA",
                Some("test:devel"),
                None,
                &DryRun::new(false),
                DevelGuardBypass::Enforce,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }
}
